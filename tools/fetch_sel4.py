#!/usr/bin/env python3
"""
tools/fetch_sel4.py — Reproducible Strict seL4 17.0.0 Fetch & Patch Script (R15-1).

Clones or validates seL4 tag `17.0.0` (pinned upstream commit hash), materializes
POSIX symlinks on Windows checkouts, applies local patches in `seL4-patches/*.patch`
strictly (never silently skipping failures), and writes `evidence/rebuild/kernel_tree.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_TARGET = os.path.join(ROOT, "seL4-17.0.0")
DEFAULT_PATCH_DIR = os.path.join(ROOT, "seL4-patches")
DEFAULT_META_OUT = os.path.join(ROOT, "evidence", "rebuild", "kernel_tree.json")
SEL4_REPO = "https://github.com/seL4/seL4.git"
SEL4_TAG = "17.0.0"
SEL4_COMMIT = "62e345c240a15671484530b4e6e069ce266c28d7"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(path: str) -> str:
    entries: list[tuple[str, str]] = []
    for base, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__"))
        for fn in sorted(files):
            if fn.endswith(".pyc"):
                continue
            full = os.path.join(base, fn)
            rel = os.path.relpath(full, path).replace("\\", "/")
            with open(full, "rb") as f:
                data = f.read().replace(b"\r\n", b"\n")
            entries.append((rel, hashlib.sha256(data).hexdigest()))
    entries.sort(key=lambda item: item[0])
    h = hashlib.sha256()
    for rel, fsha in entries:
        h.update(f"{fsha}  {rel}\n".encode("utf-8"))
    return h.hexdigest()


def materialize_symlinks(repo_dir: str) -> int:
    """On Windows git checkouts with core.symlinks=false, replace symlink stub files with target contents."""
    if os.name != "nt":
        return 0
    raw = subprocess.check_output(
        ["git", "-C", repo_dir, "ls-files", "-s"],
        text=True,
        errors="ignore",
    )
    resolved = 0
    for line in raw.splitlines():
        if not line.startswith("120000 "):
            continue
        _, rel = line.split("\t", 1)
        full = os.path.join(repo_dir, rel.replace("/", os.sep))
        if not os.path.isfile(full):
            continue
        if os.path.getsize(full) > 512:
            continue
        target_rel = open(full, "r", encoding="utf-8", errors="ignore").read().strip()
        if not target_rel or "\n" in target_rel:
            continue
        target_abs = os.path.normpath(os.path.join(os.path.dirname(full), target_rel))
        if os.path.isfile(target_abs) and os.path.commonpath([repo_dir, target_abs]) == os.path.abspath(repo_dir):
            shutil.copyfile(target_abs, full)
            resolved += 1
    return resolved


def main() -> int:
    ap = argparse.ArgumentParser(description="Strict reproducible seL4 17.0.0 fetch & patch")
    ap.add_argument("--target", default=DEFAULT_TARGET, help="Target checkout directory")
    ap.add_argument("--patch-dir", default=DEFAULT_PATCH_DIR, help="Directory containing *.patch files")
    ap.add_argument("--meta-out", default=DEFAULT_META_OUT, help="Path to write kernel_tree.json metadata")
    ap.add_argument("--no-meta", action="store_true", help="Do not write kernel_tree.json")
    ap.add_argument("--no-materialize-symlinks", action="store_true", help="Skip Windows symlink materialization")
    args = ap.parse_args()

    target_dir = os.path.abspath(args.target)
    patch_dir = os.path.abspath(args.patch_dir)

    if not os.path.isdir(os.path.join(target_dir, ".git")):
        print(f"[fetch_sel4] Cloning seL4 tag {SEL4_TAG} into {target_dir}...")
        r = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", SEL4_TAG, SEL4_REPO, target_dir],
            check=False,
        )
        if r.returncode != 0:
            print("FAIL: git clone seL4 failed (offline or network unavailable).", file=sys.stderr)
            return 1
    else:
        print(f"[fetch_sel4] Found existing git checkout at {target_dir}.")

    commit = subprocess.check_output(["git", "-C", target_dir, "rev-parse", "HEAD"], text=True).strip()
    base_commit = subprocess.check_output(
        ["git", "-C", target_dir, "rev-list", "--max-parents=0", "HEAD"], text=True
    ).strip().splitlines()[0]
    if base_commit != SEL4_COMMIT:
        print(f"FAIL: upstream commit mismatch! expected={SEL4_COMMIT} got={base_commit}", file=sys.stderr)
        return 1

    if not os.path.isdir(patch_dir):
        print(f"FAIL: patch directory not found: {patch_dir}", file=sys.stderr)
        return 1

    patches = sorted(
        os.path.join(patch_dir, f)
        for f in os.listdir(patch_dir)
        if f.endswith(".patch")
    )
    if not patches:
        print(f"FAIL: no .patch files found in {patch_dir}", file=sys.stderr)
        return 1

    patch_records = []
    for p in patches:
        name = os.path.basename(p)
        p_sha = sha256_file(p)
        # Strict check: verify UTF-8 without BOM/UTF-16 and no CRLF
        raw_p = open(p, "rb").read()
        if raw_p.startswith(b"\xff\xfe") or raw_p.startswith(b"\xfe\xff") or b"\x00" in raw_p:
            print(f"FAIL: patch {name} is not clean UTF-8 (detected UTF-16/binary/NUL bytes)!", file=sys.stderr)
            return 1
        if b"\r\n" in raw_p:
            print(f"FAIL: patch {name} contains CRLF line endings (expected LF)!", file=sys.stderr)
            return 1

        chk_rev = subprocess.run(
            ["git", "-C", target_dir, "apply", "--check", "-R", p],
            capture_output=True,
            text=True,
        )
        if chk_rev.returncode == 0:
            print(f"[fetch_sel4] Already applied: {name}")
            patch_records.append({"patch": name, "sha256": p_sha, "action": "already_applied"})
            continue

        chk_fwd = subprocess.run(
            ["git", "-C", target_dir, "apply", "--check", p],
            capture_output=True,
            text=True,
        )
        if chk_fwd.returncode == 0:
            app = subprocess.run(
                ["git", "-C", target_dir, "apply", p],
                capture_output=True,
                text=True,
            )
            if app.returncode != 0:
                print(f"FAIL: git apply failed for {name}:\n{app.stderr.strip()}", file=sys.stderr)
                return 1
            print(f"[fetch_sel4] Applied cleanly: {name}")
            patch_records.append({"patch": name, "sha256": p_sha, "action": "applied"})
        else:
            print(
                f"FAIL: patch {name} failed BOTH --check -R and --check!\n"
                f"  forward error: {chk_fwd.stderr.strip()}\n"
                f"  reverse error: {chk_rev.stderr.strip()}",
                file=sys.stderr,
            )
            return 1

    diff_stat = subprocess.check_output(["git", "-C", target_dir, "diff", "--stat"], text=True).strip()
    sym_count = 0 if args.no_materialize_symlinks else materialize_symlinks(target_dir)
    digest = tree_digest(target_dir)

    print(f"[fetch_sel4] seL4 tag={SEL4_TAG} commit={commit}")
    print(f"[fetch_sel4] materialized_symlinks={sym_count}")
    print(f"[fetch_sel4] diff_stat:\n{diff_stat}")
    print(f"[fetch_sel4] NOTE: seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration")
    print(f"[fetch_sel4] tree_sha256={digest}")

    if not args.no_meta:
        os.makedirs(os.path.dirname(os.path.abspath(args.meta_out)), exist_ok=True)
        meta = {
            "sel4_tag": SEL4_TAG,
            "upstream_commit": SEL4_COMMIT,
            "head_commit": commit,
            "patches": patch_records,
            "diff_stat": diff_stat,
            "materialized_symlinks": sym_count,
            "tree_sha256": digest,
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        with open(args.meta_out, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)
        print(f"[fetch_sel4] Wrote {args.meta_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
