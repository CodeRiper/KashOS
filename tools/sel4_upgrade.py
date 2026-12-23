#!/usr/bin/env python3
"""
tools/sel4_upgrade.py — seL4 Upgrade Checker & Dry-Run Porting Tool (R16-1).

Subcommands:
  check          Compare pinned SEL4_TAG (17.0.0) against upstream seL4 GitHub tags.
                 Exit 0 if up to date, exit 3 if a newer release tag exists.
  port <tag>     Clone <tag> into a scratch directory, test-apply seL4-patches/*.patch
                 (with --check / 3-way diagnostics), write evidence/sel4_upgrade/<tag>/report.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PATCH_DIR = os.path.join(ROOT, "seL4-patches")
SEL4_REPO = "https://github.com/seL4/seL4.git"
PINNED_TAG = "17.0.0"


def parse_ver(tag: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", tag)
    return tuple(int(n) for n in nums) if nums else (0,)


def list_upstream_tags() -> list[str]:
    attempts = []
    # Attempt 1: git ls-remote
    try:
        out = subprocess.check_output(
            ["git", "ls-remote", "--tags", "--refs", SEL4_REPO],
            text=True,
            stderr=subprocess.PIPE,
            timeout=20,
        )
        tags = []
        for ln in out.splitlines():
            if "\trefs/tags/" in ln:
                t = ln.split("\trefs/tags/", 1)[1].strip()
                if re.fullmatch(r"\d+\.\d+\.\d+", t):
                    tags.append(t)
        if tags:
            tags.sort(key=parse_ver)
            return tags
        attempts.append("git ls-remote returned no semver tags")
    except Exception as exc:
        attempts.append(f"git ls-remote failed: {exc}")

    # Attempt 2: GitHub REST API (paginated) via urllib
    try:
        import urllib.request

        tags_set: set[str] = set()
        for page in range(1, 5):
            url = f"https://api.github.com/repos/seL4/seL4/tags?per_page=100&page={page}"
            req = urllib.request.Request(url, headers={"User-Agent": "kashos-sel4-upgrade/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if not data:
                break
            for item in data:
                name = str(item.get("name", "")).strip()
                if re.fullmatch(r"\d+\.\d+\.\d+", name):
                    tags_set.add(name)
        if tags_set:
            tags = sorted(tags_set, key=parse_ver)
            return tags
        attempts.append("GitHub API returned no semver tags")
    except Exception as exc:
        attempts.append(f"GitHub API failed: {exc}")

    raise RuntimeError(" | ".join(attempts))


def cmd_check() -> int:
    try:
        tags = list_upstream_tags()
    except Exception as exc:
        print(f"[sel4_upgrade] ERROR querying upstream tags: {exc}", file=sys.stderr)
        return 2
    latest = tags[-1] if tags else PINNED_TAG
    up_to_date = parse_ver(latest) <= parse_ver(PINNED_TAG)
    doc = {
        "pinned_tag": PINNED_TAG,
        "latest_upstream_tag": latest,
        "up_to_date": up_to_date,
        "recent_tags": tags[-6:],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out_dir = os.path.join(ROOT, "evidence", "sel4_upgrade")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "check.json"), "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    if up_to_date:
        print(f"[sel4_upgrade] up to date: pinned={PINNED_TAG} latest={latest}")
        return 0
    print(f"[sel4_upgrade] UPDATE AVAILABLE: pinned={PINNED_TAG} latest={latest}")
    return 3


def cmd_port(tag: str) -> int:
    tmp = tempfile.mkdtemp(prefix=f"sel4_port_{tag}_")
    try:
        repo = os.path.join(tmp, f"seL4-{tag}")
        r = subprocess.run(["git", "clone", "--depth", "1", "--branch", tag, SEL4_REPO, repo], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"[sel4_upgrade] clone {tag} failed: {r.stderr.strip()}", file=sys.stderr)
            return 1
        commit = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()
        patches = sorted(f for f in os.listdir(PATCH_DIR) if f.endswith(".patch"))
        results = []
        all_ok = True
        for fn in patches:
            p = os.path.join(PATCH_DIR, fn)
            chk = subprocess.run(["git", "-C", repo, "apply", "--check", p], capture_output=True, text=True)
            if chk.returncode == 0:
                subprocess.check_call(["git", "-C", repo, "apply", p])
                results.append({"patch": fn, "status": "applied_cleanly", "error": None})
            else:
                all_ok = False
                results.append({"patch": fn, "status": "conflict", "error": chk.stderr.strip()[:400]})
        # Diff CHANGES.md BREAKING entries mentioning x86 / BootInfo / syscall
        changes_p = os.path.join(repo, "CHANGES.md")
        breaking_hits = []
        if os.path.isfile(changes_p):
            for ln in open(changes_p, "r", encoding="utf-8", errors="ignore").read().splitlines()[:120]:
                if "BREAKING" in ln.upper() or "x86" in ln.lower() or "bootinfo" in ln.lower():
                    breaking_hits.append(ln.strip())
        out_dir = os.path.join(ROOT, "evidence", "sel4_upgrade", tag)
        os.makedirs(out_dir, exist_ok=True)
        report = {
            "target_tag": tag,
            "target_commit": commit,
            "pinned_tag": PINNED_TAG,
            "dry_run": True,
            "all_patches_clean": all_ok,
            "patches": results,
            "changes_highlights": breaking_hits[:20],
            "note": "Dry-run patch compatibility check only; kernel rebuild requires clang toolchain.",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        rpath = os.path.join(out_dir, "report.json")
        with open(rpath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[sel4_upgrade] port dry-run tag={tag} all_clean={all_ok} -> {rpath}")
        for pr in results:
            print(f"  - {pr['patch']}: {pr['status']}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="seL4 upgrade check & dry-run port tool")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    p_port = sub.add_parser("port")
    p_port.add_argument("tag")
    args = ap.parse_args()
    if args.cmd == "check":
        return cmd_check()
    return cmd_port(args.tag)


if __name__ == "__main__":
    raise SystemExit(main())
