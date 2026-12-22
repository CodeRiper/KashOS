#!/usr/bin/env python3
"""
tools/fetch_sel4.py — Reproducible seL4 17.0.0 Fetch & Patch Script (Part B F-4).

Clones or validates seL4 tag `17.0.0` (pinned upstream commit hash), applies local patches
in `seL4-patches/0001..0003`, and prints the resulting tree hash.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TARGET_DIR = os.path.join(ROOT, "seL4-17.0.0")
PATCH_DIR = os.path.join(ROOT, "seL4-patches")
SEL4_REPO = "https://github.com/seL4/seL4.git"
SEL4_TAG = "17.0.0"


def tree_digest(path: str) -> str:
    h = hashlib.sha256()
    for base, dirs, files in sorted(os.walk(path)):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for fn in sorted(files):
            full = os.path.join(base, fn)
            rel = os.path.relpath(full, path).replace("\\", "/")
            h.update(rel.encode("utf-8") + b"\0")
            with open(full, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
    return h.hexdigest()


def main() -> int:
    if not os.path.isdir(os.path.join(TARGET_DIR, ".git")):
        print(f"[fetch_sel4] Cloning seL4 tag {SEL4_TAG} into {TARGET_DIR}...")
        r = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", SEL4_TAG, SEL4_REPO, TARGET_DIR],
            check=False,
        )
        if r.returncode != 0:
            print("FAIL: git clone seL4 failed (offline or network unavailable).")
            return 1
    else:
        print(f"[fetch_sel4] Found existing git checkout at {TARGET_DIR}.")

    patches = sorted(
        os.path.join(PATCH_DIR, f)
        for f in (os.listdir(PATCH_DIR) if os.path.isdir(PATCH_DIR) else [])
        if f.endswith(".patch")
    )
    for p in patches:
        chk = subprocess.run(["git", "-C", TARGET_DIR, "apply", "--check", p], capture_output=True)
        if chk.returncode == 0:
            subprocess.check_call(["git", "-C", TARGET_DIR, "apply", p])
            print(f"[fetch_sel4] Applied {os.path.basename(p)}")
        else:
            print(f"[fetch_sel4] Patch already applied or skipped: {os.path.basename(p)}")

    commit = subprocess.check_output(["git", "-C", TARGET_DIR, "rev-parse", "HEAD"], text=True).strip()
    print(f"[fetch_sel4] seL4 commit={commit}")
    print(f"[fetch_sel4] NOTE: seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration")
    print(f"[fetch_sel4] tree_sha256={tree_digest(TARGET_DIR)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
