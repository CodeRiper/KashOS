#!/usr/bin/env python3
"""
tools/verify_evidence.py — Verify every entry in evidence/MANIFEST.sha256 (Part B F-4).

Reports exact `present`, `missing`, and `mismatched` counts. Exit 0 iff missing==0 and mismatched==0.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify every entry in evidence/MANIFEST.sha256")
    ap.add_argument("--root", default=ROOT, help="Root directory containing evidence/MANIFEST.sha256")
    args = ap.parse_args()
    root_dir = os.path.abspath(args.root)
    manifest = os.path.join(root_dir, "evidence", "MANIFEST.sha256")
    if not os.path.isfile(manifest):
        print(f"FAIL: missing {manifest}")
        return 1
    present = 0
    missing = 0
    mismatched = 0
    with open(manifest, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            exp_hash, rel = parts[0].lower(), parts[1].strip().lstrip("*").replace("\\", "/")
            full = os.path.join(root_dir, rel)
            if not os.path.exists(full):
                full_ev = os.path.join(root_dir, "evidence", rel)
                full = full_ev if os.path.exists(full_ev) else full
            if not os.path.exists(full):
                missing += 1
                if missing <= 5:
                    print(f"  MISSING: {rel}")
                continue
            got = sha256_file(full).lower()
            if got != exp_hash:
                mismatched += 1
                if mismatched <= 5:
                    print(f"  MISMATCH: {rel} exp={exp_hash[:12]} got={got[:12]}")
            else:
                present += 1
    print(f"[verify_evidence] present={present} missing={missing} mismatched={mismatched}")
    if missing == 0 and mismatched == 0:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
