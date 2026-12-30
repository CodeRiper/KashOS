#!/usr/bin/env python3
"""Verify AI_REPORT zips after extraction: re-hash every MANIFEST entry and check referenced paths."""
import hashlib
import os
import re
import shutil
import sys
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    zips = sorted([fn for fn in os.listdir(ROOT) if fn.startswith("AI_REPORT_") and fn.endswith(".zip")])
    if "AI_REPORT_core.zip" not in zips:
        print("ERROR: AI_REPORT_core.zip missing")
        return 1

    tmp = tempfile.mkdtemp(prefix="ai_report_verify_")
    try:
        for zn in zips:
            zp = os.path.join(ROOT, zn)
            print(f"Extracting {zn} ({os.path.getsize(zp)} bytes)...")
            with zipfile.ZipFile(zp, "r") as zf:
                zf.extractall(tmp)

        man_path = os.path.join(tmp, "MANIFEST.sha256")
        if not os.path.isfile(man_path):
            print("ERROR: MANIFEST.sha256 missing in extracted zips")
            return 1

        present = 0
        missing = 0
        mismatched = 0
        with open(man_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(None, 3)
                if len(parts) != 4:
                    continue
                expected_sha, expected_sz, zn, rel = parts
                fp = os.path.join(tmp, rel.replace("/", os.sep))
                if not os.path.isfile(fp):
                    print(f"MISSING: {rel} (expected in {zn})")
                    missing += 1
                    continue
                actual_sha = sha256_file(fp)
                if actual_sha != expected_sha:
                    print(f"MISMATCH: {rel} expected={expected_sha} actual={actual_sha}")
                    mismatched += 1
                    continue
                present += 1

        # Confirm paths referenced inside 01_STATUS/ and 14_HONESTY/ exist in repo root or extracted report
        ref_missing = []
        for sub in ["01_STATUS/STATUS_TABLE.csv", "14_HONESTY/CLAIM_MAP.csv"]:
            sp = os.path.join(tmp, sub.replace("/", os.sep))
            if os.path.isfile(sp):
                with open(sp, "r", encoding="utf-8", errors="replace") as f:
                    for m in re.finditer(r"(evidence/[A-Za-z0-9_./\-]+)", f.read()):
                        ev = m.group(1).rstrip(".,;:\"')")
                        if not (os.path.exists(os.path.join(ROOT, ev)) or os.path.exists(os.path.join(tmp, ev))):
                            ref_missing.append((sub, ev))

        print(f"present={present} missing={missing} mismatched={mismatched}")
        if ref_missing:
            print(f"REFERENCED_MISSING_COUNT={len(ref_missing)}")
            for sub, ev in sorted(set(ref_missing))[:20]:
                print(f"  REF_MISSING in {sub}: {ev}")
        if missing == 0 and mismatched == 0:
            return 0
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
