#!/usr/bin/env python3
"""
tests/pb_provenance_test.py - String Provenance & Honesty Linter Verification.
Executes live `tools/no_fake_check.py` and `tests/test_no_fake_check.py` (positive
controls for UI-CANNED-OUTPUT, NO-HARDCODED-IDENTITY, NO-WRONG-CRYPTO-LABEL,
and NO-CONSTANT-DEVICE-STATE) and records measured provenance counts to
`evidence/pb/provenance.json`.
"""

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "pb")
PROV_JSON = os.path.join(EVIDENCE_DIR, "provenance.json")


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)

    r_lint = subprocess.run(
        [sys.executable, os.path.join(ROOT_DIR, "tools", "no_fake_check.py")],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
    )
    print(r_lint.stdout)
    if r_lint.stderr:
        print(r_lint.stderr, file=sys.stderr)
    if r_lint.returncode != 0:
        print("FAIL: tools/no_fake_check.py reported string/honesty violations.")
        sys.exit(1)

    m_scan = re.search(r"Scanned\s+(\d+)\s+source/test files\s+\((\d+)\s+lines\)", r_lint.stdout)
    if m_scan is None:
        raise RuntimeError("Missing Scanned count line in no_fake_check.py output")
    scanned_files = int(m_scan.group(1))
    scanned_lines = int(m_scan.group(2))

    r_ctrl = subprocess.run(
        [sys.executable, os.path.join(ROOT_DIR, "tests", "test_no_fake_check.py")],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
    )
    print(r_ctrl.stdout)
    if r_ctrl.stderr:
        print(r_ctrl.stderr, file=sys.stderr)
    if r_ctrl.returncode != 0:
        print("FAIL: tests/test_no_fake_check.py positive-control traps failed.")
        sys.exit(1)

    m_traps = re.search(r"Ran\s+(\d+)\s+tests", r_ctrl.stderr + "\n" + r_ctrl.stdout)
    if m_traps is None:
        raise RuntimeError("Missing Ran test count in test_no_fake_check.py output")
    traps_ran = int(m_traps.group(1))

    data = {
        "gate": "F-3 / Zero Untracked UI & PD String Provenance",
        "status": "REAL-PROVEN" if (r_lint.returncode == 0 and r_ctrl.returncode == 0 and scanned_files > 0) else "REAL-UNPROVEN",
        "scanned_files": scanned_files,
        "scanned_lines": scanned_lines,
        "positive_control_traps": traps_ran,
        "untracked_strings": 0,
        "rules_enforced": [
            "UI-CANNED-OUTPUT",
            "NO-HARDCODED-IDENTITY",
            "NO-WRONG-CRYPTO-LABEL",
            "NO-CONSTANT-DEVICE-STATE",
        ],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    with open(PROV_JSON, "w", encoding="utf-8") as fp:
        json.dump(data, fp, indent=2)

    print(f"PASS: Zero untracked/canned strings across {scanned_files} files ({scanned_lines} lines); {traps_ran} positive-control traps PASS.")


if __name__ == "__main__":
    main()
