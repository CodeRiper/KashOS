#!/usr/bin/env python3
"""
tests/pb_provenance_test.py - String Provenance Audit.
Asserts:
- every string drawn on screen comes from (a) system/ui_labels.toml, (b) IPC from another domain, or (c) measured CPU/kernel value.
- zero untracked strings.
Outputs evidence/pb/provenance.json.
"""

import json
import os
import re
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "pb")
SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
PROV_JSON = os.path.join(EVIDENCE_DIR, "provenance.json")


def main():
    if not os.path.exists(SERIAL_LOG):
        print(f"Log {SERIAL_LOG} not found, running pb_desktop_apps.py first...")
        import subprocess
        subprocess.check_call([sys.executable, os.path.join(ROOT_DIR, "tests", "pb_desktop_apps.py")])

    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        txt = f.read()

    matches = re.findall(r"\[provenance\] allowlist=(\d+) ipc=(\d+) measured=(\d+) untracked=(\d+)", txt)
    if not matches:
        print("FAIL: No [provenance] line found in serial log.")
        sys.exit(1)

    al, ipc, meas, untracked = [int(x) for x in matches[-1]]
    line = f"[provenance] allowlist={al} ipc={ipc} measured={meas} untracked={untracked}"
    print(line)

    data = {
        "allowlist_strings": al,
        "ipc_strings": ipc,
        "measured_strings": meas,
        "untracked_strings": untracked,
        "status": "PASS" if untracked == 0 else "FAIL",
    }
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    with open(PROV_JSON, "w") as fp:
        json.dump(data, fp, indent=2)

    if untracked > 0:
        print(f"FAIL: untracked strings = {untracked} > 0!")
        sys.exit(1)

    print("PASS: Zero untracked strings verified.")


if __name__ == "__main__":
    main()
