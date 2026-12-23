#!/usr/bin/env python3
"""
tools/capture_hid_reports.py — Raw USB HID Interrupt-IN Report Capture Helper (R15-2 Stage B).

Parses `[usb] HID interrupt IN packet (...)` lines from a real serial log (VirtualBox or
bare-metal MacBook/laptop) into a clean JSON capture so vendor-specific multitouch trackpad
formats can be implemented strictly against real captured reports (never guessed).
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone

PAT = re.compile(r"\[usb\] HID interrupt IN packet \(slot=(\d+) len=(\d+) bytes=([0-9a-fA-F ]+)\)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract raw USB HID reports from a KashOS serial log")
    ap.add_argument("serial_log", help="Path to serial log file")
    ap.add_argument("--out", default="hid_capture.json", help="Output JSON path")
    args = ap.parse_args()

    reports = []
    with open(args.serial_log, "r", encoding="utf-8", errors="ignore") as f:
        for idx, line in enumerate(f, 1):
            m = PAT.search(line)
            if m:
                reports.append({
                    "line": idx,
                    "slot": int(m.group(1)),
                    "len": int(m.group(2)),
                    "bytes_hex": m.group(3).strip().split(),
                })
    doc = {
        "source_log": args.serial_log,
        "count": len(reports),
        "reports": reports,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    print(f"Captured {len(reports)} HID reports -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
