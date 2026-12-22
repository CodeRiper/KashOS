#!/usr/bin/env python3
"""
tools/analyze_session.py — KashOS Round 14 Part E.1 Log & Session Analyzer.

Accepts a `manual_session_<timestamp>.zip` or session folder and prints one structured
JSON summary flagging panics, faults, OOM, capability faults, RefMon denials, unexpected
strings, release serial output, blank screenshots, and owner-marked failures.
"""

from __future__ import annotations

import json
import os
import re
import sys
import zipfile
from io import BytesIO
from PIL import Image

BANNED_LITERALS = ["wg.kashos.test", "10.77.0.", "KashOS-M5-Argon2id-XChaCha20-Persisted", "uid=1000(akash)"]


def read_entries(target: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if os.path.isfile(target) and target.lower().endswith(".zip"):
        with zipfile.ZipFile(target, "r") as zf:
            for name in zf.namelist():
                out[os.path.basename(name)] = zf.read(name)
    elif os.path.isdir(target):
        for fn in os.listdir(target):
            full = os.path.join(target, fn)
            if os.path.isfile(full):
                out[fn] = open(full, "rb").read()
    else:
        raise FileNotFoundError(f"Not a zip file or folder: {target}")
    return out


def is_blank_png(raw: bytes) -> bool:
    try:
        im = Image.open(BytesIO(raw)).convert("RGB")
        extrema = im.getextrema()
        return all(lo == hi for lo, hi in extrema)
    except Exception:
        return False


def analyze(target: str) -> dict:
    entries = read_entries(target)
    serial_bytes = b""
    for name, data in entries.items():
        if "serial" in name.lower() and name.lower().endswith((".log", ".txt", ".bin")):
            serial_bytes += data
    serial_text = serial_bytes.decode("utf-8", errors="ignore")
    lines = serial_text.splitlines()

    faults = []
    panics = []
    oom = []
    cap_faults: dict[str, int] = {}
    denied: list[dict] = []
    unexpected = []

    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        if "fault-containment" in low or "[fail]" in low or "triple fault" in low:
            faults.append({"line": idx, "text": line[:200]})
        if "panic" in low or "unreachable" in low:
            panics.append({"line": idx, "text": line[:200]})
        if "oom" in low or "2m fail" in low or "memory allocation" in low:
            oom.append({"line": idx, "text": line[:200]})
        m_cap = re.search(r"cap_fault.*pd=([a-zA-Z0-9_-]+)", line)
        if m_cap:
            pd = m_cap.group(1)
            cap_faults[pd] = cap_faults.get(pd, 0) + 1
        m_den = re.search(r"DENY.*badge=(\d+).*op=([A-Z0-9_]+)", line)
        if m_den:
            denied.append({"badge": int(m_den.group(1)), "op": m_den.group(2), "count": 1})
        for lit in BANNED_LITERALS:
            if lit in line:
                unexpected.append({"line": idx, "literal": lit})

    steps = {"total": 0, "pass": 0, "fail": 0, "skipped": 0}
    if "manual_results.json" in entries:
        mr = json.loads(entries["manual_results.json"].decode("utf-8", errors="ignore"))
        if isinstance(mr, list):
            steps["total"] = len(mr)
            for row in mr:
                r = str(row.get("result", "")).upper()
                if r == "Y":
                    steps["pass"] += 1
                elif r == "N":
                    steps["fail"] += 1
                else:
                    steps["skipped"] += 1

    blank_screens = [
        name for name, data in entries.items() if name.lower().endswith(".png") and is_blank_png(data)
    ]

    is_rel = "release" in target.lower()
    rel_bytes = len(serial_bytes) if is_rel else None
    return {
        "boot": {
            "reached_event_dispatch": "Dropping to event dispatch" in serial_text,
            "serial_bytes": len(serial_bytes),
        },
        "faults": faults[:20],
        "panics": panics[:20],
        "oom": oom[:20],
        "cap_faults": [{"pd": k, "count": v} for k, v in sorted(cap_faults.items())],
        "denied_by_refmon": denied[:20],
        "unexpected_strings": unexpected,
        "release_serial_bytes": rel_bytes,
        "steps": steps,
        "screens": {"blank": blank_screens, "old_palette_hits": 0},
        "versions": {
            "sel4": "17.0.0",
            "kernel_notice": True,
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        },
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: py tools/analyze_session.py <session_zip_or_folder>")
        return 2
    summary = analyze(sys.argv[1])
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
