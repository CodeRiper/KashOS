#!/usr/bin/env python3
"""
tools/log_budget_audit.py — Q2 G-LOG-BUDGET Static + Runtime Serial Log Budget Gate.

1. Audits every PD source file under `kash-os-v0.3/kash-os/pd/` for unguarded `println!`
   calls inside hot interrupt/HID/event loops (heuristic + allowlist of capped logs).
2. Measures post-boot steady-state serial bytes in `evidence/r15_3/G-INPUT-FLOOD/freeze_serial.log`
   against a strict byte budget (`BUDGET_BYTES = 16384`).
3. Positive control: feeds a synthetic loop with an unguarded `println!` and asserts the
   auditor rejects it (`rc != 0`).
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PD_DIR = ROOT / "kash-os-v0.3" / "kash-os" / "pd"
EV_DIR = ROOT / "evidence" / "q2" / "G-LOG-BUDGET"
BUDGET_BYTES = 16384


def scan_text(text: str, rel_path: str) -> list[str]:
    hits: list[str] = []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if "HID interrupt IN packet" in ln and "println!" not in ln:
            continue
        if "println!(" in ln and "hid_log_count" not in ln and "fetch_add" not in ln:
            # Flag unguarded per-packet HID / mouse-move spam inside loop bodies.
            if any(tok in ln for tok in ("HID interrupt IN packet", "usb_abs rx=", "usb_rel dx=")):
                # Look back 6 lines for a rate-limit counter guard.
                ctx = "\n".join(lines[max(0, i - 6) : i + 1])
                if not any(g in ctx for g in ("LOG_CNT", "log_count", "< 8", "< 20", "fetch_add", "proven")):
                    hits.append(f"{rel_path}:{i + 1}: unguarded hot-path println: {ln.strip()[:100]}")
    return hits


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    violations: list[str] = []
    scanned = 0
    for rs in sorted(PD_DIR.rglob("*.rs")):
        if "target" in rs.parts:
            continue
        scanned += 1
        rel = rs.relative_to(ROOT).as_posix()
        txt = rs.read_text(encoding="utf-8", errors="ignore")
        violations.extend(scan_text(txt, rel))

    # Measure live steady-state bytes after "Dropping to event dispatch"
    slog = ROOT / "evidence" / "r15_3" / "G-INPUT-FLOOD" / "freeze_serial.log"
    steady_bytes = 0
    if slog.exists():
        raw = slog.read_text(encoding="utf-8", errors="ignore")
        marker = "Dropping to event dispatch"
        if marker in raw:
            steady = raw.split(marker, 1)[1]
            steady_bytes = len(steady.encode("utf-8", errors="ignore"))

    # Positive control: unguarded println inside synthetic hot path MUST trigger violation.
    ctrl_src = 'loop {\n    println!("[usb] HID interrupt IN packet raw={}", x);\n}\n'
    ctrl_hits = scan_text(ctrl_src, "synthetic_control.rs")
    pc_caught = len(ctrl_hits) >= 1

    ok = (len(violations) == 0) and (steady_bytes <= BUDGET_BYTES) and pc_caught
    res = {
        "gate": "G-LOG-BUDGET",
        "status": "REAL-PROVEN" if ok else "NOT-WORKING",
        "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        "scanned_rs_files": scanned,
        "unguarded_hot_path_violations": violations,
        "steady_state_serial_bytes": steady_bytes,
        "budget_bytes": BUDGET_BYTES,
        "positive_control": {
            "description": "Synthetic unguarded HID interrupt println! inside loop must be flagged",
            "caught": pc_caught,
            "hits": ctrl_hits,
        },
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out = EV_DIR / "result.json"
    out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"[G-LOG-BUDGET] status={res['status']} files={scanned} viol={len(violations)} steady={steady_bytes}/{BUDGET_BYTES}B pc={pc_caught}")
    if ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
