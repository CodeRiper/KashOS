#!/usr/bin/env python3
"""
tools/run_r13_2_fuzzers.py — R13-2 H-13 Continuous Fuzzing Orchestrator.

1. Positive control: runs `fuzz_kashfs_merkle --inject-bug` and verifies it exits non-zero on panic.
2. Runs all 4 KashFS fuzz targets (`fuzz_kashfs_header`, `fuzz_kashfs_chunk`, `fuzz_kashfs_merkle`,
   `fuzz_kashfs_parity`) in parallel for `--seconds` (default 610s >= 10 minutes each).
3. Parses outputs dynamically and records `evidence/H-13/fuzz_summary.json` and
   `evidence/H-13/result.json`.
"""

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT_DIR = os.path.join(ROOT, "evidence", "H-13")
BIN_DIR = os.path.join(ROOT, "fuzz", "target", "release")
os.makedirs(OUT_DIR, exist_ok=True)

TARGETS = [
    "fuzz_kashfs_header",
    "fuzz_kashfs_chunk",
    "fuzz_kashfs_merkle",
    "fuzz_kashfs_parity",
]


def parse_summary(text):
    m = re.search(r"\{[^{}]+\}", text, re.DOTALL)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def main():
    secs = 610
    if len(sys.argv) >= 3 and sys.argv[1] == "--seconds":
        secs = int(sys.argv[2])

    # Positive control: injected bug MUST panic and exit non-zero
    pos_exe = os.path.join(BIN_DIR, "fuzz_kashfs_merkle.exe")
    if not os.path.exists(pos_exe):
        pos_exe = os.path.join(BIN_DIR, "fuzz_kashfs_merkle")
    print(f"[H-13] Positive control: {pos_exe} --inject-bug --seconds 5")
    pos_proc = subprocess.run(
        [pos_exe, "--inject-bug", "--seconds", "5"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    pos_ok = pos_proc.returncode != 0
    print(f"[H-13] Positive control returncode={pos_proc.returncode} detected_crash={pos_ok}")
    if not pos_ok:
        sys.exit(1)

    procs = {}
    t_start = time.time()
    for name in TARGETS:
        exe = os.path.join(BIN_DIR, f"{name}.exe")
        if not os.path.exists(exe):
            exe = os.path.join(BIN_DIR, name)
        log_path = os.path.join(OUT_DIR, f"{name}.log")
        lf = open(log_path, "w", encoding="utf-8")
        p = subprocess.Popen(
            [exe, "--seconds", str(secs)],
            cwd=ROOT,
            stdout=lf,
            stderr=subprocess.STDOUT,
            text=True,
        )
        procs[name] = (p, lf, log_path)
        print(f"[H-13] Spawned {name} (pid={p.pid}, duration={secs}s)")

    results = {}
    all_clean = True
    for name, (p, lf, log_path) in procs.items():
        rc = p.wait(timeout=secs + 120)
        lf.close()
        txt = open(log_path, "r", encoding="utf-8", errors="ignore").read()
        summary = parse_summary(txt)
        clean = (
            rc == 0
            and summary is not None
            and summary.get("panics", 1) == 0
            and summary.get("elapsed_secs", 0.0) >= max(5.0, secs - 5.0)
        )
        if not clean:
            all_clean = False
        results[name] = {
            "returncode": rc,
            "summary": summary,
            "clean": clean,
        }
        print(f"[H-13] Finished {name}: rc={rc} clean={clean} summary={summary}")

    wall_s = time.time() - t_start
    payload = {
        "gate": "H-13",
        "status": "REAL-PROVEN" if (all_clean and pos_ok) else "NOT-WORKING",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duration_target_secs": secs,
        "wall_secs": round(wall_s, 2),
        "positive_control": {
            "command": f"{TARGETS[2]} --inject-bug --seconds 5",
            "returncode": pos_proc.returncode,
            "passed": pos_ok,
        },
        "targets": results,
    }
    with open(os.path.join(OUT_DIR, "fuzz_summary.json"), "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    with open(os.path.join(OUT_DIR, "result.json"), "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[H-13] Gate status: {payload['status']} (wall={wall_s:.1f}s)")
    if payload["status"] == "REAL-PROVEN":
        sys.exit(0)
    sys.exit(1)


if __name__ == "__main__":
    main()
