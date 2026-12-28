#!/usr/bin/env python3
"""Q16 real QEMU boot-cycle reliability runner (default 10 cycles; pass --cycles 1000 for full gate)."""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

EV_DIR = ROOT / "evidence" / "q16" / "boot_cycles"


def one_boot(idx: int, timeout_s: float = 65.0) -> tuple[bool, float, bool]:
    slog = EV_DIR / f"boot_{idx:04d}.serial.log"
    if slog.exists():
        slog.unlink()
    cmd = [
        get_qemu_bin(), "-machine", "q35", "-m", "512M", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
        "-drive", f"file={ROOT / 'kashos-uefi.img'},format=raw,if=ide",
        "-nic", "none",
        "-serial", f"file:{slog}",
        "-no-reboot",
    ]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    reached = False
    panic = False
    try:
        while time.monotonic() - t0 < timeout_s:
            if slog.exists():
                txt = slog.read_text(encoding="utf-8", errors="ignore")
                if "!! PANIC !!" in txt or "FATAL:" in txt or "kernel panic" in txt.lower():
                    panic = True
                    break
                if "Dropping to event dispatch" in txt:
                    reached = True
                    break
            time.sleep(0.35)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
    elapsed = round(time.monotonic() - t0, 2)
    return reached and not panic, elapsed, panic


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cycles", type=int, default=10)
    args = ap.parse_args()
    EV_DIR.mkdir(parents=True, exist_ok=True)

    times: list[float] = []
    passed = 0
    panics = 0
    for i in range(1, args.cycles + 1):
        ok, dt, pan = one_boot(i)
        times.append(dt)
        if ok:
            passed += 1
        if pan:
            panics += 1
        print(f"[boot-cycle] {i}/{args.cycles} ok={ok} panic={pan} elapsed={dt}s", flush=True)

    s_times = sorted(times)
    if s_times:
        p50 = s_times[len(s_times) // 2]
        p95 = s_times[min(len(s_times) - 1, math.ceil(len(s_times) * 0.95) - 1)]
        boot_min = min(s_times)
        boot_max = max(s_times)
    else:
        p50 = 0.0
        p95 = 0.0
        boot_min = 0.0
        boot_max = 0.0
    full_1000 = args.cycles >= 1000
    all_ok = passed == args.cycles and panics == 0
    status = "REAL-PROVEN" if (all_ok and full_1000) else "REAL-UNPROVEN"

    doc = {
        "gate": "G-Q16-BOOT-CYCLES",
        "status": status,
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "cycles_requested": args.cycles,
        "cycles_passed": passed,
        "panics": panics,
        "boot_min_s": boot_min,
        "boot_p50_s": p50,
        "boot_p95_s": p95,
        "boot_max_s": boot_max,
        "note": "Full 1000-cycle campaign required for REAL-PROVEN." if not full_1000 else "1000-cycle campaign completed.",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out = EV_DIR / "result.json"
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(doc, indent=2))
    if all_ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
