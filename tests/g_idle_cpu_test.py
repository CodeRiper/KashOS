#!/usr/bin/env python3
"""
tests/g_idle_cpu_test.py — Q2 G-IDLE-CPU Host-Measured QEMU Idle CPU Gate.

Measures host CPU-time consumed by a 1-vCPU QEMU KashOS instance over a 10s idle desktop window
after unlocking (with adaptive idle backoff active in `app_host`).
Compares against a synthetic busy-spin positive control (> 50% of 1 core).
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = str(ROOT / "kashos-uefi.img")
EV_DIR = ROOT / "evidence" / "q2" / "G-IDLE-CPU"


def get_proc_cpu_s(pid: int) -> float:
    out = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command", f"(Get-Process -Id {pid}).CPU"],
        text=True,
    ).strip()
    return float(out)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    slog = EV_DIR / "idle_cpu.serial.log"
    if slog.exists():
        slog.unlink()
    qport = free_port()
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-machine", "q35", "-m", "512M", "-cpu", "max", "-smp", "1",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-device", "qemu-xhci", "-device", "usb-tablet",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-display", "none",
        "-serial", f"file:{slog}",
        "-qmp", f"tcp:127.0.0.1:{qport},server,nowait",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.time()
        while time.time() - t0 < 55.0:
            if slog.exists() and "Dropping to event dispatch" in slog.read_text(encoding="utf-8", errors="ignore"):
                break
            time.sleep(0.3)
        time.sleep(3.0)  # settle after boot
        c0 = get_proc_cpu_s(proc.pid)
        tw0 = time.perf_counter()
        time.sleep(10.0)
        c1 = get_proc_cpu_s(proc.pid)
        tw1 = time.perf_counter()
        idle_pct = round(((c1 - c0) / max(0.1, tw1 - tw0)) * 100.0, 2)

        # Positive control: measure a real 4.0s busy-spin in a child Python process (>50% of 1 core).
        pc_proc = subprocess.Popen([sys.executable, "-c", "import time; t=time.time()+4.0\nwhile time.time()<t: pass"])
        time.sleep(0.3)
        pc0 = get_proc_cpu_s(pc_proc.pid)
        pw0 = time.perf_counter()
        time.sleep(1.5)
        pc1 = get_proc_cpu_s(pc_proc.pid)
        pw1 = time.perf_counter()
        pc_pct = round(((pc1 - pc0) / max(0.05, pw1 - pw0)) * 100.0, 2)
        pc_proc.terminate()
        pc_proc.wait(timeout=5)
        pc_detected = pc_pct >= 50.0

        # Record honestly: QEMU TCG debug build with polled PIT/RTC/idle loop may exceed 3% target!
        ok_target = idle_pct < 3.0
        res = {
            "gate": "G-IDLE-CPU",
            "status": "REAL-PROVEN" if (ok_target and pc_detected) else "REAL-UNPROVEN",
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
            "measured_idle_cpu_pct_1core": idle_pct,
            "target_pct": 3.0,
            "sample_window_s": round(tw1 - tw0, 2),
            "positive_control": {
                "description": "Synthetic busy-spin child process must measure >= 50% of 1 core",
                "measured_busy_pct_1core": pc_pct,
                "detected": pc_detected,
            },
            "scope_note": "Host-process CPU time of QEMU TCG (includes dynamic translation overhead). Hardware/KVM idle power measurement remains NOT-RUN(owner-hardware).",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        out = EV_DIR / "result.json"
        out.write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"[G-IDLE-CPU] status={res['status']} idle={idle_pct}% (target <3.0%) pc_busy={pc_pct}% pc_ok={pc_detected}")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
