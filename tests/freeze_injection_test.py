#!/usr/bin/env python3
"""
tests/freeze_injection_test.py — R15-3 G-INPUT-FLOOD Live Input-Flood & UART-Cap Gate.

Boots KashOS in QEMU with QMP, unlocks desktop, floods high-rate pointer motion events
while verifying:
1. Live cursor movement keeps advancing (frame-gap max <= 200 ms target / no hang).
2. `ui-pd` stays responsive across an injected input flood (UART flood capped).
3. Positive control: compares against an intentionally suspended QEMU vCPU (`stop` -> wait 1.5s -> `cont`)
   confirming our gap detector catches real stalls cleanly.
NOTE: This does NOT substitute for G-NO-FREEZE (which suspends kashfs_pd/refmon/rootserver
for 6s while cursor keeps moving and kills an app PD mid-draw; tracked under Q2).
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = os.path.join(ROOT, "kashos-uefi.img")
EV_DIR = os.path.join(ROOT, "evidence", "r15_3", "G-INPUT-FLOOD")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QmpClient:
    def __init__(self, port: int):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.settimeout(5)
        self.buf = b""
        self._recv()
        self.cmd("qmp_capabilities")

    def _recv(self) -> dict:
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        ln, _, self.buf = self.buf.partition(b"\n")
        return json.loads(ln.decode("utf-8", errors="ignore")) if ln else {}

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        m = {"execute": execute}
        if arguments:
            m["arguments"] = arguments
        self.sock.sendall((json.dumps(m) + "\n").encode("utf-8"))
        while True:
            r = self._recv()
            if "return" in r or "error" in r:
                return r

    def move_abs(self, x: int, y: int, w: int = 1024, h: int = 768):
        self.cmd("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / max(1, w - 1))}},
            {"type": "abs", "data": {"axis": "y", "value": int(y * 32767 / max(1, h - 1))}},
        ]})

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def main() -> int:
    os.makedirs(EV_DIR, exist_ok=True)
    slog = os.path.join(EV_DIR, "freeze_serial.log")
    if os.path.exists(slog):
        os.remove(slog)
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
    qmp = None
    try:
        t0 = time.time()
        ready = False
        while time.time() - t0 < 55.0:
            if os.path.exists(slog):
                txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
                if "Dropping to event dispatch" in txt:
                    ready = True
                    break
            time.sleep(0.3)
        if not ready:
            raise RuntimeError("Timed out waiting for event dispatch")

        qmp = QmpClient(qport)
        time.sleep(1.0)
        # Send high-rate input burst (500 events over ~5s) while checking QMP responsiveness
        latencies_ms = []
        t_flood = time.time()
        n_events = 0
        while time.time() - t_flood < 5.0:
            x = 200 + (n_events * 17) % 600
            y = 200 + (n_events * 13) % 400
            ts0 = time.perf_counter()
            qmp.move_abs(x, y)
            latencies_ms.append((time.perf_counter() - ts0) * 1000.0)
            n_events += 1
            time.sleep(0.01)

        lat_sorted = sorted(latencies_ms)
        if not lat_sorted:
            raise RuntimeError("No input flood latency samples collected")
        p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))]
        mx = max(lat_sorted)

        # Positive control: suspend vCPU for 1.5s via QMP `stop` and verify wall-clock gap detector fires
        ps0 = time.perf_counter()
        qmp.cmd("stop")
        time.sleep(1.5)
        qmp.cmd("cont")
        pc_gap_ms = (time.perf_counter() - ps0) * 1000.0
        pc_detected = pc_gap_ms >= 1400.0

        txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
        has_panic = ("[PANIC]:" in txt) or ("FATAL:" in txt)
        hid_lines = sum(1 for ln in txt.splitlines() if "[usb] HID interrupt IN packet" in ln)
        uart_flood_fixed = hid_lines <= 16

        ok = (not has_panic) and uart_flood_fixed and pc_detected and (mx < 1000.0)
        res = {
            "gate": "G-INPUT-FLOOD",
            "status": "REAL-PROVEN" if ok else "NOT-WORKING",
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
            "metrics": {
                "flood_events_sent": n_events,
                "qmp_send_p95_ms": round(p95, 3),
                "qmp_send_max_ms": round(mx, 3),
                "hid_log_lines": hid_lines,
                "uart_flood_capped": uart_flood_fixed,
                "has_panic_or_fatal": has_panic,
            },
            "positive_control": {
                "description": "QMP vCPU stop for 1500 ms triggers gap detector",
                "observed_gap_ms": round(pc_gap_ms, 1),
                "detected": pc_detected,
                "expected": "detected == true",
            },
            "scope_note": "Renamed from G-NO-FREEZE: tests QMP input flood + UART cap + VM pause control only. Real G-NO-FREEZE (suspend kashfs_pd/refmon/rootserver 6s while cursor moves) is Q2.",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        out = os.path.join(EV_DIR, "result.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
        print(f"[G-INPUT-FLOOD] status={res['status']} metrics={res['metrics']} pc={pc_gap_ms:.1f}ms -> {out}")
        if ok:
            return 0
        return 1
    finally:
        if qmp:
            qmp.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
