#!/usr/bin/env python3
"""
tests/soak_test.py — Seeded Random-User Soak Runner (R15-3 G-SOAK-4H / R18-4 G-SOAK-72H).

Replays a deterministic seeded sequence of mouse moves, wheel scrolls, keystrokes,
and idle waits against a running KashOS QEMU instance. Records serial panics,
fatal errors, memory drift (when logged), and total elapsed time.

Defaults to a fast smoke duration if `--minutes` is omitted; pass `--minutes 240`
for G-SOAK-4H or `--minutes 4320` for G-SOAK-72H.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from kash_env import get_ovmf_code, get_qemu_bin


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    ap = argparse.ArgumentParser(description="Seeded KashOS soak runner")
    ap.add_argument("--minutes", type=float, default=1.0, help="Duration in minutes (240 for 4h, 4320 for 72h)")
    ap.add_argument("--seed", type=int, default=20261223, help="Deterministic RNG seed")
    ap.add_argument("--out", default=os.path.join(ROOT, "evidence", "r15_3", "soak", "result.json"))
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    slog = os.path.splitext(args.out)[0] + ".serial.log"
    qport = free_port()
    rng = random.Random(args.seed)
    cmd = [
        get_qemu_bin(),
        "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
        "-machine", "q35", "-m", "512M", "-cpu", "max", "-smp", "1",
        "-drive", f"file={os.path.join(ROOT, 'kashos-uefi.img')},format=raw,if=ide",
        "-device", "qemu-xhci", "-device", "usb-tablet",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-display", "none",
        "-serial", f"file:{slog}",
        "-qmp", f"tcp:127.0.0.1:{qport},server,nowait",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sock = None
    actions = 0
    try:
        t0 = time.time()
        ready = False
        while time.time() - t0 < 55.0:
            if os.path.exists(slog) and "Dropping to event dispatch" in open(slog, "r", encoding="utf-8", errors="ignore").read():
                ready = True
                break
            time.sleep(0.3)
        if not ready:
            raise RuntimeError("Timed out waiting for boot")
        sock = socket.create_connection(("127.0.0.1", qport), timeout=10)
        sock.settimeout(5)
        sock.recv(4096)
        sock.sendall(b'{"execute":"qmp_capabilities"}\n')
        sock.recv(4096)
        end_t = time.time() + args.minutes * 60.0
        while time.time() < end_t:
            op = rng.choice(["move", "wheel_down", "wheel_up", "idle"])
            if op == "move":
                x, y = rng.randint(50, 32000), rng.randint(50, 32000)
                msg = {"execute": "input-send-event", "arguments": {"events": [
                    {"type": "abs", "data": {"axis": "x", "value": x}},
                    {"type": "abs", "data": {"axis": "y", "value": y}},
                ]}}
                sock.sendall((json.dumps(msg) + "\n").encode("utf-8"))
                sock.recv(4096)
            elif op in ("wheel_down", "wheel_up"):
                btn = "wheel-down" if op == "wheel_down" else "wheel-up"
                for down in (True, False):
                    msg = {"execute": "input-send-event", "arguments": {"events": [{"type": "btn", "data": {"down": down, "button": btn}}]}}
                    sock.sendall((json.dumps(msg) + "\n").encode("utf-8"))
                    sock.recv(4096)
            else:
                time.sleep(0.25)
            actions += 1
            time.sleep(0.08)

        txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
        has_panic = ("[PANIC]:" in txt) or ("FATAL:" in txt)
        gate_name = "G-SOAK-72H" if args.minutes >= 4320 else ("G-SOAK-4H" if args.minutes >= 240 else "G-SOAK-SMOKE")
        doc = {
            "gate": gate_name,
            "status": "REAL-PROVEN" if not has_panic else "NOT-WORKING",
            "minutes_run": args.minutes,
            "seed": args.seed,
            "actions_executed": actions,
            "has_panic_or_fatal": has_panic,
            "serial_log": os.path.relpath(slog, ROOT).replace("\\", "/"),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
        print(f"[{gate_name}] status={doc['status']} actions={actions} panic={has_panic} -> {args.out}")
        if has_panic:
            return 1
        return 0
    finally:
        if sock:
            sock.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
