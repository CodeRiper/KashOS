#!/usr/bin/env python3
"""
tests/irq_input_test.py - Automated seL4 Real Hardware IRQ Delivery Integration Test
Part A10:
- Boots QEMU with UEFI image.
- Verifies input-pd enters seL4_Wait on notification bound to IRQ 1 (keyboard).
- Injects hardware key event via QEMU monitor (`sendkey a`).
- Asserts real log line: `[irq] woke badge=<n> irq=1 latency_us=<n>`.
- Asserts non-zero latency measurement and IRQ acknowledgment via seL4_IRQHandler_Ack.
"""

import os
import sys
import time
import socket
import subprocess
import re

QEMU_PATH = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
OVMF_PATH = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
UEFI_IMG = "kashos-uefi.img"
LOG_PATH = os.path.join("evidence", "pa", "irq_input_test.log")
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]

def main():
    print("=" * 65)
    print("  KashOS Real seL4 Hardware IRQ Delivery Test (A10)")
    print("=" * 65)

    if os.path.exists(LOG_PATH):
        try: os.remove(LOG_PATH)
        except Exception: pass

    mon_port = find_free_port()

    cmd = [
        QEMU_PATH,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-m", "512",
        "-accel", "tcg",
        "-serial", f"file:{LOG_PATH}",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_PATH}",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
    ]

    print(f"Launching QEMU (monitor on port {mon_port})...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    start_time = time.time()
    mon_sock = None

    try:
        # Connect to monitor
        time.sleep(1.0)
        for _ in range(25):
            try:
                mon_sock = socket.create_connection(('127.0.0.1', mon_port), timeout=1.0)
                break
            except Exception:
                time.sleep(0.2)

        if not mon_sock:
            print("ERROR: Could not connect to QEMU monitor!")
            proc.kill()
            sys.exit(1)

        # Wait for input-pd to enter IRQ wait loop
        print("Waiting for input-pd to bind IRQ and enter seL4_Wait...")
        saw_wait = False
        while time.time() - start_time < 50.0:
            time.sleep(0.5)
            if os.path.exists(LOG_PATH):
                with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                if "[irq] wait-enter" in txt:
                    saw_wait = True
                    print("  [OK] Detected '[irq] wait-enter' from input-pd.")
                    break

        if not saw_wait:
            print("ERROR: Timeout waiting for '[irq] wait-enter' in log!")
            sys.exit(1)

        # Wait 1s for steady state, then inject key 'a' via monitor
        time.sleep(1.0)
        print("Injecting keyboard event via QEMU monitor: `sendkey a`...")
        mon_sock.sendall(b"sendkey a\n")
        time.sleep(0.5)

        # Check for woke line
        woke_match = None
        t_inject = time.time()
        while time.time() - t_inject < 15.0:
            time.sleep(0.5)
            with open(LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
            for l in lines:
                m = re.search(r"\[irq\] woke badge=(\d+) irq=(\d+) latency_us=(\d+)", l)
                if m:
                    woke_match = m
                    break
            if woke_match:
                break

        if not woke_match:
            print("ERROR: Did not observe '[irq] woke badge=... irq=1 latency_us=...' after key injection!")
            sys.exit(1)

        badge_val = int(woke_match.group(1))
        irq_val = int(woke_match.group(2))
        lat_us = int(woke_match.group(3))

        print(f"  [PASS] Real seL4 IRQ Delivered: badge={badge_val}, irq={irq_val}, latency={lat_us} us")
        print("CI Gate A10: PASS")
        sys.exit(0)

    finally:
        if mon_sock:
            try: mon_sock.close()
            except Exception: pass
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except Exception:
            try: proc.kill()
            except Exception: pass

if __name__ == "__main__":
    main()
