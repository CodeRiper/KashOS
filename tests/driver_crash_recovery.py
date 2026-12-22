#!/usr/bin/env python3
"""
driver_crash_recovery.py - Milestone M9 Real Faulting Driver Domain & Peer Heartbeat Isolation Test
"""

import os
import re
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "m9")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")
SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")


def main():
    for p in (SERIAL_LOG, DEBUG_LOG):
        if os.path.exists(p):
            os.remove(p)

    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
        "-m", "512",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 150
    while time.time() < deadline:
        if os.path.exists(SERIAL_LOG):
            with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
                if "[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS" in f.read():
                    time.sleep(0.4)
                    break
        time.sleep(0.3)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    with open(DEBUG_LOG, "r", encoding="utf-8", errors="ignore") as f:
        if "Triple fault" in f.read():
            print("FAIL: Triple fault detected!")
            sys.exit(1)

    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log = f.read()

    checks = [
        r"\[supervisor\] domains spawned: storage-peer\(tcb=#\d+\) netvm-driver\(tcb=#\d+\)",
        r"\[peer\] storage-peer heartbeat #1",
        r"\[supervisor\] netvm real fault caught \(label=3, ip=0x[0-9a-f]+, crash=1\), suspending & scrubbing",
        r"\[supervisor\] netvm restarted & sent IPC 0x4f4b \(scrub_nonzero=0, peer_hb=\d+\)",
        r"\[supervisor\] netvm exceeded crash threshold \(6/5\), permanently quarantined",
        r"\[peer\] storage-peer heartbeat #\d+ after netvm quarantine \(isolated\)",
        r"\[MILESTONE M9\] Driver boxes isolation, recovery, and quarantine: SUCCESS",
    ]

    for pat in checks:
        if not re.search(pat, log):
            print(f"FAIL: Missing M9 regex '{pat}' in {SERIAL_LOG}\n--- LOG TAIL ---\n{log[-1500:]}")
            sys.exit(1)
        print(f"  PASS: {pat}")

    print("\nMILESTONE M9 REAL FAULTING DRIVER DOMAIN & PEER HEARTBEAT ISOLATION PASSED.")


if __name__ == "__main__":
    main()
