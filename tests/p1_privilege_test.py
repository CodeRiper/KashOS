#!/usr/bin/env python3
"""
tests/p1_privilege_test.py — Phase P1 Acceptance Test:
Validates unprivileged storage-pd / installer-pd / net-pd / gateway-pd spawned via system/kash.toml,
badge-based write-deny policy on storage-pd, negative Ring-3 inb(0x1F7) #GP fault isolation,
real #DE fault catch + restart of storage-pd & net-pd, and kernel-verified rootserver CNode
audit proving 0 device IOPorts and 0 device frames retained after init.
"""

import os
import re
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "p1")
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
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        "-m", "512",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 45
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(SERIAL_LOG):
            with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if re.search(r"\[ROOTSERVER\]\s+KashOS Root Task operational", txt):
                time.sleep(0.3)
                break
        time.sleep(0.3)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    if os.path.exists(DEBUG_LOG):
        with open(DEBUG_LOG, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                print(f"FAIL: Triple fault detected in {DEBUG_LOG}!")
                sys.exit(1)

    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log = f.read()

    checks = [
        r"\[manifest\] parsed \d+ PDs from system/kash\.toml",
        r"\[storage-pd\] started \(ATA PIO 0x1F0\.\.=0x1F7, shared=0x34000000\)",
        r"\[installer-pd\] online \(0 ATA ports,.*using EP_BLOCK -> storage-pd\)",
        r"\[net-pd\] started \(e1000 BAR0 mmio=1, DMA=64x4K@0x38000000, PCI 0xCF8\.\.=0xCFF\)",
        r"\[gateway-pd\] online \(0 PCI/MMIO/DMA caps, using EP_FRAME_TX -> net-pd\)",
        r"\[storage-pd\] cell-pd\(badge=3\) raw write lba=0 -> DENIED \(policy\)",
        r"\[fault\] unprivileged-probe inb\(0x1F7\) -> UserException #GP caught \(badge=0xfa01, ip=0x[0-9a-f]+\)",
        r"\[supervisor\] storage-pd fault caught \(label=3, ip=0x[0-9a-f]+\) -> restarted \(gen=1\) -> block IPC ok",
        r"\[supervisor\] net-pd fault caught \(label=3, ip=0x[0-9a-f]+\) -> restarted \(gen=1\) -> frame IPC ok",
        r"\[caps-audit\] scanned slots \d+\.\.\d+ moved_dev=\d+ dev_ut=\d+ leaked_dev=0 leaked_io=0",
        r"\[caps\] rootserver holds 0 device ioports, 0 device frames after init",
        r"\[MILESTONE P1\] Unprivileged drivers & rootserver least-privilege: SUCCESS",
    ]

    for pat in checks:
        if not re.search(pat, log):
            print(f"FAIL: Missing P1 regex '{pat}' in {SERIAL_LOG}\n--- LOG TAIL ---\n{log[-2500:]}")
            sys.exit(1)
        print(f"  PASS: {pat}")

    print("\nPHASE P1 UNPRIVILEGED DRIVERS & ROOTSERVER LEAST-PRIVILEGE AUDIT PASSED.")


if __name__ == "__main__":
    main()
