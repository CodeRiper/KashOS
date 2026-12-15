#!/usr/bin/env python3
"""
KashOS Milestone M7 Test: Prove Two Real QEMU Boots Generate Distinct Hardware-Seeded MACs
"""

import os
import re
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "m7")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")


def boot_and_extract_mac(tag):
    serial_path = os.path.join(EVIDENCE_DIR, f"{tag}_serial.log")
    debug_path = os.path.join(EVIDENCE_DIR, f"{tag}_debug.log")
    for p in (serial_path, debug_path):
        if os.path.exists(p):
            os.remove(p)

    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
        "-m", "512",
        "-serial", f"file:{serial_path}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_path,
        "-display", "none",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 150
    while time.time() < deadline:
        if os.path.exists(serial_path):
            with open(serial_path, "r", encoding="utf-8", errors="ignore") as f:
                if "[MILESTONE M7] Network and privacy gateway:" in f.read():
                    break
        time.sleep(0.3)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    with open(serial_path, "r", encoding="utf-8", errors="ignore") as f:
        txt = f.read()

    m = re.search(r"\[network\] random MAC per boot:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s*\(source=([^)]+)\)", txt)
    if not m:
        print(f"FAIL: Could not find random MAC line in {serial_path}")
        sys.exit(1)
    return m.group(1), m.group(2)


def main():
    print("Booting QEMU instance 1...")
    mac1, src1 = boot_and_extract_mac("boot1")
    print(f"  Boot 1 ({src1}): {mac1}")

    time.sleep(0.5)
    print("Booting QEMU instance 2...")
    mac2, src2 = boot_and_extract_mac("boot2")
    print(f"  Boot 2 ({src2}): {mac2}")

    if mac1 == mac2:
        print(f"FAIL: Two QEMU boots yielded identical MAC addresses: {mac1} == {mac2}")
        sys.exit(1)

    for label, mac in (("Boot 1", mac1), ("Boot 2", mac2)):
        first_byte = int(mac.split(":")[0], 16)
        if (first_byte & 0x01) != 0:
            print(f"FAIL: {label} MAC {mac} has multicast bit set!")
            sys.exit(1)
        if (first_byte & 0x02) == 0:
            print(f"FAIL: {label} MAC {mac} lacks locally-administered bit!")
            sys.exit(1)

    print(f"PASS: Two independent QEMU boots produced distinct locally-administered MACs ({mac1} != {mac2})")


if __name__ == "__main__":
    main()
