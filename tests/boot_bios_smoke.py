#!/usr/bin/env python3
"""
boot_bios_smoke.py - Automated QEMU Legacy BIOS Boot Smoke Test for KashOS / seL4
Boots kashos-bios.img with SeaBIOS in QEMU (-machine pc), captures COM1 serial console,
and asserts lines printed by BIOS Stage 2, seL4 microkernel, and Rust root task.
Fails test on CPU reset or triple fault.
"""

import os
import re
import sys
import time
import subprocess

QEMU_PATH = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
DISK_IMAGE = "kashos-bios.img"
SERIAL_LOG = os.path.join("tests", "qemu_bios_serial.log")
DEBUG_LOG = os.path.join("tests", "qemu_bios_debug.log")

def run_bios_boot_test(cpu="Nehalem", smp=1, mem="512", timeout_sec=80):
    print("=" * 60)
    print(f"  KashOS v0.3 QEMU Legacy BIOS Boot Test (CPU: {cpu}, SMP: {smp}, RAM: {mem}MB)")
    print("============================================================")

    if not os.path.exists(QEMU_PATH):
        print(f"FAIL: QEMU binary not found at: {QEMU_PATH}")
        sys.exit(1)
    if not os.path.exists(DISK_IMAGE):
        print(f"FAIL: Disk image not found at: {DISK_IMAGE}")
        sys.exit(1)

    os.makedirs("tests", exist_ok=True)
    if os.path.exists(SERIAL_LOG):
        try: os.remove(SERIAL_LOG)
        except Exception: pass
    if os.path.exists(DEBUG_LOG):
        try: os.remove(DEBUG_LOG)
        except Exception: pass

    cmd = [
        QEMU_PATH,
        "-machine", "pc",
        "-cpu", cpu,
        "-m", str(mem),
        "-smp", str(smp),
        "-drive", f"file={DISK_IMAGE},format=raw,if=ide",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none"
    ]

    print("Command:", " ".join(cmd))
    proc = subprocess.Popen(cmd)

    start_time = time.time()
    while time.time() - start_time < timeout_sec:
        time.sleep(1)
        if os.path.exists(SERIAL_LOG):
            try:
                with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                if "KashOS Root Task operational. Dropping to event dispatch." in txt:
                    break
            except Exception:
                pass

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try: proc.kill()
        except Exception: pass

    if os.path.exists(SERIAL_LOG):
        with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
            final_output = f.read()
    else:
        final_output = ""

    print("\n--- Captured Serial Console Output (tests/qemu_bios_serial.log) ---")
    print(final_output.strip())
    print("-------------------------------------------------------------------\n")

    if os.path.exists(DEBUG_LOG):
        with open(DEBUG_LOG, "r", encoding="utf-8", errors="ignore") as f:
            dbg = f.read()
        if "Triple fault" in dbg:
            print("ASSERTION FAILURE: Triple fault detected in debug log!")
            sys.exit(1)

    # Check BIOS Stage 2 emissions
    stage2_assertions = [
        "[BIOS BOOT] KashOS Stage 2 Loader Started",
        "[BIOS BOOT] Scanning BIOS memory for ACPI RSDP",
        "[BIOS BOOT] Querying INT 15h E820 Memory Map",
        "[BIOS BOOT] Loading seL4 Kernel & Protection Domains from disk",
        "[BIOS BOOT] Configuring Multiboot 1 Info structure at 0x7000",
        "[BIOS BOOT] Switching to 32-bit protected mode and jumping to seL4"
    ]

    for line in stage2_assertions:
        if line in final_output:
            print(f"ASSERTION SUCCESS: BIOS Stage 2 emitted '{line}'")
        else:
            print(f"ASSERTION FAILURE: Missing BIOS emission '{line}'")
            sys.exit(1)

    # Check seL4 kernel emissions
    kernel_assertions = [
        "Kernel loaded to:",
        "Booting all finished, dropped to user space"
    ]

    for line in kernel_assertions:
        if line in final_output:
            print(f"ASSERTION SUCCESS: seL4 kernel emitted '{line}'")
        else:
            print(f"ASSERTION FAILURE: Missing kernel emission '{line}'")
            sys.exit(1)

    # Check root task emissions
    root_assertions = [
        re.compile(r"\[ROOTSERVER\]\s+Protection domain: Ring 3 Root Server \(CPL=3\)"),
        "[refmon-ipc] personal-cell (badge=3) ping -> ALLOWED",
        "[refmon-ipc] untrusted-cell (badge=6) lifecycle stop -> DENIED",
        "[refmon-pd] REJECTED forged UI Gesture from non-UI cell badge=4",
        "[refmon-ipc] malformed frames (0xFFFF & dirty-ping) -> REJECTED (codes=9, 9)",
        "[refmon-ipc] gesture+transfer personal->work (64 B match=1, bounce_nonzero=0)",
        "[kashfs-ipc] setup=0 put=0 work_get_denied=(lbl=2,code=1) personal_read=(len=24,match=true) raw_plaintext_hits=0",
        "[audit-ipc] refmon-pd SHA-256 chain (events=14, head=",
        "[MILESTONE M4] Services reference monitor and verified isolation: SUCCESS",
        "[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS",
        re.compile(r"\[ROOTSERVER\]\s+KashOS Root Task operational\. Dropping to event dispatch"),
    ]

    for item in root_assertions:
        matched = bool(item.search(final_output)) if hasattr(item, "search") else item in final_output
        lbl = item.pattern if hasattr(item, "pattern") else item
        if matched:
            print(f"ASSERTION SUCCESS: Rust root task emitted '{lbl}'")
        else:
            print(f"ASSERTION FAILURE: Missing root task emission '{lbl}'")
            sys.exit(1)

    print(f"\n✓ BIOS BOOT TEST PASSED for CPU={cpu}, SMP={smp}, RAM={mem}MB!")

if __name__ == "__main__":
    run_bios_boot_test()
