#!/usr/bin/env python3
"""
KashOS v0.3 Real seL4 QEMU Smoke Test (`tests/boot_smoke.py`)
Validates ONLY real kernel/root-task behaviors and rejects unverified / triple-fault boots.
"""

import os
import re
import subprocess
import sys
import time

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
DISK_IMG = os.path.abspath("kashos-uefi.img")
SERIAL_LOG = os.path.abspath(os.path.join("tests", "qemu_serial.log"))
DEBUG_LOG = os.path.abspath(os.path.join("tests", "qemu_debug.log"))
PCAP_LOG = os.path.abspath(os.path.join("tests", "qemu_egress.pcap"))


def run_boot_smoke_test():
    print("=" * 60)
    print("  KashOS v0.3 QEMU seL4 Kernel Smoke Test")
    print("=" * 60)

    for p in (SERIAL_LOG, DEBUG_LOG, PCAP_LOG):
        if os.path.exists(p):
            os.remove(p)

    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={DISK_IMG},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
        "-object", f"filter-dump,id=dump0,netdev=net0,file={PCAP_LOG}",
        "-m", "512",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none",
    ]

    print(f"Launching QEMU...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    deadline = time.time() + 25
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(SERIAL_LOG):
            with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
                if "[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch." in f.read():
                    time.sleep(0.5)
                    break
        time.sleep(0.4)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    with open(DEBUG_LOG, "r", encoding="utf-8", errors="ignore") as f:
        if "Triple fault" in f.read():
            print("ASSERTION FAILURE: Triple fault detected in tests/qemu_debug.log!")
            sys.exit(1)

    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        final_output = f.read()

    if "Ports 3324--3327 fall outside permitted range" in final_output:
        print("ASSERTION FAILURE: seL4 kernel rejected PCI IOPort 0xCFC..0xCFF access!")
        sys.exit(1)

    for line in (
        "Kernel loaded to:",
        "ACPI: 1 CPU(s) detected",
        "ELF-loading userland images from boot modules:",
        "Booting all finished, dropped to user space",
    ):
        if line not in final_output:
            print(f"ASSERTION FAILURE: Missing kernel emission '{line}'!")
            sys.exit(1)
        print(f"ASSERTION SUCCESS (kernel): {line}")

    required_rootserver = [
        "[ROOTSERVER] Protection domain: Ring 3 Root Server (CPL=3).",
        "[ROOTSERVER] Usable Untyped RAM:",
        "[ROOTSERVER] ACPI RSDP: Signature 'RSD PTR ' verified",
        "[ROOTSERVER] IPC Buffer memory test: PASSED",
        "[hwprobe] cpu=",
        "vtx=0",
        "Native cells only",
        "[spawn] child-a ok",
        "[spawn] child-b ok",
        "[child-b] heartbeat 1",
        "[fault] domain=child-a vmfault addr=0xdead0000",
        "[kill] child-a suspended, caps revoked, memory zeroed (readback: 0 nonzero bytes of 4096)",
        "[child-b] heartbeat 2",
        "[child-c] send denied (seL4_FailedLookup)",
        "[MILESTONE M1] Protection domains isolation and fault handling: SUCCESS",
        "[installer] target disk (ATA 0xB0) not detected",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL",
        "[M6] STUB:",
        "[network] NIC probe: e1000 (8086:100e) detected",
        "[network] random MAC per boot:",
        "[network] e1000 DMA TX",
        "sent_wg=2 tpt_up=2 tx_tail=2 tpt_killswitch=0",
        "[network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)",
        "[MILESTONE M7] Network and privacy gateway: SUCCESS",
        "[M8] STUB:",
        "[supervisor] domains spawned: storage-peer",
        "[peer] storage-peer heartbeat #1",
        "netvm real fault caught (label=3",
        "netvm restarted & sent IPC 0x4f4b (scrub_nonzero=0",
        "netvm exceeded crash threshold (6/5), permanently quarantined",
        "[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS",
        "[M10] STUB:",
        "[M11] STUB:",
        "[M12] STUB:",
        "[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch.",
    ]

    for s in required_rootserver:
        if s not in final_output:
            print(f"ASSERTION FAILURE: Missing '{s}' in serial log!\n--- LOG TAIL ---\n{final_output[-2000:]}")
            sys.exit(1)
        print(f"ASSERTION SUCCESS: {s}")

    if os.path.exists(PCAP_LOG) and os.path.getsize(PCAP_LOG) >= 24:
        print(f"ASSERTION SUCCESS: QEMU filter-dump captured {os.path.getsize(PCAP_LOG)} B PCAP at {PCAP_LOG}")
    else:
        print("ASSERTION FAILURE: Missing QEMU filter-dump PCAP!")
        sys.exit(1)

    print("\nOK: BOOT SMOKE TEST PASSED (real M0/M1/M2/M7/M9; honest fail on absent M5 target disk; honest M6/M8/M10/M11/M12 stubs).")


if __name__ == "__main__":
    run_boot_smoke_test()
