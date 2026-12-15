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

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))
sys.path.insert(0, os.path.join(ROOT_DIR, "tests"))
from kash_env import get_qemu_bin, get_ovmf_code
from wg_test_cfg import write_wg_peer_cfg

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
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

    wg_cfg_path = write_wg_peer_cfg(os.path.abspath(os.path.join("tests", "wg_peer_smoke_cfg.bin")))

    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={DISK_IMG},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
        "-object", f"filter-dump,id=dump0,netdev=net0,file={PCAP_LOG}",
        "-fw_cfg", f"name=opt/kashos.wg_peer,file={wg_cfg_path}",
        "-m", "512",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none",
    ]

    peer_log = os.path.join("tests", "wg_peer_smoke.log")
    if os.path.exists(peer_log):
        os.remove(peer_log)
    peer_bin = os.path.join("kash-os-v0.3", "kash-os", "target", "debug", "examples", "wg_tunnel_peer.exe")
    peer_proc = subprocess.Popen(
        [peer_bin, "--port", "51820", "--log", peer_log, "--token", "kashos-p8-browser-token"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.3)

    print(f"Launching QEMU...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(SERIAL_LOG):
            with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
                if re.search(r"\[ROOTSERVER\]\s+KashOS Root Task operational", f.read()):
                    time.sleep(0.4)
                    break
        time.sleep(0.4)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()
    try:
        peer_proc.terminate()
        peer_proc.wait(timeout=3)
    except Exception:
        peer_proc.kill()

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
        re.compile(r"\[ROOTSERVER\]\s+Protection domain: Ring 3 Root Server \(CPL=3\)"),
        re.compile(r"\[ROOTSERVER\]\s+Usable Untyped RAM:"),
        re.compile(r"\[ROOTSERVER\]\s+ACPI RSDP: Signature 'RSD PTR ' verified"),
        re.compile(r"\[ROOTSERVER\]\s+IPC Buffer memory test: PASSED"),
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
        "[installer] target disk (ATA 0xB0) not detected -> NOT-RUN",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: NOT-RUN (no target disk)",
        "[MILESTONE M6] Unprivileged ui-pd",
        "[ui-pd] Kash UI compositor online",
        "[input-pd] PS/2 scancode loop online",
        "[network] DHCP ACK ip=",
        "(hostname_opt=absent)",
        "[network] WireGuard Noise_IKpsk2 handshake + Type4 AEAD verified",
        "[network] NIC probe: e1000 (8086:100e) detected",
        "[network] random MAC per boot:",
        "[network] e1000 DMA TX/RX",
        "wg_tx=2",
        "tpt_killswitch=0",
        "[network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)",
        "[MILESTONE M7] Network and privacy gateway: SUCCESS",
        "[cellmgr] quota personal=131072KiB work=65536KiB untrusted=32768KiB",
        "[cell untrusted] alloc loop: denied at 32768 KiB (err=10 seL4_NotEnoughMemory from allocator)",
        "[disposable] destroyed: scrub readback 0 nonzero of 1048576",
        re.compile(r"\[supervisor\]\s+domains spawned: storage-peer"),
        "[peer] storage-peer heartbeat #1",
        "netvm real fault caught (label=3",
        "netvm restarted & sent IPC 0x4f4b (scrub_nonzero=0",
        "netvm exceeded crash threshold (6/5), permanently quarantined",
        "[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS",
        "[MILESTONE M10] Hardware Protections (CR0/CR4/EFER + NX/Guard/WX/Canary faults): MEASURED PASS",
        "[MILESTONE M11] Anti-forensics, persistent throttle, and stateless mode: SUCCESS",
        "[MILESTONE M12] Terminal, Files, Settings killswitches, Browser, and A/B Updater: SUCCESS",
        "[MILESTONE P9] Real PC hardware support, tiered drivers, PCI/ACPI probe, TPM2 RootOfTrust, and entropy: SUCCESS",
        re.compile(r"\[ROOTSERVER\]\s+KashOS Root Task operational\. Dropping to event dispatch"),
    ]

    for s in required_rootserver:
        matched = bool(s.search(final_output)) if hasattr(s, "search") else s in final_output
        if not matched:
            label = s.pattern if hasattr(s, "pattern") else s
            print(f"ASSERTION FAILURE: Missing '{label}' in serial log!\n--- LOG TAIL ---\n{final_output[-2000:]}")
            sys.exit(1)
        label = s.pattern if hasattr(s, "pattern") else s
        print(f"ASSERTION SUCCESS: {label}")

    if os.path.exists(PCAP_LOG) and os.path.getsize(PCAP_LOG) >= 24:
        print(f"ASSERTION SUCCESS: QEMU filter-dump captured {os.path.getsize(PCAP_LOG)} B PCAP at {PCAP_LOG}")
    else:
        print("ASSERTION FAILURE: Missing QEMU filter-dump PCAP!")
        sys.exit(1)

    print("\nOK: BOOT SMOKE TEST PASSED (real M0/M1/M2/M4/M6/M7/M8/M9/M10/M11/M12; honest NOT-RUN on absent M5 target disk).")


if __name__ == "__main__":
    run_boot_smoke_test()
