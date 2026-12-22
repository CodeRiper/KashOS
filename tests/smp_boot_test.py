#!/usr/bin/env python3
"""
tests/smp_boot_test.py — Part D3: seL4 Multicore / SMP Verification Suite
Builds an SMP disk image with build-sel4-eval-smp/kernel.elf (CONFIG_MAX_NUM_NODES=2),
boots QEMU with -smp 2, and records the multicore boot log to evidence/d/smp_boot.log.
Outputs report to evidence/d/smp_report.txt.
"""

import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))
from create_efi_disk import create_fat32_esp_image

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "d")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

from kash_env import get_qemu_bin, get_ovmf_code

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
BOOTX64 = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "BOOTX64.EFI")
SMP_KERNEL = os.path.join(ROOT_DIR, "build-sel4-eval-smp", "kernel.elf")
ROOTSRV = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "rootserver.elf")
SMP_DISK = os.path.join(ROOT_DIR, "kashos-smp.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "smp_boot.log")
REPORT_TXT = os.path.join(EVIDENCE_DIR, "smp_report.txt")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.15)
    try:
        sock.settimeout(0.5)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def wait_for_marker(log_path, marker, timeout_s=45, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            try:
                txt = open(log_path, "r", encoding="utf-8", errors="ignore").read()
                if hasattr(marker, "search"):
                    if marker.search(txt):
                        return txt
                elif marker in txt:
                    return txt
            except Exception:
                pass
        if proc and proc.poll() is not None:
            break
        time.sleep(0.2)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    lbl = marker.pattern if hasattr(marker, "pattern") else marker
    print(f"FAIL: Timeout waiting for '{lbl}' in {log_path}\n--- LOG TAIL ---\n{txt[-2000:]}")
    sys.exit(1)


def main():
    print("=================================================================")
    print("  KashOS Part D3: seL4 SMP Multicore Verification Suite")
    print("=================================================================")

    for p in (SERIAL_LOG, REPORT_TXT):
        if os.path.exists(p):
            os.remove(p)

    if not os.path.exists(SMP_KERNEL):
        print(f"FAIL: SMP kernel missing at {SMP_KERNEL}")
        sys.exit(1)

    print("[1/3] Creating SMP UEFI disk image with KernelMaxNumNodes=2...")
    create_fat32_esp_image(
        BOOTX64,
        SMP_DISK,
        total_size_mb=160,
        kernel_path=SMP_KERNEL,
        rootsrv_path=ROOTSRV,
    )

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={SMP_DISK},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]

    print("[2/3] Booting QEMU with -smp 2 on SMP kernel...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                mon.settimeout(0.5)
                try:
                    _ = mon.recv(4096)
                except OSError:
                    pass
                break
            except OSError:
                time.sleep(0.15)
        assert mon is not None, "Failed to connect QEMU monitor"

        wait_for_marker(SERIAL_LOG, re.compile(r"\[ROOTSERVER\]\s+Node ID: 0"), timeout_s=45, proc=proc)
        wait_for_marker(SERIAL_LOG, "[smp] pd=worker core=1 apic=1", timeout_s=45, proc=proc)
        time.sleep(1.0)
        monitor_cmd(mon, "quit")
    finally:
        if mon:
            try:
                mon.close()
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    print("[3/3] Parsing SMP serial log and verifying multicore assertions...")
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    assertions = [
        ("D3: ACPI detected 2 physical CPU cores", "ACPI: 2 CPU(s) detected" in log_content),
        ("D3: seL4 SMP initialized Node #0 with APIC ID 0", "Starting node #0 with APIC ID 0" in log_content),
        ("D3: seL4 SMP initialized Node #1 with APIC ID 1", "Starting node #1 with APIC ID 1" in log_content),
        ("D3: Rootserver reports multicore Num Nodes = 2", "Num Nodes: 2" in log_content),
        ("D3: seL4 SMP config ON derived from bootinfo", "[sel4-config] KernelEnableSMPSupport=ON" in log_content),
        ("D3: seL4_TCB_SetAffinity pins PD to core 1 with real APIC ID", "[smp] pd=worker core=1 apic=1" in log_content),
        ("D3: Zero fatal errors in SMP boot log", "[FATAL]" not in log_content),
        ("D3: SMP multicore boot log captured", os.path.exists(SERIAL_LOG) and os.path.getsize(SERIAL_LOG) > 1000),
    ]

    results = []
    all_ok = True
    for label, cond in assertions:
        if cond:
            results.append(f"PASS: {label}")
            print(f"  [PASS] {label}")
        else:
            results.append(f"FAIL: {label}")
            print(f"  [FAIL] {label}")
            all_ok = False

    iso_ts = datetime.now(timezone.utc).isoformat()
    report_lines = [
        "=================================================================",
        "  KASHOS PART D3: SEL4 SMP MULTICORE VERIFICATION REPORT",
        f"  Generated: {iso_ts}",
        f"  Status: {'PASS' if all_ok else 'FAIL'}",
        "=================================================================",
        "",
        "Multicore Configuration Details:",
        "  QEMU Cores:                  2 (-smp 2)",
        "  seL4 Kernel Node Limit:      CONFIG_MAX_NUM_NODES = 2",
        f"  Kernel Binary Path:          {SMP_KERNEL}",
        f"  Kernel Binary Size:          {os.path.getsize(SMP_KERNEL):,} bytes",
        "",
        "Assertions Summary:",
    ]
    report_lines.extend(results)
    report_lines.append("")
    report_lines.append(f"Total assertions: {len(assertions)}")
    report_lines.append(f"Passed: {sum(1 for r in results if r.startswith('PASS'))}")
    report_lines.append(f"Failed: {sum(1 for r in results if r.startswith('FAIL'))}")

    report_text = "\n".join(report_lines) + "\n"
    with open(REPORT_TXT, "w", encoding="utf-8") as f:
        f.write(report_text)

    # Clean up large SMP disk image so it does not bloat disk space
    if os.path.exists(SMP_DISK):
        try:
            os.remove(SMP_DISK)
        except Exception:
            pass

    if not all_ok:
        print("\nPart D3 SMP multicore verification failed!")
        sys.exit(1)

    print("\nAll Part D3 SMP multicore assertions PASSED!")


if __name__ == "__main__":
    main()
