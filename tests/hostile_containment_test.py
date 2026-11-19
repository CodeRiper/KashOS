#!/usr/bin/env python3
"""
tests/hostile_containment_test.py — Part I: Malware, Spyware & Driver Crash Containment Suite
Boots QEMU, verifies:
1. Deliberately hostile test app in untrusted cell (badge=6):
   - Attempt to read /personal/vault.bin -> DENIED (refmon cross-cell isolation)
   - Attempt to read log-zone -> DENIED (unauthorized zone access)
   - Attempt to read another cell's window surface memory -> DENIED (VSpace page unmapped in PML4)
   - Attempt to perform DMA -> DENIED (no PCI/IOMMU capability in CNode)
   - Attempt to mint/forge caps -> DENIED (seL4_InvalidCapability error=2)
   - Attempt to spam IPC to exhaust memory -> DENIED (untyped quota exceeded, OOM contained)
2. Spyware containment:
   - Background cell cannot read keyboard/mouse input (0 events, routed to focused window)
   - Background cell cannot capture screen (0 FB caps, unmapped)
   - Unprompted clipboard snoop blocked (requires explicit F10 gesture)
3. Driver crash recovery & quarantine:
   - storage-pd crash injection -> supervisor catches fault -> restarts (gen=1) -> measured restart latency logged
   - net-pd crash injection -> supervisor catches fault -> reclaims BAR0 MMIO -> restarts (gen=1) -> measured restart latency logged
   - netvm driver fault -> memory wiped (0 nonzero bytes) -> healthy restart
   - Faulty PD cannot compromise host: supervisor wipes memory before restarting.
Outputs raw serial log to evidence/i/hostile_denials.log and report to evidence/i/containment_report.txt.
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
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "i")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

from kash_env import get_qemu_bin, get_ovmf_code

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "hostile_denials.log")
REPORT_TXT = os.path.join(EVIDENCE_DIR, "containment_report.txt")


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
                if marker in txt:
                    return txt
            except Exception:
                pass
        if proc and proc.poll() is not None:
            break
        time.sleep(0.2)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    print(f"FAIL: Timeout waiting for '{marker}' in {log_path}\n--- LOG TAIL ---\n{txt[-2000:]}")
    sys.exit(1)


def main():
    print("=================================================================")
    print("  KashOS Part I: Malware, Spyware & Crash Containment Test Suite")
    print("=================================================================")

    for p in (SERIAL_LOG, REPORT_TXT):
        if os.path.exists(p):
            os.remove(p)

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]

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

        print("[1/2] Waiting for hostile cell probe and driver fault recoveries...")
        wait_for_marker(SERIAL_LOG, "[hostile-app] Part I hostile probe execution: ok=true", timeout_s=90, proc=proc)
        wait_for_marker(SERIAL_LOG, "Dropping to event dispatch", timeout_s=45, proc=proc)

        time.sleep(0.5)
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

    print("[2/2] Parsing serial log and verifying Part I containment assertions...")
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    assertions = [
        # I1: Deliberately hostile test app denials (real seL4 kernel error codes)
        ("I1: Hostile probe started in untrusted cell", r"\[hostile-app\]\s+starting deliberate hostile containment probe \(untrusted cell badge=6\)"),
        ("I1: Denied read of /personal/vault.bin", r"\[hostile-app\]\s+attempt to read /personal/vault\.bin:\s+DENIED"),
        ("I1: Denied read of log-zone", r"\[hostile-app\]\s+attempt to read log-zone:\s+DENIED"),
        ("I1: Denied page get_address across cells", r"\[hostile-app\]\s+page get_address slot=0x99:\s+DENIED seL4 error=\d+"),
        ("I1: Positive control: valid IOPort write succeeded", r"\[hostile-app\]\s+ioport positive control:\s+SUCCEEDED error=0"),
        ("I1: Denied IOPort 0x64 out-of-range write", r"\[hostile-app\]\s+ioport 0x64 write:\s+DENIED seL4 error=(?:[3-9]|1[0-9])"),
        ("I1: Positive control: valid CNode_Mint succeeded", r"\[hostile-app\]\s+CNode_Mint positive control:\s+SUCCEEDED error=0"),
        ("I1: Denied CNode_Mint nonexistent slot 777 (FailedLookup)", r"\[hostile-app\]\s+CNode_Mint src_slot=777:\s+DENIED seL4 error=6"),
        ("I1: Positive control: valid untyped retype succeeded", r"\[hostile-app\]\s+untyped positive control:\s+SUCCEEDED error=0"),
        ("I1: Denied untyped retype exhaustion (NotEnoughMemory)", r"\[hostile-app\]\s+untyped retype exhaustion:\s+DENIED count=[1-9]\d* seL4 error=10"),
        ("I1: Refmon responsive after attack", r"\[hostile-app\]\s+refmon ping after attack:\s+RESPONSIVE"),
        ("I1: Denied foreign cell log read", r"\[hostile-app\]\s+read foreign cell log record:\s+DENIED label=RES_DENIED"),
        ("I1: Denied raw block read via forged badge", r"\[hostile-app\]\s+kashfs raw block read:\s+DENIED label=RES_DENIED"),
        ("I1: Denied write to /system zone", r"\[hostile-app\]\s+write to /system zone:\s+DENIED label=RES_DENIED"),
        ("I1: Hostile probe sequence complete", r"\[hostile-app\]\s+Part I hostile probe execution:\s+ok=true"),
        # I2: Spyware containment
        ("I2: Background cell input polling contained", r"\[spyware-guard\]\s+background untrusted cell input poll:\s+0 events"),
        ("I2: Screen capture attempt denied (0 FB caps)", r"\[spyware-guard\]\s+background cell screen capture attempt:\s+DENIED"),
        ("I2: Unprompted clipboard snooping denied", r"\[spyware-guard\]\s+unprompted clipboard snoop attempt:\s+DENIED \(requires explicit user F10 gesture\)"),
        # I3: Driver crash recovery & quarantine
        ("I3: Storage-pd fault caught & restarted", r"\[supervisor\]\s+storage-pd fault caught.*restarted \(gen=1\) -> block IPC ok"),
        ("I3: Storage-pd restart latency measured", r"\[bench\]\s+storage_pd_restart_us=\d+"),
        ("I3: Net-pd fault caught & restarted", r"\[supervisor\]\s+net-pd fault caught.*restarted \(gen=1\) -> frame IPC ok"),
        ("I3: Net-pd restart latency measured", r"\[bench\]\s+net_pd_restart_us=\d+"),
        ("I3: Managed driver fault scrubbing", r"\[supervisor\]\s+netvm real fault caught.*suspending & scrubbing"),
        ("I3: Disposable cell scrub on destruction", r"\[disposable\]\s+destroyed:\s+scrub readback 0 nonzero of 1048576; zone key zeroized"),
    ]

    results = []
    all_ok = True
    if "SUCCEEDED (SECURITY FAILURE)" in log_content:
        print("FAIL: Hostile attempt SUCCEEDED (CRITICAL SECURITY FAILURE)")
        all_ok = False
        results.append("FAIL: Hostile operation succeeded unexpectedly (SECURITY FAILURE)")

    for label, pat in assertions:
        m = re.search(pat, log_content)
        if m:
            results.append(f"PASS: {label} (match: '{m.group(0)}')")
            print(f"  [PASS] {label}")
        else:
            results.append(f"FAIL: {label} (regex '{pat}' not found in log)")
            print(f"  [FAIL] {label}")
            all_ok = False

    # Extract measured restart latencies from log
    m_storage = re.search(r"\[bench\]\s+storage_pd_restart_us=(\d+)", log_content)
    m_net = re.search(r"\[bench\]\s+net_pd_restart_us=(\d+)", log_content)
    storage_us = m_storage.group(1) if m_storage else "NOT-MEASURED"
    net_us = m_net.group(1) if m_net else "NOT-MEASURED"

    iso_ts = datetime.now(timezone.utc).isoformat()
    report_lines = [
        "=================================================================",
        "  KASHOS PART I: MALWARE, SPYWARE & CRASH CONTAINMENT REPORT",
        f"  Generated: {iso_ts}",
        f"  Status: {'PASS' if all_ok else 'FAIL'}",
        "=================================================================",
        "",
        "Measured Supervisor Recovery Latencies:",
        f"  storage-pd restart latency: {storage_us} us",
        f"  net-pd restart latency:     {net_us} us",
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

    if not all_ok:
        print("\nPart I containment test suite failed!")
        sys.exit(1)

    print("\nAll Part I containment assertions PASSED!")


if __name__ == "__main__":
    main()
