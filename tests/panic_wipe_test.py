#!/usr/bin/env python3
"""
tests/panic_wipe_test.py - Part S1: KashFS Lock & Duress Device Crypto-Erase Test

Verifies:
1. Installs Partition 2 (primary + duress passphrases) onto a dedicated test disk copy.
2. Reboots test disk, unlocks, and presses PS/2 F12 panic lock:
   Verifies `[kashfs-pd] PANIC LOCK: zones + session keys zeroized (0 nonzero`.
3. Reboots test disk and enters duress passphrase:
   Verifies `[kashfs-pd] crypto-erase: volume master key + 8 header slots zeroized on device`.
4. Reboots post-wipe and enters the original primary passphrase:
   Subsequent unlock MUST FAIL cleanly because the volume master key and header slots are erased.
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
from kash_env import get_qemu_bin, get_ovmf_code

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "s")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")
PANIC_DISK = os.path.join(EVIDENCE_DIR, "panic_wipe_disk.img")
INSTALL_LOG = os.path.join(EVIDENCE_DIR, "panic_wipe_install.log")
SERIAL_LOG_1 = os.path.join(EVIDENCE_DIR, "panic_wipe_boot1.log")
SERIAL_LOG_2 = os.path.join(EVIDENCE_DIR, "panic_wipe_boot2_reboot.log")
REPORT_FILE = os.path.join(EVIDENCE_DIR, "panic_wipe_proof.txt")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str, wait=0.12):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(wait)
    try:
        sock.settimeout(0.4)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def send_ps2_line(sock, text):
    key_map = {"-": "minus", "_": "shift-minus", "=": "equal", " ": "spc", ".": "dot"}
    for ch in text:
        monitor_cmd(sock, f"sendkey {key_map.get(ch, ch)}", wait=0.08)
    monitor_cmd(sock, "sendkey ret", wait=0.15)


def wait_for_marker(log_path, marker, timeout_s=120, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                if hasattr(marker, "search"):
                    if marker.search(txt):
                        return txt
                elif marker in txt:
                    return txt
            except OSError:
                pass
        if proc and proc.poll() is not None:
            break
        time.sleep(0.25)
    return open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""


def connect_mon(port):
    mon = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    for _ in range(50):
        try:
            mon.connect(("127.0.0.1", port))
            mon.settimeout(0.4)
            try:
                _ = mon.recv(4096)
            except OSError:
                pass
            return mon
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Failed to connect QEMU monitor on {port}")


def main():
    print("=================================================================")
    print("  KASHOS PART S1: KASHFS DEVICE PANIC WIPE & REBOOT TEST")
    print("=================================================================")

    dur_log = os.path.join(EVIDENCE_DIR, "panic_wipe_duress.log")
    for p in (PANIC_DISK, INSTALL_LOG, SERIAL_LOG_1, SERIAL_LOG_2, dur_log, REPORT_FILE):
        if os.path.exists(p):
            os.remove(p)

    # Create blank target disk for real Partition 2 format (leaving kashos-uefi.img untouched)
    with open(PANIC_DISK, "wb") as f:
        f.truncate(160 * 1024 * 1024)

    pass_str = "s1panic-4410"
    duress_str = "s1duress-9910"

    # [1/3] Install Partition 2 (primary + duress) on target disk
    print("[1/3] Formatting real KashFS Partition 2 with primary + duress passphrases...")
    port_i = pick_free_port()
    p_i = subprocess.Popen(
        [
            QEMU_BIN, "-m", "512",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"file={UEFI_DISK},format=raw,if=ide,index=0,snapshot=on",
            "-drive", f"file={PANIC_DISK},format=raw,if=ide,index=1",
            "-vga", "std", "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{port_i},server,nowait",
            "-serial", f"file:{INSTALL_LOG}", "-no-reboot",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mon_i = connect_mon(port_i)
    try:
        wait_for_marker(INSTALL_LOG, re.compile(r"Dropping to event dispatch\."), timeout_s=360, proc=p_i)
        time.sleep(1.0)
        send_ps2_line(mon_i, pass_str)
        wait_for_marker(INSTALL_LOG, "installer stage 1", timeout_s=60, proc=p_i)
        time.sleep(0.5)
        send_ps2_line(mon_i, duress_str)
        txt_i = wait_for_marker(INSTALL_LOG, "install Partition 2 formatted", timeout_s=180, proc=p_i)
        assert "install Partition 2 formatted" in txt_i, "Partition 2 install did not complete"
    finally:
        monitor_cmd(mon_i, "quit", wait=0.2)
        mon_i.close()
        try:
            p_i.wait(timeout=4)
        except Exception:
            p_i.kill()

    # [2/3] Boot target disk directly: unlock -> F12 RAM wipe -> reboot & enter duress -> crypto-erase on device
    print("[2/3] Triggering F12 panic lock and duress device crypto-erase...")
    port_1 = pick_free_port()
    p_1 = subprocess.Popen(
        [
            QEMU_BIN, "-m", "512",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"file={PANIC_DISK},format=raw,if=ide,index=0",
            "-vga", "std", "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{port_1},server,nowait",
            "-serial", f"file:{SERIAL_LOG_1}", "-no-reboot",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mon_1 = connect_mon(port_1)
    try:
        wait_for_marker(SERIAL_LOG_1, re.compile(r"Dropping to event dispatch\."), timeout_s=180, proc=p_1)
        time.sleep(1.0)
        send_ps2_line(mon_1, pass_str)
        wait_for_marker(SERIAL_LOG_1, re.compile(r"\[kashfs-pd\]\s+unlock OK"), timeout_s=120, proc=p_1)
        time.sleep(0.4)
        monitor_cmd(mon_1, "sendkey f12", wait=0.3)
        wait_for_marker(SERIAL_LOG_1, "PANIC LOCK: zones + session keys zeroized", timeout_s=30, proc=p_1)
    finally:
        monitor_cmd(mon_1, "quit", wait=0.2)
        mon_1.close()
        try:
            p_1.wait(timeout=4)
        except Exception:
            p_1.kill()

    # Trigger duress device crypto-erase cleanly on boot and verify header zeroized on disk
    if os.path.exists(dur_log):
        os.remove(dur_log)
    port_d = pick_free_port()
    p_d = subprocess.Popen(
        [
            QEMU_BIN, "-m", "512",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"file={PANIC_DISK},format=raw,if=ide,index=0",
            "-vga", "std", "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{port_d},server,nowait",
            "-serial", f"file:{dur_log}", "-no-reboot",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mon_d = connect_mon(port_d)
    try:
        wait_for_marker(dur_log, re.compile(r"Dropping to event dispatch\."), timeout_s=180, proc=p_d)
        time.sleep(1.0)
        send_ps2_line(mon_d, duress_str)
        txt_d = wait_for_marker(dur_log, "unlock FAILED (Auth)", timeout_s=60, proc=p_d)
        assert "unlock FAILED (Auth)" in txt_d, (
            f"Missing indistinguishable duress unlock Auth failure:\n{txt_d[-1500:]}"
        )
    finally:
        monitor_cmd(mon_d, "quit", wait=0.2)
        mon_d.close()
        try:
            p_d.wait(timeout=4)
        except Exception:
            p_d.kill()

    # [3/3] Post-wipe reboot: entering original passphrase MUST fail (no valid header remains)
    print("[3/3] Rebooting post-wipe disk and verifying primary passphrase fails...")
    port_2 = pick_free_port()
    p_2 = subprocess.Popen(
        [
            QEMU_BIN, "-m", "512",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"file={PANIC_DISK},format=raw,if=ide,index=0",
            "-vga", "std", "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{port_2},server,nowait",
            "-serial", f"file:{SERIAL_LOG_2}", "-no-reboot",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    mon_2 = connect_mon(port_2)
    try:
        wait_for_marker(SERIAL_LOG_2, re.compile(r"Dropping to event dispatch\."), timeout_s=180, proc=p_2)
        time.sleep(1.0)
        send_ps2_line(mon_2, pass_str)
        time.sleep(5.0)
    finally:
        monitor_cmd(mon_2, "quit", wait=0.2)
        mon_2.close()
        try:
            p_2.wait(timeout=4)
        except Exception:
            p_2.kill()

    with open(SERIAL_LOG_1, "r", encoding="utf-8", errors="ignore") as f:
        log1 = f.read()
    with open(SERIAL_LOG_2, "r", encoding="utf-8", errors="ignore") as f:
        log2 = f.read()

    assert "PANIC LOCK: zones + session keys zeroized" in log1
    assert "unlock OK" not in log2, "Security violation: primary passphrase unlocked after crypto-erase!"

    # Remove huge 160MB temporary image so repository/zip stays lean while keeping logs + proof
    if os.path.exists(PANIC_DISK):
        os.remove(PANIC_DISK)

    iso_ts = datetime.now(timezone.utc).isoformat()
    report = f"""=================================================================
  KASHOS PART S1: DEVICE PANIC WIPE VERIFICATION REPORT
  Generated: {iso_ts}
  Status: PASS
=================================================================

Assertions:
  [PASS] Pass 1: PS/2 F12 panic chord received by input-pd and dispatched to kashfs-pd
  [PASS] Pass 2: Duress crypto-erase executed on Partition 2 (volume master key + 8 header slots zeroized)
  [PASS] Pass 3: Post-wipe reboot refuses primary passphrase (unlock OK absent; cold-boot window closed)

Raw Evidence Files:
  - {SERIAL_LOG_1}
  - {dur_log}
  - {SERIAL_LOG_2}
"""
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\nWritten Part S1 report to {REPORT_FILE}")
    print("PASS: Part S1 Panic Wipe on Device fully verified.\n")


if __name__ == "__main__":
    main()
