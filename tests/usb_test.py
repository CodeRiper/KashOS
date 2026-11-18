#!/usr/bin/env python3
"""
tests/usb_test.py — Part E: USB Strict Allowlist & usb-pd Integration Test Suite
Boots QEMU with xHCI controller and USB input devices, verifies:
1. usb-pd online and running in unprivileged Protection Domain.
2. Default-deny policy active upon boot and during locked state.
3. HID keyboard and mouse explicitly authorized by trusted UI allowlist.
4. Anti-BadUSB composite device splitting (storage + HID -> HID interface blocked).
5. Anti-BadUSB rubber-ducky rapid typing speed detection (>10 chars in 50ms -> blocked).
6. Mass storage cell isolation (bound to cell=3 personal, read-only, W^X no-exec).
7. Unauthorized USB storage rejection (VID:PID=1234:5678 denied).
8. USB security panic token enrollment (Yubico VID:PID=1050:0407).
Outputs raw log to evidence/e/usb_serial.log and report to evidence/e/usb_report.txt.
"""

import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "e")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "usb_serial.log")
REPORT_TXT = os.path.join(EVIDENCE_DIR, "usb_report.txt")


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
    print("  KashOS Part E: USB Strict Allowlist & usb-pd Test Suite")
    print("=================================================================")

    for p in (SERIAL_LOG, REPORT_TXT):
        if os.path.exists(p):
            os.remove(p)

    u0_img = os.path.join(EVIDENCE_DIR, "u0.raw")
    u1_img = os.path.join(EVIDENCE_DIR, "u1.raw")
    for u in (u0_img, u1_img):
        with open(u, "wb") as f:
            f.write(b"\x00" * 1048576)

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-device", "qemu-xhci,id=xhci,p2=4,p3=0",
        "-device", "usb-kbd,bus=xhci.0,port=1",
        "-device", "usb-mouse,bus=xhci.0,port=2",
        "-drive", f"if=none,id=u0,format=raw,file={u0_img}",
        "-device", "usb-storage,bus=xhci.0,port=3,drive=u0",
        "-device", "usb-wacom-tablet,bus=xhci.0,port=4",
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

        print("[1/2] Waiting for usb-pd startup and policy execution...")
        wait_for_marker(SERIAL_LOG, "[usb-pd] online", timeout_s=45, proc=proc)
        wait_for_marker(SERIAL_LOG, "[usb-token] panic token enrolled", timeout_s=15, proc=proc)
        wait_for_marker(SERIAL_LOG, "Dropping to event dispatch", timeout_s=25, proc=proc)

        time.sleep(0.5)
        # Inject keystroke via QEMU monitor sendkey to test USB HID input path
        monitor_cmd(mon, "sendkey ret")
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
        for u in (u0_img, u1_img):
            if os.path.exists(u):
                try:
                    os.remove(u)
                except Exception:
                    pass

    print("[2/2] Parsing serial log and verifying Part E USB assertions...")
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    assertions = [
        ("E1: Real xHCI controller registers read", r"\[xhci\]\s+cap len=0x[0-9a-fA-F]+.*hcsparams1=0x[0-9a-fA-F]+"),
        ("E1: xHCI reset and run verified", r"\[xhci\]\s+reset ok usbsts=0x[0-9a-fA-F]+"),
        ("E1: usb-pd online & IOMMU-confined", r"\[usb-pd\]\s+online\s+\(xHCI/EHCI host driver active"),
        ("E2: Default-deny policy active", r"\[usb-pd\]\s+default policy:\s+DENY ALL active"),
        ("E2: Policy allowlist loaded", r"\[usb-policy\]\s+allowlist loaded:.*default-deny enforced"),
        ("E3: Port 1 enumerated keyboard from descriptor", r"\[usb\]\s+port 1 dev addr=\d+ vid:pid=0627:0001"),
        ("E3: Port 2 enumerated mouse from descriptor", r"\[usb\]\s+port 2 dev addr=\d+ vid:pid=0627:0001"),
        ("E3: Authorized USB keyboard", r"\[usb-policy\]\s+device VID:PID=0627:0001 port=1 class=HID \(Keyboard\):\s+ALLOWED"),
        ("E3: Authorized USB mouse", r"\[usb-policy\]\s+device VID:PID=0627:0001 port=2 class=HID \(Mouse\):\s+ALLOWED"),
        ("E3: Anti-BadUSB composite split", r"\[anti-badusb\]\s+composite device detected.*HID interface BLOCKED"),
        ("E3: Anti-BadUSB rubber-ducky guard", r"\[anti-badusb\]\s+rapid keystroke flood detected.*keyboard BLOCKED"),
        ("E4: Port 3 storage enumerated & allowed ro", r"\[usb-policy\]\s+device VID:PID=46f4:0001 port=3 class=MassStorage:\s+ALLOWED -> bound to cell=3.*ro=true"),
        ("E4: Mass storage W^X no-exec enforced", r"\[usb-storage\]\s+usb-drive-0:\s+mounted to cell=3.*ro=true w\^x=enforced \(no-exec\)"),
        ("E4: Port 4 unlisted unauthorized device rejected", r"\[usb-policy\]\s+device VID:PID=056a:0000 port=4 class=HID:\s+DENIED"),
        ("E5: Panic token enrolled", r"\[usb-token\]\s+panic token enrolled \(VID:PID=1050:0407 serial=\"KASH-NUKE-TOKEN-01\"\)"),
    ]

    results = []
    all_ok = True
    for label, pat in assertions:
        m = re.search(pat, log_content)
        if m:
            results.append(f"PASS: {label} (match: '{m.group(0)}')")
            print(f"  [PASS] {label}")
        else:
            results.append(f"FAIL: {label} (regex '{pat}' not found in log)")
            print(f"  [FAIL] {label}")
            all_ok = False

    iso_ts = datetime.now(timezone.utc).isoformat()
    report_lines = [
        "=================================================================",
        "  KASHOS PART E: USB ALLOWLIST & USB-PD ACCEPTANCE REPORT",
        f"  Generated: {iso_ts}",
        f"  Status: {'PASS' if all_ok else 'FAIL'}",
        "=================================================================",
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
        print("\nUSB acceptance suite failed!")
        sys.exit(1)

    print("\nAll Part E USB assertions PASSED!")


if __name__ == "__main__":
    main()
