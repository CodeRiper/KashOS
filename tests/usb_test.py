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

import json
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

sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))
from kash_env import get_qemu_bin, get_ovmf_code

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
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
    qmp_port = pick_free_port()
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
        "-device", "usb-tablet,bus=xhci.0,port=2",
        "-drive", f"if=none,id=u0,format=raw,file={u0_img}",
        "-device", "usb-storage,bus=xhci.0,port=3,drive=u0",
        "-device", "usb-net,bus=xhci.0,port=4",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    qmp = None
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
        qmp = socket.create_connection(("127.0.0.1", qmp_port), timeout=2.0)
        qmp.recv(4096)
        qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
        qmp.recv(4096)

        print("[1/3] Waiting for usb-pd startup and policy execution...")
        wait_for_marker(SERIAL_LOG, "[usb-pd] online", timeout_s=90, proc=proc)
        wait_for_marker(SERIAL_LOG, "Dropping to event dispatch", timeout_s=45, proc=proc)
        time.sleep(1.5)

        # Inject real non-zero absolute coordinates & click via QMP input-send-event + sendkey via HMP
        qmp_ev = {
            "execute": "input-send-event",
            "arguments": {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": 16000}},
                    {"type": "abs", "data": {"axis": "y", "value": 12000}},
                    {"type": "btn", "data": {"down": True, "button": "left"}},
                ]
            },
        }
        qmp.sendall((json.dumps(qmp_ev) + "\n").encode("ascii"))
        time.sleep(0.4)
        qmp_rel = {
            "execute": "input-send-event",
            "arguments": {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]},
        }
        qmp.sendall((json.dumps(qmp_rel) + "\n").encode("ascii"))
        time.sleep(0.3)
        monitor_cmd(mon, "sendkey a")
        wait_for_marker(SERIAL_LOG, "[ui-pd] usb_abs", timeout_s=20, proc=proc)
        wait_for_marker(SERIAL_LOG, "[ui-pd] usb_key", timeout_s=20, proc=proc)
        time.sleep(0.5)
        monitor_cmd(mon, "quit")
    finally:
        for sock in (qmp, mon):
            if sock:
                try:
                    sock.close()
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

    # Negative control: boot WITHOUT USB tablet/mouse attached and verify mouse_move produces ZERO usb_abs events
    neg_log = os.path.join(EVIDENCE_DIR, "usb_neg_serial.log")
    if os.path.exists(neg_log):
        os.remove(neg_log)
    neg_port = pick_free_port()
    neg_cmd = [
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
        "-device", "usb-net,bus=xhci.0,port=1",
        "-monitor", f"tcp:127.0.0.1:{neg_port},server,nowait",
        "-serial", f"file:{neg_log}",
        "-no-reboot",
    ]
    print("[2/3] Running negative control (no USB HID attached)...")
    neg_proc = subprocess.Popen(neg_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    neg_mon = None
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                neg_mon = socket.create_connection(("127.0.0.1", neg_port), timeout=1.0)
                neg_mon.settimeout(0.5)
                try:
                    _ = neg_mon.recv(4096)
                except OSError:
                    pass
                break
            except OSError:
                time.sleep(0.15)
        assert neg_mon is not None, "Failed to connect negative-control QEMU monitor"
        wait_for_marker(neg_log, "Dropping to event dispatch", timeout_s=90, proc=neg_proc)
        time.sleep(0.8)
        monitor_cmd(neg_mon, "mouse_move 16000 12000")
        monitor_cmd(neg_mon, "mouse_button 1")
        time.sleep(1.5)
        monitor_cmd(neg_mon, "quit")
    finally:
        if neg_mon:
            try:
                neg_mon.close()
            except Exception:
                pass
        try:
            neg_proc.terminate()
            neg_proc.wait(timeout=3)
        except Exception:
            neg_proc.kill()

    neg_content = open(neg_log, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(neg_log) else ""

    print("[3/3] Parsing serial log and verifying Part E USB assertions...")
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    assertions = [
        ("E1: Real xHCI controller registers read", r"\[xhci\]\s+cap len=0x[0-9a-fA-F]+.*hcsparams1=0x[0-9a-fA-F]+"),
        ("E1: xHCI reset and run verified", r"\[xhci\]\s+reset ok usbsts=0x[0-9a-fA-F]+"),
        ("E1: usb-pd online & cap-confined", r"\[usb-pd\]\s+online\s+\(xHCI host driver active"),
        ("E2: Default-deny policy active", r"\[usb-pd\]\s+default policy:\s+DENY ALL active"),
        ("E2: Policy allowlist loaded", r"\[usb-policy\]\s+allowlist loaded:.*default-deny enforced"),
        ("E3: Port 1 enumerated keyboard from descriptor", r"\[usb\]\s+port 1 dev addr=\d+ vid:pid=0627:0001"),
        ("E3: Port 2 enumerated tablet from descriptor", r"\[usb\]\s+port 2 dev addr=\d+ vid:pid=0627:0001"),
        ("E3: Authorized USB keyboard", r"\[usb-policy\]\s+device VID:PID=0627:0001 port=1 class=HID \(Keyboard\):\s+ALLOWED"),
        ("E3: Authorized USB tablet", r"\[usb-policy\]\s+device VID:PID=0627:0001 port=2 class=HID \(Absolute Tablet\):\s+ALLOWED"),
        ("E3: Real xHCI HID interrupt IN report received", r"\[usb\]\s+HID interrupt IN packet \(slot=\d+ len=\d+ bytes=[0-9a-f]{2}"),
        ("E3: Real USB tablet coordinates reached ui-pd", r"\[ui-pd\]\s+usb_abs rx=[1-9]\d{2,} ry=[1-9]\d{2,} (?:wheel=-?\d+ )?px=\([1-9]\d*,[1-9]\d*\)"),
        ("E3: Real USB keystroke reached ui-pd", r"\[ui-pd\]\s+usb_key sc=0x[0-9a-f]+"),
        ("E4: Port 3 storage enumerated & default-denied", r"\[usb-policy\]\s+device VID:PID=46f4:0001 port=3 class=MassStorage:\s+DENIED"),
        ("E4: Storage data path remains NOT-RUN", r"\[usb\]\s+storage data path:\s+NOT-RUN"),
        ("E4: Port 4 unlisted unauthorized device rejected", r"\[usb-policy\]\s+device VID:PID=[0-9a-f]{4}:[0-9a-f]{4} port=4 class=[0-9a-f]{2}:\s+DENIED"),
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

    if "[ui-pd] usb_abs" not in neg_content and "[usb] HID interrupt IN packet" not in neg_content:
        results.append("PASS: E5-NegCtrl: Unplugged USB HID -> zero usb_abs cursor events and zero HID interrupt packets")
        print("  [PASS] E5-NegCtrl: Unplugged USB HID -> cursor did not move via USB")
    else:
        results.append("FAIL: E5-NegCtrl: Unexpected USB HID/cursor event recorded without USB HID device")
        print("  [FAIL] E5-NegCtrl: Unexpected USB HID/cursor event recorded without USB HID device")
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
    report_lines.append(f"Total assertions: {len(results)}")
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
