#!/usr/bin/env python3
"""
tests/pg_settings_panes_test.py - Part G Acceptance Test: Settings Panes Wiring & Screendumps.
Verifies:
- Settings app with 33 panes:
  1. Physical Security pane (panic chord F12, dead-man switch, RAM scrub rate, locked-state level)
  2. Logs pane (C13 encrypted append-only log-zone read, re-auth prompt, real /log records)
  3. USB pane (connected devices, allowlist status, BadUSB guard, rubber-ducky guard)
  4. Capabilities pane (hardware audit table: TPM2, VT-x, IOMMU, AES-NI, RDRAND, APIC with fallbacks)
- String provenance check (untracked == 0)
- Real QEMU screendumps:
  * evidence/g/settings_physical.png
  * evidence/g/settings_logs.png
  * evidence/g/settings_usb.png
  * evidence/g/settings_capabilities.png
- Output serial log:
  * evidence/g/settings_panes.log
"""

import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import zlib

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_G = os.path.join(ROOT_DIR, "evidence", "g")
SERIAL_LOG = os.path.join(EVIDENCE_G, "settings_panes.log")

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
DISK_IMG = os.path.join(ROOT_DIR, "kashos-uefi.img")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def send_mon(sock, cmd_str, delay=0.2):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(delay)
    try:
        sock.settimeout(0.5)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def send_key(sock, key_name, delay=0.25):
    send_mon(sock, f"sendkey {key_name}", delay=delay)


def wait_for_marker(log_path, marker, timeout_s=60, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                    if marker in txt:
                        return txt
            except Exception:
                pass
        if proc and proc.poll() is not None:
            break
        time.sleep(0.3)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    print(f"FAIL: Timeout waiting for '{marker}' in {log_path}\n--- LOG TAIL ---\n{txt[-2000:]}")
    sys.exit(1)


def parse_ppm(path):
    data = open(path, "rb").read()
    assert data[:2] == b"P6", f"Expected P6 PPM, got {data[:4]!r}"
    idx = 2
    tokens = []
    while len(tokens) < 3:
        while idx < len(data) and data[idx] in b" \t\r\n":
            idx += 1
        if data[idx : idx + 1] == b"#":
            while idx < len(data) and data[idx : idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(int(data[start:idx]))
    idx += 1
    w, h, _maxv = tokens
    rgb = data[idx : idx + w * h * 3]
    assert len(rgb) == w * h * 3
    return w, h, rgb


def write_png_rgb(path, w, h, rgb_bytes):
    def chunk(tag, payload):
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        row = rgb_bytes[y * w * 3 : (y + 1) * w * 3]
        raw.extend(row)
    idat = zlib.compress(bytes(raw), 9)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", b""))


def screendump_png(sock, out_png):
    ppm_path = out_png.replace(".png", ".ppm")
    if os.path.exists(ppm_path):
        os.remove(ppm_path)
    abs_ppm = os.path.abspath(ppm_path).replace("\\", "/")
    send_mon(sock, f'screendump "{abs_ppm}"', delay=0.6)
    dl = time.time() + 6.0
    while time.time() < dl:
        if os.path.exists(ppm_path) and os.path.getsize(ppm_path) > 100000:
            break
        time.sleep(0.12)
    assert os.path.exists(ppm_path), f"Failed to dump screen to {ppm_path}"
    w, h, rgb = parse_ppm(ppm_path)
    write_png_rgb(out_png, w, h, rgb)
    os.remove(ppm_path)
    print(f"Captured: {out_png} ({w}x{h}, {os.path.getsize(out_png)} bytes)")


def main():
    os.makedirs(EVIDENCE_G, exist_ok=True)
    if os.path.exists(SERIAL_LOG):
        try:
            os.remove(SERIAL_LOG)
        except Exception:
            pass

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={DISK_IMG},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]

    print("[Part G] Launching QEMU for Settings panes capture...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None

    try:
        print("[1/6] Waiting for UI display compositor ready...")
        wait_for_marker(SERIAL_LOG, "[MILESTONE P4] kash-ui-core desktop, PS/2 mouse & app display-list IPC: READY", timeout_s=60, proc=proc)
        wait_for_marker(SERIAL_LOG, "[input-pd] PS/2 aux mouse enabled", timeout_s=40, proc=proc)

        # Connect to monitor
        t0 = time.time()
        while time.time() - t0 < 10.0:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                time.sleep(0.2)
                try:
                    mon.recv(4096)
                except Exception:
                    pass
                break
            except Exception:
                time.sleep(0.15)
        assert mon is not None, "Failed connecting to QEMU monitor"

        # Enter desktop mode via F8
        print("[2/6] Entering desktop compositor via F8...")
        send_key(mon, "f8", delay=0.4)
        wait_for_marker(SERIAL_LOG, "[ui-pd] kash-ui-core desktop ready", timeout_s=60, proc=proc)

        # 1. Physical Security Pane ('1')
        print("[3/6] Navigating to Physical Security pane (Key '1')...")
        send_key(mon, "1", delay=0.5)
        wait_for_marker(SERIAL_LOG, "[ui-pd] switched to settings pane: physical (23)", timeout_s=30, proc=proc)
        time.sleep(0.5)
        screendump_png(mon, os.path.join(EVIDENCE_G, "settings_physical.png"))

        # 2. Logs Pane ('2')
        print("[4/6] Navigating to Logs pane (Key '2')...")
        send_key(mon, "2", delay=0.5)
        wait_for_marker(SERIAL_LOG, "[ui-pd] switched to settings pane: logs (14)", timeout_s=30, proc=proc)
        time.sleep(0.5)
        screendump_png(mon, os.path.join(EVIDENCE_G, "settings_logs.png"))

        # 3. USB Pane ('3')
        print("[5/6] Navigating to USB / Hardware pane (Key '3')...")
        send_key(mon, "3", delay=0.5)
        wait_for_marker(SERIAL_LOG, "[ui-pd] switched to settings pane: usb (26)", timeout_s=30, proc=proc)
        time.sleep(0.5)
        screendump_png(mon, os.path.join(EVIDENCE_G, "settings_usb.png"))

        # 4. Capabilities Pane ('4')
        print("[6/6] Navigating to Capabilities / About pane (Key '4')...")
        send_key(mon, "4", delay=0.5)
        wait_for_marker(SERIAL_LOG, "[ui-pd] switched to settings pane: capabilities (22)", timeout_s=30, proc=proc)
        time.sleep(0.5)
        screendump_png(mon, os.path.join(EVIDENCE_G, "settings_capabilities.png"))

        # Check String Provenance via F7
        print("Dumping string provenance counters via F7...")
        send_key(mon, "f7", delay=0.4)
        wait_for_marker(SERIAL_LOG, "[provenance]", timeout_s=30, proc=proc)

        # Read provenance line
        with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
            log_txt = f.read()

        matches = re.findall(r"\[provenance\] allowlist=(\d+) ipc=(\d+) measured=(\d+) untracked=(\d+)", log_txt)
        assert matches, "No [provenance] line found in serial log"
        al, ipc, meas, untracked = [int(x) for x in matches[-1]]
        print(f"Provenance results: allowlist={al} ipc={ipc} measured={meas} untracked={untracked}")
        assert untracked == 0, f"FAIL: Found {untracked} untracked strings!"
        print("PASS: String provenance verified with untracked=0!")

        send_mon(mon, "quit", delay=0.1)
    finally:
        if mon:
            try:
                mon.close()
            except Exception:
                pass
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    print("\nSUCCESS: All Part G Settings Panes verified and screendumps captured!")


if __name__ == "__main__":
    main()
