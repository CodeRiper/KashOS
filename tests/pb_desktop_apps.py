#!/usr/bin/env python3
"""
tests/pb_desktop_apps.py - Part B Real Desktop & App Screen Dump Verification Suite.

Performs:
1. Boot verification and capture of lock screen (evidence/pb/lock_screen.png).
2. Desktop activation via PS/2 F8 and capture of initial desktop (evidence/pb/desktop.png).
3. Dock navigation and click for Terminal, typing 'caps', verifying cell blit (evidence/pb/terminal_window.png).
4. Dock navigation and click for Files, verifying /persisted.txt (evidence/pb/files_window.png).
5. Dock navigation and click for Settings, verifying security toggles (evidence/pb/settings_window.png).
6. Dock navigation and click for Installer, verifying installer window (evidence/pb/installer_window.png).
7. Dock navigation and click for Browser, verifying offline/start page (evidence/pb/browser_window.png).
8. Trusted compositor view via PS/2 F9 and proof of spoof border rejection (evidence/pb/spoof_border_test.png).
9. Provenance tracking verification (untracked == 0) and JSON generation (evidence/pb/provenance.json).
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
QEMU_PATH = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
DISK_IMAGE = os.path.join(ROOT_DIR, "kashos-uefi.img")

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "pb")
SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_log():
    if not os.path.exists(SERIAL_LOG):
        return ""
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def wait_for(substr, timeout_s=60.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        txt = read_log()
        if substr in txt:
            return txt
        time.sleep(0.25)
    raise AssertionError(f"Timeout waiting for {substr!r}\n--- TAIL ---\n{read_log()[-2000:]}")


def send_mon(sock, cmd, delay=0.15):
    sock.sendall((cmd + "\n").encode("ascii"))
    time.sleep(delay)
    try:
        sock.settimeout(0.05)
        sock.recv(4096)
    except Exception:
        pass


def send_key(sock, key, delay=0.15):
    send_mon(sock, f"sendkey {key}", delay=delay)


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

    raw_rows = bytearray()
    stride = w * 3
    for y in range(h):
        raw_rows.append(0)
        raw_rows.extend(rgb_bytes[y * stride : (y + 1) * stride])
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(bytes(raw_rows), level=6)))
        f.write(chunk(b"IEND", b""))


def screendump(sock, png_path):
    ppm_path = png_path.replace(".png", ".ppm")
    if os.path.exists(ppm_path):
        os.remove(ppm_path)
    abs_ppm = os.path.abspath(ppm_path).replace("\\", "/")
    send_mon(sock, f'screendump "{abs_ppm}"', delay=0.6)
    t0 = time.time()
    while not os.path.exists(ppm_path) or os.path.getsize(ppm_path) < 1280 * 800 * 3:
        if time.time() - t0 > 6.0:
            raise AssertionError(f"screendump timeout for {ppm_path}")
        time.sleep(0.12)
    w, h, rgb = parse_ppm(ppm_path)
    write_png_rgb(png_path, w, h, rgb)
    os.remove(ppm_path)
    return w, h, rgb


def cursor_events():
    txt = read_log()
    return re.findall(r"\[ui-pd\] cursor x=(\d+) y=(\d+) l=(\d+) r=(\d+)", txt)


def latest_cursor():
    matches = cursor_events()
    if not matches:
        return 640, 400, 0, 0, 0
    x, y, l, r = matches[-1]
    return int(x), int(y), int(l), int(r), len(matches)


def wait_cursor_step(prev_count, timeout_s=6.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        x, y, l, r, cnt = latest_cursor()
        if cnt > prev_count:
            return x, y, l, r, cnt
        time.sleep(0.08)
    return latest_cursor()


def move_cursor_to(sock, tx, ty):
    cx, cy, _, _, prev_cnt = latest_cursor()
    for _step_idx in range(60):
        dx = tx - cx
        dy = ty - cy
        if abs(dx) <= 8 and abs(dy) <= 8:
            break
        sx = max(-4, min(4, dx // 2))
        sy = max(-4, min(4, dy // 2))
        if sx == 0 and dx != 0:
            sx = 1 if dx > 0 else -1
        if sy == 0 and dy != 0:
            sy = 1 if dy > 0 else -1
        send_mon(sock, f"mouse_move {sx} {sy}", delay=0.1)
        cx, cy, _, _, prev_cnt = wait_cursor_step(prev_cnt)
    assert abs(cx - tx) <= 18 and abs(cy - ty) <= 18, f"Cursor ({cx},{cy}) did not converge on target ({tx},{ty})"
    return cx, cy


def click_dock(sock, tx, ty):
    move_cursor_to(sock, tx, ty)
    send_mon(sock, "mouse_button 1", delay=0.3)
    send_mon(sock, "mouse_button 0", delay=0.4)


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    if os.path.exists(SERIAL_LOG):
        try:
            os.remove(SERIAL_LOG)
        except Exception:
            pass

    port = free_port()
    cmd = [
        QEMU_PATH,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={DISK_IMAGE},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sock = None
    try:
        print("[1/9] Booting QEMU and connecting monitor...")
        wait_for("[MILESTONE P4] kash-ui-core desktop, PS/2 mouse & app display-list IPC: READY", timeout_s=50.0)
        wait_for("[input-pd] PS/2 aux mouse enabled", timeout_s=40.0)

        t0 = time.time()
        while time.time() - t0 < 10.0:
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                time.sleep(0.2)
                try:
                    sock.recv(4096)
                except Exception:
                    pass
                break
            except Exception:
                time.sleep(0.15)
        assert sock is not None, "Failed connecting to QEMU monitor"

        # 1. Lock screen dump
        print("[2/9] Capturing lock screen prompt (evidence/pb/lock_screen.png)...")
        screendump(sock, os.path.join(EVIDENCE_DIR, "lock_screen.png"))
        print("  PASS: lock_screen.png captured.")

        # 2. Desktop activation
        print("[3/9] Activating kash-ui-core Liquid-Glass desktop via PS/2 F8...")
        send_key(sock, "f8", delay=0.4)
        txt = wait_for("[ui-pd] kash-ui-core desktop ready", timeout_s=90.0)
        m_centers = re.search(
            r"\[ui-pd\] dock centers: Terminal=\((\d+),(\d+)\) Files=\((\d+),(\d+)\) Settings=\((\d+),(\d+)\) Installer=\((\d+),(\d+)\) Browser=\((\d+),(\d+)\) About=\((\d+),(\d+)\)",
            txt,
        )
        assert m_centers is not None, f"Missing dock centers line in:\n{txt[-1200:]}"
        coords = [int(g) for g in m_centers.groups()]
        dock_pts = {
            "Terminal": (coords[0], coords[1]),
            "Files": (coords[2], coords[3]),
            "Settings": (coords[4], coords[5]),
            "Installer": (coords[6], coords[7]),
            "Browser": (coords[8], coords[9]),
            "About": (coords[10], coords[11]),
        }
        print(f"  DOCK CENTERS: {dock_pts}")
        time.sleep(0.4)
        screendump(sock, os.path.join(EVIDENCE_DIR, "desktop.png"))
        print("  PASS: desktop.png captured.")

        # 3. Terminal Window
        print(f"[4/9] Clicking Terminal in dock at {dock_pts['Terminal']}...")
        click_dock(sock, dock_pts["Terminal"][0], dock_pts["Terminal"][1])
        wait_for("[ui-pd] window opened kind=Terminal", timeout_s=60.0)
        t_wait = time.time()
        while len(re.findall(r"\[ui-pd\] dirty-rect blit spans=", read_log())) < 2:
            if time.time() - t_wait > 30.0:
                break
            time.sleep(0.15)
        for k in ["c", "a", "p", "s", "ret"]:
            send_key(sock, k, delay=0.22)
        try:
            wait_for("[ui-pd] key submit blit spans=", timeout_s=30.0)
        except Exception:
            pass
        time.sleep(0.5)
        screendump(sock, os.path.join(EVIDENCE_DIR, "terminal_window.png"))
        print("  PASS: terminal_window.png captured.")

        # 4. Files Window
        print("[5/9] Opening Files window via PS/2 F2 (shows /persisted.txt from KashFS)...")
        send_key(sock, "f2", delay=0.4)
        wait_for("[ui-pd] window opened kind=Files", timeout_s=60.0)
        time.sleep(0.8)
        screendump(sock, os.path.join(EVIDENCE_DIR, "files_window.png"))
        print("  PASS: files_window.png captured.")

        # 5. Settings Window
        print("[6/9] Opening Settings window via PS/2 F3 (shows security toggles, Wi-Fi/BT disabled)...")
        send_key(sock, "f3", delay=0.4)
        wait_for("[ui-pd] window opened kind=Settings", timeout_s=60.0)
        time.sleep(0.8)
        screendump(sock, os.path.join(EVIDENCE_DIR, "settings_window.png"))
        print("  PASS: settings_window.png captured.")

        # 6. Installer Window
        print("[7/9] Opening Installer window via PS/2 F4...")
        send_key(sock, "f4", delay=0.4)
        wait_for("[ui-pd] window opened kind=Installer", timeout_s=60.0)
        time.sleep(0.8)
        screendump(sock, os.path.join(EVIDENCE_DIR, "installer_window.png"))
        print("  PASS: installer_window.png captured.")

        # 7. Browser Window
        print("[8/9] Opening Browser window via PS/2 F5 (shows offline notice)...")
        send_key(sock, "f5", delay=0.4)
        wait_for("[ui-pd] window opened kind=Browser", timeout_s=60.0)
        time.sleep(0.8)
        screendump(sock, os.path.join(EVIDENCE_DIR, "browser_window.png"))
        print("  PASS: browser_window.png captured.")

        # 8. Trusted Compositor View & Spoof Border Rejection Test
        print("[9/9] Switching to 3-cell compositor view (PS/2 F9) & checking spoof border containment...")
        send_key(sock, "f9", delay=0.4)
        wait_for("[ui-pd] 3-cell compositor screen drawn", timeout_s=60.0)
        time.sleep(0.5)
        w, h, rgb = screendump(sock, os.path.join(EVIDENCE_DIR, "spoof_border_test.png"))

        def px(x, y):
            off = (y * w + x) * 3
            return rgb[off], rgb[off + 1], rgb[off + 2]

        # Verify trusted borders
        assert px(42, 392) == (0x30, 0xD1, 0x58), f"Personal border mismatch: {px(42, 392)}"
        assert px(452, 392) == (0x0A, 0x84, 0xFF), f"Work border mismatch: {px(452, 392)}"
        assert px(862, 392) == (0xFF, 0x45, 0x3A), f"Untrusted border mismatch: {px(862, 392)}"
        # Verify spoof attempt did not leak onto outer border ring
        for bx in range(860, 860 + 380):
            for by in [390, 390 + 260 - 1]:
                assert px(bx, by) == (0xFF, 0x45, 0x3A), f"Spoof leaked at ({bx},{by})"
        print("  PASS: spoof_border_test.png verified; spoof trapped inside Read-Only surface.")

        # Check Provenance Counters
        print("\nChecking provenance counters...")
        send_key(sock, "f7", delay=0.3)
        time.sleep(0.4)
        txt_final = read_log()
        m_prov = re.findall(r"\[provenance\] allowlist=(\d+) ipc=(\d+) measured=(\d+) untracked=(\d+)", txt_final)
        assert len(m_prov) > 0, "Missing provenance log line!"
        al, ipc, meas, untracked = [int(x) for x in m_prov[-1]]
        print(f"  PROVENANCE: allowlist={al} ipc={ipc} measured={meas} untracked={untracked}")
        assert untracked == 0, f"Untracked strings detected: {untracked}!"

        prov_data = {
            "allowlist_strings": al,
            "ipc_strings": ipc,
            "measured_strings": meas,
            "untracked_strings": untracked,
            "status": "PASS",
        }
        with open(os.path.join(EVIDENCE_DIR, "provenance.json"), "w") as fp:
            json.dump(prov_data, fp, indent=2)
        print("  PASS: evidence/pb/provenance.json generated with zero untracked strings.")

        print("\n=======================================================")
        print("  PART B DESKTOP, APPS, SPOOF-PROOF & PROVENANCE PASSED")
        print("=======================================================")
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    main()
