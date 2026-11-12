#!/usr/bin/env python3
"""
tests/p4_desktop_test.py - Phase P4 Real kash-ui-core Desktop + PS/2 Mouse + Display-List Test.

Verifies:
1. input-pd initializes 8042 PS/2 aux mouse (`0xD4/0xF4 ack=0xfa`) + keyboard.
2. terminal-app / files-app / settings-app run as isolated cell-pd clients (0 FB caps) and submit
   IPC display lists (`UI_CMD_DLIST_SUBMIT`) to ui-pd.
3. F8 brings up the full `#![no_std]` `kash-ui-core` Liquid-Glass Desktop (`1280x800`, bounded
   untyped heap, dirty-rect GOP blit).
4. Closed-loop real PS/2 `mouse_move` + `mouse_button` via QEMU monitor moves `[ui-pd] cursor x=.. y=..`
   to the Dock Terminal icon, clicks to open `Terminal`, sends real keys (`uname`), captures
   `evidence/p4/desktop_1280x800.png`, and asserts pixel changes inside the exact opened window rect.
"""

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

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "p4")
SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
BEFORE_PPM = os.path.join(EVIDENCE_DIR, "desktop_before.ppm")
BEFORE_PNG = os.path.join(EVIDENCE_DIR, "desktop_before.png")
AFTER_PPM = os.path.join(EVIDENCE_DIR, "desktop_1280x800.ppm")
AFTER_PNG = os.path.join(EVIDENCE_DIR, "desktop_1280x800.png")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_log():
    if not os.path.exists(SERIAL_LOG):
        return ""
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def wait_for(substr, timeout_s=45.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        txt = read_log()
        if substr in txt:
            return txt
        time.sleep(0.25)
    raise AssertionError(f"Timeout waiting for {substr!r}\n--- TAIL ---\n{read_log()[-2000:]}")


def send_mon(sock, cmd, delay=0.14):
    sock.sendall((cmd + "\n").encode("ascii"))
    time.sleep(delay)
    try:
        sock.settimeout(0.05)
        sock.recv(4096)
    except Exception:
        pass


def send_key(sock, key, delay=0.14):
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


def screendump(sock, ppm_path, png_path):
    if os.path.exists(ppm_path):
        os.remove(ppm_path)
    abs_ppm = os.path.abspath(ppm_path).replace("\\", "/")
    send_mon(sock, f'screendump "{abs_ppm}"', delay=0.8)
    t0 = time.time()
    while not os.path.exists(ppm_path) or os.path.getsize(ppm_path) < 1280 * 800 * 3:
        if time.time() - t0 > 6.0:
            raise AssertionError(f"screendump timeout for {ppm_path}")
        time.sleep(0.15)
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


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    for f in [SERIAL_LOG, BEFORE_PPM, BEFORE_PNG, AFTER_PPM, AFTER_PNG]:
        if os.path.exists(f):
            try:
                os.remove(f)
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
        print("[1/5] Booting QEMU & verifying P4 display-list apps + PS/2 0xD4/0xF4 aux mouse...")
        wait_for("[MILESTONE P4] kash-ui-core desktop, PS/2 mouse & app display-list IPC: READY", timeout_s=45.0)
        wait_for("[input-pd] PS/2 aux mouse enabled", timeout_s=15.0)
        txt = wait_for("wheel=", timeout_s=15.0)
        assert "ack=0xfa" in txt, "PS/2 aux mouse 0xD4/0xF4 ACK 0xFA missing!"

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

        print("[2/5] Activating kash-ui-core Liquid-Glass desktop via PS/2 F8...")
        send_key(sock, "f8", delay=0.4)
        txt = wait_for("[ui-pd] kash-ui-core desktop ready", timeout_s=35.0)
        m_dock = re.search(
            r"\[ui-pd\] kash-ui-core desktop ready \(1280x800, heap=(\d+)MiB, dirty-rect blit spans=(\d+) px=(\d+), dock_terminal=\((\d+),(\d+)\)\)",
            txt,
        )
        assert m_dock is not None, f"Missing desktop ready metadata line in:\n{txt[-1200:]}"
        heap_mib, init_spans, init_px, tx, ty = [int(g) for g in m_dock.groups()]
        print(f"  PASS: Desktop ready (1280x800, heap={heap_mib}MiB, dirty_spans={init_spans}, px={init_px}, dock_terminal=({tx},{ty}))")

        bw, bh, rgb_before = screendump(sock, BEFORE_PPM, BEFORE_PNG)
        assert (bw, bh) == (1280, 800), f"Unexpected size {(bw, bh)}"

        print(f"[3/5] Closed-loop PS/2 mouse_move from (640,400) -> dock_terminal=({tx},{ty})...")
        _, _, _, _, prev_cnt = latest_cursor()
        send_mon(sock, "mouse_move 2 2", delay=0.15)
        cx, cy, _, _, prev_cnt = wait_cursor_step(prev_cnt)
        for _step_idx in range(45):
            dx = tx - cx
            dy = ty - cy
            if abs(dx) <= 4 and abs(dy) <= 4:
                break
            # Pointer::gain ramps up past speed=2 (~2-4x for large deltas, ~1.0x for <=2).
            sx = max(-10, min(10, dx // 3 if abs(dx) > 6 else (dx // 2 if abs(dx) > 2 else dx)))
            sy = max(-10, min(10, dy // 3 if abs(dy) > 6 else (dy // 2 if abs(dy) > 2 else dy)))
            if sx == 0 and dx != 0:
                sx = 1 if dx > 0 else -1
            if sy == 0 and dy != 0:
                sy = 1 if dy > 0 else -1
            send_mon(sock, f"mouse_move {sx} {sy}", delay=0.12)
            cx, cy, _, _, prev_cnt = wait_cursor_step(prev_cnt)
        assert abs(cx - tx) <= 12 and abs(cy - ty) <= 12, f"Cursor ({cx},{cy}) did not converge on dock_terminal=({tx},{ty})"
        print(f"  PASS: Live PS/2 cursor converged at ({cx},{cy}) over dock_terminal=({tx},{ty})")

        print("[4/5] Clicking Terminal icon via QEMU monitor mouse_button 1 -> 0 & typing 'uname'...")
        send_mon(sock, "mouse_button 1", delay=0.3)
        send_mon(sock, "mouse_button 0", delay=0.4)
        txt = wait_for("[ui-pd] window opened kind=Terminal rect=(", timeout_s=25.0)
        m_win = re.search(r"\[ui-pd\] window opened kind=Terminal rect=\((\d+),(\d+),(\d+),(\d+)\)", txt)
        assert m_win is not None, "Missing window opened rect line"
        wx, wy, ww, wh = [int(g) for g in m_win.groups()]
        # Wait for the post-release open animation dirty-rect blit to finish before typing
        t_wait = time.time()
        while len(re.findall(r"\[ui-pd\] dirty-rect blit spans=", read_log())) < 2:
            if time.time() - t_wait > 60.0:
                raise AssertionError("Timeout waiting for Terminal open dirty-rect blit")
            time.sleep(0.15)
        print(f"  PASS: Terminal window opened at rect=({wx},{wy},{ww},{wh})")

        for k in ["u", "n", "a", "m", "e", "ret"]:
            send_key(sock, k, delay=0.22)
        wait_for("[ui-pd] key submit blit spans=", timeout_s=60.0)
        time.sleep(0.3)

        aw, ah, rgb_after = screendump(sock, AFTER_PPM, AFTER_PNG)
        assert (aw, ah) == (1280, 800), f"Unexpected size {(aw, ah)}"

        print("[5/5] Verifying changed pixels in Terminal window rect & desktop framebuffer integrity...")
        changed_in_rect = 0
        distinct_colors = set()
        for py in range(max(0, wy), min(800, wy + wh)):
            for px in range(max(0, wx), min(1280, wx + ww)):
                off = (py * 1280 + px) * 3
                cb = rgb_before[off : off + 3]
                ca = rgb_after[off : off + 3]
                if cb != ca:
                    changed_in_rect += 1
                if (px & 3) == 0 and (py & 3) == 0:
                    distinct_colors.add(ca)
        assert changed_in_rect > 50000, f"Too few changed pixels ({changed_in_rect}) in Terminal rect ({wx},{wy},{ww},{wh})"
        assert len(distinct_colors) > 64, f"Desktop image looks flat/trivial ({len(distinct_colors)} colors)"

        txt_final = read_log()
        for req in [
            "[ui-pd] received display-list from app badge=10 slot=0",
            "[ui-pd] received display-list from app badge=11 slot=1",
            "[ui-pd] received display-list from app badge=12 slot=2",
            "[p4-apps] terminal-app(",
            "0 FB caps, display-list IPC ok=true/true/true",
            "[input-pd] PS/2 aux mouse enabled (0xD4/0xF4",
            "[ui-pd] kash-ui-core desktop ready",
            "[ui-pd] cursor x=",
            "[ui-pd] window opened kind=Terminal",
            "[ui-pd] dirty-rect blit spans=",
        ]:
            assert req in txt_final, f"Missing serial evidence line: {req!r}"

        print(f"  PIXEL PASS: {changed_in_rect} px changed inside Terminal rect ({wx},{wy},{ww},{wh}); {len(distinct_colors)} distinct sampled colors.")
        print(f"  SCREENSHOT SAVED: {AFTER_PNG}")
        print("\nPHASE P4 REAL KASH-UI-CORE DESKTOP, PS/2 MOUSE & APP DISPLAY-LIST IPC PASSED.")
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
