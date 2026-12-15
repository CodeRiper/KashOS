#!/usr/bin/env python3
"""
KashOS Milestone M6 Acceptance Test:
- Real UEFI GOP framebuffer mapped into isolated `ui-pd` (0 IOPorts, only FB frames + EP_INPUT Recv)
- Real PS/2 scancode polling loop in `input-pd` (only 0x60..=0x64 IOPort + EP_INPUT Send)
- Live QEMU Monitor `screendump` before and after hardware `sendkey` keystrokes -> PNG + pixel delta check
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
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "m6")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
BEFORE_PPM = os.path.join(EVIDENCE_DIR, "before.ppm")
AFTER_PPM = os.path.join(EVIDENCE_DIR, "after.ppm")
BEFORE_PNG = os.path.join(EVIDENCE_DIR, "before.png")
AFTER_PNG = os.path.join(EVIDENCE_DIR, "after.png")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def parse_ppm_p6(path):
    with open(path, "rb") as f:
        data = f.read()
    pos = 0
    tokens = []
    while len(tokens) < 3:
        while pos < len(data) and data[pos] in b" \t\r\n":
            pos += 1
        if pos < len(data) and data[pos] == ord("#"):
            while pos < len(data) and data[pos] not in b"\r\n":
                pos += 1
            continue
        start = pos
        while pos < len(data) and data[pos] not in b" \t\r\n":
            pos += 1
        tokens.append(data[start:pos])
    if tokens[0] != b"P6":
        raise ValueError(f"Expected P6 PPM, got {tokens[0]!r}")
    w = int(tokens[1])
    h = int(tokens[2])
    # Single whitespace after maxval (typically 255\n)
    maxval_end = data.find(b"\n", pos)
    if maxval_end < 0:
        raise ValueError("Invalid PPM header")
    # Parse maxval token cleanly
    hdr_rest = data[pos:].lstrip()
    nl = data.index(b"\n", pos + (len(data[pos:]) - len(hdr_rest)))
    pixels = data[nl + 1 :]
    expected = w * h * 3
    if len(pixels) < expected:
        raise ValueError(f"Short PPM pixel buffer: {len(pixels)} < {expected}")
    return w, h, pixels[:expected]


def write_png_rgb(path, w, h, rgb_bytes):
    def chunk(tag, payload):
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = w * 3
    for y in range(h):
        raw_rows.append(0)  # filter type 0
        raw_rows.extend(rgb_bytes[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)  # 8-bit RGB
    idat = zlib.compress(bytes(raw_rows), level=6)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", b""))


def monitor_cmd(sock, cmd_str):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.15)
    try:
        sock.settimeout(0.25)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
        return ""


def read_serial():
    if not os.path.exists(SERIAL_LOG):
        return ""
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def wait_for_ppm(path, expected_min_bytes=1024, timeout=5.0):
    deadline = time.time() + timeout
    last_size = -1
    while time.time() < deadline:
        if os.path.exists(path):
            sz = os.path.getsize(path)
            if sz >= expected_min_bytes and sz == last_size:
                return True
            last_size = sz
        time.sleep(0.15)
    return os.path.exists(path) and os.path.getsize(path) >= expected_min_bytes


def main():
    print("=== KashOS M6 Real GOP Framebuffer & PS/2 Input Test ===")
    for p in (SERIAL_LOG, DEBUG_LOG, BEFORE_PPM, AFTER_PPM, BEFORE_PNG, AFTER_PNG):
        if os.path.exists(p):
            os.remove(p)

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
        "-d", "int,cpu_reset",
        "-D", DEBUG_LOG,
        "-no-reboot",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    try:
        # 1. Wait until ui-pd has drawn the initial GOP screen and input-pd is polling PS/2
        deadline = time.time() + 30
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            txt = read_serial()
            if (
                "[ui-pd] GOP console + passphrase prompt drawn" in txt
                and "[input-pd] PS/2 scancode loop online" in txt
                and re.search(r"\[ROOTSERVER\]\s+KashOS Root Task operational", txt)
            ):
                ready = True
                break
            time.sleep(0.25)

        if not ready:
            print("FAIL: Timed out waiting for ui-pd / input-pd boot markers.")
            print(read_serial())
            sys.exit(1)

        # Allow GOP frame writes to settle in QEMU display buffer
        time.sleep(0.5)

        mon = socket.create_connection(("127.0.0.1", mon_port), timeout=5.0)
        try:
            mon.settimeout(0.4)
            _banner = mon.recv(4096)
        except socket.timeout:
            pass

        # 2. Capture BEFORE screendump (quote path because workspace dir contains spaces)
        before_ppm_q = BEFORE_PPM.replace("\\", "/")
        resp = monitor_cmd(mon, f'screendump "{before_ppm_q}"')
        if not wait_for_ppm(BEFORE_PPM):
            print(f"FAIL: QEMU screendump before.ppm not created. Monitor resp={resp!r}")
            sys.exit(1)

        bw, bh, before_rgb = parse_ppm_p6(BEFORE_PPM)
        write_png_rgb(BEFORE_PNG, bw, bh, before_rgb)
        nonzero_before = sum(1 for i in range(0, len(before_rgb), 3) if before_rgb[i : i + 3] != b"\x00\x00\x00")
        print(f"Captured BEFORE: {BEFORE_PNG} ({bw}x{bh}, non_black_pixels={nonzero_before})")

        # 3. Inject real PS/2 scancodes via QEMU Monitor `sendkey`
        keys = ["k", "a", "s", "h", "ret"]
        print(f"Sending hardware PS/2 keys via QEMU monitor: {keys}")
        for k in keys:
            monitor_cmd(mon, f"sendkey {k}")
            time.sleep(0.25)

        # 4. Wait for ui-pd to decode all 5 keys through input-pd IPC
        submit_deadline = time.time() + 10
        submitted = False
        while time.time() < submit_deadline:
            txt = read_serial()
            if "[ui-pd] key scancode=0x1c SUBMIT len=4" in txt:
                submitted = True
                break
            time.sleep(0.2)

        if not submitted:
            print("FAIL: ui-pd did not receive/submit expected PS/2 keystrokes.")
            print(read_serial())
            sys.exit(1)

        time.sleep(0.4)

        # 5. Capture AFTER screendump
        after_ppm_q = AFTER_PPM.replace("\\", "/")
        resp_after = monitor_cmd(mon, f'screendump "{after_ppm_q}"')
        if not wait_for_ppm(AFTER_PPM):
            print(f"FAIL: QEMU screendump after.ppm not created. Monitor resp={resp_after!r}")
            sys.exit(1)

        aw, ah, after_rgb = parse_ppm_p6(AFTER_PPM)
        write_png_rgb(AFTER_PNG, aw, ah, after_rgb)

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

    assert (bw, bh) == (aw, ah), f"Resolution changed: {(bw, bh)} vs {(aw, ah)}"
    total_px = bw * bh
    diff_px = sum(
        1
        for i in range(0, len(before_rgb), 3)
        if before_rgb[i : i + 3] != after_rgb[i : i + 3]
    )
    print(f"Captured AFTER:  {AFTER_PNG} ({aw}x{ah}, changed_pixels={diff_px} / {total_px})")

    serial_txt = read_serial()
    required = [
        r"\[ROOTSERVER\] VBE/GOP Framebuffer: phys=0x[0-9a-f]+ \d+x\d+ stride_px=\d+ bpp=32",
        r"\[m6-ui\] spawned ui-pd tcb=#\d+ caps=\d+ \(FB 0x[0-9a-f]+ 2m=\d+ 4k=\d+ \+ ep_ui Recv \+ ep_kashfs Send ONLY, 0 IOPorts\)",
        r"\[m6-ui\] spawned input-pd tcb=#\d+ caps=2 \(IOPort 0x60\.\.=0x64 \+ ep_input Send ONLY\)",
        r"\[MILESTONE M6\] Unprivileged ui-pd \(GOP FB 0x[0-9a-f]+ \d+x\d+\) & input-pd \(PS/2 0x60\.\.=0x64\): SUCCESS",
        r"\[ui-pd\] key scancode=0x25 len=1 \(char not logged\)",
        r"\[ui-pd\] key scancode=0x1e len=2 \(char not logged\)",
        r"\[ui-pd\] key scancode=0x1f len=3 \(char not logged\)",
        r"\[ui-pd\] key scancode=0x23 len=4 \(char not logged\)",
        r"\[ui-pd\] key events: 5 \(chars not logged\)",
        r"\[ui-pd\] key scancode=0x1c SUBMIT len=4",
    ]
    for pat in required:
        if not re.search(pat, serial_txt):
            print(f"FAIL: missing serial pattern: {pat}")
            print(serial_txt)
            sys.exit(1)

    if nonzero_before < 10000:
        print(f"FAIL: BEFORE screendump appears blank ({nonzero_before} non-black pixels)")
        sys.exit(1)
    if diff_px < 500:
        print(f"FAIL: Insufficient pixel delta between before/after screendumps ({diff_px})")
        sys.exit(1)

    print("PASS: M6 Real GOP UI + PS/2 Scancode IPC + Screendump Diff Verified!")


if __name__ == "__main__":
    main()
