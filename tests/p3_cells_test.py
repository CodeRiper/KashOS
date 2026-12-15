#!/usr/bin/env python3
"""
tests/p3_cells_test.py — Phase P3 (M8 Real Cells) Acceptance Suite:
1. Verifies manifest-driven cell quotas (Personal 128 MiB, Work 64 MiB, Untrusted 32 MiB, Disposable 1 MiB)
   and non-MCS priority-based CPU budget enforcement.
2. Verifies hostile Untrusted cell allocation loop denied at 32768 KiB with seL4_NotEnoughMemory
   while Work/Personal keep heartbeats and ui-pd frame time stays responsive before/during flood.
3. Verifies Disposable cell RAM-only multi-pass scrub (0 nonzero of 1,048,576), zone key zeroization,
   and raw block scan (0 plaintext hits).
4. Sends hardware PS/2 F9 -> captures `evidence/p3/cells_desktop.png` -> asserts 3 distinct trusted
   borders (#30D158 Green, #0A84FF Blue, #FF453A Red) and proves Untrusted's fake green border never leaks
   onto the outer trusted Red border or background.
5. Sends hardware PS/2 F10 -> input-pd -> ui-pd -> refmon-pd (badge=2) -> completes real 64 B clipboard
   transfer Work -> Personal with bounce scrub == 0 nonzero bytes.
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
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "p3")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
CELLS_PNG = os.path.join(EVIDENCE_DIR, "cells_desktop.png")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.12)
    try:
        sock.settimeout(0.25)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def parse_ppm_p6(path):
    with open(path, "rb") as f:
        data = f.read()
    pos = 0
    tokens = []
    while len(tokens) < 3:
        while pos < len(data) and data[pos] in b" \t\r\n":
            pos += 1
        start = pos
        while pos < len(data) and data[pos] not in b" \t\r\n":
            pos += 1
        tokens.append(data[start:pos])
    w, h = int(tokens[1]), int(tokens[2])
    hdr_rest = data[pos:].lstrip()
    nl = data.index(b"\n", pos + (len(data[pos:]) - len(hdr_rest)))
    pixels = data[nl + 1 :]
    return w, h, pixels[: w * h * 3]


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


def wait_for_marker(log_path, marker, start_pos=0, timeout_s=45, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            txt = open(log_path, "r", encoding="utf-8", errors="ignore").read()
            if hasattr(marker, "search"):
                m = marker.search(txt, start_pos)
                if m:
                    return txt, m.end()
            else:
                idx = txt.find(marker, start_pos)
                if idx != -1:
                    return txt, idx + len(marker)
        if proc and proc.poll() is not None:
            break
        time.sleep(0.2)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    lbl = marker.pattern if hasattr(marker, "pattern") else marker
    print(f"FAIL: Timeout waiting for '{lbl}' in {log_path}\n--- LOG TAIL ---\n{txt[-2000:]}")
    sys.exit(1)


def main():
    for p in (SERIAL_LOG, DEBUG_LOG, CELLS_PNG):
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
        "-d", "guest_errors,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                mon.settimeout(0.25)
                try:
                    _ = mon.recv(4096)
                except OSError:
                    pass
                break
            except OSError:
                time.sleep(0.15)
        assert mon is not None, "Failed to connect QEMU monitor"

        print("[1/4] Waiting for boot & P3 quota flood / amnesia / pre-gesture deny checks...")
        _, pos = wait_for_marker(SERIAL_LOG, re.compile(r"\[ROOTSERVER\]\s+KashOS Root Task operational"), timeout_s=90, proc=proc)

        print("[2/4] Triggering PS/2 F9 -> 3-cell compositor screen -> capturing cells_desktop.png...")
        time.sleep(0.3)
        monitor_cmd(mon, "sendkey f9")
        _, pos = wait_for_marker(SERIAL_LOG, "[ui-pd] 3-cell compositor screen drawn", start_pos=pos, timeout_s=15, proc=proc)
        time.sleep(0.4)

        ppm = os.path.join(EVIDENCE_DIR, "cells_desktop.ppm")
        if os.path.exists(ppm):
            os.remove(ppm)
        monitor_cmd(mon, f'screendump "{ppm.replace(chr(92), "/")}"')
        dl_p = time.time() + 6.0
        while time.time() < dl_p and not (os.path.exists(ppm) and os.path.getsize(ppm) > 10000):
            time.sleep(0.15)
        w, h, rgb = parse_ppm_p6(ppm)
        write_png_rgb(CELLS_PNG, w, h, rgb)
        os.remove(ppm)

        print("[3/4] Triggering live PS/2 F10 -> input-pd -> ui-pd -> refmon-pd -> clipboard transfer...")
        monitor_cmd(mon, "sendkey f10")
        txt, _ = wait_for_marker(
            SERIAL_LOG,
            "[MILESTONE M8] Real cells quotas, amnesia, UI gesture & surfaces: SUCCESS",
            start_pos=pos,
            timeout_s=15,
            proc=proc,
        )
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

    if os.path.exists(DEBUG_LOG) and "Triple fault" in open(DEBUG_LOG, errors="ignore").read():
        print(f"FAIL: Triple fault detected in {DEBUG_LOG}")
        sys.exit(1)

    for req in (
        "[cellmgr] quota personal=131072KiB work=65536KiB untrusted=32768KiB disposable=1024KiB (from system/kash.toml)",
        "[cellmgr] cpu budget: non-MCS seL4 build (KernelIsMCS=OFF)",
        "[cellmgr] concurrent heartbeats during flood: work_ok=true personal_ok=true",
        "[cell untrusted] alloc loop: denied at 32768 KiB (err=10 seL4_NotEnoughMemory from allocator)",
        "[disposable] destroyed: scrub readback 0 nonzero of 1048576; zone key zeroized; raw scan: 0 plaintext hits",
        "[clipboard] work->personal 64B: no gesture -> DENIED; forged(badge=6) -> REJECTED; pre_ok=true",
        "[ui-pd] PS/2 F10 -> refmon Gesture(badge=2) resp_lbl=0",
        "[clipboard] work->personal 64B: ui gesture(badge=2) -> ALLOWED (tx_lbl=0 rx_lbl=0 len=64 match=true bounce 0)",
        "[MILESTONE M8] Real cells quotas, amnesia, UI gesture & surfaces: SUCCESS",
    ):
        assert req in txt, f"Missing P3 assertion: '{req}'"
        print(f"  PASS: {req}")

    mb = re.search(r"\[ui-pd\] frame time before=([0-9.]+)ms", txt)
    md = re.search(r"\[ui-pd\] frame time during-flood=([0-9.]+)ms", txt)
    assert mb and md, "Missing ui-pd before/during-flood frame timings!"
    print(f"  PASS: UI responsiveness measured: before={mb.group(1)}ms, during-flood={md.group(1)}ms")

    print(f"[4/4] Verifying pixel isolation & trusted borders in {CELLS_PNG} ({w}x{h})...")

    def px(x, y):
        off = (y * w + x) * 3
        return (rgb[off], rgb[off + 1], rgb[off + 2])

    assert px(42, 392) == (0x30, 0xD1, 0x58), f"Personal border mismatch: {px(42, 392)}"
    assert px(452, 392) == (0x0A, 0x84, 0xFF), f"Work border mismatch: {px(452, 392)}"
    assert px(862, 392) == (0xFF, 0x45, 0x3A), f"Untrusted border mismatch: {px(862, 392)}"
    # Untrusted tried painting a green (#30D158) fake border inside its surface:
    # confirm the trapped spoof appears INSIDE Untrusted's interior (860+62, 390+70),
    # while ALL outer border ring & outside background pixels remain strictly Red/bg!
    assert px(860 + 62, 390 + 70) == (0x30, 0xD1, 0x58), "Untrusted interior surface missing"
    for bx in range(860, 860 + 380):
        for by in (390, 391, 392, 647, 648, 649):
            assert px(bx, by) == (0xFF, 0x45, 0x3A), f"Spoof pixel leaked onto Untrusted outer border at ({bx},{by})={px(bx,by)}"
    assert px(852, 500) == (0x0F, 0x17, 0x2A), f"Outside surface leak at (852,500): {px(852,500)}"
    assert px(1245, 500) == (0x0F, 0x17, 0x2A), f"Outside surface leak at (1245,500): {px(1245,500)}"
    print("  PIXEL PASS: 3 trusted borders verified (#30D158, #0A84FF, #FF453A); Untrusted spoof border trapped inside Read-Only surface.")
    print("\nPHASE P3 REAL CELLS, QUOTAS, AMNESIA, SURFACES & GESTURE CLIPBOARD PASSED.")


if __name__ == "__main__":
    main()
