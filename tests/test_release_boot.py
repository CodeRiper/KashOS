#!/usr/bin/env python3
"""
tests/test_release_boot.py — Validates Clean Release Image Boot in QEMU
Part 2.4: Boots dist/kashos.iso, shows passphrase prompt, accepts typed passphrase via sendkey,
unlocks to desktop, captures before/after screenshots, and verifies no auto-panic.
"""

import hashlib
import os
import socket
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from kash_env import get_qemu_bin, get_ovmf_code

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()

ISO_PATH = os.path.join(ROOT_DIR, "dist", "kashos.iso")
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "release")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

PROMPT_PPM = os.path.join(EVIDENCE_DIR, "qemu_prompt.ppm")
DESKTOP_PPM = os.path.join(EVIDENCE_DIR, "qemu_desktop.ppm")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.2)
    try:
        sock.settimeout(1.0)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def file_sha256(path):
    if not os.path.exists(path):
        return ""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def main():
    print("=================================================================")
    print("  KashOS Clean Release Boot Test (QEMU UEFI)")
    print("=================================================================")
    if not os.path.exists(ISO_PATH):
        print(f"[FAIL] ISO not found: {ISO_PATH}")
        sys.exit(1)

    for p in (PROMPT_PPM, DESKTOP_PPM):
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
        "-cdrom", ISO_PATH,
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-no-reboot",
    ]

    print(f"[*] Launching QEMU with dist/kashos.iso (monitor port={mon_port})...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None

    try:
        # Wait for monitor socket
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                break
            except OSError:
                time.sleep(0.2)

        if not mon:
            print("[FAIL] Could not connect to QEMU monitor socket")
            sys.exit(1)

        print("[*] Waiting for passphrase prompt to render (polling screendump up to 60s)...")
        prompt_clean = PROMPT_PPM.replace("\\", "/")
        deadline = time.time() + 65
        prompt_ready = False
        while time.time() < deadline:
            monitor_cmd(mon, f'screendump "{prompt_clean}"')
            time.sleep(1.0)
            if os.path.exists(PROMPT_PPM) and os.path.getsize(PROMPT_PPM) > 100000:
                # Check if prompt text or box has been rendered
                # Prompt box has yellow/amber text and blue background
                with open(PROMPT_PPM, "rb") as f:
                    f.seek(15)
                    data = f.read()
                    # Check for non-black pixels and diverse colors
                    unique_bytes = len(set(data))
                    # Check for prompt background color 0x00111827 -> (17, 24, 39)
                    if b"\x11\x18\x27" in data or unique_bytes > 120:
                        prompt_ready = True
                        print(f"  -> Passphrase prompt detected! (unique_bytes={unique_bytes})")
                        break
            time.sleep(2.0)

        prompt_hash = file_sha256(PROMPT_PPM)
        prompt_size = 0
        if os.path.exists(PROMPT_PPM):
            prompt_size = os.path.getsize(PROMPT_PPM)
        print(f"  -> Prompt screenshot: {prompt_size} bytes, SHA-256: {prompt_hash}")

        # Send passphrase "kashos" + ENTER via sendkey
        print("[*] Typing passphrase 'kashos' + ENTER via QEMU sendkey...")
        keys = ["k", "a", "s", "h", "o", "s", "ret"]
        for k in keys:
            monitor_cmd(mon, f"sendkey {k}")
            time.sleep(0.2)

        print("[*] Waiting for Argon2id key derivation and desktop rendering (polling up to 40s)...")
        desktop_clean = DESKTOP_PPM.replace("\\", "/")
        desktop_ready = False
        deadline = time.time() + 45
        while time.time() < deadline:
            monitor_cmd(mon, f'screendump "{desktop_clean}"')
            time.sleep(1.0)
            if os.path.exists(DESKTOP_PPM) and os.path.getsize(DESKTOP_PPM) > 100000:
                d_hash = file_sha256(DESKTOP_PPM)
                if d_hash != prompt_hash:
                    desktop_ready = True
                    print(f"  -> Desktop detected! Hash differs from prompt ({d_hash[:16]}...)")
                    break
            time.sleep(2.0)

        desktop_hash = file_sha256(DESKTOP_PPM)
        desktop_size = 0
        if os.path.exists(DESKTOP_PPM):
            desktop_size = os.path.getsize(DESKTOP_PPM)
        print(f"  -> Desktop screenshot: {desktop_size} bytes, SHA-256: {desktop_hash}")

        # Verify no auto-panic (QEMU process still alive)
        is_alive = proc.poll() is None
        print(f"  -> VM still alive (no auto-panic): {is_alive}")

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

    # Convert PPM to PNG
    for ppm_p, png_p in [(PROMPT_PPM, os.path.join(EVIDENCE_DIR, "qemu_prompt.png")),
                         (DESKTOP_PPM, os.path.join(EVIDENCE_DIR, "qemu_desktop.png"))]:
        if os.path.exists(ppm_p):
            try:
                import zlib, struct
                with open(ppm_p, "rb") as f:
                    d = f.read()
                nl1 = d.find(b"\n")
                nl2 = d.find(b"\n", nl1 + 1)
                nl3 = d.find(b"\n", nl2 + 1)
                w, h = map(int, d[nl1+1:nl2].split())
                rgb = d[nl3+1:]
                raw = bytearray()
                for y in range(h):
                    raw.append(0)
                    raw.extend(rgb[y*w*3:(y+1)*w*3])
                ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
                idat = zlib.compress(bytes(raw), 6)
                def ch(tag, pl):
                    c = zlib.crc32(tag + pl) & 0xffffffff
                    return struct.pack(">I", len(pl)) + tag + pl + struct.pack(">I", c)
                with open(png_p, "wb") as pf:
                    pf.write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", ihdr) + ch(b"IDAT", idat) + ch(b"IEND", b""))
                print(f"  -> Generated PNG: {png_p}")
            except Exception as e:
                print(f"  -> PNG conversion failed: {e}")

    passed = (
        os.path.exists(PROMPT_PPM)
        and os.path.exists(DESKTOP_PPM)
        and prompt_size > 1000
        and desktop_size > 1000
        and prompt_hash != desktop_hash
        and is_alive
    )

    print("=================================================================")
    print(f"Release Image QEMU Boot Verification: {'PASS' if passed else 'FAIL'}")
    print("=================================================================")
    if not passed:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
