#!/usr/bin/env python3
"""
tools/qemu_interactive_tour.py — Live QEMU Interactive OS Tour & High-Res Video Generation
Boots KashOS in QEMU, steps through Lock Screen, Unlock, Desktop, Settings Panes 1-6,
Terminal 'ps' command, and Panic Lockout.
Captures high-res frames and compiles a standard, universally playable MP4 and WebM video.
"""

import os
import re
import socket
import struct
import subprocess
import sys
import time
import zlib
from PIL import Image

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
QEMU_PATH = r"qemu-system-x86_64"
OVMF_CODE = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
DISK_IMAGE = os.path.join(ROOT_DIR, "kashos-uefi.img")
if not os.path.exists(DISK_IMAGE):
    DISK_IMAGE = os.path.join(ROOT_DIR, "dist", "kashos.img")

DEMO_DIR = os.path.join(ROOT_DIR, "evidence", "qemu_demo")
VIDEO_DIR = os.path.join(ROOT_DIR, "evidence", "video")
os.makedirs(DEMO_DIR, exist_ok=True)
os.makedirs(VIDEO_DIR, exist_ok=True)

SERIAL_LOG = os.path.join(DEMO_DIR, "qemu_demo_serial.log")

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
    with open(path, "rb") as f:
        data = f.read()
    assert data[:2] == b"P6"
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

def screendump(sock, name):
    ppm_path = os.path.join(DEMO_DIR, f"{name}.ppm")
    png_path = os.path.join(DEMO_DIR, f"{name}.png")
    if os.path.exists(ppm_path):
        os.remove(ppm_path)
    abs_ppm = os.path.abspath(ppm_path).replace("\\", "/")
    send_mon(sock, f'screendump "{abs_ppm}"', delay=0.4)
    t0 = time.time()
    while not os.path.exists(ppm_path) or os.path.getsize(ppm_path) < 1000:
        if time.time() - t0 > 8.0:
            raise AssertionError(f"screendump timeout for {ppm_path}")
        time.sleep(0.15)
    w, h, rgb = parse_ppm(ppm_path)
    write_png_rgb(png_path, w, h, rgb)
    try:
        os.remove(ppm_path)
    except Exception:
        pass
    print(f"  [+] Captured {name}.png ({w}x{h}, {os.path.getsize(png_path)} bytes)")
    return png_path

def main():
    print("=================================================================")
    print("  KashOS Live QEMU Interactive Tour & Video Generator")
    print("=================================================================")
    
    if os.path.exists(SERIAL_LOG):
        try: os.remove(SERIAL_LOG)
        except Exception: pass
        
    port = free_port()
    cmd = [
        QEMU_PATH,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={DISK_IMAGE},format=raw,if=ide",
        "-m", "1024",
        "-smp", "2",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]
    
    print("[1/8] Booting KashOS in QEMU...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sock = None
    frames = []
    
    try:
        # Wait for monitor port
        t0 = time.time()
        while time.time() - t0 < 15.0:
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                time.sleep(0.2)
                break
            except Exception:
                time.sleep(0.2)
        assert sock is not None, "Failed connecting to QEMU monitor"
        
        print("[2/8] Waiting for seL4 staging & Kash UI Lock Screen...")
        wait_for("seL4 17.0.0 MICROKERNEL STAGED BOOTLOADER", timeout_s=45.0)
        time.sleep(2.0)
        frames.append(screendump(sock, "frame_01_boot_staging"))
        
        # Wait for UI initialization
        time.sleep(3.0)
        frames.append(screendump(sock, "frame_02_lock_screen"))
        
        print("[3/8] Unlocking Argon2id encrypted root volume with passphrase...")
        for ch in "kashos":
            send_key(sock, ch, delay=0.1)
        send_key(sock, "ret", delay=0.5)
        
        time.sleep(2.5) # Wait for Argon2id key derivation & desktop fade-in
        frames.append(screendump(sock, "frame_03_desktop_unlocked"))
        
        print("[4/8] Launching Settings Application (Dock / F3)...")
        send_key(sock, "f3", delay=0.8)
        time.sleep(1.0)
        frames.append(screendump(sock, "frame_04_settings_overview"))
        
        print("[5/8] Cycling through all Settings Panes (1 through 6)...")
        panes = [
            ("1", "frame_05_settings_physical", "Physical Security (IOMMU, TPM, Panic)"),
            ("2", "frame_06_settings_logs", "Audit Logs (seL4 Invocations, Switches)"),
            ("3", "frame_07_settings_usb", "USB & Hardware Control (xHCI, Allowlist)"),
            ("4", "frame_08_settings_caps", "Capabilities & About (seL4 Build, NX/SMEP)"),
            ("5", "frame_09_settings_storage", "Storage Zones (KashFS Encrypted Capsules)"),
            ("6", "frame_10_settings_network", "Network Privacy & Killswitch (NIC, Gateway)")
        ]
        
        for key, fname, desc in panes:
            send_key(sock, key, delay=0.6)
            time.sleep(0.8)
            frames.append(screendump(sock, fname))
            print(f"      Switched to {desc}")
            
        print("[6/8] Launching Terminal Application (Dock / F1)...")
        send_key(sock, "f1", delay=0.8)
        time.sleep(1.0)
        frames.append(screendump(sock, "frame_11_terminal_opened"))
        
        print("[7/8] Executing 'ps' command in Terminal...")
        send_key(sock, "p", delay=0.1)
        send_key(sock, "s", delay=0.1)
        send_key(sock, "ret", delay=0.6)
        time.sleep(1.2)
        frames.append(screendump(sock, "frame_12_terminal_ps_output"))
        
        print("[8/8] Triggering F12 Emergency Panic Lock...")
        send_key(sock, "f12", delay=0.8)
        time.sleep(1.5)
        frames.append(screendump(sock, "frame_13_panic_lockout"))
        
        print(f"\n[+] Successfully captured {len(frames)} operational frames!")
        
    finally:
        if sock:
            sock.close()
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
            
    print("\n=================================================================")
    print("  Compiling Universally Playable MP4 and WebM Videos via FFmpeg")
    print("=================================================================")
    
    # Create duplicated frame sequence for a smooth 20-second video (each slide held for 1.5s at 30 fps)
    temp_seq_dir = os.path.join(DEMO_DIR, "video_seq")
    os.makedirs(temp_seq_dir, exist_ok=True)
    for f in os.listdir(temp_seq_dir):
        os.remove(os.path.join(temp_seq_dir, f))
        
    seq_idx = 1
    fps = 30
    hold_frames = 45 # 1.5 seconds per slide
    for fpath in frames:
        im = Image.open(fpath)
        for _ in range(hold_frames):
            im.save(os.path.join(temp_seq_dir, f"frame_{seq_idx:05d}.png"))
            seq_idx += 1
            
    mp4_path = os.path.join(VIDEO_DIR, "kashos_session.mp4")
    webm_path = os.path.join(VIDEO_DIR, "kashos_vbox_session.webm")
    
    # 1. Compile MP4 (H.264 / AAC, universally playable)
    cmd_mp4 = [
        "ffmpeg", "-y",
        "-framerate", "30",
        "-i", os.path.join(temp_seq_dir, "frame_%05d.png"),
        "-c:v", "libx264",
        "-profile:v", "high",
        "-crf", "18",
        "-pix_fmt", "yuv420p",
        mp4_path
    ]
    print(f"[*] Encoding MP4 -> {mp4_path}...")
    res_mp4 = subprocess.run(cmd_mp4, capture_output=True, text=True)
    if res_mp4.returncode == 0:
        print(f"  [+] Generated {mp4_path} ({os.path.getsize(mp4_path)} bytes)")
    else:
        print(f"  [-] MP4 encoding error: {res_mp4.stderr}")
        
    # 2. Compile WebM (VP8, universally playable)
    cmd_webm = [
        "ffmpeg", "-y",
        "-framerate", "30",
        "-i", os.path.join(temp_seq_dir, "frame_%05d.png"),
        "-c:v", "libvpx",
        "-b:v", "2M",
        "-crf", "10",
        "-pix_fmt", "yuv420p",
        webm_path
    ]
    print(f"[*] Encoding WebM -> {webm_path}...")
    res_webm = subprocess.run(cmd_webm, capture_output=True, text=True)
    if res_webm.returncode == 0:
        print(f"  [+] Generated {webm_path} ({os.path.getsize(webm_path)} bytes)")
    else:
        print(f"  [-] WebM encoding error: {res_webm.stderr}")
        
    print("=================================================================")
    print("  Video Generation Complete!")
    print("=================================================================")

if __name__ == "__main__":
    main()
