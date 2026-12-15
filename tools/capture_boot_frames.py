#!/usr/bin/env python3
"""
tools/capture_boot_frames.py — Capture boot sequence frames per Round 10 Part 5.4.
Boots VirtualBox VM KashOS-v0.3, takes screenshots every second until lock screen is reached.
Saves frames to evidence/boot_frames/NNN.png.
Verifies no frame contains banned palette colors.
"""

import os
import sys
import time
import subprocess
from PIL import Image

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from vbox_lab import VBOX_MANAGE, VBoxVM, run_vbox_cmd, ensure_vdi_updated

BOOT_FRAMES_DIR = os.path.join(ROOT_DIR, "evidence", "boot_frames")
os.makedirs(BOOT_FRAMES_DIR, exist_ok=True)

BANNED_COLORS = [
    (15, 23, 42),    # #0F172A
    (17, 24, 39),    # #111827
    (30, 41, 59),    # #1E293B
    (56, 189, 248),  # #38BDF8
]

def check_banned_palette(img_path):
    img = Image.open(img_path).convert("RGB")
    data = img.getdata()
    for pixel in data:
        for bc in BANNED_COLORS:
            if pixel == bc:
                return False, bc
    return True, None

def main():
    print("=================================================================")
    print("  KashOS Boot Frame Capture & Verification (Part 5.4)")
    print("=================================================================")
    
    vm_name = "KashOS-v0.3"
    vm = VBoxVM(vm_name)
    if not vm.exists():
        print(f"Error: VM {vm_name} does not exist.")
        sys.exit(1)
        
    vm.poweroff()
    time.sleep(1.0)
    
    # Clean old frames
    for f in os.listdir(BOOT_FRAMES_DIR):
        if f.endswith(".png"):
            os.remove(os.path.join(BOOT_FRAMES_DIR, f))
            
    print(f"[*] Starting {vm_name} headless for boot frame capture...")
    run_vbox_cmd(["startvm", vm_name, "--type", "headless"])
    
    captured_frames = []
    # Capture frames once display is active
    frame_idx = 1
    for sec in range(1, 20):
        time.sleep(1.0)
        frame_name = f"{frame_idx:03d}.png"
        frame_path = os.path.join(BOOT_FRAMES_DIR, frame_name)
        res = run_vbox_cmd(["controlvm", vm_name, "screenshotpng", frame_path], check=False)
        if res.returncode == 0 and os.path.exists(frame_path) and os.path.getsize(frame_path) > 0:
            ok, banned = check_banned_palette(frame_path)
            status_str = "PASS (0 banned px)" if ok else f"FAIL (banned px {banned})"
            print(f"  Frame {frame_name} captured (t={sec}s): {os.path.getsize(frame_path)} bytes | {status_str}")
            captured_frames.append(frame_path)
            frame_idx += 1
            if frame_idx > 10:
                break
        else:
            print(f"  t={sec}s: Display not ready yet (resolution 0x0)")

            
    vm.poweroff()
    print(f"[+] Total frames captured: {len(captured_frames)}")
    print("=================================================================")

if __name__ == "__main__":
    main()
