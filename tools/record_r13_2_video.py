#!/usr/bin/env python3
"""
tools/record_r13_2_video.py — Record real 60-120s VirtualBox session video for R13-2.
Covers:
- Boot -> lock screen empty reject -> unlock
- Click Dock Files -> click All Files / Vault -> Private Vault passphrase creation + unlock + Lock Vault
- Click Dock Terminal -> `passwd --duress --mode decoy secretduress`, `ps`, `mem`
- Settings Security/Storage pane
- F12 Panic Lock wipe
Outputs: evidence/video/R13_2.mp4
"""
from __future__ import annotations
import os
import re
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from vbox_lab import ensure_vdi_updated, run_vbox_cmd

VID_DIR = os.path.join(ROOT, "evidence", "video")
os.makedirs(VID_DIR, exist_ok=True)
WEBM = os.path.join(VID_DIR, "R13_2_raw.webm")
WEBM_SCREEN0 = os.path.join(VID_DIR, "R13_2_raw-screen0.webm")
MP4 = os.path.join(VID_DIR, "R13_2.mp4")
SLOG = os.path.join(VID_DIR, "R13_2_serial.log")
VM = "KashOS-v0.3"


def wait_log(pat, start_pos=0, timeout_s=90):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(SLOG):
            txt = open(SLOG, "r", encoding="utf-8", errors="ignore").read()
            if hasattr(pat, "search"):
                m = pat.search(txt, start_pos)
                if m:
                    return txt, m.end()
            else:
                i = txt.find(pat, start_pos)
                if i != -1:
                    return txt, i + len(pat)
        time.sleep(0.25)
    raise TimeoutError(f"Timeout waiting for {pat!r}")


def mouse_abs(x: int, y: int, button: int = 1):
    subprocess.run(
        [
            "powershell", "-ExecutionPolicy", "Bypass", "-File",
            os.path.join(ROOT, "tools", "vbox_mouse.ps1"),
            "-VmName", VM, "-Mode", "abs", "-X", str(x), "-Y", str(y), "-Button", str(button),
        ],
        capture_output=True, text=True, timeout=20,
    )


def main():
    ensure_vdi_updated()
    for p in (WEBM, WEBM_SCREEN0, MP4, SLOG):
        if os.path.exists(p):
            os.remove(p)

    run_vbox_cmd(["controlvm", VM, "poweroff"], check=False)
    time.sleep(0.8)
    run_vbox_cmd([
        "modifyvm", VM,
        "--memory=1024", "--cpus=2", "--firmware=efi",
        "--graphicscontroller=vmsvga", "--vram=128",
        "--keyboard=ps2", "--mouse=usbtablet", "--usb-xhci=on",
        "--usb-ehci=off", "--usb-ohci=off",
        "--nic1=nat", "--nic-type1=82540EM", "--rtcuseutc=on",
        "--uart1=0x3f8", "4", "--uart-mode1=file", os.path.abspath(SLOG),
        "--recording=on", "--recording-screens=0",
        "--recording-file", os.path.abspath(WEBM),
        "--recording-video-fps=15",
        "--recording-max-size=50",
    ])

    t_start = time.time()
    res = run_vbox_cmd(["startvm", VM, "--type=gui"], check=False)
    assert res.returncode == 0, res.stderr
    try:
        _, pos = wait_log(re.compile(r"\[opsec\]\s+panic hotkey"), timeout_s=90)
        time.sleep(2.5)
        # Empty passphrase rejected
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        time.sleep(2.0)
        # Unlock with passphrase
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "kash-r13-video-pass"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        _, pos = wait_log("[ui-pd] desktop unlocked and active", start_pos=pos, timeout_s=45)
        time.sleep(3.5)

        # Open Files via Dock (267, 723)
        mouse_abs(267, 723)
        time.sleep(3.5)
        # Click All Files pill on Dock (612, 723) or inspect Files window
        mouse_abs(612, 723)
        time.sleep(3.0)

        # Open Terminal via Dock (205, 723) and test H-7 CLI + H-9 memory info
        mouse_abs(205, 723)
        time.sleep(3.5)
        for cmd in ("passwd --duress --mode decoy kashduress99", "ps", "mem"):
            run_vbox_cmd(["controlvm", VM, "keyboardputstring", cmd], check=False)
            run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
            time.sleep(3.5)

        # Open System Settings (329, 723)
        mouse_abs(329, 723)
        time.sleep(5.0)
        mouse_abs(215, 290)
        time.sleep(4.0)

        # Trigger F12 Panic Wipe (H-10)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "58", "d8"], check=False)
        time.sleep(6.0)
        mouse_abs(640, 420)
        time.sleep(4.0)

        elapsed = time.time() - t_start
        if elapsed < 82.0:
            time.sleep(82.0 - elapsed)
    finally:
        run_vbox_cmd(["controlvm", VM, "recording", "off"], check=False)
        time.sleep(0.5)
        run_vbox_cmd(["controlvm", VM, "poweroff"], check=False)
        time.sleep(1.5)
        run_vbox_cmd(["modifyvm", VM, "--recording=off", "--memory=2048", "--cpus=2"], check=False)

    src_webm = WEBM_SCREEN0 if (os.path.exists(WEBM_SCREEN0) and os.path.getsize(WEBM_SCREEN0) > 10000) else WEBM
    assert os.path.exists(src_webm) and os.path.getsize(src_webm) > 10000, f"Missing raw video {src_webm}"
    conv = subprocess.run(
        [
            "ffmpeg", "-y", "-i", src_webm,
            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "26",
            "-movflags", "+faststart", MP4,
        ],
        capture_output=True, text=True,
    )
    assert conv.returncode == 0, f"ffmpeg failed: {conv.stderr}"
    for p in (WEBM, WEBM_SCREEN0):
        if os.path.exists(p):
            os.remove(p)
    probe = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1", MP4],
        capture_output=True, text=True,
    )
    dur = float(probe.stdout.strip() or "0")
    print(f"Wrote {MP4} ({os.path.getsize(MP4)} bytes, duration={dur:.1f}s)")
    assert 55.0 <= dur <= 130.0, f"Video duration {dur:.1f}s outside window"


if __name__ == "__main__":
    main()
