#!/usr/bin/env python3
"""
tools/record_r13_3_video.py — Record real 60-120s VirtualBox session video for R13-3.
Covers:
- Boot -> lock screen empty reject -> unlock
- Mouse sweeps -> Click Dock Terminal (`ls`, `ps`, `caps`) -> Ctrl+Q close
- Click Dock Files -> Ctrl+Q close
- Click Dock Settings -> Ctrl+Q close
- Click Dock About -> Ctrl+Q close
- Click Dock Calculator -> F12 lock
Outputs: evidence/video/R13_3.mp4 + 3 extracted PNG keyframes.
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
WEBM = os.path.join(VID_DIR, "R13_3_raw.webm")
WEBM_SCREEN0 = os.path.join(VID_DIR, "R13_3_raw-screen0.webm")
MP4 = os.path.join(VID_DIR, "R13_3.mp4")
SLOG = os.path.join(VID_DIR, "R13_3_serial.log")
VM = "KashOS-v0.3"


def wait_log(pat, start_pos=0, timeout_s=120):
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
        _, pos = wait_log(re.compile(r"KashOS Root Task operational\.\s+Dropping to event dispatch"), timeout_s=120)
        time.sleep(2.0)
        # Empty passphrase rejected
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        time.sleep(1.5)
        # Unlock
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "kash-r13-apps"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        txt, pos = wait_log(re.compile(r"unlocked dock centers:\s+([^\r\n]+)"), start_pos=pos, timeout_s=45)
        m = re.search(
            r"unlocked dock centers:\s+"
            r"Terminal=\((\d+),(\d+)\)\s+Files=\((\d+),(\d+)\)\s+Settings=\((\d+),(\d+)\)\s+"
            r"Browser=\((\d+),(\d+)\)\s+Notes=\((\d+),(\d+)\)\s+Calculator=\((\d+),(\d+)\)\s+"
            r"Photos=\((\d+),(\d+)\)\s+ActivityMonitor=\((\d+),(\d+)\)\s+About=\((\d+),(\d+)\)",
            txt,
        )
        assert m is not None, "Missing dock centers in serial log"
        g = [int(v) for v in m.groups()]
        order = ["Terminal", "Files", "Settings", "Browser", "Notes", "Calculator", "Photos", "ActivityMonitor", "About"]
        dock = {nm: (g[2 * i], g[2 * i + 1]) for i, nm in enumerate(order)}
        time.sleep(2.5)

        # Mouse sweep across desktop -> click Terminal -> ls, ps, caps -> Ctrl+Q
        mouse_abs(500, 360, button=0)
        time.sleep(0.5)
        tx, ty = dock["Terminal"]
        mouse_abs(tx, ty, button=1)
        time.sleep(2.8)
        for cmd in ("ls", "ps", "caps"):
            run_vbox_cmd(["controlvm", VM, "keyboardputstring", cmd], check=False)
            run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
            time.sleep(2.2)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "10", "90", "9d"], check=False)
        time.sleep(2.0)

        # Open Files, Settings, About, Calculator sequentially via Dock clicks
        for app_name in ("Files", "Settings", "About", "Calculator"):
            ax, ay = dock[app_name]
            mouse_abs(ax, ay, button=1)
            time.sleep(3.2)
            if app_name != "Calculator":
                run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "10", "90", "9d"], check=False)
                time.sleep(1.8)

        # F12 lock at end
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "58", "d8"], check=False)
        time.sleep(3.5)

        elapsed = time.time() - t_start
        if elapsed < 66.0:
            time.sleep(66.0 - elapsed)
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

    # Extract 3 representative keyframes for visual inspection
    for idx, ts in enumerate(("00:00:18", "00:00:36", "00:00:54"), 1):
        kf = os.path.join(VID_DIR, f"r13_3_kf{idx}.png")
        subprocess.run(["ffmpeg", "-y", "-ss", ts, "-i", MP4, "-frames:v", "1", kf], capture_output=True)

    probe = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration,size", "-of", "default=noprint_wrappers=1", MP4],
        capture_output=True, text=True,
    )
    print(f"[R13-3 VIDEO] {MP4}\n{probe.stdout.strip()}")


if __name__ == "__main__":
    main()
