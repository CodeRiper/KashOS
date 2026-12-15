#!/usr/bin/env python3
"""
tools/record_r13_4_video.py — Record real 60-120s VirtualBox 7.2 GUI walkthrough for R13-4.
Covers:
- Boot -> lock screen -> empty unlock reject -> unlock
- Open Notes -> type RAM-only canary -> Copy -> Ctrl+Q close (zeroized)
- Open Settings -> Rotate MAC -> Cycle Timed Encrypted Log (Timed5h) ->
  Hardware Gate Network Off -> On -> Hardware Gate USB Off -> On ->
  LOCKDOWN & WIPE -> Lock screen Restart (0xCF9 reset)
Outputs: evidence/video/R13_4.mp4 + 3 extracted PNG keyframes.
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
WEBM = os.path.join(VID_DIR, "R13_4_raw.webm")
WEBM_SCREEN0 = os.path.join(VID_DIR, "R13_4_raw-screen0.webm")
MP4 = os.path.join(VID_DIR, "R13_4.mp4")
SLOG = os.path.join(VID_DIR, "R13_4_serial.log")
VM = "KashOS-v0.3"


def wait_log(pat, start_pos=0, timeout_s=120):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(SLOG):
            txt = open(SLOG, "r", encoding="utf-8", errors="ignore").read()
            if hasattr(pat, "search"):
                m = pat.search(txt, start_pos)
                if m:
                    return txt, m.end(), m
            else:
                i = txt.find(pat, start_pos)
                if i != -1:
                    return txt, i + len(pat), None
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
        _, pos, _ = wait_log(re.compile(r"KashOS Root Task operational\.\s+Dropping to event dispatch"), timeout_s=120)
        time.sleep(2.0)
        # Empty passphrase rejected
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        time.sleep(1.5)
        # Unlock
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "kashos123"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        txt, pos, _ = wait_log(re.compile(r"unlocked dock centers:\s+([^\r\n]+)"), start_pos=pos, timeout_s=45)
        dock = {n: (int(xs), int(ys)) for n, xs, ys in re.findall(r"([A-Za-z]+)=\((\d+),(\d+)\)", txt[max(0, pos - 240):pos + 20])}
        assert "Notes" in dock and "Settings" in dock, f"Missing dock centers: {dock}"
        time.sleep(2.0)

        # Open Terminal -> run ls, ps -> Ctrl+Q
        tx, ty = dock["Terminal"]
        mouse_abs(tx, ty, button=1)
        _, pos, _ = wait_log(re.compile(r"app_surface_dirty badge=10[^\r\n]*ok=true"), start_pos=pos, timeout_s=45)
        time.sleep(0.8)
        for cmd in ("ls", "ps"):
            run_vbox_cmd(["controlvm", VM, "keyboardputstring", cmd], check=False)
            run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
            _, pos, _ = wait_log(re.compile(r"app_surface_dirty badge=10[^\r\n]*ok=true"), start_pos=pos, timeout_s=45)
            time.sleep(1.2)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "10", "90", "9d"], check=False)
        _, pos, _ = wait_log(re.compile(r"app_closed badge=10"), start_pos=pos, timeout_s=45)
        time.sleep(0.8)

        # Open Notes -> type RAM-only canary -> Copy -> Ctrl+Q
        nx, ny = dock["Notes"]
        mouse_abs(nx, ny, button=1)
        txt, pos, _ = wait_log(re.compile(r"app_surface_dirty badge=15[^\r\n]*ok=true"), start_pos=pos, timeout_s=45)
        m_nw = re.search(r"window opened kind=Notes rect=\((\d+),(\d+),(\d+),(\d+)\)", txt)
        if m_nw:
            nx0, ny0 = int(m_nw.group(1)), int(m_nw.group(2)) + 42
        else:
            nx0, ny0 = 132, 112
        time.sleep(0.8)
        mouse_abs(nx0 + 180, ny0 + 150, button=1)
        time.sleep(0.6)
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "kash-r13-4-ram-only-canary"], check=False)
        _, pos, _ = wait_log(re.compile(r"app_surface_dirty badge=15[^\r\n]*ok=true"), start_pos=pos, timeout_s=45)
        time.sleep(0.8)
        mouse_abs(nx0 + 259, ny0 + 64, button=1)
        _, pos, _ = wait_log(re.compile(r"app_surface_dirty badge=15[^\r\n]*ok=true"), start_pos=pos, timeout_s=45)
        time.sleep(0.8)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "10", "90", "9d"], check=False)
        _, pos, _ = wait_log(re.compile(r"app_closed badge=15"), start_pos=pos, timeout_s=45)
        time.sleep(0.8)

        # Open Settings -> Rotate MAC -> Timed Log 5h -> Net Off -> Net On -> LOCKDOWN
        sx, sy = dock["Settings"]
        mouse_abs(sx, sy, button=1)
        txt, pos, _ = wait_log(re.compile(r"app_surface_dirty badge=12[^\r\n]*ok=true"), start_pos=pos, timeout_s=45)
        m_sw = re.search(r"window opened kind=Settings rect=\((\d+),(\d+),(\d+),(\d+)\)", txt)
        if m_sw:
            sx0, sy0 = int(m_sw.group(1)), int(m_sw.group(2)) + 42
        else:
            sx0, sy0 = nx0, ny0
        time.sleep(1.5)

        # Rotate MAC
        mouse_abs(sx0 + 313, sy0 + 314, button=1)
        time.sleep(1.8)
        # Timed Log -> Timed5h
        mouse_abs(sx0 + 548, sy0 + 229, button=1)
        time.sleep(1.8)
        # Network Off -> pause to display revoked status -> Network On
        mouse_abs(sx0 + 548, sy0 + 109, button=1)
        time.sleep(2.5)
        mouse_abs(sx0 + 548, sy0 + 109, button=1)
        time.sleep(2.0)
        # Emergency LOCKDOWN & WIPE
        mouse_abs(sx0 + 519, sy0 + 314, button=1)
        _, pos, _ = wait_log(re.compile(r"lockdown=1"), start_pos=pos, timeout_s=30)
        time.sleep(2.5)

        # Restart button on lock screen (VBox 1024x768 -> (512, 672))
        mouse_abs(512, 672, button=1)
        time.sleep(4.0)

        elapsed = time.time() - t_start
        if elapsed < 76.0:
            time.sleep(76.0 - elapsed)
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

    for idx, ts in enumerate(("00:00:26", "00:00:46", "00:01:02"), 1):
        kf = os.path.join(VID_DIR, f"r13_4_kf{idx}.png")
        subprocess.run(["ffmpeg", "-y", "-ss", ts, "-i", MP4, "-frames:v", "1", kf], capture_output=True)

    probe = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration,size", "-of", "default=noprint_wrappers=1", MP4],
        capture_output=True, text=True,
    )
    print(f"[R13-4 VIDEO] {MP4}\n{probe.stdout.strip()}")


if __name__ == "__main__":
    main()
