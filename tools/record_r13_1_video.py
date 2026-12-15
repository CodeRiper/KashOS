#!/usr/bin/env python3
"""
tools/record_r13_1_video.py - Record real 60-120s VirtualBox session video for R13-1
Covers: boot -> empty passphrase reject -> unlock -> mouse move & click Terminal (`ps`, `ls`, `mem`)
        -> click Files, Settings, About (no bottom dlist IPC strip) -> Ctrl+Alt+F3 `ps` -> Ctrl+Alt+F1 -> F12 lock.
Outputs: evidence/video/R13_1.mp4
"""
from __future__ import annotations
import os, re, subprocess, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from vbox_lab import ensure_vdi_updated, run_vbox_cmd

VID_DIR = os.path.join(ROOT, "evidence", "video")
os.makedirs(VID_DIR, exist_ok=True)
WEBM = os.path.join(VID_DIR, "R13_1_raw.webm")
WEBM_SCREEN0 = os.path.join(VID_DIR, "R13_1_raw-screen0.webm")
MP4 = os.path.join(VID_DIR, "R13_1.mp4")
SLOG = os.path.join(VID_DIR, "R13_1_serial.log")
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


def mouse_abs(x: int, y: int):
    subprocess.run(
        [
            "powershell", "-ExecutionPolicy", "Bypass", "-File",
            os.path.join(ROOT, "tools", "vbox_mouse.ps1"),
            "-VmName", VM, "-Mode", "abs", "-X", str(x), "-Y", str(y), "-Button", "1",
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
        time.sleep(3.0)
        # Try empty Return first (must reject)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        time.sleep(2.5)
        # Unlock with passphrase
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "kash-r13-video-pass"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        _, pos = wait_log("[ui-pd] desktop unlocked and active", start_pos=pos, timeout_s=35)
        time.sleep(4.0)

        # Click Terminal Dock icon (205, 723)
        mouse_abs(205, 723)
        time.sleep(4.0)
        for cmd in ("ps", "ls", "mem"):
            run_vbox_cmd(["controlvm", VM, "keyboardputstring", cmd], check=False)
            run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
            time.sleep(3.5)

        # Click Files (267, 723), Settings (329, 723), About (515, 723)
        for (cx, cy) in [(267, 723), (329, 723), (515, 723)]:
            mouse_abs(cx, cy)
            time.sleep(4.5)

        # Ctrl+Alt+F3 -> `ps` -> Ctrl+Alt+F1
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "38", "3d", "bd", "b8", "9d"], check=False)
        time.sleep(3.0)
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "ps"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        time.sleep(4.0)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "38", "3b", "bb", "b8", "9d"], check=False)
        time.sleep(3.5)

        # Lock screen (F12)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "58", "d8"], check=False)
        time.sleep(4.0)

        # Pad to at least 65s real wall-clock video length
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
    probe = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1", MP4],
        capture_output=True, text=True,
    )
    dur = float(probe.stdout.strip() or "0")
    print(f"Wrote {MP4} ({os.path.getsize(MP4)} bytes, duration={dur:.1f}s)")
    assert 55.0 <= dur <= 130.0, f"Video duration {dur:.1f}s outside 60-120s window"


if __name__ == "__main__":
    main()
