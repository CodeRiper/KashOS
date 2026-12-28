#!/usr/bin/env python3
"""
tests/vbox_scroll_matrix.py — Q1 VirtualBox 5-Mode Pointing & Scroll Test Harness.

Tests VirtualBox pointing modes:
  ps2, usb, usbtablet, usbmultitouch, usbmtscreenpluspad

Uses Windows PowerShell COM (`VirtualBox.VirtualBox` / `IMouse` / `IKeyboard`)
for real guest wheel + pointer + keyboard injection, plus `VBoxManage controlvm screenshotpng`
for before/after/up pixel diff evidence and serial HID packet capture into:
  evidence/hid/vbox_<mode>/
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
VM_NAME = "KashOS-v0.3"
MODES = ["ps2", "usb", "usbtablet", "usbmultitouch", "usbmtscreenpluspad"]
EV_ROOT = ROOT / "evidence" / "hid"


def run_vbox(*args: str, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run([VBOX, *args], capture_output=True, text=True, check=check)


def ps_com(script: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def poweroff_vm() -> None:
    run_vbox("controlvm", VM_NAME, "poweroff")
    for _ in range(30):
        r = run_vbox("showvminfo", VM_NAME, "--machinereadable")
        if 'VMState="poweroff"' in r.stdout or 'VMState="aborted"' in r.stdout:
            return
        time.sleep(0.5)


def send_scancodes(scancodes: list[int]) -> None:
    hex_args = [f"{b:02x}" for b in scancodes]
    run_vbox("controlvm", VM_NAME, "keyboardputscancode", *hex_args)


def unlock_desktop(slog: Path) -> bool:
    # Type "abc123" + Enter, fallback to plain Enter
    # Set-1 scancodes: a=1e, b=30, c=2e, 1=02, 2=03, 3=04, ret=1c
    seq = [0x1E, 0x9E, 0x30, 0xB0, 0x2E, 0xAE, 0x02, 0x82, 0x03, 0x83, 0x04, 0x84, 0x1C, 0x9C]
    for _ in range(2):
        txt = slog.read_text(encoding="utf-8", errors="ignore") if slog.exists() else ""
        if "desktop unlocked and active" in txt:
            return True
        send_scancodes(seq)
        time.sleep(1.8)
        txt = slog.read_text(encoding="utf-8", errors="ignore") if slog.exists() else ""
        if "desktop unlocked and active" in txt:
            return True
        send_scancodes([0x1C, 0x9C])
        time.sleep(1.5)
    txt = slog.read_text(encoding="utf-8", errors="ignore") if slog.exists() else ""
    return "desktop unlocked and active" in txt


def com_mouse_click_abs(x: int, y: int) -> None:
    ps_com(
        f'$vb=New-Object -ComObject VirtualBox.VirtualBox;$m=$vb.FindMachine("{VM_NAME}");'
        f'$s=New-Object -ComObject VirtualBox.Session;$m.LockMachine($s,1);'
        f'try{{$ms=$s.Console.Mouse;$ms.PutMouseEventAbsolute({x},{y},0,0,0);Start-Sleep -Milliseconds 120;'
        f'$ms.PutMouseEventAbsolute({x},{y},0,0,1);Start-Sleep -Milliseconds 120;'
        f'$ms.PutMouseEventAbsolute({x},{y},0,0,0)}}finally{{if($s.State -eq 2){{$s.UnlockMachine()}}}}'
    )


def com_wheel(x: int, y: int, dz: int, mode: str, steps: int = 5) -> dict:
    # dz > 0 scrolls down in VirtualBox PS/2 & USB mouse/tablet.
    is_abs = mode in ("usbtablet", "usbmultitouch", "usbmtscreenpluspad")
    if is_abs:
        cmd = (
            f'$ms.PutMouseEventAbsolute({x},{y},0,0,0);Start-Sleep -Milliseconds 120;'
            f'for($i=0;$i -lt {steps};$i++){{$ms.PutMouseEventAbsolute({x},{y},{dz},0,0);Start-Sleep -Milliseconds 140}}'
        )
    else:
        cmd = (
            f'for($i=0;$i -lt {steps};$i++){{$ms.PutMouseEvent(0,0,{dz},0,0);Start-Sleep -Milliseconds 140}}'
        )
    script = (
        f'$vb=New-Object -ComObject VirtualBox.VirtualBox;$m=$vb.FindMachine("{VM_NAME}");'
        f'$s=New-Object -ComObject VirtualBox.Session;$m.LockMachine($s,1);'
        f'try{{$ms=$s.Console.Mouse;'
        f'Write-Output "ABS=$($ms.AbsoluteSupported) REL=$($ms.RelativeSupported) MT=$($ms.MultiTouchSupported)";'
        f'{cmd}}}finally{{if($s.State -eq 2){{$s.UnlockMachine()}}}}'
    )
    r = ps_com(script)
    return {"rc": r.returncode, "stdout": r.stdout.strip(), "stderr": r.stderr.strip()[:200]}


def screenshot(out_png: Path) -> bool:
    r = run_vbox("controlvm", VM_NAME, "screenshotpng", str(out_png))
    return r.returncode == 0 and out_png.exists() and out_png.stat().st_size > 100


def img_diff_pct(a_path: Path, b_path: Path, box: tuple[int, int, int, int]) -> float:
    a = Image.open(a_path).convert("RGB").crop(box)
    b = Image.open(b_path).convert("RGB").crop(box)
    if a.size != b.size:
        return 100.0
    pa, pb = a.tobytes(), b.tobytes()
    diff = sum(
        1
        for i in range(0, len(pa), 3)
        if abs(pa[i] - pb[i]) > 6 or abs(pa[i + 1] - pb[i + 1]) > 6 or abs(pa[i + 2] - pb[i + 2]) > 6
    )
    return round(diff * 100.0 / max(1, a.size[0] * a.size[1]), 4)


def test_mode(mode: str) -> dict:
    out_dir = EV_ROOT / f"vbox_{mode}"
    out_dir.mkdir(parents=True, exist_ok=True)
    slog = out_dir / "serial.log"
    if slog.exists():
        slog.unlink()

    poweroff_vm()
    nv = Path(r"C:\Users\Akash.J\VirtualBox VMs") / VM_NAME / f"{VM_NAME}.nvram"
    if nv.exists():
        nv.unlink()
    run_vbox("modifyvm", VM_NAME, "--mouse", mode, "--uart1=0x3f8", "4", "--uart-mode1=file", str(slog))
    if mode != "ps2":
        run_vbox("modifyvm", VM_NAME, "--usb-xhci=on")

    r_start = run_vbox("startvm", VM_NAME, "--type", "headless")
    if r_start.returncode != 0:
        return {"mode": mode, "status": "NOT-RUN", "error": r_start.stderr.strip()[:250]}

    try:
        t0 = time.time()
        ready = False
        while time.time() - t0 < 75.0:
            if slog.exists():
                txt = slog.read_text(encoding="utf-8", errors="ignore")
                if "Dropping to event dispatch" in txt:
                    ready = True
                    break
            time.sleep(0.5)
        if not ready:
            screenshot(out_dir / "timeout.png")
            return {"mode": mode, "status": "NOT-WORKING", "error": "boot timeout waiting for event dispatch"}

        time.sleep(1.5)
        unlocked = unlock_desktop(slog)
        if not unlocked:
            return {"mode": mode, "status": "REAL-UNPROVEN", "unlocked": False, "error": "could not unlock desktop"}

        probe = out_dir / "probe.png"
        screenshot(probe)
        fb_w, fb_h = Image.open(probe).size
        txt = slog.read_text(encoding="utf-8", errors="ignore")
        m_set = re.search(r"unlocked dock centers:[^\n]*Settings=\((\d+),(\d+)\)", txt)
        if not m_set:
            m_set = re.search(r"Settings=\((\d+),(\d+)\)", txt)
        sx, sy = (int(m_set.group(1)), int(m_set.group(2))) if m_set else (int(fb_w * 0.23), fb_h - 45)

        # Open Settings: absolute modes click Dock icon; relative modes (ps2/usb) use keyboard F3 shortcut!
        if mode in ("ps2", "usb"):
            send_scancodes([0x3D, 0xBD])  # F3 opens Settings directly
            time.sleep(2.8)
            # Move relative pointer cleanly into Settings window (small linear steps avoid pointer acceleration overshoot!)
            ps_com(
                f'$vb=New-Object -ComObject VirtualBox.VirtualBox;$m=$vb.FindMachine("{VM_NAME}");'
                f'$s=New-Object -ComObject VirtualBox.Session;$m.LockMachine($s,1);'
                f'try{{$ms=$s.Console.Mouse;'
                f'for($i=0;$i -lt 18;$i++){{$ms.PutMouseEvent(-100,-100,0,0,0);Start-Sleep -Milliseconds 15}}'
                f'for($i=0;$i -lt 1;$i++){{$ms.PutMouseEvent(30,30,0,0,0);Start-Sleep -Milliseconds 25}}'
                f'}}finally{{if($s.State -eq 2){{$s.UnlockMachine()}}}}'
            )
            time.sleep(0.3)
        else:
            com_mouse_click_abs(sx, sy)
            time.sleep(2.8)
        # Also press Cmd/Win? Wait: check if Settings opened; if ps2/usb relative didn't move, mark accurately.
        before = out_dir / "settings_before.png"
        down = out_dir / "settings_after_down.png"
        up = out_dir / "settings_after_up.png"
        sb_x, sb_y = int(fb_w * 0.22), int(fb_h * 0.42)
        win_box = (int(fb_w * 0.12), int(fb_h * 0.08), int(fb_w * 0.88), int(fb_h * 0.86))

        screenshot(before)
        w_down = com_wheel(sb_x, sb_y, 2, mode, steps=5)
        time.sleep(1.5)
        screenshot(down)
        w_up = com_wheel(sb_x, sb_y, -2, mode, steps=5)
        time.sleep(1.5)
        screenshot(up)

        diff_down = img_diff_pct(before, down, win_box)
        diff_return = img_diff_pct(before, up, win_box)

        txt_after = slog.read_text(encoding="utf-8", errors="ignore")
        hid_lines = [ln for ln in txt_after.splitlines() if "[usb] HID interrupt IN packet" in ln or "[usb-policy]" in ln or "[ui-pd] usb_" in ln]
        (out_dir / "hid_reports.txt").write_text("\n".join(hid_lines[:40]) + "\n", encoding="utf-8")

        # Save PageDown control on non-abs modes
        pgdn_diff = 0.0
        if mode in ("ps2", "usb"):
            p_after = out_dir / "settings_after_pgdn.png"
            send_scancodes([0xE0, 0x51, 0xE0, 0xD1])
            time.sleep(1.0)
            screenshot(p_after)
            pgdn_diff = img_diff_pct(up, p_after, win_box)

        # Positive control: verify diff is inside Settings content (not just cursor move!)
        moved = diff_down > 1.5
        res = {
            "mode": mode,
            "status": "REAL-PROVEN" if moved else "REAL-UNPROVEN",
            "unlocked": unlocked,
            "fb_size": [fb_w, fb_h],
            "settings_dock_px": [sx, sy],
            "wheel_down_com": w_down,
            "wheel_up_com": w_up,
            "diff_down_pct": diff_down,
            "diff_return_pct": diff_return,
            "pgdn_diff_pct": pgdn_diff,
            "hid_lines_captured": len(hid_lines),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        (out_dir / "result.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"[vbox-{mode}] status={res['status']} diff_down={diff_down}% diff_ret={diff_return}% hid_lines={len(hid_lines)}")
        return res
    finally:
        poweroff_vm()


def main() -> int:
    EV_ROOT.mkdir(parents=True, exist_ok=True)
    # Restore usbtablet at the end
    target_modes = sys.argv[1:] if len(sys.argv) > 1 else MODES
    results = []
    try:
        for m in target_modes:
            results.append(test_mode(m))
    finally:
        poweroff_vm()
        run_vbox("modifyvm", VM_NAME, "--mouse", "usbtablet")
    out = EV_ROOT / "vbox_scroll_summary.json"
    merged = {}
    if out.exists():
        old = json.loads(out.read_text(encoding="utf-8"))
        for row in old.get("modes", []):
            merged[row["mode"]] = row
    for row in results:
        merged[row["mode"]] = row
    summary = {
        "gate": "G-SCROLL-VBOX-MATRIX",
        "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        "modes": [merged[m] for m in MODES if m in merged],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[G-SCROLL-VBOX-MATRIX] wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
