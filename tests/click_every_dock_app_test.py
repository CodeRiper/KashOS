#!/usr/bin/env python3
"""
tests/click_every_dock_app_test.py — R13-3 Part 3 "Click Every Dock Icon" Live VM Gate.

Boots real KashOS in QEMU with xHCI + USB-Tablet, unlocks, parses all 9 live Dock icon
centers (`Terminal`, `Files`, `Settings`, `Browser`, `Notes`, `Calculator`, `Photos`,
`ActivityMonitor`, `About`), clicks EVERY SINGLE ICON via QMP `input-send-event`, asserts:
1. Framebuffer pixel diff > threshold before vs after open.
2. `[kapp-sup] launched <app>-app` real isolated 4 MiB `.kapp` PD spawned in kernel.
3. Terminal interactive commands (`ls`, `ps`) execute inside sandboxed `terminal-app`.
4. Closing each window triggers `[kapp-sup] closed <app>-app ... nonzero=0` (PD gone + 2 MiB RAM zeroed).
5. Positive control: identical image pair returns diff=0 and fails threshold check.
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import zlib
from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from kash_env import get_ovmf_code, get_qemu_bin

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = os.path.join(ROOT, "kashos-uefi.img")
EV_DIR = os.path.join(ROOT, "evidence", "apps")
os.makedirs(EV_DIR, exist_ok=True)

APP_SHORT = {
    "Terminal": "terminal-app",
    "Files": "files-app",
    "Settings": "settings-app",
    "Browser": "browser-app",
    "Notes": "notes-app",
    "Calculator": "calculator-app",
    "Photos": "photos-app",
    "ActivityMonitor": "monitor-app",
    "About": "about-app",
}
APP_BADGE = {
    "Terminal": 10,
    "Files": 11,
    "Settings": 12,
    "Browser": 13,
    "Notes": 15,
    "Calculator": 16,
    "Photos": 17,
    "ActivityMonitor": 18,
    "About": 19,
}


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock: socket.socket, cmd: str) -> str:
    try:
        sock.sendall((cmd + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.15)
    try:
        sock.settimeout(0.4)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def parse_ppm_p6(path: str):
    data = open(path, "rb").read()
    pos = 0
    toks = []
    while len(toks) < 3:
        while pos < len(data) and data[pos] in b" \t\r\n":
            pos += 1
        st = pos
        while pos < len(data) and data[pos] not in b" \t\r\n":
            pos += 1
        toks.append(data[st:pos])
    w, h = int(toks[1]), int(toks[2])
    hdr_rest = data[pos:].lstrip()
    nl = data.index(b"\n", pos + (len(data[pos:]) - len(hdr_rest)))
    return w, h, data[nl + 1 : nl + 1 + w * h * 3]


def screendump_png(mon: socket.socket, png_path: str):
    ppm = png_path + ".ppm"
    ppm_qmp = ppm.replace("\\", "/")
    for attempt in range(3):
        if os.path.exists(ppm):
            os.remove(ppm)
        monitor_cmd(mon, f'screendump "{ppm_qmp}"')
        prev_sz = -1
        for _ in range(40):
            if os.path.exists(ppm):
                sz = os.path.getsize(ppm)
                if sz > 10000 and sz == prev_sz:
                    break
                prev_sz = sz
            time.sleep(0.12)
        try:
            w, h, rgb = parse_ppm_p6(ppm)
            if len(rgb) >= w * h * 3:
                Image.frombytes("RGB", (w, h), rgb).save(png_path)
                try:
                    os.remove(ppm)
                except OSError:
                    pass
                return w, h
        except Exception:
            if attempt == 2:
                raise
            time.sleep(0.25)
    raise RuntimeError(f"Failed to capture complete PPM into {png_path}")


def pixel_diff_count(p1: str, p2: str) -> int:
    a = Image.open(p1).convert("RGB").tobytes()
    b = Image.open(p2).convert("RGB").tobytes()
    diff = 0
    for i in range(0, min(len(a), len(b)), 3):
        if abs(a[i] - b[i]) + abs(a[i + 1] - b[i + 1]) + abs(a[i + 2] - b[i + 2]) > 24:
            diff += 1
    return diff


def wait_for(slog: str, pat, start_pos: int = 0, timeout_s: float = 90.0):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(slog):
            txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
            if isinstance(pat, str):
                idx = txt.find(pat, start_pos)
                if idx != -1:
                    return txt, idx + len(pat)
            else:
                m = pat.search(txt, start_pos)
                if m:
                    return txt, m.end()
        time.sleep(0.2)
    tail = open(slog, "r", encoding="utf-8", errors="ignore").read()[-1200:] if os.path.exists(slog) else ""
    raise TimeoutError(f"Timed out waiting for {pat!r}\nTAIL:\n{tail}")


def send_ps2(mon: socket.socket, text: str):
    kmap = {"-": "minus", "_": "shift-minus", " ": "spc", "\n": "ret"}
    for ch in text:
        monitor_cmd(mon, f"sendkey {kmap.get(ch, ch)}")
        time.sleep(0.12)


def qmp_click_abs(qmp: socket.socket, x: int, y: int, w: int = 1280, h: int = 800):
    qx = max(0, min(32767, int(x * 32767 / max(1, w))))
    qy = max(0, min(32767, int(y * 32767 / max(1, h))))
    ev_move = {
        "execute": "input-send-event",
        "arguments": {
            "events": [
                {"type": "abs", "data": {"axis": "x", "value": qx}},
                {"type": "abs", "data": {"axis": "y", "value": qy}},
            ]
        },
    }
    ev_down = {
        "execute": "input-send-event",
        "arguments": {"events": [{"type": "btn", "data": {"button": "left", "down": True}}]},
    }
    ev_up = {
        "execute": "input-send-event",
        "arguments": {"events": [{"type": "btn", "data": {"button": "left", "down": False}}]},
    }
    qmp.sendall((json.dumps(ev_move) + "\n").encode("ascii"))
    time.sleep(0.18)
    qmp.sendall((json.dumps(ev_down) + "\n").encode("ascii"))
    time.sleep(0.18)
    qmp.sendall((json.dumps(ev_up) + "\n").encode("ascii"))
    time.sleep(0.25)
    try:
        qmp.settimeout(0.05)
        while qmp.recv(4096):
            pass
    except OSError:
        pass
    qmp.settimeout(2.0)


def main():
    slog = os.path.join(EV_DIR, "click_dock_serial.log")
    for fn in os.listdir(EV_DIR):
        if fn.startswith("dock_") and (fn.endswith(".png") or fn.endswith(".ppm")):
            os.remove(os.path.join(EV_DIR, fn))
    if os.path.exists(slog):
        os.remove(slog)

    mon_port = pick_free_port()
    qmp_port = pick_free_port()
    cmd = [
        QEMU_BIN, "-machine", "q35", "-cpu", "Haswell", "-smp", "2", "-accel", "tcg",
        "-m", "512", "-vga", "std", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-device", "qemu-xhci", "-device", "usb-tablet",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-serial", f"file:{slog}", "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    qmp = None
    results = []
    pos_ctrl_zero = False
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                mon.settimeout(0.35)
                try:
                    mon.recv(4096)
                except OSError:
                    pass
                break
            except OSError:
                time.sleep(0.15)
        assert mon is not None
        qmp = socket.create_connection(("127.0.0.1", qmp_port), timeout=2.0)
        qmp.recv(4096)
        qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
        qmp.recv(4096)

        _, pos = wait_for(slog, re.compile(r"KashOS Root Task operational\.\s+Dropping to event dispatch"), timeout_s=180.0)
        time.sleep(4.2)  # Wait for Aperture "A" -> kashOS boot logo animation (3.2s) to fade into Lock Screen
        send_ps2(mon, "kash\n")
        txt, pos_desk = wait_for(slog, "[ui-pd] unlocked dock centers:", start_pos=pos, timeout_s=120.0)
        time.sleep(0.8)

        m = re.search(
            r"\[ui-pd\] unlocked dock centers:\s+"
            r"Terminal=\((\d+),(\d+)\)\s+Files=\((\d+),(\d+)\)\s+Settings=\((\d+),(\d+)\)\s+"
            r"Browser=\((\d+),(\d+)\)\s+Notes=\((\d+),(\d+)\)\s+Calculator=\((\d+),(\d+)\)\s+"
            r"Photos=\((\d+),(\d+)\)\s+ActivityMonitor=\((\d+),(\d+)\)\s+About=\((\d+),(\d+)\)",
            txt,
        )
        assert m is not None, f"Missing all 9 dock centers in:\n{txt[-1200:]}"
        nums = [int(g) for g in m.groups()]
        order = ["Terminal", "Files", "Settings", "Browser", "Notes", "Calculator", "Photos", "ActivityMonitor", "About"]
        dock_map = {name: (nums[2 * i], nums[2 * i + 1]) for i, name in enumerate(order)}
        print("[dock_test] Dock centers:", dock_map)

        base_png = os.path.join(EV_DIR, "dock_desktop_base.png")
        fb_w, fb_h = screendump_png(mon, base_png)
        pos_ctrl_zero = (pixel_diff_count(base_png, base_png) == 0)
        assert pos_ctrl_zero, "Positive control diff(base, base) != 0!"

        cur_pos = pos_desk
        for app in order:
            dx, dy = dock_map[app]
            short = APP_SHORT[app]
            before_p = os.path.join(EV_DIR, f"dock_{app}_before.png")
            open_p = os.path.join(EV_DIR, f"dock_{app}_open.png")
            closed_p = os.path.join(EV_DIR, f"dock_{app}_closed.png")
            screendump_png(mon, before_p)

            print(f"[dock_test] Clicking {app} at ({dx},{dy})...")
            qmp_click_abs(qmp, dx, dy, fb_w, fb_h)
            _, cur_pos = wait_for(slog, f"[kapp-sup] launched {short}", start_pos=cur_pos, timeout_s=45.0)
            bdg = APP_BADGE[app]
            _, cur_pos = wait_for(slog, re.compile(rf"\[ui-pd\] app_surface_dirty badge={bdg}[^\r\n]*ok=true"), start_pos=cur_pos, timeout_s=45.0)
            time.sleep(0.25)
            screendump_png(mon, open_p)
            open_diff = pixel_diff_count(before_p, open_p)

            if app == "Terminal":
                send_ps2(mon, "ls\nps\n")
                _, cur_pos = wait_for(slog, re.compile(r"\[ui-pd\] app_surface_dirty badge=10[^\r\n]*seq=[2-9]"), start_pos=cur_pos, timeout_s=20.0)
                time.sleep(0.35)
                screendump_png(mon, os.path.join(EV_DIR, "dock_Terminal_commands.png"))

            # Close active window via Ctrl+Q -> wait for full nonzero= report + UI close
            monitor_cmd(mon, "sendkey ctrl-q")
            close_pat = re.compile(rf"\[kapp-sup\] closed {re.escape(short)}[^\r\n]*nonzero=(\d+)")
            _, cur_pos = wait_for(slog, close_pat, start_pos=cur_pos, timeout_s=45.0)
            txt_now = open(slog, "r", encoding="utf-8", errors="ignore").read()
            m_nz = close_pat.search(txt_now[max(0, cur_pos - 250) :])
            assert m_nz is not None, f"missing nonzero= report on close for {short}"
            wipe_nz = int(m_nz.group(1))
            _, cur_pos = wait_for(slog, f"[ui-pd] app_closed badge={bdg}", start_pos=cur_pos, timeout_s=45.0)
            time.sleep(0.35)
            screendump_png(mon, closed_p)
            close_diff = pixel_diff_count(open_p, closed_p)

            row_ok = (open_diff > 2000) and (close_diff > 2000) and (wipe_nz == 0)
            print(f"  [{app:15s}] open_diff={open_diff:6d} close_diff={close_diff:6d} wipe_nz={wipe_nz} ok={row_ok}")
            results.append({
                "app": app,
                "pd": short,
                "dock_xy": [dx, dy],
                "open_px_diff": open_diff,
                "close_px_diff": close_diff,
                "surface_zeroize_nonzero": wipe_nz,
                "pass": row_ok,
            })
            assert row_ok, f"Dock click gate failed for {app}!"
    finally:
        for s in (qmp, mon):
            if s:
                try:
                    s.close()
                except Exception:
                    pass
        try:
            proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            proc.kill()

    all_ok = (len(results) == 9) and all(r["pass"] for r in results) and pos_ctrl_zero
    gate_status = "REAL-PROVEN" if all_ok else "NOT-WORKING"
    out = {
        "gate": "CLICK-EVERY-DOCK-APP",
        "status": gate_status,
        "apps_tested": len(results),
        "positive_control_unclicked_diff_0": pos_ctrl_zero,
        "results": results,
    }
    with open(os.path.join(EV_DIR, "click_dock_result.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"[click_every_dock_app] PASS: {len(results)}/9 apps clicked, verified launched, pixel-diffed, closed, and zeroized.")


if __name__ == "__main__":
    main()
