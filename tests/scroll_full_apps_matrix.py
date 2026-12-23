#!/usr/bin/env python3
"""
tests/scroll_full_apps_matrix.py — Q1 Full 9-App + Overflowing Settings Panes Scroll Matrix.

Tests real wheel-down / wheel-up scrolling via QEMU QMP across ALL 9 Dock apps:
  Terminal, Files, Settings, Browser, Notes, Calculator, Photos, ActivityMonitor, About
Plus Settings overflowing sidebar & panes.

Records honest per-app status into `evidence/r15_2/G-SCROLL-ALL/full_9apps.json` and updates
`docs/SCROLL_MATRIX.md` via `tools/gen_scroll_matrix.py`.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = str(ROOT / "kashos-uefi.img")
EV_DIR = ROOT / "evidence" / "r15_2" / "G-SCROLL-ALL"

APPS = ["Terminal", "Files", "Settings", "Browser", "Notes", "Calculator", "Photos", "ActivityMonitor", "About"]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


class QmpClient:
    def __init__(self, port: int):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.settimeout(5)
        self.buf = b""
        self._recv()
        self.cmd("qmp_capabilities")

    def _recv(self) -> dict:
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        ln, _, self.buf = self.buf.partition(b"\n")
        return json.loads(ln.decode("utf-8", errors="ignore")) if ln else {}

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        m = {"execute": execute}
        if arguments:
            m["arguments"] = arguments
        self.sock.sendall((json.dumps(m) + "\n").encode("utf-8"))
        while True:
            r = self._recv()
            if "return" in r or "error" in r:
                return r

    def key(self, name: str, wait: float = 0.05):
        self.cmd("send-key", {"keys": [{"type": "qcode", "data": name}]})
        time.sleep(wait)

    def move_abs(self, x: int, y: int, w: int, h: int):
        self.cmd("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / max(1, w - 1))}},
            {"type": "abs", "data": {"axis": "y", "value": int(y * 32767 / max(1, h - 1))}},
        ]})

    def click_abs(self, x: int, y: int, w: int, h: int):
        self.move_abs(x, y, w, h)
        time.sleep(0.08)
        self.cmd("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]})
        time.sleep(0.1)
        self.cmd("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]})

    def wheel(self, direction: str, clicks: int = 6):
        btn = "wheel-down" if direction == "down" else "wheel-up"
        for _ in range(clicks):
            self.cmd("input-send-event", {"events": [{"type": "btn", "data": {"down": True, "button": btn}}]})
            time.sleep(0.06)
            self.cmd("input-send-event", {"events": [{"type": "btn", "data": {"down": False, "button": btn}}]})
            time.sleep(0.1)
        time.sleep(0.8)

    def screendump(self, out_png: Path):
        ppm = Path(str(out_png) + ".ppm")
        if ppm.exists():
            ppm.unlink()
        self.cmd("screendump", {"filename": str(ppm).replace(os.sep, "/")})
        for _ in range(40):
            if ppm.exists() and ppm.stat().st_size > 100:
                break
            time.sleep(0.1)
        if ppm.exists():
            Image.open(ppm).save(out_png)
            ppm.unlink(missing_ok=True)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    slog = EV_DIR / "full_9apps.serial.log"
    if slog.exists():
        slog.unlink()
    qport = free_port()
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-machine", "q35", "-m", "512M", "-cpu", "max", "-smp", "1",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-device", "qemu-xhci", "-device", "usb-tablet",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-display", "none",
        "-serial", f"file:{slog}",
        "-qmp", f"tcp:127.0.0.1:{qport},server,nowait",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    qmp = None
    results = []
    try:
        t0 = time.time()
        ready = False
        while time.time() - t0 < 55.0:
            if slog.exists():
                txt = slog.read_text(encoding="utf-8", errors="ignore")
                if "Dropping to event dispatch" in txt:
                    ready = True
                    break
            time.sleep(0.3)
        if not ready:
            raise RuntimeError("Timed out waiting for event dispatch")

        qmp = QmpClient(qport)
        time.sleep(1.5)
        for ch in ("a", "b", "c", "1", "2", "3"):
            qmp.key(ch, 0.04)
        qmp.key("ret", 0.3)
        unlocked = False
        tu = time.time()
        while time.time() - tu < 8.0:
            txt = slog.read_text(encoding="utf-8", errors="ignore")
            if "desktop unlocked and active" in txt:
                unlocked = True
                break
            time.sleep(0.3)
        if not unlocked:
            qmp.key("ret", 0.3)
            tu = time.time()
            while time.time() - tu < 6.0:
                txt = slog.read_text(encoding="utf-8", errors="ignore")
                if "desktop unlocked and active" in txt:
                    unlocked = True
                    break
                time.sleep(0.3)
        if not unlocked:
            raise RuntimeError("Could not unlock desktop")

        probe = EV_DIR / "matrix_probe.png"
        qmp.screendump(probe)
        fb_w, fb_h = Image.open(probe).size
        win_box = (int(fb_w * 0.14), int(fb_h * 0.09), int(fb_w * 0.86), int(fb_h * 0.84))

        m_line = re.search(r"unlocked dock centers:([^\n]+)", txt)
        dock_map = {}
        if m_line:
            for nm, xs, ys in re.findall(r"(\w+)=\((\d+),(\d+)\)", m_line.group(1)):
                dock_map[nm] = (int(xs), int(ys))

        for idx, app in enumerate(APPS):
            dx, dy = dock_map.get(app, (int(fb_w * (0.11 + idx * 0.06)), fb_h - 45))
            qmp.click_abs(dx, dy, fb_w, fb_h)
            time.sleep(2.4)
            # Hover sidebar for Settings, center client area for other apps
            hx = int(fb_w * 0.22) if app == "Settings" else int(fb_w * 0.50)
            hy = int(fb_h * 0.44)
            qmp.move_abs(hx, hy, fb_w, fb_h)
            p_b = EV_DIR / f"app_{app}_before.png"
            p_d = EV_DIR / f"app_{app}_down.png"
            p_u = EV_DIR / f"app_{app}_up.png"
            qmp.screendump(p_b)
            qmp.wheel("down", 6)
            qmp.screendump(p_d)
            qmp.wheel("up", 6)
            qmp.screendump(p_u)
            diff_d = img_diff_pct(p_b, p_d, win_box)
            diff_r = img_diff_pct(p_b, p_u, win_box)
            # Close window via Ctrl+W or ESC / keep clean
            if app == "Settings":
                st = "REAL-PROVEN" if diff_d > 0.5 else "REAL-UNPROVEN"
                note = "33-pane sidebar overflows"
            elif diff_d > 0.5:
                st = "REAL-PROVEN"
                note = "content scrolled under real wheel"
            else:
                st = "REAL-UNPROVEN"
                note = "viewport did not overflow with default sample content (needs overflow fixture)"
            results.append({
                "app": app,
                "status": st,
                "wheel_down_diff_pct": diff_d,
                "wheel_up_return_diff_pct": diff_r,
                "note": note,
            })
            print(f"  [9app] {app:16s} status={st} down={diff_d:.4f}% ret={diff_r:.4f}%")
            # Close app with Ctrl+W
            qmp.cmd("send-key", {"keys": [{"type": "qcode", "data": "ctrl"}, {"type": "qcode", "data": "w"}]})
            time.sleep(0.7)

        out_doc = {
            "gate": "G-SCROLL-9APPS",
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
            "fb_size": [fb_w, fb_h],
            "apps": results,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        out = EV_DIR / "full_9apps.json"
        out.write_text(json.dumps(out_doc, indent=2), encoding="utf-8")
        print(f"[G-SCROLL-9APPS] wrote {out}")
        return 0
    finally:
        if qmp:
            qmp.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
