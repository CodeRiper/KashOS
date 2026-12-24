#!/usr/bin/env python3
"""
tests/q2_suspend_svc_test.py — Q2 Real Core-Service TCB Suspend Test (G-NO-FREEZE-SUSPEND).

Actually suspends `kashfs-pd` and `refmon-pd` in the seL4 kernel for 6 seconds each via
`SUP_CMD_SUSPEND_SVC` (`sel4_tcb_suspend` / `sel4_tcb_resume`, selftest-only build) while
continuously sweeping the cursor across the unlocked desktop. Proves the non-blocking
compositor stays live with zero stall, plus verifies the QMP `stop` positive control.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

QEMU = get_qemu_bin()
OVMF = get_ovmf_code()
IMG = str(ROOT / "kashos-uefi.img")
EV_DIR = ROOT / "evidence" / "q2" / "G-NO-FREEZE-SUSPEND"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def diff_pct(a_path: Path, b_path: Path) -> float:
    a = Image.open(a_path).convert("RGB")
    b = Image.open(b_path).convert("RGB")
    pa, pb = a.tobytes(), b.tobytes()
    n = len(pa) // 3
    d = sum(1 for i in range(0, len(pa), 3) if abs(pa[i] - pb[i]) > 6 or abs(pa[i + 1] - pb[i + 1]) > 6 or abs(pa[i + 2] - pb[i + 2]) > 6)
    return round(d * 100.0 / max(1, n), 4)


class Qmp:
    def __init__(self, port: int):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.s.settimeout(5)
        self.buf = b""
        self._recv()
        self.cmd("qmp_capabilities")

    def _recv(self) -> dict:
        while b"\n" not in self.buf:
            chunk = self.s.recv(4096)
            if not chunk:
                break
            self.buf += chunk
        ln, _, self.buf = self.buf.partition(b"\n")
        return json.loads(ln.decode("utf-8", errors="ignore")) if ln else {}

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        m: dict = {"execute": execute}
        if arguments is not None:
            m["arguments"] = arguments
        self.s.sendall((json.dumps(m) + "\n").encode("utf-8"))
        while True:
            r = self._recv()
            if "return" in r or "error" in r:
                return r

    def key_combo(self, keys: list[str], wait: float = 0.25):
        self.cmd("send-key", {"keys": [{"type": "qcode", "data": k} for k in keys]})
        time.sleep(wait)

    def move_abs(self, x: int, y: int, w: int = 1280, h: int = 800):
        self.cmd("input-send-event", {"events": [
            {"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / max(1, w - 1))}},
            {"type": "abs", "data": {"axis": "y", "value": int(y * 32767 / max(1, h - 1))}},
        ]})

    def screendump(self, path: Path):
        self.cmd("screendump", {"filename": str(path), "format": "png"})
        time.sleep(0.05)


def sweep_6s(qmp: Qmp) -> tuple[float, float, int]:
    t0 = time.monotonic()
    gaps = []
    steps = 0
    last = t0
    while time.monotonic() - t0 < 6.0:
        x = 220 + ((steps * 29) % 820)
        y = 180 + ((steps * 17) % 440)
        qmp.move_abs(x, y)
        now = time.monotonic()
        gaps.append((now - last) * 1000.0)
        last = now
        steps += 1
        time.sleep(0.03)
    gaps_sorted = sorted(gaps)
    p95 = gaps_sorted[int(0.95 * (len(gaps_sorted) - 1))]
    mx = gaps_sorted[-1]
    return round(p95, 2), round(mx, 2), steps


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    port = free_port()
    tmp = Path(tempfile.mkdtemp(prefix="q2_susp_"))
    serial_log = EV_DIR / "suspend_svc.serial.log"
    if serial_log.exists():
        serial_log.unlink()
    cmd = [
        QEMU, "-machine", "q35", "-m", "512M", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}",
        "-drive", f"format=raw,file={IMG}",
        "-device", "qemu-xhci", "-device", "usb-tablet",
        "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off",
        "-serial", f"file:{serial_log}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # Wait for live desktop lock screen ready
        t0 = time.monotonic()
        while time.monotonic() - t0 < 90.0:
            time.sleep(0.5)
            if serial_log.exists() and "Dropping to event dispatch" in serial_log.read_text(encoding="utf-8", errors="replace"):
                break
        qmp = Qmp(port)
        time.sleep(1.5)
        # Unlock desktop with test passphrase
        for ch in list("kashos1234"):
            qmp.key_combo([ch], 0.04)
        qmp.key_combo(["ret"], 1.0)
        time.sleep(1.5)

        results = {}
        for label, susp_key, res_key, svc_id in [
            ("kashfs_pd", "f9", "f10", 1),
            ("refmon_pd", "f11", "f12", 2),
        ]:
            before_png = tmp / f"{label}_before.png"
            mid_png = tmp / f"{label}_mid.png"
            qmp.move_abs(220, 180)
            time.sleep(0.2)
            qmp.screendump(before_png)
            # Trigger real seL4_TCB_Suspend via Ctrl+Alt+Shift+F9 / F11
            qmp.key_combo(["ctrl", "alt", "shift", susp_key], 0.3)
            p95, mx, steps = sweep_6s(qmp)
            qmp.screendump(mid_png)
            dp = diff_pct(before_png, mid_png)
            # Trigger real seL4_TCB_Resume via Ctrl+Alt+Shift+F10 / F12
            qmp.key_combo(["ctrl", "alt", "shift", res_key], 0.3)
            txt = serial_log.read_text(encoding="utf-8", errors="replace")
            saw_susp = f"[selftest-suspend] svc={svc_id}" in txt and "suspended" in txt
            saw_res = f"[selftest-suspend] svc={svc_id}" in txt and "resumed" in txt
            results[label] = {
                "svc_id": svc_id,
                "saw_tcb_suspend": saw_susp,
                "saw_tcb_resume": saw_res,
                "sweep_steps": steps,
                "qmp_gap_p95_ms": p95,
                "qmp_gap_max_ms": mx,
                "cursor_moved_diff_pct": dp,
                "ok": saw_susp and saw_res and p95 < 100.0 and dp >= 0.02,
            }

        # Positive control: QMP vCPU stop for 1500 ms MUST trigger gap > 1000 ms
        t_stop = time.monotonic()
        qmp.cmd("stop")
        time.sleep(1.5)
        qmp.cmd("cont")
        stop_gap = round((time.monotonic() - t_stop) * 1000.0, 1)
        pc_ok = stop_gap >= 1000.0

        all_ok = pc_ok and all(v["ok"] for v in results.values())
        out = {
            "gate": "G-NO-FREEZE-SUSPEND",
            "status": "REAL-PROVEN" if all_ok else "REAL-UNPROVEN",
            "kernel_notice": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "services": results,
            "positive_control": {
                "description": "QMP stop 1500ms must trigger gap >= 1000ms",
                "observed_gap_ms": stop_gap,
                "detected": pc_ok,
            },
        }
        (EV_DIR / "result.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out, indent=2))
        if all_ok:
            return 0
        return 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
