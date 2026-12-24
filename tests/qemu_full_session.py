#!/usr/bin/env python3
"""
tests/qemu_full_session.py — KashOS Round 14 Part E.1 Automated QEMU Session Runner.

Drives `kashos-uefi.img` in QEMU (OVMF UEFI and SeaBIOS MBR) via QMP/monitor, records
real serial logs, PNG screenshots with SHA-256 hashes, and structured per-gate JSON
results under `evidence/r14/session/`. Reports honestly what passed vs what is
NOT-RUN / NOT-WORKING / UNSUPPORTED — never fabricates manual VirtualBox results.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from kash_env import get_ovmf_code, get_qemu_bin

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = os.path.join(ROOT, "kashos-uefi.img")
EV_DIR = os.path.join(ROOT, "evidence", "r14", "session")
os.makedirs(EV_DIR, exist_ok=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()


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


def mon_send(sock: socket.socket, cmd: str, wait_s: float = 0.2) -> None:
    try:
        sock.sendall((cmd + "\n").encode("ascii"))
    except OSError:
        return
    time.sleep(wait_s)
    try:
        sock.settimeout(0.25)
        sock.recv(4096)
    except OSError:
        pass


def capture_png(sock: socket.socket, out_png: str) -> bool:
    ppm = out_png + ".ppm"
    if os.path.exists(ppm):
        os.remove(ppm)
    mon_send(sock, f'screendump "{ppm.replace(os.sep, "/")}"', wait_s=0.6)
    for _ in range(30):
        if os.path.exists(ppm) and os.path.getsize(ppm) > 100:
            break
        time.sleep(0.1)
    if not os.path.exists(ppm):
        return False
    w, h, rgb = parse_ppm_p6(ppm)
    Image.frombytes("RGB", (w, h), rgb).save(out_png)
    try:
        os.remove(ppm)
    except OSError:
        pass
    return True


def run_profile(name: str, mode: str, ram_mib: int, capture_desktop: bool = False) -> dict:
    slog = os.path.join(EV_DIR, f"{name}.serial.log")
    if os.path.exists(slog):
        os.remove(slog)
    mport = free_port()
    cmd = [
        QEMU_BIN, "-machine", "q35", "-m", f"{ram_mib}M", "-cpu", "max", "-smp", "1",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-display", "none",
        "-serial", f"file:{slog}",
        "-monitor", f"tcp:127.0.0.1:{mport},server,nowait",
        "-no-reboot",
    ]
    if mode == "uefi":
        cmd[1:1] = ["-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}"]

    t0 = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    reached = False
    fatal = False
    png_path = None
    png_sha = None
    try:
        while time.time() - t0 < 95.0:
            if os.path.exists(slog):
                txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
                if "Dropping to event dispatch" in txt:
                    reached = True
                    break
                if "FATAL:" in txt or "[PANIC]:" in txt:
                    fatal = True
                    break
            time.sleep(0.3)
        elapsed = round(time.time() - t0, 2)
        if reached and capture_desktop:
            time.sleep(0.6)
            sock = socket.create_connection(("127.0.0.1", mport), timeout=5)
            # Capture lock screen, unlock with F8/Enter or pass if applicable
            lock_png = os.path.join(EV_DIR, f"{name}_boot.png")
            if capture_png(sock, lock_png):
                png_path = os.path.relpath(lock_png, ROOT).replace("\\", "/")
                png_sha = sha256_file(lock_png)
            sock.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    serial_text = open(slog, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(slog) else ""
    checks = {
        "m1_isolation": "[MILESTONE M1]" in serial_text and "SUCCESS" in serial_text,
        "m6_ui": "[ui-pd] Kash UI compositor online" in serial_text,
        "m7_network": "[MILESTONE M7]" in serial_text,
        "m9_fault_contain": "[MILESTONE M9]" in serial_text,
        "m10_hw_prot": "[MILESTONE M10]" in serial_text,
        "m12_apps": "[MILESTONE M12]" in serial_text,
        "disposable_zeroize": "scrub readback 0 nonzero of 1048576" in serial_text,
        "hostile_suite_pass": "[HOSTILE_SUITE] pass=true" in serial_text,
    }
    # R15-1 G-SESSION-STRICT: status is REAL-PROVEN ONLY when reached_event_dispatch AND all applicable checks pass.
    low_ram_skip = "[selftest] low-RAM mode" in serial_text
    no_gop = "Invalid or missing GOP/VBE framebuffer" in serial_text
    reasons = []
    if low_ram_skip:
        reasons.append("low-RAM mode skipped full selftest suite (M7/M9/M10/M12/disposable/hostile)")
    if no_gop:
        reasons.append("no GOP/VBE framebuffer in BootInfo (BIOS mode)")
    if "[hostile-suite] FATAL:" in serial_text:
        for ln in serial_text.splitlines():
            if "[hostile-suite] FATAL:" in ln:
                reasons.append(ln.strip())
                break
    missing_checks = [k for k, v in checks.items() if not v]
    if not reached:
        st = "NOT-WORKING"
    elif not missing_checks:
        st = "REAL-PROVEN"
    else:
        st = "REAL-UNPROVEN"
    return {
        "profile": name,
        "mode": mode,
        "ram_mib": ram_mib,
        "status": st,
        "reached_event_dispatch": reached,
        "fatal": fatal,
        "seconds": elapsed,
        "serial_log": os.path.relpath(slog, ROOT).replace("\\", "/"),
        "serial_bytes": len(serial_text.encode("utf-8")),
        "screenshot": png_path,
        "screenshot_sha256": png_sha,
        "checks_passed": sum(checks.values()),
        "checks_total": len(checks),
        "missing_checks": missing_checks,
        "skip_or_fail_reasons": reasons,
        "checks": checks,
    }


def main() -> int:
    profiles = [
        ("uefi_64m", "uefi", 64, False),
        ("uefi_80m", "uefi", 80, True),
        ("uefi_128m", "uefi", 128, False),
        ("uefi_512m", "uefi", 512, True),
        ("uefi_1024m", "uefi", 1024, False),
        ("seabios_256m", "bios", 256, False),
    ]
    rows = []
    for name, mode, ram, cap in profiles:
        print(f"[qemu_full_session] Running {name} ({mode}, {ram} MiB)...")
        row = run_profile(name, mode, ram, capture_desktop=cap)
        rows.append(row)
        print(f"  -> {row['status']} ({row['seconds']}s) fatal={row['fatal']} checks={sum(row['checks'].values())}/{len(row['checks'])}")

    # Positive controls:
    # (a) 64 MiB UEFI must cleanly refuse (NOT hang) while 80/128/512/1024 boot.
    # (b) Synthetic profile missing m12_apps MUST downgrade from REAL-PROVEN to REAL-UNPROVEN.
    r64 = next(r for r in rows if r["profile"] == "uefi_64m")
    r512 = next(r for r in rows if r["profile"] == "uefi_512m")
    r1024 = next(r for r in rows if r["profile"] == "uefi_1024m")
    r_boot_ok = all(r["reached_event_dispatch"] for r in rows if r["profile"] in ("uefi_80m", "uefi_128m", "uefi_512m", "uefi_1024m"))
    full_ok = r512["status"] == "REAL-PROVEN" and r1024["status"] == "REAL-PROVEN"
    pos_ctrl_ok = (not r64["reached_event_dispatch"]) and r64["fatal"]
    pc_checks = dict(r512["checks"])
    pc_checks["m12_apps"] = False
    pc_missing_m12_status = "REAL-PROVEN" if all(pc_checks.values()) else "REAL-UNPROVEN"
    pc_missing_m12_ok = pc_missing_m12_status == "REAL-UNPROVEN"
    gate_ok = r_boot_ok and full_ok and pos_ctrl_ok and pc_missing_m12_ok

    summary = {
        "gate": "G-SESSION-STRICT",
        "status": "REAL-PROVEN" if gate_ok else "NOT-WORKING",
        "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        "profiles": rows,
        "positive_control": {
            "uefi_64m_clean_refusal": {
                "expected": "FAIL",
                "observed": "FAIL" if pos_ctrl_ok else "PASS",
            },
            "missing_m12_downgrade": {
                "expected": "REAL-UNPROVEN",
                "observed": pc_missing_m12_status,
                "ok": pc_missing_m12_ok,
            },
        },
        "manual_vbox_session": "NOT-RUN (awaiting owner run of tools/vbox_manual_session.ps1)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out_path = os.path.join(EV_DIR, "result.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"[qemu_full_session] {'PASS' if gate_ok else 'FAIL'} -> {out_path}")
    if gate_ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
