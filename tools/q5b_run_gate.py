#!/usr/bin/env python3
"""Live QEMU gate for Q5b: verifies seL4 patch 0005 linuxPersonality syscall trap + positive control."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from kash_env import get_ovmf_code, get_qemu_bin

ROOT = Path(__file__).resolve().parent.parent
ESP_SRC = ROOT / "esp"
Q5B_ESP = ROOT / "tmp" / "q5b_esp"
PATCHED_KERNEL = ROOT / "tmp" / "q5b_kernel.elf"
BASE_KERNEL = ROOT / "tmp" / "q5b_base_kernel.elf"
OVMF_CODE = Path(get_ovmf_code())
QEMU = get_qemu_bin()
OUT_JSON = ROOT / "evidence" / "q5" / "q5b_kernel.json"
OUT_LOG = ROOT / "evidence" / "q5" / "q5b_serial.log"
CTRL_LOG = ROOT / "evidence" / "q5" / "q5b_ctrl_serial.log"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run_boot(kernel_path: Path, log_path: Path, wait_markers: list[str], timeout_s: int = 55) -> tuple[bool, float, str]:
    if Q5B_ESP.exists():
        shutil.rmtree(Q5B_ESP)
    shutil.copytree(ESP_SRC, Q5B_ESP)
    shutil.copy2(kernel_path, Q5B_ESP / "EFI" / "BOOT" / "kernel.elf")
    # Ensure freshly built rootserver.elf is used
    rs = ESP_SRC / "EFI" / "BOOT" / "rootserver.elf"
    if rs.exists():
        shutil.copy2(rs, Q5B_ESP / "EFI" / "BOOT" / "rootserver.elf")

    if log_path.exists():
        log_path.unlink()

    cmd = [
        QEMU,
        "-machine", "q35",
        "-m", "512M",
        "-smp", "1",
        "-cpu", "qemu64,+sse4.1,+sse4.2",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file=fat:rw:{Q5B_ESP},format=raw,media=disk",
        "-serial", f"file:{log_path}",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
    ]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    ok = False
    try:
        while time.monotonic() - t0 < timeout_s:
            time.sleep(0.5)
            if log_path.exists():
                txt = log_path.read_text(encoding="utf-8", errors="replace")
                if "Dropping to event dispatch" in txt and all(m in txt for m in wait_markers):
                    ok = True
                    break
                if "!! PANIC !!" in txt or "kernel panic" in txt.lower():
                    break
            if proc.poll() is not None:
                break
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    elapsed = round(time.monotonic() - t0, 2)
    txt = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    if not txt and proc.stderr:
        try:
            err = proc.stderr.read().decode("utf-8", errors="replace")
            if err:
                print(f"[qemu-stderr] {err.strip()}", file=sys.stderr)
        except Exception:
            pass
    return ok, elapsed, txt


def main() -> int:
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    assert PATCHED_KERNEL.exists(), f"Missing {PATCHED_KERNEL}"
    assert BASE_KERNEL.exists(), f"Missing {BASE_KERNEL}"

    ok_patched, dt_patched, txt_patched = run_boot(
        PATCHED_KERNEL,
        OUT_LOG,
        ["[q5b] linux_personality=OK", "arch_prctl=true", "write_rdx10=true", "rdx_neg1_trapped=true", "fs_tls_magic=true", "rsp_preserved=true", "exit42=true"],
    )
    ok_ctrl, dt_ctrl, txt_ctrl = run_boot(
        BASE_KERNEL,
        CTRL_LOG,
        ["[q5b] linux_personality=FAIL"],
    )

    q5b_lines = [ln for ln in txt_patched.splitlines() if "[q5b]" in ln]
    ctrl_lines = [ln for ln in txt_ctrl.splitlines() if "[q5b]" in ln]

    status = "REAL-PROVEN" if (ok_patched and ok_ctrl) else "REAL-UNPROVEN"
    res = {
        "gate": "G-Q5B-KERNEL",
        "status": status,
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "patch": "seL4-patches/0005-x86_64-Add-per-thread-seL4_TCBFlag_linuxPersonality-.patch",
        "base_kernel_sha256": sha256(BASE_KERNEL),
        "q5b_kernel_sha256": sha256(PATCHED_KERNEL),
        "patched_run": {
            "ok": ok_patched,
            "elapsed_s": dt_patched,
            "serial_bytes": len(txt_patched.encode("utf-8", errors="replace")),
            "q5b_lines": q5b_lines,
        },
        "positive_control_unpatched": {
            "ok": ok_ctrl,
            "elapsed_s": dt_ctrl,
            "serial_bytes": len(txt_ctrl.encode("utf-8", errors="replace")),
            "q5b_lines": ctrl_lines,
        },
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    OUT_JSON.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    if ok_patched and ok_ctrl:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
