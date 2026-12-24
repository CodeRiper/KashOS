#!/usr/bin/env python3
"""Live QEMU gate for Q6: runs unmodified static hello ELF and dynamic glibc /bin/true at CPL3."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kash_env import get_ovmf_code, get_qemu_bin

ROOT = Path(__file__).resolve().parent.parent
ESP_SRC = ROOT / "esp"
Q6_ESP = ROOT / "tmp" / "q6_esp"
PATCHED_KERNEL = ROOT / "tmp" / "q5b_kernel.elf"
BASE_KERNEL = ROOT / "tmp" / "q5b_base_kernel.elf"
Q6_RS = ROOT / "tmp" / "q6_rootserver.elf"
OVMF_CODE = Path(get_ovmf_code())
QEMU = get_qemu_bin()
OUT_JSON = ROOT / "evidence" / "q6" / "result.json"
OUT_LOG = ROOT / "evidence" / "q6" / "q6_serial.log"
CTRL_LOG = ROOT / "evidence" / "q6" / "q6_ctrl_serial.log"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run_boot(kernel_path: Path, log_path: Path, done_marker: str, timeout_s: int = 75) -> tuple[bool, float, str]:
    if Q6_ESP.exists():
        shutil.rmtree(Q6_ESP)
    shutil.copytree(ESP_SRC, Q6_ESP)
    shutil.copy2(kernel_path, Q6_ESP / "EFI" / "BOOT" / "kernel.elf")
    shutil.copy2(Q6_RS, Q6_ESP / "EFI" / "BOOT" / "rootserver.elf")
    if log_path.exists():
        log_path.unlink()

    cmd = [
        QEMU,
        "-machine", "q35",
        "-m", "512M",
        "-smp", "1",
        "-cpu", "qemu64,+sse4.1,+sse4.2",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file=fat:rw:{Q6_ESP},format=raw,media=disk",
        "-serial", f"file:{log_path}",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
    ]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    found = False
    try:
        while time.monotonic() - t0 < timeout_s:
            time.sleep(0.5)
            if log_path.exists():
                txt = log_path.read_text(encoding="utf-8", errors="replace")
                if done_marker in txt:
                    found = True
                    # Give serial a moment to flush subsequent summary lines
                    time.sleep(1.0)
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
    return found, elapsed, txt


def main() -> int:
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    assert PATCHED_KERNEL.exists(), f"Missing {PATCHED_KERNEL}"
    assert BASE_KERNEL.exists(), f"Missing {BASE_KERNEL}"
    assert Q6_RS.exists(), f"Missing {Q6_RS}"

    _, dt_patched, txt_patched = run_boot(PATCHED_KERNEL, OUT_LOG, "[q6] dyn_true=")
    _, dt_ctrl, txt_ctrl = run_boot(BASE_KERNEL, CTRL_LOG, "[q6] dyn_true=")

    static_ok = "[q6] static_hello=OK rc=0" in txt_patched and "msg_ok=true" in txt_patched
    dyn_ok = "[q6] dyn_true=OK rc=0" in txt_patched and "tls_set=true" in txt_patched
    ctrl_dyn_failed = "[q6] dyn_true=FAIL" in txt_ctrl and "tls_set=false" in txt_ctrl
    ctrl_static_note = "static_ok_no_collision" if "[q6] static_hello=OK" in txt_ctrl else "static_failed"
    ctrl_failed_as_expected = ctrl_dyn_failed

    q6_lines = [ln for ln in txt_patched.splitlines() if "[q6]" in ln]
    ctrl_lines = [ln for ln in txt_ctrl.splitlines() if "[q6]" in ln]

    if static_ok and dyn_ok and ctrl_failed_as_expected:
        status = "REAL-PROVEN"
    elif static_ok and ctrl_failed_as_expected:
        status = "REAL-UNPROVEN"
    else:
        status = "NOT-WORKING"

    doc = {
        "gate": "G-Q6-NATIVE-LINUX-ELF",
        "status": status,
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "patched_kernel_sha256": sha256(PATCHED_KERNEL),
        "base_kernel_sha256": sha256(BASE_KERNEL),
        "q6_rootserver_sha256": sha256(Q6_RS),
        "q6_rootserver_bytes": Q6_RS.stat().st_size,
        "hello_static_sha256": sha256(ROOT / "tmp" / "q6_test" / "hello_static.elf"),
        "true_dyn_sha256": sha256(ROOT / "tmp" / "q6_test" / "true_dyn.elf"),
        "ld_linux_sha256": sha256(ROOT / "tmp" / "q6_test" / "ld-linux-x86-64.so.2"),
        "libc_sha256": sha256(ROOT / "tmp" / "q6_test" / "libc.so.6"),
        "static_hello_ok": static_ok,
        "dyn_true_ok": dyn_ok,
        "positive_control_failed_as_expected": ctrl_failed_as_expected,
        "ctrl_dyn_failed": ctrl_dyn_failed,
        "ctrl_static_note": ctrl_static_note,
        "patched_elapsed_s": dt_patched,
        "ctrl_elapsed_s": dt_ctrl,
        "q6_lines": q6_lines,
        "ctrl_lines": ctrl_lines,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    OUT_JSON.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"[G-Q6-NATIVE-LINUX-ELF] status={status} static={static_ok} dyn_true={dyn_ok} ctrl_ok={ctrl_failed_as_expected}")
    for ln in q6_lines:
        print("  PATCHED:", ln)
    for ln in ctrl_lines:
        print("  CTRL   :", ln)
    if status == "REAL-PROVEN":
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
