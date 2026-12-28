#!/usr/bin/env python3
"""Live QEMU gate for Q15 recovery boot entry (RECOVERY.FLAG -> RECOVERY.ELF + normal-boot control)."""
from __future__ import annotations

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
REC_ESP = ROOT / "tmp" / "q15_rec_esp"
OUT_DIR = ROOT / "evidence" / "q15"


def run_esp(with_flag: bool, log_path: Path, wait_markers: list[str], timeout_s: int = 45) -> tuple[bool, float, str]:
    if REC_ESP.exists():
        shutil.rmtree(REC_ESP)
    shutil.copytree(ESP_SRC, REC_ESP)
    boot_dir = REC_ESP / "EFI" / "BOOT"
    cli_rs = ROOT / "build-sel4-test" / "rootserver-cli.elf"
    if cli_rs.exists():
        shutil.copy2(cli_rs, boot_dir / "RECOVERY.ELF")
    else:
        shutil.copy2(boot_dir / "rootserver.elf", boot_dir / "RECOVERY.ELF")
    if with_flag:
        (boot_dir / "RECOVERY.FLAG").write_text("1\n", encoding="utf-8")
    if log_path.exists():
        log_path.unlink()

    cmd = [
        get_qemu_bin(),
        "-machine", "q35",
        "-m", "256M",
        "-smp", "1",
        "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
        "-drive", f"file=fat:rw:{REC_ESP},format=raw,media=disk",
        "-serial", f"file:{log_path}",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
    ]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok = False
    try:
        while time.monotonic() - t0 < timeout_s:
            time.sleep(0.4)
            if log_path.exists():
                txt = log_path.read_text(encoding="utf-8", errors="replace")
                if all(m in txt for m in wait_markers):
                    ok = True
                    break
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
    elapsed = round(time.monotonic() - t0, 2)
    txt = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    return ok, elapsed, txt


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rec_log = OUT_DIR / "recovery_boot.serial.log"
    norm_log = OUT_DIR / "normal_boot_ctrl.serial.log"

    rec_ok, dt_rec, rec_txt = run_esp(
        True,
        rec_log,
        ["RECOVERY MODE requested via RECOVERY.FLAG -> loading RECOVERY.ELF", "Dropping to event dispatch"],
    )
    norm_ok, dt_norm, norm_txt = run_esp(
        False,
        norm_log,
        ["Dropping to event dispatch"],
    )
    norm_clean = norm_ok and ("RECOVERY MODE requested via RECOVERY.FLAG" not in norm_txt)
    all_ok = rec_ok and norm_clean
    status = "REAL-PROVEN" if all_ok else "NOT-WORKING"

    doc = {
        "gate": "G-Q15-RECOVERY-ENTRY",
        "status": status,
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "recovery_flag_boot_ok": rec_ok,
        "recovery_elapsed_s": dt_rec,
        "normal_control_no_recovery": norm_clean,
        "normal_elapsed_s": dt_norm,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    (OUT_DIR / "recovery_result.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(doc, indent=2))
    if all_ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
