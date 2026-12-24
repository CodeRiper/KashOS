#!/usr/bin/env python3
"""
tools/q3_lazy_kapp_gate.py — Q3 Real Lazy Disk-Backed `.kapp` Loading Gate + Tampered-Disk Positive Control.

Verifies:
1. Stripped `rootserver-selftest.elf` with `lazy-kapp` saves ~3 MiB vs legacy embedded `.kapp` (`8,509,672 B`).
2. `evidence/apps/click_dock_serial.log` shows ALL 9 Dock app badges (10,11,12,13,15,16,17,18,19) loaded
   on-demand from `KAPPPAK1` at LBA `200000+` via `storage-pd`.
3. Positive control: copies `kashos-uefi.img` to a temp image, flips 1 byte inside `terminal_app.kapp`
   at LBA `200001`, boots QEMU, and asserts `[kapp-sign] valid_signed=false` + REFUSED launch for badge=10.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

EV_DIR = ROOT / "evidence" / "q3"
IMG = ROOT / "kashos-uefi.img"
DOCK_LOG = ROOT / "evidence" / "apps" / "click_dock_serial.log"
EXPECTED_BADGES = [10, 11, 12, 13, 15, 16, 17, 18, 19]


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    rs_sz = (ROOT / "build-sel4-test" / "rootserver-selftest.elf").stat().st_size
    dock_txt = DOCK_LOG.read_text(encoding="utf-8", errors="replace") if DOCK_LOG.exists() else ""
    seen_badges = sorted({int(m) for m in re.findall(r"\[kapp-lazy\] loaded badge=(\d+) bytes=\d+ from LBA=\d+ \(disk\)", dock_txt)})
    all_9_lazy = all(b in seen_badges for b in EXPECTED_BADGES)

    # Positive control: flip 1 byte inside terminal_app.kapp at LBA 200001 (offset +1000) in temp disk image
    tmp_dir = Path(tempfile.mkdtemp(prefix="q3_tamper_"))
    tampered_img = tmp_dir / "tampered.img"
    shutil.copy2(IMG, tampered_img)
    with tampered_img.open("r+b") as f:
        f.seek(200001 * 512 + 1000)
        b0 = f.read(1)
        f.seek(200001 * 512 + 1000)
        f.write(bytes([b0[0] ^ 0x5A]))

    slog = EV_DIR / "lazy_kapp_tamper_ctrl.serial.log"
    if slog.exists():
        slog.unlink()
    cmd = [
        get_qemu_bin(), "-machine", "q35", "-m", "512M", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
        "-drive", f"format=raw,file={tampered_img}",
        "-serial", f"file:{slog}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.monotonic()
        while time.monotonic() - t0 < 65.0:
            if slog.exists():
                t = slog.read_text(encoding="utf-8", errors="replace")
                if "Dropping to event dispatch" in t:
                    break
            time.sleep(0.4)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    t_txt = slog.read_text(encoding="utf-8", errors="replace") if slog.exists() else ""
    tamper_sign_fail = "[kapp-sign] valid_signed=false" in t_txt
    tamper_refused = "REFUSED bundle badge=10" in t_txt
    pc_ok = tamper_sign_fail and tamper_refused

    saved_bytes = 8509672 - rs_sz
    ok = all_9_lazy and pc_ok and saved_bytes > 2_500_000
    res = {
        "gate": "G-LAZY-KAPP",
        "status": "REAL-PROVEN" if ok else "REAL-UNPROVEN",
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "rootserver_embedded_bytes": 8509672,
        "rootserver_lazy_bytes": rs_sz,
        "rootserver_saved_bytes": saved_bytes,
        "lazy_badges_seen": seen_badges,
        "all_9_apps_loaded_from_disk": all_9_lazy,
        "positive_control_tampered_disk": {
            "flipped_lba": 200001,
            "flipped_offset": 1000,
            "valid_signed_false": tamper_sign_fail,
            "refused_badge_10": tamper_refused,
            "detected": pc_ok,
        },
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    (EV_DIR / "lazy_kapp_result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    if ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
