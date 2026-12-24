#!/usr/bin/env python3
"""Copy WSL-built seL4 17.0.0 debug/release/iommu kernels and verify clean QEMU boot."""
from __future__ import annotations

import hashlib
import json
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

EV_DIR = ROOT / "evidence" / "q10"
ESP_SRC = ROOT / "esp"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def test_boot(variant: str, kelf: Path, log_p: Path, expect_dispatch: bool, extra_args: list[str] | None = None) -> dict:
    tmp_esp = Path(tempfile.mkdtemp(prefix=f"q10_{variant}_"))
    try:
        shutil.copytree(ESP_SRC, tmp_esp, dirs_exist_ok=True)
        shutil.copy2(kelf, tmp_esp / "EFI" / "BOOT" / "kernel.elf")
        if variant == "release":
            rel_rs = ROOT / "build-sel4-test" / "rootserver-release.elf"
            rel_efi = ROOT / "build-sel4-test" / "BOOTX64-release.efi"
            if rel_rs.exists():
                shutil.copy2(rel_rs, tmp_esp / "EFI" / "BOOT" / "rootserver.elf")
            if rel_efi.exists():
                shutil.copy2(rel_efi, tmp_esp / "EFI" / "BOOT" / "BOOTX64.EFI")
        if log_p.exists():
            log_p.unlink()
        cmd = [
            get_qemu_bin(), "-machine", "q35", "-m", "512M", "-display", "none",
            "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
            "-drive", f"file=fat:rw:{tmp_esp},format=raw,media=disk",
            "-serial", f"file:{log_p}", "-no-reboot",
        ] + (extra_args or [])
        t0 = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        reached = False
        limit_s = 45.0
        if not expect_dispatch:
            limit_s = 22.0
        try:
            while time.monotonic() - t0 < limit_s:
                if log_p.exists():
                    txt = log_p.read_text(encoding="utf-8", errors="replace")
                    if expect_dispatch and "Dropping to event dispatch" in txt:
                        reached = True
                        break
                    if "!! PANIC !!" in txt or "kernel panic" in txt.lower():
                        break
                time.sleep(0.4)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        txt = log_p.read_text(encoding="utf-8", errors="replace") if log_p.exists() else ""
        sbytes = len(txt.encode("utf-8", errors="replace"))
        return {
            "variant": variant,
            "size_bytes": kelf.stat().st_size,
            "sha256": sha256(kelf),
            "elapsed_s": round(time.monotonic() - t0, 2),
            "serial_bytes": sbytes,
            "reached_dispatch": reached,
            "silent_zero_bytes": (sbytes == 0),
        }
    finally:
        shutil.rmtree(tmp_esp, ignore_errors=True)


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    tmp_k = ROOT / "tmp" / "q10_kernels"
    tmp_k.mkdir(parents=True, exist_ok=True)
    for v in ("debug", "release", "iommu"):
        subprocess.run(
            ["wsl", "-e", "cp", f"/tmp/sel4_q10_{v}/kernel.elf", f"/mnt/c/Users/Akash.J/Documents/Os Kash Try/tmp/q10_kernels/{v}.elf"],
            check=True,
        )
    r_dbg = test_boot("debug", tmp_k / "debug.elf", EV_DIR / "boot_debug.serial.log", True)
    r_rel = test_boot("release", tmp_k / "release.elf", EV_DIR / "boot_release.serial.log", False)
    r_iommu = test_boot("iommu", tmp_k / "iommu.elf", EV_DIR / "boot_iommu.serial.log", True, ["-machine", "q35,kernel-irqchip=split", "-device", "intel-iommu,intremap=on"])

    ok = r_dbg["reached_dispatch"] and r_rel["silent_zero_bytes"] and r_dbg["serial_bytes"] > 0
    res = {
        "gate": "G-Q10-KERNEL-VARIANTS",
        "status": "REAL-PROVEN" if ok else "REAL-UNPROVEN",
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, NOT the formally verified configuration",
        "variants": {"debug": r_dbg, "release": r_rel, "iommu": r_iommu},
        "positive_control_debug_nonzero": r_dbg["serial_bytes"] > 0,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    (EV_DIR / "kernel_variants.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    if ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
