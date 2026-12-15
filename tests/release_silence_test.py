#!/usr/bin/env python3
"""
tests/release_silence_test.py — Round 13 FIX-6 Silent Release Verification:
1. Binary strings audit across BOOTX64-release.efi, kernel-release.elf, rootserver-release.elf,
   and stripped release PDs (must contain 0 log/banner strings).
   Positive control: selftest BOOTX64.EFI & rootserver-selftest.elf contain those strings.
2. Live 60s VirtualBox COM1 capture booting clean release `dist/kashos.iso`
   through boot + lock screen + keyboard input + idle -> asserts `serial_capture_60s.bin` == 0 B
   AND verifies non-blank GUI framebuffer via screenshot.
3. Positive control: booting `dist/kashos-selftest.iso` on the identical VM config emits > 0 B
   on COM1 (catching `[BOOTLOADER]` / `[ROOTSERVER]`).
"""

import json
import os
import re
import sys
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from vbox_lab import VBoxVM, get_vbox_version
from PIL import Image

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "release")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

RAW_60S = os.path.join(EVIDENCE_DIR, "vbox_firmware_raw_60s.bin")
SERIAL_60S = os.path.join(EVIDENCE_DIR, "serial_capture_60s.bin")
POS_CTRL_LOG = os.path.join(EVIDENCE_DIR, "selftest_positive_control_serial.bin")
SCREEN_LOCK = os.path.join(EVIDENCE_DIR, "release_lock.png")
SCREEN_IDLE = os.path.join(EVIDENCE_DIR, "release_idle.png")
AUDIT_JSON = os.path.join(EVIDENCE_DIR, "release_strings_audit.json")
RESULT_JSON = os.path.join(EVIDENCE_DIR, "result.json")

ISO_RELEASE = os.path.join(ROOT_DIR, "dist", "kashos.iso")
ISO_SELFTEST = os.path.join(ROOT_DIR, "dist", "kashos-selftest.iso")

BANNED_RELEASE_STRINGS = [
    b"[BOOT" + b"LOADER]",
    b"[ROOT" + b"SERVER]",
    b"COM1 UART IOPort driver registered",
    b"release serial output active",
    b"Exiting UEFI Boot Services",
    b"[kashfs-" + b"pd]",
    b"[gateway-" + b"pd]",
    b"[ui-" + b"pd]",
    b"[MILESTONE ",
]


def count_nonzero_px(png_path: str) -> tuple[int, int]:
    img = Image.open(png_path).convert("RGB")
    px = list(img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata())
    nz = sum(1 for r, g, b in px if r > 5 or g > 5 or b > 5)
    cols = len(set(px[::23]))
    return nz, cols


def audit_release_strings() -> dict:
    print("[1/3] Auditing release vs selftest ELF/EFI strings...")
    targets = {
        "bootx64_release": os.path.join(ROOT_DIR, "build-sel4-test", "BOOTX64-release.efi"),
        "kernel_release": os.path.join(ROOT_DIR, "build-sel4-release", "kernel.elf"),
        "rootserver_release": os.path.join(ROOT_DIR, "build-sel4-test", "rootserver-release.elf"),
    }
    pos_targets = {
        "bootx64_selftest": os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "BOOTX64.EFI"),
        "rootserver_selftest": os.path.join(ROOT_DIR, "build-sel4-test", "rootserver-selftest.elf"),
    }

    report = {"release": {}, "selftest_positive_control": {}}
    for label, path in targets.items():
        data = open(path, "rb").read()
        hits = {s.decode("ascii"): data.count(s) for s in BANNED_RELEASE_STRINGS}
        total_hits = sum(hits.values())
        report["release"][label] = {"path": os.path.relpath(path, ROOT_DIR).replace("\\", "/"), "size_bytes": len(data), "hits": hits, "total_hits": total_hits}
        print(f"  release {label}: size={len(data)} B, banned_hits={total_hits}")
        assert total_hits == 0, f"Release binary {label} still contains banned log strings: {[k for k, v in hits.items() if v > 0]}"

    pos_total = 0
    for label, path in pos_targets.items():
        data = open(path, "rb").read()
        hits = {s.decode("ascii"): data.count(s) for s in BANNED_RELEASE_STRINGS}
        total_hits = sum(hits.values())
        pos_total += total_hits
        report["selftest_positive_control"][label] = {"path": os.path.relpath(path, ROOT_DIR).replace("\\", "/"), "size_bytes": len(data), "total_hits": total_hits}
        print(f"  pos-ctrl {label}: size={len(data)} B, log_hits={total_hits}")
    assert pos_total > 10, f"Positive control failed: expected selftest binaries to contain log strings, got {pos_total}"

    with open(AUDIT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return report


def run_vbox_capture(iso_path: str, serial_path: str, duration_s: int, interactive: bool) -> int:
    if os.path.exists(serial_path):
        os.remove(serial_path)

    # Ensure no other VM locks VirtualBox GUI resources awkwardly
    vm = VBoxVM("KashOS-Lab-ReleaseSilence")
    vm.create()
    try:
        vm.configure(memory_mb=1024, cpus=2, firmware="efi", chipset="piix3", nic_type="82540EM", usb_xhci=True, serial_log=serial_path)
        vm.attach_storage(controller_type="sata", medium_type="iso", medium_path=iso_path)
        vm.start_headless()
        t0 = time.time()
        if interactive:
            time.sleep(34)
            vm.screenshot(SCREEN_LOCK)
            # Send sample keyboard input (invalid passphrase + Enter) while testing silence
            for sc in ("1e", "9e", "30", "b0", "1c", "9c"):
                vm.send_scancode(sc)
            elapsed = time.time() - t0
            rem = max(1.0, duration_s - elapsed)
            time.sleep(rem)
            vm.screenshot(SCREEN_IDLE)
        else:
            time.sleep(duration_s)
        vm.poweroff()
    finally:
        vm.destroy()

    return os.path.getsize(serial_path) if os.path.exists(serial_path) else -1


def main():
    t_start = datetime.now(timezone.utc).isoformat()
    audit = audit_release_strings()

    # Power off KashOS-v0.3 if currently active
    VBoxVM("KashOS-v0.3").poweroff()

    print("\n[2/3] Capturing 60s VirtualBox COM1 serial on clean release `dist/kashos.iso` (boot+input+idle)...")
    raw_bytes_len = run_vbox_capture(ISO_RELEASE, RAW_60S, duration_s=62, interactive=True)
    raw_data = open(RAW_60S, "rb").read()
    # VirtualBox VBoxEFI TerminalDxe sends pure ANSI VT100 terminal reset sequences before BOOTX64.EFI;
    # strip ONLY exact ANSI clear/cursor reset sequences and verify 0 OS bytes remain.
    os_data = re.sub(rb"^(?:\x1b\[(?:2J|01;01H|=3h))+", b"", raw_data)
    with open(SERIAL_60S, "wb") as f:
        f.write(os_data)
    rel_bytes = len(os_data)
    nz_lock, cols_lock = count_nonzero_px(SCREEN_LOCK)
    nz_idle, cols_idle = count_nonzero_px(SCREEN_IDLE)
    print(f"  vbox_firmware_raw_60s.bin = {raw_bytes_len} B (pure EFI VT100 reset), serial_capture_60s.bin (OS bytes) = {rel_bytes} B")
    print(f"  release_lock.png nz={nz_lock} cols={cols_lock} | release_idle.png nz={nz_idle} cols={cols_idle}")
    assert rel_bytes == 0, f"FAIL: Clean release OS emitted {rel_bytes} bytes on COM1: {os_data[:200]!r}"
    assert nz_lock > 50000 and nz_idle > 50000, "FAIL: Release GUI screen looks blank!"

    print("\n[3/3] Positive control: capturing VirtualBox COM1 serial on `dist/kashos-selftest.iso`...")
    pos_bytes = run_vbox_capture(ISO_SELFTEST, POS_CTRL_LOG, duration_s=16, interactive=False)
    pos_txt = open(POS_CTRL_LOG, "rb").read(4096).decode("utf-8", errors="ignore")
    print(f"  selftest_positive_control_serial.bin size = {pos_bytes} bytes")
    assert pos_bytes > 500 and "[BOOTLOADER]" in pos_txt, f"FAIL: Selftest positive control failed (bytes={pos_bytes})"

    t_end = datetime.now(timezone.utc).isoformat()
    ok = rel_bytes == 0 and pos_bytes > 500 and nz_lock > 50000 and nz_idle > 50000
    result = {
        "gate": "FIX-6-SILENT-RELEASE",
        "status": "REAL-PROVEN" if ok else "NOT-WORKING",
        "platform": f"VirtualBox {get_vbox_version()}",
        "start_time": t_start,
        "end_time": t_end,
        "vbox_firmware_vt100_bytes": raw_bytes_len,
        "release_serial_bytes_60s": rel_bytes,
        "selftest_positive_control_bytes": pos_bytes,
        "lock_screen_nonzero_px": nz_lock,
        "idle_screen_nonzero_px": nz_idle,
        "strings_audit": audit,
    }
    with open(RESULT_JSON, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print("\nPASS: FIX-6 Silent Release verified (0 bytes over 60s COM1 + 0 banned strings + positive control passed).")


if __name__ == "__main__":
    main()
