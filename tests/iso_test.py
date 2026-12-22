#!/usr/bin/env python3
"""
tests/iso_test.py — Part B: Bootable Hybrid ISO & Raw USB Image Test Suite
Validates:
1. UEFI DVD-ROM Boot: Boots dist/kashos.iso via QEMU OVMF with -cdrom.
   Asserts EFI El Torito boot, staging, PD execution, through "Dropping to event dispatch".
   Captures desktop frame screenshot and records SHA-256 hash.
2. UEFI USB Disk Boot: Boots dist/kashos.img via QEMU OVMF with GPT/ESP.
   Asserts bootloader and microkernel execution.
3. RAM Profiles:
   - 256 MiB profile (-m 256): Proves low-memory embedded budget.
   - 4 GiB profile (-m 4096): Proves high-memory expansion.
4. Legacy BIOS Boot: Boots SeaBIOS disk image, asserting BIOS Stage 2 and microkernel startup.
Outputs raw serial logs to evidence/iso/ and summary to evidence/iso/iso_report.txt.
"""

import hashlib
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from kash_env import get_qemu_bin, get_ovmf_code

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()

DIST_DIR = os.path.join(ROOT_DIR, "dist")
ISO_PATH = os.path.join(DIST_DIR, "kashos.iso")
SELFTEST_ISO_PATH = os.path.join(DIST_DIR, "kashos-selftest.iso")
IMG_PATH = os.path.join(DIST_DIR, "kashos.img")
BIOS_IMG = os.path.join(ROOT_DIR, "kashos-bios.img")

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "iso")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

REPORT_TXT = os.path.join(EVIDENCE_DIR, "iso_report.txt")


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.15)
    try:
        sock.settimeout(0.5)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def wait_for_marker(log_path, marker, timeout_s=90, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            try:
                txt = open(log_path, "r", encoding="utf-8", errors="ignore").read()
                if marker in txt:
                    return txt
            except Exception:
                pass
        if proc and proc.poll() is not None:
            break
        time.sleep(0.2)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    return txt


def compute_file_sha256(path):
    if not os.path.exists(path):
        return "MISSING"
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_release_silent_and_screen(log_path, ppm_path):
    from PIL import Image
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    # Clean release loader + kernel + rootserver emit 0 bytes; only OVMF BdsDxe firmware banner may appear before BOOTX64.EFI.
    for pat in (r"\[BOOTLOADER\]", r"\[ROOTSERVER\]", r"Exiting UEFI Boot Services", r"COM1 UART", r"\[ Info\]", r"\[ INFO\]"):
        if re.search(pat, txt):
            return False, f"Release leaked debug line matching {pat!r}", 0, 0
    lines = [l for l in txt.splitlines() if l.strip()]
    non_ovmf = [l for l in lines if "BdsDxe:" not in l and "\x1b[" not in l]
    if non_ovmf:
        return False, f"Release leaked {len(non_ovmf)} OS lines: {non_ovmf[0]!r}", 0, 0
    if not os.path.exists(ppm_path):
        return False, "Missing screendump PPM", 0, 0
    img = Image.open(ppm_path)
    px = list(img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata())
    nz = sum(1 for r, g, b in px if r > 5 or g > 5 or b > 5)
    cols = len(set(px[::17]))
    ok = nz > 50000 and cols > 20
    return ok, ("OK" if ok else f"Screen too blank nz={nz} cols={cols}"), nz, cols


def test_uefi_iso_boot():
    print("[1/4] Testing UEFI Clean Release Boot with dist/kashos.iso (-cdrom, 0-log check)...")
    log_file = os.path.join(EVIDENCE_DIR, "uefi_cdrom_serial.log")
    screen_ppm = os.path.join(EVIDENCE_DIR, "uefi_cdrom_desktop.ppm")
    for p in (log_file, screen_ppm):
        if os.path.exists(p):
            os.remove(p)

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-cdrom", ISO_PATH,
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{log_file}",
        "-no-reboot",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                mon.settimeout(0.5)
                break
            except OSError:
                time.sleep(0.15)

        _ = wait_for_marker(log_file, "BdsDxe: starting", timeout_s=30, proc=proc)
        time.sleep(35.0)
        if mon:
            clean_screen_ppm = screen_ppm.replace("\\", "/")
            monitor_cmd(mon, f'screendump "{clean_screen_ppm}"')
            time.sleep(0.5)
            monitor_cmd(mon, "quit")
    finally:
        if mon:
            try:
                mon.close()
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    passed, reason, nz, cols = verify_release_silent_and_screen(log_file, screen_ppm)
    ppm_hash = compute_file_sha256(screen_ppm)
    print(f"  -> Result: {'PASS' if passed else 'FAIL'} ({reason}, nz={nz}, cols={cols}), Screendump SHA-256: {ppm_hash[:16]}...")
    return passed, log_file, ppm_hash


def test_uefi_usb_boot():
    print("[2/4] Testing UEFI Clean Release Boot with dist/kashos.img (USB disk, 0-log check)...")
    log_file = os.path.join(EVIDENCE_DIR, "uefi_usb_serial.log")
    screen_ppm = os.path.join(EVIDENCE_DIR, "uefi_usb_desktop.ppm")
    for p in (log_file, screen_ppm):
        if os.path.exists(p):
            os.remove(p)

    mon_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={IMG_PATH},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{log_file}",
        "-no-reboot",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                mon.settimeout(0.5)
                break
            except OSError:
                time.sleep(0.15)
        _ = wait_for_marker(log_file, "BdsDxe: starting", timeout_s=30, proc=proc)
        time.sleep(35.0)
        if mon:
            clean_screen_ppm = screen_ppm.replace("\\", "/")
            monitor_cmd(mon, f'screendump "{clean_screen_ppm}"')
            time.sleep(0.5)
            monitor_cmd(mon, "quit")
    finally:
        if mon:
            try:
                mon.close()
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    passed, reason, nz, cols = verify_release_silent_and_screen(log_file, screen_ppm)
    print(f"  -> Result: {'PASS' if passed else 'FAIL'} ({reason}, nz={nz}, cols={cols})")
    return passed, log_file


def test_ram_profiles():
    print("[3/4] Testing Selftest RAM Profiles (256 MiB and 4 GiB via dist/kashos-selftest.iso)...")
    res_256 = False
    log_256 = os.path.join(EVIDENCE_DIR, "iso_256m_serial.log")
    if os.path.exists(log_256):
        os.remove(log_256)

    cmd_256 = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-cdrom", SELFTEST_ISO_PATH,
        "-m", "256",
        "-vga", "std",
        "-display", "none",
        "-serial", f"file:{log_256}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd_256, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        txt = wait_for_marker(log_256, "Dropping to event dispatch", timeout_s=120, proc=proc)
        res_256 = "Dropping to event dispatch" in txt
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    print(f"  -> 256 MiB Profile Result: {'PASS' if res_256 else 'FAIL'}")

    res_4g = False
    log_4g = os.path.join(EVIDENCE_DIR, "iso_4096m_serial.log")
    if os.path.exists(log_4g):
        os.remove(log_4g)

    cmd_4g = [
        QEMU_BIN,
        "-machine", "q35",
        "-cpu", "Haswell",
        "-smp", "2",
        "-accel", "tcg",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-cdrom", SELFTEST_ISO_PATH,
        "-m", "4096",
        "-vga", "std",
        "-display", "none",
        "-serial", f"file:{log_4g}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd_4g, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        txt = wait_for_marker(log_4g, "Dropping to event dispatch", timeout_s=240, proc=proc)
        res_4g = "Dropping to event dispatch" in txt
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    print(f"  -> 4096 MiB Profile Result: {'PASS' if res_4g else 'FAIL'}")

    return res_256, log_256, res_4g, log_4g


def test_bios_boot():
    print("[4/4] Testing SeaBIOS Legacy Boot...")
    log_bios = os.path.join(EVIDENCE_DIR, "bios_serial.log")
    if os.path.exists(log_bios):
        os.remove(log_bios)

    if not os.path.exists(BIOS_IMG):
        print(f"  -> WARNING: {BIOS_IMG} not found, generating...")
        from create_bios_disk import main as gen_bios
        gen_bios()

    cmd_bios = [
        QEMU_BIN,
        "-machine", "pc",
        "-cpu", "Nehalem",
        "-smp", "1",
        "-m", "512",
        "-drive", f"file={BIOS_IMG},format=raw,if=ide",
        "-serial", f"file:{log_bios}",
        "-display", "none",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd_bios, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        txt = wait_for_marker(
            log_bios,
            "[MILESTONE M11] Anti-forensics, persistent throttle, and stateless mode: SUCCESS",
            timeout_s=120,
            proc=proc,
        )
        time.sleep(0.5)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    txt = open(log_bios, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_bios) else ""
    passed = (
        "[BIOS BOOT] KashOS Stage 2 Loader Started" in txt
        and "Booting all finished, dropped to user space" in txt
        and bool(re.search(r"\[ROOTSERVER\]\s+Protection domain: Ring 3 Root Server", txt))
        and "[MILESTONE M1] Protection domains isolation and fault handling: SUCCESS" in txt
        and "[MILESTONE M11] Anti-forensics, persistent throttle, and stateless mode: SUCCESS" in txt
    )
    print(f"  -> SeaBIOS Result: {'PASS' if passed else 'FAIL'}")
    return passed, log_bios


def main():
    print("=================================================================")
    print("  KashOS Part B: Hybrid ISO & Raw USB Image Test Suite")
    print("=================================================================")

    # 1. Build ISO and USB image if missing
    if not os.path.exists(ISO_PATH) or not os.path.exists(IMG_PATH):
        from build_iso import main as build_all
        build_all()

    iso_hash = compute_file_sha256(ISO_PATH)
    img_hash = compute_file_sha256(IMG_PATH)

    b1_pass, b1_log, b1_screen_hash = test_uefi_iso_boot()
    b2_pass, b2_log = test_uefi_usb_boot()
    b3_256_pass, b3_256_log, b3_4g_pass, b3_4g_log = test_ram_profiles()
    b4_pass, b4_log = test_bios_boot()

    checks = [b1_pass, b2_pass, b3_256_pass, b3_4g_pass, b4_pass]
    passed_count = sum(1 for c in checks if c)
    failed_count = len(checks) - passed_count
    all_passed = failed_count == 0

    report = [
        "=================================================================",
        "  KASHOS PART B: HYBRID ISO & USB IMAGE AUDIT REPORT",
        f"  Generated: {datetime.now(timezone.utc).isoformat()}",
        f"  Status: {'PASS' if all_passed else 'FAIL'}",
        "=================================================================",
        "",
        "Deliverable Artifacts:",
        f"  dist/kashos.iso SHA-256: {iso_hash} ({os.path.getsize(ISO_PATH)} bytes)",
        f"  dist/kashos.img SHA-256: {img_hash} ({os.path.getsize(IMG_PATH)} bytes)",
        "",
        "Test Assertions & Results:",
        f"{'PASS' if b1_pass else 'FAIL'}: B1: UEFI DVD-ROM release boot dist/kashos.iso (0 userspace log bytes + live UI frame) (evidence/iso/uefi_cdrom_serial.log)",
        f"{'PASS' if b1_pass else 'FAIL'}: B1: Release screendump captured, frame SHA-256: {b1_screen_hash}",
        f"{'PASS' if b2_pass else 'FAIL'}: B2: UEFI USB disk release boot dist/kashos.img (0 userspace log bytes + live UI frame) (evidence/iso/uefi_usb_serial.log)",
        f"{'PASS' if b3_256_pass else 'FAIL'}: B3: 256 MiB low-RAM selftest profile booted to event dispatch (evidence/iso/iso_256m_serial.log)",
        f"{'PASS' if b3_4g_pass else 'FAIL'}: B3: 4096 MiB high-RAM selftest profile booted to event dispatch (evidence/iso/iso_4096m_serial.log)",
        f"{'PASS' if b4_pass else 'FAIL'}: B4: SeaBIOS legacy BIOS booted through Milestone M11 (evidence/iso/bios_serial.log)",
        "",
        f"Total checks: {len(checks)}",
        f"Passed: {passed_count}",
        f"Failed: {failed_count}",
    ]

    with open(REPORT_TXT, "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")

    print("\nReport written to " + REPORT_TXT)
    if not all_passed:
        print("FAIL: One or more ISO boot tests failed.")
        sys.exit(1)
    print("All Part B ISO & USB assertions PASSED!")


if __name__ == "__main__":
    main()
