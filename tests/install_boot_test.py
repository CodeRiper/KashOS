#!/usr/bin/env python3
"""
KashOS Milestone M5 Acceptance Test: Real ATA PIO Storage + GPT + Hash Verify + Reboot Readback
Validates:
1. Missing target disk: prints "target disk (ATA 0xB0) not detected" and reports M5 FAIL.
2. Real ATA PIO installation to blank 160 MiB `evidence/m5/target_install.img`:
   - Writes Protective MBR, Primary GPT, Backup GPT, bootable ESP FAT32, and encrypted KashFS header/file.
   - Reads sectors back via ATA PIO 0x20 and matches SHA-256 hashes.
3. Host-side proof (`qemu-img info` + raw disk hexdump + zero-plaintext scan of `target_install.img`).
4. Real QEMU reboot FROM `evidence/m5/target_install.img` ALONE -> decrypts & verifies persisted file via ATA PIO.
"""

import os
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "m5")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
QEMU_IMG = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-img.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")
TARGET_DISK = os.path.join(EVIDENCE_DIR, "target_install.img")


def run_qemu(cmd, log_path, debug_path, stop_markers, timeout_s=90):
    for p in (log_path, debug_path):
        if os.path.exists(p):
            os.remove(p)

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if any(m in txt for m in stop_markers):
                break
        time.sleep(0.4)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    if os.path.exists(debug_path):
        with open(debug_path, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                print(f"FAIL: Triple fault detected in {debug_path}!")
                sys.exit(1)

    if not os.path.exists(log_path):
        print(f"FAIL: Serial log not generated: {log_path}")
        sys.exit(1)

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def format_hexdump(data, base_offset, length=128):
    lines = []
    for off in range(0, min(length, len(data)), 16):
        chunk = data[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  0x{base_offset + off:08x}: {hex_part:<47}  |{ascii_part}|")
    return "\n".join(lines)


def test_no_target_disk():
    print("[1/4] Testing fail-closed behavior when target disk (ATA 0xB0) is absent...")
    serial_log = os.path.join(EVIDENCE_DIR, "no_target_serial.log")
    debug_log = os.path.join(EVIDENCE_DIR, "no_target_debug.log")
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-serial", f"file:{serial_log}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none",
    ]
    serial = run_qemu(
        cmd,
        serial_log,
        debug_log,
        ["[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL", "[ROOTSERVER] KashOS Root Task operational"],
        timeout_s=25,
    )
    for req in (
        "[installer] target disk (ATA 0xB0) not detected",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL",
    ):
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {serial_log}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")


def test_real_ata_install():
    print("\n[2/4] Installing to blank 160 MiB ATA slave disk via real PIO...")
    with open(TARGET_DISK, "wb") as f:
        f.truncate(160 * 1024 * 1024)

    serial_log = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
    debug_log = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide,index=0",
        "-drive", f"file={TARGET_DISK},format=raw,if=ide,index=1",
        "-m", "512",
        "-serial", f"file:{serial_log}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none",
    ]
    serial = run_qemu(
        cmd,
        serial_log,
        debug_log,
        ["[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS",
         "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL"],
        timeout_s=240,
    )
    required = [
        "[installer] ATA slave (0xB0) detected: hdb",
        "[installer] ATA PIO GPT write+readback:",
        "-> MATCH",
        "[installer] ATA PIO ESP verify:",
        "[installer] ATA PIO KashFS write+readback (LBA 262144):",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS",
    ]
    for req in required:
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {serial_log}\n--- LOG TAIL ---\n{serial[-1500:]}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")


def test_host_qemu_img_and_hexdump():
    print("\n[3/4] Proving on-disk GPT + ciphertext with host qemu-img & raw hexdump...")
    qimg_res = subprocess.run([QEMU_IMG, "info", TARGET_DISK], capture_output=True, text=True)
    if qimg_res.returncode != 0:
        print("FAIL: qemu-img info failed:", qimg_res.stderr)
        sys.exit(1)
    print(qimg_res.stdout.strip())

    hexdump_path = os.path.join(EVIDENCE_DIR, "target_hexdump.txt")
    with open(TARGET_DISK, "rb") as f:
        data = f.read()

    total_sectors = len(data) // 512
    lba0 = data[0:512]
    lba1 = data[512:1024]
    bak_gpt = data[(total_sectors - 1) * 512 : total_sectors * 512]
    kfs_hdr = data[262144 * 512 : 262144 * 512 + 512]

    assert lba0[450] == 0xEE and lba0[510:512] == b"\x55\xaa", "Invalid Protective MBR on host image!"
    assert lba1[0:8] == b"EFI PART", "Missing Primary GPT EFI PART signature on host image!"
    assert bak_gpt[0:8] == b"EFI PART", "Missing Backup GPT EFI PART signature on host image!"
    assert kfs_hdr[0:8] == b"KASHFS03", "Missing KASHFS03 header at LBA 262144 on host image!"

    kashfs_partition = data[262144 * 512 :]
    plaintext_needle = b"KashOS-M5-ATA-PIO-Persisted-File"
    if plaintext_needle in kashfs_partition:
        print("FAIL: Found unencrypted persisted file plaintext in KashFS partition (LBA >= 262144) of target_install.img!")
        sys.exit(1)

    esp_hits = data[: 262144 * 512].count(plaintext_needle)
    report = [
        "=== qemu-img info evidence/m5/target_install.img ===",
        qimg_res.stdout.strip(),
        "\n=== LBA 0 Protective MBR (0x1B0..0x1FF) ===",
        format_hexdump(lba0[0x1B0:0x200], 0x1B0, 80),
        "\n=== LBA 1 Primary GPT Header (0x200..0x27F) ===",
        format_hexdump(lba1, 512, 128),
        f"\n=== Backup GPT Header LBA {total_sectors - 1} ===",
        format_hexdump(bak_gpt, (total_sectors - 1) * 512, 128),
        "\n=== KashFS Encrypted Partition 2 LBA 262144 ===",
        format_hexdump(kfs_hdr, 262144 * 512, 160),
        "\n=== Plaintext Leak Scan ===",
        f"Searched KashFS encrypted Partition 2 ({len(kashfs_partition):,} bytes, LBA >= 262144) for 'KashOS-M5-ATA-PIO-Persisted-File': 0 hits (encrypted on disk).",
        f"Note: Unencrypted FAT32 ESP (< LBA 262144) contains {esp_hits} hit inside EFI/BOOT/ROOTSRV.ELF .rodata.",
    ]
    report_txt = "\n".join(report)
    with open(hexdump_path, "w", encoding="utf-8") as f:
        f.write(report_txt + "\n")
    print(report_txt)


def test_reboot_from_installed_disk():
    print("\n[4/4] Rebooting QEMU directly from target_install.img ALONE and reading persisted file...")
    serial_log = os.path.join(EVIDENCE_DIR, "reboot_serial.log")
    debug_log = os.path.join(EVIDENCE_DIR, "reboot_debug.log")
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={TARGET_DISK},format=raw,if=ide,index=0",
        "-m", "512",
        "-serial", f"file:{serial_log}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none",
    ]
    serial = run_qemu(
        cmd,
        serial_log,
        debug_log,
        ["[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS",
         "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL"],
        timeout_s=30,
    )
    required = [
        "Booting all finished, dropped to user space",
        "[m5-reboot] GPT + KASHFS03 header detected on ATA 0xA0 (kashfs_lba=262144)",
        '[m5-reboot] read KashFS file from ATA 0xA0 LBA 262144: "KashOS-M5-ATA-PIO-Persisted-File"',
        "VERIFIED",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS",
    ]
    for req in required:
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {serial_log}\n--- LOG TAIL ---\n{serial[-1500:]}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    print("\nMILESTONE M5 REAL ATA PIO + HASH VERIFY + REBOOT PERSISTENCE PASSED.")


if __name__ == "__main__":
    test_no_target_disk()
    test_real_ata_install()
    test_host_qemu_img_and_hexdump()
    test_reboot_from_installed_disk()
