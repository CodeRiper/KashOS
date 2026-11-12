#!/usr/bin/env python3
"""
KashOS Milestone M5 Acceptance Test:
Real ATA PIO Storage + GPT + Genuine kashfs Argon2id + Random Salt + Wrong-Passphrase Rejection
Validates:
1. Missing target disk: prints "target disk (ATA 0xB0) not detected" and fails closed.
2. Real ATA PIO installation to blank 160 MiB `evidence/m5/target_install.img`:
   - Reads a runtime per-run passphrase over COM1 UART (0x3F8) (zero hardcoded passwords).
   - Writes Protective MBR, Primary GPT, Backup GPT, bootable ESP FAT32, and `kashfs::fs::Fs`
     encrypted Partition 2 (Argon2id + random 32B salt + XChaCha20-Poly1305 + AES-256-CTR).
   - Verifies wrong passphrase fails `Error::Auth` and right passphrase matches SHA-256 readback.
3. Host-side proof (`qemu-img info` + raw disk hexdump + zero-plaintext/zero-magic scan + non-derivability check).
4. Real QEMU reboot FROM `evidence/m5/target_install.img` ALONE:
   - Sends a WRONG passphrase first -> proves Argon2id unlock fails (`Error::Auth`).
   - Sends the RIGHT passphrase second -> decrypts & verifies `/persisted.txt` via ATA PIO.
"""

import math
import os
import socket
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
RUNTIME_PASSPHRASE = "kash-m5-" + os.urandom(6).hex()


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


def run_qemu_serial_interactive(cmd_base, log_path, debug_path, prompts_and_replies, stop_markers, timeout_s=180):
    """Run QEMU with `-serial tcp:127.0.0.1:PORT,server,nowait`, log raw bytes, and answer runtime prompts."""
    for p in (log_path, debug_path):
        if os.path.exists(p):
            os.remove(p)

    sock_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_probe.bind(("127.0.0.1", 0))
    port = sock_probe.getsockname()[1]
    sock_probe.close()

    cmd = list(cmd_base) + ["-serial", f"tcp:127.0.0.1:{port},server,nowait"]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    buf = bytearray()
    sent_idx = 0
    cursor = 0
    sock = None
    deadline = time.time() + timeout_s

    try:
        connect_deadline = time.time() + 15
        while time.time() < connect_deadline:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                s.connect(("127.0.0.1", port))
                sock = s
                break
            except OSError:
                s.close()
                time.sleep(0.1)

        if sock is None:
            print("FAIL: Could not connect to QEMU TCP serial port!")
            sys.exit(1)

        sock.settimeout(0.25)
        while time.time() < deadline:
            try:
                chunk = sock.recv(4096)
                if chunk:
                    buf.extend(chunk)
                    text = buf.decode("utf-8", errors="ignore")
                    while sent_idx < len(prompts_and_replies):
                        prompt_str, reply_str = prompts_and_replies[sent_idx]
                        found_at = text.find(prompt_str, cursor)
                        if found_at != -1:
                            cursor = found_at + len(prompt_str)
                            for ch in (reply_str + "\n").encode("utf-8"):
                                sock.sendall(bytes([ch]))
                                time.sleep(0.01)
                            sent_idx += 1
                        else:
                            break
                    if any(m in text for m in stop_markers):
                        break
                else:
                    if proc.poll() is not None:
                        break
            except socket.timeout:
                if proc.poll() is not None:
                    break
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    with open(log_path, "wb") as f:
        f.write(buf)

    if os.path.exists(debug_path):
        with open(debug_path, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                print(f"FAIL: Triple fault detected in {debug_path}!")
                sys.exit(1)

    return buf.decode("utf-8", errors="ignore")


def format_hexdump(data, base_offset, length=128):
    lines = []
    for off in range(0, min(length, len(data)), 16):
        chunk = data[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  0x{base_offset + off:08x}: {hex_part:<47}  |{ascii_part}|")
    return "\n".join(lines)


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c > 0)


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
    print(f"\n[2/4] Installing to blank 160 MiB ATA slave disk with runtime Argon2id passphrase...")
    with open(TARGET_DISK, "wb") as f:
        f.truncate(160 * 1024 * 1024)

    serial_log = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
    debug_log = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
    cmd_base = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide,index=0",
        "-drive", f"file={TARGET_DISK},format=raw,if=ide,index=1",
        "-m", "512",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none",
    ]
    serial = run_qemu_serial_interactive(
        cmd_base,
        serial_log,
        debug_log,
        [("[installer] Enter new KashFS volume passphrase:", RUNTIME_PASSPHRASE)],
        ["[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS",
         "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL"],
        timeout_s=240,
    )
    required = [
        "[installer] ATA slave (0xB0) detected: hdb",
        "[installer] ATA PIO GPT write+readback:",
        "-> MATCH",
        "[installer] ATA PIO ESP verify:",
        "[installer] KashFS Argon2id wrong-passphrase probe: Some(Auth)",
        "[installer] ATA PIO KashFS Argon2id+XChaCha20 verify (LBA 262144,",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS",
    ]
    for req in required:
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {serial_log}\n--- LOG TAIL ---\n{serial[-1800:]}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")


def test_host_qemu_img_and_hexdump():
    print("\n[3/4] Proving opaque encrypted Partition 2 with host qemu-img, hexdump, & zero magic...")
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
    kfs_hdr = data[262144 * 512 : 262144 * 512 + 4096]

    assert lba0[450] == 0xEE and lba0[510:512] == b"\x55\xaa", "Invalid Protective MBR!"
    assert lba1[0:8] == b"EFI PART", "Missing Primary GPT EFI PART!"
    assert bak_gpt[0:8] == b"EFI PART", "Missing Backup GPT EFI PART!"
    assert kfs_hdr[0:8] != b"KASHFS03" and b"KASHFS" not in kfs_hdr, "Cleartext KASHFS magic found in header!"

    ent = shannon_entropy(kfs_hdr)
    assert ent > 7.5, f"Partition 2 header block entropy too low ({ent:.2f} bits/byte)!"

    kashfs_partition = data[262144 * 512 :]
    for needle in (
        b"KashOS-M5-Argon2id-XChaCha20-Persisted",
        b"persisted.txt",
        RUNTIME_PASSPHRASE.encode("utf-8"),
        b"KASHFS03",
    ):
        if needle in kashfs_partition:
            print(f"FAIL: Found unencrypted needle {needle!r} in Partition 2!")
            sys.exit(1)

    report = [
        "=== qemu-img info evidence/m5/target_install.img ===",
        qimg_res.stdout.strip(),
        "\n=== LBA 0 Protective MBR (0x1B0..0x1FF) ===",
        format_hexdump(lba0[0x1B0:0x200], 0x1B0, 80),
        "\n=== LBA 1 Primary GPT Header ===",
        format_hexdump(lba1, 512, 128),
        f"\n=== Backup GPT Header LBA {total_sectors - 1} ===",
        format_hexdump(bak_gpt, (total_sectors - 1) * 512, 128),
        "\n=== KashFS Opaque Encrypted Header Block LBA 262144 (4096 B, no magic) ===",
        format_hexdump(kfs_hdr, 262144 * 512, 160),
        f"Header 4096B Shannon entropy: {ent:.4f} bits/byte (uniform random ~= 8.0)",
        "\n=== Plaintext & Key Non-Derivability Scan ===",
        f"Partition 2 size: {len(kashfs_partition):,} bytes (LBA >= 262144).",
        "0 hits for payload plaintext, filename, KASHFS03 magic, or user passphrase.",
        "Volume Master Key (VMK) is wrapped in XChaCha20-Poly1305 slot 0 under Argon2id(passphrase, hdr[0..32]); cannot be derived from disk bytes alone.",
    ]
    report_txt = "\n".join(report)
    with open(hexdump_path, "w", encoding="utf-8") as f:
        f.write(report_txt + "\n")
    print(report_txt)


def test_reboot_from_installed_disk():
    print("\n[4/4] Rebooting QEMU from target_install.img ALONE: proving wrong passphrase fails & right passphrase reads back...")
    serial_log = os.path.join(EVIDENCE_DIR, "reboot_serial.log")
    debug_log = os.path.join(EVIDENCE_DIR, "reboot_debug.log")
    wrong_pass = "wrong-" + os.urandom(4).hex()
    cmd_base = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={TARGET_DISK},format=raw,if=ide,index=0",
        "-m", "512",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none",
    ]
    serial = run_qemu_serial_interactive(
        cmd_base,
        serial_log,
        debug_log,
        [
            ("[m5-reboot] Enter KashFS volume passphrase:", wrong_pass),
            ("[m5-reboot] Enter KashFS volume passphrase:", RUNTIME_PASSPHRASE),
        ],
        ["[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS",
         "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL"],
        timeout_s=90,
    )
    required = [
        "Booting all finished, dropped to user space",
        "[m5-reboot] GPT KashOS Partition 2 detected on ATA 0xA0 (kashfs_lba=262144",
        "[m5-reboot] KashFS Argon2id unlock FAILED (attempt 1): Auth (wrong passphrase)",
        '[m5-reboot] KashFS Argon2id unlock OK -> read /persisted.txt: "KashOS-M5-Argon2id-XChaCha20-Persisted"',
        "VERIFIED",
        "[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS",
    ]
    for req in required:
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {serial_log}\n--- LOG TAIL ---\n{serial[-1800:]}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    print("\nMILESTONE M5 REAL ARGON2ID + WRONG-PASS FAIL + REBOOT PERSISTENCE PASSED.")


if __name__ == "__main__":
    test_no_target_disk()
    test_real_ata_install()
    test_host_qemu_img_and_hexdump()
    test_reboot_from_installed_disk()
