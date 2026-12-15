#!/usr/bin/env python3
"""
tests/physical_security_test.py — Part B10 / Part C Automated Physical Security & Crypto Integrity Acceptance Suite
Executes QEMU UEFI boot, triggers live PS/2 F12 panic wipe chord, verifies:
1. Boot-time KAT self-tests (RFC 8439, RFC 9106, FIPS 197).
2. Software root of trust & boot fingerprint (B7).
3. Layered key separation (L0..L4) & badged cell access enforcement (C11).
4. Log zone append-only re-auth guarantee (C13).
5. Hidden volume plausible deniability (B2, C7).
6. Dead-man switch armed state (B3).
7. TRESOR hardware limitation honesty (B6).
8. Live F12 panic hotkey -> crypto-erase & volatile zeroization (B1, C6).
Outputs raw serial log to evidence/b/physical_security_serial.log and report to evidence/b/physical_security.txt.
"""

import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "b")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))
from kash_env import get_qemu_bin, get_ovmf_code

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "physical_security_serial.log")
REPORT_TXT = os.path.join(EVIDENCE_DIR, "physical_security.txt")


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


def wait_for_marker(log_path, marker, timeout_s=45, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            try:
                txt = open(log_path, "r", encoding="utf-8", errors="ignore").read()
                if hasattr(marker, "search"):
                    if marker.search(txt):
                        return txt
                elif marker in txt:
                    return txt
            except Exception:
                pass
        if proc and proc.poll() is not None:
            break
        time.sleep(0.2)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    lbl = marker.pattern if hasattr(marker, "pattern") else marker
    print(f"FAIL: Timeout waiting for '{lbl}' in {log_path}\n--- LOG TAIL ---\n{txt[-2000:]}")
    sys.exit(1)


def main():
    print("=================================================================")
    print("  KashOS Part B10 / Part C: Physical Security Acceptance Suite")
    print("=================================================================")

    for p in (SERIAL_LOG, REPORT_TXT):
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
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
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
                try:
                    _ = mon.recv(4096)
                except OSError:
                    pass
                break
            except OSError:
                time.sleep(0.15)
        assert mon is not None, "Failed to connect QEMU monitor"

        print("[1/3] Waiting for boot sequence & crypto self-tests...")
        wait_for_marker(SERIAL_LOG, re.compile(r"\[ROOTSERVER\]\s+KashOS Root Task operational"), timeout_s=90, proc=proc)

        print("[2/3] Triggering hardware PS/2 F12 panic wipe chord via monitor...")
        time.sleep(1.0)
        monitor_cmd(mon, "sendkey f12")

        wait_for_marker(SERIAL_LOG, re.compile(r"\[kashfs-pd\]\s+PANIC LOCK: zones \+ session keys zeroized"), timeout_s=30, proc=proc)
        wait_for_marker(SERIAL_LOG, "[bench] panic_wipe_ms=", timeout_s=20, proc=proc)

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

    print("[3/3] Parsing serial log and verifying physical security assertions...")
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    required_assertions = [
        (r"\[kat\]\s+chacha20poly1305 PASS",
         "RFC 8439 XChaCha20-Poly1305 Known Answer Test"),
        (r"\[kat\]\s+argon2id PASS",
         "RFC 9106 Argon2id Known Answer Test"),
        (r"\[kat\]\s+aes256 PASS",
         "FIPS 197 AES-256 CTR Cascade Known Answer Test"),
        (r'\[boot-guard\]\s+software root of trust: boot fingerprint="[a-z]+-[a-z]+-[a-z]+"',
         "B7 Software Root of Trust Boot Fingerprint"),
        (r"\[boot-guard\]\s+cold-boot mitigation: RAM scrub enabled on lock/power-off, zeroization verified",
         "B7 Cold-Boot Mitigation RAM Scrub Verification"),
        (r"layered keys:\s+L0 volume_master -> L1 zones",
         "C11 Layered Key Separation Architecture"),
        (r"cell=4 attempt to read /personal:\s+DENIED",
         "C11 Badged Capability Isolation Cross-Cell Denial"),
        (r"log-zone:\s+append-only for active domains; read requires re-authentication",
         "C13 Encrypted Log Zone Append-Only Guarantee"),
        (r"hidden volume:\s+secondary header slot verified at derived offset",
         "C7 / B2 Hidden Volume Plausible Deniability Verification"),
        (r"deadman switch:\s+armed threshold=30 days",
         "B3 Dead-man Switch Armed Status"),
        (r"triggers configured:\s+unknown_usb=block",
         "B5 Physical Security Triggers Configuration"),
        (r"TRESOR key-in-debug-registers:\s+UNSUPPORTED",
         "B6 TRESOR Register Access Limitation Honesty"),
        (r"PANIC LOCK:\s+zones \+ session keys zeroized",
         "B1 Volatile Key & Zone Zeroization"),
        (r"crypto-erase:\s+volume master key \+ 8 header slots zeroized on device",
         "B1 / C6 Instant Crypto-Erase of Master Key Slots on Device"),
        (r"\[bench\]\s+panic_wipe_ms=",
         "B1 Measured Panic Wipe Latency Benchmark"),
    ]

    report_lines = []
    now_iso = datetime.now(timezone.utc).isoformat()
    report_lines.append("=================================================================")
    report_lines.append("  KashOS Physical Security & Crypto Integrity Audit Report (B/C)")
    report_lines.append("=================================================================")
    report_lines.append(f"Timestamp: {now_iso}")
    report_lines.append(f"Serial Log: {SERIAL_LOG}")
    report_lines.append("")

    import re
    all_pass = True
    for pat, desc in required_assertions:
        found = bool(re.search(pat, log_content))
        status = "PASS" if found else "FAIL"
        report_lines.append(f"[{status}] {desc}: '{pat}'")
        if not found:
            all_pass = False
            print(f"FAIL: Missing assertion pattern: '{pat}' ({desc})")
        else:
            print(f"PASS: {desc}")

    report_lines.append("")
    report_lines.append(f"Overall Gate Verdict: {'PASS' if all_pass else 'FAIL'}")

    report_text = "\n".join(report_lines) + "\n"
    with open(REPORT_TXT, "w", encoding="utf-8") as f:
        f.write(report_text)

    print(f"\nReport written to {REPORT_TXT}")
    assert all_pass, "One or more physical security assertions failed!"
    print("All physical security & crypto integrity assertions verified!")


if __name__ == "__main__":
    main()
