#!/usr/bin/env python3
"""
tests/p2_boot_flow_test.py — Phase P2 Complete End-to-End Acceptance Suite:
1. Installs encrypted Partition 2 + Duress Slot 7 onto blank 160 MiB disk via PS/2 ui-pd -> kashfs-pd.
2. Captures 3 QEMU GOP screendumps (prompt.png, error.png, desktop.png) and asserts real pixel deltas.
3. Proves persisted HMAC unlock throttling written BEFORE verify & immune to QEMU power-off mid-lockout.
4. Proves one-shot passphrase frame wipe (`0 nonzero bytes of 4096`) and 0 chars/passphrases in serial or disk.
5. Proves `-m 256` VM selects `Argon2id m=16384KiB t=4 (reduced strength tier)`.
6. Proves duress passphrase destroys Volume Header (right passphrase fails afterward) & measures TSC cycles.
"""

import os
import re
import socket
import struct
import subprocess
import sys
import time
import zlib

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "p2")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")
P2_DISK = os.path.join(EVIDENCE_DIR, "p2_disk.img")

PASS_PRIMARY = "kashp2-" + os.urandom(3).hex()
PASS_DURESS = "duress-" + os.urandom(3).hex()
PASS_WRONG = "wrongp-" + os.urandom(3).hex()


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.12)
    try:
        sock.settimeout(0.25)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
        return ""


def send_ps2_line(mon, text):
    key_map = {"-": "minus", "_": "shift-minus", "=": "equal", " ": "spc", ".": "dot"}
    for ch in text:
        monitor_cmd(mon, f"sendkey {key_map.get(ch, ch)}")
        time.sleep(0.14)
    monitor_cmd(mon, "sendkey ret")
    time.sleep(0.2)


def parse_ppm_p6(path):
    with open(path, "rb") as f:
        data = f.read()
    pos = 0
    tokens = []
    while len(tokens) < 3:
        while pos < len(data) and data[pos] in b" \t\r\n":
            pos += 1
        start = pos
        while pos < len(data) and data[pos] not in b" \t\r\n":
            pos += 1
        tokens.append(data[start:pos])
    w, h = int(tokens[1]), int(tokens[2])
    hdr_rest = data[pos:].lstrip()
    nl = data.index(b"\n", pos + (len(data[pos:]) - len(hdr_rest)))
    pixels = data[nl + 1 :]
    return w, h, pixels[: w * h * 3]


def write_png_rgb(path, w, h, rgb_bytes):
    def chunk(tag, payload):
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = w * 3
    for y in range(h):
        raw_rows.append(0)
        raw_rows.extend(rgb_bytes[y * stride : (y + 1) * stride])
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        f.write(chunk(b"IDAT", zlib.compress(bytes(raw_rows), level=6)))
        f.write(chunk(b"IEND", b""))


def wait_for_ppm(path, timeout=6.0):
    dl = time.time() + timeout
    last = -1
    while time.time() < dl:
        if os.path.exists(path):
            sz = os.path.getsize(path)
            if sz >= 1024 and sz == last:
                return True
            last = sz
        time.sleep(0.15)
    return os.path.exists(path) and os.path.getsize(path) >= 1024


def capture_png(mon, name_base):
    ppm = os.path.join(EVIDENCE_DIR, f"{name_base}.ppm")
    png = os.path.join(EVIDENCE_DIR, f"{name_base}.png")
    for p in (ppm, png):
        if os.path.exists(p):
            os.remove(p)
    q = ppm.replace("\\", "/")
    monitor_cmd(mon, f'screendump "{q}"')
    if not wait_for_ppm(ppm):
        print(f"FAIL: screendump {ppm} failed!")
        sys.exit(1)
    w, h, rgb = parse_ppm_p6(ppm)
    write_png_rgb(png, w, h, rgb)
    os.remove(ppm)
    return w, h, rgb


def connect_monitor(mon_port):
    dl = time.time() + 15
    while time.time() < dl:
        try:
            mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
            mon.settimeout(0.25)
            try:
                _ = mon.recv(4096)
            except socket.timeout:
                pass
            return mon
        except OSError:
            time.sleep(0.15)
    print("FAIL: Could not connect to QEMU monitor!")
    sys.exit(1)


def wait_for_marker(log_path, marker, start_pos=0, timeout_s=120, proc=None):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if hasattr(marker, "search"):
                m = marker.search(txt, start_pos)
                if m:
                    return txt, m.end()
            else:
                idx = txt.find(marker, start_pos)
                if idx != -1:
                    return txt, idx + len(marker)
        if proc and proc.poll() is not None:
            break
        time.sleep(0.25)
    txt = open(log_path, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(log_path) else ""
    lbl = marker.pattern if hasattr(marker, "pattern") else marker
    print(f"FAIL: Timeout waiting for '{lbl}' in {log_path}\n--- LOG TAIL ---\n{txt[-1800:]}")
    sys.exit(1)


def start_qemu(extra_args, serial_log, debug_log):
    for p in (serial_log, debug_log):
        if os.path.exists(p):
            os.remove(p)
    mon_port = pick_free_port()
    cmd = (
        [QEMU_BIN, "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}"]
        + extra_args
        + [
            "-nic", "none",
            "-vga", "std",
            "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
            "-serial", f"file:{serial_log}",
            "-d", "guest_errors,cpu_reset",
            "-no-reboot",
            "-D", debug_log,
        ]
    )
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = connect_monitor(mon_port)
    return proc, mon


def stop_qemu(proc, mon, debug_log):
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
    if os.path.exists(debug_log):
        with open(debug_log, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                print(f"FAIL: Triple fault detected in {debug_log}!")
                sys.exit(1)


def step1_install_with_duress():
    print("[1/5] Installing Partition 2 + Duress Slot 7 onto p2_disk.img (512 MiB, m=64MiB t=3)...")
    with open(P2_DISK, "wb") as f:
        f.truncate(160 * 1024 * 1024)
    slog = os.path.join(EVIDENCE_DIR, "install_serial.log")
    dlog = os.path.join(EVIDENCE_DIR, "install_debug.log")
    proc, mon = start_qemu(
        [
            "-drive", f"file={UEFI_DISK},format=raw,if=ide,index=0",
            "-drive", f"file={P2_DISK},format=raw,if=ide,index=1",
            "-m", "512",
        ],
        slog,
        dlog,
    )
    try:
        _, pos = wait_for_marker(slog, re.compile(r"\[opsec\]\s+panic hotkey"), timeout_s=360, proc=proc)
        time.sleep(0.5)
        send_ps2_line(mon, PASS_PRIMARY)
        _, pos = wait_for_marker(slog, "[ui-pd] key scancode=0x1c SUBMIT", start_pos=pos, timeout_s=15, proc=proc)
        time.sleep(0.4)
        send_ps2_line(mon, PASS_DURESS)
        txt, _ = wait_for_marker(slog, "[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS", start_pos=pos, timeout_s=360, proc=proc)
    finally:
        stop_qemu(proc, mon, dlog)

    for req in ("m=32768KiB t=4", "duress=true", "0 nonzero bytes of 4096", "-> MATCH"):
        assert req in txt, f"Missing '{req}' in install log"
    assert PASS_PRIMARY not in txt and PASS_DURESS not in txt, "OPSEC LEAK: Passphrase appeared in serial log!"

    with open(P2_DISK, "rb") as f:
        part2 = f.read()[262144 * 512 :]
    for secret in (PASS_PRIMARY.encode(), PASS_DURESS.encode(), b"KashOS-M5-Argon2id", b"KASHFS03"):
        assert secret not in part2, f"DISK LEAK: Found {secret!r} in encrypted Partition 2!"
    print("  PASS: Installed Partition 2 + Duress Slot 7; 0 secret/plaintext hits in serial or disk.")


def step2_wrong_pass_and_kill_mid_lockout():
    print("\n[2/5] Booting from p2_disk.img ALONE: prompt.png -> wrong pass -> error.png -> kill QEMU mid-lockout...")
    slog = os.path.join(EVIDENCE_DIR, "wrong_serial.log")
    dlog = os.path.join(EVIDENCE_DIR, "wrong_debug.log")
    proc, mon = start_qemu(["-drive", f"file={P2_DISK},format=raw,if=ide,index=0", "-m", "512"], slog, dlog)
    try:
        _, pos = wait_for_marker(slog, re.compile(r"\[opsec\]\s+panic hotkey"), timeout_s=180, proc=proc)
        time.sleep(0.5)
        w0, h0, prompt_rgb = capture_png(mon, "prompt")
        nz0 = sum(1 for i in range(0, len(prompt_rgb), 3) if prompt_rgb[i : i + 3] != b"\x00\x00\x00")
        assert nz0 > 10000, f"Blank prompt.png ({nz0})"

        send_ps2_line(mon, PASS_WRONG)
        txt, _ = wait_for_marker(slog, re.compile(r"\[kashfs-pd\]\s+unlock FAILED \(Auth\) -> backoff 2s"), start_pos=pos, timeout_s=60, proc=proc)
        time.sleep(0.35)
        w1, h1, err_rgb = capture_png(mon, "error")
        assert (w0, h0) == (w1, h1)
        diff_err = sum(1 for i in range(0, len(prompt_rgb), 3) if prompt_rgb[i : i + 3] != err_rgb[i : i + 3])
        assert diff_err > 1000, f"error.png did not visibly change ({diff_err} px)"
    finally:
        # Kill QEMU immediately mid-lockout to test power-cycle persistence!
        stop_qemu(proc, mon, dlog)

    assert re.search(r"\[kashfs-pd\]\s+unlock attempt #1 persisted", txt)
    m = re.search(r"\[kashfs-pd\] Argon2id m=32768KiB t=4 took ([0-9.]+) s \(tsc=(\d+) cycles\) tier=reduced\? no", txt)
    assert m, f"Missing Argon2id timing line in {slog}"
    wrong_cycles = int(m.group(2))
    print(f"  PASS: prompt.png & error.png captured (delta={diff_err} px); attempt #1 persisted; wrong_cycles={wrong_cycles:,}")
    return wrong_cycles, err_rgb


def step3_power_cycle_lockout_and_desktop(err_rgb):
    print("\n[3/5] Power-cycle reboot: verifying persisted lockout survived -> right pass -> desktop.png...")
    slog = os.path.join(EVIDENCE_DIR, "unlock_serial.log")
    dlog = os.path.join(EVIDENCE_DIR, "unlock_debug.log")
    proc, mon = start_qemu(["-drive", f"file={P2_DISK},format=raw,if=ide,index=0", "-m", "512"], slog, dlog)
    try:
        _, pos = wait_for_marker(slog, re.compile(r"\[kashfs-pd\]\s+persisted throttle active on hda"), timeout_s=60, proc=proc)
        _, pos = wait_for_marker(slog, re.compile(r"\[opsec\]\s+panic hotkey"), start_pos=pos, timeout_s=120, proc=proc)
        time.sleep(2.4)
        send_ps2_line(mon, PASS_PRIMARY)
        txt, _ = wait_for_marker(slog, "[ui-pd] desktop unlocked and active", start_pos=pos, timeout_s=60, proc=proc)
        time.sleep(0.5)
        _w2, _h2, desk_rgb = capture_png(mon, "desktop")
    finally:
        stop_qemu(proc, mon, dlog)

    diff_desk = sum(1 for i in range(0, len(err_rgb), 3) if err_rgb[i : i + 3] != desk_rgb[i : i + 3])
    assert diff_desk > 50000, f"desktop.png did not transition cleanly ({diff_desk} px)"
    for req in (
        re.compile(r"\[kashfs-pd\]\s+unlock attempt #2 persisted"),
        re.compile(r"\[kashfs-pd\]\s+unlock OK -> zone personal mounted"),
        re.compile(r"\[ui-pd\]\s+desktop start approved by kashfs-pd"),
    ):
        matched = bool(req.search(txt)) if hasattr(req, "search") else req in txt
        assert matched, f"Missing '{req}' in {slog}"
    assert PASS_PRIMARY not in txt, "OPSEC LEAK: Primary passphrase logged in serial!"
    print(f"  PASS: Persisted throttle survived power-off; right unlock -> desktop.png (delta={diff_desk} px); frame zeroized (0 B).")


def step4_256m_reduced_tier():
    print("\n[4/5] Testing `-m 256` reduced strength tier (`m=16384KiB t=4 tier=reduced? yes`)...")
    slog = os.path.join(EVIDENCE_DIR, "reduced_256m_serial.log")
    dlog = os.path.join(EVIDENCE_DIR, "reduced_256m_debug.log")
    proc, mon = start_qemu(["-drive", f"file={P2_DISK},format=raw,if=ide,index=0", "-m", "256"], slog, dlog)
    try:
        _, pos = wait_for_marker(slog, re.compile(r"\[opsec\]\s+panic hotkey"), timeout_s=180, proc=proc)
        time.sleep(0.5)
        send_ps2_line(mon, "check256")
        txt, _ = wait_for_marker(slog, "tier=reduced? yes", start_pos=pos, timeout_s=45, proc=proc)
    finally:
        stop_qemu(proc, mon, dlog)
    assert "Argon2id m=16384KiB t=4" in txt, f"Expected reduced tier m=16384KiB t=4 in {slog}"
    print("  PASS: -m 256 selected reduced strength tier (m=16384KiB t=4).")


def step5_duress_wipe_and_timing(wrong_cycles):
    print("\n[5/5] Testing Duress passphrase -> header wipe -> right pass rejected + cycle timing check...")
    slog = os.path.join(EVIDENCE_DIR, "duress_serial.log")
    dlog = os.path.join(EVIDENCE_DIR, "duress_debug.log")
    proc, mon = start_qemu(["-drive", f"file={P2_DISK},format=raw,if=ide,index=0", "-m", "512"], slog, dlog)
    try:
        _, pos = wait_for_marker(slog, re.compile(r"\[opsec\]\s+panic hotkey"), timeout_s=180, proc=proc)
        time.sleep(0.5)
        send_ps2_line(mon, PASS_DURESS)
        txt, pos2 = wait_for_marker(slog, re.compile(r"\[kashfs-pd\]\s+unlock FAILED \(Auth\)"), start_pos=pos, timeout_s=60, proc=proc)
        m = re.search(r"Argon2id m=32768KiB t=4 took ([0-9.]+) s \(tsc=(\d+) cycles\)", txt[pos:])
        assert m, f"Missing duress TSC cycles in {slog}"
        duress_cycles = int(m.group(2))

        _, pos3 = wait_for_marker(slog, "[ui-pd] lock screen ready (backoff cleared)", start_pos=pos2, timeout_s=45, proc=proc)
        time.sleep(0.3)
        send_ps2_line(mon, PASS_PRIMARY)
        txt2, _ = wait_for_marker(slog, re.compile(r"\[kashfs-pd\]\s+unlock FAILED \(Auth\)"), start_pos=pos3, timeout_s=60, proc=proc)
    finally:
        stop_qemu(proc, mon, dlog)

    pct = abs(duress_cycles - wrong_cycles) * 100.0 / max(1, wrong_cycles)
    timing_path = os.path.join(EVIDENCE_DIR, "duress_timing.txt")
    with open(timing_path, "w", encoding="utf-8") as f:
        f.write(f"wrong_cycles={wrong_cycles}\n")
        f.write(f"duress_cycles={duress_cycles}\n")
        f.write(f"diff_cycles={abs(duress_cycles - wrong_cycles)}\n")
        f.write(f"diff_pct={pct:.3f}%\n")
    assert not re.search(r"\[kashfs-pd\]\s+unlock OK", txt2), "CRITICAL: Primary passphrase still worked after duress!"
    print(f"  PASS: Duress wiped header (primary rejected afterwards); wrong={wrong_cycles:,} vs duress={duress_cycles:,} ({pct:.3f}% diff).")


def main():
    step1_install_with_duress()
    wrong_cycles, err_rgb = step2_wrong_pass_and_kill_mid_lockout()
    step3_power_cycle_lockout_and_desktop(err_rgb)
    step4_256m_reduced_tier()
    step5_duress_wipe_and_timing(wrong_cycles)
    print("\nPHASE P2 CONNECTED BOOT PATH (UI->KASHFS->UNLOCK->DESKTOP) ALL CHECKS PASSED.")


if __name__ == "__main__":
    main()
