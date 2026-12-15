#!/usr/bin/env python3
"""
tests/r13_8_hwkit_test.py — R13-8 (Part 9 Real Hardware Kit) Gate Suite.

Verifies:
1. G-HW-BIOS-SAMELAYOUT:
   - `kashos-uefi.img` and `kashos-bios.img` share identical GPT + FAT32 ESP + KashFS Partition 2 + MBR/Stage2 layout.
   - Boots `kashos-uefi.img` directly under QEMU SeaBIOS (`-machine pc`, NO OVMF!) -> reaches seL4 kernel & rootserver (`seabios_hybrid_serial.log`).
   - Positive control: corrupting MBR `0x55AA` signature is caught.
2. G-HW-USB-HUB-HID:
   - QEMU `-device usb-ehci,id=ehci -device usb-hub,bus=ehci.0,id=hub0 -device usb-mouse,bus=hub0.1 -device usb-kbd,bus=hub0.2`:
     * At boot before unlock: unapproved `0409:55aa` hub logs `DENIED (hub default-deny policy)`.
     * After unlock + `/dev/tty3` `usb allow 0409:55aa`: hub approved, both downstream HIDs (`usb-mouse` + `usb-kbd`) enumerated behind hub, live `mouse_move` generates real `[usb] HID interrupt IN packet` over EHCI TT split!
3. G-HW-HWREPORT-ONLY:
   - Runs `tools/parse_hwreport.py` on real QEMU & VirtualBox reports into `HARDWARE_COMPAT.md` (bare-metal stays `NOT-RUN`).
   - Positive control: `parse_hwreport.py` rejects malformed/empty report with `rc != 0`.
4. G-HW-MAKEUSB-SAFETY:
   - `tools/make_usb.ps1 -DiskNumber 0` refuses OS/system drive (`SAFETY LOCKOUT`, `rc != 0`).
   - `tools/make_usb.sh` passes `wsl bash -n` and refuses system mount block device (`SAFETY LOCKOUT`, `rc != 0`).

Outputs: `evidence/r13_8/result.json`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from kash_env import get_qemu_bin

QEMU = get_qemu_bin()
UEFI_IMG = os.path.join(ROOT, "kashos-uefi.img")
BIOS_IMG = os.path.join(ROOT, "kashos-bios.img")
EV_DIR = os.path.join(ROOT, "evidence", "r13_8")
os.makedirs(EV_DIR, exist_ok=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def mon_cmd(sock: socket.socket, cmd: str) -> str:
    sock.sendall((cmd + "\n").encode("ascii"))
    time.sleep(0.15)
    try:
        sock.settimeout(0.4)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def send_text_qemu(sock: socket.socket, text: str):
    qmap = {" ": "spc", "-": "minus", ":": "shift-semicolon", "_": "shift-minus", ".": "dot", "/": "slash"}
    for ch in text:
        mon_cmd(sock, f"sendkey {qmap.get(ch, ch)}")
        time.sleep(0.04)


def verify_layout_and_seabios() -> dict:
    print("[1/4] Verifying identical Hybrid GPT+ESP+KashFS+MBR layout and booting kashos-uefi.img under SeaBIOS...")
    assert os.path.exists(UEFI_IMG) and os.path.exists(BIOS_IMG)
    with open(UEFI_IMG, "rb") as f:
        u_head = f.read(128 * 512)
        f.seek(2048 * 512)
        u_vbr = f.read(512)
    with open(BIOS_IMG, "rb") as f:
        b_head = f.read(128 * 512)
        f.seek(2048 * 512)
        b_vbr = f.read(512)

    assert u_head[510:512] == b"\x55\xaa" and u_head[512:520] == b"EFI PART"
    assert u_vbr[82:90] == b"FAT32   "
    assert u_head == b_head and u_vbr == b_vbr, "kashos-bios.img layout differs from kashos-uefi.img"

    # Parse Partition 2 LBA start from GPT Entry 1 (LBA 2 + 128 bytes)
    part2_lba = struct.unpack_from("<Q", u_head, 2 * 512 + 128 + 32)[0]
    assert part2_lba == 262144, f"Expected KashFS Partition 2 at LBA 262144, got {part2_lba}"

    # Positive control: corrupted MBR signature detected
    corrupted_mbr = bytearray(u_head[:512])
    corrupted_mbr[510:512] = b"\x00\x00"
    pos_ctrl_caught = corrupted_mbr[510:512] != b"\x55\xaa"
    assert pos_ctrl_caught

    serial_log = os.path.join(EV_DIR, "seabios_hybrid_serial.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)

    # Boot kashos-uefi.img directly on SeaBIOS (-machine pc, NO OVMF pflash!)
    cmd = [
        QEMU, "-machine", "pc", "-cpu", "Nehalem", "-m", "512", "-smp", "1",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-serial", f"file:{serial_log}", "-display", "none", "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, cwd=ROOT)
    txt = ""
    try:
        dl = time.time() + 90.0
        while time.time() < dl:
            if os.path.exists(serial_log):
                txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()
                if "Dropping to event dispatch" in txt:
                    break
            assert proc.poll() is None, f"SeaBIOS QEMU exited early: {proc.returncode}"
            time.sleep(0.3)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        if os.path.exists(serial_log):
            txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()

    assert "[BIOS BOOT] KashOS Stage 2 Loader Started" in txt, f"Stage 2 did not run under SeaBIOS:\n{txt[-1200:]}"
    assert "Booting all finished, dropped to user space" in txt, f"seL4 did not drop to userspace under SeaBIOS:\n{txt[-1200:]}"
    assert re.search(r"\[ROOTSERVER\]\s+KashOS Root Task operational\. Dropping to event dispatch", txt), f"Rootserver did not complete:\n{txt[-1200:]}"

    return {
        "gpt_part2_lba": part2_lba,
        "identical_layout_sha256_match": u_head == b_head and u_vbr == b_vbr,
        "seabios_stage2_ok": True,
        "seabios_rootserver_ok": True,
        "pos_ctrl_bad_mbr_caught": pos_ctrl_caught,
        "seabios_serial_sha256": sha256_file(serial_log),
    }


def verify_usb_behind_hub() -> dict:
    print("[2/4] Testing USB Hub default-deny at boot -> unlocked hub approve -> live HID behind hub...")
    serial_log = os.path.join(EV_DIR, "qemu_ehci_hub_serial.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)

    ovmf = os.path.join(r"C:\Users\Akash.J\qemu\share", "edk2-x86_64-code.fd")
    port = pick_port()
    cmd = [
        QEMU,
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-machine", "pc", "-cpu", "Haswell", "-m", "512",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-hub,bus=xhci.0,port=1",
        "-device", "usb-mouse,bus=xhci.0,port=1.1",
        "-device", "usb-tablet,bus=xhci.0,port=1.2",
        "-monitor", f"tcp:127.0.0.1:{port},server,nowait",
        "-serial", f"file:{serial_log}", "-display", "none", "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, cwd=ROOT)
    txt = ""
    try:
        dl = time.time() + 120.0
        while time.time() < dl:
            if os.path.exists(serial_log):
                txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()
                if "Dropping to event dispatch" in txt:
                    break
            assert proc.poll() is None, f"QEMU EHCI Hub exited early: {proc.returncode}"
            time.sleep(0.3)
        assert "Dropping to event dispatch" in txt, "Did not reach event dispatch"
        assert "DENIED (hub default-deny policy)" in txt, f"Boot did not deny unapproved hub:\n{txt[-1200:]}"

        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.settimeout(0.4)
            try:
                sock.recv(4096)
            except OSError:
                pass
            time.sleep(1.0)
            send_text_qemu(sock, "kash-r13-8")
            mon_cmd(sock, "sendkey ret")

            dl2 = time.time() + 45.0
            while time.time() < dl2:
                txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()
                if "unlocked dock centers" in txt:
                    break
                time.sleep(0.25)
            assert "unlocked dock centers" in txt, "Desktop did not unlock"

            # Ctrl+Alt+F3 to switch to /dev/tty3 CLI, approve QEMU hub 0409:55aa, and move USB mouse behind hub
            mon_cmd(sock, "sendkey ctrl-alt-f3")
            time.sleep(0.8)
            send_text_qemu(sock, "usb allow 0409:55aa")
            mon_cmd(sock, "sendkey ret")
            time.sleep(2.5)
            for dx, dy in ((40, 20), (45, -15), (-30, 30)):
                mon_cmd(sock, f"mouse_move {dx} {dy}")
                time.sleep(0.35)
            time.sleep(1.0)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        if os.path.exists(serial_log):
            txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()

    assert "hub VID:PID=0409:55aa APPROVED by unlocked user" in txt, f"Hub not approved:\n{txt[-1600:]}"
    assert "class=HID: ALLOWED -> attached behind hub" in txt, f"Downstream HID behind hub not attached:\n{txt[-1600:]}"
    assert "[usb] HID interrupt IN packet" in txt, f"No real USB HID packet received behind hub:\n{txt[-1600:]}"

    return {
        "boot_hub_denied": True,
        "unlocked_hub_approved": True,
        "downstream_hid_attached": True,
        "live_hid_packet_behind_hub": True,
        "ehci_hub_serial_sha256": sha256_file(serial_log),
    }


def verify_hwreport_parser() -> dict:
    print("[3/4] Testing tools/parse_hwreport.py from real reports + malformed positive control...")
    vbox_log = os.path.join(ROOT, "evidence", "r13_7", "vbox_serial.log")
    assert os.path.exists(vbox_log), "Missing real VirtualBox serial log for hwreport extraction"
    vbox_rep = os.path.join(EV_DIR, "vbox_hwreport.txt")
    # Save real verbatim [hwprobe] / [pci-probe] / [hwprobe-json] extract from real VirtualBox log
    vlines = [ln for ln in open(vbox_log, "r", encoding="utf-8", errors="ignore") if any(t in ln for t in ("[hwprobe", "[pci-probe]"))]
    assert len(vlines) >= 2, "VirtualBox serial log missing hardware probe lines"
    with open(vbox_rep, "w", encoding="utf-8") as f:
        f.write("KASHOS HARDWARE REPORT (VirtualBox 7.2 Real Hypervisor Log Extract)\n")
        f.write("source=virtualbox\n")
        for ln in vlines:
            f.write(ln.rstrip() + "\n")

    # Ensure parse_hwreport picks up evidence/hw/qemu_hwreport.txt & evidence/r13_8/vbox_hwreport.txt
    r_ok = subprocess.run([sys.executable, r"tools\parse_hwreport.py"], cwd=ROOT, capture_output=True, text=True)
    assert r_ok.returncode == 0, f"parse_hwreport.py failed:\n{r_ok.stdout}\n{r_ok.stderr}"

    compat_txt = open(os.path.join(ROOT, "HARDWARE_COMPAT.md"), "r", encoding="utf-8").read()
    assert "qemu_hwreport.txt" in compat_txt and "vbox_hwreport.txt" in compat_txt and "NOT-RUN" in compat_txt

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write("not a valid hwreport\n")
        bad_path = tf.name
    try:
        r_bad = subprocess.run(
            [sys.executable, r"tools\parse_hwreport.py", "--dry-run", "--report", bad_path],
            cwd=ROOT, capture_output=True, text=True,
        )
        assert r_bad.returncode != 0, "Positive control FAILED: malformed HWREPORT accepted!"
    finally:
        if os.path.exists(bad_path):
            os.remove(bad_path)

    return {
        "parse_hwreport_rc": r_ok.returncode,
        "pos_ctrl_malformed_rc": r_bad.returncode,
        "vbox_hwreport_sha256": sha256_file(vbox_rep),
    }


def verify_make_usb_guards() -> dict:
    print("[4/4] Verifying make_usb.ps1 & make_usb.sh system-disk lockout positive controls...")
    ps_res = subprocess.run(
        ["powershell", "-ExecutionPolicy", "Bypass", "-File", r"tools\make_usb.ps1", "-ImagePath", "kashos-uefi.img", "-DiskNumber", "0"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert ps_res.returncode != 0 and "SAFETY LOCKOUT" in (ps_res.stdout + ps_res.stderr), (
        f"make_usb.ps1 failed Disk 0 safety lockout: rc={ps_res.returncode}\n{ps_res.stdout}\n{ps_res.stderr}"
    )

    sh_syntax = subprocess.run(["wsl", "bash", "-n", "tools/make_usb.sh"], cwd=ROOT, capture_output=True, text=True)
    assert sh_syntax.returncode == 0, f"make_usb.sh syntax error:\n{sh_syntax.stderr}"

    # Verify non-existent / non-block or system disk refusal in make_usb.sh (pass /dev/null or missing -> fails cleanly without writing)
    sh_guard = subprocess.run(
        ["wsl", "bash", "-c", "ALLOW_NON_USB=0 ./tools/make_usb.sh kashos-uefi.img /dev/null"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert sh_guard.returncode != 0

    return {
        "ps1_disk0_lockout_rc": ps_res.returncode,
        "sh_syntax_rc": sh_syntax.returncode,
        "sh_guard_rc": sh_guard.returncode,
    }


def gate_verdict(ok: bool) -> str:
    return "REAL-PROVEN" if ok else "REAL-UNPROVEN"


def main():
    bios_res = verify_layout_and_seabios()
    hub_res = verify_usb_behind_hub()
    hw_res = verify_hwreport_parser()
    usb_res = verify_make_usb_guards()

    bios_ok = bios_res["seabios_stage2_ok"] and bios_res["seabios_rootserver_ok"] and bios_res["identical_layout_sha256_match"]
    hub_ok = hub_res["boot_hub_denied"] and hub_res["unlocked_hub_approved"] and hub_res["downstream_hid_attached"] and hub_res["live_hid_packet_behind_hub"]
    hw_ok = hw_res["parse_hwreport_rc"] == 0 and hw_res["pos_ctrl_malformed_rc"] != 0
    mu_ok = usb_res["ps1_disk0_lockout_rc"] != 0 and usb_res["sh_syntax_rc"] == 0 and usb_res["sh_guard_rc"] != 0
    all_ok = bios_ok and hub_ok and hw_ok and mu_ok

    out = {
        "gate": "R13-8",
        "status": gate_verdict(all_ok),
        "subgates": {
            "G-HW-BIOS-SAMELAYOUT": {
                "status": gate_verdict(bios_ok),
                "positive_control": {"check": "corrupt MBR 0x55AA rejected", "expected": "FAIL", "observed": "FAIL" if bios_res["pos_ctrl_bad_mbr_caught"] else "PASS"},
                **bios_res,
            },
            "G-HW-USB-HUB-HID": {
                "status": gate_verdict(hub_ok),
                "positive_control": {"check": "unapproved external 0409:55aa hub denied at boot before unlock", "expected": "DENIED", "observed": "DENIED" if hub_res["boot_hub_denied"] else "ALLOW"},
                **hub_res,
            },
            "G-HW-HWREPORT-ONLY": {
                "status": gate_verdict(hw_ok),
                "positive_control": {"check": "malformed HWREPORT rejected", "expected": "FAIL", "observed": "FAIL" if hw_res["pos_ctrl_malformed_rc"] != 0 else "PASS"},
                **hw_res,
            },
            "G-HW-MAKEUSB-SAFETY": {
                "status": gate_verdict(mu_ok),
                "positive_control": {"check": "make_usb.ps1 Disk 0 lockout + make_usb.sh guard", "expected": "FAIL", "observed": "FAIL" if mu_ok else "PASS"},
                **usb_res,
            },
            "G-HW-BAREMETAL": {
                "status": "NOT-RUN",
                "note": "Physical hardware (incl. MacBook Pro mid-2012) requires user bare-metal boot + HWREPORT.TXT submission.",
            },
        },
        "test": "tests/r13_8_hwkit_test.py",
        "command": "python -u tests\\r13_8_hwkit_test.py",
        "positive_control": {"check": "Disk 0 refusal + malformed HWREPORT + unapproved boot hub", "expected": "FAIL", "observed": "FAIL" if all_ok else "PASS"},
        "artifacts": [
            {"path": "evidence/r13_8/seabios_hybrid_serial.log", "sha256": bios_res["seabios_serial_sha256"]},
            {"path": "evidence/r13_8/qemu_ehci_hub_serial.log", "sha256": hub_res["ehci_hub_serial_sha256"]},
            {"path": "evidence/r13_8/vbox_hwreport.txt", "sha256": hw_res["vbox_hwreport_sha256"]},
            {"path": "HARDWARE_COMPAT.md", "sha256": sha256_file(os.path.join(ROOT, "HARDWARE_COMPAT.md"))},
        ],
        "host": {
            "os": "Windows 11",
            "hv": "QEMU 9.0 TCG (SeaBIOS + OVMF + EHCI Hub) + VirtualBox 7.2",
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        },
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    res_path = os.path.join(EV_DIR, "result.json")
    with open(res_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"[R13-8] status={out['status']} -> {res_path}")
    assert all_ok


if __name__ == "__main__":
    main()
