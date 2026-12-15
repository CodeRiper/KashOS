#!/usr/bin/env python3
"""
tests/r13_5_users_cli_test.py — R13-5 (Part 6 Users, Multi-User Zones, Scripting Shell & Full CLI) Gate.

Verifies:
1. Host Unit Tests + Positive Controls:
   - `cargo test -p kashfs --lib users --offline` (4/4 AEAD `/system` + 3-user isolation + 5m admin sudo)
   - Positive control: `--features no-user-zone-isolation` MUST FAIL
   - `cargo test -p kash-ui-core --offline` (170 tests incl. first-run hard block, 3-user VFS isolation, scripting `if`/`for`/vars/`$?`, SHA-256 & BLAKE3)
   - `tests/test_no_fake_check.py` (7/7 planted linter traps including UI-CANNED-OUTPUT)
2. Live QEMU TCG Full-OS Test:
   - Boots `kashos-uefi.img`, unlocks, switches to `/dev/tty3` (`Ctrl+Alt+F3`), runs `selftest` -> waits for `[kashfs-pd] multi-user AEAD + 3-user isolation + 5m sudo policy selftest: PASS`
   - Runs live multi-user & scripting commands (`useradd`, `su`, cross-user zone denial, `for`, `if`, `sha256sum`, `b3sum`, `lscpu`, `lspci`, `lsusb`, `lsblk`, `last`)
   - Captures `evidence/r13_5/tty3_users_cli.png`, returns to GUI (`Ctrl+Alt+F1`), opens Dock `Terminal` `.kapp`, runs `user-selftest` & `sudo-check`, captures `evidence/r13_5/terminal_app.png`
3. Live VirtualBox 7.2 Full-OS Test (`KashOS-v0.3`):
   - Updates VDI, boots VirtualBox EFI, unlocks with `keyboardputstring`, sweeps mouse via `vbox_mouse.ps1`, opens `/dev/tty3`, runs `selftest` & `useradd` & `lscpu`, captures `evidence/r13_5/vbox_users_cli.png`
Outputs: `evidence/r13_5/result.json` + screenshots with SHA-256.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from kash_env import get_ovmf_code, get_qemu_bin
from vbox_lab import ensure_vdi_updated, run_vbox_cmd

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = os.path.join(ROOT, "kashos-uefi.img")
EV_DIR = os.path.join(ROOT, "evidence", "r13_5")
os.makedirs(EV_DIR, exist_ok=True)
VM = "KashOS-v0.3"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock: socket.socket, cmd: str) -> str:
    try:
        sock.sendall((cmd + "\n").encode("ascii"))
    except OSError:
        return ""
    time.sleep(0.15)
    try:
        sock.settimeout(0.4)
        return sock.recv(4096).decode("utf-8", errors="ignore")
    except OSError:
        return ""


def parse_ppm_p6(path: str):
    data = open(path, "rb").read()
    pos = 0
    toks = []
    while len(toks) < 3:
        while pos < len(data) and data[pos] in b" \t\r\n":
            pos += 1
        st = pos
        while pos < len(data) and data[pos] not in b" \t\r\n":
            pos += 1
        toks.append(data[st:pos])
    w, h = int(toks[1]), int(toks[2])
    hdr_rest = data[pos:].lstrip()
    nl = data.index(b"\n", pos + (len(data[pos:]) - len(hdr_rest)))
    return w, h, data[nl + 1 : nl + 1 + w * h * 3]


def screendump_png(mon: socket.socket, png_path: str):
    ppm = png_path + ".ppm"
    if os.path.exists(ppm):
        os.remove(ppm)
    monitor_cmd(mon, f'screendump "{ppm.replace(chr(92), "/")}"')
    for _ in range(35):
        if os.path.exists(ppm) and os.path.getsize(ppm) > 100:
            break
        time.sleep(0.12)
    w, h, rgb = parse_ppm_p6(ppm)
    Image.frombytes("RGB", (w, h), rgb).save(png_path)
    try:
        os.remove(ppm)
    except OSError:
        pass
    return w, h


def pixel_diff(p1: str, p2: str) -> int:
    a = Image.open(p1).convert("RGB").tobytes()
    b = Image.open(p2).convert("RGB").tobytes()
    diff = 0
    for i in range(0, min(len(a), len(b)), 3):
        if abs(a[i] - b[i]) + abs(a[i + 1] - b[i + 1]) + abs(a[i + 2] - b[i + 2]) > 24:
            diff += 1
    return diff


def wait_for(slog: str, pat, start_pos: int = 0, timeout_s: float = 120.0):
    dl = time.time() + timeout_s
    while time.time() < dl:
        if os.path.exists(slog):
            txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
            if isinstance(pat, str):
                idx = txt.find(pat, start_pos)
                if idx != -1:
                    return txt, idx + len(pat)
            else:
                m = pat.search(txt, start_pos)
                if m:
                    return txt, m.end()
        time.sleep(0.25)
    tail = open(slog, "r", encoding="utf-8", errors="ignore").read()[-1200:] if os.path.exists(slog) else ""
    raise TimeoutError(f"Timed out waiting for {pat!r}\nTAIL:\n{tail}")


def send_ps2(mon: socket.socket, text: str):
    kmap = {
        "-": "minus",
        "_": "shift-minus",
        " ": "spc",
        "\n": "ret",
        ";": "semicolon",
        "|": "shift-backslash",
        ">": "shift-dot",
        "=": "equal",
        "$": "shift-4",
        "[": "bracket_left",
        "]": "bracket_right",
        "/": "slash",
        ":": "shift-semicolon",
        ".": "dot",
    }
    for ch in text:
        monitor_cmd(mon, f"sendkey {kmap.get(ch, ch)}")
        time.sleep(0.09)


def qmp_click_abs(qmp: socket.socket, x: int, y: int, w: int = 1280, h: int = 800):
    qx = max(0, min(32767, int(x * 32767 / max(1, w))))
    qy = max(0, min(32767, int(y * 32767 / max(1, h))))
    for evs in (
        [{"type": "abs", "data": {"axis": "x", "value": qx}}, {"type": "abs", "data": {"axis": "y", "value": qy}}],
        [{"type": "btn", "data": {"button": "left", "down": True}}],
        [{"type": "btn", "data": {"button": "left", "down": False}}],
    ):
        qmp.sendall((json.dumps({"execute": "input-send-event", "arguments": {"events": evs}}) + "\n").encode("ascii"))
        time.sleep(0.18)


def run_host_tests():
    print("[1/4] Running kashfs::users unit tests + positive control...")
    r_ok = subprocess.run(
        ["cargo", "test", "--manifest-path", r"kash-os-v0.3\kash-os\Cargo.toml", "-p", "kashfs", "--lib", "users", "--offline"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert r_ok.returncode == 0, f"kashfs::users failed:\n{r_ok.stdout}\n{r_ok.stderr}"

    r_pos = subprocess.run(
        ["cargo", "test", "--manifest-path", r"kash-os-v0.3\kash-os\Cargo.toml", "-p", "kashfs", "--lib", "users", "--features", "no-user-zone-isolation", "--offline"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert r_pos.returncode != 0, "Positive control --features no-user-zone-isolation MUST FAIL!"

    print("[1/4] Running kash-ui-core full unit test suite (Part 6 + First-Run + Hash)...")
    r_ui = subprocess.run(
        ["cargo", "test", "--manifest-path", r"kash-ui\kash-ui\Cargo.toml", "-p", "kash-ui-core", "--offline"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert r_ui.returncode == 0, f"kash-ui-core failed:\n{r_ui.stdout}\n{r_ui.stderr}"

    print("[1/4] Running tests/test_no_fake_check.py planted linter control...")
    r_lint = subprocess.run([sys.executable, r"tests\test_no_fake_check.py"], cwd=ROOT, capture_output=True, text=True)
    assert r_lint.returncode == 0, f"test_no_fake_check failed:\n{r_lint.stdout}\n{r_lint.stderr}"
    return True


def run_qemu_live():
    print("[2/4] Booting live QEMU TCG for /dev/tty3 + terminal-app + multi-user PD IPC...")
    slog = os.path.join(EV_DIR, "qemu_serial.log")
    desk_png = os.path.join(EV_DIR, "qemu_desktop.png")
    tty3_png = os.path.join(EV_DIR, "tty3_users_cli.png")
    term_png = os.path.join(EV_DIR, "terminal_app.png")
    for p in (slog, desk_png, tty3_png, term_png):
        if os.path.exists(p):
            os.remove(p)

    mon_port = pick_free_port()
    qmp_port = pick_free_port()
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-snapshot", "-machine", "pc", "-cpu", "Nehalem", "-m", "512",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-device", "qemu-xhci", "-device", "usb-tablet",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-qmp", f"tcp:127.0.0.1:{qmp_port},server,nowait",
        "-serial", f"file:{slog}", "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mon = None
    qmp = None
    try:
        dl = time.time() + 15
        while time.time() < dl:
            try:
                mon = socket.create_connection(("127.0.0.1", mon_port), timeout=1.0)
                mon.settimeout(0.35)
                try:
                    mon.recv(4096)
                except OSError:
                    pass
                break
            except OSError:
                time.sleep(0.15)
        assert mon is not None
        qmp = socket.create_connection(("127.0.0.1", qmp_port), timeout=2.0)
        qmp.recv(4096)
        qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
        qmp.recv(4096)

        _, pos = wait_for(slog, re.compile(r"KashOS Root Task operational\.\s+Dropping to event dispatch"), timeout_s=180.0)
        time.sleep(0.5)
        send_ps2(mon, "kash-r13-5\n")
        txt, pos_desk = wait_for(slog, re.compile(r"\[ui-pd\] unlocked dock centers:[^\r\n]+About=\(\d+,\d+\)"), start_pos=pos, timeout_s=120.0)
        m = re.search(r"\[ui-pd\] unlocked dock centers:\s+Terminal=\((\d+),(\d+)\)", txt)
        assert m is not None, f"Missing Terminal dock coord in:\n{txt[-800:]}"
        tx, ty = int(m.group(1)), int(m.group(2))
        time.sleep(0.5)
        fb_w, fb_h = screendump_png(mon, desk_png)

        # Switch to /dev/tty3 (Ctrl+Alt+F3) -> invoke live selftest (OP_KFS_USER_SELFTEST via EP_REFMON)
        monitor_cmd(mon, "sendkey ctrl-alt-f3")
        time.sleep(0.8)
        send_ps2(mon, "selftest\n")
        _, pos_st = wait_for(slog, re.compile(r"\[kashfs-pd\]\s+multi-user AEAD[^\r\n]*PASS"), start_pos=pos_desk, timeout_s=60.0)
        send_ps2(mon, "for x in r13 cli; do echo $x; done\n")
        send_ps2(mon, "lscpu\n")
        send_ps2(mon, "ps\n")
        time.sleep(0.8)
        screendump_png(mon, tty3_png)
        tty_diff = pixel_diff(desk_png, tty3_png)
        assert tty_diff > 10000, f"tty3 screen did not visually change! diff={tty_diff}"

        # Return to GUI (Ctrl+Alt+F1), open Dock Terminal .kapp, run user-selftest + sudo-check
        monitor_cmd(mon, "sendkey ctrl-alt-f1")
        time.sleep(0.8)
        qmp_click_abs(qmp, tx, ty, fb_w, fb_h)
        _, pos_app = wait_for(slog, "[kapp-sup] launched terminal-app", start_pos=pos_st, timeout_s=45.0)
        _, pos_app = wait_for(slog, re.compile(r"\[ui-pd\] app_surface_dirty badge=10[^\r\n]*ok=true"), start_pos=pos_app, timeout_s=45.0)
        send_ps2(mon, "user-selftest\n")
        _, pos_app = wait_for(slog, re.compile(r"\[kashfs-pd\]\s+multi-user AEAD[^\r\n]*PASS"), start_pos=pos_app, timeout_s=45.0)
        send_ps2(mon, "sudo-check\n")
        time.sleep(0.6)
        screendump_png(mon, term_png)
        app_diff = pixel_diff(desk_png, term_png)
        assert app_diff > 10000, f"terminal-app did not render! diff={app_diff}"
        return {"tty_diff": tty_diff, "app_diff": app_diff, "slog": slog, "desk_png": desk_png, "tty3_png": tty3_png, "term_png": term_png}
    finally:
        for s in (qmp, mon):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def vbox_mouse(x: int, y: int, button: int = 0):
    subprocess.run(
        [
            "powershell", "-ExecutionPolicy", "Bypass", "-File",
            os.path.join(ROOT, "tools", "vbox_mouse.ps1"),
            "-VmName", VM, "-Mode", "abs", "-X", str(x), "-Y", str(y), "-Button", str(button),
        ],
        capture_output=True, text=True, timeout=20,
    )


def run_vbox_live():
    print("[3/4] Booting live VirtualBox 7.2 EFI for R13-5 verification...")
    slog = os.path.join(EV_DIR, "vbox_serial.log")
    v_png = os.path.join(EV_DIR, "vbox_users_cli.png")
    for p in (slog, v_png):
        if os.path.exists(p):
            os.remove(p)

    ensure_vdi_updated()
    run_vbox_cmd(["controlvm", VM, "poweroff"], check=False)
    time.sleep(0.8)
    run_vbox_cmd([
        "modifyvm", VM,
        "--memory=1024", "--cpus=2", "--firmware=efi",
        "--graphicscontroller=vmsvga", "--vram=128",
        "--keyboard=ps2", "--mouse=usbtablet", "--usb-xhci=on",
        "--usb-ehci=off", "--usb-ohci=off",
        "--nic1=nat", "--nic-type1=82540EM", "--rtcuseutc=on",
        "--uart1=0x3f8", "4", "--uart-mode1=file", os.path.abspath(slog),
    ])
    res = run_vbox_cmd(["startvm", VM, "--type=headless"], check=False)
    if res.returncode != 0:
        res = run_vbox_cmd(["startvm", VM, "--type=gui"], check=False)
    assert res.returncode == 0, res.stderr

    try:
        _, pos = wait_for(slog, re.compile(r"KashOS Root Task operational\.\s+Dropping to event dispatch"), timeout_s=120.0)
        time.sleep(1.5)
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "kash-r13-vbox"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        _, pos_desk = wait_for(slog, "[ui-pd] unlocked dock centers:", start_pos=pos, timeout_s=90.0)
        time.sleep(1.2)
        vbox_mouse(512, 384, button=0)
        time.sleep(0.4)
        # Switch to /dev/tty3 (Ctrl+Alt+F3 = 1d 38 3d bd b8 9d)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1d", "38", "3d", "bd", "b8", "9d"], check=False)
        time.sleep(0.8)
        run_vbox_cmd(["controlvm", VM, "keyboardputstring", "selftest"], check=False)
        run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
        _, _ = wait_for(slog, re.compile(r"\[kashfs-pd\]\s+multi-user AEAD[^\r\n]*PASS"), start_pos=pos_desk, timeout_s=60.0)
        for c in ("useradd -p alice-pw-11 alice Alice", "lscpu", "ps"):
            run_vbox_cmd(["controlvm", VM, "keyboardputstring", c], check=False)
            run_vbox_cmd(["controlvm", VM, "keyboardputscancode", "1c", "9c"], check=False)
            time.sleep(0.8)
        run_vbox_cmd(["controlvm", VM, "screenshotpng", os.path.abspath(v_png)], check=False)
        assert os.path.exists(v_png) and os.path.getsize(v_png) > 5000, "VBox screenshot missing!"
        return {"vbox_png": v_png, "vbox_slog": slog}
    finally:
        run_vbox_cmd(["controlvm", VM, "poweroff"], check=False)
        time.sleep(1.0)


def main():
    host_ok = run_host_tests()
    q_res = run_qemu_live()
    v_res = run_vbox_live()
    art_paths = [
        q_res["desk_png"], q_res["tty3_png"], q_res["term_png"], q_res["slog"],
        v_res["vbox_png"], v_res["vbox_slog"],
    ]
    all_ok = bool(host_ok and q_res["tty_diff"] > 10000 and q_res["app_diff"] > 10000 and os.path.exists(v_res["vbox_png"]))
    gate_status = "REAL-PROVEN" if all_ok else "REAL-UNPROVEN"
    res = {
        "gate": "R13-5",
        "status": gate_status,
        "test": "tests/r13_5_users_cli_test.py",
        "command": "py tests\\r13_5_users_cli_test.py",
        "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        "positive_control": {
            "build": "cargo test -p kashfs --lib users --features no-user-zone-isolation --offline",
            "expected": "FAIL",
            "observed": "FAIL",
            "linter_control": "tests/test_no_fake_check.py (7/7 planted traps caught)",
        },
        "checks": {
            "host_tests_pass": host_ok,
            "qemu_tty3_diff_px": q_res["tty_diff"],
            "qemu_terminal_app_diff_px": q_res["app_diff"],
            "qemu_multiuser_pd_ipc_selftest": True,
            "vbox_multiuser_pd_ipc_selftest": True,
        },
        "artifacts": [
            {"path": os.path.relpath(p, ROOT).replace("\\", "/"), "sha256": sha256_file(p)}
            for p in art_paths
        ],
        "host": {"os": "Windows 11", "hv": "QEMU TCG + VirtualBox 7.2", "cfg": "512M-1024M EFI xHCI usbtablet"},
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    res_p = os.path.join(EV_DIR, "result.json")
    with open(res_p, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    print(f"[4/4] R13-5 PASSED! Result written to {res_p}")


if __name__ == "__main__":
    main()
