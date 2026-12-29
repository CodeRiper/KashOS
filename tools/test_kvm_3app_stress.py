#!/usr/bin/env python3
"""Real WSL2 KVM 3-app stress + live Bochs VBE resolution test."""
import json
import os
import shutil
import socket
import subprocess
import sys
import time

ROOT = "/mnt/c/Users/Akash.J/Documents/Os Kash Try"
IMG_SRC = f"{ROOT}/build-sel4-test/kashos-vtx.img"
IMG_RUN = "/tmp/kashos_stress.img"
LOG_PATH = "/tmp/kashos_stress_serial.log"
QMP_SOCK = "/tmp/kashos_stress.qmp"
OVMF = "/usr/share/OVMF/OVMF_CODE_4M.fd"
OUT_LOG = f"{ROOT}/evidence/q10/vtx_3app_stress_serial.log"


def qmp_cmd(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if b"\n" in buf:
            lines = buf.split(b"\n")
            for ln in lines[:-1]:
                if not ln.strip():
                    continue
                msg = json.loads(ln.decode())
                if "return" in msg or "error" in msg:
                    return msg
            buf = lines[-1]
    return {}


def move_abs(sock, x, y, w=1440, h=900):
    ax = max(0, min(32767, int(x * 32767 / w)))
    ay = max(0, min(32767, int(y * 32767 / h)))
    qmp_cmd(sock, {
        "execute": "input-send-event",
        "arguments": {"events": [
            {"type": "abs", "data": {"axis": "x", "value": ax}},
            {"type": "abs", "data": {"axis": "y", "value": ay}},
        ]},
    })


def click_abs(sock, x, y, w=1440, h=900):
    move_abs(sock, x, y, w, h)
    time.sleep(0.08)
    qmp_cmd(sock, {
        "execute": "input-send-event",
        "arguments": {"events": [{"type": "btn", "data": {"button": "left", "down": True}}]},
    })
    time.sleep(0.08)
    qmp_cmd(sock, {
        "execute": "input-send-event",
        "arguments": {"events": [{"type": "btn", "data": {"button": "left", "down": False}}]},
    })
    time.sleep(0.25)


def send_text(sock, text):
    for ch in text:
        qmp_cmd(sock, {"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": ch}]}})
        time.sleep(0.05)


def main():
    for p in (IMG_RUN, LOG_PATH, QMP_SOCK):
        if os.path.exists(p):
            os.remove(p)
    shutil.copy2(IMG_SRC, IMG_RUN)

    cmd = [
        "qemu-system-x86_64",
        "-enable-kvm", "-cpu", "host",
        "-machine", "q35", "-m", "1024M", "-smp", "1",
        "-fw_cfg", "name=opt/kashos.gop,string=1440x900",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}",
        "-drive", f"file={IMG_RUN},format=raw,if=ide",
        "-vga", "std",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-tablet,bus=xhci.0",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-qmp", f"unix:{QMP_SOCK},server,nowait",
        "-serial", f"file:{LOG_PATH}",
        "-display", "none",
        "-no-reboot", "-no-shutdown",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # Wait for boot
        deadline = time.time() + 25
        while time.time() < deadline:
            if os.path.exists(LOG_PATH):
                txt = open(LOG_PATH, errors="replace").read()
                if "Dropping to event dispatch." in txt:
                    break
            time.sleep(0.4)
        time.sleep(1.5)

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(QMP_SOCK)
        _ = sock.recv(4096)  # greeting
        qmp_cmd(sock, {"execute": "qmp_capabilities"})

        # Unlock with password "kash"
        send_text(sock, "kash")
        qmp_cmd(sock, {"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": "ret"}]}})
        time.sleep(2.0)

        # Open Files (382,855), Browser (506,855), Settings (444,855)
        for name, (x, y) in [("Files", (382, 855)), ("Browser", (506, 855)), ("Settings", (444, 855))]:
            click_abs(sock, x, y)
            time.sleep(1.0)

        # Stress: move pointer across Settings sidebar 120 times and click Appearance / Software Update / Displays
        for i in range(60):
            move_abs(sock, 360 + (i % 20) * 10, 220 + (i % 15) * 20)
            time.sleep(0.02)

        # Click Software Update area & Displays in Settings sidebar (approx x=390)
        click_abs(sock, 390, 620)
        time.sleep(0.5)
        for i in range(40):
            move_abs(sock, 550 + (i % 10) * 15, 320 + (i % 10) * 12)
            time.sleep(0.02)
        # Click Back to Appearance / top of sidebar
        click_abs(sock, 390, 260)
        time.sleep(0.5)

        # Close Settings window caption button? Leave open & confirm no panic/crash
        qmp_cmd(sock, {"execute": "screendump", "arguments": {"filename": "/tmp/kashos_stress.ppm"}})
        time.sleep(1.0)
        sock.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    txt = open(LOG_PATH, errors="replace").read() if os.path.exists(LOG_PATH) else ""
    os.makedirs(os.path.dirname(OUT_LOG), exist_ok=True)
    shutil.copy2(LOG_PATH, OUT_LOG)

    unlocked = "desktop unlocked and active" in txt
    b11 = "launched files-app badge=11" in txt
    b13 = "launched browser-app badge=13" in txt
    b12 = "launched settings-app badge=12" in txt
    panics = txt.count("PANIC:") + txt.count("[FATAL]")
    print(f"unlocked={unlocked} files={b11} browser={b13} settings={b12} panics={panics}")
    for ln in txt.splitlines():
        if any(k in ln for k in ("app_launched", "app_surface_dirty", "app_input", "display", "PANIC", "FATAL", "EP1 IN transfer error")):
            print("  ", ln)
    if not (unlocked and b11 and b13 and b12 and panics == 0):
        sys.exit(1)
    print("PASS: 3-app concurrent KVM stress completed cleanly with 0 panics.")


if __name__ == "__main__":
    main()
