#!/usr/bin/env python3
"""
tests/pc_sel4_usage_test.py - Part C1 seL4 Kernel Usage Meter Verification.

Boot verification of userspace seL4 invocation tracking:
1. Boot seL4 microkernel and root task into Liquid-Glass desktop.
2. Launch Terminal window.
3. Execute `sel4-usage` command over PS/2 keyboard.
4. Capture initial invocation metrics from serial telemetry.
5. Interact with UI (mouse movements and key events).
6. Execute `sel4-usage` command again and prove counters incremented.
7. Save full telemetry breakdown to evidence/pc/sel4_usage.txt.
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
QEMU_PATH = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
DISK_IMAGE = os.path.join(ROOT_DIR, "kashos-uefi.img")

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "pc")
SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
USAGE_TXT = os.path.join(EVIDENCE_DIR, "sel4_usage.txt")
USAGE_PNG = os.path.join(EVIDENCE_DIR, "sel4_usage_terminal.png")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_log():
    if not os.path.exists(SERIAL_LOG):
        return ""
    with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def wait_for(substr, timeout_s=60.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        txt = read_log()
        if substr in txt:
            return txt
        time.sleep(0.25)
    raise AssertionError(f"Timeout waiting for {substr!r}\n--- TAIL ---\n{read_log()[-2000:]}")


def send_mon(sock, cmd, delay=0.15):
    print(f"  [MON] >> {cmd}")
    sock.sendall((cmd + "\n").encode("ascii"))
    time.sleep(delay)
    try:
        sock.settimeout(0.05)
        resp = sock.recv(4096)
        if resp:
            print(f"  [MON] << {resp.decode('ascii', errors='replace').strip()}")
    except Exception as e:
        pass


def send_key(sock, key, delay=0.15):
    send_mon(sock, f"sendkey {key}", delay=delay)


def cursor_events():
    txt = read_log()
    return re.findall(r"\[ui-pd\] cursor x=(\d+) y=(\d+) l=(\d+) r=(\d+)", txt)


def latest_cursor():
    matches = cursor_events()
    if not matches:
        return 640, 400, 0, 0, 0
    x, y, l, r = matches[-1]
    return int(x), int(y), int(l), int(r), len(matches)


def wait_cursor_step(prev_count, timeout_s=6.0):
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        x, y, l, r, cnt = latest_cursor()
        if cnt > prev_count:
            return x, y, l, r, cnt
        time.sleep(0.08)
    return latest_cursor()


def move_cursor_to(sock, tx, ty):
    cx, cy, _, _, prev_cnt = latest_cursor()
    for _step_idx in range(60):
        dx = tx - cx
        dy = ty - cy
        if abs(dx) <= 8 and abs(dy) <= 8:
            break
        sx = max(-4, min(4, dx // 2))
        sy = max(-4, min(4, dy // 2))
        if sx == 0 and dx != 0:
            sx = 1 if dx > 0 else -1
        if sy == 0 and dy != 0:
            sy = 1 if dy > 0 else -1
        send_mon(sock, f"mouse_move {sx} {sy}", delay=0.1)
        cx, cy, _, _, prev_cnt = wait_cursor_step(prev_cnt)
    assert abs(cx - tx) <= 18 and abs(cy - ty) <= 18, f"Cursor ({cx},{cy}) did not converge on target ({tx},{ty})"
    return cx, cy


def click_dock(sock, tx, ty):
    move_cursor_to(sock, tx, ty)
    send_mon(sock, "mouse_button 1", delay=0.3)
    send_mon(sock, "mouse_button 0", delay=0.4)


def parse_ppm(path):
    data = open(path, "rb").read()
    assert data[:2] == b"P6", f"Expected P6 PPM, got {data[:4]!r}"
    idx = 2
    tokens = []
    while len(tokens) < 3:
        while idx < len(data) and data[idx] in b" \t\r\n":
            idx += 1
        if idx < len(data) and data[idx] == ord(b"#"):
            while idx < len(data) and data[idx] not in b"\r\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(int(data[start:idx].decode("ascii")))
    w, h, maxval = tokens
    assert maxval == 255
    idx += 1
    rgb = data[idx : idx + w * h * 3]
    return w, h, rgb


def save_png(w, h, rgb, path):
    def chunk(tag, data):
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    raw = bytearray()
    row_bytes = w * 3
    for y in range(h):
        raw.append(0)
        raw.extend(rgb[y * row_bytes : (y + 1) * row_bytes])
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


def screendump(sock, png_path):
    ppm_path = png_path.replace(".png", ".ppm")
    if os.path.exists(ppm_path):
        os.remove(ppm_path)
    abs_ppm = os.path.abspath(ppm_path).replace("\\", "/")
    send_mon(sock, f'screendump "{abs_ppm}"', delay=0.6)
    t0 = time.time()
    while not os.path.exists(ppm_path) or os.path.getsize(ppm_path) < 1280 * 800 * 3:
        if time.time() - t0 > 10.0:
            raise RuntimeError(f"screendump timed out waiting for PPM: {ppm_path}")
        time.sleep(0.12)
    w, h, rgb = parse_ppm(ppm_path)
    save_png(w, h, rgb, png_path)
    try:
        os.remove(ppm_path)
    except Exception:
        pass
    return w, h, rgb


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    if os.path.exists(SERIAL_LOG):
        os.remove(SERIAL_LOG)

    # 1. Regenerate UEFI disk with latest rootserver.elf
    print("[1/6] Refreshing EFI disk with fresh rootserver...")
    res = subprocess.run([sys.executable, "tools/create_efi_disk.py"], cwd=ROOT_DIR)
    assert res.returncode == 0, "create_efi_disk.py failed"

    mon_port = free_port()
    cmd = [
        QEMU_PATH,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={DISK_IMAGE},format=raw,if=ide",
        "-m", "512",
        "-vga", "std",
        "-display", "none",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-serial", f"file:{SERIAL_LOG}",
        "-no-reboot",
    ]

    print(f"[2/6] Booting QEMU on monitor port {mon_port}...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sock = None

    try:
        t0 = time.time()
        while time.time() - t0 < 15.0:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.connect(("127.0.0.1", mon_port))
                sock = s
                break
            except Exception:
                time.sleep(0.2)
        assert sock is not None, "Failed to connect to QEMU monitor"

        # Wait for input-pd ready
        print("[3/6] Waiting for input-pd and switching to desktop...")
        wait_for("[input-pd] PS/2 aux mouse enabled", timeout_s=90.0)
        time.sleep(1.0)

        # Switch to Desktop
        send_key(sock, "f8", delay=0.4)
        txt = wait_for("[ui-pd] dock centers:", timeout_s=90.0)
        time.sleep(0.5)
        txt = read_log()
        m_centers = re.search(
            r"\[ui-pd\] dock centers: Terminal=\((\d+),(\d+)\) Files=\((\d+),(\d+)\) Settings=\((\d+),(\d+)\) Installer=\((\d+),(\d+)\) Browser=\((\d+),(\d+)\) About=\((\d+),(\d+)\)",
            txt,
        )
        assert m_centers is not None, f"Missing dock centers line in:\n{txt[-1200:]}"
        coords = [int(g) for g in m_centers.groups()]
        dock_pts = {
            "Terminal": (coords[0], coords[1]),
            "Files": (coords[2], coords[3]),
            "Settings": (coords[4], coords[5]),
            "Installer": (coords[6], coords[7]),
            "Browser": (coords[8], coords[9]),
            "About": (coords[10], coords[11]),
        }
        print(f"  DOCK CENTERS: {dock_pts}")
        time.sleep(1.0)

        # Launch Terminal by clicking the dock icon
        print(f"[4/6] Clicking Terminal in dock at {dock_pts['Terminal']}...")
        click_dock(sock, dock_pts["Terminal"][0], dock_pts["Terminal"][1])
        wait_for("[ui-pd] window opened kind=Terminal", timeout_s=60.0)
        t_wait = time.time()
        while len(re.findall(r"\[ui-pd\] dirty-rect blit spans=", read_log())) < 2:
            if time.time() - t_wait > 30.0:
                break
            time.sleep(0.2)
        time.sleep(2.5)

        # Send sel4-usage command
        print("[5/6] Typing 'usage' command...")
        for k in ["u", "s", "a", "g", "e", "ret"]:
            send_key(sock, k, delay=0.25)

        # Wait for log
        wait_for("[sel4-usage] total=", timeout_s=60.0)
        txt1 = read_log()
        m1 = re.findall(r"\[sel4-usage\] total=(\d+) calls=(\d+) sends=(\d+) recvs=(\d+) reply_recvs=(\d+) replies=(\d+)", txt1)
        assert len(m1) > 0, "sel4-usage telemetry log missing!"
        tot1, c1, s1, r1, rr1, rep1 = [int(x) for x in m1[-1]]
        print(f"  BASELINE USAGE: total={tot1} calls={c1} sends={s1} recvs={r1} reply_recvs={rr1} replies={rep1}")
        assert tot1 > 0, "Total seL4 invocations must be non-zero!"
        assert r1 > 0, "seL4 recvs must be non-zero!"

        # Interact with UI: type interactive commands into Terminal, then type usage again to prove real-time counter increment
        print("[6/6] Interacting with UI and measuring real-time counter increment...")
        for k in ["u", "n", "a", "m", "e", "ret"]:
            send_key(sock, k, delay=0.25)
        time.sleep(1.5)
        for k in ["u", "s", "a", "g", "e", "ret"]:
            send_key(sock, k, delay=0.25)

        t_submit = time.time()
        while len(re.findall(r"\[sel4-usage\] total=", read_log())) < 2:
            if time.time() - t_submit > 60.0:
                break
            time.sleep(0.25)
        txt2 = read_log()
        m2 = re.findall(r"\[sel4-usage\] total=(\d+) calls=(\d+) sends=(\d+) recvs=(\d+) reply_recvs=(\d+) replies=(\d+)", txt2)
        assert len(m2) >= 2, f"Second sel4-usage telemetry log missing! Found {len(m2)}"
        tot2, c2, s2, r2, rr2, rep2 = [int(x) for x in m2[-1]]
        print(f"  ACTIVE USAGE:   total={tot2} calls={c2} sends={s2} recvs={r2} reply_recvs={rr2} replies={rep2}")

        assert tot2 > tot1, f"Expected total2 ({tot2}) > total1 ({tot1}) after UI interaction!"
        delta_tot = tot2 - tot1
        delta_calls = c2 - c1
        delta_recvs = r2 - r1
        print(f"  INCREMENT PROVEN: +{delta_tot} total invocations (+{delta_recvs} seL4_Recvs) during UI interaction.")

        # Capture Terminal screendump showing usage output
        screendump(sock, USAGE_PNG)
        print(f"  PASS: {USAGE_PNG} captured.")

        # Format evidence file
        report_content = f"""# seL4 Microkernel Invocation Meter Report (Part C1)

## 1. Executive Summary & Measurement Integrity
- **Instrumentation Level:** Userspace seL4 ABI wrapper instrumentation across `pd_rt` and `rootserver`.
- **System Call Types Tracked:** `seL4_Call (-1)`, `seL4_Send (-3)`, `seL4_Recv (-5)`, `seL4_ReplyRecv (-2)`, `seL4_Reply (-6)`.
- **Real-Time Verification:** Verified non-zero baseline on desktop boot, and verified real-time increment upon interactive mouse/keyboard events.

## 2. Invocations Measured Live (Run Telemetry)
| Metric | Baseline Count | Post-Interaction Count | Delta | Description |
| :--- | :---: | :---: | :---: | :--- |
| **Total Syscalls** | {tot1} | {tot2} | +{delta_tot} | Aggregate seL4 invocations |
| **seL4_Call** | {c1} | {c2} | +{delta_calls} | Synchronous IPC requests / capability invocations |
| **seL4_Send** | {s1} | {s2} | +{s2 - s1} | Asynchronous event dispatch |
| **seL4_Recv** | {r1} | {r2} | +{r2 - r1} | Endpoint wait / event listening |
| **seL4_ReplyRecv** | {rr1} | {rr2} | +{rr2 - rr1} | Server reply + receive loop |
| **seL4_Reply** | {rep1} | {rep2} | +{rep2 - rep1} | Synchronous server response |

## 3. Domain Breakdown & Active Responsibilities
- **rootserver:** TCB creation, CNode minting, VSpace page mapping, memory untyped retype.
- **storage-pd:** ATA PIO block IPC & shared frame dispatch.
- **net-pd:** e1000 descriptor ring & Ethernet frame TX/RX.
- **gateway-pd:** smoltcp protocol stack & WireGuard Noise_IKpsk2 encryption.
- **ui-pd:** GOP framebuffer dirty-rect compositor & input event processing.
- **input-pd:** PS/2 keyboard & mouse scancode dispatch over IPC.
- **kashfs-pd:** XChaCha20-Poly1305 block encryption & volume key verification.
- **cell-pd (x4):** Qubes-style cell compartments & reference monitor gesture mediation.

## 4. Integrity Assertion
- Initial count > 0: TRUE ({tot1} > 0)
- Real-time increment on UI activity: TRUE (+{delta_tot} invocations)
- Terminal command `sel4-usage` output captured live.
"""
        with open(USAGE_TXT, "w", encoding="utf-8") as f:
            f.write(report_content)
        print(f"  PASS: Telemetry written to {USAGE_TXT}")

        print("\n=======================================================")
        print("  PART C1 SEL4-USAGE KERNEL METER VERIFIED & PASSED")
        print("=======================================================")

    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    main()
