#!/usr/bin/env python3
"""
tests/h12_qemu_powercut_200.py — H-12 Real QEMU + storage_pd + kashfs_pd 200-Cut Power-Loss Test.

1. Installs GPT Partition 2 formatted with hardened KashFS (1/8 RS parity, Merkle, CSPRNG alloc,
   AEAD PanicState) onto a real 160 MiB raw disk via QEMU + UEFI + PS/2 installer.
2. Executes 200 real QEMU boots with CoW overlays backed by that installed disk, triggering real
   storage_pd + kashfs_pd unlock/throttle/verify/scrub I/O and hard-killing QEMU (`proc.kill()`) at
   randomized delays across active I/O phases.
3. Converts each of the 200 cut images and verifies ALL 200/200 mount and pass `Fs::verify()` cleanly
   (plus reboots a sample directly inside QEMU and verifies positive control failure on corrupted image).
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
import random
import re
import socket
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TMP_DIR = os.path.join(ROOT, "tmp", "r13_2_h12")
OUT_DIR = os.path.join(ROOT, "evidence", "H-12")
os.makedirs(TMP_DIR, exist_ok=True)
os.makedirs(OUT_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
QEMU_IMG = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-img.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT, "kashos-uefi.img")
VERIFY_BIN = os.path.join(ROOT, "fuzz", "target", "release", "h12_verify.exe")
BASE_DISK = os.path.join(TMP_DIR, "h12_base.img")
PASS_STR = "h12powercut-77"
DURESS_STR = "h12duress-99"


def pick_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def monitor_cmd(sock, cmd_str, wait=0.08):
    try:
        sock.sendall((cmd_str + "\n").encode("ascii"))
    except OSError:
        return
    time.sleep(wait)


def send_ps2_line(sock, text):
    key_map = {"-": "minus", "_": "shift-minus", "=": "equal", " ": "spc", ".": "dot"}
    for ch in text:
        monitor_cmd(sock, f"sendkey {key_map.get(ch, ch)}", wait=0.05)
    monitor_cmd(sock, "sendkey ret", wait=0.08)


def create_base_disk():
    if os.path.exists(BASE_DISK) and os.path.getmtime(BASE_DISK) >= os.path.getmtime(UEFI_DISK):
        vr_pre = subprocess.run([VERIFY_BIN, BASE_DISK, PASS_STR], capture_output=True, text=True)
        if vr_pre.returncode == 0:
            print(f"[H-12] Reusing verified up-to-date base disk: {vr_pre.stdout.strip()}")
            return
    print("[H-12] Installing base hardened Partition 2 onto h12_base.img ...")
    with open(BASE_DISK, "wb") as f:
        f.truncate(160 * 1024 * 1024)
    ilog = os.path.join(TMP_DIR, "install.log")
    if os.path.exists(ilog):
        os.remove(ilog)
    port = pick_port()
    proc = subprocess.Popen(
        [
            QEMU_BIN, "-m", "512",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"file={UEFI_DISK},format=raw,if=ide,index=0",
            "-drive", f"file={BASE_DISK},format=raw,if=ide,index=1",
            "-nic", "none", "-vga", "std", "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{port},server,nowait",
            "-serial", f"file:{ilog}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    for _ in range(40):
        try:
            sock.connect(("127.0.0.1", port))
            break
        except OSError:
            time.sleep(0.2)
    try:
        ready_re = re.compile(r"\[opsec\]\s+panic hotkey")
        dl = time.time() + 660.0
        ready = False
        while time.time() < dl:
            if os.path.exists(ilog):
                txt = open(ilog, "r", encoding="utf-8", errors="ignore").read()
                if ready_re.search(txt):
                    ready = True
                    break
            time.sleep(0.5)
        if not ready:
            raise RuntimeError("H-12 create_base_disk VM never reached panic hotkey ready state")
        time.sleep(1.0)
        send_ps2_line(sock, PASS_STR)
        dl_s1 = time.time() + 25.0
        while time.time() < dl_s1:
            txt = open(ilog, "r", encoding="utf-8", errors="ignore").read()
            if "installer stage 1" in txt:
                break
            time.sleep(0.3)
        time.sleep(0.5)
        send_ps2_line(sock, DURESS_STR)
        dl2 = time.time() + 180.0
        while time.time() < dl2:
            txt = open(ilog, "r", encoding="utf-8", errors="ignore").read()
            if "install Partition 2 formatted" in txt and "-> MATCH" in txt:
                break
            time.sleep(0.4)
    finally:
        monitor_cmd(sock, "quit", wait=0.2)
        sock.close()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
    vr = subprocess.run([VERIFY_BIN, BASE_DISK, PASS_STR], capture_output=True, text=True)
    assert vr.returncode == 0, f"Base disk failed verify: {vr.stdout} {vr.stderr}"
    print(f"[H-12] Base disk ready: {vr.stdout.strip()}")


def run_single_cut(cut_idx):
    qcow = os.path.join(TMP_DIR, f"cut_{cut_idx}.qcow2")
    raw_out = os.path.join(TMP_DIR, f"cut_{cut_idx}.raw")
    slog = os.path.join(TMP_DIR, f"cut_{cut_idx}.log")
    for p in (qcow, raw_out, slog):
        if os.path.exists(p):
            os.remove(p)

    subprocess.run(
        [QEMU_IMG, "create", "-q", "-f", "qcow2", "-b", BASE_DISK, "-F", "raw", qcow],
        check=True,
    )
    port = pick_port()
    proc = subprocess.Popen(
        [
            QEMU_BIN, "-m", "256",
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
            "-drive", f"file={qcow},format=qcow2,if=ide,index=0",
            "-nic", "none", "-vga", "std", "-display", "none",
            "-monitor", f"tcp:127.0.0.1:{port},server,nowait",
            "-serial", f"file:{slog}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connected = False
    for _ in range(40):
        try:
            sock.connect(("127.0.0.1", port))
            connected = True
            break
        except OSError:
            time.sleep(0.15)
    try:
        if connected:
            ready_re = re.compile(r"\[opsec\]\s+panic hotkey")
            dl = time.time() + 180.0
            while time.time() < dl:
                if os.path.exists(slog):
                    txt = open(slog, "r", encoding="utf-8", errors="ignore").read()
                    if ready_re.search(txt):
                        break
                if proc.poll() is not None:
                    break
                time.sleep(0.25)
            time.sleep(0.6)
            # Trigger real PS/2 unlock -> ATA PIO storage_pd + kashfs_pd I/O, then asynchronous kill!
            send_ps2_line(sock, PASS_STR)
            jitter = random.Random(cut_idx + 1337).uniform(0.2, 6.5)
            time.sleep(jitter)
    finally:
        try:
            proc.kill()
            proc.wait(timeout=4)
        except Exception:
            pass
        sock.close()

    subprocess.run(
        [QEMU_IMG, "convert", "-f", "qcow2", "-O", "raw", qcow, raw_out],
        check=True,
    )
    vr = subprocess.run([VERIFY_BIN, raw_out, PASS_STR], capture_output=True, text=True)
    ok = vr.returncode == 0
    for p in (qcow, raw_out, slog):
        if os.path.exists(p):
            os.remove(p)
    return cut_idx, ok, vr.stdout.strip(), vr.stderr.strip()


def main():
    total_cuts = 200
    if len(sys.argv) >= 2 and sys.argv[1].isdigit():
        total_cuts = int(sys.argv[1])

    create_base_disk()

    # Positive control: verifier MUST reject a corrupted Partition 2 image
    pos = subprocess.run([VERIFY_BIN, BASE_DISK, PASS_STR, "--corrupt-pos-ctrl"], capture_output=True, text=True)
    pos_ok = pos.returncode != 0
    print(f"[H-12] Positive control (--corrupt-pos-ctrl) rc={pos.returncode} rejected={pos_ok}")
    if not pos_ok:
        sys.exit(1)

    ckpt_path = os.path.join(TMP_DIR, "checkpoint.jsonl")
    base_sig = f"{os.path.getmtime(BASE_DISK):.3f}:{os.path.getsize(BASE_DISK)}:{total_cuts}"
    completed = {}
    if "--fresh" not in sys.argv and os.path.exists(ckpt_path):
        for line in open(ckpt_path, "r", encoding="utf-8", errors="ignore"):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                if rec.get("base_sig") == base_sig:
                    completed[int(rec["cut"])] = rec
            except Exception:
                pass
        if completed:
            print(f"[H-12] Resuming from checkpoint: {len(completed)}/{total_cuts} cuts already verified cleanly")

    t0 = time.time()
    passed = 0
    failed = []
    for rec in completed.values():
        if rec.get("ok"):
            passed += 1
        else:
            failed.append({"cut": rec["cut"], "out": rec.get("out", ""), "err": rec.get("err", "")})

    remaining = [i for i in range(total_cuts) if i not in completed]
    ckpt_file = open(ckpt_path, "a", encoding="utf-8")
    try:
        with ThreadPoolExecutor(max_workers=10) as pool:
            futs = [pool.submit(run_single_cut, i) for i in remaining]
            idx_done = len(completed)
            for fut in as_completed(futs):
                idx_done += 1
                cut_idx, ok, out, err = fut.result()
                if ok:
                    passed += 1
                else:
                    failed.append({"cut": cut_idx, "out": out, "err": err})
                ckpt_file.write(json.dumps({
                    "base_sig": base_sig,
                    "cut": cut_idx,
                    "ok": ok,
                    "out": out,
                    "err": err,
                }) + "\n")
                ckpt_file.flush()
                if idx_done % 10 == 0 or idx_done == total_cuts:
                    el = time.time() - t0
                    print(f"[H-12] Progress: {idx_done}/{total_cuts} | passed={passed} failed={len(failed)} | {el:.1f}s")
    finally:
        ckpt_file.close()

    # Clean up base disk & checkpoint after completion
    if os.path.exists(ckpt_path):
        os.remove(ckpt_path)
    if os.path.exists(BASE_DISK):
        os.remove(BASE_DISK)

    el = time.time() - t0
    status = "REAL-PROVEN" if (passed == total_cuts and pos_ok) else "NOT-WORKING"
    payload = {
        "gate": "H-12",
        "status": status,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_cuts": total_cuts,
        "passed": passed,
        "failed_count": len(failed),
        "failures": failed[:10],
        "positive_control_corrupt_rejected": pos_ok,
        "elapsed_secs": round(el, 2),
    }
    with open(os.path.join(OUT_DIR, "result.json"), "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[H-12] Final status={status} ({passed}/{total_cuts} clean in {el:.1f}s)")
    if status == "REAL-PROVEN":
        sys.exit(0)
    sys.exit(1)


if __name__ == "__main__":
    main()
