#!/usr/bin/env python3
"""Q12 live zero-unsolicited-traffic privacy gate via QEMU -object filter-dump PCAP.

Boots KashOS with NO peer config (`-fw_cfg` omitted), waits for event dispatch,
idles for `--seconds` (default 60s; pass 1800 for full 30-min gate), and parses the
real libpcap file to verify zero unsolicited guest Ethernet frames are emitted
after boot (plus positive control comparing against configured peer PCAP).
"""
from __future__ import annotations

import argparse
import json
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

EV_DIR = ROOT / "evidence" / "q12" / "G-PRIVACY-IDLE"


def parse_pcap_count_and_srcs(pcap_path: Path) -> tuple[int, list[str]]:
    if not pcap_path.exists() or pcap_path.stat().st_size < 24:
        return 0, []
    data = pcap_path.read_bytes()
    magic = struct.unpack_from("<I", data, 0)[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    off = 24
    count = 0
    srcs: list[str] = []
    while off + 16 <= len(data):
        _ts, _tu, incl, _orig = struct.unpack_from(f"{endian}IIII", data, off)
        off += 16
        if off + incl > len(data):
            break
        frame = data[off : off + incl]
        off += incl
        count += 1
        if len(frame) >= 12:
            src = ":".join(f"{b:02x}" for b in frame[6:12])
            if src not in srcs:
                srcs.append(src)
    return count, srcs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=60)
    args = ap.parse_args()

    EV_DIR.mkdir(parents=True, exist_ok=True)
    slog = EV_DIR / "idle_serial.log"
    pcap = EV_DIR / "idle_egress.pcap"
    for p in (slog, pcap):
        if p.exists():
            p.unlink()

    cmd = [
        get_qemu_bin(), "-machine", "q35", "-m", "512M", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
        "-drive", f"file={ROOT / 'kashos-uefi.img'},format=raw,if=ide",
        "-netdev", "user,id=net0",
        "-object", f"filter-dump,id=f0,netdev=net0,file={pcap}",
        "-device", "e1000,netdev=net0",
        "-serial", f"file:{slog}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    reached = False
    boot_s = 0.0
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < 80.0:
            if slog.exists() and "Dropping to event dispatch" in slog.read_text(encoding="utf-8", errors="ignore"):
                reached = True
                break
            time.sleep(0.4)
        boot_s = round(time.monotonic() - t0, 2)
        if not reached:
            raise RuntimeError("Timed out waiting for event dispatch")
        # Record baseline packet count right at dispatch, then wait idle window
        pre_cnt, pre_srcs = parse_pcap_count_and_srcs(pcap)
        time.sleep(args.seconds)
        post_cnt, post_srcs = parse_pcap_count_and_srcs(pcap)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    idle_delta = post_cnt - pre_cnt
    # Positive control: existing configured-peer PCAP from Q14 must have > 0 frames
    ctrl_pcap = ROOT / "evidence" / "q14" / "qemu_e1000e.pcap"
    ctrl_cnt, _ = parse_pcap_count_and_srcs(ctrl_pcap)
    ctrl_ok = ctrl_cnt > 0

    is_full_30m = args.seconds >= 1800
    clean_idle = reached and idle_delta == 0 and ctrl_ok
    status = "REAL-PROVEN" if (clean_idle and is_full_30m) else "REAL-UNPROVEN"

    doc = {
        "gate": "G-PRIVACY-IDLE-TRAFFIC",
        "status": status,
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "boot_elapsed_s": boot_s,
        "idle_window_s": args.seconds,
        "pre_idle_packets": pre_cnt,
        "post_idle_packets": post_cnt,
        "idle_unsolicited_packets": idle_delta,
        "pre_srcs": pre_srcs,
        "post_srcs": post_srcs,
        "positive_control_peer_pcap_packets": ctrl_cnt,
        "positive_control_ok": ctrl_ok,
        "note": "Full 1800s (30-min) capture required for REAL-PROVEN." if not is_full_30m else "Full 1800s capture completed.",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out = EV_DIR / "result.json"
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(doc, indent=2))
    if clean_idle:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
