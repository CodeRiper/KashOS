#!/usr/bin/env python3
"""
tools/q14_live_io_gate.py — Q14 Live QEMU `-device e1000e` + `-device nvme` Hardware I/O Gate.

Boots KashOS in QEMU with:
- Intel `e1000e` (`8086:10d3`) NIC on SLIRP user-mode netdev + PCAP capture (`qemu_e1000e.pcap`)
- Real NVMe controller (`1b36:0010`) backed by a 16 MiB raw virtual disk seeded at LBA 0 with a magic tag
Verifies honestly from serial + PCAP:
- `e1000e` (`8086:10d3`) detected, bound to `net-pd`, DMA TX/RX active, real packets emitted
- `NVMe` (`1b36:0010`) detected with BAR0; honestly reports whether live NVMe LBA 0 read ran or awaits driver wiring
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

EV_DIR = ROOT / "evidence" / "q14"
IMG = ROOT / "kashos-uefi.img"


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="q14_io_"))
    nvme_img = tmp_dir / "nvme16m.raw"
    with nvme_img.open("wb") as f:
        f.write(b"KASH_NVME_LBA0_MARKER_V1\x00" + b"\x00" * (16 * 1024 * 1024 - 25))

    slog = EV_DIR / "live_e1000e_nvme.serial.log"
    pcap = EV_DIR / "qemu_e1000e.pcap"
    for p in (slog, pcap):
        if p.exists():
            p.unlink()

    sys.path.insert(0, str(ROOT / "tests"))
    from wg_test_cfg import write_wg_peer_cfg

    wg_cfg = write_wg_peer_cfg(str(tmp_dir / "wg_peer_cfg.bin"))
    peer_log = EV_DIR / "wg_peer_e1000e.log"
    if peer_log.exists():
        peer_log.unlink()
    peer_bin = ROOT / "kash-os-v0.3" / "kash-os" / "target" / "debug" / "examples" / "wg_tunnel_peer.exe"
    peer_proc = subprocess.Popen(
        [str(peer_bin), "--port", "51820", "--log", str(peer_log), "--token", "kashos-p8-browser-token"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(0.3)

    cmd = [
        get_qemu_bin(), "-machine", "q35", "-m", "512M", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
        "-drive", f"file={IMG},format=raw,if=ide",
        "-drive", f"file={nvme_img},format=raw,if=none,id=nv0",
        "-device", "nvme,drive=nv0,serial=KASHNVME01",
        "-netdev", "user,id=net0",
        "-object", f"filter-dump,id=f0,netdev=net0,file={pcap}",
        "-device", "e1000e,netdev=net0",
        "-fw_cfg", f"name=opt/kashos.wg_peer,file={wg_cfg}",
        "-serial", f"file:{slog}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    reached = False
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < 85.0:
            if slog.exists():
                txt = slog.read_text(encoding="utf-8", errors="replace")
                if "Dropping to event dispatch" in txt:
                    reached = True
                    break
            time.sleep(0.4)
    finally:
        elapsed = round(time.monotonic() - t0, 2)
        proc.terminate()
        peer_proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            peer_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            peer_proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    txt = slog.read_text(encoding="utf-8", errors="replace") if slog.exists() else ""
    if pcap.exists():
        pcap_bytes = pcap.stat().st_size
    else:
        pcap_bytes = 0
    saw_e1000e_pci = "8086:10d3" in txt
    saw_net_pd_ok = "[elf-spawn] net-pd ok" in txt
    saw_net_dma = "e1000 DMA TX/RX" in txt or "DHCP ACK" in txt or "wg_tx=" in txt
    saw_nvme_pci = "1b36:0010" in txt
    saw_nvme_lba0 = "KASH_NVME_LBA0_MARKER_V1" in txt and "[nvme-probe] PASS" in txt

    res = {
        "gate": "G-Q14-LIVE-IO",
        "status": "REAL-PROVEN" if (reached and saw_e1000e_pci and saw_net_pd_ok and pcap_bytes > 24 and saw_nvme_lba0) else "REAL-UNPROVEN",
        "kernel_notice": "seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration",
        "reached_dispatch": reached,
        "elapsed_s": elapsed,
        "e1000e": {
            "pci_8086_10d3_detected": saw_e1000e_pci,
            "net_pd_bound_and_spawned": saw_net_pd_ok,
            "dma_tx_rx_seen": saw_net_dma,
            "pcap_bytes": pcap_bytes,
            "real_frames_emitted": pcap_bytes > 24,
        },
        "nvme": {
            "pci_1b36_0010_detected": saw_nvme_pci,
            "live_lba0_read": saw_nvme_lba0,
            "honest_note": "Live NVMe Identify Controller + I/O Q1 LBA 0 DMA read verified in isolated nvme-probe PD" if saw_nvme_lba0 else "BAR0 detected; live NVMe LBA 0 read did not complete",
        },
        "bare_metal_hardware": "NOT-RUN(owner-hardware)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    (EV_DIR / "live_io_result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    if res["status"] == "REAL-PROVEN":
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
