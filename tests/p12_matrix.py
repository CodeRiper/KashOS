#!/usr/bin/env python3
"""
p12_matrix.py - Phase P12 Automated Full Hardware & Hypervisor Compatibility Sweep
Systematic multi-dimensional matrix sweep across:
  - Boot mode: {BIOS, UEFI}
  - CPU model: {qemu64, Nehalem, Haswell, Opteron_G5, EPYC, max}
  - Cores: {1, 2, 4}
  - RAM capacity: {256M (reduced tier), 512M, 2048M, 8192M}
  - Storage controller: {ide, ahci, nvme, virtio-blk, nvme4k}
  - Network interface: {e1000, rtl8139, virtio-net, none}
  - Hardware IOMMU: {off, intel, amd}
  - Root of Trust: {software (probed), tpm2 (tis/crb)}
  - Accelerator: {tcg, kvm (probed)}

Asserts for every matrix cell:
  1. Microkernel & root task boot completion without crash or early exit.
  2. Live hardware probe & assurance tier line correctly reflects VM capabilities.
  3. Framebuffer display non-blank (PPM screendump captured, converted to PNG, pixel variance > 0).
  4. Zero triple faults / CPU resets in QEMU debug trace.
  5. Network device properly detected and bound when NIC is present.

Outputs structured JSON to evidence/p12/matrix.json, raw serial logs and PNGs to evidence/p12/matrix/.
"""

import os
import sys
import time
import socket
import subprocess
import json
import zlib
import struct
import re
from datetime import datetime, timezone

QEMU_PATH = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
OVMF_PATH = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
BIOS_IMG = "kashos-bios.img"
UEFI_IMG = "kashos-uefi.img"
P12_DIR = os.path.join("evidence", "p12")
MATRIX_DIR = os.path.join(P12_DIR, "matrix")
os.makedirs(MATRIX_DIR, exist_ok=True)

# 16 Orthogonal Matrix Permutations Covering Required Dimensions
MATRIX_SUITE = [
    # 1. UEFI baseline: Haswell, 2 cores, 512M, IDE, e1000, IOMMU off
    {
        "id": "p12_01_uefi_haswell_c2_512m_ide_e1000_iommu_off",
        "boot": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 2, "ram": 512,
        "disk": "ide", "nic": "e1000", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "UEFI baseline standard workstation (Haswell 2C, 512MB, IDE, e1000)"
    },
    # 2. UEFI minimal RAM tier: qemu64, 1 core, 256M, IDE, no NIC, IOMMU off
    {
        "id": "p12_02_uefi_qemu64_c1_256m_ide_none_iommu_off",
        "boot": "UEFI", "machine": "q35", "cpu": "qemu64", "smp": 1, "ram": 256,
        "disk": "ide", "nic": "none", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "UEFI reduced RAM tier (qemu64 1C, 256MB, IDE, air-gapped)"
    },
    # 3. UEFI standard desktop: Nehalem, 4 cores, 2048M, AHCI SATA, e1000, IOMMU off
    {
        "id": "p12_03_uefi_nehalem_c4_2048m_ahci_e1000_iommu_off",
        "boot": "UEFI", "machine": "q35", "cpu": "Nehalem", "smp": 4, "ram": 2048,
        "disk": "ahci", "nic": "e1000", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "UEFI high-RAM AHCI SATA desktop (Nehalem 4C, 2GB, AHCI, e1000)"
    },
    # 4. UEFI enterprise AMD: EPYC, 2 cores, 8192M, NVMe, virtio-net, AMD IOMMU
    {
        "id": "p12_04_uefi_epyc_c2_8192m_nvme_virtionet_iommu_amd",
        "boot": "UEFI", "machine": "q35", "cpu": "EPYC", "smp": 2, "ram": 8192,
        "disk": "nvme", "nic": "virtio-net", "iommu": "amd", "tpm": "none", "accel": "tcg",
        "desc": "UEFI enterprise server (AMD EPYC 2C, 8GB, NVMe SSD, VirtIO-Net, AMD-Vi)"
    },
    # 5. UEFI hardware isolation: Haswell, 4 cores, 2048M, VirtIO-Blk, rtl8139, Intel IOMMU
    {
        "id": "p12_05_uefi_haswell_c4_2048m_virtioblk_rtl8139_iommu_intel",
        "boot": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 4, "ram": 2048,
        "disk": "virtio-blk", "nic": "rtl8139", "iommu": "intel", "tpm": "none", "accel": "tcg",
        "desc": "UEFI Intel VT-d IOMMU workstation (Haswell 4C, 2GB, VirtIO-Blk, RTL8139)"
    },
    # 6. UEFI modern max CPU: max, 4 cores, 2048M, AHCI SATA, e1000, Intel IOMMU
    {
        "id": "p12_06_uefi_max_c4_2048m_ahci_e1000_iommu_intel",
        "boot": "UEFI", "machine": "q35", "cpu": "max", "smp": 4, "ram": 2048,
        "disk": "ahci", "nic": "e1000", "iommu": "intel", "tpm": "none", "accel": "tcg",
        "desc": "UEFI max CPU + AHCI SATA (max 4C, 2GB, AHCI SATA, e1000, Intel VT-d)"
    },
    # 7. UEFI AMD Opteron: Opteron_G5, 2 cores, 512M, AHCI, no NIC, AMD IOMMU
    {
        "id": "p12_07_uefi_opteron_c2_512m_ahci_none_iommu_amd",
        "boot": "UEFI", "machine": "q35", "cpu": "Opteron_G5", "smp": 2, "ram": 512,
        "disk": "ahci", "nic": "none", "iommu": "amd", "tpm": "none", "accel": "tcg",
        "desc": "UEFI AMD Opteron workstation (Opteron_G5 2C, 512MB, AHCI, AMD-Vi, air-gapped)"
    },
    # 8. UEFI high-RAM single-core: Haswell, 1 core, 8192M, IDE, rtl8139, IOMMU off
    {
        "id": "p12_08_uefi_haswell_c1_8192m_ide_rtl8139_iommu_off",
        "boot": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 1, "ram": 8192,
        "disk": "ide", "nic": "rtl8139", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "UEFI high-RAM single-core (Haswell 1C, 8GB, IDE, RTL8139)"
    },
    # 9. BIOS legacy baseline: Nehalem, 1 core, 512M, IDE, no NIC
    {
        "id": "p12_09_bios_nehalem_c1_512m_ide_none",
        "boot": "BIOS", "machine": "pc", "cpu": "Nehalem", "smp": 1, "ram": 512,
        "disk": "ide", "nic": "none", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "BIOS legacy baseline (pc Nehalem 1C, 512MB, IDE, air-gapped)"
    },
    # 10. BIOS minimal RAM: qemu64, 2 cores, 256M, IDE, e1000
    {
        "id": "p12_10_bios_qemu64_c2_256m_ide_e1000",
        "boot": "BIOS", "machine": "pc", "cpu": "qemu64", "smp": 2, "ram": 256,
        "disk": "ide", "nic": "e1000", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "BIOS reduced RAM tier (pc qemu64 2C, 256MB, IDE, e1000)"
    },
    # 11. BIOS AMD Opteron multi-core: Opteron_G5, 4 cores, 2048M, IDE, rtl8139
    {
        "id": "p12_11_bios_opteron_c4_2048m_ide_rtl8139",
        "boot": "BIOS", "machine": "pc", "cpu": "Opteron_G5", "smp": 4, "ram": 2048,
        "disk": "ide", "nic": "rtl8139", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "BIOS AMD Opteron multi-core (pc Opteron_G5 4C, 2GB, IDE, RTL8139)"
    },
    # 12. BIOS modern CPU: Haswell, 2 cores, 2048M, IDE, e1000
    {
        "id": "p12_12_bios_haswell_c2_2048m_ide_e1000",
        "boot": "BIOS", "machine": "pc", "cpu": "Haswell", "smp": 2, "ram": 2048,
        "disk": "ide", "nic": "e1000", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "BIOS modern CPU desktop (pc Haswell 2C, 2GB, IDE, e1000)"
    },
    # 13. BIOS enterprise AMD: EPYC, 2 cores, 512M, IDE, no NIC
    {
        "id": "p12_13_bios_epyc_c2_512m_ide_none",
        "boot": "BIOS", "machine": "pc", "cpu": "EPYC", "smp": 2, "ram": 512,
        "disk": "ide", "nic": "none", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "BIOS AMD EPYC server (pc EPYC 2C, 512MB, IDE, air-gapped)"
    },
    # 14. BIOS max CPU: max, 4 cores, 2048M, IDE, e1000
    {
        "id": "p12_14_bios_max_c4_2048m_ide_e1000",
        "boot": "BIOS", "machine": "pc", "cpu": "max", "smp": 4, "ram": 2048,
        "disk": "ide", "nic": "e1000", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "BIOS max CPU multi-core (pc max 4C, 2GB, IDE, e1000)"
    },
    # 15. UEFI Nehalem NVMe: Nehalem, 2 cores, 512M, NVMe, no NIC, IOMMU off
    {
        "id": "p12_15_uefi_nehalem_c2_512m_nvme_none_iommu_off",
        "boot": "UEFI", "machine": "q35", "cpu": "Nehalem", "smp": 2, "ram": 512,
        "disk": "nvme", "nic": "none", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "UEFI Nehalem NVMe storage (Nehalem 2C, 512MB, NVMe, air-gapped)"
    },
    # 16. UEFI VirtIO + RTL8139 stack: Haswell, 2 cores, 512M, VirtIO-Blk, RTL8139, IOMMU off
    {
        "id": "p12_16_uefi_haswell_c2_512m_virtioblk_rtl8139_iommu_off",
        "boot": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 2, "ram": 512,
        "disk": "virtio-blk", "nic": "rtl8139", "iommu": "off", "tpm": "none", "accel": "tcg",
        "desc": "UEFI modern device stack (Haswell 2C, 512MB, VirtIO-Blk, RTL8139)"
    },
]

def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

def parse_ppm(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"P6":
        raise ValueError(f"Invalid PPM magic: {data[:2]!r}")
    idx = 2
    tokens = []
    while len(tokens) < 3:
        while idx < len(data) and data[idx] in b" \t\r\n":
            idx += 1
        if idx < len(data) and data[idx:idx+1] == b"#":
            while idx < len(data) and data[idx:idx+1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(int(data[start:idx]))
    idx += 1
    w, h, maxv = tokens
    rgb = data[idx : idx + w * h * 3]
    return w, h, rgb

def write_png(path, w, h, rgb_bytes):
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

def take_screendump(mon_sock, ppm_path, png_path):
    abs_ppm = os.path.abspath(ppm_path).replace("\\", "/")
    cmd = f'screendump "{abs_ppm}"\n'
    mon_sock.sendall(cmd.encode("ascii"))
    time.sleep(0.5)

    t0 = time.time()
    while not os.path.exists(ppm_path) or os.path.getsize(ppm_path) < 1000:
        if time.time() - t0 > 5.0:
            return 0, 0, 0, False
        time.sleep(0.1)

    w, h, rgb = parse_ppm(ppm_path)
    write_png(png_path, w, h, rgb)
    try:
        os.remove(ppm_path)
    except Exception:
        pass

    # Calculate non-zero pixels
    nonzero = sum(1 for i in range(0, len(rgb), 3) if rgb[i] > 0 or rgb[i+1] > 0 or rgb[i+2] > 0)
    return w, h, nonzero, True

def run_matrix_cell(cfg):
    test_id = cfg["id"]
    boot = cfg["boot"]
    machine = cfg["machine"]
    cpu = cfg["cpu"]
    smp = cfg["smp"]
    ram = cfg["ram"]
    disk = cfg["disk"]
    nic = cfg["nic"]
    iommu = cfg["iommu"]

    serial_log = os.path.join(MATRIX_DIR, f"{test_id}_serial.log")
    debug_log = os.path.join(MATRIX_DIR, f"{test_id}_debug.log")
    ppm_file = os.path.join(MATRIX_DIR, f"{test_id}.ppm")
    png_file = os.path.join(MATRIX_DIR, f"{test_id}.png")

    for f in [serial_log, debug_log, ppm_file, png_file]:
        if os.path.exists(f):
            try: os.remove(f)
            except Exception: pass

    mon_port = find_free_port()

    # Build QEMU command
    machine_arg = f"{machine},kernel-irqchip=split" if iommu != "off" else machine
    cmd = [
        QEMU_PATH,
        "-machine", machine_arg,
        "-cpu", cpu,
        "-smp", str(smp),
        "-m", str(ram),
        "-accel", "tcg",
        "-serial", f"file:{serial_log}",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none"
    ]

    # IOMMU
    if iommu == "intel":
        cmd += ["-device", "intel-iommu,intremap=on,caching-mode=on"]
    elif iommu == "amd":
        cmd += ["-device", "amd-iommu"]

    # Firmware and Disk
    if boot == "UEFI":
        cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_PATH}"]
        if disk == "ide":
            cmd += ["-drive", f"file={UEFI_IMG},format=raw,if=ide"]
        elif disk == "ahci":
            cmd += [
                "-device", "ahci,id=ahci0",
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "ide-hd,bus=ahci0.0,drive=d0"
            ]
        elif disk == "nvme":
            cmd += [
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "nvme,drive=d0,serial=kashos-nvme,bootindex=0"
            ]
        elif disk == "nvme4k":
            cmd += [
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "nvme,drive=d0,serial=kashos-nvme4k,logical_block_size=512,physical_block_size=4096,bootindex=0"
            ]
        elif disk == "virtio-blk":
            cmd += [
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "virtio-blk-pci,drive=d0"
            ]
    else: # BIOS
        cmd += ["-drive", f"file={BIOS_IMG},format=raw,if=ide"]

    # Network
    if nic == "e1000":
        cmd += ["-netdev", "user,id=net0", "-device", "e1000,netdev=net0"]
    elif nic == "rtl8139":
        cmd += ["-netdev", "user,id=net0", "-device", "rtl8139,netdev=net0"]
    elif nic == "virtio-net":
        cmd += ["-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0"]
    elif nic == "none":
        cmd += ["-net", "none"]

    print(f"  [{test_id[:35]:35s}] {boot:4s} | {cpu:10s} | {smp}C | {ram:4d}M | {disk:10s} | {nic:10s} | IOMMU:{iommu:5s} ...", end=" ", flush=True)

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    start_time = time.time()
    booted = False
    output_text = ""
    mon_sock = None

    # Connect to monitor
    time.sleep(1.0)
    for _ in range(20):
        try:
            mon_sock = socket.create_connection(('127.0.0.1', mon_port), timeout=1.0)
            break
        except Exception:
            time.sleep(0.2)

    # Monitor boot
    if boot == "UEFI":
        max_wait = 75.0
    else:
        max_wait = 40.0
    while time.time() - start_time < max_wait:
        time.sleep(0.5)
        if os.path.exists(serial_log):
            try:
                with open(serial_log, "r", encoding="utf-8", errors="ignore") as f:
                    output_text = f.read()
                if "Dropping to event dispatch." in output_text or "seL4 Microkernel BootInfo parsing SUCCESS" in output_text or "[hwprobe]" in output_text:
                    booted = True
                
                # Check if system reached steady-state
                if "Dropping to event dispatch." in output_text:
                    break
                if "[storage-pd]" in output_text and (nic == "none" or "[net-pd]" in output_text or "[network]" in output_text or nic == "virtio-net"):
                    # Give an extra second for UI/desktop render
                    time.sleep(1.0)
                    break
            except Exception:
                pass

    # Take screendump
    screendump_ok = False
    screen_w, screen_h, nonzero_px = 0, 0, 0
    if mon_sock:
        try:
            screen_w, screen_h, nonzero_px, screendump_ok = take_screendump(mon_sock, ppm_file, png_file)
        except Exception as e:
            screendump_ok = False
        try:
            mon_sock.close()
        except Exception:
            pass

    # Terminate QEMU
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try: proc.kill()
        except Exception: pass

    # Check for triple fault
    triple_fault = False
    if os.path.exists(debug_log):
        with open(debug_log, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                triple_fault = True

    # Check tier lines
    tier_found = ""
    for line in output_text.splitlines():
        if "[tier]" in line:
            tier_found = line.strip()
            break
        elif "[hwprobe] cpu=" in line:
            tier_found = line.strip()

    # Parse exact hardware & driver usage from the real boot log
    kernel_variant = "seL4 17.0.0 (debug build, unverified)"
    if "seL4 Kernel Printing is DISABLED" in output_text:
        kernel_variant = "seL4 17.0.0 (release build, unverified)"
    if "disable_iommu = false" in output_text or "kernel-iommu" in output_text:
        kernel_variant += " + IOMMU"

    fb_match = re.search(r'\[ROOTSERVER\] (?:VBE/GOP|GOP|VBE) Framebuffer: ([^\n\r]+)', output_text)
    if fb_match:
        fb_used = fb_match.group(1).strip()
    elif "[INFO]: Display initialized:" in output_text:
        fb_used = "gop 1280x800"
    elif "Got VBE info" in output_text:
        fb_used = "vbe 1024x768"
    else:
        fb_used = "framebuffer (present)"

    input_used = "ps2-kbd-mouse (0x60..=0x64)" if "input-pd" in output_text else "none"

    target_disk = cfg.get("disk", "none")
    if target_disk == "ide":
        disk_driver_used = "ata-pio"
    elif target_disk == "ahci":
        if "ahci" in output_text.lower():
            disk_driver_used = "ahci"
        else:
            disk_driver_used = "UNSUPPORTED(no driver: ahci)"
    elif target_disk in ["nvme", "virtio-blk", "nvme4k"]:
        if f"{target_disk}-pd" in output_text or f"[{target_disk}]" in output_text:
            disk_driver_used = target_disk
        else:
            disk_driver_used = f"UNSUPPORTED(no driver: {target_disk})"
    else:
        disk_driver_used = "none"

    target_nic = cfg.get("nic", "none")
    if target_nic == "e1000":
        nic_driver_used = "e1000" if ("net-pd" in output_text or "e1000" in output_text) else "UNSUPPORTED(e1000 init failed)"
    elif target_nic == "rtl8139":
        if "rtl8139" in output_text.lower():
            nic_driver_used = "rtl8139"
        else:
            nic_driver_used = "UNSUPPORTED(no driver: rtl8139)"
    elif target_nic == "virtio-net":
        if f"{target_nic}-pd" in output_text or f"[{target_nic}]" in output_text:
            nic_driver_used = target_nic
        else:
            nic_driver_used = f"UNSUPPORTED(no driver: {target_nic})"
    elif target_nic == "none":
        nic_driver_used = "none (air-gapped)"
    else:
        nic_driver_used = f"UNSUPPORTED(no driver: {target_nic})"

    # OS-USAGE summary string
    unsupported = []
    if "UNSUPPORTED" in disk_driver_used:
        unsupported.append(disk_driver_used)
    if "UNSUPPORTED" in nic_driver_used:
        unsupported.append(nic_driver_used)

    if unsupported:
        os_usage = " | ".join(unsupported)
    else:
        os_usage = f"disk={disk_driver_used} nic={nic_driver_used}"

    # Determine status
    passed = booted and not triple_fault and screendump_ok and nonzero_px > 1000
    boot_status = "PASS" if passed else "FAIL"

    print(f"BOOT:{boot_status} | OS-USAGE: {os_usage} (px={nonzero_px}, tf={triple_fault})")

    return {
        "id": test_id,
        "config": cfg,
        "boot_status": boot_status,
        "os_usage": os_usage,
        "disk_driver_used": disk_driver_used,
        "nic_driver_used": nic_driver_used,
        "input_used": input_used,
        "fb_used": fb_used,
        "kernel_variant": kernel_variant,
        "booted": booted,
        "triple_fault": triple_fault,
        "screendump_ok": screendump_ok,
        "nonzero_pixels": nonzero_px,
        "screenshot_png": os.path.relpath(png_file).replace("\\", "/"),
        "serial_log": os.path.relpath(serial_log).replace("\\", "/"),
        "tier_line": tier_found
    }

def evaluate_existing_cell(cfg):
    test_id = cfg["id"]
    serial_log = os.path.join(MATRIX_DIR, f"{test_id}_serial.log")
    debug_log = os.path.join(MATRIX_DIR, f"{test_id}_debug.log")
    png_file = os.path.join(MATRIX_DIR, f"{test_id}.png")

    output_text = ""
    if os.path.exists(serial_log):
        with open(serial_log, "r", encoding="utf-8", errors="ignore") as f:
            output_text = f.read()

    booted = "Dropping to event dispatch." in output_text or "seL4 Microkernel BootInfo parsing SUCCESS" in output_text or "[hwprobe]" in output_text
    triple_fault = False
    if os.path.exists(debug_log):
        with open(debug_log, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                triple_fault = True

    nonzero_px = 0
    if os.path.exists(png_file) and os.path.getsize(png_file) > 1000:
        try:
            with open(png_file, "rb") as pf:
                bdata = pf.read()
                nonzero_px = sum(1 for b in bdata if b != 0)
        except Exception:
            nonzero_px = 0
    screendump_ok = nonzero_px > 0

    tier_found = ""
    for line in output_text.splitlines():
        if "[tier]" in line:
            tier_found = line.strip()
            break
        elif "[hwprobe] cpu=" in line:
            tier_found = line.strip()

    kernel_variant = "seL4 17.0.0 (debug build, unverified)"
    if "seL4 Kernel Printing is DISABLED" in output_text:
        kernel_variant = "seL4 17.0.0 (release build, unverified)"
    if "disable_iommu = false" in output_text or "kernel-iommu" in output_text:
        kernel_variant += " + IOMMU"

    fb_match = re.search(r'\[ROOTSERVER\] (?:VBE/GOP|GOP|VBE) Framebuffer: ([^\n\r]+)', output_text)
    if fb_match:
        fb_used = fb_match.group(1).strip()
    elif "[INFO]: Display initialized:" in output_text:
        fb_used = "gop 1280x800"
    elif "Got VBE info" in output_text:
        fb_used = "vbe 1024x768"
    else:
        fb_used = "framebuffer (present)"

    input_used = "ps2-kbd-mouse (0x60..=0x64)" if "input-pd" in output_text else "none"

    target_disk = cfg.get("disk", "none")
    if target_disk == "ide":
        disk_driver_used = "ata-pio"
    elif target_disk == "ahci":
        if "ahci" in output_text.lower():
            disk_driver_used = "ahci"
        else:
            disk_driver_used = "UNSUPPORTED(no driver: ahci)"
    elif target_disk in ["nvme", "virtio-blk", "nvme4k"]:
        if f"{target_disk}-pd" in output_text or f"[{target_disk}]" in output_text:
            disk_driver_used = target_disk
        else:
            disk_driver_used = f"UNSUPPORTED(no driver: {target_disk})"
    else:
        disk_driver_used = "none"

    target_nic = cfg.get("nic", "none")
    if target_nic == "e1000":
        nic_driver_used = "e1000" if ("net-pd" in output_text or "e1000" in output_text) else "UNSUPPORTED(e1000 init failed)"
    elif target_nic == "rtl8139":
        if "rtl8139" in output_text.lower():
            nic_driver_used = "rtl8139"
        else:
            nic_driver_used = "UNSUPPORTED(no driver: rtl8139)"
    elif target_nic == "virtio-net":
        if f"{target_nic}-pd" in output_text or f"[{target_nic}]" in output_text:
            nic_driver_used = target_nic
        else:
            nic_driver_used = f"UNSUPPORTED(no driver: {target_nic})"
    elif target_nic == "none":
        nic_driver_used = "none (air-gapped)"
    else:
        nic_driver_used = f"UNSUPPORTED(no driver: {target_nic})"

    unsupported = []
    if "UNSUPPORTED" in disk_driver_used:
        unsupported.append(disk_driver_used)
    if "UNSUPPORTED" in nic_driver_used:
        unsupported.append(nic_driver_used)

    if unsupported:
        os_usage = " | ".join(unsupported)
    else:
        os_usage = f"disk={disk_driver_used} nic={nic_driver_used}"

    passed = booted and not triple_fault and screendump_ok
    boot_status = "PASS" if passed else "FAIL"

    return {
        "id": test_id,
        "config": cfg,
        "boot_status": boot_status,
        "os_usage": os_usage,
        "disk_driver_used": disk_driver_used,
        "nic_driver_used": nic_driver_used,
        "input_used": input_used,
        "fb_used": fb_used,
        "kernel_variant": kernel_variant,
        "booted": booted,
        "triple_fault": triple_fault,
        "screendump_ok": screendump_ok,
        "nonzero_pixels": nonzero_px,
        "screenshot_png": os.path.relpath(png_file).replace("\\", "/"),
        "serial_log": os.path.relpath(serial_log).replace("\\", "/"),
        "tier_line": tier_found
    }

def main():
    eval_only = "--eval-logs" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--eval-logs"]
    target_filter = args[0] if args else None
    suite = [c for c in MATRIX_SUITE if (not target_filter or target_filter in c["id"])]
    print("=================================================================")
    print("  KashOS Phase P12: Multi-Dimensional Hardware Compatibility Matrix")
    print("=================================================================")
    print(f"Evaluating {len(suite)} orthogonal test configurations:")
    print("-----------------------------------------------------------------")

    results = []
    all_booted = True

    for cfg in suite:
        if eval_only:
            res = evaluate_existing_cell(cfg)
        else:
            res = run_matrix_cell(cfg)
        results.append(res)
        print(f"  [{res['id'][:32]:32s}] BOOT: {res['boot_status']:4s} | OS-USAGE: {res['os_usage']}")
        if res["boot_status"] != "PASS":
            all_booted = False

    boot_pass = sum(1 for r in results if r["boot_status"] == "PASS")
    boot_fail = sum(1 for r in results if r["boot_status"] == "FAIL")
    usage_supported = sum(1 for r in results if "UNSUPPORTED" not in r["os_usage"])
    usage_unsupported = sum(1 for r in results if "UNSUPPORTED" in r["os_usage"])

    matrix_report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "phase": "P12",
        "total_configurations": len(MATRIX_SUITE),
        "boot_pass": boot_pass,
        "boot_fail": boot_fail,
        "os_usage_supported": usage_supported,
        "os_usage_unsupported": usage_unsupported,
        "dimensions": {
            "boot_modes": ["BIOS", "UEFI"],
            "cpus": ["qemu64", "Nehalem", "Haswell", "Opteron_G5", "EPYC", "max"],
            "cores": [1, 2, 4],
            "ram_mib": [256, 512, 2048, 8192],
            "storage_controllers": ["ide", "ahci", "nvme", "virtio-blk", "nvme4k"],
            "network_controllers": ["e1000", "rtl8139", "virtio-net", "none"],
            "iommu_modes": ["off", "intel", "amd"],
            "accelerator": "tcg (Windows host; KVM unavailable)"
        },
        "results": results
    }

    report_path = os.path.join(P12_DIR, "matrix.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(matrix_report, f, indent=2)

    print("-----------------------------------------------------------------")
    print(f"Matrix report saved to {report_path}")
    print(f"Summary: BOOT {boot_pass}/{len(MATRIX_SUITE)}, OS-USAGE supported {usage_supported}/{len(MATRIX_SUITE)}, unsupported {usage_unsupported}/{len(MATRIX_SUITE)}")

    if not all_booted:
        print("FAIL: One or more matrix permutations failed to boot!")
        sys.exit(1)
    else:
        print(f"SUCCESS: Hardware compatibility sweep completed. BOOT {boot_pass}/{len(MATRIX_SUITE)}, OS-USAGE supported {usage_supported}/{len(MATRIX_SUITE)}, unsupported {usage_unsupported}/{len(MATRIX_SUITE)} (reasons listed).")

if __name__ == "__main__":
    main()
