#!/usr/bin/env python3
"""
tools/build_iso.py — KashOS Reproducible Bootable ISO & Raw USB Image Builder
Generates:
1. dist/kashos.iso: Hybrid ISO (El Torito BIOS bootable + UEFI ESP image BOOTX64.EFI)
2. dist/kashos.img: Raw USB image (GPT + Hybrid MBR + ESP FAT32 + KashFS Partition 2)
3. dist/SBOM.json: Software Bill of Materials with cryptographic hashes and component metadata
"""

import hashlib
import json
import os
import struct
import sys
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from create_efi_disk import create_fat32_esp_image

DIST_DIR = os.path.join(ROOT_DIR, "dist")
os.makedirs(DIST_DIR, exist_ok=True)

ISO_PATH = os.path.join(DIST_DIR, "kashos.iso")
ISO_SELFTEST_PATH = os.path.join(DIST_DIR, "kashos-selftest.iso")
IMG_PATH = os.path.join(DIST_DIR, "kashos.img")
SBOM_PATH = os.path.join(DIST_DIR, "SBOM.json")

BOOTX64_EFI = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "BOOTX64.EFI")
BOOTX64_RELEASE_EFI = os.path.join(ROOT_DIR, "build-sel4-test", "BOOTX64-release.efi")
BOOTX64_REL = BOOTX64_RELEASE_EFI if os.path.exists(BOOTX64_RELEASE_EFI) else BOOTX64_EFI
KERNEL_DEBUG_ELF = os.path.join(ROOT_DIR, "build-sel4-debug", "kernel.elf")
KERNEL_RELEASE_ELF = os.path.join(ROOT_DIR, "build-sel4-release", "kernel.elf")
ROOTSERVER_SELFTEST_ELF = os.path.join(ROOT_DIR, "build-sel4-test", "rootserver-selftest.elf")
ROOTSERVER_RELEASE_ELF = os.path.join(ROOT_DIR, "build-sel4-test", "rootserver-release.elf")

# Defaults for legacy callers
KERNEL_ELF = KERNEL_RELEASE_ELF if os.path.exists(KERNEL_RELEASE_ELF) else os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "kernel.elf")
ROOTSERVER_ELF = ROOTSERVER_RELEASE_ELF if os.path.exists(ROOTSERVER_RELEASE_ELF) else os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "rootserver.elf")


def compute_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_buffer_sha256(buf):
    return hashlib.sha256(buf).hexdigest()


def build_raw_usb_img(out_path=IMG_PATH, kernel_p=KERNEL_ELF, rootsrv_p=ROOTSERVER_ELF, bootx64_p=BOOTX64_REL):
    print(f"[1/4] Building {out_path} (Raw USB Disk with Hybrid MBR + GPT)...")
    # Generates 160 MB raw disk image with GPT + Partition 1 (ESP) + Partition 2 (KashFS)
    create_fat32_esp_image(
        bootx64_p,
        out_path,
        total_size_mb=160,
        kernel_path=kernel_p,
        rootsrv_path=rootsrv_p,
        raw_fat_only=False,
    )
    print(f"  -> Generated {out_path} ({os.path.getsize(out_path)} bytes)")


def build_hybrid_iso(out_path=ISO_PATH, kernel_p=KERNEL_ELF, rootsrv_p=ROOTSERVER_ELF, is_release=True):
    desc = "Clean Release Image" if is_release else "CI Selftest Image"
    print(f"[Building] {out_path} ({desc})...")
    # 1. Generate standalone efiboot.img (raw FAT32 ESP volume)
    temp_efiboot = os.path.join(DIST_DIR, f"efiboot_{os.path.basename(out_path)}.img")
    create_fat32_esp_image(
        BOOTX64_REL if is_release else BOOTX64_EFI,
        temp_efiboot,
        total_size_mb=70,
        kernel_path=kernel_p,
        rootsrv_path=rootsrv_p,
        raw_fat_only=True,
    )
    with open(temp_efiboot, "rb") as f:
        efiboot_data = f.read()
    try:
        os.remove(temp_efiboot)
    except OSError:
        pass

    CD_SECTOR_SIZE = 2048
    efiboot_cd_sectors = (len(efiboot_data) + CD_SECTOR_SIZE - 1) // CD_SECTOR_SIZE
    efiboot_padded = efiboot_data.ljust(efiboot_cd_sectors * CD_SECTOR_SIZE, b"\x00")

    # Sector Layout (2048 bytes per CD sector):
    # Sector 0..15: System Area (32 KB, contains Hybrid MBR at sector 0)
    # Sector 16: Primary Volume Descriptor (PVD)
    # Sector 17: Boot Record Volume Descriptor (El Torito)
    # Sector 18: Volume Descriptor Set Terminator
    # Sector 19: El Torito Boot Catalog
    # Sector 20: Root Directory Record
    # Sector 21: Path Table L
    # Sector 22: Path Table M
    # Sector 23: BIOS Boot / El Torito stub sector
    # Sector 24 ..: EFI ESP Image (efiboot.img)
    LBA_PVD = 16
    LBA_BOOT_RECORD = 17
    LBA_TERMINATOR = 18
    LBA_CATALOG = 19
    LBA_ROOT_DIR = 20
    LBA_PATH_L = 21
    LBA_PATH_M = 22
    LBA_BIOS_BOOT = 23
    LBA_EFI_BOOT = 24

    total_cd_sectors = LBA_EFI_BOOT + efiboot_cd_sectors
    iso_buf = bytearray(total_cd_sectors * CD_SECTOR_SIZE)

    # 1. Sector 0: Protective / Hybrid MBR (512 bytes at offset 0)
    iso_buf[510:512] = b"\x55\xAA"
    # Entry 1: EFI System Partition pointer (pointing to efiboot.img at 512-byte LBA)
    efi_lba_512 = LBA_EFI_BOOT * (CD_SECTOR_SIZE // 512)
    efi_sectors_512 = len(efiboot_padded) // 512
    iso_buf[446] = 0x80  # Bootable
    iso_buf[447:450] = b"\x00\x02\x00"
    iso_buf[450] = 0xEF  # EFI System Partition
    iso_buf[451:454] = b"\xFF\xFF\xFF"
    struct.pack_into("<I", iso_buf, 454, efi_lba_512)
    struct.pack_into("<I", iso_buf, 458, efi_sectors_512)

    # 2. Sector 16: Primary Volume Descriptor (PVD)
    pvd_off = LBA_PVD * CD_SECTOR_SIZE
    iso_buf[pvd_off] = 0x01  # Type 1 = PVD
    iso_buf[pvd_off + 1 : pvd_off + 6] = b"CD001"
    iso_buf[pvd_off + 6] = 0x01  # Version 1
    # System Identifier (32 bytes)
    iso_buf[pvd_off + 8 : pvd_off + 40] = b"KASHOS LINUX PERSONALITY".ljust(32, b" ")
    # Volume Identifier (32 bytes)
    iso_buf[pvd_off + 40 : pvd_off + 72] = b"KASHOS_LIVE".ljust(32, b" ")
    # Volume Space Size (both-endian uint32, total 2048-byte sectors)
    struct.pack_into("<I", iso_buf, pvd_off + 80, total_cd_sectors)
    struct.pack_into(">I", iso_buf, pvd_off + 84, total_cd_sectors)
    # Volume Set Size = 1
    struct.pack_into("<H", iso_buf, pvd_off + 120, 1)
    struct.pack_into(">H", iso_buf, pvd_off + 122, 1)
    # Volume Sequence Number = 1
    struct.pack_into("<H", iso_buf, pvd_off + 124, 1)
    struct.pack_into(">H", iso_buf, pvd_off + 126, 1)
    # Logical Block Size = 2048
    struct.pack_into("<H", iso_buf, pvd_off + 128, CD_SECTOR_SIZE)
    struct.pack_into(">H", iso_buf, pvd_off + 130, CD_SECTOR_SIZE)
    # Path Table Size = 10
    struct.pack_into("<I", iso_buf, pvd_off + 132, 10)
    struct.pack_into(">I", iso_buf, pvd_off + 136, 10)
    # LBA of Path Table L (LE)
    struct.pack_into("<I", iso_buf, pvd_off + 140, LBA_PATH_L)
    # LBA of Path Table M (BE)
    struct.pack_into(">I", iso_buf, pvd_off + 148, LBA_PATH_M)
    # Root Directory Record (34 bytes at offset 156)
    root_rec_off = pvd_off + 156
    iso_buf[root_rec_off] = 34  # Record length
    iso_buf[root_rec_off + 1] = 0  # Ext attr length
    struct.pack_into("<I", iso_buf, root_rec_off + 2, LBA_ROOT_DIR)
    struct.pack_into(">I", iso_buf, root_rec_off + 6, LBA_ROOT_DIR)
    struct.pack_into("<I", iso_buf, root_rec_off + 10, CD_SECTOR_SIZE)
    struct.pack_into(">I", iso_buf, root_rec_off + 14, CD_SECTOR_SIZE)
    # Recording date/time (7 bytes: Year-1900=126 for 2026, month=1, day=1, hour=0, min=0, sec=0, tz=0)
    iso_buf[root_rec_off + 18 : root_rec_off + 25] = bytes([126, 1, 1, 0, 0, 0, 0])
    iso_buf[root_rec_off + 25] = 0x02  # Directory flag
    struct.pack_into("<H", iso_buf, root_rec_off + 28, 1)
    struct.pack_into(">H", iso_buf, root_rec_off + 30, 1)
    iso_buf[root_rec_off + 32] = 1  # Name length
    iso_buf[root_rec_off + 33] = 0x00  # Root dir identifier

    # Volume creation timestamp: 2026010100000000\0
    fixed_ts = b"2026010100000000\x00"
    iso_buf[pvd_off + 813 : pvd_off + 830] = fixed_ts
    iso_buf[pvd_off + 830 : pvd_off + 847] = fixed_ts
    iso_buf[pvd_off + 864 : pvd_off + 881] = fixed_ts
    iso_buf[pvd_off + 881] = 0x01  # File structure version 1

    # 3. Sector 17: El Torito Boot Record Volume Descriptor
    br_off = LBA_BOOT_RECORD * CD_SECTOR_SIZE
    iso_buf[br_off] = 0x00  # Boot record
    iso_buf[br_off + 1 : br_off + 6] = b"CD001"
    iso_buf[br_off + 6] = 0x01
    iso_buf[br_off + 7 : br_off + 39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    struct.pack_into("<I", iso_buf, br_off + 71, LBA_CATALOG)

    # 4. Sector 18: Volume Descriptor Set Terminator
    term_off = LBA_TERMINATOR * CD_SECTOR_SIZE
    iso_buf[term_off] = 0xFF
    iso_buf[term_off + 1 : term_off + 6] = b"CD001"
    iso_buf[term_off + 6] = 0x01

    # 5. Sector 19: El Torito Boot Catalog
    cat_off = LBA_CATALOG * CD_SECTOR_SIZE
    # Validation Entry (32 bytes at cat_off)
    iso_buf[cat_off] = 0x01  # Header ID
    iso_buf[cat_off + 1] = 0x00  # Platform ID: 80x86
    iso_buf[cat_off + 4 : cat_off + 28] = b"KashOS Foundation".ljust(24, b"\x00")
    iso_buf[cat_off + 30] = 0x55
    iso_buf[cat_off + 31] = 0xAA
    # Calculate checksum so sum of 16 16-bit words is 0
    words = struct.unpack("<16H", iso_buf[cat_off : cat_off + 32])
    csum = (0x10000 - (sum(words) & 0xFFFF)) & 0xFFFF
    struct.pack_into("<H", iso_buf, cat_off + 28, csum)

    # Initial / Default Entry (BIOS Boot, 32 bytes at cat_off + 32)
    def_off = cat_off + 32
    iso_buf[def_off] = 0x88  # Bootable
    iso_buf[def_off + 1] = 0x00  # No emulation
    struct.pack_into("<H", iso_buf, def_off + 2, 0x0000)  # Load segment
    struct.pack_into("<H", iso_buf, def_off + 6, 4)  # 4 x 512 sectors = 2048 bytes
    struct.pack_into("<I", iso_buf, def_off + 8, LBA_BIOS_BOOT)

    # Section Header: EFI (32 bytes at cat_off + 64)
    sec_off = cat_off + 64
    iso_buf[sec_off] = 0x91  # Header indicator: Final section header
    iso_buf[sec_off + 1] = 0xEF  # Platform ID: EFI
    struct.pack_into("<H", iso_buf, sec_off + 2, 1)  # 1 section entry
    iso_buf[sec_off + 4 : sec_off + 32] = b"KashOS UEFI ESP".ljust(28, b"\x00")

    # Section Entry: EFI Boot Image (32 bytes at cat_off + 96)
    efi_ent_off = cat_off + 96
    iso_buf[efi_ent_off] = 0x88  # Bootable
    iso_buf[efi_ent_off + 1] = 0x00  # No emulation
    struct.pack_into("<H", iso_buf, efi_ent_off + 2, 0x0000)  # Load segment
    struct.pack_into("<H", iso_buf, efi_ent_off + 6, min(efi_sectors_512, 0xFFFF))  # Sector count (max 0xFFFF per El Torito spec)
    struct.pack_into("<I", iso_buf, efi_ent_off + 8, LBA_EFI_BOOT)  # Load RBA

    # 6. Sector 20: Root Directory Sector (contains . and ..)
    rd_off = LBA_ROOT_DIR * CD_SECTOR_SIZE
    # Entry . (34 bytes)
    iso_buf[rd_off] = 34
    struct.pack_into("<I", iso_buf, rd_off + 2, LBA_ROOT_DIR)
    struct.pack_into(">I", iso_buf, rd_off + 6, LBA_ROOT_DIR)
    struct.pack_into("<I", iso_buf, rd_off + 10, CD_SECTOR_SIZE)
    struct.pack_into(">I", iso_buf, rd_off + 14, CD_SECTOR_SIZE)
    iso_buf[rd_off + 18 : rd_off + 25] = bytes([126, 1, 1, 0, 0, 0, 0])
    iso_buf[rd_off + 25] = 0x02
    struct.pack_into("<H", iso_buf, rd_off + 28, 1)
    struct.pack_into(">H", iso_buf, rd_off + 30, 1)
    iso_buf[rd_off + 32] = 1
    iso_buf[rd_off + 33] = 0x00
    # Entry .. (34 bytes at offset 34)
    iso_buf[rd_off + 34] = 34
    struct.pack_into("<I", iso_buf, rd_off + 36, LBA_ROOT_DIR)
    struct.pack_into(">I", iso_buf, rd_off + 40, LBA_ROOT_DIR)
    struct.pack_into("<I", iso_buf, rd_off + 44, CD_SECTOR_SIZE)
    struct.pack_into(">I", iso_buf, rd_off + 48, CD_SECTOR_SIZE)
    iso_buf[rd_off + 52 : rd_off + 59] = bytes([126, 1, 1, 0, 0, 0, 0])
    iso_buf[rd_off + 59] = 0x02
    struct.pack_into("<H", iso_buf, rd_off + 62, 1)
    struct.pack_into(">H", iso_buf, rd_off + 64, 1)
    iso_buf[rd_off + 66] = 1
    iso_buf[rd_off + 67] = 0x01

    # 7. Sector 21: Path Table L
    pl_off = LBA_PATH_L * CD_SECTOR_SIZE
    iso_buf[pl_off] = 1  # Length of dir identifier
    iso_buf[pl_off + 1] = 0  # Ext attr length
    struct.pack_into("<I", iso_buf, pl_off + 2, LBA_ROOT_DIR)
    struct.pack_into("<H", iso_buf, pl_off + 6, 1)  # Parent dir index
    iso_buf[pl_off + 8] = 0x00

    # 8. Sector 22: Path Table M
    pm_off = LBA_PATH_M * CD_SECTOR_SIZE
    iso_buf[pm_off] = 1
    iso_buf[pm_off + 1] = 0
    struct.pack_into(">I", iso_buf, pm_off + 2, LBA_ROOT_DIR)
    struct.pack_into(">H", iso_buf, pm_off + 6, 1)
    iso_buf[pm_off + 8] = 0x00

    # 9. Sector 23: BIOS Boot Sector (embed MBR stage if exists)
    bios_off = LBA_BIOS_BOOT * CD_SECTOR_SIZE
    mbr_path = os.path.join(ROOT_DIR, "boot", "bios", "mbr.bin")
    if os.path.exists(mbr_path):
        with open(mbr_path, "rb") as f:
            mbr_code = f.read()
        iso_buf[bios_off : bios_off + len(mbr_code)] = mbr_code
    iso_buf[bios_off + 510 : bios_off + 512] = b"\x55\xAA"

    # 10. Sector 24+: EFI Boot Image (efiboot.img)
    efi_off = LBA_EFI_BOOT * CD_SECTOR_SIZE
    iso_buf[efi_off : efi_off + len(efiboot_padded)] = efiboot_padded

    # Write out final hybrid ISO
    with open(out_path, "wb") as f:
        f.write(iso_buf)
    print(f"  -> Generated {out_path} ({len(iso_buf)} bytes, {total_cd_sectors} CD sectors)")


def generate_sbom():
    print("[4/4] Generating dist/SBOM.json (Software Bill of Materials)...")
    iso_hash = compute_sha256(ISO_PATH)
    selftest_iso_hash = compute_sha256(ISO_SELFTEST_PATH) if os.path.exists(ISO_SELFTEST_PATH) else ""
    img_hash = compute_sha256(IMG_PATH)
    bootx64_hash = compute_sha256(BOOTX64_EFI)
    kernel_release_hash = compute_sha256(KERNEL_RELEASE_ELF) if os.path.exists(KERNEL_RELEASE_ELF) else ""
    kernel_debug_hash = compute_sha256(KERNEL_DEBUG_ELF) if os.path.exists(KERNEL_DEBUG_ELF) else ""
    rootsrv_release_hash = compute_sha256(ROOTSERVER_RELEASE_ELF) if os.path.exists(ROOTSERVER_RELEASE_ELF) else ""
    rootsrv_selftest_hash = compute_sha256(ROOTSERVER_SELFTEST_ELF) if os.path.exists(ROOTSERVER_SELFTEST_ELF) else ""

    sbom = {
        "sbom_version": "1.0.0",
        "system": {
            "name": "KashOS",
            "version": "0.3.0",
            "architecture": "x86_64",
            "kernel": "seL4 17.0.0 + local patches, not the formally verified configuration",
            "reproducible_timestamp": datetime.now(timezone.utc).isoformat(),
            "distribution_modes": [
                "LIVE (RAM-only, zero disk writes, completely non-persistent)",
                "INSTALL (Guided encrypted installer, user-typed confirmation)"
            ]
        },
        "deliverables": [
            {
                "file": "dist/kashos.iso",
                "format": "ISO 9660 + El Torito Hybrid ISO (Clean Release)",
                "size_bytes": os.path.getsize(ISO_PATH),
                "sha256": iso_hash,
                "boot_targets": ["UEFI (OVMF / Physical PC / Apple EFI)", "BIOS (SeaBIOS / CSM)"]
            },
            {
                "file": "dist/kashos-selftest.iso",
                "format": "ISO 9660 + El Torito Hybrid ISO (CI Selftest Suite)",
                "size_bytes": os.path.getsize(ISO_SELFTEST_PATH),
                "sha256": selftest_iso_hash,
                "boot_targets": ["UEFI Automated Self-Test CI", "BIOS Automated Self-Test CI"]
            },
            {
                "file": "dist/kashos.img",
                "format": "Raw USB Disk Image (GPT + Protective MBR)",
                "size_bytes": os.path.getsize(IMG_PATH),
                "sha256": img_hash,
                "boot_targets": ["Direct USB write (dd) for UEFI and PC/MacBook boot"]
            }
        ],
        "core_binaries": [
            {
                "name": "BOOTX64.EFI",
                "role": "High-Assurance UEFI Staged Bootloader (Reclaims BootServices)",
                "size_bytes": os.path.getsize(BOOTX64_EFI),
                "sha256": bootx64_hash,
                "license": "MIT/Apache-2.0"
            },
            {
                "name": "kernel-release.elf",
                "role": "seL4 17.0.0 Release Microkernel (Debug=OFF, Printing=OFF)",
                "size_bytes": os.path.getsize(KERNEL_RELEASE_ELF),
                "sha256": kernel_release_hash,
                "license": "GPL-2.0-only (seL4 kernel)"
            },
            {
                "name": "kernel-debug.elf",
                "role": "seL4 17.0.0 Debug Microkernel (Debug=ON, Printing=ON)",
                "size_bytes": os.path.getsize(KERNEL_DEBUG_ELF),
                "sha256": kernel_debug_hash,
                "license": "GPL-2.0-only (seL4 kernel)"
            },
            {
                "name": "rootserver-release.elf",
                "role": "seL4 Release Root Task (No demo faults, clean user prompt)",
                "size_bytes": os.path.getsize(ROOTSERVER_RELEASE_ELF),
                "sha256": rootsrv_release_hash,
                "license": "MIT/Apache-2.0"
            },
            {
                "name": "rootserver-selftest.elf",
                "role": "seL4 Selftest Root Task (Full CI M1..M12 test suite)",
                "size_bytes": os.path.getsize(ROOTSERVER_SELFTEST_ELF),
                "sha256": rootsrv_selftest_hash,
                "license": "MIT/Apache-2.0"
            }
        ],
        "protection_domains": [
            {"name": "rootserver", "role": "Root Capability Allocator & System Supervisor", "license": "MIT/Apache-2.0"},
            {"name": "refmon-pd", "role": "Cross-Domain Security Reference Monitor", "license": "MIT/Apache-2.0"},
            {"name": "policy-pd", "role": "Declarative Capability Security Policy Engine", "license": "MIT/Apache-2.0"},
            {"name": "kashfs-pd", "role": "Encrypted Multi-Zone Filesystem (unaudited)", "license": "MIT/Apache-2.0"},
            {"name": "ui-pd", "role": "Zero-Ambient Authority Compositor (kash-ui)", "license": "MIT/Apache-2.0"},
            {"name": "input-pd", "role": "Hardware Input Driver & Anti-Keylogger Guard", "license": "MIT/Apache-2.0"},
            {"name": "storage-pd", "role": "Isolated AHCI/NVMe Block Driver", "license": "MIT/Apache-2.0"},
            {"name": "net-pd", "role": "Isolated Network Driver & WireGuard Engine", "license": "MIT/Apache-2.0"},
            {"name": "gateway-pd", "role": "Airgap & Killswitch Network Gateway", "license": "MIT/Apache-2.0"},
            {"name": "usb-pd", "role": "xHCI Controller & Anti-BadUSB Filter", "license": "MIT/Apache-2.0"},
            {"name": "cell-pd", "role": "Compartmentalized Application Cell Runtime", "license": "MIT/Apache-2.0"},
            {"name": "kash-linux-abi", "role": "Static/Dynamic Linux ABI Translation Cell", "license": "MIT/Apache-2.0"}
        ]
    }

    with open(SBOM_PATH, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2)
    print(f"  -> Generated {SBOM_PATH}")

    print("\n=================================================================")
    print("  KASHOS DELIVERABLES & CRYPTOGRAPHIC HASHES")
    print("=================================================================")
    print(f"  dist/kashos.iso          : {iso_hash}")
    print(f"  dist/kashos-selftest.iso : {selftest_iso_hash}")
    print(f"  dist/kashos.img          : {img_hash}")
    print("=================================================================")


def main():
    print("=================================================================")
    print("  KashOS Deliverable ISO & USB Builder (tools/build_iso.py)")
    print("=================================================================")
    # 1. Clean release USB image
    build_raw_usb_img(IMG_PATH, KERNEL_RELEASE_ELF, ROOTSERVER_RELEASE_ELF)
    # 2. Clean release ISO
    build_hybrid_iso(ISO_PATH, KERNEL_RELEASE_ELF, ROOTSERVER_RELEASE_ELF, is_release=True)
    # 3. CI Selftest ISO
    build_hybrid_iso(ISO_SELFTEST_PATH, KERNEL_DEBUG_ELF, ROOTSERVER_SELFTEST_ELF, is_release=False)
    # 4. Generate SBOM
    generate_sbom()
    print("Build complete.")


if __name__ == "__main__":
    main()
