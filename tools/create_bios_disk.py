#!/usr/bin/env python3
"""
create_bios_disk.py - Produces `kashos-bios.img` using the EXACT SAME GPT + FAT32 ESP
+ KashFS Partition 2 disk layout as `kashos-uefi.img` (Hybrid MBR 0..446 + Stage 2 LBA 34..96).
"""

import os
import shutil
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from create_efi_disk import create_fat32_esp_image


def main():
    print("=" * 60)
    print("  KashOS v0.3 Unified Hybrid UEFI/SeaBIOS Disk Builder")
    print("============================================================")
    bootx64 = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "BOOTX64.EFI")
    kernel_elf = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "kernel.elf")
    rootsrv_elf = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "rootserver.elf")
    bios_img = os.path.join(ROOT_DIR, "kashos-bios.img")
    uefi_img = os.path.join(ROOT_DIR, "kashos-uefi.img")
    hybrid_iso = os.path.join(ROOT_DIR, "kashos-hybrid.iso")

    create_fat32_esp_image(
        bootx64,
        bios_img,
        total_size_mb=160,
        kernel_path=kernel_elf,
        rootsrv_path=rootsrv_elf,
    )
    if os.path.exists(uefi_img):
        shutil.copy2(bios_img, uefi_img)
    print(f"SUCCESS: Created unified Hybrid UEFI+BIOS image {bios_img} (exact layout match with kashos-uefi.img)")
    if os.path.exists(hybrid_iso):
        print(f"Note: legacy ISO remains at {hybrid_iso}")


if __name__ == "__main__":
    main()
