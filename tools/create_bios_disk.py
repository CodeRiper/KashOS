#!/usr/bin/env python3
"""
create_bios_disk.py - Assembles pure legacy BIOS bootable image (kashos-bios.img and kashos-hybrid.iso)
for KashOS / seL4 on x86_64.
"""

import os
import sys
import struct
import subprocess

LLVM_BIN = r"C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin"
CLANG = os.path.join(LLVM_BIN, "clang.exe")
OBJCOPY = os.path.join(LLVM_BIN, "llvm-objcopy.exe")
LLD = os.path.join(LLVM_BIN, "ld.lld.exe")

KERNEL_ELF = "build-sel4-test/kernel32.elf"
ROOTSERVER_ELF = "build-sel4-test/rootserver.elf"
STORAGE_ELF = "esp/EFI/BOOT/storage.elf"
BIOS_IMG = "kashos-bios.img"
HYBRID_ISO = "kashos-hybrid.iso"

SECTOR_SIZE = 512

def assemble_16(src_file, bin_file, text_addr):
    obj_file = src_file.replace(".s", ".o")
    res1 = subprocess.run([CLANG, "-target", "i386-unknown-none-code16", "-c", src_file, "-o", obj_file], capture_output=True, text=True)
    if res1.returncode != 0:
        print(f"Error assembling {src_file}:", res1.stderr)
        sys.exit(1)
    res2 = subprocess.run([LLD, "-m", "elf_i386", "--oformat=binary", "--image-base=0", f"-Ttext={text_addr}", obj_file, "-o", bin_file], capture_output=True, text=True)
    if res2.returncode != 0:
        print(f"Error linking {obj_file}:", res2.stderr)
        sys.exit(1)

def parse_elf32_segments(elf_path):
    with open(elf_path, "rb") as f:
        data = f.read()
    magic = data[:4]
    if magic != b"\x7fELF":
        raise ValueError("Invalid ELF magic")
    e_entry = struct.unpack_from("<I", data, 24)[0]
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_phnum = struct.unpack_from("<H", data, 44)[0]
    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * 32
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<IIIIIIII", data, off)
        if p_type == 1: # PT_LOAD
            seg_data = data[p_offset : p_offset + p_filesz]
            segments.append({
                "paddr": p_paddr,
                "vaddr": p_vaddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "data": seg_data
            })
    return e_entry, segments

def main():
    print("=" * 60)
    print("  KashOS v0.3 Legacy BIOS Boot Disk Builder")
    print("============================================================")

    # 1. Parse kernel segments
    e_entry, segments = parse_elf32_segments(KERNEL_ELF)
    print(f"Kernel entry point: 0x{e_entry:08X}, {len(segments)} PT_LOAD segments")

    with open(ROOTSERVER_ELF, "rb") as f:
        rootserver_data = f.read()
    with open(STORAGE_ELF, "rb") as f:
        storage_data = f.read()

    # 2. Assemble MBR and Stage 2
    mbr_bin = "boot/bios/mbr.bin"
    stage2_bin = "boot/bios/stage2.bin"
    assemble_16("boot/bios/mbr.s", mbr_bin, "0x7c00")
    assemble_16("boot/bios/stage2.s", stage2_bin, "0x8000")

    with open(mbr_bin, "rb") as f:
        mbr_data = f.read()
    if len(mbr_data) != 512:
        mbr_data = mbr_data.ljust(510, b"\x00") + b"\x55\xaa"

    with open(stage2_bin, "rb") as f:
        stage2_data = bytearray(f.read())

    # Ensure Stage 2 fits in 63 sectors (32,256 bytes)
    max_stage2 = 63 * SECTOR_SIZE
    if len(stage2_data) > max_stage2:
        print(f"Stage 2 too large: {len(stage2_data)} > {max_stage2}")
        sys.exit(1)
    stage2_data = stage2_data.ljust(max_stage2, b"\x00")

    # 3. Lay out payload on disk
    # LBA 0: MBR (1 sector)
    # LBA 1..63: Stage 2 (63 sectors)
    current_lba = 64
    disk_payload = bytearray()
    table_entries = []

    # Segments
    for i, seg in enumerate(segments):
        pad_len = (SECTOR_SIZE - (len(seg["data"]) % SECTOR_SIZE)) % SECTOR_SIZE
        padded_data = seg["data"] + b"\x00" * pad_len
        sec_count = len(padded_data) // SECTOR_SIZE
        zero_fill = max(0, seg["memsz"] - seg["filesz"])
        table_entries.append({
            "lba": current_lba,
            "sectors": sec_count,
            "paddr": seg["paddr"],
            "zero": zero_fill
        })
        disk_payload += padded_data
        print(f"Segment {i}: Phys 0x{seg['paddr']:08X}, LBA {current_lba}..{current_lba + sec_count - 1} ({sec_count} sectors, zero: {zero_fill} B)")
        current_lba += sec_count

    # Module 0: Rootserver ELF at 0x02000000 (clear of seL4 kernel relocation below 0x01800000)
    mod0_paddr = 0x02000000
    mod0_pad = (SECTOR_SIZE - (len(rootserver_data) % SECTOR_SIZE)) % SECTOR_SIZE
    mod0_padded = rootserver_data + b"\x00" * mod0_pad
    mod0_sectors = len(mod0_padded) // SECTOR_SIZE
    mod0_end = mod0_paddr + len(rootserver_data)
    table_entries.append({
        "lba": current_lba,
        "sectors": mod0_sectors,
        "paddr": mod0_paddr,
        "zero": 0
    })
    disk_payload += mod0_padded
    print(f"Module 0 (rootserver.elf): Phys 0x{mod0_paddr:08X}..0x{mod0_end:08X}, LBA {current_lba}..{current_lba + mod0_sectors - 1} ({mod0_sectors} sectors)")
    current_lba += mod0_sectors

    # Module 1: Storage ELF at 0x03000000 (clear of Module 0 up to 16 MiB)
    mod1_paddr = 0x03000000
    mod1_pad = (SECTOR_SIZE - (len(storage_data) % SECTOR_SIZE)) % SECTOR_SIZE
    mod1_padded = storage_data + b"\x00" * mod1_pad
    mod1_sectors = len(mod1_padded) // SECTOR_SIZE
    mod1_end = mod1_paddr + len(storage_data)
    table_entries.append({
        "lba": current_lba,
        "sectors": mod1_sectors,
        "paddr": mod1_paddr,
        "zero": 0
    })
    disk_payload += mod1_padded
    print(f"Module 1 (storage.elf): Phys 0x{mod1_paddr:08X}..0x{mod1_end:08X}, LBA {current_lba}..{current_lba + mod1_sectors - 1} ({mod1_sectors} sectors)")
    current_lba += mod1_sectors

    # 4. Patch Stage 2 binary with exact values
    # Find offsets of variables in stage2_data
    # kernel_entry_point default is 0x001002A3
    kep_idx = stage2_data.find(struct.pack("<I", 0x001002A3))
    if kep_idx != -1:
        struct.pack_into("<I", stage2_data, kep_idx, e_entry)

    # mod0_start_paddr default 0x01000000
    mod0_idx = stage2_data.find(struct.pack("<II", 0x01000000, 0x01009000))
    if mod0_idx != -1:
        struct.pack_into("<IIII", stage2_data, mod0_idx, mod0_paddr, mod0_end, mod1_paddr, mod1_end)

    # Find disk_table (magic 4 entries)
    dt_magic = struct.pack("<HIIII", 4, 64, 2, 0x00100000, 0x00007D00)
    dt_idx = stage2_data.find(dt_magic)
    if dt_idx != -1:
        # Patch count
        struct.pack_into("<H", stage2_data, dt_idx, len(table_entries))
        # Patch entries
        for idx, entry in enumerate(table_entries):
            e_off = dt_idx + 2 + idx * 16
            struct.pack_into("<IIII", stage2_data, e_off, entry["lba"], entry["sectors"], entry["paddr"], entry["zero"])
        print(f"Patched {len(table_entries)} table entries into Stage 2 at offset 0x{dt_idx:X}")
    else:
        print("WARNING: disk_table signature not found in Stage 2!")

    # 5. Assemble final image
    full_image = mbr_data + bytes(stage2_data) + bytes(disk_payload)
    # Pad image to 64 MiB
    total_size = 64 * 1024 * 1024
    if len(full_image) < total_size:
        full_image += b"\x00" * (total_size - len(full_image))

    with open(BIOS_IMG, "wb") as f:
        f.write(full_image)
    with open(HYBRID_ISO, "wb") as f:
        f.write(full_image)

    print(f"\nSUCCESS: Created {BIOS_IMG} and {HYBRID_ISO} ({len(full_image)} bytes, {len(full_image)//SECTOR_SIZE} sectors)")

if __name__ == "__main__":
    main()
