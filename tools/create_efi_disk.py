import struct
import os
import sys

def create_fat32_esp_image(efi_file_path, output_img_path, total_size_mb=160, kernel_path=None, rootsrv_path=None, raw_fat_only=False):
    if not os.path.exists(efi_file_path):
        raise FileNotFoundError(f"EFI file not found: {efi_file_path}")

    with open(efi_file_path, "rb") as f:
        efi_data = f.read()

    efi_size = len(efi_data)
    print(f"Read {efi_size} bytes from {efi_file_path}")

    # Read extra files if present
    def read_file_opt(path):
        if path and os.path.exists(path):
            with open(path, "rb") as f:
                d = f.read()
            print(f"Read {len(d)} bytes from {path}")
            return d
        return None

    kernel_data = read_file_opt(kernel_path) or read_file_opt(os.path.abspath("esp/EFI/BOOT/kernel.elf")) or read_file_opt(os.path.abspath("assets/kernel.elf"))
    rootsrv_data = read_file_opt(rootsrv_path) or read_file_opt(os.path.abspath("esp/EFI/BOOT/rootserver.elf")) or read_file_opt(os.path.abspath("esp/EFI/BOOT/rootsrv.elf"))
    cellmgr_data = None
    storage_data = None
    startup_data = b"\\EFI\\BOOT\\BOOTX64.EFI\r\n"

    # Extract 64-bit kernel PT_LOAD segments for Legacy BIOS Stage 2 hybrid boot (same disk layout!)
    kseg_blob = bytearray()
    kseg_entries = []
    kernel_entry = 0x001002A3
    if not raw_fat_only and kernel_data and kernel_data[:4] == b"\x7fELF":
        if kernel_data[4] == 2:  # ELF64 (seL4 x86_64 Multiboot1 header + 64-bit image)
            kernel_entry = struct.unpack_from("<Q", kernel_data, 24)[0] & 0xFFFFFFFF
            e_phoff = struct.unpack_from("<Q", kernel_data, 32)[0]
            e_phentsize = struct.unpack_from("<H", kernel_data, 54)[0]
            e_phnum = struct.unpack_from("<H", kernel_data, 56)[0]
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                p_type, _flags, p_offset, _vaddr, p_paddr, p_filesz, p_memsz, _align = struct.unpack_from("<IIQQQQQQ", kernel_data, off)
                if p_type == 1:
                    seg = kernel_data[p_offset : p_offset + p_filesz]
                    pad = (512 - (len(seg) % 512)) % 512
                    seg_padded = seg + b"\x00" * pad
                    sec_off = len(kseg_blob) // 512
                    sec_cnt = len(seg_padded) // 512
                    zero_fill = max(0, p_memsz - p_filesz)
                    kseg_entries.append({
                        "rel_lba": sec_off,
                        "sectors": sec_cnt,
                        "paddr": p_paddr & 0xFFFFFFFF,
                        "zero": zero_fill & 0xFFFFFFFF,
                    })
                    kseg_blob += seg_padded
        cellmgr_data = bytes(kseg_blob)

    SECTOR_SIZE = 512
    total_sectors = (total_size_mb * 1024 * 1024) // SECTOR_SIZE
    if raw_fat_only:
        part_lba_start = 0
        part_sectors = total_sectors
    else:
        part_lba_start = 2048  # 1 MiB alignment
        if total_sectors >= 262144 + 64:
            part_sectors = 262144 - part_lba_start
        else:
            part_sectors = total_sectors - part_lba_start

    # FAT32 geometry
    sectors_per_cluster = 2  # 1024 bytes per cluster
    cluster_size = sectors_per_cluster * SECTOR_SIZE
    reserved_sectors = 32
    num_fats = 2
    sectors_per_fat = 1024

    fat_start_sector = part_lba_start + reserved_sectors
    data_start_sector = fat_start_sector + (num_fats * sectors_per_fat)

    total_data_sectors = total_sectors - data_start_sector
    total_clusters = total_data_sectors // sectors_per_cluster
    print(f"Total sectors: {total_sectors}, Data clusters: {total_clusters}")

    if total_clusters < 65525:
        raise ValueError(f"Too few clusters for FAT32 ({total_clusters} < 65525). Increase image size.")

    # Clusters allocation:
    # Cluster 2: Root dir
    # Cluster 3: EFI dir
    # Cluster 4: BOOT dir
    # Cluster 5 ..: BOOTX64.EFI, then KERNEL.ELF, CELLMGR.ELF, STORAGE.ELF
    next_cluster = 5
    def alloc_clusters(data_len):
        nonlocal next_cluster
        if not data_len:
            return 0, 0
        cnt = (data_len + cluster_size - 1) // cluster_size
        s = next_cluster
        e = s + cnt - 1
        next_cluster += cnt
        return s, e

    efi_start_cluster, efi_end_cluster = alloc_clusters(efi_size)
    print(f"BOOTX64.EFI takes {efi_end_cluster - efi_start_cluster + 1} clusters ({efi_start_cluster} to {efi_end_cluster})")

    k_len = 0
    if kernel_data:
        k_len = len(kernel_data)
    kernel_start_cluster, kernel_end_cluster = alloc_clusters(k_len)
    if kernel_data:
        print(f"KERNEL.ELF takes {kernel_end_cluster - kernel_start_cluster + 1} clusters ({kernel_start_cluster} to {kernel_end_cluster})")

    r_len = 0
    if rootsrv_data:
        r_len = len(rootsrv_data)
    rootsrv_start_cluster, rootsrv_end_cluster = alloc_clusters(r_len)
    if rootsrv_data:
        print(f"ROOTSRV.ELF takes {rootsrv_end_cluster - rootsrv_start_cluster + 1} clusters ({rootsrv_start_cluster} to {rootsrv_end_cluster})")

    c_len = 0
    if cellmgr_data:
        c_len = len(cellmgr_data)
    cellmgr_start_cluster, cellmgr_end_cluster = alloc_clusters(c_len)
    if cellmgr_data:
        print(f"CELLMGR.ELF takes {cellmgr_end_cluster - cellmgr_start_cluster + 1} clusters ({cellmgr_start_cluster} to {cellmgr_end_cluster})")

    s_len = 0
    if storage_data:
        s_len = len(storage_data)
    storage_start_cluster, storage_end_cluster = alloc_clusters(s_len)
    if storage_data:
        print(f"STORAGE.ELF takes {storage_end_cluster - storage_start_cluster + 1} clusters ({storage_start_cluster} to {storage_end_cluster})")

    startup_start_cluster, startup_end_cluster = alloc_clusters(len(startup_data))

    # Build Disk Image Buffer
    disk = bytearray(total_sectors * SECTOR_SIZE)

    # 1. MBR at Sector 0 (Protective + Hybrid MBR)
    if not raw_fat_only:
        disk[510:512] = b"\x55\xAA"
        # Entry 1: Protective MBR (0xEE)
        disk[446] = 0x00
        disk[447:450] = b"\x00\x02\x00"
        disk[450] = 0xEE  # GPT Protective MBR
        disk[451:454] = b"\xFF\xFF\xFF"
        struct.pack_into("<I", disk, 454, 1)
        struct.pack_into("<I", disk, 458, min(total_sectors - 1, 0xFFFFFFFF))
        # Entry 2: Legacy MBR pointer to ESP (0xEF)
        disk[462] = 0x80
        disk[463:466] = b"\x00\x20\x21"
        disk[466] = 0xEF  # EFI System Partition
        disk[467:470] = b"\xFF\xFF\xFF"
        struct.pack_into("<I", disk, 470, part_lba_start)
        struct.pack_into("<I", disk, 474, part_sectors)

    # 2. VBR at part_lba_start
    vbr_offset = part_lba_start * SECTOR_SIZE
    disk[vbr_offset:vbr_offset+3] = b"\xEB\x58\x90"
    disk[vbr_offset+3:vbr_offset+11] = b"MSWIN4.1"
    struct.pack_into("<H", disk, vbr_offset + 11, SECTOR_SIZE)
    disk[vbr_offset + 13] = sectors_per_cluster
    struct.pack_into("<H", disk, vbr_offset + 14, reserved_sectors)
    disk[vbr_offset + 16] = num_fats
    struct.pack_into("<H", disk, vbr_offset + 17, 0)
    struct.pack_into("<H", disk, vbr_offset + 19, 0)
    disk[vbr_offset + 21] = 0xF8
    struct.pack_into("<H", disk, vbr_offset + 22, 0)
    struct.pack_into("<H", disk, vbr_offset + 24, 32)
    struct.pack_into("<H", disk, vbr_offset + 26, 64)
    struct.pack_into("<I", disk, vbr_offset + 28, part_lba_start)
    struct.pack_into("<I", disk, vbr_offset + 32, part_sectors)

    # FAT32 Extended BPB
    struct.pack_into("<I", disk, vbr_offset + 36, sectors_per_fat)
    struct.pack_into("<H", disk, vbr_offset + 40, 0)
    struct.pack_into("<H", disk, vbr_offset + 42, 0)
    struct.pack_into("<I", disk, vbr_offset + 44, 2)  # Root cluster = 2
    struct.pack_into("<H", disk, vbr_offset + 48, 1)  # FSInfo = 1
    struct.pack_into("<H", disk, vbr_offset + 50, 6)  # Backup VBR = 6
    disk[vbr_offset + 64] = 0x80
    disk[vbr_offset + 66] = 0x29
    struct.pack_into("<I", disk, vbr_offset + 67, 0x19283746)
    disk[vbr_offset + 71:vbr_offset + 82] = b"KASHOS ESP "
    disk[vbr_offset + 82:vbr_offset + 90] = b"FAT32   "
    disk[vbr_offset + 510:vbr_offset + 512] = b"\x55\xAA"

    # Backup VBR at Sector 6
    backup_vbr_offset = (part_lba_start + 6) * SECTOR_SIZE
    disk[backup_vbr_offset:backup_vbr_offset + 512] = disk[vbr_offset:vbr_offset + 512]

    # FSInfo Sector at Sector 1
    fsinfo_offset = (part_lba_start + 1) * SECTOR_SIZE
    last_allocated = next_cluster - 1
    struct.pack_into("<I", disk, fsinfo_offset, 0x41615252)
    struct.pack_into("<I", disk, fsinfo_offset + 484, 0x61417272)
    struct.pack_into("<I", disk, fsinfo_offset + 488, total_clusters - (last_allocated - 2 + 1))
    struct.pack_into("<I", disk, fsinfo_offset + 492, last_allocated + 1)
    struct.pack_into("<I", disk, fsinfo_offset + 508, 0xAA550000)

    # Backup FSInfo at Sector 7
    backup_fsinfo_offset = (part_lba_start + 7) * SECTOR_SIZE
    disk[backup_fsinfo_offset:backup_fsinfo_offset + 512] = disk[fsinfo_offset:fsinfo_offset + 512]

    # 3. FAT Tables
    fat1_offset = fat_start_sector * SECTOR_SIZE
    fat2_offset = (fat_start_sector + sectors_per_fat) * SECTOR_SIZE

    def set_fat_entry(cluster, value):
        struct.pack_into("<I", disk, fat1_offset + (cluster * 4), value & 0x0FFFFFFF)
        struct.pack_into("<I", disk, fat2_offset + (cluster * 4), value & 0x0FFFFFFF)

    set_fat_entry(0, 0x0FFFFFF8)
    set_fat_entry(1, 0x0FFFFFFF)
    set_fat_entry(2, 0x0FFFFFFF)  # Root
    set_fat_entry(3, 0x0FFFFFFF)  # EFI
    set_fat_entry(4, 0x0FFFFFFF)  # BOOT

    def chain_file(start_c, end_c):
        if start_c and end_c and start_c <= end_c:
            for c in range(start_c, end_c):
                set_fat_entry(c, c + 1)
            set_fat_entry(end_c, 0x0FFFFFFF)

    chain_file(efi_start_cluster, efi_end_cluster)
    chain_file(kernel_start_cluster, kernel_end_cluster)
    chain_file(rootsrv_start_cluster, rootsrv_end_cluster)
    chain_file(cellmgr_start_cluster, cellmgr_end_cluster)
    chain_file(storage_start_cluster, storage_end_cluster)
    chain_file(startup_start_cluster, startup_end_cluster)

    # 4. Directory Entries & Data
    def cluster_offset(cluster_num):
        return (data_start_sector + ((cluster_num - 2) * sectors_per_cluster)) * SECTOR_SIZE

    def make_dir_entry(name8_3, attr, first_cluster, file_size=0):
        entry = bytearray(32)
        entry[0:11] = name8_3.encode('ascii')
        entry[11] = attr
        struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
        struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
        struct.pack_into("<I", entry, 28, file_size)
        return entry

    # Cluster 2: Root Directory contains "EFI" and "STARTUP.NSH"
    root_off = cluster_offset(2)
    disk[root_off:root_off+32] = make_dir_entry("EFI        ", 0x10, 3)
    disk[root_off+32:root_off+64] = make_dir_entry("STARTUP NSH", 0x20, startup_start_cluster, len(startup_data))

    # Cluster 3: "EFI" Directory contains "." (3), ".." (0), and "BOOT" (4)
    efi_off = cluster_offset(3)
    disk[efi_off:efi_off+32] = make_dir_entry(".          ", 0x10, 3)
    disk[efi_off+32:efi_off+64] = make_dir_entry("..         ", 0x10, 0)
    disk[efi_off+64:efi_off+96] = make_dir_entry("BOOT       ", 0x10, 4)

    # Cluster 4: "BOOT" Directory contains "." (4), ".." (3), and boot files
    boot_off = cluster_offset(4)
    disk[boot_off:boot_off+32] = make_dir_entry(".          ", 0x10, 4)
    disk[boot_off+32:boot_off+64] = make_dir_entry("..         ", 0x10, 3)
    disk[boot_off+64:boot_off+96] = make_dir_entry("BOOTX64 EFI", 0x20, efi_start_cluster, efi_size)
    
    entry_idx = 3
    if kernel_data:
        disk[boot_off + entry_idx * 32 : boot_off + (entry_idx + 1) * 32] = make_dir_entry("KERNEL  ELF", 0x20, kernel_start_cluster, len(kernel_data))
        entry_idx += 1
    if rootsrv_data:
        disk[boot_off + entry_idx * 32 : boot_off + (entry_idx + 1) * 32] = make_dir_entry("ROOTSRV ELF", 0x20, rootsrv_start_cluster, len(rootsrv_data))
        entry_idx += 1
    if cellmgr_data:
        disk[boot_off + entry_idx * 32 : boot_off + (entry_idx + 1) * 32] = make_dir_entry("KSEG    BIN", 0x20, cellmgr_start_cluster, len(cellmgr_data))
        entry_idx += 1
    if storage_data:
        disk[boot_off + entry_idx * 32 : boot_off + (entry_idx + 1) * 32] = make_dir_entry("STORAGE ELF", 0x20, storage_start_cluster, len(storage_data))
        entry_idx += 1

    # Data payloads
    efi_off_data = cluster_offset(efi_start_cluster)
    disk[efi_off_data:efi_off_data+efi_size] = efi_data

    if kernel_data:
        k_off = cluster_offset(kernel_start_cluster)
        disk[k_off:k_off+len(kernel_data)] = kernel_data
    if rootsrv_data:
        r_off = cluster_offset(rootsrv_start_cluster)
        disk[r_off:r_off+len(rootsrv_data)] = rootsrv_data
    if cellmgr_data:
        c_off = cluster_offset(cellmgr_start_cluster)
        disk[c_off:c_off+len(cellmgr_data)] = cellmgr_data
    if storage_data:
        s_off = cluster_offset(storage_start_cluster)
        disk[s_off:s_off+len(storage_data)] = storage_data

    startup_off = cluster_offset(startup_start_cluster)
    disk[startup_off:startup_off+len(startup_data)] = startup_data

    # Synthesize GPT Header at LBA 1 and GPT Entries at LBA 2..33
    kashfs_part_start = 262144
    if not raw_fat_only and total_sectors >= kashfs_part_start + 64:
        import zlib
        kashfs_part_end = total_sectors - 34
        entries_buf = bytearray(16384)
        # Entry 0: ESP
        esp_type_guid = bytes([0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B])
        esp_unique_guid = bytes([0x53, 0x45, 0x4C, 0x34, 0x5F, 0x4B, 0x41, 0x53, 0x48, 0x5F, 0x45, 0x53, 0x50, 0x5F, 0x30, 0x31])
        entries_buf[0:16] = esp_type_guid
        entries_buf[16:32] = esp_unique_guid
        struct.pack_into("<Q", entries_buf, 32, part_lba_start)
        struct.pack_into("<Q", entries_buf, 40, kashfs_part_start - 1)
        name_esp = "EFI System Partition".encode("utf-16le")
        entries_buf[56:56+len(name_esp)] = name_esp

        # Entry 1: KashFS Partition 2
        kashfs_type_guid = bytes([0x6B, 0x61, 0x73, 0x68, 0x66, 0x73, 0x2D, 0x7A, 0x6F, 0x6E, 0x65, 0x2D, 0x70, 0x65, 0x72, 0x73])
        kashfs_unique_guid = bytes([0x70, 0x65, 0x72, 0x73, 0x6F, 0x6E, 0x61, 0x6C, 0x2D, 0x7A, 0x6F, 0x6E, 0x65, 0x2D, 0x30, 0x31])
        entries_buf[128:144] = kashfs_type_guid
        entries_buf[144:160] = kashfs_unique_guid
        struct.pack_into("<Q", entries_buf, 160, kashfs_part_start)
        struct.pack_into("<Q", entries_buf, 168, kashfs_part_end)
        name_kfs = "KashOS-Root-Encrypted".encode("utf-16le")
        entries_buf[184:184+len(name_kfs)] = name_kfs

        entries_crc = zlib.crc32(entries_buf) & 0xFFFFFFFF
        disk[2 * SECTOR_SIZE : (2 + 32) * SECTOR_SIZE] = entries_buf

        # Primary GPT Header at LBA 1
        gpt_hdr = bytearray(512)
        gpt_hdr[0:8] = b"EFI PART"
        struct.pack_into("<I", gpt_hdr, 8, 0x00010000)
        struct.pack_into("<I", gpt_hdr, 12, 92)
        struct.pack_into("<I", gpt_hdr, 16, 0)
        struct.pack_into("<I", gpt_hdr, 20, 0)
        struct.pack_into("<Q", gpt_hdr, 24, 1)
        struct.pack_into("<Q", gpt_hdr, 32, total_sectors - 1)
        struct.pack_into("<Q", gpt_hdr, 40, 34)
        struct.pack_into("<Q", gpt_hdr, 48, total_sectors - 34)
        gpt_hdr[56:72] = bytes([0x4B, 0x41, 0x53, 0x48, 0x2D, 0x4F, 0x53, 0x2D, 0x44, 0x49, 0x53, 0x4B, 0x2D, 0x30, 0x30, 0x31])
        struct.pack_into("<Q", gpt_hdr, 72, 2)
        struct.pack_into("<I", gpt_hdr, 80, 128)
        struct.pack_into("<I", gpt_hdr, 84, 128)
        struct.pack_into("<I", gpt_hdr, 88, entries_crc)
        hdr_crc = zlib.crc32(gpt_hdr[0:92]) & 0xFFFFFFFF
        struct.pack_into("<I", gpt_hdr, 16, hdr_crc)

        disk[1 * SECTOR_SIZE : 2 * SECTOR_SIZE] = gpt_hdr

    # Install Legacy BIOS Stage 1 MBR (0..446) + Stage 2 (LBA 34..96) into GPT-safe gap (exact same disk layout!)
    if not raw_fat_only and cellmgr_data and rootsrv_data and os.path.exists("boot/bios/mbr.s") and os.path.exists("boot/bios/stage2.s"):
        import subprocess
        llvm_bin = r"C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin"
        clang_exe = os.path.join(llvm_bin, "clang.exe")
        lld_exe = os.path.join(llvm_bin, "ld.lld.exe")
        def _asm16(src_s, out_bin, addr):
            if os.path.exists(out_bin) and os.path.getmtime(out_bin) >= os.path.getmtime(src_s):
                return
            obj = src_s.replace(".s", ".o")
            if os.path.exists(clang_exe) and os.path.exists(lld_exe):
                subprocess.run([clang_exe, "-target", "i386-unknown-none-code16", "-c", src_s, "-o", obj], check=True)
                subprocess.run([lld_exe, "-m", "elf_i386", "--oformat=binary", "--image-base=0", f"-Ttext={addr}", obj, "-o", out_bin], check=True)
            else:
                raise FileNotFoundError(f"Missing assembler/linker for {src_s} -> {out_bin}")

        mbr_bin = "boot/bios/mbr.bin"
        stage2_bin = "boot/bios/stage2.bin"
        if (os.path.exists(mbr_bin) and os.path.exists(stage2_bin)) or (os.path.exists(clang_exe) and os.path.exists(lld_exe)):
            _asm16("boot/bios/mbr.s", mbr_bin, "0x7c00")
            _asm16("boot/bios/stage2.s", stage2_bin, "0x8000")
            mbr_code = open(mbr_bin, "rb").read()
            assert mbr_code[446:510] == b"\x00" * 64, "mbr.bin overflowed past byte 446!"
            disk[0:446] = mbr_code[0:446]

            stage2_buf = bytearray(open(stage2_bin, "rb").read())
            assert len(stage2_buf) <= 63 * SECTOR_SIZE, f"stage2.bin too large: {len(stage2_buf)}"
            stage2_buf = stage2_buf.ljust(63 * SECTOR_SIZE, b"\x00")

            kseg_lba = data_start_sector + (cellmgr_start_cluster - 2) * sectors_per_cluster
            rsrv_lba = data_start_sector + (rootsrv_start_cluster - 2) * sectors_per_cluster
            rsrv_secs = (len(rootsrv_data) + SECTOR_SIZE - 1) // SECTOR_SIZE
            mod0_paddr = 0x02000000
            mod0_end = mod0_paddr + len(rootsrv_data)

            kep_idx = stage2_buf.find(struct.pack("<I", 0x001002A3))
            if kep_idx != -1:
                struct.pack_into("<I", stage2_buf, kep_idx, kernel_entry)
            m0_idx = stage2_buf.find(struct.pack("<II", 0x01000000, 0x01009000))
            if m0_idx != -1:
                struct.pack_into("<IIII", stage2_buf, m0_idx, mod0_paddr, mod0_end, 0, 0)

            tbl = []
            for seg in kseg_entries:
                tbl.append((kseg_lba + seg["rel_lba"], seg["sectors"], seg["paddr"], seg["zero"]))
            tbl.append((rsrv_lba, rsrv_secs, mod0_paddr, 0))
            dt_magic = struct.pack("<HIIII", 4, 64, 2, 0x00100000, 0x00007D00)
            dt_idx = stage2_buf.find(dt_magic)
            assert dt_idx != -1, "disk_table signature not found in stage2.bin"
            struct.pack_into("<H", stage2_buf, dt_idx, len(tbl))
            for idx, (lba, secs, pa, zf) in enumerate(tbl):
                struct.pack_into("<IIII", stage2_buf, dt_idx + 2 + idx * 16, lba, secs, pa, zf)
            disk[34 * SECTOR_SIZE : (34 + 63) * SECTOR_SIZE] = stage2_buf
            print(f"Installed Hybrid BIOS MBR (0..446) + Stage 2 (LBA 34..96, {len(tbl)} entries) into {os.path.basename(output_img_path)}")

    # Embed signed lazy `.kapp` bundle pack (`KAPPPAK1`) at LBA 200_000 (100 MiB offset,
    # inside unused tail of 127 MiB ESP gap before `kashfs_part_start = 262_144`).
    if not raw_fat_only and total_sectors >= 262144:
        import hashlib
        pak_lba = 200000
        pak_apps = [
            (10, "dist/apps/terminal_app.kapp"),
            (11, "dist/apps/files_app.kapp"),
            (12, "dist/apps/settings_app.kapp"),
            (13, "dist/apps/browser_app.kapp"),
            (15, "dist/apps/notes_app.kapp"),
            (16, "dist/apps/calculator_app.kapp"),
            (17, "dist/apps/photos_app.kapp"),
            (18, "dist/apps/monitor_app.kapp"),
            (19, "dist/apps/about_app.kapp"),
        ]
        entries = []
        blobs = bytearray()
        cur_off = 512  # sector 0 = KAPPPAK1 header
        for badge, rel_p in pak_apps:
            if os.path.exists(rel_p):
                bdata = open(rel_p, "rb").read()
                h8 = hashlib.sha256(bdata).digest()[:8]
                entries.append((badge, cur_off, len(bdata), h8))
                blobs.extend(bdata)
                pad = (512 - (len(bdata) % 512)) % 512
                blobs.extend(b"\x00" * pad)
                cur_off += len(bdata) + pad
        if entries and (pak_lba + (cur_off // 512)) < kashfs_part_start:
            hdr = bytearray(512)
            hdr[0:8] = b"KAPPPAK1"
            struct.pack_into("<I", hdr, 8, len(entries))
            for idx, (badge, off_b, len_b, h8) in enumerate(entries):
                base = 16 + idx * 32
                struct.pack_into("<I", hdr, base, badge)
                struct.pack_into("<Q", hdr, base + 4, off_b)
                struct.pack_into("<Q", hdr, base + 12, len_b)
                hdr[base + 20 : base + 28] = h8
            pak_off = pak_lba * SECTOR_SIZE
            disk[pak_off : pak_off + 512] = hdr
            disk[pak_off + 512 : pak_off + 512 + len(blobs)] = blobs
            print(f"Installed lazy KAPPPAK1 ({len(entries)} signed .kapp bundles, {cur_off} B) at LBA {pak_lba}")

        # Embed unmodified Debian x86_64 Linux ELFs (`LNXPAK1\0`) at LBA 210_000 (lazy on-demand CPL3 execution).
        lnx_lba = 210000
        lnx_items = [
            (1, "tmp/q6_test/hello_static.elf"),
            (2, "tmp/q6_test/true_dyn.elf"),
            (3, "tmp/q6_test/echo"),
            (4, "tmp/q6_test/uname"),
            (100, "tmp/q6_test/ld-linux-x86-64.so.2"),
            (101, "tmp/q6_test/libc.so.6"),
        ]
        l_entries = []
        l_blobs = bytearray()
        l_off = 512
        for lid, rel_p in lnx_items:
            if os.path.exists(rel_p):
                bdata = open(rel_p, "rb").read()
                h8 = hashlib.sha256(bdata).digest()[:8]
                l_entries.append((lid, l_off, len(bdata), h8))
                l_blobs.extend(bdata)
                pad = (512 - (len(bdata) % 512)) % 512
                l_blobs.extend(b"\x00" * pad)
                l_off += len(bdata) + pad
        if l_entries and (lnx_lba + (l_off // 512)) < kashfs_part_start:
            lhdr = bytearray(512)
            lhdr[0:8] = b"LNXPAK1\x00"
            struct.pack_into("<I", lhdr, 8, len(l_entries))
            for idx, (lid, off_b, len_b, h8) in enumerate(l_entries):
                base = 16 + idx * 32
                struct.pack_into("<I", lhdr, base, lid)
                struct.pack_into("<Q", lhdr, base + 4, off_b)
                struct.pack_into("<Q", lhdr, base + 12, len_b)
                lhdr[base + 20 : base + 28] = h8
            loff = lnx_lba * SECTOR_SIZE
            disk[loff : loff + 512] = lhdr
            disk[loff + 512 : loff + 512 + len(l_blobs)] = l_blobs
            print(f"Installed lazy LNXPAK1 ({len(l_entries)} unmodified Linux ELFs, {l_off} B) at LBA {lnx_lba}")

        # Optionally embed real Linux kernel + busybox initramfs (`VMMPAK1\0`) at LBA 220_000 for vtx64 VM guest.
        if os.environ.get("KASH_EMBED_VMM") == "1":
            vmm_lba = 220000
            vmm_items = [
                (1, "tmp/vmm_assets/vmlinuz-virt"),
                (2, "tmp/vmm_assets/initramfs.cpio.gz"),
            ]
            v_entries = []
            v_blobs = bytearray()
            v_off = 512
            for vid, rel_p in vmm_items:
                if os.path.exists(rel_p):
                    bdata = open(rel_p, "rb").read()
                    h8 = hashlib.sha256(bdata).digest()[:8]
                    v_entries.append((vid, v_off, len(bdata), h8))
                    v_blobs.extend(bdata)
                    pad = (512 - (len(bdata) % 512)) % 512
                    v_blobs.extend(b"\x00" * pad)
                    v_off += len(bdata) + pad
            if v_entries and (vmm_lba + (v_off // 512)) < kashfs_part_start:
                vhdr = bytearray(512)
                vhdr[0:8] = b"VMMPAK1\x00"
                struct.pack_into("<I", vhdr, 8, len(v_entries))
                for idx, (vid, off_b, len_b, h8) in enumerate(v_entries):
                    base = 16 + idx * 32
                    struct.pack_into("<I", vhdr, base, vid)
                    struct.pack_into("<Q", vhdr, base + 4, off_b)
                    struct.pack_into("<Q", vhdr, base + 12, len_b)
                    vhdr[base + 20 : base + 28] = h8
                voff = vmm_lba * SECTOR_SIZE
                disk[voff : voff + 512] = vhdr
                disk[voff + 512 : voff + 512 + len(v_blobs)] = v_blobs
                print(f"Installed VMMPAK1 ({len(v_entries)} Linux VM assets, {v_off} B) at LBA {vmm_lba}")
            else:
                print(f"WARNING: VMMPAK1 skipped (entries={len(v_entries)}, end_lba={vmm_lba + (v_off // 512)})")

    # Write to image file
    with open(output_img_path, "wb") as f:
        f.write(disk)

    print(f"Successfully generated {output_img_path} ({len(disk)} bytes, {total_size_mb} MB) with seL4 kernel and staged bootloader.")

if __name__ == "__main__":
    efi_src = os.path.abspath("esp/EFI/BOOT/BOOTX64.EFI")
    out_img = os.path.abspath("kashos-uefi.img")
    k_path = None
    r_path = None
    if len(sys.argv) > 1:
        out_img = os.path.abspath(sys.argv[1])
    if len(sys.argv) > 2:
        k_path = os.path.abspath(sys.argv[2])
    if len(sys.argv) > 3:
        r_path = os.path.abspath(sys.argv[3])
    create_fat32_esp_image(efi_src, out_img, total_size_mb=160, kernel_path=k_path, rootsrv_path=r_path)
