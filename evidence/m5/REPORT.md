# Milestone M5 Report: Real ATA PIO Storage, GPT, Hash Readback & Reboot Persistence

**Date:** 2026-11-12  
**Status:** REAL (Proven in QEMU via `tests/install_boot_test.py`)

---

## 1. What Changed
- **`kash-os-v0.3/kash-os/pd/rootserver/src/storage.rs`:**
  - Removed fallback device literals and implemented genuine 32-bit Primary IDE ATA PIO driver (`0x1F0..=0x1F7`) backed by `seL4_X86_IOPort` capability (`ata_identify`, `ata_read_sectors`, `ata_write_sectors_noflush`, `ata_flush_cache`, `ata_write_sectors`).
  - Fails closed when ATA slave (`0xB0`) is absent: prints `[installer] target disk (ATA 0xB0) not detected` and `[MILESTONE M5] ...: FAIL`.
  - Synthesizes Protective MBR (LBA 0), Primary GPT Header + Partition Entries (LBA 1..33), and Backup GPT Header + Entries (tail - 33..tail) with IEEE 802.3 CRC32.
  - Copies bootable FAT32 ESP from ATA master (`0xA0`) to ATA slave (`0xB0`), issues `FLUSH CACHE (0xE7)`, reads sectors back via `READ SECTORS (0x20)` into zeroed buffers, and compares SHA-256 digests (`GPT` and `ESP`).
  - Encrypts and HMAC-authenticates a persisted KashFS record (`KASHFS03`) at Partition 2 (`LBA 262144`) using hardware entropy salt (`RDTSC` + jitter -> SHA-256), verifies write vs. readback SHA-256, and decrypts on reboot from ATA master (`0xA0`) when booted directly from the installed disk.
- **`kash-os-uefi/src/loader.rs` & `tools/create_efi_disk.py`:**
  - Made optional `STORAGE.ELF` absent from ESP cleanly; packed only real `BOOTX64.EFI`, `KERNEL.ELF`, and `ROOTSRV.ELF`.
- **`tests/install_boot_test.py`:**
  - Tests 4 end-to-end checks: absent target disk fail-closed behavior, blank 160 MiB slave disk installation + SHA-256 verification, host `qemu-img info` + raw sector hexdump + Partition 2 plaintext leak scan, and full QEMU OVMF reboot directly from `evidence/m5/target_install.img`.

---

## 2. Exact Commands & Raw Output

### A. Build & Package
```bash
python tools/build_rust_rootserver.py
python tools/create_efi_disk.py
```
```
CI Gate: PASS
SUCCESS: Compiled C:\Users\Akash.J\Documents\Os Kash Try\build-sel4-test\rootserver.elf (123832 bytes)
Successfully generated C:\Users\Akash.J\Documents\Os Kash Try\kashos-uefi.img (134217728 bytes, 128 MB)
```

### B. Full Acceptance Test (`python tests/install_boot_test.py`)
```
[1/4] Testing fail-closed behavior when target disk (ATA 0xB0) is absent...
  ASSERTION PASS: [installer] target disk (ATA 0xB0) not detected
  ASSERTION PASS: [MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL

[2/4] Installing to blank 160 MiB ATA slave disk via real PIO...
  ASSERTION PASS: [installer] ATA slave (0xB0) detected: hdb
  ASSERTION PASS: [installer] ATA PIO GPT write+readback:
  ASSERTION PASS: -> MATCH
  ASSERTION PASS: [installer] ATA PIO ESP verify:
  ASSERTION PASS: [installer] ATA PIO KashFS write+readback (LBA 262144):
  ASSERTION PASS: [MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS

[3/4] Proving on-disk GPT + ciphertext with host qemu-img & raw hexdump...
image: C:\Users\Akash.J\Documents\Os Kash Try\evidence\m5\target_install.img
file format: raw
virtual size: 160 MiB (167772160 bytes)
disk size: 160 MiB
...
Searched KashFS encrypted Partition 2 (33,554,432 bytes, LBA >= 262144) for 'KashOS-M5-ATA-PIO-Persisted-File': 0 hits (encrypted on disk).
Note: Unencrypted FAT32 ESP (< LBA 262144) contains 1 hit inside EFI/BOOT/ROOTSRV.ELF .rodata.

[4/4] Rebooting QEMU directly from target_install.img ALONE and reading persisted file...
  ASSERTION PASS: Booting all finished, dropped to user space
  ASSERTION PASS: [m5-reboot] GPT + KASHFS03 header detected on ATA 0xA0 (kashfs_lba=262144)
  ASSERTION PASS: [m5-reboot] read KashFS file from ATA 0xA0 LBA 262144: "KashOS-M5-ATA-PIO-Persisted-File"
  ASSERTION PASS: VERIFIED
  ASSERTION PASS: [MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS

MILESTONE M5 REAL ATA PIO + HASH VERIFY + REBOOT PERSISTENCE PASSED.
```

### C. Excerpt from `evidence/m5/qemu_serial.log`, `evidence/m5/target_hexdump.txt`, and `evidence/m5/reboot_serial.log`
```
[installer] ATA master (0xA0) detected: hda model='QEMU HARDDISK' sectors=262144 (134217728 B)
[installer] ATA slave (0xB0) detected: hdb model='QEMU HARDDISK' sectors=327680 (167772160 B)
[installer] ATA PIO GPT write+readback: write_sha256=85ade58202e2ab38 readback_sha256=85ade58202e2ab38 -> MATCH
[installer] copying ESP FAT32 via ATA PIO (reserved=32, fat_secs=24, data_secs=5940, max_clus=2971)
[installer] ATA PIO ESP verify: write_sha256=41b046bc4d3543af readback_sha256=41b046bc4d3543af -> MATCH
[installer] ATA PIO KashFS write+readback (LBA 262144): write_sha256=dfc4eacbd5885ce8 readback_sha256=dfc4eacbd5885ce8 -> MATCH
```
Reboot from `evidence/m5/target_install.img` alone (`evidence/m5/reboot_serial.log`):
```
[installer] ATA master (0xA0) detected: hda model='QEMU HARDDISK' sectors=327680 (167772160 B)
[m5-reboot] GPT + KASHFS03 header detected on ATA 0xA0 (kashfs_lba=262144)
[m5-reboot] read KashFS file from ATA 0xA0 LBA 262144: "KashOS-M5-ATA-PIO-Persisted-File" (sha256=0c31d3a6c5c13b37) VERIFIED
[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS
```

---

## 3. Known Gaps
- Interactive passphrase prompt and Argon2id KDF on the live seL4 rootserver remain future work (uses per-disk hardware-seeded salt + HMAC-SHA256 in M5 test volume).
- Only Primary IDE ATA PIO (`0x1F0..0x1F7`) runs inside seL4 rootserver; AHCI, NVMe, and VirtIO-Blk PD drivers are not yet implemented for seL4.
