# Milestone M5 Report: Real ATA PIO Storage, Argon2id KashFS & Reboot Persistence

**Date:** 2026-11-12  
**Status:** REAL (Proven in QEMU via `tests/install_boot_test.py`)

---

## 1. What Changed
- **`kash-os-v0.3/kash-os/pd/rootserver/src/storage.rs`:**
  - Ported real `#![no_std]` `kashfs::fs::Fs` (`Zone::Personal`: **Argon2id** `mem_kib=4096, iters=2, lanes=1` + random 32-byte hardware salt + **XChaCha20-Poly1305** + AES-256-CTR) onto live 32-bit Primary IDE ATA PIO (`AtaPartitionBlockDev`).
  - Removed all constant-key `KASHFS_M5_V1` / `KASHFS03` paths; Volume Master Key is wrapped in an encrypted key slot under Argon2id(runtime passphrase, random salt) and cannot be derived from on-disk sectors alone.
  - Added interactive COM1 UART passphrase prompt (`read_passphrase_uart`, `0x3F8..=0x3FF`) at install and reboot unlock.
  - Preserved fail-closed behavior when ATA slave (`0xB0`) is absent, GPT + ESP SHA-256 write/readback verification, and Partition 2 cipher scan.
- **`tests/install_boot_test.py`:**
  - Tests 4 checks: absent `0xB0` fail-closed (`evidence/m5/no_target_serial.log`), live ATA PIO install + `Some(Auth)` wrong-passphrase probe (`evidence/m5/qemu_serial.log`), host `qemu-img info` + hexdump + Shannon entropy & `0 hits` scan across `33,554,432` B Partition 2 (`evidence/m5/target_hexdump.txt`), and standalone reboot from `target_install.img` where Attempt 1 wrong passphrase fails (`Auth`) and Attempt 2 unlocks and verifies `"KashOS-M5-Argon2id-XChaCha20-Persisted"` (`evidence/m5/reboot_serial.log`).

---

## 2. Raw Serial & Verification Output

### A. Install Output (`evidence/m5/qemu_serial.log:212-221`)
```
[installer] ATA master (0xA0) detected: hda model='QEMU HARDDISK' sectors=262144 (134217728 B)
[installer] ATA slave (0xB0) detected: hdb model='QEMU HARDDISK' sectors=327680 (167772160 B)
[installer] ATA PIO GPT write+readback: write_sha256=85ade58202e2ab38 readback_sha256=85ade58202e2ab38 -> MATCH
[installer] copying ESP FAT32 via ATA PIO (reserved=32, fat_secs=27, data_secs=6740, max_clus=3371)
[installer] ATA PIO ESP verify: write_sha256=d61a81c26a5c03a5 readback_sha256=d61a81c26a5c03a5 -> MATCH
[installer] Enter new KashFS volume passphrase:
[installer] KashFS Argon2id wrong-passphrase probe: Some(Auth)
[installer] ATA PIO KashFS Argon2id+XChaCha20 verify (LBA 262144, 4k_blks=8187): write_sha256=acb50e7c188a237f readback_sha256=acb50e7c188a237f -> MATCH
[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS
```

### B. Disk Opacity & Reboot Proof (`evidence/m5/reboot_serial.log:212-220`)
- Partition 2 scan (`33,554,432` bytes, `LBA >= 262144`): `0 hits` for payload plaintext, filename, `KASHFS03`, or user passphrase; uniform random header entropy.
```
[installer] ATA master (0xA0) detected: hda model='QEMU HARDDISK' sectors=327680 (167772160 B)
[m5-reboot] GPT KashOS Partition 2 detected on ATA 0xA0 (kashfs_lba=262144, blocks_4k=8187)
[m5-reboot] Enter KashFS volume passphrase:
[m5-reboot] KashFS Argon2id unlock FAILED (attempt 1): Auth (wrong passphrase)
[m5-reboot] Enter KashFS volume passphrase:
[m5-reboot] KashFS Argon2id unlock OK -> read /persisted.txt: "KashOS-M5-Argon2id-XChaCha20-Persisted" (sha256=acb50e7c188a237f) VERIFIED
[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS
```

---

## 3. Known Gaps
- Primary IDE ATA PIO (`0x1F0..=0x1F7`) runs inside `rootserver`; AHCI, NVMe, and VirtIO-Blk PD drivers are not yet implemented for seL4.
