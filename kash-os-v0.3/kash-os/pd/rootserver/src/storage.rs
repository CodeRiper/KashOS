//! KashOS Milestone M5: Real ATA PIO Storage Driver, GPT Partitioning,
//! Genuine KashFS Volume Encryption (`kashfs` Argon2id + random salt + XChaCha20-Poly1305
//! + AES-256-CTR cascade), and Reboot Passphrase Verification.
//!
//! Zero simulation policy:
//! - Hardware ATA PIO on Primary IDE Channel (`0x1F0..=0x1F7`) via seL4 IOPort cap.
//! - Real user passphrase input via COM1 UART (`0x3F8..=0x3FF`) IOPort cap (no hardcoded key/pass).
//! - Volume key derived strictly from user passphrase + random 32B salt via `kashfs` Argon2id.

use crate::bootinfo::IpcBuffer;
use crate::refmon::Sha256;
use crate::syscall::{
    sel4_x86_ioport_control_issue, sel4_x86_ioport_in16, sel4_x86_ioport_in32,
    sel4_x86_ioport_in8, sel4_x86_ioport_out32, sel4_x86_ioport_out8, CAP_INIT_THREAD_CNODE,
};
use kashfs::blockdev::BlockDev;
use kashfs::crypto::{KdfParams, Rng};
use kashfs::fs::Fs;
use kashfs::store::Options;
use kashfs::{Error as KfsError, Result as KfsResult, BLOCK};
use pd_rt::entropy::fill_hw_entropy;
use zeroize::Zeroize;

const M5_PERSIST_PAYLOAD: &[u8] = b"KashOS-M5-Argon2id-XChaCha20-Persisted";
const M5_KDF: KdfParams = KdfParams {
    mem_kib: 4096,
    iters: 2,
    lanes: 1,
};
const ESP_PART_START_LBA: u64 = 2048;
const ESP_PART_END_LBA: u64 = 262143; // 260,096 sectors (127 MiB, matches boot ESP geometry)
const KASHFS_PART_START_LBA: u64 = 262144;
const KASHFS_TYPE_GUID: [u8; 16] = [
    0x4F, 0x68, 0x20, 0x48, 0x61, 0x73, 0x68, 0x4B, 0x61, 0x73, 0x68, 0x4F, 0x53, 0x52, 0x6F, 0x6F,
];
const KASHFS_UNIQUE_GUID: [u8; 16] = [
    0x4B, 0x41, 0x53, 0x48, 0x5F, 0x52, 0x4F, 0x4F, 0x54, 0x5F, 0x56, 0x4F, 0x4C, 0x55, 0x4D, 0x45,
];

/// Discovered ATA Block Storage Device
pub struct BlockDevice {
    pub is_slave: bool,
    pub name: &'static str,
    pub model: [u8; 40],
    pub model_len: usize,
    pub total_sectors: u64,
    pub sector_size: u32,
    pub capacity_bytes: u64,
}

/// Calculate IEEE 802.3 CRC32 checksum over a byte slice.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB88320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// 400ns ATA settling delay (4 reads of status register per ATA spec).
#[inline(always)]
unsafe fn ata_delay_400ns(ioport_cap: usize) {
    for _ in 0..4 {
        let _ = sel4_x86_ioport_in8(ioport_cap, 0x1F7);
    }
}

/// Poll ATA status register until BSY clears (returns false on timeout, floating bus, or error).
unsafe fn ata_wait_not_busy(ioport_cap: usize) -> bool {
    for _ in 0..200_000 {
        match sel4_x86_ioport_in8(ioport_cap, 0x1F7) {
            Ok(0xFF) => return false,
            Ok(st) if (st & 0x80) == 0 => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        core::hint::spin_loop();
    }
    false
}

/// Poll ATA status register until BSY == 0 and DRQ == 1 (returns false on ERR/DF/timeout).
unsafe fn ata_wait_drq(ioport_cap: usize) -> bool {
    for _ in 0..200_000 {
        match sel4_x86_ioport_in8(ioport_cap, 0x1F7) {
            Ok(0xFF) => return false,
            Ok(st) => {
                if (st & 0x80) != 0 {
                    core::hint::spin_loop();
                    continue;
                }
                if (st & 0x21) != 0 {
                    // ERR (bit 0) or Device Fault (bit 5)
                    return false;
                }
                if (st & 0x08) != 0 {
                    return true;
                }
            }
            Err(_) => return false,
        }
        core::hint::spin_loop();
    }
    false
}

/// Issue ATA IDENTIFY DEVICE (`0xEC`) on Primary Master or Slave.
pub unsafe fn ata_identify(ioport_cap: usize, is_slave: bool) -> Option<BlockDevice> {
    let drv_sel = if is_slave { 0xB0u8 } else { 0xA0u8 };
    sel4_x86_ioport_out8(ioport_cap, 0x1F6, drv_sel).ok()?;
    ata_delay_400ns(ioport_cap);

    let pre = sel4_x86_ioport_in8(ioport_cap, 0x1F7).ok()?;
    if pre == 0xFF || pre == 0x00 {
        return None;
    }

    let _ = sel4_x86_ioport_out8(ioport_cap, 0x1F2, 0);
    let _ = sel4_x86_ioport_out8(ioport_cap, 0x1F3, 0);
    let _ = sel4_x86_ioport_out8(ioport_cap, 0x1F4, 0);
    let _ = sel4_x86_ioport_out8(ioport_cap, 0x1F5, 0);
    sel4_x86_ioport_out8(ioport_cap, 0x1F7, 0xEC).ok()?;
    ata_delay_400ns(ioport_cap);

    let st = sel4_x86_ioport_in8(ioport_cap, 0x1F7).ok()?;
    if st == 0 || st == 0xFF {
        return None;
    }

    if !ata_wait_not_busy(ioport_cap) {
        return None;
    }

    // Reject ATAPI / non-ATA signatures on LBA_MID/LBA_HI
    let mid = sel4_x86_ioport_in8(ioport_cap, 0x1F4).ok()?;
    let hi = sel4_x86_ioport_in8(ioport_cap, 0x1F5).ok()?;
    if mid != 0 || hi != 0 {
        return None;
    }

    if !ata_wait_drq(ioport_cap) {
        return None;
    }

    let mut id_buf = [0u16; 256];
    for w in id_buf.iter_mut() {
        *w = sel4_x86_ioport_in16(ioport_cap, 0x1F0).ok()?;
    }

    let mut model = [b' '; 40];
    for (i, &w) in id_buf[27..47].iter().enumerate() {
        model[i * 2] = (w >> 8) as u8;
        model[i * 2 + 1] = (w & 0xFF) as u8;
    }
    let mut model_len = 40;
    while model_len > 0 && (model[model_len - 1] == b' ' || model[model_len - 1] == 0) {
        model_len -= 1;
    }

    let sectors_28 = ((id_buf[61] as u64) << 16) | (id_buf[60] as u64);
    let sectors_48 = ((id_buf[103] as u64) << 48)
        | ((id_buf[102] as u64) << 32)
        | ((id_buf[101] as u64) << 16)
        | (id_buf[100] as u64);

    let total_sectors = if sectors_48 > 0 { sectors_48 } else { sectors_28 };
    if total_sectors == 0 {
        return None;
    }

    Some(BlockDevice {
        is_slave,
        name: if is_slave { "hdb" } else { "hda" },
        model,
        model_len,
        total_sectors,
        sector_size: 512,
        capacity_bytes: total_sectors * 512,
    })
}

/// Read `count` 512-byte sectors via ATA LBA28 PIO `READ SECTORS (0x20)`.
pub unsafe fn ata_read_sectors(
    ioport_cap: usize,
    is_slave: bool,
    start_lba: u64,
    total_count: usize,
    out: &mut [u8],
) -> Result<(), &'static str> {
    if out.len() < total_count * 512 {
        return Err("read buffer too small");
    }
    if start_lba >= (1u64 << 28) {
        return Err("LBA exceeds LBA28 range");
    }

    let mut done = 0usize;
    while done < total_count {
        let chunk = (total_count - done).min(64);
        let lba = (start_lba + done as u64) as u32;
        let drv_bits = if is_slave { 0xF0u8 } else { 0xE0u8 };

        if !ata_wait_not_busy(ioport_cap) {
            return Err("ATA busy timeout before read");
        }
        sel4_x86_ioport_out8(ioport_cap, 0x1F6, drv_bits | (((lba >> 24) & 0x0F) as u8))
            .map_err(|_| "ioport out8 0x1F6 failed")?;
        ata_delay_400ns(ioport_cap);
        sel4_x86_ioport_out8(ioport_cap, 0x1F2, chunk as u8)
            .map_err(|_| "ioport out8 0x1F2 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F3, lba as u8)
            .map_err(|_| "ioport out8 0x1F3 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F4, (lba >> 8) as u8)
            .map_err(|_| "ioport out8 0x1F4 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F5, (lba >> 16) as u8)
            .map_err(|_| "ioport out8 0x1F5 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F7, 0x20)
            .map_err(|_| "ioport out8 0x1F7 READ failed")?;

        for sec in 0..chunk {
            if !ata_wait_drq(ioport_cap) {
                return Err("ATA DRQ timeout during read");
            }
            let base = (done + sec) * 512;
            for d_idx in 0..128 {
                let d = sel4_x86_ioport_in32(ioport_cap, 0x1F0)
                    .map_err(|_| "ioport in32 0x1F0 failed")?;
                out[base + d_idx * 4..base + d_idx * 4 + 4].copy_from_slice(&d.to_le_bytes());
            }
        }
        done += chunk;
    }
    Ok(())
}

/// Issue ATA FLUSH CACHE (`0xE7`) on Primary Master or Slave.
pub unsafe fn ata_flush_cache(ioport_cap: usize, is_slave: bool) -> Result<(), &'static str> {
    let drv_sel = if is_slave { 0xB0u8 } else { 0xA0u8 };
    let _ = sel4_x86_ioport_out8(ioport_cap, 0x1F6, drv_sel);
    ata_delay_400ns(ioport_cap);
    sel4_x86_ioport_out8(ioport_cap, 0x1F7, 0xE7).map_err(|_| "FLUSH CACHE failed")?;
    if !ata_wait_not_busy(ioport_cap) {
        return Err("ATA busy timeout on flush");
    }
    Ok(())
}

/// Write `count` 512-byte sectors via ATA LBA28 PIO `WRITE SECTORS (0x30)` without explicit flush.
pub unsafe fn ata_write_sectors_noflush(
    ioport_cap: usize,
    is_slave: bool,
    start_lba: u64,
    total_count: usize,
    data: &[u8],
) -> Result<(), &'static str> {
    if data.len() < total_count * 512 {
        return Err("write buffer too small");
    }
    if start_lba >= (1u64 << 28) {
        return Err("LBA exceeds LBA28 range");
    }

    let mut done = 0usize;
    while done < total_count {
        let chunk = (total_count - done).min(64);
        let lba = (start_lba + done as u64) as u32;
        let drv_bits = if is_slave { 0xF0u8 } else { 0xE0u8 };

        if !ata_wait_not_busy(ioport_cap) {
            return Err("ATA busy timeout before write");
        }
        sel4_x86_ioport_out8(ioport_cap, 0x1F6, drv_bits | (((lba >> 24) & 0x0F) as u8))
            .map_err(|_| "ioport out8 0x1F6 failed")?;
        ata_delay_400ns(ioport_cap);
        sel4_x86_ioport_out8(ioport_cap, 0x1F2, chunk as u8)
            .map_err(|_| "ioport out8 0x1F2 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F3, lba as u8)
            .map_err(|_| "ioport out8 0x1F3 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F4, (lba >> 8) as u8)
            .map_err(|_| "ioport out8 0x1F4 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F5, (lba >> 16) as u8)
            .map_err(|_| "ioport out8 0x1F5 failed")?;
        sel4_x86_ioport_out8(ioport_cap, 0x1F7, 0x30)
            .map_err(|_| "ioport out8 0x1F7 WRITE failed")?;

        for sec in 0..chunk {
            if !ata_wait_drq(ioport_cap) {
                return Err("ATA DRQ timeout during write");
            }
            let base = (done + sec) * 512;
            for d_idx in 0..128 {
                let d = u32::from_le_bytes([
                    data[base + d_idx * 4],
                    data[base + d_idx * 4 + 1],
                    data[base + d_idx * 4 + 2],
                    data[base + d_idx * 4 + 3],
                ]);
                sel4_x86_ioport_out32(ioport_cap, 0x1F0, d)
                    .map_err(|_| "ioport out32 0x1F0 failed")?;
            }
        }
        if !ata_wait_not_busy(ioport_cap) {
            return Err("ATA busy timeout after write");
        }
        done += chunk;
    }
    Ok(())
}

/// Write `count` 512-byte sectors via ATA LBA28 PIO `WRITE SECTORS (0x30)` and flush.
pub unsafe fn ata_write_sectors(
    ioport_cap: usize,
    is_slave: bool,
    start_lba: u64,
    total_count: usize,
    data: &[u8],
) -> Result<(), &'static str> {
    ata_write_sectors_noflush(ioport_cap, is_slave, start_lba, total_count, data)?;
    ata_flush_cache(ioport_cap, is_slave)
}

/// Synthesize a Protective MBR (LBA 0, 512 bytes)
pub fn synthesize_protective_mbr(out: &mut [u8; 512], total_sectors: u64) {
    out.fill(0);
    out[446] = 0x00;
    out[447] = 0x00;
    out[448] = 0x02;
    out[449] = 0x00;
    out[450] = 0xEE; // GPT Protective MBR
    out[451] = 0xFF;
    out[452] = 0xFF;
    out[453] = 0xFF;
    out[454..458].copy_from_slice(&1u32.to_le_bytes());
    let size_sectors = (total_sectors.saturating_sub(1)).min(0xFFFF_FFFF) as u32;
    out[458..462].copy_from_slice(&size_sectors.to_le_bytes());
    out[510] = 0x55;
    out[511] = 0xAA;
}

/// Synthesize 128 GPT Partition Entries (16,384 bytes = 32 sectors).
/// Entry 0: EFI System Partition (`LBA 2048..262143`).
/// Entry 1: KashFS Encrypted Root Volume (`LBA 262144..last_usable`).
pub fn synthesize_partition_entries(out: &mut [u8; 16384], total_sectors: u64) -> (usize, u32) {
    out.fill(0);

    // Entry 0: EFI System Partition (C12A7328-F81F-11D2-BA4B-00A0C93EC93B)
    let esp_type_guid: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
    ];
    let esp_unique_guid: [u8; 16] = [
        0x53, 0x45, 0x4C, 0x34, 0x5F, 0x4B, 0x41, 0x53, 0x48, 0x5F, 0x45, 0x53, 0x50, 0x5F, 0x30, 0x31,
    ];
    out[0..16].copy_from_slice(&esp_type_guid);
    out[16..32].copy_from_slice(&esp_unique_guid);
    out[32..40].copy_from_slice(&ESP_PART_START_LBA.to_le_bytes());
    out[40..48].copy_from_slice(&ESP_PART_END_LBA.to_le_bytes());
    out[48..56].copy_from_slice(&0u64.to_le_bytes());
    for (i, c) in "EFI System Partition".encode_utf16().enumerate() {
        if 56 + i * 2 + 2 <= 128 {
            out[56 + i * 2..56 + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
    }

    // Entry 1: KashFS Encrypted Root Volume
    let kashfs_type_guid: [u8; 16] = [
        0x4F, 0x68, 0x20, 0x48, 0x61, 0x73, 0x68, 0x4B, 0x61, 0x73, 0x68, 0x4F, 0x53, 0x52, 0x6F, 0x6F,
    ];
    let kashfs_unique_guid: [u8; 16] = [
        0x4B, 0x41, 0x53, 0x48, 0x5F, 0x52, 0x4F, 0x4F, 0x54, 0x5F, 0x56, 0x4F, 0x4C, 0x55, 0x4D, 0x45,
    ];
    let kashfs_end_lba = total_sectors.saturating_sub(34);
    out[128..144].copy_from_slice(&kashfs_type_guid);
    out[144..160].copy_from_slice(&kashfs_unique_guid);
    out[160..168].copy_from_slice(&KASHFS_PART_START_LBA.to_le_bytes());
    out[168..176].copy_from_slice(&kashfs_end_lba.to_le_bytes());
    out[176..184].copy_from_slice(&0u64.to_le_bytes());
    for (i, c) in "KashOS-Root-Encrypted".encode_utf16().enumerate() {
        if 184 + i * 2 + 2 <= 256 {
            out[184 + i * 2..184 + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
    }

    let entries_size = 128 * 128;
    let crc = crc32(&out[0..entries_size]);
    (entries_size, crc)
}

/// Synthesize Primary or Backup GPT Header (512 bytes).
pub fn synthesize_gpt_header(
    out: &mut [u8; 512],
    is_primary: bool,
    disk_guid: &[u8; 16],
    total_sectors: u64,
    partition_entries_crc: u32,
) {
    out.fill(0);
    out[0..8].copy_from_slice(b"EFI PART");
    out[8..12].copy_from_slice(&0x00010000u32.to_le_bytes());
    out[12..16].copy_from_slice(&92u32.to_le_bytes());

    let (current_lba, backup_lba, entries_lba) = if is_primary {
        (1u64, total_sectors.saturating_sub(1), 2u64)
    } else {
        (
            total_sectors.saturating_sub(1),
            1u64,
            total_sectors.saturating_sub(33),
        )
    };

    out[24..32].copy_from_slice(&current_lba.to_le_bytes());
    out[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    out[40..48].copy_from_slice(&34u64.to_le_bytes());
    out[48..56].copy_from_slice(&(total_sectors.saturating_sub(34)).to_le_bytes());
    out[56..72].copy_from_slice(disk_guid);
    out[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    out[80..84].copy_from_slice(&128u32.to_le_bytes());
    out[84..88].copy_from_slice(&128u32.to_le_bytes());
    out[88..92].copy_from_slice(&partition_entries_crc.to_le_bytes());

    let header_crc = crc32(&out[0..92]);
    out[16..20].copy_from_slice(&header_crc.to_le_bytes());
}

fn print_digest8(digest: &[u8; 32]) {
    for b in &digest[0..8] {
        print!("{:02x}", b);
    }
}

/// Detect whether disk contains GPT ("EFI PART") and Entry 1 matches KashOS Partition 2 GUIDs.
/// Returns `(start_lba, total_4k_blocks)`. Zero cleartext magic on Partition 2 itself.
unsafe fn detect_installed_kashfs_part(ioport_cap: usize, is_slave: bool) -> Option<(u64, u64)> {
    let mut lba1 = [0u8; 512];
    if ata_read_sectors(ioport_cap, is_slave, 1, 1, &mut lba1).is_err() {
        return None;
    }
    if &lba1[0..8] != b"EFI PART" {
        return None;
    }
    let mut entries = [0u8; 512];
    if ata_read_sectors(ioport_cap, is_slave, 2, 1, &mut entries).is_err() {
        return None;
    }
    if entries[128..144] != KASHFS_TYPE_GUID || entries[144..160] != KASHFS_UNIQUE_GUID {
        return None;
    }
    let start_lba = u64::from_le_bytes(entries[160..168].try_into().ok()?);
    let end_lba = u64::from_le_bytes(entries[168..176].try_into().ok()?);
    if start_lba == 0 || end_lba <= start_lba + 64 || start_lba >= (1u64 << 28) {
        return None;
    }
    let total_4k_blocks = (end_lba - start_lba + 1) / 8;
    Some((start_lba, total_4k_blocks))
}

struct AtaPartitionBlockDev {
    ioport_cap: usize,
    is_slave: bool,
    part_start_lba: u64,
    num_4k_blocks: u64,
}

impl BlockDev for AtaPartitionBlockDev {
    fn num_blocks(&self) -> u64 {
        self.num_4k_blocks
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> KfsResult<()> {
        if lba >= self.num_4k_blocks {
            return Err(KfsError::BadArg);
        }
        let sec_lba = self.part_start_lba + lba * 8;
        unsafe { ata_read_sectors(self.ioport_cap, self.is_slave, sec_lba, 8, buf) }
            .map_err(|_| KfsError::Io)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> KfsResult<()> {
        if lba >= self.num_4k_blocks {
            return Err(KfsError::BadArg);
        }
        let sec_lba = self.part_start_lba + lba * 8;
        unsafe { ata_write_sectors(self.ioport_cap, self.is_slave, sec_lba, 8, buf) }
            .map_err(|_| KfsError::Io)
    }

    fn flush(&mut self) -> KfsResult<()> {
        unsafe { ata_flush_cache(self.ioport_cap, self.is_slave) }.map_err(|_| KfsError::Io)
    }
}

#[derive(Clone, Copy)]
struct HwEntropyRng;

impl Rng for HwEntropyRng {
    fn fill(&mut self, dst: &mut [u8]) -> KfsResult<()> {
        fill_hw_entropy(dst, b"kashfs-m5-ata");
        Ok(())
    }
}

/// Read an interactive user passphrase line over COM1 (`0x3F8..=0x3FF`) using seL4 IOPort cap.
unsafe fn read_passphrase_uart(
    uart_cap: usize,
    prompt: &str,
    out: &mut [u8; 64],
) -> Option<usize> {
    out.fill(0);
    // Drain stale RX FIFO bytes
    for _ in 0..64 {
        match sel4_x86_ioport_in8(uart_cap, 0x3FD) {
            Ok(lsr) if (lsr & 0x01) != 0 => {
                let _ = sel4_x86_ioport_in8(uart_cap, 0x3F8);
            }
            _ => break,
        }
    }
    println!("{}", prompt);

    let mut len = 0usize;
    let start_tsc = core::arch::x86_64::_rdtsc();
    // Wait up to ~10B cycles (~5s TCG / several sec real CPU) for start of line, longer once typing starts
    loop {
        if let Ok(lsr) = sel4_x86_ioport_in8(uart_cap, 0x3FD) {
            if (lsr & 0x01) != 0 {
                if let Ok(ch) = sel4_x86_ioport_in8(uart_cap, 0x3F8) {
                    if ch == b'\r' || ch == b'\n' {
                        if len > 0 {
                            println!();
                            return Some(len);
                        }
                        continue;
                    } else if ch == 0x08 || ch == 0x7F {
                        if len > 0 {
                            len -= 1;
                            out[len] = 0;
                        }
                    } else if ch >= 0x20 && ch < 0x7F && len < out.len() {
                        out[len] = ch;
                        len += 1;
                    }
                }
            }
        }
        let elapsed = core::arch::x86_64::_rdtsc().wrapping_sub(start_tsc);
        let limit = if len == 0 { 12_000_000_000u64 } else { 24_000_000_000u64 };
        if elapsed > limit {
            return None;
        }
        core::hint::spin_loop();
    }
}

static mut WR_CHUNK: [u8; 16384] = [0; 16384];
static mut RB_CHUNK: [u8; 16384] = [0; 16384];
static mut PART_ENTRIES: [u8; 16384] = [0; 16384];

/// Execute real ATA PIO storage probe, GPT/ESP/KashFS write + readback hash match, or reboot verification.
pub unsafe fn run_milestone_m5(
    ioport_control_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M5: Real ATA PIO Storage & Installer");
    println!("-----------------------------------------------------------------");

    let ata_ioport_slot = *dest_slot;
    *dest_slot += 1;
    if sel4_x86_ioport_control_issue(
        ioport_control_cap,
        0x1F0,
        0x1F7,
        CAP_INIT_THREAD_CNODE,
        ata_ioport_slot,
        64,
        ipc,
    )
    .is_err()
    {
        println!("[installer] ATA IOPort capability issue failed");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }

    let uart_ioport_slot = *dest_slot;
    *dest_slot += 1;
    let has_uart = sel4_x86_ioport_control_issue(
        ioport_control_cap,
        0x3F8,
        0x3FF,
        CAP_INIT_THREAD_CNODE,
        uart_ioport_slot,
        64,
        ipc,
    )
    .is_ok();

    let master = ata_identify(ata_ioport_slot, false);
    let slave = ata_identify(ata_ioport_slot, true);

    if let Some(ref m) = master {
        let model_str = core::str::from_utf8(&m.model[..m.model_len]).unwrap_or("unknown");
        println!(
            "[installer] ATA master (0xA0) detected: {} model='{}' sectors={} ({} B)",
            m.name, model_str, m.total_sectors, m.capacity_bytes
        );
    }
    if let Some(ref s) = slave {
        let model_str = core::str::from_utf8(&s.model[..s.model_len]).unwrap_or("unknown");
        println!(
            "[installer] ATA slave (0xB0) detected: {} model='{}' sectors={} ({} B)",
            s.name, model_str, s.total_sectors, s.capacity_bytes
        );
    }

    // Mode 1: Booted from an already GPT-installed KashFS master disk (`0xA0`)
    if let Some((kfs_lba, kfs_blocks)) = master
        .as_ref()
        .and_then(|_| detect_installed_kashfs_part(ata_ioport_slot, false))
    {
        println!(
            "[m5-reboot] GPT KashOS Partition 2 detected on ATA 0xA0 (kashfs_lba={}, blocks_4k={})",
            kfs_lba, kfs_blocks
        );
        if !has_uart {
            println!("[m5-reboot] UART IOPort unavailable; failing closed");
            println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
            return;
        }
        let mut unlocked_ok = false;
        let mut pass_buf = [0u8; 64];
        for attempt in 1..=3usize {
            let Some(plen) = read_passphrase_uart(
                uart_ioport_slot,
                "[m5-reboot] Enter KashFS volume passphrase:",
                &mut pass_buf,
            ) else {
                println!("[m5-reboot] Passphrase timeout/empty on attempt {}", attempt);
                continue;
            };
            let dev = AtaPartitionBlockDev {
                ioport_cap: ata_ioport_slot,
                is_slave: false,
                part_start_lba: kfs_lba,
                num_4k_blocks: kfs_blocks,
            };
            match Fs::mount(dev, HwEntropyRng, &pass_buf[..plen], M5_KDF, Options::new(), true) {
                Ok(mut fs) => {
                    pass_buf.zeroize();
                    match fs.read_file("/persisted.txt") {
                        Ok(plain) => {
                            let mut ph = Sha256::new();
                            ph.update(&plain);
                            let dec_sha = ph.finalize();
                            let text = core::str::from_utf8(&plain).unwrap_or("<non-utf8>");
                            print!(
                                "[m5-reboot] KashFS Argon2id unlock OK -> read /persisted.txt: \"{}\" (sha256=",
                                text
                            );
                            print_digest8(&dec_sha);
                            if plain.as_slice() == M5_PERSIST_PAYLOAD {
                                println!(") VERIFIED");
                                unlocked_ok = true;
                            } else {
                                println!(") MISMATCH");
                            }
                        }
                        Err(e) => {
                            println!("[m5-reboot] read_file(/persisted.txt) failed: {:?}", e);
                        }
                    }
                    break;
                }
                Err(e) => {
                    pass_buf.zeroize();
                    println!(
                        "[m5-reboot] KashFS Argon2id unlock FAILED (attempt {}): {:?} (wrong passphrase)",
                        attempt, e
                    );
                }
            }
        }
        pass_buf.zeroize();
        if unlocked_ok {
            println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS");
        } else {
            println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        }
        return;
    }

    // Mode 2: Install to blank secondary ATA target disk (`0xB0`)
    let Some(ref tgt) = slave else {
        println!("[installer] target disk (ATA 0xB0) not detected");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    };
    if master.is_none() || tgt.total_sectors < KASHFS_PART_START_LBA + 128 {
        println!("[installer] target disk too small or boot master missing (sectors={})", tgt.total_sectors);
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }

    // Step 2a: Write Protective MBR + Primary GPT + Backup GPT to slave (`0xB0`) via ATA PIO
    let disk_guid: [u8; 16] = [
        0x4B, 0x41, 0x53, 0x48, 0x4F, 0x53, 0x5F, 0x44, 0x49, 0x53, 0x4B, 0x5F, 0x47, 0x55, 0x49, 0x44,
    ];
    let mut mbr_wr = [0u8; 512];
    let mut gpt_pri_wr = [0u8; 512];
    let mut gpt_bak_wr = [0u8; 512];
    let entries_wr = &mut *core::ptr::addr_of_mut!(PART_ENTRIES);

    synthesize_protective_mbr(&mut mbr_wr, tgt.total_sectors);
    let (_, entries_crc) = synthesize_partition_entries(entries_wr, tgt.total_sectors);
    synthesize_gpt_header(&mut gpt_pri_wr, true, &disk_guid, tgt.total_sectors, entries_crc);
    synthesize_gpt_header(&mut gpt_bak_wr, false, &disk_guid, tgt.total_sectors, entries_crc);

    let mut gpt_wr_hasher = Sha256::new();
    gpt_wr_hasher.update(&mbr_wr);
    gpt_wr_hasher.update(&gpt_pri_wr);
    gpt_wr_hasher.update(entries_wr);
    gpt_wr_hasher.update(&gpt_bak_wr);
    let gpt_wr_digest = gpt_wr_hasher.finalize();

    if ata_write_sectors(ata_ioport_slot, true, 0, 1, &mbr_wr).is_err()
        || ata_write_sectors(ata_ioport_slot, true, 1, 1, &gpt_pri_wr).is_err()
        || ata_write_sectors(ata_ioport_slot, true, 2, 32, entries_wr).is_err()
        || ata_write_sectors(ata_ioport_slot, true, tgt.total_sectors - 33, 32, entries_wr).is_err()
        || ata_write_sectors(ata_ioport_slot, true, tgt.total_sectors - 1, 1, &gpt_bak_wr).is_err()
    {
        println!("[installer] ATA PIO GPT write error");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }

    // Clear readback buffers, read GPT back from slave disk, hash readback
    let mut mbr_rb = [0u8; 512];
    let mut gpt_pri_rb = [0u8; 512];
    let mut gpt_bak_rb = [0u8; 512];
    let entries_rb = &mut *core::ptr::addr_of_mut!(RB_CHUNK);
    entries_rb.fill(0);

    if ata_read_sectors(ata_ioport_slot, true, 0, 1, &mut mbr_rb).is_err()
        || ata_read_sectors(ata_ioport_slot, true, 1, 1, &mut gpt_pri_rb).is_err()
        || ata_read_sectors(ata_ioport_slot, true, 2, 32, entries_rb).is_err()
        || ata_read_sectors(ata_ioport_slot, true, tgt.total_sectors - 1, 1, &mut gpt_bak_rb).is_err()
    {
        println!("[installer] ATA PIO GPT readback error");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }

    let mut gpt_rb_hasher = Sha256::new();
    gpt_rb_hasher.update(&mbr_rb);
    gpt_rb_hasher.update(&gpt_pri_rb);
    gpt_rb_hasher.update(entries_rb);
    gpt_rb_hasher.update(&gpt_bak_rb);
    let gpt_rb_digest = gpt_rb_hasher.finalize();

    let gpt_ok = gpt_wr_digest == gpt_rb_digest && &gpt_pri_rb[0..8] == b"EFI PART";
    print!("[installer] ATA PIO GPT write+readback: write_sha256=");
    print_digest8(&gpt_wr_digest);
    print!(" readback_sha256=");
    print_digest8(&gpt_rb_digest);
    println!(" -> {}", if gpt_ok { "MATCH" } else { "MISMATCH" });
    if !gpt_ok {
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }

    // Step 2b: Copy bootable FAT32 ESP sectors from master (`0xA0`) to slave (`0xB0`) via ATA PIO
    let wr_chunk = &mut *core::ptr::addr_of_mut!(WR_CHUNK);
    let rb_chunk = &mut *core::ptr::addr_of_mut!(RB_CHUNK);
    let mut vbr = [0u8; 512];
    if ata_read_sectors(ata_ioport_slot, false, ESP_PART_START_LBA, 1, &mut vbr).is_err() {
        println!("[installer] failed reading master ESP VBR");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }
    let sec_per_clus = (vbr[13] as u64).max(1);
    let reserved_sec = u16::from_le_bytes([vbr[14], vbr[15]]) as u64;
    let num_fats = vbr[16] as u64;
    let sec_per_fat = u32::from_le_bytes([vbr[36], vbr[37], vbr[38], vbr[39]]) as u64;
    let fat1_start = ESP_PART_START_LBA + reserved_sec;
    let data_start = fat1_start + num_fats * sec_per_fat;

    // Scan FAT1 to find last allocated cluster
    let mut last_used_cluster: u64 = 4;
    let mut last_nonzero_fat_sec: u64 = 1;
    for fsec in 0..sec_per_fat {
        let mut sbuf = [0u8; 512];
        if ata_read_sectors(ata_ioport_slot, false, fat1_start + fsec, 1, &mut sbuf).is_err() {
            break;
        }
        let mut any_nz = false;
        for e in 0..128 {
            let val = u32::from_le_bytes(sbuf[e * 4..(e + 1) * 4].try_into().unwrap()) & 0x0FFF_FFFF;
            if val != 0 {
                any_nz = true;
                last_used_cluster = fsec * 128 + e as u64;
            }
        }
        if any_nz {
            last_nonzero_fat_sec = fsec + 1;
        } else if fsec > 8 {
            break;
        }
    }
    let data_sectors_used = (last_used_cluster.saturating_sub(1)) * sec_per_clus;
    println!(
        "[installer] copying ESP FAT32 via ATA PIO (reserved={}, fat_secs={}, data_secs={}, max_clus={})",
        reserved_sec, last_nonzero_fat_sec, data_sectors_used, last_used_cluster
    );

    let mut copy_range = |start_lba: u64, count_secs: u64, dest_lba: u64, hasher: &mut Sha256| -> Result<(), &'static str> {
        let mut off = 0u64;
        while off < count_secs {
            let n = (count_secs - off).min(32) as usize;
            ata_read_sectors(ata_ioport_slot, false, start_lba + off, n, &mut wr_chunk[..n * 512])?;
            hasher.update(&wr_chunk[..n * 512]);
            ata_write_sectors_noflush(ata_ioport_slot, true, dest_lba + off, n, &wr_chunk[..n * 512])?;
            off += n as u64;
        }
        Ok(())
    };

    let mut readback_hash_range = |lba: u64, count_secs: u64, hasher: &mut Sha256| -> Result<(), &'static str> {
        let mut off = 0u64;
        while off < count_secs {
            let n = (count_secs - off).min(32) as usize;
            rb_chunk[..n * 512].fill(0);
            ata_read_sectors(ata_ioport_slot, true, lba + off, n, &mut rb_chunk[..n * 512])?;
            hasher.update(&rb_chunk[..n * 512]);
            off += n as u64;
        }
        Ok(())
    };

    let mut esp_wr_hasher = Sha256::new();
    let mut copy_ok = copy_range(ESP_PART_START_LBA, reserved_sec, ESP_PART_START_LBA, &mut esp_wr_hasher).is_ok()
        && copy_range(fat1_start, last_nonzero_fat_sec, fat1_start, &mut esp_wr_hasher).is_ok();
    if copy_ok && num_fats > 1 {
        copy_ok = copy_range(fat1_start, last_nonzero_fat_sec, fat1_start + sec_per_fat, &mut esp_wr_hasher).is_ok();
    }
    if copy_ok {
        copy_ok = copy_range(data_start, data_sectors_used, data_start, &mut esp_wr_hasher).is_ok()
            && ata_flush_cache(ata_ioport_slot, true).is_ok();
    }

    if !copy_ok {
        println!("[installer] ATA PIO ESP copy failed");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }
    let esp_wr_digest = esp_wr_hasher.finalize();

    let mut esp_rb_hasher = Sha256::new();
    let mut rb_ok = readback_hash_range(ESP_PART_START_LBA, reserved_sec, &mut esp_rb_hasher).is_ok()
        && readback_hash_range(fat1_start, last_nonzero_fat_sec, &mut esp_rb_hasher).is_ok();
    if rb_ok && num_fats > 1 {
        rb_ok = readback_hash_range(fat1_start + sec_per_fat, last_nonzero_fat_sec, &mut esp_rb_hasher).is_ok();
    }
    if rb_ok {
        rb_ok = readback_hash_range(data_start, data_sectors_used, &mut esp_rb_hasher).is_ok();
    }

    if !rb_ok {
        println!("[installer] ATA PIO ESP readback failed");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }
    let esp_rb_digest = esp_rb_hasher.finalize();
    let esp_ok = esp_wr_digest == esp_rb_digest;

    print!("[installer] ATA PIO ESP verify: write_sha256=");
    print_digest8(&esp_wr_digest);
    print!(" readback_sha256=");
    print_digest8(&esp_rb_digest);
    println!(" -> {}", if esp_ok { "MATCH" } else { "MISMATCH" });
    if !esp_ok {
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    }

    // Step 2c: Format Partition 2 (`KASHFS_PART_START_LBA`) with real kashfs Argon2id + random salt
    let mut pass_buf = [0u8; 64];
    let Some(plen) = (if has_uart {
        read_passphrase_uart(
            uart_ioport_slot,
            "[installer] Enter new KashFS volume passphrase:",
            &mut pass_buf,
        )
    } else {
        None
    }) else {
        println!("[installer] no passphrase provided; failing closed (zero hardcoded keys)");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return;
    };

    let part2_sectors = tgt.total_sectors.saturating_sub(KASHFS_PART_START_LBA + 34);
    let part2_blocks = part2_sectors / 8;
    let dev_fmt = AtaPartitionBlockDev {
        ioport_cap: ata_ioport_slot,
        is_slave: true,
        part_start_lba: KASHFS_PART_START_LBA,
        num_4k_blocks: part2_blocks,
    };

    let mut fmt_ok = false;
    match Fs::format(
        dev_fmt,
        HwEntropyRng,
        &pass_buf[..plen],
        M5_KDF,
        false,
        Options::new(),
        true,
    ) {
        Ok(mut fs) => {
            if fs.write_file("/persisted.txt", M5_PERSIST_PAYLOAD).is_ok() && fs.commit().is_ok() {
                fmt_ok = true;
            }
        }
        Err(e) => {
            println!("[installer] KashFS Fs::format failed: {:?}", e);
        }
    }

    // Independently probe: wrong passphrase MUST fail Auth, right passphrase MUST readback identical SHA-256
    let mut kfs_ok = false;
    if fmt_ok {
        let mut wrong_pass = [0u8; 64];
        wrong_pass[..plen].copy_from_slice(&pass_buf[..plen]);
        wrong_pass[0] ^= 0x5A;
        let wrong_res = Fs::mount(
            AtaPartitionBlockDev {
                ioport_cap: ata_ioport_slot,
                is_slave: true,
                part_start_lba: KASHFS_PART_START_LBA,
                num_4k_blocks: part2_blocks,
            },
            HwEntropyRng,
            &wrong_pass[..plen],
            M5_KDF,
            Options::new(),
            true,
        )
        .err();
        wrong_pass.zeroize();
        println!(
            "[installer] KashFS Argon2id wrong-passphrase probe: {:?}",
            wrong_res
        );

        if matches!(wrong_res, Some(KfsError::Auth)) {
            if let Ok(mut fs_rb) = Fs::mount(
                AtaPartitionBlockDev {
                    ioport_cap: ata_ioport_slot,
                    is_slave: true,
                    part_start_lba: KASHFS_PART_START_LBA,
                    num_4k_blocks: part2_blocks,
                },
                HwEntropyRng,
                &pass_buf[..plen],
                M5_KDF,
                Options::new(),
                true,
            ) {
                if let Ok(plain) = fs_rb.read_file("/persisted.txt") {
                    let mut ph_wr = Sha256::new();
                    ph_wr.update(M5_PERSIST_PAYLOAD);
                    let wr_sha = ph_wr.finalize();

                    let mut ph_rb = Sha256::new();
                    ph_rb.update(&plain);
                    let rb_sha = ph_rb.finalize();

                    kfs_ok = wr_sha == rb_sha && plain.as_slice() == M5_PERSIST_PAYLOAD;
                    print!(
                        "[installer] ATA PIO KashFS Argon2id+XChaCha20 verify (LBA {}, 4k_blks={}): write_sha256=",
                        KASHFS_PART_START_LBA, part2_blocks
                    );
                    print_digest8(&wr_sha);
                    print!(" readback_sha256=");
                    print_digest8(&rb_sha);
                    println!(" -> {}", if kfs_ok { "MATCH" } else { "MISMATCH" });
                }
            }
        }
    }
    pass_buf.zeroize();

    if gpt_ok && esp_ok && kfs_ok {
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS");
    } else {
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
    }
}
