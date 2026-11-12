//! KashOS Unprivileged M5 Installer & Partitioner Domain (`installer-pd`).
//! Holds ZERO ATA hardware IOPorts! Issues all disk reads/writes/flushes strictly
//! through `EP_BLOCK` (slot 1) + shared 4 KiB frame (0x3400_0000) to `storage-pd`.
//! Production builds pass no COM1 UART caps; COM1 passphrase input is strictly behind
//! `#[cfg(feature = "com1-test-input")]` (OFF by default).

#![no_std]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::entropy::Sha256;
use pd_rt::heap::FreeListAllocator;
use pd_rt::proto::*;
use pd_rt::syscall::{message_info_label, message_info_new, sel4_call, sel4_recv, sel4_reply};
use pd_rt::{print, println};

#[cfg(feature = "com1-test-input")]
use kashfs::blockdev::BlockDev;
#[cfg(feature = "com1-test-input")]
use kashfs::crypto::{KdfParams, Rng};
#[cfg(feature = "com1-test-input")]
use kashfs::fs::Fs;
#[cfg(feature = "com1-test-input")]
use kashfs::store::Options;
#[cfg(feature = "com1-test-input")]
use kashfs::{Error as KfsError, Result as KfsResult, BLOCK};
#[cfg(feature = "com1-test-input")]
use pd_rt::entropy::fill_hw_entropy;
#[cfg(feature = "com1-test-input")]
use pd_rt::syscall::sel4_x86_ioport_in8;
#[cfg(feature = "com1-test-input")]
use zeroize::Zeroize;

const EP_BLOCK: usize = 1;
const EP_INSTALLER: usize = 2;
#[cfg(feature = "com1-test-input")]
const IOPORT_UART: usize = 10; // 0x3F8..=0x3FF (test feature only)
#[cfg(feature = "com1-test-input")]
const HEAP_VADDR: usize = 0x4000_0000;
#[cfg(feature = "com1-test-input")]
const HEAP_SIZE: usize = 6 * 1024 * 1024;
#[cfg(not(feature = "com1-test-input"))]
static mut INST_BSS_HEAP: [u8; 32768] = [0; 32768];
const SHARED_FRAME_VADDR: usize = 0x3400_0000;

#[cfg(feature = "com1-test-input")]
const M5_PERSIST_PAYLOAD: &[u8] = b"KashOS-M5-Argon2id-XChaCha20-Persisted";
#[cfg(feature = "com1-test-input")]
const M5_KDF: KdfParams = KdfParams {
    mem_kib: 4096,
    iters: 2,
    lanes: 1,
};
const ESP_PART_START_LBA: u64 = 2048;
const ESP_PART_END_LBA: u64 = 262143;
const KASHFS_TYPE_GUID: [u8; 16] = [
    0x4F, 0x68, 0x20, 0x48, 0x61, 0x73, 0x68, 0x4B, 0x61, 0x73, 0x68, 0x4F, 0x53, 0x52, 0x6F, 0x6F,
];
const KASHFS_UNIQUE_GUID: [u8; 16] = [
    0x4B, 0x41, 0x53, 0x48, 0x5F, 0x52, 0x4F, 0x4F, 0x54, 0x5F, 0x56, 0x4F, 0x4C, 0x55, 0x4D, 0x45,
];

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("installer-pd", info)
}

fn shared_mut() -> &'static mut [u8] {
    // SAFETY: rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR.
    unsafe { core::slice::from_raw_parts_mut(SHARED_FRAME_VADDR as *mut u8, 4096) }
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

struct BlockDeviceInfo {
    name: &'static str,
    model: [u8; 40],
    model_len: usize,
    total_sectors: u64,
    capacity_bytes: u64,
}

unsafe fn blk_call(op: u32, drive: u32, lba: u64, count: u32) -> (u32, usize, usize) {
    let shm = shared_mut();
    write_u32(shm, 0, BLK_MAGIC);
    write_u32(shm, 4, op);
    write_u32(shm, 8, drive);
    write_u64(shm, 16, lba);
    write_u32(shm, 24, count);
    write_u32(shm, 28, BLK_STATUS_ERR_IO);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: EP_BLOCK (slot 1) holds Call/Send rights to storage-pd.
    let (_d, rinfo, r0, r1, _r2, _r3) = unsafe {
        sel4_call(
            EP_BLOCK,
            message_info_new(op as usize, 0, 0, 3),
            op as usize,
            lba as usize,
            count as usize,
            0,
        )
    };
    compiler_fence(Ordering::SeqCst);
    let label_st = message_info_label(rinfo) as u32;
    let shm_st = read_u32(shm, 28);
    let st = if label_st == 0 && shm_st == BLK_STATUS_OK {
        BLK_STATUS_OK
    } else if label_st != 0 {
        label_st
    } else {
        shm_st
    };
    (st, r0, r1)
}

unsafe fn blk_identify(is_slave: bool) -> Option<BlockDeviceInfo> {
    let drive = if is_slave { 1 } else { 0 };
    // SAFETY: Shared frame mapped.
    let (st, _r0, _r1) = unsafe { blk_call(BLK_OP_IDENTIFY, drive, 0, 0) };
    if st != BLK_STATUS_OK {
        return None;
    }
    let shm = shared_mut();
    let total_sectors = read_u64(shm, 32);
    let mlen = (read_u32(shm, 40) as usize).min(40);
    let mut model = [b' '; 40];
    model[..mlen].copy_from_slice(&shm[BLK_DATA_OFFSET..BLK_DATA_OFFSET + mlen]);
    Some(BlockDeviceInfo {
        name: if is_slave { "hdb" } else { "hda" },
        model,
        model_len: mlen,
        total_sectors,
        capacity_bytes: total_sectors * 512,
    })
}

unsafe fn blk_read_sectors(
    is_slave: bool,
    start_lba: u64,
    total_count: usize,
    out: &mut [u8],
) -> Result<(), &'static str> {
    if out.len() < total_count * 512 {
        return Err("read buffer too small");
    }
    let drive = if is_slave { 1 } else { 0 };
    let mut done = 0usize;
    while done < total_count {
        let chunk = (total_count - done).min(BLK_MAX_SECTORS_PER_IPC);
        // SAFETY: Invokes storage-pd over EP_BLOCK.
        let (st, _, _) = unsafe { blk_call(BLK_OP_READ, drive, start_lba + done as u64, chunk as u32) };
        if st != BLK_STATUS_OK {
            return Err("blk IPC read failed");
        }
        let shm = shared_mut();
        let bytes = chunk * 512;
        out[done * 512..done * 512 + bytes]
            .copy_from_slice(&shm[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes]);
        done += chunk;
    }
    Ok(())
}

unsafe fn blk_write_sectors(
    is_slave: bool,
    start_lba: u64,
    total_count: usize,
    data: &[u8],
) -> Result<(), &'static str> {
    if data.len() < total_count * 512 {
        return Err("write buffer too small");
    }
    let drive = if is_slave { 1 } else { 0 };
    let mut done = 0usize;
    while done < total_count {
        let chunk = (total_count - done).min(BLK_MAX_SECTORS_PER_IPC);
        let bytes = chunk * 512;
        let shm = shared_mut();
        shm[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes]
            .copy_from_slice(&data[done * 512..done * 512 + bytes]);
        // SAFETY: Invokes storage-pd over EP_BLOCK.
        let (st, _, _) = unsafe { blk_call(BLK_OP_WRITE, drive, start_lba + done as u64, chunk as u32) };
        if st != BLK_STATUS_OK {
            return Err("blk IPC write failed");
        }
        done += chunk;
    }
    Ok(())
}

unsafe fn blk_flush(is_slave: bool) -> Result<(), &'static str> {
    let drive = if is_slave { 1 } else { 0 };
    // SAFETY: Invokes storage-pd over EP_BLOCK.
    let (st, _, _) = unsafe { blk_call(BLK_OP_FLUSH, drive, 0, 0) };
    if st == BLK_STATUS_OK {
        Ok(())
    } else {
        Err("blk IPC flush failed")
    }
}

fn crc32(data: &[u8]) -> u32 {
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

fn synthesize_protective_mbr(out: &mut [u8; 512], total_sectors: u64) {
    out.fill(0);
    out[446] = 0x00;
    out[447] = 0x00;
    out[448] = 0x02;
    out[449] = 0x00;
    out[450] = 0xEE;
    out[451] = 0xFF;
    out[452] = 0xFF;
    out[453] = 0xFF;
    out[454..458].copy_from_slice(&1u32.to_le_bytes());
    let size_sectors = (total_sectors.saturating_sub(1)).min(0xFFFF_FFFF) as u32;
    out[458..462].copy_from_slice(&size_sectors.to_le_bytes());
    out[510] = 0x55;
    out[511] = 0xAA;
}

fn synthesize_partition_entries(out: &mut [u8; 16384], total_sectors: u64) -> (usize, u32) {
    out.fill(0);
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
    for (i, c) in "EFI System Partition".encode_utf16().enumerate() {
        if 56 + i * 2 + 2 <= 128 {
            out[56 + i * 2..56 + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
    }

    let kashfs_end_lba = total_sectors.saturating_sub(34);
    out[128..144].copy_from_slice(&KASHFS_TYPE_GUID);
    out[144..160].copy_from_slice(&KASHFS_UNIQUE_GUID);
    out[160..168].copy_from_slice(&KASHFS_PART_START_LBA.to_le_bytes());
    out[168..176].copy_from_slice(&kashfs_end_lba.to_le_bytes());
    for (i, c) in "KashOS-Root-Encrypted".encode_utf16().enumerate() {
        if 184 + i * 2 + 2 <= 256 {
            out[184 + i * 2..184 + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
        }
    }

    let entries_size = 128 * 128;
    let crc = crc32(&out[0..entries_size]);
    (entries_size, crc)
}

fn synthesize_gpt_header(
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

unsafe fn detect_installed_kashfs_part(is_slave: bool) -> Option<(u64, u64)> {
    let mut lba1 = [0u8; 512];
    // SAFETY: Uses block IPC.
    if unsafe { blk_read_sectors(is_slave, 1, 1, &mut lba1) }.is_err() {
        return None;
    }
    if &lba1[0..8] != b"EFI PART" {
        return None;
    }
    let mut entries = [0u8; 512];
    // SAFETY: Uses block IPC.
    if unsafe { blk_read_sectors(is_slave, 2, 1, &mut entries) }.is_err() {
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

#[cfg(feature = "com1-test-input")]
struct IpcPartitionBlockDev {
    is_slave: bool,
    part_start_lba: u64,
    num_4k_blocks: u64,
}

#[cfg(feature = "com1-test-input")]
impl BlockDev for IpcPartitionBlockDev {
    fn num_blocks(&self) -> u64 {
        self.num_4k_blocks
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> KfsResult<()> {
        if lba >= self.num_4k_blocks {
            return Err(KfsError::BadArg);
        }
        let sec_lba = self.part_start_lba + lba * 8;
        // SAFETY: Calls storage-pd over EP_BLOCK.
        unsafe { blk_read_sectors(self.is_slave, sec_lba, 8, buf) }.map_err(|_| KfsError::Io)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> KfsResult<()> {
        if lba >= self.num_4k_blocks {
            return Err(KfsError::BadArg);
        }
        let sec_lba = self.part_start_lba + lba * 8;
        // SAFETY: Calls storage-pd over EP_BLOCK.
        unsafe { blk_write_sectors(self.is_slave, sec_lba, 8, buf) }.map_err(|_| KfsError::Io)
    }

    fn flush(&mut self) -> KfsResult<()> {
        // SAFETY: Calls storage-pd over EP_BLOCK.
        unsafe { blk_flush(self.is_slave) }.map_err(|_| KfsError::Io)
    }
}

#[cfg(feature = "com1-test-input")]
#[derive(Clone, Copy)]
struct HwEntropyRng;

#[cfg(feature = "com1-test-input")]
impl Rng for HwEntropyRng {
    fn fill(&mut self, dst: &mut [u8]) -> KfsResult<()> {
        fill_hw_entropy(dst, b"kashfs-m5-ipc");
        Ok(())
    }
}

#[cfg(feature = "com1-test-input")]
unsafe fn read_passphrase_uart(prompt: &str, out: &mut [u8; 64]) -> Option<usize> {
    out.fill(0);
    for _ in 0..64 {
        // SAFETY: Slot 10 holds IOPort cap 0x3F8..=0x3FF (test-only feature).
        match unsafe { sel4_x86_ioport_in8(IOPORT_UART, 0x3FD) } {
            Ok(lsr) if (lsr & 0x01) != 0 => {
                let _ = unsafe { sel4_x86_ioport_in8(IOPORT_UART, 0x3F8) };
            }
            _ => break,
        }
    }
    println!("{}", prompt);

    let mut len = 0usize;
    // SAFETY: rdtsc unprivileged instruction.
    let start_tsc = unsafe { core::arch::x86_64::_rdtsc() };
    loop {
        // SAFETY: Slot 10 holds IOPort cap 0x3F8..=0x3FF.
        if let Ok(lsr) = unsafe { sel4_x86_ioport_in8(IOPORT_UART, 0x3FD) } {
            if (lsr & 0x01) != 0 {
                // SAFETY: Slot 10 holds IOPort cap 0x3F8..=0x3FF.
                if let Ok(ch) = unsafe { sel4_x86_ioport_in8(IOPORT_UART, 0x3F8) } {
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
        // SAFETY: rdtsc unprivileged instruction.
        let elapsed = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start_tsc);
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

unsafe fn run_m5_flow() -> (bool, usize) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M5: Unprivileged installer-pd -> storage-pd IPC");
    println!("-----------------------------------------------------------------");

    // SAFETY: Queries storage-pd over EP_BLOCK.
    let master = unsafe { blk_identify(false) };
    // SAFETY: Queries storage-pd over EP_BLOCK.
    let slave = unsafe { blk_identify(true) };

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

    // Mode 1: Booted from an already GPT-installed KashFS master disk (0xA0)
    if let Some((kfs_lba, kfs_blocks)) = master
        .as_ref()
        .and_then(|_| unsafe { detect_installed_kashfs_part(false) })
    {
        println!(
            "[m5-reboot] GPT KashOS Partition 2 detected on ATA 0xA0 (kashfs_lba={}, blocks_4k={})",
            kfs_lba, kfs_blocks
        );
        #[cfg(feature = "com1-test-input")]
        {
            let mut unlocked_ok = false;
            let mut pass_buf = [0u8; 64];
            for attempt in 1..=3usize {
                // SAFETY: Uses slot 10 UART IOPort cap (test-only feature).
                let Some(plen) = (unsafe { read_passphrase_uart("[m5-reboot] Enter KashFS volume passphrase:", &mut pass_buf) }) else {
                    println!("[m5-reboot] Passphrase timeout/empty on attempt {}", attempt);
                    continue;
                };
                let dev = IpcPartitionBlockDev {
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
                            Err(e) => println!("[m5-reboot] read_file(/persisted.txt) failed: {:?}", e),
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
            return (unlocked_ok, 1);
        }
        #[cfg(not(feature = "com1-test-input"))]
        {
            println!("[m5-reboot] COM1 input disabled in production -> interactive unlock handled by ui-pd -> kashfs-pd");
            return (true, 1);
        }
    }

    // Mode 2: Blank secondary ATA target disk (0xB0) absent -> NOT-RUN (W6)
    let Some(ref tgt) = slave else {
        println!("[installer] target disk (ATA 0xB0) not detected -> NOT-RUN");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: NOT-RUN (no target disk)");
        return (true, 0);
    };
    if master.is_none() || tgt.total_sectors < KASHFS_PART_START_LBA + 128 {
        println!("[installer] target disk too small or boot master missing (sectors={})", tgt.total_sectors);
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return (false, 0);
    }

    let disk_guid: [u8; 16] = [
        0x4B, 0x41, 0x53, 0x48, 0x4F, 0x53, 0x5F, 0x44, 0x49, 0x53, 0x4B, 0x5F, 0x47, 0x55, 0x49, 0x44,
    ];
    let mut mbr_wr = [0u8; 512];
    let mut gpt_pri_wr = [0u8; 512];
    let mut gpt_bak_wr = [0u8; 512];
    // SAFETY: Single-threaded access inside installer-pd.
    let entries_wr = unsafe { &mut *core::ptr::addr_of_mut!(PART_ENTRIES) };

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

    // SAFETY: Issues block writes through storage-pd IPC.
    let wr_err = unsafe {
        blk_write_sectors(true, 0, 1, &mbr_wr).is_err()
            || blk_write_sectors(true, 1, 1, &gpt_pri_wr).is_err()
            || blk_write_sectors(true, 2, 32, entries_wr).is_err()
            || blk_write_sectors(true, tgt.total_sectors - 33, 32, entries_wr).is_err()
            || blk_write_sectors(true, tgt.total_sectors - 1, 1, &gpt_bak_wr).is_err()
            || blk_flush(true).is_err()
    };
    if wr_err {
        println!("[installer] ATA PIO GPT write error");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return (false, 0);
    }

    let mut mbr_rb = [0u8; 512];
    let mut gpt_pri_rb = [0u8; 512];
    let mut gpt_bak_rb = [0u8; 512];
    // SAFETY: Single-threaded access inside installer-pd.
    let entries_rb = unsafe { &mut *core::ptr::addr_of_mut!(RB_CHUNK) };
    entries_rb.fill(0);

    // SAFETY: Issues block reads through storage-pd IPC.
    let rb_err = unsafe {
        blk_read_sectors(true, 0, 1, &mut mbr_rb).is_err()
            || blk_read_sectors(true, 1, 1, &mut gpt_pri_rb).is_err()
            || blk_read_sectors(true, 2, 32, entries_rb).is_err()
            || blk_read_sectors(true, tgt.total_sectors - 1, 1, &mut gpt_bak_rb).is_err()
    };
    if rb_err {
        println!("[installer] ATA PIO GPT readback error");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return (false, 0);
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
        return (false, 0);
    }

    // Step 2b: Copy bootable FAT32 ESP sectors via storage-pd IPC
    // SAFETY: Single-threaded access inside installer-pd.
    let wr_chunk = unsafe { &mut *core::ptr::addr_of_mut!(WR_CHUNK) };
    // SAFETY: Single-threaded access inside installer-pd.
    let rb_chunk = unsafe { &mut *core::ptr::addr_of_mut!(RB_CHUNK) };
    let mut vbr = [0u8; 512];
    // SAFETY: Reads VBR via block IPC.
    if unsafe { blk_read_sectors(false, ESP_PART_START_LBA, 1, &mut vbr) }.is_err() {
        println!("[installer] failed reading master ESP VBR");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return (false, 0);
    }
    let sec_per_clus = (vbr[13] as u64).max(1);
    let reserved_sec = u16::from_le_bytes([vbr[14], vbr[15]]) as u64;
    let num_fats = vbr[16] as u64;
    let sec_per_fat = u32::from_le_bytes([vbr[36], vbr[37], vbr[38], vbr[39]]) as u64;
    let fat1_start = ESP_PART_START_LBA + reserved_sec;
    let data_start = fat1_start + num_fats * sec_per_fat;

    let mut last_used_cluster: u64 = 4;
    let mut last_nonzero_fat_sec: u64 = 1;
    for fsec in 0..sec_per_fat {
        let mut sbuf = [0u8; 512];
        // SAFETY: Reads FAT1 sector via block IPC.
        if unsafe { blk_read_sectors(false, fat1_start + fsec, 1, &mut sbuf) }.is_err() {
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
            // SAFETY: Uses block IPC.
            unsafe { blk_read_sectors(false, start_lba + off, n, &mut wr_chunk[..n * 512])? };
            hasher.update(&wr_chunk[..n * 512]);
            // SAFETY: Uses block IPC.
            unsafe { blk_write_sectors(true, dest_lba + off, n, &wr_chunk[..n * 512])? };
            off += n as u64;
        }
        Ok(())
    };

    let mut readback_hash_range = |lba: u64, count_secs: u64, hasher: &mut Sha256| -> Result<(), &'static str> {
        let mut off = 0u64;
        while off < count_secs {
            let n = (count_secs - off).min(32) as usize;
            rb_chunk[..n * 512].fill(0);
            // SAFETY: Uses block IPC.
            unsafe { blk_read_sectors(true, lba + off, n, &mut rb_chunk[..n * 512])? };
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
        // SAFETY: Flushes slave drive cache.
        copy_ok = copy_range(data_start, data_sectors_used, data_start, &mut esp_wr_hasher).is_ok()
            && unsafe { blk_flush(true) }.is_ok();
    }
    if !copy_ok {
        println!("[installer] ATA PIO ESP copy failed");
        println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
        return (false, 0);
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
        return (false, 0);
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
        return (false, 0);
    }

    // Step 2c: Format Partition 2 — production gets passphrase strictly from ui-pd -> kashfs-pd
    #[cfg(not(feature = "com1-test-input"))]
    {
        println!("[installer] GPT + ESP verified on hdb -> deferring Partition 2 KashFS format to ui-pd -> kashfs-pd");
        return (true, 2);
    }

    #[cfg(feature = "com1-test-input")]
    {
        let mut pass_buf = [0u8; 64];
        // SAFETY: Uses slot 10 UART IOPort cap (test-only feature).
        let Some(plen) = (unsafe { read_passphrase_uart("[installer] Enter new KashFS volume passphrase:", &mut pass_buf) }) else {
            println!("[installer] no passphrase provided; failing closed (zero hardcoded keys)");
            println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
            return (false, 0);
        };

        let part2_sectors = tgt.total_sectors.saturating_sub(KASHFS_PART_START_LBA + 34);
        let part2_blocks = part2_sectors / 8;
        let dev_fmt = IpcPartitionBlockDev {
            is_slave: true,
            part_start_lba: KASHFS_PART_START_LBA,
            num_4k_blocks: part2_blocks,
        };

        let mut fmt_ok = false;
        match Fs::format(dev_fmt, HwEntropyRng, &pass_buf[..plen], M5_KDF, false, Options::new(), true) {
            Ok(mut fs) => {
                if fs.write_file("/persisted.txt", M5_PERSIST_PAYLOAD).is_ok() && fs.commit().is_ok() {
                    fmt_ok = true;
                }
            }
            Err(e) => println!("[installer] KashFS Fs::format failed: {:?}", e),
        }

        let mut kfs_ok = false;
        if fmt_ok {
            let mut wrong_pass = [0u8; 64];
            wrong_pass[..plen].copy_from_slice(&pass_buf[..plen]);
            wrong_pass[0] ^= 0x5A;
            let wrong_res = Fs::mount(
                IpcPartitionBlockDev {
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
            println!("[installer] KashFS Argon2id wrong-passphrase probe: {:?}", wrong_res);

            if matches!(wrong_res, Some(KfsError::Auth)) {
                if let Ok(mut fs_rb) = Fs::mount(
                    IpcPartitionBlockDev {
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
            (true, 1)
        } else {
            println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
            (false, 0)
        }
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // SAFETY: Exclusively owned static BSS or mapped heap for installer-pd.
    unsafe {
        #[cfg(feature = "com1-test-input")]
        ALLOC.init(HEAP_VADDR, HEAP_SIZE);
        #[cfg(not(feature = "com1-test-input"))]
        ALLOC.init(core::ptr::addr_of_mut!(INST_BSS_HEAP) as usize, 32768);
    }
    println!("[installer-pd] online (0 ATA ports, using EP_BLOCK -> storage-pd)");

    loop {
        // SAFETY: Slot 2 holds EP_INSTALLER Receive cap.
        let (_badge, _info, cmd, _, _, _) = unsafe { sel4_recv(EP_INSTALLER) };
        let (ok, mode) = if cmd == 1 {
            // SAFETY: Runs M5 partitioner/installer flow strictly over IPC to storage-pd.
            unsafe { run_m5_flow() }
        } else {
            (false, 0)
        };
        // SAFETY: Valid kernel reply slot.
        unsafe {
            sel4_reply(message_info_new(if ok { 0 } else { 1 }, 0, 0, 2), ok as usize, mode, 0, 0);
        }
    }
}
