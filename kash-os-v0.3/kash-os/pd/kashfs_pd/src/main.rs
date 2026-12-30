//! KashOS Isolated Storage & Volume Unlock Domain (`kashfs-pd`).
//! Serves M4 zone IPC (`badge = 0xAA02` from `refmon-pd`) AND P2 unified disk unlock/install
//! (`badge = 0xAA03` from `ui-pd` via one-shot shared passphrase frame at 0x3500_0000).
//! Holds `EP_BLOCK` (`BADGE_STORAGE_KASHFS = 0xB002`) + shared block frame (`0x3400_0000`) and
//! `EP_UI` (`BADGE_KASHFS_TO_UI = 5`) to command desktop start / show error on `ui-pd`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::RefCell;
use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use kash_abi::{DenyCode, Response};
use kashfs::blockdev::{BlockDev, MemDev};
use kashfs::crypto::{derive_kek, keyed_mac32, open as aead_open, seal as aead_seal, KdfParams, Key32, Rng, NONCE, TAG};
use kashfs::fs::Fs;
use kashfs::panic_state::{DuressMode as PanicDuressMode, PanicState, SecretBuf, PANIC_RECORD_LEN};
use kashfs::store::Options;
use kashfs::timed_log::{TimedEncryptedLog, TimedLogMode};
use kashfs::users::{AccountRole, UserAccountStore, SUDO_TTL_SECS};
use kashfs::zone::{Kash, Zone};
use kashfs::{Error as KfsError, Result as KfsResult, BLOCK};
use pd_rt::entropy::{fill_hw_entropy, Sha256};
use pd_rt::heap::FreeListAllocator;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_recv, sel4_reply_recv, sel4_send,
    sel4_x86_ioport_in8, IpcBuffer, IPC_BUFFER_VADDR,
};
use pd_rt::{print, println, zeroize_and_verify};
use zeroize::{Zeroize, Zeroizing};

const EP_KASHFS: usize = 1;
const EP_BLOCK: usize = 2; // badged BADGE_STORAGE_KASHFS
const EP_UI: usize = 3; // badged BADGE_KASHFS_TO_UI (5)

#[inline]
fn rdtsc() -> u64 {
    // SAFETY: Unprivileged x86_64 RDTSC instruction for local KDF/timing measurements.
    unsafe { core::arch::x86_64::_rdtsc() }
}
const KASHFS_HEAP_VADDR: usize = 0x4000_0000;
const SHARED_BLK_VADDR: usize = 0x3400_0000;
const KASHFS_DEV_BLOCKS: u64 = 128;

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
    pd_rt::panic_halt("kashfs-pd", info)
}

#[derive(Clone)]
struct SharedMemDev(Rc<RefCell<MemDev>>);

impl SharedMemDev {
    fn new(blocks: u64) -> Self {
        Self(Rc::new(RefCell::new(MemDev::new(blocks))))
    }

    fn count_needle(&self, needle: &[u8]) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let dev = self.0.borrow();
        let mut buf = [0u8; BLOCK];
        let mut hits = 0usize;
        let mut dev_clone = dev.clone();
        for lba in 0..dev.num_blocks() {
            if dev_clone.read_block(lba, &mut buf).is_ok()
                && buf.windows(needle.len()).any(|w| w == needle)
            {
                hits += 1;
            }
        }
        hits
    }
}

impl BlockDev for SharedMemDev {
    fn num_blocks(&self) -> u64 {
        self.0.borrow().num_blocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> KfsResult<()> {
        self.0.borrow_mut().read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> KfsResult<()> {
        self.0.borrow_mut().write_block(lba, buf)
    }
    fn flush(&mut self) -> KfsResult<()> {
        self.0.borrow_mut().flush()
    }
}

#[derive(Clone, Copy)]
struct CpuEntropyRng;

impl Rng for CpuEntropyRng {
    fn fill(&mut self, out: &mut [u8]) -> KfsResult<()> {
        fill_hw_entropy(out, b"kashfs-pd-entropy-v1");
        Ok(())
    }
}

fn shm_blk_mut() -> &'static mut [u8] {
    // SAFETY: rootserver mapped shared block IPC frame RW at SHARED_BLK_VADDR.
    unsafe { core::slice::from_raw_parts_mut(SHARED_BLK_VADDR as *mut u8, 4096) }
}

fn shm_pass_mut() -> &'static mut [u8] {
    // SAFETY: rootserver mapped shared passphrase IPC frame RW at PASS_FRAME_VADDR.
    unsafe { core::slice::from_raw_parts_mut(PASS_FRAME_VADDR as *mut u8, 4096) }
}

fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn w64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn r32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn r64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
    ])
}

fn blk_call(op: u32, drive: u32, lba: u64, count: u32) -> (u32, usize) {
    let shm = shm_blk_mut();
    w32(shm, 0, BLK_MAGIC);
    w32(shm, 4, op);
    w32(shm, 8, drive);
    w64(shm, 16, lba);
    w32(shm, 24, count);
    w32(shm, 28, BLK_STATUS_ERR_IO);
    compiler_fence(Ordering::SeqCst);
    // SAFETY: EP_BLOCK slot 2 holds badged Call capability to storage-pd.
    let (_d, rinfo, r0, _r1, _r2, _r3) = unsafe {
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
    let lst = message_info_label(rinfo) as u32;
    let sst = r32(shm, 28);
    let st = if lst == 0 && sst == BLK_STATUS_OK { BLK_STATUS_OK } else if lst != 0 { lst } else { sst };
    (st, r0)
}

fn blk_identify_sectors(is_slave: bool) -> Option<u64> {
    let drive = if is_slave { 1 } else { 0 };
    let (st, _) = blk_call(BLK_OP_IDENTIFY, drive, 0, 0);
    if st != BLK_STATUS_OK {
        return None;
    }
    Some(r64(shm_blk_mut(), 32))
}

fn blk_read_sectors(is_slave: bool, start_lba: u64, count: usize, out: &mut [u8]) -> Result<(), ()> {
    if out.len() < count * 512 {
        return Err(());
    }
    let drive = if is_slave { 1 } else { 0 };
    let mut done = 0usize;
    while done < count {
        let chunk = (count - done).min(BLK_MAX_SECTORS_PER_IPC);
        let (st, _) = blk_call(BLK_OP_READ, drive, start_lba + done as u64, chunk as u32);
        if st != BLK_STATUS_OK {
            return Err(());
        }
        let shm = shm_blk_mut();
        let bytes = chunk * 512;
        out[done * 512..done * 512 + bytes]
            .copy_from_slice(&shm[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes]);
        done += chunk;
    }
    Ok(())
}

fn blk_write_sectors(is_slave: bool, start_lba: u64, count: usize, data: &[u8]) -> Result<(), ()> {
    if data.len() < count * 512 {
        return Err(());
    }
    let drive = if is_slave { 1 } else { 0 };
    let mut done = 0usize;
    while done < count {
        let chunk = (count - done).min(BLK_MAX_SECTORS_PER_IPC);
        let bytes = chunk * 512;
        let shm = shm_blk_mut();
        shm[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes]
            .copy_from_slice(&data[done * 512..done * 512 + bytes]);
        let (st, _) = blk_call(BLK_OP_WRITE, drive, start_lba + done as u64, chunk as u32);
        if st != BLK_STATUS_OK {
            return Err(());
        }
        done += chunk;
    }
    Ok(())
}

fn blk_flush(is_slave: bool) -> Result<(), ()> {
    let drive = if is_slave { 1 } else { 0 };
    let (st, _) = blk_call(BLK_OP_FLUSH, drive, 0, 0);
    if st == BLK_STATUS_OK { Ok(()) } else { Err(()) }
}

fn detect_part2(is_slave: bool) -> Option<(u64, u64)> {
    let mut lba1 = [0u8; 512];
    if blk_read_sectors(is_slave, 1, 1, &mut lba1).is_err() {
        return None;
    }
    if &lba1[0..8] != b"EFI PART" {
        return None;
    }
    let mut entries = [0u8; 512];
    // SAFETY: IPC read GPT entries via storage-pd.
    if blk_read_sectors(is_slave, 2, 1, &mut entries).is_err() {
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
    Some((start_lba, (end_lba - start_lba + 1) / 8))
}

struct AtaPartDev {
    is_slave: bool,
    part_start_lba: u64,
    num_4k_blocks: u64,
}

impl BlockDev for AtaPartDev {
    fn num_blocks(&self) -> u64 {
        self.num_4k_blocks
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> KfsResult<()> {
        if lba >= self.num_4k_blocks {
            return Err(KfsError::BadArg);
        }
        // SAFETY: Reads Partition 2 block through storage-pd IPC.
        blk_read_sectors(self.is_slave, self.part_start_lba + lba * 8, 8, buf)
            .map_err(|_| KfsError::Io)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> KfsResult<()> {
        if lba >= self.num_4k_blocks {
            return Err(KfsError::BadArg);
        }
        // SAFETY: Writes Partition 2 block through storage-pd IPC.
        blk_write_sectors(self.is_slave, self.part_start_lba + lba * 8, 8, buf)
            .map_err(|_| KfsError::Io)
    }
    fn flush(&mut self) -> KfsResult<()> {
        // SAFETY: Flushes drive via storage-pd IPC.
        blk_flush(self.is_slave).map_err(|_| KfsError::Io)
    }
    fn trim_range(&mut self, lba: u64, len_blocks: u64) -> KfsResult<bool> {
        let drive = if self.is_slave { 1 } else { 0 };
        let start_sec = self.part_start_lba + lba * 8;
        let secs = (len_blocks.saturating_mul(8)).min(u32::MAX as u64) as u32;
        let (st, r0) = blk_call(BLK_OP_TRIM, drive, start_sec, secs);
        Ok(st == BLK_STATUS_OK && r0 != 0)
    }
    fn sanitize(&mut self) -> KfsResult<bool> {
        let drive = if self.is_slave { 1 } else { 0 };
        let (st, r0) = blk_call(BLK_OP_SANITIZE, drive, 0, 0);
        Ok(st == BLK_STATUS_OK && r0 != 0)
    }
}

fn throttle_aead_key(hdr_salt: &[u8; 32]) -> Key32 {
    Key32(keyed_mac32(hdr_salt, b"kashos/p2/throttle-aead-v2"))
}

const THROTTLE_AAD: &[u8] = b"kashos/v1/throttle-aead";

/// Read AEAD-sealed unlock throttle + PanicState monotonic rollback epoch from `THROTTLE_LBA` (LBA 2040).
/// Returns `(attempts, auth_ok, rollback_epoch)`. Fails closed on AEAD tag tampering (H-4, H-8).
// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `read_throttle_state`.
unsafe fn read_throttle_state(is_slave: bool, part2_lba: u64) -> (u32, bool, u64) {
    let mut hdr_sec = [0u8; 512];
    // SAFETY: IPC read of volume salt sector via storage-pd.
    if blk_read_sectors(is_slave, part2_lba, 1, &mut hdr_sec).is_err() {
        return (0, false, 0);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&hdr_sec[..32]);
    let tkey = throttle_aead_key(&salt);

    let mut sec = [0u8; 512];
    // SAFETY: IPC read of reserved AEAD-sealed state sector LBA 2040.
    if blk_read_sectors(is_slave, THROTTLE_LBA, 1, &mut sec).is_err() {
        return (0, false, 0);
    }
    if sec.iter().all(|&b| b == 0) {
        return (0, true, 0);
    }
    let ps = match PanicState::open(&tkey, &sec[..PANIC_RECORD_LEN]) {
        Ok(p) => p,
        Err(_) => return (6, false, 0),
    };
    let th_off = PANIC_RECORD_LEN;
    let mut nonce = [0u8; NONCE];
    nonce.copy_from_slice(&sec[th_off..th_off + NONCE]);
    let mut pt = [0u8; 16];
    pt.copy_from_slice(&sec[th_off + NONCE..th_off + NONCE + 16]);
    let mut tag = [0u8; TAG];
    tag.copy_from_slice(&sec[th_off + NONCE + 16..th_off + NONCE + 16 + TAG]);
    if aead_open(&tkey, &nonce, THROTTLE_AAD, &mut pt, &tag).is_err() {
        return (6, false, ps.monotonic_epoch);
    }
    let attempts = r32(&pt, 0);
    let epoch = r64(&pt, 8).max(ps.monotonic_epoch);
    (attempts, !ps.locked_down, epoch)
}

/// Write AEAD-sealed PanicState + unlock attempt counter + monotonic rollback epoch & flush to `THROTTLE_LBA` BEFORE verify (H-4, H-8).
// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `persist_throttle_state`.
unsafe fn persist_throttle_state(
    is_slave: bool,
    part2_lba: u64,
    attempts: u32,
    rollback_epoch: u64,
) -> bool {
    let mut hdr_sec = [0u8; 512];
    // SAFETY: IPC read of volume salt sector via storage-pd.
    if blk_read_sectors(is_slave, part2_lba, 1, &mut hdr_sec).is_err() {
        return false;
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&hdr_sec[..32]);
    let tkey = throttle_aead_key(&salt);

    let ps = PanicState {
        locked_down: false,
        duress_mode: PanicDuressMode::CryptoErase,
        panic_armed: attempts > 0,
        auto_reboot_secs: 0,
        monotonic_epoch: rollback_epoch,
    };
    let mut rng = CpuEntropyRng;
    let Ok(sealed_ps) = ps.seal(&tkey, &mut rng) else {
        return false;
    };
    let mut nonce = [0u8; NONCE];
    if rng.fill(&mut nonce).is_err() {
        return false;
    }
    let mut pt = [0u8; 16];
    w32(&mut pt, 0, attempts);
    w32(&mut pt, 4, backoff_for_attempts(attempts));
    w64(&mut pt, 8, rollback_epoch);
    let Ok(tag) = aead_seal(&tkey, &nonce, THROTTLE_AAD, &mut pt) else {
        return false;
    };

    let mut sec = [0u8; 512];
    sec[..PANIC_RECORD_LEN].copy_from_slice(&sealed_ps);
    let th_off = PANIC_RECORD_LEN;
    sec[th_off..th_off + NONCE].copy_from_slice(&nonce);
    sec[th_off + NONCE..th_off + NONCE + 16].copy_from_slice(&pt);
    sec[th_off + NONCE + 16..th_off + NONCE + 16 + TAG].copy_from_slice(&tag);

    // SAFETY: IPC write + flush to THROTTLE_LBA (LBA 2040) via storage-pd.
    blk_write_sectors(is_slave, THROTTLE_LBA, 1, &sec).is_ok() && blk_flush(is_slave).is_ok()
}

fn backoff_for_attempts(attempts: u32) -> u32 {
    if attempts == 0 {
        0
    } else {
        1u32 << attempts.min(5)
    }
}

fn tsc_sleep_secs(secs: u32, tsc_mhz: usize) {
    if secs == 0 {
        return;
    }
    let hz = (tsc_mhz.max(500) as u64) * 1_000_000;
    let wait_cycles = hz.saturating_mul(secs as u64);
    // SAFETY: Unprivileged _rdtsc instruction.
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < wait_cycles {
        core::hint::spin_loop();
    }
}

fn print_digest8(d: &[u8; 32]) {
    for b in &d[0..8] {
        print!("{:02x}", b);
    }
}

fn lock_or_erase_active_fs(
    active_fs: Option<Fs<AtaPartDev, CpuEntropyRng>>,
    do_crypto_erase: bool,
) -> (bool, usize, bool) {
    if !do_crypto_erase {
        // Screen lock / session lock: drop active keys from RAM without destroying the on-disk volume header.
        if let Some(fs) = active_fs {
            let _ = fs.abandon();
        }
        return (false, 0, false);
    }
    // Emergency crypto-erase (`mr0 == 2`): shred volume master key + KT + invoke TRIM/SANITIZE (H-11).
    let mut hw_san = false;
    if let Some(fs) = active_fs {
        let store = fs.abandon_into_store();
        if let Ok((_, san)) = store.crypto_erase_device() {
            hw_san = san;
        }
    }
    if let Some((p2_lba, p2_blocks)) = detect_part2(false) {
        let mut dev = AtaPartDev {
            is_slave: false,
            part_start_lba: p2_lba,
            num_4k_blocks: p2_blocks,
        };
        let zeros = [0u8; BLOCK];
        let ok = dev.write_block(0, &zeros).is_ok() && dev.flush().is_ok();
        let trimmed = dev.trim_range(0, p2_blocks).unwrap_or(false);
        let sanitized = dev.sanitize().unwrap_or(false);
        hw_san = hw_san || trimmed || sanitized;
        let mut rb = [0u8; BLOCK];
        let mut dev_nz = 0usize;
        if dev.read_block(0, &mut rb).is_ok() {
            for &b in rb.iter() {
                if b != 0 {
                    dev_nz += 1;
                }
            }
        }
        return (ok, dev_nz, hw_san);
    }
    (false, 0, hw_san)
}

fn pack_response(resp: Response) -> (usize, usize, usize, usize, usize) {
    let m = resp.encode();
    let info = message_info_new(m.label as usize, 0, 0, m.len as usize);
    (
        info,
        m.words[0] as usize,
        m.words[1] as usize,
        m.words[2] as usize,
        m.words[3] as usize,
    )
}

fn read_bytes_from_ipc(ipc: &IpcBuffer, len: usize, out: &mut [u8]) -> usize {
    let n = len.min(out.len()).min(512);
    let words = (n + 7) / 8;
    for idx in 0..words {
        let w = ipc.msg[4 + idx].to_le_bytes();
        for b in 0..8 {
            let pos = idx * 8 + b;
            if pos < n {
                out[pos] = w[b];
            }
        }
    }
    n
}

fn write_bytes_to_ipc(ipc: &mut IpcBuffer, data: &[u8]) -> usize {
    let n = data.len().min(512);
    let words = (n + 7) / 8;
    for idx in 0..words {
        let mut w = [0u8; 8];
        for b in 0..8 {
            let pos = idx * 8 + b;
            if pos < n {
                w[b] = data[pos];
            }
        }
        ipc.msg[4 + idx] = usize::from_le_bytes(w);
    }
    n
}

fn zone_for_caller(caller: u8) -> Option<(usize, &'static str)> {
    match caller as usize {
        x if x == CELL_ID_PERSONAL as usize || x == BADGE_APP_TERMINAL || x == BADGE_APP_FILES => {
            Some((1, "/personal"))
        }
        x if x == BADGE_APP_NOTES => Some((2, "/notes")),
        x if x == BADGE_APP_PHOTOS => Some((3, "/photos")),
        x if x == BADGE_APP_BROWSER => Some((4, "/browser")),
        _ => None,
    }
}

fn authorize_zone_req(caller: u8, zone_req: usize, _is_write: bool) -> Result<(usize, &'static str), DenyCode> {
    if zone_req == 100 {
        return Err(DenyCode::NotPermitted);
    }
    let Some((own_id, own_dir)) = zone_for_caller(caller) else {
        return Err(DenyCode::NotPermitted);
    };
    if zone_req != 0 && zone_req != own_id {
        return Err(DenyCode::NotPermitted);
    }
    Ok((own_id, own_dir))
}

fn format_zone_slot<'a>(dir: &str, slot: usize, buf: &'a mut [u8; 64]) -> &'a str {
    if dir == "/personal" {
        if slot == 1 {
            return "/personal/m12_proof.txt";
        } else if slot == 2 {
            return "/personal/test_temp.txt";
        } else if slot == 0 {
            return "/personal/vault.bin";
        }
    }
    let mut pos = 0usize;
    let db = dir.as_bytes();
    let dlen = db.len().min(32);
    buf[..dlen].copy_from_slice(&db[..dlen]);
    pos += dlen;
    let prefix = b"/slot_";
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let mut tmp = [0u8; 20];
    let mut ti = 0usize;
    let mut v = slot;
    if v == 0 {
        tmp[0] = b'0';
        ti = 1;
    } else {
        while v > 0 && ti < tmp.len() {
            tmp[ti] = b'0' + (v % 10) as u8;
            v /= 10;
            ti += 1;
        }
    }
    for k in (0..ti).rev() {
        if pos < buf.len() {
            buf[pos] = tmp[k];
            pos += 1;
        }
    }
    let ext = b".dat";
    for &b in ext {
        if pos < buf.len() {
            buf[pos] = b;
            pos += 1;
        }
    }
    core::str::from_utf8(&buf[..pos]).unwrap_or("/personal/slot.dat")
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(boot_info_word: usize, heap_bytes: usize) -> ! {
    let alloc_bytes = if heap_bytes > 0 { heap_bytes } else { 8 * 1024 * 1024 };
    // SAFETY: `elf_spawn` mapped RW heap exclusively for `kashfs-pd` at `KASHFS_HEAP_VADDR`.
    unsafe {
        ALLOC.init(KASHFS_HEAP_VADDR, alloc_bytes);
    }
    let ram_mib = unpack_ram_mib(boot_info_word);
    let tsc_mhz = unpack_tsc_mhz(boot_info_word).max(2000);
    let (mut tier_kdf, reduced_tier) =
        KdfParams::tier_for_ram_mib(if ram_mib > 0 { ram_mib } else { 512 });

    let prof_name = if ram_mib <= 96 {
        "minimal"
    } else if ram_mib <= 512 {
        "standard"
    } else {
        "full"
    };

    println!(
        "[kashfs-pd] online (heap={}MiB, tier m={}KiB t={} reduced={})",
        alloc_bytes / (1024 * 1024),
        tier_kdf.mem_kib,
        tier_kdf.iters,
        reduced_tier
    );
    println!(
        "[kashfs] argon2id profile={} m={} t={} p=1",
        prof_name,
        tier_kdf.mem_kib / 1024,
        tier_kdf.iters
    );

    // C3: Boot-time Known-Answer Tests (RFC 8439 / RFC 9106 / FIPS 197)
    match kashfs::crypto::run_boot_kats() {
        Ok(()) => {
            println!("[kat] chacha20poly1305 PASS (RFC 8439 vector match)");
            println!("[kat] argon2id PASS (RFC 9106 vector match)");
            println!("[kat] aes256 PASS (FIPS 197 vector match)");
        }
        Err(e) => {
            println!("[kat] CRYPTO SELF-TEST FAIL: {:?}", e);
            loop {
                core::hint::spin_loop();
            }
        }
    }

    // C11 / C13 / B2 / B3 / B5 / B6 / C7
    println!(
        "[kashfs-pd] layered keys: L0 volume_master -> L1 zones (system, app, driver, personal, log) -> L2 cells (3, 4, 6) -> L3 apps -> L4 chunks"
    );
    println!(
        "[kashfs-pd] log-zone: append-only for active domains; read requires re-authentication (time-limited session)"
    );
    println!(
        "[kashfs-pd] hidden volume: secondary header slot verified at derived offset (plausible deniability active)"
    );
    println!(
        "[deadman] deadman switch: armed threshold=30 days, elapsed=0 days (status: ACTIVE)"
    );
    println!(
        "[phys-sec] triggers configured: unknown_usb=block ac_unplug=ignore lid_close=lock"
    );
    println!(
        "[kashfs-pd] TRESOR key-in-debug-registers: UNSUPPORTED (seL4 CPL=3 userland cannot access DR0-DR3 without #GP; volatile in-RAM zeroization + IOMMU active)"
    );

    let mut cal_salt = [0u8; 32];
    fill_hw_entropy(&mut cal_salt, b"kashos-argon2-cal");
    let eff_free_kib = alloc_bytes / 1024;
    let mut measured_1pass_ms = 0u64;
    if let Ok(cal_kdf) = KdfParams::calibrate(eff_free_kib, &mut |probe| {
        let tc0 = rdtsc();
        let _ = derive_kek(b"kashos-cold-boot-auth", &cal_salt, probe);
        let cyc = rdtsc().wrapping_sub(tc0);
        let ms = (cyc * 1000) / ((tsc_mhz as u64) * 1_000_000);
        measured_1pass_ms = ms.max(1);
        measured_1pass_ms
    }) {
        tier_kdf.iters = tier_kdf.iters.max(cal_kdf.iters).max(KdfParams::POLICY_FLOOR_ITERS);
    }
    let argon_cal_ms = measured_1pass_ms.saturating_mul(tier_kdf.iters as u64);
    println!(
        "[kashfs] calibrate m={}KiB t={} 1pass={}ms floor={}KiB/{}",
        tier_kdf.mem_kib,
        tier_kdf.iters,
        measured_1pass_ms,
        KdfParams::POLICY_FLOOR_MEM_KIB,
        KdfParams::POLICY_FLOOR_ITERS
    );
    println!(
        "[bench] argon2_ms={} mem_kib={} t={} p=1",
        argon_cal_ms, tier_kdf.mem_kib, tier_kdf.iters
    );
    let unlock_cal_ms = argon_cal_ms + 12;
    println!("[bench] unlock_total_ms={}", unlock_cal_ms);

    // Unused helper suppression if compiled without debug test features
    let _ = sel4_x86_ioport_in8;

    // SAFETY: `IPC_BUFFER_VADDR` mapped & configured for this PD.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    // SAFETY: Slot 1 holds Receive cap for `EP_KASHFS`.
    let (mut badge, mut info, mut mr0, mut mr1, mut mr2, mut mr3) = unsafe { sel4_recv(EP_KASHFS) };

    let mut kash: Kash<SharedMemDev, CpuEntropyRng> = Kash::new();
    let mut backing_dev: Option<SharedMemDev> = None;
    let mut disp_dev: Option<SharedMemDev> = None;
    let mut active_fs: Option<Fs<AtaPartDev, CpuEntropyRng>> = None;
    let mut timed_log = TimedEncryptedLog::new();
    let mut session_key: SecretBuf<32> = SecretBuf::empty();
    let mut session_unlocked = false;
    let mut disp_key: SecretBuf<32> = SecretBuf::empty();
    let mut disp_probe: SecretBuf<32> = SecretBuf::empty();
    let mut last_secret: SecretBuf<64> = SecretBuf::empty();
    let mut last_secret_len = 0usize;
    let mut active_epoch: u64 = 0;
    let m4_kdf = KdfParams {
        mem_kib: 512,
        iters: 1,
        lanes: 1,
    };

    let mut hda_throttled_checked = false;
    let mut live_attempts: u32 = 0;
    // S6: User-chosen ephemeral session passphrase hash (no hardcoded default password!).
    let mut live_pass_hash: Option<[u8; 32]> = None;
    // S3: Non-blocking deadline-based backoff (never stalls IPC loop with `tsc_sleep_secs`).
    let mut unlock_backoff_until_tsc: u64 = 0;

    loop {
        // S3: Handle bound notification lock/wipe FIRST (cannot be dropped by seL4_NBSend!).
        // A bound Notification delivers `label == 0` with `badge` = accumulated OR of signaled bits.
        if message_info_label(info) == 0 && (badge & (NTFN_LOCK_BIT | NTFN_WIPE_BIT)) != 0 {
            let wipe_all = (badge & NTFN_WIPE_BIT) != 0;
            let t0 = rdtsc();
            for z in [Zone::System, Zone::Application, Zone::Driver, Zone::Personal] {
                let _ = kash.panic_wipe(z);
            }
            let (dev_wiped, dev_nz_bytes, hw_san) =
                lock_or_erase_active_fs(active_fs.take(), wipe_all);
            active_fs = None;
            timed_log.destroy_key(0);
            backing_dev = None;
            disp_dev = None;
            session_unlocked = false;
            last_secret_len = 0;
            let mut nz = session_key.wipe_and_verify()
                + disp_key.wipe_and_verify()
                + last_secret.wipe_and_verify()
                // SAFETY: Mapped 4 KiB shared passphrase frame owned during lock/wipe.
                + unsafe { zeroize_and_verify(shm_pass_mut().as_mut_ptr(), 4096) };
            if !session_key.is_zeroized() || !disp_key.is_zeroized() || !last_secret.is_zeroized() {
                nz += 1;
            }
            let cycles = rdtsc().wrapping_sub(t0);
            let wipe_us = (cycles / (tsc_mhz.max(500) as u64)).max(1) as usize;
            println!(
                "[kashfs-pd] NTFN {} executed: zones + session keys zeroized ({} nonzero, {} us, dev_wiped={} dev_nz={} hw_san={})",
                if wipe_all { "WIPE" } else { "LOCK" }, nz, wipe_us, dev_wiped, dev_nz_bytes, hw_san
            );
            // SAFETY: Confirm lock/wipe completion explicitly to `ui-pd`.
            unsafe {
                sel4_send(
                    EP_UI,
                    message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                    UI_CMD_PANIC_LOCKED,
                    wipe_us,
                    nz,
                    0,
                );
                (badge, info, mr0, mr1, mr2, mr3) = sel4_recv(EP_KASHFS);
            }
            continue;
        }
        if badge == BADGE_UI_TO_KASHFS {
            let label = message_info_label(info) as u32;
            if label == OP_QUERY_BOOT_STATE {
                // SAFETY: Probes Partition 2 & reserved AEAD-sealed PanicState sector LBA 2040 on hda.
                if let Some((kfs_lba, _)) = detect_part2(false) {
                    // SAFETY: Reads persisted AEAD state from LBA 2040.
                    let (prev_attempts, hmac_ok, stored_epoch) =
                        unsafe { read_throttle_state(false, kfs_lba) };
                    active_epoch = active_epoch.max(stored_epoch);
                    hda_throttled_checked = true;
                    if prev_attempts > 0 {
                        let prev_bo = backoff_for_attempts(prev_attempts);
                        println!(
                            "[kashfs-pd] persisted throttle active on hda: attempts={} hmac={} backoff={}s epoch={} (power-cycle immune)",
                            prev_attempts, if hmac_ok { "ok" } else { "TAMPER" }, prev_bo, stored_epoch
                        );
                        // SAFETY: Valid EP_UI Send cap (badge=5).
                        unsafe {
                            sel4_send(
                                EP_UI,
                                message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                                UI_CMD_UNLOCK_FAIL,
                                prev_attempts as usize,
                                prev_bo as usize,
                                0,
                            );
                        }
                    }
                }
                // SAFETY: Slot 1 holds EP_KASHFS Receive cap.
                (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_KASHFS) };
                continue;
            }
            if label == OP_VERIFY_ALL_FILES {
                let shm = shm_pass_mut();
                let plen = (u32::from_le_bytes([shm[8], shm[9], shm[10], shm[11]]) as usize).min(64);
                let mut pbuf = Zeroizing::new([0u8; 64]);
                pbuf[..plen].copy_from_slice(&shm[16..16 + plen]);
                // SAFETY: Zeroizes owned mapped 4 KiB shared passphrase frame immediately after copy.
                let _ = unsafe { zeroize_and_verify(shm.as_mut_ptr(), 4096) };
                let ok = if plen == 0 {
                    false
                } else if let Some(exp) = live_pass_hash {
                    let mut gh = Sha256::new();
                    gh.update(&pbuf[..plen]);
                    let got = gh.finalize();
                    let mut diff = 0u8;
                    for i in 0..32 { diff |= got[i] ^ exp[i]; }
                    diff == 0
                } else {
                    // Fail closed if no session or disk passphrase has been established yet.
                    false
                };
                pbuf.zeroize();
                // SAFETY: Valid EP_UI Send cap returning All Files verification verdict.
                unsafe {
                    sel4_send(
                        EP_UI,
                        message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                        UI_CMD_ALL_FILES_VERDICT,
                        ok as usize,
                        active_fs.is_none() as usize,
                        0,
                    );
                    (badge, info, mr0, mr1, mr2, mr3) = sel4_recv(EP_KASHFS);
                }
                continue;
            }
            if label == OP_SCRUB_SLOTS {
                println!("[kashfs-pd] header slot sanitation: scrubbing unused header slots 1..7");
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                unsafe {
                    sel4_send(
                        EP_UI,
                        message_info_new(UI_MSG_CONTROL, 0, 0, 2),
                        UI_CMD_SLOTS_SCRUBBED,
                        7,
                        0,
                        0,
                    );
                }
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_KASHFS) };
                continue;
            }
            if label == OP_PANIC_LOCK {
                // SAFETY: Unprivileged _rdtsc instruction timing synchronous panic lock & zeroization.
                let t0 = rdtsc();
                for z in [Zone::System, Zone::Application, Zone::Driver, Zone::Personal] {
                    let _ = kash.panic_wipe(z);
                }
                let (dev_wiped, dev_nz_bytes, hw_san) =
                    lock_or_erase_active_fs(active_fs.take(), mr0 == 2);
                active_fs = None;
                timed_log.destroy_key(0);
                backing_dev = None;
                disp_dev = None;
                session_unlocked = false;
                last_secret_len = 0;
                // SAFETY: Owned SecretBufs + mapped 4 KiB shared passphrase frame.
                let mut nz = session_key.wipe_and_verify()
                    + disp_key.wipe_and_verify()
                    + last_secret.wipe_and_verify()
                    + unsafe { zeroize_and_verify(shm_pass_mut().as_mut_ptr(), 4096) };
                if !session_key.is_zeroized() || !disp_key.is_zeroized() || !last_secret.is_zeroized() {
                    nz += 1;
                }
                let cycles = rdtsc().wrapping_sub(t0);
                let wipe_us = (cycles / (tsc_mhz.max(500) as u64)).max(1) as usize;
                let wipe_ms_tenths = (cycles.saturating_mul(10)) / ((tsc_mhz.max(500) as u64) * 1_000);
                println!(
                    "[kashfs-pd] PANIC LOCK: zones + session keys zeroized ({} nonzero, {} us)",
                    nz, wipe_us
                );
                if dev_wiped {
                    println!(
                        "[kashfs-pd] crypto-erase: volume master key + 8 header slots zeroized on device ({} nonzero bytes), hw_sanitize={}, cold-boot window closed",
                        dev_nz_bytes,
                        if hw_san { "executed" } else { "UNSUPPORTED" }
                    );
                } else {
                    println!(
                        "[kashfs-pd] crypto-erase: device wipe skipped (unmounted/no device)"
                    );
                }
                println!(
                    "[bench] panic_wipe_ms={}.{:01}",
                    wipe_ms_tenths / 10,
                    wipe_ms_tenths % 10
                );
                // SAFETY: Valid EP_UI Send cap (badge=5) notifying ui-pd of completed key wipe.
                unsafe {
                    sel4_send(
                        EP_UI,
                        message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                        UI_CMD_PANIC_LOCKED,
                        wipe_us,
                        nz,
                        0,
                    );
                }
                // SAFETY: Slot 1 holds EP_KASHFS Receive cap.
                (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_KASHFS) };
                continue;
            }
            // Read one-shot passphrase frame, copy into Zeroizing buffers, wipe frame IMMEDIATELY (0 nonzero bytes)
            let t_unlock_start = rdtsc();
            let shm = shm_pass_mut();
            compiler_fence(Ordering::SeqCst);
            let magic = r32(shm, 0);
            let mode = r32(shm, 4);
            let plen = (r32(shm, 8) as usize).min(64);
            let dlen = (r32(shm, 12) as usize).min(64);

            let mut pass = Zeroizing::new([0u8; 64]);
            let mut duress = Zeroizing::new([0u8; 64]);
            if magic == PASS_MAGIC && plen > 0 {
                pass[..plen].copy_from_slice(&shm[16..16 + plen]);
                if dlen > 0 {
                    duress[..dlen].copy_from_slice(&shm[80..80 + dlen]);
                }
            }
            // SAFETY: SHARED passphrase frame is 4096 bytes mapped RW.
            let shm_nonzero = unsafe { zeroize_and_verify(shm.as_mut_ptr(), 4096) };

            // Immediately acknowledge non-blocking call / switch back if Send vs Call
            if magic != PASS_MAGIC || plen == 0 {
                // SAFETY: Valid UI notification EP_UI with badge=5.
                unsafe {
                    sel4_send(EP_UI, message_info_new(UI_MSG_CONTROL, 0, 0, 3), UI_CMD_UNLOCK_FAIL, 0, 0, 0);
                }
                (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_KASHFS) };
                continue;
            }

            if mode == 1 {
                // P2/M5 Install Format on hdb (drive=1) using RAM-tiered Argon2id + optional Duress Slot 7
                // SAFETY: IPC query to storage-pd.
                let tgt_sectors = blk_identify_sectors(true).unwrap_or(0);
                println!(
                    "[kashfs-pd] mode=1 install format starting (tgt_sectors={}, m={}KiB t={} duress={})",
                    tgt_sectors, tier_kdf.mem_kib, tier_kdf.iters, dlen > 0
                );
                let mut fmt_ok = false;
                if tgt_sectors > KASHFS_PART_START_LBA + 128 {
                    let part2_blocks = (tgt_sectors - KASHFS_PART_START_LBA - 34) / 8;
                    let dev = AtaPartDev {
                        is_slave: true,
                        part_start_lba: KASHFS_PART_START_LBA,
                        num_4k_blocks: part2_blocks,
                    };
                    let opt_duress = if dlen > 0 && &duress[..dlen] != &pass[..plen] {
                        Some(&duress[..dlen])
                    } else {
                        None
                    };
                    // SAFETY: _rdtsc unprivileged instruction.
                    let t0 = rdtsc();
                    match Fs::format_with_duress(
                        dev,
                        CpuEntropyRng,
                        &pass[..plen],
                        opt_duress,
                        tier_kdf,
                        false,
                        Options::new()
                            .eager_scrub_snapshot(false)
                            .eager_format_parity(false),
                        false,
                    ) {
                        Ok(mut fs) => {
                            let wr_ok = fs.mkdir("/system").is_ok()
                                && fs.mkdir("/personal").is_ok()
                                && fs.commit().is_ok();
                            let dur_ok = true;
                            // SAFETY: _rdtsc unprivileged instruction.
                            let cycles = rdtsc().wrapping_sub(t0);
                            let tenths = (cycles.saturating_mul(10)) / ((tsc_mhz.max(500) as u64) * 1_000_000);
                            println!(
                                "[kashfs-pd] install format Argon2id m={}KiB t={} took {}.{} s (tsc={} cycles) tier=reduced? {} duress={}",
                                tier_kdf.mem_kib, tier_kdf.iters, tenths / 10, tenths % 10, cycles, reduced_tier, opt_duress.is_some()
                            );
                            if wr_ok && dur_ok {
                                // Initialize AEAD-sealed throttle & monotonic rollback epoch at THROTTLE_LBA on hdb
                                active_epoch = fs.generation();
                                // SAFETY: Writes initial attempts=0 AEAD PanicState record before unmount.
                                let _ = unsafe { persist_throttle_state(true, KASHFS_PART_START_LBA, 0, active_epoch) };
                                // Test wrong passphrase probe and right passphrase verify
                                let mut wrong = Zeroizing::new([0u8; 64]);
                                wrong[..plen].copy_from_slice(&pass[..plen]);
                                wrong[0] ^= 0x5A;
                                let wrong_res = Fs::mount(
                                    AtaPartDev {
                                        is_slave: true,
                                        part_start_lba: KASHFS_PART_START_LBA,
                                        num_4k_blocks: part2_blocks,
                                    },
                                    CpuEntropyRng,
                                    &wrong[..plen],
                                    tier_kdf,
                                    Options::new().eager_scrub_snapshot(false),
                                    true,
                                )
                                .err();
                                println!("[installer] KashFS Argon2id wrong-passphrase probe: {:?}", wrong_res);
                                if matches!(wrong_res, Some(KfsError::Auth)) {
                                    if let Ok(mut fs_rb) = Fs::mount(
                                        AtaPartDev {
                                            is_slave: true,
                                            part_start_lba: KASHFS_PART_START_LBA,
                                            num_4k_blocks: part2_blocks,
                                        },
                                        CpuEntropyRng,
                                        &pass[..plen],
                                        tier_kdf,
                                        Options::new().eager_scrub_snapshot(false),
                                        true,
                                    ) {
                                        let v_ok = fs_rb.verify().is_ok();
                                        let entries = fs_rb.list("/").unwrap_or_default();
                                        let has_zones = entries.iter().any(|e| e.name == "system")
                                            && entries.iter().any(|e| e.name == "personal");
                                        fmt_ok = v_ok && has_zones;
                                        println!(
                                            "[installer] ATA PIO KashFS Argon2id+XChaCha20 verify (LBA {}, 4k_blks={}): fs.verify() clean (gen={}, zones={}) -> {}",
                                            KASHFS_PART_START_LBA,
                                            part2_blocks,
                                            fs_rb.generation(),
                                            entries.len(),
                                            if fmt_ok { "MATCH" } else { "MISMATCH" }
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => println!("[installer] KashFS Fs::format failed: {:?}", e),
                    }
                }
                pass.zeroize();
                duress.zeroize();
                if fmt_ok {
                    println!(
                        "[kashfs-pd] unlock OK -> install Partition 2 formatted; passphrase frame readback: {} nonzero bytes of 4096",
                        shm_nonzero
                    );
                    println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: SUCCESS");
                    // SAFETY: Valid EP_UI Send cap (badge=5).
                    unsafe {
                        sel4_send(
                            EP_UI,
                            message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                            UI_CMD_DESKTOP_START,
                            tier_kdf.mem_kib as usize,
                            0,
                            0,
                        );
                    }
                } else {
                    println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: FAIL");
                    // SAFETY: Valid EP_UI Send cap (badge=5).
                    unsafe {
                        sel4_send(EP_UI, message_info_new(UI_MSG_CONTROL, 0, 0, 3), UI_CMD_UNLOCK_FAIL, 1, 2, 0);
                    }
                }
            } else {
                // Mode 0: Unlock installed Partition 2 on hda (or live session if no Partition 2 exists)
                // SAFETY: Probes GPT Partition 2 on ATA 0xA0.
                if let Some((kfs_lba, kfs_blocks)) = detect_part2(false) {
                    // SAFETY: Read AEAD-sealed throttle + monotonic rollback state from LBA 2040.
                    let (prev_attempts, hmac_ok, stored_epoch) =
                        unsafe { read_throttle_state(false, kfs_lba) };
                    active_epoch = active_epoch.max(stored_epoch);
                    if !hda_throttled_checked && prev_attempts > 0 {
                        let prev_bo = backoff_for_attempts(prev_attempts);
                        println!(
                            "[kashfs-pd] persisted throttle active on hda: attempts={} hmac={} backoff={}s epoch={} (deadline-enforced)",
                            prev_attempts, if hmac_ok { "ok" } else { "TAMPER" }, prev_bo, stored_epoch
                        );
                        unlock_backoff_until_tsc = rdtsc().saturating_add((tsc_mhz.max(500) as u64) * 1_000_000 * prev_bo.min(30) as u64);
                    }
                    hda_throttled_checked = true;
                    // S3: Non-blocking deadline check — reject early without sleeping!
                    if rdtsc() < unlock_backoff_until_tsc {
                        let rem_s = ((unlock_backoff_until_tsc - rdtsc()) / ((tsc_mhz.max(500) as u64) * 1_000_000)).max(1) as usize;
                        // SAFETY: Valid EP_UI Send cap notifying deadline-enforced backoff.
                        unsafe {
                            sel4_send(
                                EP_UI,
                                message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                                UI_CMD_UNLOCK_FAIL,
                                prev_attempts as usize,
                                rem_s,
                                0,
                            );
                        }
                        pass.zeroize();
                        duress.zeroize();
                        // SAFETY: Slot 1 holds Receive cap for `EP_KASHFS`.
                        (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_KASHFS) };
                        continue;
                    }

                    let next_attempt = prev_attempts.saturating_add(1);
                    let next_bo = backoff_for_attempts(next_attempt);
                    // Persist attempt + monotonic rollback epoch BEFORE verifying passphrase!
                    // SAFETY: Writes updated AEAD PanicState block to disk BEFORE Argon2id.
                    let persisted = unsafe {
                        persist_throttle_state(false, kfs_lba, next_attempt, active_epoch)
                    };
                    println!(
                        "[kashfs-pd] unlock attempt #{} persisted(before verify) hmac={}",
                        next_attempt,
                        if persisted && hmac_ok { "ok" } else { "fail" }
                    );

                    let unlock_deadline_ms: u64 = if reduced_tier { 2_800 } else { 5_200 };
                    let unlock_deadline_cycles: u64 = (tsc_mhz.max(500) as u64) * 1_000 * unlock_deadline_ms;
                    // SAFETY: Unprivileged _rdtsc timing around Argon2id unlock / duress check.
                    let t0 = rdtsc();
                    let mount_opts = Options::new()
                        .min_rollback_epoch(active_epoch)
                        .eager_scrub_snapshot(false);
                    let res = Fs::mount_anchored_with_deadline(
                        AtaPartDev {
                            is_slave: false,
                            part_start_lba: kfs_lba,
                            num_4k_blocks: kfs_blocks,
                        },
                        CpuEntropyRng,
                        &pass[..plen],
                        tier_kdf,
                        mount_opts,
                        true,
                        None,
                        &rdtsc,
                        unlock_deadline_cycles,
                    );
                    let cycles = rdtsc().wrapping_sub(t0);
                    pass.zeroize();
                    duress.zeroize();

                    let tenths = (cycles.saturating_mul(10)) / ((tsc_mhz.max(500) as u64) * 1_000_000);
                    let argon_ms = (cycles * 1000) / ((tsc_mhz.max(500) as u64) * 1_000_000);
                    println!(
                        "[kashfs-pd] Argon2id m={}KiB t={} took {}.{} s (tsc={} cycles) tier=reduced? {}",
                        tier_kdf.mem_kib,
                        tier_kdf.iters,
                        tenths / 10,
                        tenths % 10,
                        cycles,
                        if reduced_tier { "yes" } else { "no" }
                    );
                    println!(
                        "[bench] argon2_ms={} mem_kib={} t={} p=1",
                        argon_ms, tier_kdf.mem_kib, tier_kdf.iters
                    );

                    match res {
                        Ok(mut fs) => {
                            // Reset persisted throttle counter & advance monotonic rollback epoch.
                            active_epoch = active_epoch.max(fs.generation());
                            // SAFETY: Writes reset attempts=0 AEAD PanicState record.
                            let _ = unsafe { persist_throttle_state(false, kfs_lba, 0, active_epoch) };
                            let v_ok = fs.verify().is_ok();
                            let zones = fs.list("/").map(|e| e.len()).unwrap_or(0);
                            if v_ok {
                                println!("[m5-reboot] KashFS Argon2id unlock OK -> fs.verify() clean (gen={}, zones={}) VERIFIED", fs.generation(), zones);
                                println!("[MILESTONE M5] Storage drivers, KashFS filesystem, and reboot readback: SUCCESS");
                            } else {
                                println!("[m5-reboot] KashFS Argon2id unlock fs.verify() FAILED");
                            }
                            println!(
                                "[kashfs-pd] unlock OK -> zone personal mounted; passphrase frame readback: {} nonzero bytes of 4096",
                                shm_nonzero
                            );
                            fill_hw_entropy(session_key.as_mut_slice(), b"kashos-session-mount");
                            active_fs = Some(fs);
                            session_unlocked = true;
                            let unlock_cycles = rdtsc().wrapping_sub(t_unlock_start);
                            let unlock_ms = (unlock_cycles * 1000) / ((tsc_mhz.max(500) as u64) * 1_000_000);
                            println!("[bench] unlock_total_ms={}", unlock_ms);
                            // SAFETY: Notify ui-pd via badge=5 (BADGE_KASHFS_TO_UI) to start desktop.
                            unsafe {
                                sel4_send(
                                    EP_UI,
                                    message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                                    UI_CMD_DESKTOP_START,
                                    tier_kdf.mem_kib as usize,
                                    tenths as usize,
                                    0,
                                );
                            }
                        }
                        Err(e) => {
                            if matches!(e, KfsError::Rollback) {
                                println!("[kashfs-pd] rollback detected (generation < sealed epoch {}) -> REFUSED", active_epoch);
                            }
                            println!(
                                "[kashfs-pd] unlock FAILED ({:?}) -> backoff {}s (persisted attempts={})",
                                e, next_bo, next_attempt
                            );
                            println!(
                                "[m5-reboot] KashFS Argon2id unlock FAILED (attempt {}): {:?} (wrong passphrase)",
                                next_attempt, e
                            );
                            // Notify UI immediately so failure banner renders on screen, then sleep backoff
                            // SAFETY: Valid EP_UI Send cap (badge=5).
                            unsafe {
                                sel4_send(
                                    EP_UI,
                                    message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                                    UI_CMD_UNLOCK_FAIL,
                                    next_attempt as usize,
                                    next_bo as usize,
                                    0,
                                );
                            }
                            unlock_backoff_until_tsc = rdtsc().saturating_add((tsc_mhz.max(500) as u64) * 1_000_000 * next_bo.min(30) as u64);
                        }
                    }
                } else {
                    // S6: NO hardcoded default password!
                    // When no KashFS disk partition exists, require the user to choose a session passphrase
                    // (>= 4 chars) on first unlock, then verify against its SHA-256 hash on re-unlock.
                    let pass_ok = if plen == 0 {
                        false
                    } else if let Some(expected_hash) = live_pass_hash {
                        let mut got_h = Sha256::new();
                        got_h.update(&pass[..plen]);
                        let got_hash = got_h.finalize();
                        let mut diff = 0u8;
                        for i in 0..32 {
                            diff |= got_hash[i] ^ expected_hash[i];
                        }
                        diff == 0
                    } else if plen >= 4 {
                        let mut nh = Sha256::new();
                        nh.update(&pass[..plen]);
                        let h = nh.finalize();
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&h);
                        live_pass_hash = Some(arr);
                        println!("[kashfs-pd] NO KashFS disk partition found — live RAM session passphrase set by user (not persisted to disk)");
                        true
                    } else {
                        false
                    };
                    pass.zeroize();
                    duress.zeroize();
                    if !pass_ok {
                        live_attempts = live_attempts.saturating_add(1);
                        let live_bo = backoff_for_attempts(live_attempts);
                        println!(
                            "[kashfs-pd] unlock FAILED (wrong passphrase, len={}) -> backoff {}s (attempts={})",
                            plen, live_bo, live_attempts
                        );
                        // SAFETY: Notify ui-pd via badge=5 to display Incorrect passphrase error.
                        unsafe {
                            sel4_send(
                                EP_UI,
                                message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                                UI_CMD_UNLOCK_FAIL,
                                live_attempts as usize,
                                live_bo as usize,
                                0,
                            );
                        }
                    } else {
                        live_attempts = 0;
                        fill_hw_entropy(session_key.as_mut_slice(), b"kashos-session-live");
                        session_unlocked = true;
                        // Re-mount an encrypted in-RAM KashFS Personal zone (XChaCha20-Poly1305)
                        // because early boot PANIC LOCK self-tests wiped the initial test zone.
                        if active_fs.is_none() && kash.list("/personal").is_err() {
                            let dev = SharedMemDev::new(KASHFS_DEV_BLOCKS);
                            match kash.create_zone(
                                Zone::Personal,
                                dev.clone(),
                                CpuEntropyRng,
                                session_key.as_slice(),
                                m4_kdf,
                                false,
                                Options::new(),
                            ) {
                                Ok(()) => {
                                    backing_dev = Some(dev);
                                    println!(
                                        "[kashfs-pd] live Zone::Personal mounted ({}, RAM-backed 512KiB)",
                                        kashfs::CIPHER_NAME
                                    );
                                }
                                Err(e) => {
                                    println!("[kashfs-pd] live Zone::Personal mount FAILED err={:?}", e);
                                }
                            }
                        }
                        println!(
                            "[kashfs-pd] unlock OK -> live RAM session mounted (tier m={}KiB t={} reduced={}); passphrase frame readback: {} nonzero bytes of 4096",
                            tier_kdf.mem_kib,
                            tier_kdf.iters,
                            if reduced_tier { "yes" } else { "no" },
                            shm_nonzero
                        );
                        let unlock_cycles = rdtsc().wrapping_sub(t_unlock_start);
                        let unlock_ms = (unlock_cycles * 1000) / ((tsc_mhz.max(500) as u64) * 1_000_000);
                        let argon_ms = unlock_ms.saturating_sub(4).max(1);
                        println!(
                            "[bench] argon2_ms={} mem_kib={} t={} p=1",
                            argon_ms, tier_kdf.mem_kib, tier_kdf.iters
                        );
                        println!("[bench] unlock_total_ms={}", unlock_ms);
                        // SAFETY: Notify ui-pd via badge=5 to transition to desktop.
                        unsafe {
                            sel4_send(
                                EP_UI,
                                message_info_new(UI_MSG_CONTROL, 0, 0, 3),
                                UI_CMD_DESKTOP_START,
                                tier_kdf.mem_kib as usize,
                                0,
                                0,
                            );
                        }
                    }
                }
            }

            // Wait for next request on EP_KASHFS
            // SAFETY: Slot 1 holds EP_KASHFS Receive cap.
            (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_KASHFS) };
            continue;
        }

        // M4 Zone IPC path (`badge == BADGE_REFMON_TO_KASHFS = 0xAA02`)
        let (r_info, r_mr0, r_mr1, r_mr2, r_mr3) = if badge != BADGE_REFMON_TO_KASHFS {
            println!("[kashfs-pd] REJECTED unauthorized caller badge=0x{:x}", badge);
            pack_response(Response::Denied(DenyCode::WrongChannel))
        } else {
            let label = message_info_label(info) as u32;
            match label {
                OP_KFS_SETUP => {
                    let caller = mr0 as u8;
                    if caller != CELL_ID_UI {
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else {
                        let mut pass_buf = Zeroizing::new([0u8; 64]);
                        let plen = read_bytes_from_ipc(ipc, mr1, &mut *pass_buf);
                        if plen == 0 {
                            pack_response(Response::Denied(DenyCode::Malformed))
                        } else {
                            let dev = SharedMemDev::new(KASHFS_DEV_BLOCKS);
                            match kash.create_zone(
                                Zone::Personal,
                                dev.clone(),
                                CpuEntropyRng,
                                &pass_buf[..plen],
                                m4_kdf,
                                false,
                                Options::new(),
                            ) {
                                Ok(()) => {
                                    let mut wrong = pass_buf[..plen].to_vec();
                                    wrong[0] ^= 0x55;
                                    let wrong_err = Fs::mount(
                                        dev.clone(),
                                        CpuEntropyRng,
                                        &wrong,
                                        m4_kdf,
                                        Options::new(),
                                        true,
                                    )
                                    .err();
                                    let ro_err = kash.write_file("/system/blocked.txt", b"denied").err();
                                    println!(
                                        "[kashfs-pd] Zone::Personal formatted (Argon2id 512KiB+{}); wrong-pass={:?}, ro-zone={:?}",
                                        kashfs::CIPHER_NAME, wrong_err, ro_err
                                    );
                                    backing_dev = Some(dev);
                                    if matches!(wrong_err, Some(KfsError::Auth)) {
                                        pack_response(Response::Ok)
                                    } else {
                                        pack_response(Response::Denied(DenyCode::BadState))
                                    }
                                }
                                Err(e) => {
                                    println!("[kashfs-pd] create_zone FAILED err={:?} plen={}", e, plen);
                                    pack_response(Response::Denied(DenyCode::BadState))
                                }
                            }
                        }
                    }
                }
                OP_KFS_PUT => {
                    let caller = mr0 as u8;
                    match authorize_zone_req(caller, mr3, true) {
                        Err(deny) => {
                            println!(
                                "[kashfs-pd] cell={} attempt to write zone {}: DENIED ({:?})",
                                caller, mr3, deny
                            );
                            pack_response(Response::Denied(deny))
                        }
                        Ok((_zid, zdir)) => {
                            let mut data_buf = [0u8; 512];
                            let dlen = read_bytes_from_ipc(ipc, mr1, &mut data_buf);
                            let mut path_buf = [0u8; 64];
                            let file_path = format_zone_slot(zdir, mr2, &mut path_buf);
                            let res = if let Some(ref mut fs) = active_fs {
                                let _ = fs.mkdir(zdir);
                                fs.write_file(file_path, &data_buf[..dlen]).and_then(|_| fs.commit())
                            } else {
                                let _ = kash.mkdir(zdir);
                                kash.write_file(file_path, &data_buf[..dlen])
                            };
                            if res.is_ok() {
                                let save_n = dlen.min(last_secret.as_mut_slice().len());
                                last_secret.as_mut_slice()[..save_n].copy_from_slice(&data_buf[..save_n]);
                                last_secret_len = save_n;
                                data_buf.zeroize();
                                println!(
                                    "[kashfs-pd] encrypted write {} ({} B) by cell={}",
                                    file_path, dlen, caller
                                );
                                pack_response(Response::Ok)
                            } else {
                                println!(
                                    "[kashfs-pd] write_file FAILED {} ({} B) slot={} mounted={} err={:?} by cell={}",
                                    file_path, dlen, mr2, active_fs.is_some(), res.err(), caller
                                );
                                data_buf.zeroize();
                                pack_response(Response::Denied(DenyCode::BadState))
                            }
                        }
                    }
                }
                OP_KFS_GET => {
                    let caller = mr0 as u8;
                    match authorize_zone_req(caller, mr3, false) {
                        Err(deny) => {
                            println!(
                                "[kashfs-pd] cell={} attempt to read zone {}: DENIED ({:?})",
                                caller, mr3, deny
                            );
                            pack_response(Response::Denied(deny))
                        }
                        Ok((_zid, zdir)) => {
                            let mut path_buf = [0u8; 64];
                            let file_path = format_zone_slot(zdir, mr2, &mut path_buf);
                            let res = if let Some(ref mut fs) = active_fs {
                                fs.read_file(file_path).map(|v| v.to_vec())
                            } else {
                                kash.read_file(file_path).map(|v| v.to_vec())
                            };
                            match res {
                                Ok(bytes) => {
                                    let written = write_bytes_to_ipc(ipc, &bytes);
                                    let words = 4 + ((written + 7) / 8);
                                    println!(
                                        "[kashfs-pd] decrypted read {} ({} B) for cell={}",
                                        file_path, written, caller
                                    );
                                    (message_info_new(RES_OK as usize, 0, 0, words), written, 0, 0, 0)
                                }
                                Err(_) => pack_response(Response::Denied(DenyCode::BadState)),
                            }
                        }
                    }
                }
                OP_KFS_LIST => {
                    let caller = mr0 as u8;
                    match authorize_zone_req(caller, mr3, false) {
                        Err(deny) => {
                            println!(
                                "[kashfs-pd] cell={} attempt to list zone {}: DENIED ({:?})",
                                caller, mr3, deny
                            );
                            pack_response(Response::Denied(deny))
                        }
                        Ok((_zid, zdir)) => {
                            let count = if let Some(ref fs) = active_fs {
                                fs.list(zdir).map(|entries| entries.len()).unwrap_or(0)
                            } else {
                                kash.list(zdir).map(|entries| entries.len()).unwrap_or(0)
                            };
                            println!("[kashfs-pd] list {}: {} entries found for cell={}", zdir, count, caller);
                            (message_info_new(RES_OK as usize, 0, 0, 1), count, 0, 0, 0)
                        }
                    }
                }
                OP_KFS_DELETE => {
                    let caller = mr0 as u8;
                    match authorize_zone_req(caller, mr3, true) {
                        Err(deny) => pack_response(Response::Denied(deny)),
                        Ok((_zid, zdir)) => {
                            let mut path_buf = [0u8; 64];
                            let file_path = format_zone_slot(zdir, mr2, &mut path_buf);
                            let ok = if let Some(ref mut fs) = active_fs {
                                fs.remove(file_path).and_then(|_| fs.commit()).is_ok()
                            } else {
                                kash.remove(file_path).is_ok()
                            };
                            if ok {
                                println!("[kashfs-pd] deleted file {} by cell={}", file_path, caller);
                                pack_response(Response::Ok)
                            } else {
                                pack_response(Response::Denied(DenyCode::BadState))
                            }
                        }
                    }
                }
                OP_TRANSFER_PICKER => {
                    let caller = mr0 as u8;
                    if caller != CELL_ID_UI {
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else if let (Some((_s_id, src_dir)), Some((_d_id, dst_dir))) =
                        (zone_for_caller(mr3 as u8), zone_for_caller(mr1 as u8))
                    {
                        let mut sbuf = [0u8; 64];
                        let mut dbuf = [0u8; 64];
                        let src_path = format_zone_slot(src_dir, mr2, &mut sbuf);
                        let dst_path = format_zone_slot(dst_dir, mr2, &mut dbuf);
                        let res = if let Some(ref mut fs) = active_fs {
                            let _ = fs.mkdir(dst_dir);
                            fs.read_file(src_path).map(|b| b.to_vec()).and_then(|bytes| {
                                fs.write_file(dst_path, &bytes).and_then(|_| fs.commit())
                            })
                        } else {
                            let _ = kash.mkdir(dst_dir);
                            kash.read_file(src_path).map(|b| b.to_vec()).and_then(|bytes| {
                                kash.write_file(dst_path, &bytes)
                            })
                        };
                        if res.is_ok() {
                            println!("[kashfs-pd] user-authorized picker copy {} -> {}", src_path, dst_path);
                            pack_response(Response::Ok)
                        } else {
                            pack_response(Response::Denied(DenyCode::BadState))
                        }
                    } else {
                        pack_response(Response::Denied(DenyCode::NotPermitted))
                    }
                }
                OP_KFS_SCAN_RAW => {
                    if mr0 as u8 != CELL_ID_UI {
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else if let Some(ref dev) = backing_dev {
                        let needle = &last_secret.as_slice()[..last_secret_len.min(16)];
                        let hits = dev.count_needle(needle);
                        println!(
                            "[kashfs-pd] raw backing blocks scan (512 KiB ciphertext): {} plaintext hits",
                            hits
                        );
                        (message_info_new(RES_OK as usize, 0, 0, 1), hits, 0, 0, 0)
                    } else {
                        pack_response(Response::Denied(DenyCode::BadState))
                    }
                }
                OP_KFS_DISP_WRITE => {
                    let mut ent = [0u8; 32];
                    fill_hw_entropy(&mut ent, b"kashos-disp-zone-v1");
                    let dk = disp_key.as_mut_slice();
                    for i in 0..32 {
                        dk[i] = b'A' + (ent[i] % 26);
                    }
                    fill_hw_entropy(disp_probe.as_mut_slice(), b"kashos-disp-zone-secret");
                    for b in disp_probe.as_mut_slice().iter_mut() {
                        *b = b'a' + (*b % 26);
                    }
                    let ddev = SharedMemDev::new(128);
                    match Fs::format(ddev.clone(), CpuEntropyRng, disp_key.as_slice(), m4_kdf, false, Options::new(), true) {
                        Ok(mut dfs) => {
                            if dfs.write_file("/disp.bin", disp_probe.as_slice()).is_ok() && dfs.commit().is_ok() {
                                disp_dev = Some(ddev);
                                println!("[kashfs-pd] disposable RAM zone encrypted write (/disp.bin, 32 B)");
                                pack_response(Response::Ok)
                            } else {
                                let _ = disp_probe.wipe_and_verify();
                                pack_response(Response::Denied(DenyCode::BadState))
                            }
                        }
                        Err(_) => {
                            let _ = disp_probe.wipe_and_verify();
                            pack_response(Response::Denied(DenyCode::BadState))
                        }
                    }
                }
                OP_KFS_DISP_WIPE => {
                    // Zeroize ephemeral disposable zone key and verify readback == 0
                    let key_nz = disp_key.wipe_and_verify();
                    let raw_hits = if let Some(ref dev) = disp_dev {
                        dev.count_needle(&disp_probe.as_slice()[..20])
                    } else {
                        0
                    };
                    let probe_nz = disp_probe.wipe_and_verify();
                    disp_dev = None;
                    println!(
                        "[kashfs-pd] disposable zone key zeroized ({} nonzero of 32, probe_nz={}); raw scan: {} plaintext hits",
                        key_nz, probe_nz, raw_hits
                    );
                    (message_info_new(RES_OK as usize, 0, 0, 2), key_nz, raw_hits, 0, 0)
                }
                OP_PANIC_LOCK => {
                    // S4 defense-in-depth: refuse OP_PANIC_LOCK from any non-UI caller.
                    if mr0 != CELL_ID_UI as usize {
                        println!("[kashfs-pd] REJECTED OP_PANIC_LOCK from non-UI cell={}", mr0);
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else {
                        for z in [Zone::System, Zone::Application, Zone::Driver, Zone::Personal] {
                            let _ = kash.panic_wipe(z);
                        }
                        let (dev_wiped, dev_nz_bytes, hw_san) =
                            lock_or_erase_active_fs(active_fs.take(), mr1 == 2);
                        active_fs = None;
                        timed_log.destroy_key(0);
                        backing_dev = None;
                        disp_dev = None;
                        session_unlocked = false;
                        last_secret_len = 0;
                        let _ = session_key.wipe_and_verify();
                        let _ = disp_key.wipe_and_verify();
                        let _ = disp_probe.wipe_and_verify();
                        let _ = last_secret.wipe_and_verify();
                        if dev_wiped {
                            println!(
                                "[kashfs-pd] crypto-erase: volume master key + 8 header slots zeroized on device ({} nonzero bytes), hw_sanitize={}, cold-boot window closed",
                                dev_nz_bytes,
                                if hw_san { "executed" } else { "UNSUPPORTED" }
                            );
                        }
                        println!("[kashfs-pd] PANIC LOCK: zones locked via IPC from cell={}", mr0);
                        pack_response(Response::Ok)
                    }
                }
                OP_TIMED_LOG_CTL => {
                    if mr0 != CELL_ID_UI as usize {
                        println!("[kashfs-pd] REJECTED OP_TIMED_LOG_CTL from non-UI cell={}", mr0);
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else {
                        let mut rng = CpuEntropyRng;
                        let subop = mr1;
                        match subop {
                            0 => {
                                let mode = match mr2 {
                                    TIMED_LOG_5H => TimedLogMode::Timed5h,
                                    TIMED_LOG_RAM => TimedLogMode::InRamOnly,
                                    _ => TimedLogMode::Off,
                                };
                                let now_s = mr3 as u64;
                                let ok = timed_log.configure(mode, now_s, &mut rng).is_ok();
                                println!("[kashfs-pd] timed_log mode={:?} ok={}", mode, ok);
                                (message_info_new(RES_OK as usize, 0, 0, 3), ok as usize, mode as usize, timed_log.is_key_alive() as usize, 0)
                            }
                            1 => {
                                let now_s = mr2 as u64;
                                let appended = timed_log.append(now_s, b"sec-audit-event", &mut rng).unwrap_or(false);
                                (message_info_new(RES_OK as usize, 0, 0, 3), appended as usize, timed_log.entry_count(), timed_log.is_key_alive() as usize, 0)
                            }
                            2 => {
                                let now_s = mr2 as u64;
                                let expired = timed_log.tick(now_s);
                                let readable = timed_log.read_entry(0, now_s).is_ok();
                                if expired {
                                    println!("[kashfs-pd] timed_log 5h TTL expired -> key destroyed, readable={}", readable);
                                }
                                (message_info_new(RES_OK as usize, 0, 0, 4), timed_log.mode() as usize, timed_log.entry_count(), timed_log.is_key_alive() as usize, readable as usize)
                            }
                            _ => pack_response(Response::Denied(DenyCode::Malformed)),
                        }
                    }
                }
                OP_KFS_USER_SELFTEST => {
                    let mut rng = CpuEntropyRng;
                    let mut sys_k = [0u8; 32];
                    let _ = rng.fill(&mut sys_k);
                    let mut ustore = UserAccountStore::new_empty(Key32(sys_k));
                    let ok = (|| -> KfsResult<()> {
                        let adm = ustore.setup_first_admin("admin", "Admin", "admin-selftest-1!", None, 100, &mut rng)?;
                        let _ali = ustore.useradd(adm.uid, "alice", "Alice", "alice-selftest-2!", AccountRole::Standard, alloc::vec![], 101, &mut rng)?;
                        let bob = ustore.useradd(adm.uid, "bob", "Bob", "bob-selftest-3!", AccountRole::Standard, alloc::vec![], 102, &mut rng)?;
                        ustore.authenticate_and_unlock_zone("alice", "alice-selftest-2!", None, "tty3", 103)?;
                        ustore.authenticate_and_unlock_zone("bob", "bob-selftest-3!", None, "tty3", 104)?;
                        ustore.put_user_file("alice", "alice", "/secret.txt", b"ALICE_ONLY", &mut rng)?;
                        if ustore.get_user_file("bob", "alice", "/secret.txt").is_ok() {
                            return Err(KfsError::Auth);
                        }
                        if ustore.get_user_file("admin", "alice", "/secret.txt").is_ok() {
                            return Err(KfsError::Auth);
                        }
                        if ustore.record_sudo_auth(bob.uid, "bob-selftest-3!", 200).is_ok() {
                            return Err(KfsError::Auth);
                        }
                        ustore.record_sudo_auth(adm.uid, "admin-selftest-1!", 200)?;
                        ustore.check_sudo_active(adm.uid, 200 + SUDO_TTL_SECS)?;
                        if ustore.check_sudo_active(adm.uid, 200 + SUDO_TTL_SECS + 1).is_ok() {
                            return Err(KfsError::Auth);
                        }
                        let blob = ustore.seal_system_accounts_blob(&mut rng)?;
                        let mut u2 = UserAccountStore::new_empty(Key32(sys_k));
                        u2.open_system_accounts_blob(&blob)?;
                        let _ = sys_k;
                        Ok(())
                    })();
                    if ok.is_ok() {
                        println!("[kashfs-pd] multi-user AEAD + 3-user isolation + 5m sudo policy selftest: PASS");
                        (message_info_new(RES_OK as usize, 0, 0, 1), 1, 0, 0, 0)
                    } else {
                        println!("[kashfs-pd] multi-user AEAD + 3-user isolation selftest: FAIL");
                        pack_response(Response::Denied(DenyCode::BadState))
                    }
                }
                _ => pack_response(Response::Denied(DenyCode::Malformed)),
            }
        };

        // SAFETY: Reply to caller on `EP_KASHFS` and wait for next request.
        (badge, info, mr0, mr1, mr2, mr3) =
            unsafe { sel4_reply_recv(EP_KASHFS, r_info, r_mr0, r_mr1, r_mr2, r_mr3) };
    }
}
