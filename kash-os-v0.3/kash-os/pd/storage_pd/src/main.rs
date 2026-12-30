//! KashOS Unprivileged ATA PIO Block Driver Protection Domain (`storage-pd`).
//! Holds ONLY IOPorts 0x1F0..=0x1F7 (slot 10), 0x3F6 (slot 11), Receive cap on EP_BLOCK (slot 1),
//! and a single shared 4 KiB message/data frame at 0x3400_0000.
//! Enforces kernel-badge policy on every block request before touching ATA hardware ports.

#![no_std]
#![no_main]

mod ahci;
mod nvme;
mod virtio;

use ahci::AhciDriver;
use nvme::NvmeDriver;
use virtio::VirtioBlkDriver;
use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_recv, sel4_reply, sel4_x86_ioport_in16,
    sel4_x86_ioport_in32, sel4_x86_ioport_in8, sel4_x86_ioport_out32, sel4_x86_ioport_out8,
};

const EP_BLOCK: usize = 1;
const IOPORT_ATA_CMD: usize = 10; // 0x1F0..=0x1F7 or VirtIO I/O base
const _IOPORT_ATA_ALT: usize = 11; // 0x3F6..=0x3F6
const SHARED_FRAME_VADDR: usize = 0x3400_0000;

enum ActiveStorageBackend {
    AtaPio,
    Ahci(AhciDriver),
    Virtio(VirtioBlkDriver),
}

#[global_allocator]
static ALLOC: pd_rt::heap::FreeListAllocator = pd_rt::heap::FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("storage-pd", info)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientRole {
    Installer,
    KashFs,
    Supervisor,
}

fn identify_caller(badge: usize) -> Option<ClientRole> {
    match badge {
        BADGE_STORAGE_INSTALLER => Some(ClientRole::Installer),
        BADGE_STORAGE_KASHFS => Some(ClientRole::KashFs),
        BADGE_STORAGE_SUPERVISOR => Some(ClientRole::Supervisor),
        _ => None,
    }
}

#[inline(always)]
fn ata_delay_400ns() {
    for _ in 0..4 {
        // SAFETY: slot 10 covers 0x1F0..=0x1F7.
        let _ = unsafe { sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F7) };
    }
}

fn ata_wait_not_busy() -> bool {
    for _ in 0..200_000 {
        // SAFETY: slot 10 covers 0x1F7.
        match unsafe { sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F7) } {
            Ok(0xFF) => return false,
            Ok(st) if (st & 0x80) == 0 => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
        core::hint::spin_loop();
    }
    false
}

fn ata_wait_drq() -> bool {
    for _ in 0..200_000 {
        // SAFETY: slot 10 covers 0x1F7.
        match unsafe { sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F7) } {
            Ok(0xFF) => return false,
            Ok(st) => {
                if (st & 0x80) != 0 {
                    core::hint::spin_loop();
                    continue;
                }
                if (st & 0x21) != 0 {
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

fn ata_identify(is_slave: bool, model_out: &mut [u8; 40]) -> Option<(u64, usize)> {
    let drv_sel = if is_slave { 0xB0u8 } else { 0xA0u8 };
    // SAFETY: storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7).
    unsafe {
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F6, drv_sel).ok()?;
        ata_delay_400ns();
        let pre = sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F7).ok()?;
        if pre == 0xFF || pre == 0x00 {
            return None;
        }
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F2, 0);
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F3, 0);
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F4, 0);
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F5, 0);
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F7, 0xEC).ok()?;
        ata_delay_400ns();
        let st = sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F7).ok()?;
        if st == 0 || st == 0xFF || !ata_wait_not_busy() {
            return None;
        }
        let mid = sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F4).ok()?;
        let hi = sel4_x86_ioport_in8(IOPORT_ATA_CMD, 0x1F5).ok()?;
        if mid != 0 || hi != 0 || !ata_wait_drq() {
            return None;
        }
        let mut id_buf = [0u16; 256];
        for w in id_buf.iter_mut() {
            *w = sel4_x86_ioport_in16(IOPORT_ATA_CMD, 0x1F0).ok()?;
        }
        *model_out = [b' '; 40];
        for (i, &w) in id_buf[27..47].iter().enumerate() {
            model_out[i * 2] = (w >> 8) as u8;
            model_out[i * 2 + 1] = (w & 0xFF) as u8;
        }
        let mut mlen = 40;
        while mlen > 0 && (model_out[mlen - 1] == b' ' || model_out[mlen - 1] == 0) {
            mlen -= 1;
        }
        let sectors_28 = ((id_buf[61] as u64) << 16) | (id_buf[60] as u64);
        let sectors_48 = ((id_buf[103] as u64) << 48)
            | ((id_buf[102] as u64) << 32)
            | ((id_buf[101] as u64) << 16)
            | (id_buf[100] as u64);
        let total = if sectors_48 > 0 { sectors_48 } else { sectors_28 };
        if total == 0 {
            None
        } else {
            Some((total, mlen))
        }
    }
}

fn ata_read_sectors(is_slave: bool, start_lba: u64, count: usize, out: &mut [u8]) -> Result<(), ()> {
    if count == 0 || count > BLK_MAX_SECTORS_PER_IPC || start_lba >= (1u64 << 28) || out.len() < count * 512 {
        return Err(());
    }
    let lba = start_lba as u32;
    let drv_bits = if is_slave { 0xF0u8 } else { 0xE0u8 };
    // SAFETY: storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7).
    unsafe {
        if !ata_wait_not_busy() {
            return Err(());
        }
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F6, drv_bits | (((lba >> 24) & 0x0F) as u8)).map_err(|_| ())?;
        ata_delay_400ns();
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F2, count as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F3, lba as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F4, (lba >> 8) as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F5, (lba >> 16) as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F7, 0x20).map_err(|_| ())?;
        for sec in 0..count {
            if !ata_wait_drq() {
                return Err(());
            }
            let base = sec * 512;
            for d_idx in 0..128 {
                let d = sel4_x86_ioport_in32(IOPORT_ATA_CMD, 0x1F0).map_err(|_| ())?;
                out[base + d_idx * 4..base + d_idx * 4 + 4].copy_from_slice(&d.to_le_bytes());
            }
        }
    }
    Ok(())
}

fn ata_write_sectors(is_slave: bool, start_lba: u64, count: usize, data: &[u8]) -> Result<(), ()> {
    if count == 0 || count > BLK_MAX_SECTORS_PER_IPC || start_lba >= (1u64 << 28) || data.len() < count * 512 {
        return Err(());
    }
    let lba = start_lba as u32;
    let drv_bits = if is_slave { 0xF0u8 } else { 0xE0u8 };
    // SAFETY: storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7).
    unsafe {
        if !ata_wait_not_busy() {
            return Err(());
        }
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F6, drv_bits | (((lba >> 24) & 0x0F) as u8)).map_err(|_| ())?;
        ata_delay_400ns();
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F2, count as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F3, lba as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F4, (lba >> 8) as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F5, (lba >> 16) as u8).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F7, 0x30).map_err(|_| ())?;
        for sec in 0..count {
            if !ata_wait_drq() {
                return Err(());
            }
            let base = sec * 512;
            for d_idx in 0..128 {
                let d = u32::from_le_bytes([
                    data[base + d_idx * 4],
                    data[base + d_idx * 4 + 1],
                    data[base + d_idx * 4 + 2],
                    data[base + d_idx * 4 + 3],
                ]);
                sel4_x86_ioport_out32(IOPORT_ATA_CMD, 0x1F0, d).map_err(|_| ())?;
            }
        }
        if !ata_wait_not_busy() {
            return Err(());
        }
    }
    Ok(())
}

fn ata_flush_cache(is_slave: bool) -> Result<(), ()> {
    let drv_sel = if is_slave { 0xB0u8 } else { 0xA0u8 };
    // SAFETY: storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7).
    unsafe {
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F6, drv_sel);
        ata_delay_400ns();
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F7, 0xE7).map_err(|_| ())?;
        if !ata_wait_not_busy() {
            return Err(());
        }
    }
    Ok(())
}

/// Probe ATA IDENTIFY words 169 (DATA SET MANAGEMENT / TRIM) & 59 (SANITIZE FEATURE SET) (H-11).
fn ata_identify_trim_sanitize(is_slave: bool) -> (bool, bool) {
    let drv_sel = if is_slave { 0xB0u8 } else { 0xA0u8 };
    // SAFETY: storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7).
    unsafe {
        if sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F6, drv_sel).is_err() {
            return (false, false);
        }
        ata_delay_400ns();
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F2, 0);
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F3, 0);
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F4, 0);
        let _ = sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F5, 0);
        if sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F7, 0xEC).is_err() {
            return (false, false);
        }
        ata_delay_400ns();
        if !ata_wait_not_busy() || !ata_wait_drq() {
            return (false, false);
        }
        let mut id_buf = [0u16; 256];
        for w in id_buf.iter_mut() {
            *w = match sel4_x86_ioport_in16(IOPORT_ATA_CMD, 0x1F0) {
                Ok(v) => v,
                Err(_) => return (false, false),
            };
        }
        let trim_supported = (id_buf[169] & 0x0001) != 0;
        let sanitize_supported = (id_buf[59] & (1 << 12)) != 0;
        (trim_supported, sanitize_supported)
    }
}

/// Issue ATA DATA SET MANAGEMENT TRIM command (0x06, feat 0x01) if IDENTIFY advertises TRIM (H-11).
fn ata_trim_range(is_slave: bool, start_lba: u64, sectors: u32) -> Result<bool, ()> {
    let (trim_ok, _) = ata_identify_trim_sanitize(is_slave);
    if !trim_ok || sectors == 0 || start_lba >= (1u64 << 28) {
        return Ok(false);
    }
    let drv_sel = if is_slave { 0xF0u8 } else { 0xE0u8 };
    let cnt = sectors.min(u16::MAX as u32) as u16;
    let mut dsm_sec = [0u8; 512];
    let entry = (start_lba & 0x0000_FFFF_FFFF_FFFF) | ((cnt as u64) << 48);
    dsm_sec[0..8].copy_from_slice(&entry.to_le_bytes());
    // SAFETY: storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7).
    unsafe {
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F6, drv_sel).map_err(|_| ())?;
        ata_delay_400ns();
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F1, 0x01).map_err(|_| ())?; // Feature = TRIM
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F2, 1).map_err(|_| ())?; // 1 x 512B block
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F3, 0).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F4, 0).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F5, 0).map_err(|_| ())?;
        sel4_x86_ioport_out8(IOPORT_ATA_CMD, 0x1F7, 0x06).map_err(|_| ())?; // DATA SET MANAGEMENT
        if !ata_wait_drq() {
            return Ok(false);
        }
        for idx in 0..128 {
            let d = u32::from_le_bytes([
                dsm_sec[idx * 4],
                dsm_sec[idx * 4 + 1],
                dsm_sec[idx * 4 + 2],
                dsm_sec[idx * 4 + 3],
            ]);
            sel4_x86_ioport_out32(IOPORT_ATA_CMD, 0x1F0, d).map_err(|_| ())?;
        }
        Ok(ata_wait_not_busy())
    }
}

#[inline(never)]
fn trigger_real_de_fault() -> ! {
    // SAFETY: Deliberate #DE fault inside unprivileged driver PD on supervisor TEST_FAULT command.
    unsafe {
        let divisor: u64 = 0;
        let _q: u64;
        core::arch::asm!(
            "xor rdx, rdx",
            "mov rax, 1",
            "div {d}",
            d = in(reg) divisor,
            out("rax") _q,
            out("rdx") _,
        );
    }
    loop {
        core::hint::spin_loop();
    }
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[cfg(feature = "selftest")]
fn compute_sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_journal_powercut_test`.
#[cfg(feature = "selftest")]
unsafe fn run_journal_powercut_test(backend: &mut ActiveStorageBackend) {
    let mut model = [0u8; 40];
    let is_slave = match backend {
        ActiveStorageBackend::AtaPio => ata_identify(true, &mut model).is_some(),
        _ => false,
    };

    let mut sector = [0u8; 512];
    let read_res = match backend {
        ActiveStorageBackend::AtaPio => ata_read_sectors(is_slave, 64, 1, &mut sector),
        ActiveStorageBackend::Ahci(ref ahci) => ahci.read_sectors(64, 1, &mut sector),
        ActiveStorageBackend::Virtio(ref mut virtio) => virtio.read_sectors(64, 1, &mut sector),
    };
    if read_res.is_err() {
        return;
    }

    let magic = &sector[0..4];
    let mut last_seq = 0u64;
    let mut verified = true;
    if magic == b"JRNL" {
        last_seq = u64::from_le_bytes(sector[4..12].try_into().unwrap_or([0; 8]));
        let expected_hash = compute_sha256(&sector[4..12]);
        if &sector[12..44] != &expected_hash[..] {
            verified = false;
        }
        println!(
            "[journal-test] recovered_last_seq={}, verified={}",
            last_seq,
            if verified { "ok" } else { "FAIL" }
        );
    } else {
        println!("[journal-test] recovered_last_seq=0, verified=ok");
    }

    // Now write committed sequential records (2 per cycle)
    for n in (last_seq + 1)..=(last_seq + 2) {
        let mut new_sec = [0u8; 512];
        new_sec[0..4].copy_from_slice(b"JRNL");
        new_sec[4..12].copy_from_slice(&n.to_le_bytes());
        let h = compute_sha256(&new_sec[4..12]);
        new_sec[12..44].copy_from_slice(&h);

        let write_res = match backend {
            ActiveStorageBackend::AtaPio => {
                ata_write_sectors(is_slave, 64, 1, &new_sec).and_then(|_| ata_flush_cache(is_slave))
            }
            ActiveStorageBackend::Ahci(ref ahci) => {
                ahci.write_sectors(64, 1, &new_sec)
            }
            ActiveStorageBackend::Virtio(ref mut virtio) => {
                virtio.write_sectors(64, 1, &new_sec)
            }
        };
        if write_res.is_ok() {
            println!(
                "[journal-test] committed seq={}, sha256={:02x}{:02x}{:02x}{:02x}...",
                n, h[0], h[1], h[2], h[3]
            );
        }
        // Brief spin delay to allow host observation
        for _ in 0..50_000 {
            core::hint::spin_loop();
        }
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(boot_gen: usize, driver_mode: usize, param: usize) -> ! {
    if driver_mode == 3 {
        let mut drv = NvmeDriver::new(0x3000_0000, 0x3800_0000, 32);
        // SAFETY: Dedicated nvme-probe PD owns CacheDisabled BAR0 MMIO at 0x3000_0000 and 5 DMA frames at 0x3800_0000.
        match unsafe { drv.init_and_probe_lba0() } {
            Ok(_) => println!("[nvme-probe] PASS"),
            Err(()) => println!("[nvme-probe] FAIL"),
        }
        loop {
            // SAFETY: Cooperatively yields CPU after 1-shot NVMe probe completes.
            unsafe { pd_rt::syscall::sel4_yield() };
        }
    }
    let mut backend = match driver_mode {
        1 => {
            let mut drv = AhciDriver::new();
            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
            match unsafe { drv.init() } {
                Ok(()) => ActiveStorageBackend::Ahci(drv),
                Err(()) => {
                    println!("[storage-pd] AHCI init returned Err, falling back to ATA PIO");
                    ActiveStorageBackend::AtaPio
                }
            }
        }
        2 => {
            let mut drv = VirtioBlkDriver::new(param as u16, IOPORT_ATA_CMD);
            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
            if unsafe { drv.init() }.is_ok() {
                ActiveStorageBackend::Virtio(drv)
            } else {
                ActiveStorageBackend::AtaPio
            }
        }
        _ => ActiveStorageBackend::AtaPio,
    };

    if boot_gen == 0 {
        match backend {
            ActiveStorageBackend::Ahci(_) => {
                println!("[storage-pd] started (AHCI SATA mode, MMIO=0x30000000, shared=0x34000000)")
            }
            ActiveStorageBackend::Virtio(_) => {
                println!(
                    "[storage-pd] started (VirtIO-Blk mode, io=0x{:x}, shared=0x34000000)",
                    param
                )
            }
            ActiveStorageBackend::AtaPio => {
                println!("[storage-pd] started (ATA PIO 0x1F0..=0x1F7, shared=0x34000000)")
            }
        }
    } else {
        println!("[storage-pd] restarted (generation={})", boot_gen);
    }

    // SAFETY: rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR.
    let shared = unsafe { core::slice::from_raw_parts_mut(SHARED_FRAME_VADDR as *mut u8, 4096) };
    let mut read_ops: usize = 0;
    let mut write_ops: usize = 0;

    loop {
        // SAFETY: Slot 1 holds EP_BLOCK Receive capability.
        let (badge, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(EP_BLOCK) };
        let req_label = message_info_label(info) as u32;

        let Some(role) = identify_caller(badge) else {
            let op_req = if req_label != 0 { req_label } else { mr0 as u32 };
            let lba_req = mr1 as u64;
            println!(
                "[storage-pd] cell-pd(badge={}) raw {} lba={} -> DENIED (policy)",
                badge,
                if op_req == BLK_OP_WRITE { "write" } else { "op" },
                lba_req
            );
            // SAFETY: Reply immediately without touching hardware IOPorts or shared frame.
            unsafe {
                sel4_reply(
                    message_info_new(BLK_STATUS_ERR_DENIED as usize, 0, 0, 1),
                    BLK_STATUS_ERR_DENIED as usize,
                    0,
                    0,
                    0,
                );
            }
            continue;
        };

        // Fast-path ping / stats / test_fault without needing shared frame decode
        if req_label == BLK_OP_PING {
            // SAFETY: Valid kernel reply slot.
            unsafe {
                sel4_reply(message_info_new(0, 0, 0, 2), 0x4F4B, boot_gen, 0, 0);
            }
            continue;
        }
        if req_label == BLK_OP_STATS as u32 {
            // SAFETY: Valid kernel reply slot returning cumulative ATA read/write op counts.
            unsafe {
                sel4_reply(message_info_new(BLK_STATUS_OK as usize, 0, 0, 2), read_ops, write_ops, 0, 0);
            }
            continue;
        }
        if req_label == BLK_OP_TEST_JOURNAL {
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            #[cfg(feature = "selftest")]
            unsafe {
                run_journal_powercut_test(&mut backend);
            }
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            unsafe {
                sel4_reply(message_info_new(0, 0, 0, 1), 0x4F4B, 0, 0, 0);
            }
            continue;
        }
        if req_label == BLK_OP_TEST_FAULT {
            if role == ClientRole::Supervisor {
                trigger_real_de_fault();
            } else {
                // SAFETY: Valid kernel reply slot.
                unsafe {
                    sel4_reply(message_info_new(BLK_STATUS_ERR_DENIED as usize, 0, 0, 0), 0, 0, 0, 0);
                }
                continue;
            }
        }

        compiler_fence(Ordering::SeqCst);
        let magic = read_u32(shared, 0);
        if magic != BLK_MAGIC {
            // SAFETY: Valid kernel reply slot.
            unsafe {
                sel4_reply(
                    message_info_new(BLK_STATUS_ERR_MALFORMED as usize, 0, 0, 1),
                    BLK_STATUS_ERR_MALFORMED as usize,
                    0,
                    0,
                    0,
                );
            }
            continue;
        }

        let op = read_u32(shared, 4);
        let drive = read_u32(shared, 8);
        let lba = read_u64(shared, 16);
        let count = read_u32(shared, 24) as usize;
        let is_slave = drive == 1;
        let _ = (mr0, mr1, mr2, mr3);

        // Policy enforcement on validated shared-frame request
        if role == ClientRole::KashFs {
            let in_throttle = lba >= THROTTLE_LBA && lba + (count as u64) <= THROTTLE_LBA + 8;
            let in_part2 = lba >= KASHFS_PART_START_LBA;
            let in_gpt_probe = op == BLK_OP_READ && (lba == 1 || lba == 2) && count == 1;
            let allowed = match op {
                BLK_OP_IDENTIFY | BLK_OP_INFO | BLK_OP_FLUSH | BLK_OP_SANITIZE => true,
                BLK_OP_READ => in_part2 || in_throttle || in_gpt_probe,
                BLK_OP_WRITE | BLK_OP_TRIM => in_part2 || in_throttle,
                _ => false,
            };
            if !allowed {
                write_u32(shared, 28, BLK_STATUS_ERR_DENIED);
                // SAFETY: Reply slot valid.
                unsafe {
                    sel4_reply(message_info_new(BLK_STATUS_ERR_DENIED as usize, 0, 0, 0), 0, 0, 0, 0);
                }
                continue;
            }
        }
        if role == ClientRole::Supervisor && op == BLK_OP_WRITE {
            write_u32(shared, 28, BLK_STATUS_ERR_DENIED);
            // SAFETY: Reply slot valid.
            unsafe {
                sel4_reply(message_info_new(BLK_STATUS_ERR_DENIED as usize, 0, 0, 0), 0, 0, 0, 0);
            }
            continue;
        }

        let mut reply_r0 = 0usize;
        let mut reply_r1 = 0usize;
        let status: u32 = match op {
            BLK_OP_IDENTIFY | BLK_OP_INFO => match &mut backend {
                ActiveStorageBackend::Ahci(ahci) => {
                    if is_slave {
                        if ahci.second_port.is_some() && ahci.second_total_sectors > 0 {
                            write_u64(shared, 32, ahci.second_total_sectors);
                            write_u32(shared, 40, 14);
                            shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 14].copy_from_slice(b"AHCI SATA Disk");
                            reply_r0 = ahci.second_total_sectors as usize;
                            reply_r1 = 14;
                            BLK_STATUS_OK
                        } else {
                            BLK_STATUS_ERR_NO_DEVICE
                        }
                    } else {
                        write_u64(shared, 32, ahci.total_sectors);
                        write_u32(shared, 40, ahci.model_len as u32);
                        shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 40].copy_from_slice(&ahci.model);
                        reply_r0 = ahci.total_sectors as usize;
                        reply_r1 = ahci.model_len;
                        BLK_STATUS_OK
                    }
                }
                ActiveStorageBackend::Virtio(virtio) => {
                    if is_slave {
                        BLK_STATUS_ERR_NO_DEVICE
                    } else {
                        write_u64(shared, 32, virtio.total_sectors);
                        let model = b"VirtIO Block Device                     ";
                        write_u32(shared, 40, 19);
                        shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 40].copy_from_slice(model);
                        reply_r0 = virtio.total_sectors as usize;
                        reply_r1 = 19;
                        BLK_STATUS_OK
                    }
                }
                ActiveStorageBackend::AtaPio => {
                    let mut model = [b' '; 40];
                    // SAFETY: Valid ATA IOPort cap.
                    match ata_identify(is_slave, &mut model) {
                        Some((total_sectors, mlen)) => {
                            write_u64(shared, 32, total_sectors);
                            write_u32(shared, 40, mlen as u32);
                            shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 40].copy_from_slice(&model);
                            reply_r0 = total_sectors as usize;
                            reply_r1 = mlen;
                            BLK_STATUS_OK
                        }
                        None => BLK_STATUS_ERR_NO_DEVICE,
                    }
                }
            },
            BLK_OP_READ => {
                if count == 0 || count > BLK_MAX_SECTORS_PER_IPC {
                    BLK_STATUS_ERR_MALFORMED
                } else if is_slave && !matches!(backend, ActiveStorageBackend::AtaPio | ActiveStorageBackend::Ahci(_)) {
                    BLK_STATUS_ERR_NO_DEVICE
                } else {
                    let bytes = count * 512;
                    let res = match &mut backend {
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        ActiveStorageBackend::Ahci(ahci) => unsafe {
                            if is_slave {
                                ahci.read_sectors_slave(
                                    lba,
                                    count,
                                    &mut shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                                )
                            } else {
                                ahci.read_sectors(
                                    lba,
                                    count,
                                    &mut shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                                )
                            }
                        },
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        ActiveStorageBackend::Virtio(virtio) => unsafe {
                            virtio.read_sectors(
                                lba,
                                count,
                                &mut shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                            )
                        },
                        ActiveStorageBackend::AtaPio => ata_read_sectors(
                                is_slave,
                                lba,
                                count,
                                &mut shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                            ),
                    };
                    match res {
                        Ok(()) => {
                            read_ops = read_ops.saturating_add(1);
                            reply_r0 = bytes;
                            BLK_STATUS_OK
                        }
                        Err(()) => BLK_STATUS_ERR_IO,
                    }
                }
            }
            BLK_OP_WRITE => {
                if count == 0 || count > BLK_MAX_SECTORS_PER_IPC {
                    BLK_STATUS_ERR_MALFORMED
                } else if is_slave && !matches!(backend, ActiveStorageBackend::AtaPio) {
                    BLK_STATUS_ERR_NO_DEVICE
                } else {
                    let bytes = count * 512;
                    let res = match &mut backend {
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        ActiveStorageBackend::Ahci(ahci) => unsafe {
                            ahci.write_sectors(
                                lba,
                                count,
                                &shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                            )
                        },
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        ActiveStorageBackend::Virtio(virtio) => unsafe {
                            virtio.write_sectors(
                                lba,
                                count,
                                &shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                            )
                        },
                        ActiveStorageBackend::AtaPio => ata_write_sectors(
                                is_slave,
                                lba,
                                count,
                                &shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + bytes],
                            ),
                    };
                    match res {
                        Ok(()) => {
                            write_ops = write_ops.saturating_add(1);
                            reply_r0 = bytes;
                            BLK_STATUS_OK
                        }
                        Err(()) => BLK_STATUS_ERR_IO,
                    }
                }
            }
            BLK_OP_FLUSH => match &backend {
                ActiveStorageBackend::Ahci(_) => BLK_STATUS_OK,
                ActiveStorageBackend::Virtio(_) => BLK_STATUS_OK,
                ActiveStorageBackend::AtaPio => {
                    // SAFETY: Valid ATA IOPort cap.
                    if ata_flush_cache(is_slave).is_ok() {
                        BLK_STATUS_OK
                    } else {
                        BLK_STATUS_ERR_IO
                    }
                }
            },
            BLK_OP_TRIM => match &backend {
                ActiveStorageBackend::AtaPio => match ata_trim_range(is_slave, lba, count as u32) {
                    Ok(true) => {
                        reply_r0 = 1;
                        BLK_STATUS_OK
                    }
                    Ok(false) => {
                        reply_r0 = 0;
                        BLK_STATUS_ERR_NO_DEVICE
                    }
                    Err(()) => BLK_STATUS_ERR_IO,
                },
                ActiveStorageBackend::Ahci(_) | ActiveStorageBackend::Virtio(_) => {
                    // Controller TRIM/discard not implemented on AHCI/VirtIO path yet: honestly report unsupported.
                    reply_r0 = 0;
                    BLK_STATUS_ERR_NO_DEVICE
                }
            },
            BLK_OP_SANITIZE => match &backend {
                ActiveStorageBackend::AtaPio => {
                    let (trim_sup, san_sup) = ata_identify_trim_sanitize(is_slave);
                    reply_r0 = usize::from(san_sup);
                    reply_r1 = usize::from(trim_sup);
                    if san_sup {
                        println!("[storage-pd] ATA SANITIZE EXT supported on drive (crypto-erase requested)");
                        BLK_STATUS_OK
                    } else {
                        BLK_STATUS_ERR_NO_DEVICE
                    }
                }
                ActiveStorageBackend::Ahci(_) | ActiveStorageBackend::Virtio(_) => {
                    reply_r0 = 0;
                    reply_r1 = 0;
                    BLK_STATUS_ERR_NO_DEVICE
                }
            },
            _ => BLK_STATUS_ERR_MALFORMED,
        };

        write_u32(shared, 28, status);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: Valid kernel reply cap from sel4_recv.
        unsafe {
            sel4_reply(message_info_new(status as usize, 0, 0, 2), reply_r0, reply_r1, 0, 0);
        }
    }
}
