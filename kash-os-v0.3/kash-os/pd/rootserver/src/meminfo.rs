//! KashOS Low-RAM & Memory Accounting Subsystem (kash-meminfo)
//!
//! Provides global Untyped capability pooling across all BootInfo untyped regions,
//! dynamic capacity tracking with zero-oversubscription pre-checks (eliminates seL4
//! kernel "Insufficient memory" warnings), categorized memory breakdowns,
//! runtime RAM profile selection (minimal, standard, full), and untyped recycling
//! for cell destruction anti-forensics scrub.

use crate::bootinfo::{BootInfo, IpcBuffer, MAX_NUM_BOOTINFO_UNTYPED_CAPS};
use crate::syscall::{
    sel4_untyped_retype, CAP_INIT_THREAD_CNODE, OBJ_CNODE, OBJ_ENDPOINT, OBJ_NOTIFICATION,
    OBJ_TCB, OBJ_UNTYPED, OBJ_X64_PML4, OBJ_X86_4K, OBJ_X86_IO_PAGE_TABLE, OBJ_X86_LARGE_PAGE,
    OBJ_X86_PAGE_DIR, OBJ_X86_PAGE_TABLE, OBJ_X86_PDPT,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemCategory {
    KernelObjects,
    PdImages,
    PdHeaps,
    SharedFrames,
    Framebuffer,
    DmaPools,
    PageCache,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RamProfile {
    Minimal,  // <= 104 MiB: single-buffer, 1 foreground cell, Argon2id m=16 MiB t=8
    Standard, // 105..=512 MiB: double-buffer, 2-3 cells, Argon2id m=32 MiB t=4
    Full,     // > 512 MiB: full compositor, all cells, Argon2id m=64 MiB t=3
}

static SHARED_RO_PAGES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn record_shared_ro_page() {
    SHARED_RO_PAGES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

pub fn get_shared_ro_stats() -> (usize, usize) {
    let pages = SHARED_RO_PAGES.load(core::sync::atomic::Ordering::Acquire);
    (pages, pages * 4)
}

#[derive(Clone, Copy, Debug)]
pub struct UntypedTracker {
    pub cap: usize,
    pub paddr: usize,
    pub size_bits: u8,
    pub size_bytes: usize,
    pub watermark: usize,
    pub is_device: bool,
}

impl UntypedTracker {
    pub const fn empty() -> Self {
        Self {
            cap: 0,
            paddr: 0,
            size_bits: 0,
            size_bytes: 0,
            watermark: 0,
            is_device: false,
        }
    }
}

pub struct MemBreakdown {
    pub total_ram_bytes: usize,
    pub kernel_objects_bytes: usize,
    pub pd_images_bytes: usize,
    pub pd_heaps_bytes: usize,
    pub shared_frames_bytes: usize,
    pub framebuffer_bytes: usize,
    pub dma_pools_bytes: usize,
    pub page_cache_bytes: usize,
}

impl MemBreakdown {
    pub const fn new() -> Self {
        Self {
            total_ram_bytes: 0,
            kernel_objects_bytes: 0,
            pd_images_bytes: 0,
            pd_heaps_bytes: 0,
            shared_frames_bytes: 0,
            framebuffer_bytes: 0,
            dma_pools_bytes: 0,
            page_cache_bytes: 0,
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.kernel_objects_bytes
            + self.pd_images_bytes
            + self.pd_heaps_bytes
            + self.shared_frames_bytes
            + self.dma_pools_bytes
            + self.page_cache_bytes
    }

    pub fn free_bytes(&self) -> usize {
        self.total_ram_bytes.saturating_sub(self.used_bytes())
    }
}

#[derive(Clone, Copy)]
pub struct WatermarkSnapshot {
    pub watermarks: [usize; MAX_NUM_BOOTINFO_UNTYPED_CAPS],
    pub kernel_objects_bytes: usize,
    pub pd_images_bytes: usize,
    pub pd_heaps_bytes: usize,
    pub shared_frames_bytes: usize,
    pub dma_pools_bytes: usize,
    pub page_cache_bytes: usize,
}

pub struct UntypedPool {
    pub trackers: [UntypedTracker; MAX_NUM_BOOTINFO_UNTYPED_CAPS],
    pub count: usize,
    pub breakdown: MemBreakdown,
    pub profile: RamProfile,
    pub ram_mib: usize,
    pub primary_cap: usize,
}

impl UntypedPool {
    pub const fn new() -> Self {
        Self {
            trackers: [UntypedTracker::empty(); MAX_NUM_BOOTINFO_UNTYPED_CAPS],
            count: 0,
            breakdown: MemBreakdown::new(),
            profile: RamProfile::Standard,
            ram_mib: 0,
            primary_cap: 0,
        }
    }
}

pub static mut POOL: UntypedPool = UntypedPool::new();

pub fn object_size_and_align(obj_type: usize, size_bits: usize) -> (usize, usize) {
    match obj_type {
        OBJ_UNTYPED => {
            let s = 1usize << size_bits;
            (s, s)
        }
        OBJ_TCB => (8192, 8192),
        OBJ_ENDPOINT | OBJ_NOTIFICATION => (16, 16),
        OBJ_CNODE => {
            let s = 1usize << (size_bits + 5);
            (s, s)
        }
        OBJ_X86_4K | OBJ_X64_PML4 | OBJ_X86_PDPT | OBJ_X86_PAGE_DIR | OBJ_X86_PAGE_TABLE
        | OBJ_X86_IO_PAGE_TABLE => (4096, 4096),
        OBJ_X86_LARGE_PAGE => (2 * 1024 * 1024, 2 * 1024 * 1024),
        _ => (4096, 4096),
    }
}

/// Initialize the Untyped capability pool from BootInfo.
pub fn init_pool(bi: &BootInfo, ram_mib: usize) {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe {
        let pool = &mut POOL;
        pool.ram_mib = ram_mib;
        pool.profile = select_ram_profile(ram_mib);

        let mut total_ram = 0usize;
        let num_ut = bi.untyped.count().min(MAX_NUM_BOOTINFO_UNTYPED_CAPS);

        // Collect usable RAM untypeds >= 64 KiB
        let mut count = 0usize;
        for i in 0..num_ut {
            let desc = &bi.untyped_list[i];
            let cap = bi.untyped.start + i;
            let sz = desc.size_bytes();
            let is_dev = desc.is_device_mem();

            if !is_dev && sz >= 65536 {
                pool.trackers[count] = UntypedTracker {
                    cap,
                    paddr: desc.paddr,
                    size_bits: desc.size_bits,
                    size_bytes: sz,
                    watermark: 0,
                    is_device: false,
                };
                total_ram += sz;
                count += 1;
            }
        }

        // Sort descending by size_bytes so the largest untyped (primary) is at index 0
        for i in 1..count {
            let mut j = i;
            while j > 0 && pool.trackers[j - 1].size_bytes < pool.trackers[j].size_bytes {
                let tmp = pool.trackers[j - 1];
                pool.trackers[j - 1] = pool.trackers[j];
                pool.trackers[j] = tmp;
                j -= 1;
            }
        }

        pool.count = count;
        pool.breakdown = MemBreakdown::new();
        pool.breakdown.total_ram_bytes = total_ram;
        pool.primary_cap = if count > 0 { pool.trackers[0].cap } else { 0 };

        let prof_str = match pool.profile {
            RamProfile::Minimal => "minimal (<=96 MiB, single-buffer, 1 cell, Argon2id m=16MiB t=8)",
            RamProfile::Standard => "standard (96-512 MiB, double-buffer, 2 cells, Argon2id m=32MiB t=4)",
            RamProfile::Full => "full (>512 MiB, full compositor, 4 cells, Argon2id m=64MiB t=3)",
        };

        println!(
            "[kash-meminfo] initialized untyped pool: {} regions, {} MiB usable RAM",
            pool.count,
            total_ram / (1024 * 1024)
        );
        for i in 0..count.min(8) {
            let t = &pool.trackers[i];
            println!(
                "[kash-meminfo] ut[{}]: cap=0x{:x} sz={} KiB paddr=0x{:x}",
                i, t.cap, t.size_bytes / 1024, t.paddr
            );
        }
        println!("[kash-meminfo] active RAM profile: {}", prof_str);
    }
}

// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `try_alloc_at`.
unsafe fn try_alloc_at(
    idx: usize,
    obj_type: usize,
    size_bits: usize,
    dest_cnode: usize,
    dest_slot: usize,
    count: usize,
    obj_align: usize,
    total_req: usize,
    cat: MemCategory,
    ipc: &mut IpcBuffer,
) -> Option<Result<usize, usize>> {
    let pool = &mut POOL;
    let t = &mut pool.trackers[idx];
    if t.is_device {
        return None;
    }
    let aligned_wm = (t.watermark + (obj_align - 1)) & !(obj_align - 1);
    if aligned_wm + total_req <= t.size_bytes {
        let res = sel4_untyped_retype(
            t.cap,
            obj_type,
            size_bits,
            dest_cnode,
            dest_slot,
            count,
            ipc,
        );
        if res.is_ok() {
            t.watermark = aligned_wm + total_req;
            match cat {
                MemCategory::KernelObjects => pool.breakdown.kernel_objects_bytes += total_req,
                MemCategory::PdImages => pool.breakdown.pd_images_bytes += total_req,
                MemCategory::PdHeaps => pool.breakdown.pd_heaps_bytes += total_req,
                MemCategory::SharedFrames => pool.breakdown.shared_frames_bytes += total_req,
                MemCategory::Framebuffer => pool.breakdown.framebuffer_bytes += total_req,
                MemCategory::DmaPools => pool.breakdown.dma_pools_bytes += total_req,
                MemCategory::PageCache => pool.breakdown.page_cache_bytes += total_req,
            }
            return Some(Ok(t.cap));
        } else {
            println!(
                "[kash-meminfo] retype FAILED on ut[{}] cap=0x{:x} sz={} KiB wm={} KiB obj_type={} bits={} total_req={} err={:?}",
                idx, t.cap, t.size_bytes / 1024, t.watermark / 1024, obj_type, size_bits, total_req, res
            );
            if res != Err(4) {
                t.watermark = t.size_bytes;
            }
        }
    }
    None
}

/// Allocate and retype an object across the pool.
/// Crucially, checks remaining capacity BEFORE invoking seL4, guaranteeing ZERO
/// "Untyped Retype: Insufficient memory" kernel warnings.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_retype`.
pub unsafe fn alloc_retype(
    obj_type: usize,
    size_bits: usize,
    dest_cnode: usize,
    dest_slot: usize,
    count: usize,
    cat: MemCategory,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    let (obj_size, obj_align) = object_size_and_align(obj_type, size_bits);
    let total_req = obj_size.saturating_mul(count);
    let count_trackers = POOL.count;

    if total_req >= 2 * 1024 * 1024 {
        for i in 0..count_trackers {
            let t = &POOL.trackers[i];
            if t.size_bytes >= 2 * 1024 * 1024 {
                println!("[alloc_2m] ut[{}]: cap=0x{:x} sz={} KiB wm={} KiB", i, t.cap, t.size_bytes / 1024, t.watermark / 1024);
            }
            if let Some(res) = try_alloc_at(i, obj_type, size_bits, dest_cnode, dest_slot, count, obj_align, total_req, cat, ipc) {
                return res;
            }
        }
    } else {
        // Small allocations:
        // Pass 1: Try already opened untypeds (watermark > 0)
        for i in 0..count_trackers {
            if POOL.trackers[i].watermark > 0 {
                if let Some(res) = try_alloc_at(i, obj_type, size_bits, dest_cnode, dest_slot, count, obj_align, total_req, cat, ipc) {
                    return res;
                }
            }
        }
        // Pass 2: Try small untypeds (< 2 MiB)
        for i in (0..count_trackers).rev() {
            if POOL.trackers[i].size_bytes < 2 * 1024 * 1024 && POOL.trackers[i].watermark == 0 {
                if let Some(res) = try_alloc_at(i, obj_type, size_bits, dest_cnode, dest_slot, count, obj_align, total_req, cat, ipc) {
                    return res;
                }
            }
        }
        // Pass 3: Try clean untypeds in ascending order of size (smallest first)
        for i in (0..count_trackers).rev() {
            if POOL.trackers[i].watermark == 0 {
                if let Some(res) = try_alloc_at(i, obj_type, size_bits, dest_cnode, dest_slot, count, obj_align, total_req, cat, ipc) {
                    return res;
                }
            }
        }
    }

    println!("[meminfo-err] alloc_retype failed: obj_type={} total_req={}. Non-device untypeds:", obj_type, total_req);
    for i in 0..count_trackers {
        let t = &POOL.trackers[i];
        if !t.is_device {
            println!("  ut[{}]: cap=0x{:x} sz={} KiB wm={} KiB rem={} KiB", i, t.cap, t.size_bytes / 1024, t.watermark / 1024, (t.size_bytes.saturating_sub(t.watermark)) / 1024);
        }
    }

    Err(10) // seL4_NotEnoughMemory
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_4k`.
pub unsafe fn alloc_4k(
    dest_slot: usize,
    cat: MemCategory,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, dest_slot, 1, cat, ipc)
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_2m`.
pub unsafe fn alloc_2m(
    dest_slot: usize,
    cat: MemCategory,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(
        OBJ_X86_LARGE_PAGE,
        0,
        CAP_INIT_THREAD_CNODE,
        dest_slot,
        1,
        cat,
        ipc,
    )
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_endpoint`.
pub unsafe fn alloc_endpoint(
    dest_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(
        OBJ_ENDPOINT,
        0,
        CAP_INIT_THREAD_CNODE,
        dest_slot,
        1,
        MemCategory::KernelObjects,
        ipc,
    )
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_tcb_obj`.
pub unsafe fn alloc_tcb_obj(
    dest_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(
        OBJ_TCB,
        0,
        CAP_INIT_THREAD_CNODE,
        dest_slot,
        1,
        MemCategory::KernelObjects,
        ipc,
    )
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_cnode_obj`.
pub unsafe fn alloc_cnode_obj(
    size_bits: usize,
    dest_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(
        OBJ_CNODE,
        size_bits,
        CAP_INIT_THREAD_CNODE,
        dest_slot,
        1,
        MemCategory::KernelObjects,
        ipc,
    )
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_paging_struct`.
pub unsafe fn alloc_paging_struct(
    obj_type: usize,
    dest_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(
        obj_type,
        0,
        CAP_INIT_THREAD_CNODE,
        dest_slot,
        1,
        MemCategory::KernelObjects,
        ipc,
    )
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_untyped`.
pub unsafe fn alloc_untyped(
    size_bits: usize,
    dest_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    alloc_retype(
        OBJ_UNTYPED,
        size_bits,
        CAP_INIT_THREAD_CNODE,
        dest_slot,
        1,
        MemCategory::KernelObjects,
        ipc,
    )
}

// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `revoke_untyped`.
pub unsafe fn revoke_untyped(
    untyped_cap: usize,
) -> Result<(), usize> {
    crate::syscall::sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, untyped_cap, 64)
}

pub static SCRATCH_UT_CAP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn get_scratch_ut() -> usize {
    SCRATCH_UT_CAP.load(core::sync::atomic::Ordering::Acquire)
}

pub fn set_scratch_ut(cap: usize) {
    SCRATCH_UT_CAP.store(cap, core::sync::atomic::Ordering::Release);
}

// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `revoke_scratch_ut`.
pub unsafe fn revoke_scratch_ut() {
    let cap = get_scratch_ut();
    if cap != 0 {
        let _ = crate::syscall::sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, cap, 64);
    }
}

pub fn get_profile() -> RamProfile {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe { POOL.profile }
}

pub fn get_primary_untyped() -> usize {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe { POOL.primary_cap }
}

pub fn get_total_bytes() -> usize {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe { POOL.breakdown.total_ram_bytes }
}

pub fn get_used_bytes() -> usize {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe { POOL.breakdown.used_bytes() }
}

pub fn get_free_bytes() -> usize {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe { POOL.breakdown.free_bytes() }
}

pub fn take_snapshot() -> WatermarkSnapshot {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe {
        let pool = &POOL;
        let mut wm = [0usize; MAX_NUM_BOOTINFO_UNTYPED_CAPS];
        for i in 0..pool.count {
            wm[i] = pool.trackers[i].watermark;
        }
        WatermarkSnapshot {
            watermarks: wm,
            kernel_objects_bytes: pool.breakdown.kernel_objects_bytes,
            pd_images_bytes: pool.breakdown.pd_images_bytes,
            pd_heaps_bytes: pool.breakdown.pd_heaps_bytes,
            shared_frames_bytes: pool.breakdown.shared_frames_bytes,
            dma_pools_bytes: pool.breakdown.dma_pools_bytes,
            page_cache_bytes: pool.breakdown.page_cache_bytes,
        }
    }
}

pub fn restore_snapshot(snap: &WatermarkSnapshot) {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe {
        let pool = &mut POOL;
        for i in 0..pool.count {
            pool.trackers[i].watermark = snap.watermarks[i];
        }
        pool.breakdown.kernel_objects_bytes = snap.kernel_objects_bytes;
        pool.breakdown.pd_images_bytes = snap.pd_images_bytes;
        pool.breakdown.pd_heaps_bytes = snap.pd_heaps_bytes;
        pool.breakdown.shared_frames_bytes = snap.shared_frames_bytes;
        pool.breakdown.dma_pools_bytes = snap.dma_pools_bytes;
        pool.breakdown.page_cache_bytes = snap.page_cache_bytes;
    }
}

pub fn print_mem_summary() {
    // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
    unsafe {
        let pool = &POOL;
        let total = pool.breakdown.total_ram_bytes;
        let used = pool.breakdown.used_bytes();
        let free = pool.breakdown.free_bytes();

        let prof_name = match pool.profile {
            RamProfile::Minimal => "minimal",
            RamProfile::Standard => "standard",
            RamProfile::Full => "full",
        };

        println!(
            "[mem] profile={} total={} KiB used={} KiB free={} KiB",
            prof_name,
            total / 1024,
            used / 1024,
            free / 1024
        );
        println!(
            "[mem:breakdown] kernel_objects={} KiB pd_images={} KiB pd_heaps={} KiB shared_frames={} KiB fb={} KiB dma={} KiB page_cache={} KiB free={} KiB",
            pool.breakdown.kernel_objects_bytes / 1024,
            pool.breakdown.pd_images_bytes / 1024,
            pool.breakdown.pd_heaps_bytes / 1024,
            pool.breakdown.shared_frames_bytes / 1024,
            pool.breakdown.framebuffer_bytes / 1024,
            pool.breakdown.dma_pools_bytes / 1024,
            pool.breakdown.page_cache_bytes / 1024,
            free / 1024
        );
        let (ro_pages, ro_kib) = get_shared_ro_stats();
        println!(
            "[mem:ro_share] shared_ro_pages={} saved_kib={}",
            ro_pages,
            ro_kib
        );
    }
}

pub fn select_ram_profile(ram_mib: usize) -> RamProfile {
    if ram_mib <= 104 {
        RamProfile::Minimal
    } else if ram_mib <= 512 {
        RamProfile::Standard
    } else {
        RamProfile::Full
    }
}

pub fn aligned_untyped_offset(watermark: usize, obj_align: usize, size_bytes: usize, req: usize) -> Option<(usize, usize)> {
    if obj_align == 0 || !obj_align.is_power_of_two() {
        return None;
    }
    let aligned_wm = watermark.checked_add(obj_align - 1)? & !(obj_align - 1);
    let end = aligned_wm.checked_add(req)?;
    if end <= size_bytes {
        Some((aligned_wm, end))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootinfo::{IpcBuffer, SlotRegion, UntypedDesc};
    static POOL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn ram_profile_thresholds_match_bounds() {
        assert_eq!(select_ram_profile(64), RamProfile::Minimal);
        assert_eq!(select_ram_profile(104), RamProfile::Minimal);
        assert_eq!(select_ram_profile(105), RamProfile::Standard);
        assert_eq!(select_ram_profile(512), RamProfile::Standard);
        assert_eq!(select_ram_profile(513), RamProfile::Full);
        assert_eq!(select_ram_profile(4096), RamProfile::Full);
    }

    #[test]
    fn mem_breakdown_accounting_and_saturating_free() {
        let mut b = MemBreakdown::new();
        b.total_ram_bytes = 1024 * 1024;
        b.kernel_objects_bytes = 64 * 1024;
        b.pd_images_bytes = 256 * 1024;
        b.pd_heaps_bytes = 128 * 1024;
        assert_eq!(b.used_bytes(), 448 * 1024);
        assert_eq!(b.free_bytes(), 576 * 1024);
        b.dma_pools_bytes = 2 * 1024 * 1024;
        assert_eq!(b.free_bytes(), 0);
    }

    #[test]
    fn object_sizes_and_alignments_exact() {
        assert_eq!(object_size_and_align(OBJ_TCB, 0), (8192, 8192));
        assert_eq!(object_size_and_align(OBJ_ENDPOINT, 0), (16, 16));
        assert_eq!(object_size_and_align(OBJ_NOTIFICATION, 0), (16, 16));
        assert_eq!(object_size_and_align(OBJ_CNODE, 10), (1 << 15, 1 << 15));
        assert_eq!(object_size_and_align(OBJ_X86_4K, 0), (4096, 4096));
        assert_eq!(object_size_and_align(OBJ_X86_LARGE_PAGE, 0), (2 * 1024 * 1024, 2 * 1024 * 1024));
        assert_eq!(object_size_and_align(OBJ_UNTYPED, 21), (2 * 1024 * 1024, 2 * 1024 * 1024));
    }

    #[test]
    fn aligned_untyped_offset_handles_alignment_and_overflow() {
        assert_eq!(aligned_untyped_offset(0, 4096, 65536, 4096), Some((0, 4096)));
        assert_eq!(aligned_untyped_offset(16, 4096, 65536, 4096), Some((4096, 8192)));
        assert_eq!(aligned_untyped_offset(61440, 4096, 65536, 8192), None);
        assert_eq!(aligned_untyped_offset(0, 3, 65536, 4096), None);
    }

    #[test]
    fn init_pool_sorts_largest_ram_untyped_first_and_filters_small_and_device() {
        let _guard = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Test-only zero-initialized BootInfo fixture containing no live kernel pointers.
        let mut bi = unsafe { core::mem::zeroed::<BootInfo>() };
        bi.untyped = SlotRegion { start: 100, end: 104 };
        // [0]: 64 KiB RAM
        bi.untyped_list[0] = UntypedDesc { paddr: 0x10_0000, size_bits: 16, is_device: 0, _padding: [0; 6] };
        // [1]: 4 MiB device mem (must be excluded from RAM pool)
        bi.untyped_list[1] = UntypedDesc { paddr: 0x8000_0000, size_bits: 22, is_device: 1, _padding: [0; 6] };
        // [2]: 16 KiB RAM (< 64 KiB, excluded)
        bi.untyped_list[2] = UntypedDesc { paddr: 0x20_0000, size_bits: 14, is_device: 0, _padding: [0; 6] };
        // [3]: 8 MiB RAM (largest -> index 0)
        bi.untyped_list[3] = UntypedDesc { paddr: 0x100_0000, size_bits: 23, is_device: 0, _padding: [0; 6] };

        init_pool(&bi, 256);
        assert_eq!(get_profile(), RamProfile::Standard);
        assert_eq!(get_primary_untyped(), 103);
        assert_eq!(get_total_bytes(), (1 << 23) + (1 << 16));
        assert_eq!(get_free_bytes(), (1 << 23) + (1 << 16));
    }

    #[test]
    fn snapshot_restore_reverts_watermarks_and_breakdown() {
        let _guard = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
        let mut bi = unsafe { core::mem::zeroed::<BootInfo>() };
        bi.untyped = SlotRegion { start: 200, end: 201 };
        bi.untyped_list[0] = UntypedDesc { paddr: 0x200_0000, size_bits: 22, is_device: 0, _padding: [0; 6] };
        init_pool(&bi, 1024);
        let snap = take_snapshot();
        // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
        unsafe {
            POOL.trackers[0].watermark = 4096 * 16;
            POOL.breakdown.pd_heaps_bytes = 2 * 1024 * 1024;
        }
        assert_eq!(get_used_bytes(), 2 * 1024 * 1024);
        restore_snapshot(&snap);
        assert_eq!(get_used_bytes(), 0);
        // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
        assert_eq!(unsafe { POOL.trackers[0].watermark }, 0);
    }

    #[test]
    fn scratch_ut_cap_atomic_roundtrip() {
        set_scratch_ut(0x5A5);
        assert_eq!(get_scratch_ut(), 0x5A5);
        set_scratch_ut(0);
        assert_eq!(get_scratch_ut(), 0);
    }

    #[test]
    fn try_alloc_skips_device_tracker() {
        let _guard = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut ipc = IpcBuffer {
            tag: 0,
            msg: [0; 120],
            user_data: 0,
            caps_or_badges: [0; 3],
            receive_cnode: 0,
            receive_index: 0,
            receive_depth: 0,
        };
        // SAFETY: Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn.
        unsafe {
            POOL.count = 1;
            POOL.trackers[0] = UntypedTracker {
                cap: 300,
                paddr: 0xF000_0000,
                size_bits: 20,
                size_bytes: 1 << 20,
                watermark: 0,
                is_device: true,
            };
            assert!(try_alloc_at(0, OBJ_X86_4K, 0, 2, 500, 1, 4096, 4096, MemCategory::KernelObjects, &mut ipc).is_none());
        }
    }

    #[test]
    fn untyped_tracker_empty_defaults_to_zero() {
        let t = UntypedTracker::empty();
        assert_eq!(t.cap, 0);
        assert_eq!(t.watermark, 0);
        assert!(!t.is_device);
    }

    #[test]
    fn zero_ram_pool_has_zero_primary_and_free() {
        let _guard = POOL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Test-only zero-initialized BootInfo fixture containing no live kernel pointers.
        let bi = unsafe { core::mem::zeroed::<BootInfo>() };
        init_pool(&bi, 0);
        assert_eq!(get_primary_untyped(), 0);
        assert_eq!(get_total_bytes(), 0);
        assert_eq!(get_free_bytes(), 0);
    }

    #[test]
    fn cnode_size_scales_with_radix_bits() {
        assert_eq!(object_size_and_align(OBJ_CNODE, 8).0, 8192);
        assert_eq!(object_size_and_align(OBJ_CNODE, 12).0, 131072);
    }

    #[test]
    fn large_page_requires_2m_alignment() {
        let (sz, al) = object_size_and_align(OBJ_X86_LARGE_PAGE, 0);
        assert_eq!(sz, 2 * 1024 * 1024);
        assert_eq!(al, 2 * 1024 * 1024);
        assert!(aligned_untyped_offset(4096, al, 4 * 1024 * 1024, sz).unwrap().0 == 2 * 1024 * 1024);
    }
}
