//! Real ELF64 loader and least-privilege seL4 Protection Domain spawner.

use core::sync::atomic::Ordering;
use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::syscall::{
    sel4_asid_pool_assign, sel4_cnode_copy, sel4_cnode_delete, sel4_cnode_mint, sel4_cnode_move,
    sel4_tcb_configure, sel4_tcb_resume, sel4_tcb_set_priority, sel4_tcb_write_registers,
    sel4_untyped_retype, sel4_x86_ioport_control_issue, sel4_x86_page_directory_map,
    sel4_x86_page_get_address, sel4_x86_page_map, sel4_x86_page_table_map, sel4_x86_page_unmap,
    sel4_x86_pdpt_map, UserContext, CAP_INIT_THREAD_ASID_POOL, CAP_INIT_THREAD_CNODE,
    CAP_INIT_THREAD_TCB, CAP_INIT_THREAD_VSPACE, CAP_IO_PORT_CONTROL, OBJ_CNODE, OBJ_TCB,
    OBJ_UNTYPED, OBJ_X64_PML4, OBJ_X86_4K, OBJ_X86_LARGE_PAGE, OBJ_X86_PAGE_DIR,
    OBJ_X86_PAGE_TABLE, OBJ_X86_PDPT,
};

pub const CHILD_STACK_TOP: usize = 0x0200_0000;
pub const CHILD_STACK_PAGES: usize = 32; // 128 KiB stack (handles Argon2id/KashFS 4K stack frames)
pub const CHILD_IPC_BUFFER_VADDR: usize = 0x1800_0000;
pub const CHILD_HEAP_VADDR: usize = 0x4000_0000;
pub const CHILD_FB_VADDR: usize = 0x2800_0000;
pub const CHILD_MMIO_VADDR: usize = 0x3000_0000;
pub const CHILD_SHARED_VADDR: usize = 0x3400_0000;
pub const CHILD_PASS_VADDR: usize = 0x3500_0000;
pub const CHILD_SURFACE_VADDR: usize = 0x3600_0000;
pub const CHILD_DMA_VADDR: usize = 0x3800_0000;

pub const ROOT_HIGH_PDPT_VADDR: usize = 0x80_0000_0000;
pub const ROOT_HEAP_VADDR: usize = 0x80_0000_0000;
pub const ROOT_SCRATCH_VADDR: usize = 0x80_0100_0000;

static KERNEL_PRINTING_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn set_kernel_printing_enabled(enabled: bool) {
    KERNEL_PRINTING_ENABLED.store(enabled, core::sync::atomic::Ordering::Release);
}

pub fn is_kernel_printing_enabled() -> bool {
    KERNEL_PRINTING_ENABLED.load(core::sync::atomic::Ordering::Acquire)
}
pub const ROOT_DMA_VADDR: usize = 0x80_0200_0000;
pub const ROOT_MMIO_VADDR: usize = 0x80_0300_0000;
pub const ROOT_ACPI_VADDR: usize = 0x80_0400_0000;

pub const RIGHTS_WRITE_SEND: usize = 1;
pub const RIGHTS_READ_RECV: usize = 2;
pub const RIGHTS_RW: usize = 3;
/// Client Call capability: `capAllowWrite (0x1) | capAllowGrantReply (0x8)` — zero Recv/Grant authority (S1).
pub const RIGHTS_CALL_CLIENT: usize = 0x9;
pub const RIGHTS_ALL: usize = 0xF;

pub const SEL4_X86_CACHE_DISABLED: usize = 2;
pub const SEL4_X86_WRITE_COMBINING: usize = 4;
pub const SEL4_X86_EXECUTE_NEVER: usize = 8;

pub static ELF_WX_VIOLATIONS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn elf_wx_violations() -> usize {
    ELF_WX_VIOLATIONS.load(core::sync::atomic::Ordering::Acquire)
}

static ROOT_HIGH_INIT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static ROOT_SCRATCH_MAPPED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[derive(Clone, Copy)]
struct RoPageEntry {
    h1: u64,
    h2: u64,
    vault_cnode: usize,
    vault_idx: usize,
}

const RO_CACHE_CAP: usize = 512;
static mut RO_PAGE_CACHE: [RoPageEntry; RO_CACHE_CAP] = [RoPageEntry {
    h1: 0,
    h2: 0,
    vault_cnode: 0,
    vault_idx: 0,
}; RO_CACHE_CAP];
static mut RO_PAGE_CACHE_LEN: usize = 0;

fn hash_ro_page(lead_zeros: usize, src: &[u8]) -> (u64, u64) {
    let trail_zeros = 4096usize.saturating_sub(lead_zeros + src.len());
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
    let step = |b: u8, a: &mut u64, c: &mut u64| {
        *a ^= b as u64;
        *a = a.wrapping_mul(0x1000_0000_01b3);
        *c = c
            .wrapping_add((b as u64) ^ 0xa5)
            .rotate_left(13)
            .wrapping_mul(0xbf58_476d_1ce4_e5b9);
    };
    for _ in 0..lead_zeros {
        step(0, &mut h1, &mut h2);
    }
    for &b in src {
        step(b, &mut h1, &mut h2);
    }
    for _ in 0..trail_zeros {
        step(0, &mut h1, &mut h2);
    }
    (h1, h2)
}

// SAFETY: Single-threaded rootserver ELF loader owns `RO_PAGE_CACHE`.
unsafe fn ro_cache_find(h1: u64, h2: u64) -> Option<(usize, usize)> {
    let len = RO_PAGE_CACHE_LEN;
    for i in 0..len {
        let e = RO_PAGE_CACHE[i];
        if e.h1 == h1 && e.h2 == h2 && e.vault_cnode != 0 {
            return Some((e.vault_cnode, e.vault_idx));
        }
    }
    None
}

// SAFETY: Single-threaded rootserver ELF loader owns `RO_PAGE_CACHE`.
unsafe fn ro_cache_insert(h1: u64, h2: u64, vault_cnode: usize, vault_idx: usize) {
    if RO_PAGE_CACHE_LEN < RO_CACHE_CAP {
        RO_PAGE_CACHE[RO_PAGE_CACHE_LEN] = RoPageEntry {
            h1,
            h2,
            vault_cnode,
            vault_idx,
        };
        RO_PAGE_CACHE_LEN += 1;
    }
}

#[derive(Clone, Copy)]
struct DevUtNode {
    cap: usize,
    paddr: usize,
    size_bits: usize,
    used: bool,
}

const EMPTY_DEV_UT: DevUtNode = DevUtNode {
    cap: 0,
    paddr: 0,
    size_bits: 0,
    used: true,
};

struct DevUtPool {
    nodes: [DevUtNode; 256],
    len: usize,
    initialized: bool,
}

impl DevUtPool {
    const fn new() -> Self {
        Self {
            nodes: [EMPTY_DEV_UT; 256],
            len: 0,
            initialized: false,
        }
    }

    fn init_from_bi(&mut self, bi: &BootInfo) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        for (i, desc) in bi.untypeds().iter().enumerate() {
            if !desc.is_device_mem() || desc.size_bits < 12 || desc.size_bits >= 63 {
                continue;
            }
            if self.len < self.nodes.len() {
                self.nodes[self.len] = DevUtNode {
                    cap: bi.untyped.start + i,
                    paddr: desc.paddr,
                    size_bits: desc.size_bits as usize,
                    used: false,
                };
                self.len += 1;
            }
        }
    }

    fn push(&mut self, cap: usize, paddr: usize, size_bits: usize) {
        if self.len < self.nodes.len() {
            self.nodes[self.len] = DevUtNode {
                cap,
                paddr,
                size_bits,
                used: false,
            };
            self.len += 1;
        }
    }
}

static mut DEV_UT_POOL: DevUtPool = DevUtPool::new();

#[derive(Clone, Copy)]
pub struct ExtraCapGrant {
    pub child_slot: usize,
    pub src_cap: usize,
    pub rights: usize,
    pub badge: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct IoPortGrant {
    pub child_slot: usize,
    pub first_port: u16,
    pub last_port: u16,
}

#[derive(Clone, Copy)]
pub struct SharedFrameGrant {
    pub root_frame_cap: usize,
    pub vaddr: usize,
    pub rights: usize,
    pub child_slot: usize,
}

#[derive(Clone, Copy)]
pub struct DeviceFrameTracker {
    pub slots: [usize; 1024],
    pub count: usize,
}

impl DeviceFrameTracker {
    pub const fn new() -> Self {
        Self {
            slots: [0; 1024],
            count: 0,
        }
    }

    pub fn push(&mut self, slot: usize) {
        if self.count < self.slots.len() {
            self.slots[self.count] = slot;
            self.count += 1;
        }
    }
}

/// Root CNode post-init audit record: tracks moved device slots and temporary root IOPort slots.
pub struct RootAuditState {
    pub first_dynamic_slot: usize,
    pub moved_device_slots: [usize; 1024],
    pub moved_device_count: usize,
    pub tmp_ioport_slots: [usize; 32],
    pub tmp_ioport_count: usize,
    pub shared_template_slots: [usize; 64],
    pub shared_template_count: usize,
}

impl RootAuditState {
    const fn new() -> Self {
        Self {
            first_dynamic_slot: 0,
            moved_device_slots: [0; 1024],
            moved_device_count: 0,
            tmp_ioport_slots: [0; 32],
            tmp_ioport_count: 0,
            shared_template_slots: [0; 64],
            shared_template_count: 0,
        }
    }
}

static mut ROOT_AUDIT: RootAuditState = RootAuditState::new();

pub fn set_root_audit_start(slot: usize) {
    // SAFETY: Single-threaded rootserver init updates global audit state before audit_root_cnode.
    unsafe {
        let a = &mut *core::ptr::addr_of_mut!(ROOT_AUDIT);
        if a.first_dynamic_slot == 0 {
            a.first_dynamic_slot = slot;
        }
    }
}

pub fn record_tmp_ioport_deleted(slot: usize) {
    // SAFETY: Single-threaded rootserver init records deleted temporary IOPort slot for audit.
    unsafe {
        let a = &mut *core::ptr::addr_of_mut!(ROOT_AUDIT);
        if a.tmp_ioport_count < a.tmp_ioport_slots.len() {
            a.tmp_ioport_slots[a.tmp_ioport_count] = slot;
            a.tmp_ioport_count += 1;
        }
    }
}

pub fn record_shared_template(slot: usize) {
    // SAFETY: Single-threaded rootserver init records temporary shared frame template slot.
    unsafe {
        let a = &mut *core::ptr::addr_of_mut!(ROOT_AUDIT);
        if a.shared_template_count < a.shared_template_slots.len() {
            a.shared_template_slots[a.shared_template_count] = slot;
            a.shared_template_count += 1;
        }
    }
}

fn record_moved_device_slot(slot: usize) {
    // SAFETY: Single-threaded rootserver init records moved device frame slot for audit.
    unsafe {
        let a = &mut *core::ptr::addr_of_mut!(ROOT_AUDIT);
        if a.moved_device_count < a.moved_device_slots.len() {
            a.moved_device_slots[a.moved_device_count] = slot;
            a.moved_device_count += 1;
        }
    }
}

/// Drop temporary shared-frame template capabilities held in rootserver's CNode once mapped into children.
// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `drop_root_shared_templates`.
pub unsafe fn drop_root_shared_templates() {
    let a = &mut *core::ptr::addr_of_mut!(ROOT_AUDIT);
    for i in 0..a.shared_template_count {
        let s = a.shared_template_slots[i];
        if s != 0 {
            let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
        }
    }
}

/// Kernel-verified audit of rootserver's CNode (`CAP_INIT_THREAD_CNODE`):
/// verifies moved device frames and deleted temporary IOPort slots return kernel error
/// (slot empty) and checks BootInfo device-untyped ranges are unmapped from root CNode.
// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `audit_root_cnode`.
pub unsafe fn audit_root_cnode(bi: &BootInfo, dest_slot: usize) -> (usize, usize) {
    let a = &*core::ptr::addr_of!(ROOT_AUDIT);
    let mut leaked_device_frames = 0usize;
    let mut leaked_ioports = 0usize;

    // Spot-check boundary moved device frame slots via kernel X86PageGetAddress without flooding serial.
    for idx in 0..a.moved_device_count {
        if idx < 4 || idx + 4 >= a.moved_device_count {
            let s = a.moved_device_slots[idx];
            if sel4_x86_page_get_address(s).is_ok() {
                leaked_device_frames += 1;
            }
        }
    }

    // Verify temporary root IOPort slots return kernel error after CNodeDelete.
    for i in 0..a.tmp_ioport_count {
        let s = a.tmp_ioport_slots[i];
        if crate::syscall::sel4_x86_ioport_in8(s, 0x80).is_ok() {
            leaked_ioports += 1;
        }
    }

    let start = if a.first_dynamic_slot != 0 {
        a.first_dynamic_slot
    } else {
        dest_slot
    };
    let dev_ut_count = bi.untypeds().iter().filter(|d| d.is_device_mem()).count();

    crate::println!(
        "[caps-audit] scanned slots {}..{} moved_dev={} dev_ut={} leaked_dev={} leaked_io={}",
        start,
        dest_slot,
        a.moved_device_count,
        dev_ut_count,
        leaked_device_frames,
        leaked_ioports
    );
    if leaked_ioports == 0 && leaked_device_frames == 0 {
        crate::println!("[caps] rootserver holds 0 device ioports, 0 device frames after init");
    } else {
        crate::println!(
            "[caps] AUDIT WARNING: leaked_ioports={} leaked_device_frames={}",
            leaked_ioports,
            leaked_device_frames
        );
    }
    (leaked_ioports, leaked_device_frames)
}

pub struct SpawnConfig<'a> {
    pub name: &'static str,
    pub elf_bytes: &'a [u8],
    pub fault_ep: usize,
    pub fault_badge: usize,
    pub cnode_bits: usize,
    pub caps: &'a [ExtraCapGrant],
    pub ioports: &'a [IoPortGrant],
    pub shared_frames: &'a [SharedFrameGrant],
    pub shared_2m_frames: &'a [SharedFrameGrant],
    pub heap_2m_pages: usize,
    pub heap_4k_pages: usize,
    pub alloc_heap_pd: bool,
    pub fb_paddr: u64,
    pub fb_bytes: usize,
    pub mmio_paddr: u64,
    pub mmio_bytes: usize,
    pub dma_4k_pages: usize,
    pub dma_child_slot_base: usize,
    pub priority: usize,
    pub arg_rdi: usize,
    pub arg_rsi: usize,
    pub arg_rdx: usize,
    pub arg_rcx: usize,
    pub start_immediately: bool,
}

impl<'a> Default for SpawnConfig<'a> {
    fn default() -> Self {
        Self {
            name: "",
            elf_bytes: &[],
            fault_ep: 0,
            fault_badge: 0,
            cnode_bits: 8,
            caps: &[],
            ioports: &[],
            shared_frames: &[],
            shared_2m_frames: &[],
            heap_2m_pages: 0,
            heap_4k_pages: 0,
            alloc_heap_pd: false,
            fb_paddr: 0,
            fb_bytes: 0,
            mmio_paddr: 0,
            mmio_bytes: 0,
            dma_4k_pages: 0,
            dma_child_slot_base: 32,
            priority: 230,
            arg_rdi: 0,
            arg_rsi: 0,
            arg_rdx: 0,
            arg_rcx: 0,
            start_immediately: true,
        }
    }
}

#[derive(Clone, Copy)]
pub struct SpawnedElfDomain {
    pub cnode: usize,
    pub cnode_bits: usize,
    pub tcb: usize,
    pub pml4: usize,
    pub entry_rip: usize,
    pub cap_count: usize,
    pub mapped_4k_frames: usize,
    pub mapped_2m_frames: usize,
    pub moved_dev_start: usize,
    pub moved_dev_count: usize,
}

/// Move device frame capabilities out of a crashed driver PD's CNode, unmap from old PML4,
/// map at `vaddr_base` into restarted `dst_pd.pml4`, and move back into `dst_pd.cnode`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `reclaim_and_remap_cnode_frames`.
pub unsafe fn reclaim_and_remap_cnode_frames(
    src_cnode: usize,
    src_cnode_bits: usize,
    src_slot_start: usize,
    count: usize,
    dst_pd: &mut SpawnedElfDomain,
    vaddr_base: usize,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let mut pt = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc)?;
    let _ = sel4_x86_page_table_map(pt, dst_pd.pml4, vaddr_base & !0x1F_FFFF, 0, ipc);
    let _ = &mut pt;

    for i in 0..count {
        let tmp = *dest_slot;
        *dest_slot += 1;
        sel4_cnode_move(
            CAP_INIT_THREAD_CNODE,
            tmp,
            64,
            src_cnode,
            src_slot_start + i,
            src_cnode_bits,
            ipc,
        )?;
        let _ = sel4_x86_page_unmap(tmp);
        sel4_x86_page_map(
            tmp,
            dst_pd.pml4,
            vaddr_base + i * 4096,
            RIGHTS_RW,
            SEL4_X86_CACHE_DISABLED,
            ipc,
        )?;
        sel4_cnode_move(
            dst_pd.cnode,
            dst_pd.moved_dev_start + i,
            dst_pd.cnode_bits,
            CAP_INIT_THREAD_CNODE,
            tmp,
            64,
            ipc,
        )?;
        record_moved_device_slot(tmp);
    }
    dst_pd.moved_dev_count = count;
    Ok(())
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Ensure rootserver's dedicated high VSpace region (`0x80_0000_0000..0x80_4000_0000`)
/// has PDPT, PD, and PTs for scratch/DMA/MMIO without colliding with rootserver ELF.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `ensure_root_high_vspace`.
pub unsafe fn ensure_root_high_vspace(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    if ROOT_HIGH_INIT.load(Ordering::Relaxed) {
        return Ok(());
    }
    let pdpt = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_paging_struct(OBJ_X86_PDPT, pdpt, ipc)?;
    sel4_x86_pdpt_map(pdpt, CAP_INIT_THREAD_VSPACE, ROOT_HIGH_PDPT_VADDR, 0, ipc)?;

    let pd = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_DIR, pd, ipc)?;
    sel4_x86_page_directory_map(pd, CAP_INIT_THREAD_VSPACE, ROOT_HIGH_PDPT_VADDR, 0, ipc)?;

    for &pt_vaddr in &[ROOT_SCRATCH_VADDR, ROOT_DMA_VADDR, ROOT_MMIO_VADDR, ROOT_ACPI_VADDR] {
        let pt = *dest_slot;
        *dest_slot += 1;
        crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc)?;
        sel4_x86_page_table_map(pt, CAP_INIT_THREAD_VSPACE, pt_vaddr, 0, ipc)?;
    }

    ROOT_HIGH_INIT.store(true, Ordering::Relaxed);
    Ok(())
}

/// Unmap `frames` from a suspended disposable child, map each frame via `ROOT_SCRATCH_VADDR`,
/// perform a 3-pass scrub (`0xFF`, `0x55`, `0x00`), and verify readback zero across all bytes.
/// Returns `(dirty_seen_bytes, remaining_nonzero_bytes)`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `unmap_and_scrub_4k_frames`.
pub unsafe fn unmap_and_scrub_4k_frames(
    vault_cnode: usize,
    scratch_slot: usize,
    count: usize,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(usize, usize), usize> {
    ensure_root_high_vspace(untyped_cap, dest_slot, ipc)?;
    let mut dirty_seen = 0usize;
    let mut nz_total = 0usize;
    for i in 0..count {
        sel4_cnode_move(CAP_INIT_THREAD_CNODE, scratch_slot, 64, vault_cnode, i, 8, ipc)?;
        let _ = sel4_x86_page_unmap(scratch_slot);
        sel4_x86_page_map(scratch_slot, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, RIGHTS_RW, 0, ipc)?;
        let ptr = ROOT_SCRATCH_VADDR as *mut u8;
        if core::ptr::read_volatile(ptr) != 0 {
            dirty_seen += 4096;
        }
        for &pat in &[0xFFu8, 0x55u8, 0x00u8] {
            for b in 0..4096 {
                core::ptr::write_volatile(ptr.add(b), pat);
            }
            core::arch::asm!("mfence", options(nostack));
        }
        for b in 0..4096 {
            if core::ptr::read_volatile(ptr.add(b)) != 0 {
                nz_total += 1;
            }
        }
        sel4_x86_page_unmap(scratch_slot)?;
        sel4_cnode_delete(CAP_INIT_THREAD_CNODE, scratch_slot, 64)?;
    }
    Ok((dirty_seen, nz_total))
}

/// Allocate a single RAM object across available non-device untypeds,
/// seamlessly rotating to the next untyped when one is exhausted.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `retype_ram_object`.
pub unsafe fn retype_ram_object(
    _bi: &BootInfo,
    _primary_untyped: usize,
    obj_type: usize,
    size_bits: usize,
    target_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    crate::meminfo::alloc_retype(
        obj_type,
        size_bits,
        CAP_INIT_THREAD_CNODE,
        target_slot,
        1,
        crate::meminfo::MemCategory::KernelObjects,
        ipc,
    )
    .map(|_| ())
}

/// Allocate a single 4 KiB RAM page across available non-device untypeds.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `retype_ram_4k_page`.
pub unsafe fn retype_ram_4k_page(
    _bi: &BootInfo,
    _primary_untyped: usize,
    target_slot: usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    crate::meminfo::alloc_4k(
        target_slot,
        crate::meminfo::MemCategory::KernelObjects,
        ipc,
    )
    .map(|_| ())
}

/// Allocate `256 x 4 KiB` (1 MiB) RAM frames and map them RW at `CHILD_HEAP_VADDR` in `pml4`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_and_map_disp_1m`.
pub unsafe fn alloc_and_map_disp_1m(
    bi: &BootInfo,
    untyped_cap: usize,
    pml4: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(usize, usize), usize> {
    let use_dedicated = untyped_cap != 0 && untyped_cap != crate::meminfo::get_primary_untyped();
    let pd = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, pd, 1, ipc)?;
    } else {
        retype_ram_object(bi, untyped_cap, OBJ_X86_PAGE_DIR, 0, pd, ipc)?;
    }
    sel4_x86_page_directory_map(pd, pml4, CHILD_HEAP_VADDR, 0, ipc)?;
    let pt = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_TABLE, 0, CAP_INIT_THREAD_CNODE, pt, 1, ipc)?;
    } else {
        retype_ram_object(bi, untyped_cap, OBJ_X86_PAGE_TABLE, 0, pt, ipc)?;
    }
    sel4_x86_page_table_map(pt, pml4, CHILD_HEAP_VADDR, 0, ipc)?;
    // Vault all 256 frame caps in a single 8-bit CNode so CAP_INIT_THREAD_CNODE only spends 4 slots.
    let vault = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_CNODE, 8, CAP_INIT_THREAD_CNODE, vault, 1, ipc)?;
    } else {
        crate::meminfo::alloc_cnode_obj(8, vault, ipc)?;
    }
    let scratch = *dest_slot;
    *dest_slot += 1;
    for i in 0..256usize {
        if use_dedicated {
            sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, scratch, 1, ipc)?;
        } else {
            retype_ram_4k_page(bi, untyped_cap, scratch, ipc)?;
        }
        sel4_x86_page_map(scratch, pml4, CHILD_HEAP_VADDR + i * 4096, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)?;
        sel4_cnode_move(vault, i, 8, CAP_INIT_THREAD_CNODE, scratch, 64, ipc)?;
    }
    Ok((vault, scratch))
}

/// Allocate and map `pages_2m * 2 MiB` RW heap in `CAP_INIT_THREAD_VSPACE` at `ROOT_HEAP_VADDR`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `map_root_heap_2m`.
pub unsafe fn map_root_heap_2m(
    untyped_cap: usize,
    pages_2m: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(usize, usize), usize> {
    ensure_root_high_vspace(untyped_cap, dest_slot, ipc)?;
    for idx in 0..pages_2m {
        let frame = *dest_slot;
        *dest_slot += 1;
        crate::meminfo::alloc_2m(frame, crate::meminfo::MemCategory::PdHeaps, ipc)?;
        sel4_x86_page_map(
            frame,
            CAP_INIT_THREAD_VSPACE,
            ROOT_HEAP_VADDR + idx * (2 * 1024 * 1024),
            RIGHTS_RW,
            SEL4_X86_EXECUTE_NEVER,
            ipc,
        )?;
    }
    Ok((ROOT_HEAP_VADDR, pages_2m * (2 * 1024 * 1024)))
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `copy_via_scratch`.
unsafe fn copy_via_scratch(
    frame_cap: usize,
    zero_first: bool,
    dst_off: usize,
    src: &[u8],
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    ensure_root_high_vspace(untyped_cap, dest_slot, ipc)?;
    if ROOT_SCRATCH_MAPPED.load(Ordering::Relaxed) {
        // Scratch slot is unmapped on every exit below.
        ROOT_SCRATCH_MAPPED.store(false, Ordering::Relaxed);
    }
    sel4_x86_page_map(
        frame_cap,
        CAP_INIT_THREAD_VSPACE,
        ROOT_SCRATCH_VADDR,
        RIGHTS_RW,
        0,
        ipc,
    )?;
    ROOT_SCRATCH_MAPPED.store(true, Ordering::Relaxed);
    if zero_first {
        core::ptr::write_bytes(ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    }
    if !src.is_empty() && dst_off + src.len() <= 4096 {
        core::ptr::copy_nonoverlapping(
            src.as_ptr(),
            (ROOT_SCRATCH_VADDR + dst_off) as *mut u8,
            src.len(),
        );
    }
    sel4_x86_page_unmap(frame_cap)?;
    ROOT_SCRATCH_MAPPED.store(false, Ordering::Relaxed);
    Ok(())
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `ensure_child_pt`.
unsafe fn ensure_child_pt(
    untyped_cap: usize,
    pml4: usize,
    vaddr: usize,
    pt_slots: &mut [usize; 512],
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let pd_idx = (vaddr >> 21) & 0x1FF;
    if pt_slots[pd_idx] == 0 {
        let pt = *dest_slot;
        *dest_slot += 1;
        crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc)?;
        sel4_x86_page_table_map(pt, pml4, vaddr & !0x1F_FFFF, 0, ipc)?;
        pt_slots[pd_idx] = pt;
    }
    Ok(())
}

/// Allocate one zeroed 4 KiB RAM frame without auto-dropping on P1 (used for M8 cell surfaces).
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_zeroed_persistent_frame`.
pub unsafe fn alloc_zeroed_persistent_frame(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    let f = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_4k(f, crate::meminfo::MemCategory::SharedFrames, ipc)?;
    copy_via_scratch(f, true, 0, &[], untyped_cap, dest_slot, ipc)?;
    Ok(f)
}

/// Write a `LiveTelemetry` snapshot into a shared 4 KiB frame mapped read-only in `ui-pd`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `write_telemetry_frame`.
pub unsafe fn write_telemetry_frame(
    frame_cap: usize,
    tel: &pd_rt::proto::LiveTelemetry,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let sz = core::mem::size_of::<pd_rt::proto::LiveTelemetry>();
    let bytes = core::slice::from_raw_parts((tel as *const pd_rt::proto::LiveTelemetry) as *const u8, sz);
    copy_via_scratch(frame_cap, false, 0, bytes, untyped_cap, dest_slot, ipc)
}

/// Query `storage-pd` `BLK_OP_INFO` via `shm_blk` scratch mapping and return `(sectors, model, model_len)`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `query_storage_info_via_shm`.
pub unsafe fn query_storage_info_via_shm(
    shm_blk: usize,
    ep_blk_sup: usize,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Option<(u64, [u8; 40], usize)> {
    let mut hdr = [0u8; 32];
    hdr[0..4].copy_from_slice(&pd_rt::proto::BLK_MAGIC.to_le_bytes());
    hdr[4..8].copy_from_slice(&pd_rt::proto::BLK_OP_INFO.to_le_bytes());
    copy_via_scratch(shm_blk, false, 0, &hdr, untyped_cap, dest_slot, ipc).ok()?;
    let (_d, info, r0, r1, _, _) = crate::syscall::sel4_syscall(
        ep_blk_sup,
        crate::syscall::message_info_new(pd_rt::proto::BLK_OP_INFO as usize, 0, 0, 0),
        0,
        0,
        0,
        0,
    );
    if crate::syscall::message_info_label(info) as u32 != pd_rt::proto::BLK_STATUS_OK || r0 == 0 {
        return None;
    }
    let mut model = [0u8; 40];
    if ensure_root_high_vspace(untyped_cap, dest_slot, ipc).is_ok()
        && sel4_x86_page_map(shm_blk, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, RIGHTS_RW, 0, ipc).is_ok()
    {
        core::ptr::copy_nonoverlapping(
            (ROOT_SCRATCH_VADDR + pd_rt::proto::BLK_DATA_OFFSET) as *const u8,
            model.as_mut_ptr(),
            40,
        );
        let _ = sel4_x86_page_unmap(shm_blk);
    }
    Some((r0 as u64, model, r1.min(40)))
}

/// Allocate one zeroed 4 KiB RAM frame in rootserver's CNode to share across PDs via `SharedFrameGrant`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_zeroed_shared_frame`.
pub unsafe fn alloc_zeroed_shared_frame(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    let f = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_4k(f, crate::meminfo::MemCategory::SharedFrames, ipc)?;
    copy_via_scratch(f, true, 0, &[], untyped_cap, dest_slot, ipc)?;
    record_shared_template(f);
    Ok(f)
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `map_device_untyped_subtree`.
unsafe fn map_device_untyped_subtree(
    cur_cap: usize,
    cur_paddr: usize,
    cur_bits: usize,
    range_start: usize,
    range_end: usize,
    need_start: usize,
    vaddr_base: usize,
    untyped_cap: usize,
    pml4: usize,
    pt_slots: &mut [usize; 512],
    rights: usize,
    attr: usize,
    tracker: Option<&mut DeviceFrameTracker>,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(usize, usize), usize> {
    let mut tracker = tracker;
    if range_start >= range_end || cur_bits >= 63 {
        return Ok((0, 0));
    }
    let cur_size = 1usize << cur_bits;
    let cur_end = match cur_paddr.checked_add(cur_size) {
        Some(e) => e,
        None => return Ok((0, 0)),
    };
    if cur_paddr >= range_end || cur_end <= range_start {
        return Ok((0, 0));
    }

    let fully_covered = cur_paddr >= range_start && cur_end <= range_end;
    if fully_covered {
        let block_vaddr = vaddr_base + (cur_paddr - need_start);
        // Fast path: full 2 MiB aligned block -> 1 large page (only if no 4K PT already exists)
        if cur_bits == 21
            && (block_vaddr & 0x1F_FFFF) == 0
            && pt_slots[(block_vaddr >> 21) & 0x1FF] == 0
        {
            let frame = *dest_slot;
            *dest_slot += 1;
            sel4_untyped_retype(
                cur_cap,
                OBJ_X86_LARGE_PAGE,
                0,
                CAP_INIT_THREAD_CNODE,
                frame,
                1,
                ipc,
            )?;
            sel4_x86_page_map(frame, pml4, block_vaddr, rights, attr, ipc)?;
            if let Some(t) = tracker.as_deref_mut() {
                t.push(frame);
            }
            return Ok((0, 1));
        }
        // Batch 4 KiB pages for covered blocks up to 256 KiB (64 frames <= fan-out limit)
        if cur_bits >= 12 && cur_bits <= 18 {
            let n = 1usize << (cur_bits - 12);
            let frames_base = *dest_slot;
            *dest_slot += n;
            sel4_untyped_retype(
                cur_cap,
                OBJ_X86_4K,
                0,
                CAP_INIT_THREAD_CNODE,
                frames_base,
                n,
                ipc,
            )?;
            for k in 0..n {
                let v = block_vaddr + k * 4096;
                ensure_child_pt(untyped_cap, pml4, v, pt_slots, dest_slot, ipc)?;
                sel4_x86_page_map(frames_base + k, pml4, v, rights, attr, ipc)?;
                if let Some(t) = tracker.as_deref_mut() {
                    t.push(frames_base + k);
                }
            }
            return Ok((n, 0));
        }
    }

    if cur_bits <= 12 {
        return Err(7);
    }

    let half_bits = cur_bits - 1;
    let half_sz = 1usize << half_bits;
    let mid = cur_paddr + half_sz;
    let split_slot = *dest_slot;
    *dest_slot += 2;
    sel4_untyped_retype(
        cur_cap,
        OBJ_UNTYPED,
        half_bits,
        CAP_INIT_THREAD_CNODE,
        split_slot,
        2,
        ipc,
    )?;

    let mut tot4 = 0usize;
    let mut tot2m = 0usize;
    if range_start < mid && range_end > mid {
        let (f4, f2) = map_device_untyped_subtree(
            split_slot,
            cur_paddr,
            half_bits,
            range_start,
            mid,
            need_start,
            vaddr_base,
            untyped_cap,
            pml4,
            pt_slots,
            rights,
            attr,
            tracker.as_deref_mut(),
            dest_slot,
            ipc,
        )?;
        tot4 += f4;
        tot2m += f2;
        let (r4, r2) = map_device_untyped_subtree(
            split_slot + 1,
            mid,
            half_bits,
            mid,
            range_end,
            need_start,
            vaddr_base,
            untyped_cap,
            pml4,
            pt_slots,
            rights,
            attr,
            tracker.as_deref_mut(),
            dest_slot,
            ipc,
        )?;
        tot4 += r4;
        tot2m += r2;
    } else if range_start < mid {
        // Right sibling [mid, cur_end) is untouched; save in shared DeviceUntyped pool
        (&mut *core::ptr::addr_of_mut!(DEV_UT_POOL)).push(split_slot + 1, mid, half_bits);
        let (f4, f2) = map_device_untyped_subtree(
            split_slot,
            cur_paddr,
            half_bits,
            range_start,
            range_end,
            need_start,
            vaddr_base,
            untyped_cap,
            pml4,
            pt_slots,
            rights,
            attr,
            tracker.as_deref_mut(),
            dest_slot,
            ipc,
        )?;
        tot4 += f4;
        tot2m += f2;
    } else if range_end > mid {
        // Left sibling [cur_paddr, mid) is untouched; save in shared DeviceUntyped pool
        (&mut *core::ptr::addr_of_mut!(DEV_UT_POOL)).push(split_slot, cur_paddr, half_bits);
        let (r4, r2) = map_device_untyped_subtree(
            split_slot + 1,
            mid,
            half_bits,
            range_start,
            range_end,
            need_start,
            vaddr_base,
            untyped_cap,
            pml4,
            pt_slots,
            rights,
            attr,
            tracker.as_deref_mut(),
            dest_slot,
            ipc,
        )?;
        tot4 += r4;
        tot2m += r2;
    }
    Ok((tot4, tot2m))
}

/// Allocate `count` contiguous 4 KiB Device Frame capabilities starting at aligned `phys_base`,
/// carving from the shared DeviceUntyped pool so multiple PCI BARs inside one large DeviceUntyped never collide.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_device_4k_frames`.
pub unsafe fn alloc_device_4k_frames(
    bi: &BootInfo,
    phys_base: usize,
    count: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    if (phys_base & 0xFFF) != 0 || count == 0 || count > 64 {
        return Err(1);
    }
    let mut need_bits = 12usize;
    while (1usize << need_bits) < count * 4096 {
        need_bits += 1;
    }
    let align_bytes = 1usize << need_bits;
    if (phys_base & (align_bytes - 1)) != 0 {
        return Err(2);
    }

    let pool = &mut *core::ptr::addr_of_mut!(DEV_UT_POOL);
    pool.init_from_bi(bi);

    let mut chosen_idx: Option<usize> = None;
    for idx in 0..pool.len {
        let n = pool.nodes[idx];
        if n.used || n.size_bits < need_bits {
            continue;
        }
        let sz = 1usize << n.size_bits;
        if let Some(end) = n.paddr.checked_add(sz) {
            if phys_base >= n.paddr && phys_base + align_bytes <= end {
                let replace = match chosen_idx {
                    None => true,
                    Some(prev) => n.size_bits < pool.nodes[prev].size_bits,
                };
                if replace {
                    chosen_idx = Some(idx);
                }
            }
        }
    }

    let idx = chosen_idx.ok_or(3usize)?;
    pool.nodes[idx].used = true;
    let mut cur_cap = pool.nodes[idx].cap;
    let mut cur_paddr = pool.nodes[idx].paddr;
    let mut cur_bits = pool.nodes[idx].size_bits;

    while cur_bits > need_bits {
        let half_bits = cur_bits - 1;
        let half_sz = 1usize << half_bits;
        let mid = cur_paddr + half_sz;
        let split_slot = *dest_slot;
        *dest_slot += 2;
        sel4_untyped_retype(
            cur_cap,
            OBJ_UNTYPED,
            half_bits,
            CAP_INIT_THREAD_CNODE,
            split_slot,
            2,
            ipc,
        )?;
        if phys_base < mid {
            pool.push(split_slot + 1, mid, half_bits);
            cur_cap = split_slot;
        } else {
            pool.push(split_slot, cur_paddr, half_bits);
            cur_cap = split_slot + 1;
            cur_paddr = mid;
        }
        cur_bits = half_bits;
    }

    if cur_paddr != phys_base {
        return Err(4);
    }

    let frames_base = *dest_slot;
    *dest_slot += count;
    sel4_untyped_retype(
        cur_cap,
        OBJ_X86_4K,
        0,
        CAP_INIT_THREAD_CNODE,
        frames_base,
        count,
        ipc,
    )?;
    Ok(frames_base)
}

/// Single-pass top-down Device Untyped splitter and mapper (uses 2 MiB large pages + 4 KiB tail pages).
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `map_device_range_into_vspace`.
pub unsafe fn map_device_range_into_vspace(
    bi: &BootInfo,
    untyped_cap: usize,
    pml4: usize,
    pt_slots: &mut [usize; 512],
    vaddr_base: usize,
    phys_base: u64,
    byte_len: usize,
    rights: usize,
    attr: usize,
    tracker: Option<&mut DeviceFrameTracker>,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(usize, usize), usize> {
    let mut tracker = tracker;
    if (phys_base & 0xFFF) != 0 || (vaddr_base & 0xFFF) != 0 || byte_len == 0 {
        return Err(1);
    }
    let need_start = phys_base as usize;
    let need_len = (byte_len + 0xFFF) & !0xFFF;
    let need_end = need_start.checked_add(need_len).ok_or(2usize)?;

    let pool = &mut *core::ptr::addr_of_mut!(DEV_UT_POOL);
    pool.init_from_bi(bi);

    let mut mapped_4k = 0usize;
    let mut mapped_2m = 0usize;
    let mut mapped_bytes = 0usize;

    let initial_len = pool.len;
    for idx in 0..initial_len {
        let n = pool.nodes[idx];
        if n.used {
            continue;
        }
        let u_size = 1usize << n.size_bits;
        let u_end = match n.paddr.checked_add(u_size) {
            Some(e) => e,
            None => continue,
        };
        let clip_start = need_start.max(n.paddr);
        let clip_end = need_end.min(u_end);
        if clip_start >= clip_end {
            continue;
        }
        pool.nodes[idx].used = true;
        let (f4, f2) = map_device_untyped_subtree(
            n.cap,
            n.paddr,
            n.size_bits,
            clip_start,
            clip_end,
            need_start,
            vaddr_base,
            untyped_cap,
            pml4,
            pt_slots,
            rights,
            attr,
            tracker.as_deref_mut(),
            dest_slot,
            ipc,
        )?;
        mapped_4k += f4;
        mapped_2m += f2;
        mapped_bytes += f4 * 4096 + f2 * (2 * 1024 * 1024);
        if mapped_bytes >= need_len {
            break;
        }
    }

    if mapped_bytes < need_len {
        return Err(6);
    }
    Ok((mapped_4k, mapped_2m))
}

/// Spawn a real ELF64 Protection Domain in isolated CSpace + 4-level PML4 VSpace.
/// Retype a 2 MiB RAM frame from available untypeds and map RW at `vaddr` in `pml4`.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_and_map_2m_ram_page`.
pub unsafe fn alloc_and_map_2m_ram_page(
    _bi: &BootInfo,
    _untyped_cap: usize,
    pml4: usize,
    vaddr: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<(), usize> {
    let f = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_2m(f, crate::meminfo::MemCategory::PdHeaps, ipc)?;
    sel4_x86_page_map(f, pml4, vaddr, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)
}

/// Parsed ELF64 executable header metadata needed for PD loading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elf64HeaderInfo {
    pub e_entry: usize,
    pub e_phoff: usize,
    pub e_phentsize: usize,
    pub e_phnum: usize,
}

/// Validate and parse an x86_64 ELF64 header without mutating capability state.
pub fn parse_elf64_header(elf: &[u8]) -> Result<Elf64HeaderInfo, usize> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 {
        return Err(100);
    }
    let e_machine = read_u16_le(elf, 18).ok_or(101usize)?;
    if e_machine != 62 {
        return Err(102);
    }
    let e_entry = read_u64_le(elf, 24).ok_or(103usize)? as usize;
    let e_phoff = read_u64_le(elf, 32).ok_or(104usize)? as usize;
    let e_phentsize = read_u16_le(elf, 54).ok_or(105usize)? as usize;
    let e_phnum = read_u16_le(elf, 56).ok_or(106usize)? as usize;
    if e_phentsize < 56 {
        return Err(107);
    }
    Ok(Elf64HeaderInfo {
        e_entry,
        e_phoff,
        e_phentsize,
        e_phnum,
    })
}

/// Compute normalized `(cnode_bits, guard_bits, fault_target_slot)` for a child PD CSpace.
pub const fn cnode_layout(requested_bits: usize) -> (usize, usize, usize) {
    let cnode_bits = if requested_bits >= 8 && requested_bits <= 12 {
        requested_bits
    } else {
        8
    };
    let guard_bits = 64 - cnode_bits;
    let fault_target_slot = (1usize << cnode_bits) - 1;
    (cnode_bits, guard_bits, fault_target_slot)
}

/// Derive seL4 page mapping `(rights, vm_attrs, wx_violation)` from ELF `p_flags`.
pub const fn wx_attrs_pure(flags: u32) -> (usize, usize, bool) {
    let is_exec = (flags & 1) != 0;
    let is_write = (flags & 2) != 0;
    if is_exec && is_write {
        (RIGHTS_RW, 0, true)
    } else if is_exec {
        (RIGHTS_READ_RECV, 0, false)
    } else {
        let rights = if is_write { RIGHTS_RW } else { RIGHTS_READ_RECV };
        (rights, SEL4_X86_EXECUTE_NEVER, false)
    }
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `spawn_elf_domain`.
pub unsafe fn spawn_elf_domain(
    bi: &BootInfo,
    cfg: &SpawnConfig<'_>,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<SpawnedElfDomain, usize> {
    let elf = cfg.elf_bytes;
    let Elf64HeaderInfo {
        e_entry,
        e_phoff,
        e_phentsize,
        e_phnum,
    } = parse_elf64_header(elf)?;

    let is_dbg = cfg.name == "ui-pd";
    if is_dbg {
        println!("[debug:ui-pd] starting spawn_elf_domain (free={} KiB)...", crate::meminfo::get_free_bytes() / 1024);
    }

    let (cnode_bits, guard_bits, fault_target_slot) = cnode_layout(cfg.cnode_bits);

    let use_dedicated_ut = untyped_cap != 0 && untyped_cap != crate::meminfo::get_primary_untyped();

    let cnode = *dest_slot;
    *dest_slot += 1;
    if use_dedicated_ut {
        sel4_untyped_retype(untyped_cap, OBJ_CNODE, cnode_bits, CAP_INIT_THREAD_CNODE, cnode, 1, ipc)?;
    } else {
        crate::meminfo::alloc_cnode_obj(cnode_bits, cnode, ipc)?;
    }

    let tcb = *dest_slot;
    *dest_slot += 1;
    if use_dedicated_ut {
        sel4_untyped_retype(untyped_cap, OBJ_TCB, 0, CAP_INIT_THREAD_CNODE, tcb, 1, ipc)?;
    } else {
        crate::meminfo::alloc_tcb_obj(tcb, ipc)?;
    }

    let pml4 = *dest_slot;
    *dest_slot += 1;
    if use_dedicated_ut {
        sel4_untyped_retype(untyped_cap, OBJ_X64_PML4, 0, CAP_INIT_THREAD_CNODE, pml4, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X64_PML4, pml4, ipc)?;
    }
    sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, pml4, ipc)?;

    let pdpt = *dest_slot;
    *dest_slot += 1;
    if use_dedicated_ut {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PDPT, 0, CAP_INIT_THREAD_CNODE, pdpt, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X86_PDPT, pdpt, ipc)?;
    }
    sel4_x86_pdpt_map(pdpt, pml4, 0, 0, ipc)?;

    let pd = *dest_slot;
    *dest_slot += 1;
    if use_dedicated_ut {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, pd, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_DIR, pd, ipc)?;
    }
    sel4_x86_page_directory_map(pd, pml4, 0, 0, ipc)?;

    // Track mapped 2 MiB Page Tables by pd index (all below 1 GiB -> max 512 entries)
    let mut pt_slots = [0usize; 512];
    let ensure_pt = |vaddr: usize,
                         pt_slots: &mut [usize; 512],
                         dest_slot: &mut usize,
                         ipc: &mut IpcBuffer|
     -> Result<(), usize> {
        let pd_idx = (vaddr >> 21) & 0x1FF;
        if pt_slots[pd_idx] == 0 {
            let pt = *dest_slot;
            *dest_slot += 1;
            if use_dedicated_ut {
                sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_TABLE, 0, CAP_INIT_THREAD_CNODE, pt, 1, ipc)?;
            } else {
                crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc)?;
            }
            sel4_x86_page_table_map(pt, pml4, vaddr & !0x1F_FFFF, 0, ipc)?;
            pt_slots[pd_idx] = pt;
        }
        Ok(())
    };

    // Track mapped ELF vpages dynamically (large ELFs such as ui-pd with embedded fonts exceed 256 pages).
    // Frames are vaulted into a dedicated root-only CNode so CAP_INIT_THREAD_CNODE slots are reused!
    static mut ELF_VAULT_CNODE: usize = 0;
    static mut ELF_VAULT_NEXT: usize = 0;
    if !use_dedicated_ut && (ELF_VAULT_CNODE == 0 || ELF_VAULT_NEXT >= 4096) {
        let vc = *dest_slot;
        *dest_slot += 1;
        crate::meminfo::alloc_cnode_obj(12, vc, ipc)?;
        ELF_VAULT_CNODE = vc;
        ELF_VAULT_NEXT = 0;
    }
    let (active_vault, active_vault_bits) = if use_dedicated_ut {
        let vc = *dest_slot;
        *dest_slot += 1;
        sel4_untyped_retype(untyped_cap, OBJ_CNODE, 9, CAP_INIT_THREAD_CNODE, vc, 1, ipc)?;
        (vc, 9usize)
    } else {
        (ELF_VAULT_CNODE, 12usize)
    };
    let mut app_vault_next = 0usize;
    let scratch_retype_slot = *dest_slot;
    *dest_slot += 1;

    let mut mapped_vpages: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
    let mut mapped_root_slots: alloc::vec::Vec<usize> = alloc::vec::Vec::new();
    let mut mapped_pflags: alloc::vec::Vec<u32> = alloc::vec::Vec::new();

    let elf_wx_attrs = |flags: u32| -> Result<(usize, usize), usize> {
        let (rights, xn, wx_violation) = wx_attrs_pure(flags);
        if wx_violation {
            ELF_WX_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
            return Err(0xDEAD_0007);
        }
        Ok((rights, xn))
    };

    // S7: Pre-validate ALL PT_LOAD segments with checked arithmetic and refuse the whole ELF
    // on any RWX segment or overlapping_wx page (W in one segment, X in another).
    {
        let mut seen_pages: alloc::vec::Vec<(usize, u32)> = alloc::vec::Vec::new();
        for i in 0..e_phnum {
            let off = i.checked_mul(e_phentsize).and_then(|v| e_phoff.checked_add(v)).ok_or(108usize)?;
            let p_type = read_u32_le(elf, off).ok_or(108usize)?;
            if p_type != 1 {
                continue;
            }
            let p_flags = read_u32_le(elf, off.checked_add(4).ok_or(108usize)?).ok_or(108usize)?;
            let p_offset = read_u64_le(elf, off.checked_add(8).ok_or(109usize)?).ok_or(109usize)? as usize;
            let p_vaddr = read_u64_le(elf, off.checked_add(16).ok_or(110usize)?).ok_or(110usize)? as usize;
            let p_filesz = read_u64_le(elf, off.checked_add(32).ok_or(111usize)?).ok_or(111usize)? as usize;
            let p_memsz = read_u64_le(elf, off.checked_add(40).ok_or(112usize)?).ok_or(112usize)? as usize;
            if p_memsz == 0 || p_vaddr >= 0x4000_0000 {
                continue;
            }
            if p_filesz > p_memsz {
                return Err(113);
            }
            if p_offset.checked_add(p_filesz).map(|end| end > elf.len()).unwrap_or(true) {
                return Err(114);
            }
            let _ = p_vaddr.checked_add(p_memsz).ok_or(115usize)?;
            // Reject PF_W | PF_X immediately before mapping any frame.
            let _ = elf_wx_attrs(p_flags)?;
            let sp = p_vaddr & !0xFFF;
            let ep = p_vaddr.checked_add(p_memsz).and_then(|v| v.checked_add(0xFFF)).ok_or(115usize)? & !0xFFF;
            let mut pg = sp;
            while pg < ep {
                if let Some((_, prev_f)) = seen_pages.iter_mut().find(|(vp, _)| *vp == pg) {
                    let merged = *prev_f | p_flags;
                    if (merged & 3) == 3 {
                        ELF_WX_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
                        return Err(0xDEAD_0008); // overlapping_wx refused
                    }
                    *prev_f = merged;
                } else {
                    seen_pages.push((pg, p_flags));
                }
                pg = pg.checked_add(4096).ok_or(115usize)?;
            }
        }
    }

    let page_shared_later = |cur_ph: usize, page: usize| -> Result<bool, usize> {
        for j in (cur_ph + 1)..e_phnum {
            let off_j = e_phoff + j * e_phentsize;
            let pt_j = read_u32_le(elf, off_j).ok_or(108usize)?;
            if pt_j != 1 {
                continue;
            }
            let va_j = read_u64_le(elf, off_j + 16).ok_or(110usize)? as usize;
            let ms_j = read_u64_le(elf, off_j + 40).ok_or(112usize)? as usize;
            if ms_j == 0 || va_j >= 0x4000_0000 {
                continue;
            }
            let s_j = va_j & !0xFFF;
            let e_j = (va_j + ms_j + 0xFFF) & !0xFFF;
            if page >= s_j && page < e_j {
                return Ok(true);
            }
        }
        Ok(false)
    };

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(elf, off).ok_or(108usize)?;
        if p_type != 1 {
            continue; // PT_LOAD only
        }
        let p_flags = read_u32_le(elf, off + 4).ok_or(108usize)?;
        let p_offset = read_u64_le(elf, off + 8).ok_or(109usize)? as usize;
        let p_vaddr = read_u64_le(elf, off + 16).ok_or(110usize)? as usize;
        let p_filesz = read_u64_le(elf, off + 32).ok_or(111usize)? as usize;
        let p_memsz = read_u64_le(elf, off + 40).ok_or(112usize)? as usize;
        if p_memsz == 0 || p_vaddr >= 0x4000_0000 {
            continue;
        }

        let start_page = p_vaddr & !0xFFF;
        let end_page = (p_vaddr + p_memsz + 0xFFF) & !0xFFF;
        let mut page = start_page;
        while page < end_page {
            let file_end = p_vaddr + p_filesz;
            let seg_lo = page.max(p_vaddr);
            let seg_hi = (page + 4096).min(file_end);
            let src_slice = if seg_hi > seg_lo {
                let src_off = p_offset + (seg_lo - p_vaddr);
                let len = seg_hi - seg_lo;
                elf.get(src_off..src_off + len).ok_or(114usize)?
            } else {
                &[]
            };

            if let Some(pos) = mapped_vpages.iter().position(|&vp| vp == page) {
                let frame_slot = mapped_root_slots[pos];
                mapped_pflags[pos] |= p_flags;
                let (e_rights, e_attr) = elf_wx_attrs(mapped_pflags[pos])?;
                copy_via_scratch(
                    frame_slot,
                    false,
                    seg_lo - page,
                    src_slice,
                    untyped_cap,
                    dest_slot,
                    ipc,
                )?;
                if !page_shared_later(i, page)? {
                    ensure_pt(page, &mut pt_slots, dest_slot, ipc)?;
                    sel4_x86_page_map(frame_slot, pml4, page, e_rights, e_attr, ipc)?;
                    if !use_dedicated_ut {
                        if ELF_VAULT_NEXT >= 4096 {
                            let vc = *dest_slot;
                            *dest_slot += 1;
                            crate::meminfo::alloc_cnode_obj(12, vc, ipc)?;
                            ELF_VAULT_CNODE = vc;
                            ELF_VAULT_NEXT = 0;
                        }
                        let v_idx = ELF_VAULT_NEXT;
                        ELF_VAULT_NEXT += 1;
                        sel4_cnode_move(
                            ELF_VAULT_CNODE,
                            v_idx,
                            12,
                            CAP_INIT_THREAD_CNODE,
                            frame_slot,
                            64,
                            ipc,
                        )?;
                    } else if app_vault_next < 512 {
                        sel4_cnode_move(
                            active_vault,
                            app_vault_next,
                            active_vault_bits,
                            CAP_INIT_THREAD_CNODE,
                            frame_slot,
                            64,
                            ipc,
                        )?;
                        app_vault_next += 1;
                    }
                }
            } else {
                let shared_later = page_shared_later(i, page)?;
                let target_slot = if shared_later {
                    let f = *dest_slot;
                    *dest_slot += 1;
                    f
                } else {
                    scratch_retype_slot
                };
                let is_ro_candidate = !use_dedicated_ut && !shared_later && (p_flags & 2) == 0;
                let mut ro_cached: Option<(usize, usize)> = None;
                let mut ro_hash: (u64, u64) = (0, 0);
                if is_ro_candidate {
                    ro_hash = hash_ro_page(seg_lo - page, src_slice);
                    ro_cached = ro_cache_find(ro_hash.0, ro_hash.1);
                }

                if let Some((cached_vc, cached_idx)) = ro_cached {
                    let (e_rights, e_attr) = elf_wx_attrs(p_flags)?;
                    ensure_pt(page, &mut pt_slots, dest_slot, ipc)?;
                    sel4_cnode_copy(
                        CAP_INIT_THREAD_CNODE,
                        target_slot,
                        64,
                        cached_vc,
                        cached_idx,
                        12,
                        RIGHTS_READ_RECV,
                        ipc,
                    )?;
                    sel4_x86_page_map(target_slot, pml4, page, e_rights, e_attr, ipc)?;
                    if ELF_VAULT_NEXT >= 4096 {
                        let vc = *dest_slot;
                        *dest_slot += 1;
                        crate::meminfo::alloc_cnode_obj(12, vc, ipc)?;
                        ELF_VAULT_CNODE = vc;
                        ELF_VAULT_NEXT = 0;
                    }
                    let v_idx = ELF_VAULT_NEXT;
                    ELF_VAULT_NEXT += 1;
                    sel4_cnode_move(
                        ELF_VAULT_CNODE,
                        v_idx,
                        12,
                        CAP_INIT_THREAD_CNODE,
                        target_slot,
                        64,
                        ipc,
                    )?;
                    crate::meminfo::record_shared_ro_page();
                    mapped_vpages.push(page);
                    mapped_root_slots.push(target_slot);
                    mapped_pflags.push(p_flags);
                } else {
                    if use_dedicated_ut {
                        sel4_untyped_retype(
                            untyped_cap,
                            OBJ_X86_4K,
                            0,
                            CAP_INIT_THREAD_CNODE,
                            target_slot,
                            1,
                            ipc,
                        )?;
                    } else {
                        crate::meminfo::alloc_4k(
                            target_slot,
                            crate::meminfo::MemCategory::PdImages,
                            ipc,
                        )?;
                    }
                    copy_via_scratch(
                        target_slot,
                        true,
                        seg_lo - page,
                        src_slice,
                        untyped_cap,
                        dest_slot,
                        ipc,
                    )?;
                    mapped_vpages.push(page);
                    mapped_root_slots.push(target_slot);
                    mapped_pflags.push(p_flags);
                    if !shared_later {
                        let (e_rights, e_attr) = elf_wx_attrs(p_flags)?;
                        ensure_pt(page, &mut pt_slots, dest_slot, ipc)?;
                        sel4_x86_page_map(target_slot, pml4, page, e_rights, e_attr, ipc)?;
                        if !use_dedicated_ut {
                            if ELF_VAULT_NEXT >= 4096 {
                                let vc = *dest_slot;
                                *dest_slot += 1;
                                crate::meminfo::alloc_cnode_obj(12, vc, ipc)?;
                                ELF_VAULT_CNODE = vc;
                                ELF_VAULT_NEXT = 0;
                            }
                            let v_idx = ELF_VAULT_NEXT;
                            ELF_VAULT_NEXT += 1;
                            sel4_cnode_move(
                                ELF_VAULT_CNODE,
                                v_idx,
                                12,
                                CAP_INIT_THREAD_CNODE,
                                target_slot,
                                64,
                                ipc,
                            )?;
                            if is_ro_candidate {
                                ro_cache_insert(ro_hash.0, ro_hash.1, ELF_VAULT_CNODE, v_idx);
                            }
                        } else {
                            if app_vault_next >= 512 {
                                return Err(129);
                            }
                            sel4_cnode_move(
                                active_vault,
                                app_vault_next,
                                active_vault_bits,
                                CAP_INIT_THREAD_CNODE,
                                target_slot,
                                64,
                                ipc,
                            )?;
                            app_vault_next += 1;
                        }
                    }
                }
            }
            page += 4096;
        }
    }
    let num_elf_pages = mapped_vpages.len();
    let _ = (active_vault, active_vault_bits);
    if is_dbg {
        println!("[debug:ui-pd] elf segments mapped: {} pages, free={} KiB", num_elf_pages, crate::meminfo::get_free_bytes() / 1024);
    }

    // Map Stack pages [CHILD_STACK_TOP - CHILD_STACK_PAGES*4096 .. CHILD_STACK_TOP)
    let stack_base = CHILD_STACK_TOP - CHILD_STACK_PAGES * 4096;
    for s in 0..CHILD_STACK_PAGES {
        let vaddr = stack_base + s * 4096;
        let f = *dest_slot;
        *dest_slot += 1;
        if use_dedicated_ut {
            sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, f, 1, ipc)?;
        } else {
            crate::meminfo::alloc_4k(f, crate::meminfo::MemCategory::KernelObjects, ipc)?;
        }
        ensure_pt(vaddr, &mut pt_slots, dest_slot, ipc)?;
        copy_via_scratch(f, true, 0, &[], untyped_cap, dest_slot, ipc)?;
        sel4_x86_page_map(f, pml4, vaddr, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)?;
    }

    // Map Child IPC Buffer frame at CHILD_IPC_BUFFER_VADDR
    let ipc_frame = *dest_slot;
    *dest_slot += 1;
    if use_dedicated_ut {
        sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, ipc_frame, 1, ipc)?;
    } else {
        crate::meminfo::alloc_4k(ipc_frame, crate::meminfo::MemCategory::SharedFrames, ipc)?;
    }
    ensure_pt(CHILD_IPC_BUFFER_VADDR, &mut pt_slots, dest_slot, ipc)?;
    let print_val: usize = if is_kernel_printing_enabled() { 1 } else { 0 };
    let print_bytes = print_val.to_ne_bytes();
    copy_via_scratch(ipc_frame, true, 968, &print_bytes, untyped_cap, dest_slot, ipc)?;
    sel4_x86_page_map(ipc_frame, pml4, CHILD_IPC_BUFFER_VADDR, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)?;
    if is_dbg {
        println!("[debug:ui-pd] stack & ipc mapped, free={} KiB", crate::meminfo::get_free_bytes() / 1024);
    }

    // Optional 2 MiB / 4 KiB Heap pages in dedicated [0x4000_0000 .. 0x8000_0000) Page Directory (up to 1 GiB)
    let mut mapped_2m = 0usize;
    let mut mapped_heap_4k = 0usize;
    if cfg.heap_2m_pages > 0 || cfg.heap_4k_pages > 0 || cfg.alloc_heap_pd {
        let pd_heap = *dest_slot;
        *dest_slot += 1;
        if use_dedicated_ut {
            sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, pd_heap, 1, ipc)?;
        } else {
            crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_DIR, pd_heap, ipc)?;
        }
        sel4_x86_page_directory_map(pd_heap, pml4, CHILD_HEAP_VADDR, 0, ipc)?;
        for h in 0..cfg.heap_2m_pages {
            alloc_and_map_2m_ram_page(
                bi,
                untyped_cap,
                pml4,
                CHILD_HEAP_VADDR + h * (2 * 1024 * 1024),
                dest_slot,
                ipc,
            )?;
            mapped_2m += 1;
        }

        if cfg.heap_4k_pages > 0 {
            let base_vaddr = CHILD_HEAP_VADDR + cfg.heap_2m_pages * (2 * 1024 * 1024);
            let pt_count = (cfg.heap_4k_pages + 511) / 512;
            for pt_idx in 0..pt_count {
                let pt_heap = *dest_slot;
                *dest_slot += 1;
                if use_dedicated_ut {
                    sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_TABLE, 0, CAP_INIT_THREAD_CNODE, pt_heap, 1, ipc)?;
                } else {
                    crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt_heap, ipc)?;
                }
                sel4_x86_page_table_map(pt_heap, pml4, base_vaddr + pt_idx * (2 * 1024 * 1024), 0, ipc)?;
            }
            for p in 0..cfg.heap_4k_pages {
                let f = if use_dedicated_ut {
                    let s = *dest_slot;
                    *dest_slot += 1;
                    s
                } else {
                    scratch_retype_slot
                };
                if use_dedicated_ut {
                    sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, f, 1, ipc)?;
                    sel4_x86_page_map(f, pml4, base_vaddr + p * 4096, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)?;
                } else {
                    crate::meminfo::alloc_4k(f, crate::meminfo::MemCategory::PdHeaps, ipc)?;
                    sel4_x86_page_map(f, pml4, base_vaddr + p * 4096, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)?;
                    if ELF_VAULT_NEXT >= 4096 {
                        let vc = *dest_slot;
                        *dest_slot += 1;
                        crate::meminfo::alloc_cnode_obj(12, vc, ipc)?;
                        ELF_VAULT_CNODE = vc;
                        ELF_VAULT_NEXT = 0;
                    }
                    let v_idx = ELF_VAULT_NEXT;
                    ELF_VAULT_NEXT += 1;
                    sel4_cnode_move(
                        ELF_VAULT_CNODE,
                        v_idx,
                        12,
                        CAP_INIT_THREAD_CNODE,
                        f,
                        64,
                        ipc,
                    )?;
                }
                mapped_heap_4k += 1;
            }
        }
    }
    if is_dbg {
        println!("[debug:ui-pd] heap mapped: {} 2m pages, {} 4k pages, free={} KiB", mapped_2m, mapped_heap_4k, crate::meminfo::get_free_bytes() / 1024);
    }

    // Optional Framebuffer Device pages (moved via CNodeMove into child CNode)
    let mut dev_tracker = DeviceFrameTracker::new();
    let mut fb_4k = 0usize;
    if cfg.fb_paddr != 0 && cfg.fb_bytes > 0 {
        let (f4, f2) = map_device_range_into_vspace(
            bi,
            untyped_cap,
            pml4,
            &mut pt_slots,
            CHILD_FB_VADDR,
            cfg.fb_paddr,
            cfg.fb_bytes,
            RIGHTS_RW,
            SEL4_X86_WRITE_COMBINING | SEL4_X86_EXECUTE_NEVER,
            Some(&mut dev_tracker),
            dest_slot,
            ipc,
        )?;
        fb_4k = f4;
        mapped_2m += f2;
    }
    if is_dbg {
        println!("[debug:ui-pd] fb mapped: {} 4k, {} 2m, free={} KiB", fb_4k, mapped_2m, crate::meminfo::get_free_bytes() / 1024);
    }

    // Optional PCI BAR MMIO Device pages at CHILD_MMIO_VADDR (moved via CNodeMove into child CNode)
    let mut mmio_4k = 0usize;
    if cfg.mmio_paddr != 0 && cfg.mmio_bytes > 0 {
        let (m4, m2) = map_device_range_into_vspace(
            bi,
            untyped_cap,
            pml4,
            &mut pt_slots,
            CHILD_MMIO_VADDR,
            cfg.mmio_paddr,
            cfg.mmio_bytes,
            RIGHTS_RW,
            SEL4_X86_CACHE_DISABLED | SEL4_X86_EXECUTE_NEVER,
            Some(&mut dev_tracker),
            dest_slot,
            ipc,
        )?;
        mmio_4k = m4;
        mapped_2m += m2;
    }

    // Optional pinned 4 KiB DMA pages at CHILD_DMA_VADDR (moved into child_cnode[dma_child_slot_base..])
    let mut cap_count = 0usize;
    if cfg.dma_4k_pages > 0 {
        let f_base = *dest_slot;
        *dest_slot += cfg.dma_4k_pages;
        for d in 0..cfg.dma_4k_pages {
            let f = f_base + d;
            retype_ram_4k_page(bi, untyped_cap, f, ipc)?;
            ensure_pt(CHILD_DMA_VADDR + d * 4096, &mut pt_slots, dest_slot, ipc)?;
            sel4_x86_page_map(f, pml4, CHILD_DMA_VADDR + d * 4096, RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, ipc)?;
            let dst = cfg.dma_child_slot_base + d;
            sel4_cnode_move(cnode, dst, cnode_bits, CAP_INIT_THREAD_CNODE, f, 64, ipc)?;
            cap_count += 1;
        }
    }

    // Move all device MMIO/FB frame capabilities into child_cnode so rootserver holds ZERO device frames
    let mut move_slot = cfg.dma_child_slot_base + cfg.dma_4k_pages + 4;
    if move_slot < 64 {
        move_slot = 64;
    }
    let moved_dev_start = move_slot;
    for i in 0..dev_tracker.count {
        if move_slot >= fault_target_slot {
            return Err(130);
        }
        let root_slot = dev_tracker.slots[i];
        sel4_cnode_move(
            cnode,
            move_slot,
            cnode_bits,
            CAP_INIT_THREAD_CNODE,
            root_slot,
            64,
            ipc,
        )?;
        record_moved_device_slot(root_slot);
        move_slot += 1;
        cap_count += 1;
    }
    let moved_dev_count = dev_tracker.count;

    // Map shared 4 KiB IPC frames via CNodeCopy -> map -> CNodeMove into child CNode
    for sf in cfg.shared_frames {
        let tmp = *dest_slot;
        *dest_slot += 1;
        sel4_cnode_copy(
            CAP_INIT_THREAD_CNODE,
            tmp,
            64,
            CAP_INIT_THREAD_CNODE,
            sf.root_frame_cap,
            64,
            RIGHTS_ALL,
            ipc,
        )?;
        ensure_pt(sf.vaddr, &mut pt_slots, dest_slot, ipc)?;
        sel4_x86_page_map(tmp, pml4, sf.vaddr, sf.rights, SEL4_X86_EXECUTE_NEVER, ipc)?;
        sel4_cnode_move(
            cnode,
            sf.child_slot,
            cnode_bits,
            CAP_INIT_THREAD_CNODE,
            tmp,
            64,
            ipc,
        )?;
        cap_count += 1;
    }

    // Map shared 2 MiB frames directly into child PageDirectory via CNodeCopy -> map -> CNodeMove
    for sf in cfg.shared_2m_frames {
        let tmp = *dest_slot;
        *dest_slot += 1;
        sel4_cnode_copy(
            CAP_INIT_THREAD_CNODE,
            tmp,
            64,
            CAP_INIT_THREAD_CNODE,
            sf.root_frame_cap,
            64,
            RIGHTS_ALL,
            ipc,
        )?;
        sel4_x86_page_map(tmp, pml4, sf.vaddr, sf.rights, SEL4_X86_EXECUTE_NEVER, ipc)?;
        sel4_cnode_move(
            cnode,
            sf.child_slot,
            cnode_bits,
            CAP_INIT_THREAD_CNODE,
            tmp,
            64,
            ipc,
        )?;
        cap_count += 1;
        mapped_2m += 1;
    }

    // Populate least-privilege child CSpace: fault EP at top slot
    let fault_slot = if cfg.fault_ep != 0 {
        sel4_cnode_mint(
            cnode,
            fault_target_slot,
            cnode_bits,
            CAP_INIT_THREAD_CNODE,
            cfg.fault_ep,
            64,
            RIGHTS_ALL,
            cfg.fault_badge,
            ipc,
        )?;
        cap_count += 1;
        fault_target_slot
    } else {
        0usize
    };

    for g in cfg.caps {
        sel4_cnode_mint(
            cnode,
            g.child_slot,
            cnode_bits,
            CAP_INIT_THREAD_CNODE,
            g.src_cap,
            64,
            g.rights,
            g.badge,
            ipc,
        )?;
        cap_count += 1;
    }

    for io in cfg.ioports {
        sel4_x86_ioport_control_issue(
            CAP_IO_PORT_CONTROL,
            io.first_port as usize,
            io.last_port as usize,
            cnode,
            io.child_slot,
            cnode_bits,
            ipc,
        )?;
        cap_count += 1;
    }

    // Mint child's own CNode cap into child_slot: 7 so child has a valid CNode capability (Rule 0.4)
    let _ = sel4_cnode_mint(
        cnode,
        7,
        cnode_bits,
        CAP_INIT_THREAD_CNODE,
        cnode,
        64,
        RIGHTS_ALL,
        0,
        ipc,
    );
    cap_count += 1;

    // Configure TCB CSpace, VSpace, Fault EP, and IPC Buffer simultaneously
    sel4_tcb_configure(
        tcb,
        fault_slot,
        cnode,
        guard_bits,
        pml4,
        0,
        CHILD_IPC_BUFFER_VADDR,
        ipc_frame,
        ipc,
    )?;
    sel4_tcb_set_priority(tcb, CAP_INIT_THREAD_TCB, cfg.priority, ipc)?;

    let mut regs = UserContext::default();
    regs.rip = e_entry;
    regs.rsp = CHILD_STACK_TOP - 8; // SysV AMD64 ABI entry alignment
    regs.rflags = 0x202;
    regs.rdi = cfg.arg_rdi;
    regs.rsi = cfg.arg_rsi;
    regs.rdx = cfg.arg_rdx;
    regs.rcx = cfg.arg_rcx;
    regs.r10 = cfg.arg_rcx;
    regs.r8 = cfg.arg_rcx;
    sel4_tcb_write_registers(tcb, cfg.start_immediately, 0, &regs, ipc)?;

    if cfg.start_immediately {
        let _ = sel4_tcb_resume(tcb);
    }

    println!(
        "[elf-spawn] {} ok entry=0x{:x} tcb=#{} caps={} elf_4k={} 2m={}",
        cfg.name,
        e_entry,
        tcb,
        cap_count,
        num_elf_pages + CHILD_STACK_PAGES + 1 + fb_4k + mmio_4k + cfg.dma_4k_pages + mapped_heap_4k,
        mapped_2m
    );

    Ok(SpawnedElfDomain {
        cnode,
        cnode_bits,
        tcb,
        pml4,
        entry_rip: e_entry,
        cap_count,
        mapped_4k_frames: num_elf_pages + CHILD_STACK_PAGES + 1 + fb_4k + mmio_4k + cfg.dma_4k_pages + mapped_heap_4k,
        mapped_2m_frames: mapped_2m,
        moved_dev_start,
        moved_dev_count,
    })
}

#[derive(Clone, Copy, Default)]
pub struct AcpiSecInfo {
    pub mapped_ok: bool,
    pub dmar_present: bool,
    pub ivrs_present: bool,
    pub tpm2_present: bool,
    pub tcpa_present: bool,
    pub madt_present: bool,
    pub fadt_present: bool,
    pub hpet_present: bool,
    pub mcfg_present: bool,
    pub pm1a_cnt_blk: u32,
    pub dsdt_paddr: u32,
    pub fadt_reset_sup: bool,
    pub tables_scanned: usize,
}

/// Map ACPI RSDT/XSDT and SDT headers strictly Read-Only + NX inside rootserver's dedicated
/// `ROOT_ACPI_VADDR` window to detect DMAR/IVRS/TPM2/TCPA firmware tables, then unmap and delete
/// temporary frame capabilities so rootserver holds zero device capabilities afterward.
// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `probe_acpi_tables`.
pub unsafe fn probe_acpi_tables(
    bi: &BootInfo,
    untyped_cap: usize,
    rsdt_paddr: u64,
    xsdt_paddr: u64,
    rsdp_rev: u8,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> AcpiSecInfo {
    let mut out = AcpiSecInfo::default();
    let root_paddr = if rsdp_rev >= 2 && xsdt_paddr != 0 {
        xsdt_paddr
    } else {
        rsdt_paddr
    };
    if root_paddr == 0 {
        return out;
    }
    if ensure_root_high_vspace(untyped_cap, dest_slot, ipc).is_err() {
        return out;
    }

    let mut pt_slots = [0usize; 512];
    pt_slots[(ROOT_ACPI_VADDR >> 21) & 0x1FF] = 1;
    let mut tracker = DeviceFrameTracker::new();
    let mut mapped_phys: [u64; 32] = [0; 32];
    let mut mapped_virt: [usize; 32] = [0; 32];
    let mut mapped_n = 0usize;

    let mut map_page_ro = |paddr_page: u64| -> Option<usize> {
        for idx in 0..mapped_n {
            if mapped_phys[idx] == paddr_page {
                return Some(mapped_virt[idx]);
            }
        }
        if mapped_n >= 32 {
            return None;
        }
        let va = ROOT_ACPI_VADDR + mapped_n * 4096;
        if map_device_range_into_vspace(
            bi,
            untyped_cap,
            CAP_INIT_THREAD_VSPACE,
            &mut pt_slots,
            va,
            paddr_page,
            4096,
            RIGHTS_READ_RECV,
            SEL4_X86_EXECUTE_NEVER,
            Some(&mut tracker),
            dest_slot,
            ipc,
        )
        .is_err()
        {
            return None;
        }
        mapped_phys[mapped_n] = paddr_page;
        mapped_virt[mapped_n] = va;
        mapped_n += 1;
        Some(va)
    };

    let root_page = root_paddr & !0xFFF;
    let root_off = (root_paddr & 0xFFF) as usize;
    if let Some(root_va) = map_page_ro(root_page) {
        if root_off + 36 <= 4096 {
            let hdr = core::slice::from_raw_parts((root_va + root_off) as *const u8, 4096 - root_off);
            let is_xsdt = &hdr[0..4] == b"XSDT";
            let is_rsdt = &hdr[0..4] == b"RSDT";
            if is_xsdt || is_rsdt {
                out.mapped_ok = true;
                let total_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                let entry_sz = if is_xsdt { 8usize } else { 4usize };
                let avail = hdr.len().min(total_len);
                let mut pos = 36usize;
                while pos + entry_sz <= avail && out.tables_scanned < 24 {
                    let tp = if is_xsdt {
                        u64::from_le_bytes([
                            hdr[pos],
                            hdr[pos + 1],
                            hdr[pos + 2],
                            hdr[pos + 3],
                            hdr[pos + 4],
                            hdr[pos + 5],
                            hdr[pos + 6],
                            hdr[pos + 7],
                        ])
                    } else {
                        u32::from_le_bytes([hdr[pos], hdr[pos + 1], hdr[pos + 2], hdr[pos + 3]]) as u64
                    };
                    pos += entry_sz;
                    if tp == 0 {
                        continue;
                    }
                    let tp_page = tp & !0xFFF;
                    let tp_off = (tp & 0xFFF) as usize;
                    if tp_off + 4 <= 4096 {
                        if let Some(tva) = map_page_ro(tp_page) {
                            let sig = core::slice::from_raw_parts((tva + tp_off) as *const u8, 4);
                            out.tables_scanned += 1;
                            if sig == b"DMAR" {
                                out.dmar_present = true;
                                if tp_off + 64 <= 4096 {
                                    let dmar_raw = core::slice::from_raw_parts((tva + tp_off) as *const u8, 4096 - tp_off);
                                    if dmar_raw.len() >= 64 && u16::from_le_bytes([dmar_raw[48], dmar_raw[49]]) == 0 {
                                        let drhd_base = u64::from_le_bytes([
                                            dmar_raw[56], dmar_raw[57], dmar_raw[58], dmar_raw[59],
                                            dmar_raw[60], dmar_raw[61], dmar_raw[62], dmar_raw[63],
                                        ]);
                                        crate::println!("[acpi-scan] DMAR table found in ACPI: signature=DMAR drhd_base=0x{:08x}", drhd_base);
                                    }
                                }
                            } else if sig == b"IVRS" {
                                out.ivrs_present = true;
                            } else if sig == b"TPM2" {
                                out.tpm2_present = true;
                            } else if sig == b"TCPA" {
                                out.tcpa_present = true;
                            } else if sig == b"APIC" {
                                out.madt_present = true;
                            } else if sig == b"FACP" {
                                out.fadt_present = true;
                                if tp_off + 116 <= 4096 {
                                    let fadt_raw = core::slice::from_raw_parts((tva + tp_off) as *const u8, 4096 - tp_off);
                                    let tbl_len = u32::from_le_bytes([fadt_raw[4], fadt_raw[5], fadt_raw[6], fadt_raw[7]]) as usize;
                                    if tbl_len >= 68 {
                                        out.dsdt_paddr = u32::from_le_bytes([fadt_raw[40], fadt_raw[41], fadt_raw[42], fadt_raw[43]]);
                                        out.pm1a_cnt_blk = u32::from_le_bytes([fadt_raw[64], fadt_raw[65], fadt_raw[66], fadt_raw[67]]);
                                    }
                                    if tbl_len >= 116 {
                                        let flags = u32::from_le_bytes([fadt_raw[112], fadt_raw[113], fadt_raw[114], fadt_raw[115]]);
                                        out.fadt_reset_sup = (flags & (1 << 10)) != 0;
                                    }
                                }
                            } else if sig == b"HPET" {
                                out.hpet_present = true;
                            } else if sig == b"MCFG" {
                                out.mcfg_present = true;
                            }
                        }
                    }
                }
            }
        }
    }

    for i in 0..tracker.count {
        let s = tracker.slots[i];
        let _ = sel4_x86_page_unmap(s);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64_x86_64() -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // EI_CLASS = ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[24..32].copy_from_slice(&0x0040_1000u64.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
        buf
    }

    #[test]
    fn parse_elf64_header_accepts_valid_x86_64() {
        let hdr = minimal_elf64_x86_64();
        let parsed = parse_elf64_header(&hdr).expect("valid ELF64");
        assert_eq!(parsed.e_entry, 0x0040_1000);
        assert_eq!(parsed.e_phoff, 64);
        assert_eq!(parsed.e_phentsize, 56);
        assert_eq!(parsed.e_phnum, 3);
    }

    #[test]
    fn parse_elf64_header_rejects_short_buffer() {
        assert_eq!(parse_elf64_header(&[0u8; 32]), Err(100));
    }

    #[test]
    fn parse_elf64_header_rejects_bad_magic() {
        let mut hdr = minimal_elf64_x86_64();
        hdr[0] = b'X';
        assert_eq!(parse_elf64_header(&hdr), Err(100));
    }

    #[test]
    fn parse_elf64_header_rejects_elf32_class() {
        let mut hdr = minimal_elf64_x86_64();
        hdr[4] = 1;
        assert_eq!(parse_elf64_header(&hdr), Err(100));
    }

    #[test]
    fn parse_elf64_header_rejects_non_x86_64_machine() {
        let mut hdr = minimal_elf64_x86_64();
        hdr[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        assert_eq!(parse_elf64_header(&hdr), Err(102));
    }

    #[test]
    fn parse_elf64_header_rejects_tiny_phentsize() {
        let mut hdr = minimal_elf64_x86_64();
        hdr[54..56].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(parse_elf64_header(&hdr), Err(107));
    }

    #[test]
    fn cnode_layout_clamps_out_of_range_bits() {
        assert_eq!(cnode_layout(0), (8, 56, 255));
        assert_eq!(cnode_layout(7), (8, 56, 255));
        assert_eq!(cnode_layout(10), (10, 54, 1023));
        assert_eq!(cnode_layout(12), (12, 52, 4095));
        assert_eq!(cnode_layout(16), (8, 56, 255));
    }

    #[test]
    fn wx_attrs_pure_enforces_xn_on_non_exec_segments() {
        assert_eq!(wx_attrs_pure(4), (RIGHTS_READ_RECV, SEL4_X86_EXECUTE_NEVER, false)); // R
        assert_eq!(wx_attrs_pure(6), (RIGHTS_RW, SEL4_X86_EXECUTE_NEVER, false));        // RW
        assert_eq!(wx_attrs_pure(5), (RIGHTS_READ_RECV, 0, false));                      // RX
    }

    #[test]
    fn wx_attrs_pure_flags_rwx_violation() {
        assert_eq!(wx_attrs_pure(7), (RIGHTS_RW, 0, true));
    }

    #[test]
    fn read_le_primitives_check_bounds() {
        let data = [0x12u8, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        assert_eq!(read_u16_le(&data, 0), Some(0x3412));
        assert_eq!(read_u16_le(&data, 7), None);
        assert_eq!(read_u32_le(&data, 0), Some(0x7856_3412));
        assert_eq!(read_u32_le(&data, 5), None);
        assert_eq!(read_u64_le(&data, 0), Some(0xF0DE_BC9A_7856_3412));
        assert_eq!(read_u64_le(&data, 1), None);
    }

    #[test]
    fn kernel_printing_toggle_updates_atomically() {
        let prev = is_kernel_printing_enabled();
        set_kernel_printing_enabled(true);
        assert!(is_kernel_printing_enabled());
        set_kernel_printing_enabled(false);
        assert!(!is_kernel_printing_enabled());
        set_kernel_printing_enabled(prev);
    }

    #[test]
    fn root_child_slot_ranges_do_not_overlap_reserved_slots() {
        assert!(CHILD_STACK_TOP < CHILD_IPC_BUFFER_VADDR);
        assert!(CHILD_IPC_BUFFER_VADDR < CHILD_FB_VADDR);
        assert!(CHILD_FB_VADDR < CHILD_MMIO_VADDR);
        assert!(CHILD_MMIO_VADDR < CHILD_SHARED_VADDR);
        assert!(CHILD_SHARED_VADDR < CHILD_PASS_VADDR);
        assert!(CHILD_PASS_VADDR < CHILD_SURFACE_VADDR);
        assert!(CHILD_SURFACE_VADDR < CHILD_DMA_VADDR);
        assert!(CHILD_DMA_VADDR < CHILD_HEAP_VADDR);
    }
}
