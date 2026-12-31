//! KashOS Sandboxed Application Launcher & Live CNode Auditor (R13-3).
//!
//! Launches verified signed `.kapp` v2 bundles in per-window isolated 4 MiB seL4 Untyped
//! protection domains (`prio 224 < ui-pd prio 235`), shares ONLY one zeroed 2 MiB surface
//! frame between the app cell and `ui-pd`, revokes all kernel/RAM state cleanly on close,
//! mediates dynamic capability grants (`net:host`), and walks live kernel CNodes to produce
//! `capgraph.json` evidence.

use alloc::string::String;
use core::sync::atomic::{compiler_fence, Ordering};
use kash_app_abi::{AppIdKind, APP_SURFACE_VADDR, MAX_ACTIVE_APP_SLOTS, UI_APP_SURF_BASE, APP_SURF_SLOT_STRIDE};
use kash_kapp::{verify_kapp_bundle, KappError, KAPP_ROOT_PUBKEY};
use pd_rt::proto::*;
use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    alloc_zeroed_shared_frame, ensure_root_high_vspace, spawn_elf_domain, ExtraCapGrant,
    SharedFrameGrant, SpawnConfig, SpawnedElfDomain, RIGHTS_ALL, RIGHTS_CALL_CLIENT,
    RIGHTS_READ_RECV, RIGHTS_RW, RIGHTS_WRITE_SEND, SEL4_X86_EXECUTE_NEVER,
};
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_copy, sel4_cnode_delete, sel4_cnode_mint, sel4_cnode_revoke,
    sel4_send, sel4_tcb_resume, sel4_tcb_suspend, sel4_untyped_retype, sel4_x86_page_get_address,
    sel4_x86_page_map, sel4_x86_page_unmap, CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_VSPACE,
    OBJ_CNODE, OBJ_ENDPOINT, OBJ_X86_LARGE_PAGE, OBJ_X86_PAGE_TABLE,
};

const ROOT_SURFACE_SCRATCH_VADDR: usize = 0x80_0A00_0000;
const APP_UNTYPED_BITS_SMALL: usize = 22; // 4 MiB for minimal probe cells (hostile_app)
const APP_UNTYPED_BITS_FULL: usize = 23; // 8 MiB for full kash-ui-core app_host PDs (2M surf + 4M heap + 2M ELF/meta)
const APP_PRIORITY: usize = 220; // Strictly below ui-pd (prio 228) so apps cannot starve compositor (S8).
const APP_PRIORITY_FLOOR: usize = 212;
const CHILD_HEAP_VADDR: usize = 0x4000_0000;

/// Map signed manifest `cpu_share` (1..=100) to seL4 scheduling priority strictly `< ui-pd` (228) (S8).
#[inline]
pub fn effective_app_priority(cpu_share: u16) -> usize {
    let clamped = (cpu_share as usize).clamp(1, 100);
    let span = APP_PRIORITY - APP_PRIORITY_FLOOR;
    (APP_PRIORITY_FLOOR + (clamped * span) / 100).min(APP_PRIORITY)
}

#[derive(Clone, Copy)]
pub struct AppCellInstance {
    pub active: bool,
    pub slot_idx: usize,
    pub badge: usize,
    pub pid: u16,
    pub kind: Option<AppIdKind>,
    pub name: &'static str,
    pub ut_cap: usize,
    pub ut_bits: usize,
    pub surf_frame_cap: usize,
    pub ui_map_cap: usize,
    pub surf_paddr: usize,
    pub ep_coord: usize,
    pub dom: SpawnedElfDomain,
    pub has_refmon: bool,
    pub has_telem: bool,
    pub has_gw: bool,
    pub has_heap_2m: bool,
    pub unsigned_dev: bool,
    pub slot_range_start: usize,
    pub slot_range_end: usize,
}

impl AppCellInstance {
    const fn empty() -> Self {
        Self {
            active: false,
            slot_idx: 0,
            badge: 0,
            pid: 0,
            kind: None,
            name: "",
            ut_cap: 0,
            ut_bits: 0,
            surf_frame_cap: 0,
            ui_map_cap: 0,
            surf_paddr: 0,
            ep_coord: 0,
            dom: SpawnedElfDomain {
                cnode: 0,
                cnode_bits: 0,
                tcb: 0,
                pml4: 0,
                entry_rip: 0,
                cap_count: 0,
                mapped_4k_frames: 0,
                mapped_2m_frames: 0,
                moved_dev_start: 0,
                moved_dev_count: 0,
            },
            has_refmon: false,
            has_telem: false,
            has_gw: false,
            has_heap_2m: false,
            unsigned_dev: false,
            slot_range_start: 0,
            slot_range_end: 0,
        }
    }
}

pub struct LauncherState {
    pub initialized: bool,
    pub bi_addr: usize,
    pub root_ut: usize,
    pub dest_slot: usize,
    pub ui_pml4: usize,
    pub ui_cnode: usize,
    pub ui_cnode_bits: usize,
    pub ep_ui_root_tx: usize,
    pub vbe_ioport_cap: usize,
    pub mapped_fb_bytes: usize,
    pub ep_refmon: usize,
    pub ep_gw_ctl: usize,
    pub ep_ui: usize,
    pub ep_ui_ready: usize,
    pub shm_telemetry: usize,
    pub dev_mode: bool,
    pub base_tel: pd_rt::proto::LiveTelemetry,
    pub base_pd_count: usize,
    pub next_pid: u16,
    pub slots: [AppCellInstance; MAX_ACTIVE_APP_SLOTS],
    pub free_ut_pool: [(usize, usize); 16],
    pub free_ut_len: usize,
    pub free_slot_ranges: [(usize, usize); 32],
    pub free_slot_ranges_len: usize,
}

impl LauncherState {
    const fn new() -> Self {
        Self {
            initialized: false,
            bi_addr: 0,
            root_ut: 0,
            dest_slot: 0,
            ui_pml4: 0,
            ui_cnode: 0,
            ui_cnode_bits: 0,
            ep_ui_root_tx: 0,
            vbe_ioport_cap: 0,
            mapped_fb_bytes: 0,
            ep_refmon: 0,
            ep_gw_ctl: 0,
            ep_ui: 0,
            ep_ui_ready: 0,
            shm_telemetry: 0,
            dev_mode: false,
            base_tel: pd_rt::proto::LiveTelemetry::empty(),
            base_pd_count: 0,
            next_pid: 100,
            slots: [AppCellInstance::empty(); MAX_ACTIVE_APP_SLOTS],
            free_ut_pool: [(0usize, 0usize); 16],
            free_ut_len: 0,
            free_slot_ranges: [(0usize, 0usize); 32],
            free_slot_ranges_len: 0,
        }
    }
}

const APP_SLOT_STRIDE: usize = 64;

fn pop_slot_range(st: &mut LauncherState) -> (usize, usize, usize) {
    for i in 0..st.free_slot_ranges_len {
        let (s, e) = st.free_slot_ranges[i];
        if e.saturating_sub(s) >= APP_SLOT_STRIDE {
            st.free_slot_ranges_len -= 1;
            st.free_slot_ranges[i] = st.free_slot_ranges[st.free_slot_ranges_len];
            st.free_slot_ranges[st.free_slot_ranges_len] = (0, 0);
            return (s, e, s);
        }
    }
    let s = st.dest_slot;
    (s, 0, s)
}

fn return_slot_range(st: &mut LauncherState, start: usize, end: usize) {
    if end <= start {
        return;
    }
    if end == st.dest_slot {
        st.dest_slot = start;
        loop {
            let mut merged = false;
            let mut i = 0;
            while i < st.free_slot_ranges_len {
                if st.free_slot_ranges[i].1 == st.dest_slot {
                    st.dest_slot = st.free_slot_ranges[i].0;
                    st.free_slot_ranges_len -= 1;
                    st.free_slot_ranges[i] = st.free_slot_ranges[st.free_slot_ranges_len];
                    st.free_slot_ranges[st.free_slot_ranges_len] = (0, 0);
                    merged = true;
                    break;
                }
                i += 1;
            }
            if !merged {
                break;
            }
        }
        return;
    }
    if st.free_slot_ranges_len < st.free_slot_ranges.len() {
        st.free_slot_ranges[st.free_slot_ranges_len] = (start, end);
        st.free_slot_ranges_len += 1;
    }
}

static mut LAUNCHER: LauncherState = LauncherState::new();

/// Record `ui-pd` domain capabilities right after spawning `ui-pd` so app surfaces can be dynamically mapped.
pub fn register_ui_domain(pml4: usize, cnode: usize, cnode_bits: usize) {
    // SAFETY: Single-threaded rootserver initialization/event loop owns `LAUNCHER`.
    unsafe {
        let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
        st.ui_pml4 = pml4;
        st.ui_cnode = cnode;
        st.ui_cnode_bits = cnode_bits;
    }
}

/// Initialize the dynamic `.kapp` supervisor launcher before entering the rootserver event loop.
// SAFETY: Must be called once after `write_telemetry_snapshot` with valid BootInfo pointer and capability slots.
pub unsafe fn init_launcher(
    bi: &BootInfo,
    ep_refmon: usize,
    ep_gw_ctl: usize,
    ep_ui: usize,
    ep_ui_ready: usize,
    shm_telemetry: usize,
    root_ut: usize,
    dest_slot: &mut usize,
    base_tel: &pd_rt::proto::LiveTelemetry,
    base_pd_count: usize,
    ipc: &mut IpcBuffer,
) {
    // SAFETY: Ensure root scratch high PDPT/PD are allocated BEFORE app slot windows begin.
    let _ = unsafe { ensure_root_high_vspace(root_ut, dest_slot, ipc) };
    let tx_slot = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Mint badged Send cap to `ep_ui` (`BADGE_ROOT_TO_UI`) for launcher -> `ui-pd` notifications.
    let _ = unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            tx_slot,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_ui,
            64,
            RIGHTS_WRITE_SEND,
            BADGE_ROOT_TO_UI,
            ipc,
        )
    };
    // SAFETY: Single-threaded rootserver event loop state initialization.
    unsafe {
        let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
        st.bi_addr = bi as *const BootInfo as usize;
        st.root_ut = root_ut;
        st.dest_slot = *dest_slot;
        st.ep_ui_root_tx = tx_slot;
        st.ep_refmon = ep_refmon;
        st.ep_gw_ctl = ep_gw_ctl;
        st.ep_ui = ep_ui;
        st.ep_ui_ready = ep_ui_ready;
        st.shm_telemetry = shm_telemetry;
        st.base_tel = *base_tel;
        st.base_pd_count = base_pd_count;
        st.initialized = true;
    }
}

pub fn set_dev_mode(enabled: bool) {
    // SAFETY: Single-threaded rootserver event loop mutates `LAUNCHER.dev_mode`.
    unsafe {
        (*core::ptr::addr_of_mut!(LAUNCHER)).dev_mode = enabled;
    }
    crate::println!("[kapp-sup] Developer Mode unsigned .kapp policy: {}", if enabled { "ON" } else { "OFF" });
}

/// Reserve a fresh dynamic capability slot from the launcher's unified counter.
pub fn reserve_root_slot() -> usize {
    // SAFETY: Single-threaded rootserver event loop advances `LAUNCHER.dest_slot`.
    unsafe {
        let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
        let s = st.dest_slot;
        st.dest_slot += 1;
        s
    }
}

fn app_short_pd_name(kind: Option<AppIdKind>, app_id: &str) -> &'static str {
    match kind {
        Some(AppIdKind::Terminal) => "terminal-app",
        Some(AppIdKind::Files) => "files-app",
        Some(AppIdKind::Settings) => "settings-app",
        Some(AppIdKind::Browser) => "browser-app",
        Some(AppIdKind::Notes) => "notes-app",
        Some(AppIdKind::Calculator) => "calculator-app",
        Some(AppIdKind::Photos) => "photos-app",
        Some(AppIdKind::ActivityMonitor) => "monitor-app",
        Some(AppIdKind::About) => "about-app",
        None => {
            if app_id.contains("hostile") {
                "hostile-app"
            } else {
                "sandbox-app"
            }
        }
    }
}

/// Synchronize live active `.kapp` PDs into `LiveTelemetry` shared page (`TELEMETRY_VADDR`).
// SAFETY: Caller must be on the single-threaded rootserver event loop with valid mapped `IpcBuffer`.
pub unsafe fn sync_telemetry_pds(ipc: &mut IpcBuffer) {
    // SAFETY: Single-threaded rootserver event loop accesses `LAUNCHER`.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(LAUNCHER) };
    if !st.initialized || st.shm_telemetry == 0 {
        return;
    }
    let mut tel = st.base_tel;
    tel.seq = tel.seq.wrapping_add(1);
    let mut idx = st.base_pd_count.min(24);
    for slot in st.slots.iter() {
        if slot.active && idx < 24 {
            let mut e = pd_rt::proto::LivePdEntry::empty();
            e.pid = slot.pid;
            e.tier = 2;
            e.alive = 1;
            e.mem_kib = 4096;
            e.caps = slot.dom.cap_count as u16;
            let nb = slot.name.as_bytes();
            let nl = nb.len().min(20);
            e.name[..nl].copy_from_slice(&nb[..nl]);
            tel.pds[idx] = e;
            idx += 1;
        }
    }
    tel.pd_count = idx as u8;
    tel.ram_used_kib = (crate::meminfo::get_used_bytes() / 1024) as u32;
    tel.ram_free_kib = (crate::meminfo::get_free_bytes() / 1024) as u32;
    // SAFETY: Rootserver updates read-only telemetry shared frame via high scratch mapping.
    let _ = unsafe {
        crate::elf_spawn::write_telemetry_frame(
            st.shm_telemetry,
            &tel,
            st.root_ut,
            &mut st.dest_slot,
            ipc,
        )
    };
}

/// Update `LiveTelemetry.nic_link_up` when the Hardware Gate switches Network On/Off or Lockdown activates.
// SAFETY: Caller must be on the single-threaded rootserver event loop with valid mapped `IpcBuffer`.
pub unsafe fn set_telemetry_net_link(up: bool, ipc: &mut IpcBuffer) {
    // SAFETY: Single-threaded rootserver event loop accesses `LAUNCHER`.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(LAUNCHER) };
    st.base_tel.nic_link_up = if up && st.base_tel.nic_present != 0 { 1 } else { 0 };
    // SAFETY: Propagates updated `base_tel` immediately to `TELEMETRY_VADDR`.
    unsafe { sync_telemetry_pds(ipc) };
}

/// Map 2 MiB surface frame into `ROOT_SURFACE_SCRATCH_VADDR`, zero all bytes, and verify readback == 0.
// SAFETY: `frame_2m_cap` must be a valid `OBJ_X86_LARGE_PAGE` cap unmapped from root scratch.
unsafe fn zero_2m_surface_frame(
    frame_2m_cap: usize,
    root_ut: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    // SAFETY: Initializes root high VSpace PDPT/PD if not yet initialized.
    unsafe { ensure_root_high_vspace(root_ut, dest_slot, ipc)? };
    // SAFETY: Maps 2 MiB surface large page temporarily at dedicated root scratch 2 MiB slot.
    unsafe {
        sel4_x86_page_map(
            frame_2m_cap,
            CAP_INIT_THREAD_VSPACE,
            ROOT_SURFACE_SCRATCH_VADDR,
            RIGHTS_RW,
            SEL4_X86_EXECUTE_NEVER,
            ipc,
        )?
    };
    let ptr = ROOT_SURFACE_SCRATCH_VADDR as *mut u64;
    // SAFETY: Exclusive 2 MiB RW mapping covering `262144 * 8` bytes.
    unsafe {
        core::ptr::write_bytes(ptr, 0, 262_144);
        core::arch::asm!("mfence", options(nostack));
    }
    compiler_fence(Ordering::SeqCst);
    let mut nz = 0usize;
    for i in 0..262_144 {
        // SAFETY: Volatile read within 2 MiB mapped frame checking zeroization.
        if unsafe { core::ptr::read_volatile(ptr.add(i)) } != 0 {
            nz += 1;
        }
    }
    // SAFETY: Unmap temporary scratch mapping immediately after zeroization check.
    let _ = unsafe { sel4_x86_page_unmap(frame_2m_cap) };
    Ok(nz)
}

/// Launch a verified `.kapp` v2 bundle in its own 4 MiB isolated Untyped protection domain.
// SAFETY: Caller must execute from rootserver's main loop with valid `ipc`.
pub unsafe fn launch_kapp_bundle(
    badge: usize,
    bundle: &[u8],
    notify_ui: bool,
    ipc: &mut IpcBuffer,
) -> Result<usize, KappError> {
    // SAFETY: Single-threaded rootserver event loop accesses `LAUNCHER`.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(LAUNCHER) };
    if !st.initialized || st.ui_pml4 == 0 {
        return Err(KappError::Truncated);
    }

    // If app badge already active, return its slot cleanly.
    for (idx, s) in st.slots.iter().enumerate() {
        if s.active && s.badge == badge {
            if notify_ui && st.ep_ui_root_tx != 0 {
                // SAFETY: Notify `ui-pd` that app window slot is active.
                unsafe {
                    sel4_send(
                        st.ep_ui_root_tx,
                        message_info_new(UI_CMD_APP_LAUNCHED, 0, 0, 3),
                        badge,
                        idx,
                        if s.unsigned_dev { 1 } else { 0 },
                        0,
                    );
                }
            }
            return Ok(idx);
        }
    }

    let verified = match verify_kapp_bundle(bundle, &KAPP_ROOT_PUBKEY, st.dev_mode) {
        Ok(v) => v,
        Err(e) => {
            crate::println!("[kapp-sup] REFUSED bundle badge={}: {:?}", badge, e);
            if notify_ui && st.ep_ui_root_tx != 0 {
                // SAFETY: Notify `ui-pd` of refused bundle signature/hash.
                unsafe {
                    sel4_send(
                        st.ep_ui_root_tx,
                        message_info_new(UI_CMD_APP_LAUNCH_DENIED, 0, 0, 2),
                        badge,
                        e as usize,
                        0,
                        0,
                    );
                }
            }
            return Err(e);
        }
    };

    let Some(slot_idx) = st.slots.iter().position(|s| !s.active) else {
        crate::println!("[kapp-sup] REFUSED launch badge={}: all {} app slots busy", badge, MAX_ACTIVE_APP_SLOTS);
        return Err(KappError::Truncated);
    };

    let is_hostile_early = badge == BADGE_APP_HOSTILE;
    let mem_quota_kib = verified.manifest.mem_quota_kib;
    let cpu_share = verified.manifest.cpu_share;
    let effective_prio = effective_app_priority(cpu_share);
    let want_ut_bits = if is_hostile_early {
        APP_UNTYPED_BITS_SMALL
    } else if mem_quota_kib >= 8192 {
        APP_UNTYPED_BITS_FULL
    } else if mem_quota_kib >= 4096 {
        APP_UNTYPED_BITS_SMALL
    } else {
        crate::println!(
            "[kapp-sup] REFUSED launch badge={}: signed mem_quota_kib={} below 4096 KiB minimum",
            badge,
            mem_quota_kib
        );
        return Err(KappError::Truncated);
    };
    let want_ut_kib = 1u32 << (want_ut_bits - 10);
    if mem_quota_kib < want_ut_kib {
        crate::println!(
            "[kapp-sup] REFUSED launch badge={}: untyped {} KiB exceeds signed mem_quota_kib={}",
            badge,
            want_ut_kib,
            mem_quota_kib
        );
        return Err(KappError::Truncated);
    }
    let has_pooled_ut = (0..st.free_ut_len).any(|i| st.free_ut_pool[i].1 == want_ut_bits);
    let free_bytes = crate::meminfo::get_free_bytes();
    const MIN_FREE_LAUNCH_BYTES: usize = 8 * 1024 * 1024;
    if !has_pooled_ut && free_bytes < MIN_FREE_LAUNCH_BYTES {
        crate::println!(
            "[kapp-sup] REFUSED launch badge={}: Not enough memory (free={} KiB < 8192 KiB)",
            badge,
            free_bytes / 1024
        );
        if notify_ui && st.ep_ui_root_tx != 0 {
            // SAFETY: Notify `ui-pd` of refused launch due to low memory pressure.
            unsafe {
                sel4_send(
                    st.ep_ui_root_tx,
                    message_info_new(UI_CMD_APP_LAUNCH_DENIED, 0, 0, 2),
                    badge,
                    0x4D45,
                    0,
                    0,
                );
            }
        }
        return Err(KappError::Truncated);
    }
    // Acquire child untyped matching size (reuse freed slot first so zero RAM leaks across close/reopen!)
    let mut ut_cap_opt: Option<(usize, usize)> = None;
    for i in 0..st.free_ut_len {
        let (u, b) = st.free_ut_pool[i];
        if b == want_ut_bits {
            st.free_ut_len -= 1;
            st.free_ut_pool[i] = st.free_ut_pool[st.free_ut_len];
            st.free_ut_pool[st.free_ut_len] = (0, 0);
            ut_cap_opt = Some((u, b));
            break;
        }
    }
    let (ut_cap, ut_bits) = if let Some(pair) = ut_cap_opt {
        pair
    } else {
        let u = st.dest_slot;
        st.dest_slot += 1;
        // SAFETY: Allocates 4 MiB or 8 MiB child untyped from rootserver RAM pool.
        if unsafe { crate::meminfo::alloc_untyped(want_ut_bits, u, ipc) }.is_err() {
            return Err(KappError::Truncated);
        }
        (u, want_ut_bits)
    };

    let (range_start, range_cap, mut local_slot) = pop_slot_range(st);

    // 1. Retype 2 MiB surface frame FIRST inside fresh untyped (guaranteed 2 MiB aligned!).
    let surf_cap = local_slot;
    local_slot += 1;
    // SAFETY: `ut_cap` is a clean untyped; first retype takes [0..2 MiB).
    if unsafe {
        sel4_untyped_retype(
            ut_cap,
            OBJ_X86_LARGE_PAGE,
            0,
            CAP_INIT_THREAD_CNODE,
            surf_cap,
            1,
            ipc,
        )
    }
    .is_err()
    {
        if range_cap != 0 {
            return_slot_range(st, range_start, range_cap);
        }
        return Err(KappError::Truncated);
    }

    // Zero all 2 MiB before mapping to app or UI!
    // SAFETY: Maps and clears `surf_cap` before sharing.
    let _ = unsafe { zero_2m_surface_frame(surf_cap, st.root_ut, &mut local_slot, ipc) };
    // SAFETY: Queries physical address of newly retyped surface frame for capgraph disjointness verification.
    let surf_paddr = unsafe { sel4_x86_page_get_address(surf_cap) }.unwrap_or(0);

    // 1b. For full kash-ui-core app_host PDs (8 MiB untyped), retype 2 x 2 MiB private heap pages
    //     immediately after surface frame ([2..6 MiB)), guaranteeing exact 2 MiB alignment!
    let mut heap_cap0 = 0usize;
    let mut heap_cap1 = 0usize;
    let has_heap_2m = ut_bits == APP_UNTYPED_BITS_FULL;
    if has_heap_2m {
        heap_cap0 = local_slot;
        heap_cap1 = local_slot + 1;
        local_slot += 2;
        // SAFETY: `ut_cap` is 8 MiB aligned; retyping 2 x 2M large pages immediately after `surf_cap` preserves 2M alignment.
        if unsafe {
            sel4_untyped_retype(
                ut_cap,
                OBJ_X86_LARGE_PAGE,
                0,
                CAP_INIT_THREAD_CNODE,
                heap_cap0,
                2,
                ipc,
            )
        }
        .is_err()
        {
            if range_cap != 0 {
                return_slot_range(st, range_start, range_cap);
            }
            return Err(KappError::Truncated);
        }
        // SAFETY: Zeroes both newly retyped private 2 MiB heap frames before mapping to child cell.
        let _ = unsafe { zero_2m_surface_frame(heap_cap0, st.root_ut, &mut local_slot, ipc) };
        // SAFETY: Zeroes second newly retyped private 2 MiB heap frame before mapping to child cell.
        let _ = unsafe { zero_2m_surface_frame(heap_cap1, st.root_ut, &mut local_slot, ipc) };
    }

    // 2. Map 2 MiB surface RW NX into `ui-pd`'s address space at `UI_APP_SURF_BASE + slot_idx * stride`.
    let ui_map_cap = local_slot;
    local_slot += 1;
    let ui_vaddr = UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE;
    // SAFETY: Copies `surf_cap` and maps strictly to trusted compositor `ui-pd`.
    if unsafe {
        sel4_cnode_copy(
            CAP_INIT_THREAD_CNODE,
            ui_map_cap,
            64,
            CAP_INIT_THREAD_CNODE,
            surf_cap,
            64,
            RIGHTS_ALL,
            ipc,
        )
    }
    .is_err()
    {
        if range_cap != 0 {
            return_slot_range(st, range_start, range_cap);
        } else {
            st.dest_slot = local_slot;
            return_slot_range(st, range_start, local_slot);
        }
        return Err(KappError::Truncated);
    }
    // SAFETY: Maps `ui_map_cap` into `ui-pd` PML4 at reserved compositor surface slot address.
    if unsafe {
        sel4_x86_page_map(
            ui_map_cap,
            st.ui_pml4,
            ui_vaddr,
            RIGHTS_RW,
            SEL4_X86_EXECUTE_NEVER,
            ipc,
        )
    }
    .is_err()
    {
        if range_cap != 0 {
            return_slot_range(st, range_start, range_cap);
        } else {
            st.dest_slot = local_slot;
            return_slot_range(st, range_start, local_slot);
        }
        return Err(KappError::Truncated);
    }

    let needs_kashfs = verified.manifest.permissions_requested.iter().any(|p| p == "kashfs:own_zone");
    let needs_telem = verified.manifest.permissions_requested.iter().any(|p| p == "sys:facts");
    let is_hostile = badge == BADGE_APP_HOSTILE;
    let needs_refmon = needs_kashfs || needs_telem || is_hostile
        || verified.manifest.permissions_optional.iter().any(|p| !p.is_empty());

    let mut caps_buf = [ExtraCapGrant {
        child_slot: 0,
        src_cap: 0,
        rights: 0,
        badge: 0,
    }; 4];
    let mut caps_len = 0usize;

    // UI Send-only capability (badged `badge`) — EVERY app can paint its own surface & signal dirty!
    caps_buf[caps_len] = ExtraCapGrant {
        child_slot: SLOT_CELL_UI,
        src_cap: st.ep_ui,
        rights: RIGHTS_WRITE_SEND,
        badge,
    };
    caps_len += 1;

    if needs_refmon {
        caps_buf[caps_len] = ExtraCapGrant {
            child_slot: SLOT_APP_REFMON,
            src_cap: st.ep_refmon,
            rights: RIGHTS_CALL_CLIENT,
            badge,
        };
        caps_len += 1;
    }

    let mut ep_coord = 0usize;
    if is_hostile {
        ep_coord = local_slot;
        local_slot += 1;
        // SAFETY: Retype EP_COORD inside isolated child untyped for selftest probe coordination.
        let _ = unsafe {
            sel4_untyped_retype(ut_cap, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, ep_coord, 1, ipc)
        };
        caps_buf[caps_len] = ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_coord,
            rights: RIGHTS_ALL,
            badge: 0,
        };
        caps_len += 1;
    }

    let mut shm_2m = [SharedFrameGrant {
        root_frame_cap: surf_cap,
        vaddr: APP_SURFACE_VADDR,
        rights: RIGHTS_RW,
        child_slot: SLOT_APP_SURF,
    }; 3];
    let mut shm_2m_len = 1usize;
    if has_heap_2m {
        shm_2m[1] = SharedFrameGrant {
            root_frame_cap: heap_cap0,
            vaddr: CHILD_HEAP_VADDR,
            rights: RIGHTS_RW,
            child_slot: 23,
        };
        shm_2m[2] = SharedFrameGrant {
            root_frame_cap: heap_cap1,
            vaddr: CHILD_HEAP_VADDR + 2 * 1024 * 1024,
            rights: RIGHTS_RW,
            child_slot: 24,
        };
        shm_2m_len = 3;
    }

    let shm_4k = [SharedFrameGrant {
        root_frame_cap: st.shm_telemetry,
        vaddr: TELEMETRY_VADDR,
        rights: RIGHTS_READ_RECV,
        child_slot: 22,
    }];

    let kind = AppIdKind::from_app_id(&verified.manifest.app_id);
    let pd_name = app_short_pd_name(kind, &verified.manifest.app_id);
    // SAFETY: `st.bi_addr` holds non-null static BootInfo address for rootserver lifetime.
    let bi = unsafe { &*(st.bi_addr as *const BootInfo) };

    let default_wh: (usize, usize) = match kind {
        Some(AppIdKind::Terminal) => (760, 480),
        Some(AppIdKind::Files) => (920, 620),
        Some(AppIdKind::Settings) => (880, 640),
        Some(AppIdKind::Browser) => (940, 640),
        Some(AppIdKind::Notes) => (640, 480),
        Some(AppIdKind::Calculator) => (330, 504),
        Some(AppIdKind::Photos) => (860, 580),
        Some(AppIdKind::ActivityMonitor) => (760, 520),
        Some(AppIdKind::About) => (520, 440),
        None => (640, 420),
    };

    let cfg = SpawnConfig {
        name: pd_name,
        elf_bytes: verified.elf_bytes,
        fault_ep: st.ep_ui_ready,
        fault_badge: 0xFA10 + slot_idx,
        cnode_bits: 8,
        caps: &caps_buf[..caps_len],
        shared_frames: if needs_telem { &shm_4k } else { &[] },
        shared_2m_frames: &shm_2m[..shm_2m_len],
        heap_2m_pages: 0,
        heap_4k_pages: 0,
        alloc_heap_pd: has_heap_2m,
        priority: effective_prio,
        arg_rdi: badge,
        arg_rsi: default_wh.0,
        arg_rdx: default_wh.1,
        arg_rcx: (if needs_telem { 1 } else { 0 }) | (if has_heap_2m { 4usize << 8 } else { 0 }),
        start_immediately: is_hostile,
        ..Default::default()
    };

    // SAFETY: Spawns `.kapp` PD strictly inside isolated `ut_cap`.
    let spawn_res = unsafe { spawn_elf_domain(bi, &cfg, ut_cap, &mut local_slot, ipc) };
    let dom = match spawn_res {
        Ok(d) => {
            if !is_hostile {
                let font_vault = local_slot;
                let font_pt = local_slot + 1;
                let font_tmp = local_slot + 2;
                local_slot += 3;
                // SAFETY: Retypes per-app font vault CNode & PT from `ut_cap` and maps RO+NX `KFNT` slab into child PML4.
                let mapped = unsafe {
                    sel4_untyped_retype(ut_cap, OBJ_CNODE, 8, CAP_INIT_THREAD_CNODE, font_vault, 1, ipc)
                        .and_then(|_| sel4_untyped_retype(ut_cap, OBJ_X86_PAGE_TABLE, 0, CAP_INIT_THREAD_CNODE, font_pt, 1, ipc))
                        .and_then(|_| crate::fonts_slab::map_shared_fonts_into_pml4(d.pml4, font_vault, font_pt, font_tmp, ipc))
                };
                if let Err(fe) = mapped {
                    crate::println!("[kapp-sup] map_shared_fonts failed badge={} err={}", badge, fe);
                    // SAFETY: Unmaps surface and revokes/recycles child untyped after font-mapping failure.
                    unsafe {
                        let _ = sel4_x86_page_unmap(ui_map_cap);
                        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ui_map_cap, 64);
                        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, surf_cap, 64);
                        let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ut_cap, 64);
                        if st.free_ut_len < st.free_ut_pool.len() {
                            st.free_ut_pool[st.free_ut_len] = (ut_cap, ut_bits);
                            st.free_ut_len += 1;
                        }
                    }
                    let range_end = if range_cap != 0 { range_cap.max(local_slot) } else { let e = local_slot.max(range_start + APP_SLOT_STRIDE); st.dest_slot = e; e };
                    return_slot_range(st, range_start, range_end);
                    return Err(KappError::Truncated);
                }
                // SAFETY: Shared RO font slab is mapped; safe to resume app cell TCB.
                let _ = unsafe { sel4_tcb_resume(d.tcb) };
            }
            d
        }
        Err(err) => {
            crate::println!("[kapp-sup] spawn_elf_domain failed badge={} err={}", badge, err);
            // SAFETY: Clean up mapping/untyped on failed spawn.
            unsafe {
                let _ = sel4_x86_page_unmap(ui_map_cap);
                let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ui_map_cap, 64);
                let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, surf_cap, 64);
                let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ut_cap, 64);
                if st.free_ut_len < st.free_ut_pool.len() {
                    st.free_ut_pool[st.free_ut_len] = (ut_cap, ut_bits);
                    st.free_ut_len += 1;
                }
            }
            let range_end = if range_cap != 0 { range_cap.max(local_slot) } else { let e = local_slot.max(range_start + APP_SLOT_STRIDE); st.dest_slot = e; e };
            return_slot_range(st, range_start, range_end);
            return Err(KappError::Truncated);
        }
    };
    let range_end = if range_cap != 0 {
        range_cap.max(local_slot)
    } else {
        let e = local_slot.max(range_start + APP_SLOT_STRIDE);
        st.dest_slot = e;
        e
    };

    let pid = st.next_pid;
    st.next_pid = st.next_pid.wrapping_add(1).max(100);
    st.slots[slot_idx] = AppCellInstance {
        active: true,
        slot_idx,
        badge,
        pid,
        kind,
        name: pd_name,
        ut_cap,
        ut_bits,
        surf_frame_cap: surf_cap,
        ui_map_cap,
        surf_paddr,
        ep_coord,
        dom,
        has_refmon: needs_refmon,
        has_telem: needs_telem,
        has_gw: false,
        has_heap_2m,
        unsigned_dev: verified.unsigned_dev_mode,
        slot_range_start: range_start,
        slot_range_end: range_end,
    };

    crate::println!(
        "[kapp-sup] launched {} badge={} pid={} slot={} tcb=#{} prio={} quota_kib={} cpu_share={} surf_pa=0x{:x} dev_mode={}",
        pd_name,
        badge,
        pid,
        slot_idx,
        dom.tcb,
        effective_prio,
        mem_quota_kib,
        cpu_share,
        surf_paddr,
        verified.unsigned_dev_mode
    );

    // SAFETY: Update live telemetry PD table & notify `ui-pd`.
    unsafe {
        sync_telemetry_pds(ipc);
        if notify_ui && st.ep_ui_root_tx != 0 {
            sel4_send(
                st.ep_ui_root_tx,
                message_info_new(UI_CMD_APP_LAUNCHED, 0, 0, 3),
                badge,
                slot_idx,
                if verified.unsigned_dev_mode { 1 } else { 0 },
                0,
            );
        }
    }
    Ok(slot_idx)
}

/// Close an active `.kapp` PD, zero all 2 MiB surface RAM, revoke its entire 4 MiB Untyped, and reclaim slot.
// SAFETY: Single-threaded rootserver loop calls with valid `ipc`.
pub unsafe fn close_kapp_by_badge(badge: usize, notify_ui: bool, ipc: &mut IpcBuffer) -> usize {
    // SAFETY: Single-threaded rootserver event loop accesses `LAUNCHER`.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(LAUNCHER) };
    let Some(slot_idx) = st.slots.iter().position(|s| s.active && s.badge == badge) else {
        return 0;
    };
    let inst = st.slots[slot_idx];
    // SAFETY: Suspend app TCB, unmap compositor view, scrub 2 MiB surface frame + full 4 MiB Untyped, verify 0 nonzero words.
    let nz = unsafe {
        let _ = sel4_tcb_suspend(inst.dom.tcb);
        let _ = sel4_x86_page_unmap(inst.ui_map_cap);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, inst.ui_map_cap, 64);
        let mut nz_words = zero_2m_surface_frame(inst.surf_frame_cap, st.root_ut, &mut st.dest_slot, ipc)
            .unwrap_or(1);
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, inst.surf_frame_cap, 64);
        let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, inst.ut_cap, 64);
        let n_2m = if inst.ut_bits == APP_UNTYPED_BITS_FULL { 4usize } else { 2usize };
        let scrub_base = st.dest_slot;
        st.dest_slot += n_2m;
        if sel4_untyped_retype(
            inst.ut_cap,
            OBJ_X86_LARGE_PAGE,
            0,
            CAP_INIT_THREAD_CNODE,
            scrub_base,
            n_2m,
            ipc,
        )
        .is_ok()
        {
            for k in 0..n_2m {
                nz_words = nz_words
                    .saturating_add(zero_2m_surface_frame(scrub_base + k, st.root_ut, &mut st.dest_slot, ipc).unwrap_or(1));
                let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, scrub_base + k, 64);
            }
            let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, inst.ut_cap, 64);
        }
        if st.free_ut_len < st.free_ut_pool.len() {
            st.free_ut_pool[st.free_ut_len] = (inst.ut_cap, inst.ut_bits);
            st.free_ut_len += 1;
        }
        nz_words
    };
    let wiped_bytes = (1usize << inst.ut_bits);
    return_slot_range(st, inst.slot_range_start, inst.slot_range_end);
    st.slots[slot_idx] = AppCellInstance::empty();
    crate::println!(
        "[kapp-sup] closed {} badge={} pid={} mem_wiped={} nonzero={}",
        inst.name, badge, inst.pid, wiped_bytes, nz
    );

    // SAFETY: Sync live telemetry and notify `ui-pd` of closure.
    unsafe {
        sync_telemetry_pds(ipc);
        if notify_ui && st.ep_ui_root_tx != 0 {
            sel4_send(
                st.ep_ui_root_tx,
                message_info_new(UI_CMD_APP_CLOSED, 0, 0, 2),
                badge,
                nz,
                0,
                0,
            );
        }
    }
    nz
}

/// Suspend and scrub ALL active `.kapp` cells (`4 MiB` each) on Lockdown/Panic.
// SAFETY: Single-threaded rootserver event loop calls with valid `ipc`.
pub unsafe fn close_all_kapps(notify_ui: bool, ipc: &mut IpcBuffer) -> usize {
    let mut total_nz = 0usize;
    let mut badges = [0usize; MAX_ACTIVE_APP_SLOTS];
    let mut count = 0usize;
    // SAFETY: Single-threaded rootserver event loop reads `LAUNCHER.slots`.
    unsafe {
        let st = &*core::ptr::addr_of!(LAUNCHER);
        for s in st.slots.iter() {
            if s.active && count < MAX_ACTIVE_APP_SLOTS {
                badges[count] = s.badge;
                count += 1;
            }
        }
    }
    for &b in badges[..count].iter() {
        // SAFETY: Calls `close_kapp_by_badge` on each active badge.
        total_nz = total_nz.saturating_add(unsafe { close_kapp_by_badge(b, notify_ui, ipc) });
    }
    total_nz
}

/// Handle a child app fault (`0xFA10..0xFA17`) by containment-terminating ONLY that app cell (`ui-pd` stays alive!).
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn handle_app_fault(fault_badge: usize, info: usize, mr0: usize, mr1: usize, ipc: &mut IpcBuffer) {
    let slot_idx = fault_badge.saturating_sub(0xFA10);
    // SAFETY: Single-threaded rootserver event loop inspects `LAUNCHER`.
    let badge_opt = unsafe {
        let st = &*core::ptr::addr_of!(LAUNCHER);
        st.slots.get(slot_idx).filter(|s| s.active).map(|s| s.badge)
    };
    crate::println!(
        "[kapp-sup] CONTAINED child fault slot={} badge={:?} info=0x{:x} ip=0x{:x} addr=0x{:x}",
        slot_idx, badge_opt, info, mr0, mr1
    );
    if let Some(badge) = badge_opt {
        // SAFETY: Revoke/wipe faulted cell only.
        unsafe { close_kapp_by_badge(badge, true, ipc) };
    }
}

/// Grant or immediately revoke (`seL4_CNode_Revoke` + `Delete`) `SLOT_CELL_GW` in a running app's live kernel CNode.
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn set_app_net_cap(badge: usize, allow: bool, ipc: &mut IpcBuffer) -> bool {
    // SAFETY: Single-threaded rootserver event loop accesses `LAUNCHER`.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(LAUNCHER) };
    let Some(slot) = st.slots.iter_mut().find(|s| s.active && s.badge == badge) else {
        return false;
    };
    if allow {
        // SAFETY: Mint badged `ep_gw_ctl` cap ONLY into `slot.dom.cnode[SLOT_CELL_GW]`.
        let ok = unsafe {
            sel4_cnode_mint(
                slot.dom.cnode,
                SLOT_CELL_GW,
                slot.dom.cnode_bits,
                CAP_INIT_THREAD_CNODE,
                st.ep_gw_ctl,
                64,
                RIGHTS_CALL_CLIENT,
                badge,
                ipc,
            )
            .is_ok()
        };
        slot.has_gw = ok;
        crate::println!("[kapp-sup] granted net:host cap badge={} ok={}", badge, ok);
        ok
    } else {
        // SAFETY: Immediately revoke & delete `SLOT_CELL_GW` in live child kernel CNode.
        unsafe {
            let _ = sel4_cnode_revoke(slot.dom.cnode, SLOT_CELL_GW, slot.dom.cnode_bits);
            let _ = sel4_cnode_delete(slot.dom.cnode, SLOT_CELL_GW, slot.dom.cnode_bits);
        }
        slot.has_gw = false;
        crate::println!("[kapp-sup] revoked net:host cap badge={} (seL4_CNode_Revoke+Delete)", badge);
        true
    }
}

/// Walk ALL live active app kernel CNodes (`sel4_cnode_copy` slot probes + `X86PageGetAddress` surface disjointness).
/// Returns `(pass, forbidden_edge_count)`. Emits `[CAPGRAPH_JSON]` line on selftest serial.
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn audit_live_app_cnodes(inject_forbidden_edge: bool, ipc: &mut IpcBuffer) -> (bool, usize) {
    // SAFETY: Single-threaded rootserver event loop accesses `LAUNCHER`.
    let st = unsafe { &mut *core::ptr::addr_of_mut!(LAUNCHER) };
    let probe_slot = st.dest_slot;
    st.dest_slot += 1;

    // Positive control mode: temporarily inject an unauthorized cross-app edge into first active app's CNode slot 9.
    let mut injected_target: Option<(usize, usize)> = None;
    if inject_forbidden_edge {
        if let Some(app) = st.slots.iter().find(|s| s.active) {
            // SAFETY: Temporarily mint forbidden `ep_ui` edge into slot 9 to verify CNode auditor catches it!
            if unsafe {
                sel4_cnode_mint(
                    app.dom.cnode,
                    9,
                    app.dom.cnode_bits,
                    CAP_INIT_THREAD_CNODE,
                    st.ep_ui,
                    64,
                    RIGHTS_READ_RECV,
                    0xBAD,
                    ipc,
                )
            }
            .is_ok()
            {
                injected_target = Some((app.dom.cnode, app.dom.cnode_bits));
            }
        }
    }

    let mut active_count = 0usize;
    let mut forbidden_edges = 0usize;
    let mut surf_paddrs = [0usize; MAX_ACTIVE_APP_SLOTS];
    let mut surf_len = 0usize;
    let mut json_nodes = String::from("[");
    let mut json_edges = String::from("[");
    let mut first_node = true;
    let mut first_edge = true;

    for app in st.slots.iter() {
        if !app.active {
            continue;
        }
        active_count += 1;
        if !first_node {
            json_nodes.push(',');
        }
        first_node = false;
        let _ = core::fmt::write(
            &mut json_nodes,
            format_args!(
                "{{\"name\":\"{}\",\"badge\":{},\"tcb\":{},\"surf_pa\":\"0x{:x}\"}}",
                app.name, app.badge, app.dom.tcb, app.surf_paddr
            ),
        );

        // Verify zero device frames in child CNode and unique surface physical address.
        if app.dom.moved_dev_count != 0 {
            forbidden_edges += 1;
        }
        for k in 0..surf_len {
            if surf_paddrs[k] == app.surf_paddr && app.surf_paddr != 0 {
                forbidden_edges += 1;
            }
        }
        if surf_len < surf_paddrs.len() {
            surf_paddrs[surf_len] = app.surf_paddr;
            surf_len += 1;
        }

        // Probe kernel CNode slots 0..=24 directly!
        for cslot in 0..=24usize {
            // SAFETY: Non-destructive kernel probe copying slot `cslot` from live `app.dom.cnode`.
            let occupied = unsafe {
                sel4_cnode_copy(
                    CAP_INIT_THREAD_CNODE,
                    probe_slot,
                    64,
                    app.dom.cnode,
                    cslot,
                    app.dom.cnode_bits,
                    RIGHTS_ALL,
                    ipc,
                )
                .is_ok()
            };
            if !occupied {
                continue;
            }
            // SAFETY: Delete temporary probe copy immediately.
            let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, probe_slot, 64) };

            let allowed = match cslot {
                1 => app.has_refmon,
                2 => app.ep_coord != 0,
                3 => app.has_gw,
                5 => true, // UI Send-only
                6 => true, // own surface 2M frame
                7 => true, // self CNode cap
                22 => app.has_telem,
                23 | 24 => app.has_heap_2m,
                _ => false,
            };
            let target = match cslot {
                1 => "refmon-pd",
                2 => "coord",
                3 => "gateway-pd",
                5 => "ui-pd(send)",
                6 => "own_surface_2m",
                7 => "self_cnode",
                22 => "telemetry_ro",
                23 | 24 => "own_heap_2m",
                _ => "FORBIDDEN_CAP",
            };
            if !allowed {
                forbidden_edges += 1;
            }
            if !first_edge {
                json_edges.push(',');
            }
            first_edge = false;
            let _ = core::fmt::write(
                &mut json_edges,
                format_args!(
                    "{{\"from\":\"{}\",\"slot\":{},\"to\":\"{}\",\"allowed\":{}}}",
                    app.name, cslot, target, allowed
                ),
            );
        }
    }

    if let Some((cn, cb)) = injected_target {
        // SAFETY: Clean up injected positive-control test capability.
        unsafe {
            let _ = sel4_cnode_revoke(cn, 9, cb);
            let _ = sel4_cnode_delete(cn, 9, cb);
        }
    }

    json_nodes.push(']');
    json_edges.push(']');
    let verdict = if forbidden_edges == 0 && active_count > 0 { "PASS" } else { "FAIL" };
    crate::println!(
        "[CAPGRAPH_JSON] {{\"verified_mode\":\"seL4_kernel_cnode_walk\",\"injected_edge\":{},\"active_apps\":{},\"forbidden_edges\":{},\"verdict\":\"{}\",\"nodes\":{},\"edges\":{}}}",
        inject_forbidden_edge,
        active_count,
        forbidden_edges,
        verdict,
        json_nodes,
        json_edges
    );
    (forbidden_edges == 0, forbidden_edges)
}

static mut LAZY_EP_BLOCK: usize = 0;
static mut LAZY_SHM_BLK: usize = 0;

/// Register `storage-pd` `EP_BLOCK` & `shm_blk` so `lazy-kapp` reads signed bundles from LBA `KAPP_PAK_LBA`.
// SAFETY: Called once during single-threaded rootserver initialization.
pub unsafe fn set_lazy_kapp_disk(ep_block: usize, shm_blk: usize) {
    LAZY_EP_BLOCK = ep_block;
    LAZY_SHM_BLK = shm_blk;
}

/// Read the current live CNode allocation cursor inside `LAUNCHER`.
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn get_dest_slot() -> usize {
    LAUNCHER.dest_slot
}

/// Advance `LAUNCHER.dest_slot` after external rootserver allocations (e.g. VT-x Linux guest).
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn bump_dest_slot(new_slot: usize) {
    if new_slot > LAUNCHER.dest_slot {
        LAUNCHER.dest_slot = new_slot;
    }
}

/// Read a signed `.kapp` v2 bundle lazily from `KAPPPAK1` at `KAPP_PAK_LBA` via `storage-pd`.
// SAFETY: Single-threaded rootserver; temporarily maps `LAZY_SHM_BLK` at `ROOT_SURFACE_SCRATCH_VADDR`.
pub unsafe fn load_kapp_bundle_lazy(badge: usize, ipc: &mut IpcBuffer) -> Option<alloc::vec::Vec<u8>> {
    let ep_block = LAZY_EP_BLOCK;
    let shm_blk = LAZY_SHM_BLK;
    if ep_block == 0 || shm_blk == 0 {
        return None;
    }
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    let ep_blk_sup = st.dest_slot;
    st.dest_slot += 1;
    if sel4_cnode_mint(
        CAP_INIT_THREAD_CNODE,
        ep_blk_sup,
        64,
        CAP_INIT_THREAD_CNODE,
        ep_block,
        64,
        RIGHTS_CALL_CLIENT,
        BADGE_STORAGE_SUPERVISOR,
        ipc,
    )
    .is_err()
    {
        st.dest_slot -= 1;
        return None;
    }
    let mut out: Option<alloc::vec::Vec<u8>> = None;
    let map_res = sel4_x86_page_map(shm_blk, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 3, 0, ipc);
    if map_res.is_err() {
        crate::println!("[kapp-lazy] map shm_blk failed err={:?}", map_res);
    } else {
        let shared = core::slice::from_raw_parts_mut(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 4096);
        let read_chunk = |lba: u64, count: u32, shm: &mut [u8]| -> bool {
            shm[0..4].copy_from_slice(&BLK_MAGIC.to_le_bytes());
            shm[4..8].copy_from_slice(&BLK_OP_READ.to_le_bytes());
            shm[8..12].copy_from_slice(&0u32.to_le_bytes());
            shm[16..24].copy_from_slice(&lba.to_le_bytes());
            shm[24..28].copy_from_slice(&count.to_le_bytes());
            shm[28..32].copy_from_slice(&0u32.to_le_bytes());
            compiler_fence(Ordering::SeqCst);
            let (_d, info, _r0, _r1, _, _) = crate::syscall::sel4_syscall(
                ep_blk_sup,
                message_info_new(BLK_OP_READ as usize, 0, 0, 0),
                0,
                0,
                0,
                0,
            );
            compiler_fence(Ordering::SeqCst);
            let st_code = u32::from_le_bytes([shm[28], shm[29], shm[30], shm[31]]);
            let lbl = message_info_label(info);
            if lbl != BLK_STATUS_OK as usize || st_code != BLK_STATUS_OK {
                crate::println!("[kapp-lazy] read lba={} cnt={} failed lbl={} st={}", lba, count, lbl, st_code);
                return false;
            }
            true
        };

        if read_chunk(KAPP_PAK_LBA, 1, shared) {
            let hdr = &shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 512];
            if &hdr[0..8] != KAPP_PAK_MAGIC {
                crate::println!("[kapp-lazy] bad magic at LBA={}: {:02x?}", KAPP_PAK_LBA, &hdr[0..8]);
            } else {
                let n = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                let mut found: Option<(u64, usize)> = None;
                for i in 0..n.min(15) {
                    let b = 16 + i * 32;
                    let ent_badge = u32::from_le_bytes([hdr[b], hdr[b + 1], hdr[b + 2], hdr[b + 3]]) as usize;
                    if ent_badge == badge {
                        let off_b = u64::from_le_bytes([
                            hdr[b + 4], hdr[b + 5], hdr[b + 6], hdr[b + 7],
                            hdr[b + 8], hdr[b + 9], hdr[b + 10], hdr[b + 11],
                        ]);
                        let len_b = u64::from_le_bytes([
                            hdr[b + 12], hdr[b + 13], hdr[b + 14], hdr[b + 15],
                            hdr[b + 16], hdr[b + 17], hdr[b + 18], hdr[b + 19],
                        ]) as usize;
                        if len_b > 0 && len_b <= 2 * 1024 * 1024 && (off_b % 512) == 0 {
                            found = Some((off_b, len_b));
                        }
                        break;
                    }
                }
                if let Some((off_b, len_b)) = found {
                    let start_lba = KAPP_PAK_LBA + (off_b / 512);
                    let total_secs = (len_b + 511) / 512;
                    let mut buf = alloc::vec::Vec::with_capacity(len_b);
                    let mut done = 0usize;
                    let mut ok_all = true;
                    while done < total_secs {
                        let chunk = (total_secs - done).min(BLK_MAX_SECTORS_PER_IPC);
                        if !read_chunk(start_lba + done as u64, chunk as u32, shared) {
                            ok_all = false;
                            break;
                        }
                        let take = (chunk * 512).min(len_b.saturating_sub(buf.len()));
                        buf.extend_from_slice(&shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + take]);
                        done += chunk;
                    }
                    if ok_all && buf.len() == len_b {
                        crate::println!(
                            "[kapp-lazy] loaded badge={} bytes={} from LBA={} (disk)",
                            badge, len_b, start_lba
                        );
                        out = Some(buf);
                    }
                }
            }
        }
        let _ = sel4_x86_page_unmap(shm_blk);
    }
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64);
    st.dest_slot -= 1;
    out
}

/// Allocate (or reuse from `free_ut_pool`) an 8 MiB child untyped for an ephemeral CPL3 Linux cell.
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn alloc_lnx_ut(ut_bits: usize, ipc: &mut IpcBuffer) -> Option<(usize, usize, usize)> {
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    let mut pooled = None;
    for i in 0..st.free_ut_len {
        let (u, b) = st.free_ut_pool[i];
        if b == ut_bits {
            st.free_ut_len -= 1;
            st.free_ut_pool[i] = st.free_ut_pool[st.free_ut_len];
            st.free_ut_pool[st.free_ut_len] = (0, 0);
            pooled = Some(u);
            break;
        }
    }
    let ut_cap = if let Some(u) = pooled {
        u
    } else {
        let u = st.dest_slot;
        st.dest_slot += 1;
        // SAFETY: Allocates an 8 MiB child untyped from rootserver's full RAM pool.
        if unsafe { crate::meminfo::alloc_untyped(ut_bits, u, ipc) }.is_err() {
            return None;
        }
        u
    };
    let slot_start = st.dest_slot;
    Some((ut_cap, ut_bits, slot_start))
}

/// Revoke all derived objects in `ut_cap`, restore `dest_slot`, and return `ut_cap` to `free_ut_pool` for reuse.
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn recycle_lnx_ut(ut_cap: usize, ut_bits: usize, slot_start: usize) {
    let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ut_cap, 64);
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    st.dest_slot = slot_start;
    if st.free_ut_len < st.free_ut_pool.len() {
        st.free_ut_pool[st.free_ut_len] = (ut_cap, ut_bits);
        st.free_ut_len += 1;
    } else {
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ut_cap, 64);
    }
}

/// Read an unmodified Debian x86_64 Linux ELF blob lazily from `LNXPAK1\0` at `LNX_PAK_LBA` via `storage-pd`.
// SAFETY: Single-threaded rootserver; temporarily maps `LAZY_SHM_BLK` at `ROOT_SCRATCH_VADDR`.
pub unsafe fn load_lnx_blob_lazy(blob_id: u32, ipc: &mut IpcBuffer) -> Option<alloc::vec::Vec<u8>> {
    let ep_block = LAZY_EP_BLOCK;
    let shm_blk = LAZY_SHM_BLK;
    if ep_block == 0 || shm_blk == 0 {
        return None;
    }
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    let ep_blk_sup = st.dest_slot;
    st.dest_slot += 1;
    if sel4_cnode_mint(
        CAP_INIT_THREAD_CNODE,
        ep_blk_sup,
        64,
        CAP_INIT_THREAD_CNODE,
        ep_block,
        64,
        RIGHTS_CALL_CLIENT,
        BADGE_STORAGE_SUPERVISOR,
        ipc,
    )
    .is_err()
    {
        st.dest_slot -= 1;
        return None;
    }
    let mut out: Option<alloc::vec::Vec<u8>> = None;
    if sel4_x86_page_map(shm_blk, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 3, 0, ipc).is_ok() {
        let shared = core::slice::from_raw_parts_mut(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 4096);
        let read_chunk = |lba: u64, count: u32, shm: &mut [u8]| -> bool {
            shm[0..4].copy_from_slice(&BLK_MAGIC.to_le_bytes());
            shm[4..8].copy_from_slice(&BLK_OP_READ.to_le_bytes());
            shm[8..12].copy_from_slice(&0u32.to_le_bytes());
            shm[16..24].copy_from_slice(&lba.to_le_bytes());
            shm[24..28].copy_from_slice(&count.to_le_bytes());
            shm[28..32].copy_from_slice(&0u32.to_le_bytes());
            compiler_fence(Ordering::SeqCst);
            let (_d, info, _r0, _r1, _, _) = crate::syscall::sel4_syscall(
                ep_blk_sup,
                message_info_new(BLK_OP_READ as usize, 0, 0, 0),
                0,
                0,
                0,
                0,
            );
            compiler_fence(Ordering::SeqCst);
            let st_code = u32::from_le_bytes([shm[28], shm[29], shm[30], shm[31]]);
            message_info_label(info) == BLK_STATUS_OK as usize && st_code == BLK_STATUS_OK
        };
        if read_chunk(LNX_PAK_LBA, 1, shared) {
            let hdr = &shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 512];
            if &hdr[0..8] == LNX_PAK_MAGIC {
                let n = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                let mut found: Option<(u64, usize)> = None;
                for i in 0..n.min(15) {
                    let b = 16 + i * 32;
                    let ent_id = u32::from_le_bytes([hdr[b], hdr[b + 1], hdr[b + 2], hdr[b + 3]]);
                    if ent_id == blob_id {
                        let off_b = u64::from_le_bytes([
                            hdr[b + 4], hdr[b + 5], hdr[b + 6], hdr[b + 7],
                            hdr[b + 8], hdr[b + 9], hdr[b + 10], hdr[b + 11],
                        ]);
                        let len_b = u64::from_le_bytes([
                            hdr[b + 12], hdr[b + 13], hdr[b + 14], hdr[b + 15],
                            hdr[b + 16], hdr[b + 17], hdr[b + 18], hdr[b + 19],
                        ]) as usize;
                        if len_b > 0 && len_b <= 4 * 1024 * 1024 && (off_b % 512) == 0 {
                            found = Some((off_b, len_b));
                        }
                        break;
                    }
                }
                if let Some((off_b, len_b)) = found {
                    let start_lba = LNX_PAK_LBA + (off_b / 512);
                    let total_secs = (len_b + 511) / 512;
                    let mut buf = alloc::vec::Vec::with_capacity(len_b);
                    let mut done = 0usize;
                    let mut ok_all = true;
                    while done < total_secs {
                        let chunk = (total_secs - done).min(BLK_MAX_SECTORS_PER_IPC);
                        if !read_chunk(start_lba + done as u64, chunk as u32, shared) {
                            ok_all = false;
                            break;
                        }
                        let take = (chunk * 512).min(len_b.saturating_sub(buf.len()));
                        buf.extend_from_slice(&shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + take]);
                        done += chunk;
                    }
                    if ok_all && buf.len() == len_b {
                        out = Some(buf);
                    }
                }
            }
        }
        let _ = sel4_x86_page_unmap(shm_blk);
    }
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64);
    st.dest_slot -= 1;
    out
}

const VMM_PAK_LBA: u64 = 220_000;
const VMM_PAK_MAGIC: &[u8; 8] = b"VMMPAK1\x00";

/// Stream a real Linux VM asset (`1` = `vmlinuz-virt`, `2` = `initramfs.cpio.gz`) from `VMMPAK1\0`
/// directly into caller-owned mapped guest RAM (`dst_ptr[..max_len]`). Zero rootserver heap bloat!
// SAFETY: Single-threaded rootserver; caller guarantees `dst_ptr` is writable for `max_len` bytes.
#[cfg(feature = "vtx64")]
pub unsafe fn load_vmm_blob_into_ptr(
    blob_id: u32,
    dst_ptr: *mut u8,
    max_len: usize,
    ipc: &mut IpcBuffer,
) -> Option<usize> {
    let ep_block = LAZY_EP_BLOCK;
    let shm_blk = LAZY_SHM_BLK;
    if ep_block == 0 || shm_blk == 0 || dst_ptr.is_null() {
        return None;
    }
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    let ep_blk_sup = st.dest_slot;
    st.dest_slot += 1;
    if sel4_cnode_mint(
        CAP_INIT_THREAD_CNODE,
        ep_blk_sup,
        64,
        CAP_INIT_THREAD_CNODE,
        ep_block,
        64,
        RIGHTS_CALL_CLIENT,
        BADGE_STORAGE_SUPERVISOR,
        ipc,
    )
    .is_err()
    {
        st.dest_slot -= 1;
        return None;
    }
    let mut written: Option<usize> = None;
    if sel4_x86_page_map(shm_blk, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 3, 0, ipc).is_ok() {
        let shared = core::slice::from_raw_parts_mut(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 4096);
        let read_chunk = |lba: u64, count: u32, shm: &mut [u8]| -> bool {
            shm[0..4].copy_from_slice(&BLK_MAGIC.to_le_bytes());
            shm[4..8].copy_from_slice(&BLK_OP_READ.to_le_bytes());
            shm[8..12].copy_from_slice(&0u32.to_le_bytes());
            shm[16..24].copy_from_slice(&lba.to_le_bytes());
            shm[24..28].copy_from_slice(&count.to_le_bytes());
            shm[28..32].copy_from_slice(&0u32.to_le_bytes());
            compiler_fence(Ordering::SeqCst);
            let (_d, info, _r0, _r1, _, _) = crate::syscall::sel4_syscall(
                ep_blk_sup,
                message_info_new(BLK_OP_READ as usize, 0, 0, 0),
                0,
                0,
                0,
                0,
            );
            compiler_fence(Ordering::SeqCst);
            let st_code = u32::from_le_bytes([shm[28], shm[29], shm[30], shm[31]]);
            message_info_label(info) == BLK_STATUS_OK as usize && st_code == BLK_STATUS_OK
        };
        if read_chunk(VMM_PAK_LBA, 1, shared) {
            let hdr = &shared[BLK_DATA_OFFSET..BLK_DATA_OFFSET + 512];
            if &hdr[0..8] == VMM_PAK_MAGIC {
                let n = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                let mut found: Option<(u64, usize)> = None;
                for i in 0..n.min(15) {
                    let b = 16 + i * 32;
                    let ent_id = u32::from_le_bytes([hdr[b], hdr[b + 1], hdr[b + 2], hdr[b + 3]]);
                    if ent_id == blob_id {
                        let off_b = u64::from_le_bytes([
                            hdr[b + 4], hdr[b + 5], hdr[b + 6], hdr[b + 7],
                            hdr[b + 8], hdr[b + 9], hdr[b + 10], hdr[b + 11],
                        ]);
                        let len_b = u64::from_le_bytes([
                            hdr[b + 12], hdr[b + 13], hdr[b + 14], hdr[b + 15],
                            hdr[b + 16], hdr[b + 17], hdr[b + 18], hdr[b + 19],
                        ]) as usize;
                        if len_b > 0 && len_b <= max_len && (off_b % 512) == 0 {
                            found = Some((off_b, len_b));
                        }
                        break;
                    }
                }
                if let Some((off_b, len_b)) = found {
                    let start_lba = VMM_PAK_LBA + (off_b / 512);
                    let total_secs = (len_b + 511) / 512;
                    let mut done = 0usize;
                    let mut out_pos = 0usize;
                    let mut ok_all = true;
                    while done < total_secs {
                        let chunk = (total_secs - done).min(BLK_MAX_SECTORS_PER_IPC);
                        if !read_chunk(start_lba + done as u64, chunk as u32, shared) {
                            ok_all = false;
                            break;
                        }
                        let take = (chunk * 512).min(len_b.saturating_sub(out_pos));
                        core::ptr::copy_nonoverlapping(
                            shared.as_ptr().add(BLK_DATA_OFFSET),
                            dst_ptr.add(out_pos),
                            take,
                        );
                        out_pos += take;
                        done += chunk;
                    }
                    if ok_all && out_pos == len_b {
                        written = Some(len_b);
                    }
                }
            }
        }
        let _ = sel4_x86_page_unmap(shm_blk);
    }
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64);
    st.dest_slot -= 1;
    written
}

/// Query total 512-byte sectors of secondary IDE/ATA slave disk (`drive=1`, e.g. `kashos-linux-rootfs.img`).
// SAFETY: Single-threaded rootserver; uses `LAZY_EP_BLOCK` & `LAZY_SHM_BLK`.
#[cfg(feature = "vtx64")]
pub unsafe fn identify_slave_disk(ipc: &mut IpcBuffer) -> Option<u64> {
    let ep_block = LAZY_EP_BLOCK;
    let shm_blk = LAZY_SHM_BLK;
    if ep_block == 0 || shm_blk == 0 {
        return None;
    }
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    let ep_blk_sup = st.dest_slot;
    st.dest_slot += 1;
    if sel4_cnode_mint(
        CAP_INIT_THREAD_CNODE, ep_blk_sup, 64,
        CAP_INIT_THREAD_CNODE, ep_block, 64,
        RIGHTS_CALL_CLIENT, BADGE_STORAGE_SUPERVISOR, ipc,
    ).is_err() {
        st.dest_slot -= 1;
        return None;
    }
    let mut total: Option<u64> = None;
    if sel4_x86_page_map(shm_blk, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 3, 0, ipc).is_ok() {
        let shm = core::slice::from_raw_parts_mut(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 4096);
        shm[0..4].copy_from_slice(&BLK_MAGIC.to_le_bytes());
        shm[4..8].copy_from_slice(&BLK_OP_IDENTIFY.to_le_bytes());
        shm[8..12].copy_from_slice(&1u32.to_le_bytes()); // drive = 1 (slave)
        shm[28..32].copy_from_slice(&0u32.to_le_bytes());
        compiler_fence(Ordering::SeqCst);
        let (_d, info, r0, _, _, _) = crate::syscall::sel4_syscall(
            ep_blk_sup,
            message_info_new(BLK_OP_IDENTIFY as usize, 0, 0, 0),
            0, 0, 0, 0,
        );
        compiler_fence(Ordering::SeqCst);
        let st_code = u32::from_le_bytes([shm[28], shm[29], shm[30], shm[31]]);
        if message_info_label(info) == BLK_STATUS_OK as usize && st_code == BLK_STATUS_OK {
            let secs = u64::from_le_bytes([shm[32], shm[33], shm[34], shm[35], shm[36], shm[37], shm[38], shm[39]]);
            total = Some(if secs > 0 { secs } else { r0 as u64 });
        }
        let _ = sel4_x86_page_unmap(shm_blk);
    }
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64);
    st.dest_slot -= 1;
    total
}

/// Read `sectors` 512-byte sectors from secondary disk (`drive=1`) straight into `dst_ptr`.
// SAFETY: Single-threaded rootserver; caller guarantees `dst_ptr` writable for `sectors * 512` bytes.
#[cfg(feature = "vtx64")]
pub unsafe fn read_slave_sectors_into(
    start_lba: u64,
    sectors: usize,
    dst_ptr: *mut u8,
    ipc: &mut IpcBuffer,
) -> bool {
    let ep_block = LAZY_EP_BLOCK;
    let shm_blk = LAZY_SHM_BLK;
    if ep_block == 0 || shm_blk == 0 || dst_ptr.is_null() || sectors == 0 {
        return false;
    }
    let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
    let ep_blk_sup = st.dest_slot;
    st.dest_slot += 1;
    if sel4_cnode_mint(
        CAP_INIT_THREAD_CNODE, ep_blk_sup, 64,
        CAP_INIT_THREAD_CNODE, ep_block, 64,
        RIGHTS_CALL_CLIENT, BADGE_STORAGE_SUPERVISOR, ipc,
    ).is_err() {
        st.dest_slot -= 1;
        return false;
    }
    let mut ok = true;
    if sel4_x86_page_map(shm_blk, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 3, 0, ipc).is_ok() {
        let shm = core::slice::from_raw_parts_mut(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 4096);
        let mut done = 0usize;
        while done < sectors {
            let chunk = (sectors - done).min(BLK_MAX_SECTORS_PER_IPC);
            shm[0..4].copy_from_slice(&BLK_MAGIC.to_le_bytes());
            shm[4..8].copy_from_slice(&BLK_OP_READ.to_le_bytes());
            shm[8..12].copy_from_slice(&1u32.to_le_bytes()); // drive = 1 (slave)
            shm[16..24].copy_from_slice(&(start_lba + done as u64).to_le_bytes());
            shm[24..28].copy_from_slice(&(chunk as u32).to_le_bytes());
            shm[28..32].copy_from_slice(&0u32.to_le_bytes());
            compiler_fence(Ordering::SeqCst);
            let (_d, info, _, _, _, _) = crate::syscall::sel4_syscall(
                ep_blk_sup,
                message_info_new(BLK_OP_READ as usize, 0, 0, 0),
                0, 0, 0, 0,
            );
            compiler_fence(Ordering::SeqCst);
            let st_code = u32::from_le_bytes([shm[28], shm[29], shm[30], shm[31]]);
            if message_info_label(info) != BLK_STATUS_OK as usize || st_code != BLK_STATUS_OK {
                ok = false;
                break;
            }
            core::ptr::copy_nonoverlapping(
                shm.as_ptr().add(BLK_DATA_OFFSET),
                dst_ptr.add(done * 512),
                chunk * 512,
            );
            done += chunk;
        }
        let _ = sel4_x86_page_unmap(shm_blk);
    } else {
        ok = false;
    }
    let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_blk_sup, 64);
    st.dest_slot -= 1;
    ok
}

/// Dispatch `SUP_CMD_*` received on `p2h.ep_ui_ready` from `ui-pd`. Returns `true` if handled.
// SAFETY: Single-threaded rootserver event loop.
pub unsafe fn handle_supervisor_ipc(mr0: usize, mr1: usize, mr2: usize, _mr3: usize, ipc: &mut IpcBuffer) -> bool {
    match mr0 {
        SUP_CMD_SET_DISPLAY_MODE => {
            let nw = mr1;
            let nh = mr2;
            let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
            let allowed = matches!(
                (nw, nh),
                (1024, 768) | (1280, 720) | (1280, 800) | (1440, 900) | (1920, 1080)
            );
            let need_bytes = nw.saturating_mul(nh).saturating_mul(4);
            let mapped = crate::ui::mapped_fb_bytes();
            let mut switched = false;
            if allowed && mapped > 0 && need_bytes <= mapped {
                if st.vbe_ioport_cap == 0 && st.dest_slot != 0 {
                    let cap = st.dest_slot;
                    st.dest_slot += 1;
                    // SAFETY: Rootserver holds CAP_IO_PORT_CONTROL; Bochs VBE DISPI index/data ports are 0x01CE..=0x01CF.
                    if unsafe {
                        crate::syscall::sel4_x86_ioport_control_issue(
                            crate::syscall::CAP_IO_PORT_CONTROL,
                            0x01CE,
                            0x01CF,
                            crate::syscall::CAP_INIT_THREAD_CNODE,
                            cap,
                            64,
                            ipc,
                        )
                    }
                    .is_ok()
                    {
                        st.vbe_ioport_cap = cap;
                    }
                }
                if st.vbe_ioport_cap != 0 {
                    // SAFETY: `vbe_ioport_cap` covers Bochs VBE DISPI ports 0x01CE..=0x01CF.
                    unsafe {
                        let c = st.vbe_ioport_cap;
                        let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CE, 0x00); // VBE_DISPI_INDEX_ID
                        let id = crate::syscall::sel4_x86_ioport_in16(c, 0x01CF).unwrap_or(0);
                        if (0xB0C0..=0xB0C5).contains(&id) {
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CE, 0x04); // ENABLE=0
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CF, 0x00);
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CE, 0x01); // XRES
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CF, nw as u16);
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CE, 0x02); // YRES
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CF, nh as u16);
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CE, 0x03); // BPP=32
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CF, 32);
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CE, 0x04); // ENABLE | LFB
                            let _ = crate::syscall::sel4_x86_ioport_out16(c, 0x01CF, 0x41);
                            switched = true;
                            crate::println!("[display] Bochs VBE DISPI id=0x{:04x} switched live to {}x{}x32", id, nw, nh);
                        } else {
                            crate::println!("[display] Bochs VBE DISPI absent (id=0x{:04x}); runtime resize unsupported", id);
                        }
                    }
                }
            } else {
                crate::println!("[display] resize {}x{} refused (allowed={} need={} mapped={})", nw, nh, allowed, need_bytes, mapped);
            }
            if st.ep_ui_root_tx != 0 {
                // SAFETY: Valid Send cap to `ui-pd` EP_UI.
                let _ = unsafe {
                    sel4_send(
                        st.ep_ui_root_tx,
                        message_info_new(UI_CMD_DISPLAY_RESIZED, 0, 0, 3),
                        if switched { nw } else { 0 },
                        if switched { nh } else { 0 },
                        if switched { nw } else { 0 },
                        0,
                    )
                };
            }
            true
        }
        SUP_CMD_LINUX_VM_START => {
            #[cfg(feature = "vtx64")]
            {
                let st = &mut *core::ptr::addr_of_mut!(LAUNCHER);
                let mut slot = st.dest_slot;
                // SAFETY: Single-threaded rootserver event loop starts interactive VMM-6 guest.
                let _ = unsafe {
                    crate::vtx_linux::start_interactive_vm(
                        mr1,
                        st.ui_pml4,
                        st.ep_ui_ready,
                        st.ep_ui_root_tx,
                        &mut slot,
                        ipc,
                    )
                };
                st.dest_slot = slot;
            }
            #[cfg(not(feature = "vtx64"))]
            {
                let st = &*core::ptr::addr_of!(LAUNCHER);
                if st.ep_ui_root_tx != 0 {
                    let _ = sel4_send(
                        st.ep_ui_root_tx,
                        message_info_new(UI_CMD_LINUX_VM_STATE, 0, 0, 4),
                        0,
                        0,
                        0,
                        mr1,
                    );
                }
            }
            true
        }
        SUP_CMD_LINUX_VM_STOP => {
            #[cfg(feature = "vtx64")]
            {
                let st = &*core::ptr::addr_of!(LAUNCHER);
                // SAFETY: Single-threaded rootserver event loop stops and revokes interactive VMM-6 guest.
                unsafe { crate::vtx_linux::stop_interactive_vm(st.ep_ui_root_tx) };
            }
            true
        }
        SUP_CMD_LINUX_VM_KEY => {
            #[cfg(feature = "vtx64")]
            crate::vtx_linux::push_guest_key(mr1 as u8);
            true
        }
        SUP_CMD_LINUX_VM_PTR => {
            #[cfg(feature = "vtx64")]
            {
                let btn = (mr1 & 0xFF) as u8;
                let down = ((mr1 >> 8) & 0xFF) as u8;
                let lx = (mr2 & 0xFFFF) as u16 as i16;
                let ly = ((mr2 >> 16) & 0xFFFF) as u16 as i16;
                crate::vtx_linux::push_guest_ptr(btn, down, lx, ly);
            }
            true
        }
        SUP_CMD_LINUX_VM_XKEY => {
            #[cfg(feature = "vtx64")]
            crate::vtx_linux::push_guest_xkey(mr1 as u32);
            true
        }
        SUP_CMD_LINUX_RUN => {
            let req_len = mr1.min(112);
            let mut cmd_bytes = [0u8; 112];
            for w in 0..14 {
                let b = ipc.msg[4 + w].to_le_bytes();
                cmd_bytes[w * 8..w * 8 + 8].copy_from_slice(&b);
            }
            let cmd_str = core::str::from_utf8(&cmd_bytes[..req_len]).unwrap_or("");
            // SAFETY: Single-threaded rootserver executes ephemeral CPL3 Linux ELF and revokes its untyped.
            let res = unsafe { crate::lnx_runtime::run_linux_command(cmd_str, ipc) };
            let st = &*core::ptr::addr_of!(LAUNCHER);
            if st.ep_ui != 0 {
                // Pack: msg[0]=ok(1/0), msg[1]=exit_code(i32 as u32), msg[2]=syscalls, msg[3]=stdout_len, msg[4..57]=stdout bytes (up to 420B).
                let out_n = res.stdout_len.min(crate::lnx_runtime::MAX_LINUX_STDOUT);
                let words = 4 + (out_n + 7) / 8;
                let mut padded = [0u8; 424];
                padded[..out_n].copy_from_slice(&res.stdout[..out_n]);
                for w in 0..((out_n + 7) / 8) {
                    ipc.msg[4 + w] = usize::from_le_bytes([
                        padded[w * 8], padded[w * 8 + 1], padded[w * 8 + 2], padded[w * 8 + 3],
                        padded[w * 8 + 4], padded[w * 8 + 5], padded[w * 8 + 6], padded[w * 8 + 7],
                    ]);
                }
                let _ = sel4_send(
                    st.ep_ui_root_tx,
                    message_info_new(UI_CMD_LINUX_RESULT, 0, 0, words),
                    res.ok as usize,
                    res.exit_code as u32 as usize,
                    res.syscalls as usize,
                    out_n,
                );
            }
            true
        }
        SUP_CMD_LAUNCH_APP => {
            if let Some(kind) = AppIdKind::from_badge(mr1) {
                let emb = crate::kapp_bundles::bundle_for_app(kind);
                if !emb.is_empty() {
                    // SAFETY: Launch signed embedded `.kapp` for `kind`.
                    let _ = unsafe { launch_kapp_bundle(mr1, emb, true, ipc) };
                } else if let Some(mut disk_buf) = unsafe { load_kapp_bundle_lazy(mr1, ipc) } {
                    // SAFETY: Launch disk-loaded `.kapp` (SHA-256 + Ed25519 verified inside launch_kapp_bundle), then zero buffer.
                    let _ = unsafe { launch_kapp_bundle(mr1, &disk_buf, true, ipc) };
                    for b in disk_buf.iter_mut() {
                        unsafe { core::ptr::write_volatile(b, 0) };
                    }
                } else {
                    crate::println!("[kapp-lazy] FAILED loading badge={} from KAPPPAK1", mr1);
                }
            } else {
                crate::println!("[kapp-sup] unknown launch badge={}", mr1);
            }
            true
        }
        SUP_CMD_CLOSE_APP => {
            // SAFETY: Suspend, scrub surface, revoke 4 MiB untyped, notify UI.
            let _ = unsafe { close_kapp_by_badge(mr1, true, ipc) };
            true
        }
        SUP_CMD_GRANT_NET_CAP => {
            // SAFETY: Grant/revoke `SLOT_CELL_GW` in live child CNode.
            let _ = unsafe { set_app_net_cap(mr1, mr2 != 0, ipc) };
            true
        }
        SUP_CMD_SET_DEV_MODE => {
            set_dev_mode(mr1 != 0);
            true
        }
        SUP_CMD_RUN_CAPGRAPH => {
            // SAFETY: Walk all live active app CNodes.
            let _ = unsafe { audit_live_app_cnodes(mr1 != 0, ipc) };
            true
        }
        _ => false,
    }
}

/// Look up EP_COORD and TCB for an active app by badge (used by selftest hostile probe runner).
pub fn get_app_coord_and_tcb(badge: usize) -> Option<(usize, usize, usize, usize)> {
    // SAFETY: Single-threaded rootserver event loop reads `LAUNCHER`.
    unsafe {
        let st = &*core::ptr::addr_of!(LAUNCHER);
        st.slots
            .iter()
            .find(|s| s.active && s.badge == badge)
            .map(|s| (s.ep_coord, s.dom.tcb, s.dom.cnode, s.dom.cnode_bits))
    }
}
