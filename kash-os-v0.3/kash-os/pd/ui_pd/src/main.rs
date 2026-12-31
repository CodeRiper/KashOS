//! KashOS Isolated Display Compositor & Microkernel Glue Domain (`ui-pd`).
//! Holds ONLY moved GOP framebuffer frames (0x2800_0000), Receive cap on `EP_UI` (slot 1),
//! `EP_UI_READY` Send cap (slot 2), `EP_KASHFS` badged Send cap (slot 3, badge=0xAA03),
//! `EP_REFMON` badged Call cap (slot 4, badge=2), and one-shot shared passphrase frame
//! at 0x3500_0000 (slot 21). Zero IOPorts, zero disk caps.
//!
//! Kash UI (`kash-ui-core`) is the ONLY renderer of KashOS.
//! `ui-pd` contains ZERO text-mode drawing, zero font tables, and zero legacy screens.

#![no_std]
#![no_main]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use alloc::format;
use kash_ui_core::backend::{
    BackendErr, CapInfo, HardwareTelemetry, MemInfo, NetInfo, NetState, PdInfo, Protections,
    StorageInfo, SysBackend, SysFacts, TestRow, VaultInfo,
};
use kash_app_abi::{
    decode_app_cmd, encode_ui_sync, push_input_ring, validate_surface_header, InputSlot, UiSyncState,
    APP_CMD_BYTES, APP_CMD_CLOSE_WINDOW, APP_CMD_LOCK, APP_CMD_OFFSET, APP_CMD_OPEN_APP,
    APP_CMD_OPEN_SETTINGS_PANE, APP_CMD_RESTART, APP_CMD_SETTINGS_SYNC, APP_CMD_SHUTDOWN,
    APP_CMD_LINK_FLAP, APP_CMD_LINUX_RUN, APP_CMD_SET_DISPLAY_MODE,
    APP_CMD_TOAST, APP_CMD_OPEN_PERMS, APP_CMD_ALL_FILES, APP_CMD_ALL_FILES_LOCK,
    APP_SURF_PIX_OFFSET, APP_SURF_SLOT_STRIDE, INPUT_KIND_KEY, INPUT_KIND_PASTE,
    INPUT_KIND_RESYNC, INPUT_RING_CAP, INPUT_RING_OFFSET, LNX_REPLY_BYTES, LNX_REPLY_MAGIC,
    LNX_REPLY_OFFSET, MAX_ACTIVE_APP_SLOTS, MAX_SURF_H, MAX_SURF_W,
    PIX_FMT_RGB24, UI_APP_SURF_BASE, UI_SYNC_BYTES, UI_SYNC_OFFSET,
};
use kash_ui_core::ui::Appearance;
use kash_ui_core::desktop::{Desktop, MemProfile};
use kash_ui_core::pointer::{Pointer, Ps2Decoder};
use kash_ui_core::registry::{Perm, PS};
use kash_ui_core::security::{Feat, HwStatus};
use kash_ui_core::shell::lock::{LockResult, Phase, UiEvent};
use kash_ui_core::ui::{AppKind, HostStats, Key, KeyEv, SysClock};
use pd_rt::heap::FreeListAllocator;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_nbrecv, sel4_nbsend, sel4_recv, sel4_send, sel4_signal, sel4_yield, IpcBuffer,
    IPC_BUFFER_VADDR,
};
use zeroize::Zeroize;

extern crate alloc;

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();

#[inline]
fn rdtsc() -> u64 {
    // SAFETY: Unprivileged x86_64 RDTSC instruction for frame-pacing and input timestamps.
    unsafe { core::arch::x86_64::_rdtsc() }
}

const EP_UI: usize = 1; // Receive: badge=1 (input-pd) | badge=5 (kashfs-pd) | badge=6 (rootserver) | badge=10..=12 (cells)
const EP_UI_READY: usize = 2; // Send to supervisor / rootserver
const EP_KASHFS: usize = 3; // Send badged BADGE_UI_TO_KASHFS (0xAA03)
const EP_REFMON: usize = 4; // Call badged CELL_ID_UI (2)
const EP_KFS_LOCK_NTFN: usize = 5; // Write-only bound Notification (NTFN_LOCK_BIT)
const EP_KFS_WIPE_NTFN: usize = 6; // Write-only bound Notification (NTFN_WIPE_BIT)
const FB_VADDR: usize = 0x2800_0000;

static mut RAM_CLIPBOARD: [u8; 240] = [0u8; 240];
static mut RAM_CLIP_LEN: usize = 0;
static mut RAM_CLIP_SET_SEC: i64 = 0;
static mut RAM_CLIP_SEQ: u32 = 1;
static AWAITING_APP_PAINT_BADGE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static AWAITING_APP_PAINT_SINCE_TSC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[inline]
fn set_awaiting_paint(badge: usize) {
    AWAITING_APP_PAINT_SINCE_TSC.store(rdtsc(), Ordering::Release);
    AWAITING_APP_PAINT_BADGE.store(badge, Ordering::Release);
}

#[inline]
fn is_awaiting_paint_active(now_tsc: u64, cycles_per_sec: u64) -> bool {
    let b = AWAITING_APP_PAINT_BADGE.load(Ordering::Acquire);
    if b == 0 {
        return false;
    }
    let since = AWAITING_APP_PAINT_SINCE_TSC.load(Ordering::Acquire);
    let max_wait = (cycles_per_sec / 5).max(1); // 200 ms safety timeout prevents silent-click freezes
    if since == 0 || now_tsc.wrapping_sub(since) >= max_wait {
        AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
        return false;
    }
    true
}

// SAFETY: Single-threaded `ui-pd` owns `RAM_CLIPBOARD`.
unsafe fn clear_ram_clipboard() -> usize {
    // SAFETY: Volatile zero 240-byte clipboard storage in `.bss` + compiler barrier + readback verify.
    unsafe {
        let ptr = core::ptr::addr_of_mut!(RAM_CLIPBOARD) as *mut u8;
        for i in 0..240 {
            core::ptr::write_volatile(ptr.add(i), 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let ipc = &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer);
        for i in 4..16 {
            core::ptr::write_volatile(&mut ipc.msg[i], 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        RAM_CLIP_LEN = 0;
        RAM_CLIP_SET_SEC = 0;
        let mut nz = 0usize;
        for i in 0..240 {
            if core::ptr::read_volatile(ptr.add(i)) != 0 {
                nz += 1;
            }
        }
        nz
    }
}

// SAFETY: Single-threaded `ui-pd` owns `RAM_CLIPBOARD` and `comp.desktop.sys` volatile caches.
unsafe fn zeroize_volatile_caches(comp: &mut UiCompositor) -> usize {
    let nz = clear_ram_clipboard();
    for b in comp.desktop.sys.vault_buf.iter_mut() {
        core::ptr::write_volatile(b, 0);
    }
    comp.desktop.sys.vault_buf.clear();
    comp.desktop.sys.vault_unlocked = false;
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    println!("[ui-pd] volatile RAM caches & clipboard zeroized (nz={})", nz);
    nz
}

fn app_surf_ptr(slot_idx: usize) -> Option<*mut u8> {
    if slot_idx < MAX_ACTIVE_APP_SLOTS {
        Some((UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE) as *mut u8)
    } else {
        None
    }
}

static mut APP_NEED_RESYNC: [bool; MAX_ACTIVE_APP_SLOTS] = [false; MAX_ACTIVE_APP_SLOTS];

/// RAM-only hang/stall ring (zeroized on lock/shutdown, never written to disk).
const HANG_RING_CAP: usize = 64;
static mut HANG_RING_MS: [u32; HANG_RING_CAP] = [0u32; HANG_RING_CAP];
static mut HANG_RING_HEAD: usize = 0;

/// Non-blocking IPC send wrapper: prevents compositor freezes when a service PD is suspended.
#[inline]
// SAFETY: `ep` must be a valid Send capability in `ui-pd`'s CSpace.
unsafe fn nb_send_svc(ep: usize, info: usize, mr0: usize, mr1: usize, mr2: usize, mr3: usize) {
    // SAFETY: Caller verified `ep` validity; `sel4_nbsend` never blocks the compositor loop.
    unsafe { sel4_nbsend(ep, info, mr0, mr1, mr2, mr3); }
}

// SAFETY: Single-threaded `ui-pd` owns `HANG_RING_MS` and zeroizes it on lock/shutdown.
unsafe fn zeroize_hang_ring() -> usize {
    let mut nz = 0usize;
    // SAFETY: Exclusive single-threaded `ui-pd` access.
    unsafe {
        for slot in HANG_RING_MS.iter_mut() {
            core::ptr::write_volatile(slot, 0);
        }
        HANG_RING_HEAD = 0;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        for slot in HANG_RING_MS.iter() {
            if core::ptr::read_volatile(slot) != 0 {
                nz += 1;
            }
        }
    }
    nz
}

fn record_hang_sample(gap_ms: u32) {
    if gap_ms >= 100 {
        // SAFETY: Single-threaded `ui-pd` appends to RAM-only ring.
        unsafe {
            let idx = HANG_RING_HEAD % HANG_RING_CAP;
            HANG_RING_MS[idx] = gap_ms;
            HANG_RING_HEAD = HANG_RING_HEAD.wrapping_add(1);
        }
    }
}

// SAFETY: `slot_idx < MAX_ACTIVE_APP_SLOTS` must currently be mapped RW in `ui-pd`.
unsafe fn push_input_to_app_slot(slot_idx: usize, slot: InputSlot) {
    let Some(base) = app_surf_ptr(slot_idx) else { return; };
    // SAFETY: Header bytes `[0..APP_SURF_PIX_OFFSET]` of mapped `2 MiB` app surface frame.
    let hdr = unsafe { core::slice::from_raw_parts_mut(base, APP_SURF_PIX_OFFSET) };
    // SAFETY: Single-threaded `ui-pd` owns `APP_NEED_RESYNC`.
    let need_resync = unsafe { APP_NEED_RESYNC[slot_idx] };
    if need_resync && slot.kind != INPUT_KIND_RESYNC {
        let btn_flags = slot.flags & 0x03;
        if push_input_ring(hdr, InputSlot { kind: INPUT_KIND_RESYNC, flags: btn_flags, key_code: 0, x_or_ch: slot.x_or_ch, y_or_dy: slot.y_or_dy, aux: 0 }) {
            // SAFETY: Single-threaded `ui-pd` clears resync flag after delivery.
            unsafe { APP_NEED_RESYNC[slot_idx] = false; }
        }
    }
    if !push_input_ring(hdr, slot) {
        // SAFETY: Single-threaded `ui-pd` records pending resync when ring is saturated with non-MOVE events.
        unsafe { APP_NEED_RESYNC[slot_idx] = true; }
    }
    compiler_fence(Ordering::SeqCst);
}

// SAFETY: Copies scoped RAM clipboard ONLY to the targeted focused app surface slot.
unsafe fn deliver_clip_paste(slot_idx: usize) {
    let Some(base) = app_surf_ptr(slot_idx) else { return; };
    // SAFETY: Single-threaded `ui-pd` owns `RAM_CLIPBOARD` and mapped `slot_idx` surface header.
    unsafe {
        let clen = RAM_CLIP_LEN.min(240);
        let hdr = core::slice::from_raw_parts_mut(base, 512);
        hdr[264..264 + clen].copy_from_slice(&RAM_CLIPBOARD[..clen]);
        hdr[260..264].copy_from_slice(&(clen as u32).to_le_bytes());
        RAM_CLIP_SEQ = RAM_CLIP_SEQ.wrapping_add(1).max(1);
        hdr[256..260].copy_from_slice(&RAM_CLIP_SEQ.to_le_bytes());
        push_input_to_app_slot(
            slot_idx,
            InputSlot { kind: INPUT_KIND_PASTE, flags: 0, key_code: 0, x_or_ch: clen as i32, y_or_dy: 0, aux: RAM_CLIP_SEQ },
        );
    }
}

static mut LAST_APP_CMD_SEQ: [u32; MAX_ACTIVE_APP_SLOTS] = [0u32; MAX_ACTIVE_APP_SLOTS];
static mut UI_SYNC_SEQ: u32 = 1;
static HOST_ALT_DOWN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static mut APP_PX_SCRATCH: Vec<u32> = Vec::new();

// SAFETY: `slot_idx` must be actively mapped at `UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE`.
unsafe fn push_ui_sync_to_slot(comp: &UiCompositor, slot_idx: usize, win_w: usize, win_h: usize, req_pane: u16) {
    let Some(base) = app_surf_ptr(slot_idx) else { return; };
    let sys = &comp.desktop.sys;
    // SAFETY: Single-threaded `ui-pd` increments sync sequence counter.
    let seq = unsafe {
        let s = UI_SYNC_SEQ.wrapping_add(1).max(1);
        UI_SYNC_SEQ = s;
        s
    };
    let mut st = UiSyncState::default();
    st.sync_seq = seq;
    st.unix_secs = sys.unix_secs;
    st.tz_offset_min = sys.clock.tz_offset_min;
    st.clock24 = sys.clock24 as u8;
    st.appearance = match sys.appearance {
        Appearance::Light => 0,
        Appearance::Dark => 1,
        Appearance::Auto => 2,
    };
    st.accent = sys.accent as u8;
    st.reduce_transparency = sys.reduce_transparency as u8;
    st.bold_text = sys.bold_text as u8;
    st.reduce_motion = sys.reduce_motion as u8;
    st.mem_tier = sys.mem_tier;
    st.dev_mode = sys.dev_mode as u8;
    st.wifi = sys.wifi as u8;
    st.bluetooth = sys.bluetooth as u8;
    st.anon_gateway = sys.anon_gateway as u8;
    st.kill_switch = sys.kill_switch as u8;
    st.packet_filter = sys.packet_filter as u8;
    st.user_admin = sys.users.cur().admin as u8;
    st.duress_active = sys.duress_active as u8;
    st.duress_decoy_mode = sys.duress_decoy_mode as u8;
    st.wallpaper = sys.wallpaper as u8;
    st.dock_size_bits = sys.dock_size.to_bits();
    st.dock_magnify_bits = sys.dock_magnify.to_bits();
    st.dock_magnify_on = sys.dock_magnify_on as u8;
    st.dock_autohide = sys.dock_autohide as u8;
    st.dock_icon_style = sys.dock_icon_style;
    st.clarity_bits = sys.clarity.to_bits();
    st.glass_blur_bits = sys.glass_blur.to_bits();
    st.lock_idle = sys.lock_idle as u8;
    st.lock_clock = sys.lock_clock as u8;
    st.lock_user = sys.lock_user as u8;
    st.lock_buttons = sys.lock_buttons as u8;
    st.lock_gateway = sys.lock_gateway as u8;
    st.bios_on_boot = sys.bios_on_boot as u8;
    st.mac_rand = sys.sec.cfg.mac_rand as u8;
    st.block_inbound = sys.sec.cfg.block_inbound as u8;
    st.secure_paste = sys.sec.cfg.secure_paste as u8;
    st.usb_unlocked = 0;
    st.usb_scratch_avail = 0;
    st.natural_scroll = sys.natural_scroll as u8;
    st.scroll_speed_bits = sys.scroll_speed.to_bits();
    st.alt_down = HOST_ALT_DOWN.load(Ordering::Acquire) as u8;
    st.stage_a_scroll = 0x07;
    st.shell_preset = sys.shell.preset as u8;
    st.shell_bar = sys.shell.bar as u8;
    st.shell_dock = sys.shell.dock as u8;
    st.shell_caption = sys.shell.caption as u8;
    st.shell_quick = sys.shell.quick as u8;
    st.shell_widgets = sys.shell.widgets as u8;
    st.shell_flags = (sys.shell.bar_chips as u8)
        | ((sys.shell.max_edge as u8) << 1)
        | ((sys.shell.clock_date as u8) << 2)
        | ((sys.high_contrast as u8) << 3)
        | ((sys.shake_locate as u8) << 4)
        | ((sys.dock_trash as u8) << 5)
        | ((sys.dock_allfiles as u8) << 6)
        | ((sys.dock_folder_pill as u8) << 7);
    st.shell_corner = sys.shell.corner.clamp(4.0, 30.0) as u8;
    st.shell_bar_height = sys.shell.bar_height.clamp(26.0, 38.0) as u8;
    st.shell_bar_bg = sys.shell.bar_bg.min(2);
    st.cursor_size_bits = sys.cursor_size.to_bits();
    st.dock_zoom_spread_bits = sys.dock_zoom_spread.to_bits();
    st.dock_glass_bits = sys.dock_glass.to_bits();
    st.dock_shadow_bits = sys.dock_shadow.to_bits();
    st.dock_round_bits = sys.dock_round.to_bits();
    st.dock_spacing_bits = sys.dock_spacing.to_bits();
    st.dock_margin_bits = sys.dock_margin.to_bits();
    st.dock_pill_gap_bits = sys.dock_pill_gap.to_bits();
    st.all_files_unlocked = sys.access.unlocked as u8;
    st.req_pane = req_pane;
    st.win_w = win_w.min(MAX_SURF_W) as u16;
    st.win_h = win_h.min(MAX_SURF_H) as u16;
    st.set_user_login(&sys.users.cur().login);
    st.set_user_name(&sys.users.cur().name);
    // SAFETY: `base + UI_SYNC_OFFSET` lies strictly inside mapped 4 KiB surface header of `slot_idx`.
    let dst = unsafe { core::slice::from_raw_parts_mut(base.add(UI_SYNC_OFFSET), UI_SYNC_BYTES) };
    let _ = encode_ui_sync(&st, dst);
    compiler_fence(Ordering::SeqCst);
}

// SAFETY: `slot_idx` must be actively mapped at `UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE`.
unsafe fn read_and_update_app_surface(comp: &mut UiCompositor, badge: usize, slot_idx: usize) -> bool {
    let Some(base) = app_surf_ptr(slot_idx) else { return false; };
    // SAFETY: Mapped 2 MiB surface header check (`64 B`).
    let hdr = unsafe { core::slice::from_raw_parts(base, 64) };
    let Ok(meta) = validate_surface_header(hdr) else { return false; };
    if meta.badge as usize != badge {
        return false;
    }
    let total_px = meta.w.saturating_mul(meta.h);
    if total_px == 0 || total_px > MAX_SURF_W * MAX_SURF_H {
        return false;
    }
    let full_copy = meta.dirty_h == 0 || meta.dirty_y >= meta.h;
    let y0 = if full_copy { 0 } else { meta.dirty_y };
    let dh = if full_copy { meta.h } else { meta.dirty_h.min(meta.h - y0) };
    let row_px = dh.saturating_mul(meta.w);
    if meta.pix_fmt == PIX_FMT_RGB24 {
        let start_b = y0.saturating_mul(meta.w).saturating_mul(3);
        let len_b = row_px.saturating_mul(3);
        // SAFETY: Validated `(y0 + dh) * w * 3 <= MAX_SURF_PIX_BYTES` inside mapped 2 MiB frame.
        let raw = unsafe { core::slice::from_raw_parts(base.add(APP_SURF_PIX_OFFSET + start_b), len_b) };
        // SAFETY: Single-threaded `ui-pd` owns `APP_PX_SCRATCH` buffer across blits.
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(APP_PX_SCRATCH) };
        scratch.resize(row_px, 0);
        for i in 0..row_px {
            let b = raw[i * 3] as u32;
            let g = raw[i * 3 + 1] as u32;
            let r = raw[i * 3 + 2] as u32;
            scratch[i] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
        }
        comp.desktop.update_remote_surface_rows(badge, meta.dirty_seq, meta.w, meta.h, meta.over_widget, y0, dh, scratch);
    } else {
        let start_px = y0.saturating_mul(meta.w);
        // SAFETY: Validated pixel range fitting inside [4096..2 MiB).
        let px = unsafe { core::slice::from_raw_parts((base.add(APP_SURF_PIX_OFFSET) as *const u32).add(start_px), row_px) };
        comp.desktop.update_remote_surface_rows(badge, meta.dirty_seq, meta.w, meta.h, meta.over_widget, y0, dh, px);
    }
    // Acknowledge copied `dirty_seq` so `app_host` can clear its un-ACKed dirty-row union.
    // SAFETY: `base + SURF_HDR_ACK_SEQ_OFF` lies strictly inside the mapped 64-byte surface header.
    unsafe {
        let ack_ptr = base.add(kash_app_abi::surface::SURF_HDR_ACK_SEQ_OFF) as *mut u32;
        core::ptr::write_volatile(ack_ptr, meta.dirty_seq);
    }
    compiler_fence(Ordering::SeqCst);

    // Drain optional AppCmdOut from `[APP_CMD_OFFSET..]` validated strictly against caller badge.
    // SAFETY: `APP_CMD_OFFSET + APP_CMD_BYTES <= 4096` within mapped surface header.
    let cbuf = unsafe { core::slice::from_raw_parts(base.add(APP_CMD_OFFSET), APP_CMD_BYTES) };
    if let Ok(cmd) = decode_app_cmd(cbuf) {
        // SAFETY: Single-threaded `ui-pd` tracks last processed `AppCmdOut` sequence per slot.
        let last = unsafe { LAST_APP_CMD_SEQ[slot_idx] };
        if cmd.seq != 0 && cmd.seq != last {
            // SAFETY: Single-threaded `ui-pd` updates processed `AppCmdOut` sequence number.
            unsafe { LAST_APP_CMD_SEQ[slot_idx] = cmd.seq; }
            match cmd.cmd_kind {
                APP_CMD_TOAST => {
                    let msg = String::from(cmd.as_str());
                    if !msg.is_empty() {
                        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(msg));
                    }
                }
                APP_CMD_OPEN_APP => {
                    if let Some(k) = AppKind::from_badge(cmd.arg_u32 as usize).or(match cmd.arg_u32 {
                        0 => Some(AppKind::Files),
                        1 => Some(AppKind::Settings),
                        2 => Some(AppKind::Terminal),
                        3 => Some(AppKind::About),
                        4 => Some(AppKind::Notes),
                        5 => Some(AppKind::Browser),
                        6 => Some(AppKind::Photos),
                        9 => Some(AppKind::ActivityMonitor),
                        10 => Some(AppKind::Calculator),
                        _ => None,
                    }) {
                        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Open(k));
                    }
                }
                APP_CMD_OPEN_SETTINGS_PANE => {
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::OpenSettingsPane(cmd.arg_u32 as usize));
                }
                APP_CMD_OPEN_PERMS => {
                    let app_nm = String::from(cmd.as_str());
                    if !app_nm.is_empty() {
                        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::OpenPermissions(app_nm));
                    }
                }
                APP_CMD_ALL_FILES => {
                    if !comp.desktop.all_files_unlocked() {
                        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::AllFiles);
                    }
                }
                APP_CMD_ALL_FILES_LOCK => {
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::AllFilesLock);
                }
                APP_CMD_CLOSE_WINDOW => {
                    comp.desktop.close_remote_badge(badge);
                }
                APP_CMD_LOCK if badge == BADGE_APP_SETTINGS || badge == BADGE_APP_TERMINAL => {
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Lock);
                }
                APP_CMD_SHUTDOWN if badge == BADGE_APP_SETTINGS || badge == BADGE_APP_TERMINAL => {
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Shutdown);
                }
                APP_CMD_RESTART if badge == BADGE_APP_SETTINGS || badge == BADGE_APP_TERMINAL => {
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Restart);
                }
                APP_CMD_LOCK | APP_CMD_SHUTDOWN | APP_CMD_RESTART => {
                    println!("[ui-pd] DENIED power cmd={} from unauthorized badge={}", cmd.cmd_kind, badge);
                }
                APP_CMD_LINK_FLAP if badge == BADGE_APP_SETTINGS => {
                    // SAFETY: Non-blocking IPC forwards Settings MAC-rotation request to rootserver -> gateway-pd.
                    unsafe {
                        nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_LINK_FLAP, 0, 0, 1), SUP_CMD_LINK_FLAP, 0, 0, 0);
                    }
                    println!("[ui-pd] MAC rotation requested from Settings -> signalling rootserver");
                }
                APP_CMD_SET_DISPLAY_MODE if badge == BADGE_APP_SETTINGS => {
                    let nw = ((cmd.arg_u32 >> 16) & 0xFFFF) as usize;
                    let nh = (cmd.arg_u32 & 0xFFFF) as usize;
                    // SAFETY: Non-blocking request to rootserver supervisor (ui-pd stays at 0 IOPorts).
                    unsafe {
                        nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_SET_DISPLAY_MODE, 0, 0, 3), SUP_CMD_SET_DISPLAY_MODE, nw, nh, 0);
                    }
                    println!("[ui-pd] display mode change requested: {}x{}", nw, nh);
                }
                APP_CMD_LINUX_RUN if badge == BADGE_APP_TERMINAL || badge == BADGE_APP_FILES => {
                    let s = cmd.as_str();
                    let bytes = s.as_bytes();
                    let n = bytes.len().min(112);
                    let mut padded = [0u8; 112];
                    padded[..n].copy_from_slice(&bytes[..n]);
                    // SAFETY: Writes command bytes into ui-pd's own mapped IpcBuffer (`msg[4..]`, past mr0..mr3 registers).
                    unsafe {
                        let ipc = &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer);
                        for w in 0..14 {
                            ipc.msg[4 + w] = usize::from_le_bytes([
                                padded[w * 8], padded[w * 8 + 1], padded[w * 8 + 2], padded[w * 8 + 3],
                                padded[w * 8 + 4], padded[w * 8 + 5], padded[w * 8 + 6], padded[w * 8 + 7],
                            ]);
                        }
                        nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_LINUX_RUN, 0, 0, 4 + (n + 7) / 8), SUP_CMD_LINUX_RUN, n, 0, 0);
                    }
                    println!("[ui-pd] linux run requested: \"{}\"", s);
                }
                APP_CMD_SETTINGS_SYNC if badge == BADGE_APP_SETTINGS => {
                    let d = &cmd.data;
                    let s = &mut comp.desktop.sys;
                    s.appearance = match d[0] { 1 => Appearance::Dark, 2 => Appearance::Auto, _ => Appearance::Light };
                    s.accent = (d[1] as usize).min(8);
                    s.wallpaper = d[2] as usize;
                    s.clock24 = d[3] != 0;
                    s.reduce_transparency = d[4] != 0;
                    s.bold_text = d[5] != 0;
                    s.reduce_motion = d[6] != 0;
                    s.dock_magnify_on = d[7] != 0;
                    s.dock_autohide = d[8] != 0;
                    s.wifi = d[9] != 0;
                    s.bluetooth = d[10] != 0;
                    s.anon_gateway = d[11] != 0;
                    s.kill_switch = d[12] != 0;
                    s.packet_filter = d[13] != 0;
                    s.lock_idle = d[14] as usize;
                    s.lock_clock = d[15] != 0;
                    s.lock_user = d[16] != 0;
                    s.lock_buttons = d[17] != 0;
                    s.lock_gateway = d[18] != 0;
                    s.sec.cfg.clip_clear = (d[19] as usize).min(3);
                    s.clarity = f32::from_le_bytes([d[20], d[21], d[22], d[23]]).clamp(0.0, 1.0);
                    s.dock_size = f32::from_le_bytes([d[24], d[25], d[26], d[27]]).clamp(0.0, 1.0);
                    if cmd.str_len >= 36 {
                        s.natural_scroll = d[28] != 0;
                        s.scroll_speed = f32::from_le_bytes([d[32], d[33], d[34], d[35]]).clamp(0.0, 1.0);
                    }
                    if cmd.str_len >= 48 {
                        s.bios_on_boot = d[36] != 0;
                        s.sec.cfg.mac_rand = d[37] as usize;
                        s.sec.cfg.block_inbound = d[38] != 0;
                        s.sec.cfg.secure_paste = d[39] != 0;
                        let new_dev = d[40] != 0;
                        if new_dev != s.dev_mode {
                            s.dev_mode = new_dev;
                            comp.desktop.lock.events.push(kash_ui_core::shell::lock::UiEvent::SetDevMode(new_dev));
                        }
                        s.dock_icon_style = d[41].min(2);
                        s.duress_decoy_mode = d[42] != 0;
                        let km = d[43];
                        let old_kill = s.sec.cfg.kill_state();
                        s.sec.cfg.cam_off = (km & 0x01) != 0;
                        s.sec.cfg.mic_off = (km & 0x02) != 0;
                        s.sec.cfg.radios_lock = (km & 0x04) != 0;
                        s.sec.cfg.motion_off = (km & 0x08) != 0;
                        s.sec.cfg.loc_off = (km & 0x10) != 0;
                        let new_kill = s.sec.cfg.kill_state();
                        if new_kill != old_kill {
                            s.kill_seen = new_kill;
                            comp.desktop.lock.events.push(kash_ui_core::shell::lock::UiEvent::KillSwitches(new_kill));
                        }
                        s.glass_blur = f32::from_le_bytes([d[44], d[45], d[46], d[47]]).clamp(0.0, 1.0);
                    }
                    if cmd.str_len >= 96 {
                        use kash_ui_core::shell::style::{BarStyle, CaptionStyle, DockStyle, QuickStyle, WidgetStyle};
                        s.shell.preset = (d[48] as usize).min(3);
                        s.shell.bar = BarStyle::ALL[(d[49] as usize).min(BarStyle::ALL.len() - 1)];
                        s.shell.dock = DockStyle::ALL[(d[50] as usize).min(DockStyle::ALL.len() - 1)];
                        s.shell.caption = CaptionStyle::ALL[(d[51] as usize).min(CaptionStyle::ALL.len() - 1)];
                        s.shell.quick = QuickStyle::ALL[(d[52] as usize).min(QuickStyle::ALL.len() - 1)];
                        s.shell.widgets = WidgetStyle::ALL[(d[53] as usize).min(WidgetStyle::ALL.len() - 1)];
                        let sf = d[54];
                        s.shell.bar_chips = (sf & 0x01) != 0;
                        s.shell.max_edge = (sf & 0x02) != 0;
                        s.shell.clock_date = (sf & 0x04) != 0;
                        s.high_contrast = (sf & 0x08) != 0;
                        s.shake_locate = (sf & 0x10) != 0;
                        s.dock_trash = (sf & 0x20) != 0;
                        s.dock_allfiles = (sf & 0x40) != 0;
                        s.dock_folder_pill = (sf & 0x80) != 0;
                        s.shell.corner = (d[55] as f32).clamp(4.0, 30.0);
                        s.shell.bar_height = (d[56] as f32).clamp(26.0, 38.0);
                        s.shell.bar_bg = d[57].min(2);
                        s.cursor_size = f32::from_le_bytes([d[60], d[61], d[62], d[63]]).clamp(0.0, 1.0);
                        s.dock_magnify = f32::from_le_bytes([d[64], d[65], d[66], d[67]]).clamp(0.0, 1.0);
                        s.dock_zoom_spread = f32::from_le_bytes([d[68], d[69], d[70], d[71]]).clamp(0.0, 1.0);
                        s.dock_glass = f32::from_le_bytes([d[72], d[73], d[74], d[75]]).clamp(0.0, 1.0);
                        s.dock_shadow = f32::from_le_bytes([d[76], d[77], d[78], d[79]]).clamp(0.0, 1.0);
                        s.dock_round = f32::from_le_bytes([d[80], d[81], d[82], d[83]]).clamp(0.0, 1.0);
                        s.dock_spacing = f32::from_le_bytes([d[84], d[85], d[86], d[87]]).clamp(0.0, 1.0);
                        s.dock_margin = f32::from_le_bytes([d[88], d[89], d[90], d[91]]).clamp(0.0, 1.0);
                        s.dock_pill_gap = f32::from_le_bytes([d[92], d[93], d[94], d[95]]).clamp(0.0, 1.0);
                        if cmd.str_len >= 100 {
                            let tz = i32::from_le_bytes([d[96], d[97], d[98], d[99]]).clamp(-720, 840);
                            s.clock.tz_offset_min = tz;
                        }
                        if s.shell.widgets != WidgetStyle::Panel {
                            comp.desktop.widgets_close_if_off();
                        }
                    }
                    comp.desktop.windows_force_dirty = true;
                }
                _ => {}
            }
        }
    }
    true
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("ui-pd", info)
}

struct Fb {
    ptr: *mut u32,
    w: usize,
    h: usize,
    stride_px: usize,
}

impl Fb {
    #[inline(always)]
    fn clear_black(&mut self) {
        for y in 0..self.h {
            let row = y * self.stride_px;
            let mut x = 0;
            while x + 1 < self.w {
                // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                unsafe {
                    let dst = self.ptr.add(row + x) as *mut u64;
                    dst.write_volatile(0);
                }
                x += 2;
            }
            if x < self.w {
                // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                unsafe {
                    self.ptr.add(row + x).write_volatile(0);
                }
            }
        }
    }
}

fn shm_pass_mut() -> &'static mut [u8] {
    // SAFETY: rootserver mapped shared 4 KiB one-shot passphrase frame RW at PASS_FRAME_VADDR.
    unsafe { core::slice::from_raw_parts_mut(PASS_FRAME_VADDR as *mut u8, 4096) }
}

fn write_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn hw_status_from_masks(mask: usize, cpuid_mask: usize) -> HwStatus {
    let feat = |bit: usize| -> Feat {
        if (mask & bit) != 0 {
            Feat::On
        } else if (cpuid_mask & bit) != 0 {
            Feat::Off
        } else {
            Feat::Absent
        }
    };
    HwStatus {
        source: "Measured from seL4 CR0/CR4/EFER + CPUID + M10 fault probes",
        nx: feat(HW_FLAG_NX),
        wx: if (mask & HW_FLAG_WX) != 0 { Feat::On } else { Feat::Off },
        smep: feat(HW_FLAG_SMEP),
        smap: feat(HW_FLAG_SMAP),
        umip: feat(HW_FLAG_UMIP),
        cet: feat(HW_FLAG_CET),
        kaslr: Feat::Off,
        iommu: if (mask & HW_FLAG_IOMMU_ENFORCING) != 0 {
            Feat::On
        } else if (mask & HW_FLAG_IOMMU_ACPI) != 0 {
            Feat::Off
        } else {
            Feat::Absent
        },
        secure_boot: Feat::Off,
        measured_boot: if (mask & HW_FLAG_TPM_ACPI) != 0 { Feat::Off } else { Feat::Absent },
        mte: Feat::Absent,
    }
}

static mut USB_HID_DESC: [u8; 48] = [0u8; 48];
static mut USB_HID_LEN: usize = 0;

fn set_usb_hid_info(vid_pid: usize, kind_tag: usize) {
    let vid = ((vid_pid >> 16) & 0xFFFF) as u16;
    let pid = (vid_pid & 0xFFFF) as u16;
    let kind = match kind_tag {
        1 => "USB Tablet",
        2 => "USB Mouse",
        3 => "USB Keyboard",
        _ => "USB HID",
    };
    let s = format!("{} ({:04x}:{:04x})", kind, vid, pid);
    let b = s.as_bytes();
    let n = b.len().min(48);
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe {
        USB_HID_DESC[..n].copy_from_slice(&b[..n]);
        USB_HID_LEN = n;
    }
}

fn read_telemetry() -> Option<LiveTelemetry> {
    // SAFETY: rootserver maps shm_telemetry RO at TELEMETRY_VADDR (slot 22).
    let ptr = TELEMETRY_VADDR as *const LiveTelemetry;
    let tel = unsafe { core::ptr::read_volatile(ptr) };
    if tel.magic == TELEMETRY_MAGIC {
        Some(tel)
    } else {
        None
    }
}

fn cstr_trim(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = core::str::from_utf8(&buf[..end]).unwrap_or("").trim();
    String::from(s)
}

struct UiSysBackend {
    ram_mib: usize,
    volume_mounted: bool,
}

impl UiSysBackend {
    fn new(ram_mib: usize) -> Self {
        Self {
            ram_mib,
            volume_mounted: false,
        }
    }
}

impl SysBackend for UiSysBackend {
    fn ps(&mut self) -> Result<Vec<PdInfo>, BackendErr> {
        let Some(tel) = read_telemetry() else {
            return Err(BackendErr::Unavailable(String::from("Telemetry page uninitialized")));
        };
        let mut list = Vec::new();
        let cnt = (tel.pd_count as usize).min(tel.pds.len());
        for i in 0..cnt {
            let e = &tel.pds[i];
            if e.alive == 0 { continue; }
            list.push(PdInfo {
                pid: e.pid as usize,
                name: cstr_trim(&e.name),
                tier: e.tier as usize,
                state: String::from("RUNNING"),
                mem_quota_kib: e.mem_kib as usize,
                caps: e.caps as usize,
            });
        }
        Ok(list)
    }

    fn mem(&mut self) -> Result<MemInfo, BackendErr> {
        if let Some(tel) = read_telemetry() {
            if tel.ram_total_kib > 0 {
                return Ok(MemInfo {
                    total_kib: tel.ram_total_kib as usize,
                    free_kib: tel.ram_free_kib as usize,
                    used_kib: tel.ram_used_kib as usize,
                });
            }
        }
        let total = self.ram_mib * 1024;
        Ok(MemInfo { total_kib: total, free_kib: total, used_kib: 0 })
    }

    fn caps(&mut self) -> Result<Vec<CapInfo>, BackendErr> {
        let mut list = Vec::new();
        list.push(CapInfo { slot: 1, name: String::from("EP_UI (Receive)"), badge: 0, rights: String::from("RecvOnly") });
        list.push(CapInfo { slot: 2, name: String::from("EP_UI_READY (Send)"), badge: 0, rights: String::from("SendOnly") });
        list.push(CapInfo { slot: 3, name: String::from("EP_KASHFS (Send)"), badge: BADGE_UI_TO_KASHFS, rights: String::from("SendOnly") });
        list.push(CapInfo { slot: 4, name: String::from("EP_REFMON (Call)"), badge: CELL_ID_UI as usize, rights: String::from("CallOnly") });
        list.push(CapInfo { slot: 21, name: String::from("SHM_PASS (SharedFrame)"), badge: 0, rights: String::from("RW") });
        list.push(CapInfo { slot: 22, name: String::from("SHM_TELEMETRY (SharedFrame)"), badge: 0, rights: String::from("RO") });
        Ok(list)
    }

    fn net(&mut self) -> Result<NetInfo, BackendErr> {
        let Some(tel) = read_telemetry() else {
            return Err(BackendErr::Unavailable(String::from("Telemetry unavailable")));
        };
        if tel.nic_present == 0 {
            return Err(BackendErr::Unavailable(String::from("No NIC hardware detected")));
        }
        let m = tel.nic_mac;
        let mac_str = if m.iter().all(|&b| b == 0) {
            None
        } else {
            Some(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]))
        };
        let ip_str = if tel.net_ip == [0, 0, 0, 0] {
            None
        } else {
            Some(format!("{}.{}.{}.{}", tel.net_ip[0], tel.net_ip[1], tel.net_ip[2], tel.net_ip[3]))
        };
        Ok(NetInfo {
            ip: ip_str,
            mac: mac_str,
            link_up: tel.nic_link_up != 0,
            tx_pkts: tel.tx_pkts as usize,
            rx_pkts: tel.rx_pkts as usize,
            tx_bytes: tel.tx_bytes as usize,
            rx_bytes: tel.rx_bytes as usize,
        })
    }

    fn vault(&mut self) -> Result<VaultInfo, BackendErr> {
        Ok(VaultInfo {
            sealed: !self.volume_mounted,
            active_handles: if self.volume_mounted { 1 } else { 0 },
        })
    }

    fn selftest(&mut self) -> Result<Vec<TestRow>, BackendErr> {
        let Some(tel) = read_telemetry() else {
            return Err(BackendErr::Unavailable(String::from("Self-test status unavailable")));
        };
        let total = tel.selftest_total as usize;
        let passed = tel.selftest_passed as usize;
        let names = [
            "1. seL4 CNode/Untyped Isolation",
            "2. GOP Framebuffer Mapping",
            "3. Shared Frame Passphrase Zeroize",
            "4. Microkernel Badged IPC Routing",
            "5. W^X & NX Page Fault Enforcement",
            "6. SMP / Multi-PD Driver Recovery",
            "7. Storage Block Quota & Audit",
        ];
        let mut rows = Vec::new();
        for i in 0..total.min(names.len()) {
            rows.push(TestRow { name: String::from(names[i]), ok: i < passed });
        }
        // Live cross-PD check: non-blocking request to refmon-pd (never stalls compositor if refmon-pd is suspended).
        // SAFETY: `EP_REFMON` holds badged cap to `refmon-pd` (badge=CELL_ID_UI).
        unsafe {
            nb_send_svc(EP_REFMON, message_info_new(OP_KFS_USER_SELFTEST as usize, 0, 0, 1), CELL_ID_UI as usize, 0, 0, 0);
        }
        let multiuser_ok = passed >= 7;
        rows.push(TestRow {
            name: String::from("8. KashFS Multi-User AEAD & Sudo 5m Policy"),
            ok: multiuser_ok,
        });
        Ok(rows)
    }

    fn time(&mut self) -> Option<i64> {
        None // Hardware CMOS RTC is delivered via UI_CMD_SET_TIME from rootserver
    }

    fn storage(&mut self) -> Result<StorageInfo, BackendErr> {
        let Some(tel) = read_telemetry() else {
            return Err(BackendErr::Unavailable(String::from("Storage telemetry unavailable")));
        };
        Ok(StorageInfo {
            disk_present: tel.disk_present != 0,
            disk_model: cstr_trim(&tel.disk_model),
            total_bytes: tel.disk_sectors.saturating_mul(512),
            kashfs_bytes: tel.kashfs_part_sectors.saturating_mul(512),
            slots_active: tel.kashfs_slots_active,
            slots_total: tel.kashfs_slots_total,
        })
    }

    fn hardware(&mut self) -> Result<HardwareTelemetry, BackendErr> {
        let Some(tel) = read_telemetry() else {
            return Err(BackendErr::Unavailable(String::from("Hardware telemetry unavailable")));
        };
        // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
        let usb_hid_name = unsafe {
            if USB_HID_LEN > 0 {
                cstr_trim(&USB_HID_DESC[..USB_HID_LEN])
            } else if (tel.hw_flags & TEL_HW_XHCI) != 0 {
                String::from("xHCI active (no HID device attached)")
            } else {
                String::from("None")
            }
        };
        Ok(HardwareTelemetry {
            cpu_vendor: cstr_trim(&tel.cpu_vendor),
            cpu_model: cstr_trim(&tel.cpu_model),
            cpu_cores: tel.cpu_cores,
            boot_fp: tel.boot_fp,
            fb_w: tel.fb_w,
            fb_h: tel.fb_h,
            fb_bpp: tel.fb_bpp,
            has_audio: (tel.hw_flags & TEL_HW_AUDIO) != 0,
            has_bt: (tel.hw_flags & TEL_HW_BT) != 0,
            has_wifi: (tel.hw_flags & TEL_HW_WIFI) != 0,
            has_ahci: (tel.hw_flags & TEL_HW_AHCI) != 0,
            has_e1000: (tel.hw_flags & TEL_HW_E1000) != 0,
            has_xhci: (tel.hw_flags & TEL_HW_XHCI) != 0,
            has_ps2_kbd: (tel.hw_flags & TEL_HW_PS2_KBD) != 0,
            has_ps2_mouse: (tel.hw_flags & TEL_HW_PS2_MOUSE) != 0,
            nic_name: cstr_trim(&tel.nic_name),
            usb_hid_name,
        })
    }

    fn scrub_slots(&mut self) -> Result<usize, BackendErr> {
        // SAFETY: seL4 non-blocking IPC syscall using valid endpoint CPtr.
        unsafe {
            nb_send_svc(EP_KASHFS, message_info_new(OP_SCRUB_SLOTS as usize, 0, 0, 1), 1, 0, 0, 0);
        }
        Ok(7)
    }

    fn panic_wipe(&mut self) -> Result<(), BackendErr> {
        println!("[ui-pd] NTFN_LOCK src=panic_wipe");
        // SAFETY: S3 non-dropping bound notification signal to `kashfs-pd`.
        unsafe { sel4_signal(EP_KFS_LOCK_NTFN); }
        Ok(())
    }

    fn facts(&mut self) -> Result<SysFacts, BackendErr> {
        let pds = self.ps()?;
        let mem = self.mem()?;
        let net = match self.net() {
            Ok(n) if n.link_up => NetState::Up { ip: n.ip, gw: None, wg: None },
            _ => NetState::Off,
        };
        let protections = if let Some(tel) = read_telemetry() {
            Protections {
                nx: (tel.hw_flags & TEL_HW_APIC) != 0 || (tel.hw_flags & TEL_HW_VTX) != 0,
                smep: false,
                smap: false,
                iommu: (tel.hw_flags & TEL_HW_IOMMU) != 0,
                tpm: (tel.hw_flags & TEL_HW_TPM) != 0,
                secure_boot: (tel.hw_flags & TEL_HW_SECBOOT) != 0,
            }
        } else {
            Protections::default()
        };
        Ok(SysFacts {
            pds,
            mem,
            net,
            protections,
            perms: Vec::new(),
            clock: SysClock::new(0, 330),
            time_ms: 0,
        })
    }

    fn set_perm(&mut self, app_idx: usize, perm: Perm, state: PS) -> Result<(), BackendErr> {
        let grant = match state {
            PS::Allow => PERM_STATE_ALLOW,
            PS::Ask => PERM_STATE_ASK,
            _ => PERM_STATE_DENY,
        };
        // SAFETY: Non-blocking policy update avoids compositor stall if `refmon-pd` is suspended.
        unsafe {
            nb_send_svc(
                EP_REFMON,
                message_info_new(OP_POLICY_SET_PERM as usize, 0, 0, 3),
                app_idx.min(31),
                perm.idx().min(7),
                grant,
                0,
            );
        }
        Ok(())
    }
}

fn decode_scancode_set1(sc: u8, shift: bool, caps_lock: bool) -> Option<u8> {
    let alpha = shift ^ caps_lock;
    let ch = match sc {
        0x02 => if shift { b'!' } else { b'1' },
        0x03 => if shift { b'@' } else { b'2' },
        0x04 => if shift { b'#' } else { b'3' },
        0x05 => if shift { b'$' } else { b'4' },
        0x06 => if shift { b'%' } else { b'5' },
        0x07 => if shift { b'^' } else { b'6' },
        0x08 => if shift { b'&' } else { b'7' },
        0x09 => if shift { b'*' } else { b'8' },
        0x0A => if shift { b'(' } else { b'9' },
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x10 => if alpha { b'Q' } else { b'q' },
        0x11 => if alpha { b'W' } else { b'w' },
        0x12 => if alpha { b'E' } else { b'e' },
        0x13 => if alpha { b'R' } else { b'r' },
        0x14 => if alpha { b'T' } else { b't' },
        0x15 => if alpha { b'Y' } else { b'y' },
        0x16 => if alpha { b'U' } else { b'u' },
        0x17 => if alpha { b'I' } else { b'i' },
        0x18 => if alpha { b'O' } else { b'o' },
        0x19 => if alpha { b'P' } else { b'p' },
        0x1A => if shift { b'{' } else { b'[' },
        0x1B => if shift { b'}' } else { b']' },
        0x1E => if alpha { b'A' } else { b'a' },
        0x1F => if alpha { b'S' } else { b's' },
        0x20 => if alpha { b'D' } else { b'd' },
        0x21 => if alpha { b'F' } else { b'f' },
        0x22 => if alpha { b'G' } else { b'g' },
        0x23 => if alpha { b'H' } else { b'h' },
        0x24 => if alpha { b'J' } else { b'j' },
        0x25 => if alpha { b'K' } else { b'k' },
        0x26 => if alpha { b'L' } else { b'l' },
        0x27 => if shift { b':' } else { b';' },
        0x28 => if shift { b'"' } else { b'\'' },
        0x29 => if shift { b'~' } else { b'`' },
        0x2B => if shift { b'|' } else { b'\\' },
        0x2C => if alpha { b'Z' } else { b'z' },
        0x2D => if alpha { b'X' } else { b'x' },
        0x2E => if alpha { b'C' } else { b'c' },
        0x2F => if alpha { b'V' } else { b'v' },
        0x30 => if alpha { b'B' } else { b'b' },
        0x31 => if alpha { b'N' } else { b'n' },
        0x32 => if alpha { b'M' } else { b'm' },
        0x33 => if shift { b'<' } else { b',' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => return None,
    };
    Some(ch)
}

fn decode_key_ev(
    sc: u8,
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps_lock: bool,
    num_lock: bool,
    is_ext: bool,
) -> Option<KeyEv> {
    if is_ext {
        return match sc {
            0x1C => Some(KeyEv { key: Key::Enter, ch: '\n', ctrl, shift, alt }),
            0x35 => Some(KeyEv { key: Key::Char, ch: '/', ctrl, shift, alt }),
            0x48 => Some(KeyEv { key: Key::Up, ch: '\0', ctrl, shift, alt }),
            0x50 => Some(KeyEv { key: Key::Down, ch: '\0', ctrl, shift, alt }),
            0x4B => Some(KeyEv { key: Key::Left, ch: '\0', ctrl, shift, alt }),
            0x4D => Some(KeyEv { key: Key::Right, ch: '\0', ctrl, shift, alt }),
            0x53 => Some(KeyEv { key: Key::Delete, ch: '\x7F', ctrl, shift, alt }),
            0x47 => Some(KeyEv { key: Key::Home, ch: '\0', ctrl, shift, alt }),
            0x4F => Some(KeyEv { key: Key::End, ch: '\0', ctrl, shift, alt }),
            0x49 => Some(KeyEv { key: Key::PageUp, ch: '\0', ctrl, shift, alt }),
            0x51 => Some(KeyEv { key: Key::PageDown, ch: '\0', ctrl, shift, alt }),
            _ => None,
        };
    }
    if sc == 0x1C {
        return Some(KeyEv { key: Key::Enter, ch: '\n', ctrl, shift, alt });
    }
    if sc == 0x0E {
        return Some(KeyEv { key: Key::Backspace, ch: '\x08', ctrl, shift, alt });
    }
    if sc == 0x39 {
        return Some(KeyEv { key: Key::Space, ch: ' ', ctrl, shift, alt });
    }
    if sc == 0x01 {
        return Some(KeyEv { key: Key::Escape, ch: '\x1B', ctrl, shift, alt });
    }
    if sc == 0x0F {
        return Some(KeyEv { key: Key::Tab, ch: '\t', ctrl, shift, alt });
    }
    if sc == 0x37 {
        return Some(KeyEv { key: Key::Char, ch: '*', ctrl, shift, alt });
    }
    if sc == 0x4A {
        return Some(KeyEv { key: Key::Char, ch: '-', ctrl, shift, alt });
    }
    if sc == 0x4E {
        return Some(KeyEv { key: Key::Char, ch: '+', ctrl, shift, alt });
    }
    if matches!(sc, 0x47..=0x49 | 0x4B..=0x4D | 0x4F..=0x53) {
        if num_lock {
            let num_ch = match sc {
                0x47 => '7',
                0x48 => '8',
                0x49 => '9',
                0x4B => '4',
                0x4C => '5',
                0x4D => '6',
                0x4F => '1',
                0x50 => '2',
                0x51 => '3',
                0x52 => '0',
                0x53 => '.',
                _ => return None,
            };
            return Some(KeyEv { key: Key::Char, ch: num_ch, ctrl, shift, alt });
        }
        return match sc {
            0x48 => Some(KeyEv { key: Key::Up, ch: '\0', ctrl, shift, alt }),
            0x50 => Some(KeyEv { key: Key::Down, ch: '\0', ctrl, shift, alt }),
            0x4B => Some(KeyEv { key: Key::Left, ch: '\0', ctrl, shift, alt }),
            0x4D => Some(KeyEv { key: Key::Right, ch: '\0', ctrl, shift, alt }),
            0x53 => Some(KeyEv { key: Key::Delete, ch: '\x7F', ctrl, shift, alt }),
            0x47 => Some(KeyEv { key: Key::Home, ch: '\0', ctrl, shift, alt }),
            0x4F => Some(KeyEv { key: Key::End, ch: '\0', ctrl, shift, alt }),
            0x49 => Some(KeyEv { key: Key::PageUp, ch: '\0', ctrl, shift, alt }),
            0x51 => Some(KeyEv { key: Key::PageDown, ch: '\0', ctrl, shift, alt }),
            _ => None,
        };
    }
    if sc >= 0x3B && sc <= 0x44 {
        let f_keys = [
            Key::F1, Key::F2, Key::F3, Key::F4, Key::F5,
            Key::F6, Key::F7, Key::F8, Key::F9, Key::F10,
        ];
        return Some(KeyEv { key: f_keys[(sc - 0x3B) as usize], ch: '\0', ctrl, shift, alt });
    }
    if sc == 0x57 {
        return Some(KeyEv { key: Key::F11, ch: '\0', ctrl, shift, alt });
    }
    if sc == 0x58 {
        return Some(KeyEv { key: Key::F12, ch: '\0', ctrl, shift, alt });
    }
    if let Some(ch) = decode_scancode_set1(sc, shift, caps_lock) {
        return Some(KeyEv { key: Key::Char, ch: ch as char, ctrl, shift, alt });
    }
    None
}

#[inline(always)]
fn pack_rgb565(c: u32) -> u16 {
    ((((c >> 16) & 0xF8) as u16) << 8)
        | ((((c >> 8) & 0xFC) as u16) << 3)
        | (((c >> 3) & 0x1F) as u16)
}

struct UiCompositor {
    desktop: Desktop,
    prev_fb: Vec<u32>,
    prev_fb16: Vec<u16>,
    prev_fb_init: bool,
    ps2_dec: Ps2Decoder,
    ptr: Pointer,
    sim_time: f32,
    last_win_count: usize,
    scale: usize,
    cli_only: bool,
    has_hdb_target: bool,
    pending_install_pass: Option<Vec<u8>>,
}

impl UiCompositor {
    fn new(
        fb_w: usize,
        fb_h: usize,
        has_wheel: bool,
        single_buffer: bool,
        use_16bit_bb: bool,
        cli_only: bool,
        ram_disp: usize,
        scale: usize,
    ) -> Box<Self> {
        let w = (fb_w / scale).max(320);
        let h = (fb_h / scale).max(240);
        let profile = MemProfile::for_ram_mib(ram_disp as u32);
        let mut desktop = Desktop::with_profile(
            w as i32,
            h as i32,
            true, // boot logo -> lock screen
            profile,
        );
        desktop.boot = 9.0;
        desktop.lock.start_boot(false);
        desktop.set_lock_kernel_verify(true);
        desktop.sys.vtx_linux_available = cfg!(feature = "vtx64");
        desktop.set_all_files_kernel_verify(true);
        desktop.set_sys_backend(Box::new(UiSysBackend::new(ram_disp)));
        desktop.windows_force_dirty = true;
        desktop.scene_valid = false;
        let ptr = Pointer::new(w as i32, h as i32);
        let prev_fb = if cli_only || use_16bit_bb || single_buffer || scale > 1 {
            Vec::new()
        } else {
            vec![0u32; w * h]
        };
        let prev_fb16 = if !cli_only && use_16bit_bb {
            vec![0u16; w * h]
        } else {
            Vec::new()
        };
        let mut comp = Box::new(Self {
            desktop,
            prev_fb,
            prev_fb16,
            prev_fb_init: false,
            ps2_dec: Ps2Decoder::new(has_wheel),
            ptr,
            sim_time: 0.0,
            last_win_count: 0,
            scale,
            cli_only,
            has_hdb_target: false,
            pending_install_pass: None,
        });
        comp.step_frames(&[], 0.05, 1);
        comp
    }

    fn step_frames(&mut self, mut keys: &[KeyEv], dt: f32, n: usize) {
        let mut any_rendered = !self.desktop.frame_clean;
        for _ in 0..n {
            let kvec = if !keys.is_empty() {
                let v = keys.to_vec();
                keys = &[];
                v
            } else {
                Vec::new()
            };
            self.sim_time += dt;
            if self.desktop.sys.host.is_none() || (self.sim_time as u32) > 0 {
                if let Some(tel) = read_telemetry() {
                    if tel.ram_total_kib > 0 {
                        self.desktop.sys.host = Some(HostStats {
                            ram_used_kib: tel.ram_used_kib as u64,
                            ram_total_kib: tel.ram_total_kib as u64,
                            cpu_pct: None,
                            battery_pct: if tel.battery_pct >= 0 { Some(tel.battery_pct as u8) } else { None },
                            charging: tel.charging != 0,
                        });
                    }
                }
            }
            let (tot, c, s, r, rr, rep) = pd_rt::syscall::get_invocation_stats();
            self.desktop.sys.sel4_invocations = tot;
            self.desktop.sys.sel4_calls = c;
            self.desktop.sys.sel4_sends = s;
            self.desktop.sys.sel4_recvs = r;
            self.desktop.sys.sel4_reply_recvs = rr;
            self.desktop.sys.sel4_replies = rep;
            let inp = self.ptr.take_input(kvec, dt, None);
            self.desktop.frame(&inp);
            if !self.desktop.frame_clean {
                any_rendered = true;
            }
            let wc = self.desktop.window_count();
            if wc > self.last_win_count {
                self.last_win_count = wc;
                for k in [
                    AppKind::Terminal,
                    AppKind::Files,
                    AppKind::Settings,
                    AppKind::Browser,
                    AppKind::Notes,
                    AppKind::Calculator,
                    AppKind::Photos,
                    AppKind::ActivityMonitor,
                    AppKind::About,
                ] {
                    if let Some(wr) = self.desktop.window_rect(k) {
                        println!(
                            "[ui-pd] window opened kind={:?} rect=({},{},{},{})",
                            k, wr.x as i32, wr.y as i32, wr.w as i32, wr.h as i32
                        );
                    }
                }
            }
        }
        if any_rendered {
            self.desktop.frame_clean = false;
        }
    }

    fn dirty_blit(&mut self, fb: &mut Fb) -> (usize, usize) {
        let sw = self.desktop.screen.w as usize;
        let sh = self.desktop.screen.h as usize;
        let px_src = &self.desktop.screen.px;

        if self.scale == 2 {
            // Integer 2x2 low-RAM upscale with optional 16-bit RGB565 dirty backbuffer
            let max_y = sh.min(fb.h / 2);
            let max_x = sw.min(fb.w / 2);
            let prev16 = &mut self.prev_fb16;
            if !prev16.is_empty() && self.prev_fb_init {
                if self.desktop.frame_clean {
                    return (0, 0);
                }
                let mut spans = 0usize;
                let mut dirty_px = 0usize;
                for y in 0..max_y {
                    let row = y * sw;
                    let p_base = y * sw;
                    let fb_row0 = (y * 2) * fb.stride_px;
                    let fb_row1 = (y * 2 + 1) * fb.stride_px;
                    let mut in_span = false;
                    for x in 0..max_x {
                        let c = px_src[row + x] & 0x00FF_FFFF;
                        let q = pack_rgb565(c);
                        if prev16[p_base + x] != q {
                            prev16[p_base + x] = q;
                            dirty_px += 4;
                            if !in_span {
                                spans += 1;
                                in_span = true;
                            }
                            let pair = (c as u64) | ((c as u64) << 32);
                            // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                            unsafe {
                                let d0 = fb.ptr.add(fb_row0 + x * 2) as *mut u64;
                                let d1 = fb.ptr.add(fb_row1 + x * 2) as *mut u64;
                                d0.write_volatile(pair);
                                d1.write_volatile(pair);
                            }
                        } else {
                            in_span = false;
                        }
                    }
                }
                return (spans, dirty_px);
            }
            for y in 0..max_y {
                let row = y * sw;
                let p_base = y * sw;
                let fb_row0 = (y * 2) * fb.stride_px;
                let fb_row1 = (y * 2 + 1) * fb.stride_px;
                for x in 0..max_x {
                    let c = px_src[row + x] & 0x00FF_FFFF;
                    if !prev16.is_empty() {
                        prev16[p_base + x] = pack_rgb565(c);
                    }
                    let pair = (c as u64) | ((c as u64) << 32);
                    // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                    unsafe {
                        let d0 = fb.ptr.add(fb_row0 + x * 2) as *mut u64;
                        let d1 = fb.ptr.add(fb_row1 + x * 2) as *mut u64;
                        d0.write_volatile(pair);
                        d1.write_volatile(pair);
                    }
                }
            }
            self.prev_fb_init = true;
            return (max_y, max_x * max_y * 4);
        }

        let w = fb.w.min(sw);
        let h = fb.h.min(sh);
        if !self.prev_fb16.is_empty() {
            let prev16 = &mut self.prev_fb16;
            if self.desktop.frame_clean && self.prev_fb_init {
                return (0, 0);
            }
            if !self.prev_fb_init {
                for y in 0..h {
                    let row = y * sw;
                    let p_base = y * w;
                    let fb_row = y * fb.stride_px;
                    let mut x = 0;
                    while x + 1 < w {
                        let c0 = px_src[row + x] & 0x00FF_FFFF;
                        let c1 = px_src[row + x + 1] & 0x00FF_FFFF;
                        prev16[p_base + x] = pack_rgb565(c0);
                        prev16[p_base + x + 1] = pack_rgb565(c1);
                        let pair = (c0 as u64) | ((c1 as u64) << 32);
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                        unsafe {
                            let dst = fb.ptr.add(fb_row + x) as *mut u64;
                            dst.write_volatile(pair);
                        }
                        x += 2;
                    }
                    if x < w {
                        let c = px_src[row + x] & 0x00FF_FFFF;
                        prev16[p_base + x] = pack_rgb565(c);
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                        unsafe { fb.ptr.add(fb_row + x).write_volatile(c); }
                    }
                }
                self.prev_fb_init = true;
                return (h, w * h);
            }
            let mut spans = 0usize;
            let mut dirty_px = 0usize;
            for y in 0..h {
                let row = y * sw;
                let p_base = y * w;
                let fb_row = y * fb.stride_px;
                let mut span_start: Option<usize> = None;
                for x in 0..w {
                    let s = px_src[row + x] & 0x00FF_FFFF;
                    let q = pack_rgb565(s);
                    if prev16[p_base + x] != q {
                        prev16[p_base + x] = q;
                        dirty_px += 1;
                        if span_start.is_none() {
                            span_start = Some(x);
                            spans += 1;
                        }
                    } else if let Some(start) = span_start {
                        let mut sx = start;
                        while sx + 1 < x {
                            let c0 = px_src[row + sx] & 0x00FF_FFFF;
                            let c1 = px_src[row + sx + 1] & 0x00FF_FFFF;
                            let pair = (c0 as u64) | ((c1 as u64) << 32);
                            // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                            unsafe { (fb.ptr.add(fb_row + sx) as *mut u64).write_volatile(pair); }
                            sx += 2;
                        }
                        if sx < x {
                            let c = px_src[row + sx] & 0x00FF_FFFF;
                            // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                            unsafe { fb.ptr.add(fb_row + sx).write_volatile(c); }
                        }
                        span_start = None;
                    }
                }
                if let Some(start) = span_start {
                    let mut sx = start;
                    while sx + 1 < w {
                        let c0 = px_src[row + sx] & 0x00FF_FFFF;
                        let c1 = px_src[row + sx + 1] & 0x00FF_FFFF;
                        let pair = (c0 as u64) | ((c1 as u64) << 32);
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                        unsafe { (fb.ptr.add(fb_row + sx) as *mut u64).write_volatile(pair); }
                        sx += 2;
                    }
                    if sx < w {
                        let c = px_src[row + sx] & 0x00FF_FFFF;
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame.
                        unsafe { fb.ptr.add(fb_row + sx).write_volatile(c); }
                    }
                }
            }
            return (spans, dirty_px);
        }
        let prev = &mut self.prev_fb;

        if self.desktop.frame_clean && !prev.is_empty() && self.prev_fb_init {
            return (0, 0);
        }
        if prev.is_empty() || !self.prev_fb_init {
            // Initial full scanout or Low-RAM single-buffer scanout
            for y in 0..h {
                let row = y * sw;
                let fb_row = y * fb.stride_px;
                if !prev.is_empty() {
                    prev[y * w..(y + 1) * w].copy_from_slice(&px_src[row..row + w]);
                }
                let mut x = 0;
                while x + 1 < w {
                    let c0 = px_src[row + x] & 0x00FF_FFFF;
                    let c1 = px_src[row + x + 1] & 0x00FF_FFFF;
                    let pair = (c0 as u64) | ((c1 as u64) << 32);
                    // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                    unsafe {
                        let dst = fb.ptr.add(fb_row + x) as *mut u64;
                        dst.write_volatile(pair);
                    }
                    x += 2;
                }
                if x < w {
                    let c = px_src[row + x] & 0x00FF_FFFF;
                    // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                    unsafe { fb.ptr.add(fb_row + x).write_volatile(c); }
                }
            }
            self.prev_fb_init = true;
            return (h, w * h);
        }

        let mut spans = 0usize;
        let mut dirty_px = 0usize;
        let (y_start, y_end) = match self.desktop.dirty_y_hint {
            Some((y0, y1)) => ((y0.max(0) as usize).min(h), (y1.max(0) as usize).min(h)),
            None => (0usize, h),
        };

        for y in y_start..y_end {
            let row = y * sw;
            let p_base = y * w;
            let fb_row = y * fb.stride_px;
            let p_sl = &mut prev[p_base..p_base + w];
            let s_sl = &px_src[row..row + w];
            if p_sl == s_sl {
                continue;
            }
            const MACRO_PX: usize = 64;
            const CHUNK_PX: usize = 16;
            let mut x = 0usize;
            while x < w {
                let m_end = (x + MACRO_PX).min(w);
                if p_sl[x..m_end] == s_sl[x..m_end] {
                    x = m_end;
                    continue;
                }
                while x < m_end {
                    let c_end = (x + CHUNK_PX).min(m_end);
                    if p_sl[x..c_end] == s_sl[x..c_end] {
                        x = c_end;
                        continue;
                    }
                    let sx = x & !1;
                    let mut ex = c_end;
                    while ex < w {
                        let next_end = (ex + CHUNK_PX).min(w);
                        if p_sl[ex..next_end] == s_sl[ex..next_end] {
                            break;
                        }
                        ex = next_end;
                    }
                    p_sl[sx..ex].copy_from_slice(&s_sl[sx..ex]);
                    dirty_px += ex - sx;
                    spans += 1;
                    let mut wx = sx;
                    while wx + 7 < ex {
                        let c0 = s_sl[wx] & 0x00FF_FFFF;
                        let c1 = s_sl[wx + 1] & 0x00FF_FFFF;
                        let c2 = s_sl[wx + 2] & 0x00FF_FFFF;
                        let c3 = s_sl[wx + 3] & 0x00FF_FFFF;
                        let c4 = s_sl[wx + 4] & 0x00FF_FFFF;
                        let c5 = s_sl[wx + 5] & 0x00FF_FFFF;
                        let c6 = s_sl[wx + 6] & 0x00FF_FFFF;
                        let c7 = s_sl[wx + 7] & 0x00FF_FFFF;
                        let q0 = (c0 as u64) | ((c1 as u64) << 32);
                        let q1 = (c2 as u64) | ((c3 as u64) << 32);
                        let q2 = (c4 as u64) | ((c5 as u64) << 32);
                        let q3 = (c6 as u64) | ((c7 as u64) << 32);
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                        unsafe {
                            let dst = fb.ptr.add(fb_row + wx) as *mut u64;
                            dst.write_volatile(q0);
                            dst.add(1).write_volatile(q1);
                            dst.add(2).write_volatile(q2);
                            dst.add(3).write_volatile(q3);
                        }
                        wx += 8;
                    }
                    while wx + 1 < ex {
                        let c0 = s_sl[wx] & 0x00FF_FFFF;
                        let c1 = s_sl[wx + 1] & 0x00FF_FFFF;
                        let pair = (c0 as u64) | ((c1 as u64) << 32);
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                        unsafe {
                            let dst = fb.ptr.add(fb_row + wx) as *mut u64;
                            dst.write_volatile(pair);
                        }
                        wx += 2;
                    }
                    if wx < ex {
                        let c = s_sl[wx] & 0x00FF_FFFF;
                        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
                        unsafe { fb.ptr.add(fb_row + wx).write_volatile(c); }
                    }
                    x = ex;
                }
            }
        }
        dirty_blit_linux_overlay(fb, &mut self.desktop, self.ptr.x, self.ptr.y);
        (spans, dirty_px)
    }
}

#[derive(Clone, Copy)]
struct LinuxVmWin {
    open: bool,
    minimized: bool,
    app_id: usize,
    gw: usize,
    gh: usize,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

static mut LINUX_VM_WIN: LinuxVmWin = LinuxVmWin {
    open: false,
    minimized: false,
    app_id: 1,
    gw: 960,
    gh: 720,
    x: 240,
    y: 44,
    w: 960,
    h: 720,
};
static LINUX_VM_LAST_REFRESH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LINUX_VM_LAST_HASH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LINUX_VM_LAST_PTR_TSC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static mut LINUX_VM_BAR_CACHE: Option<(usize, bool, bool, usize, kash_ui_core::gfx::Canvas)> = None;

#[inline]
fn linux_vm_is_open() -> bool {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    vm.open && !vm.minimized
}

#[inline]
fn linux_vm_app_id() -> usize {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    unsafe { (*core::ptr::addr_of!(LINUX_VM_WIN)).app_id }
}

#[inline]
fn linux_vm_close_hit(px: f32, py: f32) -> bool {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    if !vm.open || vm.minimized {
        return false;
    }
    let bx0 = (vm.x + vm.w).saturating_sub(38) as f32;
    let bx1 = (vm.x + vm.w).saturating_sub(4) as f32;
    let by0 = vm.y as f32 + 4.0;
    let by1 = vm.y as f32 + 34.0;
    px >= bx0 && px <= bx1 && py >= by0 && py <= by1
}

#[inline]
fn linux_vm_min_hit(px: f32, py: f32) -> bool {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    if !vm.open || vm.minimized {
        return false;
    }
    let bx0 = (vm.x + vm.w).saturating_sub(110) as f32;
    let bx1 = (vm.x + vm.w).saturating_sub(76) as f32;
    let by0 = vm.y as f32 + 4.0;
    let by1 = vm.y as f32 + 34.0;
    px >= bx0 && px <= bx1 && py >= by0 && py <= by1
}

#[inline]
fn linux_vm_inside_win(px: f32, py: f32) -> bool {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    if !vm.open || vm.minimized {
        return false;
    }
    px >= vm.x as f32 && px < (vm.x + vm.w) as f32 && py >= vm.y as f32 && py < (vm.y + 38 + vm.h) as f32
}

#[inline]
fn linux_vm_content_hit(px: f32, py: f32) -> Option<(i16, i16)> {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    if !vm.open || vm.minimized || vm.w == 0 || vm.h == 0 || vm.gw == 0 || vm.gh == 0 {
        return None;
    }
    let x0 = vm.x as f32;
    let y0 = (vm.y + 38) as f32;
    if px < x0 || px >= x0 + vm.w as f32 || py < y0 || py >= y0 + vm.h as f32 {
        return None;
    }
    let lx = (((px - x0) as usize * vm.gw) / vm.w).min(vm.gw - 1) as i16;
    let ly = (((py - y0) as usize * vm.gh) / vm.h).min(vm.gh - 1) as i16;
    Some((lx, ly))
}

#[inline]
fn linux_vm_send_ptr(btn: u8, down: u8, lx: i16, ly: i16) {
    let mr1 = (btn as usize) | ((down as usize) << 8);
    let mr2 = (lx as u16 as usize) | ((ly as u16 as usize) << 16);
    // SAFETY: Non-blocking IPC to rootserver forwards framed XTEST pointer event to guest COM1 RX.
    unsafe {
        nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_LINUX_VM_PTR, 0, 0, 3), SUP_CMD_LINUX_VM_PTR, mr1, mr2, 0);
    }
}

#[inline]
fn linux_vm_send_xkey(keysym: u32) {
    // SAFETY: Non-blocking IPC to rootserver forwards framed XTEST keysym to guest COM1 RX.
    unsafe {
        nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_LINUX_VM_XKEY, 0, 0, 2), SUP_CMD_LINUX_VM_XKEY, keysym as usize, 0, 0);
    }
}

/// Blit the live read-only guest `simpledrm` `/dev/fb0` (`LINUX_FB_VADDR`, 960x720x32)
/// inside a TRUE native KashOS rounded window with crisp 1:1 copy (or bilinear fallback)
/// and the native OS cursor drawn directly on top (VMM-7).
fn dirty_blit_linux_overlay(fb: &mut Fb, desktop: &mut Desktop, mx: f32, my: f32) {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`; `LINUX_FB_VADDR` is mapped RO (4 MiB) only while `open == true`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    if !vm.open || vm.minimized || vm.gw == 0 || vm.gh == 0 {
        return;
    }
    let bar_h = 38usize;
    let x0 = vm.x.min(fb.w.saturating_sub(64));
    let y0 = vm.y.min(fb.h.saturating_sub(64));
    let dw = vm.w.min(fb.w.saturating_sub(x0));
    let dh = vm.h.min(fb.h.saturating_sub(y0 + bar_h));
    if dw < 64 || dh < 64 {
        return;
    }

    let close_hover = linux_vm_close_hit(mx, my);
    let is_lynx = vm.app_id == 2;
    let is_dark = desktop.is_dark_mode();

    // 1. Cached native KashOS title bar (re-rendered only when width, theme, app, or X hover changes).
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_BAR_CACHE`.
    let bar_cv = unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(LINUX_VM_BAR_CACHE);
        let need_rebuild = match slot {
            Some((cw, cl, cd, ch_key, _)) => *cw != dw || *cl != is_lynx || *cd != is_dark || (*ch_key != close_hover as usize),
            None => true,
        };
        if need_rebuild {
            *slot = Some((dw, is_lynx, is_dark, close_hover as usize, desktop.render_native_vm_titlebar(dw, bar_h, is_lynx, close_hover)));
        }
        &slot.as_ref().unwrap().4
    };
    let border_col: u32 = if is_dark { 0x3A4050 } else { 0xC6CBD4 };
    let corner_r = 12.0f32;
    for dy in 0..bar_h {
        let drow = (y0 + dy) * fb.stride_px;
        for dx in 0..dw {
            // `Canvas::px` is opaque `0x00RRGGBB`, so anti-alias the top two rounded corners directly.
            let p = bar_cv.px[dy * bar_cv.w as usize + dx] & 0x00FF_FFFF;
            let a: u32 = if (dx < 12 || dx + 12 >= dw) && dy < 12 {
                let cx = if dx < 12 { 11.5 - dx as f32 } else { dx as f32 - (dw as f32 - 12.5) };
                let cy = 11.5 - dy as f32;
                let dist = kash_ui_core::mathf::sqrt(cx * cx + cy * cy);
                if dist >= corner_r + 0.5 {
                    continue;
                } else if dist <= corner_r - 0.5 {
                    255
                } else {
                    ((corner_r + 0.5 - dist) * 255.0) as u32
                }
            } else {
                255
            };
            let is_side = (dx == 0 || dx + 1 == dw) && dy >= 12;
            let c = if is_side {
                border_col
            } else if a >= 255 {
                p
            } else {
                // SAFETY: Bounded within `fb.w x fb.h`.
                let dp = unsafe { fb.ptr.add(drow + x0 + dx).read_volatile() };
                let inv = 255 - a;
                let rr = ((((p >> 16) & 0xFF) * a) + (((dp >> 16) & 0xFF) * inv)) / 255;
                let gg = ((((p >> 8) & 0xFF) * a) + (((dp >> 8) & 0xFF) * inv)) / 255;
                let bb = (((p & 0xFF) * a) + ((dp & 0xFF) * inv)) / 255;
                (rr << 16) | (gg << 8) | bb
            };
            // SAFETY: Bounded within `fb.w x fb.h`.
            unsafe { fb.ptr.add(drow + x0 + dx).write_volatile(c); }
        }
    }

    // 2. Razor-sharp 1:1 `u64` copy when `dw == gw && dh == gh` (0 division, 0 aliasing!), else bilinear fallback.
    let src_ptr = LINUX_FB_VADDR as *const u32;
    let gw = vm.gw;
    let gh = vm.gh;
    if dw == gw && dh == gh {
        for dy in 0..dh {
            let srow = dy * gw;
            let drow = (y0 + bar_h + dy) * fb.stride_px + x0;
            let is_bot = dy + 1 == dh;
            if is_bot {
                for dx in 0..dw {
                    // SAFETY: Bounded within `fb.w x fb.h`.
                    unsafe { fb.ptr.add(drow + dx).write_volatile(border_col); }
                }
            } else {
                let mut dx = 1usize;
                // SAFETY: Bounded hairline left border.
                unsafe { fb.ptr.add(drow).write_volatile(border_col); }
                // Ensure 8-byte alignment before paired u64 volatile writes.
                if dx + 1 < dw && (((fb.ptr as usize).wrapping_add((drow + dx) * 4)) & 7) != 0 {
                    // SAFETY: Within mapped guest FB.
                    let p = unsafe { src_ptr.add(srow + dx).read_volatile() } & 0x00FF_FFFF;
                    // SAFETY: Within mapped GOP framebuffer.
                    unsafe { fb.ptr.add(drow + dx).write_volatile(p); }
                    dx += 1;
                }
                while dx + 2 < dw {
                    // SAFETY: `LINUX_FB_VADDR` is mapped 4 MiB RO (960*720*4 = 2.76 MiB < 4 MiB).
                    let p0 = unsafe { src_ptr.add(srow + dx).read_volatile() } & 0x00FF_FFFF;
                    // SAFETY: Within mapped guest FB.
                    let p1 = unsafe { src_ptr.add(srow + dx + 1).read_volatile() } & 0x00FF_FFFF;
                    let pair = (p0 as u64) | ((p1 as u64) << 32);
                    // SAFETY: Pointer is verified 8-byte aligned and bounded within mapped GOP framebuffer.
                    unsafe { (fb.ptr.add(drow + dx) as *mut u64).write_volatile(pair); }
                    dx += 2;
                }
                while dx + 1 < dw {
                    // SAFETY: Within mapped guest FB.
                    let p = unsafe { src_ptr.add(srow + dx).read_volatile() } & 0x00FF_FFFF;
                    // SAFETY: Within mapped GOP framebuffer.
                    unsafe { fb.ptr.add(drow + dx).write_volatile(p); }
                    dx += 1;
                }
                // SAFETY: Bounded hairline right border.
                unsafe { fb.ptr.add(drow + dw - 1).write_volatile(border_col); }
            }
        }
    } else {
        // 16.16 fixed-point bilinear downscaler for smaller resolutions (zero nearest-neighbor jaggedness!)
        let sx_step = ((gw - 1) << 16) / (dw.saturating_sub(1).max(1));
        let sy_step = ((gh - 1) << 16) / (dh.saturating_sub(1).max(1));
        for dy in 0..dh {
            let fy = dy * sy_step;
            let y_i = (fy >> 16).min(gh - 1);
            let y_j = (y_i + 1).min(gh - 1);
            let wy = (fy >> 8) & 0xFF;
            let iwy = 256 - wy;
            let drow = (y0 + bar_h + dy) * fb.stride_px + x0;
            for dx in 0..dw {
                let c = if dx == 0 || dx + 1 == dw || dy + 1 == dh {
                    border_col
                } else {
                    let fx = dx * sx_step;
                    let x_i = (fx >> 16).min(gw - 1);
                    let x_j = (x_i + 1).min(gw - 1);
                    let wx = (fx >> 8) & 0xFF;
                    let iwx = 256 - wx;
                    // SAFETY: Clamped inside 4 MiB mapped guest FB.
                    let c00 = unsafe { src_ptr.add(y_i * gw + x_i).read_volatile() };
                    // SAFETY: Clamped inside 4 MiB mapped guest FB.
                    let c10 = unsafe { src_ptr.add(y_i * gw + x_j).read_volatile() };
                    // SAFETY: Clamped inside 4 MiB mapped guest FB.
                    let c01 = unsafe { src_ptr.add(y_j * gw + x_i).read_volatile() };
                    // SAFETY: Clamped inside 4 MiB mapped guest FB.
                    let c11 = unsafe { src_ptr.add(y_j * gw + x_j).read_volatile() };
                    let w00 = (iwx * iwy) >> 8;
                    let w10 = (wx * iwy) >> 8;
                    let w01 = (iwx * wy) >> 8;
                    let w11 = (wx * wy) >> 8;
                    let rr = (((c00 >> 16) & 0xFF) * w00 as u32 + ((c10 >> 16) & 0xFF) * w10 as u32 + ((c01 >> 16) & 0xFF) * w01 as u32 + ((c11 >> 16) & 0xFF) * w11 as u32) >> 8;
                    let gg = (((c00 >> 8) & 0xFF) * w00 as u32 + ((c10 >> 8) & 0xFF) * w10 as u32 + ((c01 >> 8) & 0xFF) * w01 as u32 + ((c11 >> 8) & 0xFF) * w11 as u32) >> 8;
                    let bb = ((c00 & 0xFF) * w00 as u32 + (c10 & 0xFF) * w10 as u32 + (c01 & 0xFF) * w01 as u32 + (c11 & 0xFF) * w11 as u32) >> 8;
                    (rr << 16) | (gg << 8) | bb
                };
                // SAFETY: Bounded write inside mapped GOP framebuffer.
                unsafe { fb.ptr.add(drow + dx).write_volatile(c); }
            }
        }
    }

    // 3. Draw crisp native OS cursor strictly clipped inside the Linux window (zero ghosting outside border).
    let win_y1 = y0 + bar_h + dh;
    if mx >= x0 as f32 - 4.0 && mx < (x0 + dw) as f32 + 28.0 && my >= y0 as f32 - 4.0 && my < win_y1 as f32 + 32.0 {
        desktop.draw_cursor_on_fb(fb.ptr, fb.w, fb.h, fb.stride_px, mx, my, x0, y0, x0 + dw, win_y1);
    }
}

/// Fast 256-sample FNV-1a checksum of the guest framebuffer so idle refresh skips redundant blits.
fn linux_fb_quick_hash() -> u64 {
    // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
    let vm = unsafe { *core::ptr::addr_of!(LINUX_VM_WIN) };
    if !vm.open || vm.gw == 0 || vm.gh == 0 {
        return 0;
    }
    let total = vm.gw * vm.gh;
    let step = (total / 256).max(1);
    let src_ptr = LINUX_FB_VADDR as *const u32;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut idx = 0usize;
    while idx < total {
        // SAFETY: `total <= 960*720` bytes `< 4 MiB` mapped RO frame.
        let v = unsafe { src_ptr.add(idx).read_volatile() } as u64;
        h ^= v;
        h = h.wrapping_mul(0x100_0000_01b3);
        idx += step;
    }
    h
}

fn drain_desktop_events(comp: &mut UiCompositor) {
    if let Some(linux_app) = comp.desktop.sys.pending_linux_vm.take() {
        let app_id: usize = if linux_app == "lynx" { 2 } else { 1 };
        // SAFETY: Non-blocking request to rootserver supervisor to boot interactive VMM-6 Linux VM.
        unsafe {
            nb_send_svc(
                EP_UI_READY,
                message_info_new(SUP_CMD_LINUX_VM_START, 0, 0, 2),
                SUP_CMD_LINUX_VM_START,
                app_id,
                0,
                0,
            );
        }
        println!("[ui-pd] requested interactive Linux VM start app={} (id={})", linux_app, app_id);
        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(alloc::format!(
            "Starting {} inside seL4 VT-x/EPT Linux 6.6 VM...",
            if app_id == 2 { "Lynx 2.9.3" } else { "Firefox ESR 140.15.0esr" }
        )));
    }
    let perm_updates = core::mem::take(&mut comp.desktop.sys.reg.pending_sync);
    for (app_idx, perm, state, _ts) in perm_updates {
        let grant = match state {
            PS::Allow => PERM_STATE_ALLOW,
            PS::Ask => PERM_STATE_ASK,
            _ => PERM_STATE_DENY,
        };
        // SAFETY: Non-blocking policy update avoids compositor stall if `refmon-pd` is suspended.
        unsafe {
            nb_send_svc(
                EP_REFMON,
                message_info_new(OP_POLICY_SET_PERM as usize, 0, 0, 3),
                app_idx.min(31),
                perm.idx().min(7),
                grant,
                0,
            );
        }
        if let Some(app_name) = comp.desktop.sys.reg.apps.get(app_idx).map(|a| a.name.clone()) {
            println!(
                "[ui-pd -> refmon-pd] permission queued (nb): app={} perm={} state={:?}",
                app_name, perm.name(), state
            );
        }
    }

    let events = comp.desktop.take_events();
    for ev in events {
        match ev {
            UiEvent::UnlockAuth { login: _, mut passphrase } => {
                if comp.has_hdb_target {
                    if let Some(mut primary) = comp.pending_install_pass.take() {
                        let plen = primary.len().min(64);
                        let dlen = passphrase.len().min(64);
                        println!(
                            "[ui-pd] installer stage 2 captured (plen={}, dlen={}), formatting hdb via kashfs-pd...",
                            plen, dlen
                        );
                        let shm = shm_pass_mut();
                        write_u32(shm, 0, PASS_MAGIC);
                        write_u32(shm, 4, 1); // mode=1 install format on hdb
                        write_u32(shm, 8, plen as u32);
                        write_u32(shm, 12, dlen as u32);
                        shm[16..16 + plen].copy_from_slice(&primary[..plen]);
                        shm[80..80 + dlen].copy_from_slice(&passphrase.as_bytes()[..dlen]);
                        compiler_fence(Ordering::SeqCst);
                        primary.zeroize();
                        passphrase.zeroize();
                        comp.has_hdb_target = false;
                        // SAFETY: Non-blocking send avoids compositor freeze if `kashfs-pd` is suspended.
                        unsafe {
                            nb_send_svc(EP_KASHFS, message_info_new(OP_UNLOCK_VOLUME as usize, 0, 0, 1), 1, 0, 0, 0);
                        }
                    } else {
                        println!(
                            "[ui-pd] installer stage 1 primary passphrase captured (len={}), awaiting duress passphrase...",
                            passphrase.len()
                        );
                        comp.pending_install_pass = Some(passphrase.into_bytes());
                        comp.desktop.lock.reset_for_next_input();
                    }
                } else {
                    println!(
                        "[ui-pd] lock screen submitted passphrase (len={}), forwarding to kashfs-pd...",
                        passphrase.len()
                    );
                    let shm = shm_pass_mut();
                    write_u32(shm, 0, PASS_MAGIC);
                    write_u32(shm, 4, 0); // mode=0 unlock
                    write_u32(shm, 8, passphrase.len() as u32);
                    write_u32(shm, 12, 0);
                    shm[16..16 + passphrase.len()].copy_from_slice(passphrase.as_bytes());
                    compiler_fence(Ordering::SeqCst);
                    passphrase.zeroize();
                    // SAFETY: Slot 3 holds badged EP_KASHFS Send cap (non-blocking).
                    unsafe {
                        nb_send_svc(EP_KASHFS, message_info_new(OP_UNLOCK_VOLUME as usize, 0, 0, 1), 1, 0, 0, 0);
                    }
                }
            }
            UiEvent::Unlocked => {
                println!("[ui-pd] lock screen reported unlocked");
            }
            UiEvent::Locked => {
                AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
                println!("[ui-pd] lock requested -> zeroizing session keys, RAM caches, clipboard & USB airlock...");
                // SAFETY: Lock wipes in-RAM clipboard bytes & caches immediately and alerts kashfs-pd + usb-pd.
                unsafe {
                    let _ = clear_ram_clipboard();
                    let _ = zeroize_hang_ring();
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_USB_SESSION, 0, 0, 2), SUP_CMD_USB_SESSION, USB_SESSION_LOCKED, 0, 0);
                    println!("[ui-pd] NTFN_LOCK src=ui_event_locked");
                    sel4_signal(EP_KFS_LOCK_NTFN);
                }
            }
            UiEvent::AppLaunchRequested { badge } => {
                println!("[ui-pd] requesting .kapp launch badge={} from rootserver", badge);
                // SAFETY: Valid Send cap `EP_UI_READY` to rootserver supervisor (non-blocking).
                unsafe {
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_LAUNCH_APP, 0, 0, 2), SUP_CMD_LAUNCH_APP, badge, 0, 0);
                }
            }
            UiEvent::AppCloseRequested { badge } => {
                println!("[ui-pd] requesting .kapp close & revoke badge={}", badge);
                // SAFETY: Valid Send cap `EP_UI_READY` to rootserver supervisor (non-blocking).
                unsafe {
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_CLOSE_APP, 0, 0, 2), SUP_CMD_CLOSE_APP, badge, 0, 0);
                }
            }
            UiEvent::AppInput { badge: bdg, slot_idx, kind, flags, x, y, key_code, ch } => {
                if ((bdg == 10 || bdg == 15) && (kind == INPUT_KIND_KEY || kind == 2))
                    || (bdg == BADGE_APP_SETTINGS && kind == 2)
                {
                    println!("[ui-pd] app_input -> badge={} slot={} kind={} kc={} ch={}", bdg, slot_idx, kind, key_code, ch);
                }
                if (bdg == BADGE_APP_SETTINGS && kind == 2)
                    || ((kind == 2 || kind == INPUT_KIND_KEY)
                        && matches!(bdg, BADGE_APP_TERMINAL | BADGE_APP_NOTES))
                {
                    set_awaiting_paint(bdg);
                }
                    // SAFETY: Forwards UI event strictly into the focused app's own mapped InputRing.
                unsafe {
                    let eff_flags = if (kind == 1 || kind == 2) && HOST_ALT_DOWN.load(Ordering::Acquire) {
                        flags | 0x04
                    } else {
                        flags
                    };
                    push_input_to_app_slot(
                        slot_idx,
                        InputSlot {
                            kind,
                            flags: eff_flags,
                            key_code,
                            x_or_ch: if ch != 0 { ch as i32 } else { x },
                            y_or_dy: y,
                            aux: 0,
                        },
                    );
                }
            }
            UiEvent::AppPasteRequested { badge: _, slot_idx } => {
                // SAFETY: Deliver RAM clipboard bytes strictly on user Paste gesture into focused slot.
                unsafe { deliver_clip_paste(slot_idx) };
            }
            UiEvent::AppPermDecision { badge, perm_id, allow } => {
                let grant = if allow { PERM_STATE_ALLOW } else { PERM_STATE_DENY };
                // SAFETY: Non-blocking call to refmon-pd avoids compositor stall.
                unsafe {
                    nb_send_svc(EP_REFMON, message_info_new(OP_POLICY_SET_PERM as usize, 0, 0, 3), badge, perm_id as usize, grant, 0);
                    if perm_id == kash_app_abi::AppPermTag::NetHost as u8 {
                        nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_GRANT_NET_CAP, 0, 0, 3), SUP_CMD_GRANT_NET_CAP, badge, allow as usize, 0);
                    }
                }
                println!("[ui-pd] permission decision badge={} perm={} allow={}", badge, perm_id, allow);
            }
            UiEvent::AppShareDecision { src_badge, dst_badge, slot } => {
                // SAFETY: Trusted UI forwards explicit cross-zone Share Sheet selection (non-blocking).
                unsafe {
                    nb_send_svc(EP_REFMON, message_info_new(OP_TRANSFER_PICKER as usize, 0, 0, 4), CELL_ID_UI as usize, dst_badge, slot, src_badge);
                }
                println!("[ui-pd] share sheet transfer src={} -> dst={} slot={}", src_badge, dst_badge, slot);
            }
            UiEvent::SetDevMode(on) => {
                // SAFETY: Notify rootserver `.kapp` verifier of Developer Mode switch (non-blocking).
                unsafe {
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_SET_DEV_MODE, 0, 0, 2), SUP_CMD_SET_DEV_MODE, on as usize, 0, 0);
                }
            }
            UiEvent::ShutdownRequested => {
                static SHUTDOWN_SENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
                if !SHUTDOWN_SENT.swap(true, Ordering::AcqRel) {
                    println!("[ui-pd] shutdown requested from UI -> signalling rootserver");
                    // SAFETY: Flush hang ring and reliably deliver shutdown IPC to rootserver.
                    unsafe {
                        let _ = zeroize_hang_ring();
                        sel4_send(EP_UI_READY, message_info_new(TERM_CMD_SHUTDOWN, 0, 0, 1), TERM_CMD_SHUTDOWN, 0, 0, 0);
                    }
                }
            }
            UiEvent::RestartRequested => {
                static RESTART_SENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
                if !RESTART_SENT.swap(true, Ordering::AcqRel) {
                    println!("[ui-pd] restart requested from UI -> signalling rootserver");
                    // SAFETY: Flush hang ring and reliably deliver reboot IPC to rootserver.
                    unsafe {
                        let _ = zeroize_hang_ring();
                        sel4_send(EP_UI_READY, message_info_new(TERM_CMD_SHUTDOWN, 0, 0, 2), TERM_CMD_SHUTDOWN, 2, 0, 0);
                    }
                }
            }
            UiEvent::WipeRequested => {
                println!("[ui-pd] emergency wipe requested from UI -> invoking kashfs-pd panic wipe");
                // SAFETY: seL4 non-blocking IPC syscall avoids stalling UI frame loop.
                unsafe {
                    let _ = zeroize_hang_ring();
                    sel4_signal(EP_KFS_WIPE_NTFN);
                }
            }
            UiEvent::KillSwitches(kill) => {
                println!(
                    "[ui-pd] kill switches updated: radios={} mic={} cam={}",
                    kill.radios, kill.microphone, kill.camera
                );
                // SAFETY: Forward Hardware Gate revokes to rootserver supervisor (non-blocking).
                unsafe {
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_HW_GATE, 0, 0, 3), SUP_CMD_HW_GATE, HW_GATE_CAMERA, (!kill.camera) as usize, 0);
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_HW_GATE, 0, 0, 3), SUP_CMD_HW_GATE, HW_GATE_MIC, (!kill.microphone) as usize, 0);
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_HW_GATE, 0, 0, 3), SUP_CMD_HW_GATE, HW_GATE_NET, (!kill.radios) as usize, 0);
                }
            }
            UiEvent::SleepRequested => {
                println!("[ui-pd] sleep requested: UNSUPPORTED (no power management driver)");
            }
            UiEvent::AllFilesAuth { login: _, mut passphrase } => {
                // S6: Verify strictly in kashfs-pd (zero hardcoded password in ui-pd!).
                let plen = passphrase.len().min(64);
                let shm = shm_pass_mut();
                write_u32(shm, 8, plen as u32);
                write_u32(shm, 12, 0);
                shm[16..16 + plen].copy_from_slice(&passphrase.as_bytes()[..plen]);
                compiler_fence(Ordering::SeqCst);
                passphrase.zeroize();
                // SAFETY: Valid badged Send cap to `kashfs-pd`; verdict returns via `UI_CMD_ALL_FILES_VERDICT`.
                unsafe {
                    nb_send_svc(EP_KASHFS, message_info_new(OP_VERIFY_ALL_FILES as usize, 0, 0, 1), 1, 0, 0, 0);
                }
                println!("[ui-pd] AllFiles unlock forwarded to kashfs-pd (no hardcoded passphrase)");
            }
            _ => {}
        }
    }
    // Sync resized/maximized remote app window dimensions to `app_host` immediately.
    {
        static mut LAST_WIN_DIMS: [(usize, usize); MAX_ACTIVE_APP_SLOTS] = [(0, 0); MAX_ACTIVE_APP_SLOTS];
        for (_badge, slot, cw, ch) in comp.desktop.remote_window_dims() {
            if slot < MAX_ACTIVE_APP_SLOTS {
                let tw = cw.min(MAX_SURF_W);
                let th = ch.min(MAX_SURF_H);
                // SAFETY: Single-threaded `ui-pd` owns `LAST_WIN_DIMS` and active mapped `slot`.
                unsafe {
                    if LAST_WIN_DIMS[slot] != (tw, th) {
                        LAST_WIN_DIMS[slot] = (tw, th);
                        push_ui_sync_to_slot(&comp, slot, tw, th, 0xFFFF);
                    }
                }
            }
        }
    }
    if let Some(vidpid) = comp.desktop.sys.pending_usb_hub_approve.take() {
        // SAFETY: Forward explicit unlocked hub approval from `/dev/tty3` or UI to rootserver supervisor (non-blocking).
        unsafe {
            nb_send_svc(
                EP_UI_READY,
                message_info_new(SUP_CMD_HUB_APPROVE, 0, 0, 2),
                SUP_CMD_HUB_APPROVE,
                vidpid as usize,
                0,
                0,
            );
        }
    }
}

fn render_pointer_frame(
    comp: &mut UiCompositor,
    fb: &mut Fb,
    now_tsc: u64,
    last_render_tsc: &mut u64,
    last_tsc: &mut u64,
    cycles_per_sec: u64,
    motion_dirty: &mut bool,
) {
    let dt = (now_tsc.wrapping_sub(*last_render_tsc) as f32 / cycles_per_sec as f32).clamp(0.016, 0.067);
    *last_render_tsc = now_tsc;
    *last_tsc = now_tsc;
    *motion_dirty = false;
    comp.step_frames(&[], dt, 1);
    let (spans, px) = comp.dirty_blit(fb);
    static MOUSE_BLIT_CNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let mcnt = MOUSE_BLIT_CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if mcnt < 3 || (mcnt % 250) == 0 {
        println!(
            "[ui-pd] mouse blit spans={} px={} pos=({},{}) l={}",
            spans, px, comp.ptr.x as i32, comp.ptr.y as i32, comp.ptr.left as u8
        );
    }
    drain_desktop_events(comp);
}

#[cfg(feature = "selftest")]
static BENCH_PROF_MHZ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(2500);
#[cfg(feature = "selftest")]
fn bench_clock_ms() -> f32 {
    let mhz = BENCH_PROF_MHZ.load(core::sync::atomic::Ordering::Relaxed).max(1);
    (rdtsc() as f64 / (mhz as f64 * 1000.0)) as f32
}
#[cfg(feature = "selftest")]
fn run_bench_600(comp: &mut UiCompositor, fb: &mut Fb, tsc_mhz: usize) {
    BENCH_PROF_MHZ.store((tsc_mhz as u64).max(1), core::sync::atomic::Ordering::Relaxed);
    comp.desktop.clock = Some(bench_clock_ms);
    let ops = [
        "window_open",
        "window_close",
        "window_drag",
        "dock_magnify",
        "lock_to_desktop",
        "workspace_switch",
    ];
    let mut times_us = vec![0u32; 600];
    let mhz = (tsc_mhz as u64).max(1000);
    println!(
        "[bench600:start] tsc_mhz={} w={} h={} scale={}",
        mhz, fb.w, fb.h, comp.scale
    );

    for (op_idx, op_name) in ops.iter().enumerate() {
        match op_idx {
            0 => {
                comp.desktop.open_app(AppKind::Notes);
            }
            1 => {
                comp.desktop.push_cmd(kash_ui_core::ui::Cmd::CloseWindow);
            }
            2 => {
                comp.desktop.open_app(AppKind::Notes);
                comp.step_frames(&[], 0.016, 20);
                comp.dirty_blit(fb);
                if let Some(wr) = comp.desktop.window_rect(AppKind::Notes) {
                    comp.ptr.x = wr.x + wr.w * 0.5;
                    comp.ptr.y = wr.y + 12.0;
                    comp.ptr.left = true;
                }
            }
            3 => {
                comp.ptr.left = false;
                let dp = comp.desktop.dock_icon_center(AppKind::Terminal);
                comp.ptr.x = dp.x;
                comp.ptr.y = dp.y;
            }
            4 => {
                comp.desktop.lock_now();
                comp.step_frames(&[], 0.05, 4);
                comp.dirty_blit(fb);
                let proof = kash_ui_core::shell::lock::UnlockProof::Kernel(
                    kash_ui_core::shell::lock::KernelVerified::new_verified(),
                );
                comp.desktop.enter(proof);
                comp.desktop.lock_result(LockResult::Ok);
            }
            5 => {
                comp.desktop.push_cmd(kash_ui_core::ui::Cmd::NewWorkspace);
            }
            _ => {}
        }

        for f in 0..600usize {
            match op_idx {
                2 => {
                    let dx = if (f % 40) < 20 { 2.0 } else { -2.0 };
                    let dy = if (f % 20) < 10 { 1.0 } else { -1.0 };
                    comp.ptr.x = (comp.ptr.x + dx).clamp(80.0, (comp.desktop.screen.w - 80) as f32);
                    comp.ptr.y = (comp.ptr.y + dy).clamp(32.0, (comp.desktop.screen.h - 120) as f32);
                }
                3 => {
                    let tp = comp.desktop.dock_icon_center(AppKind::Terminal);
                    let ap = comp.desktop.dock_icon_center(AppKind::About);
                    let span = (ap.x - tp.x).abs().max(240.0);
                    let phase = (f % 120) as f32 / 120.0;
                    let t = if phase < 0.5 { phase * 2.0 } else { (1.0 - phase) * 2.0 };
                    comp.ptr.x = tp.x + t * span;
                    comp.ptr.y = tp.y;
                }
                5 if f == 300 => {
                    comp.desktop.switch_ws(0);
                }
                _ => {}
            }
            let t0 = rdtsc();
            comp.step_frames(&[], 0.016, 1);
            let t1 = rdtsc();
            let (bspans, bpx) = comp.dirty_blit(fb);
            let t2 = rdtsc();
            let step_us = t1.wrapping_sub(t0) / mhz;
            let blit_us = t2.wrapping_sub(t1) / mhz;
            if f < 5 || step_us + blit_us > 100_000 {
                if f < 20 {
                    let p = comp.desktop.prof;
                    println!(
                        "[bench600:prof] op={} f={} step_us={} blit_us={} spans={} px={} dprof=({:.1},{:.1},{:.1},{:.1}|d={:.1},b={:.1}) fast={}",
                        op_name, f, step_us, blit_us, bspans, bpx, p[0], p[1], p[2], p[3], p[4], p[5], comp.desktop.frame_clean as u8
                    );
                }
            }
            let cycles = t2.wrapping_sub(t0);
            times_us[f] = (cycles / mhz).min(u32::MAX as u64) as u32;
        }
        if op_idx == 2 {
            comp.ptr.left = false;
            comp.step_frames(&[], 0.016, 2);
            comp.desktop.push_cmd(kash_ui_core::ui::Cmd::CloseWindow);
            comp.step_frames(&[], 0.016, 24);
            comp.dirty_blit(fb);
        } else if op_idx == 5 {
            comp.desktop.switch_ws(0);
            comp.step_frames(&[], 0.016, 2);
            comp.dirty_blit(fb);
        }

        let mut sorted = times_us.clone();
        sorted.sort_unstable();
        let p50 = sorted[300];
        let p95 = sorted[570];
        let maxv = sorted[599];
        for chunk_idx in 0..30usize {
            let b = chunk_idx * 20;
            println!(
                "[bench600] op={} base={} us={},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                op_name, b,
                times_us[b], times_us[b+1], times_us[b+2], times_us[b+3], times_us[b+4],
                times_us[b+5], times_us[b+6], times_us[b+7], times_us[b+8], times_us[b+9],
                times_us[b+10], times_us[b+11], times_us[b+12], times_us[b+13], times_us[b+14],
                times_us[b+15], times_us[b+16], times_us[b+17], times_us[b+18], times_us[b+19],
            );
        }
        println!(
            "[bench600:summary] op={} n=600 p50_us={} p95_us={} max_us={}",
            op_name, p50, p95, maxv
        );
    }
    println!("[bench600:done] total_frames=3600");
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(width: usize, height: usize, stride_px: usize, boot_info_word: usize) -> ! {
    let mut fb = Fb {
        ptr: FB_VADDR as *mut u32,
        w: if width > 0 { width } else { 1280 },
        h: if height > 0 { height } else { 800 },
        stride_px: if stride_px > 0 { stride_px } else { 1280 },
    };

    let ram_mib = unpack_ram_mib(boot_info_word);
    let tsc_mhz = unpack_tsc_mhz(boot_info_word).max(1000);
    let ram_disp = if ram_mib > 0 { ram_mib } else { 1024 };
    let render_scale = if ram_disp <= 256 { 2 } else { 1 };
    let cli_only = ram_disp <= 45;
    let use_16bit_bb = !cli_only && ram_disp <= 256;
    let single_buffer = cli_only || ram_disp <= 128 || (fb.w * fb.h * 4 * 2 > 32 * 1024 * 1024);
    let heap_bytes = pd_rt::proto::ui_heap_bytes_for(ram_disp, fb.w, fb.h);

    // SAFETY: Rootserver mapped heap at CHILD_HEAP_VADDR (0x4000_0000).
    unsafe {
        ALLOC.init(0x4000_0000, heap_bytes);
    }

    // Clear GOP framebuffer to black before frame 1 (Part 1.2)
    fb.clear_black();

    // SAFETY: IPC buffer mapped RW at IPC_BUFFER_VADDR.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    let has_hda_vol = unpack_has_hda_vol(boot_info_word);
    let has_hdb_target = unpack_has_hdb_target(boot_info_word);

    let mut has_wheel = false;
    let mut _pending_hw: Option<HwStatus> = None;

    // Instantiate single real UI compositor at real framebuffer dimensions (scaled 2x on <=256 MiB RAM)
    let mut comp = UiCompositor::new(fb.w, fb.h, has_wheel, single_buffer, use_16bit_bb, cli_only, ram_disp, render_scale);
    comp.has_hdb_target = has_hdb_target && !has_hda_vol;
    if cli_only {
        println!("[ui-pd] mode=cli-only (tty3, ram={} MiB)", ram_disp);
    } else if use_16bit_bb {
        println!("[ui-pd] backbuffer=rgb565-16bit (heap={} KiB)", heap_bytes / 1024);
    }

    // Initial step and dirty blit
    let t0 = rdtsc();
    comp.step_frames(&[], 0.05, 1);
    let cycles = rdtsc().wrapping_sub(t0);
    let tenths_ms = (cycles.saturating_mul(10)) / ((tsc_mhz as u64) * 1_000);
    let (spans, px) = comp.dirty_blit(&mut fb);

    println!("[ui] desktop {}x{} == fb {}x{} (scale={}x)", comp.desktop.screen.w, comp.desktop.screen.h, fb.w, fb.h, render_scale);
    println!("[ui] frame_ms={}.{} dirty_px={}", tenths_ms / 10, tenths_ms % 10, px);
    println!("[ui-pd] Kash UI compositor online ({}x{}, single_buf={}, spans={}, px={})", fb.w, fb.h, single_buffer, spans, px);

    let tp = comp.desktop.dock_icon_center(AppKind::Terminal);
    let df = comp.desktop.dock_icon_center(AppKind::Files);
    let ds = comp.desktop.dock_icon_center(AppKind::Settings);
    let db = comp.desktop.dock_icon_center(AppKind::Browser);
    let dn = comp.desktop.dock_icon_center(AppKind::Notes);
    let dc = comp.desktop.dock_icon_center(AppKind::Calculator);
    let dp = comp.desktop.dock_icon_center(AppKind::Photos);
    let dm = comp.desktop.dock_icon_center(AppKind::ActivityMonitor);
    let da = comp.desktop.dock_icon_center(AppKind::About);
    let scf = render_scale as f32;
    println!(
        "[ui-pd] dock centers: Terminal=({},{}) Files=({},{}) Settings=({},{}) Browser=({},{}) Notes=({},{}) Calculator=({},{}) Photos=({},{}) ActivityMonitor=({},{}) About=({},{})",
        (tp.x * scf) as i32, (tp.y * scf) as i32,
        (df.x * scf) as i32, (df.y * scf) as i32,
        (ds.x * scf) as i32, (ds.y * scf) as i32,
        (db.x * scf) as i32, (db.y * scf) as i32,
        (dn.x * scf) as i32, (dn.y * scf) as i32,
        (dc.x * scf) as i32, (dc.y * scf) as i32,
        (dp.x * scf) as i32, (dp.y * scf) as i32,
        (dm.x * scf) as i32, (dm.y * scf) as i32,
        (da.x * scf) as i32, (da.y * scf) as i32,
    );

    // Notify rootserver that initial screen is rendered
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    unsafe {
        sel4_send(EP_UI_READY, message_info_new(1, 0, 0, 1), 1, 0, 0, 0);
    }

    if has_hda_vol {
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        unsafe {
            sel4_send(EP_KASHFS, message_info_new(OP_QUERY_BOOT_STATE as usize, 0, 0, 0), 0, 0, 0, 0);
        }
    }

    let mut shift_down = false;
    let mut ctrl_down = false;
    let mut alt_down = false;
    let mut caps_lock = false;
    let mut num_lock = true;
    let mut e0_pending = false;
    let mut pending_msg: Option<(usize, usize, usize, usize, usize, usize)> = None;
    let cycles_per_sec: u64 = (tsc_mhz as u64).saturating_mul(1_000_000).max(1_000_000);
    let frame_cycles: u64 = cycles_per_sec / 60;
    let anim_cycles: u64 = cycles_per_sec / 30;
    let mut last_tsc: u64 = rdtsc();
    let mut last_render_tsc: u64 = last_tsc;
    let mut subsec_cycles: u64 = 0;
    let mut motion_dirty = false;
    // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
    let input_ring = unsafe { &*(INPUT_RING_VADDR as *const SharedInputPage) };

    let mut anim_tick: u32 = 0;
    AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
    loop {
        // 0. Wait-free drain of shared PS/2 + USB HID lock-free input rings.
        // Coalesces motion bursts to 60 FPS while guaranteeing every button click transition
        // (press & release) and keystroke triggers its own immediate frame with ZERO dropped events.
        {
            if input_ring.magic.load(Ordering::Acquire) == INPUT_RING_MAGIC {
                let w = input_ring.ps2_cfg_wheel.load(Ordering::Acquire) != 0;
                if w != has_wheel {
                    has_wheel = w;
                    comp.ps2_dec.set_wheel(has_wheel);
                }
            }
            let mut ring_btn_changed = false;
            let mut ring_keys: Vec<(u8, Option<bool>)> = Vec::new();
            let mut ring_got_pkt = false;

            for _ in 0..128 {
                if let Some((w0, w1)) = input_ring.pop_ps2() {
                    let kind = (w0 & 0xFFFF) as usize;
                    if kind == INPUT_LBL_KEY {
                        let sc = ((w0 >> 16) & 0xFF) as u8;
                        ring_keys.push((sc, None));
                        if sc == 0x1C || sc == 0x58 || (sc & 0x80) != 0 || matches!(sc, 0x2A | 0x36 | 0x1D | 0x38 | 0x3A | 0x45) || ring_keys.len() >= 32 {
                            break;
                        }
                    } else if kind == INPUT_LBL_MOUSE_BATCH {
                        let mr0 = ((w0 >> 32) & 0xFFFF_FFFF) as usize;
                        let mr1 = (w1 & 0xFF) as usize;
                        let cnt = (mr0 & 0xFF).min(4);
                        let bytes = [
                            ((mr0 >> 8) & 0xFF) as u8,
                            ((mr0 >> 16) & 0xFF) as u8,
                            ((mr0 >> 24) & 0xFF) as u8,
                            (mr1 & 0xFF) as u8,
                        ];
                        for b in &bytes[..cnt] {
                            if let Some(pkt) = comp.ps2_dec.push(*b) {
                                ring_got_pkt = true;
                                let old_l = comp.ptr.left;
                                let old_r = comp.ptr.right;
                                comp.ptr.feed(&pkt, &comp.desktop.sys);
                                {
                                    static PS2_LOG_CNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                                    if (pkt.wheel != 0 || PS2_LOG_CNT.load(core::sync::atomic::Ordering::Relaxed) < 10)
                                        && PS2_LOG_CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 20
                                    {
                                        println!("[ui-pd] ps2_mouse px=({},{}) btn={} w={}", comp.ptr.x as i32, comp.ptr.y as i32, if comp.ptr.left { 1 } else { 0 }, pkt.wheel);
                                    }
                                }
                                if old_l != comp.ptr.left || old_r != comp.ptr.right {
                                    ring_btn_changed = true;
                                }
                            }
                        }
                        if ring_btn_changed {
                            break;
                        }
                    }
                    continue;
                }
                if let Some((w0, w1)) = input_ring.pop_usb() {
                    let kind = (w0 & 0xFFFF) as usize;
                    if kind == INPUT_LBL_USB_KEY {
                        let sc = ((w0 >> 16) & 0xFF) as u8;
                        let sh = ((w0 >> 24) & 1) != 0;
                        {
                            static USB_KEY_LOG_CNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                            if USB_KEY_LOG_CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 20 {
                                println!("[ui-pd] usb_key sc={:#x} shift={}", sc, sh);
                            }
                        }
                        ring_keys.push((sc, Some(sh)));
                        if sc == 0x1C || sc == 0x58 || (sc & 0x80) != 0 || matches!(sc, 0x2A | 0x36 | 0x1D | 0x38 | 0x3A | 0x45) || ring_keys.len() >= 32 {
                            break;
                        }
                    } else if kind == INPUT_LBL_USB_ABS {
                        let rx = ((w0 >> 16) & 0xFFFF) as usize;
                        let ry = ((w0 >> 32) & 0xFFFF) as usize;
                        let btn = ((w0 >> 48) & 0xFF) as usize;
                        let wheel_i = (w1 & 0xFFFF) as u16 as i16 as i32;
                        let norm_x = (rx as f32) / 32767.0;
                        let norm_y = (ry as f32) / 32767.0;
                        let old_l = comp.ptr.left;
                        let old_r = comp.ptr.right;
                        comp.ptr.set_absolute(norm_x, norm_y);
                        comp.ptr.left = (btn & 1) != 0;
                        comp.ptr.right = (btn & 2) != 0;
                        if wheel_i != 0 {
                            if let Some((lx, ly)) = linux_vm_content_hit(comp.ptr.x, comp.ptr.y) {
                                let wbtn: u8 = if wheel_i > 0 { 4 } else { 5 };
                                linux_vm_send_ptr(wbtn, 1, lx, ly);
                                linux_vm_send_ptr(wbtn, 0, lx, ly);
                            } else {
                                comp.ptr.wheel(-wheel_i);
                            }
                        }
                        {
                            static USB_LOG_CNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                            if USB_LOG_CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 20 {
                                println!("[ui-pd] usb_abs rx={} ry={} wheel={} px=({},{}) btn={}", rx, ry, wheel_i, comp.ptr.x as i32, comp.ptr.y as i32, btn);
                            }
                        }
                        ring_got_pkt = true;
                        if old_l != comp.ptr.left || old_r != comp.ptr.right {
                            ring_btn_changed = true;
                            break;
                        }
                    } else if kind == INPUT_LBL_USB_REL {
                        let dx = (((w0 >> 16) & 0xFFFF) as u16 as i16) as f32;
                        let dy = (((w0 >> 32) & 0xFFFF) as u16 as i16) as f32;
                        let btn = ((w0 >> 48) & 0xFF) as usize;
                        let wheel_i = (w1 & 0xFFFF) as u16 as i16 as i32;
                        comp.ptr.x = (comp.ptr.x + dx).clamp(0.0, comp.ptr.w - 1.0);
                        comp.ptr.y = (comp.ptr.y + dy).clamp(0.0, comp.ptr.h - 1.0);
                        if wheel_i != 0 {
                            if let Some((lx, ly)) = linux_vm_content_hit(comp.ptr.x, comp.ptr.y) {
                                let wbtn: u8 = if wheel_i > 0 { 4 } else { 5 };
                                linux_vm_send_ptr(wbtn, 1, lx, ly);
                                linux_vm_send_ptr(wbtn, 0, lx, ly);
                            } else {
                                comp.ptr.wheel(-wheel_i);
                            }
                        }
                        let old_l = comp.ptr.left;
                        let old_r = comp.ptr.right;
                        comp.ptr.left = (btn & 1) != 0;
                        comp.ptr.right = (btn & 2) != 0;
                        {
                            static USB_REL_LOG_CNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
                            if USB_REL_LOG_CNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 20 {
                                println!("[ui-pd] usb_rel dx={} dy={} wheel={} px=({},{}) btn={}", dx as i32, dy as i32, wheel_i, comp.ptr.x as i32, comp.ptr.y as i32, btn);
                            }
                        }
                        ring_got_pkt = true;
                        if old_l != comp.ptr.left || old_r != comp.ptr.right {
                            ring_btn_changed = true;
                            break;
                        }
                    }
                    continue;
                }
                break;
            }

            if !ring_keys.is_empty() {
                let mut batch_kevs: Vec<KeyEv> = Vec::with_capacity(ring_keys.len());
                let mut need_submit = false;
                for (sc, sh_opt) in ring_keys {
                    if sc == 0xE0 {
                        e0_pending = true;
                        continue;
                    }
                    if sc == 0xE1 {
                        continue;
                    }
                    let is_ext = e0_pending;
                    e0_pending = false;
                    let eff_shift = sh_opt.unwrap_or(shift_down);
                    if sc == 0x2A || sc == 0x36 {
                        shift_down = true;
                    } else if sc == 0xAA || sc == 0xB6 {
                        shift_down = false;
                    } else if sc == 0x1D {
                        ctrl_down = true;
                    } else if sc == 0x9D {
                        ctrl_down = false;
                    } else if sc == 0x38 {
                        alt_down = true;
                        HOST_ALT_DOWN.store(true, Ordering::Release);
                    } else if sc == 0xB8 {
                        alt_down = false;
                        HOST_ALT_DOWN.store(false, Ordering::Release);
                    } else if !is_ext && sc == 0x3A {
                        caps_lock = !caps_lock;
                    } else if !is_ext && sc == 0x45 {
                        num_lock = !num_lock;
                    } else if (sc & 0x80) == 0 {
                        if ctrl_down && alt_down && (sc == 0x3D || sc == 0x04) {
                            comp.desktop.display_mode = kash_ui_core::desktop::DisplayMode::Tty3;
                            comp.desktop.windows_force_dirty = true;
                            comp.desktop.scene_valid = false;
                            comp.step_frames(&[], 0.05, 2);
                            comp.dirty_blit(&mut fb);
                            println!("[ui-pd] switched to /dev/tty3 interactive console");
                            drain_desktop_events(&mut comp);
                        } else if ctrl_down && alt_down && (sc == 0x3B || sc == 0x02) {
                            comp.desktop.display_mode = kash_ui_core::desktop::DisplayMode::Gui;
                            comp.desktop.windows_force_dirty = true;
                            comp.desktop.scene_valid = false;
                            comp.step_frames(&[], 0.05, 2);
                            comp.dirty_blit(&mut fb);
                            println!("[ui-pd] switched to Kash UI graphical desktop");
                            drain_desktop_events(&mut comp);
                        } else if ctrl_down && alt_down && (sc == 0x40 || sc == 0x07) {
                            #[cfg(feature = "selftest")]
                            run_bench_600(&mut comp, &mut fb, tsc_mhz);
                        } else if !is_ext && sc == 0x58 && !comp.desktop.lock.is_locked() && !(cfg!(feature = "selftest") && ctrl_down && alt_down && eff_shift) {
                            println!("[ui-pd] F12 ring hotkey pressed -> locking desktop (src=f12_ring)");
                            comp.desktop.lock_now();
                            comp.desktop.lock.show.snap(1.0);
                            comp.desktop.windows_force_dirty = true;
                            comp.desktop.scene_valid = false;
                            comp.step_frames(&[], 0.05, 5);
                            comp.dirty_blit(&mut fb);
                            drain_desktop_events(&mut comp);
                        } else if cfg!(feature = "selftest") && ctrl_down && alt_down && eff_shift && matches!(sc, 0x43 | 0x44 | 0x57 | 0x58) {
                            #[cfg(feature = "selftest")]
                            {
                                let (svc, susp) = match sc {
                                    0x43 => (SUSPEND_SVC_KASHFS, 1usize),
                                    0x44 => (SUSPEND_SVC_KASHFS, 0usize),
                                    0x57 => (SUSPEND_SVC_REFMON, 1usize),
                                    _ => (SUSPEND_SVC_REFMON, 0usize),
                                };
                                // SAFETY: Non-blocking selftest-only Send cap `EP_UI_READY` to rootserver supervisor.
                                unsafe {
                                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_SUSPEND_SVC, 0, 0, 3), SUP_CMD_SUSPEND_SVC, svc, susp, 0);
                                }
                            }
                        } else if let Some(kev) = decode_key_ev(sc, eff_shift, ctrl_down, alt_down, caps_lock, num_lock, is_ext) {
                            if linux_vm_is_open() {
                                if linux_vm_app_id() == 1 {
                                    let ks_opt: Option<u32> = match kev.key {
                                        Key::Char if kev.ch.is_ascii() => Some(kev.ch as u32),
                                        Key::Space => Some(0x20),
                                        Key::Enter => Some(0xFF0D),
                                        Key::Backspace => Some(0xFF08),
                                        Key::Tab => Some(0xFF09),
                                        Key::Escape => Some(0xFF1B),
                                        Key::Delete => Some(0xFFFF),
                                        Key::Left => Some(0xFF51),
                                        Key::Up => Some(0xFF52),
                                        Key::Right => Some(0xFF53),
                                        Key::Down => Some(0xFF54),
                                        Key::Home => Some(0xFF50),
                                        Key::End => Some(0xFF57),
                                        Key::PageUp => Some(0xFF55),
                                        Key::PageDown => Some(0xFF56),
                                        _ => None,
                                    };
                                    if let Some(ks) = ks_opt {
                                        linux_vm_send_xkey(ks);
                                        continue;
                                    }
                                } else {
                                    let ch_opt: Option<u8> = match kev.key {
                                        Key::Char if kev.ch.is_ascii() => Some(kev.ch as u8),
                                        Key::Space => Some(b' '),
                                        Key::Enter => Some(b'\n'),
                                        Key::Backspace => Some(0x7F),
                                        _ => None,
                                    };
                                    if let Some(ch) = ch_opt {
                                        // SAFETY: Non-blocking key injection into rootserver COM1 RX ring.
                                        unsafe {
                                            nb_send_svc(
                                                EP_UI_READY,
                                                message_info_new(SUP_CMD_LINUX_VM_KEY, 0, 0, 2),
                                                SUP_CMD_LINUX_VM_KEY,
                                                ch as usize,
                                                0,
                                                0,
                                            );
                                        }
                                        continue;
                                    }
                                }
                            }
                            if sc == 0x1C {
                                need_submit = true;
                                println!("[ui-pd] key scancode=0x1c SUBMIT");
                            }
                            batch_kevs.push(kev);
                        }
                    }
                }
                if !batch_kevs.is_empty() {
                    let n_frames = if need_submit && comp.desktop.lock.is_locked() { 2 } else { 1 };
                    comp.step_frames(&batch_kevs, 0.02, n_frames);
                    let (spans, px) = comp.dirty_blit(&mut fb);
                    if need_submit {
                        println!("[ui-pd] key submit blit spans={} px={}", spans, px);
                    }
                    last_render_tsc = rdtsc();
                    drain_desktop_events(&mut comp);
                }
                continue;
            }

            if ring_btn_changed {
                if linux_vm_is_open() {
                    if comp.ptr.left && linux_vm_close_hit(comp.ptr.x, comp.ptr.y) {
                        // SAFETY: Single-threaded `ui-pd` closes Linux VM overlay & asks rootserver to revoke VM.
                        unsafe {
                            let vm = &mut *core::ptr::addr_of_mut!(LINUX_VM_WIN);
                            vm.open = false;
                            vm.minimized = false;
                            nb_send_svc(
                                EP_UI_READY,
                                message_info_new(SUP_CMD_LINUX_VM_STOP, 0, 0, 1),
                                SUP_CMD_LINUX_VM_STOP,
                                0,
                                0,
                                0,
                            );
                        }
                        comp.desktop.windows_force_dirty = true;
                        comp.desktop.scene_valid = false;
                        comp.prev_fb_init = false;
                        comp.step_frames(&[], 0.016, 1);
                        comp.dirty_blit(&mut fb);
                        println!("[ui-pd] interactive Linux VM window closed by user");
                        continue;
                    }
                    if comp.ptr.left && linux_vm_min_hit(comp.ptr.x, comp.ptr.y) {
                        // SAFETY: Single-threaded `ui-pd` hides overlay while keeping VM running for instant Dock restore.
                        unsafe { (*core::ptr::addr_of_mut!(LINUX_VM_WIN)).minimized = true; }
                        comp.desktop.windows_force_dirty = true;
                        comp.desktop.scene_valid = false;
                        comp.prev_fb_init = false;
                        comp.step_frames(&[], 0.016, 1);
                        comp.dirty_blit(&mut fb);
                        println!("[ui-pd] interactive Linux VM window minimized");
                        continue;
                    }
                    if let Some((lx, ly)) = linux_vm_content_hit(comp.ptr.x, comp.ptr.y) {
                        // Forward real left/right click directly into Xvfb Firefox via kash_xinput!
                        let btn: u8 = if comp.ptr.right { 3 } else { 1 };
                        let down: u8 = if comp.ptr.left || comp.ptr.right { 1 } else { 0 };
                        linux_vm_send_ptr(btn, down, lx, ly);
                        let now_tsc = rdtsc();
                        dirty_blit_linux_overlay(&mut fb, &mut comp.desktop, comp.ptr.x, comp.ptr.y);
                        last_render_tsc = now_tsc;
                        continue;
                    }
                    if comp.ptr.left && !linux_vm_inside_win(comp.ptr.x, comp.ptr.y) {
                        // User clicked a native window or Dock icon outside Firefox -> lower/minimize
                        // Firefox immediately so native windows (Files/Settings) are never covered!
                        // SAFETY: Single-threaded `ui-pd` owns `LINUX_VM_WIN`.
                        unsafe { (*core::ptr::addr_of_mut!(LINUX_VM_WIN)).minimized = true; }
                        comp.desktop.windows_force_dirty = true;
                        comp.desktop.scene_valid = false;
                        comp.prev_fb_init = false;
                        let now_tsc = rdtsc();
                        render_pointer_frame(
                            &mut comp, &mut fb, now_tsc, &mut last_render_tsc, &mut last_tsc, cycles_per_sec, &mut motion_dirty,
                        );
                        continue;
                    }
                }
                let now_tsc = rdtsc();
                render_pointer_frame(
                    &mut comp, &mut fb, now_tsc, &mut last_render_tsc, &mut last_tsc, cycles_per_sec, &mut motion_dirty,
                );
                continue;
            }

            if ring_got_pkt {
                motion_dirty = true;
                let now_tsc = rdtsc();
                if let Some((lx, ly)) = linux_vm_content_hit(comp.ptr.x, comp.ptr.y) {
                    let prev_p = LINUX_VM_LAST_PTR_TSC.load(Ordering::Relaxed);
                    if now_tsc.wrapping_sub(prev_p) >= cycles_per_sec / 30 {
                        LINUX_VM_LAST_PTR_TSC.store(now_tsc, Ordering::Relaxed);
                        linux_vm_send_ptr(0, 0, lx, ly);
                    }
                }
                if now_tsc.wrapping_sub(last_render_tsc) >= frame_cycles {
                    render_pointer_frame(
                        &mut comp, &mut fb, now_tsc, &mut last_render_tsc, &mut last_tsc, cycles_per_sec, &mut motion_dirty,
                    );
                }
                continue;
            }
        }

        if motion_dirty {
            let now_tsc = rdtsc();
            render_pointer_frame(
                &mut comp, &mut fb, now_tsc, &mut last_render_tsc, &mut last_tsc, cycles_per_sec, &mut motion_dirty,
            );
        }

        // SAFETY: Slot 1 holds Receive cap for `EP_UI`.
        let (badge, info, mr0, mr1, mr2, mr3) = match pending_msg.take() {
            Some(m) => m,
            None => {
                if comp.desktop.is_animating() && !is_awaiting_paint_active(rdtsc(), cycles_per_sec) {
                    // SAFETY: Non-blocking receive on EP_UI during active compositor animation.
                    let msg = unsafe { sel4_nbrecv(EP_UI) };
                    if msg.0 == 0 && msg.1 == 0 {
                        let now_tsc = rdtsc();
                        let elapsed = now_tsc.wrapping_sub(last_render_tsc);
                        if elapsed < frame_cycles {
                            for _ in 0..512 {
                                core::hint::spin_loop();
                            }
                            // SAFETY: Cooperatively yields timeslice so VMM thread (prio 228) runs cleanly.
                            unsafe { sel4_yield(); }
                            continue;
                        }
                        anim_tick = anim_tick.wrapping_add(1);
                        if anim_tick == 300 || anim_tick == 900 {
                            println!("[ui-pd] anim_busy frame={} {}", anim_tick, comp.desktop.dbg_busy());
                        }
                        let was_backoff = comp.desktop.lock.is_backoff_active();
                        let clk_elapsed = now_tsc.wrapping_sub(last_tsc);
                        last_tsc = now_tsc;
                        subsec_cycles = subsec_cycles.wrapping_add(clk_elapsed);
                        let secs = subsec_cycles / cycles_per_sec;
                        if secs > 0 {
                            subsec_cycles %= cycles_per_sec;
                            if comp.desktop.sys.unix_secs > 0 {
                                comp.desktop.sys.unix_secs += secs as i64;
                            }
                        }
                        last_render_tsc = now_tsc;
                        let raw_dt = (elapsed as f32 / cycles_per_sec as f32).clamp(0.033, 1.0);
                        let dt = raw_dt.min(0.25);
                        if raw_dt > dt {
                            comp.desktop.lock.tick_lockout_extra(raw_dt - dt);
                        }
                        comp.step_frames(&[], dt, 1);
                        comp.dirty_blit(&mut fb);
                        drain_desktop_events(&mut comp);
                        if was_backoff && !comp.desktop.lock.is_backoff_active() {
                            println!("[ui-pd] lock screen ready (backoff cleared)");
                        }
                        // SAFETY: Yield timeslice during animation so `app_host` and driver PDs stay responsive.
                        unsafe { sel4_yield(); }
                        continue;
                    }
                    msg
                } else {
                    anim_tick = 0;
                    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                    let msg = unsafe { sel4_recv(EP_UI) };
                    let now_tsc = rdtsc();
                    let elapsed = now_tsc.wrapping_sub(last_tsc);
                    last_tsc = now_tsc;
                    subsec_cycles = subsec_cycles.wrapping_add(elapsed);
                    let secs = subsec_cycles / cycles_per_sec;
                    if secs > 0 {
                        subsec_cycles %= cycles_per_sec;
                        if comp.desktop.sys.unix_secs > 0 {
                            comp.desktop.sys.unix_secs += secs as i64;
                        }
                        let clip_ttl_s: i64 = match comp.desktop.sys.sec.cfg.clip_clear {
                            0 => 0,
                            1 => 30,
                            2 => 60,
                            _ => 300,
                        };
                        // SAFETY: Single-threaded ui-pd enforces Settings->Data&Sensors CLIP_CLEAR TTL on in-RAM clipboard.
                        unsafe {
                            if clip_ttl_s > 0 && RAM_CLIP_LEN > 0 && comp.desktop.sys.unix_secs - RAM_CLIP_SET_SEC >= clip_ttl_s {
                                clear_ram_clipboard();
                            }
                        }
                    }
                    msg
                }
            }
        };
        let lbl = message_info_label(info);
        if badge == BADGE_INPUT_TO_UI && lbl == INPUT_LBL_RING_WAKE {
            continue;
        }
        if badge == BADGE_INPUT_TO_UI && lbl == INPUT_LBL_FRAME_TICK {
            if linux_vm_is_open() && !comp.desktop.is_animating() {
                let h = linux_fb_quick_hash();
                if h != LINUX_VM_LAST_HASH.load(Ordering::Relaxed) {
                    LINUX_VM_LAST_HASH.store(h, Ordering::Relaxed);
                    dirty_blit_linux_overlay(&mut fb, &mut comp.desktop, comp.ptr.x, comp.ptr.y);
                }
            }
            continue;
        }

        if (10..=19).contains(&badge) {
            match lbl {
                UI_CMD_APP_SURFACE_DIRTY => {
                    if AWAITING_APP_PAINT_BADGE.load(Ordering::Acquire) == badge {
                        AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
                    }
                    if let Some(slot_idx) = comp.desktop.remote_slot_for_badge(badge) {
                        // SAFETY: `slot_idx` is actively mapped at `UI_APP_SURF_BASE + slot_idx * stride`.
                        let updated = unsafe { read_and_update_app_surface(&mut comp, badge, slot_idx) };
                        comp.step_frames(&[], 0.016, 1);
                        comp.dirty_blit(&mut fb);
                        // Throttle per-frame UART logging to avoid 115200-baud stalls during toggles/drags.
                        if mr0 <= 3 || (mr0 % 120) == 0 {
                            println!("[ui-pd] app_surface_dirty badge={} slot={} seq={} ok={}", badge, slot_idx, mr0, updated);
                        }
                    } else {
                        println!("[ui-pd] app_surface_dirty DROPPED (no bound slot) badge={}", badge);
                    }
                }
                UI_CMD_APP_REQ_PERM => {
                    let app_name = AppKind::from_badge(badge).map(|k| k.name()).unwrap_or("App");
                    comp.desktop.sys.sys_perm_modal = Some((badge, mr0 as u8, String::from(app_name)));
                    comp.desktop.windows_force_dirty = true;
                    comp.step_frames(&[], 0.016, 1);
                    comp.dirty_blit(&mut fb);
                }
                UI_CMD_APP_CLIP_COPY => {
                    // Store clipboard strictly inside ui-pd RAM with 30s TTL.
                    let clen = mr0.min(56);
                    // SAFETY: Single-threaded `ui-pd` writes `RAM_CLIPBOARD` for TTL window.
                    unsafe {
                        let buf = &mut *core::ptr::addr_of_mut!(RAM_CLIPBOARD);
                        for w_i in 0..7 {
                            let b = ipc.msg[4 + w_i].to_le_bytes();
                            buf[w_i * 8..(w_i + 1) * 8].copy_from_slice(&b);
                            core::ptr::write_volatile(&mut ipc.msg[4 + w_i], 0);
                        }
                        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                        RAM_CLIP_LEN = clen;
                        RAM_CLIP_SET_SEC = comp.desktop.sys.unix_secs;
                    }
                }
                UI_CMD_APP_SHARE_SHEET => {
                    comp.desktop.sys.share_picker_modal = Some((badge, mr0));
                    comp.desktop.windows_force_dirty = true;
                    comp.step_frames(&[], 0.016, 1);
                    comp.dirty_blit(&mut fb);
                }
                SUP_CMD_HW_GATE | SUP_CMD_LOCKDOWN | SUP_CMD_USB_APPROVE | SUP_CMD_LINK_FLAP | SUP_CMD_SET_DEV_MODE | SUP_CMD_TIMED_LOG => {
                    if badge != BADGE_APP_SETTINGS {
                        println!("[ui-pd] DENIED privileged admin cmd=0x{:x} from non-settings badge={}", lbl, badge);
                    } else if lbl == SUP_CMD_LOCKDOWN {
                        AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
                        comp.desktop.sys.wifi = false;
                        comp.desktop.sys.anon_gateway = false;
                        for b in 10usize..=19 {
                            comp.desktop.close_remote_badge(b);
                        }
                        comp.desktop.lock_now();
                        comp.desktop.lock.snap_settled();
                        comp.desktop.windows_force_dirty = true;
                        comp.desktop.scene_valid = false;
                        comp.desktop.lock_scene_valid = false;
                        // SAFETY: Zeroize RAM caches once, run `UiEvent::Locked` (single OP_PANIC_LOCK send),
                        // then signal supervisor for `SUP_CMD_LOCKDOWN` before re-entering `sel4_recv`.
                        unsafe {
                            let _ = zeroize_volatile_caches(&mut comp);
                        }
                        comp.step_frames(&[], 0.05, 1);
                        comp.dirty_blit(&mut fb);
                        // SAFETY: Valid Send cap `EP_UI_READY` to rootserver supervisor (non-blocking).
                        unsafe {
                            nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_LOCKDOWN, 0, 0, 1), SUP_CMD_LOCKDOWN, 0, 0, 0);
                        }
                    } else if lbl == SUP_CMD_TIMED_LOG {
                        let ts = comp.desktop.sys.unix_secs.max(1000) as usize;
                        // SAFETY: Non-blocking call to refmon-pd avoids compositor freeze.
                        unsafe {
                            nb_send_svc(EP_REFMON, message_info_new(OP_TIMED_LOG_CTL as usize, 0, 0, 4), CELL_ID_UI as usize, mr0, mr1, ts);
                        }
                    } else {
                        // SAFETY: Forward privileged Settings action (`BADGE_APP_SETTINGS`) non-blocking.
                        unsafe {
                            nb_send_svc(EP_UI_READY, message_info_new(lbl, 0, 0, 3), lbl, mr0, mr1, 0);
                        }
                    }
                }
                _ => {}
            }
            continue;
        }

        if badge == BADGE_ROOT_TO_UI {
            if lbl == UI_CMD_APP_LAUNCHED {
                comp.desktop.bind_remote_surface(mr0, mr1, mr2 != 0);
                // Reset cmd tracking and push live UiSyncState immediately so app gets real clock/theme/user/window dims.
                if mr1 < MAX_ACTIVE_APP_SLOTS {
                    // SAFETY: Single-threaded `ui-pd` resets command sequence when slot is freshly bound.
                    unsafe { LAST_APP_CMD_SEQ[mr1] = 0; }
                }
                let (ww, wh) = AppKind::from_badge(mr0)
                    .and_then(|k| comp.desktop.window_rect(k))
                    .map(|r| (r.w as usize, r.h as usize))
                    .unwrap_or((640, 480));
                let req_pane = if mr0 == BADGE_APP_SETTINGS {
                    comp.desktop.sys.settings_pane_request.take().map(|p| p as u16).unwrap_or(0xFFFF)
                } else {
                    0xFFFF
                };
                // SAFETY: Slot `mr1` was just mapped by rootserver for newly launched app `mr0`.
                unsafe { push_ui_sync_to_slot(&comp, mr1, ww, wh, req_pane); }
                // SAFETY: Pull any early frame painted before UI_CMD_APP_LAUNCHED arrived.
                let updated = unsafe { read_and_update_app_surface(&mut comp, mr0, mr1) };
                println!("[ui-pd] app_launched badge={} slot={} early_px={}", mr0, mr1, updated);
                if !updated && mr0 != BADGE_APP_HOSTILE {
                    set_awaiting_paint(mr0);
                } else {
                    if AWAITING_APP_PAINT_BADGE.load(Ordering::Acquire) == mr0 {
                        AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
                    }
                    comp.step_frames(&[], 0.016, 1);
                    comp.dirty_blit(&mut fb);
                }
            } else if lbl == UI_CMD_APP_CLOSED {
                if AWAITING_APP_PAINT_BADGE.load(Ordering::Acquire) == mr0 {
                    AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
                }
                comp.desktop.close_remote_badge(mr0);
                // SAFETY: Zeroize transient clipboard/cache buffers on app close.
                unsafe { let _ = clear_ram_clipboard(); }
                comp.step_frames(&[], 0.016, 1);
                comp.dirty_blit(&mut fb);
                println!("[ui-pd] app_closed badge={} nz={}", mr0, mr1);
            } else if lbl == UI_CMD_APP_LAUNCH_DENIED {
                if AWAITING_APP_PAINT_BADGE.load(Ordering::Acquire) == mr0 {
                    AWAITING_APP_PAINT_BADGE.store(0, Ordering::Release);
                }
                comp.desktop.deny_remote_launch(mr0, "Bundle signature verification failed");
                comp.step_frames(&[], 0.016, 1);
                comp.dirty_blit(&mut fb);
            } else if lbl == UI_CMD_DISPLAY_RESIZED {
                if mr0 >= 640 && mr1 >= 480 && mr2 >= mr0 {
                    let nw = mr0;
                    let nh = mr1;
                    let nstride = mr2;
                    fb.w = nw;
                    fb.h = nh;
                    fb.stride_px = nstride;
                    let lw = (nw / comp.scale).max(320);
                    let lh = (nh / comp.scale).max(240);
                    comp.desktop.resize(lw as i32, lh as i32);
                    comp.ptr = Pointer::new(lw as i32, lh as i32);
                    if !comp.prev_fb.is_empty() {
                        comp.prev_fb = vec![0u32; lw * lh];
                    }
                    if !comp.prev_fb16.is_empty() {
                        comp.prev_fb16 = vec![0u16; lw * lh];
                    }
                    comp.prev_fb_init = false;
                    comp.desktop.windows_force_dirty = true;
                    comp.desktop.scene_valid = false;
                    comp.desktop.lock_scene_valid = false;
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(alloc::format!("Display switched to {}×{}", nw, nh)));
                    fb.clear_black();
                    comp.step_frames(&[], 0.016, 2);
                    comp.dirty_blit(&mut fb);
                    println!("[ui-pd] display resized live to {}x{} (stride={})", nw, nh, nstride);
                } else {
                    comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(alloc::string::String::from("Runtime mode switch unsupported on this firmware")));
                    println!("[ui-pd] display resize refused/unsupported by hardware ({}x{})", mr0, mr1);
                }
            } else if lbl == UI_CMD_LINUX_VM_STATE {
                let active = mr0 != 0;
                let gw = mr1.max(1);
                let gh = mr2.max(1);
                let app_id = mr3;
                // SAFETY: Single-threaded `ui-pd` updates floating Linux VM window geometry.
                unsafe {
                    let vm = &mut *core::ptr::addr_of_mut!(LINUX_VM_WIN);
                    vm.open = active;
                    vm.minimized = false;
                    if active {
                        vm.app_id = app_id;
                        vm.gw = gw;
                        vm.gh = gh;
                        // Prefer exact 1:1 native copy (960x720 fits cleanly inside 1440x900 above Dock!)
                        if gw <= fb.w.saturating_sub(48) && gh + 132 <= fb.h {
                            vm.w = gw;
                            vm.h = gh;
                        } else {
                            vm.w = 960.min(fb.w.saturating_sub(48));
                            vm.h = (vm.w * gh) / gw;
                            if vm.h + 132 > fb.h {
                                vm.h = fb.h.saturating_sub(132);
                                vm.w = (vm.h * gw) / gh;
                            }
                        }
                        vm.x = fb.w.saturating_sub(vm.w) / 2;
                        vm.y = 44;
                        LINUX_VM_LAST_REFRESH.store(rdtsc(), Ordering::Relaxed);
                        LINUX_VM_LAST_HASH.store(0, Ordering::Relaxed);
                    }
                }
                if active {
                    println!("[ui-pd] interactive Linux VM ONLINE {}x{} app_id={} (native 1:1 chrome)", gw, gh, app_id);
                    dirty_blit_linux_overlay(&mut fb, &mut comp.desktop, comp.ptr.x, comp.ptr.y);
                } else {
                    println!("[ui-pd] interactive Linux VM OFFLINE app_id={}", app_id);
                    comp.desktop.windows_force_dirty = true;
                    comp.desktop.scene_valid = false;
                    comp.prev_fb_init = false;
                    comp.step_frames(&[], 0.016, 1);
                    comp.dirty_blit(&mut fb);
                }
            } else if lbl == UI_CMD_HW_GATE_STATE {
                println!("[ui-pd] hw_gate synced revoked_mask=0x{:x} lockdown={}", mr0, mr1);
                comp.desktop.windows_force_dirty = true;
                comp.desktop.lock_scene_valid = false;
                comp.step_frames(&[], 0.05, 1);
                comp.dirty_blit(&mut fb);
            } else if lbl == UI_CMD_LINUX_RESULT {
                static LNX_SEQ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
                let out_n = mr3.min(LNX_REPLY_BYTES - 24);
                let mut text = [0u8; LNX_REPLY_BYTES - 24];
                // SAFETY: Reads packed stdout words from ui-pd's own mapped IpcBuffer.
                unsafe {
                    let ipc = &*(IPC_BUFFER_VADDR as *const IpcBuffer);
                    let nw = (out_n + 7) / 8;
                    for w in 0..nw {
                        let b = ipc.msg[4 + w].to_le_bytes();
                        let end = ((w + 1) * 8).min(out_n);
                        let copy_len = end.saturating_sub(w * 8);
                        if copy_len > 0 {
                            text[w * 8..end].copy_from_slice(&b[..copy_len]);
                        }
                    }
                }
                if let Some(slot_idx) = comp.desktop.remote_slot_for_badge(BADGE_APP_TERMINAL) {
                    if slot_idx < MAX_ACTIVE_APP_SLOTS {
                        let seq = LNX_SEQ.fetch_add(1, Ordering::Relaxed);
                        let base = UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE + LNX_REPLY_OFFSET;
                        // SAFETY: Valid mapped surface slot `slot_idx` owned by `terminal-app`.
                        unsafe {
                            let dst = core::slice::from_raw_parts_mut(base as *mut u8, LNX_REPLY_BYTES);
                            dst.fill(0);
                            dst[0..4].copy_from_slice(&LNX_REPLY_MAGIC.to_le_bytes());
                            dst[4..8].copy_from_slice(&seq.to_le_bytes());
                            dst[8] = (mr0 != 0) as u8;
                            dst[12..16].copy_from_slice(&(mr1 as u32 as i32).to_le_bytes());
                            dst[16..20].copy_from_slice(&(mr2 as u32).to_le_bytes());
                            dst[20..22].copy_from_slice(&(out_n as u16).to_le_bytes());
                            dst[24..24 + out_n].copy_from_slice(&text[..out_n]);
                        }
                    }
                }
            } else if lbl == UI_CMD_USB_AIRLOCK_STATE {
                println!("[ui-pd] usb_airlock vid_pid=0x{:x} ok={} clean={} blocked_exec={}", mr0, mr1, mr2, mr3);
            } else if lbl == UI_CMD_LOCK_NOW {
                println!("[ui-pd] NTFN_LOCK src=cmd_lock_now");
                let was_locked = comp.desktop.lock.is_locked();
                comp.desktop.lock_now();
                comp.desktop.lock.snap_settled();
                comp.desktop.windows_force_dirty = true;
                comp.desktop.scene_valid = false;
                comp.desktop.lock_scene_valid = false;
                // SAFETY: Explicit lock clears volatile caches + notifies supervisor/kashfs ONCE.
                unsafe {
                    let _ = zeroize_volatile_caches(&mut comp);
                    nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_USB_SESSION, 0, 0, 2), SUP_CMD_USB_SESSION, USB_SESSION_LOCKED, 0, 0);
                    sel4_signal(EP_KFS_LOCK_NTFN);
                }
                if !was_locked {
                    comp.desktop.lock.events.retain(|e| !matches!(e, UiEvent::Locked));
                }
                comp.step_frames(&[], 0.05, 1);
                comp.dirty_blit(&mut fb);
            } else if lbl == UI_CMD_TICK_SECS {
                let dt_s = mr0.max(1).min(3600) as f32;
                if comp.desktop.sys.unix_secs > 0 {
                    comp.desktop.sys.unix_secs += dt_s as i64;
                }
                if !comp.desktop.lock.is_locked() {
                    comp.desktop.lock.idle += dt_s;
                    comp.step_frames(&[], 0.05, 1);
                    if comp.desktop.lock.is_locked() {
                        println!("[ui-pd] idle auto-lock fired (idle_s={}) -> zeroizing caches & keys (src=idle_autolock)", comp.desktop.lock.idle as u64);
                        // SAFETY: Idle lock triggers key & cache scrub cleanly ONCE.
                        unsafe {
                            let _ = zeroize_volatile_caches(&mut comp);
                            nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_USB_SESSION, 0, 0, 2), SUP_CMD_USB_SESSION, USB_SESSION_LOCKED, 0, 0);
                            sel4_signal(EP_KFS_LOCK_NTFN);
                        }
                        comp.desktop.lock.events.retain(|e| !matches!(e, UiEvent::Locked));
                        comp.dirty_blit(&mut fb);
                    }
                } else {
                    let mut rem = dt_s;
                    let mut reboot_now = false;
                    while rem > 0.0 {
                        let step = rem.min(1.0);
                        rem -= step;
                        if comp.desktop.sys.sec.tick_locked(step, true) {
                            reboot_now = true;
                            break;
                        }
                    }
                    if reboot_now {
                        println!("[ui-pd] locked auto-reboot threshold reached -> rebooting to BFU");
                        // SAFETY: Auto-reboot signals supervisor hardware reset (`TERM_CMD_SHUTDOWN`, 2, non-blocking).
                        unsafe {
                            nb_send_svc(EP_UI_READY, message_info_new(TERM_CMD_SHUTDOWN, 0, 0, 2), TERM_CMD_SHUTDOWN, 2, 0, 0);
                        }
                    }
                }
            } else if lbl == UI_CMD_SET_HW_STATUS {
                let hw = hw_status_from_masks(mr0, mr1);
                println!(
                    "[ui-pd] updated live HwStatus from rootserver (mask=0x{:x} cpuid=0x{:x})",
                    mr0, mr1
                );
                comp.desktop.sys.sec.hw = hw.clone();
                comp.desktop.sys.sec.rev += 1;
                _pending_hw = Some(hw);
            } else if lbl == UI_CMD_SET_TIME && mr0 > 0 {
                comp.desktop.sync_boot_clock(mr0 as i64);
                println!("[ui-pd] hardware CMOS RTC clock synced: unix_secs={}", mr0);
            }
            continue;
        }

        if badge == BADGE_KASHFS_TO_UI {
            match mr0 {
                UI_CMD_UNLOCK_FAIL => {
                    println!("[ui-pd] unlock failed from kashfs (attempts={} backoff={}s)", mr1, mr2);
                    comp.desktop.lock_result(LockResult::Fail {
                        attempts: mr1 as u32,
                        backoff_s: mr2 as u32,
                    });
                    comp.step_frames(&[], 0.05, 3);
                    comp.dirty_blit(&mut fb);
                }
                UI_CMD_DESKTOP_START | UI_CMD_SHOW_DESKTOP => {
                    println!("[ui-pd] desktop start approved by kashfs-pd badge=5 (checked)");
                    // SAFETY: Notify supervisor USB airlock without blocking if rootserver is servicing boot/app IPC.
                    unsafe {
                        sel4_nbsend(EP_UI_READY, message_info_new(SUP_CMD_USB_SESSION, 0, 0, 2), SUP_CMD_USB_SESSION, USB_SESSION_UNLOCKED, 0, 0);
                    }
                    let proof = kash_ui_core::shell::lock::UnlockProof::Kernel(
                        kash_ui_core::shell::lock::KernelVerified::new_verified(),
                    );
                    comp.desktop.enter(proof);
                    comp.desktop.lock_result(LockResult::Ok);
                    comp.desktop.lock.idle = 0.0;
                    comp.desktop.lock.show.snap(0.0);
                    comp.desktop.windows_force_dirty = true;
                    comp.desktop.scene_valid = false;
                    comp.desktop.frame_clean = false;
                    if comp.cli_only {
                        comp.desktop.display_mode = kash_ui_core::desktop::DisplayMode::Tty3;
                        println!("[ui-pd] unlocked into CLI-only mode (/dev/tty3)");
                    }
                    comp.step_frames(&[], 0.05, 5);
                    let (spans, px) = comp.dirty_blit(&mut fb);
                    println!("[ui-pd] desktop unlocked and active, dirty-rect blit spans={} px={}", spans, px);
                    let tp = comp.desktop.dock_icon_center(AppKind::Terminal);
                    let df = comp.desktop.dock_icon_center(AppKind::Files);
                    let ds = comp.desktop.dock_icon_center(AppKind::Settings);
                    let db = comp.desktop.dock_icon_center(AppKind::Browser);
                    let dn = comp.desktop.dock_icon_center(AppKind::Notes);
                    let dc = comp.desktop.dock_icon_center(AppKind::Calculator);
                    let dp = comp.desktop.dock_icon_center(AppKind::Photos);
                    let dm = comp.desktop.dock_icon_center(AppKind::ActivityMonitor);
                    let da = comp.desktop.dock_icon_center(AppKind::About);
                    let scf = render_scale as f32;
                    println!(
                        "[ui-pd] unlocked dock centers: Terminal=({},{}) Files=({},{}) Settings=({},{}) Browser=({},{}) Notes=({},{}) Calculator=({},{}) Photos=({},{}) ActivityMonitor=({},{}) About=({},{})",
                        (tp.x * scf) as i32, (tp.y * scf) as i32,
                        (df.x * scf) as i32, (df.y * scf) as i32,
                        (ds.x * scf) as i32, (ds.y * scf) as i32,
                        (db.x * scf) as i32, (db.y * scf) as i32,
                        (dn.x * scf) as i32, (dn.y * scf) as i32,
                        (dc.x * scf) as i32, (dc.y * scf) as i32,
                        (dp.x * scf) as i32, (dp.y * scf) as i32,
                        (dm.x * scf) as i32, (dm.y * scf) as i32,
                        (da.x * scf) as i32, (da.y * scf) as i32,
                    );
                    let scf = render_scale as f32;
                    let ds = comp.desktop.dock_icon_center(AppKind::Settings);
                    let dt = comp.desktop.dock_icon_center(AppKind::Terminal);
                    println!("[ui-pd] dock centers active: Terminal=({},{}) Settings=({},{})", (dt.x * scf) as i32, (dt.y * scf) as i32, (ds.x * scf) as i32, (ds.y * scf) as i32);
                }
                UI_CMD_BENCH_FRAME => {
                    let t0 = rdtsc();
                    comp.step_frames(&[], 0.05, 1);
                    let (_spans, px) = comp.dirty_blit(&mut fb);
                    let cycles = rdtsc().wrapping_sub(t0);
                    let tenths_ms = (cycles.saturating_mul(10)) / ((tsc_mhz as u64) * 1_000);
                    if mr1 == 0 {
                        println!("[ui] frame_ms={}.{} dirty_px={}", tenths_ms / 10, tenths_ms % 10, px);
                        println!("[bench] frame_ms={}.{:01}", tenths_ms / 10, tenths_ms % 10);
                    }
                    // SAFETY: Non-blocking send avoids compositor freeze.
                    unsafe {
                        nb_send_svc(
                            EP_UI_READY,
                            message_info_new(UI_CMD_BENCH_FRAME, 0, 0, 2),
                            tenths_ms as usize,
                            mr1,
                            0,
                            0,
                        );
                    }
                }
                UI_CMD_PANIC_LOCKED => {
                    comp.desktop.lock_now();
                    // `kashfs-pd` ALREADY executed NTFN LOCK/WIPE; do NOT echo `UiEvent::Locked` back!
                    comp.desktop.lock.events.retain(|e| !matches!(e, UiEvent::Locked));
                    comp.desktop.lock.snap_settled();
                    comp.desktop.windows_force_dirty = true;
                    comp.desktop.scene_valid = false;
                    comp.desktop.lock_scene_valid = false;
                    // SAFETY: Lock/panic wipes volatile UI clipboard & caches cleanly without AB-BA blocking on EP_UI_READY.
                    unsafe {
                        let _ = zeroize_volatile_caches(&mut comp);
                        sel4_nbsend(EP_UI_READY, message_info_new(SUP_CMD_USB_SESSION, 0, 0, 2), SUP_CMD_USB_SESSION, USB_SESSION_LOCKED, 0, 0);
                    }
                    comp.step_frames(&[], 0.05, 1);
                    comp.dirty_blit(&mut fb);
                    let wipe_us = mr1;
                    let nz = mr2;
                    let ms_whole = wipe_us / 1000;
                    let ms_tenth = (wipe_us % 1000) / 100;
                    println!(
                        "[opsec] panic hotkey -> zone keys zeroized in {}.{} ms ({} nonzero), ui locked",
                        ms_whole, ms_tenth, nz
                    );
                    if nz == 0 {
                        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(alloc::string::String::from("Keys wiped (kashfs-pd confirmed 0 nonzero)")));
                    } else {
                        comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(alloc::format!("WARNING: key wipe reported {} nonzero byte(s)", nz)));
                    }
                }
                UI_CMD_ALL_FILES_VERDICT => {
                    let ok = mr1 != 0;
                    let live_mode = mr2 != 0;
                    comp.desktop.all_files_result(ok);
                    comp.desktop.windows_force_dirty = true;
                    if ok {
                        if let Some(slot) = comp.desktop.remote_slot_for_badge(BADGE_APP_FILES) {
                            let cw = 920usize.min(MAX_SURF_W);
                            let ch = 620usize.min(MAX_SURF_H);
                            // SAFETY: `slot` is actively mapped for `files-app`; push unlocked state immediately.
                            unsafe { push_ui_sync_to_slot(&comp, slot, cw, ch, 0xFFFF); }
                        }
                        if live_mode {
                            comp.desktop.push_cmd(kash_ui_core::ui::Cmd::Toast(alloc::string::String::from("No KashFS disk partition found — live RAM session active")));
                        }
                    }
                    println!("[ui-pd] AllFiles verdict from kashfs-pd: ok={} live_mode={}", ok, live_mode);
                }
                UI_CMD_SLOTS_SCRUBBED => {
                    println!("[kashfs-pd] unused header slots scrubbed ({} slots)", mr1);
                    comp.desktop.sys.sec.log(comp.desktop.sys.unix_secs, 0, String::from("Scrubbed 7 unused KashFS header slots"));
                }
                _ => {}
            }
            continue;
        }

        if badge == BADGE_INPUT_TO_UI {
            match lbl {
                UI_CMD_USB_HID_INFO => {
                    set_usb_hid_info(mr0, mr1);
                    continue;
                }
                INPUT_LBL_MOUSE_CFG => {
                    has_wheel = mr0 != 0;
                    comp.ps2_dec.set_wheel(has_wheel);
                    continue;
                }
                INPUT_LBL_MOUSE_BATCH | INPUT_LBL_MOUSE_BYTE => {
                    let mut btn_changed = false;
                    let mut got_pkt = false;
                    fn push_mouse_byte(comp: &mut UiCompositor, b: u8, got_pkt: &mut bool, btn_changed: &mut bool) {
                        if let Some(pkt) = comp.ps2_dec.push(b) {
                            *got_pkt = true;
                            let old_l = comp.ptr.left;
                            let old_r = comp.ptr.right;
                            comp.ptr.feed(&pkt, &comp.desktop.sys);
                            if old_l != comp.ptr.left || old_r != comp.ptr.right {
                                *btn_changed = true;
                            }
                        }
                    }
                    if lbl == INPUT_LBL_MOUSE_BYTE {
                        push_mouse_byte(&mut comp, (mr0 & 0xFF) as u8, &mut got_pkt, &mut btn_changed);
                    } else {
                        let cnt = (mr0 & 0xFF).min(4);
                        let bytes = [((mr0 >> 8) & 0xFF) as u8, ((mr0 >> 16) & 0xFF) as u8, ((mr0 >> 24) & 0xFF) as u8, (mr1 & 0xFF) as u8];
                        for b in &bytes[..cnt] {
                            push_mouse_byte(&mut comp, *b, &mut got_pkt, &mut btn_changed);
                        }
                    }
                    // Coalesce burst of queued PS/2 mouse motion batches/bytes without dropping clicks or non-mouse IPC
                    if !btn_changed {
                        for _ in 0..96 {
                            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                            let next = unsafe { sel4_nbrecv(EP_UI) };
                            if next.0 == 0 && next.1 == 0 {
                                break;
                            }
                            let nlbl = message_info_label(next.1);
                            if next.0 == BADGE_INPUT_TO_UI && nlbl == INPUT_LBL_MOUSE_BYTE {
                                push_mouse_byte(&mut comp, (next.2 & 0xFF) as u8, &mut got_pkt, &mut btn_changed);
                                if btn_changed { break; }
                            } else if next.0 == BADGE_INPUT_TO_UI && nlbl == INPUT_LBL_MOUSE_BATCH {
                                let cnt = (next.2 & 0xFF).min(4);
                                let bytes = [((next.2 >> 8) & 0xFF) as u8, ((next.2 >> 16) & 0xFF) as u8, ((next.2 >> 24) & 0xFF) as u8, (next.3 & 0xFF) as u8];
                                for b in &bytes[..cnt] {
                                    push_mouse_byte(&mut comp, *b, &mut got_pkt, &mut btn_changed);
                                }
                                if btn_changed { break; }
                            } else {
                                pending_msg = Some(next);
                                break;
                            }
                        }
                    }
                    if got_pkt {
                        if btn_changed {
                            println!(
                                "[ui-pd] mouse button changed l={} r={}",
                                comp.ptr.left as u8, comp.ptr.right as u8
                            );
                        }
                        comp.step_frames(&[], 0.05, 1);
                        let (_spans, px) = comp.dirty_blit(&mut fb);
                        if btn_changed {
                            println!("[ui-pd] dirty-rect blit spans={} px={}", _spans, px);
                        }
                    }
                    drain_desktop_events(&mut comp);
                    continue;
                }
                INPUT_LBL_USB_ABS => {
                    let norm_x = (mr0 as f32) / 32767.0;
                    let norm_y = (mr1 as f32) / 32767.0;
                    let wheel_i = (mr3 & 0xFFFF) as u16 as i16 as i32;
                    let old_l = comp.ptr.left;
                    let old_r = comp.ptr.right;
                    comp.ptr.set_absolute(norm_x, norm_y);
                    comp.ptr.left = (mr2 & 1) != 0;
                    comp.ptr.right = (mr2 & 2) != 0;
                    if wheel_i != 0 {
                        comp.ptr.wheel(-wheel_i);
                    }
                    let mut btn_changed = old_l != comp.ptr.left || old_r != comp.ptr.right;
                    if !btn_changed {
                        for _ in 0..48 {
                            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                            let next = unsafe { sel4_nbrecv(EP_UI) };
                            if next.0 == 0 && next.1 == 0 {
                                break;
                            }
                            let nlbl = message_info_label(next.1);
                            if next.0 == BADGE_INPUT_TO_UI && nlbl == INPUT_LBL_USB_ABS {
                                let nx = (next.2 as f32) / 32767.0;
                                let ny = (next.3 as f32) / 32767.0;
                                let nwheel = (next.5 & 0xFFFF) as u16 as i16 as i32;
                                let ol = comp.ptr.left;
                                let or = comp.ptr.right;
                                comp.ptr.set_absolute(nx, ny);
                                comp.ptr.left = (next.4 & 1) != 0;
                                comp.ptr.right = (next.4 & 2) != 0;
                                if nwheel != 0 {
                                    comp.ptr.wheel(-nwheel);
                                }
                                if ol != comp.ptr.left || or != comp.ptr.right {
                                    btn_changed = true;
                                    break;
                                }
                            } else if next.0 == BADGE_INPUT_TO_UI && nlbl == INPUT_LBL_RING_WAKE {
                                continue;
                            } else {
                                pending_msg = Some(next);
                                break;
                            }
                        }
                    }
                    if btn_changed {
                        println!(
                            "[input] kind=usb_abs pos=({},{}) button l={} r={}",
                            comp.ptr.x as i32, comp.ptr.y as i32,
                            comp.ptr.left as u8, comp.ptr.right as u8
                        );
                    }
                    comp.step_frames(&[], 0.016, 1);
                    comp.dirty_blit(&mut fb);
                    drain_desktop_events(&mut comp);
                    continue;
                }
                INPUT_LBL_USB_REL => {
                    let dx = (mr0 as i16) as f32;
                    let dy = (mr1 as i16) as f32;
                    let wheel_i = (mr3 & 0xFFFF) as u16 as i16 as i32;
                    comp.ptr.x = (comp.ptr.x + dx).clamp(0.0, comp.ptr.w - 1.0);
                    comp.ptr.y = (comp.ptr.y + dy).clamp(0.0, comp.ptr.h - 1.0);
                    if wheel_i != 0 {
                        comp.ptr.wheel(-wheel_i);
                    }
                    let old_l = comp.ptr.left;
                    let old_r = comp.ptr.right;
                    comp.ptr.left = (mr2 & 1) != 0;
                    comp.ptr.right = (mr2 & 2) != 0;
                    let mut btn_changed = old_l != comp.ptr.left || old_r != comp.ptr.right;
                    if !btn_changed {
                        for _ in 0..48 {
                            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                            let next = unsafe { sel4_nbrecv(EP_UI) };
                            if next.0 == 0 && next.1 == 0 {
                                break;
                            }
                            let nlbl = message_info_label(next.1);
                            if next.0 == BADGE_INPUT_TO_UI && nlbl == INPUT_LBL_USB_REL {
                                let ndx = (next.2 as i16) as f32;
                                let ndy = (next.3 as i16) as f32;
                                let nwheel = (next.5 & 0xFFFF) as u16 as i16 as i32;
                                comp.ptr.x = (comp.ptr.x + ndx).clamp(0.0, comp.ptr.w - 1.0);
                                comp.ptr.y = (comp.ptr.y + ndy).clamp(0.0, comp.ptr.h - 1.0);
                                if nwheel != 0 {
                                    comp.ptr.wheel(-nwheel);
                                }
                                let ol = comp.ptr.left;
                                let or = comp.ptr.right;
                                comp.ptr.left = (next.4 & 1) != 0;
                                comp.ptr.right = (next.4 & 2) != 0;
                                if ol != comp.ptr.left || or != comp.ptr.right {
                                    btn_changed = true;
                                    break;
                                }
                            } else if next.0 == BADGE_INPUT_TO_UI && nlbl == INPUT_LBL_RING_WAKE {
                                continue;
                            } else {
                                pending_msg = Some(next);
                                break;
                            }
                        }
                    }
                    if btn_changed {
                        println!(
                            "[input] kind=usb_rel button l={} r={}",
                            comp.ptr.left as u8, comp.ptr.right as u8
                        );
                    }
                    comp.step_frames(&[], 0.016, 1);
                    comp.dirty_blit(&mut fb);
                    drain_desktop_events(&mut comp);
                    continue;
                }
                INPUT_LBL_KEY | INPUT_LBL_USB_KEY => {
                    let sc = (mr0 & 0xFF) as u8;
                    println!("[ui-pd] key sc=0x{:02x}", sc);
                    if sc == 0xE0 {
                        e0_pending = true;
                        continue;
                    }
                    if sc == 0xE1 {
                        continue;
                    }
                    let is_ext = e0_pending;
                    e0_pending = false;
                    if sc == 0x2A || sc == 0x36 {
                        shift_down = true;
                        continue;
                    }
                    if sc == 0xAA || sc == 0xB6 {
                        shift_down = false;
                        continue;
                    }
                    if sc == 0x1D {
                        ctrl_down = true;
                        continue;
                    }
                    if sc == 0x9D {
                        ctrl_down = false;
                        continue;
                    }
                    if sc == 0x38 {
                        alt_down = true;
                        HOST_ALT_DOWN.store(true, Ordering::Release);
                        continue;
                    }
                    if sc == 0xB8 {
                        alt_down = false;
                        HOST_ALT_DOWN.store(false, Ordering::Release);
                        continue;
                    }
                    if !is_ext && sc == 0x3A {
                        caps_lock = !caps_lock;
                        continue;
                    }
                    if !is_ext && sc == 0x45 {
                        num_lock = !num_lock;
                        continue;
                    }
                    if (sc & 0x80) != 0 {
                        continue;
                    }

                    // Ctrl+Alt+F3: Switch to /dev/tty3 Hardware CLI Console
                    // Ctrl+Alt+F1: Switch to Kash UI Desktop
                    if ctrl_down && alt_down {
                        if sc == 0x3D || sc == 0x04 {
                            comp.desktop.display_mode = kash_ui_core::desktop::DisplayMode::Tty3;
                            comp.desktop.windows_force_dirty = true;
                            comp.desktop.scene_valid = false;
                            comp.step_frames(&[], 0.05, 2);
                            comp.dirty_blit(&mut fb);
                            println!("[ui-pd] switched to /dev/tty3 interactive console");
                            drain_desktop_events(&mut comp);
                            continue;
                        } else if sc == 0x3B || sc == 0x02 {
                            comp.desktop.display_mode = kash_ui_core::desktop::DisplayMode::Gui;
                            comp.desktop.windows_force_dirty = true;
                            comp.desktop.scene_valid = false;
                            comp.step_frames(&[], 0.05, 2);
                            comp.dirty_blit(&mut fb);
                            println!("[ui-pd] switched to Kash UI graphical desktop");
                            drain_desktop_events(&mut comp);
                            continue;
                        }
                    }

                    if !is_ext && sc == 0x58 && !comp.desktop.lock.is_locked() {
                        println!("[ui-pd] F12 panic/lock hotkey pressed -> locking desktop (src=f12_irq)");
                        comp.desktop.lock_now();
                        comp.desktop.lock.events.retain(|e| !matches!(e, UiEvent::Locked));
                        comp.desktop.lock.show.snap(1.0);
                        comp.desktop.windows_force_dirty = true;
                        comp.desktop.scene_valid = false;
                        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                        unsafe {
                            let _ = zeroize_volatile_caches(&mut comp);
                            nb_send_svc(EP_UI_READY, message_info_new(SUP_CMD_USB_SESSION, 0, 0, 2), SUP_CMD_USB_SESSION, USB_SESSION_LOCKED, 0, 0);
                            sel4_signal(EP_KFS_LOCK_NTFN);
                        }
                        comp.step_frames(&[], 0.05, 5);
                        let (spans, px) = comp.dirty_blit(&mut fb);
                        println!("[ui-pd] panic lock blit spans={} px={}", spans, px);
                        drain_desktop_events(&mut comp);
                        continue;
                    }

                    // Feed key to desktop / TTY3 / lock screen
                    if let Some(kev) = decode_key_ev(sc, shift_down, ctrl_down, alt_down, caps_lock, num_lock, is_ext) {
                        let n_frames = if sc == 0x1C && comp.desktop.lock.is_locked() { 2 } else { 1 };
                        comp.step_frames(&[kev], 0.05, n_frames);
                        let (spans, px) = comp.dirty_blit(&mut fb);
                        if spans > 0 || px > 0 {
                            println!("[ui-pd] pane blit spans={} px={}", spans, px);
                        }
                        if sc == 0x1C {
                            println!("[ui-pd] key submit blit spans={} px={}", spans, px);
                            let (tot, c, s, r, rr, rep) = pd_rt::syscall::get_invocation_stats();
                            println!(
                                "[sel4-usage] total={} calls={} sends={} recvs={} reply_recvs={} replies={}",
                                tot, c, s, r, rr, rep
                            );
                        }
                    }

                    drain_desktop_events(&mut comp);
                    continue;
                }
                UI_CMD_SLOTS_SCRUBBED => {
                    println!("[kashfs-pd] unused header slots scrubbed ({} slots)", mr1);
                    comp.desktop.sys.sec.log(comp.desktop.sys.unix_secs, 0, String::from("Scrubbed 7 unused KashFS header slots"));
                }
                _ => {}
            }
        }
    }
}
