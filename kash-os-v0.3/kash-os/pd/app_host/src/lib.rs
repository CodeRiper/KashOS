//! Isolated Per-App Host Runtime (`app_host`) for legacy `kash_ui_core::app::App` windows.
//!
//! Runs the exact original `kash-ui-core` apps (Settings 33 panes, Files, Terminal, Browser,
//! Notes, Photos, Activity Monitor, Calculator, About) inside their own seL4 protection domain,
//! using the shared read-only `KFNT` font slab (`0x3C00_0000`), `IpcBackend` (`EP_REFMON`),
//! and one private 2 MiB `APP_SURFACE_VADDR` frame shared strictly with `ui-pd`.

#![no_std]

extern crate alloc;

pub mod ipc_backend;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use kash_app_abi::{
    decode_ui_sync, encode_app_cmd, pop_input_ring, write_surface_header_fmt, AppCmdOut,
    InputSlot, UiSyncState, APP_CMD_BYTES, APP_CMD_CLOSE_WINDOW, APP_CMD_LOCK, APP_CMD_OFFSET,
    APP_CMD_OPEN_APP, APP_CMD_OPEN_SETTINGS_PANE, APP_CMD_RESTART, APP_CMD_SETTINGS_SYNC,
    APP_CMD_SHUTDOWN, APP_CMD_TOAST, APP_CMD_OPEN_PERMS, APP_CMD_ALL_FILES, APP_CMD_ALL_FILES_LOCK,
    APP_CMD_LINK_FLAP, APP_CMD_LINUX_RUN, APP_CMD_SET_DISPLAY_MODE,
    APP_SURFACE_VADDR, APP_SURF_PIX_OFFSET, INPUT_KIND_DOWN,
    INPUT_KIND_KEY, INPUT_KIND_MOVE, INPUT_KIND_PASTE, INPUT_KIND_RESYNC, INPUT_KIND_UP,
    INPUT_KIND_WHEEL, LNX_REPLY_BYTES, LNX_REPLY_MAGIC, LNX_REPLY_OFFSET,
    MAX_SURF_H, MAX_SURF_PIX_BYTES, MAX_SURF_W, PIX_FMT_ARGB32, PIX_FMT_RGB24,
    SURF_HDR_ACK_SEQ_OFF, SURF_HDR_OVER_WIDGET_OFF, UI_SYNC_BYTES, UI_SYNC_OFFSET,
};
use kash_ui_core::anim::Anims;
use kash_ui_core::app::App;
use kash_ui_core::geom::{Pt, Rect};
use kash_ui_core::gfx::Canvas;
use kash_ui_core::glass::GlassScratch;
use kash_ui_core::text::Fonts;
use kash_ui_core::theme::{Theme, ACCENTS};
use kash_ui_core::ui::{Appearance, Cmd, Ctx, CursorShape, Io, Key, KeyEv, SysClock, SysState};
use pd_rt::heap::FreeListAllocator;
use pd_rt::proto::*;
use pd_rt::syscall::{message_info_new, sel4_nbsend, sel4_yield};

pub const EP_REFMON: usize = SLOT_APP_REFMON; // 1
pub const EP_GW: usize = SLOT_CELL_GW; // 3
pub const EP_UI: usize = SLOT_CELL_UI; // 5
const CHILD_HEAP_VADDR: usize = 0x4000_0000;

/// Latest UNIX timestamp pushed by `ui-pd` inside `UiSyncState` (used by `IpcBackend::time()`).
pub static UNIX_SECS_SHARED: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

#[global_allocator]
static HEAP: FreeListAllocator = FreeListAllocator::new();

static mut FALLBACK_HEAP: [u8; 256 * 1024] = [0u8; 256 * 1024];

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("app-host", info)
}

/// Initialize the app cell heap (`4 MiB` private 2M pages mapped at `0x4000_0000`, or `256 KiB` fallback).
pub fn init_heap(flags_word: usize) {
    let heap_mib = (flags_word >> 8) & 0xFF;
    // SAFETY: Rootserver mapped `heap_mib` MiB RW NX exclusively for this cell at `CHILD_HEAP_VADDR`.
    unsafe {
        if heap_mib > 0 {
            HEAP.init(CHILD_HEAP_VADDR, heap_mib * 1024 * 1024);
        } else {
            HEAP.init(core::ptr::addr_of_mut!(FALLBACK_HEAP) as usize, 256 * 1024);
        }
    }
}

#[inline]
fn surf_hdr_mut() -> &'static mut [u8] {
    // SAFETY: `APP_SURFACE_VADDR` maps a 2 MiB RW page shared strictly between this cell and `ui-pd`.
    unsafe { core::slice::from_raw_parts_mut(APP_SURFACE_VADDR as *mut u8, APP_SURF_PIX_OFFSET) }
}

fn poll_input() -> Option<InputSlot> {
    let hdr = surf_hdr_mut();
    let slot = pop_input_ring(hdr)?;
    compiler_fence(Ordering::SeqCst);
    Some(slot)
}

fn read_ui_sync() -> Option<UiSyncState> {
    let hdr = surf_hdr_mut();
    decode_ui_sync(&hdr[UI_SYNC_OFFSET..UI_SYNC_OFFSET + UI_SYNC_BYTES]).ok()
}

fn write_app_cmd(cmd: &AppCmdOut) {
    let hdr = surf_hdr_mut();
    let _ = encode_app_cmd(cmd, &mut hdr[APP_CMD_OFFSET..APP_CMD_OFFSET + APP_CMD_BYTES]);
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn hash_row(row: &[u32]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for chunk in row.chunks_exact(2) {
        let v = (chunk[0] as u64) | ((chunk[1] as u64) << 32);
        h ^= v;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    if let Some(&last) = row.chunks_exact(2).remainder().first() {
        h ^= last as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn flush_canvas(
    badge: usize,
    cv: &Canvas,
    seq: &mut u32,
    over_widget: bool,
    prev_rows: &mut Vec<u64>,
    prev_dims: &mut (usize, usize),
    prev_over: &mut bool,
    pending_dirty: &mut Option<(usize, usize)>,
) -> bool {
    let w = (cv.w.max(1) as usize).min(MAX_SURF_W);
    let h = (cv.h.max(1) as usize).min(MAX_SURF_H);
    let use_rgb24 = w.saturating_mul(h).saturating_mul(4) > MAX_SURF_PIX_BYTES;
    let pix_fmt = if use_rgb24 { PIX_FMT_RGB24 } else { PIX_FMT_ARGB32 };
    let cw = cv.w as usize;

    let full = *prev_dims != (w, h) || prev_rows.len() != h;
    if full {
        prev_rows.clear();
        prev_rows.resize(h, 0);
        *prev_dims = (w, h);
        *pending_dirty = None;
    }

    let mut y_min = h;
    let mut y_max = 0usize;
    for y in 0..h {
        let row_s = y * cw;
        let hv = hash_row(&cv.px[row_s..row_s + w]);
        if full || prev_rows[y] != hv {
            prev_rows[y] = hv;
            if y < y_min { y_min = y; }
            if y > y_max { y_max = y; }
        }
    }

    let hdr_ro = surf_hdr_mut();
    let ack_seq = u32::from_le_bytes([
        hdr_ro[SURF_HDR_ACK_SEQ_OFF],
        hdr_ro[SURF_HDR_ACK_SEQ_OFF + 1],
        hdr_ro[SURF_HDR_ACK_SEQ_OFF + 2],
        hdr_ro[SURF_HDR_ACK_SEQ_OFF + 3],
    ]);
    let unacked = *seq != 0 && ack_seq != *seq;
    if unacked {
        if let Some((py0, py1)) = *pending_dirty {
            let cy0 = py0.min(h.saturating_sub(1));
            let cy1 = py1.min(h.saturating_sub(1));
            if y_min >= h {
                y_min = cy0;
                y_max = cy1;
            } else {
                y_min = y_min.min(cy0);
                y_max = y_max.max(cy1);
            }
        }
    } else {
        *pending_dirty = None;
    }

    if y_min >= h {
        if *prev_over != over_widget {
            *prev_over = over_widget;
            let hdr = surf_hdr_mut();
            hdr[SURF_HDR_OVER_WIDGET_OFF] = if over_widget { 1 } else { 0 };
            compiler_fence(Ordering::SeqCst);
        }
        return false;
    }
    *prev_over = over_widget;
    let y0 = y_min;
    let dh = y_max - y_min + 1;
    *pending_dirty = Some((y0, y_max));

    // SAFETY: `APP_SURFACE_VADDR + APP_SURF_PIX_OFFSET` holds `MAX_SURF_PIX_BYTES` writable bytes.
    let dst = unsafe {
        core::slice::from_raw_parts_mut(
            (APP_SURFACE_VADDR + APP_SURF_PIX_OFFSET) as *mut u8,
            MAX_SURF_PIX_BYTES,
        )
    };
    if use_rgb24 {
        let mut o = y0 * w * 3;
        for y in y0..=y_max {
            let row = y * cw;
            for x in 0..w {
                let p = cv.px[row + x];
                dst[o] = p as u8;
                dst[o + 1] = (p >> 8) as u8;
                dst[o + 2] = (p >> 16) as u8;
                o += 3;
            }
        }
    } else {
        // SAFETY: `dst` is 4096-aligned and holds `w*h*4 <= MAX_SURF_PIX_BYTES`.
        let dst32 = unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut u32, w * h) };
        for y in y0..=y_max {
            let src_row = y * cw;
            let dst_row = y * w;
            for x in 0..w {
                dst32[dst_row + x] = 0xFF00_0000 | cv.px[src_row + x];
            }
        }
    }

    *seq = seq.wrapping_add(1).max(1);
    let hdr = surf_hdr_mut();
    let _ = write_surface_header_fmt(
        hdr,
        badge as u32,
        w as u32,
        h as u32,
        *seq,
        (0, y0 as u16, w as u16, dh as u16),
        pix_fmt,
    );
    hdr[SURF_HDR_OVER_WIDGET_OFF] = if over_widget { 1 } else { 0 };
    compiler_fence(Ordering::SeqCst);

    // SAFETY: `EP_UI` holds Send-only cap badged with this app's kernel identity; non-blocking avoids stalling app.
    unsafe {
        sel4_nbsend(EP_UI, message_info_new(UI_CMD_APP_SURFACE_DIRTY, 0, 0, 1), *seq as usize, 0, 0, 0);
    }
    true
}

fn apply_sync_to_sys(sys: &mut SysState, st: &UiSyncState) {
    sys.unix_secs = st.unix_secs;
    UNIX_SECS_SHARED.store(st.unix_secs, Ordering::Relaxed);
    sys.clock = SysClock::new(st.unix_secs, st.tz_offset_min);
    sys.clock24 = st.clock24 != 0;
    sys.appearance = match st.appearance {
        1 => Appearance::Dark,
        2 => Appearance::Auto,
        _ => Appearance::Light,
    };
    sys.accent = (st.accent as usize).min(ACCENTS.len() - 1);
    sys.reduce_transparency = st.reduce_transparency != 0;
    sys.bold_text = st.bold_text != 0;
    sys.reduce_motion = st.reduce_motion != 0;
    sys.mem_tier = st.mem_tier;
    sys.dev_mode = st.dev_mode != 0;
    sys.wifi = st.wifi != 0;
    sys.bluetooth = st.bluetooth != 0;
    sys.anon_gateway = st.anon_gateway != 0;
    sys.kill_switch = st.kill_switch != 0;
    sys.packet_filter = st.packet_filter != 0;
    sys.duress_active = st.duress_active != 0;
    sys.duress_decoy_mode = st.duress_decoy_mode != 0;
    sys.wallpaper = st.wallpaper as usize;
    sys.dock_size = f32::from_bits(st.dock_size_bits).clamp(0.0, 1.0);
    sys.dock_magnify = f32::from_bits(st.dock_magnify_bits).clamp(0.0, 1.0);
    sys.dock_magnify_on = st.dock_magnify_on != 0;
    sys.dock_autohide = st.dock_autohide != 0;
    sys.dock_icon_style = st.dock_icon_style.min(2);
    sys.clarity = f32::from_bits(st.clarity_bits).clamp(0.0, 1.0);
    sys.glass_blur = f32::from_bits(st.glass_blur_bits).clamp(0.0, 1.0);
    sys.lock_idle = st.lock_idle as usize;
    sys.lock_clock = st.lock_clock != 0;
    sys.lock_user = st.lock_user != 0;
    sys.lock_buttons = st.lock_buttons != 0;
    sys.lock_gateway = st.lock_gateway != 0;
    sys.bios_on_boot = st.bios_on_boot != 0;
    sys.sec.cfg.mac_rand = st.mac_rand as usize;
    sys.sec.cfg.block_inbound = st.block_inbound != 0;
    sys.sec.cfg.secure_paste = st.secure_paste != 0;
    sys.natural_scroll = st.natural_scroll != 0;
    sys.scroll_speed = f32::from_bits(st.scroll_speed_bits).clamp(0.0, 1.0);
    {
        use kash_ui_core::shell::style::{BarStyle, CaptionStyle, DockStyle, QuickStyle, WidgetStyle};
        sys.shell.preset = (st.shell_preset as usize).min(3);
        sys.shell.bar = BarStyle::ALL[(st.shell_bar as usize).min(BarStyle::ALL.len() - 1)];
        sys.shell.dock = DockStyle::ALL[(st.shell_dock as usize).min(DockStyle::ALL.len() - 1)];
        sys.shell.caption = CaptionStyle::ALL[(st.shell_caption as usize).min(CaptionStyle::ALL.len() - 1)];
        sys.shell.quick = QuickStyle::ALL[(st.shell_quick as usize).min(QuickStyle::ALL.len() - 1)];
        sys.shell.widgets = WidgetStyle::ALL[(st.shell_widgets as usize).min(WidgetStyle::ALL.len() - 1)];
        let sf = st.shell_flags;
        sys.shell.bar_chips = (sf & 0x01) != 0;
        sys.shell.max_edge = (sf & 0x02) != 0;
        sys.shell.clock_date = (sf & 0x04) != 0;
        sys.high_contrast = (sf & 0x08) != 0;
        sys.shake_locate = (sf & 0x10) != 0;
        sys.dock_trash = (sf & 0x20) != 0;
        sys.dock_allfiles = (sf & 0x40) != 0;
        sys.dock_folder_pill = (sf & 0x80) != 0;
        sys.shell.corner = (st.shell_corner as f32).clamp(4.0, 30.0);
        sys.shell.bar_height = (st.shell_bar_height as f32).clamp(26.0, 38.0);
        sys.shell.bar_bg = st.shell_bar_bg.min(2);
        sys.cursor_size = f32::from_bits(st.cursor_size_bits).clamp(0.0, 1.0);
        sys.dock_zoom_spread = f32::from_bits(st.dock_zoom_spread_bits).clamp(0.0, 1.0);
        sys.dock_glass = f32::from_bits(st.dock_glass_bits).clamp(0.0, 1.0);
        sys.dock_shadow = f32::from_bits(st.dock_shadow_bits).clamp(0.0, 1.0);
        sys.dock_round = f32::from_bits(st.dock_round_bits).clamp(0.0, 1.0);
        sys.dock_spacing = f32::from_bits(st.dock_spacing_bits).clamp(0.0, 1.0);
        sys.dock_margin = f32::from_bits(st.dock_margin_bits).clamp(0.0, 1.0);
        sys.dock_pill_gap = f32::from_bits(st.dock_pill_gap_bits).clamp(0.0, 1.0);
        sys.access.unlocked = st.all_files_unlocked != 0;
    }
    let login = st.user_login_str();
    let name = st.user_name_str();
    if !login.is_empty() {
        let u = &mut sys.users.list[sys.users.cur];
        u.login = String::from(login);
        if !name.is_empty() {
            u.name = String::from(name);
        }
        u.admin = st.user_admin != 0;
    }
    if st.req_pane != 0xFFFF {
        sys.settings_pane_request = Some(st.req_pane as usize);
    }
}

fn theme_from_sys(sys: &SysState) -> Theme {
    let mut th = Theme::new();
    let dark = match sys.appearance {
        Appearance::Dark => 1.0,
        Appearance::Light => 0.0,
        Appearance::Auto => {
            let (_, _, _, hr, _, _) = sys.clock.local_civil();
            if hr < 6 || hr >= 19 { 1.0 } else { 0.0 }
        }
    };
    th.dark_t = dark;
    let acc = ACCENTS[sys.accent.min(ACCENTS.len() - 1)];
    th.accent_light = acc.1;
    th.accent_dark = acc.2;
    th.clarity = sys.clarity;
    th.blur_k = sys.glass_blur;
    th.reduce_transparency = sys.reduce_transparency;
    th
}

fn settings_sig(sys: &SysState) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut mix = |v: u64| { h ^= v; h = h.wrapping_mul(0x100_0000_01b3); };
    mix(sys.appearance as u64);
    mix(sys.accent as u64);
    mix(sys.wallpaper as u64);
    mix(sys.clock24 as u64);
    mix(sys.reduce_transparency as u64);
    mix(sys.bold_text as u64);
    mix(sys.reduce_motion as u64);
    mix(sys.clarity.to_bits() as u64);
    mix(sys.dock_size.to_bits() as u64);
    mix(sys.dock_magnify_on as u64);
    mix(sys.dock_autohide as u64);
    mix(sys.wifi as u64);
    mix(sys.bluetooth as u64);
    mix(sys.anon_gateway as u64);
    mix(sys.kill_switch as u64);
    mix(sys.packet_filter as u64);
    mix(sys.lock_idle as u64);
    mix(sys.lock_clock as u64);
    mix(sys.lock_user as u64);
    mix(sys.lock_buttons as u64);
    mix(sys.lock_gateway as u64);
    mix(sys.sec.cfg.clip_clear as u64);
    mix(sys.natural_scroll as u64);
    mix(sys.scroll_speed.to_bits() as u64);
    mix(sys.bios_on_boot as u64);
    mix(sys.sec.cfg.mac_rand as u64);
    mix(sys.sec.cfg.block_inbound as u64);
    mix(sys.sec.cfg.secure_paste as u64);
    mix(sys.dev_mode as u64);
    mix(sys.dock_icon_style as u64);
    mix(sys.glass_blur.to_bits() as u64);
    mix(sys.duress_decoy_mode as u64);
    let ks = sys.sec.cfg.kill_state();
    mix(ks.camera as u64);
    mix(ks.microphone as u64);
    mix(ks.radios as u64);
    mix(ks.motion as u64);
    mix(ks.location as u64);
    mix(sys.shell.preset as u64);
    mix(sys.shell.bar as u64);
    mix(sys.shell.dock as u64);
    mix(sys.shell.caption as u64);
    mix(sys.shell.quick as u64);
    mix(sys.shell.widgets as u64);
    mix(sys.shell.bar_chips as u64);
    mix(sys.shell.max_edge as u64);
    mix(sys.shell.clock_date as u64);
    mix(sys.high_contrast as u64);
    mix(sys.shake_locate as u64);
    mix(sys.dock_trash as u64);
    mix(sys.dock_allfiles as u64);
    mix(sys.dock_folder_pill as u64);
    mix(sys.shell.corner as u64);
    mix(sys.shell.bar_height as u64);
    mix(sys.shell.bar_bg as u64);
    mix(sys.cursor_size.to_bits() as u64);
    mix(sys.dock_magnify.to_bits() as u64);
    mix(sys.dock_zoom_spread.to_bits() as u64);
    mix(sys.dock_glass.to_bits() as u64);
    mix(sys.dock_shadow.to_bits() as u64);
    mix(sys.dock_round.to_bits() as u64);
    mix(sys.dock_spacing.to_bits() as u64);
    mix(sys.dock_margin.to_bits() as u64);
    mix(sys.dock_pill_gap.to_bits() as u64);
    mix(sys.clock.tz_offset_min as i64 as u64);
    h
}

fn encode_settings_sync_payload(sys: &SysState, out: &mut [u8; 160]) {
    out[0] = match sys.appearance { Appearance::Light => 0, Appearance::Dark => 1, Appearance::Auto => 2 };
    out[1] = sys.accent as u8;
    out[2] = sys.wallpaper as u8;
    out[3] = sys.clock24 as u8;
    out[4] = sys.reduce_transparency as u8;
    out[5] = sys.bold_text as u8;
    out[6] = sys.reduce_motion as u8;
    out[7] = sys.dock_magnify_on as u8;
    out[8] = sys.dock_autohide as u8;
    out[9] = sys.wifi as u8;
    out[10] = sys.bluetooth as u8;
    out[11] = sys.anon_gateway as u8;
    out[12] = sys.kill_switch as u8;
    out[13] = sys.packet_filter as u8;
    out[14] = sys.lock_idle as u8;
    out[15] = sys.lock_clock as u8;
    out[16] = sys.lock_user as u8;
    out[17] = sys.lock_buttons as u8;
    out[18] = sys.lock_gateway as u8;
    out[19] = sys.sec.cfg.clip_clear as u8;
    out[20..24].copy_from_slice(&sys.clarity.to_bits().to_le_bytes());
    out[24..28].copy_from_slice(&sys.dock_size.to_bits().to_le_bytes());
    out[28] = sys.natural_scroll as u8;
    out[32..36].copy_from_slice(&sys.scroll_speed.to_bits().to_le_bytes());
    out[36] = sys.bios_on_boot as u8;
    out[37] = sys.sec.cfg.mac_rand as u8;
    out[38] = sys.sec.cfg.block_inbound as u8;
    out[39] = sys.sec.cfg.secure_paste as u8;
    out[40] = sys.dev_mode as u8;
    out[41] = sys.dock_icon_style;
    out[42] = sys.duress_decoy_mode as u8;
    let ks = sys.sec.cfg.kill_state();
    out[43] = (ks.camera as u8)
        | ((ks.microphone as u8) << 1)
        | ((ks.radios as u8) << 2)
        | ((ks.motion as u8) << 3)
        | ((ks.location as u8) << 4);
    out[44..48].copy_from_slice(&sys.glass_blur.to_bits().to_le_bytes());
    out[48] = sys.shell.preset as u8;
    out[49] = sys.shell.bar as u8;
    out[50] = sys.shell.dock as u8;
    out[51] = sys.shell.caption as u8;
    out[52] = sys.shell.quick as u8;
    out[53] = sys.shell.widgets as u8;
    out[54] = (sys.shell.bar_chips as u8)
        | ((sys.shell.max_edge as u8) << 1)
        | ((sys.shell.clock_date as u8) << 2)
        | ((sys.high_contrast as u8) << 3)
        | ((sys.shake_locate as u8) << 4)
        | ((sys.dock_trash as u8) << 5)
        | ((sys.dock_allfiles as u8) << 6)
        | ((sys.dock_folder_pill as u8) << 7);
    out[55] = sys.shell.corner.clamp(4.0, 30.0) as u8;
    out[56] = sys.shell.bar_height.clamp(26.0, 38.0) as u8;
    out[57] = sys.shell.bar_bg.min(2);
    out[60..64].copy_from_slice(&sys.cursor_size.to_bits().to_le_bytes());
    out[64..68].copy_from_slice(&sys.dock_magnify.to_bits().to_le_bytes());
    out[68..72].copy_from_slice(&sys.dock_zoom_spread.to_bits().to_le_bytes());
    out[72..76].copy_from_slice(&sys.dock_glass.to_bits().to_le_bytes());
    out[76..80].copy_from_slice(&sys.dock_shadow.to_bits().to_le_bytes());
    out[80..84].copy_from_slice(&sys.dock_round.to_bits().to_le_bytes());
    out[84..88].copy_from_slice(&sys.dock_spacing.to_bits().to_le_bytes());
    out[88..92].copy_from_slice(&sys.dock_margin.to_bits().to_le_bytes());
    out[92..96].copy_from_slice(&sys.dock_pill_gap.to_bits().to_le_bytes());
    out[96..100].copy_from_slice(&sys.clock.tz_offset_min.to_le_bytes());
}

fn decode_key_ev(ev: &InputSlot) -> Option<KeyEv> {
    let ctrl = (ev.flags & 1) != 0;
    let shift = (ev.flags & 2) != 0;
    let alt = (ev.flags & 4) != 0;
    let ch = char::from_u32(ev.x_or_ch as u32).unwrap_or('\0');
    let key = match ev.key_code {
        8 => Key::Backspace,
        9 => Key::Tab,
        13 => Key::Enter,
        27 => Key::Escape,
        32 => Key::Space,
        127 => Key::Delete,
        0x100 => Key::Up,
        0x101 => Key::Down,
        0x102 => Key::Left,
        0x103 => Key::Right,
        0x104 => Key::Home,
        0x105 => Key::End,
        0x106 => Key::PageUp,
        0x107 => Key::PageDown,
        _ if ch != '\0' => Key::Char,
        _ => return None,
    };
    Some(KeyEv { key, ch, ctrl, shift, alt })
}

/// Initialize heap FIRST from `flags_word`, then construct `A` via `make` and run the event loop.
pub fn run_app_fn<A: App, F: FnOnce() -> A>(badge: usize, init_w: usize, init_h: usize, flags_word: usize, make: F) -> ! {
    init_heap(flags_word);
    let app = make();
    run_app_with_heap(badge, init_w, init_h, flags_word, app)
}

/// Main event loop for an isolated legacy `kash_ui_core::app::App` running inside a `.kapp` PD.
pub fn run_app<A: App>(badge: usize, init_w: usize, init_h: usize, flags_word: usize, app: A) -> ! {
    init_heap(flags_word);
    run_app_with_heap(badge, init_w, init_h, flags_word, app)
}

fn run_app_with_heap<A: App>(badge: usize, init_w: usize, init_h: usize, flags_word: usize, mut app: A) -> ! {
    let has_tel = (flags_word & 1) != 0;
    #[cfg(feature = "selftest")]
    pd_rt::println!("[app-host] _start badge={} {}x{} tel={} heap_mib={}", badge, init_w, init_h, has_tel, (flags_word >> 8) & 0xFF);

    let (dw, dh) = app.default_size();
    let mut w = (if init_w > 0 { init_w } else { dw as usize }).clamp(160, MAX_SURF_W);
    let mut h = (if init_h > 0 { init_h } else { dh as usize }).clamp(120, MAX_SURF_H);

    let mut fonts = Fonts::new();
    let mut scratch = GlassScratch::default();
    let mut anims = Anims::new();
    let mut sys = SysState::new();
    sys.access.kernel_verify = true;
    sys.backend.set(Box::new(ipc_backend::IpcBackend::new(badge, has_tel)));

    let mut last_sync_seq = u32::MAX;
    let mut host_alt_down = false;
    let mut stage_a_mask = 0x07u8;
    let mut edge_scroll_active = false;
    let mut drag_scroll_last = Pt::new(0.0, 0.0);
    let mut mid_down = false;
    if let Some(st) = read_ui_sync() {
        apply_sync_to_sys(&mut sys, &st);
        host_alt_down = st.alt_down != 0;
        stage_a_mask = st.stage_a_scroll;
        if st.win_w >= 160 && st.win_h >= 120 {
            w = (st.win_w as usize).min(MAX_SURF_W);
            h = (st.win_h as usize).min(MAX_SURF_H);
        }
        last_sync_seq = st.sync_seq;
    }

    let mut cv = Canvas::new(w as i32, h as i32);
    let mut surf_seq = 0u32;
    let mut cmd_seq = 0u32;
    let mut last_set_sig = settings_sig(&sys);
    let mut mouse = Pt::new(-10.0, -10.0);
    let mut mouse_down = false;
    let mut last_over_widget = false;
    let mut settings_dirty_grace: u8 = 0;
    let mut prev_rows: Vec<u64> = Vec::new();
    let mut prev_dims: (usize, usize) = (0, 0);
    let mut prev_over = false;
    let mut pending_dirty: Option<(usize, usize)> = None;
    let mut settle_frames: u8 = 0;
    let mut time_s = 0.0f32;
    let mut idle_spins = 0u32;
    let mut hb_seq = 0u32;
    let mut last_lnx_seq = 0u32;

    let draw_once = |app: &mut A,
                     cv: &mut Canvas,
                     fonts: &mut Fonts,
                     scratch: &mut GlassScratch,
                     anims: &mut Anims,
                     sys: &mut SysState,
                     io: &Io,
                     surf_seq: &mut u32,
                     cmd_seq: &mut u32,
                     last_set_sig: &mut u64,
                     last_over_widget: &mut bool,
                     settings_dirty_grace: &mut u8,
                     prev_rows: &mut Vec<u64>,
                     prev_dims: &mut (usize, usize),
                     prev_over: &mut bool,
                     pending_dirty: &mut Option<(usize, usize)>| {
        let th = theme_from_sys(sys);
        fonts.bold = sys.bold_text;
        cv.clear(th.window_bg());
        let mut cmds = Vec::new();
        let mut cursor = CursorShape::Arrow;
        let mut over = false;
        let area = Rect::new(0.0, 0.0, cv.w as f32, cv.h as f32);
        {
            let mut cx = Ctx {
                cv,
                fonts,
                scratch,
                th: &th,
                io,
                anims,
                sys,
                cmds: &mut cmds,
                bounds: area,
                cursor: &mut cursor,
                over_widget: &mut over,
            };
            app.draw(&mut cx, area);
        }
        *last_over_widget = over;
        let _ = flush_canvas(badge, cv, surf_seq, over, prev_rows, prev_dims, prev_over, pending_dirty);

        for c in cmds {
            *cmd_seq = cmd_seq.wrapping_add(1).max(1);
            let mut out = AppCmdOut::empty(*cmd_seq, 0);
            match c {
                Cmd::Toast(s) => { out.cmd_kind = APP_CMD_TOAST; out.set_str(&s); write_app_cmd(&out); }
                Cmd::Open(k) => { out.cmd_kind = APP_CMD_OPEN_APP; out.arg_u32 = k as u32; write_app_cmd(&out); }
                Cmd::OpenSettingsPane(p) => { out.cmd_kind = APP_CMD_OPEN_SETTINGS_PANE; out.arg_u32 = p as u32; write_app_cmd(&out); }
                Cmd::OpenPermissions(s) => { out.cmd_kind = APP_CMD_OPEN_PERMS; out.set_str(&s); write_app_cmd(&out); }
                Cmd::AllFiles => { out.cmd_kind = APP_CMD_ALL_FILES; write_app_cmd(&out); }
                Cmd::AllFilesLock => { out.cmd_kind = APP_CMD_ALL_FILES_LOCK; write_app_cmd(&out); }
                Cmd::CloseWindow => { out.cmd_kind = APP_CMD_CLOSE_WINDOW; write_app_cmd(&out); }
                Cmd::Lock => { out.cmd_kind = APP_CMD_LOCK; write_app_cmd(&out); }
                Cmd::Shutdown => { out.cmd_kind = APP_CMD_SHUTDOWN; write_app_cmd(&out); }
                Cmd::Restart => { out.cmd_kind = APP_CMD_RESTART; write_app_cmd(&out); }
                Cmd::RotateMac => { out.cmd_kind = APP_CMD_LINK_FLAP; write_app_cmd(&out); }
                Cmd::LinuxRun(s) => { out.cmd_kind = APP_CMD_LINUX_RUN; out.set_str(&s); write_app_cmd(&out); }
                Cmd::SetDisplayMode(w, h) => {
                    out.cmd_kind = APP_CMD_SET_DISPLAY_MODE;
                    out.arg_u32 = (w << 16) | (h & 0xFFFF);
                    write_app_cmd(&out);
                }
                _ => {}
            }
        }
        if badge == BADGE_APP_SETTINGS {
            let ns = settings_sig(sys);
            if ns != *last_set_sig {
                *last_set_sig = ns;
                *settings_dirty_grace = 4;
                *cmd_seq = cmd_seq.wrapping_add(1).max(1);
                let mut out = AppCmdOut::empty(*cmd_seq, APP_CMD_SETTINGS_SYNC);
                encode_settings_sync_payload(sys, &mut out.data);
                out.str_len = 100;
                write_app_cmd(&out);
            }
        }
    };

    // Initial full frame immediately on launch.
    let init_io = Io { mouse, down: false, pressed: false, released: false, right_pressed: false, click_count: 0, wheel: Pt::new(0.0, 0.0), keys: Vec::new(), dt: 0.016, time: 0.0, hot: true, focused: true };
    draw_once(&mut app, &mut cv, &mut fonts, &mut scratch, &mut anims, &mut sys, &init_io, &mut surf_seq, &mut cmd_seq, &mut last_set_sig, &mut last_over_widget, &mut settings_dirty_grace, &mut prev_rows, &mut prev_dims, &mut prev_over, &mut pending_dirty);
    #[cfg(feature = "selftest")]
    pd_rt::println!("[app-host] initial flush badge={} {}x{} seq={}", badge, w, h, surf_seq);

    loop {
        let mut dirty = false;
        let mut pressed = false;
        let mut click_count = 0u32;
        let mut released = false;
        let mut right_pressed = false;
        let mut wheel = Pt::new(0.0, 0.0);
        let mut keys = Vec::new();

        settings_dirty_grace = settings_dirty_grace.saturating_sub(1);
        if let Some(st) = read_ui_sync() {
            if st.sync_seq != last_sync_seq {
                last_sync_seq = st.sync_seq;
                if badge == BADGE_APP_SETTINGS && (mouse_down || settings_dirty_grace > 0) {
                    // Never clobber local Settings sliders/toggles while the user is actively dragging
                    // or waiting for ui-pd to apply the just-emitted APP_CMD_SETTINGS_SYNC.
                    sys.unix_secs = st.unix_secs;
                    UNIX_SECS_SHARED.store(st.unix_secs, Ordering::Relaxed);
                } else {
                    apply_sync_to_sys(&mut sys, &st);
                    last_set_sig = settings_sig(&sys);
                }
                host_alt_down = st.alt_down != 0;
                stage_a_mask = st.stage_a_scroll;
                if st.win_w >= 160 && st.win_h >= 120 {
                    let nw = (st.win_w as usize).min(MAX_SURF_W);
                    let nh = (st.win_h as usize).min(MAX_SURF_H);
                    if nw != w || nh != h {
                        w = nw;
                        h = nh;
                        cv.resize(w as i32, h as i32);
                    }
                }
                dirty = true;
            }
        }

        if badge == BADGE_APP_TERMINAL {
            // SAFETY: Reads fixed-size reply mailbox written by `ui-pd` inside our mapped 2 MiB surface header.
            let rbuf = unsafe { core::slice::from_raw_parts((APP_SURFACE_VADDR + LNX_REPLY_OFFSET) as *const u8, LNX_REPLY_BYTES) };
            let magic = u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]);
            let rseq = u32::from_le_bytes([rbuf[4], rbuf[5], rbuf[6], rbuf[7]]);
            if magic == LNX_REPLY_MAGIC && rseq != 0 && rseq != last_lnx_seq {
                last_lnx_seq = rseq;
                let ok_b = rbuf[8];
                let rc = i32::from_le_bytes([rbuf[12], rbuf[13], rbuf[14], rbuf[15]]);
                let sc = u32::from_le_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
                let slen = (u16::from_le_bytes([rbuf[20], rbuf[21]]) as usize).min(LNX_REPLY_BYTES - 24);
                let txt = core::str::from_utf8(&rbuf[24..24 + slen]).unwrap_or("");
                let msg = alloc::format!("__lnx_reply:{}|{}|{}|{}", ok_b, rc, sc, txt);
                app.command(&msg);
                dirty = true;
            }
        }

        let scroll_mul = (0.4 + sys.scroll_speed * 1.4) * if sys.natural_scroll { -1.0 } else { 1.0 };

        while let Some(ev) = poll_input() {
            dirty = true;
            match ev.kind {
                INPUT_KIND_MOVE => {
                    let np = Pt::new(ev.x_or_ch as f32, ev.y_or_dy as f32);
                    let ev_alt = host_alt_down || (ev.flags & 0x04) != 0;
                    let alt_drag = (stage_a_mask & 0x02) != 0 && ev_alt && mouse_down;
                    let mid_drag = (stage_a_mask & 0x04) != 0 && mid_down;
                    if edge_scroll_active || alt_drag || mid_drag {
                        let dx = np.x - drag_scroll_last.x;
                        let dy = np.y - drag_scroll_last.y;
                        drag_scroll_last = np;
                        wheel.x += (-dx / 24.0) * scroll_mul;
                        wheel.y += (-dy / 24.0) * scroll_mul;
                    }
                    mouse = np;
                }
                INPUT_KIND_DOWN => {
                    let np = Pt::new(ev.x_or_ch as f32, ev.y_or_dy as f32);
                    mouse = np;
                    let btn_kind = ev.flags & 0x03;
                    let ev_alt = host_alt_down || (ev.flags & 0x04) != 0;
                    if btn_kind == 1 {
                        right_pressed = true;
                    } else if btn_kind == 2 {
                        mid_down = true;
                        drag_scroll_last = np;
                    } else {
                        let in_edge_strip = !last_over_widget
                            && (stage_a_mask & 0x01) != 0
                            && np.x >= (w as f32) * 0.88
                            && np.x < (w as f32) - 18.0
                            && np.y > 40.0;
                        let alt_drag = (stage_a_mask & 0x02) != 0 && ev_alt;
                        if in_edge_strip || alt_drag {
                            edge_scroll_active = in_edge_strip;
                            drag_scroll_last = np;
                            mouse_down = true;
                        } else {
                            mouse_down = true;
                            pressed = true;
                            let cc = if ev.key_code >= 2 { ev.key_code as u32 } else { 1 };
                            click_count = click_count.max(cc);
                            // Render DOWN on its own frame so subsequent UP never coalesces away press state.
                            break;
                        }
                    }
                }
                INPUT_KIND_UP => {
                    mouse = Pt::new(ev.x_or_ch as f32, ev.y_or_dy as f32);
                    mouse_down = false;
                    mid_down = false;
                    edge_scroll_active = false;
                    released = true;
                    break;
                }
                INPUT_KIND_WHEEL => {
                    wheel.x += (ev.x_or_ch as f32 / 100.0) * scroll_mul;
                    wheel.y += (ev.y_or_dy as f32 / 100.0) * scroll_mul;
                }
                INPUT_KIND_KEY => {
                    if let Some(k) = decode_key_ev(&ev) {
                        keys.push(k);
                    }
                }
                INPUT_KIND_PASTE => {
                    let hdr = surf_hdr_mut();
                    let clen = u32::from_le_bytes([hdr[260], hdr[261], hdr[262], hdr[263]]) as usize;
                    let n = clen.min(240);
                    if let Ok(s) = core::str::from_utf8(&hdr[264..264 + n]) {
                        for ch in s.chars() {
                            if ch == '\n' {
                                keys.push(KeyEv { key: Key::Enter, ch: '\n', ctrl: false, shift: false, alt: false });
                            } else if ch == ' ' {
                                keys.push(KeyEv { key: Key::Space, ch: ' ', ctrl: false, shift: false, alt: false });
                            } else {
                                keys.push(KeyEv { key: Key::Char, ch, ctrl: false, shift: false, alt: false });
                            }
                        }
                    }
                }
                INPUT_KIND_RESYNC => {
                    mouse = Pt::new(ev.x_or_ch as f32, ev.y_or_dy as f32);
                    mouse_down = (ev.flags & 1) != 0;
                    if !mouse_down {
                        released = true;
                    }
                }
                _ => {}
            }
        }

        hb_seq = hb_seq.wrapping_add(1);
        {
            let hdr = surf_hdr_mut();
            hdr[56..60].copy_from_slice(&hb_seq.to_le_bytes());
        }
        if pressed || released || right_pressed || !keys.is_empty() {
            settle_frames = 2;
        }
        if dirty || settle_frames > 0 || (app.animating() && idle_spins >= 2) {
            if !dirty && settle_frames > 0 {
                settle_frames = settle_frames.saturating_sub(1);
            }
            idle_spins = 0;
            time_s += 0.016;
            anims.step(0.016);
            let io = Io {
                mouse,
                down: mouse_down,
                pressed,
                released,
                right_pressed,
                click_count: if pressed { click_count.max(1) } else { 0 },
                wheel,
                keys,
                dt: 0.016,
                time: time_s,
                hot: true,
                focused: true,
            };
            draw_once(&mut app, &mut cv, &mut fonts, &mut scratch, &mut anims, &mut sys, &io, &mut surf_seq, &mut cmd_seq, &mut last_set_sig, &mut last_over_widget, &mut settings_dirty_grace, &mut prev_rows, &mut prev_dims, &mut prev_over, &mut pending_dirty);
        } else {
            idle_spins = idle_spins.saturating_add(1);
            // Re-send dirty notification if `ui-pd` has not yet acknowledged our latest `surf_seq`.
            if pending_dirty.is_some() && surf_seq != 0 && (idle_spins & 3) == 0 {
                let hdr = surf_hdr_mut();
                let ack = u32::from_le_bytes([
                    hdr[SURF_HDR_ACK_SEQ_OFF],
                    hdr[SURF_HDR_ACK_SEQ_OFF + 1],
                    hdr[SURF_HDR_ACK_SEQ_OFF + 2],
                    hdr[SURF_HDR_ACK_SEQ_OFF + 3],
                ]);
                if ack == surf_seq {
                    pending_dirty = None;
                } else {
                    // SAFETY: Non-blocking re-notify wakes `ui-pd` without stalling this app PD.
                    unsafe {
                        sel4_nbsend(EP_UI, message_info_new(UI_CMD_APP_SURFACE_DIRTY, 0, 0, 1), surf_seq as usize, 0, 0, 0);
                    }
                }
            }
            // Adaptive backoff avoids hot busy-spinning across idle app PDs on 1-core hardware
            // while keeping click/key wake latency snappy instead of stalling inside huge spin loops.
            let pauses = if idle_spins >= 8 {
                (idle_spins.min(16) as usize) * 64
            } else {
                (idle_spins.min(8) as usize) * 32
            };
            for _ in 0..pauses {
                core::hint::spin_loop();
            }
            // SAFETY: Voluntarily yield CPU slice back to scheduler when idle.
            unsafe { sel4_yield(); }
        }
    }
}
