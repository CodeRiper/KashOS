//! The desktop: window manager + shell. Feed it `Input` each frame, read `screen` back.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::cursor::draw_cursor;
use crate::geom::*;
use crate::glass::GlassScratch;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::shell::{ctxmenu::*, dock::*, extras::*, lock::*, menubar::*, notifcenter::*, overlays::*, overview::*, snapui::*, style::*, widgets::*};
use crate::wm::{self, TileMode, Zone};
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::wallpaper;

pub struct Input {
    pub mouse: Pt,
    pub left: bool,
    pub wheel: Pt,
    pub keys: Vec<KeyEv>,
    pub dt: f32,
    pub right: bool,
    /// Is the Alt key physically held right now? `Some` lets the Alt+Tab switcher commit on Alt release;
    /// `None` (host can't tell) → it commits after ~0.9 s without another Tab press.
    pub alt: Option<bool>,
}
impl Default for Input { fn default() -> Input { Input { mouse: Pt::new(0.0, 0.0), left: false, wheel: Pt::new(0.0, 0.0), keys: Vec::new(), dt: 1.0 / 60.0, right: false, alt: None } } }

#[inline] fn is_focus_changed(w: &Window) -> bool { !w.focus.settled() }

/// Remote compositor surface backed by an isolated `.kapp` Protection Domain (`badge` 10..=19).
#[derive(Clone, Debug)]
pub struct RemoteSurface {
    pub badge: usize,
    pub slot_idx: Option<usize>,
    pub title: String,
    pub default_w: f32,
    pub default_h: f32,
    pub unsigned_dev: bool,
    pub dirty_seq: u32,
    pub surf_w: usize,
    pub surf_h: usize,
    pub px: Vec<u32>,
    pub over_widget: bool,
    pub last_mouse_i: (i32, i32),
    pub deny_reason: Option<String>,
}

impl RemoteSurface {
    pub fn for_kind(k: AppKind) -> Self {
        let badge = k.badge().unwrap_or(0);
        let (dw, dh) = match k {
            AppKind::Terminal => (760.0, 480.0),
            AppKind::Files => (920.0, 620.0),
            AppKind::Settings => (880.0, 640.0),
            AppKind::Browser => (940.0, 640.0),
            AppKind::Notes => (640.0, 480.0),
            AppKind::Calculator => (330.0, 504.0),
            AppKind::Photos => (860.0, 580.0),
            AppKind::ActivityMonitor => (760.0, 520.0),
            AppKind::About => (520.0, 440.0),
            _ => (640.0, 480.0),
        };
        Self {
            badge,
            slot_idx: None,
            title: String::from(k.name()),
            default_w: dw,
            default_h: dh,
            unsigned_dev: false,
            dirty_seq: 0,
            surf_w: 0,
            surf_h: 0,
            px: Vec::new(),
            over_widget: false,
            last_mouse_i: (-1, -1),
            deny_reason: None,
        }
    }
}

pub const WIN_TITLE_H: f32 = 42.0;

fn draw_remote_window(cx: &mut Ctx, remote: &RemoteSurface, area: Rect) {
    let th = *cx.th;
    cx.cv.fill_rect(area, th.window_bg());

    if !remote.px.is_empty() && remote.surf_w > 0 && remote.surf_h > 0 {
        let aw = (area.w as i32).max(1).min(cx.cv.w);
        let ah = (area.h as i32).max(1).min(cx.cv.h);
        let sw = remote.surf_w as i32;
        let sh = remote.surf_h as i32;
        if sw == aw && sh == ah {
            for y in 0..ah {
                let dst_off = (y * cx.cv.w) as usize;
                let src_off = (y as usize) * remote.surf_w;
                if src_off + (aw as usize) <= remote.px.len() && dst_off + (aw as usize) <= cx.cv.px.len() {
                    for x in 0..(aw as usize) {
                        cx.cv.px[dst_off + x] = 0xFF00_0000 | remote.px[src_off + x];
                    }
                }
            }
        } else {
            // Scale cleanly to fill the window frame while app_host resizes its surface.
            for y in 0..ah {
                let sy = ((y as usize * remote.surf_h) / (ah as usize).max(1)).min(remote.surf_h - 1);
                let dst_off = (y * cx.cv.w) as usize;
                let src_row = sy * remote.surf_w;
                if dst_off + (aw as usize) <= cx.cv.px.len() && src_row + remote.surf_w <= remote.px.len() {
                    for x in 0..aw {
                        let sx = ((x as usize * remote.surf_w) / (aw as usize).max(1)).min(remote.surf_w - 1);
                        cx.cv.px[dst_off + x as usize] = 0xFF00_0000 | remote.px[src_row + sx];
                    }
                }
            }
        }
    } else {
        let title_bg = Rect::new(area.x, area.y, area.w, WIN_TITLE_H);
        let st = th.glass(GlassKind::Sidebar, 0.0);
        cx.glass_style(title_bg, &st);
        cx.cv.fill_rect(Rect::new(area.x, area.y + WIN_TITLE_H - 1.0, area.w, 1.0), th.separator());
        let title_r = Rect::new(area.x + 14.0, area.y, (area.w - CAPTION_RESERVE - 18.0).max(60.0), WIN_TITLE_H);
        cx.text_in(title_r, &remote.title, 13.5, Weight::Semibold, th.label(), Align::Left);
        let client_r = Rect::new(area.x, area.y + WIN_TITLE_H, area.w, (area.h - WIN_TITLE_H).max(1.0));
        if let Some(ref err) = remote.deny_reason {
            cx.text_in(client_r, err, 14.0, Weight::Medium, Color::hex(0xFF453A), Align::Center);
        } else {
            cx.text_in(client_r, "Starting isolated .kapp cell…", 13.5, Weight::Medium, th.label2(), Align::Center);
        }
    }

    if remote.unsigned_dev {
        let tag_w = 52.0;
        let tag_r = Rect::new((area.right() - CAPTION_RESERVE - tag_w - 8.0).max(area.x + 120.0), area.y + 11.0, tag_w, 20.0);
        cx.cv.fill_rrect(tag_r, 6.0, Color::hex(0xFF9F0A).fade(0.25));
        cx.text_in(tag_r, "DEV", 10.5, Weight::Bold, Color::hex(0xFF9F0A), Align::Center);
    }
}

/// Width of one caption button (– □ ✕); apps keep `CAPTION_RESERVE` free at the top-right.
pub const CAPTION_BTN_W: f32 = 38.0;
const DRAG_H: f32 = 46.0;
/// `Window::ws` value of a window shown on every workspace
const STICKY: u8 = 255;
pub const MAX_WS: usize = 8;

struct Window {
    id: u32,
    kind: AppKind,
    remote: RemoteSurface,
    remote_dirty: bool,
    restore: Rect,
    zoomed: bool,
    zoom: Spring,
    open: Spring,
    closing: bool,
    min: Spring,
    minimized: bool,
    layer: Canvas,
    anims: Anims,
    focus: Spring,
    light_down: Option<usize>,
    light_hover: Spring,
    /// Smooth move/resize when a window is tiled: it glides from `glide_from` to its new rect.
    glide: Spring,
    glide_from: Rect,
    /// cursor shape this window asked for the last time it was actually drawn under the pointer (reused while its composite is cached)
    last_cursor: CursorShape,
    last_click_t: f32,
    /// workspace (`STICKY` = on all of them), creation order (tiling slot) and per-window WM flags
    ws: u8,
    order: u32,
    floating: bool,
    on_top: bool,
    // ── retained-composite cache ──
    was_hot: bool,
    in_chain: u64,
    out_chain: u64,
    snap: Vec<u32>,
    snap_box: (i32, i32, i32, i32),
    snap_ok: bool,
    cache_rect: (i32, i32, i32, i32),
    cache_blink: u64,
    cache_spot: bool,
    blinks: bool,
    layer_ok: bool,
    layer_dims: (i32, i32),
    layer_draws: u32,
    shadow_key: u64,
    shadow_a: Option<crate::gfx::ShadowStamp>,
    shadow_b: Option<crate::gfx::ShadowStamp>,
}

impl Window {
    fn rect(&self, max: Rect) -> Rect {
        let base = if self.zoom.x.abs() < 0.0005 { self.restore } else { self.restore.lerp(&max, self.zoom.x) };
        if self.glide.settled() { base } else { self.glide_from.lerp(&base, self.glide.x) }
    }
}

enum Drag { None, Move { id: u32, off: Pt, r0: Rect }, Resize { id: u32, edge: u8, start: Rect, m0: Pt } }

/// Draw a window's caption buttons in layer-local coordinates; returns which one was clicked (0 close · 1 minimise · 2 maximise).
/// Hit rectangles come from `wm::caption_rects` so the Snap Layouts flyout can find the maximise button.
fn draw_caption(cx: &mut Ctx, style: CaptionStyle, lw: f32, zoomed: bool, hot: bool, light_down: &mut Option<usize>, force_dark_bg: bool) -> Option<usize> {
    let th = *cx.th;
    let io = cx.io.clone();
    let rects = crate::wm::caption_rects(style, lw);
    let dark = th.is_dark() || force_dark_bg;
    let ink = if force_dark_bg { Color::rgba(255, 255, 255, 224) } else { th.label().fade(0.80) }; // static: the cached layer must not depend on the focus fade
    let mut clicked = None;
    // slot order matches caption_rects: [minimise, maximise, close] → idx 1, 2, 0
    let idxs = [1usize, 2, 0];
    if hot && rects.iter().any(|r| r.contains(io.mouse.x, io.mouse.y)) { *cx.over_widget = true; }
    let mut hv = [0.0f32; 3];
    let mut hit = [false; 3];
    for s in 0..3 {
        hit[s] = hot && rects[s].contains(io.mouse.x, io.mouse.y);
        if hit[s] && io.pressed { *light_down = Some(idxs[s]); }
        hv[s] = cx.anim(id2(id_of("wc"), idxs[s] as u32), if hit[s] { 1.0 } else { 0.0 });
    }
    let any_hover = hv.iter().cloned().fold(0.0f32, f32::max);
    match style {
        CaptionStyle::Classic => {
            // glows first (all three) so a neighbour's halo never paints over another glyph
            for s in 0..3 {
                let br = rects[s];
                let down = *light_down == Some(idxs[s]) && io.down;
                if hv[s] > 0.01 {
                    let k = hv[s] * if down { 1.0 } else { 0.78 };
                    let (gcx, gcy) = (br.cx(), br.cy());
                    if idxs[s] == 0 {
                        let gc = Color::rgb(255, 64, 44);
                        cx.cv.fill_circle(gcx, gcy, 30.0, Paint::Radial { c: Pt::new(gcx, gcy), r: 30.0, c0: gc.fade(0.62 * k), c1: gc.fade(0.0) });
                        cx.cv.fill_circle(gcx, gcy, 14.0, Paint::Radial { c: Pt::new(gcx, gcy), r: 14.0, c0: Color::rgb(255, 150, 120).fade(0.75 * k), c1: gc.fade(0.0) });
                    } else {
                        let gc = if dark { Color::rgb(190, 220, 255) } else { Color::rgb(70, 160, 255) };
                        cx.cv.fill_circle(gcx, gcy, 26.0, Paint::Radial { c: Pt::new(gcx, gcy), r: 26.0, c0: gc.fade((if dark { 0.34 } else { 0.50 }) * k), c1: gc.fade(0.0) });
                        cx.cv.fill_circle(gcx, gcy, 12.0, Paint::Radial { c: Pt::new(gcx, gcy), r: 12.0, c0: Color::WHITE.fade(0.40 * k), c1: gc.fade(0.0) });
                    }
                }
            }
            for s in 0..3 {
                let br = rects[s]; let idx = idxs[s]; let h = hv[s];
                let ic = if idx == 0 { ink.mix(Color::WHITE, h) } else { ink.mix(if dark { Color::WHITE } else { Color::BLACK }, h * 0.5) };
                let (cxm, cym) = (br.cx(), br.cy());
                let lw_ = 1.6;
                // faint halo behind each glyph at rest keeps it legible over any titlebar
                let halo = if dark { Color::rgba(0, 0, 0, 60) } else { Color::rgba(255, 255, 255, 120) };
                for pass in 0..2 {
                    let (col, o, wd) = if pass == 0 { (halo.fade(1.0 - h), 0.8f32, lw_ + 1.6) } else { (ic, 0.0, lw_) };
                    match idx {
                        1 => { cx.cv.line(Pt::new(cxm - 4.6, cym + 3.4 + o), Pt::new(cxm + 4.6, cym + 3.4 + o), wd + 0.2, col); }
                        2 => {
                            if zoomed { cx.cv.stroke_rrect(Rect::new(cxm - 3.0, cym - 4.6 + o, 7.4, 7.4), 1.0, wd * 0.8, col); cx.cv.stroke_rrect(Rect::new(cxm - 4.8, cym - 2.6 + o, 7.4, 7.4), 1.0, wd * 0.8, col); }
                            else { cx.cv.stroke_rrect(Rect::new(cxm - 4.6, cym - 4.4 + o, 9.2, 8.8), 1.2, wd * 0.8, col); cx.cv.fill_rect(Rect::new(cxm - 4.4, cym - 4.2 + o, 8.8, 1.8), col); }
                        }
                        _ => { cx.cv.line(Pt::new(cxm - 4.4, cym - 4.4 + o), Pt::new(cxm + 4.4, cym + 4.4 + o), wd + 0.1, col); cx.cv.line(Pt::new(cxm + 4.4, cym - 4.4 + o), Pt::new(cxm - 4.4, cym + 4.4 + o), wd + 0.1, col); }
                    }
                }
            }
        }
        CaptionStyle::Harmony => {
            for s in 0..3 {
                let br = rects[s]; let idx = idxs[s]; let h = hv[s];
                let down = *light_down == Some(idx) && io.down;
                // soft pill at rest (HarmonyOS), a touch stronger on hover
                let rest = th.pick(Color::rgba(0, 0, 0, 12), Color::rgba(255, 255, 255, 16));
                cx.cv.fill_rrect(br, br.h * 0.5, rest);
                if h > 0.01 {
                    let fill = if idx == 0 { Color::rgb(232, 64, 38).fade(h * if down { 0.85 } else { 1.0 }) } else { th.pick(Color::rgba(0, 0, 0, 26), Color::rgba(255, 255, 255, 34)).fade(h) };
                    cx.cv.fill_rrect(br, br.h * 0.5, fill);
                }
                let ic = if idx == 0 { ink.mix(Color::WHITE, h) } else { ink };
                let (cxm, cym) = (br.cx(), br.cy());
                match idx {
                    1 => { cx.cv.fill_rrect(Rect::new(cxm - 5.0, cym + 0.5, 10.0, 1.6), 0.8, ic); }
                    2 => { if zoomed { cx.cv.stroke_rrect(Rect::new(cxm - 3.0, cym - 5.0, 8.0, 8.0), 2.2, 1.3, ic); cx.cv.stroke_rrect(Rect::new(cxm - 5.0, cym - 3.0, 8.0, 8.0), 2.2, 1.3, ic); } else { cx.cv.stroke_rrect(Rect::new(cxm - 5.0, cym - 5.0, 10.0, 10.0), 3.0, 1.4, ic); } }
                    _ => { cx.cv.line(Pt::new(cxm - 4.6, cym - 4.6), Pt::new(cxm + 4.6, cym + 4.6), 1.5, ic); cx.cv.line(Pt::new(cxm + 4.6, cym - 4.6), Pt::new(cxm - 4.6, cym + 4.6), 1.5, ic); }
                }
            }
        }
        CaptionStyle::Traffic => {
            let cols = [Color::hex(0xFEBC2E), Color::hex(0x28C840), Color::hex(0xFF5F57)];
            let edge = Color::rgba(0, 0, 0, 40);
            for s in 0..3 {
                let br = rects[s]; let idx = idxs[s];
                let down = *light_down == Some(idx) && io.down;
                let c = cols[s].darken(if down { 0.18 } else { 0.0 });
                cx.cv.fill_circle(br.cx(), br.cy(), br.w * 0.5, c);
                cx.cv.ring(br.cx(), br.cy(), br.w * 0.5 - 0.3, 0.8, edge);
                if any_hover > 0.05 {
                    let g = Color::rgba(40, 20, 10, 190).fade(any_hover);
                    let (cxm, cym) = (br.cx(), br.cy());
                    match idx {
                        1 => { cx.cv.fill_rect(Rect::new(cxm - 3.2, cym - 0.5, 6.4, 1.3), g); }
                        2 => { cx.cv.line(Pt::new(cxm - 3.0, cym), Pt::new(cxm + 3.0, cym), 1.3, g); cx.cv.line(Pt::new(cxm, cym - 3.0), Pt::new(cxm, cym + 3.0), 1.3, g); }
                        _ => { cx.cv.line(Pt::new(cxm - 2.8, cym - 2.8), Pt::new(cxm + 2.8, cym + 2.8), 1.3, g); cx.cv.line(Pt::new(cxm + 2.8, cym - 2.8), Pt::new(cxm - 2.8, cym + 2.8), 1.3, g); }
                    }
                }
            }
        }
    }
    if io.released { if let Some(d) = *light_down { for s in 0..3 { if idxs[s] == d && hit[s] { clicked = Some(d); } } } *light_down = None; }
    clicked
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayMode {
    Gui,
    Tty3,
}

pub struct Desktop {
    pub screen: Canvas,
    pub sys: SysState,
    pub exit_requested: bool,
    pub display_mode: DisplayMode,
    pub tty_lines: Vec<String>,
    pub tty_input: String,
    pub tty_shell: crate::apps::terminal::ShellState,
    th: Theme,
    dark: Spring,
    fonts: Fonts,
    scratch: GlassScratch,
    wp: Canvas,
    wp_prev: Option<Canvas>,
    wp_fade: Spring,
    wp_idx: usize,
    windows: Vec<Window>,
    next_id: u32,
    dock: Dock,
    bar: MenuBar,
    cc: ControlCenter,
    spot: Spotlight,
    toasts: Toasts,
    drag: Drag,
    cmds: Vec<Cmd>,
    prev_left: bool,
    prev_right: bool,
    lp: Launchpad,
    pp: PermPrompt,
    /// the All Files passphrase dialog (the Dock's second pill)
    auth: crate::shell::allfiles::AuthPrompt,
    mc: Overview,
    widgets: WidgetsPanel,
    cards: DeskCards,
    snap_fly: SnapFlyout,
    assist: SnapAssist,
    nc: NotificationCenter,
    sw: Switcher,
    dm: DesktopMenu,
    /// window / taskbar context menu
    ctx: CtxMenu,
    /// workspaces: current one, animated position (float index), number of user-created ones (fixed mode), name-pill timer
    ws_cur: usize,
    ws_pos: Spring,
    ws_n: usize,
    ws_osd: f32,
    ws_osd_cache: Option<(usize, usize, u8, i32, i32, Canvas, crate::gfx::ShadowStamp)>,
    hud_t: f32,
    hud_kind: u8,
    hud_v: Spring,
    vol_seen: f32,
    bri_seen: f32,
    hud_init: bool,
    /// signature of the last auto-tile pass (mode, gaps, window set) — a change re-tiles
    tile_sig: u64,
    /// windows hidden by "Show Desktop" (restored by the next call)
    desk_stash: Vec<u32>,
    /// window-tiling preview while dragging a title bar to a screen edge
    snap_a: Spring,
    snap_cur: Rect,
    snap_tgt: Option<(Rect, Zone)>,
    hc_t: f32,
    hc_armed: bool,
    pub lock: Lock,
    pub restart_requested: bool,
    lock_snap: Option<Canvas>,
    time: f32,
    clock_acc: f32,
    last_click: (f32, Pt),
    prev_mouse: Pt,
    cursor_box: IRect,
    ws_osd_box: IRect,
    drag_bg_id: u32,
    drag_bg: Option<Canvas>,
    drag_box: IRect,
    shake: f32,
    shake_dir: f32,
    /// shake-to-minimise: windows hidden by the last shake (a second shake brings them back), and a latch so one shake fires once
    shake_stash: Vec<u32>,
    shake_used: bool,
    cur_scale: Spring,
    cursor_shape: CursorShape,
    pub boot: f32,
    power: Spring,
    anims: Anims,
    pub scene: Canvas,
    pub scene_valid: bool,
    pub lock_scene_valid: bool,
    pub frame_clean: bool,
    pub dirty_y_hint: Option<(i32, i32)>,
    desktop_cursor_cached: bool,
    last_clock_min: i64,
    base_chain: u64,
    seen_rev: (u32, u32, u32),
    state_dirty: bool,
    last_clock_min_dirty: bool,
    wid_seen: u64,
    chain_ctr: u64,
    th_sig: u64,
    cfg_seen: u64,
    pub stats_win_cached: u64,
    owed_frames: u32,
    pub dbg_reasons: [u64; 17],
    /// Optional monotonic clock in ms (set by hosts that have one) → fills `prof`.
    pub clock: Option<fn() -> f32>,
    pub prof: [f32; 8],
    pub windows_force_dirty: bool,
    /// one-shot: shell / WM options changed this frame, so every window snapshot is rebuilt once
    cfg_dirty: bool,
    /// the theme blend (`dark.x`) the retained scene was drawn with: a spring that settles *this* frame still changes pixels
    dark_seen: f32,
    /// whether an overlay owned the pointer when the retained scene was drawn (the cursor shape and hover state depend on it)
    blocked_seen: bool,
    pub stats_win_drawn: u64,
    /// Number of full scene renders vs. cursor-only presents (diagnostics).
    pub stats_full: u64,
    pub stats_fast: u64,
    /// cache policy (see `MemProfile`)
    pub mem: MemProfile,
}

/// How much RAM the shell may hold on to for speed. Chosen from the machine's memory (`MemProfile::for_ram_mib`).
/// * `Low`      (< 256 MiB): no per-window composite snapshots (windows re-composite from their retained layer), Mission Control's
///              backdrop and the old wallpaper are not kept, minimal glyph/icon prewarm.
/// * `Balanced` (< 2 GiB): everything cached except Mission Control's backdrop.
/// * `High`     (≥ 2 GiB): everything cached.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemProfile { Low, Balanced, High }
impl MemProfile {
    pub fn for_ram_mib(mib: u32) -> MemProfile { if mib <= 384 { MemProfile::Low } else if mib < 2048 { MemProfile::Balanced } else { MemProfile::High } }
    pub fn name(self) -> &'static str { match self { MemProfile::Low => "Low memory", MemProfile::Balanced => "Balanced", MemProfile::High => "High performance" } }
}

/// Heap the shell itself holds in retained buffers (bytes). Real counts of the UI's own caches, not the kernel's whole footprint.
#[derive(Clone, Copy, Default, Debug)]
pub struct MemReport { pub screen: usize, pub scene: usize, pub wallpaper: usize, pub window_layers: usize, pub window_snaps: usize, pub overview_bg: usize, pub glyphs: usize, pub icons: usize }
impl MemReport { pub fn total(&self) -> usize { self.screen + self.scene + self.wallpaper + self.window_layers + self.window_snaps + self.overview_bg + self.glyphs + self.icons } }

pub fn compute_dpi_scale(px_w: u32, mm_w: u32) -> (f32, f32) {
    let mm = if mm_w > 0 { mm_w as f32 } else {
        match px_w {
            w if w <= 1024 => 305.0, // ~15" 4:3
            w if w <= 1280 => 287.0, // 13.3" 16:10 MacBook Pro
            w if w <= 1440 => 332.0, // 15.4" 16:10 MacBook Pro
            w if w <= 1920 => 345.0, // 15.6" 16:9 Full HD
            w if w <= 2560 => 295.0, // 13.3" Retina QHD
            _ => 345.0,              // 15.6" 4K UHD
        }
    };
    let dpi = (px_w as f32) / (mm / 25.4);
    let scale = match px_w {
        w if w <= 1280 => 1.0,
        w if w <= 1440 => 1.0, // Mac-class 1280x800 and 1440x900 correct without scaling
        w if w <= 1680 => 1.25,
        w if w <= 2000 => 1.5,
        w if w <= 2880 => 2.0,
        _ => 3.0,
    };
    (dpi, scale)
}

impl Desktop {
    pub fn new(w: i32, h: i32, boot: bool) -> Desktop { Desktop::with_profile(w, h, boot, MemProfile::Balanced) }
    /// Pass the machine's RAM (MiB) and the shell picks its cache policy: `Desktop::with_memory(w, h, true, 100)` → Low.
    pub fn with_memory(w: i32, h: i32, boot: bool, ram_mib: u32) -> Desktop { Desktop::with_profile(w, h, boot, MemProfile::for_ram_mib(ram_mib)) }
    pub fn with_profile(w: i32, h: i32, boot: bool, mem: MemProfile) -> Desktop {
        let (wp_w, wp_h, sc_w, sc_h) = if mem == MemProfile::Low {
            (1, 1, 1, 1)
        } else {
            (w, h, w, h)
        };
        let mut d = Desktop {
            mem,
            screen: Canvas::new(w, h), sys: SysState::new(), exit_requested: false,
            display_mode: DisplayMode::Gui,
            tty_lines: alloc::vec![
                String::from("KashOS 0.3.0 (x86_64 seL4-17.0.0 microkernel) — /dev/tty3 [Hardware CLI Console]"),
                String::from("Type 'help' for commands. Press Ctrl+Alt+F1 (or type 'desktop') to switch to GUI."),
                String::from("Signed in to /personal (OPSEC & Anti-Forensics active)."),
                String::from(""),
            ],
            tty_input: String::new(),
            tty_shell: crate::apps::terminal::ShellState::new(),
            th: Theme::new(), dark: Spring::new(0.0, 0.5, 1.0), fonts: Fonts::new(),
            scratch: GlassScratch::default(), wp: Canvas::new(wp_w, wp_h), wp_prev: None, wp_fade: Spring::new(1.0, 0.5, 1.0), wp_idx: usize::MAX, windows: Vec::new(), next_id: 1,
            dock: Dock::new(), bar: MenuBar::new(), cc: ControlCenter::new(), spot: Spotlight::new(), toasts: Toasts::new(), drag: Drag::None, cmds: Vec::new(),
            prev_left: false, prev_right: false, lp: Launchpad::new(), pp: PermPrompt::new(), auth: crate::shell::allfiles::AuthPrompt::new(), mc: Overview::new(), widgets: WidgetsPanel::new(), cards: DeskCards::new(), snap_fly: SnapFlyout::new(), assist: SnapAssist::new(), nc: NotificationCenter::new(), sw: Switcher::new(), dm: DesktopMenu::new(), ctx: CtxMenu::new(), ws_cur: 0, ws_pos: Spring::new(0.0, 0.36, 0.92), ws_n: 1, ws_osd: 0.0, ws_osd_cache: None, hud_t: 0.0, hud_kind: 0, hud_v: Spring::new(0.0, 0.3, 0.9), vol_seen: 0.0, bri_seen: 0.0, hud_init: false, tile_sig: 0, desk_stash: Vec::new(), snap_a: Spring::new(0.0, 0.22, 0.9), snap_cur: Rect::new(0.0, 0.0, 0.0, 0.0), snap_tgt: None, hc_t: 0.0, hc_armed: true, lock: Lock::new(), restart_requested: false, lock_snap: None, time: 0.0, clock_acc: 0.0, last_click: (-10.0, Pt::new(-99.0, -99.0)), prev_mouse: Pt::new(w as f32 * 0.5, h as f32 * 0.5), cursor_box: IRect::new(0, 0, 0, 0), ws_osd_box: IRect::new(0, 0, 0, 0), drag_bg_id: 0, drag_bg: None, drag_box: IRect::new(0, 0, 0, 0),
            shake: 0.0, shake_dir: 0.0, shake_stash: Vec::new(), shake_used: false, cur_scale: Spring::new(1.0, 0.25, 0.7), cursor_shape: CursorShape::Arrow, boot: if boot { 0.0 } else { 9.0 },
            power: Spring::new(0.0, 0.6, 1.0), anims: Anims::new(),
            scene: Canvas::new(sc_w, sc_h), scene_valid: false, lock_scene_valid: false, frame_clean: false, dirty_y_hint: None, desktop_cursor_cached: false, last_clock_min: 0, base_chain: 1, seen_rev: (0, 0, 0), state_dirty: false, last_clock_min_dirty: false, wid_seen: 0, chain_ctr: 1, th_sig: 0, cfg_seen: 0, stats_win_cached: 0, owed_frames: 0, dbg_reasons: [0; 17], clock: None, prof: [0.0; 8], windows_force_dirty: false, cfg_dirty: false, dark_seen: -1.0, blocked_seen: false, stats_win_drawn: 0, stats_full: 0, stats_fast: 0,
        };
        let (dpi, scale) = compute_dpi_scale(w as u32, 0);
        d.sys.display_dpi = dpi;
        d.sys.display_scale = scale;
        d.sys.screen = Rect::new(0.0, 0.0, w as f32, h as f32);
        d.sys.mem_tier = match mem { MemProfile::Low => 0, MemProfile::Balanced => 1, MemProfile::High => 2 };

        d.sys.sec.hw = crate::security::HwStatus::unmeasured();
        d.sys.sec.cfg.wx = true;
        d.sys.sec.cfg.kaslr = true;
        d.sys.sec.cfg.stack_prot = true;
        d.sys.sec.cfg.hardened_alloc = true;
        d.sys.sec.cfg.zero_free = true;
        d.sys.sec.cfg.auto_reboot = 6;
        d.sys.sec.cfg.usb = 2;
        d.sys.sec.cfg.dma_guard = true;
        d.sys.anon_gateway = true;
        d.sys.kill_switch = true;
        d.sys.packet_filter = true;
        d.sys.sec.cfg.block_inbound = true;
        d.sys.sec.cfg.mac_rand = 2;
        d.sys.sec.cfg.dns = 1;
        d.sys.sec.cfg.secure_paste = true;
        d.sys.sec.cfg.prompt_delay = true;
        d.sys.telemetry = false;
        d.sys.reg.lockdown = true;
        d.update_metrics();
        d.sync_theme(0.0, true);
        d.ensure_wallpaper();
        d.prewarm();
        if boot {
            d.lock.start_boot(false);
        }
        d
    }

    /// Set physical display metrics and recompute DPI and adaptive scale factor.
    pub fn set_display_metrics(&mut self, px_w: u32, px_h: u32, mm_w: u32, _mm_h: u32) {
        let (dpi, scale) = compute_dpi_scale(px_w, mm_w);
        self.sys.display_dpi = dpi;
        self.sys.display_scale = scale;
        self.sys.screen = Rect::new(0.0, 0.0, px_w as f32, px_h as f32);
    }

    /// Fill the glyph + dock-icon caches for both themes so the first window/dock frame doesn't hitch.
    pub fn prewarm(&mut self) {
        if self.mem != MemProfile::High { self.fonts.prewarm_light(); return; }
        self.fonts.prewarm();
        let mut tmp = Canvas::new(160, 160);
        for dark in [false, true] {
            for k in [AppKind::Files, AppKind::Browser, AppKind::Photos, AppKind::Notes, AppKind::Terminal, AppKind::Settings, AppKind::ActivityMonitor, AppKind::Calculator, AppKind::About].iter() {
                for sz in [60.0f32, 90.0, 120.0] {
                    let (k2, r) = (*k, Rect::new(0.0, 0.0, sz, sz));
                    self.fonts.icons.draw(&mut tmp, app_key(k2) + if dark { 500 } else { 0 }, r, 1.0, &|cv, rr| app_icon_t(cv, k2, rr, dark));
                }
            }
            for sz in [60.0f32, 90.0, 120.0] { let r = Rect::new(0.0, 0.0, sz, sz); self.fonts.icons.draw(&mut tmp, if dark { 701 } else { 700 }, r, 1.0, &|cv, rr| launchpad_icon(cv, rr, dark)); self.fonts.icons.draw(&mut tmp, if dark { 703 } else { 702 }, r, 1.0, &|cv, rr| downloads_icon(cv, rr, dark)); }
            for sz in [60.0f32, 90.0, 120.0] { let r = Rect::new(0.0, 0.0, sz, sz); self.fonts.icons.draw(&mut tmp, if dark { 800 } else { 300 }, r, 1.0, &|cv, rr| trash_icon_t(cv, rr, false, dark)); }
        }
    }

    pub fn resize(&mut self, w: i32, h: i32) {
        if w == self.screen.w && h == self.screen.h { return; }
        if self.mem == MemProfile::Low {
            self.screen.resize(w, h);
            self.scene_valid = false;
            self.chain_ctr += 1;
            self.base_chain = self.chain_ctr;
            self.wp_prev = None;
            self.wp_idx = usize::MAX;
        } else {
            self.screen.resize(w, h); self.scene.resize(w, h); self.scene_valid = false; self.chain_ctr += 1; self.base_chain = self.chain_ctr; self.wp.resize(w, h); self.wp_prev = None; self.wp_idx = usize::MAX;
        }
        self.sys.screen = Rect::new(0.0, 0.0, w as f32, h as f32);
        self.ensure_wallpaper();
    }

    /// True while anything on screen is still moving (springs, inertia, overlays, boot…).
    #[inline] fn now(&self) -> f32 { match self.clock { Some(f) => f(), None => 0.0 } }
    pub fn dbg_busy(&self) -> alloc::string::String {
        use alloc::format;
        let mut o = alloc::string::String::new();
        let c = [("lock", self.lock.visible()), ("boot", self.boot < 1.9), ("power", !self.power.settled() || self.power.x > 0.003), ("wp", !self.wp_fade.settled() || self.wp_prev.is_some()), ("dark", !self.dark.settled()), ("cur", !self.cur_scale.settled()), ("anims", self.anims.animating()),
            ("dock", self.dock.busy()), ("bar", self.bar.busy()), ("toast", self.toasts.busy()), ("cc", self.cc.busy()), ("spot", self.spot.visible()), ("lp", self.lp.visible()), ("pp", self.pp.visible()), ("auth", self.auth.visible()), ("dl", self.sys.reg.dl_active.is_some()), ("popup", self.dock.popup_open()), ("drag", !matches!(self.drag, Drag::None)), ("cmds", !self.cmds.is_empty())];
        for (n, b) in c { if b { o.push_str(n); o.push(' '); } }
        let c2 = [("nc", self.nc.busy()), ("widgets", self.widgets.visible()), ("snapfly", self.snap_fly.busy()), ("assist", self.assist.busy()), ("overview", self.mc.busy()), ("switcher", self.sw.busy()), ("deskmenu", self.dm.busy()), ("ctx", self.ctx.busy()),
            ("snap_a", !self.snap_a.settled() || self.snap_a.x > 0.003), ("hot_corner", self.hc_t > 0.0), ("ws_pos", !self.ws_pos.settled()), ("ws_osd", self.ws_osd > 0.0), ("hud", self.hud_t > 0.0), ("tile", self.tile_pending()), ("caret", self.mc.caret_stale(self.time)), ("cmds", !self.cmds.is_empty()),
            ("!scene_valid", !self.scene_valid), ("force_dirty", self.windows_force_dirty || self.cfg_dirty), ("owed", self.owed_frames > 0)];
        for (n, b) in c2 { if b { o.push_str(n); o.push(' '); } }
        o.push_str(&self.dock.dbg());
        let fid = self.focused_idx();
        for (wi, w) in self.windows.iter().enumerate() {
            if Some(wi) == fid && w.blinks && w.cache_blink != (self.time * 10.0) as u64 { o.push_str(&format!("blink{} ", wi)); }
            if !w.open.settled() { o.push_str(&format!("open{} ", wi)); } if !w.min.settled() { o.push_str(&format!("min{} ", wi)); } if !w.zoom.settled() { o.push_str("zoom "); }
            if !w.focus.settled() { o.push_str(&format!("focus{} ", wi)); } if !w.light_hover.settled() { o.push_str("lh "); } if w.anims.animating() { o.push_str(&format!("wanims{} ", wi)); } if w.remote_dirty { o.push_str(&format!("app{} ", wi)); }
        }
        o
    }
    fn scene_busy(&self) -> bool {
        if self.sys.wid.live(self.sys.shell.widgets, self.widgets.is_open()) && self.wid_seen != self.sys.wid.live_sig() { return true; }
        if self.lock.visible() || self.boot < 1.9 || !self.power.settled() || self.power.x > 0.003 || !self.wp_fade.settled() || self.wp_prev.is_some() { return true; }
        if !self.dark.settled() || !self.cur_scale.settled() || self.anims.animating() { return true; }
        if self.dock.busy() || self.bar.busy() || self.toasts.busy() || self.cc.busy() || self.spot.visible() || self.lp.visible() || self.pp.busy() || self.auth.visible() || !self.sys.reg.pending.is_empty() && !self.pp.visible() || self.sys.reg.dl_active.is_some() || self.dock.popup_open() { return true; }
        if !matches!(self.drag, Drag::None) || !self.cmds.is_empty() { return true; }
        if self.nc.busy() || self.widgets.visible() || self.snap_fly.busy() || self.assist.busy() || self.mc.busy() || self.sw.busy() || self.dm.busy() || self.ctx.busy() || !self.snap_a.settled() || self.snap_a.x > 0.003 || self.hc_t > 0.0 { return true; }
        if !self.ws_pos.settled() || self.ws_osd > 0.0 || self.hud_t > 0.0 || self.tile_pending() || self.mc.caret_stale(self.time) || self.sys.settings_request_pending() { return true; }
        let bp = (self.time * 10.0) as u64;
        let fid = self.focused_idx();
        for (wi, w) in self.windows.iter().enumerate() {
            if Some(wi) == fid && w.blinks && w.cache_blink != bp { return true; }
            if w.closing || w.minimized && !w.min.settled() { return true; }
            if !w.open.settled() || !w.min.settled() || !w.zoom.settled() || !w.glide.settled() || !w.focus.settled() || !w.light_hover.settled() || w.anims.animating() || w.remote_dirty { return true; }
        }
        false
    }

    /// True while active animations (boot logo, lock fade, window springs, HUDs) are in motion and need smooth 60fps pacing.
    pub fn is_animating(&self) -> bool {
        if self.display_mode == DisplayMode::Tty3 {
            return false;
        }
        if self.lock.visible() {
            return self.lock.animating();
        }
        if self.owed_frames > 0 || self.boot < 1.9 || !self.power.settled() || self.power.x > 0.003 || !self.wp_fade.settled() || self.wp_prev.is_some() {
            return true;
        }
        if !self.dark.settled() || !self.cur_scale.settled() || self.anims.animating() || !self.ws_pos.settled() || self.ws_osd > 0.0 || self.hud_t > 0.0 {
            return true;
        }
        if self.dock.busy() || self.bar.busy() || self.toasts.busy() || self.cc.busy() || self.nc.busy() || self.mc.busy() || self.sw.busy() || self.snap_fly.busy() || self.assist.busy() || self.ctx.busy() || !self.snap_a.settled() {
            return true;
        }
        for w in self.windows.iter() {
            if w.closing || (w.minimized && !w.min.settled()) || !w.open.settled() || !w.min.settled() || !w.zoom.settled() || !w.glide.settled() || !w.focus.settled() || w.anims.animating() {
                return true;
            }
        }
        false
    }

    /// Can a pointer at `p` change anything visible besides the cursor sprite itself?
    /// Any full-screen / modal overlay that takes the pointer away from the windows.
    fn overlays_up(&self) -> bool {
        self.spot.visible() || self.lp.visible() || self.pp.visible() || self.auth.visible() || self.mc.visible() || self.dm.visible() || self.sw.visible() || self.ctx.visible() || self.assist.visible() || self.widgets.visible()
    }
    fn pointer_touches_scene(&self, p: Pt, screen_r: Rect) -> bool {
        if p.y <= bar_h() + 2.0 || self.widgets.visible() || self.cards.contains(p) || self.snap_fly.visible() || self.assist.visible() || self.ctx.visible() || self.pp.visible() || self.auth.visible() || self.mc.visible() || self.dm.visible() || self.sw.visible() || self.nc.visible() { return true; }
        if self.sys.hot_corner > 0 && (p.x <= 6.0 || p.x >= screen_r.w - 6.0) && (p.y <= 6.0 || p.y >= screen_r.h - 6.0) { return true; }
        if self.dock.zone(screen_r).contains(p.x, p.y) { return true; }
        let m = self.max_rect();
        self.windows.iter().any(|w| !w.minimized && w.rect(m).inset(-8.0).contains(p.x, p.y))
    }

    pub fn dbg_unsettled(&self) -> alloc::vec::Vec<(AppKind, alloc::vec::Vec<(u32, f32, f32, f32)>)> { self.windows.iter().map(|w| (w.kind, w.anims.unsettled())).collect() }
    pub fn dbg_shake(&self) -> (f32, bool, usize) { (self.shake, self.shake_used, self.shake_stash.len()) }
    pub fn dbg_overview(&self) -> (bool, bool, bool) { (self.mc.is_open(), self.mc.visible(), self.mc.busy()) }
    pub fn dbg_hud(&self) -> (f32, u8, f32, f32) { (self.hud_t, self.hud_kind, self.hud_v.x, self.sys.volume) }
    pub fn dbg_cc(&self) -> (bool, f32) { (self.cc.open, self.cc.t_x()) }
    pub fn dock_icon_center(&self, k: AppKind) -> Pt { self.dock.icon_center(k, Rect::new(0.0, 0.0, self.screen.w as f32, self.screen.h as f32)) }
    pub fn window_rect(&self, k: AppKind) -> Option<Rect> { let m = self.max_rect(); self.windows.iter().rev().find(|w| w.kind == k && !w.closing).map(|w| w.rect(m)) }
    pub fn dock_item_center(&self, id: u32) -> Pt { self.dock.center_of(id, Rect::new(0.0, 0.0, self.screen.w as f32, self.screen.h as f32)) }
    pub fn dock_rect(&self) -> Rect { self.dock.rect }
    pub fn open_app(&mut self, k: AppKind) {
        self.cmds.push(Cmd::Open(k));
        self.process_cmds();
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }
    pub fn open_settings_pane(&mut self, p: usize) {
        self.sys.settings_pane_request = Some(p);
        self.cmds.push(Cmd::Open(AppKind::Settings));
        self.process_cmds();
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }
    pub fn open_settings_logs(&mut self) {
        self.sys.privacy_goto_log = true;
        self.sys.settings_pane_request = Some(14);
        self.cmds.push(Cmd::Open(AppKind::Settings));
        self.process_cmds();
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }
    /// Queue a command as if a button had been pressed (hosts, tests and shortcuts use this).
    pub fn push_cmd(&mut self, c: Cmd) { self.cmds.push(c); }
    /// Switch the whole desktop to a preset (0 Kash · 1 Windows 11 · 2 GNOME · 3 HarmonyOS).
    pub fn apply_preset(&mut self, i: usize) { self.sys.apply_preset(i); }
    pub fn window_count(&self) -> usize { self.windows.len() }
    /// Is the All Files gate open?
    pub fn all_files_fails(&self) -> u32 { self.sys.access.fails }
    pub fn dock_popup_open(&self) -> bool { self.dock.popup_open() }
    /// Pinned apps in Dock order (drag-to-reorder changes it).
    pub fn dock_pinned(&self) -> Vec<AppKind> { self.dock.pinned.clone() }
    /// Restore a saved Dock order (apps the user pinned / dragged); duplicates are dropped.
    pub fn set_dock_pinned(&mut self, apps: &[AppKind]) { let mut v: Vec<AppKind> = Vec::new(); for k in apps { if !v.contains(k) { v.push(*k); } } self.dock.pinned = v; }
    pub fn dock_dragging(&self) -> bool { self.dock.dragging() }
    /// Dock geometry as drawn last frame: the glass pills and every icon rect (id, rect). For alignment checks.
    pub fn dbg_dock(&self) -> (Vec<Rect>, Vec<(u32, Rect)>) { (self.dock.pills.clone(), self.dock.icons.clone()) }
    pub fn all_files_unlocked(&self) -> bool { self.sys.access.unlocked }
    /// Is the All Files passphrase dialog showing?
    pub fn all_files_prompt_open(&self) -> bool { self.auth.is_open() }
    /// Open Files windows in whole-filesystem mode / in home mode (debug + tests).
    pub fn files_windows(&self) -> usize { self.windows.iter().filter(|w| w.kind == AppKind::Files && !w.closing).count() }
    pub fn dbg_fly_zone(&self, layout: usize, zone: usize) -> Option<Pt> { self.snap_fly.zone_center(layout, zone) }
    /// Live count of the shell's retained buffers.
    pub fn mem_report(&self) -> MemReport {
        MemReport { screen: self.screen.heap_bytes(), scene: self.scene.heap_bytes(), wallpaper: self.wp.heap_bytes() + self.wp_prev.as_ref().map(|c| c.heap_bytes()).unwrap_or(0),
            window_layers: self.windows.iter().map(|w| w.layer.heap_bytes()).sum(), window_snaps: self.windows.iter().map(|w| w.snap.capacity() * 4).sum(),
            overview_bg: self.mc.bg_bytes(), glyphs: self.fonts.cache_bytes(), icons: self.fonts.icons.bytes() }
    }
    pub fn toggle_spotlight(&mut self) { self.spot.toggle(); }
    /// Open/close Mission Control (same as Ctrl ↑ or the hot corner).
    pub fn toggle_mission_control(&mut self) { self.cmds.push(Cmd::MissionControl); }
    pub fn open_control_center(&mut self, on: bool) { self.cc.open = on; }

    fn ensure_wallpaper(&mut self) {
        if self.wp_idx == self.sys.wallpaper { return; }
        if self.mem == MemProfile::Low {
            self.wp_idx = self.sys.wallpaper;
            return;
        }
        let (w, h) = (self.screen.w, self.screen.h);
        if self.wp_idx != usize::MAX && self.mem != MemProfile::Low {
            let mut old = Canvas::new(w, h);
            old.px.copy_from_slice(&self.wp.px);
            self.wp_prev = Some(old);
            self.wp_fade.snap(0.0); self.wp_fade.set(1.0);
        }
        let mut small = Canvas::new((w / 2).max(2), (h / 2).max(2));
        wallpaper::paint(&mut small, self.sys.wallpaper);
        self.wp.blit_scaled(&small, Rect::new(0.0, 0.0, w as f32, h as f32), 0.0, 1.0);
        self.wp_idx = self.sys.wallpaper;
    }

    fn sync_theme(&mut self, dt: f32, snap: bool) {
        let want_dark = match self.sys.appearance {
            Appearance::Dark => true, Appearance::Light => false,
            Appearance::Auto => { let (_, _, _, _, h, _) = self.sys.clock.local_civil_at(self.sys.unix_secs); h >= 19 || h < 6 }
        };
        self.dark.set(if want_dark { 1.0 } else { 0.0 });
        if snap { self.dark.snap(if want_dark { 1.0 } else { 0.0 }); } else { self.dark.update(dt); if self.dark.settled() { self.dark.snap(if want_dark { 1.0 } else { 0.0 }); } } // land exactly: the retained scene freezes the frame the spring settles on
        self.th.dark_t = self.dark.x.clamp(0.0, 1.0);
        let (_, l, d) = (ACCENTS[self.sys.accent].0, ACCENTS[self.sys.accent].1, ACCENTS[self.sys.accent].2);
        self.th.accent_light = l; self.th.accent_dark = d;
        self.th.clarity = self.sys.clarity; self.th.blur_k = self.sys.glass_blur; self.th.refr_k = self.sys.glass_refract; self.th.shine_k = self.sys.glass_shine; self.th.surf_k = self.sys.glass_surf; self.th.reduce_transparency = self.sys.reduce_transparency || self.sys.high_contrast;
    }

    /// Publish the shell metrics (bar height, bottom reserve…) the whole UI lays itself out against.
    /// Cheap hash of every option that changes how the shell or windows look/lay out.
    fn cfg_sig(&self) -> u64 {
        let c = &self.sys.shell; let w = &self.sys.wm;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |v: u64| { h ^= v; h = h.wrapping_mul(0x0000_0100_0000_01b3); };
        mix(c.preset as u64); mix(c.bar as u64); mix(c.dock as u64); mix(c.launcher as u64); mix(c.overview as u64); mix(c.caption as u64); mix(c.quick as u64); mix(c.widgets as u64);
        mix(c.bar_chips as u64); mix(c.corner.to_bits() as u64); mix(c.max_edge as u64); mix(c.clock_date as u64);
        mix(w.snap_layouts as u64); mix(w.snap_assist as u64); mix(w.focus_follows_mouse as u64); mix(w.center_new as u64); mix(w.gap.to_bits() as u64); mix(w.outer_gap.to_bits() as u64);
        mix(w.master_ratio.to_bits() as u64); for t in w.tile.iter() { mix(*t as u64); } mix(w.ws_dynamic as u64); mix(w.ws_wrap as u64); mix(w.ws_osd as u64); mix(w.overview_all as u64);
        mix(w.anim_speed.to_bits() as u64); mix(w.shadow.to_bits() as u64); mix(w.dim_inactive.to_bits() as u64); mix(w.dbl_maximize as u64); mix(w.shake_minimize as u64);
        mix(self.sys.dock_size.to_bits() as u64); mix(self.sys.dock_autohide as u64); mix(self.sys.dock_sig()); mix(self.sys.fx_hud as u64 | (self.sys.fx_morph as u64) << 1); mix(self.sys.volume.to_bits() as u64); mix(self.sys.brightness.to_bits() as u64);
        mix(self.sys.bold_text as u64); mix(self.sys.clock24 as u64); mix(self.sys.reduce_motion as u64);
        // host-side changes (wallpaper, appearance, accent, Reduce transparency, a restored Dock order) must wake the idle fast path too
        mix(self.sys.wallpaper as u64); mix(self.sys.appearance as u64); mix(self.sys.accent as u64); mix(self.sys.reduce_transparency as u64); for k in self.dock.pinned.iter() { mix(*k as u64 + 1); }
        mix(c.bar_height.to_bits() as u64); mix(c.bar_bg as u64); mix(self.sys.cc.on as u64); for t in self.sys.cc.order.iter() { mix(*t as u64); } mix(self.sys.cc.bright as u64 | (self.sys.cc.volume as u64) << 1 | (self.sys.cc.look as u64) << 2 | (self.sys.cc.security_row as u64) << 3);
        mix(self.sys.bar_items.search as u64 | (self.sys.bar_items.battery as u64) << 1 | (self.sys.bar_items.wifi as u64) << 2); mix(self.sys.dock_magnify_on as u64); mix(self.sys.dock_magnify.to_bits() as u64);
        mix(self.sys.glass_blur.to_bits() as u64); mix(self.sys.glass_refract.to_bits() as u64); mix(self.sys.glass_shine.to_bits() as u64); for v in self.sys.glass_surf.iter() { mix(v.to_bits() as u64); }
        mix(self.sys.access.unlocked as u64); mix(self.sys.fs.rev as u64); mix(self.sys.dock_docs as u64); mix(self.sys.dock_pics as u64); mix(self.sys.dock_trash as u64);
        h
    }
    fn update_metrics(&self) {
        let s = &self.sys.shell;
        let bottom = if self.sys.dock_autohide { 22.0 } else { self.sys.dock_geom().reserve() };
        set_metrics(s.top_inset(), bottom, false);
        set_quick(s.quick);
        set_quick_heights(self.sys.cc.panel_h(), self.sys.cc.mac_h());
    }

    /// Everything between the top bar and the dock / taskbar.
    fn work_area(&self) -> Rect {
        let (w, h) = (self.screen.w as f32, self.screen.h as f32);
        let (top, bot) = (bar_h(), bottom_inset());
        Rect::new(0.0, top, w, (h - top - bot).max(120.0))
    }
    /// Work area minus the outer gap — where snapped / tiled windows live.
    fn snap_area(&self) -> Rect { let og = self.sys.wm.outer_gap; let a = self.work_area(); Rect::new(a.x + og, a.y + og, a.w - 2.0 * og, a.h - 2.0 * og) }

    /// Rectangle a maximised window fills.
    fn max_rect(&self) -> Rect {
        let a = self.work_area();
        if self.sys.shell.max_edge { a } else { Rect::new(a.x + 10.0, a.y + 8.0, a.w - 20.0, a.h - 8.0) }
    }

    #[inline] fn visible_on(&self, w: &Window) -> bool { w.ws == STICKY || w.ws as usize == self.ws_cur }
    fn focused_idx(&self) -> Option<usize> { self.windows.iter().rposition(|w| !w.minimized && !w.closing && (w.ws == STICKY || w.ws as usize == self.ws_cur)) }

    // ───────────── workspaces ─────────────
    /// How many workspaces exist right now.
    pub fn ws_total(&self) -> usize {
        let hi = self.windows.iter().filter(|w| !w.closing && w.ws != STICKY).map(|w| w.ws as usize).max();
        wm::ws_count(self.sys.wm.ws_dynamic, self.ws_n, hi, self.ws_cur, MAX_WS)
    }
    pub fn workspace(&self) -> usize { self.ws_cur }
    pub fn switch_ws(&mut self, n: usize) {
        let total = self.ws_total();
        let n = n.min(total.saturating_sub(1)).min(MAX_WS - 1);
        if n == self.ws_cur { return; }
        self.ws_cur = n; self.ws_pos.set(n as f32); self.ws_osd = 1.5; self.ws_n = self.ws_n.max(n + 1);
        self.ctx.close(); self.dm.close(); self.tile_sig = 0; self.desk_stash.clear();
        for w in self.windows.iter_mut() { w.snap_ok = false; w.was_hot = false; }
        self.scene_valid = false;
    }
    pub fn step_ws(&mut self, dir: i32) { let n = wm::step_ws(self.ws_cur, self.ws_total(), dir, self.sys.wm.ws_wrap); self.switch_ws(n); }
    pub fn move_window_ws(&mut self, id: u32, ws: usize) {
        let total = self.ws_total();
        let n = if ws == usize::MAX { total.min(MAX_WS - 1) } else { ws.min(MAX_WS - 1) };
        self.ws_n = self.ws_n.max(n + 1);
        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) { w.ws = n as u8; w.snap_ok = false; }
        self.tile_sig = 0;
    }
    /// Delete workspace `k`: its windows join the previous one, later ones shift down.
    pub fn remove_ws(&mut self, k: usize) {
        let total = self.ws_total();
        if total <= 1 || k >= total { return; }
        let dest = k.saturating_sub(1);
        for w in self.windows.iter_mut() {
            if w.ws == STICKY { continue; }
            let wk = w.ws as usize;
            w.ws = (if wk == k { dest } else if wk > k { wk - 1 } else { wk }) as u8;
            w.snap_ok = false;
        }
        for i in k..MAX_WS - 1 { self.sys.wm.tile[i] = self.sys.wm.tile[i + 1]; }
        self.sys.wm.tile[MAX_WS - 1] = 0;
        self.ws_n = self.ws_n.saturating_sub(1).max(1);
        let old = self.ws_cur;
        if self.ws_cur == k { self.ws_cur = dest; self.ws_pos.set(dest as f32); self.ws_osd = 1.5; } else if self.ws_cur > k { self.ws_cur -= 1; self.ws_pos.snap(self.ws_cur as f32); }
        let _ = old;
        self.tile_sig = 0; self.scene_valid = false;
    }
    /// Dynamic mode: drop empty workspaces (except the one we're on and the trailing spare).
    fn compact_ws(&mut self) {
        if !self.sys.wm.ws_dynamic || !self.ws_pos.settled() { return; }
        let total = self.ws_total();
        for i in (0..total.saturating_sub(1)).rev() {
            if i != self.ws_cur && !self.windows.iter().any(|w| !w.closing && w.ws != STICKY && w.ws as usize == i) { self.remove_ws(i); break; }
        }
    }

    // ───────────── snapping & tiling ─────────────
    /// Put a window into a snap zone (or maximise it).
    fn snap_window(&mut self, id: u32, z: Zone) {
        let max = self.max_rect();
        let rect = if z == Zone::Max { max } else { wm::zone_rect(z, self.snap_area(), self.sys.wm.gap) };
        let zoomed = self.windows.iter().find(|w| w.id == id).map(|w| w.zoomed).unwrap_or(false);
        if z == Zone::Max { if !zoomed { self.set_zoom(id); } return; }
        self.snap_window_rect(id, rect);
    }
    /// Glide a window into an arbitrary rectangle (used by snap zones, the Snap Layouts flyout and Snap Assist).
    fn snap_window_rect(&mut self, id: u32, rect: Rect) {
        let max = self.max_rect();
        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
            w.glide_from = w.rect(max); w.glide.snap(0.0); w.glide.set(1.0);
            w.restore = rect; w.zoomed = false; w.zoom.snap(0.0); w.floating = true; w.minimized = false; w.min.set(0.0);
        }
        self.tile_sig = 0;
    }
    /// Auto-tile the current workspace if its mode / gaps / window set changed.
    fn retile(&mut self) {
        let cur = self.ws_cur.min(MAX_WS - 1);
        let mode = TileMode::from_u8(self.sys.wm.tile[cur]);
        let max = self.max_rect();
        let mut ids: Vec<(u32, usize)> = Vec::new();
        let mut sig: u64 = (mode as u64) << 1 ^ ((self.sys.wm.gap * 4.0) as u64) << 8 ^ ((self.sys.wm.outer_gap * 4.0) as u64) << 16 ^ ((self.sys.wm.master_ratio * 1000.0) as u64) << 24 ^ (cur as u64) << 40;
        for (i, w) in self.windows.iter().enumerate() {
            if w.closing || w.minimized || w.floating || w.zoomed || !(w.ws == STICKY || w.ws as usize == cur) { continue; }
            ids.push((w.order, i));
            sig = sig.wrapping_mul(0x100000001B3) ^ (w.id as u64) ^ (w.order as u64) << 20;
        }
        let area = self.snap_area();
        sig ^= ((area.w as u64) << 44) ^ ((area.h as u64) << 52);
        if sig == self.tile_sig { return; }
        if !matches!(self.drag, Drag::None) { return; } // never fight the user's own drag
        self.tile_sig = sig;
        if mode == TileMode::Off { return; }
        ids.sort_by_key(|(o, _)| *o);
        let rects = wm::tile(mode, area, ids.len(), self.sys.wm.gap, self.sys.wm.master_ratio);
        for ((_, i), r) in ids.iter().zip(rects.iter()) {
            let w = &mut self.windows[*i];
            let r = Rect::new(round(r.x), round(r.y), round(r.w), round(r.h));
            if (w.restore.x - r.x).abs() + (w.restore.y - r.y).abs() + (w.restore.w - r.w).abs() + (w.restore.h - r.h).abs() < 0.5 { continue; }
            w.glide_from = w.rect(max); w.glide.snap(0.0); w.glide.set(1.0);
            w.restore = r;
        }
    }
    /// A pending re-tile has to run on a full frame.
    fn tile_pending(&self) -> bool { self.is_tiling() && self.tile_sig == 0 }
    fn is_tiling(&self) -> bool { self.sys.wm.tile[self.ws_cur.min(MAX_WS - 1)] != 0 }

    /// Bind a newly launched sandboxed `.kapp` Protection Domain surface slot to its window.
    pub fn bind_remote_surface(&mut self, badge: usize, slot_idx: usize, unsigned_dev: bool) {
        for w in self.windows.iter_mut() {
            if w.remote.badge == badge && !w.closing {
                w.remote.slot_idx = Some(slot_idx);
                w.remote.unsigned_dev = unsigned_dev;
                w.remote_dirty = true;
            }
        }
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }

    /// Update pixels copied from `[UI_APP_SURF_BASE + slot * 0x20_0000]` for a running `.kapp` window.
    pub fn update_remote_surface_pixels(&mut self, badge: usize, seq: u32, sw: usize, sh: usize, over_widget: bool, pixels: &[u32]) {
        self.update_remote_surface_rows(badge, seq, sw, sh, over_widget, 0, sh, pixels);
    }

    /// Update only changed row band `[y0..y0+dh]` inside a running `.kapp` window surface.
    pub fn update_remote_surface_rows(&mut self, badge: usize, seq: u32, sw: usize, sh: usize, over_widget: bool, y0: usize, dh: usize, row_pixels: &[u32]) {
        let total = sw.saturating_mul(sh);
        for w in self.windows.iter_mut() {
            if w.remote.badge == badge && !w.closing {
                w.remote.dirty_seq = seq;
                w.remote.over_widget = over_widget;
                if w.remote.surf_w == sw && w.remote.surf_h == sh && w.remote.px.len() == total && y0 < sh && dh > 0 {
                    let eff_h = dh.min(sh - y0);
                    let start = y0 * sw;
                    let len = (eff_h * sw).min(row_pixels.len()).min(total - start);
                    w.remote.px[start..start + len].copy_from_slice(&row_pixels[..len]);
                } else {
                    w.remote.surf_w = sw;
                    w.remote.surf_h = sh;
                    w.remote.px.clear();
                    w.remote.px.extend_from_slice(row_pixels);
                }
                w.remote_dirty = true;
            }
        }
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }

    /// Mark an app launch as denied by `.kapp` signature/policy verification.
    pub fn deny_remote_launch(&mut self, badge: usize, reason: &str) {
        for w in self.windows.iter_mut() {
            if w.remote.badge == badge && !w.closing {
                w.remote.deny_reason = Some(String::from(reason));
                w.remote_dirty = true;
            }
        }
        self.cmds.push(Cmd::Toast(format!("Launch refused: {}", reason)));
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }

    /// Close widget flyout immediately when Settings switches Widgets away from Flyout.
    pub fn widgets_close_if_off(&mut self) {
        self.widgets.close();
        self.scene_valid = false;
        self.windows_force_dirty = true;
    }

    /// Close any window matching a faulted or terminated app badge (`ui-pd` stays alive!).
    pub fn close_remote_badge(&mut self, badge: usize) {
        self.windows.retain(|w| w.remote.badge != badge);
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }

    /// Look up active `.kapp` surface slot index by badge.
    pub fn remote_slot_for_badge(&self, badge: usize) -> Option<usize> {
        self.windows.iter().find(|w| w.remote.badge == badge && !w.closing).and_then(|w| w.remote.slot_idx)
    }

    /// Return `(badge, slot_idx, content_w, content_h)` for active remote windows so `ui-pd`
    /// can notify `app_host` immediately when a window is resized or maximized.
    pub fn remote_window_dims(&self) -> Vec<(usize, usize, usize, usize)> {
        let max_r = Rect::new(
            0.0,
            self.sys.shell.bar_height.max(26.0),
            self.screen.w as f32,
            (self.screen.h as f32 - self.sys.shell.bar_height.max(26.0) - 72.0).max(200.0),
        );
        self.windows
            .iter()
            .filter_map(|w| {
                if w.closing || w.remote.badge == 0 {
                    return None;
                }
                let slot = w.remote.slot_idx?;
                let r = w.rect(max_r);
                let cw = (r.w as usize).max(160);
                let ch = (r.h as usize).max(120);
                Some((w.remote.badge, slot, cw, ch))
            })
            .collect()
    }

    fn spawn(&mut self, k: AppKind, _custom: Option<()>) {
        let Some(badge) = k.badge() else {
            self.toasts.push(format!("{} is disabled in this build (no driver/protocol)", k.name()));
            return;
        };
        // Single-instance per isolated `.kapp` PD badge: focus & unminimize the existing window
        // instead of stacking blank duplicate shells (each badge owns one 2 MiB surface slot).
        if let Some(pos) = self.windows.iter().position(|w| !w.closing && w.remote.badge == badge) {
            let wid = self.windows[pos].id;
            let ws = self.windows[pos].ws;
            self.windows[pos].minimized = false;
            self.windows[pos].min.set(0.0);
            if ws != STICKY && ws as usize != self.ws_cur {
                self.switch_ws(ws as usize);
            }
            self.raise(wid);
            self.windows_force_dirty = true;
            self.scene_valid = false;
            return;
        }
        let remote = RemoteSurface::for_kind(k);
        let (mut w, mut h) = (remote.default_w, remote.default_h);
        let sw = self.screen.w as f32; let sh = self.screen.h as f32;
        w = w.min(sw - 60.0); h = h.min(sh - 160.0);
        let n = self.windows.len() as f32;
        let (x, y) = if self.sys.wm.center_new {
            let a = self.work_area();
            let base_x = a.x + (a.w - w) * 0.5;
            let base_y = a.y + (a.h - h) * 0.5;
            if self.windows.is_empty() {
                (base_x, base_y)
            } else {
                // Cascade additional windows cleanly so stacked windows never create a 10px double-border strip.
                let step = ((self.windows.len() % 5) as f32) * 32.0;
                (
                    (base_x + step - 16.0).clamp(a.x + 8.0, (a.right() - w - 8.0).max(a.x + 8.0)),
                    (base_y + (step * 0.75) - 12.0).clamp(a.y + 6.0, (a.bottom() - h - 8.0).max(a.y + 6.0)),
                )
            }
        } else {
            (((sw - w) * 0.5 + (n % 6.0) * 30.0 - 60.0).clamp(10.0, (sw - w - 10.0).max(10.0)), (bar_h() + 40.0 + (n % 6.0) * 26.0).clamp(bar_h() + 6.0, (sh - h - 110.0).max(bar_h() + 6.0)))
        };
        let r = Rect::new(round(x), round(y), round(w), round(h));
        let mut open = if self.mem == MemProfile::High {
            Spring::new(0.80, 0.08, 1.0)
        } else {
            Spring::new(0.92, 0.04, 1.0)
        };
        open.set(1.0);
        self.windows.push(Window {
            id: self.next_id, kind: k, remote, remote_dirty: true, restore: r, zoomed: false, zoom: Spring::new(0.0, 0.34, 0.9), open, closing: false, min: Spring::new(0.0, 0.42, 0.85), minimized: false,
            layer: Canvas::new(r.w as i32, r.h as i32), anims: Anims::new(), focus: Spring::new(1.0, 0.25, 1.0), light_down: None, light_hover: Spring::new(0.0, 0.2, 1.0), glide: Spring::new(1.0, 0.34, 0.86), glide_from: r, last_cursor: CursorShape::Arrow, last_click_t: -10.0, ws: self.ws_cur as u8, order: self.next_id, floating: false, on_top: false,
            was_hot: false, in_chain: 0, out_chain: 0, snap: Vec::new(), snap_box: (0, 0, 0, 0), snap_ok: false, cache_rect: (0, 0, 0, 0), cache_blink: u64::MAX, cache_spot: false, blinks: false, layer_ok: false, layer_dims: (0, 0), layer_draws: 0,
            shadow_key: 0, shadow_a: None, shadow_b: None,
        });
        self.next_id += 1;
        self.lock.events.push(UiEvent::AppLaunchRequested { badge });
        if self.sys.dock_bounce && self.mem == MemProfile::High { self.dock.bounce_kind(k); }
        let now = self.sys.unix_secs;
        self.sys.reg.touch(k, now);
    }

    fn raise(&mut self, id: u32) {
        if let Some(i) = self.windows.iter().position(|w| w.id == id) { let w = self.windows.remove(i); self.windows.push(w); }
        // always-on-top windows stay above the rest (stable sort keeps the stacking order inside each group)
        if self.windows.iter().any(|w| w.on_top) { self.windows.sort_by_key(|w| w.on_top); }
    }

    /// Bring a window to the front (restoring it if minimised).
    fn activate(&mut self, id: u32) {
        if let Some(wsn) = self.windows.iter().find(|w| w.id == id && !w.closing).map(|w| w.ws) { if wsn != STICKY && wsn as usize != self.ws_cur { self.switch_ws(wsn as usize); } }
        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id && !w.closing) {
            if w.minimized { w.minimized = false; w.min.set(0.0); }
            let k = w.kind; self.raise(id);
            if self.sys.dock_bounce && self.mem == MemProfile::High { self.dock.bounce_kind(k); }
            let now = self.sys.unix_secs; self.sys.reg.touch(k, now);
        }
    }

    /// Where would dragging to `m` tile the window? Edges snap to halves, corners to quarters, the top edge maximises.
    fn snap_for(&self, m: Pt) -> Option<(Rect, Zone)> {
        if !self.sys.snap_windows { return None; }
        let screen = Rect::new(0.0, 0.0, self.screen.w as f32, self.screen.h as f32);
        let z = wm::edge_zone(m, screen, bar_h(), 72.0)?;
        let r = if z == Zone::Max { self.max_rect() } else { wm::zone_rect(z, self.snap_area(), self.sys.wm.gap) };
        Some((r, z))
    }

    fn set_zoom(&mut self, id: u32) {
        let max = self.max_rect();
        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
            if w.zoomed { w.zoomed = false; w.zoom.set(0.0); }
            else { w.restore = w.rect(max); w.zoomed = true; w.zoom.set(1.0); }
        }
    }

    fn process_cmds(&mut self) {
        let cmds: Vec<Cmd> = core::mem::take(&mut self.cmds);
        for c in cmds {
            match c {
                Cmd::Open(k) => {
                    let here = self.windows.iter().rposition(|w| w.kind == k && !w.closing && self.visible_on(w));
                    if let Some(i) = here.or_else(|| self.windows.iter().rposition(|w| w.kind == k && !w.closing)) {
                        let id = self.windows[i].id;
                        self.activate(id);
                    } else { self.spawn(k, None); }
                }
                Cmd::OpenSettingsPane(p) => { self.sys.settings_pane_request = Some(p); self.cmds.push(Cmd::Open(AppKind::Settings)); }
                Cmd::OpenPermissions(n) => { self.sys.privacy_request = Some(n); self.sys.settings_pane_request = Some(14); self.cmds.push(Cmd::Open(AppKind::Settings)); }
                Cmd::Quit(k) => { let ids: Vec<usize> = (0..self.windows.len()).filter(|i| self.windows[*i].kind == k).collect(); for i in ids { self.close_idx(i); } }
                Cmd::Launchpad => match self.sys.shell.launcher {
                    _ => { self.mc.close(); self.lp.toggle(); }
                },
                Cmd::OpenPath(_p) => self.spawn(AppKind::Files, None),
                Cmd::AllFiles => {
                    if self.sys.access.unlocked { let now = self.sys.unix_secs; self.sys.access.touch(now); self.spawn(AppKind::Files, None); }
                    else { self.mc.close(); self.cc.open = false; self.auth.show(); }
                }
                Cmd::AllFilesLock => { self.sys.access.lock(); }
                Cmd::Volume(d) => { self.sys.volume = (self.sys.volume + d as f32 * 0.0625).clamp(0.0, 1.0); }
                Cmd::Brightness(d) => { self.sys.brightness = (self.sys.brightness + d as f32 * 0.0625).clamp(0.2, 1.0); }
                Cmd::OpenFile(p) => {
                    let parts = crate::vfs::Vfs::parts(&p);
                    if parts.first().map(|t| crate::vfs::is_gated(t)).unwrap_or(false) && !self.sys.access.unlocked {
                        self.cmds.push(Cmd::Toast(String::from("That file is behind All Files — unlock it from the Dock")));
                        self.cmds.push(Cmd::AllFiles);
                    } else {
                        let kind = self.sys.fs.node(&parts).kind;
                        let exists = self.sys.fs.exists(&parts);
                        let parent: String = parts[..parts.len().saturating_sub(1)].join("/");
                        match (exists, kind) {
                            (false, _) => self.cmds.push(Cmd::Toast(String::from("That file is no longer there"))),
                            (_, FileKind::Folder) => self.cmds.push(Cmd::OpenPath(p)),
                            (_, FileKind::Vault) => self.cmds.push(Cmd::Toast(String::from("Vault is sealed — unlock it with your passphrase (kvault)"))),
                            (_, FileKind::Image) => { self.sys.media_request = Some(p); self.cmds.push(Cmd::Open(AppKind::Photos)); }
                            (_, FileKind::Audio) | (_, FileKind::Video) => self.cmds.push(Cmd::Toast(String::from("Media playback disabled (no hardware driver)"))),
                            (_, FileKind::Text) | (_, FileKind::Code) | (_, FileKind::Doc) => self.cmds.push(Cmd::Open(AppKind::Notes)),
                            _ => self.cmds.push(Cmd::OpenPath(parent)),
                        }
                    }
                }
                Cmd::OpenUrl(s) => { self.sys.web_inbox.push(s); self.cmds.push(Cmd::Open(AppKind::Browser)); }
                Cmd::Toast(s) => {
                    let t = self.sys.unix_secs;
                    self.sys.notifs.push(Notif { t, title: String::from("KashOS"), body: s.clone(), app: AppKind::About });
                    if self.sys.notifs.len() > 40 { self.sys.notifs.remove(0); }
                    self.toasts.push(s);
                }
                Cmd::CloseWindow => { if let Some(i) = self.focused_idx() { self.close_idx(i); } }
                Cmd::Minimize => { if let Some(i) = self.focused_idx() { self.windows[i].minimized = true; self.windows[i].min.set(1.0); } }
                Cmd::Zoom => { if let Some(i) = self.focused_idx() { let id = self.windows[i].id; self.set_zoom(id); } }
                Cmd::Spotlight => self.spot.toggle(),
                Cmd::Shutdown => { self.power.set(1.0); self.lock.events.push(UiEvent::ShutdownRequested); }
                Cmd::Restart => { self.restart_requested = true; self.power.set(1.0); self.lock.events.push(UiEvent::RestartRequested); }
                Cmd::RotateMac => {}
                Cmd::Lock => self.lock_now(),
                Cmd::MissionControl => { self.sw.cancel(); self.mc.toggle(); }
                Cmd::Notifications => { self.cc.open = false; self.nc.toggle(); }
                Cmd::Workspace(n) => { self.mc.close(); self.switch_ws(n); }
                Cmd::WorkspaceStep(d) => self.step_ws(d),
                Cmd::MoveToWorkspace(n) => { if let Some(i) = self.focused_idx() { let id = self.windows[i].id; self.move_window_ws(id, n); } }
                Cmd::MoveToWorkspaceStep(d) => {
                    if let Some(i) = self.focused_idx() {
                        let id = self.windows[i].id;
                        let from = if self.windows[i].ws == STICKY { self.ws_cur } else { self.windows[i].ws as usize };
                        let to = wm::step_ws(from, (self.ws_total() + if d > 0 && from + 1 >= self.ws_total() { 1 } else { 0 }).min(MAX_WS), d, self.sys.wm.ws_wrap);
                        self.move_window_ws(id, to); self.switch_ws(to);
                    }
                }
                Cmd::NewWorkspace => { let t = self.ws_total(); if t < MAX_WS { self.ws_n = t + 1; self.switch_ws(t); } }
                Cmd::RemoveWorkspace(k) => self.remove_ws(k),
                Cmd::Tile(m) => {
                    let cur = self.ws_cur.min(MAX_WS - 1);
                    let nm = if m == 255 { (self.sys.wm.tile[cur] + 1) % TileMode::ALL.len() as u8 } else { m.min(5) };
                    self.sys.wm.tile[cur] = nm; self.tile_sig = 0;
                    if nm != 0 { for w in self.windows.iter_mut() { if w.ws as usize == cur && !w.zoomed { w.floating = false; } } }
                    self.toasts.push(format!("Tiling: {}", TileMode::from_u8(nm).name()));
                }
                Cmd::ToggleFloat => { if let Some(i) = self.focused_idx() { self.windows[i].floating = !self.windows[i].floating; self.tile_sig = 0; } }
                Cmd::ToggleOnTop => { if let Some(i) = self.focused_idx() { let id = self.windows[i].id; self.windows[i].on_top = !self.windows[i].on_top; self.raise(id); } }
                Cmd::ToggleSticky => { if let Some(i) = self.focused_idx() { let c = self.ws_cur as u8; let w = &mut self.windows[i]; w.ws = if w.ws == STICKY { c } else { STICKY }; self.tile_sig = 0; } }
                Cmd::Snap(z) => { if let Some(i) = self.focused_idx() { let id = self.windows[i].id; self.snap_window(id, z); } }
                Cmd::ShowDesktop => {
                    if self.desk_stash.is_empty() {
                        let ids: Vec<u32> = self.windows.iter().filter(|w| !w.closing && !w.minimized && (w.ws == STICKY || w.ws as usize == self.ws_cur)).map(|w| w.id).collect();
                        for w in self.windows.iter_mut() { if ids.contains(&w.id) { w.minimized = true; w.min.set(1.0); } }
                        self.desk_stash = ids;
                    } else {
                        let ids = core::mem::take(&mut self.desk_stash);
                        for w in self.windows.iter_mut() { if ids.contains(&w.id) && w.minimized { w.minimized = false; w.min.set(0.0); } }
                    }
                    self.tile_sig = 0;
                }
                Cmd::BlockSensors => { let on = !self.sys.sec.cfg.sensors_lock; self.sys.sec.cfg.sensors_lock = on; self.toasts.push(String::from(if on { "All sensors blocked — camera, microphone, location and motion sensors are off" } else { "Sensors restored" })); }
                Cmd::BlockRadios => { let on = !self.sys.sec.cfg.radios_lock; self.sys.sec.cfg.radios_lock = on; self.toasts.push(String::from(if on { "All radios blocked — Wi-Fi, Bluetooth and NFC are off" } else { "Radios allowed" })); }
                Cmd::Widgets => match self.sys.shell.widgets {
                    WidgetStyle::Panel => { self.cc.open = false; self.nc.close(); self.mc.close(); self.widgets.toggle(); }
                    WidgetStyle::Off => self.toasts.push(String::from("Widgets are off — turn them on in Settings → Desktop Style")),
                    WidgetStyle::Cards => {}
                },
                Cmd::LinuxRun(_) => {}
                Cmd::LaunchLinux(app) => { self.sys.pending_linux_vm = Some(app); }
                Cmd::SetDisplayMode(_, _) => {}
            }
        }
    }

    // ───────────── window menu / workspace slide / OSD ─────────────
    fn window_menu_rows(&self, id: u32) -> Vec<CtxRow> {
        let w = match self.windows.iter().find(|w| w.id == id) { Some(w) => w, None => return Vec::new() };
        let mut v = alloc::vec![CtxRow::header(w.kind.name())];
        v.push(CtxRow::item(if w.zoomed { "Restore" } else { "Maximise" }, 1).kbd("Ctrl Shift ↑"));
        v.push(CtxRow::item("Minimise", 2).kbd("Ctrl M"));
        v.push(CtxRow::sep());
        for (i, z) in [(0u32, Zone::Left), (1, Zone::Right), (2, Zone::TopLeft), (3, Zone::TopRight), (4, Zone::BottomLeft), (5, Zone::BottomRight), (6, Zone::Center)] { let _ = z; v.push(CtxRow::item(["Snap left", "Snap right", "Snap top left", "Snap top right", "Snap bottom left", "Snap bottom right", "Centre"][i as usize], 100 + i)); }
        v.push(CtxRow::sep());
        v.push(CtxRow::item("Always on top", 3).check(w.on_top).kbd("Ctrl Alt A"));
        v.push(CtxRow::item("On all workspaces", 4).check(w.ws == STICKY));
        if self.is_tiling() { v.push(CtxRow::item("Floating (not tiled)", 5).check(w.floating).kbd("Ctrl Alt F")); }
        let total = self.ws_total();
        v.push(CtxRow::sep());
        for n in 0..total.min(MAX_WS) { if w.ws as usize != n { v.push(CtxRow::item(&format!("Move to workspace {}", n + 1), 200 + n as u32)); } }
        if total < MAX_WS { v.push(CtxRow::item("Move to new workspace", 199)); }
        v.push(CtxRow::sep());
        v.push(CtxRow::item("Close", 6).danger().kbd("Ctrl W"));
        v
    }
    fn run_window_tag(&mut self, id: u32, tag: u32) {
        let zones = [Zone::Left, Zone::Right, Zone::TopLeft, Zone::TopRight, Zone::BottomLeft, Zone::BottomRight, Zone::Center];
        match tag {
            1 => self.set_zoom(id),
            2 => { if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) { w.minimized = true; w.min.set(1.0); } }
            3 => { if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) { w.on_top = !w.on_top; } self.raise(id); }
            4 => { let c = self.ws_cur as u8; if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) { w.ws = if w.ws == STICKY { c } else { STICKY }; } self.tile_sig = 0; }
            5 => { if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) { w.floating = !w.floating; } self.tile_sig = 0; }
            6 => { if let Some(i) = self.windows.iter().position(|w| w.id == id) { self.close_idx(i); } }
            100..=106 => self.snap_window(id, zones[(tag - 100) as usize]),
            199 => self.move_window_ws(id, usize::MAX),
            200..=207 => self.move_window_ws(id, (tag - 200) as usize),
            _ => {}
        }
    }
    /// While workspaces slide, every window is drawn from its retained layer at an offset of one screen width per workspace.
    fn draw_ws_slide(&mut self, max_r: Rect, screen_r: Rect, th: &Theme) {
        let (corner, max_edge) = (self.sys.shell.corner, self.sys.shell.max_edge);
        let pos = self.ws_pos.x;
        let sw = screen_r.w;
        let scr = &mut self.screen;
        for w in self.windows.iter_mut() {
            if w.closing || w.minimized || !w.layer_ok { continue; }
            let off = if w.ws == STICKY { 0.0 } else { (w.ws as f32 - pos) * sw };
            if off > sw || off < -sw { continue; }
            let r = w.rect(max_r);
            let (lw, lh) = (w.layer.w, w.layer.h);
            let rx = round(r.x + off) as i32; let ry = round(r.y) as i32;
            if rx >= scr.w || rx + lw <= 0 { continue; }
            let wr = if max_edge { corner * (1.0 - w.zoom.x.clamp(0.0, 1.0)) } else { corner };
            let full = Rect::new(rx as f32, ry as f32, lw as f32, lh as f32);
            let skey = ((lw as u64) << 40) | ((lh as u64) << 20) | ((round(wr * 10.0) as u64) << 4) | 3;
            if w.shadow_key != skey || w.shadow_a.is_none() {
                w.shadow_a = Some(crate::gfx::ShadowStamp::build(lw as f32, lh as f32, wr, 28.0));
                w.shadow_b = None;
                w.shadow_key = skey;
            }
            if let Some(st) = w.shadow_a.as_ref() {
                st.apply(scr, rx, ry + 12, th.shadow(0.22), true);
            }
            scr.blit_rounded(&w.layer, rx, ry, wr, 255);
            scr.stroke_rrect(full, wr, 1.0, th.pick(Color::rgba(0, 0, 0, 56), Color::rgba(0, 0, 0, 120)));
        }
    }
    /// "Workspace 2" pill with position dots, shown briefly after switching.
    fn draw_ws_osd(&mut self, screen_r: Rect, th: &Theme) {
        if self.ws_osd <= 0.0 || !self.sys.wm.ws_osd { self.ws_osd_box = IRect::new(0, 0, 0, 0); return; }
        let a = (self.ws_osd / 0.25).min(1.0).min(((1.5 - self.ws_osd) / 0.12).clamp(0.0, 1.0));
        if a <= 0.01 { return; }
        let total = self.ws_total();
        let label = format!("{} {}", "Workspace", self.ws_cur + 1);
        let lw = self.fonts.measure(&label, 15.0, Weight::Semibold);
        let w = (lw + 56.0).max(total as f32 * 18.0 + 48.0); let h = 64.0;
        let top = if bar_h() > 0.0 { bar_h() + 14.0 } else { 18.0 };
        let r = Rect::new(screen_r.cx() - w * 0.5, top + (1.0 - a) * -8.0, w, h);
        let ckey = (self.ws_cur, total, th.is_dark() as u8, round(w) as i32, self.screen.w);
        let need_rebuild = match &self.ws_osd_cache {
            Some((k0, k1, k2, k3, k4, _, _)) => (*k0, *k1, *k2, *k3, *k4) != ckey,
            None => true,
        };
        if need_rebuild {
            let pw = (round(w) as i32).max(1);
            let ph = (round(h) as i32).max(1);
            let mut glass_cv = Canvas::new(pw, ph);
            let gx0 = round(screen_r.cx() - w * 0.5) as i32;
            let gy0 = round(top) as i32;
            self.screen.capture_region(&mut glass_cv, IRect::new(gx0, gy0, gx0 + pw, gy0 + ph));
            let mut st = th.glass(GlassKind::Popover, 0.0);
            st.bezel = 0.0;
            glass_cv.glass(Rect::new(0.0, 0.0, pw as f32, ph as f32), &st, &mut self.scratch);
            let stamp = crate::gfx::ShadowStamp::build(w, h, 22.0, 22.0);
            self.ws_osd_cache = Some((ckey.0, ckey.1, ckey.2, ckey.3, ckey.4, glass_cv, stamp));
        }
        if let Some((_, _, _, _, _, pill_cv, stamp)) = &self.ws_osd_cache {
            stamp.apply(&mut self.screen, round(r.x) as i32, round(r.y + 8.0) as i32, th.shadow(0.26 * a), true);
            self.screen.blit_scaled_fast(pill_cv, r, 22.0, a);
        }
        self.ws_osd_box = IRect::new(round(r.x) as i32 - 34, round(r.y) as i32 - 34, round(r.right()) as i32 + 34, round(r.bottom()) as i32 + 44).intersect(&self.screen.bounds());
        self.fonts.draw_in(&mut self.screen, Rect::new(r.x, r.y + 8.0, r.w, 26.0), &label, 15.0, Weight::Semibold, th.label().fade(a), Align::Center);
        let dx0 = r.cx() - (total as f32 * 18.0 - 8.0) * 0.5;
        for i in 0..total {
            let on = i == self.ws_cur;
            let c = if on { th.accent() } else { th.label().fade(0.28) };
            let (x, y) = (dx0 + i as f32 * 18.0 + if on { 4.0 } else { 0.0 }, r.y + 46.0);
            if on { self.screen.fill_rrect(Rect::new(x - 7.0, y - 3.5, 14.0, 7.0), 3.5, c.fade(a)); } else { self.screen.fill_circle(x, y, 3.5, c.fade(a)); }
        }
    }

    /// Volume / brightness HUD: a glass pill above the Dock with the icon, a liquid fill and the value, shown briefly after a change.
    fn draw_hud(&mut self, screen_r: Rect, th: &Theme) {
        if self.hud_t <= 0.0 || !self.sys.fx_hud { return; }
        let a = (self.hud_t / 0.22).min(1.0).min(((1.7 - self.hud_t) / 0.14).clamp(0.0, 1.0));
        if a <= 0.01 { return; }
        let ez = 1.0 - (1.0 - a) * (1.0 - a);
        let (w, h) = (252.0, 60.0);
        let bottom = screen_r.bottom() - if self.sys.dock_autohide { 22.0 } else { self.sys.dock_geom().reserve() } - 14.0;
        let r = Rect::new(screen_r.cx() - w * 0.5, bottom - h + (1.0 - ez) * 14.0, w, h);
        self.screen.shadow_rrect(r.offset(0.0, 8.0), 30.0, 22.0, th.shadow(0.26 * a), true);
        let mut st = th.glass(GlassKind::Popover, 30.0);
        st.tint.a = (st.tint.a as f32 * a) as u8;
        self.screen.glass(r, &st, &mut self.scratch);
        let ic = Rect::new(r.x + 18.0, r.cy() - 11.0, 22.0, 22.0);
        let col = th.label().fade(a);
        draw_icon(&mut self.screen, if self.hud_kind == 0 { Icon::Sound } else { Icon::Sun }, ic, col);
        let v = self.hud_v.x.clamp(0.0, 1.0);
        let tr = Rect::new(r.x + 54.0, r.cy() - 3.5, w - 54.0 - 62.0, 7.0);
        self.screen.fill_rrect(tr, 3.5, th.pick(Color::rgba(120, 120, 128, 70), Color::rgba(120, 120, 128, 120)).fade(a));
        let fw = (tr.w * v).max(7.0);
        self.screen.fill_rrect(Rect::new(tr.x, tr.y, fw, tr.h), 3.5, th.accent().fade(a));
        self.screen.fill_rrect(Rect::new(tr.x + 1.0, tr.y + 0.8, (fw - 2.0).max(0.0), 2.2), 1.1, Color::rgba(255, 255, 255, (60.0 * a) as u8));
        let kx = tr.x + fw;
        self.screen.shadow_rrect(Rect::new(kx - 9.0, tr.cy() - 9.0 + 1.5, 18.0, 18.0), 9.0, 5.0, Color::rgba(0, 0, 0, (60.0 * a) as u8), false);
        self.screen.fill_circle(kx, tr.cy(), 9.0, Color::rgba(255, 255, 255, (245.0 * a) as u8));
        let pct = format!("{}%", (v * 100.0 + 0.5) as i32);
        self.fonts.draw_in(&mut self.screen, Rect::new(r.right() - 58.0, r.cy() - 11.0, 46.0, 22.0), &pct, 13.0, Weight::Semibold, col, Align::Right);
    }

    fn close_idx(&mut self, i: usize) {
        let w = &mut self.windows[i];
        if w.closing { return; }
        let badge = w.remote.badge;
        w.closing = true;
        w.open = Spring::new(w.open.x, 0.24, 1.0); w.open.set(0.0);
        if badge > 0 {
            self.lock.events.push(UiEvent::AppCloseRequested { badge });
        }
    }

    fn menus(&self) -> Vec<(String, Vec<MenuItem>)> {
        let mut v: Vec<(String, Vec<MenuItem>)> = Vec::new();
        let (name, extras) = match self.focused_idx() { Some(i) => (String::from(self.windows[i].kind.name()), Vec::new()), None => (String::from("Desktop"), Vec::new()) };
        v.push((name.clone(), alloc::vec![
            MenuItem::new(&format!("About {}", name), "", Action::Cmd(Cmd::Open(AppKind::About))), MenuItem::sep(),
            MenuItem::new("Settings…", "Ctrl ,", Action::Cmd(Cmd::Open(AppKind::Settings))), MenuItem::sep(),
            MenuItem::new(&format!("Quit {}", name), "Ctrl Q", Action::Cmd(Cmd::CloseWindow)),
        ]));
        v.push((String::from("File"), alloc::vec![
            MenuItem::new("New Window", "Ctrl N", Action::AppCmd("__new")), MenuItem::sep(),
            MenuItem::new("Close Window", "Ctrl W", Action::Cmd(Cmd::CloseWindow)),
        ]));
        v.push((String::from("Edit"), alloc::vec![
            MenuItem::off("Undo", "Ctrl Z"), MenuItem::off("Redo", "Ctrl Shift Z"), MenuItem::sep(),
            MenuItem::off("Cut", "Ctrl X"), MenuItem::off("Copy", "Ctrl C"), MenuItem::off("Paste", "Ctrl V"),
        ]));
        for e in extras { v.push(e); }
        v.push((String::from("Window"), alloc::vec![
            MenuItem::new("Minimize", "Ctrl M", Action::Cmd(Cmd::Minimize)), MenuItem::new("Zoom", "", Action::Cmd(Cmd::Zoom)), MenuItem::sep(),
            MenuItem::new("Snap Left", "Ctrl Shift ←", Action::Cmd(Cmd::Snap(Zone::Left))), MenuItem::new("Snap Right", "Ctrl Shift →", Action::Cmd(Cmd::Snap(Zone::Right))), MenuItem::new("Centre", "Ctrl Shift ↓", Action::Cmd(Cmd::Snap(Zone::Center))), MenuItem::sep(),
            MenuItem::new("Always on Top", "Ctrl Alt A", Action::Cmd(Cmd::ToggleOnTop)), MenuItem::new("Show on All Workspaces", "", Action::Cmd(Cmd::ToggleSticky)), MenuItem::new("Float / Tile", "Ctrl Alt F", Action::Cmd(Cmd::ToggleFloat)), MenuItem::sep(),
            MenuItem::new("Move to Next Workspace", "Ctrl Alt Shift →", Action::Cmd(Cmd::MoveToWorkspaceStep(1))), MenuItem::new("Cycle Tiling Mode", "Ctrl Alt T", Action::Cmd(Cmd::Tile(255))), MenuItem::new("Show Desktop", "Ctrl Alt D", Action::Cmd(Cmd::ShowDesktop))
            , MenuItem::sep(),
            MenuItem::new("Mission Control", "Ctrl ↑", Action::Cmd(Cmd::MissionControl)),
        ]));
        v
    }

    /// Draw a native KashOS title bar (`w × h`) for an isolated Linux VM window (VMM-7).
    pub fn render_native_vm_titlebar(&mut self, w: usize, h: usize, is_lynx: bool, close_hover: bool) -> Canvas {
        let mut cv = Canvas::new(w as i32, h as i32);
        let th = self.th;
        let dark = th.is_dark();
        let bg0 = if dark { Color::hex(0x2B2F3B) } else { Color::hex(0xF6F7FA) };
        let bg1 = if dark { Color::hex(0x1E222B) } else { Color::hex(0xE8EBF1) };
        let border = if dark { Color::rgba(255, 255, 255, 28) } else { Color::rgba(0, 0, 0, 26) };
        let r = Rect::new(0.0, 0.0, w as f32, h as f32);
        // Native KashOS title bar fills full rect (top corners are anti-aliased cleanly during blit).
        cv.fill_rect(r, Paint::VGrad { y0: 0.0, y1: h as f32, c0: bg0, c1: bg1 });
        cv.fill_rect(Rect::new(0.0, 0.0, w as f32, 1.0), if dark { Color::rgba(255, 255, 255, 36) } else { Color::rgba(255, 255, 255, 190) });
        cv.fill_rect(Rect::new(0.0, (h - 1) as f32, w as f32, 1.0), border);
        // Mini native app icon (20x20)
        let ir = Rect::new(14.0, (h as f32 - 22.0) * 0.5, 22.0, 22.0);
        if is_lynx {
            crate::icons::lynx_tile(&mut cv, ir, dark);
        } else {
            crate::icons::firefox_esr_tile(&mut cv, ir, dark);
        }
        // Title + subtle "Linux VM" pill
        let title = if is_lynx { "Lynx" } else { "Firefox ESR" };
        let ink = th.label();
        let tw = self.fonts.measure(title, 13.0, Weight::Semibold);
        self.fonts.draw_in(&mut cv, Rect::new(44.0, 0.0, tw + 6.0, h as f32), title, 13.0, Weight::Semibold, ink, Align::Left);
        let px = 44.0 + tw + 10.0;
        let pr = Rect::new(px, (h as f32 - 18.0) * 0.5, 58.0, 18.0);
        cv.fill_rrect(pr, 9.0, if dark { Color::rgba(255, 255, 255, 22) } else { Color::rgba(0, 0, 0, 14) });
        cv.stroke_rrect(pr, 9.0, 0.8, border);
        self.fonts.draw_in(&mut cv, pr, "Linux VM", 9.5, Weight::Medium, th.label2(), Align::Center);
        // Native KashOS caption buttons (-, [], X) with exact red radial glow on X hover
        let cym = h as f32 * 0.5;
        let bx_close = w as f32 - 22.0;
        let bx_max = w as f32 - 58.0;
        let bx_min = w as f32 - 94.0;
        if close_hover {
            let gc = Color::rgb(255, 64, 44);
            cv.fill_circle(bx_close, cym, 24.0, Paint::Radial { c: Pt::new(bx_close, cym), r: 24.0, c0: gc.fade(0.62), c1: gc.fade(0.0) });
            cv.fill_circle(bx_close, cym, 12.0, Paint::Radial { c: Pt::new(bx_close, cym), r: 12.0, c0: Color::rgb(255, 150, 120).fade(0.75), c1: gc.fade(0.0) });
        }
        let g_ink = ink.fade(0.78);
        let x_ink = if close_hover { Color::WHITE } else { g_ink };
        cv.line(Pt::new(bx_min - 4.5, cym + 3.0), Pt::new(bx_min + 4.5, cym + 3.0), 1.6, g_ink);
        cv.stroke_rrect(Rect::new(bx_max - 4.5, cym - 4.2, 9.0, 8.4), 1.2, 1.3, g_ink);
        cv.line(Pt::new(bx_close - 4.3, cym - 4.3), Pt::new(bx_close + 4.3, cym + 4.3), 1.7, x_ink);
        cv.line(Pt::new(bx_close + 4.3, cym - 4.3), Pt::new(bx_close - 4.3, cym + 4.3), 1.7, x_ink);
        let _ = r;
        cv
    }
    /// Returns `true` when the active desktop theme is dark mode.
    #[inline]
    pub fn is_dark_mode(&self) -> bool { self.th.is_dark() }

    /// Overlay the native KashOS cursor directly onto `fb` clipped strictly to `[cx0..cx1, cy0..cy1]`.
    pub fn draw_cursor_on_fb(
        &self,
        fb_ptr: *mut u32,
        fb_w: usize,
        fb_h: usize,
        stride_px: usize,
        mx: f32,
        my: f32,
        cx0: usize,
        cy0: usize,
        cx1: usize,
        cy1: usize,
    ) {
        // `Canvas::px` is opaque `0x00RRGGBB` (no alpha channel), so extract exact Porter-Duff
        // coverage + premultiplied RGB by rendering over black and white backgrounds.
        let mut cur_b = Canvas::new(28, 32);
        let mut cur_w = Canvas::new(28, 32);
        cur_b.clear(Color::BLACK);
        cur_w.clear(Color::WHITE);
        let s = self.cur_scale.x.max(1.0);
        draw_cursor(&mut cur_b, 4.0, 4.0, CursorShape::Arrow, s);
        draw_cursor(&mut cur_w, 4.0, 4.0, CursorShape::Arrow, s);
        let ox = mx as isize - 4;
        let oy = my as isize - 4;
        let min_x = cx0.min(fb_w) as isize;
        let max_x = cx1.min(fb_w) as isize;
        let min_y = cy0.min(fb_h) as isize;
        let max_y = cy1.min(fb_h) as isize;
        for cy in 0..cur_b.h as usize {
            let dy = oy + cy as isize;
            if dy < min_y || dy >= max_y { continue; }
            for cx in 0..cur_b.w as usize {
                let dx = ox + cx as isize;
                if dx < min_x || dx >= max_x { continue; }
                let idx = cy * cur_b.w as usize + cx;
                let pb = cur_b.px[idx];
                let pw = cur_w.px[idx];
                let br = ((pb >> 16) & 0xFF) as i32;
                let bg = ((pb >> 8) & 0xFF) as i32;
                let bb = (pb & 0xFF) as i32;
                let wr = ((pw >> 16) & 0xFF) as i32;
                let wg = ((pw >> 8) & 0xFF) as i32;
                let wb = (pw & 0xFF) as i32;
                let diff = (wr - br).max(wg - bg).max(wb - bb).clamp(0, 255);
                let sa = (255 - diff) as u32;
                if sa == 0 { continue; }
                let dst_off = dy as usize * stride_px + dx as usize;
                let out = if sa == 255 {
                    pb & 0x00FF_FFFF
                } else {
                    // SAFETY: Caller guarantees `fb_ptr` covers `fb_h * stride_px` pixels and `(dx, dy)` is in bounds.
                    let dp = unsafe { fb_ptr.add(dst_off).read_volatile() };
                    let inv = 255 - sa;
                    let r = (br as u32 + (((dp >> 16) & 0xFF) * inv) / 255).min(255);
                    let g = (bg as u32 + (((dp >> 8) & 0xFF) * inv) / 255).min(255);
                    let b = (bb as u32 + ((dp & 0xFF) * inv) / 255).min(255);
                    (r << 16) | (g << 8) | b
                };
                // SAFETY: Bounded write inside mapped GOP framebuffer.
                unsafe { fb_ptr.add(dst_off).write_volatile(out); }
            }
        }
    }
    /// Start the boot sequence: optional firmware POST screen → logo → lock screen.
    pub fn start_boot(&mut self, bios: bool) { self.boot = 9.0; self.lock.start_boot(bios); self.scene_valid = false; }
    /// Lock the session now (what Ctrl+Shift+L and the Apple menu do).
    pub fn lock_now(&mut self) {
        if self.lock.is_locked() { return; }
        self.lock_snap = None;
        self.cc.open = false; self.bar.close(); self.spot.open = false; self.auth.close();
        if self.sys.access.lock_with_screen { self.sys.access.lock(); }
        self.lock.lock_now(); self.scene_valid = false; self.lock_scene_valid = false; self.desktop_cursor_cached = false;
    }
    /// Drain events for the host OS (unlock, duress unlock, failed attempts, power requests).
    pub fn take_events(&mut self) -> Vec<UiEvent> { self.drain_user_events(); core::mem::take(&mut self.lock.events) }
    fn drain_user_events(&mut self) {
        for e in core::mem::take(&mut self.sys.users.events) { self.lock.events.push(UiEvent::User(e)); }
        for e in core::mem::take(&mut self.sys.access.events) {
            self.lock.events.push(match e {
                crate::vfs::AccessEvent::AuthRequest { login, passphrase } => UiEvent::AllFilesAuth { login, passphrase },
                crate::vfs::AccessEvent::Unlocked => UiEvent::AllFilesUnlocked,
                crate::vfs::AccessEvent::Locked => UiEvent::AllFilesLocked,
                crate::vfs::AccessEvent::Denied(n) => UiEvent::AllFilesDenied(n),
                crate::vfs::AccessEvent::Duress => UiEvent::DuressUnlock,
            });
        }
    }
    /// Replace the file tree the shell shows (Files, Dock stacks, viewers) with the kernel's snapshot.
    pub fn load_fs(&mut self, root: crate::vfs::Node) { self.sys.fs.set_root(root); }
    /// Kernel verdict for an `UiEvent::AllFilesAuth` request (only used when `sys.access.kernel_verify` is on).
    pub fn all_files_result(&mut self, ok: bool) {
        if !self.sys.access.pending { return; }
        let now = self.sys.unix_secs;
        if ok { self.sys.access.grant(now); } else { self.sys.access.deny(now); }
    }
    /// Require First-Run Admin Setup before allowing desktop entry (clears default demo list if `req`).
    pub fn set_first_run_required(&mut self, req: bool) {
        self.lock.first_run_pending = req;
        if req {
            self.sys.users = crate::users::Users::empty();
            self.sys.fs.sync_users(&self.sys.users);
            self.lock.phase = Phase::Locked;
            self.lock.snap_settled();
        }
    }
    pub fn first_run_blocked(&self) -> bool {
        self.lock.is_first_run(&self.sys.users)
    }
    /// Verify lock screen passphrase with kernel/kashfs instead of local demo check.
    pub fn set_lock_kernel_verify(&mut self, on: bool) { self.lock.kernel_verify = on; }
    /// Type-level guarded transition from lock screen to desktop.
    pub fn enter(&mut self, _p: crate::shell::lock::UnlockProof) {
        if self.first_run_blocked() {
            #[cfg(not(feature = "test-bypass"))]
            return;
        }
        self.lock.phase = Phase::Run;
        self.lock.idle = 0.0;
        self.lock.show.set(0.0);
        let cur = self.sys.users.cur();
        if self.tty_lines.len() >= 3 {
            self.tty_lines[2] = alloc::format!(
                "Signed in as {} (uid={}, OPSEC & Anti-Forensics active).",
                cur.login, cur.id
            );
        }
    }
    /// Kernel verdict for lock screen authentication.
    pub fn lock_result(&mut self, res: crate::shell::lock::LockResult) {
        self.lock.handle_result(res, &mut self.sys);
        self.lock_scene_valid = false;
        self.desktop_cursor_cached = false;
    }
    /// Give the shell a live system backend (supervisor/rootserver/kashfs IPC).
    pub fn set_sys_backend(&mut self, mut b: alloc::boxed::Box<dyn crate::backend::SysBackend>) {
        if self.sys.unix_secs <= 0 {
            if let Some(t) = b.time() {
                self.sync_boot_clock(t);
            }
        }
        self.sys.backend.set(b);
    }

    /// Sync wall clock from hardware RTC and align boot notifications/events stamped at t=0.
    pub fn sync_boot_clock(&mut self, t: i64) {
        if t <= 0 { return; }
        let was_zero = self.sys.unix_secs <= 0;
        self.sys.unix_secs = t;
        self.sys.clock.utc_secs = t;
        if was_zero {
            for n in self.sys.notifs.iter_mut() {
                if n.t == 0 { n.t = t; }
            }
            for e in self.sys.sec.events.iter_mut() {
                if e.t == 0 { e.t = t; }
            }
        }
        self.windows_force_dirty = true;
        self.scene_valid = false;
    }
    /// Verify with the kernel instead of the UI's demo check.
    pub fn set_all_files_kernel_verify(&mut self, on: bool) { self.sys.access.kernel_verify = on; }
    /// Replace the account list with the kernel's (call at boot, before the first frame). `signed_in` is the login that is using the desktop.
    pub fn load_users(&mut self, list: Vec<crate::users::User>, signed_in: &str) {
        if !list.is_empty() {
            self.sys.users = crate::users::Users::from_records(list, signed_in);
            self.sys.fs.sync_users(&self.sys.users);
        }
    }

    /// Give the browser a network. The kernel implements `web::net::NetBackend` over its network stack + TLS.
    /// Give the Photos and Videos apps their files and codecs. The kernel implements `media::MediaBackend` over its VFS (+ any codecs it has).
    pub fn set_media_backend(&mut self, b: alloc::boxed::Box<dyn crate::media::MediaBackend>) { self.sys.media.set(b); }
    pub fn set_net(&mut self, b: alloc::boxed::Box<dyn crate::web::net::NetBackend>) { self.sys.net.set(b); }
    /// Restore browser settings / history / bookmarks saved by `take_web_state` (call at boot, before the first frame).
    pub fn load_web_state(&mut self, text: &str) { let rev = self.sys.web.rev; self.sys.web = crate::web::store::WebState::from_text(text); self.sys.web.rev = rev.wrapping_add(1); }
    /// `Some(text)` when the widget layout or a widget's own data (to-do, note, timer length, world-clock zones) changed since the last call —
    /// write it next to the browser data and hand it back with `load_widget_state` at the next boot.
    pub fn take_widget_state(&mut self) -> Option<alloc::string::String> { let t = self.sys.wid.to_text(); if t != self.sys.wid.saved { self.sys.wid.saved = t.clone(); Some(t) } else { None } }
    pub fn load_widget_state(&mut self, text: &str) { self.sys.wid.from_text(text); self.sys.reg.rev += 1; self.scene_valid = false; }
    /// Tell the System widget what the kernel knows about the machine (`None` clears it). Call this about once a second at most.
    pub fn set_host_stats(&mut self, h: Option<crate::ui::HostStats>) { if self.sys.host != h { self.sys.host = h; self.sys.reg.rev += 1; } }
    /// `Some(text)` when browser data changed since the last call — write it to disk (e.g. /Users/<name>/.kashweb).
    pub fn take_web_state(&mut self) -> Option<alloc::string::String> { if self.sys.web.dirty { self.sys.web.dirty = false; Some(self.sys.web.to_text()) } else { None } }

    /// Render the lock UI into its layer. Returns the layer (put back by the caller).
    fn draw_lock_layer(&mut self, inp: &Input, dt: f32, pressed: bool, released: bool, live: bool) -> Canvas {
        let (w, h) = (self.screen.w, self.screen.h);
        let screen_r = Rect::new(0.0, 0.0, w as f32, h as f32);
        self.lock.ensure_bg(&self.wp, &mut self.scratch, self.wp_idx);
        let bg = self.lock.take_bg().unwrap();
        let mut layer = self.lock.layer.take().unwrap_or_else(|| Canvas::new(w, h));
        if layer.w != w || layer.h != h { layer = Canvas::new(w, h); }
        let mut th = self.th; th.dark_t = 1.0;
        let io = Io { mouse: inp.mouse, down: inp.left, pressed, released, right_pressed: false, click_count: 1, wheel: inp.wheel, keys: if live { inp.keys.clone() } else { Vec::new() }, dt, time: self.time, hot: live, focused: live };
        let mut cursor = CursorShape::Arrow; let mut over = false;
        {
            let this = &mut *self;
            let mut cx = Ctx { cv: &mut layer, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds, bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
            this.lock.update_draw(&mut cx, &bg, live);
        }
        self.lock.put_bg(Some(bg));
        if over { self.cursor_shape = CursorShape::Hand; } else { self.cursor_shape = CursorShape::Arrow; }
        layer
    }

    /// Opaque stages: firmware POST, logo, lock screen.
    fn lock_frame(&mut self, inp: &Input, dt: f32) {
        let moved = inp.mouse.x != self.prev_mouse.x || inp.mouse.y != self.prev_mouse.y;
        let pressed = inp.left && !self.prev_left;
        let released = !inp.left && self.prev_left;
        let minute = self.sys.unix_secs / 60;
        let revs = (self.sys.reg.rev, self.sys.sec.rev, self.sys.users.rev);
        let cs = self.cfg_sig();
        if self.lock.phase == Phase::Locked
            && self.lock.show.x >= 0.995
            && self.lock_scene_valid
            && !self.windows_force_dirty
            && !self.cfg_dirty
            && !moved
            && !pressed
            && !released
            && inp.keys.is_empty()
            && !self.lock.pending_auth
            && !self.lock.animating()
            && self.cur_scale.settled()
            && !self.anims.animating()
            && minute == self.last_clock_min
            && revs == self.seen_rev
            && cs == self.cfg_seen
        {
            self.prev_left = inp.left;
            self.prev_right = inp.right;
            self.stats_fast += 1;
            self.frame_clean = true;
            return;
        }
        self.prev_left = inp.left; self.prev_right = inp.right; self.prev_mouse = inp.mouse;
        self.anims.step(dt);
        self.cur_scale.set(1.0 + self.sys.cursor_size * 1.1); self.cur_scale.update(dt);
        let (w, h) = (self.screen.w, self.screen.h);
        let any_key = inp.keys.iter().any(|k| k.key == Key::Escape || k.key == Key::Enter || k.key == Key::Space);
        match self.lock.phase {
            Phase::Bios => { if any_key { self.lock.skip_bios(); } draw_bios(&mut self.screen, &mut self.fonts, self.lock.t); }
            Phase::Logo => {
                if any_key || pressed { self.lock.skip_logo(); }
                let t = self.lock.t;
                let late = t > LOGO_SECS - 0.5;
                if late {
                    let layer = self.draw_lock_layer(inp, dt, false, false, false);
                    self.screen.px.copy_from_slice(&layer.px); self.lock.layer = Some(layer);
                }
                draw_logo(&mut self.screen, &mut self.fonts, t, late);
            }
            _ => {
                let layer = self.draw_lock_layer(inp, dt, pressed, released, true);
                let pending = core::mem::take(&mut self.cmds);
                for c in pending {
                    match c {
                        Cmd::Shutdown => {
                            self.power.set(1.0);
                            self.lock.events.push(UiEvent::ShutdownRequested);
                        }
                        Cmd::Restart => {
                            self.restart_requested = true;
                            self.power.set(1.0);
                            self.lock.events.push(UiEvent::RestartRequested);
                        }
                        Cmd::Toast(s) => self.toasts.push(s),
                        other => self.cmds.push(other),
                    }
                }
                let s = self.lock.show.x;
                if s >= 0.995 || self.lock_snap.is_none() { self.screen.px.copy_from_slice(&layer.px); }
                else {
                    if let Some(sn) = self.lock_snap.as_ref() { self.screen.px.copy_from_slice(&sn.px); }
                    let k = 1.0 + (1.0 - s) * 0.05;
                    let dest = Rect::new(w as f32 * 0.5 * (1.0 - k), h as f32 * 0.5 * (1.0 - k), w as f32 * k, h as f32 * k);
                    self.screen.blit_scaled_fast(&layer, dest, 0.0, s.clamp(0.0, 1.0));
                }
                self.lock.layer = Some(layer);
            }
        }
        self.scene_valid = false; self.desktop_cursor_cached = false; self.stats_full += 1;
        let show_cursor = match self.lock.phase { Phase::Bios => false, Phase::Logo => self.lock.t > LOGO_SECS - 0.5, _ => true };
        if show_cursor { draw_cursor(&mut self.screen, inp.mouse.x, inp.mouse.y, self.cursor_shape, self.cur_scale.x); }
        if self.lock.phase == Phase::Locked
            && self.lock.show.x >= 0.995
            && !pressed
            && !released
            && inp.keys.is_empty()
            && !self.lock.pending_auth
            && !self.lock.animating()
            && self.cur_scale.settled()
            && !self.anims.animating()
        {
            self.lock_scene_valid = true;
            self.last_clock_min = minute;
            self.seen_rev = revs;
            self.cfg_seen = cs;
            self.windows_force_dirty = false;
            self.cfg_dirty = false;
        } else {
            self.lock_scene_valid = false;
        }
    }

    /// Unlock transition: the live desktop with the lock layer zooming/fading away on top.
    fn draw_lock_overlay(&mut self, inp: &Input, dt: f32) {
        let s = self.lock.show.x.clamp(0.0, 1.0);
        if s <= 0.003 { return; }
        let (w, h) = (self.screen.w as f32, self.screen.h as f32);
        let reuse = self.lock.layer.as_ref().map(|l| l.w == self.screen.w && l.h == self.screen.h).unwrap_or(false);
        let layer = if reuse {
            self.lock.layer.take().unwrap()
        } else {
            self.draw_lock_layer(inp, dt, false, false, false)
        };
        let k = 1.0 + (1.0 - s) * 0.06;
        let dest = Rect::new(w * 0.5 * (1.0 - k), h * 0.5 * (1.0 - k), w * k, h * k);
        self.screen.blit_scaled_fast(&layer, dest, 0.0, s);
        self.lock.layer = Some(layer);
    }

    pub fn execute_tty_cmd(&mut self, cmd: &str) {
        let trimmed = cmd.trim();
        if trimmed == "desktop" || trimmed == "gui" {
            self.display_mode = DisplayMode::Gui;
            self.windows_force_dirty = true;
            self.scene_valid = false;
            return;
        }
        if trimmed == "clear" {
            self.tty_lines.clear();
            return;
        }
        if trimmed == "lock" {
            self.lock_now();
            self.display_mode = DisplayMode::Gui;
            self.windows_force_dirty = true;
            self.scene_valid = false;
            return;
        }

        let out = self.tty_shell.exec(trimmed, &mut self.sys, &mut self.cmds);
        for (line, _style) in out {
            self.tty_lines.push(line);
        }

        let mut pending = core::mem::take(&mut self.cmds);
        for c in pending.drain(..) {
            match c {
                Cmd::Shutdown => {
                    self.power.set(1.0);
                    self.lock.events.push(crate::shell::lock::UiEvent::ShutdownRequested);
                    self.exit_requested = true;
                }
                Cmd::Restart => {
                    self.restart_requested = true;
                    self.power.set(1.0);
                    self.lock.events.push(crate::shell::lock::UiEvent::RestartRequested);
                }
                Cmd::Lock => {
                    self.lock_now();
                    self.display_mode = DisplayMode::Gui;
                }
                other => self.cmds.push(other),
            }
        }
    }

    pub fn render_tty3(&mut self, inp: &Input) {
        for k in inp.keys.iter() {
            if k.ctrl && k.alt {
                if k.key == Key::F1 || (k.key == Key::Char && k.ch == '1') {
                    self.display_mode = DisplayMode::Gui;
                    self.windows_force_dirty = true;
                    self.scene_valid = false;
                    return;
                }
            }
            match k.key {
                Key::Enter => {
                    let cmd = core::mem::take(&mut self.tty_input);
                    let prompt_prefix = self.tty_shell.prompt(&self.sys);
                    let display_input = if self.tty_shell.is_masked_input() {
                        let mask: alloc::string::String = core::iter::repeat('*').take(cmd.len()).collect();
                        mask
                    } else {
                        cmd.clone()
                    };
                    self.tty_lines.push(alloc::format!("{}{}", prompt_prefix, display_input));
                    let trimmed = cmd.trim();
                    if !trimmed.is_empty() {
                        self.execute_tty_cmd(trimmed);
                    }
                }
                Key::Backspace => {
                    self.tty_input.pop();
                }
                Key::Char => {
                    if !k.ctrl && !k.alt && k.ch >= ' ' && k.ch <= '~' {
                        self.tty_input.push(k.ch);
                    } else if k.ctrl && k.ch == 'c' {
                        let prev = core::mem::take(&mut self.tty_input);
                        let prompt_prefix = self.tty_shell.prompt(&self.sys);
                        self.tty_lines.push(alloc::format!("{}{}^C", prompt_prefix, prev));
                    } else if k.ctrl && k.ch == 'l' {
                        self.tty_lines.clear();
                    }
                }
                Key::Space => {
                    if !k.ctrl && !k.alt {
                        self.tty_input.push(' ');
                    }
                }
                _ => {}
            }
        }

        if self.tty_lines.len() > 100 {
            let overflow = self.tty_lines.len() - 100;
            self.tty_lines.drain(0..overflow);
        }

        let w = self.screen.w as f32;
        let h = self.screen.h as f32;
        self.screen.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgb(8, 12, 18));
        self.screen.fill_rect(Rect::new(0.0, 0.0, w, 28.0), Color::rgb(18, 28, 42));
        self.fonts.draw_in(
            &mut self.screen,
            Rect::new(12.0, 4.0, w - 24.0, 20.0),
            "KashOS 0.3.0 (x86_64 seL4-17.0.0) — /dev/tty3 [Hardware CLI Console] | Ctrl+Alt+F1: GUI",
            12.0,
            Weight::Semibold,
            Color::rgb(80, 220, 140),
            Align::Left,
        );
        self.screen.fill_rect(Rect::new(0.0, 28.0, w, 1.0), Color::rgb(35, 55, 80));

        let line_height = 18.0;
        let font_size = 13.0;
        let max_visible_lines = ((h - 70.0) / line_height).max(5.0) as usize;
        let start_idx = if self.tty_lines.len() > max_visible_lines {
            self.tty_lines.len() - max_visible_lines
        } else {
            0
        };

        let mut y = 38.0;
        for line in &self.tty_lines[start_idx..] {
            let col = if line.starts_with("kash@kernel") || line.contains("@kernel") {
                Color::rgb(100, 210, 255)
            } else if line.starts_with("ERROR") || line.starts_with("FAIL") || line.contains("failed") || line.contains("error") {
                Color::rgb(255, 90, 90)
            } else if line.starts_with("SUCCESS") || line.starts_with("OK") || line.contains("active") || line.contains("granted") {
                Color::rgb(90, 230, 120)
            } else {
                Color::rgb(215, 225, 235)
            };
            self.fonts.draw_in(
                &mut self.screen,
                Rect::new(14.0, y, w - 28.0, line_height),
                line,
                font_size,
                Weight::Regular,
                col,
                Align::Left,
            );
            y += line_height;
        }

        let prompt_prefix = self.tty_shell.prompt(&self.sys);
        let prompt_str = if self.tty_shell.is_masked_input() {
            let mask: alloc::string::String = core::iter::repeat('*').take(self.tty_input.len()).collect();
            alloc::format!("{}{}_", prompt_prefix, mask)
        } else {
            alloc::format!("{}{}_", prompt_prefix, self.tty_input)
        };
        self.fonts.draw_in(
            &mut self.screen,
            Rect::new(14.0, y + 2.0, w - 28.0, line_height),
            &prompt_str,
            font_size,
            Weight::Medium,
            Color::rgb(80, 240, 150),
            Align::Left,
        );
    }

    /// Run one frame. `inp.dt` in seconds.
    pub fn frame(&mut self, inp: &Input) {
        self.frame_clean = false;
        self.dirty_y_hint = None;
        for k in inp.keys.iter() {
            if k.ctrl && k.alt {
                if k.key == Key::F3 || (k.key == Key::Char && k.ch == '3') {
                    self.display_mode = DisplayMode::Tty3;
                    self.windows_force_dirty = true;
                    self.scene_valid = false;
                } else if k.key == Key::F1 || (k.key == Key::Char && k.ch == '1') {
                    self.display_mode = DisplayMode::Gui;
                    self.windows_force_dirty = true;
                    self.scene_valid = false;
                }
            }
        }

        if self.display_mode == DisplayMode::Tty3 {
            self.lock_scene_valid = false;
            self.desktop_cursor_cached = false;
            self.render_tty3(inp);
            return;
        }

        let dt_real = inp.dt.clamp(0.0005, 0.05);
        let speed = if self.sys.reduce_motion { 3.0 } else { self.sys.wm.anim_speed.clamp(0.25, 3.0) };
        let dt = (dt_real * speed).min(0.05);
        self.fonts.bold = self.sys.bold_text;
        crate::shell::menubar::set_clock24(self.sys.clock24);
        self.update_metrics();
        self.time += dt_real;
        if self.sys.wid.tick(dt_real) { self.cmds.push(Cmd::Toast(String::from("Timer finished"))); }
        self.sys.ui_secs = self.time; self.sys.ui_windows = self.windows.len();
        if self.sys.ui_bytes == 0 { let b = self.mem_report().total(); self.sys.ui_bytes = b; }
        self.boot += dt_real;
        self.clock_acc += dt_real;
        while self.clock_acc >= 1.0 { self.clock_acc -= 1.0; self.sys.unix_secs += 1; self.sys.clock.utc_secs = self.sys.unix_secs; let b = self.mem_report().total(); self.sys.ui_bytes = b; }
        if self.sys.access.expired(self.sys.unix_secs) { self.sys.access.lock(); self.cmds.push(Cmd::Toast(String::from("All Files locked after inactivity"))); }
        self.sync_theme(dt, false);
        self.ensure_wallpaper();
        self.wp_fade.update(dt);
        self.power.update(dt);
        if self.power.x > 0.995 { self.exit_requested = true; }
        // ─── auto-lock on inactivity ───
        if inp.mouse.x != self.prev_mouse.x || inp.mouse.y != self.prev_mouse.y || inp.left || inp.right || !inp.keys.is_empty() { self.lock.idle = 0.0; } else { self.lock.idle += dt; }
        if self.sys.lock_idle > 0 && self.lock.idle > [0.0, 60.0, 300.0, 600.0][self.sys.lock_idle.min(3)] && !self.lock.is_locked() { self.lock_now(); }
        self.lock.advance(dt);
        // ─── auto-reboot while locked (Settings → Device Unlock) ───
        let locked_now = self.lock.phase == Phase::Locked;
        if self.sys.sec.tick_locked(dt, locked_now) {
            let t = self.sys.unix_secs;
            self.sys.sec.log(t, 1, alloc::string::String::from("Auto-reboot: the device stayed locked past the limit"));
            self.lock.events.push(UiEvent::RestartRequested);
            self.restart_requested = true; self.power.set(1.0);
        }
        if self.lock.opaque() { self.lock_frame(inp, dt); return; }
        if !self.lock.visible() {
            self.lock.layer = None;
            self.lock_snap = None;
            if self.mem != MemProfile::High {
                let _ = self.lock.take_bg();
            }
        }

        let screen_r = Rect::new(0.0, 0.0, self.screen.w as f32, self.screen.h as f32);
        // ─── retained-scene fast path: nothing but the cursor changed ───
        {
            let minute = self.sys.unix_secs / 60;
            let clock_changed = minute != self.last_clock_min;
            // registry / security state changed (from the UI or from the kernel) → everything that shows it must redraw once
            if let Some(k) = self.sys.sync_kill() { self.lock.events.push(UiEvent::KillSwitches(k)); }
            self.drain_user_events();
            // a radio kill switch wins over every Wi-Fi / Bluetooth / sharing toggle (quick settings, Settings, shortcuts)
            if self.sys.sec.cfg.radios_lock && (self.sys.wifi || self.sys.bluetooth || self.sys.airdrop) { self.sys.wifi = false; self.sys.bluetooth = false; self.sys.airdrop = false; self.sys.reg.rev += 1; }
            let revs = (self.sys.reg.rev, self.sys.sec.rev, self.sys.users.rev);
            // shell / window-manager options changed (Settings, a preset, a shortcut) → repaint everything that shows them
            let cs = self.cfg_sig();
            let cfg_changed = cs != self.cfg_seen;
            if cfg_changed { self.cfg_seen = cs; self.scene_valid = false; self.cfg_dirty = true; }
            let state_changed = revs != self.seen_rev || cfg_changed;
            let moved = inp.mouse.x != self.prev_mouse.x || inp.mouse.y != self.prev_mouse.y;
            let touches = moved && (self.pointer_touches_scene(inp.mouse, screen_r) || self.pointer_touches_scene(self.prev_mouse, screen_r));
            let input = inp.left || self.prev_left || inp.right || self.prev_right || (inp.wheel.x != 0.0 || inp.wheel.y != 0.0) || !inp.keys.is_empty() || touches;
            // immediate-mode UI: a click/key changes state *during* the frame it lands in and shows up in the next one,
            // so every interactive frame owes two more full frames before we may go idle.
            let only_remote_keys = !inp.keys.is_empty()
                && !inp.left && !self.prev_left && !inp.right && !self.prev_right
                && inp.wheel.x == 0.0 && inp.wheel.y == 0.0 && !touches
                && !self.lock.is_locked() && !self.overlays_up() && !self.bar.is_open() && !self.cc.open
                && self.focused_idx().map_or(false, |i| self.windows[i].remote.slot_idx.is_some())
                && inp.keys.iter().all(|k| !k.ctrl && !k.alt && !matches!(k.key, Key::F1 | Key::F2 | Key::F3 | Key::F4 | Key::F5 | Key::F6));
            if (input && !only_remote_keys) || clock_changed || state_changed { self.owed_frames = 2; }
            if state_changed { self.seen_rev = revs; self.state_dirty = true; if cfg_changed { self.chain_ctr += 1; self.base_chain = self.chain_ctr; } }
            if self.scene_valid && !self.windows_force_dirty && !clock_changed && !state_changed && !input && self.owed_frames == 0 && self.dark.x == self.dark_seen && self.overlays_up() == self.blocked_seen && !self.scene_busy() {
                if !moved && self.cur_scale.settled() && self.desktop_cursor_cached {
                    self.prev_mouse = inp.mouse;
                    self.stats_fast += 1;
                    self.frame_clean = true;
                    return;
                }
                let dxm = inp.mouse.x - self.prev_mouse.x;
                if fabs(dxm) > 10.0 { let sg = if dxm > 0.0 { 1.0 } else { -1.0 }; if sg != self.shake_dir { self.shake += 1.0; self.shake_dir = sg; } }
                self.shake = (self.shake - dt * 2.4).max(0.0);
                self.prev_mouse = inp.mouse;
                let size_base = 1.0 + self.sys.cursor_size * 1.1;
                self.cur_scale.set(size_base * if self.shake > 3.0 && self.sys.shake_locate { 2.5 } else { 1.0 });
                self.cur_scale.update(dt);
                self.screen.px.copy_from_slice(&self.scene.px);
                if moved { self.cursor_shape = CursorShape::Arrow; } // off all windows/shell: plain arrow; otherwise keep the shape from the last full frame
                draw_cursor(&mut self.screen, inp.mouse.x, inp.mouse.y, self.cursor_shape, self.cur_scale.x);
                let cs_i = (44.0 * self.cur_scale.x) as i32;
                let (cx_i, cy_i) = (round(inp.mouse.x) as i32, round(inp.mouse.y) as i32);
                self.cursor_box = IRect::new(cx_i - 8, cy_i - 8, cx_i + cs_i, cy_i + cs_i).intersect(&self.screen.bounds());
                self.desktop_cursor_cached = true;
                self.stats_fast += 1;
                return;
            }
            if self.owed_frames > 0 && !input && !clock_changed { self.owed_frames -= 1; }
            if clock_changed { self.last_clock_min_dirty = true; }
            self.last_clock_min = minute;
        }
        self.anims.step(dt);
        self.ws_pos.update(dt);
        self.ws_osd = (self.ws_osd - dt_real).max(0.0);
        if self.ws_osd <= 0.0 { self.ws_osd_cache = None; self.ws_osd_box = IRect::new(0, 0, 0, 0); }
        // volume / brightness HUD: shows whenever either value moves (and the Control Center isn't already showing the slider)
        {
            let (v, b) = (self.sys.volume, self.sys.brightness);
            if !self.hud_init { self.hud_init = true; self.vol_seen = v; self.bri_seen = b; self.hud_v.snap(v); }
            if (v - self.vol_seen).abs() > 0.0005 { self.vol_seen = v; if self.sys.fx_hud && !self.cc.open && !self.lock.visible() { self.hud_kind = 0; self.hud_t = 1.7; } }
            if (b - self.bri_seen).abs() > 0.0005 { self.bri_seen = b; if self.sys.fx_hud && !self.cc.open && !self.lock.visible() { self.hud_kind = 1; self.hud_t = 1.7; } }
            self.hud_t = (self.hud_t - dt_real).max(0.0);
            self.hud_v.set(if self.hud_kind == 0 { v } else { b }); self.hud_v.update(dt_real);
        }
        self.compact_ws();
        self.retile();
        self.sys.wm.ws_cur = self.ws_cur; self.sys.wm.ws_count = self.ws_total();
        if let Some(n) = self.sys.reg.tick_download(dt) { if self.sys.notifications && !self.sys.focus { self.toasts.push(format!("Download complete: {}", n)); } }
        let mouse = inp.mouse;
        let wg = (0.4 + 2.1 * self.sys.scroll_speed.clamp(0.0, 1.0)) * if self.sys.natural_scroll { -1.0 } else { 1.0 };
        let wheel_g = Pt::new(inp.wheel.x * wg, inp.wheel.y * wg);
        let pressed = inp.left && !self.prev_left;
        let released = !inp.left && self.prev_left;
        self.prev_left = inp.left;
        let rpressed = inp.right && !self.prev_right;
        self.prev_right = inp.right;
        let mut click_count = 1;
        if pressed {
            let dist = { let (a, b) = (mouse.x - self.last_click.1.x, mouse.y - self.last_click.1.y); sqrt(a * a + b * b) };
            if self.time - self.last_click.0 < 0.55 && dist < 12.0 { click_count = 2; self.last_click = (-10.0, mouse); } else { self.last_click = (self.time, mouse); }
        }
        // pointer "shake to locate"
        let dx = mouse.x - self.prev_mouse.x;
        if fabs(dx) > 10.0 { let s = if dx > 0.0 { 1.0 } else { -1.0 }; if s != self.shake_dir { self.shake += 1.0; self.shake_dir = s; } }
        self.shake = (self.shake - dt * 2.4).max(0.0);
        if self.shake < 1.0 { self.shake_used = false; }
        let prev_my = self.prev_mouse.y;
        let ptr_moved = mouse.x != self.prev_mouse.x || mouse.y != self.prev_mouse.y;
        self.prev_mouse = mouse;
        let size_base = 1.0 + self.sys.cursor_size * 1.1;
        self.cur_scale.set(size_base * if self.shake > 3.0 && self.sys.shake_locate { 2.5 } else { 1.0 });
        self.cur_scale.update(dt);

        // ─── keyboard shortcuts ───
        let mut keys: Vec<KeyEv> = Vec::new();
        let mut sw_keys: Vec<KeyEv> = Vec::new();
        let mut ov_keys: Vec<KeyEv> = Vec::new();
        let mut wd_keys: Vec<KeyEv> = Vec::new();
        let mut cd_keys: Vec<KeyEv> = Vec::new();
        let n_sw = self.windows.iter().filter(|w| !w.closing).count();
        for k in inp.keys.iter() {
            if k.alt && k.key == Key::Tab { self.mc.close(); self.dm.close(); self.sw.step(if k.shift { -1 } else { 1 }, n_sw); continue; }
            if self.sw.is_open() { sw_keys.push(*k); continue; }
            if k.ctrl && k.alt {
                let c = match k.key {
                    Key::Up => Some(if k.shift { Cmd::Brightness(1) } else { Cmd::Volume(1) }),
                    Key::Down => Some(if k.shift { Cmd::Brightness(-1) } else { Cmd::Volume(-1) }),
                    Key::Left => Some(if k.shift { Cmd::MoveToWorkspaceStep(-1) } else { Cmd::WorkspaceStep(-1) }),
                    Key::Right => Some(if k.shift { Cmd::MoveToWorkspaceStep(1) } else { Cmd::WorkspaceStep(1) }),
                    Key::Char => match k.ch { 't' | 'T' => Some(Cmd::Tile(255)), 'f' | 'F' => Some(Cmd::ToggleFloat), 'd' | 'D' => Some(Cmd::ShowDesktop), 'a' | 'A' => Some(Cmd::ToggleOnTop), 'w' | 'W' => Some(Cmd::Widgets), 's' | 'S' => Some(Cmd::BlockSensors), 'r' | 'R' => Some(Cmd::BlockRadios),
                        '1'..='8' => { let n = k.ch as usize - '1' as usize; Some(if k.shift { Cmd::MoveToWorkspace(n) } else { Cmd::Workspace(n) }) } _ => None },
                    _ => None,
                };
                if let Some(c) = c { self.cmds.push(c); continue; }
            }
            if !k.ctrl && !k.alt && !self.spot.visible() && !self.lp.visible() {
                let fn_open = match k.key {
                    Key::F1 => Some(AppKind::Terminal),
                    Key::F2 => Some(AppKind::Files),
                    Key::F3 => Some(AppKind::Settings),
                    Key::F4 => Some(AppKind::Browser),
                    Key::F5 => Some(AppKind::Installer),
                    Key::F6 => Some(AppKind::About),
                    _ => None,
                };
                if let Some(app_k) = fn_open {
                    self.cmds.push(Cmd::Open(app_k));
                    continue;
                }
            }
            if k.ctrl && k.shift && !k.alt {
                let z = match k.key { Key::Left => Some(Zone::Left), Key::Right => Some(Zone::Right), Key::Up => Some(Zone::Max), Key::Down => Some(Zone::Center), _ => None };
                if let Some(z) = z { self.cmds.push(Cmd::Snap(z)); continue; }
            }
            if k.ctrl && k.key == Key::Escape { self.cmds.push(Cmd::Launchpad); continue; }
            if k.ctrl && k.key == Key::Up { self.dm.close(); self.mc.toggle(); continue; }
            if k.ctrl && k.key == Key::Down && self.mc.is_open() { self.mc.close(); continue; }
            if k.key == Key::Escape && self.assist.is_open() { self.assist.close(); continue; }
            if k.key == Key::Escape && self.widgets.is_open() { if self.sys.wid.typing() { wd_keys.push(*k); } else if self.sys.wid.edit { self.sys.wid.edit = false; } else { self.widgets.close(); } continue; }
            if self.widgets.is_open() && !k.ctrl && !k.alt { wd_keys.push(*k); continue; }
            if self.sys.shell.widgets == WidgetStyle::Cards && self.sys.wid.typing() && !k.ctrl && !k.alt && !self.mc.is_open() && !self.spot.visible() && !self.lp.visible() && !self.pp.visible() && !self.auth.visible() { cd_keys.push(*k); continue; }
            if self.mc.is_open() && !k.ctrl && !k.alt { ov_keys.push(*k); continue; }
            if k.key == Key::Escape && (self.dm.visible() || self.ctx.is_open()) { self.dm.close(); self.ctx.close(); continue; }
            if k.ctrl && k.key == Key::Space { self.spot.toggle(); continue; }
            if k.ctrl && k.shift && k.key == Key::Char && (k.ch == 'l' || k.ch == 'L') { self.cmds.push(Cmd::Lock); continue; }
            if k.key == Key::Escape && (self.cc.open || self.bar.is_open() || self.nc.is_open()) { self.cc.open = false; self.bar.close(); self.nc.close(); continue; }
            if k.ctrl && k.shift && k.key == Key::Char && (k.ch == 'n' || k.ch == 'N') { self.cmds.push(Cmd::Notifications); continue; }
            if k.ctrl && k.key == Key::Char {
                let in_browser = self.focused_idx().map_or(false, |i| self.windows[i].kind == AppKind::Browser);
                match k.ch { 'w' if !in_browser => { self.cmds.push(Cmd::CloseWindow); continue; } 'm' => { self.cmds.push(Cmd::Minimize); continue; } 'q' => { self.cmds.push(Cmd::CloseWindow); continue; }
                    'n' => { if let Some(i) = self.focused_idx() { let kd = self.windows[i].kind; if kd == AppKind::Files || kd == AppKind::Browser { self.spawn(kd, None); continue; } } } ',' => { self.cmds.push(Cmd::Open(AppKind::Settings)); continue; } _ => {} }
            }
            keys.push(*k);
        }

        // ─── pointer ownership ───
        // hot corner → Mission Control
        {
            let hc = self.sys.hot_corner;
            let (sw_, sh_) = (screen_r.w, screen_r.h);
            let in_corner = hc > 0 && { let (ex, ey) = match hc { 1 => (0.0, 0.0), 2 => (sw_, 0.0), 3 => (0.0, sh_), _ => (sw_, sh_) }; fabs(mouse.x - ex) <= 4.0 && fabs(mouse.y - ey) <= 4.0 };
            if in_corner && !self.mc.is_open() && !self.lp.visible() && !self.spot.visible() { self.hc_t += dt; if self.hc_t > 0.22 && self.hc_armed { self.hc_armed = false; self.hc_t = 0.0; self.mc.toggle(); } }
            else { if !in_corner { self.hc_armed = true; } self.hc_t = 0.0; }
        }
        let spot_vis = self.spot.visible() || self.lp.visible() || self.pp.visible() || self.auth.visible() || self.sys.sys_perm_modal.is_some() || self.sys.share_picker_modal.is_some();
        // Mission Control / Alt+Tab / desktop menu own the pointer and keyboard but don't invalidate window caches
        let wm_vis = self.mc.visible() || self.dm.visible() || self.sw.visible() || self.ctx.visible() || self.assist.visible() || self.widgets.visible();
        if wm_vis { keys.clear(); }
        let blocked_vis = spot_vis || wm_vis;
        self.blocked_seen = blocked_vis;
        if self.mem != MemProfile::High && !self.mc.visible() { self.mc.release_bg(); }
        let menu_blocks = self.bar.is_open() && (mouse.y <= bar_h() || self.bar.popup_rect.contains(mouse.x, mouse.y));
        let in_bar = mouse.y <= bar_h();
        let in_cc = self.cc.contains(screen_r, mouse) || self.nc.contains(screen_r, mouse);
        let in_dock = self.dock.rect.contains(mouse.x, mouse.y) || self.dock.popup_contains(mouse);
        let overlay_open = self.bar.is_open() || self.cc.open;
        let in_fly = self.snap_fly.contains(mouse);
        let shell_blocked = blocked_vis || menu_blocks || in_bar || in_cc || in_dock || in_fly;
        let max_r = self.max_rect();
        // pointer on a maximise button → Snap Layouts flyout candidate
        let mut fly_hover: Option<(u32, Rect)> = None;
        if self.sys.wm.snap_layouts && !shell_blocked && matches!(self.drag, Drag::None) && self.ws_pos.settled() {
            for w in self.windows.iter().rev() {
                if w.minimized || w.closing || w.min.x > 0.05 || !(w.ws == STICKY || w.ws as usize == self.ws_cur) { continue; }
                let r = w.rect(max_r);
                if r.inset(-5.0).contains(mouse.x, mouse.y) {
                    let cr = wm::caption_rects(self.sys.shell.caption, r.w)[1];
                    let br = Rect::new(r.x + cr.x, r.y + cr.y, cr.w, cr.h);
                    if br.contains(mouse.x, mouse.y) { fly_hover = Some((w.id, br)); }
                    break;
                }
            }
        }
        let interacting = !matches!(self.drag, Drag::None);

        // top-most window under pointer
        let mut top_hit: Option<u32> = None;
        let mut edge: u8 = 0;
        if !shell_blocked && !interacting && self.ws_pos.settled() {
            for w in self.windows.iter().rev() {
                if w.minimized || w.closing || w.min.x > 0.05 || !(w.ws == STICKY || w.ws as usize == self.ws_cur) { continue; }
                let r = w.rect(max_r);
                let slop = if w.zoomed || w.zoom.x > 0.01 { 0.0 } else { 5.0 };
                if r.inset(-slop).contains(mouse.x, mouse.y) {
                    top_hit = Some(w.id);
                    if slop > 0.0 {
                        let lx = mouse.x - r.x; let ly = mouse.y - r.y;
                        let c = 14.0;
                        let l = lx < 4.0; let rr = lx > r.w - 4.0; let t = ly < 4.0; let b = ly > r.h - 4.0;
                        let lc = lx < c; let rc = lx > r.w - c; let tc = ly < c; let bc = ly > r.h - c;
                        if (l && (tc || bc)) || (t && (lc || rc)) || (rr && (tc || bc)) || (b && (lc || rc)) || (lc && tc && (l || t)) {
                            // corner
                        }
                        if l || (lx < 0.0) { edge |= 1; } if rr || lx > r.w { edge |= 2; } if t || ly < 0.0 { edge |= 4; } if b || ly > r.h { edge |= 8; }
                        // corner grab zones
                        if (l || lx < 0.0) && (bc || ly > r.h) { edge |= 8; } if (rr || lx > r.w) && (bc || ly > r.h) { edge |= 8; }
                        if (l || lx < 0.0) && (tc) { edge |= 4; } if (rr || lx > r.w) && tc { edge |= 4; }
                        if (b || ly > r.h) && lc { edge |= 1; } if (b || ly > r.h) && rc { edge |= 2; }
                        if (t || ly < 0.0) && lc { edge |= 1; } if (t || ly < 0.0) && rc { edge |= 2; }
                    }
                    break;
                }
            }
        }
        // focus follows mouse: hovering raises
        if self.sys.wm.focus_follows_mouse && ptr_moved && !shell_blocked && !overlay_open && !interacting {
            if let Some(id) = top_hit { if Some(id) != self.focused_idx().map(|i| self.windows[i].id) { self.raise(id); } }
        }
        // right-click on a window's title bar → window menu
        if rpressed && !shell_blocked && !overlay_open && !interacting {
            if let Some(id) = top_hit {
                if let Some(w) = self.windows.iter().find(|w| w.id == id) {
                    let r = w.rect(max_r);
                    let caps = wm::caption_rects(self.sys.shell.caption, r.w);
                    let on_btn = caps.iter().any(|c| c.offset(r.x, r.y).contains(mouse.x, mouse.y));
                    if mouse.y - r.y < 40.0 && !on_btn { let rows = self.window_menu_rows(id); self.ctx.open_at(mouse, screen_r, rows, id, false); }
                }
            }
        }
        // right-click on bare desktop → context menu
        if rpressed && !shell_blocked && !overlay_open && !interacting && top_hit.is_none() && mouse.y > bar_h() { self.dm.open_at(mouse, screen_r); }
        // raise/focus on press
        if pressed && !shell_blocked && !overlay_open && !interacting { if let Some(id) = top_hit { self.raise(id); } }
        if pressed && overlay_open && !menu_blocks && !in_cc { /* swallowed: overlay closes itself */ }
        let swallow = pressed && overlay_open;
        let focused_id = self.focused_idx().map(|i| self.windows[i].id);

        // resize start
        let mut next_cursor = CursorShape::Arrow;
        if edge != 0 && !swallow {
            next_cursor = match edge { 1 | 2 => CursorShape::ResizeEW, 4 | 8 => CursorShape::ResizeNS, 5 | 10 => CursorShape::ResizeNWSE, _ => CursorShape::ResizeNESW };
            if pressed { if let Some(id) = top_hit { if let Some(w) = self.windows.iter().find(|w| w.id == id) { self.drag = Drag::Resize { id, edge, start: w.rect(max_r), m0: mouse }; } } }
        }
        // drag updates
        let mut drag_clear = false;
        match self.drag {
            Drag::Move { id, off, .. } => {
                if !inp.left { drag_clear = true; }
                // shake the window by its title bar: every other window minimises; shake again to bring them back
                if self.sys.wm.shake_minimize && self.shake > 4.0 && !self.shake_used {
                    self.shake_used = true;
                    if self.shake_stash.is_empty() {
                        let ids: Vec<u32> = self.windows.iter().filter(|w| w.id != id && !w.closing && !w.minimized && (w.ws == STICKY || w.ws as usize == self.ws_cur)).map(|w| w.id).collect();
                        for w in self.windows.iter_mut() { if ids.contains(&w.id) { w.minimized = true; w.min.set(1.0); } }
                        self.shake_stash = ids;
                    } else {
                        let ids = core::mem::take(&mut self.shake_stash);
                        for w in self.windows.iter_mut() { if ids.contains(&w.id) && w.minimized { w.minimized = false; w.min.set(0.0); } }
                    }
                    self.tile_sig = 0;
                }
                if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
                    w.restore.x = mouse.x - off.x; w.restore.y = (mouse.y - off.y).max(bar_h() + 2.0);
                    w.restore.y = w.restore.y.min(screen_r.h - 60.0);
                }
                next_cursor = CursorShape::Arrow;
                self.snap_tgt = if inp.left { self.snap_for(mouse) } else { self.snap_tgt };
            }
            Drag::Resize { id, edge: e, start, m0 } => {
                if !inp.left { drag_clear = true; }
                if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
                    let (mw, mh) = (460.0f32, 320.0f32);
                    let (ddx, ddy) = (mouse.x - m0.x, mouse.y - m0.y);
                    let mut r = start;
                    if e & 2 != 0 { r.w = (start.w + ddx).max(mw); }
                    if e & 8 != 0 { r.h = (start.h + ddy).max(mh); }
                    if e & 1 != 0 { let nw = (start.w - ddx).max(mw); r.x = start.x + start.w - nw; r.w = nw; }
                    if e & 4 != 0 { let nh = (start.h - ddy).max(mh); r.y = (start.y + start.h - nh).max(bar_h() + 2.0); r.h = start.y + start.h - r.y; r.h = r.h.max(mh); }
                    r.w = round(r.w); r.h = round(r.h);
                    w.restore = r;
                }
                next_cursor = match e { 1 | 2 => CursorShape::ResizeEW, 4 | 8 => CursorShape::ResizeNS, 5 | 10 => CursorShape::ResizeNWSE, _ => CursorShape::ResizeNESW };
            }
            Drag::None => {}
        }
        if drag_clear {
            match self.drag {
                Drag::Move { id, r0, .. } => {
                    if let Some((r, z)) = self.snap_tgt {
                        if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
                            w.glide_from = w.rect(max_r); w.glide.snap(0.0); w.glide.set(1.0);
                            if z == Zone::Max { w.restore = r0; } else { w.restore = r; w.zoomed = false; w.zoom.snap(0.0); w.floating = true; }
                        }
                        if z == Zone::Max { self.set_zoom(id); }
                    } else if self.is_tiling() {
                        // dropped a tiled window onto another tiled window → they swap slots
                        let cur = self.ws_cur;
                        let target = self.windows.iter().find(|o| o.id != id && !o.closing && !o.minimized && !o.floating && !o.zoomed && (o.ws == STICKY || o.ws as usize == cur) && o.rect(max_r).contains(mouse.x, mouse.y)).map(|o| (o.id, o.order));
                        let mine = self.windows.iter().find(|o| o.id == id && !o.floating).map(|o| o.order);
                        if let (Some((oid, oord)), Some(mord)) = (target, mine) {
                            for w in self.windows.iter_mut() { if w.id == id { w.order = oord; } else if w.id == oid { w.order = mord; } }
                        }
                    }
                    self.tile_sig = 0;
                }
                Drag::Resize { .. } => { self.tile_sig = 0; }
                Drag::None => {}
            }
            self.snap_tgt = None;
            self.drag = Drag::None;
        }

        let t_a = self.now();
        let th = self.th;
        if !matches!(self.drag, Drag::Move { .. }) {
            self.drag_bg = None;
            self.drag_bg_id = 0;
            self.drag_box = IRect::new(0, 0, 0, 0);
        }
        let base_static = self.mem != MemProfile::Low
            && !self.windows_force_dirty
            && !self.cfg_dirty
            && !self.state_dirty
            && !self.last_clock_min_dirty
            && self.boot >= 1.8
            && self.power.x <= 0.003
            && self.sys.brightness >= 0.995
            && !self.sys.night_shift
            && self.wp_fade.settled()
            && self.wp_prev.is_none()
            && self.dark.settled()
            && self.dark.x == self.dark_seen
            && !self.cc.busy()
            && self.cur_scale.settled()
            && !self.anims.animating();

        // ─── unlock overlay fast path: reuse pre-captured desktop scene behind zooming lock layer ───
        if self.lock.visible() && !self.lock.opaque() && base_static && self.scene_valid && self.scene.w == self.screen.w && self.scene.h == self.screen.h && !pressed && !released && inp.keys.is_empty() {
            self.screen.px.copy_from_slice(&self.scene.px);
            let t_c_u = self.now();
            self.draw_lock_overlay(inp, dt);
            let t_d_u = self.now();
            self.prof = [t_c_u - t_a, 0.0, t_d_u - t_c_u, 0.0, 0.0, 0.0, 0.0, 0.0];
            self.stats_full += 1;
            self.cursor_shape = next_cursor;
            draw_cursor(&mut self.screen, mouse.x, mouse.y, self.cursor_shape, self.cur_scale.x);
            let cs_i = (44.0 * self.cur_scale.x) as i32;
            let (cx_i, cy_i) = (round(mouse.x) as i32, round(mouse.y) as i32);
            self.cursor_box = IRect::new(cx_i - 8, cy_i - 8, cx_i + cs_i, cy_i + cs_i).intersect(&self.screen.bounds());
            self.desktop_cursor_cached = false;
            return;
        }

        // ─── ws_osd-only fast path: fade workspace badge over retained desktop scene ───
        let any_slide_win = self.windows.iter().any(|w| !w.closing && !w.minimized && w.layer_ok);
        let can_ws_osd_only = base_static
            && self.scene_valid
            && self.scene.w == self.screen.w
            && self.scene.h == self.screen.h
            && matches!(self.drag, Drag::None)
            && !self.lock.visible()
            && !pressed
            && !released
            && !rpressed
            && inp.keys.is_empty()
            && !blocked_vis
            && !overlay_open
            && !self.nc.visible()
            && !in_fly
            && (self.ws_pos.settled() || !any_slide_win)
            && self.ws_osd > 0.0
            && self.hud_t <= 0.0
            && self.snap_a.x <= 0.004
            && !self.toasts.busy()
            && !self.dock.busy()
            && !self.dock.popup_open()
            && mouse.y > bar_h() + 6.0
            && prev_my > bar_h() + 6.0
            && !self.windows.iter().any(|w| {
                if (w.minimized && w.min.x > 0.995) || (w.closing && w.open.x < 0.01) || !(w.ws == STICKY || w.ws as usize == self.ws_cur) {
                    return false;
                }
                !w.snap_ok || !w.open.settled() || !w.min.settled() || !w.zoom.settled() || !w.glide.settled() || !w.focus.settled()
                    || !w.light_hover.settled() || w.closing || w.minimized || w.remote_dirty || w.anims.animating()
                    || w.was_hot || top_hit == Some(w.id) || (w.kind == AppKind::Settings && self.sys.settings_request_pending())
            });
        if can_ws_osd_only {
            let old_cbox = self.cursor_box;
            let old_obox = self.ws_osd_box;
            self.screen.copy_region(&self.scene, old_cbox);
            self.screen.copy_region(&self.scene, old_obox);
            let t_c_w = self.now();
            self.draw_ws_osd(screen_r, &th);
            let t_d_w = self.now();
            self.prof = [0.0, 0.0, t_d_w - t_c_w, 0.0, 0.0, 0.0, 0.0, 0.0];
            self.stats_full += 1;
            self.cursor_shape = CursorShape::Arrow;
            draw_cursor(&mut self.screen, mouse.x, mouse.y, self.cursor_shape, self.cur_scale.x);
            let cs_i = (44.0 * self.cur_scale.x) as i32;
            let (cx_i, cy_i) = (round(mouse.x) as i32, round(mouse.y) as i32);
            self.cursor_box = IRect::new(cx_i - 8, cy_i - 8, cx_i + cs_i, cy_i + cs_i).intersect(&self.screen.bounds());
            let mut y0 = self.ws_osd_box.y0.min(self.cursor_box.y0);
            let mut y1 = self.ws_osd_box.y1.max(self.cursor_box.y1);
            if !old_cbox.is_empty() { y0 = y0.min(old_cbox.y0); y1 = y1.max(old_cbox.y1); }
            if !old_obox.is_empty() { y0 = y0.min(old_obox.y0); y1 = y1.max(old_obox.y1); }
            if y1 > y0 { self.dirty_y_hint = Some((y0, y1)); }
            self.desktop_cursor_cached = false;
            return;
        }

        // ─── Drag::Move fast path: restore ONLY previous window box from drag_bg and redraw dragged window ───
        if let Drag::Move { id: drag_id, .. } = self.drag {
            let can_drag_fast = base_static
                && self.drag_bg_id == drag_id
                && self.drag_bg.as_ref().map_or(false, |bg| bg.w == self.screen.w && bg.h == self.screen.h)
                && !self.lock.visible()
                && !pressed
                && !released
                && !rpressed
                && inp.keys.is_empty()
                && !blocked_vis
                && !overlay_open
                && !self.nc.visible()
                && !in_fly
                && self.ws_pos.settled()
                && self.ws_osd <= 0.0
                && self.hud_t <= 0.0
                && !self.toasts.busy()
                && self.snap_a.x <= 0.004
                && self.snap_tgt.is_none()
                && !self.dock.busy()
                && !self.dock.popup_open();
            if can_drag_fast {
                if let Some(wi) = self.windows.iter().position(|w| w.id == drag_id) {
                    let is_top = self.windows.iter().enumerate().skip(wi + 1).all(|(_, ow)| {
                        ow.closing || ow.minimized || !(ow.ws == STICKY || ow.ws as usize == self.ws_cur)
                    });
                    let w = &self.windows[wi];
                    let w_clean = is_top
                        && w.layer_ok
                        && w.open.settled()
                        && w.min.settled()
                        && w.zoom.settled()
                        && w.glide.settled()
                        && w.focus.settled()
                        && w.light_hover.settled()
                        && !w.closing
                        && !w.minimized
                        && !w.remote_dirty
                        && !w.anims.animating()
                        && w.shadow_a.is_some();
                    if w_clean {
                        let rect = w.rect(max_r);
                        let (lw, lh) = (round(rect.w) as i32, round(rect.h) as i32);
                        let (rx, ry) = (round(rect.x) as i32, round(rect.y) as i32);
                        if w.layer.w == lw && w.layer.h == lh {
                            let old_dbox = self.drag_box;
                            let old_cbox = self.cursor_box;
                            if let Some(bg) = self.drag_bg.as_ref() {
                                self.screen.copy_region(bg, old_cbox);
                                let ri_in = round(if self.sys.shell.max_edge { self.sys.shell.corner * (1.0 - w.zoom.x.clamp(0.0, 1.0)) } else { self.sys.shell.corner }) as i32 + 2;
                                let in_x0 = rx + ri_in;
                                let in_y0 = ry + ri_in;
                                let in_x1 = (rx + lw - ri_in).max(in_x0);
                                let in_y1 = (ry + lh - ri_in).max(in_y0);
                                if old_dbox.x1 <= in_x0 || old_dbox.x0 >= in_x1 || old_dbox.y1 <= in_y0 || old_dbox.y0 >= in_y1 {
                                    self.screen.copy_region(bg, old_dbox);
                                } else {
                                    if old_dbox.y0 < in_y0 {
                                        self.screen.copy_region(bg, IRect::new(old_dbox.x0, old_dbox.y0, old_dbox.x1, in_y0));
                                    }
                                    if old_dbox.y1 > in_y1 {
                                        self.screen.copy_region(bg, IRect::new(old_dbox.x0, in_y1, old_dbox.x1, old_dbox.y1));
                                    }
                                    let mid_y0 = old_dbox.y0.max(in_y0);
                                    let mid_y1 = old_dbox.y1.min(in_y1);
                                    if mid_y1 > mid_y0 {
                                        if old_dbox.x0 < in_x0 {
                                            self.screen.copy_region(bg, IRect::new(old_dbox.x0, mid_y0, in_x0, mid_y1));
                                        }
                                        if old_dbox.x1 > in_x1 {
                                            self.screen.copy_region(bg, IRect::new(in_x1, mid_y0, old_dbox.x1, mid_y1));
                                        }
                                    }
                                }
                            }
                            let t_b_dr = self.now();
                            let wr = if self.sys.shell.max_edge { self.sys.shell.corner * (1.0 - w.zoom.x.clamp(0.0, 1.0)) } else { self.sys.shell.corner };
                            let shadow_k = self.sys.wm.shadow / 0.6;
                            let focus_t = w.focus.x.clamp(0.0, 1.0);
                            if let Some(st) = w.shadow_a.as_ref() {
                                st.apply(&mut self.screen, rx, ry + round(8.0 + 8.0 * focus_t) as i32, th.shadow((0.12 + 0.20 * focus_t) * shadow_k), true);
                            }
                            self.screen.blit_rounded_dim(&w.layer, rx, ry, wr, 255, 0);
                            let bcol = th.pick(Color::rgba(0, 0, 0, 56), Color::rgba(0, 0, 0, 120));
                            let ri = round(wr) as i32;
                            if lw > 2 * ri {
                                self.screen.fill_rect(Rect::new((rx + ri) as f32, ry as f32, (lw - 2 * ri) as f32, 1.0), Paint::Solid(bcol));
                                self.screen.fill_rect(Rect::new((rx + ri) as f32, (ry + lh - 1) as f32, (lw - 2 * ri) as f32, 1.0), Paint::Solid(bcol));
                            }
                            let t_c_dr = self.now();
                            let pad = 16;
                            self.drag_box = IRect::new(rx - pad, ry - pad, rx + lw + pad, ry + lh + pad + 16).intersect(&self.screen.bounds());
                            self.windows[wi].cache_rect = (rx, ry, lw, lh);
                            self.prof = [t_b_dr - t_a, t_c_dr - t_b_dr, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
                            self.stats_full += 1;
                            self.cursor_shape = CursorShape::Arrow;
                            draw_cursor(&mut self.screen, mouse.x, mouse.y, self.cursor_shape, self.cur_scale.x);
                            let cs_i = (44.0 * self.cur_scale.x) as i32;
                            let (cx_i, cy_i) = (round(mouse.x) as i32, round(mouse.y) as i32);
                            self.cursor_box = IRect::new(cx_i - 8, cy_i - 8, cx_i + cs_i, cy_i + cs_i).intersect(&self.screen.bounds());
                            let mut y0 = self.drag_box.y0.min(self.cursor_box.y0);
                            let mut y1 = self.drag_box.y1.max(self.cursor_box.y1);
                            if !old_dbox.is_empty() { y0 = y0.min(old_dbox.y0); y1 = y1.max(old_dbox.y1); }
                            if !old_cbox.is_empty() { y0 = y0.min(old_cbox.y0); y1 = y1.max(old_cbox.y1); }
                            if y1 > y0 { self.dirty_y_hint = Some((y0, y1)); }
                            return;
                        }
                    }
                }
            }
        }
        // ─── dock-only band fast path: avoid full-screen wallpaper + window copies while only Dock magnifies ───
        let dock_band_y = ((screen_r.h as i32) - 128).max(0);
        let can_dock_only = self.mem != MemProfile::Low
            && self.scene_valid
            && self.scene.w == self.screen.w
            && self.scene.h == self.screen.h
            && matches!(self.drag, Drag::None)
            && !self.windows_force_dirty
            && !self.cfg_dirty
            && !self.state_dirty
            && !self.last_clock_min_dirty
            && !pressed
            && !released
            && !rpressed
            && inp.keys.is_empty()
            && self.boot >= 1.8
            && self.power.x <= 0.003
            && !self.lock.visible()
            && self.sys.brightness >= 0.995
            && !self.sys.night_shift
            && self.wp_fade.settled()
            && self.wp_prev.is_none()
            && self.dark.settled()
            && self.dark.x == self.dark_seen
            && !self.cc.busy()
            && self.cur_scale.settled()
            && !self.anims.animating()
            && !blocked_vis
            && !overlay_open
            && !self.nc.visible()
            && !in_fly
            && self.ws_pos.settled()
            && self.ws_osd <= 0.0
            && self.hud_t <= 0.0
            && self.snap_a.x <= 0.004
            && !self.toasts.busy()
            && mouse.y > bar_h() + 6.0
            && prev_my > bar_h() + 6.0
            && (self.dock.busy() || in_dock)
            && !self.dock.popup_open()
            && (self.sys.shell.widgets != WidgetStyle::Cards || self.dock.cards_box.y1 <= dock_band_y)
            && !self.windows.iter().any(|w| {
                if (w.minimized && w.min.x > 0.995) || (w.closing && w.open.x < 0.01) || !(w.ws == STICKY || w.ws as usize == self.ws_cur) {
                    return false;
                }
                if !w.snap_ok || w.snap_box.1 + w.snap_box.3 > dock_band_y { return true; }
                !w.open.settled() || !w.min.settled() || !w.zoom.settled() || !w.glide.settled() || !w.focus.settled()
                    || !w.light_hover.settled() || w.closing || w.minimized || w.remote_dirty || w.anims.animating()
                    || w.was_hot || top_hit == Some(w.id) || (w.kind == AppKind::Settings && self.sys.settings_request_pending())
            });
        if can_dock_only {
            let old_cbox = self.cursor_box;
            self.screen.copy_region(&self.scene, old_cbox);
            let sw = self.screen.w;
            let sh = self.screen.h;
            let dock_off = (dock_band_y * sw) as usize;
            if self.mem == MemProfile::Low || self.wp.px.len() != self.screen.px.len() {
                self.screen.px[dock_off..].fill(0x001A_1C23);
            } else {
                self.screen.px[dock_off..].copy_from_slice(&self.wp.px[dock_off..]);
            }
            let t_b_d = self.now();
            let mut running: Vec<AppKind> = Vec::new();
            for w in self.windows.iter() { if !w.closing && !running.contains(&w.kind) { running.push(w.kind); } }
            let mut recents: Vec<AppKind> = Vec::new();
            if self.sys.dock_recents {
                for k in running.iter() { if !self.dock.is_pinned(*k) && *k != AppKind::About { recents.push(*k); } }
                let mut cand: Vec<(i64, AppKind)> = Vec::new();
                for a in self.sys.reg.apps.iter() { if let Some(k) = a.kind { if a.last_used > 0 && !self.dock.is_pinned(k) && !recents.contains(&k) && k != AppKind::About { cand.push((a.last_used, k)); } } }
                cand.sort_by(|a, b| b.0.cmp(&a.0));
                for (_, k) in cand { if recents.len() >= 3 { break; } recents.push(k); }
                recents.truncate(4);
            }
            let th_d = self.th;
            let mut io_d = Io { dt, time: self.time, mouse, down: inp.left, wheel: wheel_g, hot: true, ..Io::default() };
            let mut cur_d = CursorShape::Arrow;
            let mut over_d = false;
            let clock_fn_d = self.clock;
            let td0 = clock_fn_d.map(|f| f()).unwrap_or(0.0);
            {
                let this = &mut *self;
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th_d, io: &io_d, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cur_d, over_widget: &mut over_d };
                cx.cv.push_clip_i(IRect::new(0, dock_band_y, sw, sh));
                if !this.dock.try_idle_blit(cx.cv, inp.mouse, false, true, &running, &recents, cx.sys, this.dark.x, screen_r) {
                    this.dock.update_draw(&mut cx, &running, &recents, screen_r, true);
                    this.dock.finish_idle_cache(cx.cv, inp.mouse, false, true, &running, &recents, cx.sys, this.dark.x, screen_r);
                }
                cx.cv.pop_clip();
            }
            let td1 = clock_fn_d.map(|f| f()).unwrap_or(0.0);
            let _ = &mut io_d;
            self.process_cmds();
            let t_e_d = self.now();
            self.prof = [t_b_d - t_a, 0.0, t_e_d - t_b_d, 0.0, td1 - td0, 0.0, 0.0, 0.0];
            self.scene.px[dock_off..].copy_from_slice(&self.screen.px[dock_off..]);
            self.scene_valid = true;
            self.stats_full += 1;
            self.cursor_shape = CursorShape::Arrow;
            draw_cursor(&mut self.screen, mouse.x, mouse.y, self.cursor_shape, self.cur_scale.x);
            let cs_i = (44.0 * self.cur_scale.x) as i32;
            let (cx_i, cy_i) = (round(mouse.x) as i32, round(mouse.y) as i32);
            self.cursor_box = IRect::new(cx_i - 8, cy_i - 8, cx_i + cs_i, cy_i + cs_i).intersect(&self.screen.bounds());
            let mut y0 = dock_band_y.min(self.cursor_box.y0);
            if !old_cbox.is_empty() { y0 = y0.min(old_cbox.y0); }
            self.dirty_y_hint = Some((y0, sh));
            self.desktop_cursor_cached = true;
            return;
        }
        // ─── draw: wallpaper ───
        {
            let scr = &mut self.screen;
            if self.mem == MemProfile::Low {
                for px in scr.px.iter_mut() {
                    *px = 0x001A_1C23;
                }
            } else {
                scr.px.copy_from_slice(&self.wp.px);
                if let Some(prev) = &self.wp_prev {
                    let f = self.wp_fade.x.clamp(0.0, 1.0);
                    if f < 0.999 {
                        let a = ((1.0 - f) * 256.0) as u32;
                        for (d, s) in scr.px.iter_mut().zip(prev.px.iter()) { *d = mix_pix(*d, *s, a); }
                    }
                }
                if self.wp_fade.x > 0.999 { self.wp_prev = None; }
            }
        }

        let t_b = self.now();
        // ─── draw: windows ───
        let th = self.th;
        let mut io_base = Io { dt, time: self.time, ..Io::default() };
        io_base.down = inp.left; io_base.right_pressed = rpressed; io_base.click_count = click_count;
        // HarmonyOS service cards live on the desktop, under every window
        if self.sys.shell.widgets == WidgetStyle::Cards {
            let hot = !shell_blocked && top_hit.is_none() && matches!(self.drag, Drag::None);
            let mut cio = io_base.clone(); cio.mouse = mouse; cio.pressed = pressed; cio.released = released; cio.hot = hot; cio.wheel = wheel_g; cio.focused = true; cio.keys = cd_keys.clone();
            let th_ = self.th;
            let this = &mut *self;
            let mut cur_ = CursorShape::Arrow; let mut over_ = false;
            let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th_, io: &cio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                bounds: screen_r, cursor: &mut cur_, over_widget: &mut over_ };
            {
                let mx = round(inp.mouse.x) as i32;
                let my = round(inp.mouse.y) as i32;
                let cb = this.dock.cards_box;
                let in_cards = !cb.is_empty() && mx >= cb.x0 && mx < cb.x1 && my >= cb.y0 && my < cb.y1;
                let drag_busy = !matches!(this.drag, Drag::None);
                let cards_hot = hot && !drag_busy && (cx.sys.wid.edit || (in_cards && (inp.left || inp.right)));
                let minute = (cx.sys.unix_secs + (cx.sys.clock.tz_offset_min as i64) * 60).div_euclid(60);
                let mut csig = (screen_r.w as u64) << 32 | (screen_r.h as u64);
                csig ^= (this.wp_idx as u64) << 48 ^ ((th.dark_t.to_bits() as u64) << 1) ^ ((this.dark.x.to_bits() as u64) << 17);
                csig = csig.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (minute as u64);
                csig = csig.wrapping_mul(131) ^ (cx.sys.wid.cards.len() as u64 + 1);
                if !cards_hot && this.wp_fade.settled() && this.dock.cards_sig == csig {
                    if this.dock.cards_cache.w > 1 && !cb.is_empty() {
                        cx.cv.blit_opaque(&this.dock.cards_cache, cb.x0, cb.y0);
                    }
                } else {
                    this.cards.update_draw(&mut cx, screen_r, hot);
                    if !cards_hot && this.wp_fade.settled() {
                        let (cw, ch) = (cx.cv.w, cx.cv.h);
                        let wp_match = this.wp.px.len() == cx.cv.px.len();
                        let (mut x0, mut y0, mut x1, mut y1) = (cw, ch, 0i32, 0i32);
                        let mut y = 0i32;
                        while y < ch {
                            let row = (y * cw) as usize;
                            let mut x = 0i32;
                            while x < cw {
                                let idx = row + x as usize;
                                let bg_px = if wp_match { this.wp.px[idx] } else { 0x001A_1C23 };
                                if cx.cv.px[idx] != bg_px {
                                    if x < x0 { x0 = x; }
                                    if x > x1 { x1 = x; }
                                    if y < y0 { y0 = y; }
                                    if y > y1 { y1 = y; }
                                }
                                x += 4;
                            }
                            y += 4;
                        }
                        if x1 >= x0 && y1 >= y0 {
                            let bx = IRect::new((x0 - 12).max(0), (y0 - 12).max(0), (x1 + 16).min(cw), (y1 + 16).min(ch));
                            cx.cv.capture_region(&mut this.dock.cards_cache, bx);
                            this.dock.cards_box = bx;
                        } else {
                            this.dock.cards_cache.resize(1, 1);
                            this.dock.cards_box = IRect::new(0, 0, 0, 0);
                        }
                        this.dock.cards_sig = csig;
                    } else {
                        this.dock.cards_sig = 0;
                    }
                }
            }
        } else { self.cards = DeskCards::new(); }
        let n = self.windows.len();
        // invalidate the per-window composite caches when anything *under* all windows changed
        {
            let sig = (self.th.dark_t * 255.0) as u64 ^ ((self.sys.glass_blur * 255.0) as u64) << 5 ^ ((self.sys.glass_refract * 255.0) as u64) << 17 ^ ((self.sys.glass_shine * 255.0) as u64) << 29 | ((self.th.clarity * 255.0) as u64) << 8 | (self.sys.accent as u64) << 16 | (self.th.reduce_transparency as u64) << 24
                | (self.sys.wallpaper as u64) << 28 | (self.sys.dock_autohide as u64) << 36 | ((self.sys.dock_size * 100.0) as u64) << 40
                | (self.sys.shell.caption as u64) << 48 | ((self.sys.shell.corner * 2.0) as u64) << 52 | (self.sys.shell.max_edge as u64) << 58 | ((self.sys.wm.shadow * 20.0) as u64) << 59 | ((self.sys.wm.dim_inactive * 10.0) as u64) << 61;
            let sig = sig ^ self.sys.glass_surf.iter().fold(0u64, |a, v| a.wrapping_mul(0x100_0000_01b3) ^ v.to_bits() as u64).wrapping_mul(0xA24B_AED4_963E_E407) ^ self.sys.dock_sig().wrapping_mul(0xD6E8_FEB8_6659_FD93) ^ ((self.sys.shell.widgets as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ self.cards.sig().wrapping_mul(0xC2B2_AE3D_27D4_EB4F) ^ ((self.sys.notifs.len() as u64) << 33).wrapping_mul(31);
            let under_busy = !self.wp_fade.settled() || self.wp_prev.is_some() || !self.dark.settled() || self.dark.x != self.dark_seen || self.cc.busy() || self.last_clock_min_dirty || self.state_dirty;
            if sig != self.th_sig || under_busy { self.th_sig = sig; self.chain_ctr += 1; self.base_chain = self.chain_ctr; }
            self.last_clock_min_dirty = false; self.state_dirty = false; self.dark_seen = self.dark.x;
        }
        let mut chain = self.base_chain;
        let hot_active = ptr_moved || inp.left || inp.right || released || inp.wheel.x != 0.0 || inp.wheel.y != 0.0 || self.owed_frames > 0;
        let blink_phase = (self.time * 10.0) as u64;
        self.wid_seen = self.sys.wid.live_sig();
        let mut want_cursor: Option<CursorShape> = None;
        let mut start_drag: Option<(u32, Pt)> = None;
        let mut zoom_req: Option<u32> = None;
        let mut close_req: Option<usize> = None;
        let mut min_req: Option<usize> = None;
        let cur_ws = self.ws_cur;
        let ws_moving = !self.ws_pos.settled();
        let drag_capture_id: Option<u32> = match self.drag {
            Drag::Move { id, .. }
                if base_static
                    && self.drag_bg_id != id
                    && !self.lock.visible()
                    && !blocked_vis
                    && !overlay_open
                    && !self.nc.visible()
                    && !in_fly
                    && !ws_moving
                    && self.ws_osd <= 0.0
                    && self.hud_t <= 0.0
                    && !self.toasts.busy()
                    && self.snap_a.x <= 0.004
                    && self.snap_tgt.is_none()
                    && !self.dock.busy()
                    && !self.dock.popup_open() =>
            {
                if let Some(wi) = self.windows.iter().position(|w| w.id == id) {
                    let is_top = self.windows.iter().enumerate().skip(wi + 1).all(|(_, ow)| {
                        ow.closing || ow.minimized || !(ow.ws == STICKY || ow.ws as usize == cur_ws)
                    });
                    let w = &self.windows[wi];
                    if is_top && w.layer_ok && !w.closing && !w.minimized && w.open.settled() && w.min.settled() && w.zoom.settled() && w.focus.settled() {
                        Some(id)
                    } else { None }
                } else { None }
            }
            _ => None,
        };
        let caption_style = self.sys.shell.caption;
        let (corner, max_edge) = (self.sys.shell.corner, self.sys.shell.max_edge);
        let (shadow_k, dim_k) = (self.sys.wm.shadow / 0.6, self.sys.wm.dim_inactive / 0.4);
        let dbl_max = self.sys.wm.dbl_maximize;
        for i in 0..n {
            let this = &mut *self;
            let w = &mut this.windows[i];
            w.open.update(dt); w.min.update(dt); w.zoom.update(dt); w.glide.update(dt);
            let is_focus = Some(w.id) == focused_id;
            w.focus.set(if is_focus { 1.0 } else { 0.0 }); w.focus.update(dt);
            let rect = w.rect(max_r);
            let (lw, lh) = (round(rect.w) as i32, round(rect.h) as i32);
            if w.minimized && w.min.x > 0.995 { continue; }
            if w.closing && w.open.x < 0.01 { continue; }
            // other workspaces (and everything while workspaces slide — drawn from the retained layers afterwards)
            if ws_moving || !(w.ws == STICKY || w.ws as usize == cur_ws) { w.snap_ok = false; w.was_hot = false; continue; }
            w.layer.resize(lw.max(1), lh.max(1)); w.layer.shrink_slack();
            let (rx, ry) = (round(rect.x) as i32, round(rect.y) as i32);
            let hot = top_hit == Some(w.id) && !swallow && !matches!(this.drag, Drag::Resize { .. });
            // ── forward keyboard to focused .kapp cell BEFORE snapshot reuse check ──
            if let Some(slot_idx) = w.remote.slot_idx {
                if is_focus && !spot_vis && this.sys.sys_perm_modal.is_none() && this.sys.share_picker_modal.is_none() && !keys.is_empty() {
                    let bdg = w.remote.badge;
                    for kev in keys.iter() {
                        if kev.ctrl && kev.key == Key::Char && (kev.ch == 'v' || kev.ch == 'V') {
                            this.lock.events.push(UiEvent::AppPasteRequested { badge: bdg, slot_idx });
                        } else {
                            let kc = match kev.key {
                                Key::Backspace => 8,
                                Key::Tab => 9,
                                Key::Enter => 13,
                                Key::Escape => 27,
                                Key::Space => 32,
                                Key::Delete => 127,
                                Key::Up => 0x100,
                                Key::Down => 0x101,
                                Key::Left => 0x102,
                                Key::Right => 0x103,
                                Key::Home => 0x104,
                                Key::End => 0x105,
                                Key::PageUp => 0x106,
                                Key::PageDown => 0x107,
                                _ => 0,
                            };
                            let kflags = (kev.ctrl as u8) | ((kev.shift as u8) << 1) | ((kev.alt as u8) << 2);
                            let uch = if kev.key == Key::Space { ' ' as u32 } else { kev.ch as u32 };
                            this.lock.events.push(UiEvent::AppInput { badge: bdg, slot_idx, kind: 5, flags: kflags, x: 0, y: 0, key_code: kc, ch: uch });
                        }
                    }
                }
            }
            // ── cache: reuse last frame's finished composite if nothing it depends on changed ──
            let mut fast_recomp = false;
            {
                let snapless = this.mem == MemProfile::Low;
                let key_invalidates = w.remote.slot_idx.is_none() && !keys.is_empty();
                let other_dirty = w.in_chain != chain || w.cache_rect != (rx, ry, lw, lh) || (hot && hot_active) || w.was_hot != hot || w.light_down.is_some()
                    || (is_focus && (key_invalidates || (w.blinks && w.cache_blink != blink_phase))) || w.cache_spot != spot_vis
                    || !w.open.settled() || !w.min.settled() || !w.zoom.settled() || !w.glide.settled() || !w.focus.settled() || !w.light_hover.settled() || w.closing || w.minimized
                    || w.anims.animating() || w.remote_dirty || this.windows_force_dirty || this.cfg_dirty || (w.kind == AppKind::Settings && this.sys.settings_request_pending());
                let dirty = !w.snap_ok || other_dirty;
                // Low profile keeps no composite snapshot: a window whose inputs are all unchanged is re-composited from its retained layer (no app redraw)
                fast_recomp = snapless && !other_dirty && w.layer_ok && w.layer_dims == (lw, lh) && w.layer_draws >= 1;
                if dirty {
                    let r = [!w.snap_ok, w.in_chain != chain, w.cache_rect != (rx, ry, lw, lh), hot, w.was_hot != hot, w.light_down.is_some(), is_focus && !keys.is_empty(), is_focus && w.cache_blink != blink_phase, w.cache_spot != spot_vis,
                        !w.open.settled(), !w.min.settled(), !w.zoom.settled(), !w.focus.settled(), !w.light_hover.settled(), w.closing || w.minimized, w.anims.animating(), w.remote_dirty];
                    for (k, v) in r.iter().enumerate() { if *v { this.dbg_reasons[k] += 1; } }
                }
                if !dirty {
                    let (bx, by, bw, bh) = w.snap_box;
                    for y in 0..bh {
                        let d = ((by + y) * this.screen.w + bx) as usize;
                        let sidx = (y * bw) as usize;
                        this.screen.px[d..d + bw as usize].copy_from_slice(&w.snap[sidx..sidx + bw as usize]);
                    }
                    chain = w.out_chain;
                    this.stats_win_cached += 1;
                    if hot { want_cursor = Some(w.last_cursor); }
                    continue;
                }
            }
            this.stats_win_drawn += 1;
            let anims_busy = w.anims.animating();
            w.anims.step(dt);
            this.sys.blink_req = false;
            let (p_in, p_hot, p_rect, p_blink, p_spot) = (w.in_chain, w.was_hot, w.cache_rect, w.cache_blink, w.cache_spot);
            w.was_hot = hot;
            // while the window is animating in/out (or only its inactive veil is fading) its content is static: reuse the last drawn layer
            let animating_fx = ((w.open.x - 1.0).abs() > 0.002 || w.min.x > 0.002) && w.zoom.settled();
            let dragging_this = matches!(this.drag, Drag::Move { id, .. } if id == w.id);
            let content_clean = w.layer_ok && w.layer_dims == (lw, lh) && w.layer_draws >= 3
                && (dragging_this || (p_rect == (rx, ry, lw, lh) && !hot && !p_hot && w.light_down.is_none()))
                && !(is_focus && (!keys.is_empty() || (w.blinks && p_blink != blink_phase))) && p_spot == spot_vis && !anims_busy && !w.remote_dirty;
            let reuse = fast_recomp || (content_clean && (dragging_this || animating_fx || (p_in == chain && !w.focus.settled())));
            // the app is not redrawn this frame (Low profile re-composites from the retained layer): keep the cursor shape it chose last time
            if reuse && hot { want_cursor = Some(w.last_cursor); }
            if !reuse { w.in_chain = chain; w.cache_blink = blink_phase; w.cache_spot = spot_vis; w.cache_rect = (rx, ry, lw, lh); }
            w.snap_ok = false;
            if !reuse {
            // backdrop copy: what is behind the window right now
            for y in 0..lh {
                let sy = ry + y;
                let row = (y * lw) as usize;
                if sy < 0 || sy >= this.screen.h { for p in w.layer.px[row..row + lw as usize].iter_mut() { *p = 0; } continue; }
                let x0 = rx.max(0); let x1 = (rx + lw).min(this.screen.w);
                if x1 <= x0 { continue; }
                let srow = (sy * this.screen.w) as usize;
                w.layer.px[row + (x0 - rx) as usize..row + (x1 - rx) as usize].copy_from_slice(&this.screen.px[srow + x0 as usize..srow + x1 as usize]);
            }
            let mut io = io_base.clone();
            io.mouse = Pt::new(mouse.x - rx as f32, mouse.y - ry as f32);
            io.hot = hot; io.pressed = pressed && hot; io.right_pressed = rpressed && hot; io.released = released; io.focused = is_focus && !spot_vis;
            if hot { io.wheel = wheel_g; }
            if is_focus && !spot_vis { io.keys = keys.clone(); }
            let mut cursor = CursorShape::Arrow;
            let mut over_widget = false;
            {
                let mut cx = Ctx { cv: &mut w.layer, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut w.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: Rect::new(0.0, 0.0, lw as f32, lh as f32), cursor: &mut cursor, over_widget: &mut over_widget };
                let area = Rect::new(0.0, 0.0, lw as f32, lh as f32);
                draw_remote_window(&mut cx, &w.remote, area);
                w.remote_dirty = false;
                w.blinks = cx.sys.blink_req;
                // ── window controls (style from Settings → Desktop Style) ──
                let dark_win = matches!(w.kind, AppKind::Terminal | AppKind::Calculator);
                if let Some(idx) = draw_caption(&mut cx, caption_style, lw as f32, w.zoomed, hot, &mut w.light_down, dark_win) { match idx { 0 => close_req = Some(i), 1 => min_req = Some(i), _ => zoom_req = Some(w.id) } }
            }
            // Forward pointer move / click / release / scroll directly in full-window coords (0..w, 0..h).
            if let Some(slot_idx) = w.remote.slot_idx {
                let bdg = w.remote.badge;
                let cx_px = io.mouse.x as i32;
                let cy_px = io.mouse.y as i32;
                if io.hot || (is_focus && io_base.down) {
                    if w.remote.last_mouse_i != (cx_px, cy_px) {
                        w.remote.last_mouse_i = (cx_px, cy_px);
                        this.lock.events.push(UiEvent::AppInput { badge: bdg, slot_idx, kind: 1, flags: 0, x: cx_px, y: cy_px, key_code: 0, ch: 0 });
                    }
                }
                if io.hot && io.pressed && w.light_down.is_none() {
                    this.lock.events.push(UiEvent::AppInput { badge: bdg, slot_idx, kind: 2, flags: 0, x: cx_px, y: cy_px, key_code: click_count as u16, ch: 0 });
                } else if io.hot && io.right_pressed {
                    this.lock.events.push(UiEvent::AppInput { badge: bdg, slot_idx, kind: 2, flags: 1, x: cx_px, y: cy_px, key_code: 0, ch: 0 });
                }
                if io.released && (io.hot || is_focus) {
                    this.lock.events.push(UiEvent::AppInput { badge: bdg, slot_idx, kind: 3, flags: 0, x: cx_px, y: cy_px, key_code: 0, ch: 0 });
                }
                if io.hot && (io.wheel.x.abs() > 0.001 || io.wheel.y.abs() > 0.001) {
                    this.lock.events.push(UiEvent::AppInput { badge: bdg, slot_idx, kind: 4, flags: 0, x: (io.wheel.x * 100.0) as i32, y: (io.wheel.y * 100.0) as i32, key_code: 0, ch: 0 });
                }
                if io.hot && w.remote.over_widget { over_widget = true; }
            }
            if hot { want_cursor = Some(cursor); w.last_cursor = cursor; }
            // titlebar drag / double-click zoom
            if hot && pressed && !over_widget && io.mouse.y >= 0.0 && io.mouse.y < DRAG_H && w.light_down.is_none() {
                if click_count >= 2 && dbl_max { zoom_req = Some(w.id); } else if click_count < 2 { start_drag = Some((w.id, Pt::new(io.mouse.x, io.mouse.y))); }
            }
            w.layer_ok = true; w.layer_dims = (lw, lh); w.layer_draws += 1;
            }
            // inactive veil (Golden Gate: active window is more distinct) is applied while compositing, not baked into the layer
            // ─ composite onto the screen ─
            let veil_dim = ((1.0 - w.focus.x.clamp(0.0, 1.0)) * if th.is_dark() { 34.0 } else { 14.0 } * dim_k) as u32;
            let wr = if max_edge { corner * (1.0 - w.zoom.x.clamp(0.0, 1.0)) } else { corner };
            let o = w.open.x;
            let fa = (o * 1.7).clamp(0.0, 1.0);
            let focus_t = w.focus.x.clamp(0.0, 1.0);
            let scr = &mut this.screen;
            if w.min.x > 0.002 {
                let tgt = this.dock.icon_center(w.kind, screen_r);
                scr.blit_genie(&w.layer, Rect::new(rx as f32, ry as f32, lw as f32, lh as f32), tgt, w.min.x.clamp(0.0, 1.0), 1.0 - 0.3 * w.min.x.clamp(0.0, 1.0));
            } else if (o - 1.0).abs() > 0.002 {
                let s = 0.86 + 0.14 * o;
                let dr = Rect::new(rect.cx() - rect.w * s * 0.5, rect.cy() - rect.h * s * 0.5 + (1.0 - o.min(1.0)) * 10.0, rect.w * s, rect.h * s);
                scr.fill_rrect(dr.offset(0.0, 6.0).inset(-4.0), wr + 4.0, th.shadow(0.14 * fa * shadow_k));
                scr.blit_scaled_fast(&w.layer, dr, wr * s, fa);
                scr.stroke_rrect(dr, wr * s, 1.0, th.pick(Color::rgba(0, 0, 0, 50), Color::rgba(255, 255, 255, 36)).fade(fa));
            } else {
                let full = Rect::new(rx as f32, ry as f32, lw as f32, lh as f32);
                let fbucket = if focus_t >= 0.99 { 2u64 } else if focus_t <= 0.01 { 0u64 } else { 1u64 };
                let skey = ((lw as u64) << 40) | ((lh as u64) << 20) | ((round(wr * 10.0) as u64) << 4) | ((dragging_this as u64) << 3) | fbucket;
                let blur_a = if dragging_this { 8.0 } else if fbucket == 2 { 38.0 } else if fbucket == 1 { 29.0 } else { 20.0 };
                if w.shadow_key != skey || w.shadow_a.is_none() || w.shadow_b.is_none() {
                    w.shadow_a = Some(crate::gfx::ShadowStamp::build(lw as f32, lh as f32, wr, blur_a));
                    w.shadow_b = Some(crate::gfx::ShadowStamp::build(lw as f32, lh as f32, wr, 3.0));
                    w.shadow_key = skey;
                }
                if drag_capture_id == Some(w.id) {
                    if fast_recomp { chain = w.out_chain; } else { chain = { this.chain_ctr += 1; this.chain_ctr }; w.out_chain = chain; }
                    continue;
                }
                if let Some(st) = w.shadow_a.as_ref() {
                    st.apply(scr, rx, ry + round(8.0 + 8.0 * focus_t) as i32, th.shadow((0.12 + 0.20 * focus_t) * shadow_k), true);
                }
                if !dragging_this {
                    if let Some(st) = w.shadow_b.as_ref() {
                        st.apply(scr, rx, ry + 2, th.shadow(0.12 * shadow_k.min(1.0)), true);
                    }
                }
                scr.blit_rounded_dim(&w.layer, rx, ry, wr, 255, veil_dim);
                if dragging_this {
                    let bcol = th.pick(Color::rgba(0, 0, 0, 56), Color::rgba(0, 0, 0, 120));
                    let ri = round(wr) as i32;
                    if lw > 2 * ri {
                        scr.fill_rect(Rect::new((rx + ri) as f32, ry as f32, (lw - 2 * ri) as f32, 1.0), Paint::Solid(bcol));
                        scr.fill_rect(Rect::new((rx + ri) as f32, (ry + lh - 1) as f32, (lw - 2 * ri) as f32, 1.0), Paint::Solid(bcol));
                    }
                } else {
                    scr.stroke_rrect(full, wr, 1.0, th.pick(Color::rgba(0, 0, 0, 56), Color::rgba(0, 0, 0, 120)));
                }
                // snapshot the finished composite (window + shadow over everything below) for reuse
                if this.mem != MemProfile::Low && w.open.settled() && w.min.settled() && w.focus.settled() && !w.closing {
                    let m = 64;
                    let bx = (rx - m).max(0); let by = (ry - m).max(0);
                    let bx2 = (rx + lw + m).min(scr.w); let by2 = (ry + lh + m).min(scr.h);
                    if bx2 > bx && by2 > by {
                        let (bw, bh) = (bx2 - bx, by2 - by);
                        w.snap.clear(); w.snap.reserve((bw * bh) as usize);
                        for y in 0..bh { let o = ((by + y) * scr.w + bx) as usize; w.snap.extend_from_slice(&scr.px[o..o + bw as usize]); }
                        w.snap_box = (bx, by, bw, bh); w.snap_ok = true;
                    }
                }
            }
            if fast_recomp { chain = w.out_chain; } else { chain = { this.chain_ctr += 1; this.chain_ctr }; w.out_chain = chain; }
        }
        if ws_moving { self.draw_ws_slide(max_r, screen_r, &th); }
        if let Some((id, off)) = start_drag {
            if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
                if w.zoomed {
                    let ratio = off.x / w.rect(max_r).w.max(1.0);
                    let r0 = w.restore;
                    w.zoomed = false; w.zoom.snap(0.0);
                    w.restore = Rect::new(mouse.x - ratio * r0.w, mouse.y - off.y, r0.w, r0.h);
                    self.drag = Drag::Move { id, off: Pt::new(ratio * r0.w, off.y), r0 };
                } else { let r0 = w.restore; self.drag = Drag::Move { id, off, r0 }; }
            }
        }
        if let Some(id) = zoom_req { self.set_zoom(id); }
        if let Some(i) = close_req { self.close_idx(i); }
        if let Some(i) = min_req { self.windows[i].minimized = true; self.windows[i].min.set(1.0); }
        self.windows.retain(|w| !(w.closing && w.open.x < 0.01));
        if matches!(self.drag, Drag::Move { .. }) { next_cursor = CursorShape::Arrow; }
        if let Some(c) = want_cursor { if edge == 0 && matches!(self.drag, Drag::None) { next_cursor = c; } }

        let t_c = self.now();
        let clock_fn = self.clock;
        let (mut prof_dock, mut prof_bar) = (0.0f32, 0.0f32);
        // ─── shell layers ───
        let menus = self.menus();
        let mut running: Vec<AppKind> = Vec::new();
        for w in self.windows.iter() { if !w.closing && !running.contains(&w.kind) { running.push(w.kind); } }
        let mut recents: Vec<AppKind> = Vec::new();
        if self.sys.dock_recents {
            for k in running.iter() { if !self.dock.is_pinned(*k) && *k != AppKind::About { recents.push(*k); } }
            let mut cand: Vec<(i64, AppKind)> = Vec::new();
            for a in self.sys.reg.apps.iter() { if let Some(k) = a.kind { if a.last_used > 0 && !self.dock.is_pinned(k) && !recents.contains(&k) && k != AppKind::About { cand.push((a.last_used, k)); } } }
            cand.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, k) in cand { if recents.len() >= 3 { break; } recents.push(k); }
            recents.truncate(4);
        }
        let mut io = io_base.clone();
        io.mouse = mouse; io.pressed = pressed; io.released = released; io.hot = true; io.wheel = wheel_g; io.focused = false;
        let mut cursor = CursorShape::Arrow;
        let mut over = false;
        let mut bar_event = BarEvent::None;
        // ── window tiling preview (drag a title bar to a screen edge) ──
        {
            self.snap_a.set(if self.snap_tgt.is_some() { 1.0 } else { 0.0 }); self.snap_a.update(dt);
            let a = saturate(self.snap_a.x);
            if let Some((r, _)) = self.snap_tgt {
                if a < 0.03 { self.snap_cur = r.inset(34.0); }
                let k = (dt * 15.0).min(1.0);
                self.snap_cur = self.snap_cur.lerp(&r, k);
            }
            if a > 0.004 {
                let rr = self.snap_cur;
                self.screen.fill_rrect(rr, 22.0, th.pick(Color::rgba(255, 255, 255, 70), Color::rgba(255, 255, 255, 40)).fade(a));
                self.screen.fill_rrect(rr, 22.0, th.accent().fade(0.14 * a));
                self.screen.stroke_rrect(rr, 22.0, 2.5, th.accent().fade(0.75 * a));
                self.screen.stroke_rrect(rr.inset(3.0), 19.0, 1.0, Color::rgba(255, 255, 255, 70).fade(a));
            }
        }
        // ── Overview / Alt+Tab data ──
        let mc_vis = self.mc.visible();
        let ov_wins: Vec<OvWin> = if mc_vis { self.windows.iter().filter(|w| !w.closing).map(|w| OvWin { id: w.id, kind: w.kind, title: String::from(w.kind.name()), rect: w.rect(max_r), minimized: w.minimized, has_layer: w.layer_ok, ws: w.ws }).collect() } else { Vec::new() };
        let ov_hits: Vec<Hit> = if mc_vis && !self.mc.query().is_empty() { self.spot.search(self.mc.query(), 6) } else { Vec::new() };
        let ov_running: Vec<AppKind> = if mc_vis { self.windows.iter().filter(|w| !w.closing).map(|w| w.kind).collect() } else { Vec::new() };
        let ov_ws_total = self.ws_total();
        let sw_items: Vec<SwItem> = if self.sw.visible() { self.windows.iter().rev().filter(|w| !w.closing).map(|w| SwItem { id: w.id, kind: w.kind, title: String::from(w.kind.name()) }).collect() } else { Vec::new() };
        let mut mc_act: Option<OvAct> = None;
        let mut sw_commit: Option<u32> = None;
        let mut ctx_act: Option<(u32, u32)> = None;
        let mut fly_pick: Option<SnapPick> = None;
        let mut assist_pick: Option<(u32, Rect)> = None;
        let snap_area_r = self.snap_area();
        let gap_v = self.sys.wm.gap;
        {
            let this = &mut *self;
            if mc_vis {
                let layers: Vec<&Canvas> = this.windows.iter().filter(|w| !w.closing).map(|w| &w.layer).collect();
                let bottom = bottom_inset();
                let pinned = this.dock.pinned.clone();
                let oin = OvIn { wins: &ov_wins, layers: &layers, cur_ws, ws_count: ov_ws_total, max_ws: MAX_WS, dynamic: this.sys.wm.ws_dynamic, all_ws: this.sys.wm.overview_all, sticky: STICKY,
                    pinned: &pinned, running: &ov_running, hits: &ov_hits, bottom };
                let mut oio = io.clone(); oio.keys = ov_keys.clone();
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &oio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                mc_act = this.mc.update_draw(&mut cx, screen_r, &this.wp, this.wp_idx, &oin);
            }
            // Dock (under the menubar so popups can overlap)
            let dock_hot = !blocked_vis && !menu_blocks && !in_cc && !(this.bar.is_open() && !in_dock);
            {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                let drag_busy = !matches!(this.drag, Drag::None);
                let dock_press = !drag_busy && (pressed || inp.left || inp.right);
                let td0 = clock_fn.map(|f| f()).unwrap_or(0.0);
                if !this.dock.try_idle_blit(cx.cv, inp.mouse, dock_press, dock_hot && !interacting, &running, &recents, cx.sys, this.dark.x, screen_r) {
                    this.dock.update_draw(&mut cx, &running, &recents, screen_r, dock_hot && !interacting);
                    this.dock.finish_idle_cache(cx.cv, inp.mouse, dock_press, dock_hot && !interacting, &running, &recents, cx.sys, this.dark.x, screen_r);
                }
                prof_dock = clock_fn.map(|f| f()).unwrap_or(0.0) - td0;
            }
            {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                let tb0 = clock_fn.map(|f| f()).unwrap_or(0.0);
                bar_event = this.bar.update_draw(&mut cx, screen_r, &menus, !blocked_vis && !interacting);
                prof_bar = clock_fn.map(|f| f()).unwrap_or(0.0) - tb0;
            }
            if let Some(cid) = drag_capture_id {
                let mut bg = Canvas::new(this.screen.w, this.screen.h);
                bg.px.copy_from_slice(&this.screen.px);
                this.drag_bg = Some(bg);
                this.drag_bg_id = cid;
                if let Some(w) = this.windows.iter_mut().find(|w| w.id == cid) {
                    let rect = w.rect(max_r);
                    let (lw, lh) = (round(rect.w) as i32, round(rect.h) as i32);
                    let (rx, ry) = (round(rect.x) as i32, round(rect.y) as i32);
                    let wr = if max_edge { corner * (1.0 - w.zoom.x.clamp(0.0, 1.0)) } else { corner };
                    let focus_t = w.focus.x.clamp(0.0, 1.0);
                    if let Some(st) = w.shadow_a.as_ref() {
                        st.apply(&mut this.screen, rx, ry + round(8.0 + 8.0 * focus_t) as i32, th.shadow((0.12 + 0.20 * focus_t) * shadow_k), true);
                    }
                    this.screen.blit_rounded_dim(&w.layer, rx, ry, wr, 255, 0);
                    let bcol = th.pick(Color::rgba(0, 0, 0, 56), Color::rgba(0, 0, 0, 120));
                    let ri = round(wr) as i32;
                    if lw > 2 * ri {
                        this.screen.fill_rect(Rect::new((rx + ri) as f32, ry as f32, (lw - 2 * ri) as f32, 1.0), Paint::Solid(bcol));
                        this.screen.fill_rect(Rect::new((rx + ri) as f32, (ry + lh - 1) as f32, (lw - 2 * ri) as f32, 1.0), Paint::Solid(bcol));
                    }
                    this.drag_box = IRect::new(rx - 16, ry - 16, rx + lw + 16, ry + lh + 32).intersect(&this.screen.bounds());
                }
            }
            {
                let mut cio = io.clone(); cio.hot = !blocked_vis;
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &cio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.cc.update_draw(&mut cx, screen_r);
            }
            if this.nc.visible() {
                let mut nio = io.clone(); nio.hot = !blocked_vis;
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &nio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.nc.update_draw(&mut cx, screen_r);
            }
            if this.sys.wm.snap_layouts || this.snap_fly.visible() {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                fly_pick = this.snap_fly.update_draw(&mut cx, screen_r, fly_hover, snap_area_r, gap_v);
            }
            if this.assist.visible() {
                let aw: Vec<AssistWin> = this.windows.iter().filter(|w| !w.closing && !w.minimized && (w.ws == STICKY || w.ws as usize == cur_ws)).map(|w| AssistWin { id: w.id, kind: w.kind, title: String::from(w.kind.name()), layer: if w.layer_ok { Some(&w.layer) } else { None }, rect: w.rect(max_r) }).collect();
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                assist_pick = this.assist.update_draw(&mut cx, screen_r, &aw);
            }
            if this.widgets.visible() {
                let mut wio = io.clone(); wio.keys = wd_keys.clone(); wio.focused = true;
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &wio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.widgets.update_draw(&mut cx, screen_r);
            }
            if this.dm.visible() {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.dm.update_draw(&mut cx);
            }
            if this.ctx.visible() {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                ctx_act = this.ctx.update_draw(&mut cx);
            }
            if this.sw.visible() || !sw_keys.is_empty() {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                sw_commit = this.sw.update_draw(&mut cx, screen_r, &sw_items, inp.alt, &sw_keys);
            }
            {
                let cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                let mut sio = io.clone(); sio.keys = keys.clone();
                let mut cx2 = Ctx { cv: cx.cv, fonts: cx.fonts, scratch: cx.scratch, th: cx.th, io: &sio, anims: cx.anims, sys: cx.sys, cmds: cx.cmds, bounds: screen_r, cursor: cx.cursor, over_widget: cx.over_widget };
                this.spot.update_draw(&mut cx2, screen_r);
            }
            {
                let mut lio = io.clone(); lio.keys = keys.clone();
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &lio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.lp.update_draw(&mut cx, screen_r);
            }
            {
                let mut pio = io.clone(); pio.keys = keys.clone();
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &pio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.pp.update_draw(&mut cx, screen_r);
            }
            if this.auth.visible() {
                let mut aio = io.clone(); aio.keys = keys.clone(); aio.focused = true;
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &aio, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.auth.update_draw(&mut cx, screen_r);
            }
            {
                let mut cx = Ctx { cv: &mut this.screen, fonts: &mut this.fonts, scratch: &mut this.scratch, th: &th, io: &io, anims: &mut this.anims, sys: &mut this.sys, cmds: &mut this.cmds,
                    bounds: screen_r, cursor: &mut cursor, over_widget: &mut over };
                this.toasts.update_draw(&mut cx, screen_r);
            }
            if this.sys.dev_mode {
                let bw = 360.0;
                let br = Rect::new(screen_r.cx() - bw * 0.5, bar_h() + 4.0, bw, 22.0);
                this.screen.fill_rrect(br, 11.0, Color::hex(0xD97706).fade(0.92));
                this.fonts.draw_in(&mut this.screen, br, "DEVELOPER MODE — UNSIGNED APPS PERMITTED", 11.0, Weight::Bold, Color::WHITE, Align::Center);
            }
            if let Some((p_badge, perm_id, app_label)) = this.sys.sys_perm_modal.clone() {
                let mw = 380.0; let mh = 156.0;
                let mr = Rect::new(screen_r.cx() - mw * 0.5, screen_r.cy() - mh * 0.5, mw, mh);
                this.screen.fill_rect(screen_r, Color::rgba(0, 0, 0, 120));
                this.screen.fill_rrect(mr, 16.0, Color::rgb(30, 41, 59));
                this.screen.stroke_rrect(mr, 16.0, 1.5, Color::hex(0x38BDF8));
                this.fonts.draw_in(&mut this.screen, Rect::new(mr.x + 20.0, mr.y + 18.0, mw - 40.0, 26.0), "Permission Request (seL4 RefMon)", 14.5, Weight::Bold, Color::WHITE, Align::Left);
                let p_name = match perm_id { 1 => "KashFS Own Zone", 2 => "Network Host (gateway-pd)", 3 => "USB Mass Storage", 4 => "Camera", 5 => "Microphone", 6 => "Storage Picker", _ => "Device" };
                let body = format!("\"{}\" requests \"{}\" access.", app_label, p_name);
                this.fonts.draw_in(&mut this.screen, Rect::new(mr.x + 20.0, mr.y + 52.0, mw - 40.0, 36.0), &body, 12.5, Weight::Medium, Color::rgba(226, 232, 240, 230), Align::Left);
                let deny_r = Rect::new(mr.x + 24.0, mr.bottom() - 48.0, 150.0, 32.0);
                let allow_r = Rect::new(mr.right() - 174.0, mr.bottom() - 48.0, 150.0, 32.0);
                this.screen.fill_rrect(deny_r, 8.0, Color::rgb(71, 85, 105));
                this.fonts.draw_in(&mut this.screen, deny_r, "Deny", 13.0, Weight::Semibold, Color::WHITE, Align::Center);
                this.screen.fill_rrect(allow_r, 8.0, Color::hex(0x2563EB));
                this.fonts.draw_in(&mut this.screen, allow_r, "Allow", 13.0, Weight::Semibold, Color::WHITE, Align::Center);
                if released {
                    if allow_r.contains(mouse.x, mouse.y) {
                        this.sys.sys_perm_modal = None;
                        this.lock.events.push(UiEvent::AppPermDecision { badge: p_badge, perm_id, allow: true });
                    } else if deny_r.contains(mouse.x, mouse.y) {
                        this.sys.sys_perm_modal = None;
                        this.lock.events.push(UiEvent::AppPermDecision { badge: p_badge, perm_id, allow: false });
                    }
                }
            } else if let Some((s_badge, slot_id)) = this.sys.share_picker_modal {
                let mw = 400.0; let mh = 178.0;
                let mr = Rect::new(screen_r.cx() - mw * 0.5, screen_r.cy() - mh * 0.5, mw, mh);
                this.screen.fill_rect(screen_r, Color::rgba(0, 0, 0, 120));
                this.screen.fill_rrect(mr, 16.0, Color::rgb(30, 41, 59));
                this.screen.stroke_rrect(mr, 16.0, 1.5, Color::hex(0x30D158));
                this.fonts.draw_in(&mut this.screen, Rect::new(mr.x + 20.0, mr.y + 16.0, mw - 40.0, 26.0), "System Share Sheet (refmon cross-zone copy)", 14.0, Weight::Bold, Color::WHITE, Align::Left);
                this.fonts.draw_in(&mut this.screen, Rect::new(mr.x + 20.0, mr.y + 46.0, mw - 40.0, 24.0), "Choose destination encrypted zone:", 12.5, Weight::Medium, Color::rgba(203, 213, 225, 220), Align::Left);
                let targets = [(11usize, "Files (/personal)"), (15usize, "Notes (/notes)"), (17usize, "Photos (/photos)")];
                for (idx, (db, lbl)) in targets.iter().enumerate() {
                    let br = Rect::new(mr.x + 20.0 + idx as f32 * 122.0, mr.y + 82.0, 114.0, 34.0);
                    this.screen.fill_rrect(br, 8.0, Color::hex(0x0A84FF));
                    this.fonts.draw_in(&mut this.screen, br, lbl, 11.5, Weight::Semibold, Color::WHITE, Align::Center);
                    if released && br.contains(mouse.x, mouse.y) {
                        this.sys.share_picker_modal = None;
                        this.lock.events.push(UiEvent::AppShareDecision { src_badge: s_badge, dst_badge: *db, slot: slot_id });
                    }
                }
                let can_r = Rect::new(mr.cx() - 60.0, mr.bottom() - 42.0, 120.0, 28.0);
                this.screen.fill_rrect(can_r, 8.0, Color::rgb(71, 85, 105));
                this.fonts.draw_in(&mut this.screen, can_r, "Cancel", 12.0, Weight::Medium, Color::WHITE, Align::Center);
                if released && can_r.contains(mouse.x, mouse.y) {
                    this.sys.share_picker_modal = None;
                }
            }
        }
        if let Some(a) = mc_act {
            match a {
                OvAct::Focus(id) => self.activate(id),
                OvAct::Close(id) => { if let Some(i) = self.windows.iter().position(|w| w.id == id) { self.close_idx(i); } }
                OvAct::SwitchWs(n) => self.switch_ws(n),
                OvAct::NewWs => self.cmds.push(Cmd::NewWorkspace),
                OvAct::RemoveWs(k) => self.remove_ws(k),
                OvAct::MoveWin(id, ws) => self.move_window_ws(id, ws),
            }
        }
        if let Some(id) = sw_commit { self.activate(id); }
        if let Some(p) = fly_pick {
            self.snap_window_rect(p.win, p.rect);
            if self.sys.wm.snap_assist {
                let zones: Vec<Rect> = wm::layout_rects(p.layout, snap_area_r, gap_v).into_iter().enumerate().filter(|(i, _)| *i != p.zone).map(|(_, r)| r).collect();
                let others = self.windows.iter().any(|w| !w.closing && !w.minimized && w.id != p.win && self.visible_on(w));
                if others { self.assist.start(zones, &[p.win]); }
            }
        }
        if let Some((id, rect)) = assist_pick { self.snap_window_rect(id, rect); }
        if let Some((id, tag)) = ctx_act { self.run_window_tag(id, tag); }
        // Retain clean pre-OSD / pre-lock desktop scene for ws_osd_only & unlock_only fast paths
        if self.mem != MemProfile::Low && matches!(self.drag, Drag::None) && self.boot >= 1.8 && self.power.x <= 0.003 && self.sys.brightness >= 0.995 && !self.sys.night_shift {
            if self.scene.w != self.screen.w || self.scene.h != self.screen.h { self.scene.resize(self.screen.w, self.screen.h); }
            self.scene.px.copy_from_slice(&self.screen.px);
            self.scene_valid = true;
        }
        self.draw_ws_osd(screen_r, &th);
        self.draw_hud(screen_r, &th);
        match bar_event {
            BarEvent::Action(a) => match a {
                Action::Cmd(c) => self.cmds.push(c),
                Action::ToggleDark => { self.sys.appearance = if self.th.is_dark() { Appearance::Light } else { Appearance::Dark }; }
                Action::AppCmd(name) => {
                    if name == "__new" { if let Some(i) = self.focused_idx() { let k = self.windows[i].kind; if k == AppKind::Files || k == AppKind::Browser { self.spawn(k, None); } } }
                }
                Action::None => {}
            },
            BarEvent::ControlCenter => { self.nc.close(); self.cc.open = !self.cc.open; }
            BarEvent::Notifications => { self.cc.open = false; self.nc.toggle(); }
            BarEvent::Spotlight => self.spot.toggle(),
            BarEvent::None => {}
        }
        self.process_cmds();
        if self.lock.visible() { self.draw_lock_overlay(inp, dt); }
        let t_d = self.now();

        // ─── post: brightness / night shift ───
        let bright = self.sys.brightness.clamp(0.2, 1.0);
        if bright < 0.995 || self.sys.night_shift {
            let dimq = (bright * 256.0) as u32;
            let night = self.sys.night_shift;
            for p in self.screen.px.iter_mut() {
                let (mut r, mut g, mut b) = ((*p >> 16) & 255, (*p >> 8) & 255, *p & 255);
                if night { g = g * 245 / 256; b = b * 205 / 256; }
                r = r * dimq >> 8; g = g * dimq >> 8; b = b * dimq >> 8;
                *p = (r << 16) | (g << 8) | b;
            }
        }
        // ─── boot / power overlays ───
        let boot_alpha = if self.boot < 1.1 { 1.0 } else { (1.0 - (self.boot - 1.1) / 0.7).clamp(0.0, 1.0) };
        if boot_alpha > 0.002 {
            let a = (boot_alpha * 255.0) as u8;
            self.screen.fill_rect(screen_r, Color::rgba(0, 0, 0, a));
            let c = screen_r.center();
            let pop = ease_out_cubic((self.boot / 0.6).min(1.0));
            let sz = 84.0 * (0.8 + 0.2 * pop);
            let dest = Rect::new(c.x - sz * 0.5, c.y - sz * 0.5 - 18.0, sz, sz);
            crate::icons::draw_kash_aperture_anim(&mut self.screen, dest, boot_alpha * pop, 0.0, 1.0, 1.0, 1.0, 1.0, None);
            let bw = 180.0; let prog = (self.boot / 1.0).min(1.0);
            self.screen.fill_rrect(Rect::new(c.x - bw * 0.5, c.y + 52.0, bw, 4.0), 2.0, Color::rgba(255, 255, 255, (50.0 * boot_alpha) as u8));
            self.screen.fill_rrect(Rect::new(c.x - bw * 0.5, c.y + 52.0, bw * prog, 4.0), 2.0, Color::rgba(255, 255, 255, (230.0 * boot_alpha) as u8));
        }
        if self.power.x > 0.003 {
            let a = (self.power.x.clamp(0.0, 1.0) * 255.0) as u8;
            self.screen.fill_rect(screen_r, Color::rgba(0, 0, 0, a));
            let c = screen_r.center();
            let s = self.power.x.clamp(0.0, 1.0);
            let dest = Rect::new(c.x - 36.0, c.y - 36.0, 72.0, 72.0);
            crate::icons::draw_kash_aperture_anim(&mut self.screen, dest, s, 0.0, 1.0, 1.0, 1.0, 1.0, None);
            self.fonts.draw_in(&mut self.screen, Rect::new(c.x - 200.0, c.y + 50.0, 400.0, 24.0), "Shutting down…", 14.0, Weight::Medium, Color::rgba(255, 255, 255, (200.0 * s) as u8), Align::Center);
        }
        let t_e = self.now();
        self.prof = [t_b - t_a, t_c - t_b, t_d - t_c, t_e - t_d, prof_dock, prof_bar, 0.0, 0.0];
        // ─── retain the finished scene (everything except the cursor sprite) ───
        if self.mem != MemProfile::Low && matches!(self.drag, Drag::None) && boot_alpha <= 0.0 && self.power.x <= 0.003 && !self.lock.visible() {
            if self.ws_osd <= 0.0 && self.hud_t <= 0.0 && (self.sys.brightness < 0.995 || self.sys.night_shift) {
                if self.scene.w != self.screen.w || self.scene.h != self.screen.h { self.scene.resize(self.screen.w, self.screen.h); }
                self.scene.px.copy_from_slice(&self.screen.px);
                self.scene_valid = true;
            }
        } else if !self.lock.visible() {
            self.scene_valid = false;
        }
        self.stats_full += 1;
        self.cfg_dirty = false;
        self.windows_force_dirty = false;
        // ─── cursor (always last, exact position) ───
        self.cursor_shape = next_cursor;
        if boot_alpha < 0.98 {
            draw_cursor(&mut self.screen, mouse.x, mouse.y, self.cursor_shape, self.cur_scale.x);
            let cs_i = (44.0 * self.cur_scale.x) as i32;
            let (cx_i, cy_i) = (round(mouse.x) as i32, round(mouse.y) as i32);
            self.cursor_box = IRect::new(cx_i - 8, cy_i - 8, cx_i + cs_i, cy_i + cs_i).intersect(&self.screen.bounds());
        } else {
            self.cursor_box = IRect::new(0, 0, 0, 0);
        }
        self.lock_scene_valid = false;
        self.desktop_cursor_cached = self.scene_valid && boot_alpha < 0.98;
        let _ = (&mut self.time, over, cursor);
    }
}
