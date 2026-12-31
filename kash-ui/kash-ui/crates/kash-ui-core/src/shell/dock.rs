//! The Dock: floating glass pills — apps (pinned + recents), a folders pill (Documents · Pictures · Downloads · Trash) and the All Files
//! lock pill — all on one baseline, with right-click menus, spring-driven magnification, bounce, tooltips and folder stacks.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::{Canvas, Paint, ShadowStamp};
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

pub const DEFAULT_PINNED: [AppKind; 9] = [
    AppKind::Terminal,
    AppKind::Files,
    AppKind::Settings,
    AppKind::Browser,
    AppKind::Notes,
    AppKind::Calculator,
    AppKind::Photos,
    AppKind::ActivityMonitor,
    AppKind::About,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item { Launchpad, App(AppKind), FirefoxVm, Downloads, Trash, Docs, Pics, AllFiles }
impl Item {
    fn id(self) -> u32 { match self { Item::Launchpad => 100, Item::App(k) => k as u32, Item::FirefoxVm => 106, Item::Downloads => 101, Item::Trash => 102, Item::Docs => 103, Item::Pics => 104, Item::AllFiles => 105 } }
    fn name(self) -> &'static str { match self { Item::Launchpad => "Launchpad", Item::App(k) => k.name(), Item::FirefoxVm => "Firefox ESR [VM]", Item::Downloads => "Downloads", Item::Trash => "Trash", Item::Docs => "Documents", Item::Pics => "Pictures", Item::AllFiles => "All Files" } }
    /// a folder whose contents open as a stack above the Dock
    fn is_stack(self) -> bool { matches!(self, Item::Downloads | Item::Docs | Item::Pics) }
    fn folder(self) -> &'static str { match self { Item::Docs => "Documents", Item::Pics => "Pictures", _ => "Downloads" } }
}

/// Fisheye curve: scale of an icon `d` icon-widths away from the pointer. `maxs` = peak scale, `spread` 0..1 = how many neighbours swell with it.
pub fn zoom_scale(d: f32, maxs: f32, spread: f32) -> f32 { 1.0 + (maxs - 1.0) * exp(-d * d * zoom_k(spread)) }
/// Gaussian tightness for a spread setting (0.5 = the stock 0.62; every 0.33 of spread halves/doubles it).
pub fn zoom_k(spread: f32) -> f32 { 0.62 * exp((0.5 - spread.clamp(0.0, 1.0)) * 2.0794) }
/// Peak icon scale for the "Magnification amount" slider (1.25× … 2.4×).
pub fn zoom_peak(amount: f32) -> f32 { 1.25 + 1.15 * amount.clamp(0.0, 1.0) }

pub use crate::icons::glass_finish;

fn pix_bounds(cv: &Canvas, r: Rect) -> (i32, i32, i32, i32) {
    (((floor(r.x) as i32) - 1).max(0), ((floor(r.y) as i32) - 1).max(0), ((ceil(r.right()) as i32) + 1).min(cv.w), ((ceil(r.bottom()) as i32) + 1).min(cv.h))
}

/// Seconds a launch bounce lasts.
const HOP_TOTAL: f32 = 1.05;
/// Height (px) of the launch bounce `t` seconds after it starts: three ballistic hops, each lower and shorter than the last
/// (parabolas — gravity makes a hop's duration proportional to √height — with an instant rebound at every landing, like a real bouncing icon).
fn hop_height(t: f32, h0: f32) -> f32 {
    const HOPS: [(f32, f32); 3] = [(0.46, 1.0), (0.34, 0.55), (0.25, 0.28)];
    let mut t0 = 0.0;
    for (dur, k) in HOPS { if t < t0 + dur { let u = (t - t0) / dur; return 4.0 * h0 * k * u * (1.0 - u); } t0 += dur; }
    0.0
}

/// Rim of a Dock glass pill (drawn over the glass): a dark hairline just outside so it lifts off any wallpaper, a gradient inner rim light (bright top edge,
/// quiet middle, soft catch-light along the bottom), a second faint line one pixel in for optical thickness, and a soft sheen over the upper half.
fn pill_rim(cv: &mut Canvas, r: Rect, rad: f32, dark: bool, k: f32) {
    let rr = rad.min(r.w * 0.5).min(r.h * 0.5);
    let w = |a: u8| Color::rgba(255, 255, 255, a).fade(k);
    cv.stroke_rrect(r.inset(-1.0), rr + 1.0, 1.0, Color::rgba(0, 0, 0, if dark { 52 } else { 30 }).fade(k));
    cv.push_clip(Rect::new(r.x, r.y, r.w, r.h * 0.5 + 1.0));
    cv.fill_rrect(r, rr, Paint::VGrad { y0: r.y, y1: r.y + r.h * 0.5, c0: w(if dark { 20 } else { 44 }), c1: w(0) });
    cv.pop_clip();
    let (t, m, b) = if dark { (130u8, 20u8, 66u8) } else { (210, 44, 120) };
    cv.stroke_rrect_p(r, rr, 1.0, Paint::VGrad3 { y0: r.y, y1: r.bottom(), c0: w(t), c1: w(m), c2: w(b) });
    cv.stroke_rrect(r.inset(1.0), (rr - 1.0).max(0.0), 1.0, w(if dark { 10 } else { 26 }));
}

struct Slot { id: u32, scale: Spring, hop: f32, press: Spring, grow: Spring, off: Spring, ind: Spring, ind_seen: bool }

#[derive(Clone, PartialEq)]
enum Act { Keep(AppKind), Unkeep(AppKind), Open(AppKind), Quit(AppKind), Show(&'static str), Perms(String), Launchpad, FirefoxVm, DlOpen, DlView(usize), DlClear, TrashOpen, TrashEmpty, FolderOpen(&'static str), AfOpen, AfLock }
struct Row { label: String, act: Option<Act>, check: bool, sep: bool, danger: bool }
impl Row {
    fn head(s: &str) -> Row { Row { label: String::from(s), act: None, check: false, sep: false, danger: false } }
    fn act(s: &str, a: Act) -> Row { Row { label: String::from(s), act: Some(a), check: false, sep: false, danger: false } }
    fn chk(s: &str, a: Act, on: bool) -> Row { Row { label: String::from(s), act: Some(a), check: on, sep: false, danger: false } }
    fn bad(s: &str, a: Act) -> Row { Row { label: String::from(s), act: Some(a), check: false, sep: false, danger: true } }
    fn sep() -> Row { Row { label: String::new(), act: None, check: false, sep: true, danger: false } }
    fn h(&self) -> f32 { if self.sep { 11.0 } else if self.act.is_none() { 30.0 } else { 30.0 } }
}
struct Menu { id: u32, rows: Vec<Row>, t: Spring, open: bool, ax: f32, press: Option<usize>, rect: Rect }

struct Entry { name: String, kind: FileKind, size: u64, date: String, prog: Option<f32>, path: Option<String> }

pub struct Dock {
    slots: Vec<Slot>,
    inited: bool,
    hide: Spring,
    pub rect: Rect,
    pub icons: Vec<(u32, Rect)>,
    tip_t: Spring,
    tip_id: u32,
    tip_xs: Spring,
    tip_ws: Spring,
    pressed: Option<u32>,
    pub active: bool,
    pub pinned: Vec<AppKind>,
    menu: Option<Menu>,
    stack: Spring,
    /// which folder stack is open (item id)
    stack_of: Option<u32>,
    stack_last: u32,
    stack_hover: Option<usize>,
    popup: Rect,
    /// every glass pill (apps · folders · All Files), left to right
    pub pills: Vec<Rect>,
    /// pinned app being dragged (reorder / drag out to remove) and the press that may become a drag
    drag: Option<AppKind>,
    drag_arm: Option<(AppKind, f32, f32)>,
    drag_rm: bool,
    drag_t: Spring,
    /// last frame's item order and x (FLIP: neighbours glide to their new places after a reorder)
    last_ids: Vec<u32>,
    last_x: Vec<(u32, f32)>,
    /// "poof" where a removed icon was dropped: x, y, progress 0..1
    poof: Option<(f32, f32, f32)>,
    scratch: Vec<u32>,
    pill_stamps: alloc::collections::BTreeMap<(i32, i32, i32, i32), [ShadowStamp; 2]>,
    icon_stamps: alloc::collections::BTreeMap<(i32, i32), ShadowStamp>,
    pill_glass: alloc::collections::BTreeMap<(i32, i32, i32, i32, u64), Canvas>,
    pill_strip_glass: Canvas,
    pill_strip_rect: IRect,
    pill_strip_sig: u64,
    idle_cache: Canvas,
    idle_box: IRect,
    idle_bg_sig: u64,
    pending_bg_sig: u64,
    pending_bg_valid: bool,
    idle_state_sig: u64,
    idle_cool: u8,
    pub cards_cache: Canvas,
    pub cards_box: IRect,
    pub cards_sig: u64,
}

fn fmt_size(b: u64) -> String {
    if b == 0 { return String::from("--"); }
    if b < 1_000_000 { format!("{:.0} KB", b as f32 / 1000.0) } else if b < 1_000_000_000 { format!("{:.1} MB", b as f32 / 1e6) } else { format!("{:.2} GB", b as f32 / 1e9) }
}

impl Dock {
    pub fn new() -> Dock {
        Dock { slots: Vec::new(), inited: false, hide: Spring::new(0.0, 0.4, 0.9), rect: Rect::ZERO, icons: Vec::new(), tip_t: Spring::new(0.0, 0.16, 1.0), tip_id: 0, tip_xs: Spring::new(0.0, 0.13, 1.0), tip_ws: Spring::new(0.0, 0.13, 1.0),
            pressed: None, active: false, pinned: DEFAULT_PINNED.to_vec(), menu: None, stack: Spring::new(0.0, 0.34, 0.8), stack_of: None, stack_last: 101, stack_hover: None, popup: Rect::ZERO, pills: Vec::new(),
            drag: None, drag_arm: None, drag_rm: false, drag_t: Spring::new(0.0, 0.2, 0.8), last_ids: Vec::new(), last_x: Vec::new(), poof: None, scratch: Vec::new(),
            pill_stamps: alloc::collections::BTreeMap::new(), icon_stamps: alloc::collections::BTreeMap::new(),
            pill_glass: alloc::collections::BTreeMap::new(),
            pill_strip_glass: Canvas::new(1, 1), pill_strip_rect: IRect::new(0, 0, 0, 0), pill_strip_sig: 0,
            idle_cache: Canvas::new(1, 1), idle_box: IRect::new(0, 0, 0, 0), idle_bg_sig: 0, pending_bg_sig: 0, pending_bg_valid: false, idle_state_sig: 0, idle_cool: 0,
            cards_cache: Canvas::new(1, 1), cards_box: IRect::new(0, 0, 0, 0), cards_sig: 0 }
    }

    pub fn busy(&self) -> bool {
        self.hide.x.abs() > 0.0005 && !self.hide.settled() || !self.tip_t.settled() || !self.tip_xs.settled() || !self.tip_ws.settled() || !self.stack.settled() || self.drag.is_some() || self.poof.is_some() || !self.drag_t.settled()
            || self.menu.as_ref().map(|m| !m.t.settled()).unwrap_or(false)
            || self.slots.iter().any(|s| !s.scale.settled() || s.hop >= 0.0 || !s.press.settled() || !s.grow.settled() || !s.off.settled() || !s.ind.settled())
    }
    pub fn dbg(&self) -> alloc::string::String {
        use alloc::format;
        let mut o = alloc::string::String::new();
        if !self.tip_t.settled() { o.push_str("tip "); } if !self.stack.settled() { o.push_str("stack "); }
        if self.hide.x.abs() > 0.0005 && !self.hide.settled() { o.push_str("hide "); }
        for (i, s) in self.slots.iter().enumerate() { for (n, sp) in [("scale", &s.scale), ("press", &s.press), ("grow", &s.grow)] { if !sp.settled() { o.push_str(&format!("s{}.{}={:.3}/{:.3} ", i, n, sp.x, sp.target)); } } }
        o
    }

    fn dock_sigs(
        cv: &Canvas,
        bx: IRect,
        pinned: &[AppKind],
        running: &[AppKind],
        recents: &[AppKind],
        sys: &SysState,
        dark_t: f32,
        screen: Rect,
    ) -> (u64, u64) {
        let mut bg = 0x517c_c1b7_2722_0a95u64;
        if !bx.is_empty() {
            let b = bx.intersect(&cv.bounds());
            let sx = ((b.w()) / 12).max(1);
            let sy = ((b.h()) / 6).max(1);
            let mut y = b.y0;
            while y < b.y1 {
                let row = (y * cv.w) as usize;
                let mut x = b.x0;
                while x < b.x1 {
                    bg = bg.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (cv.px[row + x as usize] as u64);
                    x += sx;
                }
                y += sy;
            }
        }
        let mut st = (screen.w as u64) << 32 | (screen.h as u64);
        st ^= ((sys.access.unlocked as u64) << 40)
            ^ ((sys.dock_autohide as u64) << 43)
            ^ ((sys.dock_glass as u64) << 48);
        let geo = sys.dock_geom();
        st = st.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (dark_t.to_bits() as u64);
        st = st.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (sys.dock_size.to_bits() as u64);
        st = st.wrapping_mul(0x94D0_49BB_1331_11EB) ^ (geo.base.to_bits() as u64);
        st = st.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (sys.dock_shadow.to_bits() as u64);
        for k in pinned.iter() { st = st.wrapping_mul(131) ^ (*k as u64 + 1); }
        st ^= 0xA5A5_5A5A;
        for k in running.iter() { st = st.wrapping_mul(257) ^ (*k as u64 + 17); }
        st ^= 0x5A5A_A5A5;
        for k in recents.iter() { st = st.wrapping_mul(521) ^ (*k as u64 + 33); }
        (bg, st)
    }

    pub fn try_idle_blit(
        &mut self,
        cv: &mut Canvas,
        m: Pt,
        pressed: bool,
        hot: bool,
        running: &[AppKind],
        recents: &[AppKind],
        sys: &SysState,
        dark_t: f32,
        screen: Rect,
    ) -> bool {
        let near_dock = hot && (m.y >= screen.bottom() - 140.0 || self.rect.inset(-40.0).contains(m.x, m.y));
        if !near_dock && !self.active && self.menu.is_none() && self.stack_of.is_none() && self.drag.is_none() && self.poof.is_none() {
            if (self.hide.x - self.hide.target).abs() < 0.04 { self.hide.snap(self.hide.target); }
            if (self.tip_t.x - self.tip_t.target).abs() < 0.04 { self.tip_t.snap(self.tip_t.target); self.tip_xs.snap(self.tip_xs.target); self.tip_ws.snap(self.tip_ws.target); }
            if (self.stack.x - self.stack.target).abs() < 0.04 { self.stack.snap(self.stack.target); }
            if (self.drag_t.x - self.drag_t.target).abs() < 0.04 { self.drag_t.snap(self.drag_t.target); }
            for s in self.slots.iter_mut() {
                if (s.scale.x - s.scale.target).abs() < 0.04 { s.scale.snap(s.scale.target); }
                if (s.press.x - s.press.target).abs() < 0.04 { s.press.snap(s.press.target); }
                if (s.grow.x - s.grow.target).abs() < 0.04 { s.grow.snap(s.grow.target); }
                if (s.off.x - s.off.target).abs() < 0.5 { s.off.snap(s.off.target); }
                if (s.ind.x - s.ind.target).abs() < 0.15 { s.ind.snap(s.ind.target); }
            }
        }
        if near_dock || (near_dock && pressed) || self.busy() || self.active || !self.inited
            || self.menu.is_some() || self.stack_of.is_some() || self.drag.is_some()
            || self.drag_arm.is_some() || self.poof.is_some() || sys.dock_autohide
        {
            if near_dock || self.active || self.menu.is_some() || self.stack_of.is_some() || self.drag.is_some() || self.poof.is_some() {
                self.idle_cool = 2;
            }
            self.pending_bg_valid = false;
            return false;
        }
        if !self.idle_box.is_empty() {
            let (bg, st) = Self::dock_sigs(cv, self.idle_box, &self.pinned, running, recents, sys, dark_t, screen);
            if self.idle_cool == 0 && self.idle_cache.w > 1 && bg == self.idle_bg_sig && st == self.idle_state_sig {
                cv.blit_opaque(&self.idle_cache, self.idle_box.x0, self.idle_box.y0);
                return true;
            }
            self.pending_bg_sig = bg;
            self.pending_bg_valid = true;
        } else {
            self.pending_bg_valid = false;
        }
        false
    }

    pub fn finish_idle_cache(
        &mut self,
        cv: &Canvas,
        m: Pt,
        pressed: bool,
        hot: bool,
        running: &[AppKind],
        recents: &[AppKind],
        sys: &SysState,
        dark_t: f32,
        screen: Rect,
    ) {
        let near_dock = hot && (m.y >= screen.bottom() - 140.0 || self.rect.inset(-40.0).contains(m.x, m.y));
        if !near_dock && !self.active && self.menu.is_none() && self.stack_of.is_none() && self.drag.is_none() && self.poof.is_none() {
            if (self.hide.x - self.hide.target).abs() < 0.04 { self.hide.snap(self.hide.target); }
            if (self.tip_t.x - self.tip_t.target).abs() < 0.04 { self.tip_t.snap(self.tip_t.target); self.tip_xs.snap(self.tip_xs.target); self.tip_ws.snap(self.tip_ws.target); }
            if (self.stack.x - self.stack.target).abs() < 0.04 { self.stack.snap(self.stack.target); }
            if (self.drag_t.x - self.drag_t.target).abs() < 0.04 { self.drag_t.snap(self.drag_t.target); }
            for s in self.slots.iter_mut() {
                if (s.scale.x - s.scale.target).abs() < 0.04 { s.scale.snap(s.scale.target); }
                if (s.press.x - s.press.target).abs() < 0.04 { s.press.snap(s.press.target); }
                if (s.grow.x - s.grow.target).abs() < 0.04 { s.grow.snap(s.grow.target); }
                if (s.off.x - s.off.target).abs() < 0.5 { s.off.snap(s.off.target); }
                if (s.ind.x - s.ind.target).abs() < 0.15 { s.ind.snap(s.ind.target); }
            }
        }
        if near_dock || (near_dock && pressed) || self.busy() || self.active || !self.inited
            || self.menu.is_some() || self.stack_of.is_some() || self.drag.is_some()
            || self.drag_arm.is_some() || self.poof.is_some() || sys.dock_autohide || self.pills.is_empty()
        {
            if near_dock || self.active || self.menu.is_some() || self.stack_of.is_some() || self.drag.is_some() || self.poof.is_some() {
                self.idle_cool = 2;
            }
            return;
        }
        if self.idle_cool > 0 {
            self.idle_cool -= 1;
            return;
        }
        let mut r = self.pills[0];
        for p in self.pills.iter().skip(1) {
            if p.w > 1.0 && p.h > 1.0 { r = r.union(p); }
        }
        for (_, ir) in self.icons.iter() { r = r.union(ir); }
        let bx = IRect::from_rect_outer(&r.inset(-42.0)).intersect(&cv.bounds());
        if bx.is_empty() { return; }
        let old_box = self.idle_box;
        self.idle_box = bx;
        if self.pending_bg_valid && bx == old_box {
            cv.capture_region(&mut self.idle_cache, bx);
            let (_, st) = Self::dock_sigs(cv, bx, &self.pinned, running, recents, sys, dark_t, screen);
            self.idle_bg_sig = self.pending_bg_sig;
            self.idle_state_sig = st;
        } else {
            self.idle_cache.resize(1, 1);
            self.idle_bg_sig = 0;
            self.idle_state_sig = 0;
        }
    }
    /// remember what is under an icon before it is drawn (for the Tinted icon style)
    fn snap_begin(&mut self, cv: &Canvas, r: Rect) {
        let (x0, y0, x1, y1) = pix_bounds(cv, r);
        self.scratch.clear();
        if x1 <= x0 || y1 <= y0 { return; }
        for y in y0..y1 { let row = (y * cv.w) as usize; self.scratch.extend_from_slice(&cv.px[row + x0 as usize..row + x1 as usize]); }
    }
    /// recolour only the pixels the icon changed: luminance → a ramp of the accent colour (works for any icon shape)
    fn snap_tint(&mut self, cv: &mut Canvas, r: Rect, accent: Color, dark: bool) {
        let (x0, y0, x1, y1) = pix_bounds(cv, r);
        if x1 <= x0 || y1 <= y0 { return; }
        let w = (x1 - x0) as usize;
        if self.scratch.len() != w * (y1 - y0) as usize { return; }
        let (lo, hi) = if dark { (accent.darken(0.78), accent.lighten(0.62)) } else { (accent.darken(0.46), accent.lighten(0.80)) };
        for y in y0..y1 {
            for x in x0..x1 {
                let idx = (y * cv.w + x) as usize;
                let b = self.scratch[(y - y0) as usize * w + (x - x0) as usize];
                let p = cv.px[idx];
                if p == b { continue; }
                let d = (((p >> 16) & 255) as i32 - ((b >> 16) & 255) as i32).abs().max((((p >> 8) & 255) as i32 - ((b >> 8) & 255) as i32).abs()).max(((p & 255) as i32 - (b & 255) as i32).abs());
                if d < 3 { continue; }
                let f = (d as f32 / 36.0).min(1.0);
                let c = Color::from_pix(p);
                let tc = lo.mix(hi, powf(c.luma(), 1.15));
                cv.px[idx] = c.mix(tc, f).pix();
            }
        }
    }
    pub fn dragging(&self) -> bool { self.drag.is_some() }
    pub fn popup_open(&self) -> bool { self.menu.is_some() || self.stack_of.is_some() || self.stack.x > 0.01 }
    /// pointer over the Dock (any pill, or the gap between them)
    pub fn contains(&self, p: Pt) -> bool { self.rect.contains(p.x, p.y) }
    pub fn popup_contains(&self, p: Pt) -> bool { self.popup_open() && self.popup.inset(-6.0).contains(p.x, p.y) }
    pub fn zone(&self, screen: Rect) -> Rect {
        let base = Rect::new(self.rect.x - 80.0, self.rect.y - 110.0, self.rect.w + 160.0, screen.bottom() - self.rect.y + 110.0);
        if self.popup_open() && self.popup.w > 0.0 { base.union(&self.popup.inset(-12.0)) } else { base }
    }
    fn slot_idx(&mut self, id: u32) -> usize {
        if let Some(i) = self.slots.iter().position(|s| s.id == id) { return i; }
        let g0 = if self.inited { 0.0 } else { 1.0 };
        self.slots.push(Slot { id, scale: Spring::new(1.0, 0.17, 0.95), hop: -1.0, press: Spring::new(1.0, 0.15, 0.9), grow: Spring::new(g0, 0.36, 0.78), off: Spring::new(0.0, 0.2, 0.86), ind: Spring::new(0.0, 0.24, 0.9), ind_seen: false });
        self.slots.len() - 1
    }
    pub fn bounce_kind(&mut self, k: AppKind) { let i = self.slot_idx(k as u32); self.slots[i].hop = 0.0; }
    /// Screen-space centre of an icon (genie target).
    pub fn icon_center(&self, kind: AppKind, screen: Rect) -> Pt {
        if let Some((_, r)) = self.icons.iter().find(|(id, _)| *id == kind as u32) { return Pt::new(r.cx(), r.cy()); }
        Pt::new(screen.cx(), screen.bottom() - 40.0)
    }
    pub fn center_of(&self, id: u32, screen: Rect) -> Pt { if let Some((_, r)) = self.icons.iter().find(|(i, _)| *i == id) { Pt::new(r.cx(), r.cy()) } else { Pt::new(screen.cx(), screen.bottom() - 40.0) } }
    pub fn is_pinned(&self, k: AppKind) -> bool { self.pinned.iter().any(|p| *p == k) }

    fn build_menu(&self, cx: &Ctx, item: Item, running: &[AppKind]) -> Vec<Row> {
        let mut v = Vec::new();
        v.push(Row::head(item.name()));
        match item {
            Item::App(k) => {
                let run = running.contains(&k);
                v.push(if self.is_pinned(k) { Row::act("Remove from Dock", Act::Unkeep(k)) } else { Row::act("Keep in Dock", Act::Keep(k)) });
                v.push(Row::act("Show in Files", Act::Show("Applications")));
                if cx.sys.reg.find_name(k.name()).is_some() { v.push(Row::act("Permissions…", Act::Perms(String::from(k.name())))); }
                v.push(Row::sep());
                v.push(if run { Row::bad("Quit", Act::Quit(k)) } else { Row::act("Open", Act::Open(k)) });
            }
            Item::Launchpad => { v.push(Row::act("Open Launchpad", Act::Launchpad)); }
            Item::Downloads => {
                v.push(Row::act("Open in Files", Act::DlOpen)); v.push(Row::sep());
                let sv = cx.sys.stack_view;
                v.push(Row::chk("View as Fan", Act::DlView(0), sv == 0)); v.push(Row::chk("View as Grid", Act::DlView(1), sv == 1)); v.push(Row::chk("View as List", Act::DlView(2), sv == 2));
                v.push(Row::sep()); v.push(Row::bad("Clear Downloads", Act::DlClear));
            }
            Item::Trash => { v.push(Row::act("Open Trash", Act::TrashOpen)); v.push(Row::sep()); v.push(Row::bad("Empty Trash", Act::TrashEmpty)); }
            Item::Docs | Item::Pics => {
                v.push(Row::act("Open in Files", Act::FolderOpen(item.folder()))); v.push(Row::sep());
                let sv = cx.sys.stack_view;
                v.push(Row::chk("View as Fan", Act::DlView(0), sv == 0)); v.push(Row::chk("View as Grid", Act::DlView(1), sv == 1)); v.push(Row::chk("View as List", Act::DlView(2), sv == 2));
            }
            Item::FirefoxVm => {
                v.push(Row::act("Open Firefox ESR (Linux VM)", Act::FirefoxVm));
            }
            Item::AllFiles => {
                if cx.sys.access.unlocked { v.push(Row::act("Open All Files", Act::AfOpen)); v.push(Row::sep()); v.push(Row::bad("Lock All Files", Act::AfLock)); }
                else { v.push(Row::act("Unlock All Files…", Act::AfOpen)); }
            }
        }
        v
    }

    fn run(&mut self, a: Act, cx: &mut Ctx) {
        match a {
            Act::Keep(k) => { if !self.is_pinned(k) { self.pinned.push(k); } }
            Act::Unkeep(k) => { self.pinned.retain(|p| *p != k); }
            Act::Open(k) => cx.cmds.push(Cmd::Open(k)),
            Act::Quit(k) => cx.cmds.push(Cmd::Quit(k)),
            Act::Show(p) => cx.cmds.push(Cmd::OpenPath(String::from(p))),
            Act::Perms(n) => cx.cmds.push(Cmd::OpenPermissions(n)),
            Act::Launchpad => cx.cmds.push(Cmd::Launchpad),
            Act::FirefoxVm => cx.cmds.push(Cmd::LaunchLinux(String::from("firefox-esr"))),
            Act::DlOpen => cx.cmds.push(Cmd::OpenPath(String::from("Downloads"))),
            Act::DlView(v) => { cx.sys.stack_view = v; }
            Act::DlClear => { cx.sys.reg.clear_downloads(); cx.cmds.push(Cmd::Toast(String::from("Downloads cleared"))); }
            Act::FolderOpen(p) => cx.cmds.push(Cmd::OpenPath(String::from(p))),
            Act::AfOpen => cx.cmds.push(Cmd::AllFiles),
            Act::AfLock => cx.cmds.push(Cmd::AllFilesLock),
            Act::TrashOpen => cx.cmds.push(Cmd::Toast(String::from("Trash is empty"))),
            Act::TrashEmpty => cx.cmds.push(Cmd::Toast(String::from("Trash is already empty"))),
        }
    }

    pub fn update_draw(&mut self, cx: &mut Ctx, running: &[AppKind], recents: &[AppKind], screen: Rect, hot: bool) {
        let th = *cx.th;
        let dt = cx.io.dt;
        let dark = th.is_dark();
        let geo = cx.sys.dock_geom();
        let hs = geo.hs;
        let (base, pad, gap, sep, pill_gap) = (geo.base, geo.pad, geo.gap, geo.sep, geo.pill_gap);

        // ── model: apps | folders | All Files, each its own glass pill (or folders after a divider in the main pill) ──
        #[derive(Clone, Copy, PartialEq)]
        enum Brk { None, Div, Pill }
        fn add_apps(items: &mut Vec<Item>, brk: &mut Vec<Brk>, first: Brk, pinned: &[AppKind], recents: &[AppKind], vtx_ff: bool) {
            items.push(Item::Launchpad); brk.push(first);
            for k in pinned.iter() { items.push(Item::App(*k)); brk.push(Brk::None); }
            if vtx_ff { items.push(Item::FirefoxVm); brk.push(Brk::None); }
            for (j, k) in recents.iter().enumerate() { items.push(Item::App(*k)); brk.push(if j == 0 { Brk::Div } else { Brk::None }); }
        }
        fn add_folders(items: &mut Vec<Item>, brk: &mut Vec<Brk>, first: Brk, folders: &[Item], trash: bool, split: bool) {
            let mut first = first;
            for it in folders.iter() { items.push(*it); brk.push(first); first = Brk::None; }
            if trash { items.push(Item::Trash); brk.push(if first != Brk::None { first } else if split && !folders.is_empty() { Brk::Div } else { Brk::None }); }
        }
        let mut items: Vec<Item> = Vec::new();
        let mut brk: Vec<Brk> = Vec::new();
        let mut folders: Vec<Item> = Vec::new();
        if cx.sys.dock_docs { folders.push(Item::Docs); }
        if cx.sys.dock_pics { folders.push(Item::Pics); }
        if cx.sys.dock_downloads { folders.push(Item::Downloads); }
        let trash = cx.sys.dock_trash;
        let has_folders = !folders.is_empty() || trash;
        let split = cx.sys.dock_folder_pill;
        let rec: &[AppKind] = if cx.sys.dock_recents { recents } else { &[] };
        if split && cx.sys.dock_folders_left && has_folders {
            add_folders(&mut items, &mut brk, Brk::None, &folders, trash, true);
            add_apps(&mut items, &mut brk, Brk::Pill, &self.pinned, rec, cx.sys.vtx_linux_available);
        } else {
            add_apps(&mut items, &mut brk, Brk::None, &self.pinned, rec, cx.sys.vtx_linux_available);
            if has_folders { add_folders(&mut items, &mut brk, if split { Brk::Pill } else { Brk::Div }, &folders, trash, split); }
        }
        let af_on = cx.sys.dock_allfiles;
        if af_on { items.push(Item::AllFiles); brk.push(Brk::Pill); }
        let n = items.len();
        let mut sidx: Vec<usize> = Vec::with_capacity(n);
        for it in items.iter() { let i = self.slot_idx(it.id()); sidx.push(i); }
        let drag_id = self.drag.map(|k| k as u32);
        for s in self.slots.iter_mut() { let live = items.iter().any(|it| it.id() == s.id) && !(self.drag_rm && drag_id == Some(s.id)); s.grow.set(if live { 1.0 } else { 0.0 }); }
        self.inited = true;
        // spring feel (Settings → Desktop & Dock → Animation)
        let (sr, sd, gr, gd) = match cx.sys.dock_anim { 1 => (0.12, 0.92, 0.26, 0.86), 2 => (0.24, 0.60, 0.46, 0.60), _ => (0.17, 0.95, 0.36, 0.78) };
        for s in self.slots.iter_mut() { s.scale.tune(sr, sd); s.grow.tune(gr, gd); }

        // ── geometry at rest (the magnification curve is measured on this) ──
        let lead_of = |b: Brk| -> f32 { match b { Brk::Div => sep, Brk::Pill => pad * 2.0 + pill_gap, Brk::None => 0.0 } };
        let mut bcx: Vec<f32> = Vec::with_capacity(n);
        let mut total0 = pad * 2.0;
        {
            let mut x = 0.0;
            for i in 0..n { x += lead_of(brk[i]); bcx.push(x + base * 0.5); x += base; if i + 1 < n && brk[i + 1] != Brk::Pill { x += gap; } }
            total0 += x;
        }
        let start0 = screen.cx() - total0 * 0.5 + pad;
        let pill_h = geo.pill_h();
        let pill_y0 = screen.bottom() - geo.margin - pill_h;
        // HarmonyOS: no fisheye, just a gentle lift under the pointer
        let maxs = if cx.sys.dock_magnify_on { zoom_peak(cx.sys.dock_magnify) } else if hs { 1.16 } else { 1.0 };
        let spread = if cx.sys.dock_magnify_on { cx.sys.dock_zoom_spread } else { 0.5 };
        let near = cx.io.mouse.y > screen.bottom() - 8.0 || (self.rect.h > 0.0 && cx.io.mouse.y > self.rect.y - 6.0 && cx.io.mouse.x > self.rect.x - 30.0 && cx.io.mouse.x < self.rect.right() + 30.0);
        let hide_t = if cx.sys.dock_autohide && !near && !self.popup_open() { 1.0 } else { 0.0 };
        self.hide.set(hide_t); self.hide.update(dt);
        let hide_off = self.hide.x * (pill_h + geo.margin + 14.0);
        let mx = cx.io.mouse.x; let my = cx.io.mouse.y;
        let zone = Rect::new(start0 - 60.0, pill_y0 - base * 0.9 + hide_off, total0 + 120.0, pill_h + base * 0.9 + 14.0);
        self.active = hot && zone.contains(mx, my) && self.hide.x < 0.5 && self.menu.is_none() && self.drag.is_none();
        for i in 0..n {
            let s = &mut self.slots[sidx[i]];
            let t = if self.active && (hs || cx.sys.dock_magnify_on) { let d = (mx - (start0 + bcx[i])) / base; zoom_scale(d, maxs, spread) } else { 1.0 };
            s.scale.set(t); s.scale.update(dt);
            s.off.update(dt); s.grow.update(dt);
            if s.hop >= 0.0 { s.hop += dt; if s.hop > HOP_TOTAL { s.hop = -1.0; } }
            let pt = if self.pressed == Some(items[i].id()) { 0.92 } else { 1.0 };
            s.press.set(pt); s.press.update(dt);
            // running-app light: fades and swells in/out instead of popping
            let lit = cx.sys.dock_indicators && match items[i] { Item::App(k) => running.contains(&k), Item::AllFiles => cx.sys.access.unlocked, _ => false };
            let want = if lit { 1.0 } else { 0.0 };
            if !s.ind_seen { s.ind.snap(want); s.ind_seen = true; }
            s.ind.set(want); s.ind.update(dt);
        }

        // ── layout: every icon shares one baseline (pill bottom − pad); pills share one top and one height ──
        let mut widths: Vec<f32> = Vec::with_capacity(n);
        let mut leads: Vec<f32> = Vec::with_capacity(n);
        let mut adv: Vec<f32> = Vec::with_capacity(n);
        let mut gs: Vec<f32> = Vec::with_capacity(n);
        let mut total = 0.0;
        for i in 0..n {
            let s = &self.slots[sidx[i]];
            let g = s.grow.x.clamp(0.0, 1.0);
            let w = base * s.scale.x * g;
            let lead = lead_of(brk[i]) * g;
            let a = w + if i + 1 < n && brk[i + 1] != Brk::Pill { gap * g } else { 0.0 };
            widths.push(w); leads.push(lead); adv.push(a); gs.push(g);
            total += a + lead;
        }
        // at rest every metric is a whole number, so rounding the one fractional quantity (the centred left edge) puts every edge, icon and divider on the pixel grid;
        // while icons swell the layout follows the continuous value (no stepping)
        let start = screen.cx() - (total + pad * 2.0) * 0.5 + pad + (floor(start0 + 0.5) - start0);
        // the pills never lift or shift while you hover: they stay on the pixel grid (macOS does the same) and only the icons swell
        let pill_y = pill_y0 + hide_off;
        let mut xs: Vec<f32> = Vec::with_capacity(n);
        { let mut x = start; for i in 0..n { x += leads[i]; xs.push(x); x += adv[i]; } }
        // after a reorder, every icon starts where it was last frame and glides to its new place
        let ids: Vec<u32> = items.iter().map(|it| it.id()).collect();
        if self.last_ids.len() == n && self.last_ids != ids && ids.iter().all(|i| self.last_ids.contains(i)) {
            for i in 0..n {
                if let Some((_, px)) = self.last_x.iter().find(|(id, _)| *id == ids[i]) { let s = &mut self.slots[sidx[i]]; s.off.snap(*px - xs[i]); s.off.set(0.0); }
            }
        }
        let mut rects: Vec<Rect> = Vec::with_capacity(n);
        for i in 0..n {
            let s = &self.slots[sidx[i]];
            let sz = widths[i] * s.press.x;
            let lift = if s.hop >= 0.0 { hop_height(s.hop, (base * 0.5).min(40.0)) } else { 0.0 };
            // grow upward from the shared baseline; a pressed icon shrinks about its own centre
            let by = pill_y + pill_h - pad - widths[i] + (widths[i] - sz) * 0.5 - lift;
            rects.push(Rect::new(xs[i] + s.off.x + (widths[i] - sz) * 0.5, by, sz, sz));
        }
        self.last_x.clear();
        for i in 0..n { self.last_x.push((ids[i], xs[i] + self.slots[sidx[i]].off.x)); }
        self.last_ids = ids;
        let mut pills: Vec<Rect> = Vec::new();
        {
            let mut a = 0usize;
            for i in 0..n {
                if i + 1 == n || brk[i + 1] == Brk::Pill {
                    let mut l = xs[a] - pad * gs[a];
                    let r = xs[i] + widths[i] + pad * gs[i];
                    if let Some(prev) = pills.last() { let pr: &Rect = prev; l = l.max(pr.right() + pill_gap * gs[a]); }
                    pills.push(Rect::new(l, pill_y, (r - l).max(0.0), pill_h));
                    a = i + 1;
                }
            }
        }
        let mut pill = pills[0];
        for p in pills.iter().skip(1) { if p.w > 1.0 { pill = pill.union(p); } }
        self.rect = pill;
        self.pills = pills.clone();

        // ── glass pills ──
        let rad = geo.radius;
        let sh = (cx.sys.dock_shadow * 2.0).clamp(0.0, 2.0);
        let gk = cx.sys.dock_glass;
        let is_busy = self.busy();
        let srect_pre = IRect::new(0, ((screen.h as i32) - 96).max(0), cx.cv.w, cx.cv.h);
        if is_busy && !srect_pre.is_empty() {
            // Sample wallpaper BEFORE any pill shadows darken cx.cv.px, so the strip signature
            // remains constant across the entire hover/magnify sweep.
            let mut sbg = ((dark as u64) << 60)
                ^ ((th.reduce_transparency as u64) << 59)
                ^ (((gk * 100.0) as u64) << 40);
            let st_x = (srect_pre.w() / 24).max(1);
            let mut xx = srect_pre.x0;
            let ymid = (((srect_pre.y0 + srect_pre.y1) / 2) * cx.cv.w) as usize;
            while xx < srect_pre.x1 {
                sbg = sbg.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (cx.cv.px[ymid + xx as usize] as u64);
                xx += st_x;
            }
            if self.pill_strip_sig != sbg || self.pill_strip_rect != srect_pre {
                let mut st_strip = th.glass_raw(GlassKind::Clear, 0.0);
                if !th.reduce_transparency {
                    let (tf, bf) = Theme::transparency_factors(gk);
                    st_strip.tint.a = ((st_strip.tint.a as f32) * tf).min(255.0) as u8;
                    st_strip.blur = (st_strip.blur * bf).min(40.0);
                }
                st_strip.bezel = 0.0;
                st_strip.spec = 0.0;
                st_strip.refraction = 0.0;
                let mut strip = Canvas::new(srect_pre.w(), srect_pre.h());
                cx.cv.capture_region(&mut strip, srect_pre);
                let s_r = Rect::new(0.0, 0.0, srect_pre.w() as f32, srect_pre.h() as f32);
                strip.glass(s_r, &st_strip, cx.scratch);
                self.pill_strip_glass = strip;
                self.pill_strip_rect = srect_pre;
                self.pill_strip_sig = sbg;
            }
        }
        for pr in pills.iter() {
            if pr.w < 4.0 { continue; }
            if sh > 0.01 {
                let qh = ((round(pr.h) as i32) + 2) & !3;
                let key = (0, qh, (rad * 4.0) as i32, if is_busy { 1 } else { 0 });
                let stamps = self.pill_stamps.entry(key).or_insert_with(|| [
                    ShadowStamp::build(256.0, qh as f32, rad, if is_busy { 4.0 } else { 24.0 }),
                    ShadowStamp::build(256.0, qh as f32, rad, 7.0),
                ]);
                let tw = round(pr.w) as i32;
                stamps[0].apply_stretched(cx.cv, round(pr.x) as i32, round(pr.y + 10.0) as i32, tw, th.shadow(0.19 * sh), true);
                if !is_busy {
                    stamps[1].apply_stretched(cx.cv, round(pr.x) as i32, round(pr.y + 3.0) as i32, tw, th.shadow(0.08 * sh), true);
                }
            }
            let mut st = th.glass_raw(GlassKind::Clear, rad.min(pr.w * 0.5));
            if !th.reduce_transparency {
                let (tf, bf) = Theme::transparency_factors(gk);
                st.tint.a = ((st.tint.a as f32) * tf).min(255.0) as u8;
                st.blur = (st.blur * bf).min(40.0);
            }
            let pbx = IRect::from_rect_outer(&pr.inset(-2.0)).intersect(&cx.cv.bounds());
            if !pbx.is_empty() {
                if is_busy && !srect_pre.is_empty() {
                    let rx = round(pr.x) as i32;
                    let ry = round(pr.y) as i32;
                    let rw = round(pr.w) as i32;
                    let rh = round(pr.h) as i32;
                    let ox = rx.clamp(0, (self.pill_strip_glass.w - 1).max(0));
                    let oy = (ry - srect_pre.y0).clamp(0, (self.pill_strip_glass.h - 1).max(0));
                    let sub_w = rw.min(self.pill_strip_glass.w - ox).max(1);
                    let sub_h = rh.min(self.pill_strip_glass.h - oy).max(1);
                    cx.cv.blit_subrect_rounded(&self.pill_strip_glass, ox, oy, rx, ry, sub_w, sub_h, rad);
                    let cr = rad.min(pr.w * 0.5).min(pr.h * 0.5);
                    let rim_col = Color::rgba(255, 255, 255, if dark { 70 } else { 150 });
                    if pr.w > 2.0 * cr {
                        cx.cv.fill_rect(Rect::new(pr.x + cr, pr.y, pr.w - 2.0 * cr, 1.0), Paint::Solid(rim_col));
                        cx.cv.fill_rect(Rect::new(pr.x + cr, pr.bottom() - 1.0, pr.w - 2.0 * cr, 1.0), Paint::Solid(rim_col));
                    }
                } else {
                    let mut pbg = ((dark as u64) << 60)
                        ^ ((th.reduce_transparency as u64) << 59)
                        ^ (((gk * 100.0) as u64) << 40)
                        ^ ((rad * 10.0) as u64);
                    let step_x = (pbx.w() / 8).max(1);
                    let step_y = (pbx.h() / 4).max(1);
                    let mut yy = pbx.y0;
                    while yy < pbx.y1 {
                        let row = (yy * cx.cv.w) as usize;
                        let mut xx = pbx.x0;
                        while xx < pbx.x1 {
                            pbg = pbg.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (cx.cv.px[row + xx as usize] as u64);
                            xx += step_x;
                        }
                        yy += step_y;
                    }
                    let gkey = (pbx.x0, pbx.y0, pbx.w(), pbx.h(), pbg);
                    if let Some(cached) = self.pill_glass.get(&gkey) {
                        cx.cv.blit_opaque(cached, pbx.x0, pbx.y0);
                    } else {
                        cx.glass_style(*pr, &st);
                        pill_rim(cx.cv, *pr, rad, dark, if th.reduce_transparency { 0.6 } else { 1.0 });
                        if self.pill_glass.len() >= 24 {
                            self.pill_glass.clear();
                        }
                        let mut cap = Canvas::new(pbx.w(), pbx.h());
                        cx.cv.capture_region(&mut cap, pbx);
                        self.pill_glass.insert(gkey, cap);
                    }
                }
            } else {
                cx.glass_style(*pr, &st);
                pill_rim(cx.cv, *pr, rad, dark, if th.reduce_transparency { 0.6 } else { 1.0 });
            }
        }
        // dividers inside a pill: one pixel wide, on a whole pixel column at rest (gap even + sep odd ⇒ the midpoint is a pixel centre), fading out at both ends
        let dh = 2.0 * floor(base * 0.39 + 0.5);
        let dcol = th.pick(Color::rgba(0, 0, 0, 70), Color::rgba(255, 255, 255, 104));
        for i in 1..n {
            if brk[i] == Brk::Div && gs[i] > 0.05 {
                let mid = ((xs[i - 1] + widths[i - 1]) + xs[i]) * 0.5;
                let y0 = pill_y + pad + (base - dh) * 0.5;
                cx.cv.fill_rect(Rect::new(mid - 0.5, y0, 1.0, dh), Paint::VGrad3 { y0, y1: y0 + dh, c0: dcol.fade(0.0), c1: dcol.fade(gs[i]), c2: dcol.fade(0.0) });
            }
        }

        // ── input ──
        let mut new_hover: Option<usize> = None;
        if hot && self.hide.x < 0.5 {
            for (i, r) in rects.iter().enumerate() { if r.w > 8.0 && Rect::new(r.x - 2.0, pill_y, r.w + 4.0, pill_h).contains(mx, my) { new_hover = Some(i); } }
        }
        let in_menu = self.menu.as_ref().map(|m| m.rect.contains(mx, my)).unwrap_or(false);
        let in_stack = self.stack_of.is_some() && self.popup.inset(-4.0).contains(mx, my);
        if cx.io.pressed && hot {
            // outside click closes popups
            if self.menu.is_some() && !in_menu { if let Some(m) = self.menu.as_mut() { m.open = false; } }
            if self.stack_of.is_some() && !in_stack && new_hover.map(|i| Some(items[i].id()) != self.stack_of).unwrap_or(true) { self.stack_of = None; }
            if !in_menu {
                self.pressed = new_hover.map(|i| items[i].id());
                if new_hover.is_some() { *cx.over_widget = true; }
            }
        }
        // ── drag a pinned app to reorder it; drag it up and out to remove it (like macOS) ──
        if cx.io.pressed && hot && !in_menu {
            self.drag_arm = new_hover.and_then(|i| match items[i] { Item::App(k) if self.is_pinned(k) => Some((k, mx, my)), _ => None });
        }
        if let Some((k, sx, sy)) = self.drag_arm {
            if !cx.io.down { self.drag_arm = None; }
            else if self.drag.is_none() && self.menu.is_none() && (mx - sx) * (mx - sx) + (my - sy) * (my - sy) > 256.0 {
                self.drag = Some(k); self.pressed = None; self.stack_of = None;
            }
        }
        self.drag_t.set(if self.drag.is_some() { 1.0 } else { 0.0 }); self.drag_t.update(dt);
        if let Some(k) = self.drag {
            *cx.over_widget = true;
            if !cx.io.down {
                if self.drag_rm { self.pinned.retain(|p| *p != k); self.poof = Some((mx, my, 0.0)); }
                self.drag = None; self.drag_arm = None; self.drag_rm = false; self.pressed = None;
            } else {
                self.drag_rm = my < pill_y - 64.0;
                if !self.drag_rm {
                    if let Some(p) = self.pinned.iter().position(|q| *q == k) {
                        let centre = |a: AppKind| items.iter().position(|it| *it == Item::App(a)).map(|j| xs[j] + widths[j] * 0.5);
                        let left = if p > 0 { centre(self.pinned[p - 1]) } else { None };
                        let right = if p + 1 < self.pinned.len() { centre(self.pinned[p + 1]) } else { None };
                        if left.map(|c| mx < c).unwrap_or(false) { self.pinned.swap(p, p - 1); }
                        else if right.map(|c| mx > c).unwrap_or(false) { self.pinned.swap(p, p + 1); }
                    }
                }
            }
        }
        if cx.io.right_pressed && hot {
            if let Some(i) = new_hover {
                let rows = self.build_menu(cx, items[i], running);
                self.stack_of = None;
                self.menu = Some(Menu { id: items[i].id(), rows, t: Spring::new(0.0, 0.26, 0.82), open: true, ax: rects[i].cx(), press: None, rect: Rect::ZERO });
                self.pressed = None;
            } else if let Some(m) = self.menu.as_mut() { m.open = false; }
        }
        let mut left_click: Option<Item> = None;
        if cx.io.released {
            if let (Some(p), Some(h)) = (self.pressed, new_hover) { if items[h].id() == p && !in_menu { left_click = Some(items[h]); } }
            self.pressed = None;
        }
        if hot && self.hide.x < 0.5 && pill.contains(mx, my) { *cx.over_widget = true; }
        if let Some(it) = left_click {
            match it {
                Item::App(k) => cx.cmds.push(Cmd::Open(k)),
                Item::FirefoxVm => cx.cmds.push(Cmd::LaunchLinux(String::from("firefox-esr"))),
                Item::Launchpad => cx.cmds.push(Cmd::Launchpad),
                Item::Downloads | Item::Docs | Item::Pics => { self.stack_of = if self.stack_of == Some(it.id()) { None } else { Some(it.id()) }; self.menu = None; }
                Item::Trash => cx.cmds.push(Cmd::Toast(String::from("Trash is empty"))),
                Item::AllFiles => cx.cmds.push(Cmd::AllFiles),
            }
        }

        // ── icons ──
        let style = cx.sys.dock_icon_style;
        let glass = style == 1;
        let accent = th.accent();
        for (i, r) in rects.iter().enumerate() {
            if r.w < 2.0 { continue; }
            if let Item::App(k) = items[i] { if self.drag == Some(k) { continue; } }
            // two-layer shadow: a tight contact line and a soft ambient lift (both keep out of the opaque interior)
            let _sr = r.w * 0.2237;
            if !is_busy {
                let iw = ((round(r.w) as i32) + 4) & !7;
                let ih = ((round(r.h) as i32) + 4) & !7;
                if self.icon_stamps.len() >= 24 && !self.icon_stamps.contains_key(&(iw, ih)) {
                    self.icon_stamps.clear();
                }
                let istamp = self.icon_stamps.entry((iw, ih)).or_insert_with(|| {
                    ShadowStamp::build(iw as f32, ih as f32, iw as f32 * 0.2237, (iw as f32 * 0.09 + 1.5).max(3.5))
                });
                istamp.apply(cx.cv, round(r.x) as i32, round(r.y + r.h * 0.085) as i32, Color::rgba(0, 0, 0, 46), true);
            }
            if style == 2 { self.snap_begin(cx.cv, *r); }
            match items[i] {
                Item::App(k) => cx.app_icon_gf(k, *r, glass, is_busy),
                Item::Launchpad => cx.tile_cached_fast(if dark { 701 } else { 700 }, *r, glass, is_busy, &|cv, rr| launchpad_icon(cv, rr, dark)),
                Item::Downloads => {
                    cx.tile_cached_fast(if dark { 703 } else { 702 }, *r, glass, is_busy, &|cv, rr| downloads_icon(cv, rr, dark));
                    if let Some((_, _, _, p)) = cx.sys.reg.dl_active.as_ref() {
                        let b = Rect::new(r.x + r.w * 0.14, r.bottom() - r.h * 0.16, r.w * 0.72, 5.0);
                        cx.cv.fill_rrect(b, 2.5, Color::rgba(0, 0, 0, 90));
                        cx.cv.fill_rrect(Rect::new(b.x, b.y, b.w * p.clamp(0.0, 1.0), b.h), 2.5, Color::WHITE);
                    }
                }
                Item::Trash => cx.trash_icon_gf(*r, glass, is_busy),
                Item::Docs => cx.tile_cached_fast(if dark { 721 } else { 720 }, *r, glass, is_busy, &|cv, rr| docs_tile(cv, rr, dark)),
                Item::Pics => cx.tile_cached_fast(if dark { 723 } else { 722 }, *r, glass, is_busy, &|cv, rr| pics_tile(cv, rr, dark)),
                Item::FirefoxVm => {
                    cx.tile_cached_fast(if dark { 729 } else { 728 }, *r, glass, is_busy, &|cv, rr| crate::icons::firefox_esr_tile(cv, rr, dark));
                    // Subtle native-style glass "VM" pill at bottom-right
                    let br = Rect::new(r.right() - 22.0, r.bottom() - 14.0, 21.0, 13.0);
                    cx.cv.fill_rrect(br, 6.5, Color::rgba(14, 18, 28, 220));
                    cx.cv.stroke_rrect(br, 6.5, 0.8, Color::rgba(255, 255, 255, 70));
                    cx.text_in(br, "VM", 8.0, Weight::Bold, Color::rgba(255, 255, 255, 235), Align::Center);
                }
                Item::AllFiles => {
                    // a lock tile that shares the baseline, size and magnification of every other icon
                    let open = cx.sys.access.unlocked;
                    cx.tile_cached_fast(724 + 2 * open as u16 + dark as u16, *r, glass, is_busy, &|cv, rr| allfiles_tile(cv, rr, open, dark));
                }
            }
            if style == 2 { self.snap_tint(cx.cv, *r, accent, dark); glass_finish(cx.cv, *r, dark); }
        }
        // running-app lights sit in the middle of the padding band under the icon, on the pill (not on the bouncing icon)
        let band = pill_y + pill_h - pad * 0.5;
        for (i, r) in rects.iter().enumerate() {
            let s = &self.slots[sidx[i]];
            let e = saturate(s.ind.x) * gs[i];
            if e < 0.02 || r.w < 2.0 { continue; }
            if let Item::App(k) = items[i] { if self.drag == Some(k) { continue; } }
            let c = th.pick(Color::rgba(0, 0, 0, 150), Color::rgba(255, 255, 255, 215));
            let ix = r.cx();
            if hs {
                let w = 14.0 * (0.4 + 0.6 * e);
                cx.cv.fill_rrect(Rect::new(ix - w * 0.5, band - 1.5, w, 3.0), 1.5, c.fade(e));
            } else {
                let rd = 2.0 * (0.5 + 0.5 * e);
                cx.cv.fill_circle(ix, band, rd + 1.5, c.fade(0.14 * e));
                cx.cv.fill_circle(ix, band, rd, c.fade(e));
            }
        }
        // the icon being dragged follows the pointer, lifted and shadowed
        if let Some(k) = self.drag {
            let t = saturate(self.drag_t.x);
            let sz = base * (1.0 + 0.14 * t);
            let r = Rect::new(mx - sz * 0.5, my - sz * 0.5 - 6.0 * t, sz, sz);
            cx.cv.shadow_rrect(r.offset(0.0, 12.0 * t), sz * 0.2237, 18.0, Color::rgba(0, 0, 0, (96.0 * t) as u8), false);
            if style == 2 { self.snap_begin(cx.cv, r); }
            cx.app_icon_g(k, r, glass);
            if style == 2 { self.snap_tint(cx.cv, r, accent, dark); glass_finish(cx.cv, r, dark); }
            if self.drag_rm {
                let tw = cx.measure("Remove", 12.5, Weight::Medium) + 22.0;
                let tr = Rect::new(r.cx() - tw * 0.5, r.y - 34.0, tw, 24.0);
                cx.glass_style(tr, &th.glass(GlassKind::Tooltip, 12.0));
                cx.text_in(tr, "Remove", 12.5, Weight::Medium, th.label(), Align::Center);
            }
        }
        // "poof" where a dragged-out icon was dropped
        if let Some((px, py, t0)) = self.poof {
            let t = t0 + dt / 0.45;
            if t >= 1.0 { self.poof = None; } else {
                self.poof = Some((px, py, t));
                let e = 1.0 - (1.0 - t) * (1.0 - t);
                let a = (1.0 - t) * (1.0 - t);
                for j in 0..7 {
                    let ang = 0.9 * j as f32 + 0.4; let dd = 6.0 + 36.0 * e; let rr = 12.0 + 13.0 * e;
                    let (qx, qy) = (px + cos(ang) * dd, py + sin(ang) * dd * 0.85);
                    cx.cv.fill_circle(qx, qy, rr, Paint::Radial { c: Pt::new(qx, qy), r: rr, c0: Color::rgba(238, 240, 246, (170.0 * a) as u8), c1: Color::rgba(238, 240, 246, 0) });
                }
                cx.cv.fill_circle(px, py, 18.0 + 24.0 * e, Paint::Radial { c: Pt::new(px, py), r: 18.0 + 24.0 * e, c0: Color::rgba(255, 255, 255, (120.0 * a) as u8), c1: Color::rgba(255, 255, 255, 0) });
            }
        }
        self.icons.clear();
        for (i, r) in rects.iter().enumerate() { self.icons.push((items[i].id(), *r)); }

        // ── tooltip ──
        let showing_popup = self.popup_open();
        if let Some(h) = new_hover { self.tip_id = items[h].id(); }
        self.tip_t.set(if new_hover.is_some() && !showing_popup && cx.sys.dock_tips && self.drag.is_none() { 1.0 } else { 0.0 }); self.tip_t.update(dt);
        if self.tip_t.x > 0.02 {
            let tip_item = items.iter().find(|it| it.id() == self.tip_id).copied();
            if let Some(it) = tip_item {
                let ir = self.icons.iter().find(|(id, _)| *id == self.tip_id).map(|(_, r)| *r).unwrap_or(pill);
                let name_s: String = if it == Item::AllFiles { String::from(if cx.sys.access.unlocked { "All Files · Unlocked" } else { "All Files · Locked" }) } else { String::from(it.name()) };
                let name = name_s.as_str();
                let tw = 2.0 * floor((cx.measure(name, 13.0, Weight::Medium) + 26.0) * 0.5 + 0.5);
                let t = saturate(self.tip_t.x);
                // the bubble glides (position and width) from icon to icon instead of jumping; it appears already in place
                if self.tip_t.x < 0.06 { self.tip_xs.snap(ir.cx()); self.tip_ws.snap(tw); } else { self.tip_xs.set(ir.cx()); self.tip_ws.set(tw); }
                self.tip_xs.update(dt); self.tip_ws.update(dt);
                let tww = self.tip_ws.x;
                let tr = Rect::new(self.tip_xs.x - tww * 0.5, ir.y.min(pill_y) - 38.0 + (1.0 - t) * 6.0, tww, 28.0);
                let mut st = th.glass(GlassKind::Tooltip, 14.0);
                st.tint.a = (st.tint.a as f32 * t) as u8;
                if is_busy || t < 0.99 {
                    let solid = if dark {
                        Color::rgba(36, 38, 46, (212.0 * t) as u8)
                    } else {
                        Color::rgba(244, 246, 250, (224.0 * t) as u8)
                    };
                    cx.cv.fill_rrect(tr, 14.0, Paint::Solid(solid));
                    let rim = Color::rgba(255, 255, 255, (if dark { 55.0 } else { 140.0 } * t) as u8);
                    if tr.w > 28.0 {
                        cx.cv.fill_rect(Rect::new(tr.x + 14.0, tr.y, tr.w - 28.0, 1.0), Paint::Solid(rim));
                    }
                } else {
                    let tw_q = ((round(tww) as i32) + 8) & !15;
                    let tstamp = self.icon_stamps.entry((tw_q, 28)).or_insert_with(|| ShadowStamp::build(tw_q as f32, 28.0, 12.0, 10.0));
                    tstamp.apply_stretched(cx.cv, round(tr.x) as i32, round(tr.y + 4.0) as i32, round(tr.w) as i32, th.shadow(0.20 * t), false);
                    cx.glass_style(tr, &st);
                }
                cx.text_in(tr, name, 13.0, Weight::Medium, th.label().fade(t), Align::Center);
            }
        }

        self.popup = Rect::ZERO;
        self.draw_stack(cx, &items, &rects, pill, screen, hot);
        self.draw_menu(cx, pill, screen, hot);
    }

    fn entries(cx: &Ctx, item: Item, cap: usize) -> Vec<Entry> {
        let mut v = Vec::new();
        if item == Item::Downloads {
            if let Some((n, k, s, p)) = cx.sys.reg.dl_active.as_ref() { v.push(Entry { name: n.clone(), kind: *k, size: *s, date: String::from("Downloading…"), prog: Some(*p), path: None }); }
            for d in cx.sys.reg.downloads.iter() { if v.len() >= cap { break; } v.push(Entry { name: d.name.clone(), kind: d.kind, size: d.size, date: d.date.clone(), prog: None, path: None }); }
        } else {
            let folder = [String::from(item.folder())];
            let mut nodes = cx.sys.fs.list(&folder, false);
            nodes.sort_by(|a, b| (b.kind == FileKind::Folder).cmp(&(a.kind == FileKind::Folder)));
            for n in nodes.iter() { if v.len() >= cap { break; } v.push(Entry { name: n.name.clone(), kind: n.kind, size: n.size, date: String::from(n.date), prog: None, path: Some(format!("{}/{}", item.folder(), n.name)) }); }
        }
        v
    }

    fn draw_stack(&mut self, cx: &mut Ctx, items: &[Item], rects: &[Rect], pill: Rect, screen: Rect, hot: bool) {
        if let Some(i) = self.stack_of { self.stack_last = i; }
        self.stack.set(if self.stack_of.is_some() { 1.0 } else { 0.0 }); self.stack.update(cx.io.dt);
        if self.stack.x < 0.01 && self.stack_of.is_none() { self.stack_hover = None; return; }
        let th = *cx.th;
        let sid = self.stack_last;
        let di = match items.iter().position(|i| i.id() == sid) { Some(i) => i, None => { self.stack_of = None; return; } };
        let it = items[di];
        let ir = rects[di];
        let t = self.stack.x.clamp(0.0, 1.2);
        let ts = saturate(t);
        let view = cx.sys.stack_view;
        let (mx, my) = (cx.io.mouse.x, cx.io.mouse.y);
        let mut clicked = false;
        let mut hov: Option<usize> = None;
        // popups hang 12 px above whatever is tallest at that spot: the pill or the (magnified) icon they belong to
        let anchor_y = ir.y.min(pill.y) - 12.0;
        let ents = Dock::entries(cx, it, if view == 0 { 7 } else if view == 1 { 9 } else { 8 });
        if view == 0 {
            // ── fan: icons rise from the Downloads tile along a gentle arc, names to their left ──
            let mut bbox = Rect::new(ir.x, ir.y, ir.w, ir.h);
            let mut n = ents.len();
            let total = n + 1; // + "Open in Files"
            let mut all: Vec<(String, FileKind, Option<f32>)> = ents.iter().map(|e| (e.name.clone(), e.kind, e.prog)).collect();
            all.push((String::from("Open in Files"), FileKind::Folder, None));
            n = all.len();
            let _ = total;
            for (j, (name, kind, prog)) in all.iter().enumerate() {
                let tj = saturate(t * 1.5 - j as f32 * 0.07);
                let ez = 1.0 - (1.0 - tj) * (1.0 - tj) * (1.0 - tj);
                let sz = 46.0;
                let fj = j as f32;
                let ty = anchor_y - 28.0 - fj * 52.0;
                let tx = ir.cx() - (fj * fj) * 2.6 - fj * 2.0;
                let (px, py) = (lerp(ir.cx(), tx, ez), lerp(ir.cy(), ty, ez));
                let r = Rect::new(px - sz * 0.5, py - sz * 0.5, sz, sz);
                bbox = bbox.union(&r);
                let lw = cx.measure(name, 13.0, Weight::Medium) + 22.0;
                let lr = Rect::new(r.x - 12.0 - lw, r.cy() - 13.0, lw, 26.0);
                bbox = bbox.union(&lr);
                let hit = Rect::new(lr.x, r.y - 2.0, r.right() - lr.x, r.h + 4.0);
                let hv = hot && ts > 0.6 && hit.contains(mx, my);
                if hv { hov = Some(j); }
                let sc = if hv { 1.12 } else { 1.0 };
                let rr = Rect::new(r.cx() - sz * sc * 0.5, r.cy() - sz * sc * 0.5, sz * sc, sz * sc);
                cx.cv.shadow_rrect(rr.offset(0.0, 3.0), 10.0, 8.0, Color::rgba(0, 0, 0, (70.0 * ez) as u8), false);
                cx.file_icon(*kind, rr);
                if let Some(p) = prog { let b = Rect::new(rr.x + 4.0, rr.bottom() - 7.0, rr.w - 8.0, 4.0); cx.cv.fill_rrect(b, 2.0, Color::rgba(0, 0, 0, 90)); cx.cv.fill_rrect(Rect::new(b.x, b.y, b.w * p, 4.0), 2.0, th.accent()); }
                let mut st = th.glass(GlassKind::Tooltip, 13.0);
                st.tint.a = (st.tint.a as f32 * ez) as u8;
                cx.cv.shadow_rrect(lr.offset(0.0, 3.0), 13.0, 8.0, th.shadow(0.18 * ez), false);
                cx.glass_style(lr, &st);
                cx.text_in(lr, name, 13.0, Weight::Medium, th.label().fade(ez), Align::Center);
                let _ = n;
            }
            self.popup = bbox;
            if hot && bbox.contains(mx, my) { *cx.over_widget = true; }
            if cx.io.released && hot { if let Some(j) = hov { clicked = true; let _ = j; } }
        } else {
            // ── grid / list: a glass popover anchored above the tile ──
            let (w, h);
            let cols = 3usize; let cw = 88.0; let ch = 94.0; let rh = 40.0;
            let rows = if view == 1 { (ents.len().max(1) + cols - 1) / cols } else { ents.len().max(1) };
            if view == 1 { w = cols as f32 * cw + 24.0; h = rows as f32 * ch + 24.0 + 44.0; } else { w = 300.0; h = rows as f32 * rh + 16.0 + 44.0; }
            let x = (ir.cx() - w * 0.5).clamp(10.0, screen.w - w - 10.0);
            // the popover grows out of the folder's icon (Settings → Appearance → Motion → Morph popovers)
            let morph = cx.sys.fx_morph && !cx.sys.reduce_motion;
            let y = anchor_y - h + if morph { 0.0 } else { (1.0 - ts) * 16.0 };
            let pr = Rect::new(x, y, w, h);
            self.popup = pr;
            if hot && pr.contains(mx, my) { *cx.over_widget = true; }
            let cs = if morph { saturate((ts - 0.3) / 0.7) } else { ts };
            let m = t.clamp(0.0, 1.1);
            let cur = if morph { Rect::new(lerp(ir.x, pr.x, m), lerp(ir.y, pr.y, m), lerp(ir.w, pr.w, m), lerp(ir.h, pr.h, m)) } else { pr };
            let rad = if morph { lerp(ir.w * 0.26, 26.0, saturate(m)) } else { 26.0 };
            cx.cv.shadow_rrect(cur.offset(0.0, 10.0), rad, 26.0, th.shadow(0.24 * ts), true);
            let mut st = th.glass(GlassKind::Popover, rad);
            st.tint.a = (st.tint.a as f32 * ts) as u8;
            cx.glass_style(cur, &st);
            cx.cv.push_clip(cur);
            if ents.is_empty() { cx.text_in(Rect::new(pr.x, pr.y, pr.w, pr.h - 44.0), if it == Item::Downloads { "No recent downloads" } else { "This folder is empty" }, 13.0, Weight::Medium, th.label3().fade(cs), Align::Center); }
            for (j, e) in ents.iter().enumerate() {
                if view == 1 {
                    let (c, r_) = (j % cols, j / cols);
                    let cell = Rect::new(pr.x + 12.0 + c as f32 * cw, pr.y + 12.0 + r_ as f32 * ch, cw, ch);
                    let hv = hot && ts > 0.6 && cell.contains(mx, my);
                    if hv { hov = Some(j); cx.cv.fill_rrect(cell.inset(3.0), 14.0, th.hover_fill()); }
                    cx.file_icon(e.kind, Rect::new(cell.cx() - 26.0, cell.y + 8.0, 52.0, 52.0));
                    let nm = cx.fonts.fit(&e.name, 11.5, Weight::Regular, cw - 10.0);
                    cx.text_in(Rect::new(cell.x, cell.y + 64.0, cell.w, 16.0), &nm, 11.5, Weight::Regular, th.label().fade(cs), Align::Center);
                    if let Some(p) = e.prog { let b = Rect::new(cell.x + 14.0, cell.y + 84.0, cell.w - 28.0, 4.0); cx.cv.fill_rrect(b, 2.0, th.control_fill()); cx.cv.fill_rrect(Rect::new(b.x, b.y, b.w * p, 4.0), 2.0, th.accent()); }
                } else {
                    let row = Rect::new(pr.x + 8.0, pr.y + 8.0 + j as f32 * rh, pr.w - 16.0, rh);
                    let hv = hot && ts > 0.6 && row.contains(mx, my);
                    if hv { hov = Some(j); cx.cv.fill_rrect(row, 10.0, th.hover_fill()); }
                    cx.file_icon(e.kind, Rect::new(row.x + 6.0, row.y + 5.0, 30.0, 30.0));
                    let nm = cx.fonts.fit(&e.name, 13.0, Weight::Medium, row.w - 130.0);
                    cx.text(row.x + 46.0, row.cy() - 2.0, &nm, 13.0, Weight::Medium, th.label().fade(cs));
                    let sub = if let Some(p) = e.prog { format!("{}%", (p * 100.0) as i32) } else { format!("{}", e.date) };
                    cx.text(row.x + 46.0, row.cy() + 12.0, &sub, 11.0, Weight::Regular, th.label2().fade(cs));
                    cx.text_in(Rect::new(row.right() - 84.0, row.y, 76.0, row.h), &fmt_size(e.size), 11.5, Weight::Regular, th.label2().fade(cs), Align::Right);
                }
            }
            // footer
            let fr = Rect::new(pr.x + 10.0, pr.bottom() - 40.0, pr.w - 20.0, 32.0);
            cx.separator_h(pr.x + 14.0, pr.right() - 14.0, fr.y - 4.0);
            let fh = hot && ts > 0.6 && fr.contains(mx, my);
            if fh { hov = Some(usize::MAX); cx.cv.fill_rrect(fr, 10.0, th.hover_fill()); }
            cx.file_icon(FileKind::Folder, Rect::new(fr.x + 6.0, fr.y + 4.0, 24.0, 24.0));
            cx.text(fr.x + 38.0, fr.cy() + 4.5, "Open in Files", 13.0, Weight::Medium, th.label().fade(cs));
            cx.cv.pop_clip();
            if cx.io.released && hot && hov.is_some() { clicked = true; }
        }
        self.stack_hover = hov;
        if clicked && self.stack_of.is_some() {
            let file = hov.filter(|j| *j < ents.len()).and_then(|j| ents[j].path.clone()).filter(|_| it != Item::Downloads);
            match file { Some(p) => cx.cmds.push(Cmd::OpenFile(p)), None => cx.cmds.push(Cmd::OpenPath(String::from(it.folder()))) }
            self.stack_of = None;
        }
    }

    fn draw_menu(&mut self, cx: &mut Ctx, pill: Rect, screen: Rect, hot: bool) {
        let th = *cx.th;
        let mut fire: Option<Act> = None;
        let mut drop_it = false;
        if let Some(m) = self.menu.as_mut() {
            m.t.set(if m.open { 1.0 } else { 0.0 }); m.t.update(cx.io.dt);
            if !m.open && m.t.x < 0.02 { drop_it = true; } else {
                let t = saturate(m.t.x);
                let w = 218.0;
                let h: f32 = m.rows.iter().map(|r| r.h()).sum::<f32>() + 16.0;
                let x = (m.ax - w * 0.5).clamp(10.0, screen.w - w - 10.0);
                let morph = cx.sys.fx_morph && !cx.sys.reduce_motion;
                let y = pill.y - 12.0 - h + if morph { 0.0 } else { (1.0 - t) * 14.0 };
                let mr = Rect::new(x, y, w, h);
                m.rect = mr;
                self.popup = self.popup.union(&mr);
                if hot && mr.contains(cx.io.mouse.x, cx.io.mouse.y) { *cx.over_widget = true; }
                // the menu unfolds from the icon it belongs to
                let cs = if morph { saturate((t - 0.25) / 0.75) } else { t };
                let tm = m.t.x.clamp(0.0, 1.1);
                let from = Rect::new(m.ax - 18.0, pill.y - 14.0, 36.0, 10.0);
                let cur = if morph { Rect::new(lerp(from.x, mr.x, tm), lerp(from.y, mr.y, tm), lerp(from.w, mr.w, tm), lerp(from.h, mr.h, tm)) } else { mr };
                let rad = if morph { lerp(5.0, 18.0, saturate(tm)) } else { 18.0 };
                cx.cv.shadow_rrect(cur.offset(0.0, 10.0), rad, 26.0, th.shadow(0.26 * t), true);
                let mut st = th.glass(GlassKind::Popover, rad);
                st.tint.a = (st.tint.a as f32 * t) as u8;
                cx.glass_style(cur, &st);
                cx.cv.push_clip(cur);
                let t = cs;
                let mut yy = mr.y + 8.0;
                for (i, r) in m.rows.iter().enumerate() {
                    let rh = r.h();
                    let rr = Rect::new(mr.x + 8.0, yy, mr.w - 16.0, rh);
                    yy += rh;
                    if r.sep { cx.separator_h(rr.x + 4.0, rr.right() - 4.0, rr.cy()); continue; }
                    if r.act.is_none() { cx.text(rr.x + 8.0, rr.cy() + 4.5, &r.label, 12.5, Weight::Semibold, th.label2().fade(t)); continue; }
                    let hv = hot && t > 0.5 && rr.contains(cx.io.mouse.x, cx.io.mouse.y);
                    if hv { *cx.over_widget = true; }
                    if hv && cx.io.pressed { m.press = Some(i); }
                    if hv { cx.cv.fill_rrect(rr, 9.0, if r.danger { Color::hex(0xFF453A) } else { th.accent() }); }
                    let tc = if hv { Color::WHITE } else if r.danger { Color::hex(0xFF453A) } else { th.label() };
                    if r.check { draw_icon(cx.cv, Icon::Check, Rect::new(rr.x + 6.0, rr.cy() - 7.0, 14.0, 14.0), tc.fade(t)); }
                    cx.text(rr.x + if r.check { 26.0 } else { 10.0 }, rr.cy() + 4.7, &r.label, 13.0, Weight::Regular, tc.fade(t));
                    if cx.io.released && hv && m.press == Some(i) { fire = r.act.clone(); }
                }
                cx.cv.pop_clip();
                if cx.io.released { m.press = None; }
            }
        }
        if drop_it { self.menu = None; }
        if let Some(a) = fire { if let Some(m) = self.menu.as_mut() { m.open = false; } self.run(a, cx); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoom_curve_peaks_under_the_pointer_and_spread_widens_it() {
        for sp in [0.0f32, 0.25, 0.5, 0.75, 1.0] {
            assert!((zoom_scale(0.0, 1.8, sp) - 1.8).abs() < 1e-5, "peak under the pointer");
            let mut last = f32::MAX;
            for i in 0..=30 { let v = zoom_scale(i as f32 * 0.2, 1.8, sp); assert!(v <= last + 1e-6 && v >= 1.0); last = v; }
        }
        assert!((zoom_k(0.5) - 0.62).abs() < 1e-4, "default spread keeps the stock curve");
        assert!(zoom_scale(1.0, 1.8, 1.0) > zoom_scale(1.0, 1.8, 0.5) && zoom_scale(1.0, 1.8, 0.5) > zoom_scale(1.0, 1.8, 0.0), "wider spread = bigger neighbours");
        assert!(zoom_scale(2.5, 1.8, 0.0) < 1.01, "narrow spread leaves distant icons alone");
    }

    #[test]
    fn zoom_peak_covers_a_useful_range() {
        assert!((zoom_peak(0.0) - 1.25).abs() < 1e-6 && (zoom_peak(1.0) - 2.4).abs() < 1e-6 && zoom_peak(5.0) == zoom_peak(1.0));
        assert!((zoom_peak(0.44) - 1.756).abs() < 1e-3, "the default amount matches the old default look");
    }

    #[test]
    fn launch_bounce_is_three_ballistic_hops_that_land_on_the_baseline() {
        let h0 = 26.0;
        assert_eq!(hop_height(0.0, h0), 0.0);
        // first apex at the middle of the first hop = h0; second and third are lower
        assert!((hop_height(0.23, h0) - h0).abs() < 0.01);
        let a2 = hop_height(0.46 + 0.17, h0); let a3 = hop_height(0.46 + 0.34 + 0.125, h0);
        assert!(a2 < h0 * 0.6 && a3 < a2 && a3 > 0.0);
        // touches the floor between hops and is at rest after the last one
        assert!(hop_height(0.46, h0).abs() < 0.01 && hop_height(0.80, h0).abs() < 0.01);
        assert_eq!(hop_height(HOP_TOTAL, h0), 0.0);
        // never negative anywhere
        let mut t = 0.0; while t < 1.2 { assert!(hop_height(t, h0) >= 0.0); t += 0.005; }
    }
}
