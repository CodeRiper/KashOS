//! The overview: one screen that shows every window and every workspace. One engine, three looks:
//!   · Mission   – macOS Mission Control: Spaces bar on top, windows below
//!   · TaskView  – Windows 11 Task View: windows on top, desktops strip along the bottom, "New desktop" first
//!   · Activities – GNOME Activities: search pill + workspace strip on top, windows, dash at the bottom, app grid
//! Windows can be dragged onto a workspace thumbnail; thumbnails are live (the windows' retained layers, scaled).
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::shell::overlays::{run_hit, Hit, HitKind};
use crate::shell::style::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

/// How the overview is laid out right now: Mission Control, or the search layout (typing / app grid). `TaskView` is unused.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OvMode { Mission, #[allow(dead_code)] TaskView, Activities }

/// One window as the overview sees it.
pub struct OvWin { pub id: u32, pub kind: AppKind, pub title: String, /// where it is on screen right now
    pub rect: Rect, pub minimized: bool, pub has_layer: bool, /// workspace (`sticky` = on all of them)
    pub ws: u8 }

/// What the desktop has to do because of something that happened in the overview.
pub enum OvAct { Focus(u32), Close(u32), SwitchWs(usize), NewWs, RemoveWs(usize), MoveWin(u32, usize) }

/// Everything the overview needs to know about the desktop this frame.
pub struct OvIn<'a> {
    pub wins: &'a [OvWin], pub layers: &'a [&'a Canvas],
    pub cur_ws: usize, pub ws_count: usize, pub max_ws: usize, pub dynamic: bool, pub all_ws: bool, pub sticky: u8,
    pub pinned: &'a [AppKind], pub running: &'a [AppKind],
    /// search results for `Overview::query()` (empty unless the query is)
    pub hits: &'a [Hit],
    /// pixels the real dock / taskbar occupies at the bottom (0 when the dash is in charge)
    pub bottom: f32,
}

struct Slot { id: u32, from: Rect, to: Rect, k: f32 }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Tgt { None, Inert, Win(u32), WinX(u32), Ws(usize), WsX(usize), New, Dash(AppKind), ShowApps, Hit(usize), App(AppKind) }

pub struct Overview {
    open: bool, t: Spring, slots: Vec<Slot>,
    press: Option<(Tgt, Pt)>, drag: Option<u32>,
    /// wallpaper pre-darkened once (instead of a full-screen blend every frame)
    bg: Option<Canvas>, bg_key: usize,
    query: String, blink: f32, apps: bool, sel: usize,
    moving: bool,
    /// caret phase (on/off) the last drawn frame showed; `None` while no search field is on screen
    caret: Option<bool>,
}

const DRAG_START: f32 = 8.0;

impl Overview {
    pub fn new() -> Overview { Overview { open: false, t: Spring::new(0.0, 0.46, 0.84), slots: Vec::new(), press: None, drag: None, bg: None, bg_key: usize::MAX, query: String::new(), blink: 0.0, apps: false, sel: 0, moving: false, caret: None } }
    fn reset(&mut self) { self.press = None; self.drag = None; self.query.clear(); self.apps = false; self.sel = 0; }
    pub fn toggle(&mut self) { if self.open { self.open = false; } else { self.reset(); self.open = true; } }
    /// Open straight into the app grid (GNOME "Show Applications"); pressing it again closes.
    pub fn open_apps(&mut self) { if self.open && self.apps { self.open = false; } else { self.reset(); self.open = true; self.apps = true; } }
    pub fn close(&mut self) { self.open = false; self.press = None; self.drag = None; }
    pub fn is_open(&self) -> bool { self.open }
    /// The blinking caret in the search field flipped since the last frame was drawn (the retained scene must be redrawn).
    pub fn caret_stale(&self, now: f32) -> bool { self.open && matches!(self.caret, Some(c) if c != crate::ui::caret_on(now, self.blink)) }
    pub fn visible(&self) -> bool { self.open || self.t.x.abs() > 0.003 || !self.t.settled() }
    pub fn query(&self) -> &str { &self.query }
    /// Needs a redraw even without input? (only while something is still moving — an idle open overview costs nothing)
    /// `open` flips at once but the spring only gets its new target while drawing, so a command that opens/closes the overview
    /// with no pointer input (a shortcut handled elsewhere, the host, a test) must still count as busy until `t` has caught up.
    /// Drop the cached darkened wallpaper (rebuilt in ~2 ms next time Mission Control opens).
    pub fn release_bg(&mut self) { self.bg = None; self.bg_key = usize::MAX; }
    pub fn bg_bytes(&self) -> usize { self.bg.as_ref().map(|b| b.heap_bytes()).unwrap_or(0) }
    pub fn busy(&self) -> bool { !self.t.settled() || self.moving || self.drag.is_some() || (self.open && self.t.x < 0.99) || (!self.open && self.t.x > 0.01) }

    /// Window grid: as square as the area allows, last row centred, each window scaled to fit its cell (never enlarged).
    fn grid(area: Rect, wins: &[&OvWin], label_above: bool) -> Vec<Rect> {
        let n = wins.len();
        if n == 0 { return Vec::new(); }
        let cols = (ceil(sqrt(n as f32 * area.w / area.h.max(1.0))) as usize).clamp(1, n);
        let rows = (n + cols - 1) / cols;
        let (cw, ch) = (area.w / cols as f32, area.h / rows as f32);
        // slots follow window creation order, not stacking order, so the grid doesn't reshuffle every time a window is raised
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|&i| wins[i].id);
        let mut out = alloc::vec![Rect::ZERO; n];
        for (p, &i) in order.iter().enumerate() {
            let w = wins[i];
            let (row, col) = (p / cols, p % cols);
            let in_row = cols.min(n - row * cols);
            let ox = (cols - in_row) as f32 * cw * 0.5;
            let cell = Rect::new(area.x + ox + col as f32 * cw, area.y + row as f32 * ch, cw, ch);
            let (ww, wh) = (w.rect.w.max(80.0), w.rect.h.max(60.0));
            let s = ((cell.w - 36.0) / ww).min((cell.h - 70.0) / wh).min(1.0).max(0.08);
            let (tw, th) = (ww * s, wh * s);
            let top = if label_above { cell.y + 30.0 + (cell.h - 70.0 - th) * 0.5 } else { cell.y + (cell.h - 34.0 - th) * 0.5 + 8.0 };
            out[i] = Rect::new(cell.cx() - tw * 0.5, top, tw, th);
        }
        out
    }

    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect, wp: &Canvas, wp_key: usize, inp: &OvIn) -> Option<OvAct> {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 });
        self.t.update(dt);
        if !self.open && self.t.x < 0.003 { self.slots.clear(); self.press = None; self.drag = None; self.moving = false; return None; }
        let t = self.t.x;
        let tc = saturate(t);
        let th = *cx.th;
        let dash_on = false;

        // ── keys ──
        let mut enter = false;
        if self.open {
            let keys = cx.io.keys.clone();
            let typing = true; // type anywhere in the overview to search apps, files and settings
            for k in keys.iter() {
                match k.key {
                    Key::Escape => { if !self.query.is_empty() { self.query.clear(); } else if self.apps { self.apps = false; } else { self.open = false; } }
                    Key::Enter => enter = true,
                    Key::Down if typing => self.sel += 1,
                    Key::Up if typing => self.sel = self.sel.saturating_sub(1),
                    Key::Char if typing && !k.ctrl && !k.alt => { self.query.push(k.ch); self.sel = 0; self.blink = crate::ui::caret_reset(cx.io.time); }
                    Key::Space if typing && !self.query.is_empty() => { self.query.push(' '); }
                    Key::Backspace if typing => { self.query.pop(); self.sel = 0; }
                    _ => {}
                }
            }
        }
        self.caret = None;
        let style = if self.apps || !self.query.is_empty() { OvMode::Activities } else { OvMode::Mission };
        let searching = !self.query.is_empty();
        let m = cx.io.mouse;

        // ── layout ──
        let aspect = screen.w / screen.h.max(1.0);
        let n_ws = inp.ws_count.max(1);
        let can_add = !inp.dynamic && n_ws < inp.max_ws;
        let can_del = !inp.dynamic && n_ws > 1;
        let show_strip = !self.apps && !searching;
        let bar = bar_h();
        let dash_h = 64.0;
        let bottom_res = if dash_on { 12.0 + dash_h + 12.0 } else { inp.bottom + 14.0 };
        let tile_h = match style { OvMode::Mission => 84.0, OvMode::TaskView => 98.0, OvMode::Activities => 88.0 };
        let search_r = Rect::new(screen.cx() - 190.0, bar + 16.0 - (1.0 - tc) * 18.0, 380.0, 38.0);
        let mut strip: Vec<(Tgt, Rect)> = Vec::new();
        let mut band = Rect::ZERO;
        let mut strip_slide = 0.0; // pixels the strip is pushed off its resting place while opening
        let mut strip_bottom = bar + 14.0; // where the content below it starts
        let mut strip_top_limit = screen.h - bottom_res; // where content above it must end (Task View)
        if show_strip {
            let tiles = n_ws + can_add as usize;
            let mut tw = tile_h * aspect; let mut gap = 14.0;
            let total = tiles as f32 * tw + (tiles.saturating_sub(1)) as f32 * gap;
            let kfit = ((screen.w - 80.0) / total.max(1.0)).min(1.0);
            tw *= kfit; gap *= kfit;
            let h = tile_h * kfit;
            let total = tiles as f32 * tw + (tiles.saturating_sub(1)) as f32 * gap;
            let x0 = screen.cx() - total * 0.5;
            let y = match style {
                OvMode::Mission => bar + 14.0,
                OvMode::Activities => search_r.bottom() + 16.0 + 0.0,
                OvMode::TaskView => screen.h - bottom_res - 34.0 - h,
            };
            let mut x = x0;
            let new_first = style == OvMode::TaskView;
            if can_add && new_first { strip.push((Tgt::New, Rect::new(x, y, tw, h))); x += tw + gap; }
            for i in 0..n_ws { strip.push((Tgt::Ws(i), Rect::new(x, y, tw, h))); x += tw + gap; }
            if can_add && !new_first { strip.push((Tgt::New, Rect::new(x, y, tw, h))); }
            match style {
                OvMode::TaskView => { band = Rect::new(0.0, y - 18.0, screen.w, h + 18.0 + 40.0); strip_top_limit = band.y - 8.0; strip_slide = (1.0 - tc) * (h + 90.0); }
                OvMode::Mission => { strip_bottom = y + h + 30.0; strip_slide = -(1.0 - tc) * (h + 60.0); }
                OvMode::Activities => { strip_bottom = y + h + 22.0; strip_slide = -(1.0 - tc) * (h + 80.0); }
            }
            for (_, r) in strip.iter_mut() { r.y += strip_slide; }
            band.y += strip_slide;
        } else if style == OvMode::Activities { strip_bottom = search_r.bottom() + 20.0; }

        // dash (GNOME): pinned + running apps and a "show apps" button
        let mut dash: Vec<(Tgt, Rect)> = Vec::new();
        let mut dash_r = Rect::ZERO;
        if dash_on {
            let mut apps: Vec<AppKind> = inp.pinned.to_vec();
            for k in inp.running.iter() { if !apps.contains(k) { apps.push(*k); } }
            let sz = 44.0; let gap = 10.0;
            let w = apps.len() as f32 * (sz + gap) + gap + 18.0 + sz + gap;
            let y = screen.h - 12.0 - dash_h + (1.0 - tc) * (dash_h + 24.0);
            dash_r = Rect::new(screen.cx() - w * 0.5, y, w, dash_h);
            let mut x = dash_r.x + gap;
            for k in apps.iter() { dash.push((Tgt::Dash(*k), Rect::new(x, dash_r.cy() - sz * 0.5 - 2.0, sz, sz))); x += sz + gap; }
            x += 18.0;
            dash.push((Tgt::ShowApps, Rect::new(x, dash_r.cy() - sz * 0.5 - 2.0, sz, sz)));
        }

        // search results / app grid
        let rh = 46.0;
        let hits_r = Rect::new(screen.cx() - 280.0, search_r.bottom() + 12.0, 560.0, inp.hits.len() as f32 * rh + 16.0);
        let hit_rows: Vec<Rect> = (0..inp.hits.len()).map(|i| Rect::new(hits_r.x + 8.0, hits_r.y + 8.0 + i as f32 * rh, hits_r.w - 16.0, rh - 2.0)).collect();
        let mut app_cells: Vec<(AppKind, String, Rect)> = Vec::new();
        if self.apps {
            let q = self.query.to_lowercase();
            let mut list: Vec<(AppKind, String)> = Vec::new();
            for a in cx.sys.reg.apps.iter() { if let Some(k) = a.kind { if q.is_empty() || a.name.to_lowercase().contains(&q) { list.push((k, a.name.clone())); } } }
            let (cw, chh) = (136.0, 124.0);
            let area = Rect::new(60.0, strip_bottom + 6.0, screen.w - 120.0, (screen.h - bottom_res - strip_bottom - 6.0).max(100.0));
            let cols = ((area.w / cw) as usize).clamp(1, 8).min(list.len().max(1));
            let rows = (list.len() + cols - 1) / cols.max(1);
            let (gw, gh) = (cols as f32 * cw, rows as f32 * chh);
            let (gx, gy) = (screen.cx() - gw * 0.5, area.y + ((area.h - gh) * 0.5).max(0.0));
            for (i, (k, name)) in list.into_iter().enumerate() { let (c, r) = (i % cols, i / cols); app_cells.push((k, name, Rect::new(gx + c as f32 * cw, gy + r as f32 * chh, cw, chh))); }
        }

        // windows
        let vis: Vec<usize> = (0..inp.wins.len()).filter(|&i| { let w = &inp.wins[i]; inp.all_ws || w.ws == inp.sticky || w.ws as usize == inp.cur_ws }).collect();
        let show_wins = !self.apps && !searching;
        let label_above = style == OvMode::TaskView;
        let (area_top, area_bot) = match style {
            OvMode::Mission => (strip_bottom, screen.h - bottom_res),
            OvMode::TaskView => (bar.max(0.0) + 20.0, strip_top_limit),
            OvMode::Activities => (strip_bottom, screen.h - bottom_res),
        };
        let area = Rect::new(60.0, area_top, screen.w - 120.0, (area_bot - area_top).max(80.0));
        let vw: Vec<&OvWin> = vis.iter().map(|&i| &inp.wins[i]).collect();
        let targets = Self::grid(area, &vw, label_above);
        for (j, w) in vw.iter().enumerate() {
            let to = targets[j];
            match self.slots.iter().position(|s| s.id == w.id) {
                Some(si) => {
                    let s = &mut self.slots[si];
                    if fabs(s.to.x - to.x) + fabs(s.to.y - to.y) + fabs(s.to.w - to.w) > 0.5 { let cur = s.from.lerp(&s.to, ease_in_out(s.k)); s.from = cur; s.to = to; s.k = 0.0; }
                    s.k = (s.k + dt / 0.30).min(1.0);
                }
                None => self.slots.push(Slot { id: w.id, from: to, to, k: 1.0 }),
            }
        }
        self.slots.retain(|s| vw.iter().any(|w| w.id == s.id));
        self.moving = self.slots.iter().any(|s| s.k < 1.0);
        let mut shown: Vec<Rect> = Vec::with_capacity(vw.len());
        for w in vw.iter() {
            let s = self.slots.iter().find(|s| s.id == w.id).unwrap();
            let tgt = s.from.lerp(&s.to, ease_in_out(s.k));
            shown.push(w.rect.lerp(&tgt, t.clamp(-0.05, 1.08)));
        }
        let close_rect = |r: Rect| -> Rect { match style { OvMode::Mission => Rect::new(r.x - 7.0, r.y - 7.0, 22.0, 22.0), OvMode::TaskView => Rect::new(r.right() - 30.0, r.y + 6.0, 24.0, 24.0), OvMode::Activities => Rect::new(r.right() - 14.0, r.y - 14.0, 28.0, 28.0) } };

        // ── what is under the pointer ──
        let live = self.open && cx.io.hot;
        let mut hov = Tgt::None;
        let mut hov_win: Option<usize> = None;
        if live {
            if show_wins { for i in (0..vw.len()).rev() { if shown[i].inset(-4.0).contains(m.x, m.y) || close_rect(shown[i]).contains(m.x, m.y) { hov_win = Some(i); break; } } }
            if let Some(i) = hov_win { hov = if close_rect(shown[i]).contains(m.x, m.y) { Tgt::WinX(vw[i].id) } else { Tgt::Win(vw[i].id) }; }
            if self.apps { for (k, _, r) in app_cells.iter() { if r.inset(6.0).contains(m.x, m.y) { hov = Tgt::App(*k); } } }
            if searching && !self.apps { for (i, r) in hit_rows.iter().enumerate() { if r.contains(m.x, m.y) { hov = Tgt::Hit(i); } } if hits_r.contains(m.x, m.y) && !matches!(hov, Tgt::Hit(_)) { hov = Tgt::Inert; } }
            for (g, r) in strip.iter() {
                if r.inset(-4.0).contains(m.x, m.y) {
                    hov = *g;
                    if let Tgt::Ws(i) = g { if can_del && Rect::new(r.right() - 24.0, r.y + 4.0, 20.0, 20.0).contains(m.x, m.y) && !self.drag.is_some() { hov = Tgt::WsX(*i); } }
                }
            }
            if band.h > 0.0 && matches!(hov, Tgt::None) && band.contains(m.x, m.y) { hov = Tgt::Inert; }
            if dash_on && dash_r.inset(-6.0).contains(m.x, m.y) { hov = Tgt::Inert; for (g, r) in dash.iter() { if r.inset(-4.0).contains(m.x, m.y) { hov = *g; } } }
            if style == OvMode::Activities && search_r.contains(m.x, m.y) { hov = Tgt::Inert; }
        }
        if !live { self.press = None; }
        // ── press / drag / release ──
        let mut act: Option<OvAct> = None;
        if live {
            if cx.io.pressed { self.press = Some((hov, m)); }
            if cx.io.down && self.drag.is_none() { if let Some((Tgt::Win(id), p0)) = self.press { let (dx, dy) = (m.x - p0.x, m.y - p0.y); if dx * dx + dy * dy > DRAG_START * DRAG_START && show_strip && !strip.is_empty() { self.drag = Some(id); } } }
            if cx.io.released {
                let pr = self.press.take();
                if let Some(id) = self.drag.take() {
                    match hov { Tgt::Ws(i) | Tgt::WsX(i) => act = Some(OvAct::MoveWin(id, i)), Tgt::New => act = Some(OvAct::MoveWin(id, usize::MAX)), _ => {} }
                } else if let Some((pt, _)) = pr {
                    if pt == hov {
                        match hov {
                            Tgt::Win(id) => { act = Some(OvAct::Focus(id)); self.open = false; }
                            Tgt::WinX(id) => act = Some(OvAct::Close(id)),
                            Tgt::Ws(i) => { if i == inp.cur_ws { self.open = false; } else { act = Some(OvAct::SwitchWs(i)); } }
                            Tgt::WsX(i) => act = Some(OvAct::RemoveWs(i)),
                            Tgt::New => act = Some(OvAct::NewWs),
                            Tgt::Dash(k) => { cx.cmds.push(Cmd::Open(k)); self.open = false; }
                            Tgt::ShowApps => { self.apps = !self.apps; self.query.clear(); self.sel = 0; }
                            Tgt::Hit(i) => { if let Some(h) = inp.hits.get(i) { run_hit(h.clone(), cx.cmds); self.open = false; } }
                            Tgt::App(k) => { cx.cmds.push(Cmd::Open(k)); self.open = false; }
                            Tgt::None => { self.open = false; }
                            Tgt::Inert => {}
                        }
                    }
                }
            }
        }
        // keyboard: Enter launches the selected search result / first app
        if enter && self.open {
            if self.apps && !app_cells.is_empty() { cx.cmds.push(Cmd::Open(app_cells[self.sel.min(app_cells.len() - 1)].0)); self.open = false; }
            else if searching && !inp.hits.is_empty() { let i = self.sel.min(inp.hits.len() - 1); run_hit(inp.hits[i].clone(), cx.cmds); self.open = false; }
        }
        self.sel = self.sel.min(if self.apps { app_cells.len().saturating_sub(1) } else { inp.hits.len().saturating_sub(1) });

        // ═══════════ draw ═══════════
        // backdrop: the bare wallpaper (hides the live windows) + a dark veil; GNOME dims a little less, Task View a little more
        let veil: u32 = match style { OvMode::Mission => 120, OvMode::TaskView => 150, OvMode::Activities => 135 };
        let key = wp_key * 4 + veil as usize % 4 + (veil as usize / 8);
        if self.bg.as_ref().map(|b| b.w != wp.w || b.h != wp.h).unwrap_or(true) || self.bg_key != key {
            let mut b = Canvas::new(wp.w, wp.h);
            for (d, s) in b.px.iter_mut().zip(wp.px.iter()) { *d = mix_pix(*s, 0x0008_0A1A, veil); }
            self.bg = Some(b); self.bg_key = key;
        }
        if let Some(b) = self.bg.as_ref() { cx.cv.blit_rounded(b, 0, 0, 0.0, (saturate(tc * 1.6) * 255.0) as u32); }

        // task view band
        if band.h > 0.0 {
            cx.cv.fill_rect(band, Color::rgba(10, 12, 24, (110.0 * tc) as u8));
            cx.cv.fill_rect(Rect::new(0.0, band.y, band.w, 1.0), Color::rgba(255, 255, 255, (26.0 * tc) as u8));
        }

        // workspace strip
        let k_over = tc.min(1.0);
        for (g, r) in strip.iter() {
            let r = *r;
            match *g {
                Tgt::Ws(i) => {
                    let is_cur = i == inp.cur_ws;
                    let hv = cx.anim(id2(id_of("ovws"), i as u32), if hov == Tgt::Ws(i) || hov == Tgt::WsX(i) { 1.0 } else { 0.0 });
                    let drop = self.drag.is_some() && (hov == Tgt::Ws(i) || hov == Tgt::WsX(i));
                    let rad = (r.h * 0.11).clamp(5.0, 12.0);
                    cx.cv.shadow_rrect(r.offset(0.0, 5.0), rad, 12.0, Color::rgba(0, 0, 0, (90.0 * k_over) as u8), true);
                    cx.cv.push_clip(r);
                    cx.cv.blit_scaled(wp, r, rad, 1.0);
                    cx.cv.fill_rrect(r, rad, Color::rgba(0, 0, 0, if is_cur { 20 } else { 70 }));
                    let k = r.w / screen.w.max(1.0);
                    for (j, w) in inp.wins.iter().enumerate() {
                        if w.minimized || !(w.ws == inp.sticky || w.ws as usize == i) { continue; }
                        let wr = Rect::new(r.x + w.rect.x * k, r.y + w.rect.y * k, (w.rect.w * k).max(2.0), (w.rect.h * k).max(2.0));
                        if w.has_layer && j < inp.layers.len() { cx.cv.blit_scaled(inp.layers[j], wr, (3.0 * k * 4.0).clamp(1.5, 4.0), 1.0); } else { cx.cv.fill_rrect(wr, 2.0, th.window_bg()); }
                    }
                    cx.cv.pop_clip();
                    if is_cur { cx.cv.stroke_rrect(r.inset(-1.5), rad + 1.5, 2.6, th.accent().fade(k_over)); }
                    else if hv > 0.01 { cx.cv.stroke_rrect(r.inset(-1.0), rad + 1.0, 1.6, Color::rgba(255, 255, 255, (150.0 * hv) as u8)); }
                    if drop { cx.cv.stroke_rrect(r.inset(-3.0), rad + 3.0, 3.0, th.accent()); cx.cv.fill_rrect(r, rad, th.accent().fade(0.22)); }
                    if style != OvMode::Activities {
                        let label = alloc::format!("Desktop {}", i + 1);
                        cx.text_in(Rect::new(r.x - 20.0, r.bottom() + 6.0, r.w + 40.0, 18.0), &label, 12.0, if is_cur { Weight::Semibold } else { Weight::Medium }, Color::rgba(255, 255, 255, ((if is_cur { 240.0 } else { 190.0 }) * k_over) as u8), Align::Center);
                    }
                    if can_del && hv > 0.05 && self.drag.is_none() {
                        let xr = Rect::new(r.right() - 24.0, r.y + 4.0, 20.0, 20.0);
                        let xh = cx.anim(id2(id_of("ovwsx"), i as u32), if hov == Tgt::WsX(i) { 1.0 } else { 0.0 });
                        cx.cv.fill_circle(xr.cx(), xr.cy(), 9.0 * hv, Color::rgba(30, 30, 36, 190).mix(Color::rgb(232, 64, 48), xh).fade(hv));
                        let c = Color::WHITE.fade(hv);
                        cx.cv.line(Pt::new(xr.cx() - 3.2, xr.cy() - 3.2), Pt::new(xr.cx() + 3.2, xr.cy() + 3.2), 1.5, c);
                        cx.cv.line(Pt::new(xr.cx() + 3.2, xr.cy() - 3.2), Pt::new(xr.cx() - 3.2, xr.cy() + 3.2), 1.5, c);
                    }
                }
                _ => {
                    let hv = cx.anim(id_of("ovnew"), if hov == Tgt::New { 1.0 } else { 0.0 });
                    let rad = (r.h * 0.11).clamp(5.0, 12.0);
                    let drop = self.drag.is_some() && hov == Tgt::New;
                    cx.cv.fill_rrect(r, rad, Color::rgba(255, 255, 255, (30.0 + 34.0 * hv) as u8).fade(k_over));
                    cx.cv.stroke_rrect(r, rad, 1.2, Color::rgba(255, 255, 255, if drop { 230 } else { (60.0 + 60.0 * hv) as u8 }).fade(k_over));
                    draw_icon(cx.cv, Icon::Plus, Rect::new(r.cx() - 11.0, r.cy() - 11.0, 22.0, 22.0), Color::rgba(255, 255, 255, (210.0 * k_over) as u8));
                    if style == OvMode::TaskView { cx.text_in(Rect::new(r.x - 10.0, r.bottom() + 6.0, r.w + 20.0, 18.0), "New desktop", 12.0, Weight::Medium, Color::rgba(255, 255, 255, (200.0 * k_over) as u8), Align::Center); }
                }
            }
        }

        // search pill (GNOME)
        if style == OvMode::Activities {
            let a = tc;
            cx.glass_style(search_r, &th.glass(GlassKind::Clear, 19.0));
            draw_icon(cx.cv, Icon::Search, Rect::new(search_r.x + 14.0, search_r.cy() - 8.0, 16.0, 16.0), Color::rgba(255, 255, 255, (200.0 * a) as u8));
            let fr = Rect::new(search_r.x + 40.0, search_r.y, search_r.w - 52.0, search_r.h);
            if self.query.is_empty() { cx.text_in(fr, "Type to search", 15.0, Weight::Regular, Color::rgba(255, 255, 255, (150.0 * a) as u8), Align::Left); }
            else { cx.text_in(fr, &self.query, 15.0, Weight::Regular, Color::rgba(255, 255, 255, (245.0 * a) as u8), Align::Left); }
            let caret_on = self.open && crate::ui::caret_on(cx.io.time, self.blink); self.caret = Some(caret_on);
            if caret_on { let tw = cx.measure(&self.query, 15.0, Weight::Regular); cx.cv.fill_rect(Rect::new(fr.x + tw + 1.0, search_r.cy() - 9.0, 1.5, 18.0), Color::WHITE.fade(a)); }
        }

        // search results
        if searching && !self.apps && !inp.hits.is_empty() {
            cx.cv.shadow_rrect(hits_r.offset(0.0, 8.0), 22.0, 24.0, th.shadow(0.22 * tc), true);
            cx.glass_style(hits_r, &th.glass(GlassKind::Clear, 22.0));
            for (i, h) in inp.hits.iter().enumerate() {
                let rr = hit_rows[i];
                let on = self.sel == i || hov == Tgt::Hit(i);
                let st_ = cx.anim(id2(id_of("ovhit"), i as u32), if on { 1.0 } else { 0.0 });
                if st_ > 0.01 { cx.cv.fill_rrect(rr, 13.0, th.accent().fade(st_ * tc)); }
                let ir = Rect::new(rr.x + 8.0, rr.y + 5.0, 34.0, 34.0);
                match &h.kind {
                    HitKind::App(k) => cx.app_icon(*k, ir),
                    HitKind::Pane(p) => { let (_, ic, col) = crate::apps::settings::PANES[*p]; cx.cv.fill_rrect(ir.inset(3.0), 8.0, Color::hex(col)); draw_icon(cx.cv, ic, ir.inset(8.0), Color::WHITE); }
                    HitKind::Path(_) => cx.file_icon(FileKind::Folder, ir),
                    HitKind::Command(_) => { cx.cv.fill_rrect(ir.inset(3.0), 8.0, Color::hex(0xFF453A)); draw_icon(cx.cv, Icon::Power, ir.inset(8.0), Color::WHITE); }
                }
                let (c1, c2) = if self.sel == i { (Color::WHITE, Color::rgba(255, 255, 255, 190)) } else { (th.label(), th.label2()) };
                cx.text(rr.x + 54.0, rr.cy() - 2.0, &h.name, 14.5, Weight::Medium, c1);
                cx.text(rr.x + 54.0, rr.cy() + 13.0, &h.sub, 11.5, Weight::Regular, c2);
            }
        } else if searching && !self.apps {
            cx.text_in(Rect::new(0.0, screen.h * 0.4, screen.w, 24.0), "No results", 18.0, Weight::Medium, Color::rgba(255, 255, 255, (190.0 * tc) as u8), Align::Center);
        }

        // app grid (GNOME "Show Applications" / Start-less launchers)
        if self.apps {
            for (i, (k, name, cell)) in app_cells.iter().enumerate() {
                let ti = saturate(t * 1.7 - i as f32 * 0.03);
                let ez = 1.0 - (1.0 - ti) * (1.0 - ti);
                let hv = cx.anim(id2(id_of(name), 0x2B7), if hov == Tgt::App(*k) || self.sel == i { 1.0 } else { 0.0 });
                let sz = 76.0 * (0.8 + 0.2 * ez) * (1.0 + 0.06 * hv);
                let ir = Rect::new(cell.cx() - sz * 0.5, cell.y + 10.0 + (76.0 - sz) * 0.5, sz, sz);
                if hv > 0.02 { cx.cv.fill_rrect(cell.inset(6.0), 18.0, Color::rgba(255, 255, 255, (34.0 * hv) as u8)); }
                cx.cv.shadow_rrect(ir.offset(0.0, 5.0), sz * 0.225, 12.0, Color::rgba(0, 0, 0, (90.0 * ez) as u8), false);
                cx.app_icon(*k, ir);
                cx.text_in(Rect::new(cell.x, cell.y + 94.0, cell.w, 18.0), name, 13.0, Weight::Medium, Color::rgba(255, 255, 255, (235.0 * ez) as u8), Align::Center);
            }
            if app_cells.is_empty() { cx.text_in(Rect::new(0.0, screen.h * 0.45, screen.w, 24.0), "No results", 18.0, Weight::Medium, Color::rgba(255, 255, 255, (190.0 * tc) as u8), Align::Center); }
        }

        // windows (back to front so the hovered one grows over its neighbours)
        if show_wins {
            let order: Vec<usize> = { let mut o: Vec<usize> = (0..vw.len()).collect(); if let Some(h) = hov_win { o.retain(|x| *x != h); o.push(h); } o };
            for &i in order.iter() {
                let w = vw[i];
                let hv = cx.anim(id2(id_of("ovwin"), w.id), if hov_win == Some(i) && self.drag.is_none() { 1.0 } else { 0.0 });
                let base = shown[i];
                let dragging = self.drag == Some(w.id);
                let grow = 1.0 + 0.03 * hv;
                let r = Rect::new(base.cx() - base.w * grow * 0.5, base.cy() - base.h * grow * 0.5, base.w * grow, base.h * grow);
                let rad = (cx.sys.shell.corner * r.w / w.rect.w.max(1.0)).clamp(5.0, 24.0);
                cx.cv.shadow_rrect(r.offset(0.0, 10.0 * tc), rad, 22.0, Color::rgba(0, 0, 0, ((if dragging { 60.0 } else { 130.0 }) * tc) as u8), true);
                let alpha = if dragging { 0.35 } else if w.minimized { 0.72 } else { 1.0 };
                if w.has_layer { let li = vis[i]; if li < inp.layers.len() { cx.cv.blit_scaled(inp.layers[li], r, rad, alpha); } } else { cx.cv.fill_rrect(r, rad, th.window_bg()); }
                if hv > 0.01 { cx.cv.stroke_rrect(r.inset(-1.5), rad + 1.5, 3.0, th.accent().fade(hv)); }
                // title
                let a = saturate((tc - 0.35) / 0.65);
                if a > 0.01 && !dragging {
                    match style {
                        OvMode::Mission => {
                            let name = cx.fonts.fit(&w.title, 12.5, Weight::Medium, (r.w + 40.0).max(120.0));
                            let tw = cx.measure(&name, 12.5, Weight::Medium);
                            let ix = r.cx() - (tw + 22.0) * 0.5;
                            let ir = Rect::new(ix, r.bottom() + 10.0, 16.0, 16.0);
                            cx.app_icon(w.kind, ir);
                            cx.text(ix + 22.0, ir.cy() + 4.4, &name, 12.5, Weight::Medium, Color::rgba(255, 255, 255, (235.0 * a) as u8));
                        }
                        OvMode::TaskView => {
                            let name = cx.fonts.fit(&w.title, 12.5, Weight::Medium, (r.w - 26.0).max(60.0));
                            let ir = Rect::new(r.x + 2.0, r.y - 24.0, 18.0, 18.0);
                            cx.app_icon(w.kind, ir);
                            cx.text(ir.right() + 8.0, ir.cy() + 4.4, &name, 12.5, Weight::Medium, Color::rgba(255, 255, 255, (235.0 * a) as u8));
                        }
                        OvMode::Activities => {
                            let ir = Rect::new(r.cx() - 18.0, r.bottom() - 18.0, 36.0, 36.0);
                            cx.cv.shadow_rrect(ir.offset(0.0, 3.0), 8.0, 8.0, Color::rgba(0, 0, 0, (90.0 * a) as u8), false);
                            cx.app_icon(w.kind, ir);
                            let name = cx.fonts.fit(&w.title, 13.0, Weight::Medium, (r.w + 30.0).max(110.0));
                            cx.text_in(Rect::new(r.cx() - (r.w + 40.0) * 0.5, ir.bottom() + 6.0, r.w + 40.0, 18.0), &name, 13.0, Weight::Medium, Color::rgba(255, 255, 255, (235.0 * a) as u8), Align::Center);
                        }
                    }
                }
                // close button on hover
                if hv > 0.05 && self.open && !dragging {
                    let cb = close_rect(r);
                    let ch = hov == Tgt::WinX(w.id);
                    let k = cx.anim(id2(id_of("ovx"), w.id), if ch { 1.0 } else { 0.0 });
                    match style {
                        OvMode::Mission => { cx.cv.fill_circle(cb.cx(), cb.cy(), 11.0 * hv, Color::rgb(255, 69, 58).mix(Color::rgb(255, 110, 96), k)); }
                        OvMode::TaskView => { cx.cv.fill_rrect(cb, 7.0, Color::rgba(20, 22, 30, 170).mix(Color::rgb(196, 43, 28), k).fade(hv)); }
                        OvMode::Activities => { cx.cv.fill_circle(cb.cx(), cb.cy(), 12.0 * hv, Color::rgba(34, 34, 40, 230).mix(Color::rgb(232, 64, 48), k)); }
                    }
                    let c = Color::WHITE.fade(hv);
                    cx.cv.line(Pt::new(cb.cx() - 3.6, cb.cy() - 3.6), Pt::new(cb.cx() + 3.6, cb.cy() + 3.6), 1.7, c);
                    cx.cv.line(Pt::new(cb.cx() + 3.6, cb.cy() - 3.6), Pt::new(cb.cx() - 3.6, cb.cy() + 3.6), 1.7, c);
                }
            }
            if vw.is_empty() && self.open {
                cx.text_in(Rect::new(0.0, area.cy() - 12.0, screen.w, 24.0), "No open windows", 18.0, Weight::Medium, Color::rgba(255, 255, 255, (200.0 * tc) as u8), Align::Center);
            }
        }

        // dash (GNOME)
        if dash_on {
            let a = tc;
            cx.cv.shadow_rrect(dash_r.offset(0.0, 6.0), 22.0, 20.0, Color::rgba(0, 0, 0, (90.0 * a) as u8), true);
            cx.cv.fill_rrect(dash_r, 22.0, Color::rgba(28, 28, 34, (222.0 * a) as u8));
            cx.cv.stroke_rrect(dash_r, 22.0, 1.0, Color::rgba(255, 255, 255, (28.0 * a) as u8));
            for (g, r) in dash.iter() {
                match *g {
                    Tgt::Dash(k) => {
                        let hv = cx.anim(id2(id_of("ovdash"), k as u32), if hov == Tgt::Dash(k) { 1.0 } else { 0.0 });
                        if hv > 0.01 { cx.cv.fill_rrect(r.inset(-5.0), 14.0, Color::rgba(255, 255, 255, (34.0 * hv) as u8)); }
                        cx.app_icon(k, *r);
                        if inp.running.contains(&k) { cx.cv.fill_circle(r.cx(), dash_r.bottom() - 6.0, 2.2, Color::rgba(255, 255, 255, (230.0 * a) as u8)); }
                    }
                    _ => {
                        let on = self.apps;
                        let hv = cx.anim(id_of("ovshowapps"), if hov == Tgt::ShowApps || on { 1.0 } else { 0.0 });
                        cx.cv.fill_rect(Rect::new(r.x - 12.0, dash_r.cy() - 16.0, 1.0, 32.0), Color::rgba(255, 255, 255, (50.0 * a) as u8));
                        if hv > 0.01 { cx.cv.fill_rrect(r.inset(-5.0), 14.0, Color::rgba(255, 255, 255, (40.0 * hv) as u8)); }
                        for gy in 0..3 { for gx in 0..3 { cx.cv.fill_circle(r.cx() + (gx as f32 - 1.0) * 9.0, r.cy() + (gy as f32 - 1.0) * 9.0, 2.6, Color::rgba(255, 255, 255, (235.0 * a) as u8)); } }
                    }
                }
            }
        }

        // dragged window follows the pointer
        if let Some(id) = self.drag {
            if let Some(j) = vw.iter().position(|w| w.id == id) {
                let w = vw[j];
                let s = (150.0 / w.rect.w.max(1.0)).min(0.5);
                let (dw, dh) = (w.rect.w * s, w.rect.h * s);
                let r = Rect::new(m.x - dw * 0.5, m.y - dh * 0.5, dw, dh);
                cx.cv.shadow_rrect(r.offset(0.0, 10.0), 8.0, 20.0, Color::rgba(0, 0, 0, 140), true);
                if w.has_layer { let li = vis[j]; if li < inp.layers.len() { cx.cv.blit_scaled(inp.layers[li], r, 8.0, 0.95); } } else { cx.cv.fill_rrect(r, 8.0, th.window_bg()); }
                cx.cv.stroke_rrect(r, 8.0, 1.5, Color::rgba(255, 255, 255, 120));
            }
        }
        if live && !matches!(hov, Tgt::None) { *cx.over_widget = true; }
        if self.drag.is_some() { *cx.over_widget = true; }
        act
    }
}
