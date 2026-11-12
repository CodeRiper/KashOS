//! Snap Layouts flyout (hover the maximise button) and Snap Assist (fill the empty zones with your other windows).
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::wm::{self};

/// What the flyout reports when a zone is clicked.
pub struct SnapPick { pub win: u32, pub layout: usize, pub zone: usize, pub rect: Rect }

pub struct SnapFlyout { t: Spring, win: u32, dwell: f32, grace: f32, open: bool, anchor: Rect, panel: Rect, cells: Vec<Rect> }

impl SnapFlyout {
    pub fn new() -> SnapFlyout { SnapFlyout { t: Spring::new(0.0, 0.26, 0.86), win: 0, dwell: 0.0, grace: 0.0, open: false, anchor: Rect::ZERO, panel: Rect::ZERO, cells: Vec::new() } }
    pub fn visible(&self) -> bool { self.open || !self.t.settled() }
    pub fn busy(&self) -> bool { self.open || !self.t.settled() || self.dwell > 0.0 }
    pub fn contains(&self, p: Pt) -> bool { self.visible() && self.t.x > 0.1 && self.panel.inset(-6.0).contains(p.x, p.y) }
    pub fn close(&mut self) { self.open = false; self.dwell = 0.0; self.win = 0; }
    /// Centre of one zone of one layout in the open flyout (tests and demos use it to aim the pointer).
    pub fn zone_center(&self, layout: usize, zone: usize) -> Option<Pt> {
        if !self.open { return None; }
        let c = self.cells.get(layout)?;
        let z = *wm::layout_rects(layout, c.inset(4.0), 3.0).get(zone)?;
        Some(Pt::new(z.cx(), z.cy()))
    }

    /// `hover`: the window whose maximise button the pointer is on right now (with the button's screen rect).
    /// `area` / `gap`: where snapped windows go. Returns the chosen zone when one is clicked.
    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect, hover: Option<(u32, Rect)>, area: Rect, gap: f32) -> Option<SnapPick> {
        let dt = cx.io.dt.min(0.05);
        let m = cx.io.mouse;
        let in_panel = self.open && self.panel.inset(-6.0).contains(m.x, m.y);
        match hover {
            Some((id, r)) => { if id != self.win { self.dwell = 0.0; if self.open { self.open = false; } } self.win = id; self.anchor = r; self.dwell += dt; self.grace = 0.0; if self.dwell > 0.45 && !self.open { self.open = true; self.t.snap(0.0); } }
            None => { if self.open && !in_panel { self.grace += dt; if self.grace > 0.18 { self.close(); } } else if !self.open { self.dwell = 0.0; } }
        }
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if !self.visible() { return None; }
        let th = *cx.th;
        let t = saturate(self.t.x);
        let (panel, cells) = wm::flyout(self.anchor, screen);
        self.panel = panel; self.cells = cells.clone();
        let rr = Rect::new(panel.x, panel.y - (1.0 - t) * 8.0, panel.w, panel.h);
        cx.cv.shadow_rrect(rr.offset(0.0, 8.0), 14.0, 22.0, th.shadow(0.30 * t), false);
        let mut st = th.glass(GlassKind::Popover, 14.0);
        st.tint.a = (st.tint.a as f32 * (0.5 + 0.5 * t)).min(255.0) as u8;
        cx.glass_style(rr, &st);
        if t < 0.5 { return None; }
        let a = saturate((t - 0.5) / 0.5);
        let mut pick = None;
        let live = self.open && cx.io.hot;
        for (i, cell) in cells.iter().enumerate() {
            let c = Rect::new(cell.x, cell.y - (1.0 - t) * 8.0, cell.w, cell.h);
            cx.cv.fill_rrect(c, 8.0, th.pick(Color::rgba(0, 0, 0, 16), Color::rgba(255, 255, 255, 18)).fade(a));
            let zr = wm::layout_rects(i, c.inset(4.0), 3.0);
            for (zi, z) in zr.iter().enumerate() {
                let hv = live && z.contains(m.x, m.y);
                let k = cx.anim(id2(id_of("snapz"), (i * 8 + zi) as u32), if hv { 1.0 } else { 0.0 });
                let base = th.pick(Color::rgba(0, 0, 0, 40), Color::rgba(255, 255, 255, 52));
                cx.cv.fill_rrect(*z, 4.0, base.mix(th.accent(), k).fade(a));
                if hv && cx.io.released && self.win != 0 {
                    pick = Some(SnapPick { win: self.win, layout: i, zone: zi, rect: wm::layout_rects(i, area, gap)[zi] });
                }
            }
        }
        if live && panel.contains(m.x, m.y) { *cx.over_widget = true; }
        if pick.is_some() { self.close(); }
        pick
    }
}

/// A window the assist can offer.
pub struct AssistWin<'a> { pub id: u32, pub kind: AppKind, pub title: String, pub layer: Option<&'a Canvas>, pub rect: Rect }

pub struct SnapAssist { open: bool, t: Spring, zones: Vec<Rect>, done: Vec<u32> }

impl SnapAssist {
    pub fn new() -> SnapAssist { SnapAssist { open: false, t: Spring::new(0.0, 0.3, 0.88), zones: Vec::new(), done: Vec::new() } }
    pub fn is_open(&self) -> bool { self.open }
    pub fn visible(&self) -> bool { self.open || !self.t.settled() }
    pub fn busy(&self) -> bool { self.visible() }
    pub fn close(&mut self) { self.open = false; }
    /// Offer windows for these empty zones; `taken` are the windows already placed.
    pub fn start(&mut self, zones: Vec<Rect>, taken: &[u32]) { if zones.is_empty() { return; } self.zones = zones; self.done = taken.to_vec(); self.open = true; self.t.snap(0.0); }

    /// Draws the picker; returns `(window, zone rect)` when one is chosen.
    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect, wins: &[AssistWin]) -> Option<(u32, Rect)> {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if !self.visible() { return None; }
        let th = *cx.th;
        let t = saturate(self.t.x);
        let m = cx.io.mouse;
        let cands: Vec<&AssistWin> = wins.iter().filter(|w| !self.done.contains(&w.id)).collect();
        if self.open && (cands.is_empty() || self.zones.is_empty()) { self.open = false; }
        cx.cv.fill_rect(screen, Color::rgba(6, 8, 18, (110.0 * t) as u8));
        let mut chosen: Option<(u32, Rect)> = None;
        // the other empty zones are outlined; the first one holds the picker
        for (zi, z) in self.zones.iter().enumerate() {
            let zr = z.inset(2.0);
            if zi == 0 {
                cx.cv.shadow_rrect(zr.offset(0.0, 8.0), 12.0, 22.0, Color::rgba(0, 0, 0, (90.0 * t) as u8), true);
                let mut st = th.glass(GlassKind::Popover, 12.0);
                st.tint.a = (st.tint.a as f32 * t).min(255.0) as u8;
                cx.glass_style(zr, &st);
                cx.cv.stroke_rrect(zr, 12.0, 2.0, th.accent().fade(t));
                cx.text_in(Rect::new(zr.x, zr.y + 10.0, zr.w, 22.0), "Pick a window to snap here", 13.0, Weight::Semibold, th.label().fade(t), Align::Center);
                let (cw, ch) = (156.0f32, 128.0f32);
                let cols = (((zr.w - 16.0) / (cw + 8.0)) as usize).max(1);
                let rows_fit = (((zr.h - 48.0) / (ch + 8.0)) as usize).max(1);
                for (i, w) in cands.iter().enumerate().take(cols * rows_fit) {
                    let (c, r) = (i % cols, i / cols);
                    let n_in_row = cols.min(cands.len().min(cols * rows_fit) - r * cols);
                    let ox = (zr.w - n_in_row as f32 * (cw + 8.0) + 8.0) * 0.5;
                    let cell = Rect::new(zr.x + ox + c as f32 * (cw + 8.0), zr.y + 44.0 + r as f32 * (ch + 8.0), cw, ch);
                    let hv = self.open && cx.io.hot && cell.contains(m.x, m.y);
                    let k = cx.anim(id2(id_of("assist"), w.id), if hv { 1.0 } else { 0.0 });
                    cx.cv.fill_rrect(cell, 10.0, th.pick(Color::rgba(0, 0, 0, 14), Color::rgba(255, 255, 255, 18)).mix(th.accent().fade(0.35), k).fade(t));
                    cx.app_icon(w.kind, Rect::new(cell.x + 8.0, cell.y + 7.0, 16.0, 16.0));
                    let nm = cx.fonts.fit(&w.title, 12.0, Weight::Medium, cell.w - 40.0);
                    cx.text(cell.x + 30.0, cell.y + 19.0, &nm, 12.0, Weight::Medium, th.label().fade(t));
                    let pr = Rect::new(cell.x + 8.0, cell.y + 30.0, cell.w - 16.0, cell.h - 38.0);
                    cx.cv.fill_rrect(pr, 6.0, th.window_bg().fade(t));
                    if let Some(l) = w.layer {
                        let s = (pr.w / w.rect.w.max(1.0)).min(pr.h / w.rect.h.max(1.0));
                        let (dw, dh) = (w.rect.w * s, w.rect.h * s);
                        cx.cv.blit_scaled(l, Rect::new(pr.cx() - dw * 0.5, pr.cy() - dh * 0.5, dw, dh), 4.0, t);
                    }
                    if hv { *cx.over_widget = true; }
                    if hv && cx.io.released { chosen = Some((w.id, *z)); }
                }
            } else {
                cx.cv.fill_rrect(zr, 12.0, Color::rgba(255, 255, 255, (22.0 * t) as u8));
                cx.cv.stroke_rrect(zr, 12.0, 1.5, Color::rgba(255, 255, 255, (90.0 * t) as u8));
            }
        }
        // click anywhere else cancels
        if self.open && cx.io.pressed && chosen.is_none() {
            let in_first = self.zones.first().map(|z| z.contains(m.x, m.y)).unwrap_or(false);
            if !in_first { self.open = false; }
        }
        if let Some((id, _)) = chosen {
            self.done.push(id);
            if !self.zones.is_empty() { self.zones.remove(0); }
            if self.zones.is_empty() { self.open = false; }
        }
        chosen
    }
}
