//! A generic glass context menu: window title bars, taskbar icons, workspace thumbnails… Rows carry a numeric `tag`; `update_draw` returns the chosen tag.
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

#[derive(Clone, Debug)]
pub struct CtxRow { pub label: String, pub tag: u32, pub shortcut: &'static str, pub checked: bool, pub danger: bool, pub enabled: bool, pub sep: bool, pub header: bool }
impl CtxRow {
    fn base(label: &str, tag: u32) -> CtxRow { CtxRow { label: String::from(label), tag, shortcut: "", checked: false, danger: false, enabled: true, sep: false, header: false } }
    pub fn item(label: &str, tag: u32) -> CtxRow { CtxRow::base(label, tag) }
    pub fn sep() -> CtxRow { CtxRow { sep: true, ..CtxRow::base("", 0) } }
    pub fn header(label: &str) -> CtxRow { CtxRow { header: true, enabled: false, ..CtxRow::base(label, 0) } }
    pub fn check(mut self, on: bool) -> CtxRow { self.checked = on; self }
    pub fn danger(mut self) -> CtxRow { self.danger = true; self }
    pub fn kbd(mut self, s: &'static str) -> CtxRow { self.shortcut = s; self }
    pub fn off(mut self) -> CtxRow { self.enabled = false; self }
    fn h(&self) -> f32 { if self.sep { 11.0 } else if self.header { 28.0 } else { 28.0 } }
}

pub struct CtxMenu { open: bool, t: Spring, pub rect: Rect, rows: Vec<CtxRow>, /// what opened it (window id, app id…), handed back by the caller
    pub target: u32, down: Option<usize>, flip: bool }

impl CtxMenu {
    pub fn new() -> CtxMenu { CtxMenu { open: false, t: Spring::new(0.0, 0.2, 0.95), rect: Rect::ZERO, rows: Vec::new(), target: 0, down: None, flip: false } }
    pub fn visible(&self) -> bool { self.open || !self.t.settled() }
    pub fn busy(&self) -> bool { !self.t.settled() }
    pub fn close(&mut self) { self.open = false; self.down = None; }
    pub fn is_open(&self) -> bool { self.open }
    pub fn contains(&self, p: Pt) -> bool { self.visible() && self.rect.inset(-4.0).contains(p.x, p.y) }

    /// Open at `pos`. If it would run off the bottom it opens upward (or, with `above`, always upward from `pos`).
    pub fn open_at(&mut self, pos: Pt, screen: Rect, rows: Vec<CtxRow>, target: u32, above: bool) {
        let mut w = 190.0f32;
        let mut h = 12.0;
        for r in rows.iter() { h += r.h(); let lw = r.label.chars().count() as f32 * 7.4 + 54.0 + if r.shortcut.is_empty() { 0.0 } else { r.shortcut.chars().count() as f32 * 7.0 + 26.0 }; w = w.max(lw); }
        let x = pos.x.min(screen.right() - w - 8.0).max(screen.x + 8.0);
        let up = above || pos.y + h > screen.bottom() - 8.0;
        let y = if up { (pos.y - h - if above { 8.0 } else { 0.0 }).max(screen.y + 6.0) } else { pos.y };
        self.rect = Rect::new(x, y, w, h); self.rows = rows; self.target = target; self.flip = up;
        self.open = true; self.down = None; self.t.snap(0.0);
    }

    /// Draw; returns `(target, tag)` when an item is chosen.
    pub fn update_draw(&mut self, cx: &mut Ctx) -> Option<(u32, u32)> {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if !self.open && self.t.x < 0.01 { return None; }
        let th = *cx.th;
        let m = cx.io.mouse;
        let t = (self.t.x * 1.15).clamp(0.0, 1.0);
        let rect = self.rect;
        let reveal = if self.flip { Rect::new(rect.x - 30.0, rect.bottom() - (rect.h + 4.0) * t, rect.w + 60.0, (rect.h + 40.0) * t + 4.0) } else { Rect::new(rect.x - 30.0, rect.y - 4.0, rect.w + 60.0, (rect.h + 40.0) * t + 4.0) };
        cx.cv.push_clip(reveal);
        cx.cv.shadow_rrect(rect.offset(0.0, 8.0), 14.0, 22.0, th.shadow(0.30 * t), false);
        cx.glass_style(rect, &th.glass(GlassKind::Popover, 14.0));
        let mut y = rect.y + 6.0;
        let hot = cx.io.hot && self.open && rect.contains(m.x, m.y);
        let mut chosen: Option<u32> = None;
        for (i, r) in self.rows.iter().enumerate() {
            if r.sep { cx.cv.fill_rect(Rect::new(rect.x + 14.0, y + 5.0, rect.w - 28.0, 1.0), th.separator()); y += 11.0; continue; }
            let ir = Rect::new(rect.x + 6.0, y, rect.w - 12.0, 28.0);
            y += 28.0;
            if r.header { cx.text(ir.x + 10.0, ir.cy() + 4.4, &r.label, 12.0, Weight::Semibold, th.label2().fade(t)); continue; }
            let hov = hot && r.enabled && ir.contains(m.x, m.y);
            if hov && cx.io.pressed { self.down = Some(i); }
            let ht = cx.anim(id2(id_of("ctxi"), i as u32), if hov { 1.0 } else { 0.0 });
            if ht > 0.01 { cx.cv.fill_rrect(ir, 9.0, if r.danger { Color::hex(0xFF453A).fade(ht) } else { th.accent().fade(ht) }); }
            let base = if !r.enabled { th.label3() } else if r.danger { Color::hex(0xFF453A) } else { th.label() };
            let c = base.mix(Color::WHITE, ht);
            if r.checked { draw_icon(cx.cv, Icon::Check, Rect::new(ir.x + 7.0, ir.cy() - 7.0, 14.0, 14.0), c.fade(t)); }
            cx.text_in(Rect::new(ir.x + 28.0, ir.y, ir.w - 36.0, ir.h), &r.label, 13.5, Weight::Regular, c.fade(t), Align::Left);
            if !r.shortcut.is_empty() { cx.text_in(Rect::new(ir.x + 10.0, ir.y, ir.w - 20.0, ir.h), r.shortcut, 12.0, Weight::Regular, if hov { Color::rgba(255, 255, 255, 190) } else { th.label2() }.fade(t), Align::Right); }
            if hov && cx.io.released && self.down == Some(i) { chosen = Some(r.tag); }
        }
        cx.cv.pop_clip();
        if hot { *cx.over_widget = true; }
        if cx.io.released { self.down = None; }
        if let Some(tag) = chosen { self.open = false; return Some((self.target, tag)); }
        if self.open && (cx.io.pressed || cx.io.right_pressed) && !rect.contains(m.x, m.y) { self.open = false; }
        None
    }
}
