//! Window management extras: Mission Control (expose), the Alt+Tab app switcher and the desktop context menu.
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::mathf::*;
use crate::shell::style::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

// ═════════════════════════════════════════ Alt+Tab switcher ═════════════════════════════════════════

pub struct SwItem { pub id: u32, pub kind: AppKind, pub title: String }

pub struct Switcher { open: bool, sel: usize, idle: f32, t: Spring, hl: Spring, count: usize }

impl Switcher {
    pub fn new() -> Switcher { Switcher { open: false, sel: 0, idle: 0.0, t: Spring::new(0.0, 0.26, 0.86), hl: Spring::new(0.0, 0.2, 0.9), count: 0 } }
    pub fn is_open(&self) -> bool { self.open }
    pub fn visible(&self) -> bool { self.open || !self.t.settled() }
    pub fn busy(&self) -> bool { self.visible() || !self.hl.settled() }
    pub fn cancel(&mut self) { self.open = false; }
    /// One Alt+Tab (dir = 1) or Alt+Shift+Tab (dir = -1) press. `n` = number of switchable windows.
    pub fn step(&mut self, dir: i32, n: usize) {
        if n < 2 { return; }
        if !self.open { self.open = true; self.sel = if dir > 0 { 1 } else { n - 1 }; self.hl.snap(self.sel as f32); self.t.snap(0.0); }
        else { self.sel = ((self.sel as i32 + dir).rem_euclid(n as i32)) as usize; }
        self.idle = 0.0; self.count = n;
    }

    /// Draw; returns the window id to activate when the selection is committed.
    /// `alt_held`: `Some(true/false)` if the host reports the Alt key state, `None` → commit after a short idle time.
    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect, items: &[SwItem], alt_held: Option<bool>, keys: &[KeyEv]) -> Option<u32> {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if self.open { self.idle += dt; }
        let n = items.len();
        if n < 2 { if self.open { self.open = false; } if !self.visible() { return None; } }
        if self.sel >= n.max(1) { self.sel = 0; }
        self.hl.set(self.sel as f32); self.hl.update(dt);
        let mut commit: Option<u32> = None;
        if self.open {
            for k in keys.iter() { match k.key { Key::Enter => commit = items.get(self.sel).map(|i| i.id), Key::Escape => { self.open = false; } Key::Left => { self.sel = (self.sel + n - 1) % n; self.idle = 0.0; } Key::Right => { self.sel = (self.sel + 1) % n; self.idle = 0.0; } _ => {} } }
            match alt_held { Some(false) => { if self.idle > 0.05 { commit = items.get(self.sel).map(|i| i.id); } } None => { if self.idle > 0.9 { commit = items.get(self.sel).map(|i| i.id); } } Some(true) => {} }
        }
        if commit.is_some() { self.open = false; }
        let t = saturate(self.t.x);
        if t < 0.003 { return commit; }
        let th = *cx.th;
        let cell = 92.0;
        let pw = n as f32 * cell + 28.0; let ph = 138.0;
        let s = 0.9 + 0.1 * self.t.x.min(1.05);
        let (w, h) = (pw * s, ph * s);
        let r = Rect::new(screen.cx() - w * 0.5, screen.cy() - h * 0.5 - 30.0, w, h);
        cx.cv.shadow_rrect(r.offset(0.0, 14.0), 30.0, 34.0, th.shadow(0.34 * t), true);
        let mut st = th.glass(GlassKind::Popover, 30.0);
        st.tint.a = (st.tint.a as f32 * (0.55 + 0.45 * t)) as u8;
        cx.glass_style(r, &st);
        let x0 = r.x + 14.0 * s;
        // sliding selection highlight
        let hx = x0 + self.hl.x * cell * s;
        let hr = Rect::new(hx + 2.0, r.y + 12.0 * s, cell * s - 4.0, 96.0 * s);
        cx.cv.fill_rrect(hr, 20.0, th.label().fade(0.13 * t));
        cx.cv.stroke_rrect(hr, 20.0, 1.2, th.label().fade(0.12 * t));
        let mut clicked: Option<usize> = None;
        for (i, it) in items.iter().enumerate() {
            let c = Rect::new(x0 + i as f32 * cell * s, r.y + 12.0 * s, cell * s, 96.0 * s);
            let hv = cx.hover(c) && self.open;
            let k = cx.anim(id2(id_of("swh"), it.id), if hv || i == self.sel { 1.0 } else { 0.0 });
            let isz = 60.0 * s * (1.0 + 0.06 * k);
            let ir = Rect::new(c.cx() - isz * 0.5, c.y + 12.0 * s + (60.0 * s - isz) * 0.5, isz, isz);
            cx.app_icon(it.kind, ir);
            if hv { *cx.over_widget = true; if cx.io.released { clicked = Some(i); } }
        }
        if let Some(it) = items.get(self.sel) {
            let name = cx.fonts.fit(&it.title, 13.0, Weight::Semibold, pw - 40.0);
            cx.text_in(Rect::new(r.x, r.y + 100.0 * s + 6.0, r.w, 24.0 * s), &name, 13.0, Weight::Semibold, th.label().fade(t), Align::Center);
        }
        if let Some(i) = clicked { commit = items.get(i).map(|x| x.id); self.open = false; }
        commit
    }
}

// ═════════════════════════════════════════ Desktop context menu ═════════════════════════════════════════

pub struct DesktopMenu { open: bool, t: Spring, rect: Rect, items: Vec<MenuItem> }

impl DesktopMenu {
    pub fn new() -> DesktopMenu { DesktopMenu { open: false, t: Spring::new(0.0, 0.2, 0.95), rect: Rect::ZERO, items: Vec::new() } }
    pub fn visible(&self) -> bool { self.open || !self.t.settled() }
    pub fn busy(&self) -> bool { !self.t.settled() }
    pub fn close(&mut self) { self.open = false; }
    pub fn contains(&self, p: Pt) -> bool { self.visible() && self.rect.contains(p.x, p.y) }

    pub fn open_at(&mut self, pos: Pt, screen: Rect) {
        self.items = alloc::vec![
            MenuItem::new("Open Terminal Here", "", Action::Cmd(Cmd::Open(AppKind::Terminal))),
            MenuItem::new("Show Mission Control", "Ctrl ↑", Action::Cmd(Cmd::MissionControl)), MenuItem::sep(),
            MenuItem::new("Change Wallpaper…", "", Action::Cmd(Cmd::OpenSettingsPane(10))),
            MenuItem::new("Edit Widgets…", "", Action::Cmd(Cmd::OpenSettingsPane(32))),
            MenuItem::new("Display Settings…", "", Action::Cmd(Cmd::OpenSettingsPane(9))),
            MenuItem::new("Customize Dock…", "", Action::Cmd(Cmd::OpenSettingsPane(8))), MenuItem::sep(),
            MenuItem::new("Security Center…", "", Action::Cmd(Cmd::OpenSettingsPane(crate::security::P_CENTER))),
            MenuItem::new("Lock Screen", "Ctrl Shift L", Action::Cmd(Cmd::Lock)),
        ];
        let mut h = 12.0; for it in self.items.iter() { h += if it.is_sep() { 11.0 } else { 26.0 }; }
        let w = 236.0;
        let x = pos.x.min(screen.w - w - 8.0).max(8.0);
        let y = if pos.y + h > screen.h - 8.0 { (pos.y - h).max(bar_h() + 4.0) } else { pos.y };
        self.rect = Rect::new(x, y, w, h);
        self.open = true; self.t.snap(0.0);
    }

    pub fn update_draw(&mut self, cx: &mut Ctx) {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if !self.open && self.t.x < 0.01 { return; }
        let th = *cx.th;
        let m = cx.io.mouse;
        let t = (self.t.x * 1.15).clamp(0.0, 1.0);
        let rect = self.rect;
        let reveal = Rect::new(rect.x - 30.0, rect.y - 4.0, rect.w + 60.0, (rect.h + 40.0) * t + 4.0);
        cx.cv.push_clip(reveal);
        cx.cv.shadow_rrect(rect.offset(0.0, 8.0), 14.0, 22.0, th.shadow(0.30 * t), false);
        cx.glass_style(rect, &th.glass(GlassKind::Popover, 14.0));
        let mut y = rect.y + 6.0;
        let hot = cx.io.hot && self.open && rect.contains(m.x, m.y);
        let mut chosen: Option<Action> = None;
        for (i, it) in self.items.iter().enumerate() {
            if it.is_sep() { cx.cv.fill_rect(Rect::new(rect.x + 14.0, y + 5.0, rect.w - 28.0, 1.0), th.separator()); y += 11.0; continue; }
            let ir = Rect::new(rect.x + 6.0, y, rect.w - 12.0, 26.0);
            let hov = hot && ir.contains(m.x, m.y);
            let ht = cx.anim(id2(id_of("dmi"), i as u32), if hov { 1.0 } else { 0.0 });
            if ht > 0.01 { cx.cv.fill_rrect(ir, 9.0, th.accent().fade(ht)); }
            let c = th.label().mix(Color::WHITE, ht);
            cx.text_in(Rect::new(ir.x + 10.0, ir.y, ir.w - 20.0, ir.h), &it.label, 13.5, Weight::Regular, c, Align::Left);
            if !it.shortcut.is_empty() { cx.text_in(Rect::new(ir.x + 10.0, ir.y, ir.w - 20.0, ir.h), it.shortcut, 12.5, Weight::Regular, if hov { Color::rgba(255, 255, 255, 190) } else { th.label2() }, Align::Right); }
            if hov && cx.io.released { chosen = Some(it.action.clone()); }
            y += 26.0;
        }
        cx.cv.pop_clip();
        if hot { *cx.over_widget = true; }
        if let Some(a) = chosen { if let Action::Cmd(c) = a { cx.cmds.push(c); } self.open = false; }
        else if self.open && cx.io.pressed && !rect.contains(m.x, m.y) { self.open = false; }
    }
}
