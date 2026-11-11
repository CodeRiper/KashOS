//! Notification Centre: click the clock. Notification history (dismiss with ×, click to open the app),
//! a month calendar, a live security-posture ring and a privacy summary — all springs, staggered on open.
use alloc::format;
use alloc::string::String;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::mathf::*;
use crate::shell::menubar::civil;
use crate::shell::style::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

const PANEL_W: f32 = 364.0;
const CARD_H: f32 = 66.0;
const CAL_H: f32 = 200.0;
const TILE_H: f32 = 150.0;
const DEG: f32 = core::f32::consts::PI / 180.0;

const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

fn days_in_month(y: i32, m: u32) -> u32 {
    match m { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, _ => if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 29 } else { 28 } }
}

pub fn ago(now: i64, t: i64) -> String {
    let d = (now - t).max(0);
    if d < 60 { String::from("now") } else if d < 3600 { format!("{}m ago", d / 60) } else if d < 86400 { format!("{}h ago", d / 3600) } else { format!("{}d ago", d / 86400) }
}

pub struct NotificationCenter { open: bool, t: Spring, age: f32, scroll: Scroll, rem: Option<(usize, f32)> }

impl NotificationCenter {
    pub fn new() -> NotificationCenter { NotificationCenter { open: false, t: Spring::new(0.0, 0.34, 0.84), age: 0.0, scroll: Scroll::default(), rem: None } }
    pub fn rect(screen: Rect) -> Rect {
        if panels_bottom() { let top = 12.0; Rect::new(screen.right() - 12.0 - PANEL_W, top, PANEL_W, screen.h - bottom_inset() - 12.0 - top) }
        else { Rect::new(screen.right() - 12.0 - PANEL_W, bar_h() + 8.0, PANEL_W, screen.h - bar_h() - 8.0 - 96.0) }
    }
    pub fn is_open(&self) -> bool { self.open }
    pub fn toggle(&mut self) { self.open = !self.open; if self.open { self.age = 0.0; self.t.snap(0.0); self.scroll.y = 0.0; self.scroll.v = 0.0; self.rem = None; } }
    pub fn close(&mut self) { self.open = false; }
    pub fn visible(&self) -> bool { self.open || self.t.x.abs() > 0.01 }
    /// Needs frames even without input: opening/closing, the stagger, a dismiss animation or scroll inertia.
    pub fn busy(&self) -> bool { !self.t.settled() || (self.open && (self.age < 1.5 || self.scroll.moving() || self.rem.is_some())) }
    pub fn contains(&self, screen: Rect, p: Pt) -> bool { self.visible() && Self::rect(screen).contains(p.x, p.y) }

    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect) {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if !self.visible() { return; }
        if self.open { self.age += dt; }
        let th = *cx.th;
        let tx = self.t.x;
        let t = saturate(tx);
        let r = Self::rect(screen);
        let m = cx.io.mouse;
        // slide in from the right with a little overshoot
        let rr = r.offset((1.0 - tx.min(1.04)) * 90.0, 0.0);
        cx.cv.shadow_rrect(rr.offset(0.0, 10.0), 28.0, 28.0, th.shadow(0.30 * t), false);
        let mut st = th.glass(GlassKind::Popover, 28.0);
        st.tint.a = (st.tint.a as f32 * (0.55 + 0.45 * t)) as u8;
        cx.glass_style(rr, &st);
        if self.open && cx.io.pressed && !r.contains(m.x, m.y) && m.y > bar_h() { self.open = false; }
        if t < 0.4 { return; }
        let fade = saturate((t - 0.4) / 0.6);
        let lab = th.label(); let lab2 = th.label2();
        let tile = th.pick(Color::rgba(255, 255, 255, 130), Color::rgba(255, 255, 255, 24));
        let now = cx.sys.unix_secs;

        // ── header ──
        cx.text(rr.x + 22.0, rr.y + 38.0, "Notifications", 18.0, Weight::Semibold, lab.fade(fade));
        let n_notifs = cx.sys.notifs.len();
        if n_notifs > 0 {
            let w = cx.measure("Clear all", 12.5, Weight::Medium);
            let cr = Rect::new(rr.right() - 22.0 - w - 8.0, rr.y + 20.0, w + 16.0, 24.0);
            let h = cx.hit(id_of("nc_clear"), cr);
            let k = cx.anim(id_of("nc_clear_h"), if h.hovered { 1.0 } else { 0.0 });
            cx.cv.fill_rrect(cr, 12.0, lab.fade(0.08 * k * fade));
            cx.text_in(cr, "Clear all", 12.5, Weight::Medium, th.accent().fade(fade), Align::Center);
            if h.clicked { cx.sys.notifs.clear(); self.rem = None; }
        }

        // ── scrolling content ──
        let view = Rect::new(rr.x + 10.0, rr.y + 54.0, rr.w - 20.0, rr.h - 54.0 - 10.0);
        let cw = view.w;
        // heights (the dismissed card collapses smoothly)
        let rem = self.rem;
        let list_h: f32 = if cx.sys.notifs.is_empty() { 112.0 } else {
            let mut h = 0.0;
            for i in 0..cx.sys.notifs.len() {
                let c = match rem { Some((ri, k)) if ri == i => 1.0 - ease_in_out(saturate((k - 0.45) / 0.55)), _ => 1.0 };
                h += (CARD_H + 8.0) * c;
            }
            h
        };
        let content_h = list_h + 16.0 + CAL_H + 12.0 + TILE_H + 12.0;
        self.scroll.update(cx.io, cx.hover(view), content_h - view.h);
        let oy = view.y - self.scroll.y;
        cx.cv.push_clip(view);
        let mut y = oy;
        let mut si = 0usize; // stagger index
        let mut remove: Option<usize> = None;
        let mut open_app: Option<(usize, AppKind)> = None;

        if cx.sys.notifs.is_empty() {
            let k = cx.anim(id_of("nc_empty"), 1.0);
            let a = fade * saturate(k);
            let c = Rect::new(view.x, y, cw, 104.0);
            draw_icon(cx.cv, Icon::Bell, Rect::new(c.cx() - 16.0, c.y + 22.0, 32.0, 32.0), lab2.fade(0.7 * a));
            cx.text_in(Rect::new(c.x, c.y + 62.0, c.w, 22.0), "No new notifications", 14.0, Weight::Medium, lab2.fade(a), Align::Center);
            y += 112.0;
        } else {
            let mut i = 0usize;
            while i < cx.sys.notifs.len() {
                let (c, slide) = match rem { Some((ri, k)) if ri == i => (1.0 - ease_in_out(saturate((k - 0.45) / 0.55)), { let u = saturate(k / 0.6); u * u }), _ => (1.0, 0.0) };
                let ent = ease_out_cubic(saturate((self.age - 0.06 - si as f32 * 0.05) / 0.32));
                si += 1;
                let a = fade * ent * (1.0 - slide);
                let h_slot = (CARD_H + 8.0) * c;
                if h_slot > 0.5 && y + CARD_H > view.y - 4.0 && y < view.bottom() + 4.0 {
                    let card = Rect::new(view.x + slide * (cw + 24.0), y + (1.0 - ent) * 14.0, cw, CARD_H);
                    let n = cx.sys.notifs[i].clone();
                    let hov = cx.hover(card) && cx.hover(view) && rem.is_none();
                    let hv = cx.anim(id2(id_of("ncc"), i as u32 ^ (n.t as u32)), if hov { 1.0 } else { 0.0 });
                    cx.cv.fill_rrect(card, 18.0, tile.fade(a));
                    if hv > 0.01 { cx.cv.fill_rrect(card, 18.0, lab.fade(0.05 * hv * a)); }
                    // app icon (with fade)
                    { let k = n.app; let d = th.is_dark(); let ir = Rect::new(card.x + 12.0, card.y + 15.0, 36.0, 36.0); cx.fonts.icons.draw(cx.cv, app_key(k) + if d { 500 } else { 0 }, ir, a, &|cv, rr2| app_icon_t(cv, k, rr2, d)); }
                    cx.text(card.x + 58.0, card.y + 26.0, &n.title, 12.5, Weight::Semibold, lab.fade(a));
                    let body = cx.fonts.fit(&n.body, 12.5, Weight::Regular, cw - 58.0 - 16.0);
                    cx.text(card.x + 58.0, card.y + 46.0, &body, 12.5, Weight::Regular, lab2.fade(a));
                    // time ↔ dismiss ×
                    let xr = Rect::new(card.right() - 12.0 - 20.0, card.y + 9.0, 20.0, 20.0);
                    let xh = cx.hover(xr) && hov;
                    let tm = ago(now, n.t);
                    let tw = cx.measure(&tm, 11.5, Weight::Regular);
                    cx.text(card.right() - 14.0 - tw, card.y + 25.0, &tm, 11.5, Weight::Regular, lab2.fade(a * (1.0 - hv)));
                    if hv > 0.02 {
                        let kx = cx.anim(id2(id_of("nccx"), i as u32 ^ (n.t as u32)), if xh { 1.0 } else { 0.0 });
                        cx.cv.fill_circle(xr.cx(), xr.cy(), 9.5, lab.fade((0.10 + 0.12 * kx) * hv * a));
                        let c2 = lab.fade(0.75 * hv * a);
                        cx.cv.line(Pt::new(xr.cx() - 3.2, xr.cy() - 3.2), Pt::new(xr.cx() + 3.2, xr.cy() + 3.2), 1.5, c2);
                        cx.cv.line(Pt::new(xr.cx() + 3.2, xr.cy() - 3.2), Pt::new(xr.cx() - 3.2, xr.cy() + 3.2), 1.5, c2);
                        if xh { *cx.over_widget = true; }
                    }
                    if hov && cx.io.released && cx.io.hot {
                        if xh { remove = Some(i); } else { open_app = Some((i, n.app)); }
                    }
                } else { si += 0; }
                y += h_slot;
                i += 1;
            }
        }
        y += 16.0;

        // ── calendar ──
        {
            let ent = ease_out_cubic(saturate((self.age - 0.10 - si as f32 * 0.05) / 0.34)); si += 1;
            let a = fade * ent;
            let card = Rect::new(view.x, y + (1.0 - ent) * 16.0, cw, CAL_H);
            if card.bottom() > view.y && card.y < view.bottom() {
                cx.cv.fill_rrect(card, 20.0, tile.fade(a));
                let (yr, mo, day, wd, _, _) = civil(now, 330);
                let first = ((wd + 7 - ((day - 1) % 7)) % 7) as i32;
                let dim = days_in_month(yr, mo) as i32;
                cx.text(card.x + 18.0, card.y + 30.0, MONTHS[(mo - 1) as usize], 16.0, Weight::Bold, Color::hex(0xFF453A).fade(a));
                let mw = cx.measure(MONTHS[(mo - 1) as usize], 16.0, Weight::Bold);
                cx.text(card.x + 18.0 + mw + 6.0, card.y + 30.0, &format!("{}", yr), 16.0, Weight::Regular, lab2.fade(a));
                let colw = (card.w - 28.0) / 7.0;
                for (i, ch) in ["S", "M", "T", "W", "T", "F", "S"].iter().enumerate() {
                    cx.text_in(Rect::new(card.x + 14.0 + colw * i as f32, card.y + 40.0, colw, 18.0), ch, 11.0, Weight::Semibold, lab2.fade(0.8 * a), Align::Center);
                }
                for d in 1..=dim {
                    let idx = first + d - 1;
                    let (row, col) = (idx / 7, idx % 7);
                    let cr = Rect::new(card.x + 14.0 + colw * col as f32, card.y + 62.0 + row as f32 * 22.5, colw, 22.0);
                    let today = d as u32 == day;
                    // numbers pop in left→right, top→bottom
                    let dk = ease_out_cubic(saturate((self.age - 0.25 - idx as f32 * 0.008) / 0.25));
                    let da = a * dk;
                    if today {
                        let pulse = 1.0 + 0.05 * sin(cx.io.time * 2.0);
                        let _ = pulse;
                        cx.cv.fill_circle(cr.cx(), cr.cy(), 11.0 * (0.6 + 0.4 * dk), th.accent().fade(a));
                        cx.text_in(cr, &format!("{}", d), 12.5, Weight::Bold, Color::WHITE.fade(da), Align::Center);
                    } else {
                        let weekend = col == 0 || col == 6;
                        cx.text_in(cr, &format!("{}", d), 12.5, Weight::Regular, if weekend { lab2.fade(da) } else { lab.fade(da) }, Align::Center);
                    }
                }
            }
        }
        y += CAL_H + 12.0;

        // ── security ring + privacy summary ──
        {
            let hw = (cw - 12.0) / 2.0;
            let ent = ease_out_cubic(saturate((self.age - 0.12 - si as f32 * 0.05) / 0.34)); si += 1;
            let a = fade * ent;
            let sc = Rect::new(view.x, y + (1.0 - ent) * 16.0, hw, TILE_H);
            let pc = Rect::new(view.x + hw + 12.0, y + (1.0 - ent) * 16.0, hw, TILE_H);
            if sc.bottom() > view.y && sc.y < view.bottom() {
                // security posture
                let cs = crate::security::checks(cx.sys);
                let score = crate::security::score(&cs) as f32;
                let (gname, gcol) = crate::security::grade(score);
                let todo = cs.iter().filter(|c| !c.ok).count();
                let h = cx.hit(id_of("nc_sec"), sc);
                let hv = cx.anim(id_of("nc_sec_h"), if h.hovered { 1.0 } else { 0.0 });
                cx.cv.fill_rrect(sc, 20.0, tile.fade(a));
                if hv > 0.01 { cx.cv.fill_rrect(sc, 20.0, lab.fade(0.05 * hv * a)); }
                let (rcx, rcy, rad) = (sc.cx(), sc.y + 66.0, 36.0);
                let gc = Color::hex(gcol);
                cx.cv.arc(rcx, rcy, rad, 0.0, 360.0 * DEG, 8.0, lab.fade(0.10 * a));
                let sweep = saturate(score / 100.0) * ease_out_cubic(saturate((self.age - 0.3) / 0.9));
                if sweep > 0.004 { cx.cv.arc(rcx, rcy, rad, 270.0 * DEG, (270.0 + 360.0 * sweep) * DEG, 8.0, gc.fade(a)); }
                let shown = (score * ease_out_cubic(saturate((self.age - 0.3) / 0.9))) as u32;
                cx.text_in(Rect::new(sc.x, rcy - 13.0, sc.w, 26.0), &format!("{}", shown), 22.0, Weight::Bold, lab.fade(a), Align::Center);
                cx.text_in(Rect::new(sc.x, sc.y + 112.0, sc.w, 18.0), gname, 13.0, Weight::Semibold, gc.fade(a), Align::Center);
                let sub = if todo == 0 { String::from("All checks pass") } else { format!("{} to review", todo) };
                cx.text_in(Rect::new(sc.x, sc.y + 129.0, sc.w, 16.0), &sub, 11.5, Weight::Regular, lab2.fade(a), Align::Center);
                if h.clicked { cx.cmds.push(Cmd::OpenSettingsPane(crate::security::P_CENTER)); self.open = false; }
            }
            if pc.bottom() > view.y && pc.y < view.bottom() {
                // privacy summary
                let reg = &cx.sys.reg;
                let cam_use = reg.in_use(crate::registry::Perm::Camera);
                let mic_use = reg.in_use(crate::registry::Perm::Microphone);
                let (cam_off, mic_off) = (cx.sys.sec.cfg.cam_blocked(), cx.sys.sec.cfg.mic_blocked());
                let n_hist = reg.history.len();
                let h = cx.hit(id_of("nc_priv"), pc);
                let hv = cx.anim(id_of("nc_priv_h"), if h.hovered { 1.0 } else { 0.0 });
                cx.cv.fill_rrect(pc, 20.0, tile.fade(a));
                if hv > 0.01 { cx.cv.fill_rrect(pc, 20.0, lab.fade(0.05 * hv * a)); }
                cx.text(pc.x + 16.0, pc.y + 28.0, "Privacy", 13.5, Weight::Semibold, lab.fade(a));
                let rows: [(Icon, &str, &str, Color); 3] = [
                    (Icon::Camera, "Camera", if cam_off { "Blocked" } else if cam_use { "In use" } else { "Idle" }, if cam_use { Color::hex(0x30D158) } else if cam_off { Color::hex(0xFF453A) } else { th.label2() }),
                    (Icon::Mic, "Microphone", if mic_off { "Blocked" } else if mic_use { "In use" } else { "Idle" }, if mic_use { Color::hex(0xFF9F0A) } else if mic_off { Color::hex(0xFF453A) } else { th.label2() }),
                    (Icon::Eye, "Accesses", "", th.label2()),
                ];
                for (i, (ic, name, st, col)) in rows.iter().enumerate() {
                    let ry = pc.y + 46.0 + i as f32 * 29.0;
                    draw_icon(cx.cv, *ic, Rect::new(pc.x + 16.0, ry + 2.0, 17.0, 17.0), lab2.fade(a));
                    cx.text(pc.x + 40.0, ry + 15.0, name, 12.5, Weight::Regular, lab.fade(a));
                    if i < 2 { cx.text_in(Rect::new(pc.x, ry, pc.w - 14.0, 20.0), st, 12.0, Weight::Medium, col.fade(a), Align::Right); }
                    else { cx.text_in(Rect::new(pc.x, ry, pc.w - 14.0, 20.0), &format!("{}", n_hist), 12.0, Weight::Medium, lab2.fade(a), Align::Right); }
                }
                cx.text_in(Rect::new(pc.x, pc.y + 131.0, pc.w, 16.0), "Open privacy settings", 11.5, Weight::Regular, th.accent().fade(a), Align::Center);
                if h.clicked { cx.cmds.push(Cmd::OpenSettingsPane(crate::security::P_PRIVACY)); self.open = false; }
            }
        }
        cx.cv.pop_clip();
        self.scroll.bar(cx, "nc_sb", Rect::new(view.x, view.y + 4.0, view.w, view.h - 8.0));
        let _ = si;

        // ── dismiss animation bookkeeping ──
        if let Some((ri, k)) = self.rem {
            let nk = k + dt / 0.30;
            if nk >= 1.0 { if ri < cx.sys.notifs.len() { cx.sys.notifs.remove(ri); } self.rem = None; } else { self.rem = Some((ri, nk)); }
        }
        if self.rem.is_none() {
            if let Some(i) = remove { self.rem = Some((i, 0.0)); }
            else if let Some((i, app)) = open_app { cx.cmds.push(Cmd::Open(app)); self.rem = Some((i, 0.0)); self.open = false; }
        }
    }
}
