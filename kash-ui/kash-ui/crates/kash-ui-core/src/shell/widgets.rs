//! Widgets: the Windows 11 style flyout (opens from the taskbar / Ctrl Alt W) and HarmonyOS style cards pinned to the desktop.
//! Both draw the same widgets from the shared `WidgetSet` (see `widgetkit.rs`): which ones are shown is chosen in the flyout's
//! “Customize” mode or in Settings → Widgets. Every number on a widget is real — the clock, the live security score, the
//! kill-switch state, the notification list, the UI's own memory use, what the kernel reports. Nothing is invented: there is no
//! weather, news or stock widget because nothing here could know those values.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::mathf::*;
use crate::shell::menubar::civil;
use crate::shell::notifcenter::ago;
use crate::shell::style::*;
use crate::shell::widgetkit::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

const DEG: f32 = core::f32::consts::PI / 180.0;
const WD_LONG: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MO_LONG: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const WD_1: [&str; 7] = ["S", "M", "T", "W", "T", "F", "S"];
/// One card unit in pixels and the gap between cards.
const U: f32 = 156.0;
const G: f32 = 16.0;

fn greeting(h: u32) -> &'static str { if h < 12 { "Good morning" } else if h < 17 { "Good afternoon" } else { "Good evening" } }

// ───────────────────────────────────────── calendar maths ─────────────────────────────────────────

/// Day of the week, 0 = Sunday (Sakamoto).
pub fn dow(y: i32, m: u32, d: u32) -> u32 {
    const T: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let y = if m < 3 { y - 1 } else { y };
    ((y + y / 4 - y / 100 + y / 400 + T[(m - 1) as usize] + d as i32).rem_euclid(7)) as u32
}
pub fn days_in(y: i32, m: u32) -> u32 {
    match m { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, _ => if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 29 } else { 28 } }
}
/// (year, month 1..=12) that is `off` months away from (y, m).
fn shift_month(y: i32, m: u32, off: i32) -> (i32, u32) { let t = y * 12 + (m as i32 - 1) + off; (t.div_euclid(12), (t.rem_euclid(12) + 1) as u32) }

fn mmss(secs: u32) -> String { if secs >= 3600 { format!("{}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60) } else { format!("{}:{:02}", secs / 60, secs % 60) } }
fn utc_label(min: i32) -> String {
    if min == 0 { return String::from("UTC"); }
    let (s, a) = if min < 0 { ('-', -min) } else { ('+', min) };
    if a % 60 == 0 { format!("UTC{}{}", s, a / 60) } else { format!("UTC{}{}:{:02}", s, a / 60, a % 60) }
}

// ───────────────────────────────────────── shared data ─────────────────────────────────────────

/// (score 0..100, grade name, grade colour, number of checks to review)
fn security(cx: &Ctx) -> (f32, &'static str, u32, usize) {
    let cs = crate::security::checks(cx.sys);
    let score = crate::security::score(&cs) as f32;
    let (g, c) = crate::security::grade(score);
    (score, g, c, cs.iter().filter(|c| !c.ok).count())
}

/// (icon, name, status, colour) for camera, microphone and the access history.
fn privacy(cx: &Ctx) -> [(Icon, &'static str, String, Color); 3] {
    use crate::registry::Perm;
    let th = *cx.th;
    let reg = &cx.sys.reg;
    let (cu, mu) = (reg.in_use(Perm::Camera), reg.in_use(Perm::Microphone));
    let (co, mo) = (cx.sys.sec.cfg.cam_blocked(), cx.sys.sec.cfg.mic_blocked());
    [
        (Icon::Camera, "Camera", String::from(if co { "Blocked" } else if cu { "In use" } else { "Idle" }), if cu { Color::hex(0x30D158) } else if co { Color::hex(0xFF453A) } else { th.label2() }),
        (Icon::Mic, "Microphone", String::from(if mo { "Blocked" } else if mu { "In use" } else { "Idle" }), if mu { Color::hex(0xFF9F0A) } else if mo { Color::hex(0xFF453A) } else { th.label2() }),
        (Icon::Eye, "Accesses", format!("{}", reg.history.len()), th.label2()),
    ]
}

fn ring(cx: &mut Ctx, c: Pt, rad: f32, width: f32, score: f32, col: Color, a: f32) {
    let th = *cx.th;
    cx.cv.arc(c.x, c.y, rad, 0.0, 360.0 * DEG, width, th.label().fade(0.10 * a));
    let sweep = saturate(score / 100.0);
    if sweep > 0.004 { cx.cv.arc(c.x, c.y, rad, 270.0 * DEG, (270.0 + 360.0 * sweep) * DEG, width, col.fade(a)); }
}

// ───────────────────────────────────────── drawing helpers ─────────────────────────────────────────

/// Colours for one widget plus whether it may react to the pointer (not while the flyout fades in or is being customized).
#[derive(Clone, Copy)]
struct Look { lc: Color, l2: Color, l3: Color, a: f32, inert: bool }
impl Look {
    fn new(cx: &Ctx, a: f32, inert: bool) -> Look { let th = *cx.th; Look { lc: th.label().fade(a), l2: th.label2().fade(a), l3: th.label3().fade(a), a, inert } }
}
fn hit(cx: &mut Ctx, lk: &Look, id: u32, r: Rect) -> WidgetResp { if lk.inert { WidgetResp::none() } else { cx.hit(id, r) } }
fn wid(k: WKind, n: u32) -> u32 { id2(id_of("wdg"), (k as u32) * 64 + n) }

/// Small rounded button. Returns true when clicked.
fn pill(cx: &mut Ctx, lk: &Look, id: u32, r: Rect, label: &str, strong: bool, enabled: bool) -> bool {
    let h = if enabled { hit(cx, lk, id, r) } else { WidgetResp::none() };
    let th = *cx.th;
    let f = if strong && enabled { th.accent().fade(lk.a * if h.pressed { 0.8 } else if h.hovered { 1.0 } else { 0.92 }) }
        else { th.label().fade(lk.a * (0.09 + if h.hovered { 0.07 } else { 0.0 } + if h.pressed { 0.05 } else { 0.0 })) };
    cx.cv.fill_rrect(r, r.h * 0.5, f);
    let tc = if strong && enabled { Color::WHITE.fade(lk.a) } else if enabled { lk.lc } else { lk.l3 };
    cx.text_in(r, label, 12.0, Weight::Semibold, tc, Align::Center);
    h.clicked
}

/// Icon over a name and a state word (the sensor / quick-control buttons).
fn chip(cx: &mut Ctx, lk: &Look, id: u32, r: Rect, ic: Icon, name: &str, state: &str, on: bool, col: Color, enabled: bool) -> bool {
    let h = if enabled { hit(cx, lk, id, r) } else { WidgetResp::none() };
    let th = *cx.th;
    let bg = if on { col.fade(lk.a * 0.20) } else { th.label().fade(lk.a * (0.07 + if h.hovered { 0.05 } else { 0.0 })) };
    cx.cv.fill_rrect(r, 12.0, bg);
    if on { cx.cv.stroke_rrect(r, 12.0, 1.0, col.fade(lk.a * 0.55)); }
    draw_icon(cx.cv, ic, Rect::new(r.cx() - 10.0, r.y + 8.0, 20.0, 20.0), if on { col.fade(lk.a) } else { lk.l2 });
    cx.text_in(Rect::new(r.x, r.y + 30.0, r.w, 14.0), name, 10.5, Weight::Medium, if enabled { lk.lc } else { lk.l2 }, Align::Center);
    if !state.is_empty() { cx.text_in(Rect::new(r.x, r.y + 43.0, r.w, 13.0), state, 9.5, Weight::Medium, if on { col.fade(lk.a) } else { lk.l3 }, Align::Center); }
    h.clicked
}

fn slider(cx: &mut Ctx, lk: &Look, id: &str, r: Rect, v: &mut f32) -> bool {
    if !lk.inert { return cx.slider(id, r, v); }
    let th = *cx.th; let ty = r.cy();
    cx.cv.fill_rrect(Rect::new(r.x, ty - 2.0, r.w, 4.0), 2.0, th.label().fade(0.14 * lk.a));
    let kx = r.x + 10.0 + (r.w - 20.0) * *v;
    cx.cv.fill_rrect(Rect::new(r.x, ty - 2.0, kx - r.x, 4.0), 2.0, th.accent().fade(lk.a));
    cx.cv.fill_rrect(Rect::new(kx - 10.0, ty - 7.0, 20.0, 14.0), 7.0, Color::WHITE.fade(lk.a));
    false
}

fn field(cx: &mut Ctx, lk: &Look, id: &str, r: Rect, st: &mut FieldState, ph: &str, ic: Option<Icon>) -> bool {
    if !lk.inert { return cx.text_field(id, r, st, ph, ic); }
    let th = *cx.th;
    cx.cv.fill_rrect(r, r.h * 0.5, th.field_bg());
    let mut x = r.x + 10.0;
    if let Some(i) = ic { draw_icon(cx.cv, i, Rect::new(x, r.cy() - 7.0, 14.0, 14.0), lk.l2); x += 20.0; }
    let (s, c) = if st.text.is_empty() { (ph, lk.l3) } else { (st.text.as_str(), lk.lc) };
    let s = cx.fonts.fit(s, 13.0, Weight::Regular, r.right() - x - 8.0);
    cx.text_in(Rect::new(x, r.y, r.right() - x - 8.0, r.h), &s, 13.0, Weight::Regular, c, Align::Left);
    false
}

fn title(cx: &mut Ctx, lk: &Look, r: Rect, s: &str) { cx.text(r.x + 18.0, r.y + 28.0, s, 13.0, Weight::Semibold, lk.l2); }

// ───────────────────────────────────────── the widgets ─────────────────────────────────────────

/// Draw one widget into `r` (the caller has already drawn the tile behind it). Returns true when the click opened something
/// that should close the flyout.
fn draw_widget(cx: &mut Ctx, ws: &mut WidgetSet, k: WKind, r: Rect, lk: &Look) -> bool {
    let th = *cx.th;
    let a = lk.a;
    let now = cx.sys.unix_secs;
    let (yr, mo, day, wd, hh, mi) = cx.sys.clock.local_civil_at(now);
    let mut nav = false;
    match k {
        // ── Clock ──
        WKind::Clock => {
            let h24 = crate::shell::menubar::clock24();
            let h12 = if hh % 12 == 0 { 12 } else { hh % 12 };
            cx.text(r.x + 22.0, r.y + 76.0, &if h24 { format!("{:02}:{:02}", hh, mi) } else { format!("{}:{:02}", h12, mi) }, 52.0, Weight::Semibold, lk.lc);
            if !h24 { cx.text(r.x + 24.0, r.y + 102.0, if hh < 12 { "AM" } else { "PM" }, 13.0, Weight::Semibold, th.accent().fade(a)); }
            cx.text(r.x + 24.0, r.y + 128.0, &format!("{}, {} {}", WD_LONG[wd as usize], day, &MO_LONG[(mo - 1) as usize][..3]), 13.5, Weight::Medium, lk.l2);
            let (fx, fy, fr) = (r.right() - 78.0, r.cy(), 54.0);
            cx.cv.fill_circle(fx, fy, fr, th.pick(Color::rgba(255, 255, 255, 120), Color::rgba(255, 255, 255, 18)).fade(a));
            for q in 0..12 {
                let ang = q as f32 * PI / 6.0; let (s, c) = (sin(ang), cos(ang));
                let (r0, r1) = if q % 3 == 0 { (fr - 11.0, fr - 4.0) } else { (fr - 7.0, fr - 4.0) };
                cx.cv.line(Pt::new(fx + s * r0, fy - c * r0), Pt::new(fx + s * r1, fy - c * r1), if q % 3 == 0 { 2.0 } else { 1.2 }, lk.l2);
            }
            let ha = ((hh % 12) as f32 + mi as f32 / 60.0) * PI / 6.0; let ma = mi as f32 * PI / 30.0;
            cx.cv.line(Pt::new(fx, fy), Pt::new(fx + sin(ha) * fr * 0.5, fy - cos(ha) * fr * 0.5), 3.4, lk.lc);
            cx.cv.line(Pt::new(fx, fy), Pt::new(fx + sin(ma) * fr * 0.76, fy - cos(ma) * fr * 0.76), 2.4, lk.lc);
            cx.cv.fill_circle(fx, fy, 3.4, th.accent().fade(a));
        }
        // ── Calendar ──
        WKind::Calendar => {
            let (vy, vm) = shift_month(yr, mo, ws.cal_off);
            cx.text(r.x + 16.0, r.y + 30.0, MO_LONG[(vm - 1) as usize], 16.0, Weight::Bold, Color::hex(0xFF453A).fade(a));
            let mw = cx.measure(MO_LONG[(vm - 1) as usize], 16.0, Weight::Bold);
            cx.text(r.x + 22.0 + mw, r.y + 30.0, &format!("{}", vy), 16.0, Weight::Regular, lk.l2);
            let bx = r.right() - 16.0;
            if pill(cx, lk, wid(k, 1), Rect::new(bx - 24.0, r.y + 12.0, 24.0, 24.0), ">", false, true) { ws.cal_off += 1; }
            if pill(cx, lk, wid(k, 2), Rect::new(bx - 54.0, r.y + 12.0, 24.0, 24.0), "<", false, true) { ws.cal_off -= 1; }
            if ws.cal_off != 0 && pill(cx, lk, wid(k, 3), Rect::new(bx - 118.0, r.y + 12.0, 56.0, 24.0), "Today", false, true) { ws.cal_off = 0; }
            let first = dow(vy, vm, 1) as i32; let dim = days_in(vy, vm) as i32;
            let (py, pm) = shift_month(vy, vm, -1); let pdim = days_in(py, pm) as i32;
            let cw = (r.w - 24.0) / 7.0; let top = r.y + 64.0; let chh = (r.h - 76.0) / 6.0;
            for i in 0..7 { cx.text_in(Rect::new(r.x + 12.0 + cw * i as f32, r.y + 42.0, cw, 16.0), WD_1[i], 11.0, Weight::Semibold, lk.l2, Align::Center); }
            for i in 0..42i32 {
                let (col, row) = (i % 7, i / 7);
                let d = i - first + 1;
                let cr = Rect::new(r.x + 12.0 + cw * col as f32, top + chh * row as f32, cw, chh);
                let (num, inm) = if d < 1 { (pdim + d, false) } else if d > dim { (d - dim, false) } else { (d, true) };
                let today = ws.cal_off == 0 && inm && d as u32 == day;
                if today { cx.cv.fill_circle(cr.cx(), cr.cy(), (chh * 0.42).min(15.0), th.accent().fade(a)); }
                let c = if today { Color::WHITE.fade(a) } else if inm { lk.lc } else { lk.l3 };
                cx.text_in(cr, &format!("{}", num), 13.5, if today { Weight::Bold } else { Weight::Regular }, c, Align::Center);
            }
        }
        // ── Security ──
        WKind::Security => {
            let (score, gname, gcol, todo) = security(cx);
            let gc = Color::hex(gcol);
            let h = hit(cx, lk, wid(k, 0), r);
            if h.hovered { cx.cv.fill_rrect(r, 14.0, th.label().fade(0.05 * a)); }
            title(cx, lk, r, "Security");
            ring(cx, Pt::new(r.cx(), r.y + 80.0), 33.0, 8.0, score, gc, a);
            cx.text_in(Rect::new(r.x, r.y + 67.0, r.w, 26.0), &format!("{}", score as u32), 22.0, Weight::Bold, lk.lc, Align::Center);
            cx.text_in(Rect::new(r.x, r.y + 124.0, r.w, 18.0), &if todo == 0 { String::from(gname) } else { format!("{} · {} to review", gname, todo) }, 11.5, Weight::Medium, gc.fade(a), Align::Center);
            if h.clicked { cx.cmds.push(Cmd::OpenSettingsPane(crate::security::P_CENTER)); nav = true; }
        }
        // ── Privacy ──
        WKind::Privacy => {
            let h = hit(cx, lk, wid(k, 0), r);
            if h.hovered { cx.cv.fill_rrect(r, 14.0, th.label().fade(0.05 * a)); }
            title(cx, lk, r, "Privacy");
            for (i, (ic, name, stt, col)) in privacy(cx).iter().enumerate() {
                let ry = r.y + 44.0 + i as f32 * 33.0;
                draw_icon(cx.cv, *ic, Rect::new(r.x + 18.0, ry + 3.0, 17.0, 17.0), lk.l2);
                cx.text(r.x + 42.0, ry + 11.0, name, 12.0, Weight::Regular, lk.lc);
                cx.text(r.x + 42.0, ry + 25.0, stt, 11.0, Weight::Medium, col.fade(a));
            }
            if h.clicked { cx.cmds.push(Cmd::OpenSettingsPane(crate::security::P_PRIVACY)); nav = true; }
        }
        // ── Sensor switches (the GrapheneOS-style kill switches) ──
        WKind::Sensors => {
            let c = cx.sys.sec.cfg.clone();
            let master = c.sensors_lock;
            title(cx, lk, r, "Sensors");
            // master switch: Block all sensors
            let sw = Rect::new(r.right() - 18.0 - 38.0, r.y + 14.0, 38.0, 22.0);
            let hs = hit(cx, lk, wid(k, 9), Rect::new(sw.x - 76.0, sw.y - 4.0, sw.w + 80.0, sw.h + 8.0));
            cx.text_in(Rect::new(sw.x - 76.0, sw.y, 70.0, sw.h), "Block all", 11.5, Weight::Medium, lk.l2, Align::Right);
            cx.cv.fill_rrect(sw, 11.0, if master { Color::hex(0xFF453A).fade(a) } else { th.label().fade(0.16 * a) });
            cx.cv.fill_circle(if master { sw.right() - 11.0 } else { sw.x + 11.0 }, sw.cy(), 9.0, Color::WHITE.fade(a));
            if hs.clicked { cx.cmds.push(Cmd::BlockSensors); }
            let names = ["Camera", "Mic", "Location", "Motion", "Radios"];
            let icons = [Icon::Camera, Icon::Mic, Icon::Pin, Icon::Tap, Icon::Wifi];
            let blocked = [c.cam_blocked(), c.mic_blocked(), c.loc_blocked(), c.motion_blocked(), c.radios_lock];
            let bw = (r.w - 32.0 - 4.0 * 6.0) / 5.0;
            let red = Color::hex(0xFF453A);
            for i in 0..5 {
                let cr = Rect::new(r.x + 16.0 + i as f32 * (bw + 6.0), r.y + 46.0, bw, 58.0);
                let enabled = !(master && i < 4);
                if chip(cx, lk, wid(k, 20 + i as u32), cr, icons[i], names[i], if blocked[i] { "Blocked" } else { "Allowed" }, blocked[i], red, enabled) {
                    match i { 0 => cx.sys.sec.cfg.cam_off = !c.cam_off, 1 => cx.sys.sec.cfg.mic_off = !c.mic_off, 2 => cx.sys.sec.cfg.loc_off = !c.loc_off, 3 => cx.sys.sec.cfg.motion_off = !c.motion_off, _ => cx.cmds.push(Cmd::BlockRadios) }
                }
            }
            let n = blocked.iter().filter(|b| **b).count();
            let (txt, col) = if n == 5 { (String::from("Everything is blocked"), red.fade(a)) } else if n == 0 { (String::from("Nothing is blocked"), lk.l2) } else { (format!("{} of 5 blocked", n), red.fade(a)) };
            cx.text(r.x + 18.0, r.y + 134.0, &txt, 11.5, Weight::Medium, col);
            cx.text_in(Rect::new(r.x, r.y + 120.0, r.w - 18.0, 18.0), "Ctrl Alt S · Ctrl Alt R", 10.5, Weight::Regular, lk.l3, Align::Right);
        }
        // ── Notifications ──
        WKind::Notifs => {
            let items: Vec<Notif> = cx.sys.notifs.iter().rev().take(2).cloned().collect();
            draw_icon(cx.cv, Icon::Bell, Rect::new(r.x + 18.0, r.y + 14.0, 20.0, 20.0), th.accent().fade(a));
            cx.text(r.x + 48.0, r.y + 30.0, "Notifications", 13.5, Weight::Semibold, lk.lc);
            let n = cx.sys.notifs.len();
            if n > 0 { let t = format!("{}", n); let tw = cx.measure(&t, 12.0, Weight::Bold) + 14.0; let b = Rect::new(r.right() - 18.0 - tw, r.y + 14.0, tw, 22.0); cx.cv.fill_rrect(b, 11.0, th.accent().fade(a)); cx.text_in(b, &t, 12.0, Weight::Bold, Color::WHITE.fade(a), Align::Center); }
            if items.is_empty() { cx.text_in(Rect::new(r.x, r.y + 60.0, r.w, 60.0), "You're all caught up", 12.5, Weight::Regular, lk.l2, Align::Center); }
            for (i, n) in items.iter().enumerate() {
                let rr = Rect::new(r.x + 8.0, r.y + 46.0 + i as f32 * 52.0, r.w - 16.0, 48.0);
                let h = hit(cx, lk, id2(wid(k, 1), i as u32), rr);
                if h.hovered { cx.cv.fill_rrect(rr, 8.0, th.label().fade(0.06 * a)); }
                cx.app_icon(n.app, Rect::new(rr.x + 8.0, rr.cy() - 16.0, 32.0, 32.0));
                let t = cx.fonts.fit(&n.title, 12.5, Weight::Semibold, rr.w - 120.0);
                cx.text(rr.x + 50.0, rr.cy() - 3.0, &t, 12.5, Weight::Semibold, lk.lc);
                let b = cx.fonts.fit(&n.body, 11.5, Weight::Regular, rr.w - 64.0);
                cx.text(rr.x + 50.0, rr.cy() + 13.0, &b, 11.5, Weight::Regular, lk.l2);
                cx.text_in(Rect::new(rr.x, rr.y + 4.0, rr.w - 8.0, 16.0), &ago(now, n.t), 11.0, Weight::Regular, lk.l2, Align::Right);
                if h.clicked { cx.cmds.push(Cmd::Open(n.app)); nav = true; }
            }
        }
        // ── Quick controls ──
        WKind::Controls => {
            draw_icon(cx.cv, Icon::Brightness, Rect::new(r.x + 16.0, r.y + 14.0, 20.0, 20.0), lk.l2);
            let mut b = cx.sys.brightness;
            if slider(cx, lk, "wd_bright", Rect::new(r.x + 48.0, r.y + 12.0, r.w - 64.0, 24.0), &mut b) { cx.sys.brightness = b; }
            draw_icon(cx.cv, Icon::Sound, Rect::new(r.x + 16.0, r.y + 50.0, 20.0, 20.0), lk.l2);
            let mut v = cx.sys.volume;
            if slider(cx, lk, "wd_vol", Rect::new(r.x + 48.0, r.y + 48.0, r.w - 64.0, 24.0), &mut v) { cx.sys.volume = v; }
            let rl = cx.sys.sec.cfg.radios_lock;
            let (wifi, bt, focus, night) = (cx.sys.wifi, cx.sys.bluetooth, cx.sys.focus, cx.sys.night_shift);
            let bw = (r.w - 32.0 - 3.0 * 8.0) / 4.0;
            let accent = th.accent();
            let st = |on: bool, blocked: bool| if blocked { "Blocked" } else if on { "On" } else { "Off" };
            let cr = |i: usize| Rect::new(r.x + 16.0 + i as f32 * (bw + 8.0), r.y + 86.0, bw, 58.0);
            if chip(cx, lk, wid(k, 1), cr(0), Icon::Wifi, "Wi-Fi", st(wifi, rl), wifi && !rl, accent, !rl) { cx.sys.wifi = !wifi; cx.sys.reg.rev += 1; }
            if chip(cx, lk, wid(k, 2), cr(1), Icon::Bluetooth, "Bluetooth", st(bt, rl), bt && !rl, accent, !rl) { cx.sys.bluetooth = !bt; cx.sys.reg.rev += 1; }
            if chip(cx, lk, wid(k, 3), cr(2), Icon::Moon, "Focus", st(focus, false), focus, Color::hex(0x5E5CE6), true) { cx.sys.focus = !focus; }
            if chip(cx, lk, wid(k, 4), cr(3), Icon::Sun, "Night shift", st(night, false), night, Color::hex(0xFF9F0A), true) { cx.sys.night_shift = !night; }
        }
        // ── System ──
        WKind::System => {
            let h = hit(cx, lk, wid(k, 0), r);
            if h.hovered { cx.cv.fill_rrect(r, 14.0, th.label().fade(0.05 * a)); }
            title(cx, lk, r, "System");
            let mb = cx.sys.ui_bytes as f32 / 1048576.0;
            let prof = match cx.sys.mem_tier { 0 => "low-memory profile", 1 => "balanced profile", _ => "high-memory profile" };
            let up = cx.sys.ui_secs as u32;
            let mut rows: Vec<(String, String, bool)> = Vec::new();
            rows.push((format!("Kash UI memory ({})", prof), format!("{:.1} MB", mb), true));
            rows.push((String::from("Windows open"), format!("{}", cx.sys.ui_windows), true));
            rows.push((String::from("This session"), if up >= 3600 { format!("{}h {:02}m", up / 3600, (up / 60) % 60) } else { format!("{}m {:02}s", up / 60, up % 60) }, true));
            match cx.sys.host {
                Some(hs) => {
                    if hs.ram_total_kib > 0 { rows.push((String::from("Machine RAM"), format!("{:.0} / {:.0} MB", hs.ram_used_kib as f32 / 1024.0, hs.ram_total_kib as f32 / 1024.0), true)); }
                    if let Some(c) = hs.cpu_pct { rows.push((String::from("CPU"), format!("{:.0}%", c), true)); }
                    if let Some(b) = hs.battery_pct { rows.push((String::from("Battery"), format!("{}%{}", b, if hs.charging { " · charging" } else { "" }), true)); }
                }
                None => rows.push((String::from("RAM · CPU · battery"), String::from("not reported by the kernel"), false)),
            }
            for (i, (kk, vv, ok)) in rows.iter().enumerate().take(6) {
                let y = r.y + 48.0 + i as f32 * 17.5;
                let kf = cx.fonts.fit(kk, 12.0, Weight::Regular, r.w * 0.62);
                cx.text(r.x + 18.0, y + 8.0, &kf, 12.0, Weight::Regular, lk.l2);
                cx.text_in(Rect::new(r.x, y - 3.0, r.w - 18.0, 16.0), vv, 12.0, Weight::Medium, if *ok { lk.lc } else { lk.l3 }, Align::Right);
            }
            if h.clicked { cx.cmds.push(Cmd::Open(AppKind::ActivityMonitor)); nav = true; }
        }
        // ── Timer ──
        WKind::Timer => {
            title(cx, lk, r, "Timer");
            let left = if ws.timer_run || ws.timer_done || ws.timer_left < ws.timer_len as f32 { crate::mathf::ceil(ws.timer_left) as u32 } else { ws.timer_len };
            let col = if ws.timer_done { Color::hex(0xFF453A).fade(a) } else { lk.lc };
            cx.text_in(Rect::new(r.x, r.y + 38.0, r.w, 40.0), &mmss(left), 32.0, Weight::Semibold, col, Align::Center);
            let fresh = !ws.timer_run && !ws.timer_done && ws.timer_left >= ws.timer_len as f32;
            if fresh {
                let pw = (r.w - 32.0 - 12.0) / 3.0;
                for (i, p) in TIMER_PRESETS.iter().enumerate() {
                    let pr = Rect::new(r.x + 16.0 + i as f32 * (pw + 6.0), r.y + 84.0, pw, 22.0);
                    if pill(cx, lk, wid(k, 10 + i as u32), pr, &format!("{}m", p / 60), ws.timer_len == *p, true) { ws.timer_len = *p; ws.timer_left = *p as f32; }
                }
            } else {
                let t = if ws.timer_done { String::from("Time's up") } else { format!("of {}", mmss(ws.timer_len)) };
                cx.text_in(Rect::new(r.x, r.y + 84.0, r.w, 22.0), &t, 11.5, Weight::Medium, if ws.timer_done { Color::hex(0xFF453A).fade(a) } else { lk.l3 }, Align::Center);
            }
            let by = r.bottom() - 38.0;
            let label = if ws.timer_run { "Pause" } else if ws.timer_left < ws.timer_len as f32 && !ws.timer_done { "Resume" } else { "Start" };
            if pill(cx, lk, wid(k, 1), Rect::new(r.x + 16.0, by, r.w - 32.0 - 56.0, 28.0), label, !ws.timer_run, !ws.timer_done) {
                if ws.timer_run { ws.timer_run = false; } else { if ws.timer_left <= 0.0 { ws.timer_left = ws.timer_len as f32; } ws.timer_run = true; }
            }
            if pill(cx, lk, wid(k, 2), Rect::new(r.right() - 16.0 - 50.0, by, 50.0, 28.0), "Reset", false, ws.timer_run || ws.timer_done || ws.timer_left < ws.timer_len as f32) {
                ws.timer_run = false; ws.timer_done = false; ws.timer_left = ws.timer_len as f32;
            }
        }
        // ── Stopwatch ──
        WKind::Stopwatch => {
            title(cx, lk, r, "Stopwatch");
            let t = ws.stopwatch_secs();
            let whole = t as u32; let tenth = ((t - whole as f32) * 10.0) as u32;
            let big = format!("{:02}:{:02}", (whole / 60).min(99), whole % 60);
            let bw = cx.measure(&big, 30.0, Weight::Semibold);
            let tw = cx.measure(".0", 16.0, Weight::Semibold);
            let x0 = r.cx() - (bw + tw) * 0.5;
            cx.text(x0, r.y + 72.0, &big, 30.0, Weight::Semibold, lk.lc);
            cx.text(x0 + bw, r.y + 72.0, &format!(".{}", tenth), 16.0, Weight::Semibold, lk.l2);
            cx.text_in(Rect::new(r.x, r.y + 84.0, r.w, 22.0), if ws.sw_run { "running" } else if t > 0.0 { "stopped" } else { "ready" }, 11.5, Weight::Medium, if ws.sw_run { Color::hex(0x30D158).fade(a) } else { lk.l3 }, Align::Center);
            let by = r.bottom() - 38.0;
            if pill(cx, lk, wid(k, 1), Rect::new(r.x + 16.0, by, r.w - 32.0 - 56.0, 28.0), if ws.sw_run { "Stop" } else { "Start" }, !ws.sw_run, true) { ws.sw_run = !ws.sw_run; }
            if pill(cx, lk, wid(k, 2), Rect::new(r.right() - 16.0 - 50.0, by, 50.0, 28.0), "Reset", false, ws.sw_run || ws.sw_acc > 0.0) { ws.sw_run = false; ws.sw_acc = 0.0; }
        }
        // ── World clocks ──
        WKind::World => {
            cx.text(r.x + 18.0, r.y + 28.0, "World clocks", 13.0, Weight::Semibold, lk.l2);
            cx.text_in(Rect::new(r.x, r.y + 14.0, r.w - 18.0, 20.0), "tap a row to change · no daylight-saving zones", 10.5, Weight::Regular, lk.l3, Align::Right);
            let local_day = (now + (cx.sys.clock.tz_offset_min as i64) * 60).div_euclid(86400);
            for i in 0..3 {
                let zi = (ws.zones[i] as usize).min(ZONES.len() - 1);
                let (name, off) = ZONES[zi];
                let rr = Rect::new(r.x + 8.0, r.y + 38.0 + i as f32 * 38.0, r.w - 16.0, 36.0);
                let h = hit(cx, lk, id2(wid(k, 1), i as u32), rr);
                if h.hovered { cx.cv.fill_rrect(rr, 8.0, th.label().fade(0.06 * a)); }
                let (_, _, _, _, zh, zm) = civil(now, off as i64);
                let dd = (now + off as i64 * 60).div_euclid(86400) - local_day;
                cx.text(rr.x + 12.0, rr.y + 16.0, name, 14.0, Weight::Medium, lk.lc);
                cx.text(rr.x + 12.0, rr.y + 30.0, &utc_label(off), 10.5, Weight::Regular, lk.l2);
                cx.text_in(Rect::new(rr.x, rr.y + 2.0, rr.w - 12.0, 24.0), &if crate::shell::menubar::clock24() { format!("{:02}:{:02}", zh, zm) } else { format!("{}:{:02}", if zh % 12 == 0 { 12 } else { zh % 12 }, zm) }, 19.0, Weight::Semibold, lk.lc, Align::Right);
                cx.text_in(Rect::new(rr.x, rr.y + 21.0, rr.w - 12.0, 14.0), match dd { 0 => "Today", 1 => "Tomorrow", -1 => "Yesterday", _ => "" }, 10.5, Weight::Regular, lk.l2, Align::Right);
                if h.clicked {
                    let mut n = zi;
                    for _ in 0..ZONES.len() { n = (n + 1) % ZONES.len(); if !ws.zones.iter().enumerate().any(|(j, z)| j != i && *z as usize == n) { break; } }
                    ws.zones[i] = n as u8;
                }
            }
        }
        // ── To-do ──
        WKind::Todo => {
            draw_icon(cx.cv, Icon::Check, Rect::new(r.x + 16.0, r.y + 14.0, 20.0, 20.0), th.accent().fade(a));
            cx.text(r.x + 46.0, r.y + 30.0, "To-do", 14.0, Weight::Semibold, lk.lc);
            let left = ws.todo.iter().filter(|t| !t.1).count();
            cx.text_in(Rect::new(r.x, r.y + 14.0, r.w - 18.0, 22.0), &if ws.todo.is_empty() { String::new() } else { format!("{} left", left) }, 12.0, Weight::Regular, lk.l2, Align::Right);
            let full = ws.todo.len() >= MAX_TODO;
            let ph = if full { format!("List is full ({} tasks)", MAX_TODO) } else { String::from("Add a task") };
            let mut st = core::mem::take(&mut ws.todo_in);
            let entered = field(cx, lk, "wd_todo_in", Rect::new(r.x + 14.0, r.y + 46.0, r.w - 28.0, 30.0), &mut st, &ph, Some(Icon::Plus));
            if st.text.chars().count() > MAX_TEXT { st.text = st.text.chars().take(MAX_TEXT).collect(); st.caret = st.caret.min(MAX_TEXT); }
            if entered {
                let t: String = st.text.trim().chars().take(MAX_TEXT).collect();
                if !t.is_empty() && !full { ws.todo.push((t, false)); st.text.clear(); st.caret = 0; }
            }
            ws.todo_in = st;
            let (mut toggle, mut remove): (Option<usize>, Option<usize>) = (None, None);
            if ws.todo.is_empty() { cx.text_in(Rect::new(r.x, r.y + 90.0, r.w, 80.0), "Nothing to do", 12.5, Weight::Regular, lk.l3, Align::Center); }
            for (i, (text, done)) in ws.todo.iter().enumerate() {
                let rr = Rect::new(r.x + 8.0, r.y + 86.0 + i as f32 * 31.0, r.w - 16.0, 30.0);
                let hrow = lk.inert == false && cx.hover(rr);
                if hrow { cx.cv.fill_rrect(rr, 8.0, th.label().fade(0.06 * a)); }
                let cb = Rect::new(rr.x + 2.0, rr.y + 2.0, 28.0, 26.0);
                if hit(cx, lk, id2(wid(k, 2), i as u32), cb).clicked { toggle = Some(i); }
                let (cxx, cyy) = (rr.x + 18.0, rr.cy());
                if *done { cx.cv.fill_circle(cxx, cyy, 8.5, th.accent().fade(a)); draw_icon(cx.cv, Icon::Check, Rect::new(cxx - 6.0, cyy - 6.0, 12.0, 12.0), Color::WHITE.fade(a)); }
                else { cx.cv.stroke_rrect(Rect::new(cxx - 8.5, cyy - 8.5, 17.0, 17.0), 8.5, 1.6, lk.l2); }
                let t = cx.fonts.fit(text, 13.0, Weight::Regular, rr.w - 84.0);
                let tw = cx.text(rr.x + 40.0, rr.cy() + 4.6, &t, 13.0, Weight::Regular, if *done { lk.l3 } else { lk.lc });
                if *done { cx.cv.line(Pt::new(rr.x + 40.0, rr.cy() + 0.5), Pt::new(rr.x + 40.0 + tw, rr.cy() + 0.5), 1.2, lk.l3); }
                if hrow {
                    let xr = Rect::new(rr.right() - 30.0, rr.y + 3.0, 24.0, 24.0);
                    let hx = hit(cx, lk, id2(wid(k, 3), i as u32), xr);
                    draw_icon(cx.cv, Icon::Close, Rect::new(xr.x + 6.0, xr.y + 6.0, 12.0, 12.0), if hx.hovered { Color::hex(0xFF453A).fade(a) } else { lk.l2 });
                    if hx.clicked { remove = Some(i); }
                }
            }
            if let Some(i) = toggle { if i < ws.todo.len() { ws.todo[i].1 = !ws.todo[i].1; } }
            if let Some(i) = remove { if i < ws.todo.len() { ws.todo.remove(i); } }
            let nd = ws.todo.iter().filter(|t| t.1).count();
            if nd > 0 && pill(cx, lk, wid(k, 4), Rect::new(r.right() - 14.0 - 96.0, r.bottom() - 36.0, 96.0, 26.0), &format!("Clear done ({})", nd), false, true) { ws.todo.retain(|t| !t.1); }
        }
        // ── Sticky note ──
        WKind::Note => {
            cx.cv.fill_rrect(Rect::new(r.x + 8.0, r.y + 8.0, r.w - 16.0, r.h - 16.0), 14.0, Color::hex(0xFFD60A).fade(0.13 * a));
            draw_icon(cx.cv, Icon::Pencil, Rect::new(r.x + 16.0, r.y + 14.0, 18.0, 18.0), Color::hex(0xFF9F0A).fade(a));
            cx.text(r.x + 42.0, r.y + 29.0, "Note", 13.5, Weight::Semibold, lk.lc);
            let any = ws.note.iter().any(|f| !f.text.is_empty());
            if any && pill(cx, lk, wid(k, 9), Rect::new(r.right() - 16.0 - 54.0, r.y + 14.0, 54.0, 22.0), "Clear", false, true) { for f in ws.note.iter_mut() { f.text.clear(); f.caret = 0; } }
            for i in 0..3 {
                let mut st = core::mem::take(&mut ws.note[i]);
                field(cx, lk, &format!("wd_note{}", i), Rect::new(r.x + 18.0, r.y + 44.0 + i as f32 * 34.0, r.w - 36.0, 28.0), &mut st, if i == 0 { "Write something…" } else { "" }, None);
                if st.text.chars().count() > MAX_TEXT { st.text = st.text.chars().take(MAX_TEXT).collect(); st.caret = st.caret.min(MAX_TEXT); }
                ws.note[i] = st;
            }
        }
        // ── Quick launch ──
        WKind::Launch => {
            cx.text(r.x + 18.0, r.y + 28.0, "Quick launch", 13.0, Weight::Semibold, lk.l2);
            let apps = [AppKind::Browser, AppKind::Files, AppKind::Terminal, AppKind::Notes, AppKind::Calculator, AppKind::Settings];
            let names = ["Browser", "Files", "Terminal", "Notes", "Calculator", "Settings"];
            let sw = (r.w - 24.0) / 6.0;
            for (i, ak) in apps.iter().enumerate() {
                let sr = Rect::new(r.x + 12.0 + i as f32 * sw, r.y + 40.0, sw, 100.0);
                let h = hit(cx, lk, id2(wid(k, 1), i as u32), sr);
                if h.hovered { cx.cv.fill_rrect(sr.inset(2.0), 12.0, th.label().fade(0.07 * a)); }
                let isz = (sw - 14.0).min(52.0);
                cx.app_icon(*ak, Rect::new(sr.cx() - isz * 0.5, sr.y + 12.0, isz, isz));
                let l = cx.fonts.fit(names[i], 10.5, Weight::Medium, sw - 2.0);
                cx.text_in(Rect::new(sr.x, sr.y + 14.0 + isz, sr.w, 16.0), &l, 10.5, Weight::Medium, lk.l2, Align::Center);
                if h.clicked { cx.cmds.push(Cmd::Open(*ak)); nav = true; }
            }
        }
        // ── Web search ──
        WKind::Search => {
            cx.text(r.x + 18.0, r.y + 28.0, "Web search", 13.0, Weight::Semibold, lk.l2);
            let eng = ENGINES_NAME(cx.sys.web.set.engine);
            cx.text_in(Rect::new(r.x, r.y + 14.0, r.w - 18.0, 20.0), &format!("opens in Browser · {}", eng), 10.5, Weight::Regular, lk.l3, Align::Right);
            let mut st = core::mem::take(&mut ws.search);
            let entered = field(cx, lk, "wd_search", Rect::new(r.x + 16.0, r.y + 40.0, r.w - 32.0, 32.0), &mut st, "Search the web or enter a URL", Some(Icon::Search));
            if entered && !st.text.trim().is_empty() {
                cx.cmds.push(Cmd::OpenUrl(String::from(st.text.trim())));
                st.text.clear(); st.caret = 0; st.focused = false; nav = true;
            }
            ws.search = st;
            let recent: Vec<(String, String)> = if cx.sys.web.set.save_history { cx.sys.web.history.iter().rev().take(2).map(|h| (h.title.clone(), h.url.clone())).collect() } else { Vec::new() };
            if recent.is_empty() { cx.text_in(Rect::new(r.x, r.y + 92.0, r.w, 40.0), if cx.sys.web.set.save_history { "No history yet" } else { "History is off" }, 12.0, Weight::Regular, lk.l3, Align::Center); }
            for (i, (t, u)) in recent.iter().enumerate() {
                let rr = Rect::new(r.x + 8.0, r.y + 82.0 + i as f32 * 32.0, r.w - 16.0, 30.0);
                let h = hit(cx, lk, id2(wid(k, 1), i as u32), rr);
                if h.hovered { cx.cv.fill_rrect(rr, 8.0, th.label().fade(0.06 * a)); }
                draw_icon(cx.cv, Icon::Globe, Rect::new(rr.x + 8.0, rr.cy() - 8.0, 16.0, 16.0), lk.l2);
                let f = cx.fonts.fit(t, 12.5, Weight::Regular, rr.w - 48.0);
                cx.text(rr.x + 32.0, rr.cy() + 4.5, &f, 12.5, Weight::Regular, lk.lc);
                if h.clicked { cx.cmds.push(Cmd::OpenUrl(u.clone())); nav = true; }
            }
        }
    }
    nav
}

#[allow(non_snake_case)]
fn ENGINES_NAME(i: usize) -> &'static str { crate::web::store::ENGINES[i.min(crate::web::store::ENGINES.len() - 1)].0 }

// ═════════════════════════════════════════ layouts ═════════════════════════════════════════

/// Flyout layout: full-width and half-width tiles flowing top to bottom. Returns (index into `list`, rect relative to the list's
/// top-left) and the total height.
fn flow(list: &[WKind], cw: f32) -> (Vec<(usize, Rect)>, f32) {
    let g = 12.0; let hw = (cw - g) * 0.5;
    let mut out = Vec::new();
    let (mut y, mut used, mut row_h) = (0.0f32, 0, 0.0f32);
    for (i, k) in list.iter().enumerate() {
        let (cu, ru) = k.units();
        let h = if ru == 2 { 2.0 * U + G } else { U };
        if cu == 2 {
            if used > 0 { y += row_h + g; used = 0; row_h = 0.0; }
            out.push((i, Rect::new(0.0, y, cw, h))); y += h + g;
        } else if used == 0 { out.push((i, Rect::new(0.0, y, hw, h))); used = 1; row_h = h; }
        else { out.push((i, Rect::new(hw + g, y, hw, h))); y += row_h.max(h) + g; used = 0; row_h = 0.0; }
    }
    if used > 0 { y += row_h + g; }
    (out, (y - g).max(0.0))
}

/// Desktop-card layout: first fit on a grid of 156 px units, filled row by row from the top-left. Widgets that do not fit on this
/// screen are left out (Settings → Widgets says how many).
pub fn card_layout(list: &[WKind], screen: Rect) -> Vec<(usize, Rect)> {
    let (x0, y0) = (28.0f32, bar_h() + 28.0);
    let avail = screen.h - y0 - bottom_inset() - 12.0;
    let rows = (((avail + G) / (U + G)) as usize).max(1);
    let cols = if screen.w >= 1500.0 { 4usize } else { 2 };
    let mut occ = alloc::vec![false; rows * cols];
    let mut out = Vec::new();
    for (i, k) in list.iter().enumerate() {
        let (cu, ru) = (k.units().0 as usize, k.units().1 as usize);
        if ru > rows { continue; }
        let mut placed = false;
        'find: for r in 0..=(rows - ru) {
            for c in 0..=(cols - cu) {
                if cu == 2 && c % 2 == 1 { continue; }
                if (0..ru).all(|dr| (0..cu).all(|dc| !occ[(r + dr) * cols + c + dc])) {
                    for dr in 0..ru { for dc in 0..cu { occ[(r + dr) * cols + c + dc] = true; } }
                    out.push((i, Rect::new(x0 + c as f32 * (U + G), y0 + r as f32 * (U + G), cu as f32 * U + (cu as f32 - 1.0) * G, ru as f32 * U + (ru as f32 - 1.0) * G)));
                    placed = true; break 'find;
                }
            }
        }
        let _ = placed;
    }
    out
}
/// How many of the desktop cards fit on a screen of this size.
pub fn cards_that_fit(list: &[WKind], screen: Rect) -> usize { card_layout(list, screen).len() }

// ═════════════════════════════════════════ Windows 11 Widgets flyout ═════════════════════════════════════════

pub struct WidgetsPanel { open: bool, t: Spring, pub rect: Rect, scroll: Scroll }

impl WidgetsPanel {
    pub fn new() -> WidgetsPanel { WidgetsPanel { open: false, t: Spring::new(0.0, 0.32, 0.86), rect: Rect::ZERO, scroll: Scroll::default() } }
    pub fn toggle(&mut self) { self.open = !self.open; if self.open { self.scroll.y = 0.0; self.scroll.v = 0.0; } }
    pub fn close(&mut self) { self.open = false; }
    pub fn is_open(&self) -> bool { self.open }
    pub fn visible(&self) -> bool { self.open || !self.t.settled() || self.t.x.abs() > 0.003 }
    pub fn busy(&self) -> bool { !self.t.settled() || (self.open && self.scroll.moving()) }
    pub fn contains(&self, p: Pt) -> bool { self.visible() && self.rect.inset(-4.0).contains(p.x, p.y) }

    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect) {
        let dt = cx.io.dt.min(0.05);
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if !self.visible() { self.rect = Rect::ZERO; cx.sys.wid.edit = false; return; }
        let th = *cx.th;
        let t = saturate(self.t.x);
        let m = cx.io.mouse;
        let top = (bar_h() + 12.0).max(12.0);
        let w = 440.0f32.min(screen.w - 24.0);
        let h = (screen.h - bottom_inset() - 12.0 - top).max(300.0);
        let r = Rect::new(12.0 - (1.0 - t) * 70.0, top, w, h);
        self.rect = r;
        let on_bar = m.y > screen.h - bottom_inset();
        if self.open && cx.io.pressed && !r.contains(m.x, m.y) && !on_bar { self.open = false; }
        if !self.open { cx.sys.wid.edit = false; }
        cx.cv.shadow_rrect(r.offset(0.0, 10.0), 14.0, 32.0, th.shadow(0.32 * t), false);
        let mut st = th.glass(GlassKind::Popover, 14.0);
        st.tint.a = (st.tint.a as f32 * 1.3 * (0.55 + 0.45 * t)).min(255.0) as u8;
        cx.glass_style(r, &st);
        if t < 0.4 { return; }
        let a = saturate((t - 0.4) / 0.6);
        let tile = th.pick(Color::rgba(255, 255, 255, 140), Color::rgba(255, 255, 255, 22)).fade(a);
        let now = cx.sys.unix_secs;
        let (yr, mo, day, wd, hh, _) = cx.sys.clock.local_civil_at(now);
        let mut ws = core::mem::take(&mut cx.sys.wid);
        let settled = a > 0.999;
        let edit = ws.edit;
        cx.cv.push_clip(r);

        // header
        let base = Look::new(cx, a, !settled);
        cx.text(r.x + 20.0, r.y + 36.0, greeting(hh), 20.0, Weight::Semibold, base.lc);
        cx.text(r.x + 20.0, r.y + 56.0, &format!("{}, {} {} {}", WD_LONG[wd as usize], day, MO_LONG[(mo - 1) as usize], yr), 12.5, Weight::Regular, base.l2);
        if pill(cx, &base, id_of("wd_edit"), Rect::new(r.right() - 16.0 - 96.0, r.y + 22.0, 96.0, 28.0), if edit { "Done" } else { "Customize" }, edit, true) { ws.edit = !ws.edit; }

        // scrolling list
        let pad = 16.0;
        let cw = r.w - pad * 2.0;
        let view = Rect::new(r.x, r.y + 70.0, r.w, r.h - 70.0);
        let list: Vec<WKind> = ws.panel.clone();
        let (places, mut content_h) = flow(&list, cw);
        let hidden: Vec<WKind> = WKind::ALL.iter().copied().filter(|k| !ws.panel.contains(k)).collect();
        let top_pad = if edit { 14.0 } else { 0.0 };
        content_h += top_pad;
        let gallery_y = content_h + 18.0;
        if edit { content_h = gallery_y + 30.0 + hidden.len() as f32 * 56.0; }
        content_h += 16.0;
        self.scroll.update(cx.io, cx.hover(view), content_h - view.h);
        let oy = view.y - self.scroll.y;
        cx.cv.push_clip(view);
        let lk = Look::new(cx, a, !settled || edit);
        let (mut remove, mut shift): (Option<usize>, Option<(usize, i32)>) = (None, None);
        let mut nav = false;
        if list.is_empty() && !edit { cx.text_in(Rect::new(view.x, view.y + 40.0, view.w, 60.0), "No widgets yet — tap Customize to add some", 13.0, Weight::Regular, lk.l2, Align::Center); }
        for (i, rel) in places.iter() {
            let tr = Rect::new(r.x + pad + rel.x, oy + top_pad + rel.y, rel.w, rel.h);
            if tr.bottom() < view.y || tr.y > view.bottom() { continue; }
            cx.cv.fill_rrect(tr, 14.0, tile);
            // the clip keeps a widget that is only half scrolled into view from reacting under the header
            let k = list[*i];
            let inside = view.contains(cx.io.mouse.x, cx.io.mouse.y);
            let lk2 = Look { inert: lk.inert || !inside, ..lk };
            if draw_widget(cx, &mut ws, k, tr, &lk2) { nav = true; }
            if edit {
                let hb = Rect::new(tr.x - 5.0, tr.y - 13.0, 26.0, 26.0);
                let hr = hit(cx, &Look { inert: !settled, ..lk }, id2(id_of("wd_rm"), *i as u32), hb);
                cx.cv.fill_circle(hb.cx(), hb.cy(), 11.0, Color::hex(0xFF453A).fade(a));
                draw_icon(cx.cv, Icon::Minus, Rect::new(hb.cx() - 6.0, hb.cy() - 6.0, 12.0, 12.0), Color::WHITE);
                if hr.clicked { remove = Some(*i); }
                for (n, (ic, d)) in [(Icon::ChevL, -1), (Icon::ChevR, 1)].iter().enumerate() {
                    let br = Rect::new(tr.right() - 66.0 + n as f32 * 32.0, tr.y - 13.0, 26.0, 26.0);
                    let ok = (*d < 0 && *i > 0) || (*d > 0 && *i + 1 < list.len());
                    let hb2 = if ok { hit(cx, &Look { inert: !settled, ..lk }, id2(id_of("wd_mv"), (*i as u32) * 2 + n as u32), br) } else { WidgetResp::none() };
                    cx.cv.fill_circle(br.cx(), br.cy(), 12.0, th.label().fade(if ok { 0.14 + if hb2.hovered { 0.1 } else { 0.0 } } else { 0.05 } * a));
                    draw_icon(cx.cv, *ic, Rect::new(br.cx() - 7.0, br.cy() - 7.0, 14.0, 14.0), if ok { lk.lc } else { lk.l3 });
                    if hb2.clicked { shift = Some((*i, *d)); }
                }
            }
        }
        if edit {
            let gy = oy + gallery_y;
            cx.text(r.x + pad + 4.0, gy + 16.0, "Add widgets", 14.0, Weight::Semibold, lk.lc);
            if hidden.is_empty() { cx.text(r.x + pad + 4.0, gy + 44.0, "Every widget is already on the flyout", 12.5, Weight::Regular, lk.l2); }
            for (j, k) in hidden.iter().enumerate() {
                let rr = Rect::new(r.x + pad, gy + 28.0 + j as f32 * 56.0, cw, 52.0);
                if rr.bottom() < view.y || rr.y > view.bottom() { continue; }
                cx.cv.fill_rrect(rr, 12.0, tile);
                let ib = Rect::new(rr.x + 10.0, rr.y + 10.0, 32.0, 32.0);
                cx.cv.fill_rrect(ib, 9.0, th.accent().fade(0.16 * a));
                draw_icon(cx.cv, k.icon(), ib.inset(6.0), th.accent().fade(a));
                cx.text(rr.x + 54.0, rr.y + 22.0, k.name(), 13.0, Weight::Semibold, lk.lc);
                let b = cx.fonts.fit(k.blurb(), 11.0, Weight::Regular, rr.w - 54.0 - 52.0);
                cx.text(rr.x + 54.0, rr.y + 38.0, &b, 11.0, Weight::Regular, lk.l2);
                let ar = Rect::new(rr.right() - 42.0, rr.y + 13.0, 28.0, 26.0);
                if pill(cx, &Look { inert: !settled, ..lk }, id2(id_of("wd_add"), *k as u32), ar, "+", true, true) { ws.panel.push(*k); }
            }
        }
        cx.cv.pop_clip();
        self.scroll.bar(cx, "wd_sb", Rect::new(view.x, view.y + 4.0, view.w, view.h - 8.0));
        if let Some(i) = remove { if i < ws.panel.len() { ws.panel.remove(i); } }
        if let Some((i, d)) = shift { ws.shift(false, i, d); }
        cx.cv.pop_clip();
        cx.sys.wid = ws;
        if nav { self.open = false; }
        if cx.io.hot && r.contains(m.x, m.y) { *cx.over_widget = true; }
    }
}

// ═════════════════════════════════════════ HarmonyOS desktop cards ═════════════════════════════════════════

/// Cards pinned to the desktop under the windows. They draw the same widgets as the flyout.
pub struct DeskCards { rects: Vec<Rect>, sig: u64 }

impl DeskCards {
    pub fn new() -> DeskCards { DeskCards { rects: Vec::new(), sig: 0 } }
    /// Hash of every pixel the cards drew this frame: the window caches sit on top of them, so anything that changes a card
    /// (a tick, a hover, a typed letter) must invalidate those caches.
    pub fn sig(&self) -> u64 { self.sig }
    pub fn contains(&self, p: Pt) -> bool { self.rects.iter().any(|r| r.contains(p.x, p.y)) }

    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect, hot: bool) {
        let th = *cx.th;
        let mut ws = core::mem::take(&mut cx.sys.wid);
        let list: Vec<WKind> = ws.cards.clone();
        let places = card_layout(&list, screen);
        self.rects.clear();
        let lk = Look { lc: th.label(), l2: th.label2(), l3: th.label3(), a: 1.0, inert: false };
        let mut typing_here = false;
        for (i, r) in places.iter() {
            self.rects.push(*r);
            cx.cv.shadow_rrect(r.offset(0.0, 8.0), 28.0, 22.0, th.shadow(0.16), true);
            let mut st = th.glass(GlassKind::Clear, 28.0);
            st.tint.a = st.tint.a.saturating_add(if th.is_dark() { 26 } else { 44 });
            cx.glass_style(*r, &st);
            cx.cv.push_clip(*r);
            draw_widget(cx, &mut ws, list[*i], *r, &lk);
            cx.cv.pop_clip();
            typing_here |= ws.typing();
        }
        let _ = (typing_here, hot);
        // a field on a card that is no longer shown must not keep the keyboard
        if !places.iter().any(|(i, _)| matches!(list[*i], WKind::Todo | WKind::Note | WKind::Search)) { ws.unfocus(); }
        cx.sys.wid = ws;
        // fingerprint of what is on screen
        let w = cx.cv.w;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for r in self.rects.iter() {
            let (x0, x1) = ((r.x as i32 - 2).max(0), ((r.right() as i32) + 3).min(w));
            let (y0, y1) = ((r.y as i32 - 2).max(0), ((r.bottom() as i32) + 3).min(cx.cv.h));
            for y in y0..y1 { let row = &cx.cv.px[(y * w + x0) as usize..(y * w + x1) as usize]; for p in row { h = (h ^ *p as u64).wrapping_mul(0x0000_0100_0000_01b3); } }
        }
        self.sig = h ^ (self.rects.len() as u64);
    }
}
