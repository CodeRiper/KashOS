//! Menu bar: adaptive text, glass dropdown menus, status items.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::Canvas;
use crate::icons::*;
use crate::registry::Perm;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::shell::style::*;


pub fn civil(unix: i64, tz_min: i64) -> (i32, u32, u32, u32, u32, u32) {
    let t = unix + tz_min * 60;
    let days = t.div_euclid(86400); let secs = t.rem_euclid(86400);
    let z = days + 719468; let era = z.div_euclid(146097); let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    let wd = ((days + 4).rem_euclid(7)) as u32;
    (y as i32, m, d, wd, (secs / 3600) as u32, ((secs % 3600) / 60) as u32)
}
static CLOCK24: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// 24-hour clock for every clock the shell draws (set from `SysState::clock24` each frame).
pub fn set_clock24(on: bool) { CLOCK24.store(on, core::sync::atomic::Ordering::Relaxed); }
pub fn clock24() -> bool { CLOCK24.load(core::sync::atomic::Ordering::Relaxed) }
/// "12:04 PM" or, with the 24-hour option, "12:04".
pub fn hm_string(h: u32, mi: u32) -> String {
    if clock24() { return format!("{:02}:{:02}", h, mi); }
    let (h12, ap) = if h == 0 { (12, "AM") } else if h < 12 { (h, "AM") } else if h == 12 { (12, "PM") } else { (h - 12, "PM") };
    format!("{}:{:02} {}", h12, mi, ap)
}
pub fn clock_string(unix: i64, tz_min: i64) -> String {
    if unix <= 0 {
        return String::from("--:-- UTC");
    }
    const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MO: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (_, m, d, wd, h, mi) = civil(unix, tz_min);
    format!("{} {} {}   {}", WD[wd as usize], MO[(m - 1) as usize], d, hm_string(h, mi))
}

/// (date, time) strings for the bar clocks: "Mon 12 Oct" / "12:04 PM"
pub fn clock_parts(unix: i64, tz_min: i64) -> (String, String) {
    if unix <= 0 {
        return (String::from("--"), String::from("--:--"));
    }
    const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MO: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (_, m, d, wd, h, mi) = civil(unix, tz_min);
    (format!("{} {} {}", WD[wd as usize], d, MO[(m - 1) as usize]), hm_string(h, mi))
}

/// Title/clock text on a transparent bar: a soft shadow under *light* ink keeps it readable on any wallpaper (dark ink needs none).
fn bar_text(cx: &mut Ctx, sh: f32, x: f32, y: f32, s: &str, size: f32, wt: Weight, ink: Color) -> f32 {
    if sh > 0.02 { cx.text(x, y + 1.0, s, size, wt, Color::rgba(0, 0, 0, (92.0 * sh) as u8)); cx.text(x, y + 2.0, s, size, wt, Color::rgba(0, 0, 0, (34.0 * sh) as u8)); }
    cx.text(x, y, s, size, wt, ink)
}
fn bar_text_in(cx: &mut Ctx, sh: f32, r: Rect, s: &str, size: f32, wt: Weight, ink: Color) {
    if sh > 0.02 { cx.text_in(r.offset(0.0, 1.0), s, size, wt, Color::rgba(0, 0, 0, (92.0 * sh) as u8), Align::Center); cx.text_in(r.offset(0.0, 2.0), s, size, wt, Color::rgba(0, 0, 0, (34.0 * sh) as u8), Align::Center); }
    cx.text_in(r, s, size, wt, ink, Align::Center);
}
fn bar_icon(cx: &mut Ctx, sh: f32, ic: Icon, r: Rect, c: Color) {
    if sh > 0.02 { draw_icon(cx.cv, ic, r.offset(0.0, 1.0), Color::rgba(0, 0, 0, (84.0 * sh) as u8)); }
    draw_icon(cx.cv, ic, r, c);
}

pub struct MenuBar {
    pub open: Option<usize>,
    popup_t: Spring,
    luma: Spring,
    xs: Vec<(f32, f32)>,
    last_open: usize,
    pub status_cc: Rect,
    pub status_search: Rect,
    pub popup_rect: Rect,
    priv_open: bool,
    priv_t: Spring,
    ind_rect: Rect,
    cache: Canvas,
    cache_bg_sig: u64,
    cache_state_sig: u64,
    hover_cool: u8,
}

pub enum BarEvent { None, Action(Action), ControlCenter, Spotlight, Notifications }

impl MenuBar {
    pub fn new() -> MenuBar {
        MenuBar { open: None, popup_t: Spring::new(0.0, 0.2, 0.95), luma: Spring::new(0.0, 0.3, 1.0), xs: Vec::new(), last_open: 0, status_cc: Rect::ZERO, status_search: Rect::ZERO, popup_rect: Rect::ZERO, priv_open: false, priv_t: Spring::new(0.0, 0.26, 0.9), ind_rect: Rect::ZERO, cache: Canvas::new(1, 1), cache_bg_sig: 0, cache_state_sig: 0, hover_cool: 0 }
    }
    pub fn busy(&self) -> bool { self.open.is_some() || self.priv_open || !self.priv_t.settled() || !self.popup_t.settled() || !self.luma.settled() }
    pub fn close(&mut self) { self.open = None; self.priv_open = false; }
    pub fn is_open(&self) -> bool { self.open.is_some() || self.priv_open }

    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect, menus: &[(String, Vec<MenuItem>)], hot_bar: bool) -> BarEvent {
        let th = *cx.th;
        let bh = bar_h() as i32;
        let bar = Rect::new(0.0, 0.0, screen.w, bar_h());
        let m = cx.io.mouse;
        let over_bar_pre = hot_bar && bar.contains(m.x, m.y);
        let mut bg_sig = 0x517c_c1b7_2722_0a95u64;
        for y in [4i32, 14, 24] {
            if y < cx.cv.h {
                let row = (y * cx.cv.w) as usize;
                let step = (cx.cv.w / 16).max(1);
                let mut x = 0;
                while x < cx.cv.w {
                    bg_sig = bg_sig.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (cx.cv.px[row + x as usize] as u64);
                    x += step;
                }
            }
        }
        let minute = (cx.sys.unix_secs + (cx.sys.clock.tz_offset_min as i64) * 60).div_euclid(60);
        let dots_mask: u64 = (cx.sys.reg.in_use(Perm::Camera) as u64)
            | ((cx.sys.reg.in_use(Perm::Microphone) as u64) << 1)
            | ((cx.sys.reg.in_use(Perm::Screen) as u64) << 2)
            | ((cx.sys.sec.cfg.kill_state().any() as u64) << 3);
        let mut state_sig = (screen.w as u64) << 32 | (bh as u64);
        state_sig ^= ((cx.sys.shell.bar as u64) << 40)
            ^ ((cx.sys.shell.bar_chips as u64) << 44)
            ^ ((cx.sys.shell.bar_bg as u64) << 48)
            ^ ((cx.sys.shell.clock_date as u64) << 52)
            ^ ((cx.sys.wifi as u64) << 53)
            ^ ((th.reduce_transparency as u64) << 54)
            ^ (dots_mask << 56);
        state_sig = state_sig.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ (minute as u64);
        state_sig = state_sig.wrapping_mul(0x94D0_49BB_1331_11EB) ^ (th.dark_t.to_bits() as u64);
        state_sig ^= (cx.sys.bar_items.search as u64) | ((cx.sys.bar_items.battery as u64) << 1) | ((cx.sys.bar_items.wifi as u64) << 2);
        for (title, _) in menus.iter() {
            for b in title.as_bytes() {
                state_sig = state_sig.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (*b as u64);
            }
        }
        if over_bar_pre || self.open.is_some() || self.priv_open {
            self.hover_cool = 8;
        }
        if !over_bar_pre && self.open.is_none() && !self.priv_open && (self.luma.x - self.luma.target).abs() < 0.08 {
            self.luma.snap(self.luma.target);
        }
        if self.hover_cool == 0
            && !self.busy()
            && self.open.is_none()
            && !self.priv_open
            && bg_sig == self.cache_bg_sig
            && state_sig == self.cache_state_sig
            && self.cache.w == cx.cv.w
            && self.cache.h == bh
        {
            cx.cv.blit_opaque(&self.cache, 0, 0);
            return BarEvent::None;
        }
        let mut ev = BarEvent::None;
        let style = cx.sys.shell.bar;
        let chips = cx.sys.shell.bar_chips;
        // adaptive ink from what's behind the bar
        let (mut s, mut n) = (0.0f32, 0.0f32);
        for y in (2..(bar_h() as i32 - 2)).step_by(4) { for x in (0..cx.cv.w).step_by(24) { s += Color::from_pix(cx.cv.px[(y * cx.cv.w + x) as usize]).luma(); n += 1.0; } }
        let l = if n > 0.0 { s / n } else { 0.5 };
        // macOS 27: no bar background at all by default; "Show menu bar background" = Glass; Reduce transparency = flat fill
        let mode = if cx.sys.shell.bar_bg == 1 && th.reduce_transparency { 2 } else { cx.sys.shell.bar_bg };
        // a flat fill decides its own ink; everything else follows the wallpaper behind the bar
        let l = if mode >= 2 { if th.is_dark() { 0.05 } else { 0.97 } } else { l };
        match mode {
            0 => { let mut st = th.glass(GlassKind::MenuBar, 0.0); st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0; cx.glass_style(bar, &st); }
            1 => {}
            _ => { cx.cv.fill_rect(bar, th.pick(Color::rgba(246, 246, 250, 244), Color::rgba(22, 22, 27, 244))); cx.cv.fill_rect(Rect::new(0.0, bar.h - 1.0, bar.w, 1.0), th.separator()); }
        }
        self.luma.set(if l > 0.58 { 1.0 } else { 0.0 }); self.luma.update(cx.io.dt);
        if !over_bar_pre && self.open.is_none() && !self.priv_open && (self.luma.x - self.luma.target).abs() < 0.08 {
            self.luma.snap(self.luma.target);
        }
        let ink = Color::rgb(245, 246, 250).mix(Color::rgb(18, 18, 22), self.luma.x.clamp(0.0, 1.0));
        // legibility shadow only when the text sits straight on the wallpaper
        let sh = if mode == 1 { (1.0 - self.luma.x).clamp(0.0, 1.0) } else { 0.0 };
        // title positions: Mac = logo menu then app menus · Harmony = logo menu only
        self.xs.clear();
        let mut x = 14.0;
        match style {
            BarStyle::Harmony => { self.xs.push((x - 8.0, 32.0)); }
            _ => {
                self.xs.push((x - 8.0, 32.0));
                x += 30.0;
                for (i, (t, _)) in menus.iter().enumerate() {
                    let w = cx.measure(t, 13.5, if i == 0 { Weight::Bold } else { Weight::Medium });
                    self.xs.push((x - 8.0, w + 16.0));
                    x += w + 18.0;
                }
            }
        }
        let _ = x;
        let m = cx.io.mouse;
        self.popup_rect = Rect::ZERO;
        // dropdown geometry up-front so clicks on it don't close the menu
        let mut popup: Option<(usize, Vec<MenuItem>, Rect)> = None;
        if let Some(oi) = self.open {
            if oi < self.xs.len() {
                let (tx, _) = self.xs[oi];
                let items: Vec<MenuItem> = if oi == 0 { phantom_menu() } else { menus[oi - 1].1.clone() };
                let mut mw = 170.0f32;
                for it in items.iter() { if it.is_sep() { continue; } let w = cx.measure(&it.label, 13.5, Weight::Regular) + if it.shortcut.is_empty() { 0.0 } else { cx.measure(it.shortcut, 12.5, Weight::Regular) + 34.0 }; mw = mw.max(w + 36.0); }
                let mut mh = 12.0; for it in items.iter() { mh += if it.is_sep() { 11.0 } else { 26.0 }; }
                let pr = Rect::new((tx - 2.0).min(screen.w - mw - 8.0).max(8.0), bar_h() + 2.0, mw, mh);
                self.popup_rect = pr;
                popup = Some((oi, items, pr));
            } else { self.open = None; }
        }
        let popup_hot = hot_bar && popup.as_ref().map(|p| p.2.contains(m.x, m.y)).unwrap_or(false);
        let over_bar = hot_bar && bar.contains(m.x, m.y);
        let mut hover_title = None;
        if over_bar { for (i, (tx, tw)) in self.xs.iter().enumerate() { if m.x >= *tx && m.x < tx + tw { hover_title = Some(i); } } }
        if let Some(h) = hover_title {
            if cx.io.pressed { self.open = if self.open == Some(h) { None } else { Some(h) }; }
            else if self.open.is_some() && self.open != Some(h) { self.open = Some(h); }
        } else if cx.io.pressed && self.open.is_some() && !popup_hot { self.open = None; }
        if over_bar { *cx.over_widget = true; }
        for (i, (tx, tw)) in self.xs.iter().enumerate() {
            let rad = if chips { (bar_h() - 6.0) * 0.5 } else { 8.0 };
            let hl = Rect::new(*tx, 3.0, *tw, bar_h() - 6.0);
            let t = cx.anim(id2(id_of("mbt"), i as u32), if self.open == Some(i) { 1.0 } else if hover_title == Some(i) && self.open.is_none() { 0.5 } else { 0.0 });
            if t > 0.01 { cx.cv.fill_rrect(hl, rad, ink.fade(0.18 * t)); }
            if i == 0 {
                let mr = Rect::new(hl.cx() - 9.0, hl.cy() - 9.0, 18.0, 18.0);
                if sh > 0.02 { draw_kash_mark(cx.cv, mr.offset(0.0, 1.0), Color::rgba(0, 0, 0, (84.0 * sh) as u8), None); }
                draw_kash_mark(cx.cv, mr, ink, None);
            }
            else { bar_text_in(cx, sh, hl, &menus[i - 1].0, 13.5, if i == 1 { Weight::Bold } else { Weight::Medium }, ink); }
        }
        // status items (right) — clock, quick-settings cluster; layout depends on the bar style
        let mut rx: f32;
        let mut rects = [Rect::ZERO; 4];
        let with_date = cx.sys.shell.clock_date;
        let unix = cx.sys.unix_secs;
        let tz_min = cx.sys.clock.tz_offset_min as i64;
        let tz = bar_h() * 0.5 + 4.7;
        if style == BarStyle::Harmony {
            // clock + date sit on the left, next to the logo
            let (d, tm) = clock_parts(unix, tz_min);
            let lx = self.xs.first().map(|(x, w)| x + w + 4.0).unwrap_or(40.0);
            let tw = cx.measure(&tm, 13.5, Weight::Bold);
            let dw = if with_date { cx.measure(&d, 12.0, Weight::Regular) + 10.0 } else { 0.0 };
            let cr = Rect::new(lx, 2.0, tw + dw + 16.0, bar_h() - 4.0);
            let hv = hot_bar && cr.contains(m.x, m.y);
            let k = cx.anim(id_of("mb_clock"), if hv { 1.0 } else { 0.0 });
            if k > 0.01 { cx.cv.fill_rrect(cr, cr.h * 0.5, ink.fade(0.16 * k)); }
            if hv && cx.io.pressed { ev = BarEvent::Notifications; self.open = None; }
            bar_text(cx, sh, cr.x + 8.0, tz, &tm, 13.5, Weight::Bold, ink);
            if with_date { bar_text(cx, sh * 0.8, cr.x + 8.0 + tw + 10.0, bar_h() * 0.5 + 4.4, &d, 12.0, Weight::Regular, ink.fade(0.78)); }
            rx = screen.w - 16.0;
        } else {
            // Mac bar: clock + date at the far right
            let clock = clock_string(unix, tz_min);
            let clock = if with_date { clock } else { clock_parts(unix, tz_min).1 };
            let cw = cx.measure(&clock, 13.0, Weight::Medium);
            rx = screen.w - 14.0 - cw;
            let cr = Rect::new(rx - 7.0, 3.0, cw + 14.0, bar_h() - 6.0);
            let hv = hot_bar && cr.contains(m.x, m.y);
            let k = cx.anim(id_of("mb_clock"), if hv { 1.0 } else { 0.0 });
            if k > 0.01 { cx.cv.fill_rrect(cr, if chips { cr.h * 0.5 } else { 8.0 }, ink.fade(0.16 * k)); }
            if hv && cx.io.pressed { ev = BarEvent::Notifications; self.open = None; }
            bar_text(cx, sh, rx, tz, &clock, 13.0, Weight::Medium, ink);
            rx -= 14.0;
        }
        // (icon, width, kind): kind 0 Control Center · 1 search · 2 battery · 3 Wi-Fi — each one except Control Center can be hidden
        let bi = cx.sys.bar_items;
        let mut items: Vec<(Icon, f32, usize)> = Vec::with_capacity(4);
        items.push((Icon::Sliders, 17.0, 0));
        if bi.search { items.push((Icon::Search, 15.0, 1)); }
        if bi.battery { items.push((Icon::Battery, 22.0, 2)); }
        if bi.wifi { items.push((Icon::Wifi, 17.0, 3)); }
        // status chips: one soft capsule behind the whole cluster (HarmonyOS look)
        if chips {
            let span: f32 = items.iter().map(|(_, w, _)| *w).sum::<f32>() + 12.0 * (items.len() as f32 - 1.0);
            let cap = Rect::new(rx - span - 10.0, 3.0, span + 20.0, bar_h() - 6.0);
            cx.cv.fill_rrect(cap, cap.h * 0.5, ink.fade(0.11));
        }
        for (ic, w, kind) in items.iter() {
            let i = *kind;
            rx -= *w;
            let r = Rect::new(rx - 5.0, 3.0, *w + 10.0, bar_h() - 6.0);
            rects[i] = r;
            let hv = hot_bar && r.contains(m.x, m.y);
            let t = cx.anim(id2(id_of("mbs"), i as u32), if hv { 1.0 } else { 0.0 });
            if t > 0.01 { cx.cv.fill_rrect(r, if chips || style == BarStyle::Harmony { r.h * 0.5 } else { 8.0 }, ink.fade(0.16 * t)); }
            let c = if *ic == Icon::Wifi && !cx.sys.wifi { ink.fade(0.4) } else { ink };
            bar_icon(cx, sh, *ic, Rect::new(rx, bar_h() * 0.5 - w * 0.5, *w, *w), c);
            if hv && cx.io.pressed { ev = match i { 0 => BarEvent::ControlCenter, 1 => BarEvent::Spotlight, _ => BarEvent::None }; self.open = None; }
            rx -= 12.0;
        }
        self.status_cc = rects[0]; self.status_search = rects[1];
        // ── privacy indicators: camera / microphone / screen capture in use, kill switches armed ──
        {
            let mut dots: Vec<(Color, Icon)> = Vec::new();
            if cx.sys.reg.in_use(Perm::Camera) { dots.push((Color::hex(0x30D158), Icon::Camera)); }
            if cx.sys.reg.in_use(Perm::Microphone) { dots.push((Color::hex(0xFF9F0A), Icon::Mic)); }
            if cx.sys.reg.in_use(Perm::Screen) { dots.push((Color::hex(0xBF5AF2), Icon::Scan)); }
            if cx.sys.sec.cfg.kill_state().any() { dots.push((Color::hex(0x64D2FF), Icon::Shield)); }
            self.ind_rect = Rect::ZERO;
            if !dots.is_empty() {
                let wtot = dots.len() as f32 * 18.0;
                let x1 = rx + 6.0; let x0 = x1 - wtot;
                let r = Rect::new(x0 - 4.0, 3.0, wtot + 8.0, bar_h() - 6.0);
                self.ind_rect = r;
                let hv = hot_bar && r.contains(m.x, m.y);
                let t = cx.anim(id2(id_of("mbp"), 0), if hv { 1.0 } else { 0.0 });
                if t > 0.01 { cx.cv.fill_rrect(r, 8.0, ink.fade(0.16 * t)); }
                for (i, (c, ic)) in dots.iter().enumerate() {
                    let (cxp, cyp) = (x0 + 9.0 + i as f32 * 18.0, bar_h() * 0.5);
                    if *ic == Icon::Shield { draw_icon(cx.cv, *ic, Rect::new(cxp - 7.0, cyp - 7.0, 14.0, 14.0), *c); }
                    else { cx.cv.fill_circle(cxp, cyp, 8.0, c.fade(0.24)); cx.cv.fill_circle(cxp, cyp, 4.6, *c); }
                }
                if hv { *cx.over_widget = true; if cx.io.pressed { self.priv_open = !self.priv_open; self.open = None; } }
            }
            let want = self.priv_open && !dots.is_empty();
            if !want { self.priv_open = false; }
            self.priv_t.set(if want { 1.0 } else { 0.0 }); self.priv_t.update(cx.io.dt);
            if self.priv_t.x > 0.003 {
                let pt = crate::mathf::saturate(self.priv_t.x);
                let now = cx.sys.unix_secs;
                let active: Vec<(String, Perm, i64)> = cx.sys.reg.active.iter().map(|u| (cx.sys.reg.apps[u.app].name.clone(), u.perm, u.since)).collect();
                let recent: Vec<(String, Perm, i64)> = cx.sys.reg.history.iter().filter(|h| !cx.sys.reg.active.iter().any(|u| u.app == h.1 && u.perm == h.2)).take(4).map(|h| (cx.sys.reg.apps[h.1].name.clone(), h.2, h.0)).collect();
                let kill = cx.sys.sec.cfg.kill_state(); let kill_any = kill.any();
                let mut h = 44.0 + active.len().max(1) as f32 * 32.0 + 46.0;
                if !recent.is_empty() { h += 26.0 + recent.len() as f32 * 26.0; }
                if kill_any { h += 30.0; }
                let pr = Rect::new((screen.w - 14.0 - 300.0).max(8.0), bar_h() + 6.0, 300.0, h);
                self.popup_rect = pr;
                let reveal = Rect::new(pr.x - 30.0, pr.y - 4.0, pr.w + 60.0, (pr.h + 40.0) * pt + 4.0);
                cx.cv.push_clip(reveal);
                cx.cv.shadow_rrect(pr.offset(0.0, 8.0), 16.0, 24.0, th.shadow(0.30 * pt), false);
                cx.glass_style(pr, &th.glass(GlassKind::Popover, 16.0));
                let (lb, l2) = (th.label(), th.label2());
                cx.text(pr.x + 18.0, pr.y + 28.0, "Privacy Report", 14.0, Weight::Bold, lb);
                let mut y = pr.y + 44.0;
                if active.is_empty() { cx.text(pr.x + 18.0, y + 20.0, "Nothing is using the camera, microphone or screen.", 12.0, Weight::Regular, l2); y += 32.0; }
                for (name, p, since) in active.iter() {
                    let c = Color::hex(match p { Perm::Camera => 0x30D158, Perm::Microphone => 0xFF9F0A, _ => 0xBF5AF2 });
                    cx.cv.fill_circle(pr.x + 26.0, y + 16.0, 8.0, c.fade(0.25)); cx.cv.fill_circle(pr.x + 26.0, y + 16.0, 4.4, c);
                    cx.text(pr.x + 44.0, y + 13.0, &format!("{} · {}", name, p.name()), 13.0, Weight::Medium, lb);
                    cx.text(pr.x + 44.0, y + 28.0, &format!("in use for {}", dur_text(now - since)), 11.0, Weight::Regular, l2);
                    y += 32.0;
                }
                if kill_any {
                    let all = kill.sensors() == 4;
                    let t = if all && kill.radios { String::from("All sensors and radios are blocked") } else if all { String::from("All sensors are blocked") } else if kill.sensors() == 0 { String::from("Radios are blocked") } else { format!("{} sensor{} blocked{}", kill.sensors(), if kill.sensors() == 1 { "" } else { "s" }, if kill.radios { " · radios off" } else { "" }) };
                    let t = t.as_str();
                    draw_icon(cx.cv, Icon::Shield, Rect::new(pr.x + 19.0, y + 6.0, 14.0, 14.0), Color::hex(0x64D2FF));
                    cx.text(pr.x + 44.0, y + 17.0, t, 12.0, Weight::Regular, lb);
                    y += 30.0;
                }
                if !recent.is_empty() {
                    cx.text(pr.x + 18.0, y + 14.0, "Recently", 11.5, Weight::Semibold, l2);
                    y += 26.0;
                    for (name, p, t) in recent.iter() {
                        cx.text(pr.x + 18.0, y + 12.0, &format!("{} · {}", name, p.name()), 12.0, Weight::Regular, lb);
                        cx.text_in(Rect::new(pr.x, y, pr.w - 18.0, 18.0), &format!("{} ago", dur_text(now - *t)), 11.5, Weight::Regular, l2, Align::Right);
                        y += 26.0;
                    }
                }
                let br = Rect::new(pr.x + 14.0, pr.bottom() - 40.0, pr.w - 28.0, 28.0);
                let hit = if hot_bar { cx.hit(id_of("priv_settings"), br) } else { WidgetResp::none() };
                let ht = cx.anim(id2(id_of("priv_settings"), 1), if hit.hovered { 1.0 } else { 0.0 });
                cx.cv.fill_rrect(br, 14.0, th.control_fill().mix(th.control_fill_hi(), ht));
                cx.text_in(br, "Privacy & Security Settings…", 12.5, Weight::Medium, lb, Align::Center);
                if hit.clicked { ev = BarEvent::Action(Action::Cmd(Cmd::OpenSettingsPane(14))); self.priv_open = false; }
                cx.cv.pop_clip();
                if hot_bar && pr.contains(m.x, m.y) { *cx.over_widget = true; }
                if cx.io.pressed && !pr.contains(m.x, m.y) && !self.ind_rect.contains(m.x, m.y) { self.priv_open = false; }
            }
        }
        // dropdown
        if let Some((oi, items, rect)) = popup {
            if self.open.is_none() { return ev; }
            if oi != self.last_open { self.popup_t.snap(0.0); }
            self.last_open = oi;
            let mh = rect.h;
            self.popup_t.set(1.0); self.popup_t.update(cx.io.dt);
            let t = (self.popup_t.x * 1.15).clamp(0.0, 1.0);
            let reveal = Rect::new(rect.x - 30.0, rect.y - 4.0, rect.w + 60.0, (mh + 40.0) * t + 4.0);
            cx.cv.push_clip(reveal);
            cx.cv.shadow_rrect(rect.offset(0.0, 8.0), 14.0, 22.0, th.shadow(0.30 * t), false);
            cx.glass_style(rect, &th.glass(GlassKind::Popover, 14.0));
            let mut y = rect.y + 6.0;
            for (i, it) in items.iter().enumerate() {
                if it.is_sep() { cx.cv.fill_rect(Rect::new(rect.x + 14.0, y + 5.0, rect.w - 28.0, 1.0), th.separator()); y += 11.0; continue; }
                let ir = Rect::new(rect.x + 6.0, y, rect.w - 12.0, 26.0);
                let hov = popup_hot && it.enabled && ir.contains(m.x, m.y);
                let ht = cx.anim(id2(id_of("mbi"), i as u32 + (oi as u32) * 64), if hov { 1.0 } else { 0.0 });
                if ht > 0.01 { cx.cv.fill_rrect(ir, 9.0, th.accent().fade(ht)); }
                let c = if !it.enabled { th.label3() } else { th.label().mix(Color::WHITE, ht) };
                cx.text_in(Rect::new(ir.x + 10.0, ir.y, ir.w - 20.0, ir.h), &it.label, 13.5, Weight::Regular, c, Align::Left);
                if !it.shortcut.is_empty() { cx.text_in(Rect::new(ir.x + 10.0, ir.y, ir.w - 20.0, ir.h), it.shortcut, 12.5, Weight::Regular, if hov { Color::rgba(255, 255, 255, 190) } else { th.label2() }, Align::Right); }
                if hov && cx.io.released { ev = BarEvent::Action(it.action.clone()); self.open = None; }
                y += 26.0;
            }
            cx.cv.pop_clip();
            if popup_hot { *cx.over_widget = true; }
        } else { self.popup_t.snap(0.0); }
        if !over_bar_pre && self.open.is_none() && !self.priv_open && !self.busy() {
            if self.hover_cool > 0 {
                self.hover_cool -= 1;
            } else if cx.cv.h >= bh {
                cx.cv.capture_region(&mut self.cache, IRect::new(0, 0, cx.cv.w, bh));
                self.cache_bg_sig = bg_sig;
                self.cache_state_sig = state_sig;
            }
        }
        ev
    }
}

pub fn phantom_menu() -> Vec<MenuItem> {
    alloc::vec![
        MenuItem::new("About KashOS", "", Action::Cmd(Cmd::Open(AppKind::About))), MenuItem::sep(),
        MenuItem::new("System Settings…", "", Action::Cmd(Cmd::Open(AppKind::Settings))), MenuItem::new("Privacy & Security…", "", Action::Cmd(Cmd::OpenSettingsPane(14))), MenuItem::sep(),
        MenuItem::new("Lock Screen", "Ctrl Shift L", Action::Cmd(Cmd::Lock)), MenuItem::new("Toggle Dark Mode", "", Action::ToggleDark), MenuItem::new("Spotlight Search", "Ctrl Space", Action::Cmd(Cmd::Spotlight)), MenuItem::sep(),
        MenuItem::new("Shut Down…", "", Action::Cmd(Cmd::Shutdown)),
    ]
}

fn dur_text(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 { format!("{} s", s) } else if s < 3600 { format!("{} min", s / 60) } else if s < 86400 { format!("{} h", s / 3600) } else { format!("{} d", s / 86400) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{SysClock, SysState};

    #[test]
    fn clock_menubar_and_widgets_share_single_timezone() {
        let mut sys = SysState::new();
        let utc = 1_795_515_480; // 2026-11-25 10:18:00 UTC
        sys.unix_secs = utc;
        sys.clock = SysClock::new(utc, 0);

        let bar_hm = clock_parts(sys.unix_secs, sys.clock.tz_offset_min as i64).1;
        let (_, _, _, _, wh, wm) = sys.clock.local_civil_at(sys.unix_secs);
        let wid_hm = hm_string(wh, wm);
        assert_eq!(bar_hm, wid_hm, "Menubar and widget clocks must match in UTC");
        assert_eq!(bar_hm, "10:18 AM");

        // Change timezone to IST (+330) via single SysClock source: both must update identically
        sys.clock.tz_offset_min = 330;
        let bar_ist = clock_parts(sys.unix_secs, sys.clock.tz_offset_min as i64).1;
        let (_, _, _, _, wh2, wm2) = sys.clock.local_civil_at(sys.unix_secs);
        let wid_ist = hm_string(wh2, wm2);
        assert_eq!(bar_ist, wid_ist, "Menubar and widget clocks must match after timezone change");
        assert_eq!(bar_ist, "3:48 PM");

        // Positive control: hardcoded 330 against UTC 0 must NOT match UTC menubar
        let (_, _, _, _, bad_h, bad_m) = civil(utc, 330);
        assert_ne!(bar_hm, hm_string(bad_h, bad_m));
    }
}
