//! Kash Browser — the window: tabs, address bar with suggestions, page view, find-in-page, page-info and menu popovers.
//! All navigation, privacy rules and page building live in `crate::web` (and are unit-tested there); this file draws and routes input.
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::apps::sensor::SensorUse;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::registry::Perm;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::web::layout::{self, BoxItem, BG_CELL, BG_CODE, BG_HEAD, BG_QUOTE, BG_RULE};
use crate::web::html::{CtlKind, Tone};
use crate::web::net::Method;
use crate::web::tab::{Effect, Env, Nav, Sec, Tab};
use crate::web::url::Url;

const TOOLBAR_H: f32 = 54.0;
const TABS_H: f32 = 32.0;
const CHROME_H: f32 = TOOLBAR_H + TABS_H;
const MENU: [(&str, &str, &str); 9] = [
    ("New Tab", "tab_new", "Ctrl T"), ("New Private Tab", "tab_private", "Ctrl Shift P"), ("History", "history", "Ctrl H"), ("Bookmarks", "bookmarks", ""), ("Downloads", "downloads", ""),
    ("Find in Page", "find", "Ctrl F"), ("Zoom In", "zoom_in", "Ctrl +"), ("Zoom Out", "zoom_out", "Ctrl −"), ("Browser Settings", "settings", ""),
];

fn busy_name(p: Option<Perm>) -> Option<&'static str> { match p { Some(Perm::Camera) => Some("camera"), Some(Perm::Microphone) => Some("microphone"), Some(Perm::Location) => Some("location"), Some(Perm::Sensors) => Some("motion"), _ => None } }
fn mk_env<'a>(sys: &'a mut SysState, busy: Option<&'static str>) -> Env<'a> {
    let killed = [sys.reg.killed(Perm::Camera), sys.reg.killed(Perm::Microphone), sys.reg.killed(Perm::Location), sys.reg.killed(Perm::Sensors)];
    Env { web: &mut sys.web, net: &sys.net, now: sys.unix_secs, tier: sys.mem_tier, killed, sensor_busy: busy }
}

fn shown_url(u: &str) -> String { if u == "kash://start" || u == "kash://blank" { String::new() } else { String::from(u) } }

pub struct Browser {
    tabs: Vec<Tab>,
    cur: usize,
    omni: FieldState,
    omni_for: (u32, String),
    omni_sel: usize,
    find_open: bool,
    find: FieldState,
    find_i: usize,
    find_cache: (String, u32, u32, Vec<(usize, usize, usize)>),
    zoom: f32,
    su: SensorUse,
    queue: Vec<&'static str>,
    closed: Vec<String>,
    info: bool,
    menu: bool,
    hover_link: u32,
    sensor_sig: (Option<&'static str>, [bool; 4]),
    init: bool,
    typing: bool,
    find_scroll: bool,
    /// rectangles of popovers drawn last frame (they block clicks on the page beneath)
    overlays: Vec<Rect>,
}

impl Browser {
    pub fn new() -> Browser {
        Browser { tabs: Vec::new(), cur: 0, omni: FieldState::default(), omni_for: (0, String::new()), omni_sel: 0, find_open: false, find: FieldState::default(), find_i: 0, find_cache: (String::new(), 0, 0, Vec::new()),
            zoom: 1.0, su: SensorUse::new(), queue: Vec::new(), closed: Vec::new(), info: false, menu: false, hover_link: 0, sensor_sig: (None, [false; 4]), init: false, typing: false, find_scroll: false, overlays: Vec::new() }
    }

    fn max_tabs(cx: &Ctx) -> usize { [6, 12, 24][(cx.sys.mem_tier as usize).min(2)] }

    fn new_tab(&mut self, cx: &mut Ctx, private: bool, url: Option<&str>) {
        if self.tabs.len() >= Self::max_tabs(cx) { cx.cmds.push(Cmd::Toast(String::from("Too many tabs for this machine’s memory — close one first"))); return; }
        let id = cx.sys.web.tab_id();
        let mut t = Tab::new(id, private);
        let home = url.map(String::from).unwrap_or_else(|| cx.sys.web.set.home.clone());
        { let mut e = mk_env(cx.sys, busy_name(self.su.perm)); t.open(&mut e, &home, Nav::Push); }
        self.tabs.push(t); self.cur = self.tabs.len() - 1;
        self.find_open = false; self.info = false; self.menu = false;
        self.omni.focused = url.is_none() && home == "kash://start";
        if self.omni.focused { self.omni.text.clear(); self.omni.caret = 0; }
    }

    fn close_tab(&mut self, cx: &mut Ctx, i: usize) {
        if i >= self.tabs.len() { return; }
        { let mut e = mk_env(cx.sys, busy_name(self.su.perm)); self.tabs[i].stop(&mut e); }
        let t = self.tabs.remove(i);
        if !t.private && t.url.starts_with("http") { self.closed.push(t.url.clone()); if self.closed.len() > 10 { self.closed.remove(0); } }
        if self.tabs.is_empty() { cx.cmds.push(Cmd::CloseWindow); self.tabs.push(Tab::new(0, false)); self.cur = 0; return; }
        if self.cur >= self.tabs.len() { self.cur = self.tabs.len() - 1; } else if i < self.cur { self.cur -= 1; }
        self.find_open = false;
    }

    fn nav<F: FnOnce(&mut Tab, &mut Env)>(&mut self, cx: &mut Ctx, f: F) {
        let busy = busy_name(self.su.perm);
        let mut e = mk_env(cx.sys, busy);
        let t = &mut self.tabs[self.cur];
        f(t, &mut e);
    }

    fn run_cmd(&mut self, cx: &mut Ctx, name: &str) {
        match name {
            "tab_new" => self.new_tab(cx, false, None),
            "tab_private" => self.new_tab(cx, true, None),
            "tab_close" => { let c = self.cur; self.close_tab(cx, c); }
            "tab_reopen" => { if let Some(u) = self.closed.pop() { self.new_tab(cx, false, Some(&u)); } }
            "reload" => self.nav(cx, |t, e| t.reload(e)),
            "stop" => self.nav(cx, |t, e| t.stop(e)),
            "back" => self.nav(cx, |t, e| t.back(e)),
            "forward" => self.nav(cx, |t, e| t.forward(e)),
            "find" => { self.find_open = true; self.find.focused = true; self.omni.focused = false; self.find.caret = self.find.text.chars().count(); }
            "zoom_in" => { self.zoom = (self.zoom + 0.1).min(2.5); cx.cmds.push(Cmd::Toast(format!("Zoom {}%", (self.zoom * 100.0 + 0.5) as u32))); }
            "zoom_out" => { self.zoom = (self.zoom - 0.1).max(0.5); cx.cmds.push(Cmd::Toast(format!("Zoom {}%", (self.zoom * 100.0 + 0.5) as u32))); }
            "zoom_reset" => self.zoom = 1.0,
            "history" => self.new_tab(cx, false, Some("kash://history")),
            "bookmarks" => self.new_tab(cx, false, Some("kash://bookmarks")),
            "downloads" => self.new_tab(cx, false, Some("kash://downloads")),
            "settings" => self.new_tab(cx, false, Some("kash://settings")),
            "focus_omni" => { self.omni.focused = true; self.omni.caret = self.omni.text.chars().count(); self.omni_sel = 0; self.omni_for.0 = u32::MAX; /* forces the text to be re-set, then selected-for-replace */ self.omni_for.1 = String::from("\u{0}fresh"); }
            "bookmark_toggle" => {
                let (u, t) = { let tb = &self.tabs[self.cur]; (tb.url.clone(), tb.title.clone()) };
                if u.is_empty() { return; }
                if cx.sys.web.is_bookmarked(&u) { cx.sys.web.remove_bookmark(&u); cx.cmds.push(Cmd::Toast(String::from("Bookmark removed"))); }
                else if cx.sys.web.add_bookmark(&t, &u) { cx.cmds.push(Cmd::Toast(String::from("Bookmarked"))); }
                else { cx.cmds.push(Cmd::Toast(String::from("Couldn’t bookmark this page"))); }
            }
            "clear_history" => { cx.sys.web.clear_history(); cx.cmds.push(Cmd::Toast(String::from("History cleared"))); }
            _ => {}
        }
    }

    fn drain_effects(&mut self, cx: &mut Ctx) {
        let fx: Vec<Effect> = core::mem::take(&mut self.tabs[self.cur].fx);
        for f in fx {
            match f {
                Effect::Toast(s) => cx.cmds.push(Cmd::Toast(s)),
                Effect::Downloaded(n) => cx.cmds.push(Cmd::Toast(format!("Downloaded {}", n))),
                Effect::Sensor(k) => {
                    match k.as_str() { "camera" => self.su.start(cx, AppKind::Browser, Perm::Camera), "microphone" => self.su.start(cx, AppKind::Browser, Perm::Microphone), "location" => self.su.start(cx, AppKind::Browser, Perm::Location), "motion" => self.su.start(cx, AppKind::Browser, Perm::Sensors), "stop" => self.su.stop(cx, AppKind::Browser), _ => {} }
                    self.sensor_sig = (None, [true; 4]);   // force the sensor test page to refresh below
                }
            }
        }
    }

    // ───────── frame ─────────

    fn keys(&mut self, cx: &mut Ctx, page_h: f32) {
        if !cx.io.focused { return; }
        let n = self.tabs.len();
        for k in cx.io.keys.clone() {
            let c = k.ch.to_ascii_lowercase();
            if k.ctrl && !k.alt {
                match k.key {
                    Key::Char => match c {
                        't' if !k.shift => self.run_cmd(cx, "tab_new"),
                        'p' if k.shift => self.run_cmd(cx, "tab_private"),
                        't' if k.shift => self.run_cmd(cx, "tab_reopen"),
                        'w' => self.run_cmd(cx, "tab_close"),
                        'l' => self.run_cmd(cx, "focus_omni"),
                        'r' => self.run_cmd(cx, "reload"),
                        'f' => self.run_cmd(cx, "find"),
                        'd' => self.run_cmd(cx, "bookmark_toggle"),
                        'h' => self.run_cmd(cx, "history"),
                        '=' | '+' => self.run_cmd(cx, "zoom_in"),
                        '-' => self.run_cmd(cx, "zoom_out"),
                        '0' => self.run_cmd(cx, "zoom_reset"),
                        '1'..='9' => { let i = c as usize - '1' as usize; if i < n { self.cur = i; } else if c == '9' { self.cur = n - 1; } }
                        _ => {}
                    },
                    Key::Tab => { self.cur = if k.shift { (self.cur + n - 1) % n } else { (self.cur + 1) % n }; }
                    _ => {}
                }
                continue;
            }
            if k.alt && !k.ctrl { match k.key { Key::Left => self.run_cmd(cx, "back"), Key::Right => self.run_cmd(cx, "forward"), _ => {} } continue; }
            if k.key == Key::Escape {
                if self.menu || self.info { self.menu = false; self.info = false; }
                else if self.omni.focused { self.omni.focused = false; self.omni_sel = 0; self.omni_for.1 = String::from("\u{0}fresh"); }
                else if self.find_open { self.find_open = false; self.find.focused = false; }
                else if self.tabs[self.cur].loading() { self.run_cmd(cx, "stop"); }
                continue;
            }
            if !self.typing {
                let sc = &mut self.tabs[self.cur].scroll;
                match k.key {
                    Key::Down => sc.v += 40.0, Key::Up => sc.v -= 40.0,
                    Key::Space => sc.v += if k.shift { -page_h } else { page_h } * 0.9 * 1.04,
                    Key::Home => sc.v -= (sc.y + 40.0) * 1.04, Key::End => sc.v += (sc.max - sc.y + 40.0) * 1.04,
                    _ => {}
                }
            }
        }
    }

    fn page(&mut self, cx: &mut Ctx, page_r: Rect, blocked: bool) {
        let th = *cx.th;
        let zoom = self.zoom;
        let find_q = if self.find_open { self.find.text.clone() } else { String::new() };
        let find_i = self.find_i;
        let tier = cx.sys.mem_tier;
        let cur = self.cur;
        // background tabs hold no layout on small machines
        if tier == 0 { for (i, t) in self.tabs.iter_mut().enumerate() { if i != cur { t.layout = None; } } }
        let tab = &mut self.tabs[cur];
        cx.cv.fill_rect(page_r, th.content_bg());
        let key = (page_r.w as u32, (zoom * 100.0) as u32, tab.rev);
        if tab.layout.is_none() || tab.lay_key != key { tab.layout = Some(layout::layout(&tab.doc, cx.fonts, page_r.w, zoom)); tab.lay_key = key; }
        let lay = tab.layout.take().unwrap();
        let hov_page = cx.hover(page_r) && !blocked;
        tab.scroll.update(cx.io, hov_page, lay.height - page_r.h);
        if let Some(y) = tab.want_scroll.take() { tab.scroll.y = y.clamp(0.0, tab.scroll.max); tab.scroll.v = 0.0; }
        let sy = tab.scroll.y;
        let oy = page_r.y - sy;

        // find matches (cached per query/page/width)
        if find_q.trim().is_empty() { self.find_cache.3.clear(); self.find_cache.0.clear(); }
        else if self.find_cache.0 != find_q || self.find_cache.1 != tab.rev || self.find_cache.2 != key.0 {
            self.find_cache = (find_q.clone(), tab.rev, key.0, lay.find(&find_q).into_iter().map(|m| (m.frag, m.start, m.len)).collect());
        }

        cx.cv.push_clip(page_r);
        // backgrounds
        let (sep, cf) = (th.separator(), th.control_fill());
        for (r, k) in lay.bgs.iter() {
            let rr = r.offset(0.0, oy);
            if rr.bottom() < page_r.y || rr.y > page_r.bottom() { continue; }
            match *k {
                BG_CODE => cx.cv.fill_rrect(rr, 8.0, cf),
                BG_QUOTE => cx.cv.fill_rrect(rr, 1.5, th.accent().fade(0.55)),
                BG_HEAD => cx.cv.fill_rect(rr, cf),
                BG_CELL => cx.cv.stroke_rrect(rr, 0.0, 1.0, sep),
                BG_RULE => cx.cv.fill_rect(rr, sep),
                _ => {}
            }
        }
        // find highlights (under the text)
        let mut active_y: Option<f32> = None;
        for (mi, (fi, st, ln)) in self.find_cache.3.iter().enumerate() {
            let f = &lay.frags[*fi];
            let fy = f.y + oy;
            if fy + f.size < page_r.y || fy - f.size > page_r.bottom() { if mi == find_i % self.find_cache.3.len().max(1) { active_y = Some(f.y); } continue; }
            let px = cx.measure(&f.s[..*st], f.size, f.wt); let mw = cx.measure(&f.s[*st..*st + *ln], f.size, f.wt);
            let on = mi == find_i % self.find_cache.3.len();
            cx.cv.fill_rrect(Rect::new(f.x + px - 1.0, fy - f.size * 0.95, mw + 2.0, f.size * 1.3), 3.0, if on { Color::rgba(255, 149, 0, 190) } else { Color::rgba(255, 214, 10, 150) });
            if on { active_y = Some(f.y); }
        }
        // text
        let (lc, l2, acc) = (th.label(), th.label2(), th.accent());
        let mut hover = 0u32;
        let mut clicked_link: Option<(u32, bool)> = None;
        for (i, f) in lay.frags.iter().enumerate() {
            let fy = f.y + oy;
            if fy + f.size * 0.5 < page_r.y || fy - f.size > page_r.bottom() { continue; }
            let mut col = if f.link > 0 { acc } else if f.fmt.tone == Tone::Muted { l2 } else if f.fmt.small { l2 } else { lc };
            if f.fmt.tone == Tone::Mark { cx.cv.fill_rrect(Rect::new(f.x - 1.0, fy - f.size * 0.95, f.w + 2.0, f.size * 1.3), 3.0, Color::rgba(255, 214, 10, 190)); col = Color::rgb(30, 30, 30); }
            if f.fmt.mono && f.link == 0 && f.fmt.tone != Tone::Mark { col = th.pick(Color::rgb(160, 40, 80), Color::rgb(255, 150, 180)); }
            cx.text(f.x, fy, &f.s, f.size, f.wt, col);
            if f.fmt.strike { cx.cv.fill_rect(Rect::new(f.x, fy - f.size * 0.3, f.w, 1.2), col); }
            if f.link > 0 {
                let r = Rect::new(f.x, fy - f.size * 1.0, f.w, f.size * 1.35);
                let vis = !r.intersect(&page_r).is_empty();
                let under = self.hover_link == f.link;
                if under { cx.cv.fill_rect(Rect::new(f.x, fy + 2.0, f.w, 1.2), col); }
                else { cx.cv.fill_rect(Rect::new(f.x, fy + 2.0, f.w, 1.0), col.fade(0.35)); }
                if vis && !blocked && hov_page && r.contains(cx.io.mouse.x, cx.io.mouse.y) {
                    let h = cx.hit(id2(0xB1_0000, i as u32), r);
                    if h.hovered { hover = f.link; *cx.cursor = CursorShape::Hand; if cx.io.right_pressed { clicked_link = Some((f.link, true)); } }
                    if h.clicked { clicked_link = Some((f.link, false)); }
                }
            }
        }
        // boxes: images and form controls
        let mut submit: Option<(usize, Option<usize>)> = None;
        let mut toggle: Option<usize> = None;
        let mut any_typing = false;
        for b in lay.boxes.iter() {
            match b {
                BoxItem::Img { r, alt, tracker, link } => {
                    let rr = r.offset(0.0, oy);
                    if rr.bottom() < page_r.y || rr.y > page_r.bottom() { continue; }
                    cx.cv.fill_rrect(rr, 8.0, cf); cx.cv.stroke_rrect(rr, 8.0, 1.0, sep);
                    let ic = if *tracker { Icon::Shield } else { Icon::Photo };
                    draw_icon(cx.cv, ic, Rect::new(rr.x + 10.0, rr.cy() - 9.0, 18.0, 18.0), if *tracker { Color::hex(0xFF453A) } else { l2 });
                    let mw = (rr.w - 44.0).max(10.0);
                    let t1 = cx.fonts.fit(if alt.is_empty() { "Image" } else { alt }, 13.0, Weight::Medium, mw);
                    if rr.h >= 40.0 { cx.text(rr.x + 36.0, rr.cy() - 2.0, &t1, 13.0, Weight::Medium, lc); let t2 = if *tracker { "tracker — not loaded" } else { "image not loaded" }; cx.text(rr.x + 36.0, rr.cy() + 14.0, t2, 11.5, Weight::Regular, l2); }
                    else { cx.text(rr.x + 36.0, rr.cy() + 4.5, &t1, 12.5, Weight::Medium, lc); }
                    if *link > 0 && !blocked && hov_page && rr.contains(cx.io.mouse.x, cx.io.mouse.y) { let h = cx.hit(id2(0xB2_0000, *link), rr.intersect(&page_r)); if h.hovered { hover = *link; *cx.cursor = CursorShape::Hand; } if h.clicked { clicked_link = Some((*link, false)); } }
                }
                BoxItem::Ctl { r, id } => {
                    let rr = r.offset(0.0, oy);
                    if rr.bottom() < page_r.y || rr.y > page_r.bottom() { continue; }
                    let inside = rr.y >= page_r.y && rr.bottom() <= page_r.bottom();
                    let interactive = inside && !blocked;
                    let form = tab.doc.ctls[*id].form;
                    let kind = tab.doc.ctls[*id].kind;
                    let hid = id2(0xB3_0000, *id as u32);
                    match kind {
                        CtlKind::Text | CtlKind::Password | CtlKind::Area => {
                            let ph = tab.doc.ctls[*id].placeholder.clone();
                            let ctl = &mut tab.doc.ctls[*id];
                            if interactive { if cx.text_field(&format!("bctl{}", id), rr, &mut ctl.field, &ph, None) { if let Some(f) = form { submit = Some((f, None)); } } }
                            else { cx.cv.fill_rrect(rr, rr.h * 0.5, th.field_bg()); let s = if ctl.field.mask { ctl.field.text.chars().map(|_| '•').collect::<String>() } else { ctl.field.text.clone() }; let s = cx.fonts.fit(if s.is_empty() { &ph } else { &s }, 13.0, Weight::Regular, rr.w - 20.0); cx.text(rr.x + 10.0, rr.cy() + 4.7, &s, 13.0, Weight::Regular, if ctl.field.text.is_empty() { th.label3() } else { lc }); }
                            if ctl.field.focused { any_typing = true; }
                        }
                        CtlKind::Check | CtlKind::Radio => {
                            let on = tab.doc.ctls[*id].on;
                            let h = if interactive { cx.hit(hid, rr.inset(-3.0)) } else { WidgetResp::none() };
                            let rad = if kind == CtlKind::Radio { rr.h * 0.5 } else { 4.0 };
                            cx.cv.fill_rrect(rr, rad, if on { acc } else { th.field_bg() });
                            if !on { cx.cv.stroke_rrect(rr, rad, 1.0, th.label3()); }
                            else if kind == CtlKind::Check { draw_icon(cx.cv, Icon::Check, rr.inset(2.0), Color::WHITE); } else { cx.cv.fill_circle(rr.cx(), rr.cy(), rr.w * 0.18, Color::WHITE); }
                            if h.hovered { *cx.cursor = CursorShape::Hand; }
                            if h.clicked { toggle = Some(*id); }
                        }
                        CtlKind::Submit | CtlKind::Button => {
                            let (label, prom) = { let c = &tab.doc.ctls[*id]; (if c.value.is_empty() { String::from("Submit") } else { c.value.clone() }, kind == CtlKind::Submit) };
                            if interactive { if cx.button(&format!("bbtn{}", id), rr, &label, prom) { if kind == CtlKind::Submit { if let Some(f) = form { submit = Some((f, Some(*id))); } } } }
                            else { cx.cv.fill_rrect(rr, rr.h * 0.5, if prom { acc } else { cf }); cx.text_in(rr, &label, 13.0, Weight::Medium, if prom { Color::WHITE } else { lc }, Align::Center); }
                        }
                    }
                }
            }
        }
        cx.cv.pop_clip();
        tab.scroll.keys(cx.io, page_r.h);
        tab.scroll.bar(cx, "bpage", Rect::new(page_r.x, page_r.y + 2.0, page_r.w - 1.0, page_r.h - 4.0));
        if let Some(t) = toggle { Tab::set_checked(&mut tab.doc, t); }
        tab.layout = Some(lay);
        self.hover_link = hover;
        // find: keep the active match in view when it changed
        let want_find_scroll = self.find_open && self.find_cache.3.len() > 0 && self.find_scroll;
        if want_find_scroll { self.find_scroll = false; if let Some(y) = active_y { let tab = &mut self.tabs[cur]; let t = (y - page_r.h * 0.4).clamp(0.0, tab.scroll.max); tab.scroll.y = t; tab.scroll.v = 0.0; } }
        if any_typing { self.typing = true; }
        // actions that need the network
        if let Some((f, by)) = submit { self.nav(cx, |t, e| t.submit_form(e, f, by)); }
        if let Some((l, newtab)) = clicked_link {
            let (href, from) = { let t = &self.tabs[self.cur]; (t.doc.links.get(l as usize - 1).cloned(), t.url.clone()) };
            if let Some(h) = href {
                if newtab && h.starts_with("http") { self.new_tab(cx, false, Some(&h)); }
                else { self.nav(cx, |t, e| t.open_req(e, &h, Method::Get, Vec::new(), Nav::Push, 0, Some(&from))); }
            }
        }
    }
}

// ───────── chrome ─────────

fn popover(cx: &mut Ctx, r: Rect, rad: f32) {
    let th = *cx.th;
    cx.cv.shadow_rrect(r.offset(0.0, 6.0), rad, 18.0, th.shadow(0.22), false);
    cx.cv.fill_rrect(r, rad, th.pick(Color::rgb(250, 250, 252), Color::rgb(46, 46, 52)));
    cx.cv.stroke_rrect(r, rad, 0.8, th.separator());
}

fn tool_btn(cx: &mut Ctx, id: &str, r: Rect, ic: Icon, enabled: bool, tint: Option<Color>) -> bool {
    let h = id_of(id);
    let resp = if enabled { cx.hit(h, r) } else { WidgetResp::none() };
    let hv = cx.anim(id2(h, 1), if resp.hovered { 1.0 } else { 0.0 });
    let pr = cx.anim(id2(h, 2), if resp.pressed { 1.0 } else { 0.0 });
    let rr = r.inset(-pr * 1.5);
    let mut st = cx.th.glass(GlassKind::Control, rr.h * 0.5);
    st.tint.a = (st.tint.a as f32 * (1.0 + hv * 0.25)).min(255.0) as u8;
    cx.cv.glass(rr, &st, cx.scratch);
    let c = tint.unwrap_or(if enabled { cx.th.label() } else { cx.th.label3() });
    draw_icon(cx.cv, ic, Rect::new(rr.cx() - 9.0, rr.cy() - 9.0, 18.0, 18.0), c);
    resp.clicked
}

impl Browser {
    fn tab_strip(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let n = self.tabs.len();
        let y0 = TOOLBAR_H;
        cx.cv.fill_rect(Rect::new(0.0, y0, area.w, TABS_H), th.pick(Color::rgb(222, 224, 231), Color::rgb(34, 34, 39)));
        let plus_w = 30.0;
        let avail = area.w - 16.0 - plus_w - CAPTION_RESERVE.min(area.w * 0.0);
        let tw = (avail / n as f32).clamp(84.0, 220.0);
        let mut close: Option<usize> = None; let mut select: Option<usize> = None;
        for i in 0..n {
            let r = Rect::new(8.0 + i as f32 * tw, y0 + 2.0, tw - 4.0, TABS_H - 4.0);
            if r.right() > area.w - plus_w { break; }
            let h = cx.hit(id2(0xB4_0000, self.tabs[i].id), r);
            let active = i == self.cur;
            let hv = cx.anim(id2(0xB4_1000, self.tabs[i].id), if h.hovered { 1.0 } else { 0.0 });
            if active { cx.cv.shadow_rrect(r.offset(0.0, 1.0), 9.0, 4.0, th.shadow(0.10), false); cx.cv.fill_rrect(r, 9.0, th.pick(Color::WHITE, Color::rgb(74, 74, 80))); }
            else if hv > 0.01 { cx.cv.fill_rrect(r, 9.0, th.control_fill().fade(hv)); }
            let t = &self.tabs[i];
            let ic = if t.private { Icon::Incognito } else if t.sec == Sec::Https { Icon::Lock } else if t.sec == Sec::Error || t.sec == Sec::Http { Icon::Warn } else { Icon::Globe };
            let icr = Rect::new(r.x + 9.0, r.cy() - 6.5, 13.0, 13.0);
            if t.loading() { let a = cx.io.time * 6.0; cx.cv.arc(icr.cx(), icr.cy(), 5.5, a, a + 4.2, 1.8, th.accent()); }
            else { draw_icon(cx.cv, ic, icr, if active { th.label() } else { th.label2() }); }
            let show_x = (active || h.hovered) && tw > 96.0;
            let title = t.display_title();
            let tx = cx.fonts.fit(&title, 12.5, if active { Weight::Medium } else { Weight::Regular }, r.w - 34.0 - if show_x { 20.0 } else { 0.0 });
            cx.text(r.x + 28.0, r.cy() + 4.5, &tx, 12.5, if active { Weight::Medium } else { Weight::Regular }, if active { th.label() } else { th.label2() });
            if show_x {
                let xr = Rect::new(r.right() - 22.0, r.cy() - 8.0, 16.0, 16.0);
                let xh = cx.hit(id2(0xB4_2000, self.tabs[i].id), xr);
                if xh.hovered { cx.cv.fill_circle(xr.cx(), xr.cy(), 8.0, th.control_fill_hi()); }
                draw_icon(cx.cv, Icon::Close, xr.inset(3.0), th.label2());
                if xh.clicked { close = Some(i); continue; }
            }
            if h.clicked { select = Some(i); }
        }
        let px = (8.0 + n as f32 * tw).min(area.w - plus_w - 2.0);
        if tool_btn(cx, "btab_new", Rect::new(px, y0 + 3.0, 26.0, 26.0), Icon::Plus, true, None) { self.run_cmd(cx, "tab_new"); }
        if let Some(i) = select { self.cur = i; self.find_open = false; self.info = false; }
        if let Some(i) = close { self.close_tab(cx, i); }
        let sc = th.separator(); cx.cv.fill_rect(Rect::new(0.0, CHROME_H - 1.0, area.w, 1.0), sc);
    }

    fn toolbar(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let r = Rect::new(0.0, 0.0, area.w, TOOLBAR_H);
        let mut st = th.glass(GlassKind::Toolbar, 0.0); st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0;
        cx.glass_style(r, &st);
        let (can_b, can_f, loading, sec, private, url, rev_id) = { let t = &self.tabs[self.cur]; (t.can_back(), t.can_forward(), t.loading(), t.sec, t.private, t.url.clone(), t.id) };
        if cx.glass_icon_button("bback", Rect::new(84.0, 10.0, 34.0, 34.0), Icon::ChevL, can_b) { self.run_cmd(cx, "back"); }
        if cx.glass_icon_button("bfwd", Rect::new(124.0, 10.0, 34.0, 34.0), Icon::ChevR, can_f) { self.run_cmd(cx, "forward"); }
        if cx.glass_icon_button("breload", Rect::new(164.0, 10.0, 34.0, 34.0), if loading { Icon::Close } else { Icon::Reboot }, true) { self.run_cmd(cx, if loading { "stop" } else { "reload" }); }
        let right = CAPTION_RESERVE.min(area.w * 0.3);
        let ur = Rect::new(210.0, 10.0, (area.w - 210.0 - 92.0 - right).max(140.0), 34.0);
        // keep the box in step with the page unless it is being edited
        if !self.omni.focused && (self.omni_for.0 != rev_id || self.omni_for.1 != url) { self.omni.text = shown_url(&url); self.omni.caret = self.omni.text.chars().count(); self.omni_for = (rev_id, url.clone()); self.omni_sel = 0; }
        cx.glass(ur, GlassKind::Toolbar, 17.0);
        // type-over: the whole address is replaced by the first typed character after Ctrl+L / click-in
        let was_focused = self.omni.focused;
        let mut typed_over = false;
        if self.omni.focused && cx.io.focused { if self.omni_for.1.starts_with("\u{0}fresh") { for k in cx.io.keys.iter() { if matches!(k.key, Key::Char | Key::Space | Key::Backspace | Key::Delete) && !k.ctrl { typed_over = true; } } } }
        if typed_over { self.omni.text.clear(); self.omni.caret = 0; self.omni_for.1 = String::from("\u{0}typing"); }
        else if self.omni.focused && cx.io.focused && self.omni_for.1.starts_with("\u{0}fresh") && cx.io.keys.iter().any(|k| matches!(k.key, Key::Left | Key::Right | Key::Home | Key::End)) { self.omni_for.1 = String::from("\u{0}typing"); }
        let ic = if private { Icon::Incognito } else { match sec { Sec::Https => Icon::Lock, Sec::Internal => Icon::Shield, _ => Icon::Warn } };
        let enter = cx.text_field("burl", ur.inset_xy(3.0, 4.0), &mut self.omni, "Search or enter address", Some(ic));
        if self.omni.focused && !was_focused { self.omni_for.1 = String::from("\u{0}fresh"); self.omni_sel = 0; self.find.focused = false; }
        if self.omni.focused && self.omni_for.1.starts_with("\u{0}fresh") && !self.omni.text.is_empty() { let w = cx.measure(&self.omni.text, 13.0, Weight::Regular).min(ur.w - 50.0); cx.cv.fill_rrect(Rect::new(ur.x + 33.0, ur.cy() - 8.0, w + 2.0, 16.0), 3.0, th.accent().fade(0.28)); }
        // lock / page-info hit area over the icon
        let ir = Rect::new(ur.x + 10.0, ur.y + 4.0, 26.0, 26.0);
        if cx.hit(id_of("binfo"), ir).clicked { self.info = !self.info; self.menu = false; self.omni.focused = false; }
        if self.omni.focused { self.typing = true; }
        // suggestions
        let text = self.omni.text.clone();
        let editing = self.omni.focused && !text.trim().is_empty() && !self.omni_for.1.starts_with("\u{0}fresh");
        let sugg = if editing { cx.sys.web.suggest(&text, 5) } else { Vec::new() };
        let rows = if editing { 1 + sugg.len() } else { 0 };
        if self.omni.focused && cx.io.focused && editing { for k in cx.io.keys.clone() { match k.key { Key::Down => self.omni_sel = (self.omni_sel + 1) % (rows + 1), Key::Up => self.omni_sel = (self.omni_sel + rows) % (rows + 1), _ => {} } } }
        let mut go: Option<String> = None;
        if enter && self.omni.focused { go = Some(if self.omni_sel >= 2 && self.omni_sel - 2 < sugg.len() { sugg[self.omni_sel - 2].1.clone() } else { text.clone() }); }
        // buttons on the right
        let bx = ur.right() + 10.0;
        let (bm, url_now) = { let t = &self.tabs[self.cur]; (cx.sys.web.is_bookmarked(&t.url), t.url.clone()) };
        if tool_btn(cx, "bstar", Rect::new(bx, 10.0, 34.0, 34.0), Icon::Star, !url_now.is_empty() && url_now != "kash://start", if bm { Some(Color::hex(0xFF9F0A)) } else { None }) { self.run_cmd(cx, "bookmark_toggle"); }
        if tool_btn(cx, "bmenu", Rect::new(bx + 42.0, 10.0, 34.0, 34.0), Icon::List, true, None) { self.menu = !self.menu; self.info = false; }
        // loading line
        let t = &self.tabs[self.cur];
        if t.loading() {
            let lw = area.w;
            match t.progress() {
                Some(p) => cx.cv.fill_rect(Rect::new(0.0, CHROME_H - 2.0, lw * p.max(0.05), 2.0), th.accent()),
                None => { let ph = (cx.io.time * 0.9) % 1.0; let seg = lw * 0.3; cx.cv.fill_rect(Rect::new(-seg + (lw + seg) * ph, CHROME_H - 2.0, seg, 2.0), th.accent()); }
            }
        }
        // dropdown
        self.overlays.clear();
        if editing {
            let pr = Rect::new(ur.x, ur.bottom() + 6.0, ur.w, 10.0 + rows as f32 * 32.0);
            self.overlays.push(pr);
            popover(cx, pr, 14.0);
            let eng = cx.sys.web.set.engine_name().to_string();
            let primary = match crate::web::url::classify(&text) { crate::web::url::Intent::Go(u) => format!("Go to {}", u), crate::web::url::Intent::Search(q) => format!("Search {} for “{}”", eng, q) };
            for i in 0..rows {
                let rr = Rect::new(pr.x + 5.0, pr.y + 5.0 + i as f32 * 32.0, pr.w - 10.0, 32.0);
                let h = cx.hit(id2(0xB5_0000, i as u32), rr);
                if h.hovered { *cx.cursor = CursorShape::Hand; }
                if self.omni_sel == i + 1 || h.hovered { cx.cv.fill_rrect(rr, 9.0, th.accent().fade(0.16)); }
                let (title, sub, ic) = if i == 0 { (primary.clone(), String::new(), Icon::Search) } else { let s = &sugg[i - 1]; (s.0.clone(), s.1.clone(), if s.2 { Icon::Star } else { Icon::Clock }) };
                draw_icon(cx.cv, ic, Rect::new(rr.x + 8.0, rr.cy() - 7.0, 14.0, 14.0), th.label2());
                let tw_ = if sub.is_empty() { rr.w - 40.0 } else { (rr.w - 40.0) * 0.55 };
                let t1 = cx.fonts.fit(&title, 13.0, Weight::Regular, tw_);
                let wdt = cx.text(rr.x + 30.0, rr.cy() + 4.6, &t1, 13.0, Weight::Regular, th.label());
                if !sub.is_empty() { let t2 = cx.fonts.fit(&sub, 12.0, Weight::Regular, rr.w - 50.0 - wdt); cx.text(rr.x + 40.0 + wdt, rr.cy() + 4.5, &t2, 12.0, Weight::Regular, th.label3()); }
                if h.clicked { go = Some(if i == 0 { text.clone() } else { sugg[i - 1].1.clone() }); }
            }
        }
        if let Some(g) = go {
            self.omni.focused = false; self.omni_sel = 0;
            self.nav(cx, |tb, e| tb.omnibox(e, &g));
            self.omni_for.1 = String::from("\u{0}stale");
        }
    }

    fn popovers(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let right = CAPTION_RESERVE.min(area.w * 0.3);
        // page info
        if self.info {
            let t = &self.tabs[self.cur];
            let pr = Rect::new(214.0, TOOLBAR_H - 4.0, 340.0f32.min(area.w - 228.0), 206.0);
            self.overlays.push(pr);
            popover(cx, pr, 14.0);
            let (conn, ccol) = match t.sec { Sec::Https => ("Secure connection (HTTPS)", 0x30D158), Sec::Http => ("Not secure — plain HTTP", 0xFF453A), Sec::Internal => ("Built-in Kash Browser page", 0x0A84FF), Sec::Error => ("No page — an error or warning is shown", 0xFF9F0A) };
            cx.cv.fill_circle(pr.x + 20.0, pr.y + 24.0, 5.0, Color::hex(ccol));
            let host = Url::parse(&t.url).map(|u| u.host).unwrap_or_default();
            if !host.is_empty() { let hf = cx.fonts.fit(&host, 13.5, Weight::Semibold, pr.w - 50.0); cx.text(pr.x + 34.0, pr.y + 22.0, &hf, 13.5, Weight::Semibold, th.label()); }
            cx.text(pr.x + 34.0, pr.y + (if host.is_empty() { 28.0 } else { 40.0 }), conn, 12.0, Weight::Regular, th.label2());
            let st = &cx.sys.web.set;
            let ck = match st.cookies { crate::web::net::CookiePolicy::Allow => "allowed", crate::web::net::CookiePolicy::BlockThirdParty => "third-party blocked", crate::web::net::CookiePolicy::BlockAll => "all blocked" };
            let rows: [(String, String); 5] = [
                (String::from("Scripts"), format!("{} skipped (JS never runs)", t.doc.scripts)),
                (String::from("Trackers referenced"), format!("{} · none loaded", t.doc.trackers)),
                (String::from("Other-site resources"), format!("{} · none loaded", t.doc.third_party)),
                (String::from("Cookies"), String::from(ck)),
                (String::from("Referrer"), String::from(if st.send_referrer { "sent (origin only)" } else { "not sent" })),
            ];
            let private = t.private;
            for (i, (k, v)) in rows.iter().enumerate() {
                let y = pr.y + 70.0 + i as f32 * 25.0;
                cx.text(pr.x + 16.0, y, k, 12.5, Weight::Regular, th.label2());
                let vv = cx.fonts.fit(v, 12.5, Weight::Medium, pr.w * 0.58);
                let w = cx.measure(&vv, 12.5, Weight::Medium); cx.text(pr.right() - 16.0 - w, y, &vv, 12.5, Weight::Medium, th.label());
            }
            if private { cx.text(pr.x + 16.0, pr.bottom() - 14.0, "Private tab — nothing is saved", 11.5, Weight::Regular, th.label3()); }
            if cx.io.pressed && !pr.contains(cx.io.mouse.x, cx.io.mouse.y) && !Rect::new(220.0, 14.0, 30.0, 26.0).contains(cx.io.mouse.x, cx.io.mouse.y) { self.info = false; }
        }
        // menu
        if self.menu {
            let w = 232.0; let rh = 30.0;
            let pr = Rect::new((area.w - right - 12.0 - w).max(8.0), TOOLBAR_H - 4.0, w, MENU.len() as f32 * rh + 14.0);
            self.overlays.push(pr);
            popover(cx, pr, 14.0);
            let mut pick: Option<&'static str> = None;
            for (i, (label, cmd, kb)) in MENU.iter().enumerate() {
                let rr = Rect::new(pr.x + 6.0, pr.y + 7.0 + i as f32 * rh, pr.w - 12.0, rh);
                let h = cx.hit(id2(0xB6_0000, i as u32), rr);
                if h.hovered { cx.cv.fill_rrect(rr, 8.0, th.accent().fade(0.16)); *cx.cursor = CursorShape::Hand; }
                cx.text(rr.x + 10.0, rr.cy() + 4.6, label, 13.0, Weight::Regular, th.label());
                if !kb.is_empty() { let kw = cx.measure(kb, 11.5, Weight::Regular); cx.text(rr.right() - 10.0 - kw, rr.cy() + 4.2, kb, 11.5, Weight::Regular, th.label3()); }
                if h.clicked { pick = Some(*cmd); }
            }
            if let Some(c) = pick { self.menu = false; self.run_cmd(cx, c); }
            else if cx.io.pressed && !pr.contains(cx.io.mouse.x, cx.io.mouse.y) && !Rect::new(area.w - right - 12.0 - 76.0, 10.0, 80.0, 34.0).contains(cx.io.mouse.x, cx.io.mouse.y) { self.menu = false; }
        }
        // find bar
        if self.find_open {
            let w = 380.0f32.min(area.w - 24.0);
            let pr = Rect::new(area.w - w - 14.0, CHROME_H + 8.0, w, 40.0);
            self.overlays.push(pr);
            popover(cx, pr, 14.0);
            let fr = Rect::new(pr.x + 6.0, pr.y + 5.0, pr.w - 140.0, 30.0);
            let before = self.find.text.clone();
            let enter = cx.text_field("bfind", fr, &mut self.find, "Find in page", Some(Icon::Search));
            if self.find.focused { self.typing = true; }
            if before != self.find.text { self.find_i = 0; self.find_scroll = true; }
            let n = self.find_cache.3.len();
            let shift = cx.io.keys.iter().any(|k| k.key == Key::Enter && k.shift);
            let lab = if self.find.text.trim().is_empty() { String::new() } else if n == 0 { String::from("No matches") } else { format!("{} of {}", self.find_i % n + 1, n) };
            cx.text(fr.right() + 8.0, pr.cy() + 4.5, &lab, 12.0, Weight::Regular, th.label2());
            let step = |me: &mut Browser, d: isize| { if n > 0 { me.find_i = ((me.find_i as isize + d).rem_euclid(n as isize)) as usize; me.find_scroll = true; } };
            if enter { step(self, if shift { -1 } else { 1 }); }
            if cx.glass_icon_button("bfprev", Rect::new(pr.right() - 62.0, pr.y + 6.0, 26.0, 28.0), Icon::ChevU, n > 0) { step(self, -1); }
            if cx.glass_icon_button("bfnext", Rect::new(pr.right() - 34.0, pr.y + 6.0, 26.0, 28.0), Icon::ChevD, n > 0) { step(self, 1); }
        }
        // status line: where the link under the pointer goes
        if self.hover_link > 0 {
            if let Some(h) = self.tabs[self.cur].doc.links.get(self.hover_link as usize - 1) {
                let t = cx.fonts.fit(h, 12.0, Weight::Regular, (area.w * 0.6).min(560.0));
                let w = cx.measure(&t, 12.0, Weight::Regular);
                let r = Rect::new(8.0, area.h - 28.0, w + 22.0, 22.0);
                cx.glass(r, GlassKind::Tooltip, 11.0);
                cx.text(r.x + 11.0, r.cy() + 4.2, &t, 12.0, Weight::Regular, th.label());
            }
        }
    }
}

impl App for Browser {
    fn animating(&self) -> bool { self.tabs.iter().any(|t| t.loading() || t.scroll.moving()) || self.su.active() }
    fn kind(&self) -> AppKind { AppKind::Browser }
    fn title(&self) -> String { match self.tabs.get(self.cur) { Some(t) if !t.title.is_empty() => t.title.clone(), _ => String::from("Browser") } }
    fn default_size(&self) -> (f32, f32) { (940.0, 640.0) }
    fn min_size(&self) -> (f32, f32) { (520.0, 360.0) }
    fn extra_menus(&self) -> Vec<(String, Vec<MenuItem>)> {
        alloc::vec![
            (String::from("Tab"), alloc::vec![MenuItem::new("New Tab", "Ctrl T", Action::AppCmd("tab_new")), MenuItem::new("New Private Tab", "Ctrl Shift P", Action::AppCmd("tab_private")), MenuItem::new("Close Tab", "Ctrl W", Action::AppCmd("tab_close")), MenuItem::new("Reopen Closed Tab", "Ctrl Shift T", Action::AppCmd("tab_reopen"))]),
            (String::from("View"), alloc::vec![MenuItem::new("Reload", "Ctrl R", Action::AppCmd("reload")), MenuItem::new("Stop", "Esc", Action::AppCmd("stop")), MenuItem::sep(), MenuItem::new("Find in Page…", "Ctrl F", Action::AppCmd("find")), MenuItem::sep(), MenuItem::new("Zoom In", "Ctrl +", Action::AppCmd("zoom_in")), MenuItem::new("Zoom Out", "Ctrl −", Action::AppCmd("zoom_out")), MenuItem::new("Actual Size", "Ctrl 0", Action::AppCmd("zoom_reset"))]),
            (String::from("History"), alloc::vec![MenuItem::new("Back", "Alt ←", Action::AppCmd("back")), MenuItem::new("Forward", "Alt →", Action::AppCmd("forward")), MenuItem::sep(), MenuItem::new("Show All History", "Ctrl H", Action::AppCmd("history")), MenuItem::new("Clear History", "", Action::AppCmd("clear_history"))]),
            (String::from("Bookmarks"), alloc::vec![MenuItem::new("Bookmark This Page", "Ctrl D", Action::AppCmd("bookmark_toggle")), MenuItem::new("Show All Bookmarks", "", Action::AppCmd("bookmarks")), MenuItem::new("Downloads", "", Action::AppCmd("downloads"))]),
        ]
    }
    fn command(&mut self, name: &str) {
        const ALL: [&str; 19] = ["tab_new", "tab_private", "tab_close", "tab_reopen", "reload", "stop", "find", "zoom_in", "zoom_out", "zoom_reset", "back", "forward", "history", "bookmarks", "downloads", "settings", "bookmark_toggle", "clear_history", "focus_omni"];
        if let Some(n) = ALL.iter().find(|n| **n == name) { self.queue.push(n); }
    }

    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        if !self.init { self.init = true; if self.tabs.is_empty() { self.new_tab(cx, false, None); } }
        for c in core::mem::take(&mut self.queue) { self.run_cmd(cx, c); }
        if self.tabs.is_empty() { self.new_tab(cx, false, None); }
        // text sent here by the shell (the Web search widget, Spotlight …): open it in a new tab — or in the blank start tab of a fresh window
        for text in core::mem::take(&mut cx.sys.web_inbox) {
            let url = match crate::web::url::classify(&text) { crate::web::url::Intent::Go(u) => u, crate::web::url::Intent::Search(q) => cx.sys.web.set.search_url(&q) };
            if self.tabs.len() == 1 && !self.tabs[0].private && self.tabs[0].url == "kash://start" { let mut e = mk_env(cx.sys, busy_name(self.su.perm)); self.tabs[0].open(&mut e, &url, Nav::Push); self.cur = 0; self.omni.focused = false; }
            else { self.new_tab(cx, false, Some(&url)); }
        }
        self.su.tick(cx, AppKind::Browser);
        // drive loading and apply anything the tab wants the shell to do
        {
            let busy = busy_name(self.su.perm);
            let mut e = mk_env(cx.sys, busy);
            for t in self.tabs.iter_mut() { t.tick(&mut e); }
        }
        self.drain_effects(cx);
        // the sensor test page mirrors live state
        {
            let sig = (busy_name(self.su.perm), [cx.sys.reg.killed(Perm::Camera), cx.sys.reg.killed(Perm::Microphone), cx.sys.reg.killed(Perm::Location), cx.sys.reg.killed(Perm::Sensors)]);
            if sig != self.sensor_sig { self.sensor_sig = sig; if self.tabs[self.cur].url == "kash://sensors" { self.nav(cx, |t, e| t.reload(e)); } }
        }
        // sensor strip (permission use by pages of this window)
        let strip_h = { let r = Rect::new(0.0, CHROME_H, area.w, 36.0); self.su.strip(cx, AppKind::Browser, r) };
        let page_r = Rect::new(0.0, CHROME_H + strip_h, area.w, (area.h - CHROME_H - strip_h).max(10.0));
        let blocked = self.overlays.iter().any(|r| r.contains(cx.io.mouse.x, cx.io.mouse.y)) || self.omni.focused && false;
        self.typing = self.omni.focused || self.find.focused;
        self.keys(cx, page_r.h);
        self.page(cx, page_r, blocked);
        cx.cv.fill_rect(Rect::new(0.0, CHROME_H, area.w, strip_h.max(0.0)), th.content_bg());
        if strip_h > 0.0 { self.su.strip(cx, AppKind::Browser, Rect::new(0.0, CHROME_H, area.w, 36.0)); }
        self.tab_strip(cx, area);
        self.toolbar(cx, area);
        self.popovers(cx, area);
        // clicking the page takes focus away from the address bar / find field
        if cx.io.pressed && page_r.contains(cx.io.mouse.x, cx.io.mouse.y) && !blocked { self.omni.focused = false; if !self.find_open { self.find.focused = false; } }
        if self.omni.focused || self.find.focused { cx.sys.blink_req = true; }
    }
}
