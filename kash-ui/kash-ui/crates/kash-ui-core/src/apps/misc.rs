//! Notes, Browser, Photos, Music, Messages — lightweight apps that showcase glass chrome.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::wallpaper;
use crate::apps::sensor::SensorUse;
use crate::registry::Perm;

pub(crate) fn title_bar(cx: &mut Ctx, area: Rect, title: &str) {
    let r = Rect::new(0.0, 0.0, area.w, 54.0);
    let mut st = cx.th.glass(GlassKind::Toolbar, 0.0);
    st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0;
    cx.glass_style(r, &st);
    let c = cx.th.label();
    cx.text_in(r, title, 13.5, Weight::Semibold, c, Align::Center);
    let sc = cx.th.separator();
    cx.cv.fill_rect(Rect::new(0.0, 53.0, area.w, 1.0), sc);
}

// ───────── Notes ─────────
pub struct Notes { text: String, blink: f32, scroll: Scroll }
impl Notes { pub fn new() -> Notes { Notes { text: String::from("KashOS — notes\n\n• Golden Gate glass: clarity slider lives in Settings → Appearance\n• Dock magnification is spring-driven\n• Everything here is drawn by the Rust software renderer\n\nType here…"), blink: 0.0, scroll: Scroll::default() } } }
impl App for Notes {
    fn animating(&self) -> bool { self.scroll.moving() }
    fn kind(&self) -> AppKind { AppKind::Notes }
    fn default_size(&self) -> (f32, f32) { (640.0, 480.0) }
    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        cx.cv.fill_rect(area, th.content_bg());
        if cx.io.focused { cx.sys.blink_req = true; }
        if cx.io.focused {
            for k in cx.io.keys.clone() { match k.key { Key::Char if !k.ctrl => { self.text.push(k.ch); self.blink = caret_reset(cx.io.time); } Key::Space => self.text.push(' '), Key::Enter => self.text.push('\n'), Key::Backspace => { self.text.pop(); } _ => {} } }
        }
        let lines = cx.fonts.wrap(&self.text, 15.0, Weight::Regular, area.w - 64.0);
        let total = 80.0 + lines.len() as f32 * 23.0;
        self.scroll.update(cx.io, cx.hover(area), total - area.h);
        cx.cv.push_clip(area);
        let mut y = 84.0 - self.scroll.y;
        let n = lines.len();
        for (i, l) in lines.iter().enumerate() {
            let w = cx.measure(l, 15.0, Weight::Regular);
            let is_title = i == 0;
            cx.text(32.0, y, l, if is_title { 20.0 } else { 15.0 }, if is_title { Weight::Bold } else { Weight::Regular }, th.label());
            if i + 1 == n && (!cx.io.focused || caret_on(cx.io.time, self.blink)) { cx.cv.fill_rect(Rect::new(32.0 + w + 1.0, y - 15.0, 1.5, 19.0), th.accent()); }
            y += 23.0;
        }
        cx.cv.pop_clip();
        self.scroll.keys(cx.io, area.h - 80.0);
        self.scroll.bar(cx, "notescroll", Rect::new(0.0, 56.0, area.w - 1.0, area.h - 64.0));
        title_bar(cx, area, "Notes");
    }
}

// ───────── Photos (library + viewer live in photos.rs) ─────────
pub use crate::apps::photos::Photos;

// ───────── Music ─────────
pub struct Music { playing: bool, pos: f32, vol: f32, track: usize, bars: [Spring; 16] }
impl Music { pub fn new() -> Music { Music { playing: true, pos: 0.32, vol: 0.6, track: 0, bars: [Spring::new(0.0, 0.18, 0.5); 16] } } }
impl App for Music {
    fn kind(&self) -> AppKind { AppKind::Music }
    fn default_size(&self) -> (f32, f32) { (760.0, 500.0) }
    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let tracks = [("Midnight City", "M83"), ("Resonance", "HOME"), ("Nightcall", "Kavinsky"), ("Genesis", "Justice")];
        cx.cv.fill_rect(area, Paint::Linear { p0: Pt::new(0.0, 0.0), p1: Pt::new(area.w, area.h), c0: Color::hex(0xFF3B6B), c1: Color::hex(0x3B2DA8) });
        for i in 0..5 { cx.cv.fill_circle(area.w * (0.15 + 0.2 * i as f32), area.h * (0.3 + 0.4 * ((i * 37 % 10) as f32 / 10.0)), 120.0, Color::hex([0xFFB347u32, 0x00D4FF, 0xFF2D95, 0x7A3CFF, 0x30D158][i]).fade(0.45)); }
        if self.playing { self.pos = fract(self.pos + cx.io.dt / 214.0); }
        for (i, b) in self.bars.iter_mut().enumerate() { b.set(if self.playing { 0.25 + 0.75 * (0.5 + 0.5 * sin(cx.io.time * (3.0 + i as f32 * 0.37) + i as f32)) } else { 0.1 }); b.update(cx.io.dt); }
        let card = Rect::new(area.cx() - 250.0, 70.0, 500.0, area.h - 140.0);
        cx.cv.shadow_rrect(card.offset(0.0, 10.0), 34.0, 22.0, Color::rgba(0, 0, 0, 70), false);
        let mut st = th.glass(GlassKind::Popover, 34.0); st.tint.a = (st.tint.a as f32 * 0.55) as u8;
        cx.glass_style(card, &st);
        let ar = Rect::new(card.x + 28.0, card.y + 28.0, 150.0, 150.0);
        cx.cv.fill_rrect(ar, 22.0, Paint::Linear { p0: Pt::new(ar.x, ar.y), p1: Pt::new(ar.right(), ar.bottom()), c0: Color::hex(0xFFD60A), c1: Color::hex(0xFF2D55) });
        draw_icon(cx.cv, Icon::Music, ar.inset(42.0), Color::WHITE);
        let (t, a) = tracks[self.track];
        cx.text(ar.right() + 24.0, card.y + 80.0, t, 22.0, Weight::Bold, th.label());
        cx.text(ar.right() + 24.0, card.y + 106.0, a, 14.0, Weight::Regular, th.label2());
        for i in 0..16 { let h = 4.0 + 34.0 * self.bars[i].x; cx.cv.fill_rrect(Rect::new(ar.right() + 24.0 + i as f32 * 10.0, card.y + 168.0 - h, 6.0, h), 3.0, th.accent()); }
        let pr = Rect::new(card.x + 28.0, card.y + 206.0, card.w - 56.0, 24.0);
        let mut p = self.pos; if cx.slider("mpos", pr, &mut p) { self.pos = p; }
        let secs = (self.pos * 214.0) as i32;
        cx.text(pr.x, pr.bottom() + 16.0, &format!("{}:{:02}", secs / 60, secs % 60), 11.5, Weight::Regular, th.label2());
        cx.text_in(Rect::new(pr.x, pr.bottom() + 4.0, pr.w, 16.0), "3:34", 11.5, Weight::Regular, th.label2(), Align::Right);
        let cy = card.bottom() - 54.0;
        if cx.glass_icon_button("mprev", Rect::new(card.cx() - 92.0, cy - 22.0, 44.0, 44.0), Icon::ChevL, true) { self.track = (self.track + 3) % 4; self.pos = 0.0; }
        let pr2 = Rect::new(card.cx() - 30.0, cy - 30.0, 60.0, 60.0);
        let h = cx.hit(id_of("mplay"), pr2);
        if h.clicked { self.playing = !self.playing; }
        let sc = cx.anim(id_of("mplay_s"), if h.pressed { 0.92 } else { 1.0 });
        let rr = Rect::new(pr2.cx() - 30.0 * sc, pr2.cy() - 30.0 * sc, 60.0 * sc, 60.0 * sc);
        cx.glass(rr, GlassKind::Control, 30.0 * sc);
        if self.playing { cx.cv.fill_rrect(Rect::new(rr.cx() - 9.0, rr.cy() - 10.0, 6.0, 20.0), 2.0, th.label()); cx.cv.fill_rrect(Rect::new(rr.cx() + 3.0, rr.cy() - 10.0, 6.0, 20.0), 2.0, th.label()); }
        else { cx.cv.fill_poly(&[Pt::new(rr.cx() - 7.0, rr.cy() - 11.0), Pt::new(rr.cx() + 11.0, rr.cy()), Pt::new(rr.cx() - 7.0, rr.cy() + 11.0)], th.label()); }
        if cx.glass_icon_button("mnext", Rect::new(card.cx() + 48.0, cy - 22.0, 44.0, 44.0), Icon::ChevR, true) { self.track = (self.track + 1) % 4; self.pos = 0.0; }
        let mut v = self.vol; cx.slider("mvol", Rect::new(card.x + 28.0, card.bottom() - 34.0, 130.0, 24.0), &mut v); self.vol = v;
        let mut st = th.glass(GlassKind::Toolbar, 0.0); st.bezel = 0.0; st.spec = 0.0; st.tint.a = 20;
        cx.glass_style(Rect::new(0.0, 0.0, area.w, 44.0), &st);
    }
}

// ───────── Messages ─────────
pub struct Messages { sel: usize, input: FieldState, log: Vec<(bool, String, f32)>, scroll: Scroll, su: SensorUse }
impl Messages {
    pub fn new() -> Messages {
        let mut m = Messages { sel: 0, input: FieldState::default(), log: Vec::new(), scroll: Scroll::default(), su: SensorUse::new() };
        m.log.push((false, String::from("Liquid Glass looks great on the new build"), 1.0));
        m.log.push((true, String::from("Thanks! Everything is Rust + a software renderer."), 1.0));
        m.log.push((false, String::from("No GPU at all? How is the blur so smooth?"), 1.0));
        m.log.push((true, String::from("Low-res box-blur pyramid + springs. 60 fps target."), 1.0));
        m
    }
}
impl App for Messages {
    fn kind(&self) -> AppKind { AppKind::Messages }
    fn animating(&self) -> bool { self.su.active() || self.scroll.moving() || self.log.iter().any(|l| l.2 < 0.999) }
    fn default_size(&self) -> (f32, f32) { (780.0, 560.0) }
    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let sbw = 230.0;
        let content = Rect::new(sbw, 0.0, area.w - sbw, area.h);
        cx.cv.fill_rect(content, th.content_bg());
        self.su.tick(cx, AppKind::Messages);
        let strip_h = if self.su.active() { 36.0 } else { 0.0 };
        let mut y = 74.0 + strip_h - self.scroll.y;
        let maxw = content.w * 0.6;
        cx.cv.push_clip(content);
        let n = self.log.len();
        for i in 0..n {
            let (me, text) = (self.log[i].0, self.log[i].1.clone());
            let a = &mut self.log[i].2; *a += (1.0 - *a) * (1.0 - exp(-cx.io.dt * 10.0));
            let t = *a;
            let lines = cx.fonts.wrap(&text, 14.0, Weight::Regular, maxw - 28.0);
            let mut w = 0.0f32; for l in &lines { w = w.max(cx.measure(l, 14.0, Weight::Regular)); }
            let (bw, bh) = (w + 28.0, lines.len() as f32 * 19.0 + 18.0);
            let bx = if me { content.right() - 20.0 - bw } else { content.x + 20.0 };
            let by = y + (1.0 - t) * 18.0;
            let col = if me { th.accent() } else { th.pick(Color::rgb(233, 233, 238), Color::rgb(58, 58, 64)) };
            cx.cv.fill_rrect(Rect::new(bx, by, bw * (0.85 + 0.15 * t), bh), 18.0, col.fade(t));
            for (li, l) in lines.iter().enumerate() { cx.text(bx + 14.0, by + 22.0 + li as f32 * 19.0, l, 14.0, Weight::Regular, (if me { Color::WHITE } else { th.label() }).fade(t)); }
            y += bh + 8.0;
        }
        cx.cv.pop_clip();
        self.scroll.keys(cx.io, area.h - 80.0);
        self.scroll.bar(cx, "msgscroll", Rect::new(content.x, 60.0, content.w - 1.0, area.h - 130.0));
        let total = y + self.scroll.y + 70.0;
        self.scroll.update(cx.io, cx.hover(content), total - area.h);
        let comp = Rect::new(content.x + 16.0, area.h - 56.0, content.w - 32.0, 40.0);
        cx.glass(comp, GlassKind::Toolbar, 20.0);
        if cx.text_field("msg", comp.inset_xy(4.0, 5.0), &mut self.input, "iMessage", None) {
            if !self.input.text.trim().is_empty() { let t = core::mem::take(&mut self.input.text); self.input.caret = 0; self.log.push((true, t, 0.0)); self.scroll.y = 1.0e6; }
        }
        let mut hs = th.glass(GlassKind::Toolbar, 0.0); hs.bezel = 0.0; hs.spec = 0.0; hs.refraction = 0.0;
        cx.glass_style(Rect::new(content.x, 0.0, content.w, 54.0), &hs);
        cx.text_in(Rect::new(content.x, 0.0, content.w, 54.0), ["Aarav", "Team Kash", "Mom"][self.sel], 13.5, Weight::Semibold, th.label(), Align::Center);
        // sensor actions: voice message · video call · share location (all go through the permission registry and the kill switches)
        for (i, (ic, perm, id)) in [(Icon::Mic, Perm::Microphone, "ms_mic"), (Icon::Camera, Perm::Camera, "ms_cam"), (Icon::Pin, Perm::Location, "ms_loc")].iter().enumerate() {
            let br = Rect::new(content.right() - 132.0 - (3 - i) as f32 * 38.0, 11.0, 32.0, 32.0);   // left of the window's caption buttons
            if cx.glass_icon_button(id, br, *ic, true) { if self.su.using(*perm) { self.su.stop(cx, AppKind::Messages); } else { self.su.start(cx, AppKind::Messages, *perm); } }
            if self.su.using(*perm) { cx.cv.fill_circle(br.right() - 4.0, br.y + 4.0, 4.0, Color::hex(0x30D158)); }
        }
        self.su.strip(cx, AppKind::Messages, Rect::new(content.x, 54.0, content.w, 36.0));
        let mut st = th.glass(GlassKind::Sidebar, 0.0); st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0;
        cx.glass_style(Rect::new(0.0, 0.0, sbw, area.h), &st);
        cx.cv.fill_rect(Rect::new(sbw - 1.0, 0.0, 1.0, area.h), th.separator());
        let convs = [("Aarav", "Liquid Glass looks great", 0x0A84FF), ("Team Kash", "Build is green", 0xBF5AF2), ("Mom", "Call me when free", 0x30D158)];
        for (i, (n, p, c)) in convs.iter().enumerate() {
            let r = Rect::new(10.0, 60.0 + i as f32 * 62.0, sbw - 20.0, 56.0);
            let h = cx.hit(id_of(n) ^ 0xD0, r);
            if h.clicked { self.sel = i; }
            let t = cx.anim(id2(id_of(n), 0xD1), if self.sel == i { 1.0 } else { 0.0 });
            if t > 0.01 { cx.cv.fill_rrect(r, 14.0, th.accent().fade(t)); } else if h.hovered { cx.cv.fill_rrect(r, 14.0, th.hover_fill()); }
            cx.cv.fill_circle(r.x + 28.0, r.cy(), 19.0, Paint::VGrad { y0: r.y, y1: r.bottom(), c0: Color::hex(*c).lighten(0.25), c1: Color::hex(*c) });
            cx.text_in(Rect::new(r.x + 28.0 - 19.0, r.cy() - 19.0, 38.0, 38.0), &n[..1], 16.0, Weight::Semibold, Color::WHITE, Align::Center);
            let (c1, c2) = if self.sel == i { (Color::WHITE, Color::rgba(255, 255, 255, 200)) } else { (th.label(), th.label2()) };
            cx.text(r.x + 56.0, r.cy() - 3.0, n, 13.5, Weight::Semibold, c1);
            let pv = cx.fonts.fit(p, 12.0, Weight::Regular, r.w - 66.0);
            cx.text(r.x + 56.0, r.cy() + 14.0, &pv, 12.0, Weight::Regular, c2);
        }
    }
}

#[cfg(test)]
mod scroll_tests {
    use super::*;
    use crate::glass::GlassScratch;

    #[test]
    fn scroll_notes_overflow_fixture() {
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 640.0, 320.0);
        let mut cv = Canvas::new(640, 320);
        let mut app = Notes::new();
        for i in 0..60 {
            app.text.push_str(&alloc::format!("\nLine {} — scroll overflow fixture", i));
        }
        let mut step = |wheel_y: f32| {
            let io = Io { mouse: Pt::new(320.0, 180.0), wheel: Pt::new(0.0, wheel_y), dt: 0.05, time: 1.0, hot: true, focused: true, ..Io::default() };
            let mut cmds = Vec::new();
            let mut cur = CursorShape::Arrow;
            let mut over = false;
            let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
            app.draw(&mut cx, area);
            app.scroll.y
        };
        let _ = step(0.0);
        let mut y_down = 0.0f32;
        for _ in 0..6 { y_down = step(5.0); }
        for _ in 0..30 { y_down = step(0.0); }
        let mut y_back = y_down;
        for _ in 0..10 { y_back = step(-5.0); }
        for _ in 0..30 { y_back = step(0.0); }
        extern crate std;
        std::println!("APP_SCROLL_JSON:{{\"app\":\"Notes\",\"y_down\":{:.2},\"y_back\":{:.2},\"ok\":{}}}", y_down, y_back, y_down > 10.0 && y_back <= 1.0);
        assert!(y_down > 10.0 && y_back <= 1.0, "Notes overflow scroll failed: y_down={} y_back={}", y_down, y_back);
    }
}
