//! Videos: a playlist of the videos in a folder and a player with a clear-glass transport bar (play / pause, ±10 s, previous / next,
//! liquid-glass seek and volume sliders, speed, loop). Frames come from `sys.media`: built in is Motion-JPEG in AVI; H.264 / VP9 /
//! AV1, MP4 and MKV need a kernel codec plugged in through `MediaBackend::open_video`. **Audio is not played here** — the file's audio
//! track is described and the volume control is state for the kernel's sound driver; the UI says so instead of pretending.
//! With no backend attached the player runs a clearly-labelled demo clip so every screen can be seen.
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::apps::files::fmt_size;
use crate::apps::misc::title_bar;
use crate::apps::photos::tool_btn;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::media::{MediaError, VideoSource};
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::vfs::Vfs;

const SPEEDS: [f32; 5] = [0.5, 1.0, 1.25, 1.5, 2.0];
const DEMO_SECS: f32 = 24.0;
const DEMO_FPS: f32 = 30.0;

struct Entry { name: String, path: String, size: u64, date: &'static str }
enum State { Idle, Loading(u8), Ready, Demo, Failed(&'static str) }

pub struct Player {
    folder: String,
    list: Vec<Entry>,
    fs_rev: u32,
    cur: Option<usize>,
    state: State,
    src: Option<Box<dyn VideoSource>>,
    frame: Option<Canvas>,
    shown: i64,
    t: f32,
    dur: f32,
    fps: f32,
    playing: bool,
    speed: usize,
    looping: bool,
    vol: f32,
    muted: bool,
    side: Spring,
    side_on: bool,
    info_on: bool,
    idle: f32,
    tb: Spring,
    last_mouse: Pt,
    seeking: bool,
    scroll: Scroll,
    err_frames: u32,
}

impl Player {
    pub fn new() -> Player {
        Player { folder: String::from("Videos"), list: Vec::new(), fs_rev: u32::MAX, cur: None, state: State::Idle, src: None, frame: None, shown: -1, t: 0.0, dur: 0.0, fps: 30.0, playing: false, speed: 1, looping: false, vol: 0.7, muted: false,
            side: Spring::new(1.0, 0.3, 0.9), side_on: true, info_on: false, idle: 0.0, tb: Spring::new(1.0, 0.25, 1.0), last_mouse: Pt::new(-1.0, -1.0), seeking: false, scroll: Scroll::default(), err_frames: 0 }
    }

    fn refresh(&mut self, fs: &Vfs) {
        let parts = Vfs::parts(&self.folder);
        let node = fs.node(&parts);
        let prev: Option<String> = self.cur.and_then(|i| self.list.get(i)).map(|e| e.path.clone());
        self.list.clear();
        for n in node.children.iter().filter(|n| n.kind == FileKind::Video) { self.list.push(Entry { name: n.name.clone(), path: format!("{}/{}", self.folder, n.name), size: n.size, date: n.date }); }
        self.list.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        self.cur = prev.and_then(|p| self.list.iter().position(|e| e.path == p));
    }

    fn open_index(&mut self, i: usize) {
        self.cur = Some(i); self.state = State::Loading(2); self.src = None; self.frame = None; self.shown = -1; self.t = 0.0; self.dur = 0.0; self.playing = false;
    }
    fn open_path(&mut self, cx: &mut Ctx, path: &str) {
        let parts = Vfs::parts(path);
        let folder = parts[..parts.len().saturating_sub(1)].join("/");
        if folder != self.folder { self.folder = folder; self.fs_rev = u32::MAX; }
        if self.fs_rev != cx.sys.fs.rev { self.refresh(&cx.sys.fs); self.fs_rev = cx.sys.fs.rev; }
        if let Some(i) = self.list.iter().position(|e| e.path == path) { self.open_index(i); }
    }

    fn load(&mut self, cx: &mut Ctx) {
        let Some(i) = self.cur else { return };
        let media = cx.sys.media.clone();
        match media.load_video(&self.list[i].path) {
            Ok(s) => { let inf = s.info().clone(); self.fps = inf.fps.max(1.0); self.dur = inf.duration_ms as f32 / 1000.0; self.src = Some(s); self.state = State::Ready; self.playing = true; }
            Err(MediaError::Unreadable) if !media.attached() => { self.state = State::Demo; self.dur = DEMO_SECS; self.fps = DEMO_FPS; self.playing = true; }
            Err(e) => { self.state = State::Failed(e.text()); self.dur = 0.0; self.t = 0.0; }
        }
        self.err_frames = 0;
    }

    /// Decode (or synthesise) the frame for time `t` if it changed.
    fn update_frame(&mut self, cx: &mut Ctx) {
        let idx = (self.t * self.fps) as i64;
        if idx == self.shown { return; }
        match self.state {
            State::Demo => { self.frame = Some(demo_frame(self.t, idx)); self.shown = idx; }
            State::Ready => {
                if let Some(s) = self.src.as_mut() {
                    let n = s.info().frames as i64;
                    let k = idx.clamp(0, (n - 1).max(0)) as u32;
                    match s.decode(k, 1280) {
                        Ok(p) => { let mut c = Canvas::new(p.w as i32, p.h as i32); for (d, s) in c.px.iter_mut().zip(p.frames[0].px.iter()) { *d = s & 0xFFFFFF; } self.frame = Some(c); self.err_frames = 0; }
                        Err(e) => { self.err_frames += 1; if self.frame.is_none() || self.err_frames > 90 { self.state = State::Failed(e.text()); self.playing = false; } }
                    }
                    self.shown = idx;
                }
            }
            _ => {}
        }
        let _ = cx;
    }

    fn step_list(&mut self, d: i32) {
        let n = self.list.len() as i32; if n == 0 { return; }
        let i = self.cur.map_or(0, |c| c as i32);
        self.open_index((i + d).rem_euclid(n) as usize);
    }
}

fn fmt_t(s: f32) -> String { let s = s.max(0.0) as u32; if s >= 3600 { format!("{}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60) } else { format!("{}:{:02}", s / 60, s % 60) } }

/// The demo clip: a moving colour field with orbiting discs and a frame counter — procedural, labelled as demo in the UI.
fn demo_frame(t: f32, idx: i64) -> Canvas {
    let (w, h) = (640, 360);
    let mut c = Canvas::new(w, h);
    let hue = fract(t * 0.04);
    let col = |k: f32| -> Color { let a = (hue + k) * TAU; Color::rgb((127.0 + 100.0 * cos(a)) as u8, (127.0 + 100.0 * cos(a + 2.1)) as u8, (127.0 + 100.0 * cos(a + 4.2)) as u8) };
    c.fill_rect(Rect::new(0.0, 0.0, w as f32, h as f32), Paint::Linear { p0: Pt::new(0.0, 0.0), p1: Pt::new(w as f32, h as f32), c0: col(0.0), c1: col(0.35) });
    for i in 0..6 { let a = t * (0.6 + 0.13 * i as f32) + i as f32 * 1.05; c.fill_circle(w as f32 * 0.5 + cos(a) * (120.0 + 30.0 * i as f32), h as f32 * 0.5 + sin(a * 1.3) * (60.0 + 14.0 * i as f32), 30.0 + 7.0 * i as f32, col(0.5 + 0.1 * i as f32).fade(0.55)); }
    let bar = ((t / DEMO_SECS) * w as f32).min(w as f32);
    c.fill_rect(Rect::new(0.0, h as f32 - 6.0, bar, 6.0), Color::rgba(255, 255, 255, 200));
    let _ = idx;
    c
}

impl App for Player {
    fn kind(&self) -> AppKind { AppKind::Player }
    fn default_size(&self) -> (f32, f32) { (960.0, 600.0) }
    fn min_size(&self) -> (f32, f32) { (560.0, 360.0) }
    fn animating(&self) -> bool {
        self.playing || matches!(self.state, State::Loading(_)) || !self.side.settled() || !self.tb.settled() || self.idle < 3.0 || self.scroll.moving() || self.seeking
    }

    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let dt = cx.io.dt;
        cx.cv.fill_rect(area, Color::rgb(9, 9, 13));
        if let Some(p) = cx.sys.video_request.take() { self.open_path(cx, &p); }
        if self.fs_rev != cx.sys.fs.rev { self.refresh(&cx.sys.fs); self.fs_rev = cx.sys.fs.rev; if self.cur.is_none() && !self.list.is_empty() && matches!(self.state, State::Idle) { self.state = State::Idle; } }
        // deferred open so the "loading" frame shows first
        let go = if let State::Loading(w) = &mut self.state { if *w > 0 { *w -= 1; false } else { true } } else { false };
        if go { self.load(cx); }

        // ── playback clock ──
        if self.playing && matches!(self.state, State::Ready | State::Demo) && !self.seeking {
            self.t += dt * SPEEDS[self.speed];
            if self.t >= self.dur {
                if self.looping { self.t = 0.0; }
                else if self.list.len() > 1 && self.cur.map_or(false, |c| c + 1 < self.list.len()) { self.step_list(1); }
                else { self.t = (self.dur - 1.0 / self.fps).max(0.0); self.playing = false; }
            }
        }
        self.update_frame(cx);

        // ── layout ──
        let side_w = 214.0;
        self.side.set(if self.side_on { 1.0 } else { 0.0 }); self.side.update(dt);
        let sx = side_w * self.side.x.clamp(0.0, 1.0);
        let stage = Rect::new(sx, 54.0, area.w - sx, area.h - 54.0);
        let mouse = cx.io.mouse;
        let pill_w = (stage.w - 24.0).min(620.0);
        let pill = Rect::new(stage.cx() - pill_w * 0.5, area.h - 78.0, pill_w, 60.0);

        // idle → hide controls while playing
        let moved = (mouse.x - self.last_mouse.x).abs() + (mouse.y - self.last_mouse.y).abs() > 0.5;
        self.last_mouse = mouse;
        if moved || cx.io.pressed || !cx.io.keys.is_empty() || !self.playing { self.idle = 0.0; } else { self.idle += dt; }
        self.tb.set(if self.idle < 2.8 || pill.contains(mouse.x, mouse.y) { 1.0 } else { 0.0 }); self.tb.update(dt);
        let ta = saturate(self.tb.x);

        // ── keys ──
        if cx.io.focused && !matches!(self.state, State::Idle | State::Loading(_)) {
            let keys = cx.io.keys.clone();
            let ready = matches!(self.state, State::Ready | State::Demo);
            for k in keys {
                match k.key {
                    Key::Space if ready => self.playing = !self.playing,
                    Key::Left if ready => { self.t = (self.t - if k.shift { 30.0 } else { 5.0 }).max(0.0); }
                    Key::Right if ready => { self.t = (self.t + if k.shift { 30.0 } else { 5.0 }).min((self.dur - 0.05).max(0.0)); }
                    Key::Up => { self.vol = (self.vol + 0.05).min(1.0); self.muted = false; }
                    Key::Down => { self.vol = (self.vol - 0.05).max(0.0); }
                    Key::Char if !k.ctrl && !k.alt => match k.ch {
                        'm' | 'M' => self.muted = !self.muted,
                        'l' | 'L' => self.looping = !self.looping,
                        'i' | 'I' => self.info_on = !self.info_on,
                        '[' => { if self.speed > 0 { self.speed -= 1; } } ']' => { if self.speed + 1 < SPEEDS.len() { self.speed += 1; } }
                        ',' if ready => { self.playing = false; self.t = (self.t - 1.0 / self.fps).max(0.0); }
                        '.' if ready => { self.playing = false; self.t = (self.t + 1.0 / self.fps).min((self.dur - 0.05).max(0.0)); }
                        'n' | 'N' => self.step_list(1), 'p' | 'P' => self.step_list(-1),
                        _ => {}
                    },
                    _ => {}
                }
            }
        }

        // ── stage ──
        cx.cv.push_clip(stage);
        match &self.state {
            State::Ready | State::Demo => {
                if let Some(f) = self.frame.as_ref() {
                    let sc = (stage.w / f.w as f32).min((stage.h - 8.0) / f.h as f32).min(3.0);
                    let (w, h) = (f.w as f32 * sc, f.h as f32 * sc);
                    let r = Rect::new(stage.cx() - w * 0.5, stage.cy() - h * 0.5, w, h);
                    cx.cv.shadow_rrect(r.offset(0.0, 10.0), 10.0, 26.0, Color::rgba(0, 0, 0, 150), false);
                    cx.cv.blit_scaled(f, r, 10.0, 1.0);
                    // click the picture to play / pause
                    let h = cx.hit(id_of("pl_stage"), r);
                    if h.clicked && !pill.contains(mouse.x, mouse.y) { self.playing = !self.playing; }
                    if !self.playing && ta > 0.0 { let a = ta * 0.9; cx.cv.fill_circle(r.cx(), r.cy(), 34.0, Color::rgba(20, 20, 28, (110.0 * a) as u8)); draw_icon(cx.cv, Icon::Play, Rect::new(r.cx() - 15.0, r.cy() - 15.0, 30.0, 30.0), Color::WHITE.fade(a)); }
                    if matches!(self.state, State::Demo) { let b = Rect::new(r.x + 10.0, r.y + 10.0, 168.0, 22.0); cx.cv.fill_rrect(b, 11.0, Color::rgba(0, 0, 0, 130)); cx.text_in(b, "Demo clip · no media backend", 10.5, Weight::Semibold, Color::WHITE, Align::Center); }
                }
            }
            State::Loading(_) => { let a = cx.io.time * 5.0; cx.cv.arc(stage.cx(), stage.cy(), 14.0, a, a + 4.2, 2.6, Color::rgba(255, 255, 255, 210)); }
            State::Failed(msg) => {
                draw_icon(cx.cv, Icon::Film, Rect::new(stage.cx() - 24.0, stage.cy() - 60.0, 48.0, 48.0), Color::rgba(255, 255, 255, 120));
                cx.text_in(Rect::new(stage.x, stage.cy() + 2.0, stage.w, 22.0), "This video can't be played", 15.5, Weight::Semibold, Color::WHITE, Align::Center);
                let lines = cx.fonts.wrap(msg, 12.5, Weight::Regular, (stage.w - 80.0).min(440.0));
                let mut y = stage.cy() + 30.0; for l in lines.iter().take(3) { cx.text_in(Rect::new(stage.x, y - 12.0, stage.w, 16.0), l, 12.5, Weight::Regular, Color::rgba(255, 255, 255, 160), Align::Center); y += 16.0; }
                cx.text_in(Rect::new(stage.x, y + 6.0, stage.w, 16.0), "Built in: Motion-JPEG in AVI. Other codecs come from the kernel.", 11.0, Weight::Regular, Color::rgba(255, 255, 255, 100), Align::Center);
            }
            State::Idle => {
                draw_icon(cx.cv, Icon::Film, Rect::new(stage.cx() - 24.0, stage.cy() - 44.0, 48.0, 48.0), Color::rgba(255, 255, 255, 110));
                cx.text_in(Rect::new(stage.x, stage.cy() + 16.0, stage.w, 20.0), if self.list.is_empty() { "No videos in this folder" } else { "Choose a video" }, 14.0, Weight::Medium, Color::rgba(255, 255, 255, 170), Align::Center);
            }
        }
        cx.cv.pop_clip();

        // ── playlist sidebar ──
        if sx > 1.0 {
            let r = Rect::new(sx - side_w, 54.0, side_w, area.h - 54.0);
            let mut st = cx.th.glass(GlassKind::Sidebar, 0.0); st.tint = Color::rgba(22, 22, 30, 170); st.bezel = 0.0; st.refraction = 0.0;
            cx.glass_style(r, &st);
            cx.cv.fill_rect(Rect::new(r.right() - 1.0, r.y, 1.0, r.h), Color::rgba(255, 255, 255, 20));
            cx.text(r.x + 16.0, r.y + 26.0, &self.folder, 12.0, Weight::Bold, Color::rgba(255, 255, 255, 190));
            cx.text(r.x + 16.0, r.y + 42.0, &format!("{} video{}", self.list.len(), if self.list.len() == 1 { "" } else { "s" }), 10.5, Weight::Regular, Color::rgba(255, 255, 255, 110));
            let row_h = 54.0;
            let top = r.y + 54.0;
            self.scroll.update(cx.io, cx.hover(r), self.list.len() as f32 * row_h - (r.h - 60.0));
            cx.cv.push_clip(Rect::new(r.x, top, r.w, r.h - 54.0));
            let mut pick: Option<usize> = None;
            for (i, e) in self.list.iter().enumerate() {
                let rr = Rect::new(r.x + 8.0, top + i as f32 * row_h - self.scroll.y, r.w - 16.0, row_h - 6.0);
                if rr.bottom() < top || rr.y > r.bottom() { continue; }
                let sel = self.cur == Some(i);
                let h = cx.hit(id2(i as u32, 0xB1D), rr);
                let hv = cx.anim(id2(i as u32, 0xB1E), if h.hovered { 1.0 } else { 0.0 });
                if sel || hv > 0.01 { cx.cv.fill_rrect(rr, 10.0, if sel { cx.th.accent().fade(0.85) } else { Color::rgba(255, 255, 255, (30.0 * hv) as u8) }); }
                let tile = Rect::new(rr.x + 8.0, rr.y + 8.0, 44.0, 32.0);
                cx.cv.fill_rrect(tile, 6.0, Paint::VGrad { y0: tile.y, y1: tile.bottom(), c0: Color::hex(0x7C3AED), c1: Color::hex(0x3B1FA8) });
                draw_icon(cx.cv, Icon::Play, tile.inset(9.0), Color::WHITE.fade(0.95));
                cx.text_in(Rect::new(rr.x + 60.0, rr.y + 7.0, rr.w - 66.0, 18.0), &e.name, 11.5, Weight::Medium, Color::WHITE, Align::Left);
                cx.text_in(Rect::new(rr.x + 60.0, rr.y + 25.0, rr.w - 66.0, 16.0), &format!("{} · {}", fmt_size(e.size), e.date), 10.0, Weight::Regular, Color::rgba(255, 255, 255, if sel { 200 } else { 120 }), Align::Left);
                if h.clicked { pick = Some(i); }
            }
            cx.cv.pop_clip();
            self.scroll.keys(cx.io, r.h - 60.0);
            if let Some(i) = pick { self.open_index(i); }
        }

        // ── title bar (glass over the dark stage) ──
        {
            let lx = crate::apps::photos::dark_bar(cx, area.w);
            let name = self.cur.and_then(|i| self.list.get(i)).map(|e| e.name.clone()).unwrap_or_else(|| String::from("Videos"));
            cx.text_in(Rect::new(lx + 44.0, 0.0, (area.w - lx - 44.0 - 130.0).max(40.0), 54.0), &name, 13.5, Weight::Semibold, Color::WHITE, Align::Center);
            if tool_btn(cx, "pl_side", Rect::new(lx, 11.0, 32.0, 32.0), Icon::List, self.side_on, true, 1.0) { self.side_on = !self.side_on; }
        }
        let _ = title_bar;

        // ── transport (clear glass) ──
        let ready = matches!(self.state, State::Ready | State::Demo);
        if ta > 0.01 && !matches!(self.state, State::Idle | State::Loading(_)) {
            let a = ta;
            let mut st = cx.th.glass(GlassKind::Clear, 26.0); st.tint = Color::rgba(14, 14, 24, (84.0 * a) as u8);
            cx.cv.shadow_rrect(pill.offset(0.0, 8.0), 26.0, 18.0, Color::rgba(0, 0, 0, (100.0 * a) as u8), false);
            cx.glass_style(pill, &st);
            if pill.contains(mouse.x, mouse.y) { *cx.over_widget = true; }
            // seek row
            let sr = Rect::new(pill.x + 62.0, pill.y + 8.0, pill.w - 124.0, 18.0);
            let mut p = if self.dur > 0.0 { self.t / self.dur } else { 0.0 };
            cx.text_in(Rect::new(pill.x + 12.0, pill.y + 8.0, 46.0, 18.0), &fmt_t(self.t), 10.5, Weight::Medium, Color::WHITE.fade(a), Align::Right);
            cx.text_in(Rect::new(pill.right() - 58.0, pill.y + 8.0, 46.0, 18.0), &format!("−{}", fmt_t((self.dur - self.t).max(0.0))), 10.5, Weight::Medium, Color::WHITE.fade(a), Align::Left);
            let changed = ready && cx.slider("pl_seek", sr, &mut p);
            self.seeking = changed && cx.io.down;
            if changed { self.t = (p * self.dur).clamp(0.0, (self.dur - 0.05).max(0.0)); }
            // buttons
            let bw = 32.0; let y = pill.y + 26.0;
            let mut x = pill.x + 12.0;
            if tool_btn(cx, "pl_prev", Rect::new(x, y, bw, bw), Icon::SkipB, false, self.list.len() > 1, a) { self.step_list(-1); } x += bw;
            if tool_btn(cx, "pl_b10", Rect::new(x, y, bw, bw), Icon::RotL, false, ready, a) { self.t = (self.t - 10.0).max(0.0); } x += bw + 2.0;
            if tool_btn(cx, "pl_play", Rect::new(x, y - 2.0, bw + 4.0, bw + 4.0), if self.playing { Icon::Pause } else { Icon::Play }, true, ready, a) {
                if self.t >= self.dur - 0.1 { self.t = 0.0; } self.playing = !self.playing;
            }
            x += bw + 6.0;
            if tool_btn(cx, "pl_f10", Rect::new(x, y, bw, bw), Icon::RotR, false, ready, a) { self.t = (self.t + 10.0).min((self.dur - 0.05).max(0.0)); } x += bw + 2.0;
            if tool_btn(cx, "pl_next", Rect::new(x, y, bw, bw), Icon::SkipF, false, self.list.len() > 1, a) { self.step_list(1); }
            // right side: speed, loop, volume, info
            let mut rx = pill.right() - 12.0;
            if tool_btn(cx, "pl_info", Rect::new(rx - bw, y, bw, bw), Icon::Info, self.info_on, true, a) { self.info_on = !self.info_on; } rx -= bw + 2.0;
            let vr = Rect::new(rx - 78.0, y + 6.0, 78.0, 20.0);
            let mut v = if self.muted { 0.0 } else { self.vol };
            if cx.slider("pl_vol", vr, &mut v) { self.vol = v; self.muted = v <= 0.001; }
            rx -= 80.0 + bw * 0.0;
            if tool_btn(cx, "pl_mute", Rect::new(rx - bw, y, bw, bw), Icon::Sound, self.muted, true, a) { self.muted = !self.muted; } rx -= bw + 4.0;
            if tool_btn(cx, "pl_loop", Rect::new(rx - bw, y, bw, bw), Icon::Repeat, self.looping, true, a) { self.looping = !self.looping; } rx -= bw + 2.0;
            let sp = format!("{}×", SPEEDS[self.speed]);
            let spr = Rect::new(rx - 46.0, y + 2.0, 46.0, bw - 4.0);
            let h = cx.hit(id_of("pl_speed"), spr);
            cx.cv.fill_rrect(spr, 14.0, Color::rgba(255, 255, 255, if h.hovered { 44 } else { 24 }).fade(a));
            cx.text_in(spr, &sp, 11.5, Weight::Semibold, Color::WHITE.fade(a), Align::Center);
            if h.clicked { self.speed = (self.speed + 1) % SPEEDS.len(); if SPEEDS[self.speed] == 0.5 && false { self.speed = 1; } }
        }

        // ── info ──
        if self.info_on {
            let mut rows: Vec<(&str, String)> = Vec::new();
            match (&self.state, self.src.as_ref()) {
                (State::Ready, Some(s)) => { let i = s.info(); rows.push(("Video", format!("{} · {}×{} · {:.2} fps", i.codec, i.w, i.h, i.fps))); rows.push(("Duration", format!("{} · {} frames", fmt_t(self.dur), i.frames)));
                    rows.push(("Audio", match &i.audio { Some(a) => format!("{} · {} ch · {} Hz — not played here (needs the kernel sound driver)", a.codec, a.channels, a.rate), None => String::from("none") })); }
                (State::Demo, _) => { rows.push(("Video", String::from("Procedural demo clip"))); rows.push(("Audio", String::from("none"))); }
                _ => rows.push(("Video", String::from("—"))),
            }
            if let Some(e) = self.cur.and_then(|i| self.list.get(i)) { rows.push(("File", format!("{} · {}", e.name, fmt_size(e.size)))); }
            let laid: Vec<(&str, Vec<String>)> = rows.iter().map(|(k, val)| (*k, cx.fonts.wrap(val, 11.5, Weight::Regular, 230.0).into_iter().take(3).collect())).collect();
            let total: f32 = 50.0 + laid.iter().map(|(_, l)| 20.0 + l.len() as f32 * 14.0 + 4.0).sum::<f32>();
            let r = Rect::new(area.w - 276.0, 66.0, 262.0, total.min(area.h - 140.0));
            let mut st = cx.th.glass(GlassKind::Popover, 18.0); st.tint = Color::rgba(18, 18, 26, 160);
            cx.glass_style(r, &st);
            if r.contains(mouse.x, mouse.y) { *cx.over_widget = true; }
            cx.text(r.x + 16.0, r.y + 22.0, "Info", 13.0, Weight::Bold, Color::WHITE);
            let mut y = r.y + 30.0;
            for (k, lines) in laid.iter() {
                cx.text(r.x + 16.0, y + 14.0, k, 10.5, Weight::Medium, Color::rgba(255, 255, 255, 120));
                let mut yy = y + 28.0; for l in lines { cx.text(r.x + 16.0, yy, l, 11.5, Weight::Regular, Color::WHITE); yy += 14.0; }
                y = yy - 2.0;
            }
        }
    }
}

