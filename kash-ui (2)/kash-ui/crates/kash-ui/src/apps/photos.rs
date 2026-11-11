//! Photos: a library of every image in a folder (real thumbnails decoded by `media`) and a full viewer with zoom, pan,
//! rotate, EXIF orientation, animated GIFs, slideshow and an info panel. Files come from `sys.media` (the kernel's VFS);
//! with no backend attached the tiles are clearly-labelled demo art. Camera capture goes through the permission registry
//! and the Sensor Kill Switches like every other app (the kernel owns the real camera).
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::apps::files::fmt_size;
use crate::apps::misc::title_bar;
use crate::apps::sensor::SensorUse;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::media::{DecodeOpts, MediaError, Picture};
use crate::registry::Perm;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::vfs::Vfs;
use crate::wallpaper;

const TW: i32 = 240;
const TH: i32 = 180;
const SLIDE_SECS: f32 = 3.5;

enum Thumb { Pending, Ready(Canvas), Demo(Canvas), Failed(&'static str) }
struct Item { name: String, path: String, size: u64, date: &'static str, thumb: Thumb, dims: (u32, u32), fmt: &'static str, animated: bool }

struct Viewer {
    idx: usize,
    pic: Option<Picture>,
    err: Option<&'static str>,
    demo: bool,
    /// frames to wait before decoding, so the "loading" frame is shown first
    wait: u8,
    ang: Spring,
    rot: i32,
    mirror: bool,
    z: Spring,
    px: Spring,
    py: Spring,
    fade: Spring,
    drag: Option<Pt>,
    frame: usize,
    gif_t: f32,
    info: Spring,
    info_on: bool,
    idle: f32,
    tb: Spring,
    last_mouse: Pt,
    ss: bool,
    ss_t: f32,
    /// the last fully-rendered picture area (kept while nothing moves, so the toolbar's fade costs a memcpy, not 400k bilinear samples)
    cache: Option<([u32; 8], Vec<u32>)>,
}

impl Viewer {
    fn new(idx: usize) -> Viewer {
        Viewer { idx, pic: None, err: None, demo: false, wait: 2, ang: Spring::new(0.0, 0.32, 0.85), rot: 0, mirror: false, z: Spring::new(1.0, 0.28, 0.9), px: Spring::new(0.0, 0.28, 0.9), py: Spring::new(0.0, 0.28, 0.9),
            fade: Spring::new(0.0, 0.3, 1.0), drag: None, frame: 0, gif_t: 0.0, info: Spring::new(0.0, 0.3, 0.88), info_on: false, idle: 0.0, tb: Spring::new(1.0, 0.25, 1.0), last_mouse: Pt::new(-1.0, -1.0), ss: false, ss_t: 0.0, cache: None }
    }
    fn busy(&self) -> bool {
        self.pic.is_none() && self.err.is_none() || !self.ang.settled() || !self.z.settled() || !self.px.settled() || !self.py.settled() || !self.fade.settled() || !self.info.settled() || !self.tb.settled()
            || self.ss || self.drag.is_some() || self.pic.as_ref().map_or(false, |p| p.animated()) || self.idle < 3.0
    }
}

pub struct Photos {
    folder: String,
    items: Vec<Item>,
    fs_rev: u32,
    scroll: Scroll,
    v: Option<Viewer>,
    op: Spring,
    su: SensorUse,
    shots: u32,
}

impl Photos {
    pub fn new() -> Photos { Photos { folder: String::from("Pictures"), items: Vec::new(), fs_rev: u32::MAX, scroll: Scroll::default(), v: None, op: Spring::new(0.0, 0.34, 0.85), su: SensorUse::new(), shots: 0 } }

    fn refresh(&mut self, fs: &Vfs) {
        let parts = Vfs::parts(&self.folder);
        let mut old: Vec<Item> = core::mem::take(&mut self.items);
        let node = fs.node(&parts);
        for n in node.children.iter().filter(|n| n.kind == FileKind::Image) {
            let path = format!("{}/{}", self.folder, n.name);
            if let Some(i) = old.iter().position(|o| o.path == path) { let mut it = old.swap_remove(i); it.size = n.size; it.date = n.date; self.items.push(it); }
            else { self.items.push(Item { name: n.name.clone(), path, size: n.size, date: n.date, thumb: Thumb::Pending, dims: (0, 0), fmt: "", animated: false }); }
        }
        self.items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    }

    /// Open `path` in the viewer (switching the library to its folder).
    fn open_path(&mut self, cx: &mut Ctx, path: &str) {
        let parts = Vfs::parts(path);
        let folder = parts[..parts.len().saturating_sub(1)].join("/");
        if folder != self.folder { self.folder = folder; self.items.clear(); self.fs_rev = u32::MAX; self.scroll = Scroll::default(); }
        if self.fs_rev != cx.sys.fs.rev { self.refresh(&cx.sys.fs); self.fs_rev = cx.sys.fs.rev; }
        if let Some(i) = self.items.iter().position(|it| it.path == path) { self.goto(i); }
    }
    fn goto(&mut self, i: usize) {
        let mut v = Viewer::new(i);
        if let Some(old) = self.v.take() { v.info_on = old.info_on; v.info.snap(if old.info_on { 1.0 } else { 0.0 }); v.ss = old.ss; }
        self.v = Some(v);
        self.op.set(1.0);
    }

    /// Decode one library thumbnail (at most one per frame: JPEG thumbnails take ~40 ms for a 12-megapixel photo).
    fn load_thumb(&mut self, cx: &mut Ctx) {
        let Some(i) = self.items.iter().position(|t| matches!(t.thumb, Thumb::Pending)) else { return };
        let media = cx.sys.media.clone();
        let path = self.items[i].path.clone();
        match media.load_picture(&path, &DecodeOpts::thumb()) {
            Ok(p) => { let c = cover(&oriented(&p, 0), TW, TH); let it = &mut self.items[i]; it.dims = (p.src_w, p.src_h); it.fmt = p.format; it.animated = p.animated(); it.thumb = Thumb::Ready(c); }
            Err(MediaError::Unreadable) if !media.attached() => { let it = &mut self.items[i]; it.thumb = Thumb::Demo(demo_canvas(i, TW, TH)); it.fmt = "Demo"; }
            Err(e) => { self.items[i].thumb = Thumb::Failed(e.text()); }
        }
    }

    fn load_full(&mut self, cx: &mut Ctx) {
        let Some(v) = self.v.as_mut() else { return };
        let Some(it) = self.items.get(v.idx) else { return };
        let media = cx.sys.media.clone();
        let opts = DecodeOpts { max_dim: [1280, 2048, 2560][(cx.sys.mem_tier as usize).min(2)], ..DecodeOpts::view() };
        match media.load_picture(&it.path, &opts) {
            Ok(p) => { v.pic = Some(p); }
            Err(MediaError::Unreadable) if !media.attached() => { v.demo = true; v.pic = Some(demo_picture(v.idx)); }
            Err(e) => { v.err = Some(e.text()); }
        }
        if let Some(p) = v.pic.as_ref() {
            let (r, m) = exif_transform(p.orientation);
            v.rot = r; v.mirror = m; v.ang.snap(r as f32);
            v.z.snap(1.0); v.px.snap(0.0); v.py.snap(0.0);
            v.fade.snap(0.0); v.fade.set(1.0);
            // keep the library's numbers honest: the file's real size/format
            if let Some(t) = self.items.get_mut(v.idx) { t.dims = (p.src_w, p.src_h); t.fmt = p.format; t.animated = p.animated(); }
        }
    }
}

/// EXIF orientation → (quarter turns clockwise, mirrored first)
fn exif_transform(o: u8) -> (i32, bool) { match o { 2 => (0, true), 3 => (2, false), 4 => (2, true), 5 => (3, true), 6 => (1, false), 7 => (1, true), 8 => (3, false), _ => (0, false) } }

/// The frame as an opaque canvas with EXIF orientation applied (used for thumbnails).
fn oriented(p: &Picture, frame: usize) -> Canvas {
    let (r, m) = exif_transform(p.orientation);
    let (w, h) = (p.w as i32, p.h as i32);
    let (ow, oh) = if r % 2 == 1 { (h, w) } else { (w, h) };
    let mut c = Canvas::new(ow, oh);
    let px = &p.frames[frame.min(p.frames.len() - 1)].px;
    for y in 0..oh { for x in 0..ow {
        // inverse of (mirror, then rotate clockwise r quarter turns)
        let (mut sx, mut sy) = match r { 0 => (x, y), 1 => (y, oh - 1 - x), 2 => (ow - 1 - x, oh - 1 - y), _ => (ow - 1 - y, x) };
        if m { sx = (if r % 2 == 1 { h } else { w }) - 1 - sx; }
        let (sx, sy) = (sx.clamp(0, w - 1), sy.clamp(0, h - 1));
        let s = px[(sy * w + sx) as usize];
        let a = (s >> 24) as u32;
        let chk = if ((x >> 3) + (y >> 3)) & 1 == 0 { 0x2A } else { 0x36 } as u32;
        let mix = |c: u32| (c * a + chk * (255 - a)) / 255;
        c.px[(y * ow + x) as usize] = (mix((s >> 16) & 255) << 16) | (mix((s >> 8) & 255) << 8) | mix(s & 255);
    } }
    c
}

/// Cover-crop a canvas into `tw`×`th` (bilinear).
fn cover(src: &Canvas, tw: i32, th: i32) -> Canvas {
    let mut out = Canvas::new(tw, th);
    let sc = (tw as f32 / src.w as f32).max(th as f32 / src.h as f32);
    let (ox, oy) = ((src.w as f32 * sc - tw as f32) * 0.5, (src.h as f32 * sc - th as f32) * 0.5);
    for y in 0..th { for x in 0..tw {
        let (u, v) = ((x as f32 + ox + 0.5) / sc - 0.5, (y as f32 + oy + 0.5) / sc - 0.5);
        let (u0, v0) = (floor(u).max(0.0), floor(v).max(0.0));
        let (fx, fy) = (saturate(u - u0), saturate(v - v0));
        let (x0, y0) = ((u0 as i32).min(src.w - 1), (v0 as i32).min(src.h - 1));
        let (x1, y1) = ((x0 + 1).min(src.w - 1), (y0 + 1).min(src.h - 1));
        let g = |xx: i32, yy: i32| src.px[(yy * src.w + xx) as usize];
        let mut res = 0u32;
        for sh in [16u32, 8, 0] {
            let c = |p: u32| ((p >> sh) & 255) as f32;
            let top = lerp(c(g(x0, y0)), c(g(x1, y0)), fx); let bot = lerp(c(g(x0, y1)), c(g(x1, y1)), fx);
            res |= (lerp(top, bot, fy) as u32).min(255) << sh;
        }
        out.px[(y * tw + x) as usize] = res;
    } }
    out
}

fn demo_canvas(i: usize, w: i32, h: i32) -> Canvas {
    let mut cv = Canvas::new(w, h); wallpaper::paint(&mut cv, i % 5);
    if i >= 5 { for p in cv.px.iter_mut() { let c = Color::from_pix(*p); *p = Color::rgb(c.b, c.r, c.g).pix(); } }
    cv
}
fn demo_picture(i: usize) -> Picture {
    let cv = demo_canvas(i, 960, 720);
    Picture { w: 960, h: 720, src_w: 960, src_h: 720, frames: alloc::vec![crate::media::Frame { px: cv.px.iter().map(|p| 0xFF000000 | p).collect(), delay_ms: 0 }], orientation: 1, format: "Demo", has_alpha: false }
}

#[inline] fn rot_cw(x: f32, y: f32, c: f32, s: f32) -> (f32, f32) { (x * c - y * s, x * s + y * c) }

/// Paint a picture frame with an arbitrary (animated) zoom / rotation / mirror, bilinear (4-tap supersampled when shrinking).
fn draw_picture(cx: &mut Ctx, view: Rect, px: &[u32], w: usize, h: usize, alpha: bool, ctr: Pt, scale: f32, ang: f32, mirror: bool, opacity: f32) {
    if opacity <= 0.0 || scale <= 0.0 { return; }
    let (c, s) = (cos(ang), sin(ang));
    let (ex, ey) = ((w as f32 * fabs(c) + h as f32 * fabs(s)) * scale * 0.5, (w as f32 * fabs(s) + h as f32 * fabs(c)) * scale * 0.5);
    let want = Rect::new(ctr.x - ex, ctr.y - ey, ex * 2.0, ey * 2.0).intersect(&view);
    if want.is_empty() { return; }
    let bb = IRect::from_rect_outer(&want).intersect(&cx.cv.clip());
    if bb.is_empty() { return; }
    let cw = cx.cv.w as usize;
    let (wf, hf) = (w as f32, h as f32);
    let ss = scale < 0.75;
    let off = if ss { 0.25 / scale } else { 0.0 };
    let op = (saturate(opacity) * 256.0) as u32;
    let sample = |u: f32, v: f32| -> [f32; 4] {
        let (u, v) = (u - 0.5, v - 0.5);
        let (u0, v0) = (floor(u), floor(v)); let (fx, fy) = (u - u0, v - v0);
        let cl = |a: f32, m: usize| -> usize { if a < 0.0 { 0 } else { (a as usize).min(m - 1) } };
        let (x0, y0, x1, y1) = (cl(u0, w), cl(v0, h), cl(u0 + 1.0, w), cl(v0 + 1.0, h));
        let (p00, p10, p01, p11) = (px[y0 * w + x0], px[y0 * w + x1], px[y1 * w + x0], px[y1 * w + x1]);
        let mut o = [0.0f32; 4];
        for (k, sh) in [24u32, 16, 8, 0].iter().enumerate() {
            let g = |p: u32| ((p >> sh) & 255) as f32;
            o[k] = lerp(lerp(g(p00), g(p10), fx), lerp(g(p01), g(p11), fx), fy);
        }
        o
    };
    for y in bb.y0..bb.y1 {
        for x in bb.x0..bb.x1 {
            let (dx, dy) = ((x as f32 + 0.5 - ctr.x) / scale, (y as f32 + 0.5 - ctr.y) / scale);
            let (mut ux, uy) = rot_cw(dx, dy, c, -s);
            if mirror { ux = -ux; }
            let (u, v) = (ux + wf * 0.5, uy + hf * 0.5);
            if u < 0.0 || v < 0.0 || u >= wf || v >= hf { continue; }
            let p = if ss {
                let (a, b, cc, d) = (sample(u - off, v - off), sample(u + off, v - off), sample(u - off, v + off), sample(u + off, v + off));
                [(a[0] + b[0] + cc[0] + d[0]) * 0.25, (a[1] + b[1] + cc[1] + d[1]) * 0.25, (a[2] + b[2] + cc[2] + d[2]) * 0.25, (a[3] + b[3] + cc[3] + d[3]) * 0.25]
            } else { sample(u, v) };
            let (mut r, mut g, mut b) = (p[1], p[2], p[3]);
            if alpha {
                let a = p[0] / 255.0; let chk = if ((x >> 3) + (y >> 3)) & 1 == 0 { 0x2A as f32 } else { 0x36 as f32 };
                r = r * a + chk * (1.0 - a); g = g * a + chk * (1.0 - a); b = b * a + chk * (1.0 - a);
            }
            let i = y as usize * cw + x as usize;
            let dst = cx.cv.px[i];
            let m = |new: f32, old: u32| -> u32 { ((new as u32).min(255) * op + old * (256 - op)) >> 8 };
            cx.cv.px[i] = (m(r, (dst >> 16) & 255) << 16) | (m(g, (dst >> 8) & 255) << 8) | m(b, dst & 255);
        }
    }
}

pub(crate) fn tool_btn(cx: &mut Ctx, id: &str, r: Rect, ic: Icon, on: bool, enabled: bool, a: f32) -> bool {
    let h = cx.hit(id_of(id), r);
    let hv = cx.anim(id2(id_of(id), 0x51), if h.hovered && enabled { 1.0 } else { 0.0 });
    let pr = cx.anim(id2(id_of(id), 0x52), if h.pressed && enabled { 1.0 } else { 0.0 });
    if on || hv > 0.01 { cx.cv.fill_circle(r.cx(), r.cy(), r.w * 0.5 * (1.0 - 0.06 * pr), Color::rgba(255, 255, 255, ((if on { 46.0 } else { 0.0 }) + 38.0 * hv + 22.0 * pr) as u8).fade(a)); }
    let c = if enabled { Color::rgba(255, 255, 255, 235) } else { Color::rgba(255, 255, 255, 90) }.fade(a);
    draw_icon(cx.cv, ic, r.inset(r.w * 0.24), c);
    h.clicked && enabled && a > 0.3
}


/// The dark glass top bar shared by the viewer and the player. Returns the x where app content may start on the left
/// (traffic-light captions sit there) and puts a soft capsule behind right-hand caption buttons so they stay visible on the dark bar.
pub(crate) fn dark_bar(cx: &mut Ctx, w: f32) -> f32 {
    let mut st = cx.th.glass(GlassKind::Toolbar, 0.0); st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0; st.tint = Color::rgba(14, 14, 20, 150);
    cx.glass_style(Rect::new(0.0, 0.0, w, 54.0), &st);
    cx.cv.fill_rect(Rect::new(0.0, 53.0, w, 1.0), Color::rgba(255, 255, 255, 22));
    let style = cx.sys.shell.caption;
    let r = crate::wm::caption_rects(style, w);
    if crate::wm::caption_on_right(style) {
        let x0 = r.iter().map(|q| q.x).fold(f32::MAX, f32::min) - 6.0; let x1 = r.iter().map(|q| q.right()).fold(0.0, f32::max) + 6.0;
        cx.cv.fill_rrect(Rect::new(x0, 8.0, x1 - x0, 32.0), 16.0, Color::rgba(255, 255, 255, 34));
        12.0
    } else { 86.0 }
}

fn orient_name(o: u8) -> &'static str { match o { 2 => "Mirrored", 3 => "Rotated 180°", 4 => "Flipped", 5 => "Transposed", 6 => "Rotated 90° clockwise", 7 => "Transversed", 8 => "Rotated 90° counter-clockwise", _ => "Upright" } }

impl App for Photos {
    fn animating(&self) -> bool {
        !self.op.settled() || self.scroll.moving() || self.su.active() || self.items.iter().any(|t| matches!(t.thumb, Thumb::Pending)) || self.v.as_ref().map_or(false, |v| v.busy())
    }
    fn kind(&self) -> AppKind { AppKind::Photos }
    fn default_size(&self) -> (f32, f32) { (860.0, 580.0) }
    fn min_size(&self) -> (f32, f32) { (520.0, 360.0) }

    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let dt = cx.io.dt;
        cx.cv.fill_rect(area, th.content_bg());
        self.su.tick(cx, AppKind::Photos);
        if let Some(p) = cx.sys.media_request.take() { self.open_path(cx, &p); }
        if self.fs_rev != cx.sys.fs.rev { self.refresh(&cx.sys.fs); self.fs_rev = cx.sys.fs.rev; if let Some(v) = self.v.as_ref() { if v.idx >= self.items.len() { self.v = None; self.op.set(0.0); } } }
        self.load_thumb(cx);

        // ───── library grid ─────
        let viewing = self.v.is_some();
        let cols = ((area.w - 24.0) / 190.0).max(2.0) as usize;
        let cw = (area.w - 8.0) / cols as f32;
        let n = self.items.len();
        let rows = (n + cols - 1) / cols;
        self.scroll.update(cx.io, cx.hover(area) && !viewing, 64.0 + rows as f32 * cw * 0.75 - area.h);
        cx.cv.push_clip(area);
        let mut clicked: Option<usize> = None;
        for i in 0..n {
            let (c, r) = (i % cols, i / cols);
            let rect = Rect::new(4.0 + c as f32 * cw, 62.0 + r as f32 * cw * 0.75 - self.scroll.y, cw - 4.0, cw * 0.75 - 4.0);
            if rect.bottom() < 54.0 || rect.y > area.h { continue; }
            let h = cx.hit(id_of(&format!("ph{}", i)), rect);
            let hv = cx.anim(id2(i as u32, 0xC1), if h.hovered && !viewing { 1.0 } else { 0.0 });
            let it = &self.items[i];
            match &it.thumb {
                Thumb::Ready(cv) | Thumb::Demo(cv) => cx.cv.blit_scaled(cv, rect.inset(-hv * 2.0), 6.0, 1.0),
                Thumb::Pending => { cx.cv.fill_rrect(rect, 6.0, Color::rgba(128, 128, 140, 40)); let ph = fract(cx.io.time * 0.9 + i as f32 * 0.13); cx.cv.fill_rrect(Rect::new(rect.x + rect.w * ph - 30.0, rect.y, 60.0, rect.h).intersect(&rect), 6.0, Color::rgba(255, 255, 255, 18)); }
                Thumb::Failed(msg) => {
                    cx.cv.fill_rrect(rect, 6.0, Color::rgba(128, 128, 140, 46));
                    draw_icon(cx.cv, Icon::Photo, Rect::new(rect.cx() - 14.0, rect.cy() - 28.0, 28.0, 28.0), th.label3());
                    let lines = cx.fonts.wrap(msg, 10.5, Weight::Regular, rect.w - 20.0);
                    let mut y = rect.cy() + 14.0; for l in lines.iter().take(3) { cx.text_in(Rect::new(rect.x, y - 10.0, rect.w, 14.0), l, 10.5, Weight::Regular, th.label2(), Align::Center); y += 13.0; }
                }
            }
            // caption + badges
            if hv > 0.01 { let g = Rect::new(rect.x, rect.bottom() - 34.0, rect.w, 34.0); cx.cv.fill_rrect(g, 6.0, Paint::VGrad { y0: g.y, y1: g.bottom(), c0: Color::rgba(0, 0, 0, 0), c1: Color::rgba(0, 0, 0, (150.0 * hv) as u8) }); cx.text_in(Rect::new(rect.x + 8.0, rect.bottom() - 24.0, rect.w - 16.0, 16.0), &it.name, 11.5, Weight::Medium, Color::WHITE.fade(hv), Align::Left); }
            let tag = if it.animated { "GIF" } else if matches!(it.thumb, Thumb::Demo(_)) { "demo" } else { "" };
            if !tag.is_empty() { let tw = cx.measure(tag, 9.5, Weight::Semibold) + 12.0; let b = Rect::new(rect.x + 6.0, rect.y + 6.0, tw, 16.0); cx.cv.fill_rrect(b, 8.0, Color::rgba(0, 0, 0, 120)); cx.text_in(b, tag, 9.5, Weight::Semibold, Color::WHITE, Align::Center); }
            if h.clicked && !viewing { clicked = Some(i); }
        }
        if n == 0 { cx.text_in(Rect::new(0.0, area.h * 0.5 - 20.0, area.w, 20.0), "No photos in this folder", 14.0, Weight::Medium, th.label2(), Align::Center); }
        cx.cv.pop_clip();
        self.scroll.keys(cx.io, area.h - 60.0);
        self.scroll.bar(cx, "photoscroll", Rect::new(0.0, 56.0, area.w - 1.0, area.h - 62.0));
        if let Some(i) = clicked { self.goto(i); }
        self.op.update(dt);

        // ───── viewer ─────
        let mut close = false;
        if self.v.is_some() {
            // deferred decode (so a "loading" frame is on screen first)
            let need = { let v = self.v.as_mut().unwrap(); if v.pic.is_none() && v.err.is_none() { if v.wait > 0 { v.wait -= 1; false } else { true } } else { false } };
            if need { self.load_full(cx); }
            close = self.draw_viewer(cx, area);
        }
        if close { self.v = None; self.op.snap(0.0); }
        let title: String = match self.v.as_ref().and_then(|v| self.items.get(v.idx)) { Some(it) => format!("{} — {}", it.name, self.folder), None => if self.shots > 0 { format!("Photos — {} · camera session", self.folder) } else { format!("Photos — {}", self.folder) } };
        if !viewing || close { title_bar(cx, area, &title); }

        // ───── camera: through the permission registry and Sensor Kill Switches like every other app ─────
        if self.v.is_none() {
            let cam = Rect::new(area.w - 172.0, 11.0, 32.0, 32.0);
            if cx.glass_icon_button("ph_cam", cam, Icon::Camera, true) { if self.su.using(Perm::Camera) { self.su.stop(cx, AppKind::Photos); } else { self.su.start(cx, AppKind::Photos, Perm::Camera); } }
            if self.su.using(Perm::Camera) { cx.cv.fill_circle(cam.right() - 4.0, cam.y + 4.0, 4.0, Color::hex(0x30D158)); }
            let sh = self.su.strip(cx, AppKind::Photos, Rect::new(0.0, 54.0, area.w, 36.0));
            if self.su.using(Perm::Camera) {
                let vf = Rect::new(area.cx() - 190.0, 54.0 + sh + 16.0, 380.0, (area.h - 54.0 - sh - 110.0).clamp(140.0, 285.0));
                cx.cv.fill_rrect(vf, 16.0, Color::rgb(14, 16, 24));
                let ph = self.su.t * 0.8;
                cx.cv.fill_rrect(vf.inset(2.0), 14.0, Paint::Linear { p0: Pt::new(vf.x + vf.w * (0.5 + 0.5 * sin(ph)), vf.y), p1: Pt::new(vf.right(), vf.bottom()), c0: Color::rgb(36, 52, 88), c1: Color::rgb(18, 22, 40) });
                cx.text_in(Rect::new(vf.x, vf.cy() - 10.0, vf.w, 20.0), "Camera preview — demo frame", 12.0, Weight::Medium, Color::rgba(255, 255, 255, 150), Align::Center);
                let sr = Rect::new(area.cx() - 22.0, vf.bottom() + 14.0, 44.0, 44.0);
                let h = cx.hit(id_of("ph_shutter"), sr);
                cx.cv.fill_circle(sr.cx(), sr.cy(), 22.0, Color::WHITE.fade(0.9)); cx.cv.ring(sr.cx(), sr.cy(), 22.0, 2.0, Color::rgba(0, 0, 0, 90));
                if h.hovered { cx.cv.fill_circle(sr.cx(), sr.cy(), 18.0, Color::rgba(0, 0, 0, 24)); }
                if h.clicked { self.shots += 1; cx.cmds.push(Cmd::Toast(format!("Shutter pressed — demo only, no photo is saved ({})", self.shots))); }
            }
        }
    }
}

impl Photos {
    /// Draws the viewer over the library; returns true when it should close.
    fn draw_viewer(&mut self, cx: &mut Ctx, area: Rect) -> bool {
        let dt = cx.io.dt;
        let n = self.items.len();
        let mut close = false;
        let mut nav: i32 = 0;
        let mut v = self.v.take().unwrap();
        let mouse = cx.io.mouse;
        let fr = area.w; let _ = fr;
        // backdrop
        let t = saturate(self.op.x);
        cx.cv.fill_rect(area, Color::rgba(8, 8, 11, (t * 255.0) as u8));
        let view = Rect::new(0.0, 54.0, area.w, area.h - 54.0);
        let info_w = 262.0;
        let pill_w = (area.w - 24.0).min(560.0);
        let pill = Rect::new(area.cx() - pill_w * 0.5, area.h - 70.0, pill_w, 50.0);
        let info_r = Rect::new(area.w - info_w - 14.0 + (1.0 - v.info.x.clamp(0.0, 1.0)) * 30.0, 66.0, info_w, 258.0);

        // ── idle tracking → toolbar auto-hide ──
        let moved = (mouse.x - v.last_mouse.x).abs() + (mouse.y - v.last_mouse.y).abs() > 0.5;
        v.last_mouse = mouse;
        if moved || cx.io.pressed || !cx.io.keys.is_empty() || cx.io.wheel.y != 0.0 || v.pic.is_none() { v.idle = 0.0; } else { v.idle += dt; }
        v.tb.set(if v.idle < 2.8 || pill.contains(mouse.x, mouse.y) { 1.0 } else { 0.0 });
        v.tb.update(dt);
        let ta = saturate(v.tb.x);

        // ── geometry of the current picture ──
        let (pw, ph, alpha) = match v.pic.as_ref() { Some(p) => (p.w as f32, p.h as f32, p.has_alpha), None => (0.0, 0.0, false) };
        let rot_t = v.ang.target;
        let odd = ((round(rot_t) as i32) % 2 + 2) % 2 == 1;
        let (dw, dh) = if odd { (ph, pw) } else { (pw, ph) };
        // "fit" is measured against the *source* size so a downscaled decode still shows 100% = real pixels
        let (sw, sh) = v.pic.as_ref().map_or((1.0, 1.0), |p| (p.src_w as f32 / p.w.max(1) as f32, p.src_h as f32 / p.h.max(1) as f32));
        let fit = if dw > 0.0 { (view.w / dw).min(view.h / dh).min(2.0) } else { 1.0 };
        let scale = fit * v.z.x;
        let sw = sw.max(1.0);
        let actual = sw;   // screen pixels per decoded pixel at "100%" (one screen pixel per *source* pixel)
        let _ = sh;

        // ── input: keys ──
        if cx.io.focused {
            let keys = cx.io.keys.clone();
            for k in keys {
                match k.key {
                    Key::Escape => { if v.info_on { v.info_on = false; } else { close = true; } }
                    Key::Left => nav = -1, Key::Right => nav = 1,
                    Key::Space => v.ss = !v.ss,
                    Key::Char if !k.ctrl && !k.alt => match k.ch {
                        '+' | '=' => zoom_by(&mut v, 1.35, Pt::new(0.0, 0.0), fit),
                        '-' | '_' => zoom_by(&mut v, 1.0 / 1.35, Pt::new(0.0, 0.0), fit),
                        '0' => { v.z.set(1.0); v.px.set(0.0); v.py.set(0.0); }
                        '1' => { v.z.set((actual / fit.max(0.0001)).clamp(0.25, 64.0)); }
                        'r' | 'R' => { if k.shift || k.ch == 'R' { v.rot -= 1; } else { v.rot += 1; } v.ang.set(v.rot as f32); }
                        'l' | 'L' => { v.rot -= 1; v.ang.set(v.rot as f32); }
                        'i' | 'I' => v.info_on = !v.info_on,
                        _ => {}
                    },
                    _ => {}
                }
            }
        }

        // ── input: wheel zoom (anchored at the cursor), drag to pan, double-click toggles fit / 100% ──
        let over_ui = pill.contains(mouse.x, mouse.y) && ta > 0.3 || (v.info.x > 0.05 && info_r.contains(mouse.x, mouse.y)) || mouse.y < 54.0;
        let in_view = view.contains(mouse.x, mouse.y) && !over_ui && cx.io.hot;
        if in_view && cx.io.wheel.y != 0.0 && v.pic.is_some() {
            let anchor = Pt::new(mouse.x - view.cx(), mouse.y - view.cy());
            zoom_by(&mut v, exp(-cx.io.wheel.y * 0.0025), anchor, fit);
        }
        if in_view && cx.io.pressed && v.pic.is_some() {
            if cx.io.click_count >= 2 {
                if v.z.target > 1.05 { v.z.set(1.0); v.px.set(0.0); v.py.set(0.0); } else { v.z.set((actual / fit.max(0.0001)).max(2.0).clamp(0.25, 64.0)); let a = Pt::new(mouse.x - view.cx(), mouse.y - view.cy()); v.px.set(-a.x * (v.z.target - 1.0)); v.py.set(-a.y * (v.z.target - 1.0)); }
            } else { v.drag = Some(mouse); }
        }
        if let Some(last) = v.drag {
            if cx.io.down { let d = Pt::new(mouse.x - last.x, mouse.y - last.y); let (nx, ny) = (v.px.target + d.x, v.py.target + d.y); v.px.snap(nx); v.py.snap(ny); v.drag = Some(mouse); } else { v.drag = None; }
        }
        // keep the picture reachable
        {
            let zt = fit * v.z.target;
            let (lx, ly) = (((dw * zt - view.w) * 0.5).max(0.0) + 60.0, ((dh * zt - view.h) * 0.5).max(0.0) + 60.0);
            if v.z.target <= 1.0 + 1e-3 && v.drag.is_none() { v.px.set(0.0); v.py.set(0.0); }
            let (cxp, cyp) = (v.px.target.clamp(-lx, lx), v.py.target.clamp(-ly, ly));
            if cxp != v.px.target { v.px.set(cxp); } if cyp != v.py.target { v.py.set(cyp); }
        }
        for s in [&mut v.z, &mut v.px, &mut v.py, &mut v.ang, &mut v.fade, &mut v.info] { s.update(dt); }
        v.info.set(if v.info_on { 1.0 } else { 0.0 });

        // ── animation / slideshow clocks ──
        if let Some(p) = v.pic.as_ref() {
            if p.animated() { v.gif_t += dt * 1000.0; let d = p.frames[v.frame].delay_ms.max(20) as f32; if v.gif_t >= d { v.gif_t -= d; v.frame = (v.frame + 1) % p.frames.len(); } }
            if v.ss && n > 1 { v.ss_t += dt; if v.ss_t >= SLIDE_SECS { v.ss_t = 0.0; nav = 1; } } else if !v.ss { v.ss_t = 0.0; }
        }

        // ── the picture ──
        let ctr = Pt::new(view.cx() + v.px.x, view.cy() + v.py.x);
        cx.cv.push_clip(view);
        if let Some(p) = v.pic.as_ref() {
            let fi = v.frame.min(p.frames.len() - 1);
            let sc = scale;
            let key = [view.w.to_bits(), view.h.to_bits(), sc.to_bits(), ctr.x.to_bits(), ctr.y.to_bits(), v.ang.x.to_bits(), v.mirror as u32, fi as u32];
            let bb = IRect::from_rect_outer(&view).intersect(&cx.cv.clip());
            let (bw, bh) = ((bb.x1 - bb.x0).max(0) as usize, (bb.y1 - bb.y0).max(0) as usize);
            let steady = v.fade.x >= 0.999 && t >= 0.999 && bw > 0 && bh > 0;
            let hit = steady && v.cache.as_ref().map_or(false, |(k, b)| *k == key && b.len() == bw * bh);
            if hit {
                let cw = cx.cv.w as usize; let b = &v.cache.as_ref().unwrap().1;
                for y in 0..bh { let o = (bb.y0 as usize + y) * cw + bb.x0 as usize; cx.cv.px[o..o + bw].copy_from_slice(&b[y * bw..(y + 1) * bw]); }
            } else {
                draw_picture(cx, view, &p.frames[fi].px, p.w as usize, p.h as usize, alpha, ctr, sc, v.ang.x * (PI * 0.5), v.mirror, saturate(v.fade.x) * t);
                if steady {
                    let cw = cx.cv.w as usize;
                    let mut buf = match v.cache.take() { Some((_, b)) => b, None => Vec::new() };
                    buf.clear(); buf.reserve(bw * bh);
                    for y in 0..bh { let o = (bb.y0 as usize + y) * cw + bb.x0 as usize; buf.extend_from_slice(&cx.cv.px[o..o + bw]); }
                    v.cache = Some((key, buf));
                } else { v.cache = None; }
            }
        } else if let Some(msg) = v.err {
            draw_icon(cx.cv, Icon::Photo, Rect::new(view.cx() - 22.0, view.cy() - 50.0, 44.0, 44.0), Color::rgba(255, 255, 255, 120));
            cx.text_in(Rect::new(view.x, view.cy() + 4.0, view.w, 20.0), "This photo can't be shown", 15.0, Weight::Semibold, Color::WHITE, Align::Center);
            let lines = cx.fonts.wrap(msg, 12.5, Weight::Regular, (view.w - 80.0).min(420.0));
            let mut y = view.cy() + 30.0; for l in lines.iter().take(3) { cx.text_in(Rect::new(view.x, y - 12.0, view.w, 16.0), l, 12.5, Weight::Regular, Color::rgba(255, 255, 255, 160), Align::Center); y += 16.0; }
        } else {
            // loading: show the library thumbnail enlarged, plus a spinner
            if let Some(Thumb::Ready(c)) | Some(Thumb::Demo(c)) = self.items.get(v.idx).map(|i| &i.thumb) {
                let sc = (view.w / c.w as f32).min(view.h / c.h as f32).min(3.0) * 0.9;
                let (w, h) = (c.w as f32 * sc, c.h as f32 * sc);
                cx.cv.blit_scaled(c, Rect::new(view.cx() - w * 0.5, view.cy() - h * 0.5, w, h), 4.0, 0.55);
            }
            let a = cx.io.time * 5.0; cx.cv.arc(view.cx(), view.cy(), 14.0, a, a + 4.2, 2.6, Color::rgba(255, 255, 255, 210));
        }
        cx.cv.pop_clip();
        if v.demo { cx.text_in(Rect::new(0.0, area.h - 94.0 - 14.0 * (1.0 - ta), area.w, 16.0), "Demo image — no media backend attached", 11.0, Weight::Medium, Color::rgba(255, 255, 255, 120), Align::Center); }

        // ── top bar: back + name ──
        {
            let lx = dark_bar(cx, area.w);
            let b = Rect::new(lx, 11.0, 96.0, 32.0);
            let h = cx.hit(id_of("pv_back"), b);
            cx.cv.fill_rrect(b, 16.0, Color::rgba(255, 255, 255, if h.hovered { 40 } else { 22 }));
            draw_icon(cx.cv, Icon::ChevL, Rect::new(b.x + 8.0, b.y + 7.0, 18.0, 18.0), Color::WHITE);
            cx.text_in(Rect::new(b.x + 26.0, b.y, b.w - 30.0, b.h), "Library", 12.5, Weight::Medium, Color::WHITE, Align::Left);
            if h.clicked { close = true; }
            if let Some(it) = self.items.get(v.idx) {
                let name = it.name.clone();
                let tr = Rect::new(lx + 108.0, 8.0, (area.w - lx - 108.0 - 130.0).max(40.0), 20.0);
                cx.text_in(tr, &name, 13.5, Weight::Semibold, Color::WHITE, Align::Center);
                cx.text_in(Rect::new(tr.x, 27.0, tr.w, 16.0), &format!("{} of {}", v.idx + 1, n), 11.0, Weight::Regular, Color::rgba(255, 255, 255, 150), Align::Center);
            }
        }

        // ── floating clear-glass toolbar ──
        if ta > 0.01 {
            let a = ta;
            let mut st = cx.th.glass(GlassKind::Clear, 25.0); st.tint.a = (st.tint.a as f32 * a) as u8; st.tint = Color::rgba(st.tint.r / 2, st.tint.g / 2, st.tint.b / 2 + 6, st.tint.a.max((70.0 * a) as u8));
            cx.cv.shadow_rrect(pill.offset(0.0, 8.0), 25.0, 18.0, Color::rgba(0, 0, 0, (90.0 * a) as u8), false);
            cx.glass_style(pill, &st);
            let bw = 36.0;
            let mut x = pill.x + 10.0;
            let y = pill.y + (pill.h - bw) * 0.5;
            let has = v.pic.is_some();
            let wide = pill.w > 500.0;
            if tool_btn(cx, "pv_prev", Rect::new(x, y, bw, bw), Icon::ChevL, false, n > 1, a) { nav = -1; } x += bw + 2.0;
            if tool_btn(cx, "pv_next", Rect::new(x, y, bw, bw), Icon::ChevR, false, n > 1, a) { nav = 1; } x += bw + 8.0;
            cx.cv.fill_rect(Rect::new(x - 4.0, y + 8.0, 1.0, bw - 16.0), Color::rgba(255, 255, 255, (60.0 * a) as u8)); x += 4.0;
            if tool_btn(cx, "pv_zo", Rect::new(x, y, bw, bw), Icon::ZoomOut, false, has, a) { zoom_by(&mut v, 1.0 / 1.35, Pt::new(0.0, 0.0), fit); } x += bw;
            let pct = format!("{}%", round(scale / sw * 100.0) as i32);
            let zr = Rect::new(x, y, 54.0, bw);
            let zh = cx.hit(id_of("pv_zl"), zr);
            cx.text_in(zr, &pct, 12.0, Weight::Semibold, Color::WHITE.fade(a), Align::Center);
            if zh.clicked && has { if v.z.target > 1.05 || v.z.target < 0.95 { v.z.set(1.0); v.px.set(0.0); v.py.set(0.0); } else { v.z.set((actual / fit.max(0.0001)).clamp(0.25, 64.0)); } }
            x += 54.0;
            if tool_btn(cx, "pv_zi", Rect::new(x, y, bw, bw), Icon::ZoomIn, false, has, a) { zoom_by(&mut v, 1.35, Pt::new(0.0, 0.0), fit); } x += bw + 2.0;
            if wide { if tool_btn(cx, "pv_fit", Rect::new(x, y, bw, bw), Icon::Expand, (v.z.target - 1.0).abs() < 0.02, has, a) { v.z.set(1.0); v.px.set(0.0); v.py.set(0.0); } x += bw + 6.0; }
            cx.cv.fill_rect(Rect::new(x - 3.0, y + 8.0, 1.0, bw - 16.0), Color::rgba(255, 255, 255, (60.0 * a) as u8)); x += 5.0;
            if tool_btn(cx, "pv_rl", Rect::new(x, y, bw, bw), Icon::RotL, false, has, a) { v.rot -= 1; v.ang.set(v.rot as f32); } x += bw;
            if tool_btn(cx, "pv_rr", Rect::new(x, y, bw, bw), Icon::RotR, false, has, a) { v.rot += 1; v.ang.set(v.rot as f32); } x += bw + 6.0;
            cx.cv.fill_rect(Rect::new(x - 3.0, y + 8.0, 1.0, bw - 16.0), Color::rgba(255, 255, 255, (60.0 * a) as u8)); x += 5.0;
            if tool_btn(cx, "pv_ss", Rect::new(x, y, bw, bw), if v.ss { Icon::Pause } else { Icon::Play }, v.ss, n > 1, a) { v.ss = !v.ss; v.ss_t = 0.0; } x += bw;
            if tool_btn(cx, "pv_info", Rect::new(x, y, bw, bw), Icon::Info, v.info_on, true, a) { v.info_on = !v.info_on; }
            // slideshow progress
            if v.ss { let w = (pill.w - 40.0) * saturate(v.ss_t / SLIDE_SECS); cx.cv.fill_rrect(Rect::new(pill.x + 20.0, pill.bottom() - 4.0, w, 2.0), 1.0, Color::rgba(255, 255, 255, (150.0 * a) as u8)); }
        }

        // ── info panel ──
        if v.info.x > 0.02 {
            let a = saturate(v.info.x);
            let mut rows: Vec<(&str, String)> = Vec::new();
            if let Some(it) = self.items.get(v.idx) {
                rows.push(("Name", it.name.clone()));
                rows.push(("Kind", String::from(match v.pic.as_ref() { Some(p) => p.format, None => if it.fmt.is_empty() { "Image" } else { it.fmt } })));
                rows.push(("Size", fmt_size(it.size)));
                rows.push(("Modified", String::from(it.date)));
            }
            if let Some(p) = v.pic.as_ref() {
                rows.push(("Dimensions", format!("{} × {}  ({:.1} MP)", p.src_w, p.src_h, p.src_w as f32 * p.src_h as f32 / 1e6)));
                if p.scaled() { rows.push(("Showing", format!("{} × {} (reduced to fit memory)", p.w, p.h))); }
                if p.orientation != 1 { rows.push(("Orientation", String::from(orient_name(p.orientation)))); }
                if p.animated() { let ms: u32 = p.frames.iter().map(|f| f.delay_ms).sum(); rows.push(("Animation", format!("{} frames · {:.1} s", p.frames.len(), ms as f32 / 1000.0))); }
                if p.has_alpha { rows.push(("Transparency", String::from("Yes"))); }
            }
            if let Some(it) = self.items.get(v.idx) { rows.push(("Where", it.path.clone())); }
            let laid: Vec<(&str, Vec<String>)> = rows.iter().map(|(k, val)| (*k, cx.fonts.wrap(val, 11.5, Weight::Regular, info_w - 32.0).into_iter().take(2).collect())).collect();
            let total: f32 = 50.0 + laid.iter().map(|(_, l)| 20.0 + l.len() as f32 * 14.0 + 4.0).sum::<f32>();
            let info_r = Rect::new(info_r.x, info_r.y, info_r.w, total.min(view.h - 40.0));
            let mut st = cx.th.glass(GlassKind::Popover, 18.0); st.tint = Color::rgba(18, 18, 26, (150.0 * a) as u8);
            cx.cv.shadow_rrect(info_r.offset(0.0, 8.0), 18.0, 20.0, Color::rgba(0, 0, 0, (100.0 * a) as u8), false);
            cx.glass_style(info_r, &st);
            if info_r.contains(mouse.x, mouse.y) { *cx.over_widget = true; }
            let mut y = info_r.y + 22.0;
            cx.text(info_r.x + 16.0, y, "Info", 13.0, Weight::Bold, Color::WHITE.fade(a)); y += 10.0;
            for (k, lines) in laid.iter() {
                if y > info_r.bottom() - 14.0 { break; }
                cx.text(info_r.x + 16.0, y + 15.0, k, 10.5, Weight::Medium, Color::rgba(255, 255, 255, 120).fade(a));
                let mut yy = y + 29.0; for l in lines { cx.text(info_r.x + 16.0, yy, l, 11.5, Weight::Regular, Color::WHITE.fade(a)); yy += 14.0; }
                y = yy - 2.0;
            }
        }

        // ── apply navigation ──
        if nav != 0 && n > 0 {
            let ni = ((v.idx as i32 + nav).rem_euclid(n as i32)) as usize;
            if ni != v.idx { self.v = Some(v); self.goto(ni); if let Some(nv) = self.v.as_mut() { nv.idle = 0.0; } return close; }
        }
        self.v = Some(v);
        close
    }
}

/// Zoom the target by `f`, keeping the point under `anchor` (relative to the view centre) fixed.
fn zoom_by(v: &mut Viewer, f: f32, anchor: Pt, fit: f32) {
    let zt = (v.z.target * f).clamp(0.2, 64.0f32.min(48.0 / fit.max(0.01)));
    let k = zt / v.z.target;
    v.px.set(anchor.x - (anchor.x - v.px.target) * k);
    v.py.set(anchor.y - (anchor.y - v.py.target) * k);
    v.z.set(zt);
}
