//! Software canvas: anti-aliased SDF primitives, polygons, shadows.
//! Pixel format is `0x00RRGGBB` (matches a GRUB/UEFI BGRX linear framebuffer on little-endian).
use alloc::vec::Vec;
use alloc::vec;
use crate::color::*;
use crate::geom::*;
use crate::mathf::*;

#[derive(Clone, Copy, Debug)]
pub enum Paint {
    Solid(Color),
    VGrad { y0: f32, y1: f32, c0: Color, c1: Color },
    /// three evenly spaced stops top → middle → bottom
    VGrad3 { y0: f32, y1: f32, c0: Color, c1: Color, c2: Color },
    Linear { p0: Pt, p1: Pt, c0: Color, c1: Color },
    Radial { c: Pt, r: f32, c0: Color, c1: Color },
}

impl Paint {
    #[inline]
    pub fn at(&self, x: f32, y: f32) -> Color {
        match *self {
            Paint::Solid(c) => c,
            Paint::VGrad { y0, y1, c0, c1 } => c0.mix(c1, (y - y0) / (y1 - y0).max(0.001)),
            Paint::VGrad3 { y0, y1, c0, c1, c2 } => {
                let t = ((y - y0) / (y1 - y0).max(0.001)).clamp(0.0, 1.0);
                if t < 0.5 { c0.mix(c1, t * 2.0) } else { c1.mix(c2, (t - 0.5) * 2.0) }
            }
            Paint::Linear { p0, p1, c0, c1 } => {
                let dx = p1.x - p0.x; let dy = p1.y - p0.y;
                let t = ((x - p0.x) * dx + (y - p0.y) * dy) / (dx * dx + dy * dy).max(0.001);
                c0.mix(c1, t)
            }
            Paint::Radial { c, r, c0, c1 } => {
                let dx = x - c.x; let dy = y - c.y;
                c0.mix(c1, sqrt(dx * dx + dy * dy) / r.max(0.001))
            }
        }
    }
}
impl From<Color> for Paint { fn from(c: Color) -> Paint { Paint::Solid(c) } }

/// Signed distance to a rounded rectangle (negative inside).
#[inline]
pub fn rrect_sd(px: f32, py: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let qx = fabs(px - cx) - (hw - r);
    let qy = fabs(py - cy) - (hh - r);
    if qx > 0.0 && qy > 0.0 { sqrt(qx * qx + qy * qy) - r } else if qx > qy { qx - r } else { qy - r }
}

/// Distance estimate (negative inside) to the superellipse |x/hw|ⁿ + |y/hh|ⁿ = 1, first order: (f−1)/|∇f|.
/// Exact on the flat sides and within ~2 % at the corners, so a stroke of width w really is w px thick everywhere.
#[inline]
pub fn squircle_sd(px: f32, py: f32, cx: f32, cy: f32, hw: f32, hh: f32, n: f32) -> f32 {
    let nx = fabs(px - cx) / hw;
    let ny = fabs(py - cy) / hh;
    if (n - 5.0).abs() < 1e-4 {
        let nx2 = nx * nx;
        let ny2 = ny * ny;
        let ax = nx2 * nx2;
        let ay = ny2 * ny2;
        let s = ax * nx + ay * ny;
        if s < 0.0185 {
            // f < 0.45 since 0.45^5 = 0.0184528
            let f = powf(s, 0.2);
            return -(1.0 - f) * hw.min(hh);
        }
        let f = if s <= 2.5 {
            let mut x = if s >= 0.35 { 0.8 + 0.2 * s } else { 0.42 + s };
            for _ in 0..4 {
                let x2 = x * x;
                let x4 = x2 * x2;
                x = 0.8 * x + 0.2 * s / x4;
            }
            x
        } else {
            powf(s, 0.2)
        };
        let f2 = f * f;
        let fp = 1.0 / (f2 * f2);
        let gx = fp * ax / hw;
        let gy = fp * ay / hh;
        let g = sqrt(gx * gx + gy * gy).max(1e-6);
        return (f - 1.0) / g;
    }
    let ax = powf(nx, n - 1.0);
    let ay = powf(ny, n - 1.0);
    let f = powf(ax * nx + ay * ny, 1.0 / n);
    if f < 0.45 { return -(1.0 - f) * hw.min(hh); }
    let fp = powf(f, 1.0 - n);
    let gx = fp * ax / hw;
    let gy = fp * ay / hh;
    let g = sqrt(gx * gx + gy * gy).max(1e-6);
    (f - 1.0) / g
}

#[inline] fn cov8(d: f32) -> u32 { (saturate(0.5 - d) * 255.0 + 0.5) as u32 }

pub struct Canvas {
    pub w: i32,
    pub h: i32,
    pub px: Vec<u32>,
    clip: IRect,
    stack: Vec<IRect>,
}

impl Canvas {
    pub fn new(w: i32, h: i32) -> Canvas {
        let (w, h) = (w.max(1), h.max(1));
        Canvas { w, h, px: vec![0; (w * h) as usize], clip: IRect::new(0, 0, w, h), stack: Vec::new() }
    }
    pub fn resize(&mut self, w: i32, h: i32) {
        let (w, h) = (w.max(1), h.max(1));
        if w == self.w && h == self.h { return; }
        self.w = w; self.h = h;
        self.px.clear(); self.px.resize((w * h) as usize, 0);
        self.clip = IRect::new(0, 0, w, h);
        self.stack.clear();
    }
    /// Give back heap held for a larger size (e.g. a window that was maximised and then restored).
    pub fn shrink_slack(&mut self) { if self.px.capacity() > self.px.len() * 2 + 4096 { self.px.shrink_to(self.px.len()); } }
    pub fn heap_bytes(&self) -> usize { self.px.capacity() * 4 }
    pub fn bounds(&self) -> IRect { IRect::new(0, 0, self.w, self.h) }
    pub fn clip(&self) -> IRect { self.clip }
    pub fn push_clip(&mut self, r: Rect) {
        self.stack.push(self.clip);
        let ir = IRect::from_rect_outer(&r);
        self.clip = self.clip.intersect(&ir);
    }
    pub fn push_clip_i(&mut self, ir: IRect) { self.stack.push(self.clip); self.clip = self.clip.intersect(&ir); }
    pub fn pop_clip(&mut self) { if let Some(c) = self.stack.pop() { self.clip = c; } }
    pub fn clear(&mut self, c: Color) { let p = c.pix(); for v in self.px.iter_mut() { *v = p; } }
    #[inline] pub fn get(&self, x: i32, y: i32) -> u32 {
        let x = x.clamp(0, self.w - 1); let y = y.clamp(0, self.h - 1);
        self.px[(y * self.w + x) as usize]
    }

    pub fn fill_rect(&mut self, rect: Rect, paint: impl Into<Paint>) { self.fill_rrect(rect, 0.0, paint) }

    pub fn fill_rrect(&mut self, rect: Rect, r: f32, paint: impl Into<Paint>) {
        let paint: Paint = paint.into();
        if rect.w <= 0.0 || rect.h <= 0.0 { return; }
        let r = r.min(rect.w * 0.5).min(rect.h * 0.5).max(0.0);
        let bb = IRect::from_rect_outer(&rect).intersect(&self.clip);
        if bb.is_empty() { return; }
        let (cx, cy, hw, hh) = (rect.cx(), rect.cy(), rect.w * 0.5, rect.h * 0.5);
        let (left, right, top, bottom) = (rect.x, rect.right(), rect.y, rect.bottom());
        let solid = if let Paint::Solid(c) = paint { Some(c) } else { None };
        let stride = self.w;
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            let edge_row = yc < top + 1.0 || yc > bottom - 1.0;
            let corner_row = r > 0.0 && (yc < top + r || yc > bottom - r);
            let (le, rs) = if corner_row { (ceil(left + r), floor(right - r)) } else { (ceil(left) + 1.0, floor(right) - 1.0) };
            let lend = (le as i32).clamp(bb.x0, bb.x1);
            let rstart = (rs as i32).clamp(lend, bb.x1);
            let row = (y * stride) as usize;
            let aa = |this: &mut Canvas, x: i32| {
                let xc = x as f32 + 0.5;
                let d = rrect_sd(xc, yc, cx, cy, hw, hh, r);
                let cv = cov8(d);
                if cv == 0 { return; }
                let c = match solid { Some(c) => c, None => paint.at(xc, yc) };
                let i = row + x as usize;
                this.px[i] = blend_c(this.px[i], c, cv);
            };
            for x in bb.x0..lend { aa(self, x); }
            if edge_row {
                for x in lend..rstart { aa(self, x); }
            } else if let Some(c) = solid {
                let sl = &mut self.px[row + lend as usize..row + rstart as usize];
                if c.a == 255 { let p = c.pix(); for v in sl.iter_mut() { *v = p; } }
                else if c.a > 0 { for v in sl.iter_mut() { *v = blend(*v, c.r as u32, c.g as u32, c.b as u32, c.a as u32); } }
            } else {
                for x in lend..rstart {
                    let c = paint.at(x as f32 + 0.5, yc);
                    let i = row + x as usize;
                    self.px[i] = blend(self.px[i], c.r as u32, c.g as u32, c.b as u32, c.a as u32);
                }
            }
            for x in rstart..bb.x1 { aa(self, x); }
        }
    }

    pub fn stroke_rrect(&mut self, rect: Rect, r: f32, width: f32, color: Color) { self.stroke_rrect_p(rect, r, width, color) }

    /// Rounded-rect outline drawn inward from the edge (covers distance 0 … −width), with any paint (e.g. a vertical rim-light gradient).
    pub fn stroke_rrect_p(&mut self, rect: Rect, r: f32, width: f32, paint: impl Into<Paint>) {
        let paint: Paint = paint.into();
        if let Paint::Solid(c) = paint { if c.a == 0 { return; } }
        if rect.w <= 0.0 || rect.h <= 0.0 { return; }
        let r = r.min(rect.w * 0.5).min(rect.h * 0.5).max(0.0);
        let bb = IRect::from_rect_outer(&rect).intersect(&self.clip);
        if bb.is_empty() { return; }
        let (cx, cy, hw, hh) = (rect.cx(), rect.cy(), rect.w * 0.5, rect.h * 0.5);
        let (left, right, top, bottom) = (rect.x, rect.right(), rect.y, rect.bottom());
        let band = width + 1.0;
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            let full_row = yc < top + band || yc > bottom - band;
            let corner_row = r > 0.0 && (yc < top + r + 1.0 || yc > bottom - r - 1.0);
            let row = (y * self.w) as usize;
            let mut ranges: [(i32, i32); 2] = [(0, 0), (0, 0)];
            if full_row {
                ranges[0] = (bb.x0, bb.x1);
            } else {
                let wdt = if corner_row { r + 1.0 } else { band };
                ranges[0] = (bb.x0, (ceil(left + wdt) as i32).clamp(bb.x0, bb.x1));
                ranges[1] = ((floor(right - wdt) as i32).clamp(ranges[0].1, bb.x1), bb.x1);
            }
            for (xa, xb) in ranges {
                for x in xa..xb {
                    let xc = x as f32 + 0.5;
                    let d = rrect_sd(xc, yc, cx, cy, hw, hh, r);
                    let c_out = saturate(0.5 - d);
                    let c_in = saturate(0.5 - (d + width));
                    let cv = ((c_out * (1.0 - c_in)) * 255.0 + 0.5) as u32;
                    if cv == 0 { continue; }
                    let c = paint.at(xc, yc);
                    let i = row + x as usize;
                    self.px[i] = blend_c(self.px[i], c, cv);
                }
            }
        }
    }

    pub fn fill_circle(&mut self, cx: f32, cy: f32, r: f32, paint: impl Into<Paint>) {
        self.fill_rrect(Rect::new(cx - r, cy - r, r * 2.0, r * 2.0), r, paint)
    }
    pub fn ring(&mut self, cx: f32, cy: f32, r: f32, width: f32, color: Color) {
        self.stroke_rrect(Rect::new(cx - r, cy - r, r * 2.0, r * 2.0), r, width, color)
    }

    /// Squircle (superellipse) used for app icons. `n` ≈ 5 matches Apple's continuous corner look.
    pub fn fill_squircle(&mut self, rect: Rect, n: f32, paint: impl Into<Paint>) {
        let paint: Paint = paint.into();
        let bb = IRect::from_rect_outer(&rect).intersect(&self.clip);
        if bb.is_empty() { return; }
        let hw = rect.w * 0.5; let hh = rect.h * 0.5;
        let (cx, cy) = (rect.cx(), rect.cy());
        let deep = hw.min(hh) >= 4.0;
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            let inner_row = deep && fabs(yc - cy) < hh * 0.72;
            for x in bb.x0..bb.x1 {
                let xc = x as f32 + 0.5;
                let cv = if inner_row && fabs(xc - cx) < hw * 0.72 { 255 } else { cov8(squircle_sd(xc, yc, cx, cy, hw, hh, n)) };
                if cv == 0 { continue; }
                let c = paint.at(xc, yc);
                let i = (y * self.w + x) as usize;
                self.px[i] = blend_c(self.px[i], c, cv);
            }
        }
    }

    /// Squircle outline drawn inward from the edge (covers distance 0 … −width), with any paint. Hugs the same curve `fill_squircle` fills, so rims never drift off the icon edge.
    pub fn stroke_squircle(&mut self, rect: Rect, n: f32, width: f32, paint: impl Into<Paint>) {
        let paint: Paint = paint.into();
        if let Paint::Solid(c) = paint { if c.a == 0 { return; } }
        let bb = IRect::from_rect_outer(&rect).intersect(&self.clip);
        if bb.is_empty() || width <= 0.0 { return; }
        let hw = rect.w * 0.5; let hh = rect.h * 0.5;
        let (cx, cy) = (rect.cx(), rect.cy());
        // pixels with |x|,|y| < 0.72·half-size sit ≥ 0.2·half-size inside the edge: skip them when the stroke can't reach
        let skip = hw.min(hh) * 0.21 > width + 1.0;
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            let inner_row = skip && fabs(yc - cy) < hh * 0.72;
            let (sx0, sx1) = if inner_row { (ceil(cx - hw * 0.72) as i32, floor(cx + hw * 0.72) as i32) } else { (bb.x1, bb.x1) };
            let mut x = bb.x0;
            while x < bb.x1 {
                if x >= sx0 && x < sx1 { x = sx1; continue; }
                let xc = x as f32 + 0.5;
                let d = squircle_sd(xc, yc, cx, cy, hw, hh, n);
                let c_out = saturate(0.5 - d);
                let c_in = saturate(0.5 - (d + width));
                let cv = ((c_out * (1.0 - c_in)) * 255.0 + 0.5) as u32;
                if cv != 0 {
                    let c = paint.at(xc, yc);
                    let i = (y * self.w + x) as usize;
                    self.px[i] = blend_c(self.px[i], c, cv);
                }
                x += 1;
            }
        }
    }

    /// Round-capped line segment.
    pub fn line(&mut self, a: Pt, b: Pt, width: f32, color: Color) {
        let pad = width * 0.5 + 1.0;
        let bb = IRect::from_rect_outer(&Rect::new(a.x.min(b.x) - pad, a.y.min(b.y) - pad, (a.x - b.x).abs() + 2.0 * pad, (a.y - b.y).abs() + 2.0 * pad)).intersect(&self.clip);
        if bb.is_empty() { return; }
        let dx = b.x - a.x; let dy = b.y - a.y;
        let len2 = (dx * dx + dy * dy).max(0.0001);
        let hw = width * 0.5;
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            for x in bb.x0..bb.x1 {
                let xc = x as f32 + 0.5;
                let t = saturate(((xc - a.x) * dx + (yc - a.y) * dy) / len2);
                let px = a.x + dx * t - xc; let py = a.y + dy * t - yc;
                let d = sqrt(px * px + py * py) - hw;
                let cv = cov8(d);
                if cv == 0 { continue; }
                let i = (y * self.w + x) as usize;
                self.px[i] = blend_c(self.px[i], color, cv);
            }
        }
    }

    pub fn polyline(&mut self, pts: &[Pt], width: f32, color: Color) {
        for w in pts.windows(2) { self.line(w[0], w[1], width, color); }
    }

    /// Arc centred at (cx,cy), angles in radians (0 = +x, clockwise on screen), round caps.
    pub fn arc(&mut self, cx: f32, cy: f32, r: f32, a0: f32, a1: f32, width: f32, color: Color) {
        let pad = r + width * 0.5 + 1.0;
        let bb = IRect::from_rect_outer(&Rect::new(cx - pad, cy - pad, pad * 2.0, pad * 2.0)).intersect(&self.clip);
        if bb.is_empty() { return; }
        let hw = width * 0.5;
        let (e0x, e0y) = (cx + cos(a0) * r, cy + sin(a0) * r);
        let (e1x, e1y) = (cx + cos(a1) * r, cy + sin(a1) * r);
        let span = a1 - a0;
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            for x in bb.x0..bb.x1 {
                let xc = x as f32 + 0.5;
                let dx = xc - cx; let dy = yc - cy;
                let rho = sqrt(dx * dx + dy * dy);
                let mut ang = atan2(dy, dx) - a0;
                ang = ang - floor(ang / TAU) * TAU;
                let d = if ang <= span {
                    fabs(rho - r) - hw
                } else {
                    let d0 = sqrt((xc - e0x) * (xc - e0x) + (yc - e0y) * (yc - e0y));
                    let d1 = sqrt((xc - e1x) * (xc - e1x) + (yc - e1y) * (yc - e1y));
                    d0.min(d1) - hw
                };
                let cv = cov8(d);
                if cv == 0 { continue; }
                let i = (y * self.w + x) as usize;
                self.px[i] = blend_c(self.px[i], color, cv);
            }
        }
    }

    /// Anti-aliased polygon fill (signed area accumulation).
    pub fn fill_poly(&mut self, pts: &[Pt], paint: impl Into<Paint>) {
        let paint: Paint = paint.into();
        if pts.len() < 3 { return; }
        let mut minx = f32::MAX; let mut miny = f32::MAX; let mut maxx = f32::MIN; let mut maxy = f32::MIN;
        for p in pts { minx = minx.min(p.x); miny = miny.min(p.y); maxx = maxx.max(p.x); maxy = maxy.max(p.y); }
        let ox = floor(minx) as i32 - 1; let oy = floor(miny) as i32 - 1;
        let bw = (ceil(maxx) as i32 + 1 - ox) as usize; let bh = (ceil(maxy) as i32 + 1 - oy) as usize;
        if bw * bh > 4_000_000 || bw == 0 || bh == 0 { return; }
        let stride = bw + 2;
        let mut acc = vec![0f32; stride * bh + 2];
        let n = pts.len();
        for i in 0..n {
            let p0 = pts[i]; let p1 = pts[(i + 1) % n];
            accum_line(&mut acc, stride, bh, Pt::new(p0.x - ox as f32, p0.y - oy as f32), Pt::new(p1.x - ox as f32, p1.y - oy as f32), bw as f32);
        }
        for ry in 0..bh {
            let y = oy + ry as i32;
            if y < self.clip.y0 || y >= self.clip.y1 { continue; }
            let mut a = 0.0f32;
            for rx in 0..bw {
                a += acc[ry * stride + rx];
                let x = ox + rx as i32;
                if x < self.clip.x0 || x >= self.clip.x1 { continue; }
                let cv = (saturate(fabs(a)) * 255.0 + 0.5) as u32;
                if cv == 0 { continue; }
                let c = paint.at(x as f32 + 0.5, y as f32 + 0.5);
                let i = (y * self.w + x) as usize;
                self.px[i] = blend_c(self.px[i], c, cv);
            }
        }
    }

    /// Soft shadow shaped like a rounded rect. `blur` is the half-width of the falloff in px.
    /// If `skip_inside`, the fully-opaque interior is not painted (use when the caster is opaque and drawn after).
    /// Row-span algorithm: constant-alpha spans are filled directly, only bands/corners are evaluated per pixel.
    pub fn shadow_rrect(&mut self, rect: Rect, r: f32, blur: f32, color: Color, skip_inside: bool) {
        if color.a == 0 || blur <= 0.0 { return; }
        let r = r.min(rect.w * 0.5).min(rect.h * 0.5).max(0.0);
        let bb = IRect::from_rect_outer(&rect.inset(-blur)).intersect(&self.clip);
        if bb.is_empty() { return; }
        const N: usize = 96;
        let mut lut = [0u32; N + 1];
        for i in 0..=N { let t = i as f32 / N as f32; let a = 1.0 - t * t * (3.0 - 2.0 * t); lut[i] = (a * color.a as f32 + 0.5) as u32; }
        let scale = N as f32 / (2.0 * blur);
        let alpha_of = |sd: f32| -> u32 { let t = (sd + blur) * scale; if t <= 0.0 { lut[0] } else if t >= N as f32 { 0 } else { lut[t as usize] } };
        let (cr, cg, cb) = (color.r as u32, color.g as u32, color.b as u32);
        let (cx, cy, hw, hh) = (rect.cx(), rect.cy(), rect.w * 0.5, rect.h * 0.5);
        let stride = self.w as usize;
        let full_a = lut[0];
        for y in bb.y0..bb.y1 {
            let yc = y as f32 + 0.5;
            let dy = fabs(yc - cy);
            let qy = dy - (hh - r);
            let row = y as usize * stride;
            let (x0, x1) = (bb.x0, bb.x1);
            // helper closures can't borrow self.px mutably twice, so inline small loops
            if qy <= 0.0 {
                let sdy = dy - hh;
                let xa = (ceil(cx - hw + blur) as i32).clamp(x0, x1);
                let xb = (floor(cx + hw - blur) as i32).clamp(x0, x1);
                let (xa, xb) = if xa >= xb { let m = (cx as i32).clamp(x0, x1); (m, m) } else { (xa, xb) };
                for x in x0..xa { let sdx = fabs(x as f32 + 0.5 - cx) - hw; let a = alpha_of(if sdx > sdy { sdx } else { sdy }); if a > 0 { let i = row + x as usize; self.px[i] = blend(self.px[i], cr, cg, cb, a); } }
                let a = alpha_of(sdy);
                if a > 0 && !(skip_inside && a >= full_a) { for p in self.px[row + xa as usize..row + xb as usize].iter_mut() { *p = blend(*p, cr, cg, cb, a); } }
                for x in xb..x1 { let sdx = fabs(x as f32 + 0.5 - cx) - hw; let a = alpha_of(if sdx > sdy { sdx } else { sdy }); if a > 0 { let i = row + x as usize; self.px[i] = blend(self.px[i], cr, cg, cb, a); } }
            } else {
                let xin0 = (ceil(cx - (hw - r)) as i32).clamp(x0, x1);
                let xin1 = (floor(cx + (hw - r)) as i32).clamp(xin0, x1);
                let sdc = qy - r;
                let ac = alpha_of(sdc);
                for x in x0..xin0 { let qx = fabs(x as f32 + 0.5 - cx) - (hw - r); let sd = if qx > 0.0 { sqrt(qx * qx + qy * qy) - r } else { sdc }; let a = alpha_of(sd); if a > 0 { let i = row + x as usize; self.px[i] = blend(self.px[i], cr, cg, cb, a); } }
                if ac > 0 { for p in self.px[row + xin0 as usize..row + xin1 as usize].iter_mut() { *p = blend(*p, cr, cg, cb, ac); } }
                for x in xin1..x1 { let qx = fabs(x as f32 + 0.5 - cx) - (hw - r); let sd = if qx > 0.0 { sqrt(qx * qx + qy * qy) - r } else { sdc }; let a = alpha_of(sd); if a > 0 { let i = row + x as usize; self.px[i] = blend(self.px[i], cr, cg, cb, a); } }
            }
        }
    }
}

/// font-rs style signed-area accumulation of one edge.
fn accum_line(a: &mut [f32], stride: usize, bh: usize, p0: Pt, p1: Pt, maxx: f32) {
    if p0.y == p1.y { return; }
    let (dir, p0, p1) = if p0.y < p1.y { (1.0f32, p0, p1) } else { (-1.0f32, p1, p0) };
    let dxdy = (p1.x - p0.x) / (p1.y - p0.y);
    let mut x = p0.x;
    let y0 = if p0.y < 0.0 { 0usize } else { p0.y as usize };
    if p0.y < 0.0 { x -= p0.y * dxdy; }
    let yend = bh.min(ceil(p1.y) as usize);
    for y in y0..yend {
        let ls = y * stride;
        let dy = ((y + 1) as f32).min(p1.y) - (y as f32).max(p0.y);
        let xnext = x + dxdy * dy;
        let d = dy * dir;
        let (xa, xb) = if x < xnext { (x, xnext) } else { (xnext, x) };
        let (xa, xb) = (clamp(xa, 0.0, maxx), clamp(xb, 0.0, maxx));
        let x0f = floor(xa); let x0i = x0f as i32;
        let x1c = ceil(xb); let x1i = x1c as i32;
        if x1i <= x0i + 1 {
            let xmf = 0.5 * (xa + xb) - x0f;
            a[ls + x0i as usize] += d - d * xmf;
            a[ls + (x0i + 1) as usize] += d * xmf;
        } else {
            let s = 1.0 / (xb - xa);
            let x0fr = xa - x0f;
            let a0 = 0.5 * s * (1.0 - x0fr) * (1.0 - x0fr);
            let x1fr = xb - x1c + 1.0;
            let am = 0.5 * s * x1fr * x1fr;
            a[ls + x0i as usize] += d * a0;
            if x1i == x0i + 2 {
                a[ls + (x0i + 1) as usize] += d * (1.0 - a0 - am);
            } else {
                let a1 = s * (1.5 - x0fr);
                a[ls + (x0i + 1) as usize] += d * (a1 - a0);
                for xi in (x0i + 2)..(x1i - 1) { a[ls + xi as usize] += d * s; }
                let a2 = a1 + (x1i - x0i - 3) as f32 * s;
                a[ls + (x1i - 1) as usize] += d * (1.0 - a2 - am);
            }
            a[ls + x1i as usize] += d * am;
        }
        x = xnext;
    }
}

/// Precomputed 8-bit rounded-rect shadow alpha mask (downsampled 2x–4x during construction)
/// so dragged windows and stationary UI layers composite shadows without per-frame blur math.
pub struct ShadowStamp {
    pub ox: i32,
    pub oy: i32,
    pub w: i32,
    pub h: i32,
    pub punch_x0: i32,
    pub punch_y0: i32,
    pub punch_x1: i32,
    pub punch_y1: i32,
    pub alpha: Vec<u8>,
    pub row_span: Vec<(i32, i32)>,
}

impl ShadowStamp {
    pub fn build(w_f: f32, h_f: f32, rad: f32, blur: f32) -> ShadowStamp {
        let pad = (ceil(blur * 1.4) as i32).max(2);
        let full_w = (ceil(w_f) as i32 + 2 * pad).max(4);
        let full_h = (ceil(h_f) as i32 + 2 * pad).max(4);
        let ds: i32 = if blur >= 14.0 && full_w >= 64 && full_h >= 64 {
            4
        } else if blur >= 3.5 && full_w >= 24 && full_h >= 24 {
            2
        } else {
            1
        };
        let sw = ((full_w + ds - 1) / ds).max(2);
        let sh = ((full_h + ds - 1) / ds).max(2);
        let rad_s = (rad / ds as f32).min(w_f * 0.5 / ds as f32).min(h_f * 0.5 / ds as f32).max(0.0);
        let hw = (w_f * 0.5) / ds as f32;
        let hh = (h_f * 0.5) / ds as f32;
        let cx = (pad as f32 + w_f * 0.5) / ds as f32;
        let cy = (pad as f32 + h_f * 0.5) / ds as f32;
        let mut grid = vec![0.0f32; (sw * sh) as usize];
        for y in 0..sh {
            let py = y as f32 + 0.5;
            for x in 0..sw {
                let d = rrect_sd(x as f32 + 0.5, py, cx, cy, hw, hh, rad_s);
                grid[(y * sw + x) as usize] = saturate(0.5 - d);
            }
        }
        let br = ((blur / ds as f32) * 0.45) as i32;
        if br > 0 {
            let mut tmp = vec![0.0f32; (sw * sh) as usize];
            for _ in 0..3 {
                // Horizontal sliding box pass
                let div = (2 * br + 1) as f32;
                for y in 0..sh {
                    let row = (y * sw) as usize;
                    let mut acc = 0.0f32;
                    for k in -br..=br {
                        acc += grid[row + k.clamp(0, sw - 1) as usize];
                    }
                    tmp[row] = acc / div;
                    for x in 1..sw {
                        let rem = grid[row + (x - br - 1).clamp(0, sw - 1) as usize];
                        let add = grid[row + (x + br).clamp(0, sw - 1) as usize];
                        acc += add - rem;
                        tmp[row + x as usize] = acc / div;
                    }
                }
                // Vertical sliding box pass
                for x in 0..sw {
                    let xu = x as usize;
                    let mut acc = 0.0f32;
                    for k in -br..=br {
                        acc += tmp[(k.clamp(0, sh - 1) * sw) as usize + xu];
                    }
                    grid[xu] = acc / div;
                    for y in 1..sh {
                        let rem = tmp[((y - br - 1).clamp(0, sh - 1) * sw) as usize + xu];
                        let add = tmp[((y + br).clamp(0, sh - 1) * sw) as usize + xu];
                        acc += add - rem;
                        grid[(y * sw) as usize + xu] = acc / div;
                    }
                }
            }
        }
        let mut alpha = vec![0u8; (full_w * full_h) as usize];
        if ds == 1 {
            for (dst, &s) in alpha.iter_mut().zip(grid.iter()) {
                *dst = (saturate(s) * 255.0 + 0.5) as u8;
            }
        } else {
            let dsf = ds as f32;
            let maxx = (sw - 2) * 256;
            let maxy = (sh - 2) * 256;
            for y in 0..full_h {
                let fy = ((((y as f32 + 0.5) / dsf - 0.5) * 256.0) as i32).clamp(0, maxy.max(0));
                let y0 = (fy >> 8) as usize;
                let ty = (fy & 255) as u32;
                let ity = 256 - ty;
                let drow = (y * full_w) as usize;
                let r0 = y0 * sw as usize;
                let r1 = (y0 + 1).min((sh - 1) as usize) * sw as usize;
                for x in 0..full_w {
                    let fx = ((((x as f32 + 0.5) / dsf - 0.5) * 256.0) as i32).clamp(0, maxx.max(0));
                    let x0 = (fx >> 8) as usize;
                    let tx = (fx & 255) as u32;
                    let itx = 256 - tx;
                    let v00 = grid[r0 + x0];
                    let v10 = grid[r0 + x0 + 1];
                    let v01 = grid[r1 + x0];
                    let v11 = grid[r1 + x0 + 1];
                    let top = v00 * (itx as f32) + v10 * (tx as f32);
                    let bot = v01 * (itx as f32) + v11 * (tx as f32);
                    let a = (top * (ity as f32) + bot * (ty as f32)) / 65536.0;
                    alpha[drow + x as usize] = (saturate(a) * 255.0 + 0.5) as u8;
                }
            }
        }
        let mut row_span = vec![(full_w, 0i32); full_h as usize];
        for y in 0..full_h {
            let srow = (y * full_w) as usize;
            let row = &alpha[srow..srow + full_w as usize];
            if let Some(f) = row.iter().position(|&v| v > 0) {
                let l = row.iter().rposition(|&v| v > 0).unwrap_or(f) + 1;
                row_span[y as usize] = (f as i32, l as i32);
            }
        }
        let ri = (ceil(rad) as i32 + 2).min((w_f as i32) / 2).min((h_f as i32) / 2);
        ShadowStamp {
            ox: -pad,
            oy: -pad,
            w: full_w,
            h: full_h,
            punch_x0: pad + ri,
            punch_y0: pad + ri,
            punch_x1: (pad + (w_f as i32) - ri).max(pad + ri),
            punch_y1: (pad + (h_f as i32) - ri).max(pad + ri),
            alpha,
            row_span,
        }
    }

    pub fn apply(&self, cv: &mut Canvas, rx: i32, ry: i32, color: Color, punch: bool) {
        if color.a == 0 { return; }
        let x0 = rx + self.ox;
        let y0 = ry + self.oy;
        let clip = cv.clip();
        let bb = IRect::new(x0, y0, x0 + self.w, y0 + self.h).intersect(&clip);
        if bb.is_empty() { return; }
        let ca = color.a as u32;
        let px0 = x0 + self.punch_x0;
        let px1 = x0 + self.punch_x1;
        let py0 = y0 + self.punch_y0;
        let py1 = y0 + self.punch_y1;
        let is_black = color.r == 0 && color.g == 0 && color.b == 0;
        for y in bb.y0..bb.y1 {
            let sy = (y - y0) as usize;
            let (nz0, nz1) = self.row_span[sy];
            if nz1 <= nz0 { continue; }
            let rx0 = (x0 + nz0).max(bb.x0);
            let rx1 = (x0 + nz1).min(bb.x1);
            if rx1 <= rx0 { continue; }
            let srow = sy * self.w as usize;
            let drow = (y * cv.w) as usize;
            let skip_mid = punch && y >= py0 && y < py1 && px1 > px0;
            let x_a = if skip_mid { px0.clamp(rx0, rx1) } else { rx1 };
            let x_b = if skip_mid { px1.clamp(x_a, rx1) } else { rx1 };
            let span = |px: &mut [u32], sa: &[u8], xs: i32, xe: i32| {
                for x in xs..xe {
                    let av = sa[(x - x0) as usize] as u32;
                    if av == 0 { continue; }
                    let a = (av * ca) >> 8;
                    if a == 0 { continue; }
                    let di = drow + x as usize;
                    if is_black {
                        let d = px[di];
                        let k = 256 - (a + (a >> 7));
                        let rb = ((d & 0x00FF_00FF) * k) >> 8;
                        let g = ((d & 0x0000_FF00) * k) >> 8;
                        px[di] = (rb & 0x00FF_00FF) | (g & 0x0000_FF00);
                    } else {
                        px[di] = blend(px[di], color.r as u32, color.g as u32, color.b as u32, a);
                    }
                }
            };
            let sa = &self.alpha[srow..srow + self.w as usize];
            span(&mut cv.px, sa, rx0, x_a);
            if skip_mid && rx1 > x_b {
                span(&mut cv.px, sa, x_b, rx1);
            }
        }
    }

    /// Apply a horizontally-uniform pill shadow stamp stretched cleanly to any width `target_w`
    /// (left cap, repeated center vertical shadow profile, right cap) without rebuilding the blur.
    pub fn apply_stretched(&self, cv: &mut Canvas, rx: i32, ry: i32, target_w: i32, color: Color, punch: bool) {
        if color.a == 0 { return; }
        let base_body = (self.w + 2 * self.ox).max(2);
        if target_w <= base_body + 4 && target_w >= base_body - 4 {
            self.apply(cv, rx, ry, color, punch);
            return;
        }
        let extra = target_w - base_body;
        let full_w = (self.w + extra).max(4);
        let x0 = rx + self.ox;
        let y0 = ry + self.oy;
        let clip = cv.clip();
        let bb = IRect::new(x0, y0, x0 + full_w, y0 + self.h).intersect(&clip);
        if bb.is_empty() { return; }
        let ca = color.a as u32;
        let mid = (self.w / 2).clamp(1, self.w - 2);
        let px0 = x0 + self.punch_x0;
        let px1 = (x0 + self.punch_x1 + extra).max(px0);
        let py0 = y0 + self.punch_y0;
        let py1 = y0 + self.punch_y1;
        let is_black = color.r == 0 && color.g == 0 && color.b == 0;
        let right_shift = extra;
        let mid_end = (x0 + mid + right_shift).max(x0 + mid);
        for y in bb.y0..bb.y1 {
            let sy = (y - y0) as usize;
            let srow = sy * self.w as usize;
            let sa = &self.alpha[srow..srow + self.w as usize];
            let mid_av = sa[mid as usize] as u32;
            let drow = (y * cv.w) as usize;
            let skip_mid = punch && y >= py0 && y < py1 && px1 > px0;
            let x_a = if skip_mid { px0.clamp(bb.x0, bb.x1) } else { bb.x1 };
            let x_b = if skip_mid { px1.clamp(x_a, bb.x1) } else { bb.x1 };
            let mut draw_span = |xs: i32, xe: i32| {
                for x in xs..xe {
                    let av = if x < x0 + mid {
                        sa[(x - x0) as usize] as u32
                    } else if x < mid_end {
                        mid_av
                    } else {
                        sa[((x - x0 - right_shift).clamp(0, self.w - 1)) as usize] as u32
                    };
                    if av == 0 { continue; }
                    let a = (av * ca) >> 8;
                    if a == 0 { continue; }
                    let di = drow + x as usize;
                    if is_black {
                        let d = cv.px[di];
                        let k = 256 - (a + (a >> 7));
                        let rb = ((d & 0x00FF_00FF) * k) >> 8;
                        let g = ((d & 0x0000_FF00) * k) >> 8;
                        cv.px[di] = (rb & 0x00FF_00FF) | (g & 0x0000_FF00);
                    } else {
                        cv.px[di] = blend(cv.px[di], color.r as u32, color.g as u32, color.b as u32, a);
                    }
                }
            };
            draw_span(bb.x0, x_a);
            if skip_mid && bb.x1 > x_b {
                draw_span(x_b, bb.x1);
            }
        }
    }
}

impl Canvas {
    /// Copy screen-aligned region `r` from `src` (must match dimensions) row-by-row.
    pub fn copy_region(&mut self, src: &Canvas, r: IRect) {
        let bb = r.intersect(&self.bounds()).intersect(&src.bounds());
        if bb.is_empty() { return; }
        let stride_s = src.w as usize;
        let stride_d = self.w as usize;
        let xs = bb.x0 as usize;
        let xe = bb.x1 as usize;
        for y in bb.y0..bb.y1 {
            let yu = y as usize;
            let sr = yu * stride_s;
            let dr = yu * stride_d;
            self.px[dr + xs..dr + xe].copy_from_slice(&src.px[sr + xs..sr + xe]);
        }
    }

    /// Blit opaque cached sub-canvas `src` at `(dx, dy)` onto `self` via `copy_from_slice`.
    pub fn blit_opaque(&mut self, src: &Canvas, dx: i32, dy: i32) {
        let bb = IRect::new(dx, dy, dx + src.w, dy + src.h).intersect(&self.clip);
        if bb.is_empty() { return; }
        let sx0 = (bb.x0 - dx) as usize;
        let len = (bb.x1 - bb.x0) as usize;
        let dxs = bb.x0 as usize;
        for y in bb.y0..bb.y1 {
            let sr = ((y - dy) * src.w) as usize + sx0;
            let dr = (y * self.w) as usize + dxs;
            self.px[dr..dr + len].copy_from_slice(&src.px[sr..sr + len]);
        }
    }

    /// Snapshot screen-space rect `r` from `self` into `out` (resizing `out` cleanly).
    pub fn capture_region(&self, out: &mut Canvas, r: IRect) {
        let bb = r.intersect(&self.bounds());
        if bb.is_empty() { return; }
        out.resize(bb.w(), bb.h());
        let len = bb.w() as usize;
        let sx0 = bb.x0 as usize;
        for row in 0..bb.h() {
            let sr = ((bb.y0 + row) * self.w) as usize + sx0;
            let dr = (row * out.w) as usize;
            out.px[dr..dr + len].copy_from_slice(&self.px[sr..sr + len]);
        }
    }
}
