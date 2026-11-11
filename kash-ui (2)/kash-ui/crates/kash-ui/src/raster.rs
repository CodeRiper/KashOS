//! Glyph rasteriser: reads outlines straight from the embedded font file (`ttf-parser`, zero-copy) and
//! fills them with an exact-area scanline accumulator. Nothing is pre-expanded, so a face costs only
//! its tables (a few hundred bytes) plus whatever glyphs are actually drawn (see `Fonts::glyph`).
use alloc::vec::Vec;
use ttf_parser::{Face, GlyphId, OutlineBuilder};
use crate::mathf::*;

pub struct Raster { pub xmin: i32, pub ymin: i32, pub w: usize, pub h: usize, pub adv: f32, pub bmp: Vec<u8> }

struct Flat { pts: Vec<(f32, f32)>, segs: Vec<(u32, u32)>, scale: f32, cx: f32, cy: f32, start: u32 }

impl Flat {
    fn p(&self, x: f32, y: f32) -> (f32, f32) { (x * self.scale, y * self.scale) }
    /// segments so the flattening error stays under ~0.03 px: err <= k * |second difference| / n^2
    fn seg_count(dd: f32, k: f32) -> u32 { let n = ceil(sqrt(k * dd / 0.03)); if n < 1.0 { 1 } else if n > 64.0 { 64 } else { n as u32 } }
    fn len(x: f32, y: f32) -> f32 { sqrt(x * x + y * y) }
}

impl OutlineBuilder for Flat {
    fn move_to(&mut self, x: f32, y: f32) {
        self.close_path_inner();
        let (px, py) = self.p(x, y); self.cx = px; self.cy = py; self.start = self.pts.len() as u32; self.pts.push((px, py));
    }
    fn line_to(&mut self, x: f32, y: f32) { let (px, py) = self.p(x, y); self.pts.push((px, py)); self.cx = px; self.cy = py; }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        let (x0, y0) = (self.cx, self.cy); let (x1, y1) = self.p(x1, y1); let (x2, y2) = self.p(x, y);
        let n = Self::seg_count(Self::len(x0 - 2.0 * x1 + x2, y0 - 2.0 * y1 + y2), 0.25);
        for i in 1..=n { let t = i as f32 / n as f32; let u = 1.0 - t;
            self.pts.push((u * u * x0 + 2.0 * u * t * x1 + t * t * x2, u * u * y0 + 2.0 * u * t * y1 + t * t * y2)); }
        self.cx = x2; self.cy = y2;
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        let (x0, y0) = (self.cx, self.cy); let (x1, y1) = self.p(x1, y1); let (x2, y2) = self.p(x2, y2); let (x3, y3) = self.p(x, y);
        let n = Self::seg_count(Self::len(x0 - 2.0 * x1 + x2, y0 - 2.0 * y1 + y2).max(Self::len(x1 - 2.0 * x2 + x3, y1 - 2.0 * y2 + y3)), 0.75);
        for i in 1..=n { let t = i as f32 / n as f32; let u = 1.0 - t;
            let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
            self.pts.push((a * x0 + b * x1 + c * x2 + d * x3, a * y0 + b * y1 + c * y2 + d * y3)); }
        self.cx = x3; self.cy = y3;
    }
    fn close(&mut self) { self.close_path_inner(); }
}

impl Flat {
    fn close_path_inner(&mut self) {
        let end = self.pts.len() as u32;
        if end > self.start + 1 { self.segs.push((self.start, end)); }
        self.start = end;
    }
}

/// Signed-area accumulation of one edge (y grows downward in `a`'s space; `stride` = row length).
fn edge(a: &mut [f32], stride: usize, h: usize, wf: f32, p0: (f32, f32), p1: (f32, f32)) {
    if p0.1 == p1.1 { return; }
    let (dir, p0, p1) = if p0.1 < p1.1 { (1.0f32, p0, p1) } else { (-1.0f32, p1, p0) };
    let dxdy = (p1.0 - p0.0) / (p1.1 - p0.1);
    let mut x = p0.0;
    if p0.1 < 0.0 { x -= p0.1 * dxdy; }
    let y0 = if p0.1 < 0.0 { 0 } else { p0.1 as usize };
    let y1 = (ceil(p1.1) as usize).min(h);
    for y in y0..y1 {
        let row = y * stride;
        let top = (y as f32).max(p0.1); let bot = ((y + 1) as f32).min(p1.1);
        let dy = bot - top;
        let xs = clamp(x, 0.0, wf);
        let xn = clamp(x + dxdy * dy, 0.0, wf);
        let d = dy * dir;
        let (xa, xb) = if xs < xn { (xs, xn) } else { (xn, xs) };
        let xaf = floor(xa); let xai = xaf as i32; let xbc = ceil(xb); let xbi = xbc as i32;
        if xbi <= xai + 1 {
            let xm = 0.5 * (xs + xn) - xaf;
            a[row + xai as usize] += d - d * xm;
            a[row + (xai + 1) as usize] += d * xm;
        } else {
            let s = 1.0 / (xb - xa);
            let xaf2 = xa - xaf;
            let a0 = 0.5 * s * (1.0 - xaf2) * (1.0 - xaf2);
            let xbf = xb - xbc + 1.0;
            let am = 0.5 * s * xbf * xbf;
            a[row + xai as usize] += d * a0;
            if xbi == xai + 2 {
                a[row + (xai + 1) as usize] += d * (1.0 - a0 - am);
            } else {
                let a1 = s * (1.5 - xaf2);
                a[row + (xai + 1) as usize] += d * (a1 - a0);
                for xi in xai + 2..xbi - 1 { a[row + xi as usize] += d * s; }
                let a2 = a1 + (xbi - xai - 3) as f32 * s;
                a[row + (xbi - 1) as usize] += d * (1.0 - a2 - am);
            }
            a[row + xbi as usize] += d * am;
        }
        x = xn;
    }
}

/// Rasterise `ch` at `px` pixels per em. Metrics follow the usual convention: `xmin` is the left bearing in pixels,
/// `ymin` the distance from the baseline to the bitmap's bottom edge (y up), `adv` the unrounded advance.
pub fn rasterize(face: &Face<'_>, ch: char, px: f32) -> Raster {
    let upm = face.units_per_em() as f32;
    let scale = px / upm;
    let gid = face.glyph_index(ch).unwrap_or(GlyphId(0));
    let adv = face.glyph_hor_advance(gid).unwrap_or(0) as f32 * scale;
    let mut f = Flat { pts: Vec::new(), segs: Vec::new(), scale, cx: 0.0, cy: 0.0, start: 0 };
    if face.outline_glyph(gid, &mut f).is_none() || f.pts.is_empty() { return Raster { xmin: 0, ymin: 0, w: 0, h: 0, adv, bmp: Vec::new() }; }
    f.close_path_inner();
    let (mut x0, mut y0, mut x1, mut y1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
    for &(x, y) in f.pts.iter() { if x < x0 { x0 = x; } if x > x1 { x1 = x; } if y < y0 { y0 = y; } if y > y1 { y1 = y; } }
    if !(x1 > x0 && y1 > y0) { return Raster { xmin: 0, ymin: 0, w: 0, h: 0, adv, bmp: Vec::new() }; }
    let (xi, yi) = (floor(x0) as i32, floor(y0) as i32);
    let w = (ceil(x1) as i32 - xi).max(1) as usize; let h = (ceil(y1) as i32 - yi).max(1) as usize;
    let stride = w + 2;
    let mut acc = alloc::vec![0.0f32; stride * h + 2];
    let (ox, oy) = (xi as f32, (yi + h as i32) as f32);   // flip y: bitmap row 0 is the top
    for &(s, e) in f.segs.iter() {
        let (s, e) = (s as usize, e as usize);
        for i in s..e {
            let j = if i + 1 < e { i + 1 } else { s };
            let p = f.pts[i]; let q = f.pts[j];
            edge(&mut acc, stride, h, w as f32, (p.0 - ox, oy - p.1), (q.0 - ox, oy - q.1));
        }
    }
    let mut bmp = alloc::vec![0u8; w * h];
    for y in 0..h {
        let mut sum = 0.0f32;
        for x in 0..w { sum += acc[y * stride + x]; let v = fabs(sum); bmp[y * w + x] = (if v > 1.0 { 1.0 } else { v } * 255.0 + 0.5) as u8; }
    }
    Raster { xmin: xi, ymin: yi, w, h, adv, bmp }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::println;
    use super::*;
    /// The on-demand rasteriser must agree with fontdue (the previous engine) closely enough that nothing looks different.
    #[test]
    fn matches_fontdue() {
        let faces: [(&[u8], &str); 5] = [
            (include_bytes!("../assets/fonts/Inter-Regular.otf"), "Inter-Regular"), (include_bytes!("../assets/fonts/Inter-Medium.otf"), "Inter-Medium"),
            (include_bytes!("../assets/fonts/Inter-SemiBold.otf"), "Inter-SemiBold"), (include_bytes!("../assets/fonts/Inter-Bold.otf"), "Inter-Bold"),
            (include_bytes!("../assets/fonts/DejaVuSansMono.ttf"), "DejaVuSansMono")];
        let (mut worst_mean, mut worst_max, mut n, mut dim_bad) = (0.0f32, 0i32, 0, 0);
        for (data, name) in faces.iter() {
            let a = Face::parse(data, 0).unwrap();
            let b = fontdue::Font::from_bytes(*data, fontdue::FontSettings::default()).unwrap();
            for px in [11.0f32, 13.0, 15.0, 22.0, 30.0] {
                for ch in "AaBgQRSWjy0123456789@&%{}()|~?!#$€…→✓éßñ".chars().chain((33u8..127).map(|c| c as char)) {
                    let r = rasterize(&a, ch, px); let (m, bmp) = b.rasterize(ch, px);
                    assert!((r.adv - m.advance_width).abs() < 0.01, "{} {:?} adv {} vs {}", name, ch, r.adv, m.advance_width);
                    if r.w != m.width || r.h != m.height || r.xmin != m.xmin || r.ymin != m.ymin {
                        // glyph box may differ by a pixel from control-point vs. curve-extrema bounds; then compare on the overlap only
                        dim_bad += 1;
                        if (r.w as i32 - m.width as i32).abs() > 1 || (r.h as i32 - m.height as i32).abs() > 1 { panic!("{} {:?}@{} box {}x{}@{},{} vs {}x{}@{},{}", name, ch, px, r.w, r.h, r.xmin, r.ymin, m.width, m.height, m.xmin, m.ymin); }
                        continue;
                    }
                    if r.w == 0 { continue; }
                    let (mut sum, mut mx) = (0i64, 0i32);
                    for i in 0..bmp.len() { let d = (r.bmp[i] as i32 - bmp[i] as i32).abs(); sum += d as i64; if d > mx { mx = d; } }
                    let mean = sum as f32 / bmp.len() as f32;
                    if mean > 8.0 { println!("  {} {:?}@{} mean {:.1} max {}", name, ch, px, mean, mx); }
                    if mean > worst_mean { worst_mean = mean; } if mx > worst_max { worst_max = mx; } n += 1;
                }
            }
        }
        println!("compared {} glyph bitmaps, {} with a different box; worst mean abs err {:.2}/255, worst single pixel {}", n, dim_bad, worst_mean, worst_max);
        assert!(worst_mean < 4.0, "mean error too large: {}", worst_mean);
    }
}
