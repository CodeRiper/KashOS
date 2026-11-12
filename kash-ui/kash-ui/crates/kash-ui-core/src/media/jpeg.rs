//! Baseline JPEG decoder (SOF0/SOF1, 8-bit, Huffman): greyscale and YCbCr/RGB, any common chroma subsampling, restart markers,
//! EXIF orientation. Decodes one MCU row at a time and pushes it through the [`Scaler`], so memory stays small for huge photos.
//! Progressive (SOF2), arithmetic-coded, 12-bit and CMYK files are refused with `Unsupported` — a kernel codec can take those.
use alloc::vec::Vec;
use super::*;

const ZZ: [u8; 64] = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63];

#[derive(Clone)]
struct Huff { look: [u16; 512], maxcode: [i32; 18], valptr: [i32; 17], mincode: [i32; 17], vals: Vec<u8>, ok: bool }
impl Huff {
    fn empty() -> Huff { Huff { look: [0; 512], maxcode: [-1; 18], valptr: [0; 17], mincode: [0; 17], vals: Vec::new(), ok: false } }
    fn new(counts: &[u8; 16], vals: &[u8]) -> Huff {
        let mut h = Huff::empty(); h.vals = vals.to_vec(); h.ok = true;
        let (mut code, mut k) = (0i32, 0i32);
        for l in 1..=16usize {
            h.valptr[l] = k; h.mincode[l] = code;
            for _ in 0..counts[l - 1] {
                if l <= 9 { let rev = code << (9 - l); for f in 0..(1 << (9 - l)) { h.look[(rev + f) as usize] = ((l as u16) << 8) | *vals.get(k as usize).unwrap_or(&0) as u16; } }
                code += 1; k += 1;
            }
            h.maxcode[l] = if counts[l - 1] > 0 { code - 1 } else { -1 };
            code <<= 1;
        }
        h.maxcode[17] = i32::MAX;
        h
    }
}

struct BitR<'a> { d: &'a [u8], pos: usize, acc: u64, n: u32, marker: bool }
impl<'a> BitR<'a> {
    fn fill(&mut self) {
        while self.n <= 56 {
            let b = if self.marker || self.pos >= self.d.len() { 0 } else {
                let b = self.d[self.pos];
                if b == 0xFF { match self.d.get(self.pos + 1).copied() { Some(0) => { self.pos += 2; 0xFF } _ => { self.marker = true; 0 } } } else { self.pos += 1; b }
            };
            self.acc |= (b as u64) << (56 - self.n); self.n += 8;
        }
    }
    #[inline] fn peek(&mut self, k: u32) -> u32 {
        if k == 0 { return 0; }
        let k = k.min(64);
        if self.n < k { self.fill(); }
        (self.acc.checked_shr(64 - k).unwrap_or(0)) as u32
    }
    #[inline] fn skip(&mut self, k: u32) {
        let k = k.min(64);
        self.acc = self.acc.checked_shl(k).unwrap_or(0);
        self.n = self.n.saturating_sub(k);
    }
    #[inline] fn get(&mut self, k: u32) -> i32 {
        if k == 0 || k > 31 { return 0; }
        let v = self.peek(k);
        self.skip(k);
        v as i32
    }
    #[inline] fn sym(&mut self, h: &Huff) -> Option<u8> {
        let p = self.peek(16);
        let e = h.look[(p >> 7) as usize];
        if e != 0 { self.skip((e >> 8) as u32); return Some(e as u8); }
        for l in 10..=16usize { let code = (p >> (16 - l)) as i32; if h.maxcode[l] >= 0 && code <= h.maxcode[l] && code >= h.mincode[l] { self.skip(l as u32); return h.vals.get((h.valptr[l] + code - h.mincode[l]) as usize).copied(); } }
        None
    }
    /// After a restart interval: drop buffered bits and step over the RSTn marker.
    fn restart(&mut self) -> bool {
        self.acc = 0; self.n = 0; self.marker = false;
        while self.pos + 1 < self.d.len() {
            if self.d[self.pos] == 0xFF && (0xD0..=0xD7).contains(&self.d[self.pos + 1]) { self.pos += 2; return true; }
            if self.d[self.pos] == 0xFF && self.d[self.pos + 1] != 0 && self.d[self.pos + 1] != 0xFF { return false; }
            self.pos += 1;
        }
        false
    }
}

#[inline] fn extend(v: i32, s: u32) -> i32 { if s == 0 || s > 30 { 0 } else if v < (1 << (s - 1)) { v.wrapping_add(1).wrapping_sub(1 << s) } else { v } }
#[inline] fn clamp8(v: i32) -> u8 { v.clamp(0, 255) as u8 }

/// Integer inverse DCT (the classic jidctint / stb_image formulation, 12 fractional bits). Writes an 8×8 block of samples.
fn idct(coef: &[i32; 64], out: &mut [u8], stride: usize) {
    const fn f(x: f32) -> i32 { (x * 4096.0 + 0.5) as i32 }
    let mut tmp = [0i32; 64];
    macro_rules! one_d { ($s0:expr,$s1:expr,$s2:expr,$s3:expr,$s4:expr,$s5:expr,$s6:expr,$s7:expr) => {{
        let (mut p2, mut p3) = ($s2 as i64, $s6 as i64);
        let mut p1 = (p2 + p3) * f(0.5411961) as i64;
        let mut t2 = p1 + p3 * f(-1.847759065) as i64;
        let mut t3 = p1 + p2 * f(0.765366865) as i64;
        p2 = $s0 as i64; p3 = $s4 as i64;
        let mut t0 = (p2 + p3) * 4096; let mut t1 = (p2 - p3) * 4096;
        let x0 = t0 + t3; let x3 = t0 - t3; let x1 = t1 + t2; let x2 = t1 - t2;
        t0 = $s7 as i64; t1 = $s5 as i64; t2 = $s3 as i64; t3 = $s1 as i64;
        p3 = t0 + t2; let mut p4 = t1 + t3; p1 = t0 + t3; p2 = t1 + t2;
        let p5 = (p3 + p4) * f(1.175875602) as i64;
        t0 *= f(0.298631336) as i64; t1 *= f(2.053119869) as i64; t2 *= f(3.072711026) as i64; t3 *= f(1.501321110) as i64;
        p1 = p5 + p1 * f(-0.899976223) as i64; p2 = p5 + p2 * f(-2.562915447) as i64; p3 *= f(-1.961570560) as i64; p4 *= f(-0.390180644) as i64;
        t3 += p1 + p4; t2 += p2 + p3; t1 += p2 + p4; t0 += p1 + p3;
        (x0, x1, x2, x3, t0, t1, t2, t3)
    }}; }
    for c in 0..8 {
        if coef[8 + c] == 0 && coef[16 + c] == 0 && coef[24 + c] == 0 && coef[32 + c] == 0 && coef[40 + c] == 0 && coef[48 + c] == 0 && coef[56 + c] == 0 {
            let dc = (coef[c] as i64) * 4; for r in 0..8 { tmp[r * 8 + c] = dc as i32; } continue;
        }
        let (x0, x1, x2, x3, t0, t1, t2, t3) = one_d!(coef[c], coef[8 + c], coef[16 + c], coef[24 + c], coef[32 + c], coef[40 + c], coef[48 + c], coef[56 + c]);
        let (x0, x1, x2, x3) = (x0 + 512, x1 + 512, x2 + 512, x3 + 512);
        tmp[c] = ((x0 + t3) >> 10) as i32; tmp[56 + c] = ((x0 - t3) >> 10) as i32; tmp[8 + c] = ((x1 + t2) >> 10) as i32; tmp[48 + c] = ((x1 - t2) >> 10) as i32;
        tmp[16 + c] = ((x2 + t1) >> 10) as i32; tmp[40 + c] = ((x2 - t1) >> 10) as i32; tmp[24 + c] = ((x3 + t0) >> 10) as i32; tmp[32 + c] = ((x3 - t0) >> 10) as i32;
    }
    for r in 0..8 {
        let v = &tmp[r * 8..r * 8 + 8];
        let (x0, x1, x2, x3, t0, t1, t2, t3) = one_d!(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]);
        let k = 65536i64 + ((128i64) << 17);
        let (x0, x1, x2, x3) = (x0 + k, x1 + k, x2 + k, x3 + k);
        let o = &mut out[r * stride..r * stride + 8];
        o[0] = clamp8(((x0 + t3) >> 17) as i32); o[7] = clamp8(((x0 - t3) >> 17) as i32); o[1] = clamp8(((x1 + t2) >> 17) as i32); o[6] = clamp8(((x1 - t2) >> 17) as i32);
        o[2] = clamp8(((x2 + t1) >> 17) as i32); o[5] = clamp8(((x2 - t1) >> 17) as i32); o[3] = clamp8(((x3 + t0) >> 17) as i32); o[4] = clamp8(((x3 - t0) >> 17) as i32);
    }
}

struct Comp { id: u8, h: usize, v: usize, tq: usize, td: usize, ta: usize, pred: i32, bw: usize, plane: Vec<u8> }

fn exif_orientation(app1: &[u8]) -> u8 {
    if app1.len() < 14 || &app1[..6] != b"Exif\0\0" { return 1; }
    let t = &app1[6..]; let le = &t[..2] == b"II";
    let r16 = |o: usize| -> Option<u32> { let b = t.get(o..o + 2)?; Some(if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) } as u32) };
    let r32 = |o: usize| -> Option<u32> { let b = t.get(o..o + 4)?; Some(if le { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) } else { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }) };
    let ifd = match r32(4) { Some(v) => v as usize, None => return 1 };
    let n = match r16(ifd) { Some(v) => v as usize, None => return 1 };
    for i in 0..n.min(64) { let e = ifd + 2 + i * 12; if r16(e) == Some(0x0112) { let v = r16(e + 8).unwrap_or(1) as u8; return if (1..=8).contains(&v) { v } else { 1 }; } }
    1
}

/// Image size from the headers only (cheap; used for the info panel and size checks).
pub fn size(d: &[u8]) -> Option<(u32, u32)> {
    let mut p = 2;
    while p + 4 <= d.len() {
        if d[p] != 0xFF { p += 1; continue; }
        let m = d[p + 1]; if m == 0xFF { p += 1; continue; }
        if (0xC0..=0xCF).contains(&m) && m != 0xC4 && m != 0xC8 && m != 0xCC { return if p + 9 <= d.len() { Some((u16::from_be_bytes([d[p + 7], d[p + 8]]) as u32, u16::from_be_bytes([d[p + 5], d[p + 6]]) as u32)) } else { None }; }
        if m == 0xD8 || (0xD0..=0xD7).contains(&m) || m == 0x01 { p += 2; continue; }
        p += 2 + u16::from_be_bytes([d[p + 2], d[p + 3]]) as usize;
    }
    None
}

pub fn decode(d: &[u8], o: &DecodeOpts) -> Result<Picture, MediaError> {
    let bad = |s: &'static str| MediaError::Corrupt(s);
    let mut qt = [[0i32; 64]; 4];
    let mut dc: [Huff; 4] = [Huff::empty(), Huff::empty(), Huff::empty(), Huff::empty()];
    let mut ac: [Huff; 4] = [Huff::empty(), Huff::empty(), Huff::empty(), Huff::empty()];
    let mut comps: Vec<Comp> = Vec::new();
    let (mut w, mut h) = (0usize, 0usize);
    let mut ri = 0usize; let mut orient = 1u8; let mut adobe: Option<u8> = None;
    let mut p = 2usize;
    let mut sof = false;
    loop {
        if p + 4 > d.len() { return Err(bad("Truncated JPEG")); }
        if d[p] != 0xFF { p += 1; continue; }
        let m = d[p + 1];
        if m == 0xFF { p += 1; continue; }
        if m == 0xD8 || m == 0x01 || (0xD0..=0xD7).contains(&m) { p += 2; continue; }
        if m == 0xD9 { return Err(bad("JPEG has no image data")); }
        let len = u16::from_be_bytes([d[p + 2], d[p + 3]]) as usize;
        let seg = d.get(p + 4..p + 2 + len).ok_or(bad("Truncated JPEG"))?;
        match m {
            0xDB => { let mut q = 0; while q < seg.len() { let (pr, id) = (seg[q] >> 4, (seg[q] & 15) as usize); q += 1; if id > 3 { return Err(bad("Bad quantisation table")); } for i in 0..64 { if pr == 0 { qt[id][i] = *seg.get(q + i).ok_or(bad("Bad DQT"))? as i32; } else { let b = seg.get(q + i * 2..q + i * 2 + 2).ok_or(bad("Bad DQT"))?; qt[id][i] = u16::from_be_bytes([b[0], b[1]]) as i32; } } q += if pr == 0 { 64 } else { 128 }; } }
            0xC4 => {
                let mut q = 0;
                while q + 17 <= seg.len() {
                    let (cls, id) = (seg[q] >> 4, (seg[q] & 15) as usize); let mut counts = [0u8; 16]; counts.copy_from_slice(&seg[q + 1..q + 17]);
                    let n: usize = counts.iter().map(|c| *c as usize).sum(); q += 17;
                    let vals = seg.get(q..q + n).ok_or(bad("Bad DHT"))?; q += n;
                    if id > 3 { return Err(bad("Bad Huffman table")); }
                    if cls == 0 { dc[id] = Huff::new(&counts, vals); } else { ac[id] = Huff::new(&counts, vals); }
                }
            }
            0xC0 | 0xC1 => {
                if seg.len() < 6 { return Err(bad("Bad SOF")); }
                if seg[0] != 8 { return Err(MediaError::Unsupported("12-bit JPEG")); }
                h = u16::from_be_bytes([seg[1], seg[2]]) as usize; w = u16::from_be_bytes([seg[3], seg[4]]) as usize;
                let n = seg[5] as usize;
                if w == 0 || h == 0 { return Err(bad("Bad JPEG size")); }
                if n != 1 && n != 3 { return Err(MediaError::Unsupported(if n == 4 { "CMYK JPEG" } else { "Unusual JPEG components" })); }
                if seg.len() < 6 + n * 3 { return Err(bad("Bad SOF")); }
                comps.clear();
                for i in 0..n { let c = &seg[6 + i * 3..9 + i * 3]; let (hh, vv) = ((c[1] >> 4) as usize, (c[1] & 15) as usize); if !(1..=4).contains(&hh) || !(1..=4).contains(&vv) || c[2] > 3 { return Err(bad("Bad JPEG component")); } comps.push(Comp { id: c[0], h: hh, v: vv, tq: c[2] as usize, td: 0, ta: 0, pred: 0, bw: 0, plane: Vec::new() }); }
                sof = true;
            }
            0xC2 => return Err(MediaError::Unsupported("Progressive JPEG needs a kernel codec")),
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return Err(MediaError::Unsupported("Lossless / arithmetic-coded JPEG")),
            0xDD => { if seg.len() >= 2 { ri = u16::from_be_bytes([seg[0], seg[1]]) as usize; } }
            0xE1 => { if orient == 1 { orient = exif_orientation(seg); } }
            0xEE => { if seg.len() >= 12 && &seg[..5] == b"Adobe" { adobe = Some(seg[11]); } }
            0xDA => {
                if !sof { return Err(bad("JPEG scan before frame header")); }
                let ns = *seg.first().ok_or(bad("Bad SOS"))? as usize;
                if ns != comps.len() { return Err(MediaError::Unsupported("Multi-scan baseline JPEG")); }
                for i in 0..ns { let (cid, t) = (seg[1 + i * 2], seg[2 + i * 2]); let c = comps.iter_mut().find(|c| c.id == cid).ok_or(bad("Bad scan component"))?; c.td = (t >> 4) as usize & 3; c.ta = (t & 15) as usize & 3; }
                p += 2 + len; break;
            }
            _ => {}
        }
        p += 2 + len;
    }
    for c in &comps { if !dc[c.td].ok || !ac[c.ta].ok { return Err(MediaError::Unsupported("JPEG without Huffman tables")); } }
    if comps.len() == 1 { comps[0].h = 1; comps[0].v = 1; }
    let (hmax, vmax) = (comps.iter().map(|c| c.h).max().unwrap(), comps.iter().map(|c| c.v).max().unwrap());
    let (mx, my) = ((w + 8 * hmax - 1) / (8 * hmax), (h + 8 * vmax - 1) / (8 * vmax));
    // thumbnails (≥ 8× reduction): skip the AC coefficients and the IDCT, one sample per 8×8 block ("DC-only" decode)
    let dc_only = Scaler::new(w as u32, h as u32, o.max_dim).f >= 8;
    let bs = if dc_only { 1 } else { 8 };
    let (wo, ho) = if dc_only { ((w + 7) / 8, (h + 7) / 8) } else { (w, h) };
    let plane_bytes: usize = comps.iter().map(|c| mx * c.h * bs * c.v * bs).sum();
    if plane_bytes + wo * 4 > o.max_bytes { return Err(MediaError::TooLarge); }
    for c in comps.iter_mut() { c.bw = mx * c.h * bs; c.plane = alloc::vec![0u8; c.bw * c.v * bs]; }
    let rgb = comps.len() == 3 && (adobe == Some(0) || (comps[0].id == b'R' && comps[1].id == b'G' && comps[2].id == b'B'));
    let mut br = BitR { d: &d[p..], pos: 0, acc: 0, n: 0, marker: false };
    let mut sc = Scaler::new(wo as u32, ho as u32, o.max_dim);
    let mut row: Vec<u32> = alloc::vec![0; wo];
    let mut coef = [0i32; 64];
    let mut count = 0usize;
    // per-component horizontal source index for each output x (nearest-neighbour chroma replication)
    let xmap: Vec<Vec<u32>> = comps.iter().map(|c| (0..wo).map(|x| (x * c.h / hmax) as u32).collect()).collect();
    for ymcu in 0..my {
        for _xmcu in 0..mx {
            if ri > 0 && count > 0 && count % ri == 0 { br.restart(); for c in comps.iter_mut() { c.pred = 0; } }
            count += 1;
            let xmcu = (count - 1) % mx;
            for ci in 0..comps.len() {
                let (ch, cv, tq, td, ta) = (comps[ci].h, comps[ci].v, comps[ci].tq, comps[ci].td, comps[ci].ta);
                for by in 0..cv { for bx in 0..ch {
                    coef.fill(0);
                    let t = br.sym(&dc[td]).ok_or(bad("Corrupt JPEG data"))? as u32;
                    if t > 16 { return Err(bad("Corrupt JPEG data")); }
                    let diff = extend(br.get(t), t);
                    comps[ci].pred = comps[ci].pred.wrapping_add(diff);
                    coef[0] = comps[ci].pred.wrapping_mul(qt[tq][0]);
                    let mut k = 1;
                    while k < 64 {
                        let rs = br.sym(&ac[ta]).ok_or(bad("Corrupt JPEG data"))?;
                        let (r, s) = ((rs >> 4) as usize, (rs & 15) as u32);
                        if s == 0 { if r == 15 { k += 16; continue; } break; }
                        k += r; if k > 63 { break; }
                        let v = br.get(s);
                        if !dc_only { coef[ZZ[k] as usize] = extend(v, s).wrapping_mul(qt[tq][k]); }
                        k += 1;
                    }
                    let (x0, y0) = ((xmcu * ch + bx) * bs, by * bs);
                    let bw = comps[ci].bw;
                    if dc_only { comps[ci].plane[y0 * bw + x0] = clamp8(((coef[0] + 4) >> 3) + 128); }
                    else { idct(&coef, &mut comps[ci].plane[y0 * bw + x0..], bw); }
                } }
            }
        }
        // finished one MCU row → colour convert the rows that exist and hand them to the scaler
        let rows = (vmax * bs).min(ho - ymcu * vmax * bs);
        for ry in 0..rows {
            for x in 0..wo {
                let s = |ci: usize| -> i32 { let c = &comps[ci]; c.plane[(ry * c.v / vmax) * c.bw + xmap[ci][x] as usize] as i32 };
                row[x] = if comps.len() == 1 { let g = s(0) as u8; argb(255, g, g, g) } else if rgb { argb(255, s(0) as u8, s(1) as u8, s(2) as u8) } else {
                    let (y, cb, cr) = (s(0), s(1) - 128, s(2) - 128);
                    argb(255, clamp8(y + ((91881 * cr) >> 16)), clamp8(y - ((22554 * cb + 46802 * cr) >> 16)), clamp8(y + ((116130 * cb) >> 16)))
                };
            }
            sc.push_row(&row);
        }
    }
    let (px, ow, oh, _) = sc.finish();
    Ok(Picture { w: ow, h: oh, src_w: w as u32, src_h: h as u32, frames: alloc::vec![Frame { px, delay_ms: 0 }], orientation: orient, format: "JPEG", has_alpha: false })
}
