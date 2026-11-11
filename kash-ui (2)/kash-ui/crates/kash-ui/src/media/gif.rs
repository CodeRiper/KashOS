//! GIF decoder: LZW, global/local palettes, interlacing, transparency, disposal methods and animation (frames are composited).
use alloc::vec::Vec;
use super::*;

fn le16(b: &[u8], o: usize) -> usize { u16::from_le_bytes([b[o], b[o + 1]]) as usize }

/// Concatenate a run of data sub-blocks starting at `p`; returns the bytes and the position after the terminator.
fn sub_blocks(d: &[u8], mut p: usize) -> Result<(Vec<u8>, usize), MediaError> {
    let mut v = Vec::new();
    loop {
        let n = *d.get(p).ok_or(MediaError::Corrupt("Truncated GIF"))? as usize; p += 1;
        if n == 0 { return Ok((v, p)); }
        v.extend_from_slice(d.get(p..p + n).ok_or(MediaError::Corrupt("Truncated GIF"))?); p += n;
    }
}

fn lzw(data: &[u8], min: u32, out_len: usize) -> Vec<u8> {
    let clear = 1u32 << min; let end = clear + 1;
    let mut prefix = [0u16; 4096]; let mut suffix = [0u8; 4096]; let mut len_of = [0u16; 4096];
    for i in 0..clear as usize { suffix[i] = i as u8; len_of[i] = 1; }
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let (mut bits, mut nb, mut pos) = (0u32, 0u32, 0usize);
    let (mut size, mut next, mut prev) = (min + 1, end + 1, u32::MAX);
    let mut first = 0u8;
    while out.len() < out_len {
        while nb < size { if pos >= data.len() { return out; } bits |= (data[pos] as u32) << nb; pos += 1; nb += 8; }
        let code = bits & ((1 << size) - 1); bits >>= size; nb -= size;
        if code == clear { size = min + 1; next = end + 1; prev = u32::MAX; continue; }
        if code == end { break; }
        if prev == u32::MAX { if code >= clear { break; } out.push(code as u8); first = code as u8; prev = code; continue; }
        let cur;
        if code < next { cur = code; } else if code == next && next < 4096 { cur = prev; } else { break; }
        // emit the string for `cur` (and, for the KwKwK case, its first byte again)
        let n = len_of[cur as usize] as usize; let at = out.len(); out.resize(at + n, 0);
        let mut c = cur as usize; let mut i = n;
        while i > 0 { i -= 1; out[at + i] = suffix[c]; if i > 0 { c = prefix[c] as usize; } }
        let f = out[at];
        if code == next { out.push(f); }
        if next < 4096 {
            prefix[next as usize] = prev as u16; suffix[next as usize] = f; len_of[next as usize] = len_of[prev as usize] + 1; next += 1;
            if next == (1 << size) && size < 12 { size += 1; }
        }
        first = f; prev = code;
    }
    let _ = first;
    out
}

pub fn decode(d: &[u8], o: &DecodeOpts) -> Result<Picture, MediaError> {
    let bad = |s: &'static str| MediaError::Corrupt(s);
    if d.len() < 13 { return Err(bad("Truncated GIF")); }
    let (w, h) = (le16(d, 6), le16(d, 8));
    if w == 0 || h == 0 { return Err(bad("Bad GIF size")); }
    if w * h * 4 > o.max_bytes { return Err(MediaError::TooLarge); }
    let flags = d[10]; let mut p = 13;
    let mut gct: Vec<u32> = Vec::new();
    if flags & 0x80 != 0 { let n = 2usize << (flags & 7); for i in 0..n { let q = p + i * 3; if q + 3 > d.len() { return Err(bad("Truncated GIF")); } gct.push(argb(255, d[q], d[q + 1], d[q + 2])); } p += n * 3; }
    let mut canvas: Vec<u32> = alloc::vec![0; w * h];
    let mut saved: Option<Vec<u32>> = None;
    let mut frames: Vec<Frame> = Vec::new();
    let (mut delay, mut trans, mut disp) = (0u32, -1i32, 0u8);
    let mut prev_rect = (0usize, 0usize, 0usize, 0usize); let mut prev_disp = 0u8;
    let sc_probe = Scaler::new(w as u32, h as u32, o.max_dim);
    let (ow, oh) = (sc_probe.ow, sc_probe.oh);
    let mut alpha_any = false;
    while p < d.len() {
        match d[p] {
            0x21 => {
                let label = *d.get(p + 1).ok_or(bad("Truncated GIF"))?;
                if label == 0xF9 && d.len() > p + 7 { let f = d[p + 3]; disp = (f >> 2) & 7; delay = le16(d, p + 4) as u32 * 10; trans = if f & 1 != 0 { d[p + 6] as i32 } else { -1 }; }
                let (_, np) = sub_blocks(d, p + 2)?; p = np;
            }
            0x2C => {
                if p + 10 > d.len() { return Err(bad("Truncated GIF")); }
                let (fx, fy, fw, fh) = (le16(d, p + 1), le16(d, p + 3), le16(d, p + 5), le16(d, p + 7));
                let fl = d[p + 9]; p += 10;
                let mut lct: Vec<u32> = Vec::new();
                if fl & 0x80 != 0 { let n = 2usize << (fl & 7); for i in 0..n { let q = p + i * 3; if q + 3 > d.len() { return Err(bad("Truncated GIF")); } lct.push(argb(255, d[q], d[q + 1], d[q + 2])); } p += n * 3; }
                let pal: &Vec<u32> = if lct.is_empty() { &gct } else { &lct };
                let min = *d.get(p).ok_or(bad("Truncated GIF"))? as u32; p += 1;
                if !(1..=11).contains(&min) { return Err(bad("Bad GIF code size")); }
                let (data, np) = sub_blocks(d, p)?; p = np;
                // apply the previous frame's disposal
                match prev_disp { 2 => { let (px, py, pw, ph) = prev_rect; for y in py..(py + ph).min(h) { for x in px..(px + pw).min(w) { canvas[y * w + x] = 0; } } } 3 => { if let Some(s) = saved.take() { canvas = s; } } _ => {} }
                if disp == 3 { saved = Some(canvas.clone()); }
                let idx = lzw(&data, min, fw * fh);
                let rows: Vec<usize> = if fl & 0x40 != 0 { let mut r = Vec::with_capacity(fh); for (s, st) in [(0, 8), (4, 8), (2, 4), (1, 2)] { let mut y = s; while y < fh { r.push(y); y += st; } } r } else { (0..fh).collect() };
                for (i, &ry) in rows.iter().enumerate() {
                    let y = fy + ry; if y >= h { continue; }
                    for x in 0..fw { let k = i * fw + x; if k >= idx.len() { break; } let c = idx[k] as i32; if c == trans { continue; } if fx + x < w { canvas[y * w + fx + x] = pal.get(c as usize).copied().unwrap_or(0xFF000000); } }
                }
                prev_rect = (fx, fy, fw, fh); prev_disp = disp;
                let mut sc = Scaler::new(w as u32, h as u32, o.max_dim);
                for y in 0..h { sc.push_row(&canvas[y * w..(y + 1) * w]); }
                let (px, _, _, a) = sc.finish(); if a { alpha_any = true; }
                frames.push(Frame { px, delay_ms: if delay < 20 { 100 } else { delay } });
                if frames.len() >= o.max_frames || frames.len() * ow as usize * oh as usize * 4 > o.max_bytes { break; }
                // a new graphics control block applies to the next frame only
                delay = 0; trans = -1; disp = 0;
            }
            0x3B => break,
            _ => return Err(bad("Bad GIF block")),
        }
    }
    if frames.is_empty() { return Err(bad("GIF has no frames")); }
    Ok(Picture { w: ow, h: oh, src_w: w as u32, src_h: h as u32, frames, orientation: 1, format: "GIF", has_alpha: alpha_any })
}
