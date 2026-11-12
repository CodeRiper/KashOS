//! BMP decoder: 1/4/8-bit palette, 16/24/32-bit, BI_RGB and BI_BITFIELDS, bottom-up and top-down. RLE-compressed BMPs are refused.
use alloc::vec::Vec;
use super::*;

fn le16(b: &[u8], o: usize) -> u32 { u16::from_le_bytes([b[o], b[o + 1]]) as u32 }
fn le32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }

pub fn decode(d: &[u8], o: &DecodeOpts) -> Result<Picture, MediaError> {
    let bad = |s: &'static str| MediaError::Corrupt(s);
    if d.len() < 26 { return Err(bad("Truncated BMP")); }
    let data_off = le32(d, 10) as usize; let hsz = le32(d, 14) as usize;
    let (w, h, bpp, comp, ncol, top_down);
    if hsz == 12 { w = le16(d, 18); h = le16(d, 20); bpp = le16(d, 24); comp = 0; ncol = 0; top_down = false; }
    else if hsz >= 40 && d.len() >= 14 + hsz {
        w = le32(d, 18); let hh = le32(d, 22) as i32; h = hh.unsigned_abs(); top_down = hh < 0; bpp = le16(d, 28); comp = le32(d, 30); ncol = le32(d, 46) as usize;
    } else { return Err(bad("Unsupported BMP header")); }
    if w == 0 || h == 0 || w > 32768 || h > 32768 { return Err(bad("Bad BMP size")); }
    if comp != 0 && comp != 3 && comp != 6 { return Err(MediaError::Unsupported("RLE-compressed BMP")); }
    if !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32) { return Err(bad("Bad BMP bit depth")); }
    // channel masks
    let mut masks = if bpp == 16 { [0x7C00u32, 0x3E0, 0x1F, 0] } else { [0xFF0000, 0xFF00, 0xFF, 0] };
    let mut mpos = 14 + hsz;
    if (comp == 3 || comp == 6) && hsz >= 40 { if hsz >= 52 { masks[0] = le32(d, 54); masks[1] = le32(d, 58); masks[2] = le32(d, 62); if hsz >= 56 { masks[3] = le32(d, 66); } } else if d.len() >= mpos + 12 { masks = [le32(d, mpos), le32(d, mpos + 4), le32(d, mpos + 8), 0]; mpos += 12; } }
    let pal_off = if hsz == 12 { 26 } else { 14 + hsz + if comp == 3 && hsz == 40 { 12 } else if comp == 6 && hsz == 40 { 16 } else { 0 } };
    let mut pal: Vec<u32> = Vec::new();
    if bpp <= 8 {
        let n = if ncol == 0 || ncol > (1 << bpp) { 1usize << bpp } else { ncol };
        let esz = if hsz == 12 { 3 } else { 4 };
        for i in 0..n { let q = pal_off + i * esz; if q + 3 <= d.len() { pal.push(argb(255, d[q + 2], d[q + 1], d[q])); } }
    }
    let stride = ((w as usize * bpp as usize + 31) / 32) * 4;
    if data_off + stride * h as usize > d.len() + stride { return Err(bad("Truncated BMP")); }
    if stride * h as usize > o.max_bytes * 2 { return Err(MediaError::TooLarge); }
    let ext = |v: u32, m: u32| -> u32 { if m == 0 { return 255; } let sh = m.trailing_zeros(); let n = (m >> sh).count_ones(); let x = (v & m) >> sh; if n >= 8 { x >> (n - 8) } else { (x * 255) / ((1 << n) - 1) } };
    let has_amask = masks[3] != 0;
    let mut sc = Scaler::new(w, h, o.max_dim);
    let mut line: Vec<u32> = alloc::vec![0; w as usize];
    let mut any_alpha = false;
    // BMP rows are stored bottom-up unless the height is negative; walking the file bottom-up yields top-down rows for the scaler
    let order: Vec<usize> = if top_down { (0..h as usize).collect() } else { (0..h as usize).rev().collect() };
    for y in order {
        let ro = data_off + y * stride;
        let row = match d.get(ro..ro + stride.min(d.len().saturating_sub(ro))) { Some(r) if !r.is_empty() => r, _ => { for v in line.iter_mut() { *v = 0xFF000000; } sc.push_row(&line); continue; } };
        for x in 0..w as usize {
            line[x] = match bpp {
                1 | 4 | 8 => { let per = 8 / bpp as usize; let byte = row.get(x / per).copied().unwrap_or(0); let sh = 8 - bpp as usize * (x % per + 1); pal.get(((byte >> sh) & ((1u16 << bpp) - 1) as u8) as usize).copied().unwrap_or(0xFF000000) }
                24 => { let q = x * 3; if q + 2 < row.len() { argb(255, row[q + 2], row[q + 1], row[q]) } else { 0xFF000000 } }
                _ => {
                    let q = x * (bpp as usize / 8); if q + bpp as usize / 8 > row.len() { 0xFF000000 } else {
                    let v = if bpp == 16 { le16(row, q) } else { le32(row, q) };
                    let a = if has_amask { ext(v, masks[3]) } else { 255 };
                    if a != 255 { any_alpha = true; }
                    argb(a as u8, ext(v, masks[0]) as u8, ext(v, masks[1]) as u8, ext(v, masks[2]) as u8) }
                }
            };
        }
        sc.push_row(&line);
    }
    let _ = mpos;
    let (px, ow, oh, alpha) = sc.finish();
    Ok(Picture { w: ow, h: oh, src_w: w, src_h: h, frames: alloc::vec![Frame { px, delay_ms: 0 }], orientation: 1, format: "BMP", has_alpha: alpha || any_alpha })
}
