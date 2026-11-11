//! PNG decoder: every colour type and bit depth (1/2/4/8/16), palette + tRNS, Adam7 interlacing. CRCs are not verified.
use alloc::vec::Vec;
use super::*;

fn be32(b: &[u8]) -> u32 { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) }

pub fn decode(d: &[u8], o: &DecodeOpts) -> Result<Picture, MediaError> {
    let bad = |s: &'static str| MediaError::Corrupt(s);
    let mut p = 8;
    let (mut w, mut h, mut depth, mut ctype, mut inter) = (0u32, 0u32, 0u8, 0u8, 0u8);
    let mut pal: Vec<[u8; 4]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();
    let mut seen_ihdr = false;
    while p + 8 <= d.len() {
        let len = be32(&d[p..]) as usize; let ty = &d[p + 4..p + 8];
        let body = d.get(p + 8..p + 8 + len).ok_or(bad("Truncated PNG"))?;
        match ty {
            b"IHDR" => {
                if len < 13 { return Err(bad("Bad IHDR")); }
                w = be32(body); h = be32(&body[4..]); depth = body[8]; ctype = body[9]; inter = body[12]; seen_ihdr = true;
                if body[10] != 0 || body[11] != 0 { return Err(bad("Bad PNG method")); }
            }
            b"PLTE" => { pal = body.chunks_exact(3).map(|c| [c[0], c[1], c[2], 255]).collect(); }
            b"tRNS" => { trns = body.to_vec(); }
            b"IDAT" => { if idat.len() + len > o.max_bytes { return Err(MediaError::TooLarge); } idat.extend_from_slice(body); }
            b"IEND" => break,
            _ => {}
        }
        p += 12 + len;
    }
    if !seen_ihdr || w == 0 || h == 0 { return Err(bad("PNG has no header")); }
    let chans = match ctype { 0 => 1, 2 => 3, 3 => 1, 4 => 2, 6 => 4, _ => return Err(bad("Bad PNG colour type")) };
    if !matches!((ctype, depth), (0, 1 | 2 | 4 | 8 | 16) | (3, 1 | 2 | 4 | 8) | (2 | 4 | 6, 8 | 16)) { return Err(bad("Bad PNG bit depth")); }
    if ctype == 3 {
        if pal.is_empty() { return Err(bad("PNG palette missing")); }
        for (i, t) in trns.iter().enumerate() { if i < pal.len() { pal[i][3] = *t; } }
    }
    let bpp_bits = chans * depth as usize;
    let stride = |pw: u32| (pw as usize * bpp_bits + 7) / 8;
    let raw_len = if inter == 0 { (stride(w) + 1) * h as usize } else {
        let mut t = 0; for (x0, y0, dx, dy) in ADAM7 { let (pw, ph) = ((w + dx - 1 - x0) / dx, (h + dy - 1 - y0) / dy); if pw > 0 && ph > 0 { t += (stride(pw) + 1) * ph as usize; } } t };
    if raw_len > o.max_bytes || (w as u64 * h as u64) > (1 << 28) { return Err(MediaError::TooLarge); }
    let mut raw = inflate::zlib(&idat, raw_len, raw_len + 64)?;
    drop(idat);
    if raw.len() < raw_len { return Err(bad("PNG data is short")); }
    // colour key for grey / truecolour tRNS
    let key: Option<[u16; 3]> = if matches!(ctype, 0 | 2) && trns.len() >= if ctype == 0 { 2 } else { 6 } { Some(if ctype == 0 { let v = u16::from_be_bytes([trns[0], trns[1]]); [v, v, v] } else { [u16::from_be_bytes([trns[0], trns[1]]), u16::from_be_bytes([trns[2], trns[3]]), u16::from_be_bytes([trns[4], trns[5]])] }) } else { None };

    let px_at = |row: &[u8], x: usize| -> u32 {
        // sample `s` of pixel x as a 16-bit-range value
        let smp = |s: usize| -> u16 {
            let i = x * chans + s;
            match depth {
                8 => row[i] as u16, 16 => u16::from_be_bytes([row[i * 2], row[i * 2 + 1]]),
                _ => { let per = 8 / depth as usize; let byte = row[i / per]; let sh = 8 - depth as usize * (i % per + 1); ((byte >> sh) & ((1 << depth) - 1)) as u16 }
            }
        };
        let to8 = |v: u16| -> u8 { match depth { 16 => (v >> 8) as u8, 8 => v as u8, 1 => if v != 0 { 255 } else { 0 }, 2 => (v * 85) as u8, _ => (v * 17) as u8 } };
        match ctype {
            0 => { let v = smp(0); let g = to8(v); let a = if key.map_or(false, |k| k[0] == v) { 0 } else { 255 }; argb(a, g, g, g) }
            2 => { let (r, g, b) = (smp(0), smp(1), smp(2)); let a = if key.map_or(false, |k| k == [r, g, b]) { 0 } else { 255 }; argb(a, to8(r), to8(g), to8(b)) }
            3 => { let q = pal.get(smp(0) as usize).copied().unwrap_or([0, 0, 0, 255]); argb(q[3], q[0], q[1], q[2]) }
            4 => { let g = to8(smp(0)); argb(to8(smp(1)), g, g, g) }
            _ => argb(to8(smp(3)), to8(smp(0)), to8(smp(1)), to8(smp(2))),
        }
    };
    let bpb = ((bpp_bits + 7) / 8).max(1);   // filter byte distance
    let mut sc = Scaler::new(w, h, o.max_dim);
    if inter == 0 {
        let st = stride(w);
        let mut prev = alloc::vec![0u8; st];
        let mut line: Vec<u32> = alloc::vec![0; w as usize];
        for y in 0..h as usize {
            let off = y * (st + 1);
            let (ft, row) = (raw[off], &mut raw[off + 1..off + 1 + st]);
            unfilter(ft, row, &prev, bpb)?;
            for x in 0..w as usize { line[x] = px_at(row, x); }
            sc.push_row(&line);
            prev.copy_from_slice(row);
        }
    } else {
        // Adam7: decode the seven passes into a full-size buffer (interlaced images are not streamable), then scale
        let mut full: Vec<u32> = alloc::vec![0; w as usize * h as usize];
        let mut off = 0;
        for (x0, y0, dx, dy) in ADAM7 {
            let (pw, ph) = ((w + dx - 1 - x0) / dx, (h + dy - 1 - y0) / dy);
            if pw == 0 || ph == 0 { continue; }
            let st = stride(pw);
            let mut prev = alloc::vec![0u8; st];
            for y in 0..ph as usize {
                let (ft, row) = (raw[off], &mut raw[off + 1..off + 1 + st]);
                unfilter(ft, row, &prev, bpb)?;
                for x in 0..pw as usize { full[(y0 as usize + y * dy as usize) * w as usize + x0 as usize + x * dx as usize] = px_at(row, x); }
                prev.copy_from_slice(row); off += st + 1;
            }
        }
        for y in 0..h as usize { sc.push_row(&full[y * w as usize..(y + 1) * w as usize]); }
    }
    let (px, ow, oh, alpha) = sc.finish();
    Ok(Picture { w: ow, h: oh, src_w: w, src_h: h, frames: alloc::vec![Frame { px, delay_ms: 0 }], orientation: 1, format: "PNG", has_alpha: alpha })
}

const ADAM7: [(u32, u32, u32, u32); 7] = [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)];

fn unfilter(ft: u8, row: &mut [u8], prev: &[u8], bpb: usize) -> Result<(), MediaError> {
    match ft {
        0 => {}
        1 => for i in bpb..row.len() { row[i] = row[i].wrapping_add(row[i - bpb]); },
        2 => for i in 0..row.len() { row[i] = row[i].wrapping_add(prev[i]); },
        3 => for i in 0..row.len() { let a = if i >= bpb { row[i - bpb] as u32 } else { 0 }; row[i] = row[i].wrapping_add(((a + prev[i] as u32) / 2) as u8); },
        4 => for i in 0..row.len() {
            let a = if i >= bpb { row[i - bpb] as i32 } else { 0 }; let b = prev[i] as i32; let c = if i >= bpb { prev[i - bpb] as i32 } else { 0 };
            let p = a + b - c; let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
            let pr = if pa <= pb && pa <= pc { a } else if pb <= pc { b } else { c };
            row[i] = row[i].wrapping_add(pr as u8);
        },
        _ => return Err(MediaError::Corrupt("Bad PNG filter")),
    }
    Ok(())
}
