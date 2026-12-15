//! Bounded `#![no_std]` media decoders (`BMP`, `PNG`, `JPEG` baseline) for the sandboxed Photos cell.
//! Zero `unsafe` code, strict CRC32/Huffman/bounds checks, and fuzz-hardened against malformed inputs.

use alloc::vec;
use alloc::vec::Vec;

/// Maximum decoded image width (`512` px).
pub const MAX_IMG_W: usize = 512;
/// Maximum decoded image height (`384` px).
pub const MAX_IMG_H: usize = 384;

/// Decoded RGBA (`0xFFRRGGBB`) image result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedImage {
    pub w: u16,
    pub h: u16,
    pub pixels: Vec<u32>,
}

/// Media decoder rejection reason.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MediaErr {
    Truncated,
    BadMagic,
    BadChecksum,
    UnsupportedFormat,
    TooLarge,
    CorruptStream,
}

#[inline]
fn rd_u16_le(b: &[u8], off: usize) -> Result<u16, MediaErr> {
    let s = b.get(off..off + 2).ok_or(MediaErr::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32_le(b: &[u8], off: usize) -> Result<u32, MediaErr> {
    let s = b.get(off..off + 4).ok_or(MediaErr::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_i32_le(b: &[u8], off: usize) -> Result<i32, MediaErr> {
    let s = b.get(off..off + 4).ok_or(MediaErr::Truncated)?;
    Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u16_be(b: &[u8], off: usize) -> Result<u16, MediaErr> {
    let s = b.get(off..off + 2).ok_or(MediaErr::Truncated)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32_be(b: &[u8], off: usize) -> Result<u32, MediaErr> {
    let s = b.get(off..off + 4).ok_or(MediaErr::Truncated)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rgb_px(r: u8, g: u8, b: u8) -> u32 {
    0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Auto-detect and decode BMP, PNG, or Baseline JPEG safely.
pub fn decode_any(data: &[u8]) -> Result<DecodedImage, MediaErr> {
    if data.starts_with(b"BM") {
        decode_bmp(data)
    } else if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        decode_png(data)
    } else if data.starts_with(&[0xFF, 0xD8]) {
        decode_jpeg_baseline(data)
    } else {
        Err(MediaErr::BadMagic)
    }
}

/// Decode uncompressed `24bpp` or `32bpp` `BI_RGB` BMP files.
pub fn decode_bmp(data: &[u8]) -> Result<DecodedImage, MediaErr> {
    if data.len() < 54 {
        return Err(MediaErr::Truncated);
    }
    if data.get(0..2) != Some(b"BM") {
        return Err(MediaErr::BadMagic);
    }
    let pix_off = rd_u32_le(data, 10)? as usize;
    let dib_sz = rd_u32_le(data, 14)? as usize;
    if dib_sz < 40 || pix_off < 14 + dib_sz || pix_off > data.len() {
        return Err(MediaErr::CorruptStream);
    }
    let w_i = rd_i32_le(data, 18)?;
    let h_i = rd_i32_le(data, 22)?;
    let planes = rd_u16_le(data, 26)?;
    let bpp = rd_u16_le(data, 28)?;
    let comp = rd_u32_le(data, 30)?;
    if w_i <= 0 || h_i == 0 || planes != 1 || comp != 0 || (bpp != 24 && bpp != 32) {
        return Err(MediaErr::UnsupportedFormat);
    }
    let top_down = h_i < 0;
    let w = w_i as usize;
    let h = h_i.unsigned_abs() as usize;
    if w > MAX_IMG_W || h > MAX_IMG_H {
        return Err(MediaErr::TooLarge);
    }
    let bpp_bytes = (bpp / 8) as usize;
    let raw_row = w.checked_mul(bpp_bytes).ok_or(MediaErr::TooLarge)?;
    let stride = (raw_row + 3) & !3;
    let total_src = stride.checked_mul(h).ok_or(MediaErr::TooLarge)?;
    if pix_off.checked_add(total_src).ok_or(MediaErr::TooLarge)? > data.len() {
        return Err(MediaErr::Truncated);
    }
    let mut pixels = vec![0u32; w * h];
    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let row_start = pix_off + src_y * stride;
        let dst_start = y * w;
        for x in 0..w {
            let p = row_start + x * bpp_bytes;
            let b = *data.get(p).ok_or(MediaErr::Truncated)?;
            let g = *data.get(p + 1).ok_or(MediaErr::Truncated)?;
            let r = *data.get(p + 2).ok_or(MediaErr::Truncated)?;
            if let Some(slot) = pixels.get_mut(dst_start + x) {
                *slot = rgb_px(r, g, b);
            }
        }
    }
    Ok(DecodedImage { w: w as u16, h: h as u16, pixels })
}

fn crc32_ieee(chunk_type: &[u8], body: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(body.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Bounded RFC 1951 Deflate + RFC 1950 zlib decoder (stored, fixed Huffman, dynamic Huffman).
fn inflate_zlib(zlib: &[u8], max_out: usize) -> Result<Vec<u8>, MediaErr> {
    if zlib.len() < 6 {
        return Err(MediaErr::Truncated);
    }
    let cmf = *zlib.first().ok_or(MediaErr::Truncated)?;
    let flg = *zlib.get(1).ok_or(MediaErr::Truncated)?;
    if (cmf & 0x0F) != 8 || ((cmf as u16 * 256 + flg as u16) % 31) != 0 {
        return Err(MediaErr::UnsupportedFormat);
    }
    let start_off = if (flg & 0x20) != 0 { 6 } else { 2 };
    let body = zlib.get(start_off..zlib.len() - 4).ok_or(MediaErr::Truncated)?;

    struct Bits<'a> {
        src: &'a [u8],
        pos: usize,
        buf: u32,
        cnt: u8,
    }
    impl<'a> Bits<'a> {
        fn ensure(&mut self, n: u8) -> Result<(), MediaErr> {
            while self.cnt < n {
                let b = *self.src.get(self.pos).ok_or(MediaErr::Truncated)?;
                self.pos += 1;
                self.buf |= (b as u32) << self.cnt;
                self.cnt += 8;
            }
            Ok(())
        }
        fn read(&mut self, n: u8) -> Result<u32, MediaErr> {
            if n == 0 {
                return Ok(0);
            }
            self.ensure(n)?;
            let v = self.buf & ((1u32 << n) - 1);
            self.buf >>= n;
            self.cnt -= n;
            Ok(v)
        }
        fn align_byte(&mut self) {
            let drop = self.cnt % 8;
            self.buf >>= drop;
            self.cnt -= drop;
        }
        fn read_u16_aligned(&mut self) -> Result<u16, MediaErr> {
            self.align_byte();
            let lo = self.read(8)? as u8;
            let hi = self.read(8)? as u8;
            Ok(u16::from_le_bytes([lo, hi]))
        }
    }

    struct Huff {
        counts: [u16; 16],
        syms: Vec<u16>,
    }
    impl Huff {
        fn from_lengths(lens: &[u8]) -> Result<Self, MediaErr> {
            let mut counts = [0u16; 16];
            for &l in lens {
                if (l as usize) >= 16 {
                    return Err(MediaErr::CorruptStream);
                }
                if l > 0 {
                    counts[l as usize] += 1;
                }
            }
            let mut left = 1i32;
            for l in 1..16 {
                left = (left << 1) - (counts[l] as i32);
                if left < 0 {
                    return Err(MediaErr::CorruptStream);
                }
            }
            let mut offs = [0u16; 16];
            for l in 1..15 {
                offs[l + 1] = offs[l].saturating_add(counts[l]);
            }
            let mut syms = vec![0u16; lens.len()];
            for (sym, &l) in lens.iter().enumerate() {
                if l != 0 {
                    let idx = offs[l as usize] as usize;
                    offs[l as usize] += 1;
                    if let Some(s) = syms.get_mut(idx) {
                        *s = sym as u16;
                    }
                }
            }
            Ok(Self { counts, syms })
        }
        fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, MediaErr> {
            let mut code = 0i32;
            let mut first = 0i32;
            let mut index = 0i32;
            for len in 1..16 {
                code |= bits.read(1)? as i32;
                let count = self.counts[len] as i32;
                if code - count < first {
                    let sym_idx = (index + (code - first)) as usize;
                    return self.syms.get(sym_idx).copied().ok_or(MediaErr::CorruptStream);
                }
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
            Err(MediaErr::CorruptStream)
        }
    }

    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXT: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXT: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORD: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut bits = Bits { src: body, pos: 0, buf: 0, cnt: 0 };
    let mut out = Vec::new();
    loop {
        let bfinal = bits.read(1)?;
        let btype = bits.read(2)?;
        if btype == 0 {
            let len = bits.read_u16_aligned()?;
            let nlen = bits.read_u16_aligned()?;
            if len != !nlen {
                return Err(MediaErr::CorruptStream);
            }
            if out.len().saturating_add(len as usize) > max_out {
                return Err(MediaErr::TooLarge);
            }
            for _ in 0..len {
                let v = bits.read(8)? as u8;
                out.push(v);
            }
        } else if btype == 1 || btype == 2 {
            let (lit_h, dist_h) = if btype == 1 {
                let mut ll = [0u8; 288];
                for x in ll[0..144].iter_mut() { *x = 8; }
                for x in ll[144..256].iter_mut() { *x = 9; }
                for x in ll[256..280].iter_mut() { *x = 7; }
                for x in ll[280..288].iter_mut() { *x = 8; }
                let dl = [5u8; 32];
                (Huff::from_lengths(&ll)?, Huff::from_lengths(&dl)?)
            } else {
                let hlit = bits.read(5)? as usize + 257;
                let hdist = bits.read(5)? as usize + 1;
                let hclen = bits.read(4)? as usize + 4;
                if hlit > 286 || hdist > 30 || hclen > 19 {
                    return Err(MediaErr::CorruptStream);
                }
                let mut cl_lens = [0u8; 19];
                for i in 0..hclen {
                    cl_lens[CL_ORD[i]] = bits.read(3)? as u8;
                }
                let cl_h = Huff::from_lengths(&cl_lens)?;
                let total = hlit + hdist;
                let mut lens = vec![0u8; total];
                let mut idx = 0usize;
                while idx < total {
                    let sym = cl_h.decode(&mut bits)? as usize;
                    if sym < 16 {
                        if let Some(p) = lens.get_mut(idx) { *p = sym as u8; }
                        idx += 1;
                    } else {
                        let (val, rep) = match sym {
                            16 => {
                                if idx == 0 { return Err(MediaErr::CorruptStream); }
                                (lens[idx - 1], bits.read(2)? as usize + 3)
                            }
                            17 => (0u8, bits.read(3)? as usize + 3),
                            18 => (0u8, bits.read(7)? as usize + 11),
                            _ => return Err(MediaErr::CorruptStream),
                        };
                        if idx + rep > total {
                            return Err(MediaErr::CorruptStream);
                        }
                        for _ in 0..rep {
                            if let Some(p) = lens.get_mut(idx) { *p = val; }
                            idx += 1;
                        }
                    }
                }
                (Huff::from_lengths(&lens[..hlit])?, Huff::from_lengths(&lens[hlit..])?)
            };
            loop {
                let sym = lit_h.decode(&mut bits)?;
                if sym < 256 {
                    if out.len() >= max_out {
                        return Err(MediaErr::TooLarge);
                    }
                    out.push(sym as u8);
                } else if sym == 256 {
                    break;
                } else {
                    let l_idx = (sym as usize).checked_sub(257).ok_or(MediaErr::CorruptStream)?;
                    let base_l = *LEN_BASE.get(l_idx).ok_or(MediaErr::CorruptStream)? as usize;
                    let ext_l = *LEN_EXT.get(l_idx).ok_or(MediaErr::CorruptStream)?;
                    let match_len = base_l + bits.read(ext_l)? as usize;
                    let d_idx = dist_h.decode(&mut bits)? as usize;
                    let base_d = *DIST_BASE.get(d_idx).ok_or(MediaErr::CorruptStream)? as usize;
                    let ext_d = *DIST_EXT.get(d_idx).ok_or(MediaErr::CorruptStream)?;
                    let dist = base_d + bits.read(ext_d)? as usize;
                    if dist == 0 || dist > out.len() || out.len() + match_len > max_out {
                        return Err(MediaErr::CorruptStream);
                    }
                    for _ in 0..match_len {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                }
            }
        } else {
            return Err(MediaErr::CorruptStream);
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

#[inline]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = (a as i32) + (b as i32) - (c as i32);
    let pa = (p - a as i32).abs();
    let pb = (p - b as i32).abs();
    let pc = (p - c as i32).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decode 8-bit Grayscale (`0`), RGB (`2`), or RGBA (`6`) PNG with strict chunk CRC checks.
pub fn decode_png(data: &[u8]) -> Result<DecodedImage, MediaErr> {
    if data.len() < 33 {
        return Err(MediaErr::Truncated);
    }
    if data.get(0..8) != Some(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Err(MediaErr::BadMagic);
    }
    let mut pos = 8usize;
    let mut w = 0usize;
    let mut h = 0usize;
    let mut color_type = 0u8;
    let mut seen_ihdr = false;
    let mut seen_iend = false;
    let mut idat = Vec::new();
    while pos < data.len() {
        let len = rd_u32_be(data, pos)? as usize;
        let ctype = data.get(pos + 4..pos + 8).ok_or(MediaErr::Truncated)?;
        let body = data.get(pos + 8..pos + 8 + len).ok_or(MediaErr::Truncated)?;
        let expect_crc = rd_u32_be(data, pos + 8 + len)?;
        if crc32_ieee(ctype, body) != expect_crc {
            return Err(MediaErr::BadChecksum);
        }
        pos += 12 + len;
        if ctype == b"IHDR" {
            if len != 13 || seen_ihdr {
                return Err(MediaErr::CorruptStream);
            }
            w = rd_u32_be(body, 0)? as usize;
            h = rd_u32_be(body, 4)? as usize;
            let depth = body[8];
            color_type = body[9];
            if w == 0 || h == 0 || w > MAX_IMG_W || h > MAX_IMG_H {
                return Err(MediaErr::TooLarge);
            }
            if depth != 8 || body[10] != 0 || body[11] != 0 || body[12] != 0 {
                return Err(MediaErr::UnsupportedFormat);
            }
            if color_type != 0 && color_type != 2 && color_type != 6 {
                return Err(MediaErr::UnsupportedFormat);
            }
            seen_ihdr = true;
        } else if ctype == b"IDAT" {
            if !seen_ihdr || idat.len().saturating_add(body.len()) > 2 * 1024 * 1024 {
                return Err(MediaErr::CorruptStream);
            }
            idat.extend_from_slice(body);
        } else if ctype == b"IEND" {
            seen_iend = true;
            break;
        }
    }
    if !seen_ihdr || !seen_iend {
        return Err(MediaErr::Truncated);
    }
    let bpp = match color_type {
        0 => 1usize,
        2 => 3usize,
        6 => 4usize,
        _ => return Err(MediaErr::UnsupportedFormat),
    };
    let row_bytes = w * bpp;
    let raw = inflate_zlib(&idat, (row_bytes + 1) * h)?;
    if raw.len() < (row_bytes + 1) * h {
        return Err(MediaErr::Truncated);
    }
    let mut prev = vec![0u8; row_bytes];
    let mut cur = vec![0u8; row_bytes];
    let mut pixels = vec![0u32; w * h];
    for y in 0..h {
        let row_in = &raw[y * (row_bytes + 1)..(y + 1) * (row_bytes + 1)];
        let filt = row_in[0];
        let src = &row_in[1..];
        for i in 0..row_bytes {
            let a = if i >= bpp { cur[i - bpp] } else { 0 };
            let b = prev[i];
            let c = if i >= bpp { prev[i - bpp] } else { 0 };
            let recon = match filt {
                0 => src[i],
                1 => src[i].wrapping_add(a),
                2 => src[i].wrapping_add(b),
                3 => src[i].wrapping_add((((a as u16) + (b as u16)) >> 1) as u8),
                4 => src[i].wrapping_add(paeth(a, b, c)),
                _ => return Err(MediaErr::CorruptStream),
            };
            cur[i] = recon;
        }
        for x in 0..w {
            let o = x * bpp;
            pixels[y * w + x] = match bpp {
                1 => rgb_px(cur[o], cur[o], cur[o]),
                3 => rgb_px(cur[o], cur[o + 1], cur[o + 2]),
                _ => rgb_px(cur[o], cur[o + 1], cur[o + 2]),
            };
        }
        prev.copy_from_slice(&cur);
    }
    Ok(DecodedImage { w: w as u16, h: h as u16, pixels })
}

/// Bounded Baseline JPEG (`SOF0`) decoder (YCbCr 4:4:4 / 4:2:0 or Grayscale).
pub fn decode_jpeg_baseline(data: &[u8]) -> Result<DecodedImage, MediaErr> {
    if data.len() < 16 || rd_u16_be(data, 0)? != 0xFFD8 {
        return Err(MediaErr::BadMagic);
    }
    const ZIGZAG: [usize; 64] = [
         0,  1,  8, 16,  9,  2,  3, 10,
        17, 24, 32, 25, 18, 11,  4,  5,
        12, 19, 26, 33, 40, 48, 41, 34,
        27, 20, 13,  6,  7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36,
        29, 22, 15, 23, 30, 37, 44, 51,
        58, 59, 52, 45, 38, 31, 39, 46,
        53, 60, 61, 54, 47, 55, 62, 63,
    ];
    #[derive(Clone, Default)]
    struct JpgHuff {
        mincode: [i32; 17],
        maxcode: [i32; 17],
        valptr: [usize; 17],
        vals: Vec<u8>,
        defined: bool,
    }
    impl JpgHuff {
        fn build(counts: &[u8; 16], vals: Vec<u8>) -> Result<Self, MediaErr> {
            let mut h = Self { defined: true, vals, ..Default::default() };
            let mut code = 0i32;
            let mut ptr = 0usize;
            for l in 1..=16 {
                let c = counts[l - 1] as usize;
                if c == 0 {
                    h.maxcode[l] = -1;
                } else {
                    h.valptr[l] = ptr;
                    h.mincode[l] = code;
                    ptr += c;
                    if ptr > h.vals.len() {
                        return Err(MediaErr::CorruptStream);
                    }
                    code += c as i32 - 1;
                    h.maxcode[l] = code;
                    code += 1;
                }
                code <<= 1;
            }
            Ok(h)
        }
    }
    struct ScanBits<'a> {
        src: &'a [u8],
        pos: usize,
        buf: u32,
        cnt: u8,
    }
    impl<'a> ScanBits<'a> {
        fn next_byte(&mut self) -> Result<u8, MediaErr> {
            let b = *self.src.get(self.pos).ok_or(MediaErr::Truncated)?;
            self.pos += 1;
            if b == 0xFF {
                let b2 = *self.src.get(self.pos).ok_or(MediaErr::Truncated)?;
                if b2 == 0x00 {
                    self.pos += 1;
                    return Ok(0xFF);
                }
                return Err(MediaErr::CorruptStream);
            }
            Ok(b)
        }
        fn read_bit(&mut self) -> Result<i32, MediaErr> {
            if self.cnt == 0 {
                let b = self.next_byte()?;
                self.buf = b as u32;
                self.cnt = 8;
            }
            self.cnt -= 1;
            Ok(((self.buf >> self.cnt) & 1) as i32)
        }
        fn read_bits(&mut self, n: u8) -> Result<i32, MediaErr> {
            let mut v = 0i32;
            for _ in 0..n {
                v = (v << 1) | self.read_bit()?;
            }
            Ok(v)
        }
        fn receive_signed(&mut self, n: u8) -> Result<i32, MediaErr> {
            if n == 0 {
                return Ok(0);
            }
            let v = self.read_bits(n)?;
            let thresh = 1i32 << (n - 1);
            if v < thresh {
                Ok(v - ((1i32 << n) - 1))
            } else {
                Ok(v)
            }
        }
        fn decode_huff(&mut self, h: &JpgHuff) -> Result<u8, MediaErr> {
            if !h.defined {
                return Err(MediaErr::CorruptStream);
            }
            let mut code = 0i32;
            for l in 1..=16 {
                code = (code << 1) | self.read_bit()?;
                if h.maxcode[l] >= 0 && code <= h.maxcode[l] {
                    let idx = h.valptr[l] + (code - h.mincode[l]) as usize;
                    return h.vals.get(idx).copied().ok_or(MediaErr::CorruptStream);
                }
            }
            Err(MediaErr::CorruptStream)
        }
    }

    let mut qtabs = [[0i32; 64]; 4];
    let mut qdef = [false; 4];
    let mut dc_h = [JpgHuff::default(), JpgHuff::default()];
    let mut ac_h = [JpgHuff::default(), JpgHuff::default()];
    let mut w = 0usize;
    let mut h = 0usize;
    let mut ncomp = 0usize;
    let mut comp_info = [(0u8, 1u8, 1u8, 0u8); 3]; // (id, hs, vs, qt)
    let mut pos = 2usize;

    while pos + 2 <= data.len() {
        if data[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xD9 {
            return Err(MediaErr::Truncated);
        }
        if marker == 0x00 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        let seg_len = rd_u16_be(data, pos)? as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return Err(MediaErr::Truncated);
        }
        let seg = &data[pos + 2..pos + seg_len];
        pos += seg_len;
        match marker {
            0xDB => {
                let mut sp = 0usize;
                while sp < seg.len() {
                    let info = seg[sp];
                    sp += 1;
                    let prec = info >> 4;
                    let id = (info & 0x0F) as usize;
                    if prec != 0 || id >= 4 || sp + 64 > seg.len() {
                        return Err(MediaErr::UnsupportedFormat);
                    }
                    for i in 0..64 {
                        qtabs[id][ZIGZAG[i]] = seg[sp + i] as i32;
                    }
                    qdef[id] = true;
                    sp += 64;
                }
            }
            0xC0 => {
                if seg.len() < 6 || seg[0] != 8 {
                    return Err(MediaErr::UnsupportedFormat);
                }
                h = rd_u16_be(seg, 1)? as usize;
                w = rd_u16_be(seg, 3)? as usize;
                ncomp = seg[5] as usize;
                if w == 0 || h == 0 || w > MAX_IMG_W || h > MAX_IMG_H {
                    return Err(MediaErr::TooLarge);
                }
                if (ncomp != 1 && ncomp != 3) || seg.len() < 6 + ncomp * 3 {
                    return Err(MediaErr::UnsupportedFormat);
                }
                for c in 0..ncomp {
                    let o = 6 + c * 3;
                    let hs = seg[o + 1] >> 4;
                    let vs = seg[o + 1] & 0x0F;
                    let qt = seg[o + 2];
                    if (hs != 1 && hs != 2) || (vs != 1 && vs != 2) || qt >= 4 {
                        return Err(MediaErr::UnsupportedFormat);
                    }
                    comp_info[c] = (seg[o], hs, vs, qt);
                }
            }
            0xC4 => {
                let mut sp = 0usize;
                while sp < seg.len() {
                    if sp + 17 > seg.len() {
                        return Err(MediaErr::Truncated);
                    }
                    let info = seg[sp];
                    let tc = (info >> 4) & 1;
                    let th = (info & 0x0F) as usize;
                    if th >= 2 {
                        return Err(MediaErr::UnsupportedFormat);
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[sp + 1..sp + 17]);
                    let total_v: usize = counts.iter().map(|&c| c as usize).sum();
                    sp += 17;
                    if sp + total_v > seg.len() {
                        return Err(MediaErr::Truncated);
                    }
                    let tbl = JpgHuff::build(&counts, seg[sp..sp + total_v].to_vec())?;
                    if tc == 0 { dc_h[th] = tbl; } else { ac_h[th] = tbl; }
                    sp += total_v;
                }
            }
            0xDA => {
                if w == 0 || h == 0 || seg.len() < 1 + ncomp * 2 + 3 {
                    return Err(MediaErr::CorruptStream);
                }
                let ns = seg[0] as usize;
                if ns != ncomp {
                    return Err(MediaErr::UnsupportedFormat);
                }
                let mut huff_sel = [(0usize, 0usize); 3];
                for c in 0..ns {
                    let t = seg[1 + c * 2 + 1];
                    huff_sel[c] = (((t >> 4) & 1) as usize, (t & 1) as usize);
                }
                let max_h = comp_info[..ncomp].iter().map(|c| c.1 as usize).max().unwrap_or(1);
                let max_v = comp_info[..ncomp].iter().map(|c| c.2 as usize).max().unwrap_or(1);
                let mcu_w = max_h * 8;
                let mcu_h = max_v * 8;
                let mcus_x = (w + mcu_w - 1) / mcu_w;
                let mcus_y = (h + mcu_h - 1) / mcu_h;

                let mut sb = ScanBits { src: data, pos, buf: 0, cnt: 0 };
                let mut dc_pred = [0i32; 3];
                let mut pixels = vec![0u32; w * h];

                fn idct8x8(coeff: &[i32; 64]) -> [i32; 64] {
                    // Integer-scaled separable 8x8 Type-II IDCT (`scale = 1024`).
                    const COS: [i32; 8] = [1024, 1004, 946, 851, 724, 569, 392, 200];
                    let mut tmp = [0i32; 64];
                    for y in 0..8 {
                        for x in 0..8 {
                            let mut s = 0i64;
                            for u in 0..8 {
                                let au = if u == 0 { 724 } else { 1024 };
                                let angle = (2 * x + 1) * u;
                                let c_idx = angle & 15;
                                let sign = if ((angle >> 4) & 1) != 0 { -1 } else { 1 };
                                let cv = if c_idx <= 8 {
                                    COS[c_idx.min(7)] * (if c_idx == 8 { 0 } else { 1 })
                                } else {
                                    -COS[16 - c_idx]
                                };
                                s += coeff[y * 8 + u] as i64 * (au as i64) * (sign * cv) as i64;
                            }
                            tmp[y * 8 + x] = (s >> 19) as i32;
                        }
                    }
                    let mut out = [0i32; 64];
                    for x in 0..8 {
                        for y in 0..8 {
                            let mut s = 0i64;
                            for v in 0..8 {
                                let av = if v == 0 { 724 } else { 1024 };
                                let angle = (2 * y + 1) * v;
                                let c_idx = angle & 15;
                                let sign = if ((angle >> 4) & 1) != 0 { -1 } else { 1 };
                                let cv = if c_idx <= 8 {
                                    COS[c_idx.min(7)] * (if c_idx == 8 { 0 } else { 1 })
                                } else {
                                    -COS[16 - c_idx]
                                };
                                s += tmp[v * 8 + x] as i64 * (av as i64) * (sign * cv) as i64;
                            }
                            out[y * 8 + x] = ((s >> 21) + 128).clamp(0, 255) as i32;
                        }
                    }
                    out
                }

                for my in 0..mcus_y {
                    for mx in 0..mcus_x {
                        let mut comp_planes = [[128i32; 256]; 3];
                        for c in 0..ncomp {
                            let (_cid, hs, vs, qt) = comp_info[c];
                            if !qdef[qt as usize] {
                                return Err(MediaErr::CorruptStream);
                            }
                            let (dch, ach) = huff_sel[c];
                            for bv in 0..(vs as usize) {
                                for bh in 0..(hs as usize) {
                                    let mut zz = [0i32; 64];
                                    let dc_cat = sb.decode_huff(&dc_h[dch])?;
                                    if dc_cat > 11 {
                                        return Err(MediaErr::CorruptStream);
                                    }
                                    dc_pred[c] += sb.receive_signed(dc_cat)?;
                                    zz[0] = dc_pred[c] * qtabs[qt as usize][0];
                                    let mut k = 1usize;
                                    while k < 64 {
                                        let rs = sb.decode_huff(&ac_h[ach])?;
                                        let run = (rs >> 4) as usize;
                                        let size = rs & 0x0F;
                                        if size == 0 {
                                            if run == 15 {
                                                k += 16;
                                                continue;
                                            }
                                            break;
                                        }
                                        k += run;
                                        if k >= 64 || size > 11 {
                                            return Err(MediaErr::CorruptStream);
                                        }
                                        let val = sb.receive_signed(size)?;
                                        zz[ZIGZAG[k]] = val * qtabs[qt as usize][ZIGZAG[k]];
                                        k += 1;
                                    }
                                    let blk = idct8x8(&zz);
                                    let bx0 = bh * 8;
                                    let by0 = bv * 8;
                                    for py in 0..8 {
                                        for px in 0..8 {
                                            comp_planes[c][(by0 + py) * 16 + (bx0 + px)] = blk[py * 8 + px];
                                        }
                                    }
                                }
                            }
                        }
                        for ly in 0..mcu_h {
                            let gy = my * mcu_h + ly;
                            if gy >= h { continue; }
                            for lx in 0..mcu_w {
                                let gx = mx * mcu_w + lx;
                                if gx >= w { continue; }
                                if ncomp == 1 {
                                    let yv = comp_planes[0][ly * 16 + lx] as u8;
                                    pixels[gy * w + gx] = rgb_px(yv, yv, yv);
                                } else {
                                    let yv = comp_planes[0][(ly * comp_info[0].2 as usize / max_v) * 16 + (lx * comp_info[0].1 as usize / max_h)];
                                    let cb = comp_planes[1][(ly * comp_info[1].2 as usize / max_v) * 16 + (lx * comp_info[1].1 as usize / max_h)] - 128;
                                    let cr = comp_planes[2][(ly * comp_info[2].2 as usize / max_v) * 16 + (lx * comp_info[2].1 as usize / max_h)] - 128;
                                    let r = (yv + ((1436 * cr) >> 10)).clamp(0, 255) as u8;
                                    let g = (yv - ((352 * cb + 731 * cr) >> 10)).clamp(0, 255) as u8;
                                    let b = (yv + ((1815 * cb) >> 10)).clamp(0, 255) as u8;
                                    pixels[gy * w + gx] = rgb_px(r, g, b);
                                }
                            }
                        }
                    }
                }
                return Ok(DecodedImage { w: w as u16, h: h as u16, pixels });
            }
            _ => {}
        }
    }
    Err(MediaErr::Truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_valid_bmp_and_reject_corrupt_streams() {
        // Minimal 2x2 24bpp BI_RGB BMP
        let mut bmp = vec![0u8; 54 + 16];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&2i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&2i32.to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        // bottom row (y=1): blue, green; padded to 8 bytes
        bmp[54..60].copy_from_slice(&[255, 0, 0, 0, 255, 0]);
        // top row (y=0): red, white; padded to 8 bytes
        bmp[62..68].copy_from_slice(&[0, 0, 255, 255, 255, 255]);
        let img = decode_any(&bmp).unwrap();
        assert_eq!((img.w, img.h), (2, 2));
        assert_eq!(img.pixels[0], 0xFFFF_0000);
        assert_eq!(img.pixels[3], 0xFF00_FF00);
        assert!(decode_any(&bmp[..12]).is_err());
    }

    #[test]
    fn decode_valid_png_stored_zlib() {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let mut push_chunk = |tag: &[u8; 4], body: &[u8]| {
            png.extend_from_slice(&(body.len() as u32).to_be_bytes());
            png.extend_from_slice(tag);
            png.extend_from_slice(body);
            png.extend_from_slice(&crc32_ieee(tag, body).to_be_bytes());
        };
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&1u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&1u32.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = 2;
        push_chunk(b"IHDR", &ihdr);
        // zlib stored block: [0x00 (filter=none), 0x11, 0x22, 0x33]
        let raw = [0x00u8, 0x11, 0x22, 0x33];
        let mut z = vec![0x78u8, 0x01, 0x01, 0x04, 0x00, 0xFB, 0xFF];
        z.extend_from_slice(&raw);
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in &raw {
            s1 = (s1 + b as u32) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        z.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
        push_chunk(b"IDAT", &z);
        push_chunk(b"IEND", &[]);
        let img = decode_png(&png).unwrap();
        assert_eq!(img.pixels, vec![0xFF11_2233]);
    }
}
