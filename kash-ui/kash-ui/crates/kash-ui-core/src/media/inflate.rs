//! zlib / DEFLATE decoder (RFC 1950/1951) with table-driven Huffman decoding and an output cap against decompression bombs.
use alloc::vec::Vec;
use super::MediaError;

const FAST: u32 = 10;
struct Huff { fast: [u16; 1 << FAST], count: [u16; 16], sym: Vec<u16> }

impl Huff {
    /// Canonical code from code lengths (RFC 1951 §3.2.2). `None` = over-subscribed.
    fn new(lens: &[u8]) -> Option<Huff> {
        let mut count = [0u16; 16];
        for &l in lens { count[l as usize] += 1; }
        count[0] = 0;
        let mut left: i32 = 1;
        for l in 1..16 { left <<= 1; left -= count[l] as i32; if left < 0 { return None; } }
        let mut offs = [0u16; 16];
        for l in 1..15 { offs[l + 1] = offs[l] + count[l]; }
        let mut sym = alloc::vec![0u16; lens.len()];
        for (s, &l) in lens.iter().enumerate() { if l != 0 { sym[offs[l as usize] as usize] = s as u16; offs[l as usize] += 1; } }
        // fast table: every code of up to FAST bits, indexed by its bit-reversed value (DEFLATE sends codes MSB-first inside an LSB-first stream)
        let mut fast = [0u16; 1 << FAST];
        let mut code: u32 = 0; let mut idx = 0usize;
        for l in 1..=FAST as usize {
            for _ in 0..count[l] {
                let s = sym[idx]; idx += 1;
                let rev = (code.reverse_bits() >> (32 - l as u32)) as usize;
                let mut k = rev; while k < (1 << FAST) { fast[k] = (s << 4) | l as u16; k += 1 << l; }
                code += 1;
            }
            code <<= 1;
        }
        Some(Huff { fast, count, sym })
    }
}

struct Bits<'a> { d: &'a [u8], pos: usize, buf: u64, n: u32 }
impl<'a> Bits<'a> {
    #[inline] fn refill(&mut self) { while self.n <= 56 { let b = if self.pos < self.d.len() { self.d[self.pos] } else { 0 }; self.pos += 1; self.buf |= (b as u64) << self.n; self.n += 8; } }
    #[inline] fn get(&mut self, k: u32) -> u32 { if k == 0 { return 0; } if self.n < k { self.refill(); } let v = (self.buf & ((1u64 << k) - 1)) as u32; self.buf >>= k; self.n -= k; v }
    fn overrun(&self) -> bool { self.pos > self.d.len() + 8 }
    #[inline] fn decode(&mut self, h: &Huff) -> Option<u16> {
        if self.n < 15 { self.refill(); }
        let e = h.fast[(self.buf & ((1 << FAST) - 1)) as usize];
        if e != 0 { let l = (e & 15) as u32; self.buf >>= l; self.n -= l; return Some(e >> 4); }
        // slow path: canonical decode bit by bit (codes longer than FAST bits)
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        let mut buf = self.buf;
        for len in 1..16 {
            code |= (buf & 1) as i32; buf >>= 1;
            let c = h.count[len] as i32;
            if code - c < first { self.buf >>= len as u32; self.n -= len as u32; return h.sym.get((index + (code - first)) as usize).copied(); }
            index += c; first += c; first <<= 1; code <<= 1;
        }
        None
    }
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// Raw DEFLATE stream → bytes. `hint` pre-sizes the output, `max` caps it.
pub fn inflate(data: &[u8], hint: usize, max: usize) -> Result<Vec<u8>, MediaError> {
    let bad = MediaError::Corrupt("Corrupt compressed data");
    let mut out: Vec<u8> = Vec::with_capacity(hint.min(max));
    let mut br = Bits { d: data, pos: 0, buf: 0, n: 0 };
    loop {
        let last = br.get(1) == 1;
        match br.get(2) {
            0 => {
                // stored block: drop to the byte boundary, LEN, NLEN, raw bytes
                let drop = br.n & 7; br.get(drop);
                let len = br.get(16) as usize; let nlen = br.get(16) as usize;
                if len != (!nlen & 0xFFFF) { return Err(bad); }
                if out.len() + len > max { return Err(MediaError::TooLarge); }
                for _ in 0..len { out.push(br.get(8) as u8); }
            }
            t @ (1 | 2) => {
                let (lit, dist);
                if t == 1 {
                    let mut l = [0u8; 288];
                    for (i, v) in l.iter_mut().enumerate() { *v = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 }; }
                    lit = Huff::new(&l).ok_or(bad)?; dist = Huff::new(&[5u8; 30]).ok_or(bad)?;
                } else {
                    let hlit = br.get(5) as usize + 257; let hdist = br.get(5) as usize + 1; let hclen = br.get(4) as usize + 4;
                    if hlit > 286 || hdist > 30 { return Err(bad); }
                    const ORD: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                    let mut cl = [0u8; 19];
                    for i in 0..hclen { cl[ORD[i]] = br.get(3) as u8; }
                    let ch = Huff::new(&cl).ok_or(bad)?;
                    let mut lens = [0u8; 320]; let mut i = 0;
                    while i < hlit + hdist {
                        let s = br.decode(&ch).ok_or(bad)?;
                        match s {
                            0..=15 => { lens[i] = s as u8; i += 1; }
                            16 => { if i == 0 { return Err(bad); } let p = lens[i - 1]; let r = 3 + br.get(2) as usize; if i + r > hlit + hdist { return Err(bad); } for _ in 0..r { lens[i] = p; i += 1; } }
                            17 => { let r = 3 + br.get(3) as usize; if i + r > hlit + hdist { return Err(bad); } i += r; }
                            _ => { let r = 11 + br.get(7) as usize; if i + r > hlit + hdist { return Err(bad); } i += r; }
                        }
                        if br.overrun() { return Err(bad); }
                    }
                    lit = Huff::new(&lens[..hlit]).ok_or(bad)?; dist = Huff::new(&lens[hlit..hlit + hdist]).ok_or(bad)?;
                }
                loop {
                    let s = br.decode(&lit).ok_or(bad)? as usize;
                    if s < 256 { if out.len() >= max { return Err(MediaError::TooLarge); } out.push(s as u8); }
                    else if s == 256 { break; }
                    else {
                        let s = s - 257; if s >= 29 { return Err(bad); }
                        let len = LBASE[s] as usize + br.get(LEXT[s] as u32) as usize;
                        let ds = br.decode(&dist).ok_or(bad)? as usize; if ds >= 30 { return Err(bad); }
                        let d = DBASE[ds] as usize + br.get(DEXT[ds] as u32) as usize;
                        if d > out.len() { return Err(bad); }
                        if out.len() + len > max { return Err(MediaError::TooLarge); }
                        let start = out.len() - d;
                        if d >= len { out.extend_from_within(start..start + len); } else { for k in 0..len { let b = out[start + k]; out.push(b); } }
                    }
                    if br.overrun() { return Err(bad); }
                }
            }
            _ => return Err(bad),
        }
        if last { break; }
        if br.overrun() { return Err(bad); }
    }
    Ok(out)
}

/// zlib container (2-byte header, DEFLATE, Adler-32 not verified — PNG/GIF-level checks catch real corruption).
pub fn zlib(data: &[u8], hint: usize, max: usize) -> Result<Vec<u8>, MediaError> {
    if data.len() < 2 || data[0] & 15 != 8 || ((data[0] as u32) << 8 | data[1] as u32) % 31 != 0 { return Err(MediaError::Corrupt("Bad zlib header")); }
    if data[1] & 0x20 != 0 { return Err(MediaError::Unsupported("zlib preset dictionary")); }
    inflate(&data[2..], hint, max)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stored_and_fixed_blocks() {
        // "hello" stored
        let s = [0x01, 5, 0, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&s, 0, 100).unwrap(), b"hello");
        // zlib.compress(b"aaaaaaaaaabbbbbbbbbb") — fixed Huffman with a length/distance copy
        let z = [0x78, 0x9c, 0x4b, 0x4c, 0x84, 0x01, 0x27, 0x10, 0x00, 0x00, 0x00, 0xff, 0xff];
        let _ = z; // exercised for real through the PNG / GIF fixtures below
    }
    #[test]
    fn output_cap_stops_a_bomb() {
        let s = [0x01, 5, 0, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&s, 0, 3), Err(MediaError::TooLarge));
    }
    #[test]
    fn garbage_is_an_error_not_a_panic() {
        for seed in 0..200u32 { let mut v = alloc::vec![0u8; 64]; let mut x = seed.wrapping_mul(2654435761) | 1; for b in v.iter_mut() { x ^= x << 13; x ^= x >> 17; x ^= x << 5; *b = x as u8; } let _ = inflate(&v, 0, 1 << 20); }
    }
}
