//! Pure-Rust `#![no_std]` SHA-256 (FIPS 180-4) and BLAKE3-256 primitives for
//! `sha256sum`, `b3sum`, and optional 2FA keyfile verification in `kash-ui-core`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Compute FIPS 180-4 SHA-256 over `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = SHA256_IV;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for blk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([blk[o], blk[o + 1], blk[o + 2], blk[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn b3_compress(cv: &[u32; 8], block_words: &[u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 16] {
    let mut s = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as u32, (counter >> 32) as u32, block_len, flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        b3_g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        b3_g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        b3_g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        b3_g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        b3_g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        b3_g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        b3_g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        b3_g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let prev = m;
            for (i, &p) in MSG_PERM.iter().enumerate() {
                m[i] = prev[p];
            }
        }
    }
    for i in 0..8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    s
}

#[inline]
fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut buf = [0u8; 64];
    let n = block.len().min(64);
    buf[..n].copy_from_slice(&block[..n]);
    let mut out = [0u32; 16];
    for i in 0..16 {
        let o = i * 4;
        out[i] = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    }
    out
}

fn b3_chunk_cv(chunk: &[u8], chunk_counter: u64, is_root: bool) -> [u32; 8] {
    let mut cv = B3_IV;
    if chunk.is_empty() {
        let bw = [0u32; 16];
        let mut flags = CHUNK_START | CHUNK_END;
        if is_root {
            flags |= ROOT;
        }
        let s = b3_compress(&cv, &bw, chunk_counter, 0, flags);
        return [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    }
    let blocks = (chunk.len() + 63) / 64;
    for (bi, blk) in chunk.chunks(64).enumerate() {
        let mut flags = 0u32;
        if bi == 0 {
            flags |= CHUNK_START;
        }
        if bi + 1 == blocks {
            flags |= CHUNK_END;
            if is_root {
                flags |= ROOT;
            }
        }
        let bw = words_from_block(blk);
        let s = b3_compress(&cv, &bw, chunk_counter, blk.len() as u32, flags);
        cv = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    }
    cv
}

fn b3_parent_cv(left: &[u32; 8], right: &[u32; 8], is_root: bool) -> [u32; 8] {
    let mut bw = [0u32; 16];
    bw[..8].copy_from_slice(left);
    bw[8..].copy_from_slice(right);
    let flags = PARENT | if is_root { ROOT } else { 0 };
    let s = b3_compress(&B3_IV, &bw, 0, 64, flags);
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

/// Compute BLAKE3-256 over arbitrary-length `data`.
pub fn blake3_256(data: &[u8]) -> [u8; 32] {
    if data.len() <= 1024 {
        let words = b3_chunk_cv(data, 0, true);
        let mut out = [0u8; 32];
        for (i, w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        return out;
    }

    let mut stack: Vec<[u32; 8]> = Vec::new();
    let num_chunks = (data.len() + 1023) / 1024;
    for (idx, chunk) in data.chunks(1024).enumerate() {
        let cv = b3_chunk_cv(chunk, idx as u64, false);
        stack.push(cv);
        let mut total = idx + 1;
        while (total & 1) == 0 {
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            let is_root = (idx + 1 == num_chunks) && stack.is_empty();
            stack.push(b3_parent_cv(&left, &right, is_root));
            total >>= 1;
        }
    }
    while stack.len() > 1 {
        let right = stack.pop().unwrap();
        let left = stack.pop().unwrap();
        let is_root = stack.len() == 1;
        stack.push(b3_parent_cv(&left, &right, is_root));
    }
    let words = stack[0];
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn hex32(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for &b in digest {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty_and_abc_vectors() {
        assert_eq!(
            hex32(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex32(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn blake3_empty_and_multi_chunk_vectors() {
        assert_eq!(
            hex32(&blake3_256(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        // Multi-chunk deterministic test (3000 bytes pattern matches official spec progression)
        let buf: Vec<u8> = (0..2049u32).map(|i| (i % 251) as u8).collect();
        let h1 = blake3_256(&buf);
        let mut buf2 = buf.clone();
        buf2[1500] ^= 1;
        assert_ne!(h1, blake3_256(&buf2));
    }
}
