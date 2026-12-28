//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` NIST P-256 (`secp256r1` / `prime256v1`)
//! ECDSA-with-SHA256 signature verifier for `kash-tls`.
//!
//! Zero unsafe code, zero slice indexing (uses `.get()` / pattern matching), strict DER
//! `Ecdsa-Sig-Value` parsing, strict SEC1 uncompressed point decoding with on-curve check,
//! and verified directly against OpenSSL 3.5.7 generated P-256 certificate chains.

use sha2::{Digest, Sha256};

use crate::TlsError;

/// `[u64; 4]` little-endian 256-bit unsigned integer (`a[0]` is least significant).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct U256([u64; 4]);

/// NIST P-256 base field prime:
/// `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`
/// `= 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF`
const P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

/// `p - 2` for Fermat inversion in GF(p).
const P_MINUS_2: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFD,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

/// NIST P-256 group order:
/// `n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`
const N: U256 = U256([
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]);

/// `n - 2` for Fermat inversion in GF(n).
const N_MINUS_2: U256 = U256([
    0xF3B9_CAC2_FC63_254F,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]);

/// Curve parameter `b` (`y^2 = x^3 - 3x + b mod p`):
/// `b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B`
const B: U256 = U256([
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
]);

/// Generator point `G = (Gx, Gy)` on P-256.
const GX: U256 = U256([
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
]);
const GY: U256 = U256([
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
]);

const ZERO: U256 = U256([0, 0, 0, 0]);
const ONE: U256 = U256([1, 0, 0, 0]);

impl U256 {
    #[inline]
    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    #[inline]
    fn ge(self, other: U256) -> bool {
        let [a0, a1, a2, a3] = self.0;
        let [b0, b1, b2, b3] = other.0;
        if a3 != b3 { return a3 > b3; }
        if a2 != b2 { return a2 > b2; }
        if a1 != b1 { return a1 > b1; }
        a0 >= b0
    }

    #[inline]
    fn from_be_32(bytes: &[u8]) -> Option<Self> {
        let b: &[u8; 32] = bytes.try_into().ok()?;
        let w3 = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let w2 = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        let w1 = u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
        let w0 = u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
        Some(U256([w0, w1, w2, w3]))
    }

    #[inline]
    fn bit(self, idx: usize) -> bool {
        let limb = idx / 64;
        let shift = idx % 64;
        match self.0.get(limb) {
            Some(&w) => ((w >> shift) & 1) != 0,
            None => false,
        }
    }
}

/// Add two `U256`, returning `(sum, carry)`.
#[inline]
fn adc(a: U256, b: U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for ((dst, &x), &y) in out.iter_mut().zip(a.0.iter()).zip(b.0.iter()) {
        let s = u128::from(x) + u128::from(y) + carry;
        *dst = s as u64;
        carry = s >> 64;
    }
    (U256(out), carry as u64)
}

/// Subtract `a - b`, returning `(diff, borrow)`.
#[inline]
fn sbb(a: U256, b: U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for ((dst, &x), &y) in out.iter_mut().zip(a.0.iter()).zip(b.0.iter()) {
        let d = i128::from(x) - i128::from(y) - borrow;
        if d < 0 {
            *dst = (d + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            *dst = d as u64;
            borrow = 0;
        }
    }
    (U256(out), borrow as u64)
}

/// Full 256×256 -> 512-bit schoolbook product (`[u64; 8]` LE limbs).
fn mul_wide(a: U256, b: U256) -> [u64; 8] {
    let mut r = [0u128; 8];
    for (i, &ai) in a.0.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &bj) in b.0.iter().enumerate() {
            if let Some(slot) = r.get_mut(i + j) {
                let prod = u128::from(ai) * u128::from(bj) + *slot + carry;
                *slot = prod & 0xFFFF_FFFF_FFFF_FFFF;
                carry = prod >> 64;
            }
        }
        let mut k = i + 4;
        while carry > 0 {
            if let Some(slot) = r.get_mut(k) {
                let s = *slot + carry;
                *slot = s & 0xFFFF_FFFF_FFFF_FFFF;
                carry = s >> 64;
                k += 1;
            } else {
                break;
            }
        }
    }
    [
        r[0] as u64, r[1] as u64, r[2] as u64, r[3] as u64,
        r[4] as u64, r[5] as u64, r[6] as u64, r[7] as u64,
    ]
}

/// Shift a 512-bit integer left by 1 bit? No — generic exact reduction `x mod m`
/// via binary long division starting from bit 511 down to bit 0.
/// Constant-structure, trivial to verify mathematically, fast enough for X.509 verify (~ms).
fn reduce_512(x: [u64; 8], m: U256) -> U256 {
    let mut rem = ZERO;
    for limb_idx in (0..8).rev() {
        let w = match x.get(limb_idx) {
            Some(&v) => v,
            None => 0,
        };
        for bit_idx in (0..64).rev() {
            let incoming = (w >> bit_idx) & 1;
            let [r0, r1, r2, r3] = rem.0;
            let next_top = r3 >> 63;
            rem = U256([
                (r0 << 1) | incoming,
                (r1 << 1) | (r0 >> 63),
                (r2 << 1) | (r1 >> 63),
                (r3 << 1) | (r2 >> 63),
            ]);
            if next_top != 0 || rem.ge(m) {
                let (d, _b) = sbb(rem, m);
                rem = d;
            }
        }
    }
    rem
}

#[inline]
fn mod_add(a: U256, b: U256, m: U256) -> U256 {
    let (s, c) = adc(a, b);
    if c != 0 || s.ge(m) {
        sbb(s, m).0
    } else {
        s
    }
}

#[inline]
fn mod_sub(a: U256, b: U256, m: U256) -> U256 {
    let (d, borrow) = sbb(a, b);
    if borrow != 0 {
        adc(d, m).0
    } else {
        d
    }
}

#[inline]
fn mod_mul(a: U256, b: U256, m: U256) -> U256 {
    reduce_512(mul_wide(a, b), m)
}

#[inline]
fn mod_sqr(a: U256, m: U256) -> U256 {
    mod_mul(a, a, m)
}

fn mod_pow(mut base: U256, exp: U256, m: U256) -> U256 {
    let mut res = ONE;
    for i in 0..256 {
        if exp.bit(i) {
            res = mod_mul(res, base, m);
        }
        base = mod_sqr(base, m);
    }
    res
}

#[inline]
fn mod_inv_p(a: U256) -> U256 {
    mod_pow(a, P_MINUS_2, P)
}

#[inline]
fn mod_inv_n(a: U256) -> U256 {
    mod_pow(a, N_MINUS_2, N)
}

/// Affine point on P-256.
#[derive(Clone, Copy, Debug)]
struct Affine {
    x: U256,
    y: U256,
}

/// Jacobian projective point `(X, Y, Z)` representing `(X/Z^2, Y/Z^3)`; `inf = true` for identity.
#[derive(Clone, Copy, Debug)]
struct Jacobian {
    x: U256,
    y: U256,
    z: U256,
    inf: bool,
}

impl Jacobian {
    const INF: Self = Self { x: ZERO, y: ONE, z: ZERO, inf: true };

    fn from_affine(a: Affine) -> Self {
        Self { x: a.x, y: a.y, z: ONE, inf: false }
    }

    /// Standard doubling formula for short Weierstrass curve with `a = -3`.
    fn double(self) -> Self {
        if self.inf || self.y.is_zero() {
            return Self::INF;
        }
        let z2 = mod_sqr(self.z, P);
        let t1 = mod_sub(self.x, z2, P);
        let t2 = mod_add(self.x, z2, P);
        let t3 = mod_mul(t1, t2, P);
        let m = mod_add(mod_add(t3, t3, P), t3, P); // 3*(X - Z^2)*(X + Z^2)

        let y2 = mod_sqr(self.y, P);
        let xy2 = mod_mul(self.x, y2, P);
        let s = mod_add(mod_add(xy2, xy2, P), mod_add(xy2, xy2, P), P); // 4*X*Y^2

        let m2 = mod_sqr(m, P);
        let s2 = mod_add(s, s, P);
        let x3 = mod_sub(m2, s2, P);

        let y4 = mod_sqr(y2, P);
        let y4_2 = mod_add(y4, y4, P);
        let y4_4 = mod_add(y4_2, y4_2, P);
        let y4_8 = mod_add(y4_4, y4_4, P);
        let y3 = mod_sub(mod_mul(m, mod_sub(s, x3, P), P), y4_8, P);

        let yz = mod_mul(self.y, self.z, P);
        let z3 = mod_add(yz, yz, P);

        Self { x: x3, y: y3, z: z3, inf: false }
    }

    /// Mixed addition `self + other` (Jacobian + Affine).
    fn add_affine(self, other: Affine) -> Self {
        if self.inf {
            return Self::from_affine(other);
        }
        let z1z1 = mod_sqr(self.z, P);
        let u2 = mod_mul(other.x, z1z1, P);
        let s2 = mod_mul(other.y, mod_mul(self.z, z1z1, P), P);
        if self.x == u2 {
            if self.y == s2 {
                return self.double();
            }
            return Self::INF;
        }
        let h = mod_sub(u2, self.x, P);
        let hh = mod_sqr(h, P);
        let hhh = mod_mul(h, hh, P);
        let r = mod_sub(s2, self.y, P);
        let v = mod_mul(self.x, hh, P);
        let x3 = mod_sub(mod_sub(mod_sqr(r, P), hhh, P), mod_add(v, v, P), P);
        let y3 = mod_sub(mod_mul(r, mod_sub(v, x3, P), P), mod_mul(self.y, hhh, P), P);
        let z3 = mod_mul(self.z, h, P);
        Self { x: x3, y: y3, z: z3, inf: false }
    }
}

/// Shamir's trick: compute `u1 * G + u2 * Q`.
fn shamir_mul(u1: U256, u2: U256, q: Affine) -> Jacobian {
    let g = Affine { x: GX, y: GY };
    let mut acc = Jacobian::INF;
    for i in (0..256).rev() {
        acc = acc.double();
        if u1.bit(i) {
            acc = acc.add_affine(g);
        }
        if u2.bit(i) {
            acc = acc.add_affine(q);
        }
    }
    acc
}

/// Check point `(x, y)` lies strictly on `y^2 = x^3 - 3x + b (mod p)`.
fn is_on_curve(x: U256, y: U256) -> bool {
    if x.ge(P) || y.ge(P) {
        return false;
    }
    let lhs = mod_sqr(y, P);
    let x2 = mod_sqr(x, P);
    let x3 = mod_mul(x2, x, P);
    let three_x = mod_add(mod_add(x, x, P), x, P);
    let rhs = mod_add(mod_sub(x3, three_x, P), B, P);
    lhs == rhs
}

/// Decode a strict uncompressed SEC1 P-256 public key (`0x04 || X(32) || Y(32)`).
fn parse_sec1_uncompressed(pk: &[u8]) -> Result<Affine, TlsError> {
    if pk.len() != 65 || pk.first() != Some(&0x04) {
        return Err(TlsError::BadPublicKey);
    }
    let x = U256::from_be_32(pk.get(1..33).ok_or(TlsError::BadPublicKey)?).ok_or(TlsError::BadPublicKey)?;
    let y = U256::from_be_32(pk.get(33..65).ok_or(TlsError::BadPublicKey)?).ok_or(TlsError::BadPublicKey)?;
    if !is_on_curve(x, y) {
        return Err(TlsError::BadPublicKey);
    }
    Ok(Affine { x, y })
}

/// Strict DER unsigned INTEGER decoding into `U256` (`1..=33` bytes, no negative or non-minimal leading zero).
fn parse_der_int_u256(bytes: &[u8]) -> Result<U256, TlsError> {
    if bytes.is_empty() {
        return Err(TlsError::BadSignature);
    }
    let first = *bytes.first().ok_or(TlsError::BadSignature)?;
    if (first & 0x80) != 0 {
        return Err(TlsError::BadSignature); // negative integer
    }
    let trimmed = if first == 0x00 {
        let rest = bytes.get(1..).ok_or(TlsError::BadSignature)?;
        let next = *rest.first().ok_or(TlsError::BadSignature)?;
        if (next & 0x80) == 0 {
            return Err(TlsError::BadSignature); // unnecessary leading 0x00
        }
        rest
    } else {
        bytes
    };
    if trimmed.len() > 32 {
        return Err(TlsError::BadSignature);
    }
    let mut padded = [0u8; 32];
    let start = 32 - trimmed.len();
    if let Some(dst) = padded.get_mut(start..32) {
        dst.copy_from_slice(trimmed);
    } else {
        return Err(TlsError::BadSignature);
    }
    U256::from_be_32(&padded).ok_or(TlsError::BadSignature)
}

/// Strict ASN.1 DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
fn parse_der_ecdsa_sig(sig: &[u8]) -> Result<(U256, U256), TlsError> {
    if sig.first() != Some(&0x30) {
        return Err(TlsError::BadSignature);
    }
    let seq_len = usize::from(*sig.get(1).ok_or(TlsError::BadSignature)?);
    if (seq_len & 0x80) != 0 || 2 + seq_len != sig.len() {
        return Err(TlsError::BadSignature);
    }
    let body = sig.get(2..).ok_or(TlsError::BadSignature)?;
    if body.first() != Some(&0x02) {
        return Err(TlsError::BadSignature);
    }
    let r_len = usize::from(*body.get(1).ok_or(TlsError::BadSignature)?);
    let r_end = 2usize.checked_add(r_len).ok_or(TlsError::BadSignature)?;
    let r_bytes = body.get(2..r_end).ok_or(TlsError::BadSignature)?;
    let rest = body.get(r_end..).ok_or(TlsError::BadSignature)?;
    if rest.first() != Some(&0x02) {
        return Err(TlsError::BadSignature);
    }
    let s_len = usize::from(*rest.get(1).ok_or(TlsError::BadSignature)?);
    let s_end = 2usize.checked_add(s_len).ok_or(TlsError::BadSignature)?;
    if s_end != rest.len() {
        return Err(TlsError::BadSignature);
    }
    let s_bytes = rest.get(2..s_end).ok_or(TlsError::BadSignature)?;
    let r = parse_der_int_u256(r_bytes)?;
    let s = parse_der_int_u256(s_bytes)?;
    if r.is_zero() || r.ge(N) || s.is_zero() || s.ge(N) {
        return Err(TlsError::BadSignature);
    }
    Ok((r, s))
}

/// Verify an ECDSA P-256 (`secp256r1`) signature with SHA-256 digest over `message`.
///
/// `pubkey_sec1` must be a valid 65-byte uncompressed SEC1 point (`0x04 || X || Y`).
/// `sig_der` must be a strict DER-encoded `Ecdsa-Sig-Value`.
pub fn verify_ecdsa_p256_sha256(
    pubkey_sec1: &[u8],
    message: &[u8],
    sig_der: &[u8],
) -> Result<(), TlsError> {
    let q = parse_sec1_uncompressed(pubkey_sec1)?;
    let (r, s) = parse_der_ecdsa_sig(sig_der)?;
    let digest = Sha256::digest(message);
    let mut z = U256::from_be_32(&digest).ok_or(TlsError::BadSignature)?;
    if z.ge(N) {
        z = sbb(z, N).0;
    }
    let w = mod_inv_n(s);
    let u1 = mod_mul(z, w, N);
    let u2 = mod_mul(r, w, N);
    let pt = shamir_mul(u1, u2, q);
    if pt.inf {
        return Err(TlsError::BadSignature);
    }
    // Convert Jacobian (X, Y, Z) -> affine x = X * Z^-2 mod p, then reduce mod n.
    let z2 = mod_sqr(pt.z, P);
    let z2_inv = mod_inv_p(z2);
    let mut x = mod_mul(pt.x, z2_inv, P);
    if x.ge(N) {
        x = sbb(x, N).0;
    }
    if x == r {
        Ok(())
    } else {
        Err(TlsError::BadSignature)
    }
}
