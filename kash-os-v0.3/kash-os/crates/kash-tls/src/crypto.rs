//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` RFC 8446 TLS 1.3
//! `TLS_CHACHA20_POLY1305_SHA256` key schedule, X25519 ECDHE agreement,
//! and AEAD record sealing/opening with zeroizing key material.
//!
//! Uses only audited crates already vendored in the workspace:
//! `chacha20poly1305`, `x25519-dalek`, `sha2`, `zeroize`.

use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::{TlsError, CT_APPLICATION_DATA, MAX_PLAINTEXT_LEN, TLS_LEGACY_VERSION_12};

/// Zeroizing TLS 1.3 traffic key + IV + 64-bit sequence counter (RFC 8446 §5.3).
pub struct TrafficKeys {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
        self.seq.zeroize();
    }
}

impl TrafficKeys {
    /// Construct traffic keys from a 32-byte key and 12-byte static IV.
    #[must_use]
    pub fn from_raw(key: [u8; 32], iv: [u8; 12]) -> Self {
        Self { key, iv, seq: 0 }
    }

    /// Derive `TrafficKeys` directly from a 32-byte TLS 1.3 traffic secret (RFC 8446 §7.3).
    #[must_use]
    pub fn from_traffic_secret(secret: &[u8; 32]) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        hkdf_expand_label(secret, b"key", b"", &mut key);
        hkdf_expand_label(secret, b"iv", b"", &mut iv);
        Self { key, iv, seq: 0 }
    }

    /// Returns the current 64-bit record sequence number.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    fn current_nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for (dst, &src) in nonce.iter_mut().skip(4).zip(seq_be.iter()) {
            *dst ^= src;
        }
        nonce
    }

    /// Seal a TLS 1.3 record (`TLSCiphertext`) using ChaCha20-Poly1305 (RFC 8446 §5.2).
    pub fn seal_record(&mut self, content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, TlsError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(TlsError::FragmentTooLarge(plaintext.len()));
        }
        if self.seq == u64::MAX {
            return Err(TlsError::BadSignature);
        }
        let inner_len = plaintext.len() + 1; // payload + inner content type
        let wire_body_len = inner_len + 16; // + Poly1305 tag
        let header: [u8; 5] = [
            CT_APPLICATION_DATA,
            (TLS_LEGACY_VERSION_12 >> 8) as u8,
            (TLS_LEGACY_VERSION_12 & 0xFF) as u8,
            (wire_body_len >> 8) as u8,
            (wire_body_len & 0xFF) as u8,
        ];
        let mut buf = Vec::with_capacity(inner_len + 16);
        buf.extend_from_slice(plaintext);
        buf.push(content_type);

        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce_bytes = self.current_nonce();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &header, &mut buf)
            .map_err(|_| TlsError::BadSignature)?;
        buf.extend_from_slice(tag.as_slice());
        self.seq += 1;

        let mut out = Vec::with_capacity(5 + buf.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Open and authenticate a TLS 1.3 `TLSCiphertext` record, returning `(inner_ct, plaintext)`.
    pub fn open_record(&mut self, wire: &[u8]) -> Result<(u8, Vec<u8>), TlsError> {
        if wire.len() < 5 + 1 + 16 {
            return Err(TlsError::Truncated);
        }
        let header_arr: &[u8; 5] = wire.get(..5).and_then(|s| s.try_into().ok()).ok_or(TlsError::Truncated)?;
        let [ct, v_hi, v_lo, l_hi, l_lo] = *header_arr;
        if ct != CT_APPLICATION_DATA {
            return Err(TlsError::InvalidContentType(ct));
        }
        let ver = u16::from_be_bytes([v_hi, v_lo]);
        if ver != TLS_LEGACY_VERSION_12 {
            return Err(TlsError::VersionDowngrade(ver));
        }
        let body_len = u16::from_be_bytes([l_hi, l_lo]) as usize;
        if body_len < 17 || wire.len() < 5 + body_len {
            return Err(TlsError::Truncated);
        }
        if self.seq == u64::MAX {
            return Err(TlsError::BadSignature);
        }
        let header: &[u8] = header_arr;
        let body = wire.get(5..5 + body_len).ok_or(TlsError::Truncated)?;
        let ct_len = body.len().checked_sub(16).ok_or(TlsError::Truncated)?;
        let mut plain = body.get(..ct_len).ok_or(TlsError::Truncated)?.to_vec();
        let tag = Tag::from_slice(body.get(ct_len..).ok_or(TlsError::Truncated)?);

        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce_bytes = self.current_nonce();
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), header, &mut plain, tag)
            .map_err(|_| TlsError::BadSignature)?;
        self.seq += 1;

        // Strip trailing zero padding (RFC 8446 §5.4) to recover inner content type
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let inner_ct = plain.pop().ok_or(TlsError::InvalidContentType(0))?;
        Ok((inner_ct, plain))
    }
}

/// RFC 2104 HMAC-SHA-256.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        if let Some(dst) = k_block.get_mut(..32) {
            dst.copy_from_slice(&h);
        }
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(k_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

/// RFC 5869 HKDF-Extract with SHA-256.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let s = if salt.is_empty() { &zero_salt } else { salt };
    hmac_sha256(s, ikm)
}

/// RFC 5869 HKDF-Expand with SHA-256.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut prev = [0u8; 32];
    let mut prev_len = 0usize;
    let mut off = 0usize;
    let mut counter: u8 = 1;
    while off < out.len() {
        let mut msg = Vec::with_capacity(prev_len + info.len() + 1);
        if let Some(ps) = prev.get(..prev_len) {
            msg.extend_from_slice(ps);
        }
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha256(prk, &msg);
        let take = (out.len() - off).min(32);
        if let (Some(dst), Some(src)) = (out.get_mut(off..off + take), t.get(..take)) {
            dst.copy_from_slice(src);
        }
        prev = t;
        prev_len = 32;
        off += take;
        counter = counter.wrapping_add(1);
    }
    prev.zeroize();
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)`.
pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let prefix = b"tls13 ";
    let full_label_len = prefix.len() + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(prefix);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, out);
}

/// Compute X25519 ECDHE shared secret, rejecting all-zero low-order outputs (RFC 7748 §6.1).
pub fn x25519_agree(priv_bytes: [u8; 32], peer_pub_bytes: [u8; 32]) -> Result<[u8; 32], TlsError> {
    let secret = StaticSecret::from(priv_bytes);
    let peer_pub = PublicKey::from(peer_pub_bytes);
    let shared = secret.diffie_hellman(&peer_pub);
    let mut out = *shared.as_bytes();
    if out.iter().all(|&b| b == 0) {
        out.zeroize();
        return Err(TlsError::BadSignature);
    }
    Ok(out)
}

/// Derive TLS 1.3 handshake traffic keys from an X25519 shared secret and transcript hash.
#[must_use]
pub fn derive_tls13_handshake_keys(
    shared_secret: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> (TrafficKeys, TrafficKeys) {
    let zeros = [0u8; 32];
    let mut early = hkdf_extract(&zeros, &zeros);
    let mut derived = [0u8; 32];
    let empty_hash = Sha256::digest([]);
    hkdf_expand_label(&early, b"derived", &empty_hash, &mut derived);
    let mut hs_secret = hkdf_extract(&derived, shared_secret);

    let mut c_secret = [0u8; 32];
    let mut s_secret = [0u8; 32];
    hkdf_expand_label(&hs_secret, b"c hs traffic", transcript_hash, &mut c_secret);
    hkdf_expand_label(&hs_secret, b"s hs traffic", transcript_hash, &mut s_secret);

    let c_keys = TrafficKeys::from_traffic_secret(&c_secret);
    let s_keys = TrafficKeys::from_traffic_secret(&s_secret);
    early.zeroize();
    derived.zeroize();
    hs_secret.zeroize();
    c_secret.zeroize();
    s_secret.zeroize();
    (c_keys, s_keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5869_hkdf_sha256_vector_1() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let prk = hkdf_extract(&salt, &ikm);
        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm);
        let expected: [u8; 42] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        assert_eq!(okm, expected);
    }

    #[test]
    fn x25519_aead_roundtrip_and_tamper_controls() {
        let a_priv = [0x41u8; 32];
        let b_priv = [0x52u8; 32];
        let a_pub = *PublicKey::from(&StaticSecret::from(a_priv)).as_bytes();
        let b_pub = *PublicKey::from(&StaticSecret::from(b_priv)).as_bytes();
        let sa = x25519_agree(a_priv, b_pub).unwrap();
        let sb = x25519_agree(b_priv, a_pub).unwrap();
        assert_eq!(sa, sb);

        // Positive control: all-zero low-order peer public key MUST be rejected
        assert_eq!(x25519_agree(a_priv, [0u8; 32]), Err(TlsError::BadSignature));

        let th = [0xAAu8; 32];
        let (mut tx, _) = derive_tls13_handshake_keys(&sa, &th);
        let (mut rx, _) = derive_tls13_handshake_keys(&sb, &th);

        let wire = tx.seal_record(CT_APPLICATION_DATA, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        // Positive control: flipped byte in ciphertext MUST fail Poly1305 verification
        let mut tampered = wire.clone();
        tampered[10] ^= 0x01;
        assert_eq!(rx.open_record(&tampered), Err(TlsError::BadSignature));

        let (ct, pt) = rx.open_record(&wire).unwrap();
        assert_eq!(ct, CT_APPLICATION_DATA);
        assert_eq!(pt, b"GET / HTTP/1.1\r\n\r\n");

        // Positive control: replaying the same wire record with incremented seq MUST fail
        assert_eq!(rx.open_record(&wire), Err(TlsError::BadSignature));
    }
}
