//! Minimal `#![no_std]` `#![forbid(unsafe_code)]` ASN.1/DER X.509v3 certificate
//! parser and Ed25519 verifier for KashOS TLS 1.3 (`kash-tls`).
//!
//! Supports Ed25519 (`1.3.101.112`) subject public keys and signatures, UTCTime
//! and GeneralizedTime validity windows, and X.509v3 `subjectAltName` (`2.5.29.17`)
//! DNS entries. Non-Ed25519 or malformed DER certificates fail closed.

use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::{hostname_matches, TlsError};

/// ASN.1 OID bytes for Ed25519 (`1.3.101.112`, RFC 8410).
pub const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// ASN.1 OID bytes for `id-ecPublicKey` (`1.2.840.10045.2.1`, RFC 5480).
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// ASN.1 OID bytes for NIST P-256 / `prime256v1` (`1.2.840.10045.3.1.7`, RFC 5480).
pub const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// ASN.1 OID bytes for `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`, RFC 5758).
pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
/// ASN.1 OID bytes for X.509v3 `subjectAltName` (`2.5.29.17`).
pub const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// ASN.1 OID bytes for X.509v3 `basicConstraints` (`2.5.29.19`).
pub const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GEN_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CTX_0: u8 = 0xA0;
const TAG_CTX_3: u8 = 0xA3;
const TAG_SAN_DNS: u8 = 0x82;

/// Parsed fields borrowed from a DER-encoded X.509v3 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedX509<'a> {
    /// Raw DER encoding of `TBSCertificate` (exact bytes signed by issuer).
    pub tbs_der: &'a [u8],
    /// Signature algorithm OID inside `Certificate.signatureAlgorithm`.
    pub sig_alg_oid: &'a [u8],
    /// Raw signature bytes (64 bytes for Ed25519).
    pub signature: &'a [u8],
    /// Validity `notBefore` as UNIX epoch seconds.
    pub not_before: u64,
    /// Validity `notAfter` as UNIX epoch seconds.
    pub not_after: u64,
    /// Subject public key algorithm OID.
    pub spki_alg_oid: &'a [u8],
    /// Optional subject public key parameter OID (e.g. `OID_PRIME256V1` for EC keys).
    pub spki_param_oid: Option<&'a [u8]>,
    /// Raw subject public key bytes (32 B for Ed25519, 65 B uncompressed SEC1 for P-256).
    pub spki_pubkey: &'a [u8],
    /// Extracted `dNSName` entries from `subjectAltName`.
    pub san_dns: Vec<String>,
    /// `true` if `basicConstraints` extension specifies `cA = TRUE`.
    pub is_ca: bool,
}

/// Strict definite-length DER element reader.
struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_byte(&mut self) -> Result<u8, TlsError> {
        let b = *self.buf.get(self.pos).ok_or(TlsError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_len(&mut self) -> Result<usize, TlsError> {
        let first = self.read_byte()?;
        if (first & 0x80) == 0 {
            return Ok(usize::from(first));
        }
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 {
            return Err(TlsError::BadSignature);
        }
        let mut val = 0usize;
        for i in 0..n {
            let b = self.read_byte()?;
            if i == 0 && b == 0 {
                // Reject non-minimal long-form length encoding.
                return Err(TlsError::BadSignature);
            }
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or(TlsError::Truncated)?;
        }
        if val < 128 {
            // Reject non-canonical long-form for lengths < 128.
            return Err(TlsError::BadSignature);
        }
        Ok(val)
    }

    /// Reads one TLV element, returning `(tag, value_slice, full_tlv_slice)`.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), TlsError> {
        let start = self.pos;
        let tag = self.read_byte()?;
        let len = self.read_len()?;
        let end = self.pos.checked_add(len).ok_or(TlsError::Truncated)?;
        let val = self.buf.get(self.pos..end).ok_or(TlsError::Truncated)?;
        let full = self.buf.get(start..end).ok_or(TlsError::Truncated)?;
        self.pos = end;
        Ok((tag, val, full))
    }

    fn expect_tag(&mut self, expected: u8) -> Result<(&'a [u8], &'a [u8]), TlsError> {
        let (tag, val, full) = self.read_tlv()?;
        if tag != expected {
            return Err(TlsError::BadSignature);
        }
        Ok((val, full))
    }

    fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }
}

fn parse_2digits(b: &[u8]) -> Result<u32, TlsError> {
    let Some(&[d0, d1]) = b.get(..2).and_then(|s| <&[u8; 2]>::try_from(s).ok()) else {
        return Err(TlsError::BadSignature);
    };
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() {
        return Err(TlsError::BadSignature);
    }
    Ok(u32::from(d0 - b'0') * 10 + u32::from(d1 - b'0'))
}

fn parse_4digits(b: &[u8]) -> Result<u32, TlsError> {
    let hi = b.get(0..2).ok_or(TlsError::BadSignature)?;
    let lo = b.get(2..4).ok_or(TlsError::BadSignature)?;
    Ok(parse_2digits(hi)? * 100 + parse_2digits(lo)?)
}

fn is_leap(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn ymd_hms_to_unix(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Result<u64, TlsError> {
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 60 {
        return Err(TlsError::BadSignature);
    }
    let dim = days_in_month(year, month);
    if day < 1 || day > dim {
        return Err(TlsError::BadSignature);
    }
    let mut days = 0u64;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    for m in 1..month {
        days += u64::from(days_in_month(year, m));
    }
    days += u64::from(day - 1);
    Ok(days * 86_400 + u64::from(hour) * 3_600 + u64::from(min) * 60 + u64::from(sec))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<u64, TlsError> {
    match tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ
            if bytes.len() != 13 || bytes.get(12) != Some(&b'Z') {
                return Err(TlsError::BadSignature);
            }
            let yy = parse_2digits(bytes.get(0..2).ok_or(TlsError::BadSignature)?)?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_2digits(bytes.get(2..4).ok_or(TlsError::BadSignature)?)?;
            let day = parse_2digits(bytes.get(4..6).ok_or(TlsError::BadSignature)?)?;
            let hour = parse_2digits(bytes.get(6..8).ok_or(TlsError::BadSignature)?)?;
            let min = parse_2digits(bytes.get(8..10).ok_or(TlsError::BadSignature)?)?;
            let sec = parse_2digits(bytes.get(10..12).ok_or(TlsError::BadSignature)?)?;
            ymd_hms_to_unix(year, month, day, hour, min, sec)
        }
        TAG_GEN_TIME => {
            // YYYYMMDDHHMMSSZ
            if bytes.len() != 15 || bytes.get(14) != Some(&b'Z') {
                return Err(TlsError::BadSignature);
            }
            let year = parse_4digits(bytes.get(0..4).ok_or(TlsError::BadSignature)?)?;
            let month = parse_2digits(bytes.get(4..6).ok_or(TlsError::BadSignature)?)?;
            let day = parse_2digits(bytes.get(6..8).ok_or(TlsError::BadSignature)?)?;
            let hour = parse_2digits(bytes.get(8..10).ok_or(TlsError::BadSignature)?)?;
            let min = parse_2digits(bytes.get(10..12).ok_or(TlsError::BadSignature)?)?;
            let sec = parse_2digits(bytes.get(12..14).ok_or(TlsError::BadSignature)?)?;
            ymd_hms_to_unix(year, month, day, hour, min, sec)
        }
        _ => Err(TlsError::BadSignature),
    }
}

fn parse_algorithm_oid_pair(seq_bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), TlsError> {
    let mut r = DerReader::new(seq_bytes);
    let (oid, _) = r.expect_tag(TAG_OID)?;
    let param = if r.peek_tag() == Some(TAG_OID) {
        let (poid, _) = r.expect_tag(TAG_OID)?;
        Some(poid)
    } else {
        None
    };
    Ok((oid, param))
}

fn parse_algorithm_oid(seq_bytes: &[u8]) -> Result<&[u8], TlsError> {
    Ok(parse_algorithm_oid_pair(seq_bytes)?.0)
}

fn parse_bit_string(bytes: &[u8]) -> Result<&[u8], TlsError> {
    let (&unused, rest) = bytes.split_first().ok_or(TlsError::BadSignature)?;
    if unused != 0 {
        // Must have 0 unused trailing bits for Ed25519 keys and signatures.
        return Err(TlsError::BadSignature);
    }
    Ok(rest)
}

fn parse_san_extension(ext_value: &[u8], out: &mut Vec<String>) -> Result<(), TlsError> {
    let mut outer = DerReader::new(ext_value);
    let (seq, _) = outer.expect_tag(TAG_SEQUENCE)?;
    let mut r = DerReader::new(seq);
    while !r.is_empty() {
        let (tag, val, _) = r.read_tlv()?;
        if tag == TAG_SAN_DNS {
            if let Ok(s) = core::str::from_utf8(val) {
                if !s.is_empty() && !s.bytes().any(|b| b <= 0x20 || b == 0x7F) {
                    out.push(String::from(s));
                }
            }
        }
    }
    Ok(())
}

fn parse_basic_constraints(ext_value: &[u8]) -> Result<bool, TlsError> {
    let mut outer = DerReader::new(ext_value);
    let (seq, _) = outer.expect_tag(TAG_SEQUENCE)?;
    let mut r = DerReader::new(seq);
    if r.is_empty() {
        return Ok(false);
    }
    if r.peek_tag() == Some(TAG_BOOLEAN) {
        let (val, _) = r.expect_tag(TAG_BOOLEAN)?;
        return Ok(val.first().copied().unwrap_or(0) != 0);
    }
    Ok(false)
}

/// Parse a DER-encoded X.509v3 certificate.
pub fn parse_x509(der: &[u8]) -> Result<ParsedX509<'_>, TlsError> {
    let mut top = DerReader::new(der);
    let (cert_seq, _) = top.expect_tag(TAG_SEQUENCE)?;
    if !top.is_empty() {
        return Err(TlsError::BadSignature);
    }

    let mut cert = DerReader::new(cert_seq);
    let (tbs_val, tbs_der) = cert.expect_tag(TAG_SEQUENCE)?;
    let (sig_alg_val, _) = cert.expect_tag(TAG_SEQUENCE)?;
    let sig_alg_oid = parse_algorithm_oid(sig_alg_val)?;
    let (sig_bits, _) = cert.expect_tag(TAG_BIT_STRING)?;
    let signature = parse_bit_string(sig_bits)?;

    let mut tbs = DerReader::new(tbs_val);
    // Optional explicit [0] version
    if tbs.peek_tag() == Some(TAG_CTX_0) {
        let _ = tbs.read_tlv()?;
    }
    let _serial = tbs.expect_tag(TAG_INTEGER)?;
    let _tbs_sig_alg = tbs.expect_tag(TAG_SEQUENCE)?;
    let _issuer = tbs.expect_tag(TAG_SEQUENCE)?;
    let (validity_val, _) = tbs.expect_tag(TAG_SEQUENCE)?;
    let mut val_r = DerReader::new(validity_val);
    let (nb_tag, nb_bytes, _) = val_r.read_tlv()?;
    let (na_tag, na_bytes, _) = val_r.read_tlv()?;
    let not_before = parse_asn1_time(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time(na_tag, na_bytes)?;
    let _subject = tbs.expect_tag(TAG_SEQUENCE)?;

    let (spki_val, _) = tbs.expect_tag(TAG_SEQUENCE)?;
    let mut spki_r = DerReader::new(spki_val);
    let (spki_alg_val, _) = spki_r.expect_tag(TAG_SEQUENCE)?;
    let (spki_alg_oid, spki_param_oid) = parse_algorithm_oid_pair(spki_alg_val)?;
    let (spki_bits, _) = spki_r.expect_tag(TAG_BIT_STRING)?;
    let spki_pubkey = parse_bit_string(spki_bits)?;

    let mut san_dns = Vec::new();
    let mut is_ca = false;
    while !tbs.is_empty() {
        let (tag, val, _) = tbs.read_tlv()?;
        if tag == TAG_CTX_3 {
            let mut ext_wrap = DerReader::new(val);
            let (exts_seq, _) = ext_wrap.expect_tag(TAG_SEQUENCE)?;
            let mut er = DerReader::new(exts_seq);
            while !er.is_empty() {
                let (ext_seq, _) = er.expect_tag(TAG_SEQUENCE)?;
                let mut e = DerReader::new(ext_seq);
                let (oid, _) = e.expect_tag(TAG_OID)?;
                if e.peek_tag() == Some(TAG_BOOLEAN) {
                    let _crit = e.read_tlv()?;
                }
                let (oct, _) = e.expect_tag(TAG_OCTET_STRING)?;
                if oid == OID_SUBJECT_ALT_NAME {
                    parse_san_extension(oct, &mut san_dns)?;
                } else if oid == OID_BASIC_CONSTRAINTS {
                    is_ca = parse_basic_constraints(oct)?;
                }
            }
        }
    }

    Ok(ParsedX509 {
        tbs_der,
        sig_alg_oid,
        signature,
        not_before,
        not_after,
        spki_alg_oid,
        spki_param_oid,
        spki_pubkey,
        san_dns,
        is_ca,
    })
}

/// Verify an Ed25519 X.509v3 certificate against expected hostname, UNIX time, and issuer pubkey.
/// Returns the leaf's 32-byte Ed25519 public key on success.
pub fn verify_x509_ed25519(
    cert_der: &[u8],
    expected_host: &str,
    now_unix: u64,
    issuer_pubkey: &[u8; 32],
) -> Result<[u8; 32], TlsError> {
    if expected_host.is_empty()
        || expected_host.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(TlsError::InvalidHost);
    }
    let parsed = parse_x509(cert_der)?;
    if parsed.sig_alg_oid != OID_ED25519 || parsed.spki_alg_oid != OID_ED25519 {
        return Err(TlsError::BadPublicKey);
    }
    if now_unix < parsed.not_before {
        return Err(TlsError::CertNotYetValid {
            not_before: parsed.not_before,
            now: now_unix,
        });
    }
    if now_unix > parsed.not_after {
        return Err(TlsError::CertExpired {
            not_after: parsed.not_after,
            now: now_unix,
        });
    }
    if !parsed
        .san_dns
        .iter()
        .any(|san| hostname_matches(san, expected_host))
    {
        return Err(TlsError::HostnameMismatch);
    }
    let leaf_pk: [u8; 32] = parsed
        .spki_pubkey
        .try_into()
        .map_err(|_| TlsError::BadPublicKey)?;
    let sig_arr: [u8; 64] = parsed
        .signature
        .try_into()
        .map_err(|_| TlsError::BadSignature)?;
    let ca_key = VerifyingKey::from_bytes(issuer_pubkey).map_err(|_| TlsError::BadPublicKey)?;
    let sig = Signature::from_bytes(&sig_arr);
    ca_key
        .verify(parsed.tbs_der, &sig)
        .map_err(|_| TlsError::BadSignature)?;
    Ok(leaf_pk)
}

/// Verify an Ed25519 X.509v3 certificate chain ordered `[leaf, intermediate_1, ..., intermediate_n]`
/// against a pinned `root_ca_pubkey`. Every intermediate MUST carry `basicConstraints cA=TRUE`
/// and be valid at `now_unix`. Returns the leaf's 32-byte Ed25519 public key on success.
pub fn verify_x509_chain_ed25519(
    chain: &[&[u8]],
    expected_host: &str,
    now_unix: u64,
    root_ca_pubkey: &[u8; 32],
) -> Result<[u8; 32], TlsError> {
    if chain.is_empty() || chain.len() > 8 {
        return Err(TlsError::BadSignature);
    }
    if expected_host.is_empty()
        || expected_host.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(TlsError::InvalidHost);
    }
    // Walk from highest intermediate down to the leaf so each issuer key is verified first.
    let mut issuer_pk = *root_ca_pubkey;
    let mut leaf_pk = [0u8; 32];
    for (rev_idx, &cert_der) in chain.iter().rev().enumerate() {
        let is_leaf = rev_idx + 1 == chain.len();
        let parsed = parse_x509(cert_der)?;
        if parsed.sig_alg_oid != OID_ED25519 || parsed.spki_alg_oid != OID_ED25519 {
            return Err(TlsError::BadPublicKey);
        }
        if now_unix < parsed.not_before {
            return Err(TlsError::CertNotYetValid {
                not_before: parsed.not_before,
                now: now_unix,
            });
        }
        if now_unix > parsed.not_after {
            return Err(TlsError::CertExpired {
                not_after: parsed.not_after,
                now: now_unix,
            });
        }
        if !is_leaf && !parsed.is_ca {
            // Non-CA certificate cannot sign child certificates.
            return Err(TlsError::BadSignature);
        }
        if is_leaf
            && !parsed
                .san_dns
                .iter()
                .any(|san| hostname_matches(san, expected_host))
        {
            return Err(TlsError::HostnameMismatch);
        }
        let sig_arr: [u8; 64] = parsed
            .signature
            .try_into()
            .map_err(|_| TlsError::BadSignature)?;
        let vk = VerifyingKey::from_bytes(&issuer_pk).map_err(|_| TlsError::BadPublicKey)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(parsed.tbs_der, &sig)
            .map_err(|_| TlsError::BadSignature)?;
        let subj_pk: [u8; 32] = parsed
            .spki_pubkey
            .try_into()
            .map_err(|_| TlsError::BadPublicKey)?;
        issuer_pk = subj_pk;
        if is_leaf {
            leaf_pk = subj_pk;
        }
    }
    Ok(leaf_pk)
}

/// Verified root/leaf public key kind for mixed Ed25519 + ECDSA P-256 X.509v3 chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertPubKey {
    /// 32-byte Ed25519 public key (`1.3.101.112`).
    Ed25519([u8; 32]),
    /// 65-byte uncompressed SEC1 NIST P-256 public key (`0x04 || X || Y`).
    EcdsaP256([u8; 65]),
}

/// Verify an ECDSA P-256 (`ecdsa-with-SHA256`) X.509v3 certificate chain ordered
/// `[leaf, intermediate_1, ..., intermediate_n]` against a pinned 65-byte SEC1 `root_ca_pubkey`.
/// Every intermediate MUST carry `basicConstraints cA=TRUE` and be valid at `now_unix`.
pub fn verify_x509_chain_ecdsa_p256(
    chain: &[&[u8]],
    expected_host: &str,
    now_unix: u64,
    root_ca_pubkey: &[u8; 65],
) -> Result<[u8; 65], TlsError> {
    match verify_x509_chain_any(chain, expected_host, now_unix, CertPubKey::EcdsaP256(*root_ca_pubkey))? {
        CertPubKey::EcdsaP256(k) => Ok(k),
        CertPubKey::Ed25519(_) => Err(TlsError::BadPublicKey),
    }
}

/// Verify an X.509v3 certificate chain supporting Ed25519 and ECDSA P-256 (`SHA-256`)
/// including mixed chains (e.g. P-256 root signing an Ed25519 or P-256 leaf).
pub fn verify_x509_chain_any(
    chain: &[&[u8]],
    expected_host: &str,
    now_unix: u64,
    root_ca_pubkey: CertPubKey,
) -> Result<CertPubKey, TlsError> {
    if chain.is_empty() || chain.len() > 8 {
        return Err(TlsError::BadSignature);
    }
    if expected_host.is_empty()
        || expected_host.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(TlsError::InvalidHost);
    }
    let mut issuer_pk = root_ca_pubkey;
    let mut leaf_pk = root_ca_pubkey;
    for (rev_idx, &cert_der) in chain.iter().rev().enumerate() {
        let is_leaf = rev_idx + 1 == chain.len();
        let parsed = parse_x509(cert_der)?;
        if now_unix < parsed.not_before {
            return Err(TlsError::CertNotYetValid {
                not_before: parsed.not_before,
                now: now_unix,
            });
        }
        if now_unix > parsed.not_after {
            return Err(TlsError::CertExpired {
                not_after: parsed.not_after,
                now: now_unix,
            });
        }
        if !is_leaf && !parsed.is_ca {
            return Err(TlsError::BadSignature);
        }
        if is_leaf
            && !parsed
                .san_dns
                .iter()
                .any(|san| hostname_matches(san, expected_host))
        {
            return Err(TlsError::HostnameMismatch);
        }
        match issuer_pk {
            CertPubKey::Ed25519(ref pk32) => {
                if parsed.sig_alg_oid != OID_ED25519 {
                    return Err(TlsError::BadPublicKey);
                }
                let sig_arr: [u8; 64] = parsed
                    .signature
                    .try_into()
                    .map_err(|_| TlsError::BadSignature)?;
                let vk = VerifyingKey::from_bytes(pk32).map_err(|_| TlsError::BadPublicKey)?;
                let sig = Signature::from_bytes(&sig_arr);
                vk.verify(parsed.tbs_der, &sig)
                    .map_err(|_| TlsError::BadSignature)?;
            }
            CertPubKey::EcdsaP256(ref pk65) => {
                if parsed.sig_alg_oid != OID_ECDSA_WITH_SHA256 {
                    return Err(TlsError::BadPublicKey);
                }
                crate::p256::verify_ecdsa_p256_sha256(pk65, parsed.tbs_der, parsed.signature)?;
            }
        }
        let subj_pk = if parsed.spki_alg_oid == OID_ED25519 {
            let k: [u8; 32] = parsed
                .spki_pubkey
                .try_into()
                .map_err(|_| TlsError::BadPublicKey)?;
            CertPubKey::Ed25519(k)
        } else if parsed.spki_alg_oid == OID_EC_PUBLIC_KEY
            && parsed.spki_param_oid == Some(OID_PRIME256V1)
        {
            let k: [u8; 65] = parsed
                .spki_pubkey
                .try_into()
                .map_err(|_| TlsError::BadPublicKey)?;
            CertPubKey::EcdsaP256(k)
        } else {
            return Err(TlsError::BadPublicKey);
        };
        issuer_pk = subj_pk;
        if is_leaf {
            leaf_pk = subj_pk;
        }
    }
    Ok(leaf_pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_record;

    #[test]
    fn der_and_record_parsers_never_panic_on_mutated_inputs() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut buf = [0u8; 256];
        let mut handled = 0usize;
        for i in 0..20_000usize {
            let len = i % buf.len();
            if let Some(slice) = buf.get_mut(..len) {
                for b in slice.iter_mut() {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *b = (state & 0xFF) as u8;
                }
                if i % 3 == 0 {
                    if let Some(first) = slice.first_mut() {
                        *first = 0x30;
                    }
                }
                if parse_x509(slice).is_err() {
                    handled += 1;
                }
                let _ = parse_record(slice);
            }
        }
        assert!(handled > 19_000);
    }
}
