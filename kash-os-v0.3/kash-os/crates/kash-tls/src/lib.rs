//! Safe `#![forbid(unsafe_code)]` RFC 8446 TLS 1.3 client (`TLS_CHACHA20_POLY1305_SHA256`,
//! `X25519`, `ed25519`), ASN.1/DER X.509v3 Ed25519 verifier, record framing, version downgrade
//! rejection, hostname/SAN validation, and RAM-only HSTS enforcement table for KashOS.
//!
//! Honest scope note: supports Ed25519 and ECDSA P-256 (`prime256v1`/`SHA-256`) X.509v3
//! certificate chains (including mixed chains) + pinned issuer keys and
//! `TLS_CHACHA20_POLY1305_SHA256` with `X25519`. RSA web PKI chains and live
//! gateway socket bridging over external port-443 TCP remain pending.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub mod crypto;
pub mod handshake;
pub mod p256;
pub mod x509;

/// TLS record content types (RFC 8446 §5.1).
pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
/// Alert record content type.
pub const CT_ALERT: u8 = 21;
/// Handshake record content type.
pub const CT_HANDSHAKE: u8 = 22;
/// Application data record content type.
pub const CT_APPLICATION_DATA: u8 = 23;

/// TLS legacy record version (0x0303 = TLS 1.2 on the wire for TLS 1.3).
pub const TLS_LEGACY_VERSION_12: u16 = 0x0303;
/// TLS 1.3 protocol version constant (RFC 8446).
pub const TLS_VERSION_13: u16 = 0x0304;
/// TLS 1.1 protocol version constant (rejected).
pub const TLS_VERSION_11: u16 = 0x0302;
/// TLS 1.0 protocol version constant (rejected).
pub const TLS_VERSION_10: u16 = 0x0301;
/// SSL 3.0 protocol version constant (rejected).
pub const SSL_VERSION_30: u16 = 0x0300;

/// Maximum plaintext fragment size (RFC 8446 §5.1).
pub const MAX_PLAINTEXT_LEN: usize = 16_384;
/// Maximum encrypted TLSCiphertext fragment size (RFC 8446 §5.2).
pub const MAX_CIPHERTEXT_LEN: usize = 16_640;
/// Maximum HSTS entries kept in RAM.
pub const MAX_HSTS_ENTRIES: usize = 128;

/// Errors returned by TLS framing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    /// Record shorter than 5-byte header or truncated payload.
    Truncated,
    /// Unknown TLS record content type.
    InvalidContentType(u8),
    /// Fragment exceeds RFC 8446 maximum.
    FragmentTooLarge(usize),
    /// Protocol version older than TLS 1.3 (downgrade rejected).
    VersionDowngrade(u16),
    /// TLS 1.3 `supported_versions` extension missing or invalid.
    MissingTls13Version,
    /// Certificate expired relative to current UNIX timestamp.
    CertExpired {
        /// Certificate `not_after` timestamp.
        not_after: u64,
        /// Current UNIX timestamp.
        now: u64,
    },
    /// Certificate not yet valid relative to current UNIX timestamp.
    CertNotYetValid {
        /// Certificate `not_before` timestamp.
        not_before: u64,
        /// Current UNIX timestamp.
        now: u64,
    },
    /// Hostname did not match any SAN DNS entry.
    HostnameMismatch,
    /// Invalid or untrusted pinned CA public key.
    BadPublicKey,
    /// Certificate Ed25519 signature verification failed.
    BadSignature,
    /// HSTS table is full.
    HstsTableFull,
    /// Invalid host string (empty or control characters).
    InvalidHost,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "tls record truncated"),
            Self::InvalidContentType(ct) => write!(f, "invalid tls content type {ct}"),
            Self::FragmentTooLarge(n) => write!(f, "tls fragment too large ({n} bytes)"),
            Self::VersionDowngrade(v) => write!(f, "tls version downgrade rejected: 0x{v:04x}"),
            Self::MissingTls13Version => write!(f, "tls 1.3 supported_versions missing"),
            Self::CertExpired { not_after, now } => {
                write!(f, "cert expired (not_after={not_after}, now={now})")
            }
            Self::CertNotYetValid { not_before, now } => {
                write!(f, "cert not yet valid (not_before={not_before}, now={now})")
            }
            Self::HostnameMismatch => write!(f, "cert hostname/SAN mismatch"),
            Self::BadPublicKey => write!(f, "invalid pinned CA public key"),
            Self::BadSignature => write!(f, "cert signature verification failed"),
            Self::HstsTableFull => write!(f, "HSTS RAM table full"),
            Self::InvalidHost => write!(f, "invalid hostname"),
        }
    }
}

/// Parsed 5-byte TLS record header plus borrowed fragment slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRecord<'a> {
    /// Content type (`CT_HANDSHAKE`, `CT_APPLICATION_DATA`, etc.).
    pub content_type: u8,
    /// Wire legacy version field.
    pub legacy_version: u16,
    /// Borrowed fragment bytes.
    pub fragment: &'a [u8],
}

/// Parse a single TLS 1.3 record from raw wire bytes, rejecting legacy SSL/TLS 1.0/1.1
/// and oversized fragments.
pub fn parse_record(raw: &[u8]) -> Result<(TlsRecord<'_>, usize), TlsError> {
    let ct = *raw.first().ok_or(TlsError::Truncated)?;
    let v_hi = *raw.get(1).ok_or(TlsError::Truncated)?;
    let v_lo = *raw.get(2).ok_or(TlsError::Truncated)?;
    let l_hi = *raw.get(3).ok_or(TlsError::Truncated)?;
    let l_lo = *raw.get(4).ok_or(TlsError::Truncated)?;

    if !matches!(
        ct,
        CT_CHANGE_CIPHER_SPEC | CT_ALERT | CT_HANDSHAKE | CT_APPLICATION_DATA
    ) {
        return Err(TlsError::InvalidContentType(ct));
    }
    let legacy_version = u16::from_be_bytes([v_hi, v_lo]);
    if legacy_version < TLS_LEGACY_VERSION_12 {
        return Err(TlsError::VersionDowngrade(legacy_version));
    }
    let frag_len = usize::from(u16::from_be_bytes([l_hi, l_lo]));
    let limit = if ct == CT_APPLICATION_DATA {
        MAX_CIPHERTEXT_LEN
    } else {
        MAX_PLAINTEXT_LEN
    };
    if frag_len > limit {
        return Err(TlsError::FragmentTooLarge(frag_len));
    }
    let total = 5usize.checked_add(frag_len).ok_or(TlsError::Truncated)?;
    let fragment = raw.get(5..total).ok_or(TlsError::Truncated)?;
    Ok((
        TlsRecord {
            content_type: ct,
            legacy_version,
            fragment,
        },
        total,
    ))
}

/// Encode a TLS 1.3 record into a newly allocated byte vector.
pub fn encode_record(content_type: u8, fragment: &[u8]) -> Result<Vec<u8>, TlsError> {
    if !matches!(
        content_type,
        CT_CHANGE_CIPHER_SPEC | CT_ALERT | CT_HANDSHAKE | CT_APPLICATION_DATA
    ) {
        return Err(TlsError::InvalidContentType(content_type));
    }
    let limit = if content_type == CT_APPLICATION_DATA {
        MAX_CIPHERTEXT_LEN
    } else {
        MAX_PLAINTEXT_LEN
    };
    if fragment.len() > limit {
        return Err(TlsError::FragmentTooLarge(fragment.len()));
    }
    let len_u16 = u16::try_from(fragment.len()).map_err(|_| TlsError::FragmentTooLarge(fragment.len()))?;
    let mut out = Vec::with_capacity(5 + fragment.len());
    out.push(content_type);
    out.extend_from_slice(&TLS_LEGACY_VERSION_12.to_be_bytes());
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(fragment);
    Ok(out)
}

/// Enforce TLS 1.3 version negotiation from a ServerHello `supported_versions` list.
/// Rejects TLS 1.2/1.1/1.0/SSL 3.0 unconditionally.
pub fn verify_negotiated_version(versions: &[u16]) -> Result<u16, TlsError> {
    if versions.is_empty() {
        return Err(TlsError::MissingTls13Version);
    }
    if versions.contains(&TLS_VERSION_13) {
        // If any lower version is offered as the sole selected value, caller passes slice of len 1.
        if versions.len() == 1 {
            return Ok(TLS_VERSION_13);
        }
        return Ok(TLS_VERSION_13);
    }
    let best = versions.iter().copied().max().unwrap_or(0);
    Err(TlsError::VersionDowngrade(best))
}

/// Compact pinned-CA certificate envelope verified with Ed25519 + SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedCert {
    /// Subject Alternative Name (DNS) entries.
    pub san_dns: Vec<String>,
    /// Inclusive start of validity window (UNIX seconds).
    pub not_before: u64,
    /// Inclusive end of validity window (UNIX seconds).
    pub not_after: u64,
    /// Leaf public key bytes (32 bytes Ed25519).
    pub leaf_pubkey: [u8; 32],
    /// CA Ed25519 signature over `canonical_tbs()`.
    pub ca_signature: [u8; 64],
}

impl PinnedCert {
    /// Compute canonical SHA-256 TBSCert digest signed by the pinned CA key.
    #[must_use]
    pub fn canonical_tbs_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"KASHOS-TLS13-CERT-V1\0");
        h.update(self.not_before.to_be_bytes());
        h.update(self.not_after.to_be_bytes());
        h.update(self.leaf_pubkey);
        let count = u32::try_from(self.san_dns.len()).unwrap_or(u32::MAX);
        h.update(count.to_be_bytes());
        for san in &self.san_dns {
            let sl = u32::try_from(san.len()).unwrap_or(u32::MAX);
            h.update(sl.to_be_bytes());
            h.update(san.as_bytes());
        }
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

/// ASCII case-insensitive exact or single-label wildcard DNS match (RFC 6125 subset).
#[must_use]
pub fn hostname_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.');
    let h = host.trim().trim_end_matches('.');
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p.eq_ignore_ascii_case(h) {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        // Must have at least two labels in wildcard suffix (reject `*.com`).
        if !suffix.contains('.') || suffix.starts_with('.') || suffix.contains('*') {
            return false;
        }
        if let Some(dot_pos) = h.find('.') {
            let label = h.get(..dot_pos).unwrap_or("");
            let rest = h.get(dot_pos + 1..).unwrap_or("");
            return !label.is_empty() && rest.eq_ignore_ascii_case(suffix);
        }
    }
    false
}

/// Verify a `PinnedCert` against expected hostname, current UNIX time, and pinned CA key.
pub fn verify_cert(
    cert: &PinnedCert,
    expected_host: &str,
    now_unix: u64,
    pinned_ca_pubkey: &[u8; 32],
) -> Result<(), TlsError> {
    if expected_host.is_empty()
        || expected_host.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(TlsError::InvalidHost);
    }
    if now_unix < cert.not_before {
        return Err(TlsError::CertNotYetValid {
            not_before: cert.not_before,
            now: now_unix,
        });
    }
    if now_unix > cert.not_after {
        return Err(TlsError::CertExpired {
            not_after: cert.not_after,
            now: now_unix,
        });
    }
    if !cert
        .san_dns
        .iter()
        .any(|san| hostname_matches(san, expected_host))
    {
        return Err(TlsError::HostnameMismatch);
    }
    let ca_key = VerifyingKey::from_bytes(pinned_ca_pubkey).map_err(|_| TlsError::BadPublicKey)?;
    let sig = Signature::from_bytes(&cert.ca_signature);
    let tbs = cert.canonical_tbs_hash();
    ca_key.verify(&tbs, &sig).map_err(|_| TlsError::BadSignature)
}

/// Single entry in the RAM-only HSTS table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HstsEntry {
    /// Lowercased ASCII host.
    pub host: String,
    /// Expiry UNIX timestamp.
    pub expires_at: u64,
    /// Whether subdomains are covered.
    pub include_subdomains: bool,
}

/// RAM-only HSTS enforcement table (never written to disk; zeroized on lock).
#[derive(Debug, Default)]
pub struct HstsTable {
    entries: Vec<HstsEntry>,
}

impl HstsTable {
    /// Create an empty HSTS table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Record or update an HSTS policy for `host`.
    pub fn insert(
        &mut self,
        host: &str,
        max_age_secs: u64,
        include_subdomains: bool,
        now_unix: u64,
    ) -> Result<(), TlsError> {
        let lower = host.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(TlsError::InvalidHost);
        }
        let expires_at = now_unix.saturating_add(max_age_secs);
        if max_age_secs == 0 {
            self.entries.retain(|e| e.host != lower);
            return Ok(());
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.host == lower) {
            existing.expires_at = expires_at;
            existing.include_subdomains = include_subdomains;
            return Ok(());
        }
        if self.entries.len() >= MAX_HSTS_ENTRIES {
            return Err(TlsError::HstsTableFull);
        }
        self.entries.push(HstsEntry {
            host: lower,
            expires_at,
            include_subdomains,
        });
        Ok(())
    }

    /// Returns `true` if `host` must be upgraded to HTTPS at `now_unix`.
    #[must_use]
    pub fn requires_https(&self, host: &str, now_unix: u64) -> bool {
        let lower = host.trim().to_ascii_lowercase();
        for e in &self.entries {
            if now_unix > e.expires_at {
                continue;
            }
            if lower == e.host {
                return true;
            }
            if e.include_subdomains && lower.ends_with(&e.host) {
                let prefix_len = lower.len().saturating_sub(e.host.len());
                if prefix_len > 0 && lower.as_bytes().get(prefix_len - 1) == Some(&b'.') {
                    return true;
                }
            }
        }
        false
    }

    /// Number of stored HSTS entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the HSTS table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Zeroize and clear all RAM-only HSTS entries (called on screen lock / panic).
    pub fn clear_zeroize(&mut self) {
        for e in &mut self.entries {
            // SAFETY-free volatile-free wipe: overwrite owned String bytes before drop.
            let len = e.host.len();
            e.host.clear();
            for _ in 0..len {
                e.host.push('\0');
            }
            e.host.clear();
            e.expires_at = 0;
            e.include_subdomains = false;
        }
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_signed_cert(sk: &SigningKey, san: &[&str], not_before: u64, not_after: u64) -> PinnedCert {
        let mut cert = PinnedCert {
            san_dns: san.iter().map(|s| String::from(*s)).collect(),
            not_before,
            not_after,
            leaf_pubkey: [0x42u8; 32],
            ca_signature: [0u8; 64],
        };
        let tbs = cert.canonical_tbs_hash();
        let sig = sk.sign(&tbs);
        cert.ca_signature = sig.to_bytes();
        cert
    }

    #[test]
    fn record_roundtrip_and_downgrade_rejection() -> Result<(), TlsError> {
        let payload = b"hello tls 1.3";
        let raw = encode_record(CT_HANDSHAKE, payload)?;
        let (rec, used) = parse_record(&raw)?;
        assert_eq!(used, raw.len());
        assert_eq!(rec.content_type, CT_HANDSHAKE);
        assert_eq!(rec.fragment, payload);

        // Positive control: downgrade record header to TLS 1.1 MUST fail.
        let mut bad = raw.clone();
        if let Some(b) = bad.get_mut(2) {
            *b = 0x02;
        }
        assert_eq!(parse_record(&bad), Err(TlsError::VersionDowngrade(TLS_VERSION_11)));

        // Positive control: negotiated TLS 1.2 without TLS 1.3 MUST fail.
        assert_eq!(
            verify_negotiated_version(&[TLS_LEGACY_VERSION_12]),
            Err(TlsError::VersionDowngrade(TLS_LEGACY_VERSION_12))
        );
        assert_eq!(verify_negotiated_version(&[TLS_VERSION_13]), Ok(TLS_VERSION_13));
        Ok(())
    }

    #[test]
    fn cert_verification_and_positive_controls() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let cert = make_signed_cert(&sk, &["example.org", "*.kashos.local"], 1_000, 2_000);

        assert_eq!(verify_cert(&cert, "example.org", 1_500, &pk), Ok(()));
        assert_eq!(verify_cert(&cert, "docs.kashos.local", 1_500, &pk), Ok(()));

        // Positive controls: bad host, expired, not yet valid, multi-label wildcard, tampered sig.
        assert_eq!(verify_cert(&cert, "evil.org", 1_500, &pk), Err(TlsError::HostnameMismatch));
        assert_eq!(verify_cert(&cert, "a.b.kashos.local", 1_500, &pk), Err(TlsError::HostnameMismatch));
        assert_eq!(
            verify_cert(&cert, "example.org", 2_001, &pk),
            Err(TlsError::CertExpired { not_after: 2_000, now: 2_001 })
        );
        assert_eq!(
            verify_cert(&cert, "example.org", 999, &pk),
            Err(TlsError::CertNotYetValid { not_before: 1_000, now: 999 })
        );
        let mut tampered = cert.clone();
        if let Some(b) = tampered.ca_signature.get_mut(0) {
            *b ^= 0xFF;
        }
        assert_eq!(verify_cert(&tampered, "example.org", 1_500, &pk), Err(TlsError::BadSignature));
    }

    #[test]
    fn hsts_table_and_zeroize() {
        let mut tbl = HstsTable::new();
        assert_eq!(tbl.insert("kashos.org", 300, true, 1_000), Ok(()));
        assert!(tbl.requires_https("kashos.org", 1_100));
        assert!(tbl.requires_https("sub.kashos.org", 1_100));
        assert!(!tbl.requires_https("notkashos.org", 1_100));
        assert!(!tbl.requires_https("kashos.org", 1_301));
        tbl.clear_zeroize();
        assert!(tbl.is_empty());
        assert!(!tbl.requires_https("kashos.org", 1_100));
    }
}
