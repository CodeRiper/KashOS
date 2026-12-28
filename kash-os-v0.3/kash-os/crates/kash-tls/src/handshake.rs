//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` RFC 8446 TLS 1.3 client
//! handshake state machine for `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`),
//! `X25519` (`0x001D`), and `ed25519` (`0x0807`).

use alloc::vec;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::crypto::{hkdf_expand_label, hkdf_extract, hmac_sha256, TrafficKeys};
use crate::x509::verify_x509_chain_ed25519;
use crate::{
    encode_record, parse_record, TlsError, CT_ALERT, CT_APPLICATION_DATA,
    CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, TLS_LEGACY_VERSION_12, TLS_VERSION_13,
};

/// RFC 8446 §B.4 cipher suite `TLS_CHACHA20_POLY1305_SHA256`.
pub const CS_TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// RFC 8446 §4.2.7 named group `x25519`.
pub const GROUP_X25519: u16 = 0x001D;
/// RFC 8446 §4.2.3 signature scheme `ed25519`.
pub const SIG_ED25519: u16 = 0x0807;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002D;
const EXT_KEY_SHARE: u16 = 0x0033;

/// RFC 8446 §4.1.3 downgrade protection sentinels in `ServerHello.random[24..32]`.
const DOWNGRADE_TLS12: [u8; 8] = *b"DOWNGRD\x01";
const DOWNGRADE_TLS11: [u8; 8] = *b"DOWNGRD\x00";
/// RFC 8446 §4.1.3 HelloRetryRequest sentinel random.
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Current state of the TLS 1.3 client handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// Ready to emit `ClientHello`.
    Initial,
    /// `ClientHello` sent; waiting for `ServerHello`.
    WaitServerHello,
    /// Waiting for `EncryptedExtensions`.
    WaitEncryptedExtensions,
    /// Waiting for `Certificate`.
    WaitCertificate,
    /// Waiting for `CertificateVerify`.
    WaitCertificateVerify,
    /// Waiting for `Finished`.
    WaitFinished,
    /// Mutual handshake complete; application data keys active.
    Established,
    /// Peer sent `close_notify`.
    Closed,
}

/// Constant-time 32-byte slice comparison.
fn ct_eq_32(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u24(out: &mut Vec<u8>, v: usize) {
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push((v & 0xFF) as u8);
}

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    push_u16(exts, ext_type);
    push_u16(exts, body.len() as u16);
    exts.extend_from_slice(body);
}

fn read_u16(buf: &[u8], off: &mut usize) -> Result<u16, TlsError> {
    let hi = *buf.get(*off).ok_or(TlsError::Truncated)?;
    let lo = *buf.get(*off + 1).ok_or(TlsError::Truncated)?;
    *off += 2;
    Ok(u16::from_be_bytes([hi, lo]))
}

/// Minimal RFC 8446 TLS 1.3 client supporting `TLS_CHACHA20_POLY1305_SHA256`,
/// `X25519`, and Ed25519 X.509 certificates.
pub struct Tls13Client {
    state: ClientState,
    hostname: alloc::string::String,
    pinned_ca_pubkey: [u8; 32],
    now_unix: u64,
    client_random: [u8; 32],
    session_id: [u8; 32],
    eph_priv: [u8; 32],
    transcript: Sha256,
    hs_secret: [u8; 32],
    c_hs_secret: [u8; 32],
    s_hs_secret: [u8; 32],
    c_hs_keys: Option<TrafficKeys>,
    s_hs_keys: Option<TrafficKeys>,
    c_app_keys: Option<TrafficKeys>,
    s_app_keys: Option<TrafficKeys>,
    leaf_pubkey: Option<[u8; 32]>,
    hs_buf: Vec<u8>,
}

impl Drop for Tls13Client {
    fn drop(&mut self) {
        self.eph_priv.zeroize();
        self.hs_secret.zeroize();
        self.c_hs_secret.zeroize();
        self.s_hs_secret.zeroize();
    }
}

impl Tls13Client {
    /// Construct a new TLS 1.3 client.
    #[must_use]
    pub fn new(
        hostname: &str,
        pinned_ca_pubkey: [u8; 32],
        now_unix: u64,
        client_random: [u8; 32],
        session_id: [u8; 32],
        eph_priv: [u8; 32],
    ) -> Self {
        Self {
            state: ClientState::Initial,
            hostname: alloc::string::String::from(hostname),
            pinned_ca_pubkey,
            now_unix,
            client_random,
            session_id,
            eph_priv,
            transcript: Sha256::new(),
            hs_secret: [0u8; 32],
            c_hs_secret: [0u8; 32],
            s_hs_secret: [0u8; 32],
            c_hs_keys: None,
            s_hs_keys: None,
            c_app_keys: None,
            s_app_keys: None,
            leaf_pubkey: None,
            hs_buf: Vec::new(),
        }
    }

    /// Returns the current handshake state.
    #[must_use]
    pub fn state(&self) -> ClientState {
        self.state
    }

    /// Returns `true` when application traffic keys are established.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == ClientState::Established
    }

    fn transcript_hash(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.transcript.clone().finalize());
        out
    }

    /// Build the RFC 8446 `ClientHello` wrapped in a TLS `CT_HANDSHAKE` record.
    pub fn build_client_hello(&mut self) -> Result<Vec<u8>, TlsError> {
        if self.hostname.is_empty()
            || self.hostname.bytes().any(|b| b <= 0x20 || b == 0x7F)
        {
            return Err(TlsError::InvalidHost);
        }
        let eph_pub = *PublicKey::from(&StaticSecret::from(self.eph_priv)).as_bytes();

        let mut exts = Vec::new();
        // server_name
        {
            let h = self.hostname.as_bytes();
            let mut body = Vec::with_capacity(5 + h.len());
            push_u16(&mut body, (3 + h.len()) as u16);
            body.push(0x00); // host_name
            push_u16(&mut body, h.len() as u16);
            body.extend_from_slice(h);
            push_ext(&mut exts, EXT_SERVER_NAME, &body);
        }
        // supported_groups = [x25519]
        push_ext(&mut exts, EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x1D]);
        // signature_algorithms = [ed25519]
        push_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS, &[0x00, 0x02, 0x08, 0x07]);
        // supported_versions = [TLS 1.3 only]
        push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
        // psk_key_exchange_modes = [psk_dhe_ke]
        push_ext(&mut exts, EXT_PSK_KEY_EXCHANGE_MODES, &[0x01, 0x01]);
        // key_share = [x25519, eph_pub]
        {
            let mut body = Vec::with_capacity(38);
            push_u16(&mut body, 36);
            push_u16(&mut body, GROUP_X25519);
            push_u16(&mut body, 32);
            body.extend_from_slice(&eph_pub);
            push_ext(&mut exts, EXT_KEY_SHARE, &body);
        }

        let mut body = Vec::with_capacity(128 + exts.len());
        push_u16(&mut body, TLS_LEGACY_VERSION_12);
        body.extend_from_slice(&self.client_random);
        body.push(32);
        body.extend_from_slice(&self.session_id);
        // Cipher suites: TLS_CHACHA20_POLY1305_SHA256
        push_u16(&mut body, 2);
        push_u16(&mut body, CS_TLS_CHACHA20_POLY1305_SHA256);
        // Compression methods: null
        body.push(1);
        body.push(0);
        push_u16(&mut body, exts.len() as u16);
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(HS_CLIENT_HELLO);
        push_u24(&mut hs, body.len());
        hs.extend_from_slice(&body);

        self.transcript.update(&hs);
        self.state = ClientState::WaitServerHello;
        encode_record(CT_HANDSHAKE, &hs)
    }

    fn handle_server_hello(&mut self, hs_msg: &[u8]) -> Result<(), TlsError> {
        let Some(&msg_t) = hs_msg.first() else {
            return Err(TlsError::Truncated);
        };
        if msg_t != HS_SERVER_HELLO {
            return Err(TlsError::InvalidContentType(msg_t));
        }
        let body = hs_msg.get(4..).ok_or(TlsError::Truncated)?;
        let mut off = 0usize;
        let legacy_ver = read_u16(body, &mut off)?;
        if legacy_ver != TLS_LEGACY_VERSION_12 {
            return Err(TlsError::VersionDowngrade(legacy_ver));
        }
        let srv_random = body.get(off..off + 32).ok_or(TlsError::Truncated)?;
        off += 32;
        if srv_random == HELLO_RETRY_RANDOM {
            return Err(TlsError::MissingTls13Version);
        }
        let rnd_tail = srv_random.get(24..32).ok_or(TlsError::Truncated)?;
        if rnd_tail == DOWNGRADE_TLS12 || rnd_tail == DOWNGRADE_TLS11 {
            return Err(TlsError::VersionDowngrade(TLS_LEGACY_VERSION_12));
        }
        let sid_len = usize::from(*body.get(off).ok_or(TlsError::Truncated)?);
        off += 1;
        let _sid = body.get(off..off + sid_len).ok_or(TlsError::Truncated)?;
        off += sid_len;
        let suite = read_u16(body, &mut off)?;
        if suite != CS_TLS_CHACHA20_POLY1305_SHA256 {
            return Err(TlsError::BadSignature);
        }
        let comp = *body.get(off).ok_or(TlsError::Truncated)?;
        off += 1;
        if comp != 0 {
            return Err(TlsError::BadSignature);
        }
        let exts_len = usize::from(read_u16(body, &mut off)?);
        let exts_end = off.checked_add(exts_len).ok_or(TlsError::Truncated)?;
        let exts = body.get(off..exts_end).ok_or(TlsError::Truncated)?;

        let mut eoff = 0usize;
        let mut negotiated_ver: Option<u16> = None;
        let mut peer_x25519: Option<[u8; 32]> = None;
        while eoff < exts.len() {
            let et = read_u16(exts, &mut eoff)?;
            let el = usize::from(read_u16(exts, &mut eoff)?);
            let ev = exts.get(eoff..eoff + el).ok_or(TlsError::Truncated)?;
            eoff += el;
            match et {
                EXT_SUPPORTED_VERSIONS => {
                    let [v0, v1] = *ev else {
                        return Err(TlsError::MissingTls13Version);
                    };
                    negotiated_ver = Some(u16::from_be_bytes([v0, v1]));
                }
                EXT_KEY_SHARE => {
                    let hdr = ev.get(..4).ok_or(TlsError::Truncated)?;
                    let [g0, g1, k0, k1] = match hdr {
                        [a, b, c, d] => [*a, *b, *c, *d],
                        _ => return Err(TlsError::Truncated),
                    };
                    let grp = u16::from_be_bytes([g0, g1]);
                    let kl = usize::from(u16::from_be_bytes([k0, k1]));
                    if grp != GROUP_X25519 || kl != 32 || ev.len() != 4 + 32 {
                        return Err(TlsError::BadPublicKey);
                    }
                    let pk_slice = ev.get(4..36).ok_or(TlsError::Truncated)?;
                    let pk: [u8; 32] = pk_slice.try_into().map_err(|_| TlsError::BadPublicKey)?;
                    peer_x25519 = Some(pk);
                }
                _ => {}
            }
        }
        match negotiated_ver {
            Some(TLS_VERSION_13) => {}
            Some(v) => return Err(TlsError::VersionDowngrade(v)),
            None => return Err(TlsError::MissingTls13Version),
        }
        let peer_pk = peer_x25519.ok_or(TlsError::BadPublicKey)?;
        let mut shared = crate::crypto::x25519_agree(self.eph_priv, peer_pk)?;

        self.transcript.update(hs_msg);
        let th = self.transcript_hash();

        let zeros = [0u8; 32];
        let mut early = hkdf_extract(&zeros, &zeros);
        let mut derived = [0u8; 32];
        let empty_hash = Sha256::digest([]);
        hkdf_expand_label(&early, b"derived", &empty_hash, &mut derived);
        self.hs_secret = hkdf_extract(&derived, &shared);

        hkdf_expand_label(&self.hs_secret, b"c hs traffic", &th, &mut self.c_hs_secret);
        hkdf_expand_label(&self.hs_secret, b"s hs traffic", &th, &mut self.s_hs_secret);
        self.c_hs_keys = Some(TrafficKeys::from_traffic_secret(&self.c_hs_secret));
        self.s_hs_keys = Some(TrafficKeys::from_traffic_secret(&self.s_hs_secret));

        shared.zeroize();
        early.zeroize();
        derived.zeroize();
        self.state = ClientState::WaitEncryptedExtensions;
        Ok(())
    }

    fn handle_hs_message(&mut self, hs_msg: &[u8], out_records: &mut Vec<Vec<u8>>) -> Result<(), TlsError> {
        let msg_type = *hs_msg.first().ok_or(TlsError::Truncated)?;
        let body = hs_msg.get(4..).ok_or(TlsError::Truncated)?;
        match (self.state, msg_type) {
            (ClientState::WaitEncryptedExtensions, HS_ENCRYPTED_EXTENSIONS) => {
                self.transcript.update(hs_msg);
                self.state = ClientState::WaitCertificate;
                Ok(())
            }
            (ClientState::WaitCertificate, HS_CERTIFICATE) => {
                let mut off = 0usize;
                let ctx_len = usize::from(*body.get(off).ok_or(TlsError::Truncated)?);
                off += 1 + ctx_len;
                let b0 = *body.get(off).ok_or(TlsError::Truncated)?;
                let b1 = *body.get(off + 1).ok_or(TlsError::Truncated)?;
                let b2 = *body.get(off + 2).ok_or(TlsError::Truncated)?;
                off += 3;
                let list_len = (usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2);
                let list = body.get(off..off + list_len).ok_or(TlsError::Truncated)?;
                let mut chain: Vec<&[u8]> = Vec::new();
                let mut loff = 0usize;
                while loff < list.len() {
                    let Some(&[c0, c1, c2]) = list.get(loff..loff + 3).and_then(|s| <&[u8; 3]>::try_from(s).ok()) else {
                        return Err(TlsError::Truncated);
                    };
                    loff += 3;
                    let cert_len = (usize::from(c0) << 16) | (usize::from(c1) << 8) | usize::from(c2);
                    let cert_der = list.get(loff..loff + cert_len).ok_or(TlsError::Truncated)?;
                    loff += cert_len;
                    let ext_len = usize::from(read_u16(list, &mut loff)?);
                    loff = loff.checked_add(ext_len).ok_or(TlsError::Truncated)?;
                    if loff > list.len() {
                        return Err(TlsError::Truncated);
                    }
                    chain.push(cert_der);
                    if chain.len() > 8 {
                        return Err(TlsError::BadSignature);
                    }
                }
                let leaf_pk = verify_x509_chain_ed25519(
                    &chain,
                    &self.hostname,
                    self.now_unix,
                    &self.pinned_ca_pubkey,
                )?;
                self.leaf_pubkey = Some(leaf_pk);
                self.transcript.update(hs_msg);
                self.state = ClientState::WaitCertificateVerify;
                Ok(())
            }
            (ClientState::WaitCertificateVerify, HS_CERTIFICATE_VERIFY) => {
                let mut off = 0usize;
                let scheme = read_u16(body, &mut off)?;
                if scheme != SIG_ED25519 {
                    return Err(TlsError::BadPublicKey);
                }
                let sig_len = usize::from(read_u16(body, &mut off)?);
                if sig_len != 64 {
                    return Err(TlsError::BadSignature);
                }
                let sig_bytes = body.get(off..off + 64).ok_or(TlsError::Truncated)?;
                let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| TlsError::BadSignature)?;
                let leaf_pk = self.leaf_pubkey.ok_or(TlsError::BadPublicKey)?;

                // RFC 8446 §4.4.3 CertificateVerify signed content.
                let th = self.transcript_hash();
                let mut content = Vec::with_capacity(64 + 34 + 32);
                content.resize(64, 0x20);
                content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                content.extend_from_slice(&th);

                let vk = VerifyingKey::from_bytes(&leaf_pk).map_err(|_| TlsError::BadPublicKey)?;
                let sig = Signature::from_bytes(&sig_arr);
                vk.verify(&content, &sig).map_err(|_| TlsError::BadSignature)?;

                self.transcript.update(hs_msg);
                self.state = ClientState::WaitFinished;
                Ok(())
            }
            (ClientState::WaitFinished, HS_FINISHED) => {
                if body.len() != 32 {
                    return Err(TlsError::BadSignature);
                }
                let mut s_fin_key = [0u8; 32];
                hkdf_expand_label(&self.s_hs_secret, b"finished", b"", &mut s_fin_key);
                let th_before_s_fin = self.transcript_hash();
                let expected_s = hmac_sha256(&s_fin_key, &th_before_s_fin);
                s_fin_key.zeroize();
                if !ct_eq_32(&expected_s, body) {
                    return Err(TlsError::BadSignature);
                }

                // Update transcript with server Finished before deriving application traffic keys.
                self.transcript.update(hs_msg);
                let th_after_s_fin = self.transcript_hash();

                // Derive client Finished using the post-server-Finished transcript.
                let mut c_fin_key = [0u8; 32];
                hkdf_expand_label(&self.c_hs_secret, b"finished", b"", &mut c_fin_key);
                let c_verify = hmac_sha256(&c_fin_key, &th_after_s_fin);
                c_fin_key.zeroize();

                let mut c_fin_msg = Vec::with_capacity(36);
                c_fin_msg.push(HS_FINISHED);
                push_u24(&mut c_fin_msg, 32);
                c_fin_msg.extend_from_slice(&c_verify);

                // Emit middlebox-compatible ChangeCipherSpec followed by encrypted ClientFinished.
                out_records.push(encode_record(CT_CHANGE_CIPHER_SPEC, &[0x01])?);
                let c_hs = self.c_hs_keys.as_mut().ok_or(TlsError::BadSignature)?;
                out_records.push(c_hs.seal_record(CT_HANDSHAKE, &c_fin_msg)?);

                // RFC 8446 §7.1 master secret & application traffic keys.
                let zeros = [0u8; 32];
                let empty_hash = Sha256::digest([]);
                let mut derived = [0u8; 32];
                hkdf_expand_label(&self.hs_secret, b"derived", &empty_hash, &mut derived);
                let mut master = hkdf_extract(&derived, &zeros);
                let mut c_app_sec = [0u8; 32];
                let mut s_app_sec = [0u8; 32];
                hkdf_expand_label(&master, b"c ap traffic", &th_after_s_fin, &mut c_app_sec);
                hkdf_expand_label(&master, b"s ap traffic", &th_after_s_fin, &mut s_app_sec);

                self.c_app_keys = Some(TrafficKeys::from_traffic_secret(&c_app_sec));
                self.s_app_keys = Some(TrafficKeys::from_traffic_secret(&s_app_sec));

                // Wipe handshake secrets once application keys are installed.
                derived.zeroize();
                master.zeroize();
                c_app_sec.zeroize();
                s_app_sec.zeroize();
                self.hs_secret.zeroize();
                self.c_hs_secret.zeroize();
                self.s_hs_secret.zeroize();
                self.eph_priv.zeroize();
                self.c_hs_keys = None;
                self.s_hs_keys = None;
                self.state = ClientState::Established;
                Ok(())
            }
            (ClientState::Established, HS_NEW_SESSION_TICKET) => Ok(()),
            _ => Err(TlsError::InvalidContentType(msg_type)),
        }
    }

    fn drain_hs_buf(&mut self, out_records: &mut Vec<Vec<u8>>) -> Result<(), TlsError> {
        loop {
            let Some(&[_, b1, b2, b3]) = self.hs_buf.get(..4).and_then(|s| <&[u8; 4]>::try_from(s).ok()) else {
                return Ok(());
            };
            let len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
            let total = 4usize.checked_add(len).ok_or(TlsError::FragmentTooLarge(len))?;
            if self.hs_buf.len() < total {
                return Ok(());
            }
            let msg: Vec<u8> = self.hs_buf.drain(..total).collect();
            self.handle_hs_message(&msg, out_records)?;
        }
    }

    /// Process one complete incoming TLS wire record.
    /// Returns any outbound TLS wire records that must be transmitted immediately.
    pub fn process_record(&mut self, wire: &[u8]) -> Result<Vec<Vec<u8>>, TlsError> {
        let mut out_records = Vec::new();
        let (rec, _used) = parse_record(wire)?;
        match (self.state, rec.content_type) {
            (ClientState::WaitServerHello, CT_HANDSHAKE) => {
                let mut pos = 0usize;
                while pos < rec.fragment.len() {
                    let hdr = rec.fragment.get(pos..pos + 4).ok_or(TlsError::Truncated)?;
                    let [_, b1, b2, b3] = match hdr {
                        [a, b, c, d] => [*a, *b, *c, *d],
                        _ => return Err(TlsError::Truncated),
                    };
                    let len = (usize::from(b1) << 16) | (usize::from(b2) << 8) | usize::from(b3);
                    let end = pos.checked_add(4 + len).ok_or(TlsError::Truncated)?;
                    let msg = rec.fragment.get(pos..end).ok_or(TlsError::Truncated)?;
                    self.handle_server_hello(msg)?;
                    pos = end;
                }
            }
            (_, CT_CHANGE_CIPHER_SPEC) => {
                // RFC 8446 §5 middlebox compatibility record.
            }
            (_, CT_ALERT) => {
                if rec.fragment.get(1) == Some(&0) {
                    self.state = ClientState::Closed;
                } else {
                    return Err(TlsError::BadSignature);
                }
            }
            (
                ClientState::WaitEncryptedExtensions
                | ClientState::WaitCertificate
                | ClientState::WaitCertificateVerify
                | ClientState::WaitFinished,
                CT_APPLICATION_DATA,
            ) => {
                let s_hs = self.s_hs_keys.as_mut().ok_or(TlsError::BadSignature)?;
                let (inner_ct, pt) = s_hs.open_record(wire)?;
                match inner_ct {
                    CT_HANDSHAKE => {
                        self.hs_buf.extend_from_slice(&pt);
                        self.drain_hs_buf(&mut out_records)?;
                    }
                    CT_ALERT => {
                        return Err(TlsError::BadSignature);
                    }
                    _ => return Err(TlsError::InvalidContentType(inner_ct)),
                }
            }
            _ => return Err(TlsError::InvalidContentType(rec.content_type)),
        }
        Ok(out_records)
    }

    /// Encrypt outbound application data (e.g. an HTTP/1.1 request) after handshake completion.
    pub fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TlsError> {
        let c_app = self.c_app_keys.as_mut().ok_or(TlsError::MissingTls13Version)?;
        c_app.seal_record(CT_APPLICATION_DATA, plaintext)
    }

    /// Decrypt one incoming application record after handshake completion.
    /// Returns `Ok(Some(bytes))` for app data, `Ok(None)` for post-handshake `NewSessionTicket`
    /// or `close_notify` alert (check `state() == ClientState::Closed`).
    pub fn decrypt_app_data(&mut self, wire: &[u8]) -> Result<Option<Vec<u8>>, TlsError> {
        let s_app = self.s_app_keys.as_mut().ok_or(TlsError::MissingTls13Version)?;
        let (inner_ct, pt) = s_app.open_record(wire)?;
        match inner_ct {
            CT_APPLICATION_DATA => Ok(Some(pt)),
            CT_HANDSHAKE => {
                self.hs_buf.extend_from_slice(&pt);
                let mut ignored = vec![];
                self.drain_hs_buf(&mut ignored)?;
                Ok(None)
            }
            CT_ALERT => {
                if pt.get(1) == Some(&0) {
                    self.state = ClientState::Closed;
                    Ok(None)
                } else {
                    Err(TlsError::BadSignature)
                }
            }
            _ => Err(TlsError::InvalidContentType(inner_ct)),
        }
    }
}
