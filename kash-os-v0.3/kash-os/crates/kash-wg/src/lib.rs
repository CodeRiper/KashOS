//! `#![no_std]` WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) implementation
//! for KashOS network isolation domain and verified tests.

#![no_std]
#![forbid(unsafe_code)]

use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use digest::consts::U16;
use digest::Mac;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const WG_KEY_LEN: usize = 32;
pub const WG_TYPE1_LEN: usize = 148;
pub const WG_TYPE2_LEN: usize = 92;
pub const WG_TYPE4_HDR_LEN: usize = 16;
pub const WG_TAG_LEN: usize = 16;

const MSG_HANDSHAKE_INIT: u8 = 1;
const MSG_HANDSHAKE_RESP: u8 = 2;
const MSG_TRANSPORT_DATA: u8 = 4;

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WgError {
    BadMessageType,
    BadLength,
    BufferTooSmall,
    BadMac,
    AuthFailed,
    WeakKey,
    IndexMismatch,
    ReplayRejected,
    PeerMismatch,
}

/// Derive X25519 public key from a 32-byte private key.
pub fn x25519_public(priv_key: &[u8; 32]) -> [u8; 32] {
    let sk = StaticSecret::from(*priv_key);
    PublicKey::from(&sk).to_bytes()
}

fn x25519_dh(priv_key: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32], WgError> {
    let sk = StaticSecret::from(*priv_key);
    let pk = PublicKey::from(*peer_pub);
    let shared = sk.diffie_hellman(&pk);
    let out = shared.to_bytes();
    if out.iter().all(|&b| b == 0) {
        return Err(WgError::WeakKey);
    }
    Ok(out)
}

fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn blake2s2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn mac16(key: &[u8; 32], msg: &[u8]) -> Result<[u8; 16], WgError> {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).map_err(|_| WgError::WeakKey)?;
    mac.update(msg);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&res);
    Ok(out)
}

fn compute_mac1(peer_static_pub: &[u8; 32], msg_prefix: &[u8]) -> Result<[u8; 16], WgError> {
    let key = blake2s2(LABEL_MAC1, peer_static_pub);
    mac16(&key, msg_prefix)
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s(key);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let inner = blake2s2(&ipad, data);
    let outer = blake2s2(&opad, &inner);
    k_pad.zeroize();
    ipad.zeroize();
    opad.zeroize();
    outer
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut t0 = hmac_blake2s(key, input);
    let out = hmac_blake2s(&t0, &[0x01]);
    t0.zeroize();
    out
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&t0, &buf);
    buf.zeroize();
    t0.zeroize();
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(key, input);
    let t1 = hmac_blake2s(&t0, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&t0, &buf);
    buf[..32].copy_from_slice(&t2);
    buf[32] = 0x03;
    let t3 = hmac_blake2s(&t0, &buf);
    buf.zeroize();
    t0.zeroize();
    (t1, t2, t3)
}

fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

fn aead_seal_detached(
    key: &[u8; 32],
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let need = plaintext.len() + WG_TAG_LEN;
    if out.len() < need {
        return Err(WgError::BufferTooSmall);
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = wg_nonce(counter);
    out[..plaintext.len()].copy_from_slice(plaintext);
    let tag: Tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, &mut out[..plaintext.len()])
        .map_err(|_| WgError::AuthFailed)?;
    out[plaintext.len()..need].copy_from_slice(&tag);
    Ok(need)
}

fn aead_open_detached(
    key: &[u8; 32],
    counter: u64,
    ct_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    if ct_and_tag.len() < WG_TAG_LEN {
        return Err(WgError::BadLength);
    }
    let pt_len = ct_and_tag.len() - WG_TAG_LEN;
    if out.len() < pt_len {
        return Err(WgError::BufferTooSmall);
    }
    let (ct, tag_bytes) = ct_and_tag.split_at(pt_len);
    out[..pt_len].copy_from_slice(ct);
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = wg_nonce(counter);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            aad,
            &mut out[..pt_len],
            Tag::from_slice(tag_bytes),
        )
        .map_err(|_| {
            out[..pt_len].zeroize();
            WgError::AuthFailed
        })?;
    Ok(pt_len)
}

fn init_chaining_and_hash(responder_static_pub: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let c = blake2s(CONSTRUCTION);
    let h0 = blake2s2(&c, IDENTIFIER);
    let h1 = blake2s2(&h0, responder_static_pub);
    (c, h1)
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InitiatorHandshake {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    ephemeral_priv: [u8; 32],
    peer_static_pub: [u8; 32],
    local_index: u32,
}

impl InitiatorHandshake {
    /// Start a `Noise_IKpsk2` handshake and write the 148-byte WireGuard Type 1 Initiation packet.
    pub fn initiate(
        local_static_priv: &[u8; 32],
        local_ephemeral_priv: &[u8; 32],
        peer_static_pub: &[u8; 32],
        sender_index: u32,
        tai64n: &[u8; 12],
        out_type1: &mut [u8; WG_TYPE1_LEN],
    ) -> Result<Self, WgError> {
        let local_static_pub = x25519_public(local_static_priv);
        let eph_pub = x25519_public(local_ephemeral_priv);
        let (mut c, mut h) = init_chaining_and_hash(peer_static_pub);

        out_type1.fill(0);
        out_type1[0] = MSG_HANDSHAKE_INIT;
        out_type1[4..8].copy_from_slice(&sender_index.to_le_bytes());
        out_type1[8..40].copy_from_slice(&eph_pub);

        h = blake2s2(&h, &eph_pub);
        c = kdf1(&c, &eph_pub);

        let mut shared_es = x25519_dh(local_ephemeral_priv, peer_static_pub)?;
        let (c_next, mut k1) = kdf2(&c, &shared_es);
        shared_es.zeroize();
        c = c_next;

        aead_seal_detached(&k1, 0, &local_static_pub, &h, &mut out_type1[40..88])?;
        k1.zeroize();
        h = blake2s2(&h, &out_type1[40..88]);

        let mut shared_ss = x25519_dh(local_static_priv, peer_static_pub)?;
        let (c_next2, mut k2) = kdf2(&c, &shared_ss);
        shared_ss.zeroize();
        c = c_next2;

        aead_seal_detached(&k2, 0, tai64n, &h, &mut out_type1[88..116])?;
        k2.zeroize();
        h = blake2s2(&h, &out_type1[88..116]);

        let m1 = compute_mac1(peer_static_pub, &out_type1[0..116])?;
        out_type1[116..132].copy_from_slice(&m1);
        out_type1[132..148].fill(0);

        Ok(Self {
            chaining_key: c,
            hash: h,
            ephemeral_priv: *local_ephemeral_priv,
            peer_static_pub: *peer_static_pub,
            local_index: sender_index,
        })
    }

    /// Consume a 92-byte WireGuard Type 2 Response packet and yield established transport `Session`.
    pub fn finish(
        mut self,
        local_static_priv: &[u8; 32],
        psk: &[u8; 32],
        type2: &[u8],
    ) -> Result<Session, WgError> {
        if type2.len() < WG_TYPE2_LEN {
            return Err(WgError::BadLength);
        }
        if type2[0] != MSG_HANDSHAKE_RESP || type2[1..4] != [0, 0, 0] {
            return Err(WgError::BadMessageType);
        }
        let remote_index = u32::from_le_bytes([type2[4], type2[5], type2[6], type2[7]]);
        let rx_index = u32::from_le_bytes([type2[8], type2[9], type2[10], type2[11]]);
        if rx_index != self.local_index {
            return Err(WgError::IndexMismatch);
        }

        let local_static_pub = x25519_public(local_static_priv);
        let expected_mac1 = compute_mac1(&local_static_pub, &type2[0..60])?;
        if !ct_eq_16(&expected_mac1, &type2[60..76]) {
            return Err(WgError::BadMac);
        }

        let mut eph_r = [0u8; 32];
        eph_r.copy_from_slice(&type2[12..44]);
        let mut c = self.chaining_key;
        let mut h = self.hash;

        h = blake2s2(&h, &eph_r);
        c = kdf1(&c, &eph_r);

        let mut dh_ee = x25519_dh(&self.ephemeral_priv, &eph_r)?;
        c = kdf1(&c, &dh_ee);
        dh_ee.zeroize();

        let mut dh_se = x25519_dh(local_static_priv, &eph_r)?;
        c = kdf1(&c, &dh_se);
        dh_se.zeroize();

        let (c_next, tau, mut k) = kdf3(&c, psk);
        c = c_next;
        h = blake2s2(&h, &tau);

        let mut empty = [0u8; 0];
        aead_open_detached(&k, 0, &type2[44..60], &h, &mut empty)?;
        k.zeroize();

        let (tx_key, rx_key) = kdf2(&c, &[]);
        c.zeroize();
        h.zeroize();
        self.chaining_key.zeroize();
        self.hash.zeroize();
        self.ephemeral_priv.zeroize();

        Ok(Session {
            tx_key,
            rx_key,
            local_index: self.local_index,
            remote_index,
            tx_counter: 0,
            rx_highest: 0,
            rx_bitmap: 0,
            rx_seen_any: false,
        })
    }
}

pub struct ResponderHandshake;

impl ResponderHandshake {
    /// Process a 148-byte WireGuard Type 1 Initiation packet, produce the 92-byte Type 2 Response,
    /// and return `(Session, initiator_static_pub, tai64n)`.
    pub fn accept(
        local_static_priv: &[u8; 32],
        expected_peer_static_pub: Option<&[u8; 32]>,
        responder_ephemeral_priv: &[u8; 32],
        psk: &[u8; 32],
        responder_index: u32,
        type1: &[u8],
        out_type2: &mut [u8; WG_TYPE2_LEN],
    ) -> Result<(Session, [u8; 32], [u8; 12]), WgError> {
        if type1.len() < WG_TYPE1_LEN {
            return Err(WgError::BadLength);
        }
        if type1[0] != MSG_HANDSHAKE_INIT || type1[1..4] != [0, 0, 0] {
            return Err(WgError::BadMessageType);
        }

        let local_static_pub = x25519_public(local_static_priv);
        let expected_mac1 = compute_mac1(&local_static_pub, &type1[0..116])?;
        if !ct_eq_16(&expected_mac1, &type1[116..132]) {
            return Err(WgError::BadMac);
        }

        let initiator_index = u32::from_le_bytes([type1[4], type1[5], type1[6], type1[7]]);
        let mut eph_i = [0u8; 32];
        eph_i.copy_from_slice(&type1[8..40]);

        let (mut c, mut h) = init_chaining_and_hash(&local_static_pub);
        h = blake2s2(&h, &eph_i);
        c = kdf1(&c, &eph_i);

        let mut dh_es = x25519_dh(local_static_priv, &eph_i)?;
        let (c_next, mut k1) = kdf2(&c, &dh_es);
        dh_es.zeroize();
        c = c_next;

        let mut peer_static_pub = [0u8; 32];
        aead_open_detached(&k1, 0, &type1[40..88], &h, &mut peer_static_pub)?;
        k1.zeroize();
        h = blake2s2(&h, &type1[40..88]);

        if let Some(exp) = expected_peer_static_pub {
            if &peer_static_pub != exp {
                return Err(WgError::PeerMismatch);
            }
        }

        let mut dh_ss = x25519_dh(local_static_priv, &peer_static_pub)?;
        let (c_next2, mut k2) = kdf2(&c, &dh_ss);
        dh_ss.zeroize();
        c = c_next2;

        let mut tai64n = [0u8; 12];
        aead_open_detached(&k2, 0, &type1[88..116], &h, &mut tai64n)?;
        k2.zeroize();
        h = blake2s2(&h, &type1[88..116]);

        // Construct Type 2 Response
        let eph_r_pub = x25519_public(responder_ephemeral_priv);
        out_type2.fill(0);
        out_type2[0] = MSG_HANDSHAKE_RESP;
        out_type2[4..8].copy_from_slice(&responder_index.to_le_bytes());
        out_type2[8..12].copy_from_slice(&initiator_index.to_le_bytes());
        out_type2[12..44].copy_from_slice(&eph_r_pub);

        h = blake2s2(&h, &eph_r_pub);
        c = kdf1(&c, &eph_r_pub);

        let mut dh_ee = x25519_dh(responder_ephemeral_priv, &eph_i)?;
        c = kdf1(&c, &dh_ee);
        dh_ee.zeroize();

        let mut dh_se = x25519_dh(responder_ephemeral_priv, &peer_static_pub)?;
        c = kdf1(&c, &dh_se);
        dh_se.zeroize();

        let (c_next3, tau, mut k3) = kdf3(&c, psk);
        c = c_next3;
        h = blake2s2(&h, &tau);

        aead_seal_detached(&k3, 0, &[], &h, &mut out_type2[44..60])?;
        k3.zeroize();

        let m1 = compute_mac1(&peer_static_pub, &out_type2[0..60])?;
        out_type2[60..76].copy_from_slice(&m1);
        out_type2[76..92].fill(0);

        let (key_init_tx, key_resp_tx) = kdf2(&c, &[]);
        c.zeroize();
        h.zeroize();

        Ok((
            Session {
                tx_key: key_resp_tx,
                rx_key: key_init_tx,
                local_index: responder_index,
                remote_index: initiator_index,
                tx_counter: 0,
                rx_highest: 0,
                rx_bitmap: 0,
                rx_seen_any: false,
            },
            peer_static_pub,
            tai64n,
        ))
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Session {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    pub local_index: u32,
    pub remote_index: u32,
    tx_counter: u64,
    rx_highest: u64,
    rx_bitmap: u64,
    rx_seen_any: bool,
}

impl Session {
    /// Create a test session for verification and fuzzing.
    pub fn new_test_session(local_index: u32, remote_index: u32) -> Self {
        Self {
            tx_key: [0x42; 32],
            rx_key: [0x24; 32],
            local_index,
            remote_index,
            tx_counter: 0,
            rx_highest: 0,
            rx_bitmap: 0,
            rx_seen_any: false,
        }
    }
    /// Encrypt payload into a WireGuard Type 4 transport packet (`16 + len + 16` bytes).
    pub fn encrypt_packet(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, WgError> {
        let need = WG_TYPE4_HDR_LEN + plaintext.len() + WG_TAG_LEN;
        if out.len() < need {
            return Err(WgError::BufferTooSmall);
        }
        let counter = self.tx_counter;
        self.tx_counter = self.tx_counter.saturating_add(1);

        out[0] = MSG_TRANSPORT_DATA;
        out[1..4].fill(0);
        out[4..8].copy_from_slice(&self.remote_index.to_le_bytes());
        out[8..16].copy_from_slice(&counter.to_le_bytes());

        let ct_len = aead_seal_detached(&self.tx_key, counter, plaintext, &[], &mut out[16..])?;
        Ok(16 + ct_len)
    }

    fn replay_check_and_accept(&mut self, counter: u64) -> Result<(), WgError> {
        if !self.rx_seen_any {
            self.rx_seen_any = true;
            self.rx_highest = counter;
            self.rx_bitmap = 1;
            return Ok(());
        }
        if counter > self.rx_highest {
            let shift = counter - self.rx_highest;
            self.rx_bitmap = if shift >= 64 {
                1
            } else {
                (self.rx_bitmap << shift) | 1
            };
            self.rx_highest = counter;
            Ok(())
        } else {
            let diff = self.rx_highest - counter;
            if diff >= 64 {
                return Err(WgError::ReplayRejected);
            }
            let bit = 1u64 << diff;
            if (self.rx_bitmap & bit) != 0 {
                return Err(WgError::ReplayRejected);
            }
            self.rx_bitmap |= bit;
            Ok(())
        }
    }

    /// Decrypt and authenticate a WireGuard Type 4 transport packet, enforcing index & anti-replay.
    pub fn decrypt_packet(&mut self, pkt: &[u8], out: &mut [u8]) -> Result<usize, WgError> {
        if pkt.len() < WG_TYPE4_HDR_LEN + WG_TAG_LEN {
            return Err(WgError::BadLength);
        }
        if pkt[0] != MSG_TRANSPORT_DATA || pkt[1..4] != [0, 0, 0] {
            return Err(WgError::BadMessageType);
        }
        let rx_index = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if rx_index != self.local_index {
            return Err(WgError::IndexMismatch);
        }
        let counter = u64::from_le_bytes([
            pkt[8], pkt[9], pkt[10], pkt[11], pkt[12], pkt[13], pkt[14], pkt[15],
        ]);
        // Authenticate AEAD BEFORE updating replay state!
        let pt_len = aead_open_detached(&self.rx_key, counter, &pkt[16..], &[], out)?;
        self.replay_check_and_accept(counter)?;
        Ok(pt_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_ik_handshake_and_bidirectional_transport() {
        let init_priv = [0x11u8; 32];
        let init_eph = [0x22u8; 32];
        let resp_priv = [0x33u8; 32];
        let resp_eph = [0x44u8; 32];
        let resp_pub = x25519_public(&resp_priv);
        let init_pub = x25519_public(&init_priv);
        let tai = [0x40, 0, 0, 0, 0x67, 0x89, 0xAB, 0xCD, 0, 0, 0, 1];

        let mut type1 = [0u8; WG_TYPE1_LEN];
        let hs = InitiatorHandshake::initiate(
            &init_priv,
            &init_eph,
            &resp_pub,
            0x0102_0304,
            &tai,
            &mut type1,
        )
        .expect("init ok");

        let mut type2 = [0u8; WG_TYPE2_LEN];
        let (mut resp_sess, got_pub, got_tai) = ResponderHandshake::accept(
            &resp_priv,
            Some(&init_pub),
            &resp_eph,
            &[0u8; 32],
            0x0A0B_0C0D,
            &type1,
            &mut type2,
        )
        .expect("accept ok");
        assert_eq!(got_pub, init_pub);
        assert_eq!(got_tai, tai);

        let mut init_sess = hs.finish(&init_priv, &[0u8; 32], &type2).expect("finish ok");

        // Initiator -> Responder
        let mut wire = [0u8; 128];
        let msg = b"KashOS Noise_IKpsk2 tunnel active";
        let wlen = init_sess.encrypt_packet(msg, &mut wire).expect("tx ok");
        let mut pt = [0u8; 128];
        let plen = resp_sess.decrypt_packet(&wire[..wlen], &mut pt).expect("rx ok");
        assert_eq!(&pt[..plen], msg);

        // Replay must be rejected
        assert_eq!(
            resp_sess.decrypt_packet(&wire[..wlen], &mut pt),
            Err(WgError::ReplayRejected)
        );

        // Responder -> Initiator
        let pong = b"WG_PONG_FROM_PEER";
        let wlen2 = resp_sess.encrypt_packet(pong, &mut wire).expect("resp tx ok");
        let plen2 = init_sess.decrypt_packet(&wire[..wlen2], &mut pt).expect("init rx ok");
        assert_eq!(&pt[..plen2], pong);

        // Tamper test
        wire[20] ^= 0x01;
        assert_eq!(
            init_sess.decrypt_packet(&wire[..wlen2], &mut pt),
            Err(WgError::AuthFailed)
        );
    }

    #[test]
    fn bad_mac1_rejected() {
        let init_priv = [0x11u8; 32];
        let init_eph = [0x22u8; 32];
        let resp_priv = [0x33u8; 32];
        let resp_eph = [0x44u8; 32];
        let resp_pub = x25519_public(&resp_priv);
        let mut type1 = [0u8; WG_TYPE1_LEN];
        let _hs = InitiatorHandshake::initiate(
            &init_priv,
            &init_eph,
            &resp_pub,
            7,
            &[0u8; 12],
            &mut type1,
        )
        .expect("init");
        type1[120] ^= 0xFF;
        let mut type2 = [0u8; WG_TYPE2_LEN];
        assert!(matches!(
            ResponderHandshake::accept(&resp_priv, None, &resp_eph, &[0u8; 32], 8, &type1, &mut type2),
            Err(WgError::BadMac)
        ));
    }

    #[test]
    fn rfc7748_and_noise_ikpsk2_kat_vector() {
        // RFC 7748 Sec 6.1 keys + Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s KAT
        let init_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let resp_priv: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
        ];
        let exp_init_pub: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
            0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let exp_resp_pub: [u8; 32] = [
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
            0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
        ];
        assert_eq!(x25519_public(&init_priv), exp_init_pub);
        assert_eq!(x25519_public(&resp_priv), exp_resp_pub);

        let init_eph = [0x22u8; 32];
        let resp_eph = [0x44u8; 32];
        let psk = [0x55u8; 32];
        let tai = [0x40, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];

        let mut type1 = [0u8; WG_TYPE1_LEN];
        let hs = InitiatorHandshake::initiate(
            &init_priv,
            &init_eph,
            &exp_resp_pub,
            0x1122_3344,
            &tai,
            &mut type1,
        )
        .expect("init kat");
        let exp_t1_hash: [u8; 32] = [
            0xc1, 0x45, 0xc8, 0xc9, 0x9b, 0xcc, 0x70, 0x75, 0xd1, 0x25, 0x0a, 0x61, 0x45, 0x69, 0x5d, 0xd2,
            0xe6, 0x99, 0x35, 0xa2, 0x83, 0xf4, 0x23, 0x26, 0xfd, 0x33, 0x12, 0xd7, 0x58, 0x21, 0xad, 0x88,
        ];
        assert_eq!(blake2s(&type1), exp_t1_hash);

        let mut type2 = [0u8; WG_TYPE2_LEN];
        let (resp_sess, got_pub, got_tai) = ResponderHandshake::accept(
            &resp_priv,
            Some(&exp_init_pub),
            &resp_eph,
            &psk,
            0x5566_7788,
            &type1,
            &mut type2,
        )
        .expect("resp kat");
        assert_eq!(got_pub, exp_init_pub);
        assert_eq!(got_tai, tai);

        let exp_t2_hash: [u8; 32] = [
            0x78, 0x70, 0x34, 0x5e, 0x96, 0xc6, 0xc7, 0x1d, 0x13, 0xbd, 0x79, 0xcb, 0xcb, 0x79, 0xbd, 0x1c,
            0xd9, 0x0c, 0x6e, 0xb5, 0x02, 0xbc, 0x4c, 0xf8, 0xd8, 0x2f, 0xc7, 0x09, 0x84, 0x89, 0xf6, 0x07,
        ];
        assert_eq!(blake2s(&type2), exp_t2_hash);

        let init_sess = hs.finish(&init_priv, &psk, &type2).expect("finish kat");
        let exp_init_tx: [u8; 32] = [
            0xbf, 0xce, 0xe8, 0xb2, 0x84, 0x11, 0xab, 0xb1, 0x42, 0x7b, 0x5b, 0xe0, 0x9d, 0xf0, 0x69, 0x06,
            0x9c, 0x7e, 0x21, 0xce, 0xfc, 0x44, 0xfc, 0xa1, 0xcc, 0xdf, 0xa1, 0xf0, 0x60, 0x7f, 0x2b, 0x67,
        ];
        let exp_resp_tx: [u8; 32] = [
            0xac, 0xf6, 0x9a, 0x71, 0xf5, 0x6e, 0x2c, 0x7e, 0xbb, 0x34, 0xbf, 0x58, 0xd7, 0x91, 0x3a, 0x01,
            0xab, 0x92, 0x5c, 0x9e, 0x84, 0x8e, 0x0a, 0x30, 0x17, 0x0e, 0x63, 0xdd, 0xed, 0xbb, 0x28, 0xee,
        ];
        assert_eq!(init_sess.tx_key, exp_init_tx);
        assert_eq!(resp_sess.rx_key, exp_init_tx);
        assert_eq!(resp_sess.tx_key, exp_resp_tx);
        assert_eq!(init_sess.rx_key, exp_resp_tx);
    }
}
