//! KashOS Milestone M4: Reference Monitor, Wire Framing, and Isolation Verification
//! Implements kash-abi wire decoding, seL4 badge-based sender authentication,
//! cryptographic audit hash chain, memory wiping, and bounce-buffer transfers.

use core::sync::atomic::{compiler_fence, Ordering};

pub const BADGE_PERSONAL: u64 = 1;
pub const BADGE_WORK: u64 = 2;
pub const BADGE_UNTRUSTED: u64 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CellId {
    Personal = 1,
    Work = 2,
    Untrusted = 3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum DenyCode {
    NoSuchCell = 0,
    NotPermitted = 1,
    BadState = 2,
    NoUserGesture = 3,
    GestureExpired = 4,
    RateLimited = 5,
    PayloadTooLarge = 6,
    WrongChannel = 7,
    Malformed = 8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KashAbiRequest {
    Ping,
    Status,
    LifecycleStop { target_cell: u8 },
    Transfer { len: u32 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KashAbiResponse {
    Ok,
    Denied(DenyCode),
}

/// Decode raw seL4 message words into structured request.
/// Strict canonical decoding: unused words must be 0.
pub fn decode_request(label: u32, words: &[u64; 4]) -> Result<KashAbiRequest, DenyCode> {
    match label {
        0x01 => {
            // Ping: len = 0, words must be zero
            if words[0] != 0 || words[1] != 0 || words[2] != 0 || words[3] != 0 {
                return Err(DenyCode::Malformed);
            }
            Ok(KashAbiRequest::Ping)
        }
        0x02 => {
            // Status: len = 0
            if words[0] != 0 || words[1] != 0 || words[2] != 0 || words[3] != 0 {
                return Err(DenyCode::Malformed);
            }
            Ok(KashAbiRequest::Status)
        }
        0x10 => {
            // LifecycleStop: word0 = target cell, words 1..3 must be zero
            if words[1] != 0 || words[2] != 0 || words[3] != 0 {
                return Err(DenyCode::Malformed);
            }
            Ok(KashAbiRequest::LifecycleStop {
                target_cell: words[0] as u8,
            })
        }
        0x20 => {
            // Transfer: word0 = length
            if words[1] != 0 || words[2] != 0 || words[3] != 0 {
                return Err(DenyCode::Malformed);
            }
            Ok(KashAbiRequest::Transfer {
                len: words[0] as u32,
            })
        }
        _ => Err(DenyCode::Malformed),
    }
}

// -----------------------------------------------------------------------------
// SHA-256 Audit Log Hash Chain
// -----------------------------------------------------------------------------

pub struct Sha256 {
    state: [u32; 8],
    count: u64,
    buffer: [u8; 64],
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            count: 0,
            buffer: [0u8; 64],
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            let idx = (self.count % 64) as usize;
            self.buffer[idx] = b;
            self.count += 1;
            if (self.count % 64) == 0 {
                self.transform();
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.count * 8;
        let pad_idx = (self.count % 64) as usize;
        self.buffer[pad_idx] = 0x80;
        if pad_idx < 56 {
            for i in (pad_idx + 1)..56 {
                self.buffer[i] = 0;
            }
        } else {
            for i in (pad_idx + 1)..64 {
                self.buffer[i] = 0;
            }
            self.transform();
            for i in 0..56 {
                self.buffer[i] = 0;
            }
        }
        for i in 0..8 {
            self.buffer[56 + i] = ((bit_len >> (56 - i * 8)) & 0xFF) as u8;
        }
        self.transform();

        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4] = (self.state[i] >> 24) as u8;
            out[i * 4 + 1] = (self.state[i] >> 16) as u8;
            out[i * 4 + 2] = (self.state[i] >> 8) as u8;
            out[i * 4 + 3] = self.state[i] as u8;
        }
        out
    }

    fn transform(&mut self) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];

        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = ((self.buffer[i * 4] as u32) << 24)
                | ((self.buffer[i * 4 + 1] as u32) << 16)
                | ((self.buffer[i * 4 + 2] as u32) << 8)
                | (self.buffer[i * 4 + 3] as u32);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub struct AuditChain {
    pub head: [u8; 32],
    pub sequence: u64,
}

impl AuditChain {
    pub const fn new() -> Self {
        Self {
            head: [0u8; 32],
            sequence: 0,
        }
    }

    pub fn append(&mut self, who: u64, req_code: u32, verdict: u32) {
        let mut h = Sha256::new();
        h.update(&self.head);
        h.update(&self.sequence.to_le_bytes());
        h.update(&who.to_le_bytes());
        h.update(&req_code.to_le_bytes());
        h.update(&verdict.to_le_bytes());
        self.head = h.finalize();
        self.sequence += 1;
    }
}

/// Shared multi-slice HMAC-SHA256 helper for authenticated storage, KDF, and tags.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let kh = h.finalize();
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Shared HMAC-SHA256 helper for a single contiguous message slice.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[msg])
}

// -----------------------------------------------------------------------------
// Reference Monitor Engine
// -----------------------------------------------------------------------------

pub static mut AUDIT_CHAIN: AuditChain = AuditChain::new();
pub static mut BOUNCE_BUFFER: [u8; 4096] = [0u8; 4096];

pub fn lookup_badge(badge: u64) -> Option<CellId> {
    match badge {
        BADGE_PERSONAL => Some(CellId::Personal),
        BADGE_WORK => Some(CellId::Work),
        BADGE_UNTRUSTED => Some(CellId::Untrusted),
        _ => None,
    }
}

/// Evaluates a request against policy using sender badge
pub fn evaluate_request(badge: u64, label: u32, words: &[u64; 4]) -> KashAbiResponse {
    let who = match lookup_badge(badge) {
        Some(cell) => cell,
        None => {
            // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
            unsafe { AUDIT_CHAIN.append(badge, label, 7) }; // Deny: WrongChannel
            return KashAbiResponse::Denied(DenyCode::WrongChannel);
        }
    };

    let req = match decode_request(label, words) {
        Ok(r) => r,
        Err(code) => {
            // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
            unsafe { AUDIT_CHAIN.append(badge, label, code as u32) };
            return KashAbiResponse::Denied(code);
        }
    };

    let response = match (who, req) {
        // Allowed: Personal or Work cell may ping/query status
        (CellId::Personal, KashAbiRequest::Ping) => KashAbiResponse::Ok,
        (CellId::Personal, KashAbiRequest::Status) => KashAbiResponse::Ok,
        (CellId::Work, KashAbiRequest::Ping) => KashAbiResponse::Ok,
        (CellId::Work, KashAbiRequest::Status) => KashAbiResponse::Ok,

        // Forbidden: Untrusted cell cannot execute lifecycle operations on Personal cell
        (CellId::Untrusted, KashAbiRequest::LifecycleStop { .. }) => {
            KashAbiResponse::Denied(DenyCode::NotPermitted)
        }

        // Forged sender field attempt: Work cell attempting to claim UI privilege or stop Personal
        (CellId::Work, KashAbiRequest::LifecycleStop { .. }) => {
            KashAbiResponse::Denied(DenyCode::WrongChannel)
        }

        // Other unauthorized attempts default deny
        _ => KashAbiResponse::Denied(DenyCode::NotPermitted),
    };

    let verdict_code = match response {
        KashAbiResponse::Ok => 0,
        KashAbiResponse::Denied(c) => c as u32,
    };
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe { AUDIT_CHAIN.append(badge, label, verdict_code) };

    response
}

/// Physical memory wiping test
// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `scrub_memory_region`.
pub unsafe fn scrub_memory_region(addr: *mut u8, len: usize) -> usize {
    core::ptr::write_bytes(addr, 0, len);
    compiler_fence(Ordering::SeqCst);
    core::arch::asm!("mfence", options(nomem, nostack));

    // Read back and count non-zero bytes
    let mut non_zero = 0usize;
    for i in 0..len {
        if core::ptr::read_volatile(addr.add(i)) != 0 {
            non_zero += 1;
        }
    }
    non_zero
}

/// Secure bounce-buffer cross-domain transfer test
// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `bounce_buffer_transfer`.
pub unsafe fn bounce_buffer_transfer(
    src: *const u8,
    dst: *mut u8,
    len: usize,
) -> (bool, usize) {
    let bounce = core::ptr::addr_of_mut!(BOUNCE_BUFFER) as *mut u8;

    // 1. Copy src -> bounce buffer
    core::ptr::copy_nonoverlapping(src, bounce, len);
    compiler_fence(Ordering::SeqCst);
    core::arch::asm!("mfence", options(nomem, nostack));

    // 2. Copy bounce buffer -> dst
    core::ptr::copy_nonoverlapping(bounce, dst, len);
    compiler_fence(Ordering::SeqCst);
    core::arch::asm!("mfence", options(nomem, nostack));

    // 3. Verify destination matched source
    let mut matched = true;
    for i in 0..len {
        if core::ptr::read_volatile(dst.add(i)) != core::ptr::read_volatile(src.add(i)) {
            matched = false;
            break;
        }
    }

    // 4. Zeroize bounce buffer
    core::ptr::write_bytes(bounce, 0, len);
    compiler_fence(Ordering::SeqCst);
    core::arch::asm!("mfence", options(nomem, nostack));

    // 5. Read back bounce buffer to verify zeroized
    let mut bounce_non_zero = 0usize;
    for i in 0..len {
        if core::ptr::read_volatile(bounce.add(i)) != 0 {
            bounce_non_zero += 1;
        }
    }

    (matched, bounce_non_zero)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_badge_maps_only_known_cell_badges() {
        assert_eq!(lookup_badge(BADGE_PERSONAL), Some(CellId::Personal));
        assert_eq!(lookup_badge(BADGE_WORK), Some(CellId::Work));
        assert_eq!(lookup_badge(BADGE_UNTRUSTED), Some(CellId::Untrusted));
        assert_eq!(lookup_badge(0), None);
        assert_eq!(lookup_badge(0xFFFF), None);
    }

    #[test]
    fn decode_request_enforces_zero_unused_words() {
        assert_eq!(decode_request(0x01, &[0, 0, 0, 0]), Ok(KashAbiRequest::Ping));
        assert_eq!(decode_request(0x01, &[0, 0, 0, 1]), Err(DenyCode::Malformed));
        assert_eq!(decode_request(0x02, &[0, 1, 0, 0]), Err(DenyCode::Malformed));
        assert_eq!(
            decode_request(0x10, &[2, 0, 0, 0]),
            Ok(KashAbiRequest::LifecycleStop { target_cell: 2 })
        );
        assert_eq!(decode_request(0x10, &[2, 0, 1, 0]), Err(DenyCode::Malformed));
        assert_eq!(
            decode_request(0x20, &[128, 0, 0, 0]),
            Ok(KashAbiRequest::Transfer { len: 128 })
        );
        assert_eq!(decode_request(0x99, &[0, 0, 0, 0]), Err(DenyCode::Malformed));
    }

    #[test]
    fn evaluate_request_enforces_badge_based_access_control() {
        assert_eq!(evaluate_request(BADGE_PERSONAL, 0x01, &[0; 4]), KashAbiResponse::Ok);
        assert_eq!(evaluate_request(BADGE_WORK, 0x02, &[0; 4]), KashAbiResponse::Ok);
        assert_eq!(
            evaluate_request(BADGE_UNTRUSTED, 0x10, &[1, 0, 0, 0]),
            KashAbiResponse::Denied(DenyCode::NotPermitted)
        );
        assert_eq!(
            evaluate_request(BADGE_WORK, 0x10, &[1, 0, 0, 0]),
            KashAbiResponse::Denied(DenyCode::WrongChannel)
        );
        assert_eq!(
            evaluate_request(0xDEAD, 0x01, &[0; 4]),
            KashAbiResponse::Denied(DenyCode::WrongChannel)
        );
    }

    #[test]
    fn audit_chain_is_deterministic_and_sequence_sensitive() {
        let mut c1 = AuditChain::new();
        let mut c2 = AuditChain::new();
        c1.append(BADGE_PERSONAL, 0x01, 0);
        c1.append(BADGE_UNTRUSTED, 0x10, DenyCode::NotPermitted as u32);
        c2.append(BADGE_PERSONAL, 0x01, 0);
        c2.append(BADGE_UNTRUSTED, 0x10, DenyCode::NotPermitted as u32);
        assert_eq!(c1.head, c2.head);
        assert_eq!(c1.sequence, 2);

        let mut c_tampered = AuditChain::new();
        c_tampered.append(BADGE_PERSONAL, 0x01, 1);
        c_tampered.append(BADGE_UNTRUSTED, 0x10, DenyCode::NotPermitted as u32);
        assert_ne!(c1.head, c_tampered.head);
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_tc1() {
        let key = [0x0Bu8; 20];
        let msg = b"Hi There";
        let mac = hmac_sha256(&key, msg);
        assert_eq!(
            mac,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
                0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
                0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
    }

    #[test]
    fn scrub_and_bounce_transfer_clear_all_bytes() {
        let mut buf = [0xA5u8; 64];
        let mut dst = [0u8; 64];
        // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
        let (matched, bounce_nz) = unsafe { bounce_buffer_transfer(buf.as_ptr(), dst.as_mut_ptr(), 64) };
        assert!(matched);
        assert_eq!(bounce_nz, 0);
        assert_eq!(dst, [0xA5u8; 64]);
        // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
        let rem = unsafe { scrub_memory_region(buf.as_mut_ptr(), 64) };
        assert_eq!(rem, 0);
        assert_eq!(buf, [0u8; 64]);
    }
}
