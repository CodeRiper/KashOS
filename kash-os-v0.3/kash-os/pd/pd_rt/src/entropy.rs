//! Shared hardware entropy (`rdtsc`, `rdrand` via CPUID, serialization jitter) and SHA-256.

use core::arch::x86_64::{__cpuid, __cpuid_count, _rdtsc};
use core::sync::atomic::{AtomicBool, Ordering};

static LOGGED_SOURCE: AtomicBool = AtomicBool::new(false);

/// NIST SP 800-90B Continuous Health Tester.
/// Repetition Count Test (cutoff = 8) and Adaptive Proportion Test (window = 512, cutoff = 16).
pub struct Sp800_90bHealthTester {
    last_sample: u8,
    rep_count: usize,
    apt_target: u8,
    apt_count: usize,
    apt_window: usize,
}

impl Sp800_90bHealthTester {
    pub const fn new() -> Self {
        Self {
            last_sample: 0,
            rep_count: 0,
            apt_target: 0,
            apt_count: 0,
            apt_window: 0,
        }
    }

    /// Evaluates sample byte according to NIST SP 800-90B Section 4.4.
    /// Returns true if PASS, false if FAILED.
    pub fn test_sample(&mut self, sample: u8) -> bool {
        // Repetition Count Test (cutoff = 8)
        if sample == self.last_sample && self.rep_count > 0 {
            self.rep_count += 1;
            if self.rep_count >= 8 {
                return false;
            }
        } else {
            self.last_sample = sample;
            self.rep_count = 1;
        }

        // Adaptive Proportion Test (window = 512, cutoff = 16)
        if self.apt_window == 0 {
            self.apt_target = sample;
            self.apt_count = 1;
            self.apt_window = 1;
        } else {
            if sample == self.apt_target {
                self.apt_count += 1;
                if self.apt_count > 16 {
                    return false;
                }
            }
            self.apt_window += 1;
            if self.apt_window >= 512 {
                self.apt_window = 0;
            }
        }
        true
    }
}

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

#[inline]
pub fn has_rdrand() -> bool {
    let res = __cpuid(1);
    (res.ecx & (1 << 30)) != 0
}

#[inline]
pub fn has_rdseed() -> bool {
    let max_leaf = __cpuid(0).eax;
    if max_leaf < 7 {
        return false;
    }
    let res = __cpuid_count(7, 0);
    (res.ebx & (1 << 18)) != 0
}

#[inline]
pub fn rdrand64() -> Option<u64> {
    if !has_rdrand() {
        return None;
    }
    for _ in 0..10 {
        let mut val: u64 = 0;
        let ok: u8;
        // SAFETY: CPUID leaf 1 confirmed RDRAND availability.
        unsafe {
            core::arch::asm!(
                "rdrand {0}",
                "setc {1}",
                out(reg) val,
                out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok == 1 {
            return Some(val);
        }
    }
    None
}

#[inline]
pub fn rdseed64() -> Option<u64> {
    if !has_rdseed() {
        return None;
    }
    for _ in 0..10 {
        let mut val: u64 = 0;
        let ok: u8;
        // SAFETY: CPUID leaf 7 confirmed RDSEED availability.
        unsafe {
            core::arch::asm!(
                "rdseed {0}",
                "setc {1}",
                out(reg) val,
                out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok == 1 {
            return Some(val);
        }
    }
    None
}

/// True when the CPU exposes hardware RNG (`RDRAND` or `RDSEED`) via CPUID (S9).
#[inline]
pub fn has_hw_entropy() -> bool {
    has_rdrand() || has_rdseed()
}

/// Checked entropy fill for new persistent volume keys (S9):
/// refuses to run on CPUs lacking both `RDRAND` and `RDSEED` unless at least 32 bytes
/// of extra user/device entropy are supplied.
pub fn fill_hw_entropy_checked(
    dst: &mut [u8],
    domain: &[u8],
    user_extra: &[u8],
) -> Result<(), &'static str> {
    if !has_hw_entropy() && user_extra.len() < 32 {
        return Err("no RDRAND/RDSEED and <32B external entropy supplied");
    }
    fill_hw_entropy_with_extra(dst, domain, user_extra);
    Ok(())
}

/// Fill `dst` with CPU hardware entropy derived from RDSEED/RDRAND (when present) or
/// weak TSC jitter fallback. Continuous repetition/APT checks run on SHA-256 output
/// and are NOT a formal NIST SP 800-90B certification (S9).
pub fn fill_hw_entropy(dst: &mut [u8], domain: &[u8]) {
    fill_hw_entropy_with_extra(dst, domain, &[]);
}

fn fill_hw_entropy_with_extra(dst: &mut [u8], domain: &[u8], user_extra: &[u8]) {
    if !LOGGED_SOURCE.swap(true, Ordering::Relaxed) {
        if has_rdrand() || has_rdseed() {
            crate::println!(
                "[entropy] source={}{}",
                if has_rdrand() { "RDRAND" } else { "" },
                if has_rdseed() { "+RDSEED" } else { "" }
            );
        } else {
            crate::println!(
                "[entropy] source=TSC-jitter (WEAK: no RDRAND/RDSEED; NOT SP 800-90B certified; health test runs on SHA-256 output only)"
            );
        }
    }

    let mut tester = Sp800_90bHealthTester::new();
    let mut counter: u64 = 0;
    let mut offset = 0usize;

    while offset < dst.len() {
        let mut h = Sha256::new();
        h.update(domain);
        if !user_extra.is_empty() {
            h.update(user_extra);
        }
        h.update(&counter.to_le_bytes());
        // SAFETY: `_rdtsc()` reads CPU time-stamp counter (ring-3 allowed on QEMU/PC).
        let t0 = unsafe { _rdtsc() };
        h.update(&t0.to_le_bytes());

        // Gather hardware entropy samples
        let mut got_hw = false;
        if let Some(s) = rdseed64() {
            h.update(&s.to_le_bytes());
            got_hw = true;
        }
        if let Some(r) = rdrand64() {
            h.update(&r.to_le_bytes());
            got_hw = true;
        }

        // Execution jitter mixing (fallback when RDRAND/RDSEED absent or to hedge against backdoors)
        for j in 0..8usize {
            let mut acc = t0.wrapping_mul(6364136223846793005).wrapping_add(j as u64);
            for _ in 0..32 {
                acc = acc.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
                core::hint::spin_loop();
            }
            // SAFETY: `_rdtsc()` reads live jittered timestamp.
            let t1 = unsafe { _rdtsc() };
            h.update(&(t1 ^ acc).to_le_bytes());
            if !got_hw {
                // Mix in secondary timer jitter (TSC delta deltas)
                let t2 = unsafe { _rdtsc() };
                let delta = t2.wrapping_sub(t1);
                h.update(&delta.to_le_bytes());
            }
        }

        let digest = h.finalize();
        let take = (dst.len() - offset).min(32);

        // Continuous health test verification on each generated byte
        for i in 0..take {
            let byte = digest[i];
            if !tester.test_sample(byte) {
                crate::println!("[entropy] HEALTH TEST FAILED");
                for b in dst.iter_mut() {
                    *b = 0;
                }
                // Enter panic-lock loop on entropy health test failure to prevent weak key creation
                loop {
                    core::hint::spin_loop();
                }
            }
            dst[offset + i] = byte;
        }

        offset += take;
        counter = counter.wrapping_add(1);
    }
}
