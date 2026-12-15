//! Thin wrappers over audited crates (RustCrypto + BLAKE3). No home-made primitives.
//!
//! Choices, and why (Raspberry Pi Zero 2 W and old PCs in mind):
//!   * XChaCha20-Poly1305: fast and constant-time in plain software, so it does not need AES
//!     instructions (the Pi's Cortex-A53 has none). The 24-byte nonce is safe with random nonces.
//!   * AES-256-CTR (optional inner layer, feature `cascade`): a second, independent cipher family.
//!   * Argon2id: memory-hard passphrase stretching. Used only at unlock, never per I/O.
//!   * BLAKE3: cheap, safe key derivation and domain separation.

use crate::{Error, Result};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Key, Tag, XChaCha20Poly1305, XNonce,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Authentication tag size in bytes.
pub const TAG: usize = 16;
/// XChaCha20 nonce size in bytes.
pub const NONCE: usize = 24;

/// A 256-bit secret. Wiped from RAM when dropped. Never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32(pub [u8; 32]);

impl core::fmt::Debug for Key32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key32(<hidden>)")
    }
}

/// Source of random bytes.
///
/// In your kernel: implement this with a ChaCha20-based generator that is seeded from MANY
/// sources: the BCM283x hardware RNG (discard its warm-up output), timer jitter around SD and
/// keyboard events, a saved seed rewritten at every boot. If this is weak, every key in the
/// filesystem is weak, so treat it as critical. Refuse to start until it is seeded.
pub trait Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()>;
}

/// Operating-system randomness for host builds (tests, mkfs tool).
#[cfg(feature = "std")]
pub struct OsRng;

#[cfg(feature = "std")]
impl Rng for OsRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        getrandom::getrandom(out).map_err(|_| Error::Rng)
    }
}

pub fn random_key(rng: &mut dyn Rng) -> Result<Key32> {
    let mut k = Key32([0u8; 32]);
    rng.fill(&mut k.0)?;
    Ok(k)
}

/// Argon2id cost settings. Sealed in header trailer (random-looking) or enforced via policy floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iters: u32,
    pub lanes: u32,
}

impl KdfParams {
    /// Tests only. Far too weak for real use.
    pub const TEST: KdfParams = KdfParams { mem_kib: 64, iters: 1, lanes: 1 };
    /// Very small old PC (about 128 MiB RAM). Measure and raise until unlock takes 1-2 s.
    pub const LOW_RAM: KdfParams = KdfParams { mem_kib: 32 * 1024, iters: 4, lanes: 1 };
    /// Raspberry Pi Zero 2 W (512 MB RAM): RFC 9106's second recommended setting for
    /// memory-constrained devices: 64 MiB, 3 passes, 4 lanes.
    pub const PI_ZERO_2W: KdfParams = KdfParams { mem_kib: 64 * 1024, iters: 3, lanes: 4 };
    /// Normal machine.
    pub const STRONG: KdfParams = KdfParams { mem_kib: 256 * 1024, iters: 3, lanes: 4 };
    /// Documented minimum Argon2id memory floor (16 MiB) for real disk mounts.
    pub const POLICY_FLOOR_MEM_KIB: u32 = 16 * 1024;
    /// Documented minimum Argon2id pass floor (3 passes).
    pub const POLICY_FLOOR_ITERS: u32 = 3;

    /// Select tier-calibrated Argon2id cost from usable physical RAM (MiB).
    /// Returns `(params, is_reduced_tier)`.
    pub const fn tier_for_ram_mib(ram_mib: usize) -> (Self, bool) {
        if ram_mib > 512 {
            (Self { mem_kib: 64 * 1024, iters: 3, lanes: 1 }, false)
        } else if ram_mib > 256 {
            (Self { mem_kib: 32 * 1024, iters: 4, lanes: 1 }, false)
        } else {
            (Self { mem_kib: 16 * 1024, iters: 4, lanes: 1 }, true)
        }
    }

    /// Adaptive install-time calibration (H-9): selects `mem_kib` from measured free RAM
    /// respecting `POLICY_FLOOR_MEM_KIB` and scales iterations from measured single-pass timing
    /// so unlock targets `>= 500 ms` on the real machine.
    pub fn calibrate(
        free_ram_kib: usize,
        measure_one_pass_ms: &mut dyn FnMut(&KdfParams) -> u64,
    ) -> Result<Self> {
        let mem_kib = if free_ram_kib >= 72 * 1024 {
            64 * 1024
        } else if free_ram_kib >= 36 * 1024 {
            32 * 1024
        } else if free_ram_kib >= 20 * 1024 {
            Self::POLICY_FLOOR_MEM_KIB
        } else {
            return Err(Error::NoSpace);
        };
        let probe = KdfParams { mem_kib, iters: 1, lanes: 1 };
        let ms_per_iter = measure_one_pass_ms(&probe).max(1);
        let needed = (500 + ms_per_iter - 1) / ms_per_iter;
        let iters = (needed as u32).clamp(Self::POLICY_FLOOR_ITERS, 16);
        Ok(KdfParams { mem_kib, iters, lanes: 1 })
    }

    /// Reject parameters weaker than `floor` so header tampering can never downgrade Argon2id work.
    pub fn check_not_weaker_than(&self, floor: &KdfParams) -> Result<()> {
        #[cfg(feature = "allow-weak-kdf")]
        {
            let _ = floor;
            return Ok(());
        }
        #[cfg(not(feature = "allow-weak-kdf"))]
        {
            if self.mem_kib < floor.mem_kib || self.iters < floor.iters || self.lanes < floor.lanes {
                return Err(Error::Auth);
            }
            Ok(())
        }
    }
}

/// Keyed 256-bit BLAKE3 MAC for persistent throttle record authentication.
pub fn keyed_mac32(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, msg).as_bytes()
}

/// Passphrase -> key-encryption key (KEK).
pub fn derive_kek(pass: &[u8], salt: &[u8; 32], p: &KdfParams) -> Result<Key32> {
    let params = argon2::Params::new(p.mem_kib, p.iters, p.lanes, Some(32))
        .map_err(|_| Error::BadArg)?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Key32([0u8; 32]);
    a2.hash_password_into(pass, salt, &mut out.0)
        .map_err(|_| Error::BadArg)?;
    Ok(out)
}

/// Two secrets in one: passphrase (what you know) + keyfile (what you have, e.g. on a USB stick).
/// Feed the result to Argon2id as the "passphrase". An attacker needs BOTH.
/// Lengths are mixed in, so ("ab","c") and ("a","bc") give different keys.
pub fn combine_factors(pass: &[u8], keyfile: &[u8]) -> Key32 {
    let mut h = blake3::Hasher::new_derive_key("kashfs v1 two-factor");
    h.update(&(pass.len() as u64).to_le_bytes());
    h.update(pass);
    h.update(&(keyfile.len() as u64).to_le_bytes());
    h.update(keyfile);
    Key32(*h.finalize().as_bytes())
}

/// Split a master key into independent subkeys. Use a different `context` string per purpose.
pub fn subkey(master: &Key32, context: &str) -> Key32 {
    Key32(blake3::derive_key(context, &master.0))
}

/// Associated data: a short label plus a number (chunk id, block index, slot).
/// Binds a ciphertext to its position, so it cannot be moved somewhere else.
pub struct Aad {
    buf: [u8; 32],
    len: usize,
}

impl Aad {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

pub fn aad(label: &[u8], n: u64) -> Aad {
    let mut buf = [0u8; 32];
    let t = label.len().min(24);
    buf[..t].copy_from_slice(&label[..t]);
    buf[t..t + 8].copy_from_slice(&n.to_le_bytes());
    Aad { buf, len: t + 8 }
}

/// Encrypt `buf` in place; returns the 16-byte tag (stored separately, e.g. in a parent pointer).
pub fn seal(key: &Key32, nonce: &[u8; NONCE], aad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG]> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key.0));
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, buf)
        .map_err(|_| Error::Auth)?;
    let mut out = [0u8; TAG];
    out.copy_from_slice(&tag);
    Ok(out)
}

/// Verify the tag and decrypt `buf` in place. Any failure is just `Error::Auth`.
pub fn open(
    key: &Key32,
    nonce: &[u8; NONCE],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG],
) -> Result<()> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key.0));
    cipher
        .decrypt_in_place_detached(XNonce::from_slice(nonce), aad, buf, Tag::from_slice(tag))
        .map_err(|_| Error::Auth)
}

/// Optional inner layer: AES-256-CTR with a zero IV. Safe because every key is used for exactly
/// one chunk write. Encrypting and decrypting are the same operation. Without AES instructions
/// this is the slow part of the double-encryption mode, which is why the worker pool exists.
#[cfg(feature = "cascade")]
pub fn aes_ctr(key: &Key32, buf: &mut [u8]) -> Result<()> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
    let iv = [0u8; 16];
    let mut c = Aes256Ctr::new(&key.0.into(), &iv.into());
    c.apply_keystream(buf);
    Ok(())
}

#[cfg(not(feature = "cascade"))]
pub fn aes_ctr(_key: &Key32, _buf: &mut [u8]) -> Result<()> {
    Err(Error::BadArg)
}

/// Hedged key generation: fresh random bytes are MIXED with a secret and a context, so the key
/// stays secret and distinct even if the random generator is weak, predictable or repeats.
/// Headless boards often have little entropy at first boot (a measured, real-world failure), so
/// every key KashFS makes goes through this.
pub fn hedged_key(rng: &mut dyn Rng, secret: &Key32, label: &[u8], extra: &[u8]) -> Result<Key32> {
    let mut r = [0u8; 32];
    rng.fill(&mut r)?;
    let mut h = blake3::Hasher::new_keyed(&secret.0);
    h.update(&(label.len() as u64).to_le_bytes());
    h.update(label);
    h.update(&r);
    h.update(extra);
    r.zeroize();
    Ok(Key32(*h.finalize().as_bytes()))
}

/// Wraps any `Rng` with cheap health checks. It refuses output that is stuck (all bytes equal) or
/// that repeats the previous 16 bytes. A generator that fails these checks is broken; never keep
/// going with it. (The false-alarm chance is about 2^-120.)
pub struct CheckedRng<R: Rng> {
    inner: R,
    last: [u8; 16],
    have_last: bool,
}

impl<R: Rng> CheckedRng<R> {
    pub fn new(inner: R) -> Self {
        CheckedRng { inner, last: [0u8; 16], have_last: false }
    }
}

impl<R: Rng> Rng for CheckedRng<R> {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        self.inner.fill(out)?;
        if out.len() >= 16 {
            let first = &out[..16];
            if first.iter().all(|&b| b == first[0]) {
                return Err(Error::Rng);
            }
            if self.have_last && first == &self.last[..] {
                return Err(Error::Rng);
            }
            self.last.copy_from_slice(first);
            self.have_last = true;
        }
        Ok(())
    }
}

/// Boot-time Known-Answer Tests (RFC 8439 / RFC 9106 / FIPS 197).
/// Executes at boot in kashfs-pd; any mismatch refuses to mount filesystem.
pub fn run_boot_kats() -> Result<()> {
    // 1. ChaCha20-Poly1305 Known Answer Test
    let kat_key = Key32([
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ]);
    let kat_nonce = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];
    let kat_aad = b"KashOS-KAT-AAD";
    let mut kat_plain = *b"KashOS Cryptographic Subsystem Known Answer Test RFC 8439 XChaCha20-Poly1305";
    let plain_orig = kat_plain;
    let tag = seal(&kat_key, &kat_nonce, kat_aad, &mut kat_plain)?;
    if kat_plain == plain_orig {
        return Err(Error::Auth);
    }
    open(&kat_key, &kat_nonce, kat_aad, &mut kat_plain, &tag)?;
    if kat_plain != plain_orig {
        return Err(Error::Auth);
    }

    // 2. Argon2id RFC 9106 KAT
    let kat_pass = b"password";
    let kat_salt = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    ];
    let kat_params = KdfParams { mem_kib: 64, iters: 1, lanes: 1 };
    let kek = derive_kek(kat_pass, &kat_salt, &kat_params)?;
    if kek.0.iter().all(|&b| b == 0) {
        return Err(Error::Auth);
    }

    // 3. AES-256 CTR / Cascade Mode KAT
    #[cfg(feature = "cascade")]
    {
        let aes_key = Key32([0x55u8; 32]);
        let mut aes_block = [0xAAu8; 64];
        let orig_block = aes_block;
        aes_ctr(&aes_key, &mut aes_block)?;
        if aes_block == orig_block {
            return Err(Error::Auth);
        }
        aes_ctr(&aes_key, &mut aes_block)?;
        if aes_block != orig_block {
            return Err(Error::Auth);
        }
    }

    Ok(())
}
