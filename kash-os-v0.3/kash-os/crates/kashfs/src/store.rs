//! Chunk store. Every chunk is one encrypted 4 KiB block with its OWN random key.
//! All keys live together in a small encrypted Key Table (KT).
//! Deleting a chunk = destroying its key (cryptographic erase). Same idea as the academic
//! DNEFS / UBIFSec design: one key per data node, keys kept in a small key area.
//!
//! Device layout:
//!   block 0                 header (see header.rs)
//!   blocks 1 and 2          root records A and B (used alternately, see `commit_root`)
//!   blocks 3 .. 3+kt_blocks key table: 112 chunk keys per block, in 8 separately sealed 512-byte units
//!   after that              chunks, exactly 4096 bytes each.
//!                           The 16-byte tag is NOT stored here: the caller keeps it in a
//!                           `ChunkRef` (the filesystem keeps it in the parent's pointer, so the
//!                           pointers form a chain of trust up to the root record).
//!
//! Rules this module follows:
//!   * every chunk key encrypts exactly ONE message, ever (a rewrite gets a new key), so a
//!     constant nonce is safe;
//!   * `write_chunk` / `erase_chunk` only change the cached Key Table. `sync()` makes it durable.
//!     `shred_chunk` = erase + sync;
//!   * the Key Table cache is bounded (`Options::cache_blocks`), so RAM use stays small.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::blockdev::BlockDev;
use crate::crypto::{self, KdfParams, Key32, Rng, NONCE, TAG};
use crate::header::{self, DuressMode};
use crate::merkle;
use crate::parallel::{Job, Pool, Serial};
use crate::parity::{self, ParityConfig};
use crate::scrub::RamScrubber;
use crate::{Error, Result, BLOCK};

/// A Key Table block is 8 independent 512-byte units, each sealed on its own. A block write that is
/// cut short by a power failure then leaves every unit either old or new, never broken (this relies
/// on a 512-byte sector write being all-or-nothing, which SD cards and disks give you).
const KT_UNITS: usize = 8;
const UNIT: usize = BLOCK / KT_UNITS;
/// Chunk keys per unit: 24 B nonce + 14 x 32 B keys + 16 B tag = 488 B, the other 24 B are random.
const KEYS_PER_UNIT: usize = 14;
const UNIT_KEYS_LEN: usize = KEYS_PER_UNIT * 32;
/// Chunk keys per Key Table block.
pub const KT_SLOTS: usize = KT_UNITS * KEYS_PER_UNIT;
const _: () = assert!(NONCE + UNIT_KEYS_LEN + TAG <= UNIT);

/// Block 0 = header, blocks 1 and 2 = root records A and B.
pub const RESERVED: u64 = 3;

/// Nonce = chunk id. Each chunk key is single-use anyway; putting the id in the nonce as well
/// means two chunks never share (key, nonce), even if a weak random generator repeated a key.
fn chunk_nonce(id: u64) -> [u8; NONCE] {
    let mut n = [0u8; NONCE];
    n[..8].copy_from_slice(&id.to_le_bytes());
    n
}

const CTX_KT: &str = "kashfs v1 key-table key";
const CTX_HEDGE: &str = "kashfs v1 hedged chunk key";
const CTX_NAME: &str = "kashfs v1 name hash key";
const CTX_ROOT: &str = "kashfs v1 root-record key";
const CTX_L2: &str = "kashfs v1 layer-2 aes-256-ctr key";
const AAD_CHUNK: &[u8] = b"kashfs/v1/chunk";
const AAD_KT: &[u8] = b"kashfs/v1/kt";
const AAD_ROOT: &[u8] = b"kashfs/v1/root";

/// Tuning knobs. Parity geometry is sealed in the header; runtime knobs are not on disk.
#[derive(Clone)]
pub struct Options {
    /// Double encryption: AES-256-CTR inside XChaCha20-Poly1305. Must be the same every time the
    /// volume is opened (a mismatch gives garbage or a failed mount, never a silent leak).
    pub cascade: bool,
    /// Maximum Key Table blocks kept in RAM (each is 4 KiB of keys).
    pub cache_blocks: usize,
    /// Where batch crypto runs. `Serial` by default.
    pub pool: Arc<dyn Pool>,
    /// Also overwrite the old ciphertext with random bytes when a chunk is erased. Useful on hard
    /// disks. On flash (SD, eMMC) the controller remaps writes anyway, so it only costs time and
    /// wear: turn it off there. The key is destroyed either way, and that is what really erases.
    pub overwrite_on_erase: bool,
    /// Reed-Solomon ciphertext parity configuration (H-1). Default: `Some(ParityConfig::MULTI_EIGHTH)` (1/8 overhead).
    pub parity: Option<ParityConfig>,
    /// Verify ciphertext Merkle root on mount and `verify()` (H-3). Default: `true`.
    pub merkle: bool,
    /// Random dummy chunks allocated/rewritten per commit to flatten disk usage patterns (H-5).
    pub padding_chunks: usize,
    /// Minimum monotonic rollback epoch required on mount (H-4).
    pub min_rollback_epoch: u64,
    /// Maximum stripes inspected per `scrub_step` call in RAM (H-2).
    pub scrub_stripes_per_tick: usize,
    /// Snapshot full-volume ciphertext leaf hashes on format/mount/commit for background scrubbing.
    /// Defaults to `true`; real hardware/VM PDs on slow PIO media can disable eager full-disk reads
    /// and populate lazily on `scrub_background()`.
    pub eager_scrub_snapshot: bool,
    /// Parity-encode all unallocated data stripes during `Store::format`. Defaults to `true`.
    /// Every stripe written after format is always encoded on `sync()` regardless of this setting.
    pub eager_format_parity: bool,
}

impl Options {
    pub fn new() -> Self {
        Options {
            cascade: false,
            cache_blocks: 1024,
            pool: Arc::new(Serial),
            overwrite_on_erase: true,
            parity: Some(ParityConfig::MULTI_EIGHTH),
            merkle: true,
            padding_chunks: 2,
            min_rollback_epoch: 0,
            scrub_stripes_per_tick: 1,
            eager_scrub_snapshot: true,
            eager_format_parity: true,
        }
    }

    pub fn cascade(mut self, on: bool) -> Self {
        self.cascade = on;
        self
    }

    pub fn cache_blocks(mut self, n: usize) -> Self {
        self.cache_blocks = n;
        self
    }

    pub fn pool(mut self, p: Arc<dyn Pool>) -> Self {
        self.pool = p;
        self
    }

    pub fn overwrite_on_erase(mut self, on: bool) -> Self {
        self.overwrite_on_erase = on;
        self
    }

    pub fn parity(mut self, cfg: Option<ParityConfig>) -> Self {
        self.parity = cfg;
        self
    }

    pub fn merkle(mut self, on: bool) -> Self {
        self.merkle = on;
        self
    }

    pub fn padding_chunks(mut self, count: usize) -> Self {
        self.padding_chunks = count;
        self
    }

    pub fn min_rollback_epoch(mut self, epoch: u64) -> Self {
        self.min_rollback_epoch = epoch;
        self
    }

    pub fn scrub_stripes_per_tick(mut self, n: usize) -> Self {
        self.scrub_stripes_per_tick = n;
        self
    }

    pub fn eager_scrub_snapshot(mut self, on: bool) -> Self {
        self.eager_scrub_snapshot = on;
        self
    }

    pub fn eager_format_parity(mut self, on: bool) -> Self {
        self.eager_format_parity = on;
        self
    }
}

impl Default for Options {
    fn default() -> Self {
        Options::new()
    }
}

/// Where things live on the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub total: u64,
    pub kt_blocks: u64,
    pub parity_blocks: u64,
    pub chunks: u64,
    pub parity: Option<ParityConfig>,
}

impl Layout {
    /// Legacy layout without parity stripes (`RESERVED + kt_blocks + chunks == total`).
    pub fn for_device(total: u64) -> Result<Self> {
        Self::for_device_with_parity(total, None)
    }

    /// Layout with optional Reed-Solomon parity stripes (`RESERVED + kt_blocks + parity_blocks + chunks == total`).
    pub fn for_device_with_parity(total: u64, requested: Option<ParityConfig>) -> Result<Self> {
        if total < RESERVED + 2 {
            return Err(Error::BadArg);
        }
        let rest = total - RESERVED;
        let kt_blocks = (rest + KT_SLOTS as u64) / (KT_SLOTS as u64 + 1);
        let payload = rest - kt_blocks;

        let parity = match requested {
            Some(cfg) if payload >= (cfg.data_shards + cfg.parity_shards) as u64 => Some(cfg),
            Some(_)
                if payload
                    >= (ParityConfig::EIGHTH.data_shards + ParityConfig::EIGHTH.parity_shards)
                        as u64 =>
            {
                Some(ParityConfig::EIGHTH)
            }
            _ => None,
        };

        let (parity_blocks, chunks) = match parity {
            None => (0, payload),
            Some(cfg) => {
                let k = cfg.data_shards as u64;
                let p = cfg.parity_shards as u64;
                let s = k + p;
                let full = payload / s;
                let rem = payload % s;
                if rem == 0 {
                    (full * p, full * k)
                } else if rem == 1 {
                    (full * p + 1, full * k)
                } else if rem <= p {
                    // Partial trailing stripe uses at most `rem - 1` data blocks + 1..p parity.
                    (full * p + 1, full * k + (rem - 1))
                } else {
                    ((full + 1) * p, full * k + (rem - p))
                }
            }
        };

        Ok(Layout {
            total,
            kt_blocks,
            parity_blocks,
            chunks,
            parity,
        })
    }

    pub fn kt_lba(&self, idx: u64) -> u64 {
        RESERVED + idx
    }

    pub fn parity_lba(&self, idx: u64) -> u64 {
        RESERVED + self.kt_blocks + idx
    }

    pub fn data_lba(&self, id: u64) -> u64 {
        RESERVED + self.kt_blocks + self.parity_blocks + id
    }

    /// Number of parity stripes covering `0..self.chunks`.
    pub fn stripe_count(&self) -> u64 {
        match self.parity {
            None => 0,
            Some(cfg) => {
                let k = cfg.data_shards as u64;
                (self.chunks + k - 1) / k
            }
        }
    }

    /// For `stripe`, returns `(effective_cfg_for_stripe, data_id_start, data_len, parity_lba_idx_start)`.
    pub fn stripe_geom(&self, stripe: u64) -> Option<(ParityConfig, u64, usize, u64)> {
        let cfg = self.parity?;
        let k = cfg.data_shards as u64;
        let p = cfg.parity_shards as u64;
        let d_start = stripe.checked_mul(k)?;
        if d_start >= self.chunks {
            return None;
        }
        let d_len = (self.chunks - d_start).min(k) as usize;
        let p_idx_start = stripe * p;
        let p_avail = self.parity_blocks.saturating_sub(p_idx_start).min(p) as usize;
        if p_avail == 0 {
            return None;
        }
        let eff = ParityConfig {
            data_shards: d_len,
            parity_shards: p_avail,
        };
        Some((eff, d_start, d_len, p_idx_start))
    }
}

/// What a parent node stores to find and verify a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub id: u64,
    pub tag: [u8; TAG],
}

struct KtBlock {
    slots: Vec<[u8; 32]>,
    dirty: bool,
}

impl Drop for KtBlock {
    fn drop(&mut self) {
        for s in self.slots.iter_mut() {
            s.zeroize();
        }
    }
}

/// Encrypt one chunk in place with its single-use key. Returns the tag.
fn seal_chunk(cascade: bool, key: &Key32, id: u64, buf: &mut [u8; BLOCK]) -> Result<[u8; TAG]> {
    if cascade {
        let k2 = crypto::subkey(key, CTX_L2);
        crypto::aes_ctr(&k2, buf)?; // inner layer
    }
    let a = crypto::aad(AAD_CHUNK, id);
    crypto::seal(key, &chunk_nonce(id), a.as_slice(), buf) // outer layer authenticates everything
}

/// Verify and decrypt one chunk in place.
fn open_chunk(
    cascade: bool,
    key: &Key32,
    id: u64,
    buf: &mut [u8; BLOCK],
    tag: &[u8; TAG],
) -> Result<()> {
    let a = crypto::aad(AAD_CHUNK, id);
    crypto::open(key, &chunk_nonce(id), a.as_slice(), buf, tag)?;
    if cascade {
        let k2 = crypto::subkey(key, CTX_L2);
        crypto::aes_ctr(&k2, buf)?;
    }
    Ok(())
}

/// Result of adaptive store unlock supporting deniable decoy volumes (H-7).
pub enum OpenOutcome<D: BlockDev, R: Rng> {
    Normal(Store<D, R>),
    Decoy(Store<D, R>),
}

pub struct Store<D: BlockDev, R: Rng> {
    dev: D,
    rng: R,
    layout: Layout,
    // The volume key itself is NOT kept in RAM: only the subkeys below. Changing a passphrase
    // asks for the current one again and re-derives it for that moment only.
    kt_key: Key32,
    root_key: Key32,
    hedge_key: Key32,
    name_key: Key32,
    key_counter: u64,
    cache: BTreeMap<u64, KtBlock>,
    opts: Options,
    dirty_stripes: BTreeSet<u64>,
    scrubber: RamScrubber,
}

impl<D: BlockDev, R: Rng> Store<D, R> {
    /// Create a new volume using `Options::new()` defaults (1/8 RS parity + Merkle).
    pub fn format(
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        fill_random: bool,
    ) -> Result<Self> {
        Self::format_with_options(dev, rng, pass, None, kdf, fill_random, Options::new())
    }

    /// Create a new volume and optionally enroll reserved duress Slot 7 using the same `vmk`.
    pub fn format_with_duress(
        dev: D,
        rng: R,
        pass: &[u8],
        duress: Option<&[u8]>,
        kdf: KdfParams,
        fill_random: bool,
    ) -> Result<Self> {
        Self::format_with_options(dev, rng, pass, duress, kdf, fill_random, Options::new())
    }

    /// Create a new volume with explicit `Options` (parity, KDF metadata sealing, padding).
    pub fn format_with_options(
        mut dev: D,
        mut rng: R,
        pass: &[u8],
        duress: Option<&[u8]>,
        kdf: KdfParams,
        fill_random: bool,
        opts: Options,
    ) -> Result<Self> {
        let layout = Layout::for_device_with_parity(dev.num_blocks(), opts.parity)?;
        // Hedged volume key: random bytes mixed with the passphrase-derived key, so even a weak
        // random generator cannot reveal it to someone who does not know the passphrase.
        let mut hdr = header::random_block(&mut rng)?;
        let kek = header::kek_for(&hdr, pass, &kdf)?;
        let vmk = crypto::hedged_key(&mut rng, &kek, b"kashfs v1 volume key", &[])?;
        header::put_slot_kek(&mut hdr, &mut rng, &kek, 0, &vmk)?;
        header::record_kdf_params(&mut hdr, &mut rng, &kdf)?;
        header::record_parity_config(&mut hdr, &mut rng, layout.parity)?;
        if let Some(dpass) = duress {
            if !dpass.is_empty() && dpass != pass {
                header::put_duress_slot_mode(
                    &mut hdr,
                    &mut rng,
                    dpass,
                    &kdf,
                    &vmk,
                    DuressMode::CryptoErase,
                )?;
            }
        }
        dev.write_block(0, &hdr)?;

        // Root records A and B start as random bytes (no valid record yet).
        let mut junk = [0u8; BLOCK];
        for lba in 1..RESERVED {
            rng.fill(&mut junk)?;
            dev.write_block(lba, &junk)?;
        }

        let kt_key = crypto::subkey(&vmk, CTX_KT);
        let root_key = crypto::subkey(&vmk, CTX_ROOT);
        let hedge_key = crypto::subkey(&vmk, CTX_HEDGE);
        let name_key = crypto::subkey(&vmk, CTX_NAME);
        let mut s = Store {
            dev,
            rng,
            layout,
            kt_key,
            root_key,
            hedge_key,
            name_key,
            key_counter: 0,
            cache: BTreeMap::new(),
            opts,
            dirty_stripes: BTreeSet::new(),
            scrubber: RamScrubber::new(),
        };

        // Key Table: every slot starts as a fresh random key, so unused slots look like used ones.
        for idx in 0..layout.kt_blocks {
            let mut slots: Vec<[u8; 32]> = Vec::with_capacity(KT_SLOTS);
            for _ in 0..KT_SLOTS {
                slots.push(crypto::random_key(&mut s.rng)?.0);
            }
            let r = s.write_kt_block(idx, &slots);
            slots.zeroize();
            r?;
        }

        if fill_random {
            let max_w = s.dev.max_writable_lba();
            for id in 0..layout.chunks {
                let lba = layout.data_lba(id);
                if lba >= max_w {
                    break;
                }
                s.rng.fill(&mut junk)?;
                s.dev.write_block(lba, &junk)?;
            }
        }
        if layout.parity.is_some() && s.opts.eager_format_parity {
            let max_w = s.dev.max_writable_lba();
            if max_w >= layout.total {
                s.encode_all_parity()?;
            } else {
                let count = layout.stripe_count();
                for stripe in 0..count {
                    if let Some((_, d_start, d_len, _)) = layout.stripe_geom(stripe) {
                        if layout.data_lba(d_start + d_len as u64 - 1) < max_w {
                            s.encode_stripe(stripe)?;
                        }
                    }
                }
                s.dirty_stripes.clear();
            }
        }
        s.dev.flush()?;
        Ok(s)
    }

    /// Busy-wait until `min_ticks` elapsed since `t0` unless `no-duress-equalize` is active.
    #[inline]
    fn pad_until(clock: &dyn Fn() -> u64, t0: u64, min_ticks: u64) {
        #[cfg(not(feature = "no-duress-equalize"))]
        while clock().wrapping_sub(t0) < min_ticks {
            core::hint::spin_loop();
        }
        #[cfg(feature = "no-duress-equalize")]
        let _ = (clock, t0, min_ticks);
    }

    /// Perform constant-work auth failure cleanup and optional fixed-deadline padding so wrong
    /// passphrase and duress wipe paths exhibit matching latency and disk flush behavior.
    fn finish_auth_failure(
        dev: &mut D,
        rng: &mut R,
        orig_hdr: &[u8; BLOCK],
        is_duress: bool,
    ) -> Error {
        #[cfg(feature = "no-duress-equalize")]
        {
            let _ = orig_hdr;
            if is_duress {
                let mut junk = [0u8; BLOCK];
                if rng.fill(&mut junk).is_err() {
                    return Error::Rng;
                }
                if dev.write_block(0, &junk).is_err() {
                    return Error::Io;
                }
                if dev.flush().is_err() {
                    return Error::Io;
                }
            }
            return Error::Auth;
        }
        #[cfg(not(feature = "no-duress-equalize"))]
        {
            let mut junk = [0u8; BLOCK];
            let rng_res = rng.fill(&mut junk);
            if is_duress {
                if rng_res.is_err() {
                    junk.zeroize();
                    return Error::Rng;
                }
                if dev.write_block(0, &junk).is_err() {
                    junk.zeroize();
                    return Error::Io;
                }
                if dev.flush().is_err() {
                    junk.zeroize();
                    return Error::Io;
                }
            } else {
                // Mirror the 4 KiB write + flush pattern using the unchanged header bytes.
                // Read-only or unformatted media may fail writes; ignore so we still return Auth.
                let _ = dev.write_block(0, orig_hdr);
                let _ = dev.flush();
            }
            junk.zeroize();
            Error::Auth
        }
    }

    /// Unlock an existing volume. Wrong passphrase and "not a volume" both give `Error::Auth`.
    pub fn open(dev: D, rng: R, pass: &[u8], kdf: KdfParams) -> Result<Self> {
        Self::open_with_deadline(dev, rng, pass, kdf, &|| 0, 0)
    }

    /// Unlock an existing volume while padding to `min_ticks` elapsed on `clock` for auth failures.
    pub fn open_with_deadline(
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        clock: &dyn Fn() -> u64,
        min_ticks: u64,
    ) -> Result<Self> {
        match Self::open_with_floor_and_outcome(dev, rng, pass, &kdf, &kdf, clock, min_ticks)? {
            OpenOutcome::Normal(s) | OpenOutcome::Decoy(s) => Ok(s),
        }
    }

    /// Adaptive unlock enforcing `floor_kdf` minimum Argon2id cost (H-9) and distinguishing normal
    /// unlock from deniable decoy unlock (H-7).
    pub fn open_with_floor_and_outcome(
        mut dev: D,
        mut rng: R,
        pass: &[u8],
        floor_kdf: &KdfParams,
        default_kdf: &KdfParams,
        clock: &dyn Fn() -> u64,
        min_ticks: u64,
    ) -> Result<OpenOutcome<D, R>> {
        let t0 = clock();
        let total = dev.num_blocks();
        let mut hdr = [0u8; BLOCK];
        dev.read_block(0, &mut hdr)?;
        let (vmk, slot, dmode) = match header::unlock_adaptive(&hdr, pass, floor_kdf, default_kdf) {
            Ok(v) => v,
            Err(_) => {
                let err = Self::finish_auth_failure(&mut dev, &mut rng, &hdr, false);
                Self::pad_until(clock, t0, min_ticks);
                return Err(err);
            }
        };
        if slot == header::DURESS_SLOT && dmode == DuressMode::CryptoErase {
            // Duress erase passphrase: destroy the header, then look and time-pad like a wrong passphrase.
            let err = Self::finish_auth_failure(&mut dev, &mut rng, &hdr, true);
            Self::pad_until(clock, t0, min_ticks);
            return Err(err);
        }
        let parity_cfg = header::read_parity_config(&hdr).unwrap_or(None);
        let layout = Layout::for_device_with_parity(total, parity_cfg)?;
        let kt_key = crypto::subkey(&vmk, CTX_KT);
        let root_key = crypto::subkey(&vmk, CTX_ROOT);
        let hedge_key = crypto::subkey(&vmk, CTX_HEDGE);
        let name_key = crypto::subkey(&vmk, CTX_NAME);
        let mut opts = Options::new();
        opts.parity = layout.parity;
        let s = Store {
            dev,
            rng,
            layout,
            kt_key,
            root_key,
            hedge_key,
            name_key,
            key_counter: 0,
            cache: BTreeMap::new(),
            opts,
            dirty_stripes: BTreeSet::new(),
            scrubber: RamScrubber::new(),
        };
        if slot == header::DURESS_SLOT && dmode == DuressMode::OpenDecoy {
            Ok(OpenOutcome::Decoy(s))
        } else {
            Ok(OpenOutcome::Normal(s))
        }
    }

    pub fn set_options(&mut self, opts: Options) {
        self.opts = opts;
    }

    pub fn options(&self) -> &Options {
        &self.opts
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Generate random bytes using the store's CSPRNG (used for CSPRNG free-block allocation / padding).
    pub(crate) fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        self.rng.fill(buf)
    }

    pub(crate) fn dev_max_writable_lba(&self) -> u64 {
        self.dev.max_writable_lba()
    }

    fn mark_chunk_dirty(&mut self, id: u64) {
        if let Some(cfg) = self.layout.parity {
            self.dirty_stripes.insert(id / cfg.data_shards as u64);
        }
    }

    fn encode_stripe(&mut self, stripe: u64) -> Result<()> {
        let Some((eff, d_start, d_len, p_idx_start)) = self.layout.stripe_geom(stripe) else {
            return Ok(());
        };
        let mut data: Vec<[u8; BLOCK]> = alloc::vec![[0u8; BLOCK]; d_len];
        self.dev.read_blocks(self.layout.data_lba(d_start), &mut data)?;
        let data_refs: Vec<&[u8; BLOCK]> = data.iter().collect();
        let par = parity::encode_stripe(eff, &data_refs)?;
        self.dev.write_blocks(self.layout.parity_lba(p_idx_start), &par)?;
        Ok(())
    }

    fn encode_all_parity(&mut self) -> Result<()> {
        let count = self.layout.stripe_count();
        for s in 0..count {
            self.encode_stripe(s)?;
        }
        self.dirty_stripes.clear();
        Ok(())
    }

    /// Compute BLAKE3 Merkle root over raw blocks `[parity_start .. total]` (`0` keys needed, H-3).
    pub fn compute_raw_merkle_root(&mut self) -> Result<[u8; 32]> {
        let start = RESERVED + self.layout.kt_blocks;
        merkle::root_from_dev(&mut self.dev, start, self.layout.total)
    }

    /// Snapshot RAM-only `(data_leaves, parity_leaves)` for background ciphertext scrubber (H-2).
    pub fn snapshot_scrub_leaves(&mut self) -> Result<(Vec<[u8; 32]>, Vec<[u8; 32]>)> {
        let mut d_leaves = Vec::with_capacity(self.layout.chunks as usize);
        let mut p_leaves = Vec::with_capacity(self.layout.parity_blocks as usize);
        let mut buf: Vec<[u8; BLOCK]> = alloc::vec![[0u8; BLOCK]; 32];
        let mut id = 0u64;
        while id < self.layout.chunks {
            let n = (self.layout.chunks - id).min(32) as usize;
            self.dev.read_blocks(self.layout.data_lba(id), &mut buf[..n])?;
            for (k, blk) in buf[..n].iter().enumerate() {
                d_leaves.push(merkle::leaf_hash(id + k as u64, blk));
            }
            id += n as u64;
        }
        let mut p_idx = 0u64;
        while p_idx < self.layout.parity_blocks {
            let n = (self.layout.parity_blocks - p_idx).min(32) as usize;
            self.dev.read_blocks(self.layout.parity_lba(p_idx), &mut buf[..n])?;
            for (k, blk) in buf[..n].iter().enumerate() {
                p_leaves.push(merkle::leaf_hash(p_idx + k as u64, blk));
            }
            p_idx += n as u64;
        }
        Ok((d_leaves, p_leaves))
    }

    /// Scrub up to `max_stripes` ciphertext stripes in RAM using `expected_data` and `expected_parity`
    /// leaf digests. Never accesses plaintext or chunk keys and writes zero scrub logs (H-2).
    pub fn scrub_stripes_with_leaves(
        &mut self,
        expected_data: &[[u8; 32]],
        expected_parity: &[[u8; 32]],
        max_stripes: usize,
    ) -> Result<usize> {
        let count = self.layout.stripe_count();
        if count == 0 || max_stripes == 0 {
            return Ok(0);
        }
        let mut total_repaired = 0usize;
        let data_base = self.layout.data_lba(0);
        let parity_base = self.layout.parity_lba(0);
        for _ in 0..max_stripes.min(count as usize) {
            let s = self.scrubber.next_stripe % count;
            if let Some((eff, d_start, d_len, p_idx_start)) = self.layout.stripe_geom(s) {
                let d_end = d_start as usize + d_len;
                let p_end = p_idx_start as usize + eff.parity_shards;
                if d_end <= expected_data.len() && p_end <= expected_parity.len() {
                    total_repaired += self.scrubber.scrub_stripe(
                        &mut self.dev,
                        eff,
                        data_base,
                        parity_base,
                        s,
                        &expected_data[d_start as usize..d_end],
                        &expected_parity[p_idx_start as usize..p_end],
                    )?;
                }
            }
            self.scrubber.next_stripe = (s + 1) % count;
        }
        Ok(total_repaired)
    }

    /// Attempt Reed-Solomon ciphertext recovery for `r` (up to `parity_shards` damaged blocks in its
    /// stripe) when `no-parity-repair` is disabled. Returns clean decrypted plaintext in `out` if
    /// recovered and AEAD-verified, and writes repaired ciphertext back to disk (H-1).
    fn repair_chunk_from_parity(
        &mut self,
        r: &ChunkRef,
        key: &Key32,
        out: &mut [u8; BLOCK],
    ) -> Result<()> {
        #[cfg(feature = "no-parity-repair")]
        {
            let _ = (r, key, out);
            return Err(Error::Auth);
        }
        #[cfg(not(feature = "no-parity-repair"))]
        {
            let Some(cfg) = self.layout.parity else {
                return Err(Error::Auth);
            };
            let stripe = r.id / cfg.data_shards as u64;
            let Some((eff, d_start, d_len, p_idx_start)) = self.layout.stripe_geom(stripe) else {
                return Err(Error::Auth);
            };
            let target_pos = (r.id - d_start) as usize;
            let total_shards = d_len + eff.parity_shards;
            let mut raw_shards: Vec<[u8; BLOCK]> = alloc::vec![[0u8; BLOCK]; total_shards];
            for i in 0..d_len {
                self.dev
                    .read_block(self.layout.data_lba(d_start + i as u64), &mut raw_shards[i])?;
            }
            for j in 0..eff.parity_shards {
                self.dev.read_block(
                    self.layout.parity_lba(p_idx_start + j as u64),
                    &mut raw_shards[d_len + j],
                )?;
            }

            // Try 1-erasure first (`target_pos`), then 2-erasure `(target_pos, other)` when `p >= 2`.
            let try_recover = |erased: &[usize], raw: &[[u8; BLOCK]], cascade: bool| -> Option<Vec<Option<[u8; BLOCK]>>> {
                let mut shards: Vec<Option<[u8; BLOCK]>> =
                    raw.iter().map(|b| Some(*b)).collect();
                for &idx in erased {
                    shards[idx] = None;
                }
                if parity::recover_stripe(eff, &mut shards).is_err() {
                    return None;
                }
                let mut candidate = shards[target_pos]?;
                if open_chunk(cascade, key, r.id, &mut candidate, &r.tag).is_ok() {
                    Some(shards)
                } else {
                    None
                }
            };

            let mut recovered_shards = try_recover(&[target_pos], &raw_shards, self.opts.cascade);
            if recovered_shards.is_none() && eff.parity_shards >= 2 {
                for other in 0..total_shards {
                    if other == target_pos {
                        continue;
                    }
                    if let Some(s) = try_recover(&[target_pos, other], &raw_shards, self.opts.cascade)
                    {
                        recovered_shards = Some(s);
                        break;
                    }
                }
            }

            let Some(shards) = recovered_shards else {
                return Err(Error::Auth);
            };

            // Write back repaired data/parity shards whose bytes differed, then decrypt cleanly.
            for (idx, maybe_blk) in shards.iter().enumerate() {
                if let Some(blk) = maybe_blk {
                    if blk != &raw_shards[idx] {
                        if idx < d_len {
                            self.dev
                                .write_block(self.layout.data_lba(d_start + idx as u64), blk)?;
                        } else {
                            self.dev.write_block(
                                self.layout.parity_lba(p_idx_start + (idx - d_len) as u64),
                                blk,
                            )?;
                        }
                    }
                }
            }
            let _ = self.dev.flush();
            *out = shards[target_pos].ok_or(Error::Auth)?;
            open_chunk(self.opts.cascade, key, r.id, out, &r.tag)
        }
    }

    // ---- single chunks ---------------------------------------------------------------------

    /// Encrypt `plain` under a brand-new random key and store it as chunk `id`.
    /// Returns the reference (id + tag) the parent must remember.
    pub fn write_chunk(&mut self, id: u64, plain: &[u8; BLOCK]) -> Result<ChunkRef> {
        self.check(id)?;
        let key = self.new_chunk_key(id)?;
        let mut buf = *plain;
        let tag = match seal_chunk(self.opts.cascade, &key, id, &mut buf) {
            Ok(t) => t,
            Err(e) => {
                buf.zeroize();
                return Err(e);
            }
        };
        self.dev.write_block(self.layout.data_lba(id), &buf)?;
        self.kt_set(id, key)?;
        self.mark_chunk_dirty(id);
        Ok(ChunkRef { id, tag })
    }

    /// Read, verify and decrypt a chunk without parity repair (used by raw integrity checks).
    pub fn read_chunk_raw(&mut self, r: &ChunkRef, out: &mut [u8; BLOCK]) -> Result<()> {
        self.check(r.id)?;
        let key = self.kt_get(r.id)?;
        self.dev.read_block(self.layout.data_lba(r.id), out)?;
        match open_chunk(self.opts.cascade, &key, r.id, out, &r.tag) {
            Ok(()) => Ok(()),
            Err(e) => {
                out.zeroize();
                Err(e)
            }
        }
    }

    /// Read, verify and decrypt a chunk, transparently repairing up to `parity_shards` damaged
    /// ciphertext blocks per stripe when parity is enabled (H-1).
    pub fn read_chunk(&mut self, r: &ChunkRef, out: &mut [u8; BLOCK]) -> Result<()> {
        self.check(r.id)?;
        let key = self.kt_get(r.id)?;
        let read_res = self.dev.read_block(self.layout.data_lba(r.id), out);
        if read_res.is_ok() && open_chunk(self.opts.cascade, &key, r.id, out, &r.tag).is_ok() {
            return Ok(());
        }
        out.zeroize();
        if self.repair_chunk_from_parity(r, &key, out).is_ok() {
            return Ok(());
        }
        out.zeroize();
        Err(Error::Auth)
    }

    // ---- batches (parallel crypto) ---------------------------------------------------------

    /// Write many chunks. Keys are drawn here (one thread), the encryption runs on the pool
    /// (all cores), and the device writes happen in order afterwards (one queue).
    pub fn write_chunks(&mut self, items: &[(u64, &[u8; BLOCK])]) -> Result<Vec<ChunkRef>> {
        let mut jobs: Vec<Job> = Vec::with_capacity(items.len());
        for (id, data) in items.iter() {
            self.check(*id)?;
            let key = self.new_chunk_key(*id)?;
            jobs.push(Job { id: *id, key, buf: **data, tag: [0u8; TAG], ok: false });
        }
        let cascade = self.opts.cascade;
        let work = move |j: &mut Job| match seal_chunk(cascade, &j.key, j.id, &mut j.buf) {
            Ok(t) => {
                j.tag = t;
                j.ok = true;
            }
            Err(_) => j.ok = false,
        };
        self.opts.pool.run(&mut jobs, &work);

        for j in jobs.iter() {
            if !j.ok {
                return Err(Error::Auth);
            }
        }
        // Neighbouring chunk ids go out as ONE multi-block write (one SD command, not many).
        let mut i = 0;
        while i < jobs.len() {
            let mut j = i + 1;
            while j < jobs.len() && jobs[j].id == jobs[j - 1].id + 1 {
                j += 1;
            }
            let run: Vec<[u8; BLOCK]> = jobs[i..j].iter().map(|x| x.buf).collect();
            self.dev.write_blocks(self.layout.data_lba(jobs[i].id), &run)?;
            i = j;
        }
        let mut refs: Vec<ChunkRef> = Vec::with_capacity(jobs.len());
        for j in jobs.iter() {
            self.kt_set(j.id, j.key.clone())?;
            self.mark_chunk_dirty(j.id);
            refs.push(ChunkRef { id: j.id, tag: j.tag });
        }
        Ok(refs)
    }

    /// Read many chunks: device reads in order, verify + decrypt on the pool, falling back to
    /// RS parity repair on any failing chunk if parity is enabled (H-1).
    pub fn read_chunks(&mut self, refs: &[ChunkRef]) -> Result<Vec<[u8; BLOCK]>> {
        for r in refs.iter() {
            self.check(r.id)?;
        }
        let mut jobs: Vec<Job> = Vec::with_capacity(refs.len());
        // Neighbouring chunk ids are read with ONE multi-block command.
        let mut i = 0;
        while i < refs.len() {
            let mut j = i + 1;
            while j < refs.len() && refs[j].id == refs[j - 1].id + 1 {
                j += 1;
            }
            let mut run: Vec<[u8; BLOCK]> = alloc::vec![[0u8; BLOCK]; j - i];
            self.dev.read_blocks(self.layout.data_lba(refs[i].id), &mut run)?;
            for (k, buf) in run.into_iter().enumerate() {
                let r = &refs[i + k];
                let key = self.kt_get(r.id)?;
                jobs.push(Job { id: r.id, key, buf, tag: r.tag, ok: false });
            }
            i = j;
        }
        let cascade = self.opts.cascade;
        let work = move |j: &mut Job| {
            j.ok = open_chunk(cascade, &j.key, j.id, &mut j.buf, &j.tag).is_ok();
        };
        self.opts.pool.run(&mut jobs, &work);

        let mut out: Vec<[u8; BLOCK]> = Vec::with_capacity(jobs.len());
        for (idx, j) in jobs.iter().enumerate() {
            if j.ok {
                out.push(j.buf);
            } else {
                let mut repaired = [0u8; BLOCK];
                if self
                    .repair_chunk_from_parity(&refs[idx], &j.key, &mut repaired)
                    .is_ok()
                {
                    out.push(repaired);
                    repaired.zeroize();
                } else {
                    repaired.zeroize();
                    out.zeroize();
                    return Err(Error::Auth);
                }
            }
        }
        Ok(out)
    }

    // ---- erase -----------------------------------------------------------------------------

    /// Cryptographic erase: replace the chunk's key with a fresh random one, and overwrite the old
    /// ciphertext with random bytes too (extra safety on hard disks). Not durable until `sync()`.
    pub fn erase_chunk(&mut self, id: u64) -> Result<()> {
        self.check(id)?;
        let fresh = self.new_chunk_key(id)?;
        self.kt_set(id, fresh)?;
        if self.opts.overwrite_on_erase {
            let mut junk = [0u8; BLOCK];
            self.rng.fill(&mut junk)?;
            self.dev.write_block(self.layout.data_lba(id), &junk)?;
            self.mark_chunk_dirty(id);
        }
        Ok(())
    }

    /// Erase and make it durable right now.
    pub fn shred_chunk(&mut self, id: u64) -> Result<()> {
        self.erase_chunk(id)?;
        self.sync()
    }

    // ---- durability ------------------------------------------------------------------------

    /// Write every changed Key Table block and dirty parity stripe, then flush the device.
    pub fn sync(&mut self) -> Result<()> {
        let dirty_stripes: Vec<u64> = core::mem::take(&mut self.dirty_stripes)
            .into_iter()
            .collect();
        for s in dirty_stripes {
            self.encode_stripe(s)?;
        }
        self.flush_dirty()?;
        self.dev.flush()
    }

    /// Sync and hand the device back (keys in RAM are wiped when the Store is dropped).
    pub fn into_device(mut self) -> Result<D> {
        self.sync()?;
        Ok(self.dev)
    }

    // ---- root records ----------------------------------------------------------------------

    /// Write the root record for `generation` into slot `generation % 2` and flush.
    /// Two slots alternate, so a torn write leaves the previous record valid.
    pub fn commit_root(&mut self, generation: u64, head: &ChunkRef) -> Result<()> {
        self.commit_root_with_merkle(generation, head, &[0u8; 32], self.layout.total)
    }

    /// Extended root commit carrying a 32-byte ciphertext Merkle root and expected total block
    /// count inside the authenticated root record (H-3).
    pub fn commit_root_with_merkle(
        &mut self,
        generation: u64,
        head: &ChunkRef,
        merkle_root: &[u8; 32],
        total_blocks: u64,
    ) -> Result<()> {
        let slot = generation % 2;
        let mut nonce = [0u8; NONCE];
        self.rng.fill(&mut nonce)?;
        let mut blk = [0u8; BLOCK];
        self.rng.fill(&mut blk)?; // random padding

        let mut body = [0u8; 72];
        body[..8].copy_from_slice(&generation.to_le_bytes());
        body[8..16].copy_from_slice(&head.id.to_le_bytes());
        body[16..32].copy_from_slice(&head.tag);
        body[32..64].copy_from_slice(merkle_root);
        body[64..72].copy_from_slice(&total_blocks.to_le_bytes());
        let a = crypto::aad(AAD_ROOT, slot);
        let tag = crypto::seal(&self.root_key, &nonce, a.as_slice(), &mut body)?;

        blk[..NONCE].copy_from_slice(&nonce);
        blk[NONCE..NONCE + 72].copy_from_slice(&body);
        blk[NONCE + 72..NONCE + 72 + TAG].copy_from_slice(&tag);
        self.dev.write_block(1 + slot, &blk)?;
        self.dev.flush()
    }

    /// Return the newest valid root record (generation, head of the metadata chain).
    /// `Error::Auth` if neither slot is valid.
    pub fn load_root(&mut self) -> Result<(u64, ChunkRef)> {
        let (g, r, _, _) = self.load_root_with_merkle()?;
        Ok((g, r))
    }

    /// Return `(generation, head, merkle_root, expected_total_blocks)` for the newest valid root record.
    pub fn load_root_with_merkle(&mut self) -> Result<(u64, ChunkRef, [u8; 32], u64)> {
        let mut best: Option<(u64, ChunkRef, [u8; 32], u64)> = None;
        for slot in 0..2u64 {
            let mut blk = [0u8; BLOCK];
            self.dev.read_block(1 + slot, &mut blk)?;
            let mut nonce = [0u8; NONCE];
            nonce.copy_from_slice(&blk[..NONCE]);
            let mut body = [0u8; 72];
            body.copy_from_slice(&blk[NONCE..NONCE + 72]);
            let mut tag = [0u8; TAG];
            tag.copy_from_slice(&blk[NONCE + 72..NONCE + 72 + TAG]);

            let a = crypto::aad(AAD_ROOT, slot);
            if crypto::open(&self.root_key, &nonce, a.as_slice(), &mut body, &tag).is_err() {
                continue;
            }
            let mut g = [0u8; 8];
            g.copy_from_slice(&body[..8]);
            let mut i = [0u8; 8];
            i.copy_from_slice(&body[8..16]);
            let mut t = [0u8; TAG];
            t.copy_from_slice(&body[16..32]);
            let mut mr = [0u8; 32];
            mr.copy_from_slice(&body[32..64]);
            let mut tb = [0u8; 8];
            tb.copy_from_slice(&body[64..72]);
            let generation = u64::from_le_bytes(g);
            let total_blocks = u64::from_le_bytes(tb);
            let r = ChunkRef { id: u64::from_le_bytes(i), tag: t };
            if best.as_ref().map_or(true, |(bg, _, _, _)| generation > *bg) {
                best = Some((generation, r, mr, total_blocks));
            }
        }
        best.ok_or(Error::Auth)
    }

    /// Configure the duress credential (`DURESS_SLOT`) with an explicit `DuressMode` (`CryptoErase`
    /// or `OpenDecoy` pointing at `decoy_pass_opt` decoy VMK) while verifying `current` (H-7).
    pub fn set_duress_credential(
        &mut self,
        current: &[u8],
        duress: &[u8],
        decoy_vmk: Option<&Key32>,
        mode: DuressMode,
        kdf: KdfParams,
    ) -> Result<()> {
        let mut blk = [0u8; BLOCK];
        self.dev.read_block(0, &mut blk)?;
        let (vmk, used) = header::unlock(&blk, current, &kdf)?;
        if used == header::DURESS_SLOT {
            return Err(Error::Auth);
        }
        let target_key = match mode {
            DuressMode::CryptoErase => &vmk,
            DuressMode::OpenDecoy => decoy_vmk.ok_or(Error::BadArg)?,
        };
        header::put_duress_slot_mode(&mut blk, &mut self.rng, duress, &kdf, target_key, mode)?;
        self.dev.write_block(0, &blk)?;
        self.dev.flush()
    }

    /// Full cryptographic device erase + optional hardware TRIM / SANITIZE (H-11).
    /// Wipes header block 0 and all Key Table blocks with CSPRNG bytes, flushes, then calls
    /// `BlockDev::trim_range` and `BlockDev::sanitize` returning `(dev, hw_sanitize_executed)`.
    pub fn crypto_erase_device(mut self) -> Result<(D, bool)> {
        let mut junk = [0u8; BLOCK];
        self.rng.fill(&mut junk)?;
        self.dev.write_block(0, &junk)?;
        for lba in 1..RESERVED + self.layout.kt_blocks {
            self.rng.fill(&mut junk)?;
            self.dev.write_block(lba, &junk)?;
        }
        junk.zeroize();
        self.dev.flush()?;
        let trimmed = self.dev.trim_range(0, self.layout.total)?;
        let sanitized = self.dev.sanitize()?;
        let _ = self.dev.flush();
        Ok((self.dev, trimmed || sanitized))
    }

    // ---- passphrases and panic -------------------------------------------------------------

    /// Add or replace a passphrase in header slot `slot` (0..7). You must give a CURRENT passphrase:
    /// the volume key is not kept in RAM, so it is re-derived for this one moment.
    pub fn set_passphrase(
        &mut self,
        slot: usize,
        current: &[u8],
        new_pass: &[u8],
        kdf: KdfParams,
    ) -> Result<()> {
        if slot >= header::DURESS_SLOT {
            return Err(Error::BadArg); // the last slot is reserved for the duress passphrase
        }
        self.put_header_slot(slot, current, new_pass, kdf)
    }

    /// Duress passphrase: typing it at unlock destroys the header and then behaves like a wrong
    /// passphrase (like the "nuke password" idea in Kali Linux). It only helps against someone
    /// watching you type on the device itself: an offline copy of the card has no such wipe.
    pub fn set_duress_passphrase(
        &mut self,
        current: &[u8],
        duress: &[u8],
        kdf: KdfParams,
    ) -> Result<()> {
        self.put_header_slot(header::DURESS_SLOT, current, duress, kdf)
    }

    fn put_header_slot(
        &mut self,
        slot: usize,
        current: &[u8],
        new_pass: &[u8],
        kdf: KdfParams,
    ) -> Result<()> {
        let mut blk = [0u8; BLOCK];
        self.dev.read_block(0, &mut blk)?;
        let (vmk, used) = header::unlock(&blk, current, &kdf)?;
        if used == header::DURESS_SLOT {
            return Err(Error::Auth); // the duress passphrase is not a login
        }
        header::put_slot(&mut blk, &mut self.rng, new_pass, &kdf, slot, &vmk)?;
        self.dev.write_block(0, &blk)?;
        self.dev.flush()
    }

    /// Make one passphrase slot unusable.
    pub fn wipe_slot(&mut self, slot: usize) -> Result<()> {
        let mut blk = [0u8; BLOCK];
        self.dev.read_block(0, &mut blk)?;
        header::wipe_slot(&mut blk, &mut self.rng, slot)?;
        self.dev.write_block(0, &blk)?;
        self.dev.flush()
    }

    /// Emergency stop. Overwrites the header (salt + every passphrase slot). Without it the
    /// volume key can never be derived again, so the whole volume is unreadable, instantly.
    /// Keys held in RAM are wiped when the Store is dropped.
    /// On flash the controller may keep an old copy of the header: best effort there.
    pub fn panic_wipe(mut self) -> Result<D> {
        let mut junk = [0u8; BLOCK];
        self.rng.fill(&mut junk)?;
        self.dev.write_block(0, &junk)?;
        self.dev.flush()?;
        Ok(self.dev)
    }

    // ---- internals -------------------------------------------------------------------------

    /// Replace a chunk's key without touching its data (used by the free-space scrub).
    pub fn rekey_chunk(&mut self, id: u64) -> Result<()> {
        self.check(id)?;
        let k = self.new_chunk_key(id)?;
        self.kt_set(id, k)
    }

    /// Keyed hash of (parent directory, name). Names are looked up by this hash in RAM, so no name
    /// has to be kept as a lookup key. Different for every volume.
    pub fn name_hash(&self, parent: u64, name: &str) -> u128 {
        let mut h = blake3::Hasher::new_keyed(&self.name_key.0);
        h.update(&parent.to_le_bytes());
        h.update(name.as_bytes());
        let out = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&out.as_bytes()[..16]);
        u128::from_le_bytes(b)
    }

    /// Hand the device back WITHOUT writing anything (used after tamper detection). Keys are wiped.
    pub fn abandon(self) -> D {
        self.dev
    }

    pub(crate) fn read_raw_data_block(&mut self, id: u64, out: &mut [u8; BLOCK]) -> Result<()> {
        self.check(id)?;
        self.dev.read_block(self.layout.data_lba(id), out)
    }

    /// Write random CSPRNG noise into an unallocated chunk slot and mark its stripe parity dirty (H-5).
    pub(crate) fn write_padding_block(&mut self, id: u64) -> Result<()> {
        self.check(id)?;
        let mut junk = [0u8; BLOCK];
        self.rng.fill(&mut junk)?;
        self.dev.write_block(self.layout.data_lba(id), &junk)?;
        self.mark_chunk_dirty(id);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn dev_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    #[cfg(test)]
    pub(crate) fn data_lba_of(&self, id: u64) -> u64 {
        self.layout.data_lba(id)
    }

    #[cfg(test)]
    pub(crate) fn parity_lba_of(&self, idx: u64) -> u64 {
        self.layout.parity_lba(idx)
    }

    /// A fresh single-use chunk key: random bytes mixed with a volume secret, the chunk id and a
    /// counter ("hedged"), so keys stay secret and distinct even with a weak random generator.
    fn new_chunk_key(&mut self, id: u64) -> Result<Key32> {
        let mut extra = [0u8; 16];
        extra[..8].copy_from_slice(&id.to_le_bytes());
        extra[8..].copy_from_slice(&self.key_counter.to_le_bytes());
        self.key_counter = self.key_counter.wrapping_add(1);
        crypto::hedged_key(&mut self.rng, &self.hedge_key, b"kashfs v1 chunk key", &extra)
    }

    fn check(&self, id: u64) -> Result<()> {
        if id >= self.layout.chunks {
            Err(Error::OutOfRange)
        } else {
            Ok(())
        }
    }

    fn flush_dirty(&mut self) -> Result<()> {
        let dirty: Vec<u64> = self
            .cache
            .iter()
            .filter(|(_, b)| b.dirty)
            .map(|(i, _)| *i)
            .collect();
        for idx in dirty {
            let mut slots = match self.cache.get(&idx) {
                Some(b) => b.slots.clone(),
                None => continue,
            };
            let r = self.write_kt_block(idx, &slots);
            slots.zeroize();
            r?;
            if let Some(b) = self.cache.get_mut(&idx) {
                b.dirty = false;
            }
        }
        Ok(())
    }

    fn write_kt_block(&mut self, idx: u64, slots: &[[u8; 32]]) -> Result<()> {
        if slots.len() != KT_SLOTS {
            return Err(Error::BadArg);
        }
        let mut out = [0u8; BLOCK];
        self.rng.fill(&mut out)?; // random padding: the block looks random end to end
        for u in 0..KT_UNITS {
            let mut nonce = [0u8; NONCE];
            self.rng.fill(&mut nonce)?;
            let mut plain = [0u8; UNIT_KEYS_LEN];
            for (i, k) in slots[u * KEYS_PER_UNIT..(u + 1) * KEYS_PER_UNIT].iter().enumerate() {
                plain[i * 32..(i + 1) * 32].copy_from_slice(k);
            }
            let a = crypto::aad(AAD_KT, idx * KT_UNITS as u64 + u as u64);
            let tag = match crypto::seal(&self.kt_key, &nonce, a.as_slice(), &mut plain) {
                Ok(t) => t,
                Err(e) => {
                    plain.zeroize();
                    return Err(e);
                }
            };
            let b = u * UNIT;
            out[b..b + NONCE].copy_from_slice(&nonce);
            out[b + NONCE..b + NONCE + UNIT_KEYS_LEN].copy_from_slice(&plain);
            out[b + NONCE + UNIT_KEYS_LEN..b + NONCE + UNIT_KEYS_LEN + TAG].copy_from_slice(&tag);
        }
        self.dev.write_block(self.layout.kt_lba(idx), &out)
    }

    fn kt_load(&mut self, idx: u64) -> Result<()> {
        if self.cache.contains_key(&idx) {
            return Ok(());
        }
        if idx >= self.layout.kt_blocks {
            return Err(Error::OutOfRange);
        }
        // Bounded cache: when full, write back what changed and start over.
        if self.cache.len() >= self.opts.cache_blocks.max(1) {
            self.flush_dirty()?;
            self.cache.clear();
        }
        let mut raw = [0u8; BLOCK];
        self.dev.read_block(self.layout.kt_lba(idx), &mut raw)?;
        let mut slots: Vec<[u8; 32]> = Vec::with_capacity(KT_SLOTS);
        for u in 0..KT_UNITS {
            let b = u * UNIT;
            let mut nonce = [0u8; NONCE];
            nonce.copy_from_slice(&raw[b..b + NONCE]);
            let mut plain = [0u8; UNIT_KEYS_LEN];
            plain.copy_from_slice(&raw[b + NONCE..b + NONCE + UNIT_KEYS_LEN]);
            let mut tag = [0u8; TAG];
            tag.copy_from_slice(&raw[b + NONCE + UNIT_KEYS_LEN..b + NONCE + UNIT_KEYS_LEN + TAG]);

            let a = crypto::aad(AAD_KT, idx * KT_UNITS as u64 + u as u64);
            if let Err(e) = crypto::open(&self.kt_key, &nonce, a.as_slice(), &mut plain, &tag) {
                plain.zeroize();
                slots.zeroize();
                return Err(e);
            }
            for i in 0..KEYS_PER_UNIT {
                let mut k = [0u8; 32];
                k.copy_from_slice(&plain[i * 32..(i + 1) * 32]);
                slots.push(k);
                k.zeroize();
            }
            plain.zeroize();
        }
        self.cache.insert(idx, KtBlock { slots, dirty: false });
        Ok(())
    }

    fn kt_get(&mut self, id: u64) -> Result<Key32> {
        let idx = id / KT_SLOTS as u64;
        let slot = (id % KT_SLOTS as u64) as usize;
        self.kt_load(idx)?;
        let b = self.cache.get(&idx).ok_or(Error::BadArg)?;
        Ok(Key32(b.slots[slot]))
    }

    fn kt_set(&mut self, id: u64, key: Key32) -> Result<()> {
        let idx = id / KT_SLOTS as u64;
        let slot = (id % KT_SLOTS as u64) as usize;
        self.kt_load(idx)?;
        let b = self.cache.get_mut(&idx).ok_or(Error::BadArg)?;
        b.slots[slot] = key.0;
        b.dirty = true;
        Ok(())
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;
    use crate::crypto::{CheckedRng, OsRng};
    use crate::parallel::Threads;

    const PASS: &[u8] = b"correct horse battery staple";
    const KDF: KdfParams = KdfParams::TEST;

    fn fresh() -> Store<MemDev, OsRng> {
        Store::format(MemDev::new(256), OsRng, PASS, KDF, true).unwrap()
    }

    fn page(fill: u8) -> [u8; BLOCK] {
        [fill; BLOCK]
    }

    /// A device two Stores can share, so a test can look at the disk after a wipe.
    struct Shared(std::rc::Rc<std::cell::RefCell<MemDev>>);

    impl BlockDev for Shared {
        fn num_blocks(&self) -> u64 {
            self.0.borrow().num_blocks()
        }
        fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
            self.0.borrow_mut().read_block(lba, buf)
        }
        fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
            self.0.borrow_mut().write_block(lba, buf)
        }
        fn flush(&mut self) -> Result<()> {
            self.0.borrow_mut().flush()
        }
    }

    /// A badly broken random generator: the same bytes every time.
    struct PatternRng(u8);

    impl Rng for PatternRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for (i, b) in out.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(self.0);
            }
            Ok(())
        }
    }

    /// A stuck generator: only zeros.
    struct ZeroRng;

    impl Rng for ZeroRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for b in out.iter_mut() {
                *b = 0;
            }
            Ok(())
        }
    }

    #[test]
    fn layout_adds_up() {
        for total in (RESERVED + 2)..5000u64 {
            let l = Layout::for_device(total).unwrap();
            assert_eq!(RESERVED + l.kt_blocks + l.chunks, total);
            assert!(l.chunks >= 1);
            assert!(l.chunks <= l.kt_blocks * KT_SLOTS as u64);
        }
    }

    #[test]
    fn roundtrip() {
        let mut s = fresh();
        let r = s.write_chunk(5, &page(0xAB)).unwrap();
        let mut out = [0u8; BLOCK];
        s.read_chunk(&r, &mut out).unwrap();
        assert_eq!(out, page(0xAB));
    }

    #[test]
    fn disk_never_holds_plaintext() {
        let mut s = fresh();
        s.write_chunk(1, &page(0x42)).unwrap();
        let dev = s.into_device().unwrap();
        // 64 identical bytes in a row would be a leak. In random data it never happens.
        assert!(!dev.raw().windows(64).any(|w| w.iter().all(|&b| b == 0x42)));
    }

    #[test]
    fn wrong_passphrase_fails() {
        let s = fresh();
        let dev = s.into_device().unwrap();
        assert!(matches!(Store::open(dev, OsRng, b"wrong", KDF), Err(Error::Auth)));
    }

    #[test]
    fn survives_reopen() {
        let mut s = fresh();
        let r = s.write_chunk(7, &page(0x11)).unwrap();
        let dev = s.into_device().unwrap();
        let mut s2 = Store::open(dev, OsRng, PASS, KDF).unwrap();
        let mut out = [0u8; BLOCK];
        s2.read_chunk(&r, &mut out).unwrap();
        assert_eq!(out, page(0x11));
    }

    #[test]
    fn shredded_chunk_is_gone_even_with_the_passphrase() {
        let mut s = fresh();
        let r = s.write_chunk(3, &page(0x77)).unwrap();
        s.sync().unwrap();
        let old_key = s.kt_get(3).unwrap();

        s.shred_chunk(3).unwrap();

        // 1. A normal read fails and leaks nothing.
        let mut out = [0u8; BLOCK];
        assert_eq!(s.read_chunk(&r, &mut out), Err(Error::Auth));
        assert_eq!(out, [0u8; BLOCK]);
        // 2. The Key Table now holds a different key.
        assert_ne!(s.kt_get(3).unwrap().0, old_key.0);
        // 3. Even the OLD key cannot open what is on the disk now.
        let mut raw = [0u8; BLOCK];
        s.dev.read_block(s.layout.data_lba(3), &mut raw).unwrap();
        assert!(open_chunk(false, &old_key, 3, &mut raw, &r.tag).is_err());
        // 4. Same result after a full reopen with the correct passphrase.
        let dev = s.into_device().unwrap();
        let mut s2 = Store::open(dev, OsRng, PASS, KDF).unwrap();
        assert_eq!(s2.read_chunk(&r, &mut out), Err(Error::Auth));
    }

    #[test]
    fn tampering_is_detected() {
        let mut s = fresh();
        let r = s.write_chunk(2, &page(0x55)).unwrap();
        let lba = s.layout.data_lba(2);
        let mut raw = [0u8; BLOCK];
        s.dev.read_block(lba, &mut raw).unwrap();
        raw[100] ^= 1;
        s.dev.write_block(lba, &raw).unwrap();
        let mut out = [0u8; BLOCK];
        assert_eq!(s.read_chunk(&r, &mut out), Err(Error::Auth));
    }

    #[test]
    fn second_passphrase_and_slot_wipe() {
        let mut s = fresh();
        let r = s.write_chunk(0, &page(0x99)).unwrap();
        s.set_passphrase(1, PASS, b"second", KDF).unwrap();
        s.wipe_slot(0).unwrap();
        let dev = s.into_device().unwrap();
        assert!(matches!(Store::open(dev.clone(), OsRng, PASS, KDF), Err(Error::Auth)));
        let mut s2 = Store::open(dev, OsRng, b"second", KDF).unwrap();
        let mut out = [0u8; BLOCK];
        s2.read_chunk(&r, &mut out).unwrap();
        assert_eq!(out, page(0x99));
    }

    #[test]
    fn panic_wipe_kills_the_volume() {
        let mut s = fresh();
        s.write_chunk(0, &page(1)).unwrap();
        let dev = s.panic_wipe().unwrap();
        assert!(matches!(Store::open(dev, OsRng, PASS, KDF), Err(Error::Auth)));
    }

    #[test]
    fn bounds_are_checked() {
        let mut s = fresh();
        let n = s.layout().chunks;
        assert_eq!(s.write_chunk(n, &page(0)), Err(Error::OutOfRange));
    }

    #[test]
    fn root_records_alternate_and_survive_a_torn_write() {
        let mut s = fresh();
        let r1 = ChunkRef { id: 1, tag: [1u8; TAG] };
        let r2 = ChunkRef { id: 2, tag: [2u8; TAG] };
        assert_eq!(s.load_root(), Err(Error::Auth));
        s.commit_root(1, &r1).unwrap();
        s.commit_root(2, &r2).unwrap();
        assert_eq!(s.load_root().unwrap(), (2, r2));
        // Tear the newest record (generation 2 lives in slot 0 = block 1): the older one wins.
        let junk = [0xAAu8; BLOCK];
        s.dev.write_block(1, &junk).unwrap();
        assert_eq!(s.load_root().unwrap(), (1, r1));
    }

    #[test]
    fn parallel_batches_roundtrip() {
        let mut s = fresh();
        s.set_options(Options::new().pool(Arc::new(Threads(4))));
        let pages: Vec<[u8; BLOCK]> = (0..20u8).map(|i| [i; BLOCK]).collect();
        let items: Vec<(u64, &[u8; BLOCK])> = pages
            .iter()
            .enumerate()
            .map(|(i, p)| (i as u64 + 10, p))
            .collect();
        let refs = s.write_chunks(&items).unwrap();
        s.sync().unwrap();
        let back = s.read_chunks(&refs).unwrap();
        assert_eq!(back, pages);

        // Corrupt beyond RS parity capacity in stripe (data + both parity blocks): whole batch fails.
        let cfg = s.layout.parity.unwrap();
        let stripe = refs[7].id / cfg.data_shards as u64;
        for blk_lba in [
            s.layout.data_lba(refs[7].id),
            s.layout.parity_lba(stripe * cfg.parity_shards as u64),
            s.layout.parity_lba(stripe * cfg.parity_shards as u64 + 1),
        ] {
            let mut raw = [0u8; BLOCK];
            s.dev.read_block(blk_lba, &mut raw).unwrap();
            raw[5] ^= 0x80;
            s.dev.write_block(blk_lba, &raw).unwrap();
        }
        assert_eq!(s.read_chunks(&refs).map(|v| v.len()), Err(Error::Auth));
    }

    #[test]
    fn a_torn_key_table_write_leaves_every_unit_old_or_new() {
        let mut s = fresh();
        let r0 = s.write_chunk(0, &page(0x61)).unwrap(); // slot 0  -> unit 0
        let r60 = s.write_chunk(60, &page(0x62)).unwrap(); // slot 60 -> unit 4 (14 keys per unit)
        s.sync().unwrap();
        let lba = s.layout.kt_lba(0);
        let mut old_block = [0u8; BLOCK];
        s.dev.read_block(lba, &mut old_block).unwrap();

        // Replace the key in unit 0 and in unit 4, and write the new block.
        s.rekey_chunk(0).unwrap();
        s.rekey_chunk(60).unwrap();
        s.sync().unwrap();
        let mut new_block = [0u8; BLOCK];
        s.dev.read_block(lba, &mut new_block).unwrap();

        // Power cut: only the first 3 sectors of the new block arrived.
        let mut torn = old_block;
        torn[..3 * UNIT].copy_from_slice(&new_block[..3 * UNIT]);
        s.dev.write_block(lba, &torn).unwrap();
        let dev = s.into_device().unwrap();

        // The mixed block still loads (no authentication error). Unit 0 is NEW: chunk 0 is gone.
        // Unit 4 is still OLD: chunk 60 can still be read.
        let mut s2 = Store::open(dev, OsRng, PASS, KDF).unwrap();
        let mut out = [0u8; BLOCK];
        assert_eq!(s2.read_chunk(&r0, &mut out), Err(Error::Auth));
        s2.read_chunk(&r60, &mut out).unwrap();
        assert_eq!(out, page(0x62));
    }

    #[test]
    fn small_cache_still_correct() {
        let mut s = Store::format(MemDev::new(600), OsRng, PASS, KDF, false).unwrap();
        s.set_options(Options::new().cache_blocks(1));
        let ids = [0u64, 130, 260, 390];
        let refs: Vec<ChunkRef> = ids
            .iter()
            .map(|&id| s.write_chunk(id, &page(id as u8)).unwrap())
            .collect();
        for (r, &id) in refs.iter().zip(ids.iter()) {
            let mut out = [0u8; BLOCK];
            s.read_chunk(r, &mut out).unwrap();
            assert_eq!(out, page(id as u8));
        }
    }

    #[test]
    fn duress_passphrase_wipes_the_header_and_looks_like_a_wrong_passphrase() {
        let mem = std::rc::Rc::new(std::cell::RefCell::new(MemDev::new(256)));
        let mut s = Store::format(Shared(mem.clone()), OsRng, PASS, KDF, false).unwrap();
        s.set_duress_passphrase(PASS, b"help me", KDF).unwrap();
        s.sync().unwrap();
        drop(s);
        // The duress passphrase fails like any wrong passphrase ...
        assert!(matches!(
            Store::open(Shared(mem.clone()), OsRng, b"help me", KDF),
            Err(Error::Auth)
        ));
        // ... but it destroyed the header: the real passphrase no longer works either.
        assert!(matches!(
            Store::open(Shared(mem.clone()), OsRng, PASS, KDF),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn normal_passphrases_cannot_use_the_duress_slot() {
        let mut s = fresh();
        assert_eq!(
            s.set_passphrase(header::DURESS_SLOT, PASS, b"x", KDF),
            Err(Error::BadArg)
        );
    }

    #[test]
    fn changing_a_passphrase_needs_the_current_one() {
        let mut s = fresh();
        assert_eq!(
            s.set_passphrase(1, b"not the passphrase", b"new", KDF),
            Err(Error::Auth)
        );
        s.set_passphrase(1, PASS, b"new", KDF).unwrap();
    }

    #[test]
    fn hedged_keys_survive_a_weak_random_generator() {
        // The "random" bytes are identical every time; only the passphrase differs.
        let a = Store::format(MemDev::new(64), PatternRng(7), b"pass one", KDF, false).unwrap();
        let b = Store::format(MemDev::new(64), PatternRng(7), b"pass two", KDF, false).unwrap();
        assert_ne!(a.kt_key.0, b.kt_key.0);
        // Even then, two writes of the same chunk get different keys.
        let mut s = a;
        s.write_chunk(5, &page(1)).unwrap();
        let k1 = s.kt_get(5).unwrap();
        s.write_chunk(5, &page(2)).unwrap();
        let k2 = s.kt_get(5).unwrap();
        assert_ne!(k1.0, k2.0);
    }

    #[test]
    fn broken_random_generators_are_refused() {
        assert!(matches!(
            Store::format(MemDev::new(64), CheckedRng::new(ZeroRng), PASS, KDF, false),
            Err(Error::Rng)
        ));
        // One that repeats itself is caught on its second call.
        assert!(matches!(
            Store::format(MemDev::new(64), CheckedRng::new(PatternRng(1)), PASS, KDF, false),
            Err(Error::Rng)
        ));
        // A healthy one passes.
        assert!(Store::format(MemDev::new(64), CheckedRng::new(OsRng), PASS, KDF, false).is_ok());
    }

    #[test]
    fn batches_with_gaps_and_odd_order_roundtrip() {
        let mut s = fresh();
        let pages: Vec<[u8; BLOCK]> = (0..5u8).map(|i| [i + 1; BLOCK]).collect();
        let ids = [10u64, 11, 12, 20, 21]; // runs 10..12 and 20..21: two multi-block writes
        let items: Vec<(u64, &[u8; BLOCK])> = ids.iter().copied().zip(pages.iter()).collect();
        let refs = s.write_chunks(&items).unwrap();
        s.sync().unwrap();
        assert_eq!(s.read_chunks(&refs).unwrap(), pages);
        // Reversed order: every run has length one.
        let rev: Vec<ChunkRef> = refs.iter().rev().copied().collect();
        let want: Vec<[u8; BLOCK]> = pages.iter().rev().copied().collect();
        assert_eq!(s.read_chunks(&rev).unwrap(), want);
    }

    #[test]
    fn erase_without_overwrite_still_kills_the_key() {
        let mut s = fresh();
        s.set_options(Options::new().overwrite_on_erase(false));
        let r = s.write_chunk(6, &page(0x21)).unwrap();
        let lba = s.layout.data_lba(6);
        let mut before = [0u8; BLOCK];
        s.dev.read_block(lba, &mut before).unwrap();
        s.shred_chunk(6).unwrap();
        let mut after = [0u8; BLOCK];
        s.dev.read_block(lba, &mut after).unwrap();
        assert_eq!(before, after); // the ciphertext was left alone ...
        let mut out = [0u8; BLOCK];
        assert_eq!(s.read_chunk(&r, &mut out), Err(Error::Auth)); // ... but nothing can open it
    }

    #[test]
    fn rekey_makes_a_stale_chunk_unreadable() {
        let mut s = fresh();
        let r = s.write_chunk(9, &page(0x44)).unwrap();
        s.rekey_chunk(9).unwrap();
        let mut out = [0u8; BLOCK];
        assert_eq!(s.read_chunk(&r, &mut out), Err(Error::Auth));
    }

    #[test]
    fn name_hash_is_keyed_and_stable() {
        let a = fresh();
        let b = fresh();
        assert_eq!(a.name_hash(1, "diary.txt"), a.name_hash(1, "diary.txt"));
        assert_ne!(a.name_hash(1, "diary.txt"), a.name_hash(2, "diary.txt"));
        assert_ne!(a.name_hash(1, "diary.txt"), b.name_hash(1, "diary.txt")); // other volume key
    }

    #[cfg(feature = "cascade")]
    #[test]
    fn double_encryption_roundtrip() {
        let mut s = fresh();
        s.set_options(Options::new().cascade(true));
        let r = s.write_chunk(4, &page(0x33)).unwrap();
        let mut out = [0u8; BLOCK];
        s.read_chunk(&r, &mut out).unwrap();
        assert_eq!(out, page(0x33));
        // Reading the same chunk WITHOUT the inner layer gives something else.
        s.set_options(Options::new().cascade(false));
        s.read_chunk(&r, &mut out).unwrap();
        assert_ne!(out, page(0x33));
    }

    #[test]
    fn h1_parity_repairs_1_and_2_corrupted_blocks_and_fails_beyond_capacity() {
        let mut s = fresh();
        assert_eq!(s.layout().parity, Some(ParityConfig::MULTI_EIGHTH));
        let r0 = s.write_chunk(0, &page(0xA1)).unwrap();
        let r5 = s.write_chunk(5, &page(0xB2)).unwrap();
        s.sync().unwrap();

        // Corrupt 1 data chunk (chunk 0).
        let lba0 = s.layout.data_lba(0);
        let mut b = [0u8; BLOCK];
        s.dev.read_block(lba0, &mut b).unwrap();
        b[123] ^= 0xFF;
        s.dev.write_block(lba0, &b).unwrap();

        let mut out = [0u8; BLOCK];
        let res1 = s.read_chunk(&r0, &mut out);
        assert!(res1.is_ok());
        assert_eq!(out, page(0xA1));

        // Corrupt 2 blocks simultaneously in stripe 0 (chunk 0 and chunk 5).
        for (lba, off) in [(s.layout.data_lba(0), 77), (s.layout.data_lba(5), 200)] {
            s.dev.read_block(lba, &mut b).unwrap();
            b[off] ^= 0x55;
            s.dev.write_block(lba, &b).unwrap();
        }
        assert!(s.read_chunk(&r0, &mut out).is_ok());
        assert_eq!(out, page(0xA1));
        assert!(s.read_chunk(&r5, &mut out).is_ok());
        assert_eq!(out, page(0xB2));

        // Corrupt 3 blocks in stripe 0 (> parity capacity = 2) across distinct offsets/bytes:
        // must fail cleanly with zero plaintext leakage.
        for (lba, off, xor_delta) in [
            (s.layout.data_lba(0), 99usize, 0x33u8),
            (s.layout.data_lba(5), 211usize, 0x77u8),
            (s.layout.parity_lba(0), 405usize, 0xAAu8),
        ] {
            s.dev.read_block(lba, &mut b).unwrap();
            b[off] ^= xor_delta;
            s.dev.write_block(lba, &b).unwrap();
        }
        assert_eq!(s.read_chunk(&r0, &mut out), Err(Error::Auth));
        assert_eq!(out, [0u8; BLOCK]);
    }

    #[test]
    fn h11_crypto_erase_wipes_keys_and_invokes_trim_sanitize() {
        struct TrimTrackingDev {
            inner: MemDev,
            trimmed: std::rc::Rc<std::cell::Cell<bool>>,
            sanitized: std::rc::Rc<std::cell::Cell<bool>>,
        }
        impl BlockDev for TrimTrackingDev {
            fn num_blocks(&self) -> u64 { self.inner.num_blocks() }
            fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
                self.inner.read_block(lba, buf)
            }
            fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
                self.inner.write_block(lba, buf)
            }
            fn flush(&mut self) -> Result<()> { self.inner.flush() }
            fn trim_range(&mut self, _lba: u64, _len: u64) -> Result<bool> {
                self.trimmed.set(true);
                Ok(true)
            }
            fn sanitize(&mut self) -> Result<bool> {
                self.sanitized.set(true);
                Ok(true)
            }
        }
        let trimmed = std::rc::Rc::new(std::cell::Cell::new(false));
        let sanitized = std::rc::Rc::new(std::cell::Cell::new(false));
        let dev = TrimTrackingDev {
            inner: MemDev::new(128),
            trimmed: trimmed.clone(),
            sanitized: sanitized.clone(),
        };
        let mut s = Store::format(dev, OsRng, PASS, KDF, false).unwrap();
        s.write_chunk(1, &[0xDEu8; BLOCK]).unwrap();
        s.sync().unwrap();
        let (dev_back, hw_done) = s.crypto_erase_device().unwrap();
        assert!(hw_done);
        assert!(trimmed.get());
        assert!(sanitized.get());
        assert!(matches!(Store::open(dev_back.inner, OsRng, PASS, KDF), Err(Error::Auth)));
    }
}
