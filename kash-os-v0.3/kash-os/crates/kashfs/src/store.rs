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

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::blockdev::BlockDev;
use crate::crypto::{self, KdfParams, Key32, Rng, NONCE, TAG};
use crate::header;
use crate::parallel::{Job, Pool, Serial};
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

/// Tuning knobs. None of these are stored on disk.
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
}

impl Options {
    pub fn new() -> Self {
        Options {
            cascade: false,
            cache_blocks: 1024,
            pool: Arc::new(Serial),
            overwrite_on_erase: true,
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
    pub chunks: u64,
}

impl Layout {
    pub fn for_device(total: u64) -> Result<Self> {
        if total < RESERVED + 2 {
            return Err(Error::BadArg);
        }
        let rest = total - RESERVED;
        let kt_blocks = (rest + KT_SLOTS as u64) / (KT_SLOTS as u64 + 1);
        Ok(Layout { total, kt_blocks, chunks: rest - kt_blocks })
    }

    fn kt_lba(&self, idx: u64) -> u64 {
        RESERVED + idx
    }

    fn data_lba(&self, id: u64) -> u64 {
        RESERVED + self.kt_blocks + id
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
}

impl<D: BlockDev, R: Rng> Store<D, R> {
    /// Create a new volume. `fill_random = true` fills all chunk space with random bytes so used
    /// and unused space look identical (slow on big disks, but needed for hiding).
    pub fn format(
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        fill_random: bool,
    ) -> Result<Self> {
        Self::format_with_duress(dev, rng, pass, None, kdf, fill_random)
    }

    /// Create a new volume and optionally enroll reserved duress Slot 7 using the same `vmk`
    /// without re-unlocking the header.
    pub fn format_with_duress(
        mut dev: D,
        mut rng: R,
        pass: &[u8],
        duress: Option<&[u8]>,
        kdf: KdfParams,
        fill_random: bool,
    ) -> Result<Self> {
        let layout = Layout::for_device(dev.num_blocks())?;
        // Hedged volume key: random bytes mixed with the passphrase-derived key, so even a weak
        // random generator cannot reveal it to someone who does not know the passphrase.
        let mut hdr = header::random_block(&mut rng)?;
        let kek = header::kek_for(&hdr, pass, &kdf)?;
        let vmk = crypto::hedged_key(&mut rng, &kek, b"kashfs v1 volume key", &[])?;
        header::put_slot_kek(&mut hdr, &mut rng, &kek, 0, &vmk)?;
        if let Some(dpass) = duress {
            if !dpass.is_empty() && dpass != pass {
                header::put_slot(&mut hdr, &mut rng, dpass, &kdf, header::DURESS_SLOT, &vmk)?;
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
            opts: Options::new(),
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
            for id in 0..layout.chunks {
                s.rng.fill(&mut junk)?;
                s.dev.write_block(layout.data_lba(id), &junk)?;
            }
        }
        s.dev.flush()?;
        Ok(s)
    }

    /// Unlock an existing volume. Wrong passphrase and "not a volume" both give `Error::Auth`.
    pub fn open(mut dev: D, mut rng: R, pass: &[u8], kdf: KdfParams) -> Result<Self> {
        let layout = Layout::for_device(dev.num_blocks())?;
        let mut hdr = [0u8; BLOCK];
        dev.read_block(0, &mut hdr)?;
        let (vmk, slot) = header::unlock(&hdr, pass, &kdf)?;
        if slot == header::DURESS_SLOT {
            // Duress passphrase: destroy the header, then look exactly like a wrong passphrase.
            let mut junk = [0u8; BLOCK];
            rng.fill(&mut junk)?;
            dev.write_block(0, &junk)?;
            dev.flush()?;
            return Err(Error::Auth);
        }
        let kt_key = crypto::subkey(&vmk, CTX_KT);
        let root_key = crypto::subkey(&vmk, CTX_ROOT);
        let hedge_key = crypto::subkey(&vmk, CTX_HEDGE);
        let name_key = crypto::subkey(&vmk, CTX_NAME);
        Ok(Store {
            dev,
            rng,
            layout,
            kt_key,
            root_key,
            hedge_key,
            name_key,
            key_counter: 0,
            cache: BTreeMap::new(),
            opts: Options::new(),
        })
    }

    pub fn set_options(&mut self, opts: Options) {
        self.opts = opts;
    }

    pub fn layout(&self) -> Layout {
        self.layout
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
        Ok(ChunkRef { id, tag })
    }

    /// Read, verify and decrypt a chunk. On any failure `out` is wiped and `Error::Auth` is
    /// returned (wrong key, flipped bit, wrong tag, or chunk was erased: indistinguishable).
    pub fn read_chunk(&mut self, r: &ChunkRef, out: &mut [u8; BLOCK]) -> Result<()> {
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
            refs.push(ChunkRef { id: j.id, tag: j.tag });
        }
        Ok(refs)
    }

    /// Read many chunks: device reads in order, verify + decrypt on the pool. If any chunk fails
    /// the whole call fails and nothing is returned.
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
        for j in jobs.iter() {
            if !j.ok {
                out.zeroize();
                return Err(Error::Auth);
            }
            out.push(j.buf);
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
        }
        Ok(())
    }

    /// Erase and make it durable right now.
    pub fn shred_chunk(&mut self, id: u64) -> Result<()> {
        self.erase_chunk(id)?;
        self.sync()
    }

    // ---- durability ------------------------------------------------------------------------

    /// Write every changed Key Table block (fresh random nonce each time), then flush the device.
    pub fn sync(&mut self) -> Result<()> {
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
        let slot = generation % 2;
        let mut nonce = [0u8; NONCE];
        self.rng.fill(&mut nonce)?;
        let mut blk = [0u8; BLOCK];
        self.rng.fill(&mut blk)?; // random padding

        let mut body = [0u8; 32];
        body[..8].copy_from_slice(&generation.to_le_bytes());
        body[8..16].copy_from_slice(&head.id.to_le_bytes());
        body[16..].copy_from_slice(&head.tag);
        let a = crypto::aad(AAD_ROOT, slot);
        let tag = crypto::seal(&self.root_key, &nonce, a.as_slice(), &mut body)?;

        blk[..NONCE].copy_from_slice(&nonce);
        blk[NONCE..NONCE + 32].copy_from_slice(&body);
        blk[NONCE + 32..NONCE + 32 + TAG].copy_from_slice(&tag);
        self.dev.write_block(1 + slot, &blk)?;
        self.dev.flush()
    }

    /// Return the newest valid root record (generation, head of the metadata chain).
    /// `Error::Auth` if neither slot is valid.
    pub fn load_root(&mut self) -> Result<(u64, ChunkRef)> {
        let mut best: Option<(u64, ChunkRef)> = None;
        for slot in 0..2u64 {
            let mut blk = [0u8; BLOCK];
            self.dev.read_block(1 + slot, &mut blk)?;
            let mut nonce = [0u8; NONCE];
            nonce.copy_from_slice(&blk[..NONCE]);
            let mut body = [0u8; 32];
            body.copy_from_slice(&blk[NONCE..NONCE + 32]);
            let mut tag = [0u8; TAG];
            tag.copy_from_slice(&blk[NONCE + 32..NONCE + 32 + TAG]);

            let a = crypto::aad(AAD_ROOT, slot);
            if crypto::open(&self.root_key, &nonce, a.as_slice(), &mut body, &tag).is_err() {
                continue;
            }
            let mut g = [0u8; 8];
            g.copy_from_slice(&body[..8]);
            let mut i = [0u8; 8];
            i.copy_from_slice(&body[8..16]);
            let mut t = [0u8; TAG];
            t.copy_from_slice(&body[16..]);
            let generation = u64::from_le_bytes(g);
            let r = ChunkRef { id: u64::from_le_bytes(i), tag: t };
            if best.map_or(true, |(bg, _)| generation > bg) {
                best = Some((generation, r));
            }
        }
        best.ok_or(Error::Auth)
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

    #[cfg(test)]
    pub(crate) fn dev_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    #[cfg(test)]
    pub(crate) fn data_lba_of(&self, id: u64) -> u64 {
        self.layout.data_lba(id)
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

        // One flipped bit anywhere in the batch fails the whole read.
        let lba = s.layout.data_lba(refs[7].id);
        let mut raw = [0u8; BLOCK];
        s.dev.read_block(lba, &mut raw).unwrap();
        raw[5] ^= 0x80;
        s.dev.write_block(lba, &raw).unwrap();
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
}
