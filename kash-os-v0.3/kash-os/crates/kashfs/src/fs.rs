//! One zone's filesystem (v0.1): files and directories on top of the chunk store.
//!
//! How it works, in short:
//!   * All metadata (names, sizes, chunk references) is kept in RAM and written as ONE encrypted
//!     blob (a chain of chunks) at every `commit()`. Simple and correct, but it does not scale to
//!     millions of files. The v0.2 design replaces it with a copy-on-write B-tree.
//!   * File data always goes to NEW chunks. Old chunks are erased only after the new metadata is
//!     committed.
//!   * `commit()` order: write new metadata chain -> sync Key Table -> switch the A/B root record
//!     (flush) -> crypto-erase the old metadata chain and every chunk freed since the last commit.
//!     The erase list is stored inside the new metadata, so a crash in between is finished at mount.
//!   * Free space is a bitmap rebuilt at mount from what is reachable. Next-fit allocation keeps
//!     writes mostly sequential (good for SD cards).
//!   * Known gap: chunks written but not committed when power fails keep a live key until a scrub.
//!     Zones with `autocommit` (like /personal) commit after every change, which shrinks the window.
//!   * After an I/O error from `commit()` treat the Fs as poisoned and remount.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::blockdev::BlockDev;
use crate::crypto::{KdfParams, Rng, TAG};
use crate::store::{ChunkRef, Options, Store};
use crate::{Error, Result, BLOCK};

mod volume;
pub use volume::Volume;

const ROOT: u64 = 1;
/// Chunks per parallel batch (64 x 4 KiB = 256 KiB).
const BATCH: usize = 64;
/// Metadata chain chunk: 8 B next id + 16 B next tag + 4 B length + data.
const CHAIN_DATA: usize = BLOCK - 28;
const NO_NEXT: u64 = u64::MAX;
const MAGIC: &[u8; 4] = b"KFS1";
const MAX_NAME: usize = 255;
/// Marks a chunk slot that was never written: sparse files and volumes read as zeros there.
const HOLE: u64 = u64::MAX;
/// Upper limit on chunks per file (keeps the in-RAM chunk list bounded): 4M chunks = 16 GiB.
const MAX_FILE_CHUNKS: u64 = 1 << 22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File = 0,
    Dir = 1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: Kind,
    pub size: u64,
}

#[derive(Clone)]
struct Inode {
    kind: Kind,
    parent: u64,
    name: String,
    size: u64,
    chunks: Vec<ChunkRef>,
}

impl Drop for Inode {
    /// File names are private: wipe them from RAM when an entry goes away (also on lock).
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

/// Proof of how new the disk is. Keep it somewhere the disk cannot reach (a TPM NV counter, a USB
/// token, protected memory) and hand it back at mount: an older copy of the disk is then refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub generation: u64,
    pub head_tag: [u8; TAG],
}

/// Result of `Fs::verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verify {
    pub files: u64,
    pub chunks: u64,
}

/// One bit per chunk: 1 = in use. Next-fit allocation.
struct Bitmap {
    bits: Vec<u64>,
    n: u64,
    cursor: u64,
}

impl Bitmap {
    fn new(n: u64) -> Self {
        Bitmap { bits: alloc::vec![0u64; ((n + 63) / 64) as usize], n, cursor: 0 }
    }

    fn is_used(&self, i: u64) -> bool {
        (self.bits[(i / 64) as usize] >> (i % 64)) & 1 == 1
    }

    fn set(&mut self, i: u64) {
        self.bits[(i / 64) as usize] |= 1u64 << (i % 64);
    }

    fn clear(&mut self, i: u64) {
        self.bits[(i / 64) as usize] &= !(1u64 << (i % 64));
    }

    /// Mark a chunk as used while loading. Out of range or used twice means corrupt metadata.
    fn mark(&mut self, i: u64) -> Result<()> {
        if i >= self.n || self.is_used(i) {
            return Err(Error::Corrupt);
        }
        self.set(i);
        Ok(())
    }

    fn release(&mut self, i: u64) {
        if i < self.n {
            self.clear(i);
        }
    }

    fn alloc(&mut self) -> Result<u64> {
        let mut i = self.cursor;
        let mut scanned = 0u64;
        while scanned < self.n {
            if i >= self.n {
                i = 0;
            }
            let w = self.bits[(i / 64) as usize];
            if w == u64::MAX {
                let skip = 64 - (i % 64);
                i += skip;
                scanned += skip;
                continue;
            }
            if (w >> (i % 64)) & 1 == 0 {
                self.set(i);
                self.cursor = i + 1;
                return Ok(i);
            }
            i += 1;
            scanned += 1;
        }
        Err(Error::NoSpace)
    }
}

// ---- byte reader for the metadata blob (bounds-checked: never trust lengths) ----------------

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or(Error::Corrupt)?;
        if end > self.b.len() {
            return Err(Error::Corrupt);
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }
}

struct Decoded {
    generation: u64,
    next_ino: u64,
    pending: Vec<u64>,
    inodes: BTreeMap<u64, Inode>,
}

fn blocks_for(size: u64) -> u64 {
    size / BLOCK as u64 + u64::from(size % BLOCK as u64 != 0)
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\0')
}

fn components(path: &str) -> Result<Vec<&str>> {
    if !path.starts_with('/') {
        return Err(Error::BadPath);
    }
    let mut v = Vec::new();
    for c in path.split('/') {
        if c.is_empty() {
            continue;
        }
        if !valid_name(c) {
            return Err(Error::BadPath);
        }
        v.push(c);
    }
    Ok(v)
}

fn decode(blob: &[u8], max_chunk: u64) -> Result<Decoded> {
    let mut r = Rd { b: blob, p: 0 };
    if r.take(4)? != MAGIC.as_slice() {
        return Err(Error::Corrupt);
    }
    let generation = r.u64()?;
    let next_ino = r.u64()?;

    let np = r.u32()?;
    let mut pending: Vec<u64> = Vec::new();
    for _ in 0..np {
        let id = r.u64()?;
        if id >= max_chunk {
            return Err(Error::Corrupt);
        }
        pending.push(id);
    }

    let ni = r.u32()?;
    let mut inodes: BTreeMap<u64, Inode> = BTreeMap::new();
    for _ in 0..ni {
        let ino = r.u64()?;
        let kind = match r.u8()? {
            0 => Kind::File,
            1 => Kind::Dir,
            _ => return Err(Error::Corrupt),
        };
        let parent = r.u64()?;
        let nl = r.u16()? as usize;
        let name = core::str::from_utf8(r.take(nl)?).map_err(|_| Error::Corrupt)?;
        let size = r.u64()?;
        let nc = r.u32()?;
        let mut chunks: Vec<ChunkRef> = Vec::new();
        for _ in 0..nc {
            let id = r.u64()?;
            if id == HOLE {
                // A run of never-written chunks: a u32 run length follows.
                let run = r.u32()? as usize;
                if run == 0 || chunks.len() + run > MAX_FILE_CHUNKS as usize {
                    return Err(Error::Corrupt);
                }
                for _ in 0..run {
                    chunks.push(ChunkRef { id: HOLE, tag: [0u8; TAG] });
                }
                continue;
            }
            if id >= max_chunk {
                return Err(Error::Corrupt);
            }
            let mut tag = [0u8; TAG];
            tag.copy_from_slice(r.take(TAG)?);
            chunks.push(ChunkRef { id, tag });
        }

        if ino == 0 || ino >= next_ino || inodes.contains_key(&ino) {
            return Err(Error::Corrupt);
        }
        if ino == ROOT {
            if kind != Kind::Dir || parent != 0 || !name.is_empty() {
                return Err(Error::Corrupt);
            }
        } else if parent == 0 || parent >= ino || !valid_name(name) {
            return Err(Error::Corrupt);
        }
        match kind {
            Kind::Dir => {
                if size != 0 || !chunks.is_empty() {
                    return Err(Error::Corrupt);
                }
            }
            Kind::File => {
                if chunks.len() as u64 != blocks_for(size) {
                    return Err(Error::Corrupt);
                }
            }
        }
        inodes.insert(ino, Inode { kind, parent, name: String::from(name), size, chunks });
    }
    if r.p != blob.len() {
        return Err(Error::Corrupt);
    }
    match inodes.get(&ROOT) {
        Some(n) if n.kind == Kind::Dir => {}
        _ => return Err(Error::Corrupt),
    }
    for (ino, n) in inodes.iter() {
        if *ino == ROOT {
            continue;
        }
        match inodes.get(&n.parent) {
            Some(p) if p.kind == Kind::Dir => {}
            _ => return Err(Error::Corrupt),
        }
    }
    Ok(Decoded { generation, next_ino, pending, inodes })
}

/// For fuzzers: parse a metadata blob. It must never panic, whatever the bytes are.
#[doc(hidden)]
pub fn fuzz_decode_metadata(blob: &[u8]) -> bool {
    decode(blob, 1 << 20).is_ok()
}

/// Follow the metadata chain from its head. Returns the blob and the ids of the chain chunks.
fn read_chain<D: BlockDev, R: Rng>(
    store: &mut Store<D, R>,
    head: &ChunkRef,
    max_chunk: u64,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u64>)> {
    let mut blob: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut ids: Vec<u64> = Vec::new();
    let mut cur = *head;
    let mut page = [0u8; BLOCK];
    loop {
        if ids.len() as u64 > max_chunk {
            page.zeroize();
            return Err(Error::Corrupt);
        }
        store.read_chunk(&cur, &mut page)?;
        ids.push(cur.id);

        let mut idb = [0u8; 8];
        idb.copy_from_slice(&page[..8]);
        let next_id = u64::from_le_bytes(idb);
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&page[8..24]);
        let mut lb = [0u8; 4];
        lb.copy_from_slice(&page[24..28]);
        let len = u32::from_le_bytes(lb) as usize;
        if len > CHAIN_DATA {
            page.zeroize();
            return Err(Error::Corrupt);
        }
        blob.extend_from_slice(&page[28..28 + len]);
        if next_id == NO_NEXT {
            break;
        }
        cur = ChunkRef { id: next_id, tag };
    }
    page.zeroize();
    Ok((blob, ids))
}

pub struct Fs<D: BlockDev, R: Rng> {
    store: Store<D, R>,
    inodes: BTreeMap<u64, Inode>,
    /// (parent inode, keyed hash of the name) -> inode. No name is kept as a lookup key.
    names: BTreeMap<(u64, u128), u64>,
    free: Bitmap,
    next_ino: u64,
    generation: u64,
    /// Chunk ids of the metadata chain that is currently on disk.
    meta_chain: Vec<u64>,
    /// Chunks freed since the last commit; erased right after the next commit.
    pending_free: Vec<u64>,
    autocommit: bool,
    /// Head of the metadata chain that is on disk (for the anchor).
    head: ChunkRef,
    /// Something changed since the last commit.
    dirty: bool,
    ops_since_commit: u32,
    /// With `autocommit`: commit once per this many changes (1 = after every change).
    commit_every: u32,
    /// Set when stored data failed authentication while running. Everything is refused until the
    /// volume is mounted again.
    lockdown: bool,
}

impl<D: BlockDev, R: Rng> Fs<D, R> {
    /// Create a new empty filesystem on `dev`.
    pub fn format(
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        fill_random: bool,
        opts: Options,
        autocommit: bool,
    ) -> Result<Self> {
        Self::format_with_duress(dev, rng, pass, None, kdf, fill_random, opts, autocommit)
    }

    /// Create a new empty filesystem on `dev`, optionally enrolling reserved duress Slot 7.
    pub fn format_with_duress(
        dev: D,
        rng: R,
        pass: &[u8],
        duress: Option<&[u8]>,
        kdf: KdfParams,
        fill_random: bool,
        opts: Options,
        autocommit: bool,
    ) -> Result<Self> {
        let mut store = Store::format_with_duress(dev, rng, pass, duress, kdf, fill_random)?;
        store.set_options(opts);
        let n = store.layout().chunks;
        let mut inodes: BTreeMap<u64, Inode> = BTreeMap::new();
        inodes.insert(
            ROOT,
            Inode { kind: Kind::Dir, parent: 0, name: String::new(), size: 0, chunks: Vec::new() },
        );
        let mut fs = Fs {
            store,
            inodes,
            names: BTreeMap::new(),
            free: Bitmap::new(n),
            next_ino: ROOT + 1,
            generation: 0,
            meta_chain: Vec::new(),
            pending_free: Vec::new(),
            autocommit,
            head: ChunkRef { id: NO_NEXT, tag: [0u8; TAG] },
            dirty: true,
            ops_since_commit: 0,
            commit_every: 1,
            lockdown: false,
        };
        fs.commit()?;
        Ok(fs)
    }

    /// Unlock and load an existing filesystem. Finishes an interrupted erase if there is one.
    pub fn mount(
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        opts: Options,
        autocommit: bool,
    ) -> Result<Self> {
        Self::mount_anchored(dev, rng, pass, kdf, opts, autocommit, None)
    }

    /// Like `mount`, but refuses a disk that is older than `anchor` (an old copy put back).
    /// Keep the anchor (`Fs::anchor()`) where the disk cannot touch it: a TPM NV counter, a USB
    /// token, or protected memory. An older disk gives `Error::Rollback`.
    pub fn mount_anchored(
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        opts: Options,
        autocommit: bool,
        anchor: Option<&Anchor>,
    ) -> Result<Self> {
        let mut store = Store::open(dev, rng, pass, kdf)?;
        store.set_options(opts);
        let n = store.layout().chunks;
        let (generation, head) = store.load_root()?;
        if let Some(a) = anchor {
            if generation < a.generation || (generation == a.generation && !bool::from(head.tag.ct_eq(&a.head_tag))) {
                return Err(Error::Rollback);
            }
        }
        // The passphrase worked but the metadata does not authenticate: someone changed the disk.
        let (blob, chain) = match read_chain(&mut store, &head, n) {
            Ok(x) => x,
            Err(Error::Auth) => return Err(Error::Tamper),
            Err(e) => return Err(e),
        };
        let dec = decode(&blob, n)?;
        if dec.generation != generation {
            return Err(Error::Corrupt);
        }

        let mut free = Bitmap::new(n);
        for id in chain.iter().chain(dec.pending.iter()) {
            free.mark(*id)?;
        }
        let mut names: BTreeMap<(u64, u128), u64> = BTreeMap::new();
        for (ino, node) in dec.inodes.iter() {
            for c in node.chunks.iter() {
                if c.id != HOLE {
                    free.mark(c.id)?;
                }
            }
            if *ino != ROOT {
                let k = (node.parent, store.name_hash(node.parent, &node.name));
                if names.insert(k, *ino).is_some() {
                    return Err(Error::Corrupt);
                }
            }
        }

        let mut fs = Fs {
            store,
            inodes: dec.inodes,
            names,
            free,
            next_ino: dec.next_ino,
            generation,
            meta_chain: chain,
            pending_free: Vec::new(),
            autocommit,
            head,
            dirty: false,
            ops_since_commit: 0,
            commit_every: 1,
            lockdown: false,
        };
        if !dec.pending.is_empty() {
            for id in dec.pending.iter() {
                fs.store.erase_chunk(*id)?;
                fs.free.release(*id);
            }
            fs.store.sync()?;
        }
        Ok(fs)
    }

    /// Enroll or replace the reserved duress passphrase (Slot 7) on this formatted volume.
    pub fn set_duress_passphrase(
        &mut self,
        current: &[u8],
        duress: &[u8],
        kdf: KdfParams,
    ) -> Result<()> {
        self.store.set_duress_passphrase(current, duress, kdf)
    }

    /// Commit and hand the device back. Keys in RAM are wiped when the Fs is dropped.
    pub fn into_device(mut self) -> Result<D> {
        if self.lockdown {
            return Ok(self.store.abandon());
        }
        self.commit()?;
        self.store.into_device()
    }

    /// Make every change durable. Does nothing if nothing changed.
    pub fn commit(&mut self) -> Result<()> {
        self.alive()?;
        if !self.dirty && self.pending_free.is_empty() {
            return Ok(());
        }
        self.commit_inner(true)
    }

    /// With autocommit on, commit once per `n` changes instead of after each one (faster, but a
    /// longer window of uncommitted changes). 1 = after every change (default).
    pub fn set_commit_every(&mut self, n: u32) {
        self.commit_every = n.max(1);
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Where this filesystem is right now. Store it OUTSIDE the disk and hand it to `mount_anchored`.
    pub fn anchor(&self) -> Anchor {
        Anchor { generation: self.generation, head_tag: self.head.tag }
    }

    /// Emergency: overwrite the header right now (no commit, nothing else written) and give the
    /// device back. Keys are wiped when this returns.
    pub fn panic_wipe(self) -> Result<D> {
        self.store.panic_wipe()
    }

    /// Drop every key without writing anything (used after tamper detection).
    pub fn abandon(self) -> D {
        self.store.abandon()
    }

    /// Read every chunk of every file and check its tag. A mismatch means someone changed the disk
    /// (or it is damaged): the filesystem goes into lockdown and `Error::Tamper` is returned.
    pub fn verify(&mut self) -> Result<Verify> {
        self.alive()?;
        let lists: Vec<Vec<ChunkRef>> = self
            .inodes
            .values()
            .filter(|n| n.kind == Kind::File)
            .map(|n| n.chunks.iter().copied().filter(|c| c.id != HOLE).collect::<Vec<ChunkRef>>())
            .collect();
        let mut files = 0u64;
        let mut chunks = 0u64;
        for refs in lists.iter() {
            for group in refs.chunks(BATCH) {
                let mut pages = match self.store.read_chunks(group) {
                    Ok(p) => p,
                    Err(Error::Auth) => {
                        self.lockdown = true;
                        return Err(Error::Tamper);
                    }
                    Err(e) => return Err(e),
                };
                pages.zeroize();
                chunks += group.len() as u64;
            }
            files += 1;
        }
        Ok(Verify { files, chunks })
    }

    /// Replace the key of every FREE chunk, so chunks that were written but never committed (power
    /// cut) cannot be opened any more. Slow on big disks (it rewrites the whole Key Table): run it
    /// now and then, or after an unclean shutdown.
    pub fn scrub_free(&mut self) -> Result<u64> {
        self.alive()?;
        let mut n = 0u64;
        for id in 0..self.free.n {
            if !self.free.is_used(id) {
                self.store.rekey_chunk(id)?;
                n += 1;
            }
        }
        self.store.sync()?;
        Ok(n)
    }

    // ---- public file API (paths are zone-relative and start with '/') ------------------------

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        self.alive()?;
        let (parent, name) = self.lookup_parent(path)?;
        if self.names.contains_key(&self.key(parent, name)) {
            return Err(Error::Exists);
        }
        let ino = self.new_ino();
        self.insert_inode(
            ino,
            Inode { kind: Kind::Dir, parent, name: String::from(name), size: 0, chunks: Vec::new() },
        );
        self.maybe_commit()
    }

    /// Create or replace a whole file. The new data goes into new chunks; the old chunks are
    /// erased after the new metadata is committed.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.alive()?;
        if blocks_for(data.len() as u64) > MAX_FILE_CHUNKS {
            return Err(Error::NoSpace);
        }
        let (parent, name) = self.lookup_parent(path)?;
        let existing = self.names.get(&self.key(parent, name)).copied();
        if let Some(ino) = existing {
            if self.inodes.get(&ino).ok_or(Error::Corrupt)?.kind == Kind::Dir {
                return Err(Error::IsDir);
            }
        }

        let mut refs: Vec<ChunkRef> = Vec::new();
        let mut written: Vec<u64> = Vec::new();
        for group in data.chunks(BATCH * BLOCK) {
            let n = (group.len() + BLOCK - 1) / BLOCK;
            let mut pages: Vec<[u8; BLOCK]> = Vec::with_capacity(n);
            for piece in group.chunks(BLOCK) {
                let mut p = [0u8; BLOCK];
                p[..piece.len()].copy_from_slice(piece);
                pages.push(p);
            }
            let mut ids: Vec<u64> = Vec::with_capacity(n);
            for _ in 0..n {
                match self.free.alloc() {
                    Ok(id) => ids.push(id),
                    Err(e) => {
                        pages.zeroize();
                        self.discard(&ids);
                        self.discard(&written);
                        return Err(e);
                    }
                }
            }
            let items: Vec<(u64, &[u8; BLOCK])> =
                ids.iter().copied().zip(pages.iter()).collect();
            let res = self.store.write_chunks(&items);
            drop(items);
            pages.zeroize();
            match res {
                Ok(v) => {
                    refs.extend(v);
                    written.extend(ids);
                }
                Err(e) => {
                    self.discard(&ids);
                    self.discard(&written);
                    return Err(e);
                }
            }
        }

        let size = data.len() as u64;
        match existing {
            Some(ino) => {
                let node = self.inodes.get_mut(&ino).ok_or(Error::Corrupt)?;
                let old: Vec<u64> = node.chunks.iter().map(|c| c.id).filter(|&id| id != HOLE).collect();
                node.chunks = refs;
                node.size = size;
                self.pending_free.extend(old);
            }
            None => {
                let ino = self.new_ino();
                self.insert_inode(
                    ino,
                    Inode { kind: Kind::File, parent, name: String::from(name), size, chunks: refs },
                );
            }
        }
        self.maybe_commit()
    }

    /// Read a whole file. The returned buffer is wiped when dropped.
    pub fn read_file(&mut self, path: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.alive()?;
        let ino = self.lookup(path)?;
        let size = {
            let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
            if n.kind != Kind::File {
                return Err(Error::IsDir);
            }
            usize::try_from(n.size).map_err(|_| Error::Corrupt)?
        };
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(alloc::vec![0u8; size]);
        let got = self.read_at_ino(ino, 0, &mut out)?;
        out.truncate(got);
        Ok(out)
    }

    pub fn list(&self, path: &str) -> Result<Vec<DirEntry>> {
        self.alive()?;
        let ino = self.lookup(path)?;
        if self.inodes.get(&ino).ok_or(Error::Corrupt)?.kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        let mut out: Vec<DirEntry> = Vec::new();
        for ((parent, _), child) in self.names.range((ino, 0u128)..) {
            if *parent != ino {
                break;
            }
            let n = self.inodes.get(child).ok_or(Error::Corrupt)?;
            out.push(DirEntry { name: n.name.clone(), kind: n.kind, size: n.size });
        }
        // The map is ordered by hash, so give the caller a readable order.
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// For tests and forensics tools: the chunk references of a file (ids and tags, no secrets).
    #[doc(hidden)]
    pub fn debug_chunk_refs(&self, path: &str) -> Result<Vec<ChunkRef>> {
        self.alive()?;
        let ino = self.lookup(path)?;
        let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
        Ok(n.chunks.iter().copied().filter(|c| c.id != HOLE).collect())
    }

    pub fn stat(&self, path: &str) -> Result<DirEntry> {
        self.alive()?;
        let ino = self.lookup(path)?;
        let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
        Ok(DirEntry { name: n.name.clone(), kind: n.kind, size: n.size })
    }

    /// Delete a file or an empty directory. File chunks are crypto-erased at the next commit.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.alive()?;
        let ino = self.lookup(path)?;
        if ino == ROOT {
            return Err(Error::BadPath);
        }
        {
            let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
            if n.kind == Kind::Dir && self.has_children(ino) {
                return Err(Error::NotEmpty);
            }
        }
        let n = self.inodes.remove(&ino).ok_or(Error::Corrupt)?;
        let k = self.key(n.parent, &n.name);
        self.names.remove(&k);
        self.pending_free.extend(n.chunks.iter().map(|c| c.id).filter(|&id| id != HOLE));
        self.maybe_commit()
    }

    // ---- internals ---------------------------------------------------------------------------

    fn maybe_commit(&mut self) -> Result<()> {
        self.dirty = true;
        if !self.autocommit {
            return Ok(());
        }
        self.ops_since_commit += 1;
        if self.ops_since_commit >= self.commit_every.max(1) {
            self.commit()
        } else {
            Ok(())
        }
    }

    fn alive(&self) -> Result<()> {
        if self.lockdown {
            Err(Error::Tamper)
        } else {
            Ok(())
        }
    }

    /// Lookup key for a name: (parent, keyed hash of the name).
    fn key(&self, parent: u64, name: &str) -> (u64, u128) {
        (parent, self.store.name_hash(parent, name))
    }

    fn new_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn insert_inode(&mut self, ino: u64, node: Inode) {
        if ino != ROOT {
            let k = self.key(node.parent, &node.name);
            self.names.insert(k, ino);
        }
        self.inodes.insert(ino, node);
    }

    fn has_children(&self, ino: u64) -> bool {
        self.names
            .range((ino, 0u128)..)
            .next()
            .map_or(false, |((p, _), _)| *p == ino)
    }

    fn lookup(&self, path: &str) -> Result<u64> {
        let mut cur = ROOT;
        for c in components(path)? {
            cur = *self.names.get(&self.key(cur, c)).ok_or(Error::NotFound)?;
        }
        Ok(cur)
    }

    fn lookup_parent<'p>(&self, path: &'p str) -> Result<(u64, &'p str)> {
        let comps = components(path)?;
        let (last, dirs) = comps.split_last().ok_or(Error::BadPath)?;
        let mut cur = ROOT;
        for c in dirs {
            cur = *self.names.get(&self.key(cur, *c)).ok_or(Error::NotFound)?;
        }
        if self.inodes.get(&cur).ok_or(Error::Corrupt)?.kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        Ok((cur, *last))
    }

    /// Best-effort cleanup of chunks that were allocated but never became part of the filesystem.
    fn discard(&mut self, ids: &[u64]) {
        for id in ids {
            let _ = self.store.erase_chunk(*id);
            self.free.release(*id);
        }
        let _ = self.store.sync();
    }

    fn encode(&self, generation: u64, pending: &[u64]) -> Vec<u8> {
        let mut v: Vec<u8> = Vec::new();
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&generation.to_le_bytes());
        v.extend_from_slice(&self.next_ino.to_le_bytes());
        v.extend_from_slice(&(pending.len() as u32).to_le_bytes());
        for id in pending {
            v.extend_from_slice(&id.to_le_bytes());
        }
        v.extend_from_slice(&(self.inodes.len() as u32).to_le_bytes());
        for (ino, n) in self.inodes.iter() {
            v.extend_from_slice(&ino.to_le_bytes());
            v.push(n.kind as u8);
            v.extend_from_slice(&n.parent.to_le_bytes());
            v.extend_from_slice(&(n.name.len() as u16).to_le_bytes());
            v.extend_from_slice(n.name.as_bytes());
            v.extend_from_slice(&n.size.to_le_bytes());
            // Records: a real chunk is (id, tag); a run of holes is (HOLE, run length).
            let mut nrec = 0u32;
            let mut k = 0;
            while k < n.chunks.len() {
                if n.chunks[k].id == HOLE {
                    while k < n.chunks.len() && n.chunks[k].id == HOLE {
                        k += 1;
                    }
                } else {
                    k += 1;
                }
                nrec += 1;
            }
            v.extend_from_slice(&nrec.to_le_bytes());
            let mut k = 0;
            while k < n.chunks.len() {
                if n.chunks[k].id == HOLE {
                    let start = k;
                    while k < n.chunks.len() && n.chunks[k].id == HOLE {
                        k += 1;
                    }
                    v.extend_from_slice(&HOLE.to_le_bytes());
                    v.extend_from_slice(&((k - start) as u32).to_le_bytes());
                } else {
                    v.extend_from_slice(&n.chunks[k].id.to_le_bytes());
                    v.extend_from_slice(&n.chunks[k].tag);
                    k += 1;
                }
            }
        }
        v
    }

    /// Write `blob` as a chain of chunks, last part first, so each chunk can hold the reference
    /// (id + tag) of the next one. Returns the head reference and all chain chunk ids.
    fn write_chain(&mut self, blob: &[u8]) -> Result<(ChunkRef, Vec<u64>)> {
        let parts: Vec<&[u8]> = blob.chunks(CHAIN_DATA).collect();
        let mut ids: Vec<u64> = Vec::with_capacity(parts.len());
        for _ in 0..parts.len() {
            match self.free.alloc() {
                Ok(id) => ids.push(id),
                Err(e) => {
                    self.discard(&ids);
                    return Err(e);
                }
            }
        }
        let mut next_id = NO_NEXT;
        let mut next_tag = [0u8; TAG];
        let mut head = ChunkRef { id: NO_NEXT, tag: [0u8; TAG] };
        for i in (0..parts.len()).rev() {
            let mut page = [0u8; BLOCK];
            page[..8].copy_from_slice(&next_id.to_le_bytes());
            page[8..24].copy_from_slice(&next_tag);
            page[24..28].copy_from_slice(&(parts[i].len() as u32).to_le_bytes());
            page[28..28 + parts[i].len()].copy_from_slice(parts[i]);
            let res = self.store.write_chunk(ids[i], &page);
            page.zeroize();
            match res {
                Ok(cr) => {
                    next_id = cr.id;
                    next_tag = cr.tag;
                    head = cr;
                }
                Err(e) => {
                    self.discard(&ids);
                    return Err(e);
                }
            }
        }
        Ok((head, ids))
    }

    fn commit_inner(&mut self, erase: bool) -> Result<()> {
        let freed = core::mem::take(&mut self.pending_free);
        let old_chain = core::mem::take(&mut self.meta_chain);
        let mut to_erase: Vec<u64> = freed.clone();
        to_erase.extend(old_chain.iter().copied());

        let next_gen = self.generation + 1;
        let blob: Zeroizing<Vec<u8>> = Zeroizing::new(self.encode(next_gen, &to_erase));
        let (head, ids) = match self.write_chain(&blob) {
            Ok(x) => x,
            Err(e) => {
                // Nothing was committed: put the state back.
                self.pending_free = freed;
                self.meta_chain = old_chain;
                return Err(e);
            }
        };
        self.store.sync()?;
        self.store.commit_root(next_gen, &head)?;
        self.generation = next_gen;
        self.head = head;
        self.meta_chain = ids;

        if erase {
            let mut i = 0;
            while i < to_erase.len() {
                if let Err(e) = self.store.erase_chunk(to_erase[i]) {
                    self.pending_free = to_erase.split_off(i);
                    return Err(e);
                }
                self.free.release(to_erase[i]);
                i += 1;
            }
            self.store.sync()?;
        } else {
            self.pending_free = to_erase;
        }
        self.dirty = false;
        self.ops_since_commit = 0;
        Ok(())
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;
    use crate::crypto::{self, OsRng};
    use crate::parallel::Threads;
    use alloc::sync::Arc;

    const PASS: &[u8] = b"correct horse";
    const KDF: KdfParams = KdfParams::TEST;

    fn new_fs() -> Fs<MemDev, OsRng> {
        Fs::format(MemDev::new(512), OsRng, PASS, KDF, true, Options::new(), true).unwrap()
    }

    #[test]
    fn files_and_dirs_roundtrip_and_reopen() {
        let mut fs = new_fs();
        fs.mkdir("/docs").unwrap();
        fs.write_file("/docs/a.txt", b"hello").unwrap();
        fs.write_file("/docs/big.bin", &vec![7u8; 10_000]).unwrap();
        let list = fs.list("/docs").unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "a.txt");
        assert_eq!(list[0].size, 5);
        assert_eq!(list[1].kind, Kind::File);
        assert_eq!(fs.read_file("/docs/a.txt").unwrap().as_slice(), b"hello");
        assert_eq!(fs.read_file("/docs/big.bin").unwrap().len(), 10_000);

        let dev = fs.into_device().unwrap();
        let mut fs2 = Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).unwrap();
        assert_eq!(fs2.read_file("/docs/a.txt").unwrap().as_slice(), b"hello");
        assert!(fs2.read_file("/docs/big.bin").unwrap().iter().all(|&b| b == 7));
        assert!(matches!(fs2.read_file("/nope"), Err(Error::NotFound)));
    }

    #[test]
    fn removing_a_file_destroys_its_chunk_keys() {
        let mut fs = new_fs();
        fs.write_file("/secret.txt", b"top secret").unwrap();
        let ino = fs.lookup("/secret.txt").unwrap();
        let cref = fs.inodes[&ino].chunks[0];
        let mut out = [0u8; BLOCK];
        fs.store.read_chunk(&cref, &mut out).unwrap();
        assert_eq!(&out[..10], b"top secret");

        fs.remove("/secret.txt").unwrap(); // autocommit: new metadata first, then erase
        assert_eq!(fs.store.read_chunk(&cref, &mut out), Err(Error::Auth));
        assert!(!fs.free.is_used(cref.id));
        assert!(matches!(fs.read_file("/secret.txt"), Err(Error::NotFound)));
    }

    #[test]
    fn replacing_a_file_erases_the_old_chunks() {
        let mut fs = new_fs();
        fs.write_file("/f", b"version one").unwrap();
        let ino = fs.lookup("/f").unwrap();
        let old = fs.inodes[&ino].chunks[0];
        fs.write_file("/f", b"version two").unwrap();
        let mut out = [0u8; BLOCK];
        assert_eq!(fs.store.read_chunk(&old, &mut out), Err(Error::Auth));
        assert_eq!(fs.read_file("/f").unwrap().as_slice(), b"version two");
    }

    #[test]
    fn old_metadata_is_erased_at_every_commit() {
        let mut fs = new_fs();
        let (_, old_head) = fs.store.load_root().unwrap();
        fs.mkdir("/x").unwrap(); // commit: the previous metadata chain is crypto-erased
        let mut out = [0u8; BLOCK];
        assert_eq!(fs.store.read_chunk(&old_head, &mut out), Err(Error::Auth));
        assert_eq!(fs.list("/").unwrap().len(), 1);
    }

    #[test]
    fn crash_between_root_switch_and_erase_is_finished_at_mount() {
        let mut fs = new_fs();
        fs.write_file("/a", b"first").unwrap();
        let ino = fs.lookup("/a").unwrap();
        let a_ref = fs.inodes[&ino].chunks[0];

        // Remove the file and commit, but "lose power" before the erase step.
        fs.autocommit = false;
        fs.remove("/a").unwrap();
        fs.commit_inner(false).unwrap();
        let Fs { store, .. } = fs;
        let dev = store.into_device().unwrap();

        // The old key is still alive on disk: the stale reference still decrypts.
        let mut s = Store::open(dev.clone(), OsRng, PASS, KDF).unwrap();
        let mut out = [0u8; BLOCK];
        assert!(s.read_chunk(&a_ref, &mut out).is_ok());
        drop(s);

        // Mounting finishes the erase.
        let mut fs2 = Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).unwrap();
        assert_eq!(fs2.store.read_chunk(&a_ref, &mut out), Err(Error::Auth));
        assert!(matches!(fs2.read_file("/a"), Err(Error::NotFound)));
    }

    #[test]
    fn parallel_and_serial_agree() {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let mut a =
            Fs::format(MemDev::new(1024), OsRng, PASS, KDF, false, Options::new(), false).unwrap();
        let mut b = Fs::format(
            MemDev::new(1024),
            OsRng,
            PASS,
            KDF,
            false,
            Options::new().pool(Arc::new(Threads(4))),
            false,
        )
        .unwrap();
        a.write_file("/f", &data).unwrap();
        b.write_file("/f", &data).unwrap();
        assert_eq!(a.read_file("/f").unwrap().as_slice(), data.as_slice());
        assert_eq!(b.read_file("/f").unwrap().as_slice(), data.as_slice());
    }

    #[cfg(feature = "cascade")]
    #[test]
    fn double_encryption_files() {
        let mut fs = Fs::format(
            MemDev::new(256),
            OsRng,
            PASS,
            KDF,
            true,
            Options::new().cascade(true),
            true,
        )
        .unwrap();
        fs.write_file("/x", b"layered").unwrap();
        assert_eq!(fs.read_file("/x").unwrap().as_slice(), b"layered");
        let dev = fs.into_device().unwrap();
        // Opening WITHOUT the inner layer cannot read the metadata.
        assert!(Fs::mount(dev.clone(), OsRng, PASS, KDF, Options::new().cascade(false), true)
            .is_err());
        assert!(Fs::mount(dev, OsRng, PASS, KDF, Options::new().cascade(true), true).is_ok());
    }

    #[test]
    fn bad_paths_and_errors() {
        let mut fs = new_fs();
        assert_eq!(fs.write_file("relative", b"x"), Err(Error::BadPath));
        assert_eq!(fs.mkdir("/a/b"), Err(Error::NotFound));
        fs.mkdir("/a").unwrap();
        assert_eq!(fs.mkdir("/a"), Err(Error::Exists));
        fs.write_file("/a/f", b"1").unwrap();
        assert_eq!(fs.remove("/a"), Err(Error::NotEmpty));
        assert_eq!(fs.write_file("/a", b"x"), Err(Error::IsDir));
        assert_eq!(fs.mkdir("/a/f/g"), Err(Error::NotDir));
        assert_eq!(fs.mkdir("/../x"), Err(Error::BadPath));
        fs.remove("/a/f").unwrap();
        fs.remove("/a").unwrap();
        assert_eq!(fs.list("/").unwrap().len(), 0);
    }

    #[test]
    fn passphrase_plus_keyfile() {
        let a = crypto::combine_factors(b"pw", b"keyfile-1");
        let b = crypto::combine_factors(b"pw", b"keyfile-2");
        assert_ne!(a.0, b.0);
        let mut fs =
            Fs::format(MemDev::new(256), OsRng, &a.0, KDF, true, Options::new(), true).unwrap();
        fs.write_file("/x", b"1").unwrap();
        let dev = fs.into_device().unwrap();
        assert!(Fs::mount(dev.clone(), OsRng, &b.0, KDF, Options::new(), true).is_err());
        assert!(Fs::mount(dev, OsRng, &a.0, KDF, Options::new(), true).is_ok());
    }

    #[test]
    fn bitmap_next_fit_wraps_and_fills() {
        let mut bm = Bitmap::new(130);
        let mut seen = Vec::new();
        for _ in 0..130 {
            seen.push(bm.alloc().unwrap());
        }
        assert_eq!(bm.alloc(), Err(Error::NoSpace));
        seen.sort_unstable();
        assert_eq!(seen, (0..130u64).collect::<Vec<u64>>());
        bm.release(77);
        assert_eq!(bm.alloc().unwrap(), 77);
    }

    #[test]
    fn group_commit_batches_changes() {
        let mut fs = new_fs();
        let g0 = fs.generation();
        fs.set_commit_every(3);
        fs.mkdir("/a").unwrap();
        fs.mkdir("/b").unwrap();
        assert_eq!(fs.generation(), g0); // nothing committed yet
        fs.mkdir("/c").unwrap();
        assert_eq!(fs.generation(), g0 + 1); // one commit for three changes
        fs.commit().unwrap(); // nothing changed since: no new generation
        assert_eq!(fs.generation(), g0 + 1);
    }

    #[test]
    fn listing_is_sorted_even_though_names_are_looked_up_by_hash() {
        let mut fs = new_fs();
        for n in ["zeta", "alpha", "mid", "beta"] {
            fs.write_file(&format!("/{}", n), b"x").unwrap();
        }
        let names: Vec<String> = fs.list("/").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["alpha", "beta", "mid", "zeta"]);
        assert_eq!(fs.stat("/mid").unwrap().size, 1);
    }

    #[test]
    fn physical_tampering_triggers_lockdown() {
        let mut fs = new_fs();
        fs.write_file("/f", b"precious").unwrap();
        let ino = fs.lookup("/f").unwrap();
        let cref = fs.inodes[&ino].chunks[0];
        // Someone flips one bit of the stored chunk.
        let lba = fs.store.data_lba_of(cref.id);
        let mut raw = [0u8; BLOCK];
        fs.store.dev_mut().read_block(lba, &mut raw).unwrap();
        raw[10] ^= 1;
        fs.store.dev_mut().write_block(lba, &raw).unwrap();

        assert_eq!(fs.read_file("/f").map(|_| ()), Err(Error::Tamper));
        // Lockdown: everything is refused until the volume is mounted again.
        assert_eq!(fs.list("/").map(|_| ()), Err(Error::Tamper));
        assert_eq!(fs.write_file("/g", b"x"), Err(Error::Tamper));
        assert_eq!(fs.commit(), Err(Error::Tamper));
        // Shutting down in lockdown writes nothing and still gives the device back.
        assert!(fs.into_device().is_ok());
    }

    #[test]
    fn verify_checks_every_chunk_and_catches_tampering() {
        let mut fs = new_fs();
        fs.write_file("/one", b"1").unwrap();
        fs.write_file("/two", &vec![2u8; 6000]).unwrap(); // two chunks
        assert_eq!(fs.verify().unwrap(), Verify { files: 2, chunks: 3 });
        let ino = fs.lookup("/two").unwrap();
        let cref = fs.inodes[&ino].chunks[1];
        let lba = fs.store.data_lba_of(cref.id);
        let mut raw = [0u8; BLOCK];
        fs.store.dev_mut().read_block(lba, &mut raw).unwrap();
        raw[0] ^= 0xFF;
        fs.store.dev_mut().write_block(lba, &raw).unwrap();
        assert_eq!(fs.verify(), Err(Error::Tamper));
    }

    #[test]
    fn an_older_copy_of_the_disk_is_refused_with_an_anchor() {
        let mut fs = new_fs();
        fs.write_file("/a", b"1").unwrap();
        let dev = fs.into_device().unwrap();
        let old_image = dev.clone(); // the attacker keeps this copy
        let mut fs2 = Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).unwrap();
        fs2.write_file("/b", b"2").unwrap();
        let anchor = fs2.anchor(); // kept in a TPM counter or on a USB token
        let new_image = fs2.into_device().unwrap();

        assert!(matches!(
            Fs::mount_anchored(old_image, OsRng, PASS, KDF, Options::new(), true, Some(&anchor)),
            Err(Error::Rollback)
        ));
        assert!(Fs::mount_anchored(
            new_image,
            OsRng,
            PASS,
            KDF,
            Options::new(),
            true,
            Some(&anchor)
        )
        .is_ok());
    }

    #[test]
    fn scrub_destroys_the_keys_of_orphan_chunks() {
        let mut fs = new_fs();
        let id = 200;
        assert!(!fs.free.is_used(id));
        // A chunk written but never committed (power cut): nothing references it, its key is live.
        let r = fs.store.write_chunk(id, &[9u8; BLOCK]).unwrap();
        let mut out = [0u8; BLOCK];
        fs.store.read_chunk(&r, &mut out).unwrap();
        assert_eq!(out, [9u8; BLOCK]);
        let n = fs.scrub_free().unwrap();
        assert!(n > 0);
        assert_eq!(fs.store.read_chunk(&r, &mut out), Err(Error::Auth));
    }

    #[test]
    fn ranged_io_and_sparse_volume() {
        let mut fs = new_fs();
        fs.create_volume("/vol.img", 64 * 4096).unwrap();
        assert_eq!(fs.stat("/vol.img").unwrap().size, 64 * 4096);
        // Untouched space reads as zeros.
        let mut buf = vec![1u8; 10_000];
        assert_eq!(fs.read_at("/vol.img", 5_000, &mut buf).unwrap(), 10_000);
        assert!(buf.iter().all(|&b| b == 0));
        // A write that crosses chunk boundaries.
        let data: Vec<u8> = (0..6000u32).map(|i| (i % 251) as u8).collect();
        fs.write_at("/vol.img", 4090, &data).unwrap();
        let mut back = vec![0u8; 6000];
        assert_eq!(fs.read_at("/vol.img", 4090, &mut back).unwrap(), 6000);
        assert_eq!(back, data);
        // Bytes just outside the write are still zero.
        let mut edge = [9u8; 4];
        fs.read_at("/vol.img", 4086, &mut edge).unwrap();
        assert_eq!(edge, [0u8; 4]);
        // A read at the end of the file is short.
        let mut tail = [0u8; 100];
        assert_eq!(fs.read_at("/vol.img", 64 * 4096 - 10, &mut tail).unwrap(), 10);
        // Overwrite the middle of existing data (read-modify-write) and check the neighbours.
        fs.write_at("/vol.img", 5000, b"HELLO").unwrap();
        let mut mid = vec![0u8; 12];
        fs.read_at("/vol.img", 4998, &mut mid).unwrap();
        assert_eq!(&mid[2..7], b"HELLO");
        assert_eq!(mid[1], data[(4998 - 4090 + 1) as usize]);
        assert_eq!(mid[7], data[(5005 - 4090) as usize]);

        // Survives a re-mount.
        let dev = fs.into_device().unwrap();
        let mut fs2 = Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).unwrap();
        let mut again = vec![0u8; 12];
        fs2.read_at("/vol.img", 4998, &mut again).unwrap();
        assert_eq!(again, mid);
    }

    #[test]
    fn volume_acts_as_a_block_device() {
        let mut fs = new_fs();
        fs.create_volume("/disk.img", 32 * 4096).unwrap();
        {
            let mut v = fs.open_volume("/disk.img").unwrap();
            assert_eq!(v.num_blocks(), 32);
            let blk = [0xC3u8; BLOCK];
            v.write_block(7, &blk).unwrap();
            v.flush().unwrap();
            let mut out = [0u8; BLOCK];
            v.read_block(7, &mut out).unwrap();
            assert_eq!(out, blk);
            v.read_block(8, &mut out).unwrap();
            assert_eq!(out, [0u8; BLOCK]);
            assert_eq!(v.read_block(32, &mut out), Err(Error::OutOfRange));
        }
        // Sparse: only the one block that was written takes a chunk.
        let ino = fs.lookup("/disk.img").unwrap();
        let real = fs.inodes[&ino].chunks.iter().filter(|c| c.id != HOLE).count();
        assert_eq!(real, 1);
    }

    #[test]
    fn panic_wipe_makes_the_volume_unreadable() {
        let mut fs = new_fs();
        fs.write_file("/secret", b"x").unwrap();
        let dev = fs.panic_wipe().unwrap();
        assert!(Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).is_err());
    }
}
