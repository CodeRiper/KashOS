//! Ranged file I/O and volumes: a KashFS file used as a virtual block device.
//!
//! This is the "universal format" layer. Any other filesystem or container format (FAT32, ext4, a
//! database file, a disk image) can run on top of a `Volume` through the `BlockDev` trait, inside
//! its own untrusted protection domain, and never touch the rest of the encrypted store. If the
//! parser for such a format has a bug, the damage stays inside that one volume file.
//!
//! Volumes are sparse: chunks that were never written read as zeros and take no space.
//! Every write goes to NEW chunks (copy-on-write); the old chunks are erased at the next commit.

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::Zeroize;

use super::{blocks_for, Fs, Inode, Kind, BATCH, HOLE, MAX_FILE_CHUNKS};
use crate::blockdev::BlockDev;
use crate::crypto::{Rng, TAG};
use crate::store::ChunkRef;
use crate::{Error, Result, BLOCK};

impl<D: BlockDev, R: Rng> Fs<D, R> {
    /// Create a sparse file of `size` bytes (rounded up to whole chunks). Nothing is written to the
    /// data area until blocks are written.
    pub fn create_volume(&mut self, path: &str, size: u64) -> Result<()> {
        self.alive()?;
        let n = blocks_for(size);
        if n == 0 || n > MAX_FILE_CHUNKS {
            return Err(Error::BadArg);
        }
        let (parent, name) = self.lookup_parent(path)?;
        if self.names.contains_key(&self.key(parent, name)) {
            return Err(Error::Exists);
        }
        let ino = self.new_ino();
        let chunks = alloc::vec![ChunkRef { id: HOLE, tag: [0u8; TAG] }; n as usize];
        self.insert_inode(
            ino,
            Inode {
                kind: Kind::File,
                parent,
                name: String::from(name),
                size: n * BLOCK as u64,
                chunks,
            },
        );
        self.maybe_commit()
    }

    /// Read up to `out.len()` bytes at `offset`. Returns how many bytes were read (fewer at the end).
    pub fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize> {
        self.alive()?;
        let ino = self.lookup(path)?;
        self.read_at_ino(ino, offset, out)
    }

    /// Write `data` at `offset`, growing the file if needed. Only the touched chunks are rewritten.
    pub fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.alive()?;
        let ino = self.lookup(path)?;
        self.write_at_ino(ino, offset, data)?;
        self.maybe_commit()
    }

    /// Open a file as a block device (its size must be a multiple of 4 KiB, as `create_volume`
    /// makes it). `Volume::flush` commits.
    pub fn open_volume(&mut self, path: &str) -> Result<Volume<'_, D, R>> {
        self.alive()?;
        let ino = self.lookup(path)?;
        let blocks = {
            let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
            if n.kind != Kind::File || n.size % BLOCK as u64 != 0 {
                return Err(Error::BadArg);
            }
            n.size / BLOCK as u64
        };
        Ok(Volume { fs: self, ino, blocks })
    }

    pub(super) fn read_at_ino(&mut self, ino: u64, offset: u64, out: &mut [u8]) -> Result<usize> {
        let size = {
            let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
            if n.kind != Kind::File {
                return Err(Error::IsDir);
            }
            n.size
        };
        if out.is_empty() || offset >= size {
            return Ok(0);
        }
        let len = core::cmp::min(out.len() as u64, size - offset) as usize;
        let end = offset + len as u64; // never more than `size`, so no overflow
        let first = offset / BLOCK as u64;
        let last = (end - 1) / BLOCK as u64;

        let mut done = 0usize;
        let mut idx = first;
        while idx <= last {
            let group_last = core::cmp::min(last, idx + BATCH as u64 - 1);
            // Which chunks of this group really exist? Holes read as zeros.
            let mut refs: Vec<ChunkRef> = Vec::new();
            let mut slot_of: Vec<Option<usize>> = Vec::new();
            {
                let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
                for k in idx..=group_last {
                    let r = n.chunks[k as usize];
                    if r.id == HOLE {
                        slot_of.push(None);
                    } else {
                        slot_of.push(Some(refs.len()));
                        refs.push(r);
                    }
                }
            }
            let mut pages = match self.store.read_chunks(&refs) {
                Ok(p) => p,
                Err(Error::Auth) => {
                    self.lockdown = true;
                    return Err(Error::Tamper);
                }
                Err(e) => return Err(e),
            };
            for (j, k) in (idx..=group_last).enumerate() {
                let from = if k == first { (offset % BLOCK as u64) as usize } else { 0 };
                let to = if k == last { ((end - 1) % BLOCK as u64) as usize + 1 } else { BLOCK };
                let take = to - from;
                match slot_of[j] {
                    Some(p) => out[done..done + take].copy_from_slice(&pages[p][from..to]),
                    None => {
                        for b in out[done..done + take].iter_mut() {
                            *b = 0;
                        }
                    }
                }
                done += take;
            }
            pages.zeroize();
            idx = group_last + 1;
        }
        Ok(len)
    }

    /// Copy-on-write range write. Does NOT commit: callers decide when (`write_at` commits by
    /// policy; `Volume::flush` commits on request).
    pub(super) fn write_at_ino(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let (old_size, old_chunks) = {
            let n = self.inodes.get(&ino).ok_or(Error::Corrupt)?;
            if n.kind != Kind::File {
                return Err(Error::IsDir);
            }
            (n.size, n.chunks.len())
        };
        let end = offset.checked_add(data.len() as u64).ok_or(Error::BadArg)?;
        let new_size = core::cmp::max(old_size, end);
        let need = blocks_for(new_size);
        if need > MAX_FILE_CHUNKS {
            return Err(Error::NoSpace);
        }
        let hole = ChunkRef { id: HOLE, tag: [0u8; TAG] };
        let first = offset / BLOCK as u64;
        let last = (end - 1) / BLOCK as u64;

        let mut updates: Vec<(usize, ChunkRef)> = Vec::new();
        let mut freed: Vec<u64> = Vec::new();
        let mut written: Vec<u64> = Vec::new();
        let mut idx = first;
        while idx <= last {
            let group_last = core::cmp::min(last, idx + BATCH as u64 - 1);
            let count = (group_last - idx + 1) as usize;
            let mut pages: Vec<[u8; BLOCK]> = alloc::vec![[0u8; BLOCK]; count];

            // Current content of chunks that are only partly overwritten (zeros for holes).
            let mut old_refs: Vec<ChunkRef> = Vec::new();
            let mut old_pos: Vec<usize> = Vec::new();
            for j in 0..count {
                let k = idx + j as u64;
                let cs = k * BLOCK as u64;
                let old = if (k as usize) < old_chunks {
                    match self.inodes.get(&ino) {
                        Some(n) => n.chunks[k as usize],
                        None => return Err(Error::Corrupt),
                    }
                } else {
                    hole
                };
                if old.id != HOLE {
                    freed.push(old.id);
                    let fully = offset <= cs && end >= cs + BLOCK as u64;
                    if !fully {
                        old_refs.push(old);
                        old_pos.push(j);
                    }
                }
            }
            if !old_refs.is_empty() {
                let mut olds = match self.store.read_chunks(&old_refs) {
                    Ok(v) => v,
                    Err(Error::Auth) => {
                        pages.zeroize();
                        self.discard(&written);
                        self.lockdown = true;
                        return Err(Error::Tamper);
                    }
                    Err(e) => {
                        pages.zeroize();
                        self.discard(&written);
                        return Err(e);
                    }
                };
                for (p, j) in old_pos.iter().enumerate() {
                    pages[*j] = olds[p];
                }
                olds.zeroize();
            }

            // Lay the new bytes over them.
            for j in 0..count {
                let cs = (idx + j as u64) * BLOCK as u64;
                let from = core::cmp::max(offset, cs);
                let to = core::cmp::min(end, cs + BLOCK as u64);
                let src = (from - offset) as usize;
                let dst = (from - cs) as usize;
                let cnt = (to - from) as usize;
                pages[j][dst..dst + cnt].copy_from_slice(&data[src..src + cnt]);
            }

            // Write them to NEW chunks.
            let mut ids: Vec<u64> = Vec::with_capacity(count);
            for _ in 0..count {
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
                Ok(refs) => {
                    for (j, r) in refs.into_iter().enumerate() {
                        updates.push((idx as usize + j, r));
                    }
                    written.extend(ids);
                }
                Err(e) => {
                    self.discard(&ids);
                    self.discard(&written);
                    return Err(e);
                }
            }
            idx = group_last + 1;
        }

        // Everything is written: only now change the file.
        let node = self.inodes.get_mut(&ino).ok_or(Error::Corrupt)?;
        if need as usize > node.chunks.len() {
            node.chunks.resize(need as usize, hole);
        }
        for (i, r) in updates {
            node.chunks[i] = r;
        }
        node.size = new_size;
        self.pending_free.extend(freed);
        self.dirty = true;
        Ok(())
    }
}

/// A KashFS file seen as a plain block device. Hand it to any filesystem or format driver; that
/// code only ever sees blocks, never the rest of your encrypted store.
pub struct Volume<'a, D: BlockDev, R: Rng> {
    fs: &'a mut Fs<D, R>,
    ino: u64,
    blocks: u64,
}

impl<'a, D: BlockDev, R: Rng> BlockDev for Volume<'a, D, R> {
    fn num_blocks(&self) -> u64 {
        self.blocks
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        if lba >= self.blocks {
            return Err(Error::OutOfRange);
        }
        let n = self.fs.read_at_ino(self.ino, lba * BLOCK as u64, buf)?;
        if n == BLOCK {
            Ok(())
        } else {
            Err(Error::Io)
        }
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        if lba >= self.blocks {
            return Err(Error::OutOfRange);
        }
        self.fs.write_at_ino(self.ino, lba * BLOCK as u64, buf)
    }

    /// Commit: makes every block written so far durable (and erases the chunks it replaced).
    fn flush(&mut self) -> Result<()> {
        self.fs.commit()
    }
}
