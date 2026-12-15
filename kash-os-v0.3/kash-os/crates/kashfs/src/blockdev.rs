//! The only thing the filesystem needs from your kernel: read/write whole 4 KiB blocks.
//! Implement `BlockDev` for your ATA / SD / virtio driver and you are done.

use crate::{Error, Result, BLOCK};
use alloc::vec::Vec;

pub trait BlockDev {
    fn num_blocks(&self) -> u64;
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()>;
    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()>;
    /// Must not return until everything written so far is on the medium
    /// (cache flush / FUA). The whole security story depends on this being honest.
    fn flush(&mut self) -> Result<()>;

    /// Read `bufs.len()` consecutive blocks starting at `lba`.
    /// Override this with ONE multi-block command (SD CMD18) in your driver: the card pays its
    /// per-command delay once instead of once per block, which is much faster than a loop.
    fn read_blocks(&mut self, lba: u64, bufs: &mut [[u8; BLOCK]]) -> Result<()> {
        for (i, b) in bufs.iter_mut().enumerate() {
            self.read_block(lba + i as u64, b)?;
        }
        Ok(())
    }

    /// Write consecutive blocks. Override with ONE multi-block command (SD CMD25).
    fn write_blocks(&mut self, lba: u64, bufs: &[[u8; BLOCK]]) -> Result<()> {
        for (i, b) in bufs.iter().enumerate() {
            self.write_block(lba + i as u64, b)?;
        }
        Ok(())
    }

    /// Optional hardware discard / TRIM hint for `len_blocks` starting at `lba` (H-11).
    /// Returns `Ok(true)` if executed by hardware, `Ok(false)` if unsupported.
    fn trim_range(&mut self, _lba: u64, _len_blocks: u64) -> Result<bool> {
        Ok(false)
    }

    /// Optional hardware cryptographic sanitize request (H-11).
    fn sanitize(&mut self) -> Result<bool> {
        Ok(false)
    }

    /// Upper exclusive writable LBA bound (used by `ProtectedOuterDev` so random allocation
    /// stays below hidden volume LBAs while still seeing full disk size).
    fn max_writable_lba(&self) -> u64 {
        self.num_blocks()
    }
}

/// RAM-backed device for tests and early bring-up.
#[derive(Clone)]
pub struct MemDev {
    data: Vec<u8>,
}

impl MemDev {
    pub fn new(blocks: u64) -> Self {
        MemDev { data: alloc::vec![0u8; blocks as usize * BLOCK] }
    }

    /// Construct from raw block-aligned bytes (for forensic / tamper / truncation tests).
    pub fn from_raw(data: Vec<u8>) -> Self {
        MemDev { data }
    }

    /// Mutable access to raw device bytes for corruption / tamper / size-injection tests.
    pub fn raw_mut(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }

    /// Raw bytes of the whole "disk" (what a forensic examiner would see).
    pub fn raw(&self) -> &[u8] {
        &self.data
    }

    fn offset(&self, lba: u64) -> Result<usize> {
        if lba >= self.num_blocks() {
            return Err(Error::OutOfRange);
        }
        Ok(lba as usize * BLOCK)
    }
}

impl BlockDev for MemDev {
    fn num_blocks(&self) -> u64 {
        (self.data.len() / BLOCK) as u64
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        let off = self.offset(lba)?;
        buf.copy_from_slice(&self.data[off..off + BLOCK]);
        Ok(())
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        let off = self.offset(lba)?;
        self.data[off..off + BLOCK].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// File-backed device for host tools (mkfs, fsck, experiments). Not for the kernel.
#[cfg(feature = "std")]
pub struct FileDev {
    file: std::fs::File,
    blocks: u64,
}

#[cfg(feature = "std")]
impl FileDev {
    pub fn create(path: &std::path::Path, blocks: u64) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)?;
        file.set_len(blocks * BLOCK as u64)?;
        Ok(FileDev { file, blocks })
    }
}

#[cfg(feature = "std")]
impl BlockDev for FileDev {
    fn num_blocks(&self) -> u64 {
        self.blocks
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        if lba >= self.blocks {
            return Err(Error::OutOfRange);
        }
        self.file
            .seek(SeekFrom::Start(lba * BLOCK as u64))
            .map_err(|_| Error::Io)?;
        self.file.read_exact(buf).map_err(|_| Error::Io)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        if lba >= self.blocks {
            return Err(Error::OutOfRange);
        }
        self.file
            .seek(SeekFrom::Start(lba * BLOCK as u64))
            .map_err(|_| Error::Io)?;
        self.file.write_all(buf).map_err(|_| Error::Io)
    }

    fn flush(&mut self) -> Result<()> {
        self.file.sync_all().map_err(|_| Error::Io)
    }

    fn read_blocks(&mut self, lba: u64, bufs: &mut [[u8; BLOCK]]) -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        let end = lba.checked_add(bufs.len() as u64).ok_or(Error::OutOfRange)?;
        if end > self.blocks {
            return Err(Error::OutOfRange);
        }
        self.file
            .seek(SeekFrom::Start(lba * BLOCK as u64))
            .map_err(|_| Error::Io)?;
        for b in bufs.iter_mut() {
            self.file.read_exact(b).map_err(|_| Error::Io)?;
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, bufs: &[[u8; BLOCK]]) -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let end = lba.checked_add(bufs.len() as u64).ok_or(Error::OutOfRange)?;
        if end > self.blocks {
            return Err(Error::OutOfRange);
        }
        self.file
            .seek(SeekFrom::Start(lba * BLOCK as u64))
            .map_err(|_| Error::Io)?;
        for b in bufs.iter() {
            self.file.write_all(b).map_err(|_| Error::Io)?;
        }
        Ok(())
    }
}
