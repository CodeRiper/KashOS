//! Plausible-deniability hidden volume and decoy offset wrappers (H-6, H-7).
//!
//! Zero metadata or pointers to any hidden volume exist anywhere on disk. The hidden volume
//! occupies an upper offset slice `[hidden_start .. total_blocks)` inside the partition's
//! CSPRNG-padded free space.

use crate::blockdev::BlockDev;
use crate::{Error, Result, BLOCK};

/// Minimum total 4 KiB blocks needed to host both an outer and a hidden volume.
pub const MIN_HIDDEN_CONTAINER_BLOCKS: u64 = 32;

/// Compute deterministic default `(hidden_start_block, hidden_len_blocks)` for a partition of `total_blocks`.
pub fn hidden_region(total_blocks: u64) -> Result<(u64, u64)> {
    if total_blocks < MIN_HIDDEN_CONTAINER_BLOCKS {
        return Err(Error::NoSpace);
    }
    let start = total_blocks / 2;
    let len = total_blocks - start;
    Ok((start, len))
}

/// Block device slice exposing `[base_lba .. base_lba + len_blocks)` as LBAs `0..len_blocks`.
pub struct SliceBlockDev<D: BlockDev> {
    inner: D,
    base_lba: u64,
    len_blocks: u64,
}

impl<D: BlockDev> SliceBlockDev<D> {
    pub fn new(inner: D, base_lba: u64, len_blocks: u64) -> Result<Self> {
        if base_lba.saturating_add(len_blocks) > inner.num_blocks() || len_blocks == 0 {
            return Err(Error::OutOfRange);
        }
        Ok(Self { inner, base_lba, len_blocks })
    }

    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: BlockDev> BlockDev for SliceBlockDev<D> {
    fn num_blocks(&self) -> u64 {
        self.len_blocks
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        if lba >= self.len_blocks {
            return Err(Error::OutOfRange);
        }
        self.inner.read_block(self.base_lba + lba, buf)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        if lba >= self.len_blocks {
            return Err(Error::OutOfRange);
        }
        self.inner.write_block(self.base_lba + lba, buf)
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }

    fn trim_range(&mut self, lba: u64, len_blocks: u64) -> Result<bool> {
        if lba.saturating_add(len_blocks) > self.len_blocks {
            return Err(Error::OutOfRange);
        }
        self.inner.trim_range(self.base_lba + lba, len_blocks)
    }
}

/// Outer volume wrapper that prevents outer allocations/padding from overwriting `[protect_from ..]`
/// when the user knows a hidden volume is present (`protect_from` lives ONLY in RAM, never on disk).
pub struct ProtectedOuterDev<D: BlockDev> {
    inner: D,
    protect_from: u64,
}

impl<D: BlockDev> ProtectedOuterDev<D> {
    pub fn new(inner: D, protect_from: u64) -> Self {
        Self { inner, protect_from }
    }

    pub fn protect_from(&self) -> u64 {
        self.protect_from
    }

    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: BlockDev> BlockDev for ProtectedOuterDev<D> {
    fn num_blocks(&self) -> u64 {
        self.inner.num_blocks()
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        self.inner.read_block(lba, buf)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        if lba >= self.protect_from {
            return Err(Error::NoSpace);
        }
        self.inner.write_block(lba, buf)
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }

    fn max_writable_lba(&self) -> u64 {
        self.protect_from.min(self.inner.num_blocks())
    }
}
