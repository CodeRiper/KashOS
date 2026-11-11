/// Errors a block device can report.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockError {
    /// The sector range is outside the device.
    OutOfRange,
    /// The buffer is empty or not a multiple of the sector size.
    BadLength,
    /// The device failed.
    Io,
    /// Authenticated decryption failed: the data was modified or is corrupt.
    /// Never ignore this; surface it as [`FsError::Corrupt`](crate::FsError::Corrupt).
    Integrity,
}

/// A device that stores fixed-size sectors.
///
/// In Kash the chain is: disk driver (sees only ciphertext) -> crypt component (holds
/// the key, authenticates every sector) -> **your filesystem** (sees plaintext sectors
/// and never a key).
pub trait BlockDev {
    /// Bytes per sector (a power of two, for example 512 or 4096).
    fn sector_size(&self) -> u32;
    /// Number of sectors.
    fn sector_count(&self) -> u64;
    /// Read whole sectors starting at `lba`. `buf.len()` must be a multiple of the sector size.
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError>;
    /// Write whole sectors starting at `lba`.
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockError>;
    /// Make all earlier writes durable.
    fn flush(&mut self) -> Result<(), BlockError>;
}

/// The argument check every [`BlockDev`] implementation should run first.
/// Never panics, never overflows.
pub fn check_range(
    sector_size: u32,
    sector_count: u64,
    lba: u64,
    len: usize,
) -> Result<(), BlockError> {
    let ss = u64::from(sector_size);
    let len = u64::try_from(len).map_err(|_| BlockError::BadLength)?;
    if ss == 0 || len == 0 || len % ss != 0 {
        return Err(BlockError::BadLength);
    }
    let end = lba.checked_add(len / ss).ok_or(BlockError::OutOfRange)?;
    if end > sector_count {
        return Err(BlockError::OutOfRange);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_checks() {
        assert_eq!(check_range(512, 10, 0, 512), Ok(()));
        assert_eq!(check_range(512, 10, 9, 512), Ok(()));
        assert_eq!(check_range(512, 10, 0, 5120), Ok(()));
        assert_eq!(check_range(512, 10, 10, 512), Err(BlockError::OutOfRange));
        assert_eq!(check_range(512, 10, 9, 1024), Err(BlockError::OutOfRange));
        assert_eq!(check_range(512, 10, u64::MAX, 512), Err(BlockError::OutOfRange));
        assert_eq!(check_range(512, 10, 0, 0), Err(BlockError::BadLength));
        assert_eq!(check_range(512, 10, 0, 100), Err(BlockError::BadLength));
        assert_eq!(check_range(0, 10, 0, 512), Err(BlockError::BadLength));
    }
}
