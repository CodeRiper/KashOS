//! Safe `#![forbid(unsafe_code)]` TAR (ustar) and ZIP local-header validator
//! and bounded extractor for KashOS first-party Archive Tool (`.kapp`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Default maximum entry count per archive.
pub const MAX_ENTRIES: usize = 256;
/// Default maximum single-entry extracted size (16 MiB).
pub const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum total extracted size (64 MiB).
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum allowed decompression ratio for compressed ZIP entries.
pub const MAX_RATIO: u64 = 100;

/// Archive validation and extraction errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveError {
    /// Input buffer truncated mid-header or mid-entry.
    Truncated,
    /// Invalid magic bytes or checksum.
    BadFormat,
    /// Path escapes root (`..`), starts with `/`, or contains NUL/backslash.
    UnsafePath,
    /// Symlink, hardlink, device node, or FIFO entry rejected.
    UnsafeEntryType(u8),
    /// Duplicate archive entry path.
    DuplicatePath,
    /// Too many entries.
    TooManyEntries,
    /// Entry or total size exceeds safety cap.
    SizeLimitExceeded,
    /// Compression ratio exceeds bomb limit.
    CompressionBomb,
    /// Unsupported compression method (only stored=0 supported in bare extractor).
    UnsupportedMethod(u16),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "archive truncated"),
            Self::BadFormat => write!(f, "invalid archive header or checksum"),
            Self::UnsafePath => write!(f, "unsafe archive path rejected"),
            Self::UnsafeEntryType(t) => write!(f, "unsafe archive entry type {t}"),
            Self::DuplicatePath => write!(f, "duplicate archive path"),
            Self::TooManyEntries => write!(f, "too many archive entries"),
            Self::SizeLimitExceeded => write!(f, "archive size limit exceeded"),
            Self::CompressionBomb => write!(f, "compression bomb ratio exceeded"),
            Self::UnsupportedMethod(m) => write!(f, "unsupported zip method {m}"),
        }
    }
}

/// Validated archive entry metadata and borrowed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry<'a> {
    /// Normalized relative entry path.
    pub path: String,
    /// Whether entry is a directory.
    pub is_dir: bool,
    /// Uncompressed payload bytes (empty for directories).
    pub data: &'a [u8],
}

/// Reject absolute paths, parent traversal (`..`), backslashes, NUL bytes, and empty segments.
pub fn validate_safe_path(raw: &str) -> Result<String, ArchiveError> {
    if raw.is_empty() || raw.len() > 255 {
        return Err(ArchiveError::UnsafePath);
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains('\0') || raw.contains('\\') {
        return Err(ArchiveError::UnsafePath);
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ArchiveError::UnsafePath);
    }
    for comp in trimmed.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(ArchiveError::UnsafePath);
        }
    }
    Ok(String::from(trimmed))
}

fn parse_octal(field: &[u8]) -> Result<u64, ArchiveError> {
    let mut val: u64 = 0;
    let mut started = false;
    for &b in field {
        if b == 0 || b == b' ' {
            if started {
                break;
            }
            continue;
        }
        if !(b'0'..=b'7').contains(&b) {
            return Err(ArchiveError::BadFormat);
        }
        started = true;
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(ArchiveError::SizeLimitExceeded)?;
    }
    Ok(val)
}

fn verify_tar_checksum(hdr: &[u8]) -> Result<(), ArchiveError> {
    let ck_slice = hdr.get(148..156).ok_or(ArchiveError::Truncated)?;
    let expected = parse_octal(ck_slice)?;
    let mut sum: u64 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&i) {
            sum += u64::from(b' ');
        } else {
            sum += u64::from(b);
        }
    }
    if sum != expected {
        return Err(ArchiveError::BadFormat);
    }
    Ok(())
}

/// Validate and extract entries from a POSIX ustar TAR buffer.
pub fn parse_tar(buf: &[u8]) -> Result<Vec<ArchiveEntry<'_>>, ArchiveError> {
    let mut off: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut out: Vec<ArchiveEntry<'_>> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    while off < buf.len() {
        let hdr = buf.get(off..off.saturating_add(512)).ok_or(ArchiveError::Truncated)?;
        if hdr.len() < 512 {
            return Err(ArchiveError::Truncated);
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        verify_tar_checksum(hdr)?;

        let name_raw = hdr.get(0..100).ok_or(ArchiveError::Truncated)?;
        let end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        let name_str = core::str::from_utf8(name_raw.get(..end).unwrap_or(&[]))
            .map_err(|_| ArchiveError::BadFormat)?;
        let safe_path = validate_safe_path(name_str)?;

        let typeflag = *hdr.get(156).ok_or(ArchiveError::Truncated)?;
        let is_dir = match typeflag {
            0 | b'0' => false,
            b'5' => true,
            other => return Err(ArchiveError::UnsafeEntryType(other)),
        };

        let size = parse_octal(hdr.get(124..136).ok_or(ArchiveError::Truncated)?)?;
        if size > MAX_ENTRY_BYTES {
            return Err(ArchiveError::SizeLimitExceeded);
        }
        total_bytes = total_bytes.checked_add(size).ok_or(ArchiveError::SizeLimitExceeded)?;
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(ArchiveError::SizeLimitExceeded);
        }
        if out.len() >= MAX_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }
        if seen.iter().any(|s| s == &safe_path) {
            return Err(ArchiveError::DuplicatePath);
        }

        let data_start = off.checked_add(512).ok_or(ArchiveError::Truncated)?;
        let size_usize = usize::try_from(size).map_err(|_| ArchiveError::SizeLimitExceeded)?;
        let data_end = data_start.checked_add(size_usize).ok_or(ArchiveError::Truncated)?;
        let data = buf.get(data_start..data_end).ok_or(ArchiveError::Truncated)?;
        let padded = (size_usize.saturating_add(511) / 512).saturating_mul(512);
        off = data_start.checked_add(padded).ok_or(ArchiveError::Truncated)?;

        seen.push(safe_path.clone());
        out.push(ArchiveEntry {
            path: safe_path,
            is_dir,
            data,
        });
    }
    Ok(out)
}

/// Validate and parse stored (method=0) ZIP local-file-header entries with bomb checks.
pub fn parse_zip_stored(buf: &[u8]) -> Result<Vec<ArchiveEntry<'_>>, ArchiveError> {
    let mut off: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut out: Vec<ArchiveEntry<'_>> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    while off < buf.len() {
        let sig = buf.get(off..off.saturating_add(4)).ok_or(ArchiveError::Truncated)?;
        if sig == [0x50, 0x4b, 0x01, 0x02] || sig == [0x50, 0x4b, 0x05, 0x06] {
            break; // Central directory or EOCD
        }
        if sig != [0x50, 0x4b, 0x03, 0x04] {
            return Err(ArchiveError::BadFormat);
        }
        let hdr = buf.get(off..off.saturating_add(30)).ok_or(ArchiveError::Truncated)?;
        let method = u16::from_le_bytes([
            *hdr.get(8).ok_or(ArchiveError::Truncated)?,
            *hdr.get(9).ok_or(ArchiveError::Truncated)?,
        ]);
        let comp_size = u64::from(u32::from_le_bytes([
            *hdr.get(18).ok_or(ArchiveError::Truncated)?,
            *hdr.get(19).ok_or(ArchiveError::Truncated)?,
            *hdr.get(20).ok_or(ArchiveError::Truncated)?,
            *hdr.get(21).ok_or(ArchiveError::Truncated)?,
        ]));
        let uncomp_size = u64::from(u32::from_le_bytes([
            *hdr.get(22).ok_or(ArchiveError::Truncated)?,
            *hdr.get(23).ok_or(ArchiveError::Truncated)?,
            *hdr.get(24).ok_or(ArchiveError::Truncated)?,
            *hdr.get(25).ok_or(ArchiveError::Truncated)?,
        ]));
        let name_len = usize::from(u16::from_le_bytes([
            *hdr.get(26).ok_or(ArchiveError::Truncated)?,
            *hdr.get(27).ok_or(ArchiveError::Truncated)?,
        ]));
        let extra_len = usize::from(u16::from_le_bytes([
            *hdr.get(28).ok_or(ArchiveError::Truncated)?,
            *hdr.get(29).ok_or(ArchiveError::Truncated)?,
        ]));

        if uncomp_size > MAX_ENTRY_BYTES {
            return Err(ArchiveError::SizeLimitExceeded);
        }
        if comp_size > 0 && uncomp_size / comp_size > MAX_RATIO {
            return Err(ArchiveError::CompressionBomb);
        }
        if method != 0 {
            return Err(ArchiveError::UnsupportedMethod(method));
        }
        if comp_size != uncomp_size {
            return Err(ArchiveError::BadFormat);
        }
        total_bytes = total_bytes.checked_add(uncomp_size).ok_or(ArchiveError::SizeLimitExceeded)?;
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(ArchiveError::SizeLimitExceeded);
        }
        if out.len() >= MAX_ENTRIES {
            return Err(ArchiveError::TooManyEntries);
        }

        let name_start = off.checked_add(30).ok_or(ArchiveError::Truncated)?;
        let name_end = name_start.checked_add(name_len).ok_or(ArchiveError::Truncated)?;
        let name_bytes = buf.get(name_start..name_end).ok_or(ArchiveError::Truncated)?;
        let name_raw = core::str::from_utf8(name_bytes).map_err(|_| ArchiveError::BadFormat)?;
        let is_dir = name_raw.ends_with('/');
        let safe_path = validate_safe_path(name_raw)?;
        if seen.iter().any(|s| s == &safe_path) {
            return Err(ArchiveError::DuplicatePath);
        }

        let data_start = name_end.checked_add(extra_len).ok_or(ArchiveError::Truncated)?;
        let sz_u = usize::try_from(comp_size).map_err(|_| ArchiveError::SizeLimitExceeded)?;
        let data_end = data_start.checked_add(sz_u).ok_or(ArchiveError::Truncated)?;
        let data = buf.get(data_start..data_end).ok_or(ArchiveError::Truncated)?;
        off = data_end;

        seen.push(safe_path.clone());
        out.push(ArchiveEntry {
            path: safe_path,
            is_dir,
            data,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tar_entry(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        if let Some(dst) = hdr.get_mut(..nb.len().min(100)) {
            if let Some(src) = nb.get(..dst.len()) {
                dst.copy_from_slice(src);
            }
        }
        if let Some(dst) = hdr.get_mut(124..136) {
            let s = alloc::format!("{:011o}\0", payload.len());
            dst.copy_from_slice(s.as_bytes());
        }
        if let Some(dst) = hdr.get_mut(148..156) {
            dst.fill(b' ');
        }
        if let Some(t) = hdr.get_mut(156) {
            *t = typeflag;
        }
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        if let Some(dst) = hdr.get_mut(148..156) {
            let s = alloc::format!("{sum:06o}\0 ");
            dst.copy_from_slice(s.as_bytes());
        }
        let mut out = Vec::from(hdr);
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        out
    }

    #[test]
    fn tar_valid_and_malicious_controls() -> Result<(), ArchiveError> {
        let mut arc = build_tar_entry("docs/readme.txt", b'0', b"KashOS safe tar");
        arc.resize(arc.len() + 1024, 0);
        let parsed = parse_tar(&arc)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.first().map(|e| e.path.as_str()), Some("docs/readme.txt"));
        assert_eq!(parsed.first().map(|e| e.data), Some(b"KashOS safe tar".as_slice()));

        // Positive controls: traversal, absolute path, symlink, duplicate.
        let mut trav = build_tar_entry("../etc/passwd", b'0', b"x");
        trav.resize(trav.len() + 1024, 0);
        assert_eq!(parse_tar(&trav), Err(ArchiveError::UnsafePath));

        let mut sym = build_tar_entry("link", b'2', b"");
        sym.resize(sym.len() + 1024, 0);
        assert_eq!(parse_tar(&sym), Err(ArchiveError::UnsafeEntryType(b'2')));

        let mut dup = build_tar_entry("a.txt", b'0', b"1");
        dup.extend_from_slice(&build_tar_entry("a.txt", b'0', b"2"));
        dup.resize(dup.len() + 1024, 0);
        assert_eq!(parse_tar(&dup), Err(ArchiveError::DuplicatePath));
        Ok(())
    }

    #[test]
    fn zip_stored_and_bomb_control() -> Result<(), ArchiveError> {
        let mut z = Vec::new();
        z.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&5u32.to_le_bytes()); // comp
        z.extend_from_slice(&5u32.to_le_bytes()); // uncomp
        z.extend_from_slice(&5u16.to_le_bytes()); // name len
        z.extend_from_slice(&0u16.to_le_bytes()); // extra len
        z.extend_from_slice(b"a.txt");
        z.extend_from_slice(b"hello");
        z.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        let entries = parse_zip_stored(&z)?;
        assert_eq!(entries.len(), 1);

        // Positive control: compression bomb ratio 1000:1 MUST fail.
        let mut bomb = z.clone();
        if let Some(dst) = bomb.get_mut(18..26) {
            dst.copy_from_slice(&[10, 0, 0, 0, 0x10, 0x27, 0, 0]); // comp=10, uncomp=10000
        }
        assert_eq!(parse_zip_stored(&bomb), Err(ArchiveError::CompressionBomb));
        Ok(())
    }
}
