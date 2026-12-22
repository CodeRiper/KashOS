//! Encrypted ciphertext backup/export & verified import (Part C item 6).
//!
//! Exports a KashFS volume as raw ciphertext blocks (zero plaintext ever leaves the store)
//! plus the BLAKE3 Merkle root and a keyed BLAKE3 authentication tag computed with the
//! caller's export key. `import_bundle` verifies the MAC and Merkle root BEFORE writing
//! a single block to the target device.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;

use crate::blockdev::BlockDev;
use crate::merkle;
use crate::{Error, Result, BLOCK};

const BUNDLE_MAGIC: &[u8; 8] = b"KFSBAK01";
const HEADER_LEN: usize = 8 + 8 + 32 + 32; // magic + block_count + merkle_root + mac
const MAC_DOMAIN: &[u8] = b"kashfs/v1/backup-mac";

fn compute_mac(key: &[u8; 32], block_count: u64, merkle_root: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(MAC_DOMAIN);
    h.update(&block_count.to_le_bytes());
    h.update(merkle_root);
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

/// Export raw ciphertext blocks `[0..dev.num_blocks())` into a MAC-authenticated bundle.
pub fn export_bundle<D: BlockDev + ?Sized>(dev: &mut D, export_key: &[u8; 32]) -> Result<Vec<u8>> {
    let count = dev.num_blocks();
    let total_bytes = HEADER_LEN
        .checked_add((count as usize).checked_mul(BLOCK).ok_or(Error::OutOfRange)?)
        .ok_or(Error::OutOfRange)?;
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0u8; 32]); // merkle_root (filled after hashing blocks)
    out.extend_from_slice(&[0u8; 32]); // mac (filled after computing root)

    let mut buf = [0u8; BLOCK];
    let mut leaves = Vec::with_capacity(count as usize);
    for id in 0..count {
        dev.read_block(id, &mut buf)?;
        leaves.push(merkle::leaf_hash(id, &buf));
        out.extend_from_slice(&buf);
    }
    let root = merkle::root_from_leaves(&leaves);
    let mac = compute_mac(export_key, count, &root, &out[HEADER_LEN..]);
    out[16..48].copy_from_slice(&root);
    out[48..80].copy_from_slice(&mac);
    Ok(out)
}

/// Verify and import an encrypted backup bundle into `dst`. Refuses on ANY 1-byte tamper,
/// wrong key, truncated payload, or Merkle root mismatch before touching `dst`.
pub fn import_bundle<D: BlockDev + ?Sized>(
    bundle: &[u8],
    export_key: &[u8; 32],
    dst: &mut D,
) -> Result<(u64, [u8; 32])> {
    if bundle.len() < HEADER_LEN || &bundle[..8] != BUNDLE_MAGIC {
        return Err(Error::Corrupt);
    }
    let count = u64::from_le_bytes([
        bundle[8], bundle[9], bundle[10], bundle[11], bundle[12], bundle[13], bundle[14], bundle[15],
    ]);
    let expected_len = HEADER_LEN
        .checked_add((count as usize).checked_mul(BLOCK).ok_or(Error::Corrupt)?)
        .ok_or(Error::Corrupt)?;
    if bundle.len() != expected_len || count > dst.num_blocks() {
        return Err(Error::Corrupt);
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&bundle[16..48]);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&bundle[48..80]);

    let payload = &bundle[HEADER_LEN..];
    let actual_mac = compute_mac(export_key, count, &root, payload);
    if !bool::from(actual_mac.ct_eq(&mac)) {
        return Err(Error::Tamper);
    }

    let mut leaves = Vec::with_capacity(count as usize);
    let mut blk = [0u8; BLOCK];
    for id in 0..count {
        let off = (id as usize) * BLOCK;
        blk.copy_from_slice(&payload[off..off + BLOCK]);
        leaves.push(merkle::leaf_hash(id, &blk));
    }
    let actual_root = merkle::root_from_leaves(&leaves);
    if !bool::from(actual_root.ct_eq(&root)) {
        return Err(Error::Tamper);
    }

    for id in 0..count {
        let off = (id as usize) * BLOCK;
        blk.copy_from_slice(&payload[off..off + BLOCK]);
        dst.write_block(id, &blk)?;
    }
    dst.flush()?;
    Ok((count, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;

    #[test]
    fn export_import_roundtrip_and_tamper_rejected() {
        let key = [0x42u8; 32];
        let mut src = MemDev::new(8);
        for i in 0..8u64 {
            let mut b = [0u8; BLOCK];
            b.fill((i as u8).wrapping_mul(37).wrapping_add(11));
            src.write_block(i, &b).unwrap();
        }
        let bundle = export_bundle(&mut src, &key).unwrap();
        let mut dst = MemDev::new(8);
        let (cnt, _root) = import_bundle(&bundle, &key, &mut dst).unwrap();
        assert_eq!(cnt, 8);
        for i in 0..8u64 {
            let mut a = [0u8; BLOCK];
            let mut b = [0u8; BLOCK];
            src.read_block(i, &mut a).unwrap();
            dst.read_block(i, &mut b).unwrap();
            assert_eq!(a, b);
        }

        // Positive control 1: flip 1 byte in ciphertext -> refused before writing dst.
        let mut bad = bundle.clone();
        bad[HEADER_LEN + 17] ^= 0x01;
        let mut dst2 = MemDev::new(8);
        assert_eq!(import_bundle(&bad, &key, &mut dst2).unwrap_err(), Error::Tamper);

        // Positive control 2: wrong export key -> refused.
        let wrong_key = [0x99u8; 32];
        assert_eq!(import_bundle(&bundle, &wrong_key, &mut dst2).unwrap_err(), Error::Tamper);
    }
}
