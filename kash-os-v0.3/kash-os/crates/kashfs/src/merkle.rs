//! BLAKE3 Merkle tree over all ciphertext chunks (H-3).
//!
//! Every leaf hashes `(domain || chunk_lba || ciphertext_4096)`. The root is stored inside the
//! AEAD-authenticated A/B root records (`blocks 1..=2`). Detects modification, reordering,
//! truncation, and chunk injection.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;

use crate::blockdev::BlockDev;
use crate::{Error, Result, BLOCK};

const LEAF_DOMAIN: &[u8] = b"kashfs/v1/merkle-leaf";
const NODE_DOMAIN: &[u8] = b"kashfs/v1/merkle-node";
const PAD_DOMAIN: &[u8] = b"kashfs/v1/merkle-pad";
const EMPTY_DOMAIN: &[u8] = b"kashfs/v1/merkle-empty";

#[inline]
pub fn leaf_hash(block_idx: u64, ciphertext: &[u8; BLOCK]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(LEAF_DOMAIN);
    h.update(&block_idx.to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

#[inline]
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

#[inline]
fn odd_hash(left: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(PAD_DOMAIN);
    h.update(left);
    *h.finalize().as_bytes()
}

pub fn empty_root() -> [u8; 32] {
    *blake3::hash(EMPTY_DOMAIN).as_bytes()
}

/// Collapse a list of 32-byte leaf hashes into a single 32-byte BLAKE3 Merkle root.
pub fn root_from_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(odd_hash(&level[i]));
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Compute the BLAKE3 Merkle root directly from raw ciphertext blocks on `dev` at `[start_lba .. start_lba + count)`.
pub fn root_from_dev<D: BlockDev + ?Sized>(dev: &mut D, start_lba: u64, count: u64) -> Result<[u8; 32]> {
    if count == 0 {
        return Ok(empty_root());
    }
    if start_lba.saturating_add(count) > dev.num_blocks() {
        return Err(Error::OutOfRange);
    }
    let mut leaves = Vec::with_capacity(count as usize);
    let mut buf = [0u8; BLOCK];
    for id in 0..count {
        dev.read_block(start_lba + id, &mut buf)?;
        leaves.push(leaf_hash(id, &buf));
    }
    Ok(root_from_leaves(&leaves))
}

/// Verify raw ciphertext blocks `[start_lba .. start_lba + count)` against `expected_root`.
pub fn verify_dev<D: BlockDev + ?Sized>(
    dev: &mut D,
    start_lba: u64,
    count: u64,
    expected_root: &[u8; 32],
) -> Result<()> {
    #[cfg(feature = "no-merkle-verify")]
    {
        let _ = (dev, start_lba, count, expected_root);
        return Ok(());
    }
    #[cfg(not(feature = "no-merkle-verify"))]
    {
        let actual = root_from_dev(dev, start_lba, count)?;
        if actual.ct_eq(expected_root).unwrap_u8() != 1 {
            return Err(Error::Tamper);
        }
        Ok(())
    }
}

/// Human-readable 4-word storage epoch fingerprint (Part C item 5).
/// Derived from `(generation, merkle_root)` via BLAKE3 so restoring an older disk
/// snapshot visibly changes the 4 words on the lock screen and Settings > Storage.
pub fn epoch_words(generation: u64, merkle_root: &[u8; 32]) -> [&'static str; 4] {
    const WORDS: [&str; 64] = [
        "amber", "anchor", "arch", "ash", "atlas", "bark", "basin", "beacon",
        "birch", "blade", "bloom", "bolt", "briar", "brook", "cairn", "cedar",
        "chalk", "cinder", "cliff", "cloud", "cobalt", "coral", "crane", "crest",
        "drift", "dune", "ember", "fern", "flint", "forge", "frost", "gale",
        "glass", "grove", "harbor", "haven", "heath", "iron", "ivory", "jade",
        "kelp", "lantern", "larch", "ledge", "linen", "lotus", "maple", "marsh",
        "moss", "nexus", "oat", "onyx", "orchid", "pebble", "pine", "plume",
        "quartz", "quill", "reed", "ridge", "river", "sage", "slate", "spruce",
    ];
    let mut h = blake3::Hasher::new();
    h.update(b"kashfs/v1/storage-epoch-words");
    h.update(&generation.to_le_bytes());
    h.update(merkle_root);
    let digest = h.finalize();
    let b = digest.as_bytes();
    [
        WORDS[(b[0] as usize) & 63],
        WORDS[(b[1] as usize) & 63],
        WORDS[(b[2] as usize) & 63],
        WORDS[(b[3] as usize) & 63],
    ]
}

/// Inclusion proof node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling: Option<[u8; 32]>,
    pub is_right: bool,
}

/// Build an inclusion proof for leaf index `target` within `leaves`.
pub fn build_proof(leaves: &[[u8; 32]], mut target: usize) -> Result<Vec<ProofStep>> {
    if target >= leaves.len() {
        return Err(Error::OutOfRange);
    }
    let mut level = leaves.to_vec();
    let mut proof = Vec::new();
    while level.len() > 1 {
        let is_right = (target & 1) == 1;
        let sib_idx = if is_right { target - 1 } else { target + 1 };
        let sibling = if sib_idx < level.len() {
            Some(level[sib_idx])
        } else {
            None
        };
        proof.push(ProofStep { sibling, is_right });

        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(odd_hash(&level[i]));
            }
            i += 2;
        }
        level = next;
        target /= 2;
    }
    Ok(proof)
}

/// Verify an inclusion proof against `expected_root`.
pub fn verify_proof(leaf: &[u8; 32], proof: &[ProofStep], expected_root: &[u8; 32]) -> Result<()> {
    #[cfg(feature = "no-merkle-verify")]
    {
        let _ = (leaf, proof, expected_root);
        return Ok(());
    }
    #[cfg(not(feature = "no-merkle-verify"))]
    {
        let mut cur = *leaf;
        for step in proof {
            cur = match step.sibling {
                Some(sib) => {
                    if step.is_right {
                        node_hash(&sib, &cur)
                    } else {
                        node_hash(&cur, &sib)
                    }
                }
                None => odd_hash(&cur),
            };
        }
        if cur.ct_eq(expected_root).unwrap_u8() != 1 {
            return Err(Error::Tamper);
        }
        Ok(())
    }
}

/// Bounded decoder for fuzzing serialized Merkle verification frames (`H-13`).
pub fn fuzz_verify_frame(input: &[u8]) -> Result<()> {
    if input.len() < 64 {
        return Err(Error::BadArg);
    }
    let mut expected_root = [0u8; 32];
    expected_root.copy_from_slice(&input[..32]);
    let mut leaf = [0u8; 32];
    leaf.copy_from_slice(&input[32..64]);
    let mut rest = &input[64..];
    let mut proof = Vec::new();
    while rest.len() >= 34 && proof.len() < 64 {
        let has_sib = rest[0] & 1 != 0;
        let is_right = rest[1] & 1 != 0;
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&rest[2..34]);
        proof.push(ProofStep {
            sibling: if has_sib { Some(sib) } else { None },
            is_right,
        });
        rest = &rest[34..];
    }
    verify_proof(&leaf, &proof, &expected_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;

    #[test]
    fn detects_modify_reorder_truncate_and_inject() {
        let mut dev = MemDev::new(16);
        let mut blocks = Vec::new();
        for i in 0..8u64 {
            let b = [(i as u8).wrapping_mul(37).wrapping_add(11); BLOCK];
            dev.write_block(2 + i, &b).unwrap();
            blocks.push(leaf_hash(i, &b));
        }
        let root = root_from_dev(&mut dev, 2, 8).unwrap();
        assert_eq!(root, root_from_leaves(&blocks));
        verify_dev(&mut dev, 2, 8, &root).unwrap();

        // Proof verification
        let p3 = build_proof(&blocks, 3).unwrap();
        verify_proof(&blocks[3], &p3, &root).unwrap();

        // Truncate detection
        assert_eq!(verify_dev(&mut dev, 2, 7, &root).unwrap_err(), Error::Tamper);
        // Inject extra block detection (check count + 1)
        assert_eq!(verify_dev(&mut dev, 2, 9, &root).unwrap_err(), Error::Tamper);

        // Reorder chunks 2 & 3 -> detected because leaf binds index
        let mut b2 = [0u8; BLOCK];
        let mut b3 = [0u8; BLOCK];
        dev.read_block(4, &mut b2).unwrap();
        dev.read_block(5, &mut b3).unwrap();
        dev.write_block(4, &b3).unwrap();
        dev.write_block(5, &b2).unwrap();
        assert_eq!(verify_dev(&mut dev, 2, 8, &root).unwrap_err(), Error::Tamper);

        // Restore, then flip 1 bit
        dev.write_block(4, &b2).unwrap();
        dev.write_block(5, &b3).unwrap();
        b2[17] ^= 1;
        dev.write_block(4, &b2).unwrap();
        assert_eq!(verify_dev(&mut dev, 2, 8, &root).unwrap_err(), Error::Tamper);
    }
}
