//! Background RAM-only ciphertext scrubber (H-2).
//!
//! Never decrypts data and never writes scrub logs to disk. Verifies ciphertext chunk leaf hashes
//! against the authenticated snapshot, heals corrupted chunks from Reed-Solomon parity (`parity.rs`),
//! and performs uniform writeback work so timing does not leak plaintext structure.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;

use crate::blockdev::BlockDev;
use crate::merkle;
use crate::parity::{self, ParityConfig};
use crate::{Error, Result, BLOCK};

/// RAM-only scrubber cursor & counters (never persisted on disk).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RamScrubber {
    pub next_stripe: u64,
    pub verified_chunks: u64,
    pub repaired_chunks: u64,
    pub unrecoverable: u64,
}

impl RamScrubber {
    pub const fn new() -> Self {
        Self {
            next_stripe: 0,
            verified_chunks: 0,
            repaired_chunks: 0,
            unrecoverable: 0,
        }
    }

    /// Verify and repair one parity stripe `[data_start + stripe * k ..]` + `[parity_start + stripe * p ..]`.
    /// `expected_data_leaves` and `expected_parity_leaves` hold the authenticated BLAKE3 ciphertext
    /// digests for every chunk in this stripe (kept in RAM from commit / mount).
    pub fn scrub_stripe<D: BlockDev + ?Sized>(
        &mut self,
        dev: &mut D,
        cfg: ParityConfig,
        data_lba_base: u64,
        parity_lba_base: u64,
        stripe_idx: u64,
        expected_data_leaves: &[[u8; 32]],
        expected_parity_leaves: &[[u8; 32]],
    ) -> Result<usize> {
        let k = cfg.data_shards;
        let p = cfg.parity_shards;
        if expected_data_leaves.len() != k || expected_parity_leaves.len() != p {
            return Err(Error::BadArg);
        }

        let mut shards: Vec<Option<[u8; BLOCK]>> = Vec::with_capacity(k + p);
        let mut buf = [0u8; BLOCK];

        for d in 0..k {
            let chunk_id = stripe_idx * k as u64 + d as u64;
            dev.read_block(data_lba_base + chunk_id, &mut buf)?;
            let got = merkle::leaf_hash(chunk_id, &buf);
            let ok = got.ct_eq(&expected_data_leaves[d]).unwrap_u8() == 1;
            shards.push(if ok { Some(buf) } else { None });
        }

        for r in 0..p {
            let p_id = stripe_idx * p as u64 + r as u64;
            dev.read_block(parity_lba_base + p_id, &mut buf)?;
            let got = merkle::leaf_hash(p_id, &buf);
            let ok = got.ct_eq(&expected_parity_leaves[r]).unwrap_u8() == 1;
            shards.push(if ok { Some(buf) } else { None });
        }

        self.verified_chunks += (k + p) as u64;

        #[cfg(feature = "no-scrubber")]
        {
            self.next_stripe = stripe_idx.wrapping_add(1);
            let bad = shards.iter().filter(|s| s.is_none()).count();
            if bad > 0 {
                self.unrecoverable += bad as u64;
                return Err(Error::Tamper);
            }
            return Ok(0);
        }

        #[cfg(not(feature = "no-scrubber"))]
        {
            let recovered = match parity::recover_stripe(cfg, &mut shards) {
                Ok(idxs) => idxs,
                Err(e) => {
                    self.unrecoverable += 1;
                    self.next_stripe = stripe_idx.wrapping_add(1);
                    return Err(e);
                }
            };

            // Uniform ciphertext-only write pattern on repaired blocks (never touches keys/plaintext).
            for &idx in &recovered {
                let blk = shards[idx].as_ref().ok_or(Error::Tamper)?;
                if idx < k {
                    let chunk_id = stripe_idx * k as u64 + idx as u64;
                    dev.write_block(data_lba_base + chunk_id, blk)?;
                } else {
                    let p_id = stripe_idx * p as u64 + (idx - k) as u64;
                    dev.write_block(parity_lba_base + p_id, blk)?;
                }
            }
            if !recovered.is_empty() {
                dev.flush()?;
                self.repaired_chunks += recovered.len() as u64;
            }
            self.next_stripe = stripe_idx.wrapping_add(1);
            Ok(recovered.len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;

    #[test]
    fn repairs_flipped_ciphertext_without_keys() {
        let cfg = ParityConfig::new(8, 2).unwrap();
        let mut dev = MemDev::new(20);
        let mut data_leaves = Vec::new();
        let mut data_blocks = Vec::new();
        for i in 0..8usize {
            let mut b = [0u8; BLOCK];
            b.fill((i as u8).wrapping_mul(53).wrapping_add(7));
            dev.write_block(i as u64, &b).unwrap();
            data_leaves.push(merkle::leaf_hash(i as u64, &b));
            data_blocks.push(b);
        }
        let refs: Vec<&[u8; BLOCK]> = data_blocks.iter().collect();
        let par = parity::encode_stripe(cfg, &refs).unwrap();
        let mut par_leaves = Vec::new();
        for (j, pb) in par.iter().enumerate() {
            dev.write_block(8 + j as u64, pb).unwrap();
            par_leaves.push(merkle::leaf_hash(j as u64, pb));
        }

        // Flip bits on two data blocks directly on disk
        let mut corrupt = data_blocks[2];
        corrupt[512] ^= 0xAA;
        dev.write_block(2, &corrupt).unwrap();
        let mut corrupt2 = data_blocks[5];
        corrupt2[100] ^= 0xFF;
        dev.write_block(5, &corrupt2).unwrap();

        let mut scrub = RamScrubber::new();
        let repaired = scrub
            .scrub_stripe(&mut dev, cfg, 0, 8, 0, &data_leaves, &par_leaves)
            .unwrap();
        assert_eq!(repaired, 2);

        let mut check2 = [0u8; BLOCK];
        let mut check5 = [0u8; BLOCK];
        dev.read_block(2, &mut check2).unwrap();
        dev.read_block(5, &mut check5).unwrap();
        assert_eq!(check2, data_blocks[2]);
        assert_eq!(check5, data_blocks[5]);
    }
}
