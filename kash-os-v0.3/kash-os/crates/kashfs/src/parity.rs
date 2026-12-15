//! Ciphertext-only Reed-Solomon parity/erasure coding over GF(2^8) (H-1).
//!
//! Computes parity exclusively over encrypted 4 KiB blocks (never touches keys or plaintext).
//! Supports configurable parity stripes (e.g. 8 data : 1 parity = 1/8 overhead, or 16:2, 8:2).

use alloc::vec;
use alloc::vec::Vec;
use crate::{Error, Result, BLOCK};

/// GF(2^8) irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    res
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    // a^254 == a^-1 in GF(2^8)*
    gf_pow(a, 254)
}

/// Systematic parity geometry for a stripe of ciphertext chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParityConfig {
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl ParityConfig {
    /// Standard 1/8 parity overhead (8 data blocks + 1 parity block per stripe).
    pub const EIGHTH: Self = Self { data_shards: 8, parity_shards: 1 };
    /// Multi-erasure 1/8 parity overhead (16 data blocks + 2 parity blocks per stripe).
    pub const MULTI_EIGHTH: Self = Self { data_shards: 16, parity_shards: 2 };

    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        if data_shards == 0 || parity_shards == 0 || data_shards + parity_shards > 128 {
            return Err(Error::BadArg);
        }
        Ok(Self { data_shards, parity_shards })
    }

    pub const fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }
}

/// Cauchy encoding coefficient for parity row `p` (`0..parity_shards`) and data col `d` (`0..data_shards`).
/// Since `(data_shards + p) != d` for all valid `p, d`, `(data_shards + p) ^ d != 0`, and every square
/// submatrix of a Cauchy matrix over GF(2^8) is non-singular.
#[inline]
fn cauchy_coeff(data_shards: usize, parity_row: usize, data_col: usize) -> u8 {
    let x = (data_shards + parity_row) as u8;
    let y = data_col as u8;
    gf_inv(x ^ y)
}

/// Encode `cfg.data_shards` ciphertext blocks into `cfg.parity_shards` ciphertext-derived parity blocks.
pub fn encode_stripe(cfg: ParityConfig, data: &[&[u8; BLOCK]]) -> Result<Vec<[u8; BLOCK]>> {
    if data.len() != cfg.data_shards || cfg.data_shards + cfg.parity_shards > 128 {
        return Err(Error::BadArg);
    }
    let mut parity = vec![[0u8; BLOCK]; cfg.parity_shards];
    for p in 0..cfg.parity_shards {
        for d in 0..cfg.data_shards {
            let coeff = cauchy_coeff(cfg.data_shards, p, d);
            let src = data[d];
            let dst = &mut parity[p];
            for i in 0..BLOCK {
                dst[i] ^= gf_mul(coeff, src[i]);
            }
        }
    }
    Ok(parity)
}

/// Recover missing/corrupted ciphertext shards (`None`) in a stripe of length `data_shards + parity_shards`.
/// Never decrypts or inspects plaintext; works purely on raw ciphertext blocks.
/// Returns indices of recovered shards, or `Err(Error::Tamper)` if erasures exceed `parity_shards`.
pub fn recover_stripe(cfg: ParityConfig, shards: &mut [Option<[u8; BLOCK]>]) -> Result<Vec<usize>> {
    if shards.len() != cfg.total_shards() || cfg.total_shards() > 128 {
        return Err(Error::BadArg);
    }
    let mut missing = Vec::new();
    let mut present = Vec::new();
    for (idx, slot) in shards.iter().enumerate() {
        if slot.is_none() {
            missing.push(idx);
        } else {
            present.push(idx);
        }
    }
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    #[cfg(feature = "no-parity-repair")]
    {
        let _ = present;
        return Err(Error::Tamper);
    }
    #[cfg(not(feature = "no-parity-repair"))]
    {
        if missing.len() > cfg.parity_shards || present.len() < cfg.data_shards {
            return Err(Error::Tamper);
        }
        let k = cfg.data_shards;
        let used = &present[..k];

        // Build k x k generator submatrix for `used` rows and invert via Gauss-Jordan in GF(2^8).
        let mut mat = vec![vec![0u8; k]; k];
        let mut inv = vec![vec![0u8; k]; k];
        for r in 0..k {
            inv[r][r] = 1;
            let row_id = used[r];
            if row_id < k {
                mat[r][row_id] = 1;
            } else {
                let p = row_id - k;
                for c in 0..k {
                    mat[r][c] = cauchy_coeff(k, p, c);
                }
            }
        }

        for col in 0..k {
            let mut pivot = None;
            for r in col..k {
                if mat[r][col] != 0 {
                    pivot = Some(r);
                    break;
                }
            }
            let piv = pivot.ok_or(Error::Tamper)?;
            if piv != col {
                mat.swap(piv, col);
                inv.swap(piv, col);
            }
            let inv_diag = gf_inv(mat[col][col]);
            for c in 0..k {
                mat[col][c] = gf_mul(mat[col][c], inv_diag);
                inv[col][c] = gf_mul(inv[col][c], inv_diag);
            }
            for r in 0..k {
                if r == col || mat[r][col] == 0 {
                    continue;
                }
                let factor = mat[r][col];
                for c in 0..k {
                    let mv = gf_mul(factor, mat[col][c]);
                    let iv = gf_mul(factor, inv[col][c]);
                    mat[r][c] ^= mv;
                    inv[r][c] ^= iv;
                }
            }
        }

        // Reconstruct original k data blocks in-memory (ciphertext only).
        let mut recovered_data = vec![[0u8; BLOCK]; k];
        for d in 0..k {
            for r in 0..k {
                let coeff = inv[d][r];
                if coeff == 0 {
                    continue;
                }
                let src = shards[used[r]].as_ref().ok_or(Error::Tamper)?;
                for i in 0..BLOCK {
                    recovered_data[d][i] ^= gf_mul(coeff, src[i]);
                }
            }
        }

        // Restore missing data or parity shards.
        for &idx in &missing {
            if idx < k {
                shards[idx] = Some(recovered_data[idx]);
            } else {
                let p = idx - k;
                let mut blk = [0u8; BLOCK];
                for c in 0..k {
                    let coeff = cauchy_coeff(k, p, c);
                    for i in 0..BLOCK {
                        blk[i] ^= gf_mul(coeff, recovered_data[c][i]);
                    }
                }
                shards[idx] = Some(blk);
            }
        }

        Ok(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ciphertexts(n: usize) -> Vec<[u8; BLOCK]> {
        (0..n)
            .map(|i| {
                let mut b = [0u8; BLOCK];
                for (j, byte) in b.iter_mut().enumerate() {
                    *byte = ((i * 73 + j * 19 + 41) & 0xFF) as u8;
                }
                b
            })
            .collect()
    }

    #[test]
    fn rs_recovers_up_to_parity_and_rejects_beyond() {
        let cfg = ParityConfig::new(8, 2).unwrap();
        let data = sample_ciphertexts(8);
        let refs: Vec<&[u8; BLOCK]> = data.iter().collect();
        let parity = encode_stripe(cfg, &refs).unwrap();

        // Corrupt N = 2 <= parity chunks -> exact recovery
        let mut shards: Vec<Option<[u8; BLOCK]>> = Vec::new();
        for (i, d) in data.iter().enumerate() {
            shards.push(if i == 1 || i == 6 { None } else { Some(*d) });
        }
        for p in &parity {
            shards.push(Some(*p));
        }
        let fixed = recover_stripe(cfg, &mut shards).unwrap();
        assert_eq!(fixed, vec![1, 6]);
        assert_eq!(shards[1].unwrap(), data[1]);
        assert_eq!(shards[6].unwrap(), data[6]);

        // Corrupt data + parity (N = 2 <= parity) -> exact recovery
        shards[3] = None;
        shards[9] = None;
        let fixed2 = recover_stripe(cfg, &mut shards).unwrap();
        assert_eq!(fixed2, vec![3, 9]);
        assert_eq!(shards[3].unwrap(), data[3]);
        assert_eq!(shards[9].unwrap(), parity[1]);

        // Corrupt N = 3 > parity -> clean Error::Tamper, no bogus data
        shards[0] = None;
        shards[2] = None;
        shards[5] = None;
        assert_eq!(recover_stripe(cfg, &mut shards).unwrap_err(), Error::Tamper);
    }

    #[test]
    fn eighth_overhead_single_parity_works() {
        let cfg = ParityConfig::EIGHTH;
        let data = sample_ciphertexts(8);
        let refs: Vec<&[u8; BLOCK]> = data.iter().collect();
        let parity = encode_stripe(cfg, &refs).unwrap();
        assert_eq!(parity.len(), 1);
        let mut shards: Vec<Option<[u8; BLOCK]>> = data.iter().map(|b| Some(*b)).collect();
        shards.push(Some(parity[0]));
        shards[4] = None;
        let fixed = recover_stripe(cfg, &mut shards).unwrap();
        assert_eq!(fixed, vec![4]);
        assert_eq!(shards[4].unwrap(), data[4]);
    }
}
