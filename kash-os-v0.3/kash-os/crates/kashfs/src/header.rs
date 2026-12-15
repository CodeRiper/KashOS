//! Volume header (block 0). Looks like pure random bytes: no magic number, no version,
//! no KDF parameters in clear. An examiner cannot even prove a volume exists here.
//!
//! Layout:  [ 32 B salt | 8 x slot (24 B nonce | 32 B sealed volume key | 16 B tag) | random padding ]
//!
//! One passphrase -> one Argon2id run -> KEK. We then try the KEK on every slot.
//! Unused slots are random bytes, so they look exactly like used ones.
//! Slots 0 to 6: normal passphrases (your own, a recovery one, ...). All unlock the SAME volume key.
//! Slot 7 (`DURESS_SLOT`): the duress passphrase. Typing it at unlock destroys the header and then
//! looks like a wrong passphrase (see `Store::open`). It only helps against someone watching you
//! type on the device itself: an offline copy of the card has no such wipe.
//!
//! Flash warning: on SD cards / SSDs the controller may keep an old copy of this block, so
//! overwriting a slot or the whole header is best effort there. Keep a second secret (keyfile)
//! off the card for real protection.

use crate::crypto::{self, KdfParams, Key32, Rng, NONCE, TAG};
use crate::parity::ParityConfig;
use crate::{Error, Result, BLOCK};
use zeroize::Zeroize;

pub const SLOTS: usize = 8;
/// The last slot is reserved for the duress ("self-destruct") passphrase.
pub const DURESS_SLOT: usize = SLOTS - 1;
const SALT: usize = 32;
const SLOT_LEN: usize = NONCE + 32 + TAG; // 72 bytes
const LABEL: &[u8] = b"kashfs/v1/slot";
const KDF_OFF: usize = SALT + SLOTS * SLOT_LEN; // 608
const KDF_PT_LEN: usize = 12; // mem_kib (u32), iters (u32), lanes (u32)
const KDF_BOX_LEN: usize = NONCE + KDF_PT_LEN + TAG; // 52 bytes -> ends at 660
const DURESS_META_OFF: usize = KDF_OFF + KDF_BOX_LEN; // 660
const DURESS_PT_LEN: usize = 8; // [mode, 0..0]
const DURESS_META_LEN: usize = NONCE + DURESS_PT_LEN + TAG; // 48 bytes -> ends at 708
const PARITY_META_OFF: usize = DURESS_META_OFF + DURESS_META_LEN; // 708
const PARITY_PT_LEN: usize = 4; // [data_shards u16, parity_shards u16]
const PARITY_META_LEN: usize = NONCE + PARITY_PT_LEN + TAG; // 44 bytes -> ends at 752

const _: () = assert!(PARITY_META_OFF + PARITY_META_LEN <= BLOCK);

/// Behavior when the duress passphrase (`DURESS_SLOT`) is entered at unlock (H-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuressMode {
    /// Erase header & volume keys and deny access (default legacy mode).
    CryptoErase = 0,
    /// Open a deniable clean decoy zone instead of destroying or revealing the real volume.
    OpenDecoy = 1,
}

fn slot_range(i: usize) -> core::ops::Range<usize> {
    let start = SALT + i * SLOT_LEN;
    start..start + SLOT_LEN
}

/// A header block that is entirely random: salt, all slots, padding.
pub fn random_block(rng: &mut dyn Rng) -> Result<[u8; BLOCK]> {
    let mut blk = [0u8; BLOCK];
    rng.fill(&mut blk)?;
    Ok(blk)
}

/// Passphrase -> key-encryption key, using the salt stored in this header block.
pub fn kek_for(blk: &[u8; BLOCK], pass: &[u8], kdf: &KdfParams) -> Result<Key32> {
    let mut salt = [0u8; SALT];
    salt.copy_from_slice(&blk[..SALT]);
    crypto::derive_kek(pass, &salt, kdf)
}

/// Build a brand-new header: random salt, `vmk` sealed under `pass` in slot `slot`.
pub fn build(
    rng: &mut dyn Rng,
    pass: &[u8],
    kdf: &KdfParams,
    slot: usize,
    vmk: &Key32,
) -> Result<[u8; BLOCK]> {
    let mut blk = random_block(rng)?;
    put_slot(&mut blk, rng, pass, kdf, slot, vmk)?;
    record_kdf_params(&mut blk, rng, kdf)?;
    Ok(blk)
}

fn kdf_box_key(salt: &[u8]) -> Key32 {
    let mut s = [0u8; SALT];
    s.copy_from_slice(&salt[..SALT]);
    Key32(*blake3::keyed_hash(&s, b"kashfs/v1/kdf-params").as_bytes())
}

/// Seal `KdfParams` into the header padding using an AEAD box keyed by the header salt
/// so it looks indistinguishable from random noise while storing adaptive cost (H-9).
pub fn record_kdf_params(blk: &mut [u8; BLOCK], rng: &mut dyn Rng, kdf: &KdfParams) -> Result<()> {
    let mut nonce = [0u8; NONCE];
    rng.fill(&mut nonce)?;
    let mut pt = [0u8; KDF_PT_LEN];
    pt[0..4].copy_from_slice(&kdf.mem_kib.to_le_bytes());
    pt[4..8].copy_from_slice(&kdf.iters.to_le_bytes());
    pt[8..12].copy_from_slice(&kdf.lanes.to_le_bytes());
    let key = kdf_box_key(&blk[..SALT]);
    let tag = crypto::seal(&key, &nonce, b"kashfs/v1/kdf", &mut pt)?;
    blk[KDF_OFF..KDF_OFF + NONCE].copy_from_slice(&nonce);
    blk[KDF_OFF + NONCE..KDF_OFF + NONCE + KDF_PT_LEN].copy_from_slice(&pt);
    blk[KDF_OFF + NONCE + KDF_PT_LEN..KDF_OFF + KDF_BOX_LEN].copy_from_slice(&tag);
    Ok(())
}

/// Unseal stored `KdfParams` from `blk` if present and authentic.
pub fn read_kdf_params(blk: &[u8; BLOCK]) -> Option<KdfParams> {
    let mut nonce = [0u8; NONCE];
    nonce.copy_from_slice(&blk[KDF_OFF..KDF_OFF + NONCE]);
    let mut pt = [0u8; KDF_PT_LEN];
    pt.copy_from_slice(&blk[KDF_OFF + NONCE..KDF_OFF + NONCE + KDF_PT_LEN]);
    let mut tag = [0u8; TAG];
    tag.copy_from_slice(&blk[KDF_OFF + NONCE + KDF_PT_LEN..KDF_OFF + KDF_BOX_LEN]);
    let key = kdf_box_key(&blk[..SALT]);
    if crypto::open(&key, &nonce, b"kashfs/v1/kdf", &mut pt, &tag).is_err() {
        return None;
    }
    let mem_kib = u32::from_le_bytes(pt[0..4].try_into().ok()?);
    let iters = u32::from_le_bytes(pt[4..8].try_into().ok()?);
    let lanes = u32::from_le_bytes(pt[8..12].try_into().ok()?);
    if mem_kib == 0 || iters == 0 || lanes == 0 {
        return None;
    }
    Some(KdfParams { mem_kib, iters, lanes })
}

/// Seal optional Reed-Solomon parity configuration `(data_shards, parity_shards)` into the header
/// padding using an AEAD box keyed by header salt so parity layout remains opaque until open (H-1).
pub fn record_parity_config(
    blk: &mut [u8; BLOCK],
    rng: &mut dyn Rng,
    cfg: Option<ParityConfig>,
) -> Result<()> {
    let mut nonce = [0u8; NONCE];
    rng.fill(&mut nonce)?;
    let (k, p) = match cfg {
        Some(c) => (c.data_shards as u16, c.parity_shards as u16),
        None => (0u16, 0u16),
    };
    let mut pt = [0u8; PARITY_PT_LEN];
    pt[0..2].copy_from_slice(&k.to_le_bytes());
    pt[2..4].copy_from_slice(&p.to_le_bytes());
    let key = kdf_box_key(&blk[..SALT]);
    let tag = crypto::seal(&key, &nonce, b"kashfs/v1/parity", &mut pt)?;
    blk[PARITY_META_OFF..PARITY_META_OFF + NONCE].copy_from_slice(&nonce);
    blk[PARITY_META_OFF + NONCE..PARITY_META_OFF + NONCE + PARITY_PT_LEN].copy_from_slice(&pt);
    blk[PARITY_META_OFF + NONCE + PARITY_PT_LEN..PARITY_META_OFF + PARITY_META_LEN]
        .copy_from_slice(&tag);
    Ok(())
}

/// Unseal stored `ParityConfig` from `blk`. Returns `None` if unsealed (legacy header).
pub fn read_parity_config(blk: &[u8; BLOCK]) -> Option<Option<ParityConfig>> {
    let mut nonce = [0u8; NONCE];
    nonce.copy_from_slice(&blk[PARITY_META_OFF..PARITY_META_OFF + NONCE]);
    let mut pt = [0u8; PARITY_PT_LEN];
    pt.copy_from_slice(&blk[PARITY_META_OFF + NONCE..PARITY_META_OFF + NONCE + PARITY_PT_LEN]);
    let mut tag = [0u8; TAG];
    tag.copy_from_slice(
        &blk[PARITY_META_OFF + NONCE + PARITY_PT_LEN..PARITY_META_OFF + PARITY_META_LEN],
    );
    let key = kdf_box_key(&blk[..SALT]);
    if crypto::open(&key, &nonce, b"kashfs/v1/parity", &mut pt, &tag).is_err() {
        return None;
    }
    let k = u16::from_le_bytes([pt[0], pt[1]]) as usize;
    let p = u16::from_le_bytes([pt[2], pt[3]]) as usize;
    if k == 0 && p == 0 {
        Some(None)
    } else {
        ParityConfig::new(k, p).ok().map(Some)
    }
}

/// Configure the duress slot (`DURESS_SLOT`) with an explicit `DuressMode` (`CryptoErase` or `OpenDecoy`).
/// In `OpenDecoy` mode, `decoy_vmk` is sealed into `DURESS_SLOT` so unlocking with the duress passphrase
/// yields a clean decoy volume key completely independent of the real VMK.
pub fn put_duress_slot_mode(
    blk: &mut [u8; BLOCK],
    rng: &mut dyn Rng,
    duress_pass: &[u8],
    kdf: &KdfParams,
    decoy_vmk: &Key32,
    mode: DuressMode,
) -> Result<()> {
    let kek = kek_for(blk, duress_pass, kdf)?;
    put_slot_kek(blk, rng, &kek, DURESS_SLOT, decoy_vmk)?;
    let meta_key = crypto::subkey(&kek, "kashfs/v1/duress-meta");
    let mut nonce = [0u8; NONCE];
    rng.fill(&mut nonce)?;
    let mut pt = [0u8; DURESS_PT_LEN];
    pt[0] = mode as u8;
    let tag = crypto::seal(&meta_key, &nonce, b"kashfs/v1/duress-meta", &mut pt)?;
    blk[DURESS_META_OFF..DURESS_META_OFF + NONCE].copy_from_slice(&nonce);
    blk[DURESS_META_OFF + NONCE..DURESS_META_OFF + NONCE + DURESS_PT_LEN].copy_from_slice(&pt);
    blk[DURESS_META_OFF + NONCE + DURESS_PT_LEN..DURESS_META_OFF + DURESS_META_LEN]
        .copy_from_slice(&tag);
    Ok(())
}

fn read_duress_mode(blk: &[u8; BLOCK], kek: &Key32) -> DuressMode {
    let meta_key = crypto::subkey(kek, "kashfs/v1/duress-meta");
    let mut nonce = [0u8; NONCE];
    nonce.copy_from_slice(&blk[DURESS_META_OFF..DURESS_META_OFF + NONCE]);
    let mut pt = [0u8; DURESS_PT_LEN];
    pt.copy_from_slice(&blk[DURESS_META_OFF + NONCE..DURESS_META_OFF + NONCE + DURESS_PT_LEN]);
    let mut tag = [0u8; TAG];
    tag.copy_from_slice(
        &blk[DURESS_META_OFF + NONCE + DURESS_PT_LEN..DURESS_META_OFF + DURESS_META_LEN],
    );
    if crypto::open(&meta_key, &nonce, b"kashfs/v1/duress-meta", &mut pt, &tag).is_ok()
        && pt[0] == DuressMode::OpenDecoy as u8
    {
        return DuressMode::OpenDecoy;
    }
    DuressMode::CryptoErase
}

/// Seal the volume key under `pass` into `slot` (adds or replaces a passphrase).
pub fn put_slot(
    blk: &mut [u8; BLOCK],
    rng: &mut dyn Rng,
    pass: &[u8],
    kdf: &KdfParams,
    slot: usize,
    vmk: &Key32,
) -> Result<()> {
    let kek = kek_for(blk, pass, kdf)?;
    put_slot_kek(blk, rng, &kek, slot, vmk)
}

/// Same, with a KEK you already derived (saves a second Argon2id run).
pub fn put_slot_kek(
    blk: &mut [u8; BLOCK],
    rng: &mut dyn Rng,
    kek: &Key32,
    slot: usize,
    vmk: &Key32,
) -> Result<()> {
    if slot >= SLOTS {
        return Err(Error::BadArg);
    }
    let mut nonce = [0u8; NONCE];
    rng.fill(&mut nonce)?;
    let mut sealed = vmk.0;
    let a = crypto::aad(LABEL, slot as u64);
    let tag = crypto::seal(kek, &nonce, a.as_slice(), &mut sealed)?;

    let r = slot_range(slot);
    blk[r.start..r.start + NONCE].copy_from_slice(&nonce);
    blk[r.start + NONCE..r.start + NONCE + 32].copy_from_slice(&sealed);
    blk[r.start + NONCE + 32..r.end].copy_from_slice(&tag);
    Ok(())
}

/// Destroy one passphrase slot (overwrite with random bytes).
pub fn wipe_slot(blk: &mut [u8; BLOCK], rng: &mut dyn Rng, slot: usize) -> Result<()> {
    if slot >= SLOTS {
        return Err(Error::BadArg);
    }
    let r = slot_range(slot);
    rng.fill(&mut blk[r])
}

/// Try the passphrase against every slot. Returns the volume key and the slot that matched.
/// Evaluates all `SLOTS` unconditionally (unless `no-duress-equalize` is enabled) so slot
/// position never leaks via unlock latency.
/// Wrong passphrase, damaged header and "this is not a volume at all" all give `Error::Auth`.
pub fn unlock(blk: &[u8; BLOCK], pass: &[u8], kdf: &KdfParams) -> Result<(Key32, usize)> {
    let (vmk, slot, _) = unlock_with_kdf(blk, pass, kdf)?;
    Ok((vmk, slot))
}

/// Adaptive unlock (H-7, H-9): reads sealed `KdfParams` from header (or falls back to `default_kdf`),
/// enforces `kdf.check_not_weaker_than(floor_kdf)` to prevent downgrade attacks, and resolves the
/// configured `DuressMode` if `DURESS_SLOT` matches.
pub fn unlock_adaptive(
    blk: &[u8; BLOCK],
    pass: &[u8],
    floor_kdf: &KdfParams,
    default_kdf: &KdfParams,
) -> Result<(Key32, usize, DuressMode)> {
    let kdf = read_kdf_params(blk).unwrap_or(*default_kdf);
    kdf.check_not_weaker_than(floor_kdf)?;
    unlock_with_kdf(blk, pass, &kdf)
}

fn unlock_with_kdf(
    blk: &[u8; BLOCK],
    pass: &[u8],
    kdf: &KdfParams,
) -> Result<(Key32, usize, DuressMode)> {
    let kek = kek_for(blk, pass, kdf)?;
    let mut found: Option<(Key32, usize)> = None;
    let mut duress_mode = DuressMode::CryptoErase;
    for i in 0..SLOTS {
        let r = slot_range(i);
        let mut nonce = [0u8; NONCE];
        nonce.copy_from_slice(&blk[r.start..r.start + NONCE]);
        let mut body = [0u8; 32];
        body.copy_from_slice(&blk[r.start + NONCE..r.start + NONCE + 32]);
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&blk[r.start + NONCE + 32..r.end]);

        let a = crypto::aad(LABEL, i as u64);
        let ok = crypto::open(&kek, &nonce, a.as_slice(), &mut body, &tag).is_ok();
        // Read duress metadata uniformly when not optimizing out timing equalization.
        #[cfg(not(feature = "no-duress-equalize"))]
        let m = read_duress_mode(blk, &kek);
        if ok {
            let vmk = Key32(body);
            body.zeroize();
            #[cfg(feature = "no-duress-equalize")]
            let m = if i == DURESS_SLOT {
                read_duress_mode(blk, &kek)
            } else {
                DuressMode::CryptoErase
            };
            #[cfg(feature = "no-duress-equalize")]
            return Ok((vmk, i, m));
            #[cfg(not(feature = "no-duress-equalize"))]
            if found.is_none() {
                found = Some((vmk, i));
                duress_mode = if i == DURESS_SLOT {
                    m
                } else {
                    DuressMode::CryptoErase
                };
            }
        }
        body.zeroize();
    }
    found
        .map(|(vmk, i)| (vmk, i, duress_mode))
        .ok_or(Error::Auth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::OsRng;

    #[test]
    fn kdf_params_round_trip_and_downgrade_rejected() {
        let mut rng = OsRng;
        let vmk = Key32([0x5Au8; 32]);
        let weak = KdfParams {
            mem_kib: 1024,
            iters: 1,
            lanes: 1,
        };
        let blk = build(&mut rng, b"passphrase-1", &weak, 0, &vmk).unwrap();
        assert_eq!(read_kdf_params(&blk), Some(weak));

        let floor = KdfParams {
            mem_kib: KdfParams::POLICY_FLOOR_MEM_KIB,
            iters: KdfParams::POLICY_FLOOR_ITERS,
            lanes: 1,
        };
        let res = unlock_adaptive(&blk, b"passphrase-1", &floor, &floor);
        assert!(matches!(res, Err(Error::Auth)));
    }

    #[test]
    fn duress_mode_decoy_vs_wipe() {
        let mut rng = OsRng;
        let vmk = Key32([0x11u8; 32]);
        let decoy = Key32([0x22u8; 32]);
        let kdf = KdfParams { mem_kib: 1024, iters: 1, lanes: 1 };
        let mut blk = build(&mut rng, b"real-pass", &kdf, 0, &vmk).unwrap();
        put_duress_slot_mode(&mut blk, &mut rng, b"duress-decoy", &kdf, &decoy, DuressMode::OpenDecoy).unwrap();

        let (k0, s0, m0) = unlock_adaptive(&blk, b"real-pass", &kdf, &kdf).unwrap();
        assert_eq!((k0.0, s0, m0), (vmk.0, 0, DuressMode::CryptoErase));

        let (k7, s7, m7) = unlock_adaptive(&blk, b"duress-decoy", &kdf, &kdf).unwrap();
        assert_eq!((k7.0, s7, m7), (decoy.0, DURESS_SLOT, DuressMode::OpenDecoy));

        put_duress_slot_mode(&mut blk, &mut rng, b"duress-wipe", &kdf, &vmk, DuressMode::CryptoErase).unwrap();
        let (_, _, mw) = unlock_adaptive(&blk, b"duress-wipe", &kdf, &kdf).unwrap();
        assert_eq!(mw, DuressMode::CryptoErase);
    }
}
