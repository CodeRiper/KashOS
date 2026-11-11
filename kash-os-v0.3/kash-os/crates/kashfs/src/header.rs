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
use crate::{Error, Result, BLOCK};
use zeroize::Zeroize;

pub const SLOTS: usize = 8;
/// The last slot is reserved for the duress ("self-destruct") passphrase.
pub const DURESS_SLOT: usize = SLOTS - 1;
const SALT: usize = 32;
const SLOT_LEN: usize = NONCE + 32 + TAG; // 72 bytes
const LABEL: &[u8] = b"kashfs/v1/slot";

const _: () = assert!(SALT + SLOTS * SLOT_LEN <= BLOCK);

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
    Ok(blk)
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
/// Wrong passphrase, damaged header and "this is not a volume at all" all give `Error::Auth`.
pub fn unlock(blk: &[u8; BLOCK], pass: &[u8], kdf: &KdfParams) -> Result<(Key32, usize)> {
    let kek = kek_for(blk, pass, kdf)?;
    for i in 0..SLOTS {
        let r = slot_range(i);
        let mut nonce = [0u8; NONCE];
        nonce.copy_from_slice(&blk[r.start..r.start + NONCE]);
        let mut body = [0u8; 32];
        body.copy_from_slice(&blk[r.start + NONCE..r.start + NONCE + 32]);
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&blk[r.start + NONCE + 32..r.end]);

        let a = crypto::aad(LABEL, i as u64);
        if crypto::open(&kek, &nonce, a.as_slice(), &mut body, &tag).is_ok() {
            let vmk = Key32(body);
            body.zeroize();
            return Ok((vmk, i));
        }
        body.zeroize();
    }
    Err(Error::Auth)
}
