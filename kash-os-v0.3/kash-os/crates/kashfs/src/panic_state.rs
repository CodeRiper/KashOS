//! Zeroizing secret buffer (`H-10`) and AEAD-sealed panic/duress state (`H-8`).
//!
//! Zero XOR obfuscation is permitted anywhere on panic/duress state: state records are sealed
//! strictly using XChaCha20-Poly1305 and fail closed (enforcing panic lockdown) on any tamper.

use core::sync::atomic::{compiler_fence, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{self, Key32, Rng, NONCE, TAG};
use crate::{Error, Result};

const AAD_PANIC_STATE: &[u8] = b"kashfs/v1/panic-state";
pub const PANIC_RECORD_LEN: usize = NONCE + 24 + TAG; // 64 bytes

/// Pinned zeroizing fixed-size secret buffer (no swap in KashOS).
#[derive(Clone)]
pub struct SecretBuf<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretBuf<N> {
    pub const fn empty() -> Self {
        Self { bytes: [0u8; N] }
    }

    pub fn from_slice(src: &[u8]) -> Result<Self> {
        if src.len() > N {
            return Err(Error::BadArg);
        }
        let mut out = Self::empty();
        out.bytes[..src.len()].copy_from_slice(src);
        Ok(out)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Explicit volatile zeroization with compiler barrier + readback count of nonzero bytes.
    pub fn wipe_and_verify(&mut self) -> usize {
        self.bytes.zeroize();
        compiler_fence(Ordering::SeqCst);
        self.bytes.iter().filter(|&&b| b != 0).count()
    }

    pub fn is_zeroized(&self) -> bool {
        self.bytes.iter().all(|&b| b == 0)
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
        compiler_fence(Ordering::SeqCst);
    }
}

impl<const N: usize> ZeroizeOnDrop for SecretBuf<N> {}

impl<const N: usize> core::fmt::Debug for SecretBuf<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretBuf(<zeroizing>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DuressMode {
    CryptoErase = 0,
    OpenDecoy = 1,
}

impl DuressMode {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::CryptoErase),
            1 => Ok(Self::OpenDecoy),
            _ => Err(Error::Corrupt),
        }
    }
}

/// Persistent panic / duress policy record stored AEAD-sealed in KashFS `/system` or reserved record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicState {
    pub locked_down: bool,
    pub duress_mode: DuressMode,
    pub panic_armed: bool,
    pub auto_reboot_secs: u32,
    pub monotonic_epoch: u64,
}

impl PanicState {
    pub const fn fail_closed() -> Self {
        Self {
            locked_down: true,
            duress_mode: DuressMode::CryptoErase,
            panic_armed: true,
            auto_reboot_secs: 0,
            monotonic_epoch: u64::MAX,
        }
    }

    pub fn seal(&self, key: &Key32, rng: &mut dyn Rng) -> Result<[u8; PANIC_RECORD_LEN]> {
        let mut nonce = [0u8; NONCE];
        rng.fill(&mut nonce)?;
        let mut body = [0u8; 24];
        body[0] = u8::from(self.locked_down);
        body[1] = self.duress_mode as u8;
        body[2] = u8::from(self.panic_armed);
        body[3] = 1; // schema v1
        body[4..8].copy_from_slice(&self.auto_reboot_secs.to_le_bytes());
        body[8..16].copy_from_slice(&self.monotonic_epoch.to_le_bytes());
        body[16..24].copy_from_slice(&(!self.monotonic_epoch).to_le_bytes());
        let tag = crypto::seal(key, &nonce, AAD_PANIC_STATE, &mut body)?;
        let mut out = [0u8; PANIC_RECORD_LEN];
        out[..NONCE].copy_from_slice(&nonce);
        out[NONCE..NONCE + 24].copy_from_slice(&body);
        out[NONCE + 24..].copy_from_slice(&tag);
        body.zeroize();
        Ok(out)
    }

    /// Open and authenticate panic state; ANY tamper or unknown version returns `Err(Error::Auth)`
    /// while callers must treat errors as `Self::fail_closed()`.
    pub fn open(key: &Key32, rec: &[u8]) -> Result<Self> {
        if rec.len() != PANIC_RECORD_LEN {
            return Err(Error::Auth);
        }
        let mut nonce = [0u8; NONCE];
        nonce.copy_from_slice(&rec[..NONCE]);
        let mut body = [0u8; 24];
        body.copy_from_slice(&rec[NONCE..NONCE + 24]);
        let mut tag = [0u8; TAG];
        tag.copy_from_slice(&rec[NONCE + 24..]);
        crypto::open(key, &nonce, AAD_PANIC_STATE, &mut body, &tag)?;
        let version = body[3];
        if version != 1 {
            return Err(Error::Auth);
        }
        let locked_down = match body[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::Auth),
        };
        let duress_mode = DuressMode::from_u8(body[1])?;
        let panic_armed = match body[2] {
            0 => false,
            1 => true,
            _ => return Err(Error::Auth),
        };
        let auto_reboot_secs = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
        let monotonic_epoch = u64::from_le_bytes(body[8..16].try_into().map_err(|_| Error::Auth)?);
        let inv_epoch = u64::from_le_bytes(body[16..24].try_into().map_err(|_| Error::Auth)?);
        if monotonic_epoch != !inv_epoch {
            return Err(Error::Auth);
        }
        Ok(Self {
            locked_down,
            duress_mode,
            panic_armed,
            auto_reboot_secs,
            monotonic_epoch,
        })
    }

    pub fn open_or_fail_closed(key: &Key32, rec: &[u8]) -> Self {
        Self::open(key, rec).unwrap_or_else(|_| Self::fail_closed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::OsRng;

    #[test]
    fn aead_panic_state_fails_closed_on_tamper() {
        let key = crypto::random_key(&mut OsRng).unwrap();
        let st = PanicState {
            locked_down: false,
            duress_mode: DuressMode::OpenDecoy,
            panic_armed: true,
            auto_reboot_secs: 3600,
            monotonic_epoch: 42,
        };
        let mut sealed = st.seal(&key, &mut OsRng).unwrap();
        assert_eq!(PanicState::open(&key, &sealed).unwrap(), st);

        // Tamper 1 bit in ciphertext body or tag -> Auth error and fail-closed
        sealed[NONCE + 2] ^= 0x01;
        assert_eq!(PanicState::open(&key, &sealed).unwrap_err(), Error::Auth);
        let fallback = PanicState::open_or_fail_closed(&key, &sealed);
        assert!(fallback.locked_down);
        assert_eq!(fallback.duress_mode, DuressMode::CryptoErase);
    }

    #[test]
    fn secret_buf_zeroizes_cleanly() {
        let mut s: SecretBuf<32> = SecretBuf::from_slice(b"top-secret-zone-key").unwrap();
        assert!(!s.is_zeroized());
        assert_eq!(s.wipe_and_verify(), 0);
        assert!(s.is_zeroized());
    }
}
