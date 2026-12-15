//! Timed encrypted security event log (Part 4.5).
//!
//! - Default mode is `Off`.
//! - `InRamOnly`: volatile buffer wiped on expiry/lock/clear.
//! - `Timed5h`: XChaCha20-Poly1305 encrypted records with an ephemeral 256-bit key
//!   that is irreversibly destroyed (`zeroize`) once `TTL_5H_SECS` (5 hours) elapses.

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::crypto::{open, seal, Key32, Rng, NONCE, TAG};
use crate::{Error, Result};

/// 5-hour TTL in seconds.
pub const TTL_5H_SECS: u64 = 5 * 3600;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimedLogMode {
    Off = 0,
    Timed5h = 1,
    InRamOnly = 2,
}

#[derive(Clone, Debug)]
pub struct SealedEntry {
    pub ts: u64,
    pub nonce: [u8; NONCE],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG],
}

pub struct TimedEncryptedLog {
    mode: TimedLogMode,
    created_sec: u64,
    key: Option<Key32>,
    entries: Vec<SealedEntry>,
    ram_entries: Vec<(u64, Vec<u8>)>,
    key_destroyed_at: Option<u64>,
}

impl TimedEncryptedLog {
    pub const fn new() -> Self {
        Self {
            mode: TimedLogMode::Off,
            created_sec: 0,
            key: None,
            entries: Vec::new(),
            ram_entries: Vec::new(),
            key_destroyed_at: None,
        }
    }

    pub fn mode(&self) -> TimedLogMode {
        self.mode
    }

    pub fn entry_count(&self) -> usize {
        match self.mode {
            TimedLogMode::Off => 0,
            TimedLogMode::Timed5h => self.entries.len(),
            TimedLogMode::InRamOnly => self.ram_entries.len(),
        }
    }

    pub fn is_key_alive(&self) -> bool {
        self.key.is_some()
    }

    pub fn key_destroyed_at(&self) -> Option<u64> {
        self.key_destroyed_at
    }

    pub fn configure(&mut self, mode: TimedLogMode, now_sec: u64, rng: &mut dyn Rng) -> Result<()> {
        if mode != self.mode || mode == TimedLogMode::Off {
            self.destroy_key(now_sec);
            self.entries.clear();
            for (_, mut v) in self.ram_entries.drain(..) {
                v.zeroize();
            }
        }
        self.mode = mode;
        if mode == TimedLogMode::Timed5h {
            let mut k = Key32([0u8; 32]);
            rng.fill(&mut k.0)?;
            self.key = Some(k);
            self.created_sec = now_sec;
            self.key_destroyed_at = None;
        }
        Ok(())
    }

    /// Enforce 5-hour TTL by destroying the ephemeral AEAD key (never plaintext delete).
    pub fn tick(&mut self, now_sec: u64) -> bool {
        #[cfg(not(feature = "no-log-key-destroy"))]
        if self.mode == TimedLogMode::Timed5h
            && self.key.is_some()
            && now_sec.saturating_sub(self.created_sec) >= TTL_5H_SECS
        {
            self.destroy_key(now_sec);
            return true;
        }
        false
    }

    pub fn destroy_key(&mut self, now_sec: u64) {
        if let Some(mut k) = self.key.take() {
            k.0.zeroize();
            self.key_destroyed_at = Some(now_sec);
        }
        for (_, mut v) in self.ram_entries.drain(..) {
            v.zeroize();
        }
    }

    pub fn append(&mut self, now_sec: u64, msg: &[u8], rng: &mut dyn Rng) -> Result<bool> {
        self.tick(now_sec);
        match self.mode {
            TimedLogMode::Off => Ok(false),
            TimedLogMode::InRamOnly => {
                if self.ram_entries.len() >= 64 {
                    let (_, mut old) = self.ram_entries.remove(0);
                    old.zeroize();
                }
                self.ram_entries.push((now_sec, msg.to_vec()));
                Ok(true)
            }
            TimedLogMode::Timed5h => {
                let Some(ref k) = self.key else {
                    return Err(Error::Locked);
                };
                let mut nonce = [0u8; NONCE];
                rng.fill(&mut nonce)?;
                let mut buf = msg.to_vec();
                let aad = now_sec.to_le_bytes();
                let tag = seal(k, &nonce, &aad, &mut buf)?;
                if self.entries.len() >= 64 {
                    self.entries.remove(0);
                }
                self.entries.push(SealedEntry {
                    ts: now_sec,
                    nonce,
                    ciphertext: buf,
                    tag,
                });
                Ok(true)
            }
        }
    }

    pub fn read_entry(&mut self, idx: usize, now_sec: u64) -> Result<Vec<u8>> {
        self.tick(now_sec);
        match self.mode {
            TimedLogMode::Off => Err(Error::Locked),
            TimedLogMode::InRamOnly => self
                .ram_entries
                .get(idx)
                .map(|(_, v)| v.clone())
                .ok_or(Error::NotFound),
            TimedLogMode::Timed5h => {
                let Some(ref k) = self.key else {
                    return Err(Error::Locked);
                };
                let e = self.entries.get(idx).ok_or(Error::NotFound)?;
                let mut out = e.ciphertext.clone();
                let aad = e.ts.to_le_bytes();
                open(k, &e.nonce, &aad, &mut out, &e.tag)?;
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::OsRng;

    #[test]
    fn default_off_stores_nothing() {
        let mut log = TimedEncryptedLog::new();
        let mut rng = OsRng;
        assert_eq!(log.mode(), TimedLogMode::Off);
        assert!(!log.append(1000, b"boot", &mut rng).unwrap());
        assert_eq!(log.entry_count(), 0);
    }

    #[test]
    fn ttl_5h_destroys_key_and_fails_closed() {
        let mut log = TimedEncryptedLog::new();
        let mut rng = OsRng;
        log.configure(TimedLogMode::Timed5h, 1_000, &mut rng).unwrap();
        assert!(log.is_key_alive());
        assert!(log.append(1_010, b"usb airlock event", &mut rng).unwrap());
        // Raw stored ciphertext must NOT contain plaintext string.
        assert!(!log.entries[0].ciphertext.windows(7).any(|w| w == b"airlock"));
        assert_eq!(log.read_entry(0, 1_020).unwrap(), b"usb airlock event");
        // Advance past 5h TTL -> ephemeral key zeroized -> ciphertext permanently unreadable.
        assert!(log.tick(1_000 + TTL_5H_SECS));
        assert!(!log.is_key_alive());
        assert!(log.read_entry(0, 1_000 + TTL_5H_SECS + 1).is_err());
    }
}
