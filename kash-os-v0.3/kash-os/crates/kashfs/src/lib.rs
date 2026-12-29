//! KashFS: encrypted, hidden, crypto-erasable filesystem core.
//!
//!   blockdev : what your kernel must provide (read/write/flush 4 KiB blocks)
//!   crypto   : keys, RNG trait, Argon2id, BLAKE3 subkeys, XChaCha20-Poly1305, optional AES layer
//!   header   : random-looking volume header with 8 passphrase slots
//!   parallel : worker-pool trait so crypto can use all cores (Serial, Threads)
//!   store    : 4 KiB chunks, one hedged random key per chunk, Key Table, A/B root records, crypto-erase
//!   fs       : files, directories, ranged I/O and block-device Volumes for ONE zone
//!              (commit, crash recovery, metadata erase, tamper lockdown, rollback anchor)
//!   sim      : (host only) power-loss simulator: rebuild the disk as it looks after a cut at any point
//!   zone     : the four zones (/system, /application, /driver, /personal) and the path router
//!
//! Status: draft reference implementation. Not audited. Not for real secrets yet.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod backup;
pub mod blockdev;
pub mod btree_meta;
pub mod crypto;
pub mod fs;
pub mod header;
pub mod hidden;
pub mod merkle;
pub mod panic_state;
pub mod parallel;
pub mod parity;
pub mod scrub;
#[cfg(feature = "std")]
pub mod sim;
pub mod snapshot;
pub mod store;
pub mod timed_log;
pub mod users;
pub mod vault_container;
pub mod zone;

pub use error::{Error, Result};

/// Primary authenticated encryption cipher used for every KashFS chunk and metadata block.
pub const CIPHER_NAME: &str = "XChaCha20-Poly1305";

/// Every chunk is exactly one 4 KiB block: same size as a disk sector / memory page,
/// so I/O stays aligned and simple.
pub const BLOCK: usize = 4096;
