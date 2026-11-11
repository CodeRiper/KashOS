//! # kash-storage
//!
//! The logic of the **storage server**: the one protection domain that holds KashFS and hands
//! storage to everybody else. It follows the zero-trust rule that *the caller never names what
//! it wants to touch*:
//!
//! * A **VM cell** asks for "my disk". The server finds the disk from the caller's identity
//!   (the seL4 channel the request arrived on) and the cell policy. There is no path, no volume
//!   number and no file name in the request, so a compromised cell cannot even *ask* for another
//!   cell's disk ([`StorageService::disk_read`]).
//! * A **native app or service** gets *scoped handles* ([`ScopedVfs`]): capability-style handles
//!   that cannot leave the directory the policy bound to it, with rights that only shrink. They
//!   pass the same conformance suite as every other `kash_fs_api::Vfs`.
//! * **Erasing a cell's data** is a crypto-erase: delete its volume file and its per-chunk keys
//!   are gone ([`StorageService::reset_cell_data`]).
//! * **Unlocking** goes through `kash-lock`: the attempt is counted and saved *before* the
//!   passphrase is tried ([`StorageService::unlock`]).
//! * **Rollback and tampering** are detected by KashFS (anchors, authenticated metadata); this
//!   crate turns them into events for the UI and the driver supervisor.
//!
//! Not here: the crypto and on-disk format (KashFS, `crates/kashfs`) and the seL4 glue
//! (`pd/storage`). `no_std` + `alloc`, no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod bind;
pub mod service;
pub mod vfs;

pub use bind::{
    validate_bindings, Backing, BindError, StorageConfig, TemplateBinding, VolumeBinding,
    MAX_DISK_BYTES, MAX_TREE_FILE, MIN_DISK_BYTES,
};
pub use service::{
    wipe_locked_device, AnchorStore, Caller, DiskInfo, DiskSel, StorageError, StorageEvent,
    StorageService, UnlockError,
};
pub use vfs::{HandleTable, ScopedVfs};
