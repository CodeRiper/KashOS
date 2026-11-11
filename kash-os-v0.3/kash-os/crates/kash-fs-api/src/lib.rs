//! # kash-fs-api
//!
//! The contract your own filesystem implements to plug into Kash.
//!
//! ## Design (and why)
//!
//! * **Capabilities, not paths.** Every operation takes a *handle* plus a single path
//!   component ([`Name`]). There is no `open("/some/path")`, so a whole class of
//!   `..`-traversal and symlink-escape bugs cannot exist at this interface.
//! * **Rights only shrink.** A handle carries [`Rights`]. You can make a weaker copy
//!   ([`Vfs::attenuate`]); you can never make a stronger one. Children found through a
//!   handle never have more rights than their parent.
//! * **Handles are revocable and cannot alias.** After [`Vfs::close`] a handle is dead,
//!   even if its slot is reused (implementations use generation counters).
//! * **One volume per cell.** The cell manager gives each cell the volumes its policy
//!   allows. A cell can never name a volume it was not given.
//! * **Keys never enter the filesystem.** Encryption lives *below* the filesystem, in a
//!   separate crypt component that implements [`BlockDev`]. A block device that detects
//!   tampering returns [`BlockError::Integrity`], which you should surface as
//!   [`FsError::Corrupt`].
//!
//! ## Testing your filesystem
//!
//! Enable the `reference` feature in your *dev-dependencies* and run the suite:
//!
//! ```ignore
//! #[test]
//! fn my_fs_conforms() {
//!     let mut fs = MyFs::new_for_test();
//!     kash_fs_api::conformance::run(&mut fs, kash_fs_api::VolumeId(0));
//! }
//! ```
//!
//! The crate itself is `no_std`, has no dependencies and no `unsafe`.

#![cfg_attr(not(any(test, feature = "reference")), no_std)]
#![forbid(unsafe_code)]

mod block;
mod error;
mod name;
mod rights;
mod vfs;

#[cfg(any(test, feature = "reference"))]
pub mod conformance;
#[cfg(any(test, feature = "reference"))]
pub mod memfs;

pub use block::{check_range, BlockDev, BlockError};
pub use error::FsError;
pub use name::{Name, MAX_NAME_LEN};
pub use rights::Rights;
pub use vfs::{NameBuf, NodeKind, Stat, Vfs, VolumeId};
