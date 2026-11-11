use core::fmt::Debug;

use crate::name::MAX_NAME_LEN;
use crate::{FsError, Name, Rights};

/// Identifies a volume. (Matches `kash_policy::VolumeId`; kept separate so your
/// filesystem crate depends on this crate only.)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VolumeId(pub u8);

/// File or directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeKind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
}

/// Basic information about a node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stat {
    /// File or directory.
    pub kind: NodeKind,
    /// Size in bytes for a file; number of entries for a directory.
    pub len: u64,
}

/// A directory entry name in a fixed-size buffer (no allocation needed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NameBuf {
    len: u8,
    bytes: [u8; MAX_NAME_LEN],
}

impl NameBuf {
    /// Copy a validated name.
    pub fn new(name: Name<'_>) -> Self {
        let src = name.as_str().as_bytes();
        let mut bytes = [0u8; MAX_NAME_LEN];
        for (dst, s) in bytes.iter_mut().zip(src.iter()) {
            *dst = *s;
        }
        let len = u8::try_from(src.len().min(MAX_NAME_LEN)).unwrap_or(u8::MAX);
        Self { len, bytes }
    }

    /// The name as text (empty if the buffer is somehow invalid; never panics).
    pub fn as_str(&self) -> &str {
        let n = usize::from(self.len);
        self.bytes
            .get(..n)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

/// The filesystem contract.
///
/// ## Rights required by each operation
///
/// | Operation | Handle(s) | Required rights |
/// |-----------|-----------|-----------------|
/// | `lookup` | directory | `LOOKUP` |
/// | `create_file`, `create_dir` | directory | `CREATE` |
/// | `unlink` | directory | `DELETE` |
/// | `rename` | source dir / destination dir | `DELETE` / `CREATE` |
/// | `read`, `entry_at` | file / directory | `READ` |
/// | `write`, `set_len` | file | `WRITE` |
/// | `stat`, `rights`, `attenuate`, `close` | any | none |
///
/// ## Rules every implementation must follow
///
/// 1. A handle returned by `lookup`/`create_*` has rights that are a **subset** of the
///    directory handle it came from.
/// 2. `attenuate` can only remove rights.
/// 3. A closed handle returns [`FsError::BadHandle`] forever, even if its slot is reused.
/// 4. `rename` never overwrites (`Exists`), never crosses volumes (`CrossVolume`) and
///    refuses to move a directory into itself or its own subtree (`Invalid`).
/// 5. Reading at or past the end returns `Ok(0)`, never an error.
/// 6. Writing past the end zero-fills the gap.
/// 7. No operation may panic on any input.
pub trait Vfs {
    /// An opaque handle (a capability).
    type Handle: Copy + PartialEq + Debug;

    /// Open the root directory of a volume the caller was given.
    fn root(&mut self, volume: VolumeId) -> Result<Self::Handle, FsError>;
    /// The rights a handle carries.
    fn rights(&self, h: Self::Handle) -> Result<Rights, FsError>;
    /// A new handle to the same node with `rights AND mask`.
    fn attenuate(&mut self, h: Self::Handle, mask: Rights) -> Result<Self::Handle, FsError>;
    /// Kill a handle.
    fn close(&mut self, h: Self::Handle) -> Result<(), FsError>;

    /// Find a child by name.
    fn lookup(&mut self, dir: Self::Handle, name: Name<'_>) -> Result<Self::Handle, FsError>;
    /// Create an empty file.
    fn create_file(&mut self, dir: Self::Handle, name: Name<'_>) -> Result<Self::Handle, FsError>;
    /// Create an empty directory.
    fn create_dir(&mut self, dir: Self::Handle, name: Name<'_>) -> Result<Self::Handle, FsError>;
    /// Remove a file or an empty directory.
    fn unlink(&mut self, dir: Self::Handle, name: Name<'_>) -> Result<(), FsError>;
    /// Move or rename a node.
    fn rename(
        &mut self,
        from_dir: Self::Handle,
        from: Name<'_>,
        to_dir: Self::Handle,
        to: Name<'_>,
    ) -> Result<(), FsError>;

    /// Basic information about a node.
    fn stat(&mut self, h: Self::Handle) -> Result<Stat, FsError>;
    /// Read up to `buf.len()` bytes at `offset`. Returns the number of bytes read.
    fn read(&mut self, file: Self::Handle, offset: u64, buf: &mut [u8]) -> Result<usize, FsError>;
    /// Write `data` at `offset`. Returns the number of bytes written.
    fn write(&mut self, file: Self::Handle, offset: u64, data: &[u8]) -> Result<usize, FsError>;
    /// Truncate or zero-extend a file.
    fn set_len(&mut self, file: Self::Handle, len: u64) -> Result<(), FsError>;
    /// The `index`-th entry of a directory, or `None` past the end.
    fn entry_at(
        &mut self,
        dir: Self::Handle,
        index: u64,
    ) -> Result<Option<(NameBuf, NodeKind)>, FsError>;

    /// Make everything durable.
    fn sync(&mut self) -> Result<(), FsError>;
}
