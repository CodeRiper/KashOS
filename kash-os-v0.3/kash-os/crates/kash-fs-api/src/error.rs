/// Everything that can go wrong in a filesystem operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FsError {
    /// The name or volume does not exist.
    NotFound,
    /// The name already exists.
    Exists,
    /// A directory operation was attempted on a file.
    NotDir,
    /// A file operation was attempted on a directory.
    IsDir,
    /// The directory is not empty.
    NotEmpty,
    /// The volume or the file size limit is full.
    NoSpace,
    /// The handle lacks the required [`Rights`](crate::Rights).
    Denied,
    /// The name is not a valid single path component.
    BadName,
    /// The handle is closed, stale or was never issued.
    BadHandle,
    /// An offset or size does not fit.
    TooLarge,
    /// The request is malformed (for example moving a directory into itself).
    Invalid,
    /// The operation spans two volumes.
    CrossVolume,
    /// On-disk data failed an integrity check.
    Corrupt,
    /// The underlying device failed.
    Io,
}
