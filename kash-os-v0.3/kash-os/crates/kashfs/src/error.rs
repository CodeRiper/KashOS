/// One small error type on purpose.
///
/// `Auth` is used for ALL of these: wrong passphrase, tampered data, and erased data.
/// An attacker (or a curious program) must not be able to tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The block device failed to read / write / flush.
    Io,
    /// Block or chunk number outside the device.
    OutOfRange,
    /// Authentication failed (see above).
    Auth,
    /// Bad argument (wrong size, bad slot number, bad KDF parameters, feature not built).
    BadArg,
    /// The random number generator failed. Never continue without good randomness.
    Rng,
    /// Path does not exist.
    NotFound,
    /// Path already exists.
    Exists,
    /// A directory was expected.
    NotDir,
    /// A file was expected.
    IsDir,
    /// Directory is not empty.
    NotEmpty,
    /// Path is malformed or not allowed in this zone.
    BadPath,
    /// No free chunks left.
    NoSpace,
    /// Metadata is inconsistent (it authenticated, so this means a bug or a very old format).
    Corrupt,
    /// Zone is read-only at runtime (enter update mode to change it).
    ReadOnly,
    /// Zone is locked (keys are not in RAM).
    Locked,
    /// Stored data failed authentication while the volume was running: someone changed the disk
    /// (or it is damaged). The filesystem goes into lockdown until it is mounted again.
    Tamper,
    /// The disk is older than the anchor you supplied (an old copy was put back).
    Rollback,
}

pub type Result<T> = core::result::Result<T, Error>;
