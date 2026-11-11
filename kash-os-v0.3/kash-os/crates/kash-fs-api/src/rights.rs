/// What a handle is allowed to do. Rights can be removed, never added.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Rights(u8);

impl Rights {
    /// No rights at all.
    pub const NONE: Self = Self(0);
    /// Read file data or list a directory.
    pub const READ: Self = Self(1);
    /// Write or resize a file.
    pub const WRITE: Self = Self(2);
    /// Look up names inside a directory.
    pub const LOOKUP: Self = Self(4);
    /// Create entries (or rename into) a directory.
    pub const CREATE: Self = Self(8);
    /// Remove entries (or rename out of) a directory.
    pub const DELETE: Self = Self(16);
    /// Everything.
    pub const ALL: Self = Self(31);

    /// The raw bits.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Does `self` include every right in `other`?
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Keep only the rights that are also in `mask`. This is the *only* way to derive a
    /// new set of rights from an existing one, and it can only remove.
    pub const fn attenuate(self, mask: Self) -> Self {
        Self(self.0 & mask.0)
    }

    /// Combine two sets (used to *describe* a mask, never to grant more to a handle).
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL.0)
    }

    /// Is every right in `self` also in `other`?
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_and_subset() {
        let rl = Rights::READ.union(Rights::LOOKUP);
        assert!(rl.contains(Rights::READ));
        assert!(rl.contains(Rights::LOOKUP));
        assert!(!rl.contains(Rights::WRITE));
        assert!(rl.contains(Rights::NONE));
        assert!(rl.is_subset_of(Rights::ALL));
        assert!(!Rights::ALL.is_subset_of(rl));
    }

    #[test]
    fn attenuation_never_grows() {
        for a in 0..=Rights::ALL.bits() {
            for m in 0..=255u8 {
                let r = Rights(a & Rights::ALL.bits()).attenuate(Rights(m));
                assert!(r.is_subset_of(Rights(a & Rights::ALL.bits())));
                assert!(r.is_subset_of(Rights(m)));
            }
        }
    }

    #[test]
    fn union_cannot_set_unknown_bits() {
        assert_eq!(Rights(0xFF).union(Rights::NONE), Rights::ALL);
    }
}
