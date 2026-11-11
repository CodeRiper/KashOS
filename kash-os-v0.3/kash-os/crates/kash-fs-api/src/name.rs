use crate::FsError;

/// Longest allowed name in bytes.
pub const MAX_NAME_LEN: usize = 255;

/// A single path component.
///
/// Guaranteed: 1 to 255 bytes of valid UTF-8; not `.` or `..`; no `/`; no control
/// characters (this includes NUL and the C1 range, so a file name cannot inject terminal
/// escape sequences into a listing); no Unicode bidirectional-override characters (so a
/// name cannot display as something else, like `gpj.exe` shown as `exe.jpg`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name<'a>(&'a str);

impl<'a> Name<'a> {
    /// Validate a name.
    pub fn new(s: &'a str) -> Result<Self, FsError> {
        if s.is_empty() || s.len() > MAX_NAME_LEN || s == "." || s == ".." {
            return Err(FsError::BadName);
        }
        if s.chars().any(|c| c == '/' || c.is_control() || is_bidi_control(c)) {
            return Err(FsError::BadName);
        }
        Ok(Self(s))
    }

    /// Validate a name given as bytes (must be UTF-8).
    pub fn from_bytes(b: &'a [u8]) -> Result<Self, FsError> {
        let s = core::str::from_utf8(b).map_err(|_| FsError::BadName)?;
        Self::new(s)
    }

    /// The validated text.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn accepts_ordinary_names() {
        for s in ["a", "file.txt", ".hidden", "...", "na\u{ef}ve", "\u{65e5}\u{672c}\u{8a9e}", "a b"] {
            assert_eq!(Name::new(s).unwrap().as_str(), s);
        }
        let longest = "a".repeat(MAX_NAME_LEN);
        assert!(Name::new(&longest).is_ok());
    }

    #[test]
    fn rejects_dangerous_names() {
        let too_long = "a".repeat(MAX_NAME_LEN + 1);
        for s in [
            "",
            ".",
            "..",
            "a/b",
            "/",
            "a\0b",
            "tab\there",
            "new\nline",
            "esc\u{1b}[31m",
            "del\u{7f}",
            "c1\u{85}",
            "\u{202e}gpj.exe",
            "x\u{2066}y",
            "x\u{200f}y",
            too_long.as_str(),
        ] {
            assert_eq!(Name::new(s), Err(FsError::BadName), "accepted {s:?}");
        }
    }

    #[test]
    fn rejects_invalid_utf8() {
        assert_eq!(Name::from_bytes(&[0xff, 0xfe]), Err(FsError::BadName));
        assert_eq!(Name::from_bytes(b"ok").unwrap().as_str(), "ok");
    }
}
