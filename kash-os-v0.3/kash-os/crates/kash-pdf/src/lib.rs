//! Safe `#![forbid(unsafe_code)]` PDF validator, active-content sanitizer,
//! and plain-text extractor for the KashOS first-party PDF Viewer (`.kapp`).
//!
//! Rejects dangerous active PDF actions (`/JavaScript`, `/JS`, `/Launch`,
//! `/OpenAction`, `/EmbeddedFiles`) by default to shrink browser/viewer attack surface.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum input PDF size supported in memory (16 MiB).
pub const MAX_PDF_BYTES: usize = 16 * 1024 * 1024;
/// Maximum object count accepted by the scanner.
pub const MAX_PDF_OBJECTS: usize = 4096;

/// Errors returned by [`inspect_and_extract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfError {
    /// Missing `%PDF-1.x` or `%PDF-2.0` header.
    MissingHeader,
    /// Missing `%%EOF` trailer marker.
    MissingEof,
    /// File exceeds [`MAX_PDF_BYTES`].
    TooLarge,
    /// Object count exceeds [`MAX_PDF_OBJECTS`].
    TooManyObjects,
    /// Dangerous active action token detected.
    ActiveContentBlocked(&'static str),
}

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader => write!(f, "missing %PDF header"),
            Self::MissingEof => write!(f, "missing %%EOF trailer"),
            Self::TooLarge => write!(f, "pdf exceeds size limit"),
            Self::TooManyObjects => write!(f, "pdf exceeds object limit"),
            Self::ActiveContentBlocked(tag) => write!(f, "active pdf content blocked: {tag}"),
        }
    }
}

/// Extracted safe metadata and text lines from a PDF buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfSummary {
    /// PDF version string (e.g. `"1.7"`).
    pub version: String,
    /// Number of indirect `obj` definitions scanned.
    pub object_count: usize,
    /// Number of `/Type /Page` markers found.
    pub page_count: usize,
    /// Extracted literal text strings (`Tj` / `TJ`).
    pub text_chunks: Vec<String>,
}

const BLOCKED_TAGS: &[(&str, &str)] = &[
    ("/JavaScript", "/JavaScript"),
    ("/JS ", "/JS"),
    ("/JS(", "/JS"),
    ("/JS<", "/JS"),
    ("/Launch", "/Launch"),
    ("/OpenAction", "/OpenAction"),
    ("/EmbeddedFiles", "/EmbeddedFiles"),
];

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn count_bytes(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > hay.len() {
        return 0;
    }
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

fn extract_literal_strings(data: &[u8]) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if data.get(i) == Some(&b'(') {
            i += 1;
            let mut depth = 1usize;
            let mut cur = String::new();
            while i < data.len() && depth > 0 {
                let b = *data.get(i).unwrap_or(&0);
                i += 1;
                if b == b'\\' {
                    if let Some(&esc) = data.get(i) {
                        i += 1;
                        match esc {
                            b'n' => cur.push('\n'),
                            b'r' => cur.push('\r'),
                            b't' => cur.push('\t'),
                            b'(' | b')' | b'\\' => cur.push(esc as char),
                            _ => {}
                        }
                    }
                    continue;
                }
                if b == b'(' {
                    depth = depth.saturating_add(1);
                    if depth > 64 {
                        break;
                    }
                    cur.push('(');
                } else if b == b')' {
                    depth -= 1;
                    if depth > 0 {
                        cur.push(')');
                    }
                } else if (0x20..=0x7e).contains(&b) {
                    cur.push(b as char);
                }
            }
            // Only keep literal strings followed closely by `Tj` or inside a `TJ` array.
            let look = data.get(i..i.saturating_add(8).min(data.len())).unwrap_or(&[]);
            if !cur.is_empty() && (contains_bytes(look, b"Tj") || contains_bytes(look, b"TJ") || contains_bytes(look, b"(")) {
                chunks.push(cur);
            }
        } else {
            i += 1;
        }
    }
    chunks
}

/// Validate a PDF buffer, block active content, and extract safe text chunks.
pub fn inspect_and_extract(buf: &[u8]) -> Result<PdfSummary, PdfError> {
    if buf.len() > MAX_PDF_BYTES {
        return Err(PdfError::TooLarge);
    }
    if buf.get(0..5) != Some(b"%PDF-") {
        return Err(PdfError::MissingHeader);
    }
    let ver_bytes = buf.get(5..8).ok_or(PdfError::MissingHeader)?;
    if !ver_bytes.first().is_some_and(|b| *b == b'1' || *b == b'2')
        || ver_bytes.get(1) != Some(&b'.')
        || !ver_bytes.get(2).is_some_and(u8::is_ascii_digit)
    {
        return Err(PdfError::MissingHeader);
    }
    let tail_start = buf.len().saturating_sub(1024);
    let tail = buf.get(tail_start..).unwrap_or(&[]);
    if !contains_bytes(tail, b"%%EOF") {
        return Err(PdfError::MissingEof);
    }
    for &(pat, label) in BLOCKED_TAGS {
        if contains_bytes(buf, pat.as_bytes()) {
            return Err(PdfError::ActiveContentBlocked(label));
        }
    }
    let object_count = count_bytes(buf, b" endobj");
    if object_count > MAX_PDF_OBJECTS {
        return Err(PdfError::TooManyObjects);
    }
    let page_count = count_bytes(buf, b"/Type /Page")
        .saturating_sub(count_bytes(buf, b"/Type /Pages"));
    let text_chunks = extract_literal_strings(buf);
    let version = String::from_utf8_lossy(ver_bytes).into_owned();
    Ok(PdfSummary {
        version,
        object_count,
        page_count,
        text_chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pdf_and_active_content_controls() -> Result<(), PdfError> {
        let sample = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Type /Page >> endobj\n3 0 obj << >> stream\nBT (Hello KashOS) Tj ET\nendstream endobj\n%%EOF\n";
        let sum = inspect_and_extract(sample)?;
        assert_eq!(sum.version, "1.7");
        assert_eq!(sum.page_count, 1);
        assert_eq!(sum.object_count, 3);
        assert_eq!(sum.text_chunks, alloc::vec![String::from("Hello KashOS")]);

        // Positive controls: JS action, missing header, missing EOF.
        let js_pdf = b"%PDF-1.7\n1 0 obj << /OpenAction << /JavaScript (app.alert(1)) >> >> endobj\n%%EOF\n";
        assert_eq!(
            inspect_and_extract(js_pdf),
            Err(PdfError::ActiveContentBlocked("/JavaScript"))
        );
        assert_eq!(inspect_and_extract(b"not a pdf"), Err(PdfError::MissingHeader));
        assert_eq!(inspect_and_extract(b"%PDF-1.7\nbody"), Err(PdfError::MissingEof));
        Ok(())
    }
}
