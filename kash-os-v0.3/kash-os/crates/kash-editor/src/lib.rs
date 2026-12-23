//! Safe `#![forbid(unsafe_code)]` text buffer, bounded undo/redo stack,
//! viewport slicing, search, and lightweight syntax tokenizer for the
//! KashOS first-party Code Editor (`.kapp`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Maximum document byte length enforced by the editor core (4 MiB).
pub const MAX_DOC_BYTES: usize = 4 * 1024 * 1024;
/// Maximum undo history snapshots kept in RAM.
pub const MAX_UNDO_STEPS: usize = 64;

/// Token category returned by [`tokenize_line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Language keyword (`fn`, `let`, `if`, `return`, etc.).
    Keyword,
    /// Quoted string literal.
    StringLit,
    /// Single-line comment (`//` or `#`).
    Comment,
    /// Numeric literal.
    Number,
    /// Identifier.
    Ident,
    /// Operator or punctuation.
    Punct,
    /// Whitespace.
    Space,
}

/// Borrowed token span within a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    /// Token category.
    pub kind: TokenKind,
    /// Borrowed slice.
    pub text: &'a str,
}

/// Search match coordinates (0-based line, byte column).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchPos {
    /// Zero-based line index.
    pub line: usize,
    /// Zero-based byte column within the line.
    pub col: usize,
}

/// Bounded editor buffer with undo/redo and dirty tracking.
#[derive(Debug, Clone)]
pub struct TextBuffer {
    lines: Vec<String>,
    undo: Vec<Vec<String>>,
    redo: Vec<Vec<String>>,
    dirty: bool,
    total_bytes: usize,
}

impl Default for TextBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TextBuffer {
    /// Create an empty single-line buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            lines: alloc::vec![String::new()],
            undo: Vec::new(),
            redo: Vec::new(),
            dirty: false,
            total_bytes: 0,
        }
    }

    /// Initialize buffer from UTF-8 text, returning `None` if exceeding [`MAX_DOC_BYTES`].
    #[must_use]
    pub fn from_str_bounded(text: &str) -> Option<Self> {
        if text.len() > MAX_DOC_BYTES {
            return None;
        }
        let lines: Vec<String> = if text.is_empty() {
            alloc::vec![String::new()]
        } else {
            text.split('\n')
                .map(|l| String::from(l.trim_end_matches('\r')))
                .collect()
        };
        Some(Self {
            total_bytes: text.len(),
            lines,
            undo: Vec::new(),
            redo: Vec::new(),
            dirty: false,
        })
    }

    /// Current line count.
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// Whether buffer has unsaved edits.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Mark buffer clean (after save completes).
    pub fn mark_saved(&mut self) {
        self.dirty = false;
    }

    /// Borrow a visible viewport slice of lines (`start..start+count`).
    #[must_use]
    pub fn viewport(&self, start_line: usize, count: usize) -> &[String] {
        let s = start_line.min(self.lines.len());
        let e = s.saturating_add(count).min(self.lines.len());
        self.lines.get(s..e).unwrap_or(&[])
    }

    /// Export full document joined by `\n`.
    #[must_use]
    pub fn to_text(&self) -> String {
        self.lines.join("\n")
    }

    fn push_undo(&mut self) {
        if self.undo.len() >= MAX_UNDO_STEPS {
            self.undo.remove(0);
        }
        self.undo.push(self.lines.clone());
        self.redo.clear();
    }

    /// Insert text at `(line, col)` clamped to valid UTF-8 boundaries.
    pub fn insert_at(&mut self, line: usize, col: usize, s: &str) -> bool {
        if self.total_bytes.saturating_add(s.len()) > MAX_DOC_BYTES {
            return false;
        }
        if line >= self.lines.len() {
            return false;
        }
        self.push_undo();
        let old = match self.lines.get(line) {
            Some(v) => v.clone(),
            None => return false,
        };
        let mut c = col.min(old.len());
        while c > 0 && !old.is_char_boundary(c) {
            c -= 1;
        }
        let prefix = old.get(..c).unwrap_or("");
        let suffix = old.get(c..).unwrap_or("");
        let combined = alloc::format!("{prefix}{s}{suffix}");
        let parts: Vec<String> = combined.split('\n').map(String::from).collect();
        self.lines.splice(line..=line, parts);
        self.total_bytes = self.total_bytes.saturating_add(s.len());
        self.dirty = true;
        true
    }

    /// Delete one line (keeping at least one empty line).
    pub fn delete_line(&mut self, line: usize) -> bool {
        if line >= self.lines.len() {
            return false;
        }
        self.push_undo();
        if self.lines.len() == 1 {
            if let Some(first) = self.lines.first_mut() {
                self.total_bytes = self.total_bytes.saturating_sub(first.len());
                first.clear();
            }
        } else {
            let removed = self.lines.remove(line);
            self.total_bytes = self.total_bytes.saturating_sub(removed.len() + 1);
        }
        self.dirty = true;
        true
    }

    /// Undo the last edit.
    pub fn undo(&mut self) -> bool {
        if let Some(prev) = self.undo.pop() {
            self.redo.push(self.lines.clone());
            self.lines = prev;
            self.recalc_bytes();
            self.dirty = true;
            return true;
        }
        false
    }

    /// Redo the last undone edit.
    pub fn redo(&mut self) -> bool {
        if let Some(next) = self.redo.pop() {
            self.undo.push(self.lines.clone());
            self.lines = next;
            self.recalc_bytes();
            self.dirty = true;
            return true;
        }
        false
    }

    fn recalc_bytes(&mut self) {
        self.total_bytes = self.lines.iter().map(String::len).sum::<usize>()
            + self.lines.len().saturating_sub(1);
    }

    /// Find all occurrences of `needle` across lines.
    #[must_use]
    pub fn find_all(&self, needle: &str) -> Vec<MatchPos> {
        let mut matches = Vec::new();
        if needle.is_empty() {
            return matches;
        }
        for (li, line) in self.lines.iter().enumerate() {
            let mut start = 0usize;
            while let Some(sub) = line.get(start..) {
                if let Some(rel) = sub.find(needle) {
                    matches.push(MatchPos {
                        line: li,
                        col: start + rel,
                    });
                    start = start.saturating_add(rel).saturating_add(needle.len().max(1));
                } else {
                    break;
                }
            }
        }
        matches
    }
}

fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "fn" | "let"
            | "mut"
            | "pub"
            | "struct"
            | "enum"
            | "impl"
            | "use"
            | "mod"
            | "if"
            | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "true"
            | "false"
            | "const"
            | "static"
    )
}

/// Tokenize a single line for lightweight syntax highlighting.
#[must_use]
pub fn tokenize_line(line: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = *bytes.get(i).unwrap_or(&0);
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') || b == b'#' {
            if let Some(rest) = line.get(i..) {
                out.push(Token {
                    kind: TokenKind::Comment,
                    text: rest,
                });
            }
            break;
        }
        if b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c = *bytes.get(i).unwrap_or(&0);
                if c == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                i += 1;
                if c == b'"' {
                    break;
                }
            }
            if let Some(s) = line.get(start..i.min(line.len())) {
                out.push(Token {
                    kind: TokenKind::StringLit,
                    text: s,
                });
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            let start = i;
            while i < bytes.len() && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            if let Some(s) = line.get(start..i) {
                out.push(Token {
                    kind: TokenKind::Space,
                    text: s,
                });
            }
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && bytes
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i += 1;
            }
            if let Some(s) = line.get(start..i) {
                out.push(Token {
                    kind: TokenKind::Number,
                    text: s,
                });
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && bytes
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i += 1;
            }
            if let Some(s) = line.get(start..i) {
                let kind = if is_keyword(s) {
                    TokenKind::Keyword
                } else {
                    TokenKind::Ident
                };
                out.push(Token { kind, text: s });
            }
            continue;
        }
        let end = (i + 1).min(line.len());
        let mut e = end;
        while e < line.len() && !line.is_char_boundary(e) {
            e += 1;
        }
        if let Some(s) = line.get(i..e) {
            out.push(Token {
                kind: TokenKind::Punct,
                text: s,
            });
        }
        i = e;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_undo_redo_and_search() -> Result<(), &'static str> {
        let mut buf = TextBuffer::from_str_bounded("fn main() {\n  let x = 1;\n}")
            .ok_or("from_str_bounded failed")?;
        assert_eq!(buf.line_count(), 3);
        assert!(buf.insert_at(1, 11, " + 2"));
        assert!(buf.is_dirty());
        assert_eq!(buf.find_all("+ 2"), alloc::vec![MatchPos { line: 1, col: 12 }]);
        assert!(buf.undo());
        assert!(buf.find_all("+ 2").is_empty());
        assert!(buf.redo());
        assert_eq!(buf.find_all("+ 2").len(), 1);
        buf.mark_saved();
        assert!(!buf.is_dirty());
        assert_eq!(buf.viewport(1, 1).first().map(String::as_str), Some("  let x = 1 + 2;"));
        Ok(())
    }

    #[test]
    fn tokenizer_classifies_rust_line() {
        let toks = tokenize_line("let msg = \"hi\"; // note");
        assert!(toks.iter().any(|t| t.kind == TokenKind::Keyword && t.text == "let"));
        assert!(toks.iter().any(|t| t.kind == TokenKind::StringLit && t.text == "\"hi\""));
        assert!(toks.iter().any(|t| t.kind == TokenKind::Comment && t.text == "// note"));
    }
}
