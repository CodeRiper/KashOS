//! A forgiving HTML-subset parser: bytes → [`Doc`] (a list of blocks, inline runs, links and form controls).
//! No DOM, no CSS, no JavaScript: pages are shown as structured documents (headings, paragraphs, lists, quotes,
//! code, simple tables, links, forms). Scripts and styles are skipped (and counted), `<noscript>` content is shown
//! because scripts are not run. Everything is bounded (bytes, blocks, nesting) so a hostile page cannot exhaust memory.
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use super::privacy::is_tracker;
use super::url::{site_of, Url};
use crate::ui::FieldState;

pub const MAX_BLOCKS: usize = 30_000;
pub const MAX_RUNS: usize = 20_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone { Normal, Muted, Mark }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fmt { pub bold: bool, pub italic: bool, pub mono: bool, pub strike: bool, pub small: bool, pub tone: Tone }
impl Fmt { pub const PLAIN: Fmt = Fmt { bold: false, italic: false, mono: false, strike: false, small: false, tone: Tone::Normal }; }

#[derive(Clone, Debug)]
pub enum Inline {
    /// `link` is 0 (none) or index+1 into `Doc::links`.
    Text { s: String, fmt: Fmt, link: u32 },
    Br,
    Ctl(usize),
    Img { alt: String, w: u16, h: u16, src: Option<String>, tracker: bool, link: u32 },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind { Para, Head(u8), Pre, Item(String) }

#[derive(Clone, Debug)]
pub struct Cell { pub head: bool, pub span: u8, pub blocks: Vec<Block> }

#[derive(Clone, Debug)]
pub enum Block {
    Flow { kind: Kind, runs: Vec<Inline>, indent: u8, quote: u8 },
    Rule,
    Table(Vec<Vec<Cell>>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CtlKind { Text, Password, Check, Radio, Submit, Button, Area }

#[derive(Clone, Debug)]
pub struct Control { pub kind: CtlKind, pub name: String, pub value: String, pub hint: String, pub on: bool, pub form: Option<usize>, pub chars: u16, pub field: FieldState }

#[derive(Clone, Debug)]
pub struct Form { pub action: String, pub post: bool }

#[derive(Clone, Debug, Default)]
pub struct Doc {
    pub title: String,
    pub blocks: Vec<Block>,
    pub links: Vec<String>,
    pub ctls: Vec<Control>,
    pub forms: Vec<Form>,
    /// Scripts skipped / embedded frames skipped / known trackers referenced / other-site resources referenced.
    pub scripts: u32, pub frames: u32, pub trackers: u32, pub third_party: u32,
    pub truncated: bool,
    /// `<meta http-equiv=refresh>`: (seconds, absolute url).
    pub refresh: Option<(u32, String)>,
}

// ───────── text decoding ─────────

/// Decode a response body to text using the Content-Type charset, a BOM or a `<meta charset>`; UTF-8 otherwise.
pub fn decode(body: &[u8], content_type: &str) -> String {
    let mut b = body;
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) { b = &b[3..]; }
    let mut cs = charset_param(content_type);
    if cs.is_none() {
        let head = &b[..b.len().min(1536)];
        let lower: Vec<u8> = head.iter().map(|c| c.to_ascii_lowercase()).collect();
        let hs = String::from_utf8_lossy(&lower);
        if let Some(i) = hs.find("charset=") { let r = &hs[i + 8..]; let r = r.trim_start_matches(|c| c == '"' || c == '\'' || c == ' '); let e = r.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).unwrap_or(r.len()); if e > 0 { cs = Some(String::from(&r[..e])); } }
    }
    match cs.as_deref() {
        Some("iso-8859-1") | Some("latin1") | Some("us-ascii") | Some("iso8859-1") | Some("l1") => b.iter().map(|&c| c as char).collect(),
        Some("windows-1252") | Some("cp1252") => b.iter().map(|&c| cp1252(c)).collect(),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}
fn charset_param(ct: &str) -> Option<String> {
    let l = ct.to_ascii_lowercase();
    let i = l.find("charset=")?;
    let r = l[i + 8..].trim_matches(|c| c == '"' || c == '\'' || c == ' ');
    Some(String::from(r.split(|c| c == ';' || c == ' ').next().unwrap_or(r)))
}
fn cp1252(c: u8) -> char {
    match c { 0x80 => '€', 0x82 => '‚', 0x83 => 'ƒ', 0x84 => '„', 0x85 => '…', 0x86 => '†', 0x87 => '‡', 0x88 => 'ˆ', 0x89 => '‰', 0x8A => 'Š', 0x8B => '‹', 0x8C => 'Œ', 0x8E => 'Ž',
        0x91 => '‘', 0x92 => '’', 0x93 => '“', 0x94 => '”', 0x95 => '•', 0x96 => '–', 0x97 => '—', 0x98 => '˜', 0x99 => '™', 0x9A => 'š', 0x9B => '›', 0x9C => 'œ', 0x9E => 'ž', 0x9F => 'Ÿ', c => c as char }
}

fn named_entity(n: &str) -> Option<char> {
    Some(match n {
        "amp" => '&', "lt" => '<', "gt" => '>', "quot" => '"', "apos" => '\'', "nbsp" => ' ', "copy" => '©', "reg" => '®', "trade" => '™', "hellip" => '…',
        "mdash" => '—', "ndash" => '–', "lsquo" => '‘', "rsquo" => '’', "ldquo" => '“', "rdquo" => '”', "sbquo" => '‚', "bdquo" => '„', "bull" => '•', "middot" => '·',
        "laquo" => '«', "raquo" => '»', "euro" => '€', "pound" => '£', "yen" => '¥', "cent" => '¢', "sect" => '§', "deg" => '°', "plusmn" => '±', "times" => '×', "divide" => '÷',
        "larr" => '←', "rarr" => '→', "uarr" => '↑', "darr" => '↓', "harr" => '↔', "hearts" => '♥', "check" => '✓', "micro" => 'µ', "para" => '¶', "frac12" => '½', "frac14" => '¼', "frac34" => '¾',
        "eacute" => 'é', "egrave" => 'è', "agrave" => 'à', "aacute" => 'á', "uuml" => 'ü', "ouml" => 'ö', "auml" => 'ä', "szlig" => 'ß', "ntilde" => 'ñ', "ccedil" => 'ç', "iacute" => 'í', "oacute" => 'ó', "uacute" => 'ú',
        "infin" => '∞', "ne" => '≠', "le" => '≤', "ge" => '≥', "asymp" => '≈', "sum" => '∑', "radic" => '√', "ensp" | "emsp" | "thinsp" | "zwnj" | "zwj" => ' ', "shy" => '\u{AD}', "lrm" | "rlm" => '\u{200B}',
        _ => return None,
    })
}

pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') { return String::from(s); }
    let mut o = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        o.push_str(&rest[..i]);
        rest = &rest[i..];
        let mut max_len = rest.len().min(12);
        while !rest.is_char_boundary(max_len) {
            max_len -= 1;
        }
        let semi = rest[..max_len].find(';');
        let mut done = false;
        if let Some(e) = semi {
            let name = &rest[1..e];
            let ch = if let Some(num) = name.strip_prefix('#') {
                let v = if let Some(h) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) { u32::from_str_radix(h, 16).ok() } else { num.parse::<u32>().ok() };
                v.and_then(char::from_u32).map(|c| if c == '\u{a0}' || c == '\0' { ' ' } else { c })
            } else { named_entity(name) };
            if let Some(c) = ch { o.push(c); rest = &rest[e + 1..]; done = true; }
        }
        if !done { o.push('&'); rest = &rest[1..]; }
    }
    o.push_str(rest);
    o
}

// ───────── tokenising helpers ─────────

type Attrs = Vec<(String, String)>;
fn attr<'a>(a: &'a Attrs, k: &str) -> Option<&'a str> { a.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()) }

fn find_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let h = hay.as_bytes(); let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() { return None; }
    let mut i = from;
    while i + n.len() <= h.len() {
        if h[i].eq_ignore_ascii_case(&n[0]) && h[i..i + n.len()].eq_ignore_ascii_case(n) { return Some(i); }
        i += 1;
    }
    None
}

/// Parse a start tag at `src[i]=='<'`. Returns (name, attrs, self_closing, index after '>').
fn parse_tag(src: &str, i: usize) -> Option<(String, Attrs, bool, usize)> {
    let b = src.as_bytes();
    let mut j = i + 1;
    let ns = j;
    while j < b.len() && !(b[j].is_ascii_whitespace() || b[j] == b'/' || b[j] == b'>') { j += 1; }
    let name = src[ns..j].to_ascii_lowercase();
    let mut attrs: Attrs = Vec::new();
    let mut selfc = false;
    loop {
        while j < b.len() && (b[j].is_ascii_whitespace() || b[j] == b'/') { if b[j] == b'/' { selfc = true; } j += 1; }
        if j >= b.len() { return None; }
        if b[j] == b'>' { j += 1; break; }
        selfc = false;
        let ks = j;
        while j < b.len() && !(b[j].is_ascii_whitespace() || b[j] == b'=' || b[j] == b'>' || b[j] == b'/') { j += 1; }
        let k = src[ks..j].to_ascii_lowercase();
        while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
        let mut v = String::new();
        if j < b.len() && b[j] == b'=' {
            j += 1;
            while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
            if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                let q = b[j]; j += 1; let vs = j;
                while j < b.len() && b[j] != q { j += 1; }
                v = decode_entities(&src[vs..j.min(b.len())]);
                if j < b.len() { j += 1; }
            } else {
                let vs = j;
                while j < b.len() && !(b[j].is_ascii_whitespace() || b[j] == b'>') { j += 1; }
                v = decode_entities(&src[vs..j]);
            }
        }
        if !k.is_empty() && attrs.len() < 32 { attrs.push((k, v)); }
    }
    Some((name, attrs, selfc, j))
}

fn is_void(n: &str) -> bool { matches!(n, "br" | "hr" | "img" | "input" | "meta" | "link" | "base" | "area" | "col" | "embed" | "source" | "track" | "wbr" | "param") }
fn is_block_tag(n: &str) -> bool {
    matches!(n, "div" | "section" | "article" | "header" | "footer" | "nav" | "main" | "aside" | "figure" | "figcaption" | "address" | "details" | "summary" | "fieldset" | "legend"
        | "dl" | "dt" | "dd" | "center" | "form" | "p" | "hgroup" | "body" | "html" | "search" | "menu" | "dir" | "caption" | "optgroup")
}
fn skips_subtree(n: &str) -> bool { matches!(n, "template" | "svg" | "canvas" | "video" | "audio" | "object" | "map" | "select" | "math" | "dialog_never") }
fn raw_text(n: &str) -> bool { matches!(n, "script" | "style" | "textarea" | "title" | "iframe" | "xmp") }

struct Tb { rows: Vec<Vec<Cell>>, row: Option<Vec<Cell>>, cell: Option<(bool, u8)> }

struct P {
    base: Url,
    doc: Doc,
    sinks: Vec<Vec<Block>>,
    cur: Vec<Inline>,
    sp: bool,                    // last emitted char was a space (or we are at a block start)
    bold: u16, italic: u16, mono: u16, strike: u16, small: u16, mark: u16, pre: u16, head: u8, quote: u8,
    link_stack: Vec<u32>,
    lists: Vec<(bool, u32)>,
    marker: Option<String>,
    tables: Vec<Tb>,
    cur_form: Option<usize>,
    button: Option<usize>,
    skip: Option<(String, u32)>,
}

impl P {
    fn fmt(&self) -> Fmt { Fmt { bold: self.bold > 0 || self.head > 0, italic: self.italic > 0, mono: self.mono > 0 || self.pre > 0, strike: self.strike > 0, small: self.small > 0, tone: if self.mark > 0 { Tone::Mark } else { Tone::Normal } } }
    fn link(&self) -> u32 { *self.link_stack.last().unwrap_or(&0) }
    fn blocks_full(&self) -> bool { self.doc.blocks.len() >= MAX_BLOCKS }

    fn push_text(&mut self, s: &str) {
        if s.is_empty() || self.cur.len() >= MAX_RUNS { return; }
        let (fmt, link) = (self.fmt(), self.link());
        if let Some(Inline::Text { s: ps, fmt: pf, link: pl }) = self.cur.last_mut() { if *pf == fmt && *pl == link { ps.push_str(s); return; } }
        self.cur.push(Inline::Text { s: String::from(s), fmt, link });
    }

    fn text(&mut self, raw: &str) {
        let t = decode_entities(raw);
        if let Some(bi) = self.button { let v = &mut self.doc.ctls[bi].value; for c in t.chars() { if c.is_whitespace() { if !v.ends_with(' ') && !v.is_empty() { v.push(' '); } } else { v.push(c); } } return; }
        if self.pre > 0 {
            let t = t.replace("\r\n", "\n");
            let t = if self.cur.is_empty() { String::from(t.strip_prefix('\n').unwrap_or(&t)) } else { t };
            self.push_text(&t); self.sp = false; return;
        }
        let mut out = String::with_capacity(t.len());
        for c in t.chars() {
            if c.is_whitespace() || c == '\u{200B}' || c == '\u{AD}' { if c.is_whitespace() && !self.sp { out.push(' '); self.sp = true; } }
            else { out.push(c); self.sp = false; }
        }
        self.push_text(&out);
    }

    fn flush(&mut self) {
        if self.blocks_full() { self.cur.clear(); self.doc.truncated = true; return; }
        let mut runs = core::mem::take(&mut self.cur);
        // trim edge spaces
        if let Some(Inline::Text { s, .. }) = runs.first_mut() { if self.pre == 0 { let t = s.trim_start().len(); let d = s.len() - t; if d > 0 { s.drain(..d); } } }
        if let Some(Inline::Text { s, .. }) = runs.last_mut() { if self.pre == 0 { while s.ends_with(' ') { s.pop(); } } else { while s.ends_with('\n') { s.pop(); } } }
        while matches!(runs.first(), Some(Inline::Br)) { runs.remove(0); }
        while matches!(runs.last(), Some(Inline::Br)) { runs.pop(); }
        runs.retain(|r| !matches!(r, Inline::Text { s, .. } if s.is_empty()));
        self.sp = true;
        if runs.is_empty() { return; }
        let kind = if self.pre > 0 { Kind::Pre } else if self.head > 0 { Kind::Head(self.head) } else if let Some(m) = self.marker.take() { Kind::Item(m) } else { Kind::Para };
        let indent = self.lists.len().min(8) as u8;
        let quote = self.quote;
        self.sinks.last_mut().unwrap().push(Block::Flow { kind, runs, indent, quote });
        if self.sinks.len() == 1 { self.doc.blocks.push(self.sinks[0].pop().unwrap()); }
    }

    fn push_block(&mut self, b: Block) {
        if self.sinks.len() == 1 { if self.blocks_full() { self.doc.truncated = true; return; } self.doc.blocks.push(b); } else { self.sinks.last_mut().unwrap().push(b); }
    }

    fn resolve(&self, href: &str) -> Option<String> { self.base.join(href).map(|u| u.to_string()) }
    fn note_resource(&mut self, url: &str) -> bool {
        let Some(u) = Url::parse(url) else { return false };
        if u.is_internal() { return false; }
        let tr = is_tracker(&u.host);
        if tr { self.doc.trackers += 1; }
        if site_of(&u.host) != site_of(&self.base.host) { self.doc.third_party += 1; }
        tr
    }

    fn close_cell(&mut self) {
        if self.tables.last().map_or(true, |t| t.cell.is_none()) { return; }
        self.flush();
        let blocks = self.sinks.pop().unwrap_or_default();
        let t = self.tables.last_mut().unwrap();
        let (head, span) = t.cell.take().unwrap();
        t.row.get_or_insert_with(Vec::new).push(Cell { head, span, blocks });
    }
    fn close_row(&mut self) {
        self.close_cell();
        if let Some(t) = self.tables.last_mut() { if let Some(r) = t.row.take() { if !r.is_empty() && t.rows.len() < 2000 { t.rows.push(r); } } }
    }

    fn ctl(&mut self, c: Control) { if self.doc.ctls.len() < 400 { let i = self.doc.ctls.len(); self.doc.ctls.push(c); if self.cur.len() < MAX_RUNS { self.cur.push(Inline::Ctl(i)); } } }

    fn start(&mut self, name: &str, a: &Attrs, selfc: bool) {
        // hidden elements
        if !is_void(name) && (attr(a, "hidden").map_or(false, |v| v != "false") || attr(a, "style").map_or(false, |s| { let c: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase(); c.contains("display:none") || c.contains("visibility:hidden") })) {
            if !selfc { self.skip = Some((String::from(name), 1)); }
            return;
        }
        if skips_subtree(name) {
            if name == "select" { self.push_text_plain("[menu ▾]"); }
            if !selfc { self.skip = Some((String::from(name), 1)); }
            return;
        }
        match name {
            "br" => { if self.cur.len() < MAX_RUNS { self.cur.push(Inline::Br); } self.sp = true; }
            "hr" => { self.flush(); self.push_block(Block::Rule); }
            "wbr" | "html" | "head" | "body" | "noscript" | "label" | "span" | "thead" | "tbody" | "tfoot" | "colgroup" | "col" | "abbr" | "bdi" | "bdo" | "data" | "time" | "ruby" | "rt" | "rp" | "picture" | "font" | "nobr" | "sub" | "sup" | "ins" | "u" | "output" | "slot" | "article_never" => {
                if name == "sub" || name == "sup" { /* rendered inline, same size */ }
            }
            "base" => { if let Some(h) = attr(a, "href") { if let Some(u) = self.base.join(h) { if !u.is_internal() { self.base = u; } } } }
            "meta" => {
                if attr(a, "http-equiv").map_or(false, |v| v.eq_ignore_ascii_case("refresh")) {
                    if let Some(c) = attr(a, "content") {
                        let secs = c.split(|ch| ch == ';' || ch == ',').next().and_then(|s| s.trim().parse::<u32>().ok()).unwrap_or(0);
                        if let Some(i) = c.to_ascii_lowercase().find("url=") { let u = c[i + 4..].trim().trim_matches(|x| x == '\'' || x == '"'); if let Some(r) = self.resolve(u) { self.doc.refresh = Some((secs, r)); } }
                    }
                }
            }
            "b" | "strong" => self.bold += 1,
            "i" | "em" | "cite" | "dfn" | "var" | "address_never" => self.italic += 1,
            "code" | "kbd" | "samp" | "tt" => self.mono += 1,
            "s" | "strike" | "del" => self.strike += 1,
            "small" => self.small += 1,
            "mark" => self.mark += 1,
            "a" => {
                if let Some(h) = attr(a, "href") {
                    let t = h.trim();
                    let l = if t.starts_with('#') || t.is_empty() { None } else { self.resolve(t).or_else(|| if crate::web::url::scheme_of(t).is_some() { Some(String::from(t)) } else { None }) };
                    match l { Some(u) => { self.doc.links.push(u); let idx = self.doc.links.len() as u32; self.link_stack.push(idx); } None => self.link_stack.push(0) }
                } else { self.link_stack.push(self.link()); }
            }
            "img" => {
                self.note_resource_attr(attr(a, "src"));
                let src = attr(a, "src").and_then(|s| self.resolve(s));
                let tracker = src.as_deref().map_or(false, |s| Url::parse(s).map_or(false, |u| is_tracker(&u.host)));
                let w = attr(a, "width").and_then(|v| v.trim_end_matches("px").parse::<u16>().ok()).unwrap_or(0);
                let h = attr(a, "height").and_then(|v| v.trim_end_matches("px").parse::<u16>().ok()).unwrap_or(0);
                let alt = decode_entities(attr(a, "alt").unwrap_or(""));
                // 1×1 pixels and empty-alt decoration are not worth a placeholder
                let tiny = (w > 0 && w <= 2) || (h > 0 && h <= 2);
                if !tiny && self.cur.len() < MAX_RUNS { let link = self.link(); self.cur.push(Inline::Img { alt, w, h, src, tracker, link }); self.sp = false; }
            }
            "script" => { self.doc.scripts += 1; self.note_resource_attr(attr(a, "src")); }
            "link" => { if attr(a, "rel").map_or(false, |r| r.contains("stylesheet") || r.contains("preload")) { self.note_resource_attr(attr(a, "href")); } }
            "iframe" => { self.doc.frames += 1; self.note_resource_attr(attr(a, "src")); if let Some(s) = attr(a, "src").and_then(|s| self.resolve(s)) { if let Some(u) = Url::parse(&s) { self.doc.links.push(s.clone()); let idx = self.doc.links.len() as u32; if self.cur.len() < MAX_RUNS { self.cur.push(Inline::Text { s: alloc::format!("⧉ Embedded frame ({}) — open", u.host), fmt: Fmt { tone: Tone::Muted, ..Fmt::PLAIN }, link: idx }); } } } }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => { self.flush(); self.head = name.as_bytes()[1] - b'0'; }
            "pre" | "xmp" | "listing" => { self.flush(); self.pre += 1; }
            "blockquote" => { self.flush(); self.quote = self.quote.saturating_add(1).min(6); }
            "ul" | "menu_never" => { self.flush(); if self.lists.len() < 8 { self.lists.push((false, 0)); } }
            "ol" => { self.flush(); if self.lists.len() < 8 { let st = attr(a, "start").and_then(|v| v.parse::<u32>().ok()).unwrap_or(1); self.lists.push((true, st.saturating_sub(1))); } }
            "li" => {
                self.flush();
                let m = match self.lists.last_mut() { Some((true, n)) => { *n += 1; alloc::format!("{}.", n) } Some((false, _)) => String::from(if self.lists.len() > 1 { "◦" } else { "•" }), None => String::from("•") };
                self.marker = Some(m);
            }
            "dd" => { self.flush(); if self.lists.len() < 8 { self.lists.push((false, 0)); self.marker = None; } }
            "table" => { self.flush(); if self.tables.len() < 4 { self.tables.push(Tb { rows: Vec::new(), row: None, cell: None }); } }
            "tr" => { if !self.tables.is_empty() { self.close_row(); self.tables.last_mut().unwrap().row = Some(Vec::new()); } else { self.flush(); } }
            "td" | "th" => {
                if !self.tables.is_empty() {
                    self.close_cell();
                    let span = attr(a, "colspan").and_then(|v| v.parse::<u8>().ok()).unwrap_or(1).clamp(1, 12);
                    self.flush();
                    self.sinks.push(Vec::new());
                    let t = self.tables.last_mut().unwrap();
                    t.row.get_or_insert_with(Vec::new);
                    t.cell = Some((name == "th", span));
                    self.sp = true;
                }
            }
            "form" => {
                self.flush();
                let action = attr(a, "action").map(|s| s.trim()).filter(|s| !s.is_empty()).and_then(|s| self.resolve(s)).unwrap_or_else(|| self.base.without_frag().to_string());
                let post = attr(a, "method").map_or(false, |m| m.eq_ignore_ascii_case("post"));
                if self.doc.forms.len() < 64 { self.doc.forms.push(Form { action, post }); self.cur_form = Some(self.doc.forms.len() - 1); }
            }
            "input" => {
                let ty = attr(a, "type").unwrap_or("text").to_ascii_lowercase();
                let kind = match ty.as_str() { "hidden" => None, "password" => Some(CtlKind::Password), "checkbox" => Some(CtlKind::Check), "radio" => Some(CtlKind::Radio), "submit" | "image" => Some(CtlKind::Submit), "button" | "reset" => Some(CtlKind::Button),
                    "file" | "color" | "range" | "date" | "time" | "datetime-local" | "month" | "week" => Some(CtlKind::Button), _ => Some(CtlKind::Text) };
                let value = decode_entities(attr(a, "value").unwrap_or(""));
                let name = String::from(attr(a, "name").unwrap_or(""));
                let chars = attr(a, "size").and_then(|v| v.parse::<u16>().ok()).unwrap_or(24).clamp(4, 80);
                match kind {
                    None => { if self.doc.ctls.len() < 400 { self.doc.ctls.push(Control { kind: CtlKind::Text, name, value, hint: String::from("\u{1}hidden"), on: false, form: self.cur_form, chars: 0, field: FieldState::default() }); } }
                    Some(k) => {
                        let label = if matches!(k, CtlKind::Submit) && value.is_empty() { String::from("Submit") } else if matches!(k, CtlKind::Button) && value.is_empty() { String::from(match ty.as_str() { "file" => "Choose file…", "reset" => "Reset", _ => "Button" }) } else { value.clone() };
                        let mut f = FieldState::default(); if k == CtlKind::Text || k == CtlKind::Password { f.text = value.clone(); f.caret = f.text.chars().count(); f.mask = k == CtlKind::Password; }
                        self.ctl(Control { kind: k, name, value: label, hint: decode_entities(attr(a, "hint").or_else(|| attr(a, "aria-label")).unwrap_or("")), on: attr(a, "checked").is_some(), form: self.cur_form, chars, field: f });
                        self.sp = false;
                    }
                }
            }
            "button" => {
                let ty = attr(a, "type").unwrap_or("submit").to_ascii_lowercase();
                if self.doc.ctls.len() < 400 {
                    let i = self.doc.ctls.len();
                    self.doc.ctls.push(Control { kind: if ty == "submit" { CtlKind::Submit } else { CtlKind::Button }, name: String::from(attr(a, "name").unwrap_or("")), value: String::new(), hint: String::from(attr(a, "value").unwrap_or("")), on: false, form: self.cur_form, chars: 0, field: FieldState::default() });
                    if self.cur.len() < MAX_RUNS { self.cur.push(Inline::Ctl(i)); }
                    self.button = Some(i);
                }
            }
            "textarea" => {} // content handled with the raw-text pass
            n if is_block_tag(n) => { self.flush(); }
            _ => {}
        }
    }

    fn note_resource_attr(&mut self, v: Option<&str>) { if let Some(s) = v.and_then(|s| self.resolve(s)) { self.note_resource(&s); } }
    fn push_text_plain(&mut self, s: &str) { let f = Fmt { tone: Tone::Muted, ..Fmt::PLAIN }; if self.cur.len() < MAX_RUNS { self.cur.push(Inline::Text { s: String::from(s), fmt: f, link: 0 }); } self.sp = false; }

    fn end(&mut self, name: &str) {
        match name {
            "b" | "strong" => self.bold = self.bold.saturating_sub(1),
            "i" | "em" | "cite" | "dfn" | "var" => self.italic = self.italic.saturating_sub(1),
            "code" | "kbd" | "samp" | "tt" => self.mono = self.mono.saturating_sub(1),
            "s" | "strike" | "del" => self.strike = self.strike.saturating_sub(1),
            "small" => self.small = self.small.saturating_sub(1),
            "mark" => self.mark = self.mark.saturating_sub(1),
            "a" => { self.link_stack.pop(); }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => { self.flush(); self.head = 0; }
            "pre" | "xmp" | "listing" => { self.flush(); self.pre = self.pre.saturating_sub(1); }
            "blockquote" => { self.flush(); self.quote = self.quote.saturating_sub(1); }
            "ul" | "ol" => { self.flush(); self.lists.pop(); self.marker = None; }
            "dd" => { self.flush(); self.lists.pop(); }
            "li" => { self.flush(); self.marker = None; }
            "button" => { self.button = None; self.sp = false; }
            "td" | "th" => self.close_cell(),
            "tr" => self.close_row(),
            "table" => {
                if !self.tables.is_empty() {
                    self.close_row();
                    let t = self.tables.pop().unwrap();
                    if !t.rows.is_empty() { self.push_block(Block::Table(t.rows)); }
                }
            }
            "form" => { self.flush(); self.cur_form = None; }
            n if is_block_tag(n) => self.flush(),
            _ => {}
        }
    }
}

/// Parse `html` (already decoded to text) into a [`Doc`]. `base` resolves relative links.
pub fn parse(html: &str, base: &Url) -> Doc {
    let mut p = P {
        base: base.clone(), doc: Doc::default(), sinks: alloc::vec![Vec::new()], cur: Vec::new(), sp: true,
        bold: 0, italic: 0, mono: 0, strike: 0, small: 0, mark: 0, pre: 0, head: 0, quote: 0,
        link_stack: Vec::new(), lists: Vec::new(), marker: None, tables: Vec::new(), cur_form: None, button: None, skip: None,
    };
    let src = html;
    let b = src.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if p.blocks_full() { p.doc.truncated = true; break; }
        // text up to the next '<'
        let j = src[i..].find('<').map(|k| i + k).unwrap_or(b.len());
        if j > i && p.skip.is_none() { p.text(&src[i..j]); }
        i = j;
        if i >= b.len() { break; }
        let rest = &src[i..];
        if rest.starts_with("<!--") { i = match rest.find("-->") { Some(k) => i + k + 3, None => b.len() }; continue; }
        if rest.starts_with("<!") || rest.starts_with("<?") { i = match rest.find('>') { Some(k) => i + k + 1, None => b.len() }; continue; }
        if rest.len() > 2 && b[i + 1] == b'/' && b[i + 2].is_ascii_alphabetic() {
            let (tag_end, next_i) = match rest.find('>') {
                Some(k) => (i + k, i + k + 1),
                None => (b.len(), b.len()),
            };
            let name = src[i + 2..tag_end]
                .split(|c: char| c.is_whitespace() || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some((n, depth)) = p.skip.as_mut() {
                if *n == name {
                    *depth -= 1;
                    if *depth == 0 {
                        p.skip = None;
                    }
                }
            } else {
                p.end(&name);
            }
            i = next_i;
            continue;
        }
        if rest.len() > 1 && b[i + 1].is_ascii_alphabetic() {
            let Some((name, attrs, selfc, e)) = parse_tag(src, i) else { break };
            i = e;
            if let Some((n, depth)) = p.skip.as_mut() { if *n == name && !is_void(&name) && !selfc { *depth += 1; } if !raw_text(&name) { continue; } }
            if raw_text(&name) && !selfc {
                let close = alloc::format!("</{}", name);
                let ce = find_ci(src, &close, i).unwrap_or(b.len());
                let content = &src[i..ce];
                if p.skip.is_none() {
                    // hidden raw-text elements are dropped like any other hidden element
                    let hidden = attr(&attrs, "hidden").is_some();
                    match name.as_str() {
                        "title" => { if p.doc.title.is_empty() { let t = decode_entities(content); p.doc.title = String::from(t.split_whitespace().collect::<Vec<_>>().join(" ").as_str()); } }
                        "textarea" if !hidden => {
                            let v = decode_entities(content.strip_prefix('\n').unwrap_or(content));
                            let mut f = FieldState::default(); f.text = v.clone(); f.caret = v.chars().count();
                            p.start("textarea", &attrs, false);
                            let form = p.cur_form;
                            p.ctl(Control { kind: CtlKind::Area, name: String::from(attr(&attrs, "name").unwrap_or("")), value: v, hint: String::from(attr(&attrs, "hint").or_else(|| attr(&attrs, "aria-label")).unwrap_or("")), on: false, form, chars: attr(&attrs, "cols").and_then(|c| c.parse().ok()).unwrap_or(40u16).clamp(8, 90), field: f });
                        }
                        "script" | "style" | "xmp" => { p.start(&name, &attrs, false); }
                        "iframe" => { p.start(&name, &attrs, false); }
                        _ => {}
                    }
                }
                i = match src[ce..].find('>') { Some(k) => ce + k + 1, None => b.len() };
                continue;
            }
            if p.skip.is_some() { continue; }
            p.start(&name, &attrs, selfc);
            continue;
        }
        // a lone '<'
        if p.skip.is_none() { p.text("<"); }
        i += 1;
    }
    // close anything left open
    while !p.tables.is_empty() { p.end("table"); }
    p.flush();
    while p.sinks.len() > 1 { let s = p.sinks.pop().unwrap(); for bl in s { p.doc.blocks.push(bl); } }
    for bl in p.sinks.pop().unwrap_or_default() { p.doc.blocks.push(bl); }
    p.doc
}

pub fn plain_text(blocks: &[Block], out: &mut String, limit: usize) {
    for b in blocks {
        if out.len() >= limit { return; }
        match b {
            Block::Flow { runs, .. } => { for r in runs { match r { Inline::Text { s, .. } => out.push_str(s), Inline::Br => out.push('\n'), Inline::Img { alt, .. } => out.push_str(alt), Inline::Ctl(_) => {} } } out.push('\n'); }
            Block::Rule => out.push('\n'),
            Block::Table(rows) => { for r in rows { for c in r { plain_text(&c.blocks, out, limit); } } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn doc(h: &str) -> Doc { parse(h, &Url::parse("https://a.test/dir/x.html").unwrap()) }
    fn text_of(d: &Doc) -> String { let mut s = String::new(); plain_text(&d.blocks, &mut s, 1 << 20); s }
    #[test] fn entities() {
        assert_eq!(decode_entities("a &amp; b &lt;c&gt; &#65;&#x42; &copy; &bogus; &"), "a & b <c> AB © &bogus; &");
        assert_eq!(decode_entities("5 &gt 3"), "5 &gt 3");
    }
    #[test] fn basic_blocks_and_title() {
        let d = doc("<html><head><title> Hello &amp; welcome </title><style>p{color:red}</style><script>var x='<p>no</p>';</script></head><body><h1>Big</h1><p>One <b>two</b>  three<br>four</p><p>Second</p></body></html>");
        assert_eq!(d.title, "Hello & welcome");
        assert_eq!(d.scripts, 1);
        assert_eq!(d.blocks.len(), 3);
        assert!(matches!(&d.blocks[0], Block::Flow { kind: Kind::Head(1), .. }));
        let t = text_of(&d);
        assert!(t.contains("One two three\nfour") && !t.contains("no") && !t.contains("color"), "{:?}", t);
    }
    #[test] fn links_resolve_and_nest() {
        let d = doc("<p>Go <a href=\"../up?utm_source=z\">up <b>now</b></a>, <a href=\"#frag\">skip</a> or <a href=\"https://b.test/\">away</a> <a href=\"javascript:x()\">js</a></p>");
        assert_eq!(d.links, alloc::vec![String::from("https://a.test/up?utm_source=z"), String::from("https://b.test/"), String::from("javascript:x()")], "unsupported schemes stay links so the browser can say why it won't open them");
        let Block::Flow { runs, .. } = &d.blocks[0] else { panic!() };
        let linked: Vec<&str> = runs.iter().filter_map(|r| match r { Inline::Text { s, link, .. } if *link > 0 => Some(s.as_str()), _ => None }).collect();
        assert_eq!(linked, ["up ", "now", "away", "js"], "the fragment-only link is not a link");
    }
    #[test] fn lists_and_quotes() {
        let d = doc("<ul><li>a<li>b<ol><li>x</li><li>y</li></ol></li></ul><blockquote>q<blockquote>deep</blockquote></blockquote>");
        let kinds: Vec<(String, u8, u8)> = d.blocks.iter().filter_map(|b| if let Block::Flow { kind, indent, quote, .. } = b { Some((match kind { Kind::Item(m) => m.clone(), Kind::Para => String::from("P"), _ => String::from("?") }, *indent, *quote)) } else { None }).collect();
        assert_eq!(kinds, [(String::from("•"), 1, 0), (String::from("•"), 1, 0), (String::from("1."), 2, 0), (String::from("2."), 2, 0), (String::from("P"), 0, 1), (String::from("P"), 0, 2)]);
    }
    #[test] fn pre_keeps_whitespace() {
        let d = doc("<pre>\nfn main() {\n    x();\n}</pre><p>after</p>");
        let Block::Flow { kind, runs, .. } = &d.blocks[0] else { panic!() };
        assert_eq!(*kind, Kind::Pre);
        let Inline::Text { s, fmt, .. } = &runs[0] else { panic!() };
        assert_eq!(s, "fn main() {\n    x();\n}"); assert!(fmt.mono);
    }
    #[test] fn tables() {
        let d = doc("<table><tr><th>A</th><th colspan=2>B</th></tr><tr><td>1<td>2<td><p>3</p><p>3b</p></table><p>x</p>");
        let Block::Table(rows) = &d.blocks[0] else { panic!("{:?}", d.blocks) };
        assert_eq!(rows.len(), 2); assert_eq!(rows[0].len(), 2); assert_eq!(rows[0][1].span, 2); assert!(rows[0][0].head);
        assert_eq!(rows[1].len(), 3); assert_eq!(rows[1][2].blocks.len(), 2);
        assert!(matches!(&d.blocks[1], Block::Flow { .. }));
    }
    #[test] fn forms() {
        let d = doc("<form action=\"/s\" method=GET><input name=q hint=\"Search\" value=\"hi\"><input type=hidden name=h value=1><input type=checkbox name=c checked><input type=submit></form><form method=post><button>Go <b>now</b></button></form>");
        assert_eq!(d.forms.len(), 2); assert_eq!(d.forms[0].action, "https://a.test/s"); assert!(!d.forms[0].post && d.forms[1].post);
        assert_eq!(d.forms[1].action, "https://a.test/dir/x.html");
        let kinds: Vec<CtlKind> = d.ctls.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, [CtlKind::Text, CtlKind::Text, CtlKind::Check, CtlKind::Submit, CtlKind::Submit]);
        assert_eq!(d.ctls[0].field.text, "hi"); assert!(d.ctls[2].on); assert_eq!(d.ctls[3].value, "Submit"); assert_eq!(d.ctls[4].value, "Go now");
        assert_eq!(d.ctls[1].hint, "\u{1}hidden");
    }
    #[test] fn hidden_and_noscript_and_garbage() {
        let d = doc("<div style=\"display: none\"><p>secret</p><div>inner</div></div><p hidden>h</p><noscript><p>enable js</p></noscript><p>5 < 6 and <3 <b>ok</b></p><svg><path d=1 /></svg><template><p>t</p></template><p>end");
        let t = text_of(&d);
        assert!(!t.contains("secret") && !t.contains("inner") && !t.contains("\nh\n") && !t.contains("t\n"), "{:?}", t);
        assert!(t.contains("enable js") && t.contains("5 < 6 and <3 ok") && t.contains("end"), "{:?}", t);
    }
    #[test] fn trackers_and_images() {
        let d = doc("<img src=\"https://stats.doubleclick.net/p.gif\" width=1 height=1><img src=\"/pic.png\" alt=\"A cat\" width=300><script src=\"https://www.google-analytics.com/a.js\"></script><script src=\"/own.js\"></script><iframe src=\"https://c.test/e\"></iframe>");
        assert_eq!(d.trackers, 2); assert_eq!(d.third_party, 3); assert_eq!(d.scripts, 2); assert_eq!(d.frames, 1);
        let imgs: Vec<&Inline> = d.blocks.iter().flat_map(|b| if let Block::Flow { runs, .. } = b { runs.iter().collect::<Vec<_>>() } else { Vec::new() }).filter(|r| matches!(r, Inline::Img { .. })).collect();
        assert_eq!(imgs.len(), 1, "the 1×1 pixel is dropped");
        if let Inline::Img { alt, w, src, .. } = imgs[0] { assert_eq!((alt.as_str(), *w, src.as_deref()), ("A cat", 300, Some("https://a.test/pic.png"))); }
    }
    #[test] fn refresh_and_base() {
        let d = doc("<base href=\"https://cdn.test/root/\"><meta http-equiv=\"refresh\" content=\"0; url=next.html\"><a href=\"p\">p</a>");
        assert_eq!(d.refresh, Some((0, String::from("https://cdn.test/root/next.html"))));
        assert_eq!(d.links[0], "https://cdn.test/root/p");
    }
    #[test] fn charsets() {
        assert_eq!(decode(&[0x63, 0x61, 0x66, 0xE9], "text/html; charset=iso-8859-1"), "café");
        assert_eq!(decode("café".as_bytes(), "text/html"), "café");
        assert_eq!(decode(b"<meta charset=\"windows-1252\">\x93hi\x94", ""), "<meta charset=\"windows-1252\">“hi”");
        assert_eq!(decode(&[0xEF, 0xBB, 0xBF, b'a'], ""), "a");
    }
    #[test] fn bounded_on_hostile_input() {
        let mut s = String::new();
        for _ in 0..60_000 { s.push_str("<p>x"); }
        let d = doc(&s);
        assert!(d.blocks.len() <= MAX_BLOCKS && d.truncated);
        let deep: String = "<div>".repeat(50_000) + "text";
        let d2 = doc(&deep);
        assert!(text_of(&d2).contains("text"));
        let d3 = doc(&"<table><tr><td>".repeat(500));
        let _ = d3;
        let d4 = doc("<a href=\"x\" <b>unterminated");
        let _ = d4;
    }
}
