//! Block/inline layout for a parsed [`Doc`]: greedy word wrapping, lists, quotes, code blocks, auto-sized tables, form
//! controls and image placeholders → flat lists of text fragments and boxes in page coordinates (y grows downward).
//! Re-run when the window width or zoom changes; the result is cheap to cull and draw each frame.
use alloc::string::String;
use alloc::vec::Vec;
use super::html::*;
use crate::geom::Rect;
use crate::text::{Fonts, Weight};

#[derive(Clone, Debug)]
pub struct Frag { pub x: f32, /** baseline */ pub y: f32, pub s: String, pub fmt: Fmt, pub size: f32, pub link: u32, pub w: f32, pub wt: Weight }

/// Background kinds: 0 code block · 1 quote bar · 2 table header cell · 3 table cell outline · 4 rule.
pub const BG_CODE: u8 = 0; pub const BG_QUOTE: u8 = 1; pub const BG_HEAD: u8 = 2; pub const BG_CELL: u8 = 3; pub const BG_RULE: u8 = 4;

#[derive(Clone, Debug)]
pub enum BoxItem { Ctl { r: Rect, id: usize }, Img { r: Rect, alt: String, tracker: bool, link: u32 } }

#[derive(Clone, Debug, Default)]
pub struct Layout { pub frags: Vec<Frag>, pub bgs: Vec<(Rect, u8)>, pub boxes: Vec<BoxItem>, pub height: f32, pub width: f32 }

pub struct Match { pub frag: usize, pub start: usize, pub len: usize }
impl Layout {
    /// Case-insensitive (ASCII) search over fragments. Matches that straddle two fragments are not found.
    pub fn find(&self, q: &str) -> Vec<Match> {
        let mut out = Vec::new();
        let q = q.trim().to_ascii_lowercase();
        if q.is_empty() { return out; }
        for (i, f) in self.frags.iter().enumerate() {
            let l = f.s.to_ascii_lowercase();
            for (s, _) in l.match_indices(&q) { out.push(Match { frag: i, start: s, len: q.len() }); if out.len() >= 5000 { return out; } }
        }
        out
    }
}

const MAX_FRAGS: usize = 90_000;

#[derive(Clone)]
enum Tok { Word { s: String, fmt: Fmt, link: u32, size: f32, w: f32, wt: Weight }, Space { fmt: Fmt, link: u32, size: f32, w: f32, wt: Weight }, Br, Box { w: f32, h: f32, it: BoxKind, link: u32 } }
#[derive(Clone)]
enum BoxKind { Ctl(usize), Img(String, bool) }
struct Piece { x: f32, tok: Tok }

struct L<'a> { f: &'a mut Fonts, z: f32, doc: &'a Doc, out: Layout, force_bold: bool }

fn weight(fmt: &Fmt, head: bool, size_big: bool) -> Weight {
    if fmt.mono { Weight::Mono } else if head { if size_big { Weight::Bold } else { Weight::Semibold } } else if fmt.bold { Weight::Semibold } else if fmt.italic { Weight::Medium } else { Weight::Regular }
}

impl<'a> L<'a> {
    fn full(&self) -> bool { self.out.frags.len() >= MAX_FRAGS }
    fn measure(&mut self, s: &str, size: f32, w: Weight) -> f32 { self.f.measure(s, size, w) }

    fn base(&self, kind: &Kind) -> f32 {
        let z = self.z;
        match kind { Kind::Head(n) => [30.0, 24.0, 19.0, 16.5, 15.0, 13.5][(*n as usize).clamp(1, 6) - 1] * z, Kind::Pre => 13.0 * z, _ => 15.0 * z }
    }

    fn tokens(&mut self, runs: &[Inline], kind: &Kind, w_avail: f32) -> Vec<Tok> {
        let mut toks: Vec<Tok> = Vec::new();
        let head = matches!(kind, Kind::Head(_));
        let big = matches!(kind, Kind::Head(n) if *n <= 2);
        let pre = *kind == Kind::Pre;
        let base = self.base(kind);
        for r in runs {
            match r {
                Inline::Text { s, fmt, link } => {
                    let mut fmt = *fmt; if self.force_bold { fmt.bold = true; }
                    let size = if fmt.small { base * 0.85 } else { base };
                    let wt = weight(&fmt, head, big);
                    if pre {
                        for (i, line) in s.split('\n').enumerate() {
                            if i > 0 { toks.push(Tok::Br); }
                            if !line.is_empty() { let w = self.measure(line, size, wt); toks.push(Tok::Word { s: line.replace('\t', "    "), fmt, link: *link, size, w, wt }); }
                        }
                    } else {
                        let parts: Vec<&str> = s.split(' ').collect();
                        let sw = self.measure(" ", size, wt);
                        for (i, part) in parts.iter().enumerate() {
                            if i > 0 { toks.push(Tok::Space { fmt, link: *link, size, w: sw, wt }); }
                            if !part.is_empty() { let w = self.measure(part, size, wt); toks.push(Tok::Word { s: String::from(*part), fmt, link: *link, size, w, wt }); }
                        }
                    }
                }
                Inline::Br => toks.push(Tok::Br),
                Inline::Ctl(i) => {
                    let c = &self.doc.ctls[*i];
                    if c.placeholder == "\u{1}hidden" { continue; }
                    let z = self.z;
                    let (w, h) = match c.kind {
                        CtlKind::Text | CtlKind::Password | CtlKind::Area => (((c.chars as f32) * 7.4 * z).clamp(110.0 * z, w_avail.max(110.0 * z)), 30.0 * z),
                        CtlKind::Check | CtlKind::Radio => (18.0 * z, 18.0 * z),
                        CtlKind::Submit | CtlKind::Button => { let lw = self.measure(&c.value, 13.0 * z, Weight::Medium); (lw + 30.0 * z, 30.0 * z) }
                    };
                    toks.push(Tok::Box { w, h, it: BoxKind::Ctl(*i), link: 0 });
                }
                Inline::Img { alt, w, h, tracker, link, .. } => {
                    let z = self.z;
                    let (mut bw, mut bh) = if *w > 0 && *h > 0 { (*w as f32 * z, *h as f32 * z) } else if *w > 0 { (*w as f32 * z, (*w as f32 * 0.4).max(28.0) * z) } else if *h > 0 { ((*h as f32 * 2.0).max(60.0) * z, *h as f32 * z) } else { (w_avail.min(240.0 * z), 38.0 * z) };
                    if bw > w_avail { let k = w_avail / bw; bw = w_avail; bh *= k; }
                    bw = bw.max(34.0 * z); bh = bh.clamp(24.0 * z, 600.0 * z);
                    toks.push(Tok::Box { w: bw, h: bh, it: BoxKind::Img(alt.clone(), *tracker), link: *link });
                }
            }
        }
        toks
    }

    /// Lay out inline content in `[x, x+w)` starting at `y`; returns the y after the last line.
    fn inline(&mut self, runs: &[Inline], kind: &Kind, x: f32, w: f32, mut y: f32) -> f32 {
        let toks = self.tokens(runs, kind, w);
        let pre = *kind == Kind::Pre;
        let head = matches!(kind, Kind::Head(_));
        let base = self.base(kind);
        let limit = x + w;
        let mut line: Vec<Piece> = Vec::new();
        let mut cx = x;
        for t in toks {
            if self.full() { break; }
            match t {
                Tok::Space { w: sw, .. } => { if !line.is_empty() && cx + sw <= limit { line.push(Piece { x: cx, tok: t.clone() }); cx += sw; } }
                Tok::Br => { y = self.finish_line(&mut line, x, y, base, head); cx = x; }
                Tok::Box { w: bw, .. } => {
                    if cx + bw > limit + 0.5 && !line.is_empty() { y = self.finish_line(&mut line, x, y, base, head); cx = x; }
                    line.push(Piece { x: cx, tok: t.clone() }); cx += bw + 4.0 * self.z;
                }
                Tok::Word { ref s, fmt, link, size, w: ww, wt } => {
                    if cx + ww > limit + 0.5 && !line.is_empty() { y = self.finish_line(&mut line, x, y, base, head); cx = x; }
                    if ww <= limit - cx + 0.5 || w < 8.0 { line.push(Piece { x: cx, tok: t.clone() }); cx += ww; }
                    else {
                        // longer than a whole line: break between characters
                        let mut chunk = String::new(); let mut cw = 0.0f32;
                        for ch in s.chars() {
                            let mut b = [0u8; 4]; let cs: &str = ch.encode_utf8(&mut b);
                            let chw = self.measure(cs, size, wt);
                            if cx + cw + chw > limit && !chunk.is_empty() {
                                line.push(Piece { x: cx, tok: Tok::Word { s: core::mem::take(&mut chunk), fmt, link, size, w: cw, wt } });
                                y = self.finish_line(&mut line, x, y, base, head); cx = x; cw = 0.0;
                            }
                            chunk.push(ch); cw += chw;
                        }
                        if !chunk.is_empty() { line.push(Piece { x: cx, tok: Tok::Word { s: chunk, fmt, link, size, w: cw, wt } }); cx += cw; }
                    }
                }
            }
        }
        if !line.is_empty() { y = self.finish_line(&mut line, x, y, base, head); }
        let _ = pre;
        y
    }

    fn finish_line(&mut self, line: &mut Vec<Piece>, x0: f32, y: f32, base: f32, head: bool) -> f32 {
        let _ = (x0, head);
        while matches!(line.last(), Some(Piece { tok: Tok::Space { .. }, .. })) { line.pop(); }
        let mut asc = base;       // tallest text size on the line
        let mut lh = base * 1.5;
        for p in line.iter() { match &p.tok { Tok::Word { size, .. } | Tok::Space { size, .. } => { asc = asc.max(*size); lh = lh.max(*size * 1.5); } Tok::Box { h, .. } => lh = lh.max(*h + 6.0 * self.z), Tok::Br => {} } }
        let baseline = y + lh * 0.5 + asc * 0.33;
        let mut prev: Option<usize> = None;
        for p in line.drain(..) {
            match p.tok {
                Tok::Word { s, fmt, link, size, w, wt } => {
                    if let Some(pi) = prev { let f = &mut self.out.frags[pi]; if f.fmt == fmt && f.link == link && f.wt == wt && (f.size - size).abs() < 0.01 && (f.x + f.w - p.x).abs() < 0.6 { f.s.push_str(&s); f.w += w; continue; } }
                    self.out.frags.push(Frag { x: p.x, y: baseline, s, fmt, size, link, w, wt }); prev = Some(self.out.frags.len() - 1);
                }
                Tok::Space { fmt, link, size, w, wt } => {
                    if let Some(pi) = prev { let f = &mut self.out.frags[pi]; if f.fmt == fmt && f.link == link && f.wt == wt && (f.size - size).abs() < 0.01 && (f.x + f.w - p.x).abs() < 0.6 { f.s.push(' '); f.w += w; continue; } }
                    // a space starting a new fragment (e.g. between a link and plain text) is kept so underline/links stay contiguous
                    self.out.frags.push(Frag { x: p.x, y: baseline, s: String::from(" "), fmt, size, link, w, wt }); prev = Some(self.out.frags.len() - 1);
                }
                Tok::Box { w, h, it, link } => {
                    let r = Rect::new(p.x, y + (lh - h) * 0.5, w, h);
                    self.out.boxes.push(match it { BoxKind::Ctl(id) => BoxItem::Ctl { r, id }, BoxKind::Img(alt, tr) => BoxItem::Img { r, alt, tracker: tr, link } });
                    prev = None;
                }
                Tok::Br => {}
            }
        }
        y + lh
    }

    fn intrinsic(&mut self, blocks: &[Block], depth: u8) -> (f32, f32) {
        let (mut mn, mut mx) = (0.0f32, 0.0f32);
        for b in blocks {
            match b {
                Block::Flow { kind, runs, indent, quote } => {
                    let pad = *indent as f32 * 22.0 * self.z + *quote as f32 * 16.0 * self.z + if matches!(kind, Kind::Item(_)) { 6.0 } else { 0.0 };
                    let toks = self.tokens(runs, kind, 10_000.0);
                    let (mut seg, mut longest) = (0.0f32, 0.0f32);
                    for t in &toks { match t { Tok::Word { w, .. } => { seg += *w; longest = longest.max(*w); } Tok::Space { w, .. } => seg += *w, Tok::Box { w, .. } => { seg += *w; longest = longest.max(*w); } Tok::Br => { mx = mx.max(seg + pad); seg = 0.0; } } }
                    mx = mx.max(seg + pad); mn = mn.max(longest.min(160.0 * self.z) + pad);
                }
                Block::Rule => {}
                Block::Table(rows) => { if depth < 3 { let (a, b) = self.table_cols_sum(rows, depth + 1); mn = mn.max(a); mx = mx.max(b); } }
            }
        }
        (mn, mx)
    }
    fn table_cols_sum(&mut self, rows: &[Vec<Cell>], depth: u8) -> (f32, f32) { let (mi, ma) = self.col_widths(rows, depth); (mi.iter().sum(), ma.iter().sum()) }

    fn col_widths(&mut self, rows: &[Vec<Cell>], depth: u8) -> (Vec<f32>, Vec<f32>) {
        let ncols = rows.iter().map(|r| r.iter().map(|c| c.span as usize).sum::<usize>()).max().unwrap_or(0).min(40);
        let mut mn = alloc::vec![0.0f32; ncols]; let mut mx = alloc::vec![0.0f32; ncols];
        let p2 = 14.0 * self.z;
        for r in rows {
            let mut ci = 0usize;
            for c in r {
                if ci >= ncols { break; }
                let span = (c.span as usize).min(ncols - ci).max(1);
                let (a, b) = self.intrinsic(&c.blocks, depth);
                let (a, b) = (a + p2, b + p2);
                if span == 1 { mn[ci] = mn[ci].max(a); mx[ci] = mx[ci].max(b); }
                else { let (sa, sb): (f32, f32) = (mn[ci..ci + span].iter().sum(), mx[ci..ci + span].iter().sum()); if a > sa { for k in 0..span { mn[ci + k] += (a - sa) / span as f32; } } if b > sb { for k in 0..span { mx[ci + k] += (b - sb) / span as f32; } } }
                ci += span;
            }
        }
        (mn, mx)
    }

    fn table(&mut self, rows: &[Vec<Cell>], x: f32, w: f32, mut y: f32, depth: u8) -> f32 {
        let z = self.z; let pad = 6.0 * z;
        let (mn, mx) = self.col_widths(rows, depth);
        let ncols = mn.len(); if ncols == 0 { return y; }
        let (smn, smx): (f32, f32) = (mn.iter().sum(), mx.iter().sum());
        let mut cw: Vec<f32> = if smx <= w { mx.clone() } else if smn >= w { mn.iter().map(|m| m * w / smn).collect() } else {
            let extra = w - smn; let room = smx - smn;
            (0..ncols).map(|i| mn[i] + (mx[i] - mn[i]) * extra / room).collect()
        };
        for c in cw.iter_mut() { *c = c.max(24.0 * z); }
        let tw: f32 = cw.iter().sum();
        for r in rows {
            if self.full() { break; }
            let mut cells: Vec<(Rect, bool)> = Vec::new();
            let mut ci = 0usize; let mut cxp = x; let mut row_bottom = y + 22.0 * z;
            for c in r {
                if ci >= ncols { break; }
                let span = (c.span as usize).min(ncols - ci).max(1);
                let cwid: f32 = cw[ci..ci + span].iter().sum();
                let was = self.force_bold; if c.head { self.force_bold = true; }
                let ey = if depth < 3 { self.blocks(&c.blocks, cxp + pad, cwid - 2.0 * pad, y + pad, depth + 1) } else { self.blocks(&c.blocks, cxp + pad, cwid - 2.0 * pad, y + pad, 3) };
                self.force_bold = was;
                row_bottom = row_bottom.max(ey + pad * 0.4);
                cells.push((Rect::new(cxp, y, cwid, 0.0), c.head));
                cxp += cwid; ci += span;
            }
            let rh = row_bottom - y;
            for (mut rc, head) in cells { rc.h = rh; if head { self.out.bgs.push((rc, BG_HEAD)); } self.out.bgs.push((rc, BG_CELL)); }
            y += rh;
        }
        let _ = tw;
        y + 10.0 * z
    }

    fn blocks(&mut self, blocks: &[Block], x: f32, w: f32, mut y: f32, depth: u8) -> f32 {
        let z = self.z;
        for (bi, b) in blocks.iter().enumerate() {
            if self.full() { break; }
            match b {
                Block::Rule => { self.out.bgs.push((Rect::new(x, y + 6.0 * z, w, 1.0), BG_RULE)); y += 14.0 * z; }
                Block::Table(rows) => { y = self.table(rows, x, w, y, depth); }
                Block::Flow { kind, runs, indent, quote } => {
                    let ind = *indent as f32 * 22.0 * z;
                    let qd = *quote as f32 * 16.0 * z;
                    let (bx, bw) = (x + ind + qd, (w - ind - qd).max(40.0 * z));
                    let y0 = y;
                    match kind {
                        Kind::Head(n) => { if bi > 0 || y > 30.0 * z { y += if *n <= 2 { 12.0 } else { 8.0 } * z; } }
                        _ => {}
                    }
                    let (tx, tw) = match kind { Kind::Item(_) => (bx + 4.0 * z, bw - 4.0 * z), Kind::Pre => (bx + 10.0 * z, bw - 20.0 * z), _ => (bx, bw) };
                    let ys = if matches!(kind, Kind::Pre) { y + 8.0 * z } else { y };
                    let ye = self.inline(runs, kind, tx, tw, ys);
                    let mut ey = ye;
                    match kind {
                        Kind::Pre => { ey += 8.0 * z; self.out.bgs.push((Rect::new(bx, y, bw, ey - y), BG_CODE)); ey += 10.0 * z; }
                        Kind::Item(m) => {
                            // bullet / number hangs in the margin, aligned with the first line
                            let first = self.out.frags.iter().rev().take(64).filter(|f| f.y >= ys).map(|f| f.y).fold(f32::MAX, |a, b| a.min(b));
                            let base = if first == f32::MAX { ys + 15.0 * z } else { first };
                            let mw = self.measure(m, 15.0 * z, Weight::Regular);
                            self.out.frags.push(Frag { x: tx - mw - 6.0 * z, y: base, s: m.clone(), fmt: Fmt::PLAIN, size: 15.0 * z, link: 0, w: mw, wt: Weight::Regular });
                            let next_item = matches!(blocks.get(bi + 1), Some(Block::Flow { kind: Kind::Item(_), .. }));
                            ey += if next_item { 3.0 } else { 10.0 } * z;
                        }
                        Kind::Head(n) => ey += if *n <= 2 { 8.0 } else { 6.0 } * z,
                        Kind::Para => ey += 10.0 * z,
                    }
                    if *quote > 0 { for q in 0..*quote { self.out.bgs.push((Rect::new(x + q as f32 * 16.0 * z + 4.0 * z, y0, 3.0 * z, (ey - y0 - 6.0 * z).max(8.0)), BG_QUOTE)); } }
                    y = ey;
                }
            }
        }
        y
    }
}

/// Lay out `doc` for a viewport `width` px wide at `zoom` (1.0 = 100 %).
pub fn layout(doc: &Doc, fonts: &mut Fonts, width: f32, zoom: f32) -> Layout {
    let z = zoom.clamp(0.5, 3.0);
    let content_w = (width - 48.0 * z).clamp(120.0, 860.0 * z);
    let x0 = ((width - content_w) * 0.5).max(12.0);
    let mut l = L { f: fonts, z, doc, out: Layout::default(), force_bold: false };
    let y = l.blocks(&doc.blocks, x0, content_w, 20.0 * z, 0);
    l.out.height = y + 40.0 * z;
    l.out.width = width;
    l.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::url::Url;
    fn lay(h: &str, w: f32) -> (Doc, Layout) {
        let d = parse(h, &Url::parse("https://a.test/").unwrap());
        let mut f = Fonts::new();
        let l = layout(&d, &mut f, w, 1.0);
        (d, l)
    }
    fn text(l: &Layout) -> String { l.frags.iter().map(|f| f.s.as_str()).collect::<Vec<_>>().join("|") }
    #[test] fn wraps_and_stays_inside() {
        let words = "word ".repeat(200);
        let (_, l) = lay(&alloc::format!("<p>{}</p>", words), 500.0);
        assert!(l.frags.len() > 5, "wrapped into several lines: {}", l.frags.len());
        for f in &l.frags { assert!(f.x >= 0.0 && f.x + f.w <= 500.0 - 12.0 + 1.0, "{} {} {}", f.x, f.w, f.s); }
        let mut ys: Vec<f32> = l.frags.iter().map(|f| f.y).collect(); ys.dedup();
        assert!(ys.windows(2).all(|w| w[1] > w[0]), "lines go downward");
        assert!(l.height > ys[ys.len() - 1]);
    }
    #[test] fn long_word_is_broken() {
        let (_, l) = lay(&alloc::format!("<p>{}</p>", "x".repeat(400)), 300.0);
        assert!(l.frags.len() > 1);
        for f in &l.frags { assert!(f.x + f.w <= 300.0 + 1.0, "{} {}", f.x, f.w); }
        let total: usize = l.frags.iter().map(|f| f.s.len()).sum(); assert_eq!(total, 400);
    }
    #[test] fn links_keep_their_index_and_merge() {
        let (_, l) = lay("<p>see <a href=\"/x\">the <b>big</b> docs</a> now</p>", 600.0);
        let linked: Vec<&str> = l.frags.iter().filter(|f| f.link > 0).map(|f| f.s.as_str()).collect();
        assert!(linked.join("").contains("the") && linked.join("").contains("big") && linked.join("").contains("docs"), "{:?}", linked);
        assert!(!l.frags.iter().any(|f| f.link == 0 && f.s.contains("docs")));
    }
    #[test] fn lists_have_markers_and_indent() {
        let (_, l) = lay("<ol><li>one</li><li>two</li></ol><ul><li>dot</li></ul>", 600.0);
        let t = text(&l);
        assert!(t.contains("1.") && t.contains("2.") && t.contains("•"), "{}", t);
        let one = l.frags.iter().find(|f| f.s == "one").unwrap(); let p = l.frags.iter().find(|f| f.s == "1.").unwrap();
        assert!(p.x < one.x && (p.y - one.y).abs() < 0.5);
    }
    #[test] fn code_block_and_quote_have_backgrounds() {
        let (_, l) = lay("<pre>a\n  b</pre><blockquote>q</blockquote><hr>", 600.0);
        let kinds: Vec<u8> = l.bgs.iter().map(|b| b.1).collect();
        assert!(kinds.contains(&BG_CODE) && kinds.contains(&BG_QUOTE) && kinds.contains(&BG_RULE), "{:?}", kinds);
        let a = l.frags.iter().find(|f| f.s == "a").unwrap(); let b = l.frags.iter().find(|f| f.s.trim() == "b").unwrap();
        assert!(b.y > a.y && b.fmt.mono);
    }
    #[test] fn table_columns_fit_the_width() {
        let (_, l) = lay("<table><tr><th>Machine</th><th>RAM</th></tr><tr><td>Old laptop with a very long description that needs wrapping inside its cell</td><td>100 MB</td></tr></table>", 420.0);
        for f in &l.frags { assert!(f.x + f.w <= 420.0 + 1.0, "{} {} {}", f.x, f.w, f.s); }
        let cells = l.bgs.iter().filter(|b| b.1 == BG_CELL).count(); assert_eq!(cells, 4);
        let hdr = l.bgs.iter().filter(|b| b.1 == BG_HEAD).count(); assert_eq!(hdr, 2);
        let mut ys: Vec<f32> = l.bgs.iter().filter(|b| b.1 == BG_CELL).map(|b| b.0.y).collect(); ys.sort_by(|a, b| a.partial_cmp(b).unwrap()); ys.dedup_by(|a, b| (*a - *b).abs() < 0.1);
        assert_eq!(ys.len(), 2, "two rows: {:?}", ys);
        let th = l.frags.iter().find(|f| f.s.contains("Machine")).unwrap(); assert!(th.fmt.bold, "header cells are bold");
    }
    #[test] fn controls_and_images_get_boxes() {
        let (d, l) = lay("<form><p>Q <input name=q size=20> <input type=submit value=Go></p></form><p><img alt=\"cat\" width=200 height=100></p><img alt=\"wide\" width=5000 height=2000>", 500.0);
        let ctl = l.boxes.iter().filter(|b| matches!(b, BoxItem::Ctl { .. })).count(); assert_eq!(ctl, 2);
        assert_eq!(d.ctls.len(), 2);
        for b in &l.boxes { let r = match b { BoxItem::Ctl { r, .. } | BoxItem::Img { r, .. } => r }; assert!(r.x + r.w <= 500.0, "{:?}", r); }
        let imgs: Vec<&Rect> = l.boxes.iter().filter_map(|b| if let BoxItem::Img { r, .. } = b { Some(r) } else { None }).collect();
        assert_eq!(imgs.len(), 2); assert!((imgs[0].w - 200.0).abs() < 0.1); assert!(imgs[1].w <= 500.0);
    }
    #[test] fn finds_text_case_insensitively() {
        let (_, l) = lay("<p>The Kernel and the KERNEL, kernel.</p>", 600.0);
        assert_eq!(l.find("kernel").len(), 3); assert!(l.find("zzz").is_empty()); assert!(l.find("  ").is_empty());
    }
    #[test] fn zoom_scales_and_narrow_widths_do_not_panic() {
        let d = parse("<h1>Title</h1><p>text text text text text text</p><table><tr><td>a<td>b</table>", &Url::parse("https://a.test/").unwrap());
        let mut f = Fonts::new();
        let a = layout(&d, &mut f, 800.0, 1.0); let b = layout(&d, &mut f, 800.0, 2.0);
        assert!(b.height > a.height * 1.6);
        for w in [0.0f32, 1.0, 30.0, 100.0] { let _ = layout(&d, &mut f, w, 1.0); }
    }
}
