//! Browser data that outlives a window: settings, history, bookmarks, downloads. Shared by every browser window through
//! `SysState::web`. The kernel persists it by calling `Desktop::take_web_state()` (returns text when something changed)
//! and restores it with `Desktop::load_web_state(text)` — a tiny line format, no serde.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use super::net::CookiePolicy;

pub const ENGINES: [(&str, &str); 5] = [
    ("DuckDuckGo", "https://html.duckduckgo.com/html/?q=%s"),
    ("Brave Search", "https://search.brave.com/search?q=%s"),
    ("Startpage", "https://www.startpage.com/do/search?q=%s"),
    ("Mojeek", "https://www.mojeek.com/search?q=%s"),
    ("Wikipedia", "https://en.wikipedia.org/w/index.php?search=%s"),
];
pub const MAX_HISTORY: usize = 400;
pub const MAX_BOOKMARKS: usize = 300;
pub const MAX_DOWNLOADS: usize = 60;

#[derive(Clone, Debug)]
pub struct WebSettings {
    /// Index into `ENGINES`, or `ENGINES.len()` for the custom template.
    pub engine: usize,
    pub custom_engine: String,
    pub https_only: bool,
    pub strip_params: bool,
    pub block_trackers: bool,
    pub send_referrer: bool,
    pub gpc: bool,
    pub cookies: CookiePolicy,
    pub save_history: bool,
    pub home: String,
}
impl Default for WebSettings {
    fn default() -> Self { WebSettings { engine: 0, custom_engine: String::new(), https_only: true, strip_params: true, block_trackers: true, send_referrer: false, gpc: true, cookies: CookiePolicy::BlockThirdParty, save_history: true, home: String::from("kash://start") } }
}
impl WebSettings {
    pub fn engine_name(&self) -> &str { if self.engine < ENGINES.len() { ENGINES[self.engine].0 } else { "Custom" } }
    pub fn engine_template(&self) -> &str { if self.engine < ENGINES.len() { ENGINES[self.engine].1 } else if self.custom_engine.contains("%s") { &self.custom_engine } else { ENGINES[0].1 } }
    pub fn search_url(&self, q: &str) -> String { self.engine_template().replace("%s", &super::url::percent_encode(q.trim(), true)) }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HistEntry { pub t: i64, pub url: String, pub title: String }
#[derive(Clone, Debug, PartialEq)]
pub struct Bookmark { pub title: String, pub url: String }
#[derive(Clone, Debug, PartialEq)]
pub enum DlState { Saved(String), Failed(String) }
#[derive(Clone, Debug, PartialEq)]
pub struct Download { pub t: i64, pub name: String, pub url: String, pub size: usize, pub state: DlState }

#[derive(Clone, Debug, Default)]
pub struct WebState {
    pub set: WebSettings,
    pub history: Vec<HistEntry>,
    pub bookmarks: Vec<Bookmark>,
    pub downloads: Vec<Download>,
    /// Session counters shown on the privacy summary (not saved).
    pub stripped: u32,
    pub upgraded: u32,
    pub blocked: u32,
    pub rev: u32,
    pub dirty: bool,
    pub next_req: u32,
    pub next_tab: u32,
}

fn clean(s: &str) -> String { s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c }).collect() }

impl WebState {
    pub fn touch(&mut self) { self.rev = self.rev.wrapping_add(1); self.dirty = true; }
    pub fn req_id(&mut self) -> u32 { self.next_req = self.next_req.wrapping_add(1).max(1); self.next_req }
    pub fn tab_id(&mut self) -> u32 { self.next_tab = self.next_tab.wrapping_add(1).max(1); self.next_tab }

    pub fn is_bookmarked(&self, url: &str) -> bool { self.bookmarks.iter().any(|b| b.url == url) }
    pub fn add_bookmark(&mut self, title: &str, url: &str) -> bool {
        if self.is_bookmarked(url) || self.bookmarks.len() >= MAX_BOOKMARKS { return false; }
        let t = clean(title); let t = if t.trim().is_empty() { String::from(url) } else { t };
        self.bookmarks.push(Bookmark { title: t, url: String::from(url) }); self.touch(); true
    }
    pub fn remove_bookmark(&mut self, url: &str) -> bool { let n = self.bookmarks.len(); self.bookmarks.retain(|b| b.url != url); let r = self.bookmarks.len() != n; if r { self.touch(); } r }

    /// Record a visit (not for internal pages; consecutive duplicates update the time and title instead of adding a row).
    pub fn visit(&mut self, t: i64, url: &str, title: &str) {
        if !self.set.save_history || url.starts_with("kash://") { return; }
        let title = clean(title);
        if let Some(l) = self.history.last_mut() { if l.url == url { l.t = t; if !title.is_empty() { l.title = title; } self.touch(); return; } }
        self.history.push(HistEntry { t, url: String::from(url), title: if title.is_empty() { String::from(url) } else { title } });
        if self.history.len() > MAX_HISTORY { let d = self.history.len() - MAX_HISTORY; self.history.drain(..d); }
        self.touch();
    }
    pub fn clear_history(&mut self) { if !self.history.is_empty() { self.history.clear(); self.touch(); } }
    pub fn add_download(&mut self, d: Download) { self.downloads.push(d); if self.downloads.len() > MAX_DOWNLOADS { self.downloads.remove(0); } self.touch(); }

    /// Matches for the omnibox dropdown: bookmarks first, then history, best-first, no duplicates.
    pub fn suggest(&self, q: &str, max: usize) -> Vec<(String, String, bool)> {
        let q = q.trim().to_ascii_lowercase();
        let mut out: Vec<(String, String, bool)> = Vec::new();
        if q.is_empty() { return out; }
        let hit = |t: &str, u: &str| t.to_ascii_lowercase().contains(&q) || u.to_ascii_lowercase().contains(&q);
        for b in self.bookmarks.iter() { if hit(&b.title, &b.url) && !out.iter().any(|o| o.1 == b.url) { out.push((b.title.clone(), b.url.clone(), true)); if out.len() >= max { return out; } } }
        for h in self.history.iter().rev() { if hit(&h.title, &h.url) && !out.iter().any(|o| o.1 == h.url) { out.push((h.title.clone(), h.url.clone(), false)); if out.len() >= max { return out; } } }
        out
    }

    // ── persistence ──
    pub fn to_text(&self) -> String {
        let s = &self.set;
        let mut o = String::from("kashweb 1\n");
        o.push_str(&format!("S\tengine\t{}\nS\tcustom\t{}\nS\thttps_only\t{}\nS\tstrip\t{}\nS\ttrackers\t{}\nS\treferrer\t{}\nS\tgpc\t{}\nS\tcookies\t{}\nS\thistory\t{}\nS\thome\t{}\n",
            s.engine, clean(&s.custom_engine), s.https_only as u8, s.strip_params as u8, s.block_trackers as u8, s.send_referrer as u8, s.gpc as u8,
            match s.cookies { CookiePolicy::Allow => 0, CookiePolicy::BlockThirdParty => 1, CookiePolicy::BlockAll => 2 }, s.save_history as u8, clean(&s.home)));
        for b in &self.bookmarks { o.push_str(&format!("B\t{}\t{}\n", clean(&b.title), clean(&b.url))); }
        for h in &self.history { o.push_str(&format!("H\t{}\t{}\t{}\n", h.t, clean(&h.url), clean(&h.title))); }
        for d in &self.downloads {
            let (k, v) = match &d.state { DlState::Saved(p) => ("ok", p.as_str()), DlState::Failed(e) => ("err", e.as_str()) };
            o.push_str(&format!("D\t{}\t{}\t{}\t{}\t{}\t{}\n", d.t, clean(&d.name), clean(&d.url), d.size, k, clean(v)));
        }
        o
    }
    pub fn from_text(text: &str) -> WebState {
        let mut w = WebState::default();
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let flag = |v: &str| v == "1";
            match f.as_slice() {
                ["S", k, v] => match *k {
                    "engine" => w.set.engine = v.parse().unwrap_or(0).min(ENGINES.len()),
                    "custom" => w.set.custom_engine = String::from(*v),
                    "https_only" => w.set.https_only = flag(v), "strip" => w.set.strip_params = flag(v), "trackers" => w.set.block_trackers = flag(v),
                    "referrer" => w.set.send_referrer = flag(v), "gpc" => w.set.gpc = flag(v), "history" => w.set.save_history = flag(v),
                    "cookies" => w.set.cookies = match *v { "0" => CookiePolicy::Allow, "2" => CookiePolicy::BlockAll, _ => CookiePolicy::BlockThirdParty },
                    "home" => if !v.is_empty() { w.set.home = String::from(*v) },
                    _ => {}
                },
                ["B", t, u] if w.bookmarks.len() < MAX_BOOKMARKS => w.bookmarks.push(Bookmark { title: String::from(*t), url: String::from(*u) }),
                ["H", t, u, ti] if w.history.len() < MAX_HISTORY => w.history.push(HistEntry { t: t.parse().unwrap_or(0), url: String::from(*u), title: String::from(*ti) }),
                ["D", t, n, u, sz, k, v] if w.downloads.len() < MAX_DOWNLOADS => w.downloads.push(Download { t: t.parse().unwrap_or(0), name: String::from(*n), url: String::from(*u), size: sz.parse().unwrap_or(0), state: if *k == "ok" { DlState::Saved(String::from(*v)) } else { DlState::Failed(String::from(*v)) } }),
                _ => {}
            }
        }
        w
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn roundtrip() {
        let mut w = WebState::default();
        w.set.engine = 3; w.set.https_only = false; w.set.cookies = CookiePolicy::BlockAll; w.set.custom_engine = String::from("https://s.test/?q=%s");
        w.add_bookmark("My\tsite\n", "https://a.test/");
        w.visit(100, "https://a.test/", "A"); w.visit(200, "https://b.test/x", "B\tb");
        w.add_download(Download { t: 5, name: String::from("f.bin"), url: String::from("https://d.test/f"), size: 12, state: DlState::Saved(String::from("/Users/Downloads/f.bin")) });
        w.add_download(Download { t: 6, name: String::from("g"), url: String::from("https://d.test/g"), size: 1, state: DlState::Failed(String::from("no disk")) });
        let r = WebState::from_text(&w.to_text());
        assert_eq!(r.set.engine, 3); assert!(!r.set.https_only); assert_eq!(r.set.cookies, CookiePolicy::BlockAll); assert_eq!(r.set.custom_engine, "https://s.test/?q=%s");
        assert_eq!(r.bookmarks, [Bookmark { title: String::from("My site "), url: String::from("https://a.test/") }]);
        assert_eq!(r.history.len(), 2); assert_eq!(r.history[1].title, "B b");
        assert_eq!(r.downloads, w.downloads);
        assert_eq!(WebState::from_text("garbage\nS\tengine\tx\nH\t1").history.len(), 0);
    }
    #[test] fn history_rules() {
        let mut w = WebState::default();
        w.visit(1, "https://a.test/", "A"); w.visit(2, "https://a.test/", "A2"); w.visit(3, "kash://settings", "Settings");
        assert_eq!(w.history.len(), 1); assert_eq!(w.history[0].t, 2); assert_eq!(w.history[0].title, "A2");
        w.set.save_history = false; w.visit(4, "https://b.test/", "B"); assert_eq!(w.history.len(), 1, "history off records nothing");
        w.set.save_history = true;
        for i in 0..(MAX_HISTORY + 50) { w.visit(10 + i as i64, &format!("https://x.test/{}", i), "t"); }
        assert_eq!(w.history.len(), MAX_HISTORY);
    }
    #[test] fn search_and_suggest() {
        let mut w = WebState::default();
        assert_eq!(w.set.search_url("rust os & more"), "https://html.duckduckgo.com/html/?q=rust+os+%26+more");
        w.set.engine = 9; w.set.custom_engine = String::from("https://s.test/?q=%s"); assert_eq!(w.set.engine_name(), "Custom");
        w.set.engine = ENGINES.len(); assert_eq!(w.set.search_url("a b"), "https://s.test/?q=a+b");
        w.set.custom_engine = String::from("no placeholder"); assert!(w.set.search_url("a").starts_with("https://html.duckduckgo.com"), "a bad custom template falls back");
        w.add_bookmark("Rust Book", "https://doc.rust-lang.org/book/"); w.visit(1, "https://doc.rust-lang.org/book/", "Rust Book"); w.visit(2, "https://rust.test/", "Rusty things");
        let s = w.suggest("rust", 5);
        assert_eq!(s.len(), 2); assert!(s[0].2 && !s[1].2, "bookmark first, no duplicate of it from history");
        assert!(w.suggest("   ", 5).is_empty());
        assert!(!w.add_bookmark("dup", "https://doc.rust-lang.org/book/"));
        assert!(w.remove_bookmark("https://doc.rust-lang.org/book/") && !w.remove_bookmark("https://doc.rust-lang.org/book/"));
    }
}
