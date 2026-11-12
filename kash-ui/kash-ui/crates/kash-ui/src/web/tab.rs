//! One browser tab: navigation, history, the privacy rules applied at every hop, loading via the [`NetBackend`], and
//! turning responses into pages. Nothing here draws or touches the UI context, so all of it is unit-tested with `DemoNet`.
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use super::html::{self, Control, CtlKind, Doc};
use super::layout::Layout;
use super::net::*;
use super::pages::{self, Action, PageCtx};
use super::privacy::is_tracker;
use super::store::{DlState, Download, WebState};
use super::url::{self, classify, Intent, Url};

/// A generic, widely shared User-Agent: every Kash Browser looks the same, and none looks like KashOS.
pub const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
pub const MAX_HOPS: u8 = 8;

/// Everything a tab needs from the outside world for one call.
pub struct Env<'a> {
    pub web: &'a mut WebState,
    pub net: &'a NetHandle,
    pub now: i64,
    pub tier: u8,
    pub killed: [bool; 4],
    pub sensor_busy: Option<&'static str>,
}
impl<'a> Env<'a> {
    fn page_ctx(&self, private: bool) -> PageCtx { PageCtx { now: self.now, net_name: self.net.name(), online: self.net.online(), private, killed: self.killed, sensor_busy: self.sensor_busy } }
    fn max_body(&self) -> usize { [2usize << 20, 8 << 20, 32 << 20][(self.tier as usize).min(2)] }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Nav { Push, Replace, Keep }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sec { Internal, Https, Http, Error }

#[derive(Clone, Debug, PartialEq)]
pub enum Effect { Toast(String), Sensor(String), Downloaded(String) }

#[derive(Clone, Debug)]
pub struct HEntry { pub url: String, pub scroll: f32 }

#[derive(Clone, Debug)]
pub enum Load { Idle, Fetching { req: u32, url: String, method: Method, hops: u8, nav: Nav, upgraded_from: Option<String>, received: usize, total: Option<usize> } }

pub struct Tab {
    pub id: u32,
    pub private: bool,
    /// The address shown in the address bar (the pending one while loading).
    pub url: String,
    pub title: String,
    pub doc: Doc,
    pub sec: Sec,
    pub hist: Vec<HEntry>,
    pub pos: usize,
    pub load: Load,
    pub want_scroll: Option<f32>,
    /// Bumped whenever `doc` is replaced (layout caches key on it).
    pub rev: u32,
    pub layout: Option<Layout>,
    pub lay_key: (u32, u32, u32),
    pub scroll: crate::ui::Scroll,
    pub fx: Vec<Effect>,
    allow_http: Vec<String>,
    allow_tracker: Vec<String>,
    pub stat_stripped: u32,
}

fn https_exempt(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") || host == "[::1]" { return true; }
    let p: Vec<u32> = host.split('.').filter_map(|x| x.parse().ok()).collect();
    p.len() == 4 && host.split('.').count() == 4 && (p[0] == 127 || p[0] == 10 || (p[0] == 192 && p[1] == 168) || (p[0] == 172 && (16..32).contains(&p[1])))
}

fn is_texty(ct: &str) -> bool {
    let c = ct.to_ascii_lowercase();
    let c = c.split(';').next().unwrap_or("").trim();
    c.starts_with("text/") || matches!(c, "application/json" | "application/xml" | "application/javascript" | "application/x-javascript" | "application/ld+json" | "image/svg+xml" | "application/rss+xml" | "application/atom+xml" | "application/x-sh" | "")
}
fn is_html(ct: &str, body: &[u8]) -> bool {
    let c = ct.to_ascii_lowercase();
    if c.contains("html") { return true; }
    if !c.is_empty() && !c.starts_with("text/plain") { return false; }
    // servers that omit or mislabel the type: look at the start of the body
    let head: Vec<u8> = body.iter().take(512).map(|b| b.to_ascii_lowercase()).collect();
    let h = String::from_utf8_lossy(&head);
    let t = h.trim_start();
    c.is_empty() && (t.starts_with("<!doctype html") || t.starts_with("<html") || t.starts_with("<head") || t.starts_with("<body") || t.starts_with("<title") || t.starts_with("<h1") || t.starts_with("<p"))
}

impl Tab {
    pub fn new(id: u32, private: bool) -> Tab {
        Tab { id, private, url: String::new(), title: String::new(), doc: Doc::default(), sec: Sec::Internal, hist: Vec::new(), pos: 0, load: Load::Idle, want_scroll: None, rev: 0, layout: None, lay_key: (0, 0, 0),
            scroll: crate::ui::Scroll::default(), fx: Vec::new(), allow_http: Vec::new(), allow_tracker: Vec::new(), stat_stripped: 0 }
    }

    pub fn loading(&self) -> bool { matches!(self.load, Load::Fetching { .. }) }
    pub fn can_back(&self) -> bool { self.pos > 0 }
    pub fn can_forward(&self) -> bool { self.pos + 1 < self.hist.len() }
    pub fn display_title(&self) -> String {
        if !self.title.is_empty() { return self.title.clone(); }
        if self.loading() { if let Some(u) = Url::parse(&self.url) { return u.host; } }
        String::from("New Tab")
    }
    /// Fraction for the progress line (None = unknown → indeterminate).
    pub fn progress(&self) -> Option<f32> { if let Load::Fetching { received, total, .. } = &self.load { Some(match total { Some(t) if *t > 0 => (*received as f32 / *t as f32).min(0.95), _ => return None }) } else { None } }

    fn set_page(&mut self, title: &str, html_text: &str, base: &Url, sec: Sec) {
        self.doc = html::parse(html_text, base);
        self.title = if title.is_empty() { self.doc.title.clone() } else { String::from(title) };
        self.sec = sec; self.rev = self.rev.wrapping_add(1); self.layout = None;
    }

    fn remember_scroll(&mut self) { if let Some(h) = self.hist.get_mut(self.pos) { h.scroll = self.scroll.y; } }
    fn record(&mut self, url: &str, nav: Nav) {
        match nav {
            Nav::Push => { self.remember_scroll(); if !self.hist.is_empty() { self.hist.truncate(self.pos + 1); } if self.hist.last().map_or(true, |h| h.url != url) { self.hist.push(HEntry { url: String::from(url), scroll: 0.0 }); } self.pos = self.hist.len() - 1; }
            Nav::Replace => { if self.hist.is_empty() { self.hist.push(HEntry { url: String::from(url), scroll: 0.0 }); self.pos = 0; } else { let p = self.pos; self.hist[p].url = String::from(url); } }
            Nav::Keep => {}
        }
    }

    // ───────── entry points ─────────

    /// Address-bar text: a URL, a host name, or search words.
    pub fn omnibox(&mut self, env: &mut Env, text: &str) {
        match classify(text) {
            Intent::Go(u) => self.open(env, &u, Nav::Push),
            Intent::Search(q) => { let u = env.web.set.search_url(&q); self.open(env, &u, Nav::Push) }
        }
    }

    pub fn open(&mut self, env: &mut Env, input: &str, nav: Nav) { self.open_req(env, input, Method::Get, Vec::new(), nav, 0, None); }

    pub fn reload(&mut self, env: &mut Env) { let u = self.url.clone(); if !u.is_empty() { self.stop(env); self.open(env, &u, Nav::Keep); } }
    pub fn stop(&mut self, env: &mut Env) { if let Load::Fetching { req, .. } = &self.load { env.net.cancel(*req); } self.load = Load::Idle; }
    pub fn back(&mut self, env: &mut Env) { if self.can_back() { self.remember_scroll(); self.stop(env); self.pos -= 1; let h = self.hist[self.pos].clone(); self.want_scroll = Some(h.scroll); self.open(env, &h.url, Nav::Keep); } }
    pub fn forward(&mut self, env: &mut Env) { if self.can_forward() { self.remember_scroll(); self.stop(env); self.pos += 1; let h = self.hist[self.pos].clone(); self.want_scroll = Some(h.scroll); self.open(env, &h.url, Nav::Keep); } }

    pub fn open_req(&mut self, env: &mut Env, input: &str, method: Method, body: Vec<u8>, nav: Nav, hops: u8, referrer: Option<&str>) {
        if let Load::Fetching { req, .. } = &self.load { env.net.cancel(*req); self.load = Load::Idle; }
        let Some(mut u) = Url::parse(input) else {
            let sc = url::scheme_of(input.trim()).unwrap_or("this").to_ascii_lowercase();
            self.url = String::from(input.trim()); self.record(input.trim(), nav);
            self.set_page("Can’t open link", &pages::refused_page(&sc), &Url::parse("kash://start").unwrap(), Sec::Error);
            return;
        };
        if u.is_internal() {
            if let Some(a) = pages::parse_action(&u) { self.act(env, a); return; }
            let s = u.to_string(); self.url = s.clone(); self.record(&s, nav);
            self.load_internal(env, &u);
            return;
        }
        if env.web.set.strip_params { let n = url::strip_tracking(&mut u); if n > 0 { env.web.stripped += n as u32; self.stat_stripped += n as u32; } }
        let host = u.host.clone();
        if env.web.set.block_trackers && is_tracker(&host) && !self.allow_tracker.contains(&host) {
            env.web.blocked += 1;
            let s = u.to_string(); self.url = s.clone(); self.record(&s, nav);
            self.set_page("Blocked", &pages::tracker_page(&s), &Url::parse("kash://start").unwrap(), Sec::Error);
            return;
        }
        let mut upgraded_from = None;
        if u.scheme == "http" && env.web.set.https_only && !https_exempt(&host) && !self.allow_http.contains(&host) {
            upgraded_from = Some(u.to_string()); u.scheme = String::from("https"); if u.port == Some(80) { u.port = None; }
            env.web.upgraded += 1;
        }
        let s = u.to_string();
        self.url = s.clone(); self.record(&s, nav);
        let st = env.web.set.clone();
        let mut headers: Vec<(String, String)> = alloc::vec![
            (String::from("Accept"), String::from("text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5")),
            (String::from("Accept-Language"), String::from("en-US,en;q=0.5")),
            (String::from("User-Agent"), String::from(USER_AGENT)),
            (String::from("Upgrade-Insecure-Requests"), String::from("1")),
        ];
        if st.gpc { headers.push((String::from("Sec-GPC"), String::from("1"))); }
        if st.send_referrer { if let Some(r) = referrer { if let Some(ru) = Url::parse(r) { if !ru.is_internal() { headers.push((String::from("Referer"), format!("{}://{}/", ru.scheme, ru.authority()))); } } } }
        if method == Method::Post { headers.push((String::from("Content-Type"), String::from("application/x-www-form-urlencoded"))); }
        let id = env.web.req_id();
        let policy = NetPolicy { cookies: if self.private { CookiePolicy::BlockAll } else { st.cookies }, send_referrer: st.send_referrer, gpc: st.gpc, private: self.private };
        let req = Request { id, method, url: s.clone(), headers, body, policy, max_body: env.max_body() };
        env.net.start(&req);
        self.load = Load::Fetching { req: id, url: s, method, hops, nav, upgraded_from, received: 0, total: None };
    }

    fn load_internal(&mut self, env: &mut Env, u: &Url) {
        let (title, h) = pages::internal(u, env.web, &env.page_ctx(self.private));
        self.set_page(&title, &h, u, Sec::Internal);
        self.load = Load::Idle;
    }

    /// Per frame: poll the backend and commit whatever arrived.
    pub fn tick(&mut self, env: &mut Env) {
        let (req, url, method, hops, nav, up) = match &self.load { Load::Fetching { req, url, method, hops, nav, upgraded_from, .. } => (*req, url.clone(), *method, *hops, *nav, upgraded_from.clone()), _ => return };
        match env.net.poll(req) {
            Poll::Pending { received, total } => { if let Load::Fetching { received: r, total: t, .. } = &mut self.load { *r = received; *t = total; } }
            Poll::Failed(e) => {
                self.load = Load::Idle;
                let base = Url::parse("kash://start").unwrap();
                if up.is_some() && matches!(e, NetError::Connect | NetError::Tls(_) | NetError::Timeout | NetError::Other(_)) {
                    self.set_page("Not secure", &pages::insecure_page(&url, &e.detail()), &base, Sec::Error);
                } else if e == NetError::Cancelled { /* stopped by the person: keep what is shown */ }
                else { self.set_page(e.title(), &pages::error_page(e.title(), &e.detail(), &url, ""), &base, Sec::Error); }
            }
            Poll::Done(r) => { self.load = Load::Idle; self.commit(env, r, &url, method, hops, nav, up); }
        }
    }

    fn commit(&mut self, env: &mut Env, r: Response, req_url: &str, _method: Method, hops: u8, nav: Nav, up: Option<String>) {
        let _ = up;
        let base_err = Url::parse("kash://start").unwrap();
        if (300..400).contains(&r.status) {
            if let Some(loc) = &r.location {
                if hops >= MAX_HOPS { self.set_page("Too many redirects", &pages::error_page("Too many redirects", "The site kept redirecting. Clearing its cookies won’t help here — try again later.", req_url, ""), &base_err, Sec::Error); return; }
                let from = Url::parse(req_url);
                if let Some(next) = from.and_then(|f| f.join(loc)) {
                    let n = if nav == Nav::Keep { Nav::Keep } else { Nav::Replace };
                    self.open_req(env, &next.to_string(), Method::Get, Vec::new(), n, hops + 1, None);
                    return;
                }
            }
        }
        let final_url = if r.url.is_empty() { String::from(req_url) } else { r.url.clone() };
        let base = Url::parse(&final_url).unwrap_or_else(|| Url::parse(req_url).unwrap());
        // the URL we show/record is where we ended up
        self.url = base.to_string();
        if nav != Nav::Keep { let u = self.url.clone(); if let Some(h) = self.hist.get_mut(self.pos) { h.url = u; } }
        let sec = if base.is_https() { Sec::Https } else { Sec::Http };
        if r.attachment.is_some() || !(is_texty(&r.content_type) || is_html(&r.content_type, &r.body)) {
            let name = r.attachment.clone().unwrap_or_else(|| { let n = base.path.rsplit('/').next().unwrap_or(""); if n.is_empty() { String::from(base.host.as_str()) } else { url::percent_decode(n) } });
            let name: String = name.chars().map(|c| if c == '/' || c == '\\' || c == ':' || c.is_control() { '_' } else { c }).collect();
            let size = r.body.len();
            let state = match env.net.save_download(&name, &r.body) { Ok(p) => { self.fx.push(Effect::Downloaded(name.clone())); DlState::Saved(p) } Err(e) => { self.fx.push(Effect::Toast(format!("Couldn’t save {}: {}", name, e))); DlState::Failed(e) } };
            env.web.add_download(Download { t: env.now, name, url: self.url.clone(), size, state });
            // a tab that has nothing to show yet lands on the downloads list; otherwise stay where we were
            if self.doc.blocks.is_empty() { let u = Url::parse("kash://downloads").unwrap(); self.url = u.to_string(); self.load_internal(env, &u); }
            else if let Some(h) = self.hist.get(self.pos.wrapping_sub(1)).filter(|_| nav == Nav::Push) { self.url = h.url.clone(); self.hist.pop(); self.pos = self.pos.saturating_sub(1); }
            return;
        }
        let text = html::decode(&r.body[..r.body.len().min(3 << 20)], &r.content_type);
        if is_html(&r.content_type, &r.body) {
            let st = r.status;
            self.set_page("", &text, &base, sec);
            if self.doc.blocks.is_empty() && st >= 400 {
                let t = format!("HTTP {}", st);
                self.set_page(&t, &pages::error_page(&t, "The server answered but sent no page.", &final_url, ""), &base_err, Sec::Error);
            } else if self.doc.blocks.is_empty() && self.doc.scripts > 0 {
                // a page that is only scripts: say so rather than show a blank tab
                let h = format!("<h1>{}</h1><p>This page needs JavaScript to show anything, and Kash Browser doesn’t run JavaScript ({} script{} skipped).</p>", pages::esc(&self.doc.title), self.doc.scripts, if self.doc.scripts == 1 { "" } else { "s" });
                let (t, d) = (self.doc.title.clone(), self.doc.clone());
                self.set_page(&t, &h, &base, sec); self.doc.scripts = d.scripts; self.doc.trackers = d.trackers; self.doc.third_party = d.third_party; self.doc.frames = d.frames;
            }
            if self.title.is_empty() { self.title = base.host.clone(); }
            if let Some((secs, to)) = self.doc.refresh.clone() { if secs <= 5 && hops < MAX_HOPS { self.open_req(env, &to, Method::Get, Vec::new(), if nav == Nav::Keep { Nav::Keep } else { Nav::Replace }, hops + 1, None); return; } }
        } else {
            let mut shown = text; let mut cut = false; if shown.len() > 400_000 { let mut e = 400_000; while !shown.is_char_boundary(e) { e -= 1; } shown.truncate(e); cut = true; }
            let h = pages::non_html_page(base.path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(&base.host), &r.content_type, r.body.len(), Some(&shown));
            self.set_page("", &h, &base, sec);
            if cut { self.doc.truncated = true; }
            self.title = String::from(base.path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(&base.host));
        }
        if !self.private && self.sec != Sec::Error { let (u, t) = (self.url.clone(), self.title.clone()); env.web.visit(env.now, &u, &t); }
    }

    /// A `kash://action/…` link or form.
    fn act(&mut self, env: &mut Env, a: Action) {
        use CookiePolicy::*;
        let mut refresh = true;
        match a {
            Action::Toggle(k) => { let s = &mut env.web.set; match k.as_str() { "https" => s.https_only = !s.https_only, "strip" => s.strip_params = !s.strip_params, "trackers" => s.block_trackers = !s.block_trackers, "referrer" => s.send_referrer = !s.send_referrer, "gpc" => s.gpc = !s.gpc, "history" => s.save_history = !s.save_history, _ => {} } env.web.touch(); }
            Action::Cookies(n) => { env.web.set.cookies = match n { 0 => Allow, 2 => BlockAll, _ => BlockThirdParty }; env.web.touch(); }
            Action::Engine(n) => { env.web.set.engine = n.min(super::store::ENGINES.len()); env.web.touch(); }
            Action::CustomEngine(t) => {
                let t = t.trim();
                if t.contains("%s") && (t.starts_with("https://") || t.starts_with("http://")) && Url::parse(&t.replace("%s", "x")).is_some() { env.web.set.custom_engine = String::from(t); env.web.set.engine = super::store::ENGINES.len(); env.web.touch(); }
                else { self.fx.push(Effect::Toast(String::from("A search URL needs http(s):// and %s where the words go"))); }
            }
            Action::ClearHistory => { env.web.clear_history(); self.fx.push(Effect::Toast(String::from("History cleared"))); }
            Action::ClearDownloads => { env.web.downloads.clear(); env.web.touch(); }
            Action::ClearBookmarks => { env.web.bookmarks.clear(); env.web.touch(); }
            Action::RemoveBookmark(u) => { env.web.remove_bookmark(&u); }
            Action::AllowHttp(u) => { if let Some(p) = Url::parse(&u) { self.allow_http.push(p.host); } refresh = false; self.open_req(env, &u, Method::Get, Vec::new(), Nav::Replace, 0, None); }
            Action::Proceed(u) => { if let Some(p) = Url::parse(&u) { self.allow_tracker.push(p.host); } refresh = false; self.open_req(env, &u, Method::Get, Vec::new(), Nav::Replace, 0, None); }
            Action::Retry(u) => { refresh = false; self.open_req(env, &u, Method::Get, Vec::new(), Nav::Replace, 0, None); }
            Action::Sensor(k) => { self.fx.push(Effect::Sensor(k)); }
            Action::Search(q) => { refresh = false; self.omnibox(env, &q); }
        }
        if refresh && self.sec == Sec::Internal { if let Some(u) = Url::parse(&self.url) { let sy = self.scroll.y; self.load_internal(env, &u); self.want_scroll = Some(sy); } }
    }

    /// Submit form `fi` (optionally via the submit control `by`).
    pub fn submit_form(&mut self, env: &mut Env, fi: usize, by: Option<usize>) {
        let Some(form) = self.doc.forms.get(fi).cloned() else { return };
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (i, c) in self.doc.ctls.iter().enumerate() {
            if c.form != Some(fi) || c.name.is_empty() { if !(c.form == Some(fi) && by == Some(i) && !c.name.is_empty()) { continue; } }
            match c.kind {
                CtlKind::Text | CtlKind::Password | CtlKind::Area => { let v = if c.placeholder == "\u{1}hidden" { c.value.clone() } else { c.field.text.clone() }; pairs.push((c.name.clone(), v)); }
                CtlKind::Check | CtlKind::Radio => { if c.on { pairs.push((c.name.clone(), if c.value.is_empty() { String::from("on") } else { c.value.clone() })); } }
                CtlKind::Submit | CtlKind::Button => { if by == Some(i) { pairs.push((c.name.clone(), if c.value.is_empty() { c.placeholder.clone() } else { c.value.clone() })); } }
            }
        }
        let q = url::build_query(&pairs);
        let cur = self.url.clone();
        if form.post {
            self.open_req(env, &form.action, Method::Post, q.into_bytes(), Nav::Push, 0, Some(&cur));
        } else {
            let mut u = match Url::parse(&form.action) { Some(u) => u, None => return };
            u.query = if q.is_empty() { None } else { Some(q) }; u.frag = None;
            self.open_req(env, &u.to_string(), Method::Get, Vec::new(), Nav::Push, 0, Some(&cur));
        }
    }

    /// Radio buttons in the same form with the same name behave as a group.
    pub fn set_checked(doc: &mut Doc, ci: usize) {
        let (kind, form, name, on) = { let c = &doc.ctls[ci]; (c.kind, c.form, c.name.clone(), c.on) };
        if kind == CtlKind::Radio { if on { return; } for (i, c) in doc.ctls.iter_mut().enumerate() { if c.kind == CtlKind::Radio && c.form == form && c.name == name { c.on = i == ci; } } }
        else if kind == CtlKind::Check { doc.ctls[ci].on = !on; }
    }
    pub fn ctl<'a>(doc: &'a Doc, i: usize) -> Option<&'a Control> { doc.ctls.get(i) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    fn net() -> NetHandle { NetHandle::new(Box::new(GatewayNet::default())) }
    struct T { web: WebState, net: NetHandle, tab: Tab }
    impl T {
        fn new() -> T { T { web: WebState::default(), net: net(), tab: Tab::new(1, false) } }
        fn env(&mut self) -> (Env, &mut Tab) { (Env { web: &mut self.web, net: &self.net, now: 1_791_786_000, tier: 1, killed: [false; 4], sensor_busy: None }, &mut self.tab) }
        fn run(&mut self) { for _ in 0..30 { let (mut e, t) = self.env(); t.tick(&mut e); if !t.loading() { break; } } }
        fn go(&mut self, s: &str) { { let (mut e, t) = self.env(); t.omnibox(&mut e, s); } self.run(); }
        fn text(&self) -> String { let mut s = String::new(); html::plain_text(&self.tab.doc.blocks, &mut s, 1 << 20); s }
    }
    #[test] fn internal_start_page_loads_synchronously() {
        let mut t = T::new(); t.go("kash://start");
        assert!(!t.tab.loading() && t.tab.sec == Sec::Internal && t.tab.title == "New Tab" && t.text().contains("Kash Browser"));
        assert!(t.web.history.is_empty(), "internal pages are never history");
    }
    #[test] fn https_page_loads_and_is_recorded() {
        let mut t = T::new(); t.go("https://example.test/");
        assert_eq!(t.tab.sec, Sec::Https); assert!(t.tab.title.starts_with("Example Domain")); assert!(t.text().contains("illustrative examples"));
        assert_eq!(t.web.history.len(), 1); assert_eq!(t.web.history[0].url, "https://example.test/");
        assert_eq!(t.tab.hist.len(), 1);
    }
    #[test] fn http_is_upgraded_and_tracking_params_removed() {
        let mut t = T::new(); t.go("http://example.test/article?utm_source=x&fbclid=1");
        assert_eq!(t.tab.url, "https://example.test/article"); assert_eq!(t.web.upgraded, 1); assert_eq!(t.web.stripped, 2);
        assert!(t.text().contains("Why small kernels are fun"));
        let mut t2 = T::new(); t2.web.set.https_only = false; t2.web.set.strip_params = false; t2.go("http://example.test/article?utm_source=x");
        assert_eq!(t2.tab.url, "http://example.test/article?utm_source=x"); assert_eq!(t2.tab.sec, Sec::Http);
    }
    #[test] fn search_words_use_the_engine() {
        let mut t = T::new(); t.go("rust kernel dev");
        assert!(t.tab.url.starts_with("https://html.duckduckgo.com/html/?q=rust+kernel+dev"), "{}", t.tab.url);
        assert!(t.text().contains("Results for “rust kernel dev”"));
        // result links lose their tracking parameters when clicked
        let link = t.tab.doc.links.iter().find(|l| l.contains("example.test/article")).unwrap().clone();
        { let (mut e, tb) = t.env(); tb.open(&mut e, &link, Nav::Push); } t.run();
        assert!(!t.tab.url.contains("utm_source") && t.tab.url.contains("q=rust+kernel+dev"), "{}", t.tab.url);
    }
    #[test] fn back_forward_and_scroll_restore() {
        let mut t = T::new(); t.go("https://example.test/"); t.go("https://example.test/article");
        t.tab.scroll.y = 321.0;
        { let (mut e, tb) = t.env(); tb.back(&mut e); } t.run();
        assert_eq!(t.tab.url, "https://example.test/"); assert!(t.tab.can_forward() && !t.tab.can_back());
        { let (mut e, tb) = t.env(); tb.forward(&mut e); } t.run();
        assert_eq!(t.tab.url, "https://example.test/article"); assert_eq!(t.tab.want_scroll, Some(321.0));
        t.go("https://example.test/table"); { let (mut e, tb) = t.env(); tb.back(&mut e); } { let (mut e, tb) = t.env(); tb.stop(&mut e); } t.go("https://news.test/");
        assert!(!t.tab.can_forward(), "navigating after going back drops the forward entries");
    }
    #[test] fn unknown_host_shows_an_error_page_and_unsupported_schemes_are_refused() {
        let mut t = T::new(); t.go("https://nope.invalid.test/");
        assert_eq!(t.tab.sec, Sec::Error); assert!(t.text().contains("Server not found") && t.tab.doc.links.iter().any(|l| l.starts_with("kash://action/retry")));
        assert_eq!(t.web.history.len(), 0, "errors are not history");
        let mut t = T::new(); t.go("javascript:alert(1)"); assert!(t.text().contains("Can’t open this kind of link") && t.tab.sec == Sec::Error);
        let mut t = T::new(); t.go("file:///etc/passwd"); assert!(t.text().contains("file:"));
        let mut t = T::new(); t.go("data:text/html,<h1>x</h1>"); assert!(t.tab.sec == Sec::Error);
    }
    #[test] fn offline_backend_explains_itself() {
        let mut web = WebState::default(); let net = NetHandle::offline(); let mut tab = Tab::new(1, false);
        { let mut e = Env { web: &mut web, net: &net, now: 0, tier: 1, killed: [false; 4], sensor_busy: None }; tab.omnibox(&mut e, "https://example.com"); for _ in 0..3 { tab.tick(&mut e); } }
        let mut s = String::new(); html::plain_text(&tab.doc.blocks, &mut s, 1 << 20);
        assert!(s.contains("No network connection") && s.contains("set_net"), "{}", s);
    }
    #[test] fn tracker_hosts_are_blocked_until_allowed() {
        let mut t = T::new(); t.go("https://stats.doubleclick.net/x");
        assert!(t.text().contains("Blocked: known tracker") && t.web.blocked == 1);
        let l = t.tab.doc.links.iter().find(|l| l.contains("action/proceed")).unwrap().clone();
        { let (mut e, tb) = t.env(); tb.open(&mut e, &l, Nav::Keep); } t.run();
        assert!(t.text().contains("Server not found"), "past the block it is just an unknown host in the demo: {}", t.text());
    }
    #[test] fn form_get_builds_the_query() {
        let mut t = T::new(); t.go("https://example.test/form");
        let ni = t.tab.doc.ctls.iter().position(|c| c.name == "name").unwrap(); t.tab.doc.ctls[ni].field.text = String::from("Ada L");
        let ei = t.tab.doc.ctls.iter().position(|c| c.name == "email").unwrap(); t.tab.doc.ctls[ei].field.text = String::from("ada@x.test");
        let bi = t.tab.doc.ctls.iter().position(|c| c.kind == CtlKind::Submit).unwrap();
        { let (mut e, tb) = t.env(); tb.submit_form(&mut e, 0, Some(bi)); } t.run();
        assert_eq!(t.tab.url, "https://example.test/thanks?name=Ada+L&email=ada%40x.test&news=on");
        assert!(t.text().contains("name=Ada+L"));
    }
    #[test] fn radio_groups_and_checkboxes() {
        let mut d = html::parse("<form><input type=radio name=r value=a checked><input type=radio name=r value=b><input type=checkbox name=c></form>", &Url::parse("https://a.test/").unwrap());
        Tab::set_checked(&mut d, 1); assert!(!d.ctls[0].on && d.ctls[1].on);
        Tab::set_checked(&mut d, 1); assert!(d.ctls[1].on, "clicking the selected radio keeps it selected");
        Tab::set_checked(&mut d, 2); assert!(d.ctls[2].on); Tab::set_checked(&mut d, 2); assert!(!d.ctls[2].on);
    }
    #[test] fn downloads_are_saved_not_rendered() {
        let mut t = T::new(); t.go("https://example.test/"); t.go("https://download.test/file");
        assert_eq!(t.web.downloads.len(), 1); assert_eq!(t.web.downloads[0].name, "demo.bin");
        assert!(matches!(&t.web.downloads[0].state, DlState::Saved(p) if p.ends_with("demo.bin")));
        assert_eq!(t.tab.url, "https://example.test/", "the tab stays on the page you were reading");
        assert!(t.tab.fx.iter().any(|f| matches!(f, Effect::Downloaded(n) if n == "demo.bin")));
    }
    #[test] fn settings_links_change_state_and_refresh_the_page() {
        let mut t = T::new(); t.go("kash://settings");
        let l = t.tab.doc.links.iter().find(|l| l.ends_with("toggle/https")).unwrap().clone();
        assert!(t.web.set.https_only);
        { let (mut e, tb) = t.env(); tb.open(&mut e, &l, Nav::Keep); }
        assert!(!t.web.set.https_only && t.web.dirty);
        assert_eq!(t.tab.url, "kash://settings"); assert!(t.text().contains("HTTPS-only"));
        { let (mut e, tb) = t.env(); tb.open(&mut e, "kash://action/engine/1", Nav::Keep); } assert_eq!(t.web.set.engine, 1);
        { let (mut e, tb) = t.env(); tb.open(&mut e, "kash://action/custom-engine?t=javascript:%25s", Nav::Keep); } assert_eq!(t.web.set.engine, 1, "a bad template is refused");
        { let (mut e, tb) = t.env(); tb.open(&mut e, "kash://action/custom-engine?t=https%3A%2F%2Fs.test%2F%3Fq%3D%25s", Nav::Keep); } assert_eq!(t.web.set.engine_name(), "Custom");
        { let (mut e, tb) = t.env(); tb.open(&mut e, "kash://action/cookies/2", Nav::Keep); } assert_eq!(t.web.set.cookies, CookiePolicy::BlockAll);
    }
    #[test] fn private_tabs_leave_no_history() {
        let mut t = T::new(); t.tab.private = true; t.go("https://example.test/");
        assert!(t.web.history.is_empty() && t.tab.title.starts_with("Example"));
    }
    #[test] fn bookmark_and_history_pages_work_through_the_tab() {
        let mut t = T::new(); t.go("https://example.test/"); t.go("kash://history");
        assert!(t.text().contains("Example Domain")); t.go("kash://action/clear/history"); assert!(t.web.history.is_empty());
        t.web.add_bookmark("Ex", "https://example.test/"); t.go("kash://bookmarks");
        let l = t.tab.doc.links.iter().find(|l| l.contains("unbookmark")).unwrap().clone();
        { let (mut e, tb) = t.env(); tb.open(&mut e, &l, Nav::Keep); } assert!(t.web.bookmarks.is_empty());
    }
    /// A scriptable backend: url → canned outcome. Records every request it was given.
    struct Script { map: Vec<(String, Result<Response, NetError>)>, seen: alloc::rc::Rc<core::cell::RefCell<Vec<Request>>>, cur: Vec<(u32, String)> }
    impl NetBackend for Script {
        fn start(&mut self, r: &Request) { self.seen.borrow_mut().push(r.clone()); self.cur.push((r.id, r.url.clone())); }
        fn poll(&mut self, id: u32) -> Poll { let i = self.cur.iter().position(|c| c.0 == id).unwrap(); let (_, u) = self.cur.remove(i); match self.map.iter().find(|m| m.0 == u) { Some((_, Ok(r))) => Poll::Done(r.clone()), Some((_, Err(e))) => Poll::Failed(e.clone()), None => Poll::Failed(NetError::Dns) } }
        fn cancel(&mut self, id: u32) { self.cur.retain(|c| c.0 != id); }
        fn name(&self) -> &str { "script" }
    }
    fn resp(url: &str, ct: &str, body: &str) -> Response { Response { status: 200, url: String::from(url), content_type: String::from(ct), location: None, attachment: None, body: body.as_bytes().to_vec() } }
    fn redir(url: &str, to: &str) -> Response { Response { status: 302, url: String::from(url), content_type: String::new(), location: Some(String::from(to)), attachment: None, body: Vec::new() } }
    fn scripted(map: Vec<(&str, Result<Response, NetError>)>) -> (T, alloc::rc::Rc<core::cell::RefCell<Vec<Request>>>) {
        let seen = alloc::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
        let b = Script { map: map.into_iter().map(|(u, r)| (String::from(u), r)).collect(), seen: seen.clone(), cur: Vec::new() };
        (T { web: WebState::default(), net: NetHandle::new(Box::new(b)), tab: Tab::new(1, false) }, seen)
    }
    #[test] fn https_only_never_silently_downgrades() {
        let (mut t, seen) = scripted(alloc::vec![("https://old.test/", Err(NetError::Connect)), ("http://old.test/", Ok(resp("http://old.test/", "text/html", "<h1>insecure</h1>")))]);
        t.go("http://old.test/");
        assert!(t.text().contains("doesn’t offer a secure connection"), "{}", t.text());
        assert!(seen.borrow().iter().all(|r| r.url.starts_with("https://")), "no plain-http request was ever made");
        let l = t.tab.doc.links.iter().find(|l| l.contains("action/http")).unwrap().clone();
        { let (mut e, tb) = t.env(); tb.open(&mut e, &l, Nav::Keep); } t.run();
        assert!(t.text().contains("insecure") && t.tab.sec == Sec::Http, "after an explicit choice the plain-http page loads");
    }
    #[test] fn redirects_are_followed_with_rules_reapplied() {
        let (mut t, seen) = scripted(alloc::vec![
            ("https://a.test/go", Ok(redir("https://a.test/go", "http://b.test/landing?utm_source=z&id=5"))),
            ("https://b.test/landing?id=5", Ok(resp("https://b.test/landing?id=5", "text/html", "<title>B</title><p>arrived</p>"))),
        ]);
        t.go("https://a.test/go");
        assert_eq!(t.tab.url, "https://b.test/landing?id=5"); assert!(t.text().contains("arrived"));
        assert_eq!(t.tab.hist.len(), 1, "a redirect replaces the history entry instead of adding one"); assert_eq!(t.tab.hist[0].url, "https://b.test/landing?id=5");
        assert_eq!(seen.borrow().len(), 2);
        let (mut t2, _) = scripted(alloc::vec![("https://a.test/", Ok(redir("https://a.test/", "https://ads.doubleclick.net/click")))]);
        t2.go("https://a.test/"); assert!(t2.text().contains("known tracker"), "redirect-based tracking is caught at the hop");
        let (mut t3, _) = scripted(alloc::vec![("https://loop.test/", Ok(redir("https://loop.test/", "https://loop.test/")))]);
        t3.go("https://loop.test/"); assert!(t3.text().contains("Too many redirects"));
    }
    #[test] fn requests_carry_the_privacy_settings() {
        let (mut t, seen) = scripted(alloc::vec![("https://a.test/", Ok(resp("https://a.test/", "text/html", "<p>x</p>")))]);
        t.go("https://a.test/");
        { let r = &seen.borrow()[0]; assert!(r.headers.iter().any(|h| h.0 == "Sec-GPC" && h.1 == "1") && !r.headers.iter().any(|h| h.0 == "Referer") && r.headers.iter().any(|h| h.0 == "User-Agent" && h.1 == USER_AGENT));
          assert_eq!(r.policy.cookies, CookiePolicy::BlockThirdParty); assert!(!r.policy.private); }
        t.tab.private = true; t.web.set.gpc = false; t.go("https://a.test/");
        { let r = &seen.borrow()[1]; assert!(!r.headers.iter().any(|h| h.0 == "Sec-GPC")); assert_eq!(r.policy.cookies, CookiePolicy::BlockAll, "private tabs keep no cookies"); assert!(r.policy.private); }
    }
    #[test] fn referrer_only_when_enabled_and_never_the_path() {
        let (mut t, seen) = scripted(alloc::vec![("https://b.test/", Ok(resp("https://b.test/", "text/html", "<p>x</p>")))]);
        t.web.set.send_referrer = true;
        { let (mut e, tb) = t.env(); tb.open_req(&mut e, "https://b.test/", Method::Get, Vec::new(), Nav::Push, 0, Some("https://a.test/secret/path?token=1")); } t.run();
        assert!(seen.borrow()[0].headers.iter().any(|h| h.0 == "Referer" && h.1 == "https://a.test/"));
    }
    #[test] fn script_only_pages_say_so_and_meta_refresh_follows() {
        let (mut t, _) = scripted(alloc::vec![
            ("https://spa.test/", Ok(resp("https://spa.test/", "text/html", "<html><head><title>App</title><script src=a.js></script><script>boot()</script></head><body><div id=root></div></body></html>"))),
            ("https://r.test/", Ok(resp("https://r.test/", "text/html", "<meta http-equiv=refresh content=\"0;url=/next\">"))),
            ("https://r.test/next", Ok(resp("https://r.test/next", "text/html", "<p>next</p>"))),
        ]);
        t.go("https://spa.test/"); assert!(t.text().contains("needs JavaScript") && t.tab.doc.scripts == 2 && t.tab.title == "App", "{}", t.text());
        t.go("https://r.test/"); assert_eq!(t.tab.url, "https://r.test/next"); assert!(t.text().contains("next"));
    }
    #[test] fn post_forms_send_a_body() {
        let (mut t, seen) = scripted(alloc::vec![
            ("https://f.test/", Ok(resp("https://f.test/", "text/html", "<form action=/login method=post><input name=u><input type=hidden name=t value=abc><button>Go</button></form>"))),
            ("https://f.test/login", Ok(resp("https://f.test/login", "text/html", "<p>ok</p>"))),
        ]);
        t.go("https://f.test/"); t.tab.doc.ctls[0].field.text = String::from("me & you");
        { let (mut e, tb) = t.env(); tb.submit_form(&mut e, 0, Some(2)); } t.run();
        let r = seen.borrow()[1].clone();
        assert_eq!(r.method, Method::Post); assert_eq!(String::from_utf8(r.body).unwrap(), "u=me+%26+you&t=abc&=Go".replace("&=Go", ""));
        assert!(r.headers.iter().any(|h| h.0 == "Content-Type" && h.1.contains("urlencoded")));
    }
    #[test] fn http_errors_without_a_body_get_an_error_page() {
        let mut r = resp("https://e.test/", "text/html", ""); r.status = 404;
        let (mut t, _) = scripted(alloc::vec![("https://e.test/", Ok(r))]);
        t.go("https://e.test/"); assert!(t.text().contains("HTTP 404") && t.tab.sec == Sec::Error);
    }
    #[test] fn plain_text_and_json_show_as_code_pages() {
        let (mut t, _) = scripted(alloc::vec![("https://j.test/a.json", Ok(resp("https://j.test/a.json", "application/json", "{\"a\": [1,2]}\n")))]);
        t.go("https://j.test/a.json");
        assert!(t.text().contains("{\"a\": [1,2]}") && t.tab.title == "a.json");
    }
    #[test] fn https_exemptions() { assert!(https_exempt("localhost") && https_exempt("192.168.1.20") && https_exempt("10.0.0.1") && https_exempt("printer.local") && https_exempt("172.20.0.4")); assert!(!https_exempt("172.40.0.4") && !https_exempt("example.com") && !https_exempt("8.8.8.8")); }
    #[test] fn content_sniffing() { assert!(is_html("", b"  <!DOCTYPE html><html>")); assert!(!is_html("application/pdf", b"%PDF")); assert!(is_html("text/html; charset=utf-8", b"")); assert!(is_texty("text/css") && !is_texty("application/pdf")); }
}
