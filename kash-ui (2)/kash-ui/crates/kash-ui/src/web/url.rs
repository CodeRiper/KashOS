//! URLs for the browser: parse, resolve, normalise, percent-coding, tracking-parameter stripping and omnibox classification.
//! Deliberately small (http, https and the internal `kash:` scheme) and strict: user-info (`user:pw@`) is dropped so
//! `https://bank.com@evil.test/` can never be shown as if it belonged to bank.com.
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url { pub scheme: String, pub host: String, pub port: Option<u16>, pub path: String, pub query: Option<String>, pub frag: Option<String> }

fn is_scheme_char(c: char) -> bool { c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.' }

/// `scheme:` prefix of `s` if it has one (letters first, then letters/digits/+-.).
pub fn scheme_of(s: &str) -> Option<&str> {
    let i = s.find(':')?;
    let sc = &s[..i];
    if sc.is_empty() || !sc.chars().next()?.is_ascii_alphabetic() || !sc.chars().all(is_scheme_char) { return None; }
    Some(sc)
}

impl Url {
    pub fn parse(input: &str) -> Option<Url> {
        let s = input.trim();
        let sc = scheme_of(s)?.to_ascii_lowercase();
        let rest = &s[sc.len() + 1..];
        match sc.as_str() {
            "http" | "https" | "kash" => {}
            "about" => return Some(Url { scheme: String::from("kash"), host: String::from(if rest.is_empty() || rest == "blank" { "blank" } else { rest }), port: None, path: String::new(), query: None, frag: None }),
            _ => return None,
        }
        let rest = rest.strip_prefix("//")?;
        let end = rest.find(|c| c == '/' || c == '?' || c == '#').unwrap_or(rest.len());
        let (auth, tail) = rest.split_at(end);
        let auth = match auth.rfind('@') { Some(i) => &auth[i + 1..], None => auth };      // drop user-info
        let (host, port) = match auth.rfind(':') {
            Some(i) if !auth[i..].contains(']') => { let p = &auth[i + 1..]; (&auth[..i], if p.is_empty() { None } else { Some(p.parse::<u16>().ok()?) }) }
            _ => (auth, None),
        };
        let host = host.to_ascii_lowercase();
        if host.is_empty() && sc != "kash" { return None; }
        if host.chars().any(|c| c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == '\\') { return None; }
        let (tail, frag) = match tail.find('#') { Some(i) => (&tail[..i], Some(String::from(&tail[i + 1..]))), None => (tail, None) };
        let (path, query) = match tail.find('?') { Some(i) => (&tail[..i], Some(String::from(&tail[i + 1..]))), None => (tail, None) };
        let path = if path.is_empty() && sc != "kash" { String::from("/") } else { dot_segments(path) };
        let port = match (sc.as_str(), port) { ("http", Some(80)) | ("https", Some(443)) => None, (_, p) => p };
        Some(Url { scheme: sc, host, port, path, query, frag })
    }

    pub fn is_internal(&self) -> bool { self.scheme == "kash" }
    pub fn is_https(&self) -> bool { self.scheme == "https" }
    /// `host` or `host:port` — what the address bar highlights.
    pub fn authority(&self) -> String { match self.port { Some(p) => alloc::format!("{}:{}", self.host, p), None => self.host.clone() } }
    /// Path plus query (what goes on the request line).
    pub fn target(&self) -> String { let mut s = if self.path.is_empty() { String::from("/") } else { self.path.clone() }; if let Some(q) = &self.query { s.push('?'); s.push_str(q); } s }
    pub fn without_frag(&self) -> Url { let mut u = self.clone(); u.frag = None; u }

    /// Resolve `rel` against this URL (RFC 3986 §5.2, the parts a page actually uses).
    pub fn join(&self, rel: &str) -> Option<Url> {
        let rel = rel.trim();
        if rel.is_empty() { return Some(self.clone()); }
        if scheme_of(rel).is_some() { return Url::parse(rel); }
        if rel.starts_with("//") { return Url::parse(&alloc::format!("{}:{}", self.scheme, rel)); }
        let mut u = self.clone();
        u.frag = None;
        if let Some(f) = rel.strip_prefix('#') { u.frag = Some(String::from(f)); u.query = self.query.clone(); return Some(u); }
        let (r, frag) = match rel.find('#') { Some(i) => (&rel[..i], Some(String::from(&rel[i + 1..]))), None => (rel, None) };
        u.frag = frag;
        if let Some(q) = r.strip_prefix('?') { u.query = Some(String::from(q)); return Some(u); }
        let (p, q) = match r.find('?') { Some(i) => (&r[..i], Some(String::from(&r[i + 1..]))), None => (r, None) };
        u.query = q;
        u.path = if p.starts_with('/') { dot_segments(p) } else {
            let base = match self.path.rfind('/') { Some(i) => &self.path[..i + 1], None => "/" };
            dot_segments(&alloc::format!("{}{}", base, p))
        };
        Some(u)
    }

    pub fn query_pairs(&self) -> Vec<(String, String)> { self.query.as_deref().map(parse_query).unwrap_or_default() }
}

impl core::fmt::Display for Url {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.scheme == "kash" {
            write!(f, "kash://{}{}", self.host, self.path)?;
        } else {
            write!(f, "{}://{}{}", self.scheme, self.authority(), if self.path.is_empty() { "/" } else { &self.path })?;
        }
        if let Some(q) = &self.query { write!(f, "?{}", q)?; }
        if let Some(fr) = &self.frag { write!(f, "#{}", fr)?; }
        Ok(())
    }
}

fn dot_segments(path: &str) -> String {
    if path.is_empty() { return String::new(); }
    let mut out: Vec<&str> = Vec::new();
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for seg in path.split('/') {
        match seg { "" | "." => {} ".." => { out.pop(); } s => out.push(s) }
    }
    let mut s = String::from("/");
    s.push_str(&out.join("/"));
    if trailing && !s.ends_with('/') { s.push('/'); }
    s
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";
/// Percent-encode. `form` = application/x-www-form-urlencoded (space → `+`); otherwise space → `%20`.
pub fn percent_encode(s: &str, form: bool) -> String {
    let mut o = String::new();
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            b' ' if form => o.push('+'),
            _ => { o.push('%'); o.push(HEX[(b >> 4) as usize] as char); o.push(HEX[(b & 15) as usize] as char); }
        }
    }
    o
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o: Vec<u8> = Vec::with_capacity(b.len());
    let hv = |c: u8| -> Option<u8> { match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10), b'A'..=b'F' => Some(c - b'A' + 10), _ => None } };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                if let (Some(h), Some(l)) = (hv(b[i + 1]), hv(b[i + 2])) { o.push(h * 16 + l); i += 3; } else { o.push(b'%'); i += 1; }
            }
            b'+' => { o.push(b' '); i += 1; }
            c => { o.push(c); i += 1; }
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

pub fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|p| !p.is_empty()).map(|p| match p.find('=') { Some(i) => (percent_decode(&p[..i]), percent_decode(&p[i + 1..])), None => (percent_decode(p), String::new()) }).collect()
}

pub fn build_query(pairs: &[(String, String)]) -> String {
    let mut s = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() { if i > 0 { s.push('&'); } s.push_str(&percent_encode(k, true)); s.push('='); s.push_str(&percent_encode(v, true)); }
    s
}

const TRACKING_EXACT: [&str; 22] = ["fbclid", "gclid", "gclsrc", "dclid", "msclkid", "yclid", "twclid", "igshid", "mc_eid", "mc_cid", "_ga", "_gl", "ref_src", "ref_url", "wickedid", "oly_enc_id", "oly_anon_id", "vero_id", "__s", "spm", "s_cid", "mkt_tok"];
fn is_tracking_param(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    k.starts_with("utm_") || k.starts_with("pk_") || k.starts_with("hsa_") || TRACKING_EXACT.contains(&k.as_str())
}
/// Remove well-known tracking parameters (utm_*, fbclid, gclid …). Returns how many were removed.
pub fn strip_tracking(u: &mut Url) -> usize {
    if u.is_internal() { return 0; }
    let Some(q) = &u.query else { return 0 };
    let pairs = parse_query(q);
    let kept: Vec<(String, String)> = pairs.iter().filter(|(k, _)| !is_tracking_param(k)).cloned().collect();
    let removed = pairs.len() - kept.len();
    if removed > 0 { u.query = if kept.is_empty() { None } else { Some(build_query(&kept)) }; }
    removed
}

/// What the omnibox text means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent { Go(String), Search(String) }

fn looks_like_host(s: &str) -> bool {
    let (host, port) = match s.rfind(':') { Some(i) if s[i + 1..].chars().all(|c| c.is_ascii_digit()) && i + 1 < s.len() => (&s[..i], true), _ => (s, false) };
    if host == "localhost" { return true; }
    let is_ip4 = { let p: Vec<&str> = host.split('.').collect(); p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.len() <= 3 && x.chars().all(|c| c.is_ascii_digit())) };
    if is_ip4 { return true; }
    if !host.contains('.') { return port && !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'); }
    let labels: Vec<&str> = host.split('.').collect();
    let tld = labels[labels.len() - 1];
    labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) && tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

pub fn classify(input: &str) -> Intent {
    let t = input.trim();
    if t.is_empty() { return Intent::Go(String::from("kash://start")); }
    if let Some(sc) = scheme_of(t) {
        let sc = sc.to_ascii_lowercase();
        if (sc == "http" || sc == "https" || sc == "kash") && t[sc.len()..].starts_with("://") { return Intent::Go(String::from(t)); }
        if sc == "about" { return Intent::Go(String::from(t)); }
        if sc == "javascript" || sc == "data" || sc == "file" || sc == "mailto" || sc == "tel" { return Intent::Go(String::from(t)); }   // refused later with a clear message
    }
    if t.chars().any(|c| c.is_whitespace()) { return Intent::Search(String::from(t)); }
    let head = t.split(|c| c == '/' || c == '?' || c == '#').next().unwrap_or(t);
    if looks_like_host(head) {
        let scheme = if head.starts_with("localhost") || head.chars().next().map_or(false, |c| c.is_ascii_digit()) { "http" } else { "https" };
        return Intent::Go(alloc::format!("{}://{}", scheme, t));
    }
    Intent::Search(String::from(t))
}

/// Is `host` equal to, or a subdomain of, `domain`?
pub fn host_in(host: &str, domain: &str) -> bool {
    host == domain || (host.len() > domain.len() && host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Registrable-ish domain (last two labels, three for common `co.xx` style second levels) — for the third-party test.
pub fn site_of(host: &str) -> String {
    let l: Vec<&str> = host.split('.').collect();
    if l.len() <= 2 { return String::from(host); }
    let sld = l[l.len() - 2];
    let n = if l[l.len() - 1].len() == 2 && matches!(sld, "co" | "com" | "org" | "net" | "gov" | "ac" | "edu") { 3 } else { 2 };
    l[l.len().saturating_sub(n)..].join(".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    fn p(s: &str) -> Url { Url::parse(s).unwrap() }
    #[test] fn parses_and_prints() {
        let u = p("HTTPS://User:pw@Example.COM:443/a/b/../c?x=1#top");
        assert_eq!((u.scheme.as_str(), u.host.as_str(), u.port, u.path.as_str()), ("https", "example.com", None, "/a/c"));
        assert_eq!(u.to_string(), "https://example.com/a/c?x=1#top");
        assert_eq!(p("http://a.test:8080").to_string(), "http://a.test:8080/");
        assert!(Url::parse("ftp://x").is_none() && Url::parse("javascript:alert(1)").is_none());
        assert_eq!(p("https://bank.com@evil.test/").host, "evil.test", "user-info must not masquerade as the host");
        assert_eq!(p("about:blank").to_string(), "kash://blank");
        assert_eq!(p("kash://action/toggle/trackers").path, "/toggle/trackers");
    }
    #[test] fn joins() {
        let b = p("https://a.test/dir/page.html?q=1");
        assert_eq!(b.join("other.html").unwrap().to_string(), "https://a.test/dir/other.html");
        assert_eq!(b.join("../x/y").unwrap().to_string(), "https://a.test/x/y");
        assert_eq!(b.join("/root").unwrap().to_string(), "https://a.test/root");
        assert_eq!(b.join("//cdn.test/a.js").unwrap().to_string(), "https://cdn.test/a.js");
        assert_eq!(b.join("?z=2").unwrap().to_string(), "https://a.test/dir/page.html?z=2");
        assert_eq!(b.join("#sec").unwrap().to_string(), "https://a.test/dir/page.html?q=1#sec");
        assert_eq!(b.join("https://b.test").unwrap().host, "b.test");
        assert!(b.join("javascript:void(0)").is_none());
    }
    #[test] fn coding() {
        assert_eq!(percent_encode("rust os & more/é", true), "rust+os+%26+more%2F%C3%A9");
        assert_eq!(percent_decode("rust+os+%26+more%2F%C3%A9"), "rust os & more/é");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
        let q = parse_query("a=1&b=x%20y&c");
        assert_eq!(q[1], (String::from("b"), String::from("x y")));
        assert_eq!(build_query(&q), "a=1&b=x+y&c=");
    }
    #[test] fn strips_trackers() {
        let mut u = p("https://shop.test/p?id=7&utm_source=x&fbclid=abc&color=red&gclid=1");
        assert_eq!(strip_tracking(&mut u), 3);
        assert_eq!(u.to_string(), "https://shop.test/p?id=7&color=red");
        let mut v = p("https://shop.test/p?utm_medium=a");
        strip_tracking(&mut v);
        assert_eq!(v.query, None);
        let mut k = p("kash://history?utm_x=1");
        assert_eq!(strip_tracking(&mut k), 0);
    }
    #[test] fn omnibox() {
        assert_eq!(classify("example.com"), Intent::Go(String::from("https://example.com")));
        assert_eq!(classify("example.com/a b"), Intent::Search(String::from("example.com/a b")));
        assert_eq!(classify("rust async book"), Intent::Search(String::from("rust async book")));
        assert_eq!(classify("localhost:8080/x"), Intent::Go(String::from("http://localhost:8080/x")));
        assert_eq!(classify("192.168.1.1"), Intent::Go(String::from("http://192.168.1.1")));
        assert_eq!(classify("http://a.test"), Intent::Go(String::from("http://a.test")));
        assert_eq!(classify("kash://settings"), Intent::Go(String::from("kash://settings")));
        assert_eq!(classify("what is a mutex"), Intent::Search(String::from("what is a mutex")));
        assert_eq!(classify("rust"), Intent::Search(String::from("rust")));
        assert_eq!(classify("v1.2"), Intent::Search(String::from("v1.2")), "version numbers are not hosts");
        assert_eq!(classify(""), Intent::Go(String::from("kash://start")));
    }
    #[test] fn domains() {
        assert!(host_in("a.doubleclick.net", "doubleclick.net") && host_in("doubleclick.net", "doubleclick.net"));
        assert!(!host_in("notdoubleclick.net", "doubleclick.net"));
        assert_eq!(site_of("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(site_of("a.b.example.com"), "example.com");
    }
}
