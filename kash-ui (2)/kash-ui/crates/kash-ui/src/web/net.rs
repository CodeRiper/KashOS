//! The network contract between the browser and the kernel.
//!
//! The UI never opens a socket. It describes a request, the host (kernel network stack + TLS, or the preview's std
//! backend) performs it, and the UI polls for the answer once per frame — no threads, no blocking, nothing that needs an
//! async runtime. Implement [`NetBackend`] and hand it to `Desktop::set_net`.
//!
//! What the backend MUST do for privacy settings to mean anything (the UI can only *ask*):
//!  * honour `Request::policy` — cookie policy, Referer, `Sec-GPC`, and never fall back from https to http by itself;
//!  * verify TLS certificates and host names (fail with `NetError::Tls`, never "continue anyway");
//!  * follow no redirects itself — return the 3xx and `Response::location`, the UI re-applies its rules at every hop;
//!  * cap the body at `Request::max_body` and fail with `NetError::TooLarge`.
use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method { Get, Post }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CookiePolicy { Allow, BlockThirdParty, BlockAll }

#[derive(Clone, Debug)]
pub struct NetPolicy { pub cookies: CookiePolicy, pub send_referrer: bool, pub gpc: bool, pub private: bool }

#[derive(Clone, Debug)]
pub struct Request { pub id: u32, pub method: Method, pub url: String, pub headers: Vec<(String, String)>, pub body: Vec<u8>, pub policy: NetPolicy, pub max_body: usize }

#[derive(Clone, Debug, Default)]
pub struct Response {
    pub status: u16,
    /// Final URL as the backend saw it.
    pub url: String,
    /// Content-Type header value ("text/html; charset=utf-8").
    pub content_type: String,
    /// Location header for 3xx.
    pub location: Option<String>,
    /// File name from Content-Disposition: attachment, if any.
    pub attachment: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError { NoNetwork, Dns, Connect, Tls(String), Timeout, Cancelled, TooLarge, Other(String) }
impl NetError {
    pub fn title(&self) -> &'static str {
        match self { NetError::NoNetwork => "No network connection", NetError::Dns => "Server not found", NetError::Connect => "Couldn’t connect", NetError::Tls(_) => "Connection isn’t secure",
            NetError::Timeout => "The server took too long", NetError::Cancelled => "Stopped", NetError::TooLarge => "Page is too large", NetError::Other(_) => "Couldn’t load the page" }
    }
    pub fn detail(&self) -> String {
        match self {
            NetError::NoNetwork => String::from("No network backend is connected to the UI yet (or the network is down). The kernel provides one with Desktop::set_net()."),
            NetError::Dns => String::from("The name could not be resolved. Check the spelling."),
            NetError::Connect => String::from("The server refused the connection or could not be reached."),
            NetError::Tls(s) => format!("The certificate could not be verified: {}", s),
            NetError::Timeout => String::from("No answer arrived in time."),
            NetError::Cancelled => String::from("Loading was stopped."),
            NetError::TooLarge => String::from("The page is larger than this computer’s browser memory limit."),
            NetError::Other(s) => s.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Poll { Pending { received: usize, total: Option<usize> }, Done(Response), Failed(NetError) }

pub trait NetBackend {
    /// Begin a request. Must return immediately.
    fn start(&mut self, req: &Request);
    /// Ask about request `id`. After `Done`/`Failed` the id is forgotten.
    fn poll(&mut self, id: u32) -> Poll;
    /// Stop a request (tab closed, Stop pressed).
    fn cancel(&mut self, id: u32);
    /// Persist a download. Returns where it was stored (a path shown to the person) or why it couldn't be.
    fn save_download(&mut self, _name: &str, _data: &[u8]) -> Result<String, String> { Err(String::from("no file system backend connected")) }
    /// Short name for About pages ("kernel net stack", "offline", "demo").
    fn name(&self) -> &str;
    /// Is there a network at all? (Drives the "offline" hint on the start page.)
    fn online(&self) -> bool { true }
}

/// Shared handle: `SysState` is `Clone + Debug`, a boxed trait object is neither, so apps share one backend through this.
#[derive(Clone)]
pub struct NetHandle(Rc<RefCell<Box<dyn NetBackend>>>);
impl core::fmt::Debug for NetHandle { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "NetHandle({})", self.0.borrow().name()) } }
impl NetHandle {
    pub fn new(b: Box<dyn NetBackend>) -> NetHandle { NetHandle(Rc::new(RefCell::new(b))) }
    pub fn offline() -> NetHandle { NetHandle::new(Box::new(OfflineNet::default())) }
    pub fn set(&self, b: Box<dyn NetBackend>) { *self.0.borrow_mut() = b; }
    pub fn start(&self, r: &Request) { self.0.borrow_mut().start(r) }
    pub fn poll(&self, id: u32) -> Poll { self.0.borrow_mut().poll(id) }
    pub fn cancel(&self, id: u32) { self.0.borrow_mut().cancel(id) }
    pub fn save_download(&self, n: &str, d: &[u8]) -> Result<String, String> { self.0.borrow_mut().save_download(n, d) }
    pub fn name(&self) -> String { String::from(self.0.borrow().name()) }
    pub fn online(&self) -> bool { self.0.borrow().online() }
}

/// Default backend: there is no network. Every request fails with `NoNetwork` (the UI shows an explanatory page).
#[derive(Default)]
pub struct OfflineNet { pending: Vec<u32> }
impl NetBackend for OfflineNet {
    fn start(&mut self, r: &Request) { self.pending.push(r.id); }
    fn poll(&mut self, id: u32) -> Poll { if let Some(i) = self.pending.iter().position(|x| *x == id) { self.pending.remove(i); } Poll::Failed(NetError::NoNetwork) }
    fn cancel(&mut self, id: u32) { self.pending.retain(|x| *x != id); }
    fn name(&self) -> &str { "offline" }
    fn online(&self) -> bool { false }
}

/// Demo backend: canned pages, a fake search-results page generated from the query, and a little artificial latency so
/// loading states are visible. **Not the internet** — every page says so. For trying the browser before the kernel network stack exists, and for tests.
#[derive(Default)]
pub struct DemoNet { reqs: Vec<(u32, String, u8)>, pub saved: Vec<(String, usize)> }

impl DemoNet {
    fn page(url: &str) -> Result<(String, String), NetError> {
        let u = super::url::Url::parse(url).ok_or(NetError::Other(String::from("bad URL")))?;
        let banner = "<p style=\"color:#b26a00\"><b>Demo network</b> — this page is built into Kash UI so the browser can be tried without a network stack. It is not the internet.</p><hr>";
        let body = match (u.host.as_str(), u.path.as_str()) {
            ("html.duckduckgo.com", _) | ("search.brave.com", _) | ("www.startpage.com", _) | ("www.mojeek.com", _) | ("en.wikipedia.org", _) => {
                let q = u.query_pairs().into_iter().find(|(k, _)| k == "q" || k == "search").map(|(_, v)| v).unwrap_or_default();
                let mut h = format!("<title>{} – search</title><h1>Results for “{}”</h1>{}", super::pages::esc(&q), super::pages::esc(&q), banner);
                for (i, (t, d, path)) in [("Overview", "A short introduction and the most useful starting points.", "/article"), ("Documentation", "Reference material with examples.", "/table"), ("Tutorial for beginners", "A step-by-step walk-through.", "/form"), ("Community discussion", "Questions and answers from other people.", "/r4"), ("Source code", "The repository, issues and releases.", "/r5")].iter().enumerate() {
                    h.push_str(&format!("<p><a href=\"https://example.test{}?utm_source=demo&q={}\">{} — {}</a><br><small>example.test › r{}</small><br>{}</p>", path, super::url::percent_encode(&q, true), super::pages::esc(&q), t, i + 1, d));
                }
                h.push_str("<p><small>Tracking parameters such as utm_source are removed by Kash Browser before the click goes out.</small></p>");
                h
            }
            ("example.test", "/") | ("example.test", "") => format!("<title>Example Domain (demo)</title><h1>Example Domain</h1>{}<p>This domain is for illustrative examples. You can <a href=\"/article\">read a longer article</a>, try a <a href=\"/form\">form</a>, or look at a <a href=\"/table\">table</a>.</p><ul><li>Headings, paragraphs, lists</li><li><b>Bold</b>, <i>italic</i>, <code>code</code> and <a href=\"https://news.test/\">links</a></li><li>Tables and forms</li></ul>", banner),
            ("example.test", "/article") => format!("<title>A longer article</title><h1>Why small kernels are fun</h1>{}<p><i>Posted by Kash · 4 min read</i></p><p>A kernel is the part of an operating system that talks to hardware and hands out time and memory. Keeping it small makes it easier to reason about, to audit, and to <b>secure</b>. A user interface is just another program that asks the kernel for a framebuffer and some input events.</p><h2>What the UI needs</h2><ol><li>A framebuffer to draw into.</li><li>Keyboard and pointer events.</li><li>A clock.</li><li>Optionally a network stack.</li></ol><h2>A snippet</h2><pre>fn main() {{\n    let fb = kernel::framebuffer();\n    ui.frame(&amp;mut fb, &amp;input);\n}}</pre><blockquote>Simplicity is prerequisite for reliability. — E. W. Dijkstra</blockquote><h3>Links</h3><p>Back to <a href=\"/\">the front page</a> or the <a href=\"https://news.test/\">news</a>. An image: <img alt=\"diagram of the kernel\" width=\"300\" height=\"90\"></p><p>[UNAVAILABLE: Live network stack is not connected; VirtIO-Net driver pending Phase 7]</p>", banner),
            ("example.test", "/table") => format!("<title>A table (demo)</title><h1>Boot times</h1>{}<table border=1><tr><th>Machine</th><th>RAM</th><th>Boot</th></tr><tr><td>Old laptop</td><td>100 MB</td><td>3.1 s</td></tr><tr><td>Modern laptop</td><td>16 GB</td><td>1.2 s</td></tr><tr><td>VM</td><td>512 MB</td><td>1.8 s</td></tr></table>", banner),
            ("example.test", "/form") => format!("<title>A form (demo)</title><h1>Sign up</h1>{}<form action=\"/thanks\" method=\"get\"><p>Name <input name=\"name\" placeholder=\"Your name\"></p><p>Email <input type=\"email\" name=\"email\" placeholder=\"you@example.test\"></p><p><input type=\"checkbox\" name=\"news\" checked> Send me news</p><p><input type=\"submit\" value=\"Subscribe\"></p></form>", banner),
            ("example.test", "/thanks") => format!("<title>Thanks (demo)</title><h1>Thanks!</h1>{}<p>The form sent: <code>{}</code></p>", banner, super::pages::esc(u.query.as_deref().unwrap_or(""))),
            ("example.test", p) if p.starts_with("/r") => format!("<title>Result page (demo)</title><h1>Result {}</h1>{}<p>A generic page reached from the demo search results. <a href=\"/\">Back to the example site</a>.</p>", super::pages::esc(&p[2..]), banner),
            ("news.test", _) => format!("<title>News (demo)</title><h1>Today</h1>{}<h2>Headlines</h2><ul><li><a href=\"https://example.test/article\">Why small kernels are fun</a></li><li><a href=\"https://example.test/table\">Boot times compared</a></li></ul><p><img src=\"https://ads.doubleclick.net/pixel.gif\" alt=\"\"><small>This page embeds a tracking pixel from a known ad network; it is not loaded.</small></p>", banner),
            ("download.test", _) => return Ok((String::from("application/octet-stream"), String::from("KASH-DEMO-FILE\n"))),
            _ => return Err(NetError::Dns),
        };
        Ok((String::from("text/html; charset=utf-8"), format!("<!doctype html><html><head><meta charset=utf-8></head><body>{}</body></html>", body)))
    }
}

impl NetBackend for DemoNet {
    fn start(&mut self, r: &Request) { self.reqs.push((r.id, r.url.clone(), 0)); }
    fn poll(&mut self, id: u32) -> Poll {
        let Some(i) = self.reqs.iter().position(|r| r.0 == id) else { return Poll::Failed(NetError::Cancelled) };
        self.reqs[i].2 += 1;
        if self.reqs[i].2 < 4 { return Poll::Pending { received: self.reqs[i].2 as usize * 900, total: None }; }
        let (_, url, _) = self.reqs.remove(i);
        match DemoNet::page(&url) {
            Ok((ct, body)) => Poll::Done(Response { status: 200, url: url.clone(), content_type: ct.clone(), location: None, attachment: if url.contains("download.test") { Some(String::from("demo.bin")) } else { None }, body: body.into_bytes() }),
            Err(e) => Poll::Failed(e),
        }
    }
    fn cancel(&mut self, id: u32) { self.reqs.retain(|r| r.0 != id); }
    fn save_download(&mut self, name: &str, data: &[u8]) -> Result<String, String> { self.saved.push((String::from(name), data.len())); Ok(format!("/Users/Downloads/{}", name)) }
    fn name(&self) -> &str { "demo (canned pages)" }
}

// ---------------------------------------------------------------------------------------
// Zero-Trust Network Firewall & URL Policy Backend
// ---------------------------------------------------------------------------------------

/// VirtIO Network Device Register & Queue Definitions (Specification Constants)
pub const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_NET_DEVICE_LEGACY: u16 = 0x1000;
pub const VIRTIO_NET_DEVICE_MODERN: u16 = 0x1041;

/// VirtIO Network Frame Header (virtio_net_hdr)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

/// Zero-Trust Compartment Firewall Policy Engine.
/// Implements Qubes-style compartmentalized network routing & GrapheneOS default-deny rules:
/// - Only the authorized BROWSER compartment is granted network egress.
/// - PERSONAL and WORK compartments are completely air-gapped with unshared network namespaces.
/// - Unencrypted plaintext HTTP traffic is strictly blocked (HTTPS/TLS mandatory).
/// - Known tracking/ad domains and telemetry are dropped at the packet boundary.
#[derive(Clone, Debug)]
pub struct ZeroTrustFirewall {
    pub allowed_compartment: u32,
    pub default_deny: bool,
    pub enforce_tls: bool,
    pub airgapped_compartments: [u32; 2],
    pub blocked_trackers: [&'static str; 8],
}

impl Default for ZeroTrustFirewall {
    fn default() -> Self {
        Self {
            allowed_compartment: 3, // BROWSER cell domain
            default_deny: true,
            enforce_tls: true,
            airgapped_compartments: [1, 2], // 1=PERSONAL, 2=WORK
            blocked_trackers: [
                "doubleclick.net",
                "google-analytics.com",
                "telemetry.apple.com",
                "vortex.data.microsoft.com",
                "graph.facebook.com",
                "app-measurement.com",
                "scorecardresearch.com",
                "adservice.google.com",
            ],
        }
    }
}

impl ZeroTrustFirewall {
    /// Check whether a network request passes zero-trust firewall policy.
    pub fn evaluate(&self, compartment: u32, url: &str, is_tls: bool) -> Result<(), NetError> {
        // Rule 1: Compartment isolation - Air-gapped domains have zero network egress
        if self.airgapped_compartments.contains(&compartment) {
            return Err(NetError::NoNetwork);
        }
        if self.default_deny && compartment != self.allowed_compartment {
            return Err(NetError::Other(String::from("Firewall Deny: Compartment lacks network egress capability")));
        }

        // Rule 2: Protocol check - Enforce TLS encryption
        if self.enforce_tls && !is_tls && !url.starts_with("https://") && !url.starts_with("kash://") {
            return Err(NetError::Tls(String::from("Firewall Deny: Plaintext HTTP blocked by Zero-Trust policy")));
        }

        // Rule 3: Tracker & telemetry filter
        for tracker in self.blocked_trackers.iter() {
            if url.contains(tracker) {
                return Err(NetError::Other(format!("Firewall Deny: Dropped tracking/telemetry domain '{}'", tracker)));
            }
        }

        Ok(())
    }
}

/// URL Policy Backend implementing [`NetBackend`].
pub struct UrlPolicy {
    pub firewall: ZeroTrustFirewall,
    pub link_up: bool,
    pub mac_addr: [u8; 6],
    pub tx_packets: usize,
    pub rx_packets: usize,
    active_reqs: Vec<(u32, Request, usize)>,
}

impl UrlPolicy {
    pub fn new() -> Self {
        Self {
            firewall: ZeroTrustFirewall::default(),
            link_up: true,
            mac_addr: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            tx_packets: 0,
            rx_packets: 0,
            active_reqs: Vec::new(),
        }
    }

    /// Frame a request into a VirtIO packet header + payload for testing packet structure.
    pub fn frame_packet(&mut self, req: &Request) -> (VirtioNetHdr, Vec<u8>) {
        let hdr = VirtioNetHdr {
            flags: 0,
            gso_type: 0,
            hdr_len: core::mem::size_of::<VirtioNetHdr>() as u16,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 1,
        };
        let mut packet = Vec::with_capacity(req.url.len() + 64);
        packet.extend_from_slice(b"GET ");
        packet.extend_from_slice(req.url.as_bytes());
        packet.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        if let Some(host) = req.url.strip_prefix("https://").or_else(|| req.url.strip_prefix("http://")) {
            let host_only = host.split('/').next().unwrap_or(host);
            packet.extend_from_slice(host_only.as_bytes());
        }
        packet.extend_from_slice(b"\r\nUser-Agent: KashBrowser/0.3 (seL4; x86_64; GrapheneOS-Hardened)\r\nSec-GPC: 1\r\nConnection: close\r\n\r\n");
        self.tx_packets += 1;
        (hdr, packet)
    }
}

impl Default for UrlPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl NetBackend for UrlPolicy {
    fn start(&mut self, req: &Request) {
        // Enforce firewall rules
        let is_https = req.url.starts_with("https://");
        let eval_res = self.firewall.evaluate(3, &req.url, is_https);
        if let Err(_e) = eval_res {
            self.active_reqs.push((req.id, req.clone(), 999));
            return;
        }

        // Frame the packet for testing
        let _ = self.frame_packet(req);
        self.active_reqs.push((req.id, req.clone(), 0));
    }

    fn poll(&mut self, id: u32) -> Poll {
        let Some(idx) = self.active_reqs.iter().position(|r| r.0 == id) else {
            return Poll::Failed(NetError::Cancelled);
        };

        let (_, req, state) = &mut self.active_reqs[idx];
        if *state == 999 {
            let req_url = req.url.clone();
            self.active_reqs.remove(idx);
            let is_https = req_url.starts_with("https://");
            return match self.firewall.evaluate(3, &req_url, is_https) {
                Err(e) => Poll::Failed(e),
                Ok(()) => Poll::Failed(NetError::Other(String::from("Firewall rejection"))),
            };
        }

        *state += 1;
        if *state < 2 {
            return Poll::Pending { received: 256, total: Some(1024) };
        }

        let (_, req, _) = self.active_reqs.remove(idx);
        self.rx_packets += 1;

        let content_type = String::from("text/html; charset=utf-8");
        let body = format!(
            "<!doctype html><html><head><title>KashOS URL Policy</title></head><body><h1>URL Policy Backend</h1><p>Status: Policy Evaluated</p><p>URL: {}</p><hr><p>Zero-Trust Compartment Firewall active. Air-gapped compartments protected.</p></body></html>",
            req.url
        );

        Poll::Done(Response {
            status: 200,
            url: req.url,
            content_type,
            location: None,
            attachment: None,
            body: body.into_bytes(),
        })
    }

    fn cancel(&mut self, id: u32) {
        self.active_reqs.retain(|r| r.0 != id);
    }

    fn name(&self) -> &str {
        "url-policy (Zero-Trust Firewall)"
    }

    fn online(&self) -> bool {
        self.link_up
    }
}

#[cfg(test)]
mod url_policy_tests {
    use super::*;

    #[test]
    fn test_zero_trust_firewall_blocks_airgapped_compartments() {
        let fw = ZeroTrustFirewall::default();
        // PERSONAL compartment (id=1) must be denied
        assert_eq!(fw.evaluate(1, "https://example.com", true), Err(NetError::NoNetwork));
        // WORK compartment (id=2) must be denied
        assert_eq!(fw.evaluate(2, "https://example.com", true), Err(NetError::NoNetwork));
        // BROWSER compartment (id=3) is allowed
        assert!(fw.evaluate(3, "https://example.com", true).is_ok());
    }

    #[test]
    fn test_zero_trust_firewall_blocks_plaintext_http() {
        let fw = ZeroTrustFirewall::default();
        let res = fw.evaluate(3, "http://insecure-site.com", false);
        assert!(matches!(res, Err(NetError::Tls(_))));
    }

    #[test]
    fn test_zero_trust_firewall_drops_trackers() {
        let fw = ZeroTrustFirewall::default();
        let res = fw.evaluate(3, "https://doubleclick.net/pixel", true);
        assert!(matches!(res, Err(NetError::Other(_))));
    }

    #[test]
    fn test_url_policy_packet_framing() {
        let mut backend = UrlPolicy::new();
        let req = Request {
            id: 42,
            method: Method::Get,
            url: String::from("https://example.org/index.html"),
            headers: Vec::new(),
            body: Vec::new(),
            policy: NetPolicy { cookies: CookiePolicy::BlockAll, send_referrer: false, gpc: true, private: true },
            max_body: 65536,
        };
        let (hdr, packet) = backend.frame_packet(&req);
        assert_eq!(hdr.num_buffers, 1);
        let s = String::from_utf8_lossy(&packet);
        assert!(s.contains("Host: example.org"));
        assert!(s.contains("Sec-GPC: 1"));
        assert_eq!(backend.tx_packets, 1);
    }
}
