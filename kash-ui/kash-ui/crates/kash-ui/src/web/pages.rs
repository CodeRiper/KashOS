//! The browser's own pages (`kash://start`, `history`, `bookmarks`, `downloads`, `settings`, `about`, `sensors`) and its
//! error / interstitial pages. They are ordinary HTML run through the same parser and layout as any website, so they
//! work offline, and their buttons are links to `kash://action/…` which the browser handles itself.
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use super::net::CookiePolicy;
use super::store::{DlState, WebState, ENGINES};
use super::url::{percent_decode, percent_encode, Url};

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() { match c { '&' => o.push_str("&amp;"), '<' => o.push_str("&lt;"), '>' => o.push_str("&gt;"), '"' => o.push_str("&quot;"), c => o.push(c) } }
    o
}

pub struct PageCtx { pub now: i64, pub net_name: String, pub online: bool, pub private: bool, /** camera, microphone, location, motion */ pub killed: [bool; 4], pub sensor_busy: Option<&'static str> }

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Toggle(String), Cookies(u8), Engine(usize), CustomEngine(String), ClearHistory, ClearDownloads, ClearBookmarks,
    RemoveBookmark(String), AllowHttp(String), Proceed(String), Retry(String), Sensor(String), Search(String),
}

/// `kash://action/<verb>[/<arg>]?…` and `kash://search?q=…` → what the person asked for.
pub fn parse_action(u: &Url) -> Option<Action> {
    if u.scheme != "kash" { return None; }
    let q = |k: &str| u.query_pairs().into_iter().find(|(n, _)| n == k).map(|(_, v)| v).unwrap_or_default();
    if u.host == "search" { return Some(Action::Search(q("q"))); }
    if u.host != "action" { return None; }
    let parts: Vec<&str> = u.path.trim_matches('/').split('/').collect();
    Some(match parts.as_slice() {
        ["toggle", k] => Action::Toggle(String::from(*k)),
        ["cookies", n] => Action::Cookies(n.parse().ok()?),
        ["engine", n] => Action::Engine(n.parse().ok()?),
        ["custom-engine"] => Action::CustomEngine(q("t")),
        ["clear", "history"] => Action::ClearHistory, ["clear", "downloads"] => Action::ClearDownloads, ["clear", "bookmarks"] => Action::ClearBookmarks,
        ["unbookmark"] => Action::RemoveBookmark(q("u")),
        ["http"] => Action::AllowHttp(q("u")), ["proceed"] => Action::Proceed(q("u")), ["retry"] => Action::Retry(q("u")),
        ["sensor", k] => Action::Sensor(String::from(*k)),
        _ => return None,
    })
}

fn act(path: &str) -> String { format!("kash://action/{}", path) }
fn act_u(path: &str, u: &str) -> String { format!("kash://action/{}?u={}", path, percent_encode(u, false)) }
fn on_off(b: bool) -> &'static str { if b { "On" } else { "Off" } }

/// Local day number, hour and minute — the same fixed UTC+5:30 the shell clock uses (`menubar::civil(.., 330)`).
fn day_time(t: i64) -> (i64, i64, i64) { let l = t + 330 * 60; let d = l.div_euclid(86_400); let s = l.rem_euclid(86_400); (d, s / 3600, (s % 3600) / 60) }
fn day_label(d: i64, today: i64) -> String { match today - d { 0 => String::from("Today"), 1 => String::from("Yesterday"), n if n > 1 => format!("{} days ago", n), _ => String::from("Later") } }

fn host_of(url: &str) -> String { Url::parse(url).map(|u| u.host).unwrap_or_default() }

/// Build an internal page. Returns (title, html). Unknown hosts give a "not found" page.
pub fn internal(u: &Url, web: &WebState, cx: &PageCtx) -> (String, String) {
    let q = |k: &str| u.query_pairs().into_iter().find(|(n, _)| n == k).map(|(_, v)| v).unwrap_or_default();
    match u.host.as_str() {
        "blank" => (String::from("New Tab"), String::new()),
        "start" | "newtab" | "home" => (String::from("New Tab"), start(web, cx)),
        "history" => (String::from("History"), history(web, cx, &q("q"))),
        "bookmarks" => (String::from("Bookmarks"), bookmarks(web)),
        "downloads" => (String::from("Downloads"), downloads(web)),
        "settings" => (String::from("Browser settings"), settings(web)),
        "about" => (String::from("About Kash Browser"), about(web, cx)),
        "sensors" => (String::from("Sensor test page"), sensors(cx)),
        _ => (String::from("Page not found"), format!("<h1>Page not found</h1><p><code>{}</code> is not a Kash Browser page.</p><p><a href=\"kash://start\">Go to the start page</a></p>", esc(&u.to_string()))),
    }
}

fn start(web: &WebState, cx: &PageCtx) -> String {
    let s = &web.set;
    let mut h = String::from("<h1>Kash Browser</h1>");
    if cx.private {
        h.push_str("<p><b>Private tab.</b> Nothing from this tab is saved to history, and closing it forgets the page. The network backend is asked to keep no cookies for it.</p>");
    } else {
        h.push_str(&format!("<p>Search with {} or type an address.</p>", esc(s.engine_name())));
    }
    h.push_str("<form action=\"kash://search\" method=\"get\"><p><input name=\"q\" size=\"44\" placeholder=\"Search or enter address\"> <input type=\"submit\" value=\"Search\"></p></form>");
    if !cx.online { h.push_str("<p><b>Offline.</b> No network backend is connected, so web pages can’t load — but history, bookmarks, settings and everything on kash:// pages still work.</p>"); }
    h.push_str("<h3>Bookmarks</h3>");
    if web.bookmarks.is_empty() { h.push_str("<p><small>Nothing bookmarked yet. Press Ctrl+D on a page.</small></p>"); }
    else { h.push_str("<ul>"); for b in web.bookmarks.iter().take(8) { h.push_str(&format!("<li><a href=\"{}\">{}</a> <small>{}</small></li>", esc(&b.url), esc(&b.title), esc(&host_of(&b.url)))); } h.push_str("</ul>"); if web.bookmarks.len() > 8 { h.push_str("<p><a href=\"kash://bookmarks\">All bookmarks…</a></p>"); } }
    if !cx.private && s.save_history {
        h.push_str("<h3>Recently visited</h3>");
        if web.history.is_empty() { h.push_str("<p><small>No history yet.</small></p>"); }
        else { h.push_str("<ul>"); for e in web.history.iter().rev().take(6) { h.push_str(&format!("<li><a href=\"{}\">{}</a> <small>{}</small></li>", esc(&e.url), esc(&e.title), esc(&host_of(&e.url)))); } h.push_str("</ul>"); }
    }
    h.push_str("<h3>Privacy at a glance</h3><table>");
    let row = |h: &mut String, k: &str, v: String| h.push_str(&format!("<tr><td>{}</td><td><b>{}</b></td></tr>", k, v));
    row(&mut h, "HTTPS-only", String::from(on_off(s.https_only)));
    row(&mut h, "Tracking parameters removed", format!("{} this session", web.stripped));
    row(&mut h, "Known trackers", String::from(if s.block_trackers { "blocked" } else { "allowed" }));
    row(&mut h, "Cookies", String::from(match s.cookies { CookiePolicy::Allow => "allowed", CookiePolicy::BlockThirdParty => "third-party blocked", CookiePolicy::BlockAll => "all blocked" }));
    row(&mut h, "JavaScript", String::from("not supported"));
    h.push_str("</table><p><a href=\"kash://settings\">Browser settings</a> · <a href=\"kash://history\">History</a> · <a href=\"kash://downloads\">Downloads</a> · <a href=\"kash://about\">About</a></p>");
    h
}

fn history(web: &WebState, cx: &PageCtx, q: &str) -> String {
    let mut h = String::from("<h1>History</h1><form action=\"kash://history\" method=\"get\"><p><input name=\"q\" size=\"34\" placeholder=\"Search history\" value=\"");
    h.push_str(&esc(q)); h.push_str("\"> <input type=\"submit\" value=\"Search\"></p></form>");
    if !web.set.save_history { h.push_str("<p><b>History is turned off.</b> <a href=\"kash://action/toggle/history\">Turn it on</a></p>"); }
    let ql = q.to_ascii_lowercase();
    let list: Vec<&super::store::HistEntry> = web.history.iter().rev().filter(|e| ql.is_empty() || e.title.to_ascii_lowercase().contains(&ql) || e.url.to_ascii_lowercase().contains(&ql)).take(250).collect();
    if list.is_empty() { h.push_str(if q.is_empty() { "<p><small>Nothing here yet.</small></p>" } else { "<p><small>No matches.</small></p>" }); }
    else {
        let (today, _, _) = day_time(cx.now);
        let mut last = i64::MIN;
        for e in list {
            let (d, hh, mm) = day_time(e.t);
            if d != last { h.push_str(&format!("<h3>{}</h3>", day_label(d, today))); last = d; }
            h.push_str(&format!("<p>{:02}:{:02} &nbsp; <a href=\"{}\">{}</a> <small>{}</small></p>", hh, mm, esc(&e.url), esc(&e.title), esc(&host_of(&e.url))));
        }
    }
    h.push_str("<hr><p><a href=\"kash://action/clear/history\">Clear all history</a></p>");
    h
}

fn bookmarks(web: &WebState) -> String {
    let mut h = String::from("<h1>Bookmarks</h1>");
    if web.bookmarks.is_empty() { h.push_str("<p><small>Nothing bookmarked yet. Press Ctrl+D (or ☆ in the address bar) on any page.</small></p>"); }
    for b in &web.bookmarks { h.push_str(&format!("<p><a href=\"{}\">{}</a> <small>{}</small> &nbsp; <a href=\"{}\"><small>Remove</small></a></p>", esc(&b.url), esc(&b.title), esc(&host_of(&b.url)), esc(&act_u("unbookmark", &b.url)))); }
    h
}

fn downloads(web: &WebState) -> String {
    let mut h = String::from("<h1>Downloads</h1>");
    if web.downloads.is_empty() { h.push_str("<p><small>No downloads. Files the browser can’t show (archives, binaries, PDFs…) are saved here instead.</small></p>"); }
    for d in web.downloads.iter().rev() {
        let size = if d.size >= 1 << 20 { format!("{:.1} MB", d.size as f32 / 1048576.0) } else if d.size >= 1024 { format!("{} KB", d.size / 1024) } else { format!("{} B", d.size) };
        let st = match &d.state { DlState::Saved(p) => format!("saved to <code>{}</code>", esc(p)), DlState::Failed(e) => format!("<b>failed</b>: {}", esc(e)) };
        h.push_str(&format!("<p><b>{}</b> &nbsp; {}<br><small>{} · {}</small></p>", esc(&d.name), size, esc(&host_of(&d.url)), st));
    }
    h.push_str("<hr><p><a href=\"kash://action/clear/downloads\">Clear the list</a> <small>(files stay where they were saved)</small></p>");
    h
}

fn settings(web: &WebState) -> String {
    let s = &web.set;
    let mut h = String::from("<h1>Browser settings</h1><h3>Search engine</h3><ul>");
    for (i, (n, _)) in ENGINES.iter().enumerate() { if s.engine == i { h.push_str(&format!("<li><b>● {}</b> <small>(current)</small></li>", n)); } else { h.push_str(&format!("<li><a href=\"{}\">○ {}</a></li>", act(&format!("engine/{}", i)), n)); } }
    h.push_str(&format!("<li>{}</li></ul>", if s.engine >= ENGINES.len() { format!("<b>● Custom</b> <small>{}</small>", esc(&s.custom_engine)) } else { String::from("○ Custom — enter a URL below") }));
    h.push_str(&format!("<form action=\"kash://action/custom-engine\" method=\"get\"><p>Custom search URL <input name=\"t\" size=\"40\" placeholder=\"https://search.example/?q=%s\" value=\"{}\"> <input type=\"submit\" value=\"Use\"></p></form><p><small>Put %s where the search words go. Prefer engines that work without JavaScript.</small></p>", esc(&s.custom_engine)));
    h.push_str("<h3>Privacy and security</h3><table>");
    let row = |h: &mut String, what: &str, why: &str, key: &str, on: bool| h.push_str(&format!("<tr><td><b>{}</b><br><small>{}</small></td><td><a href=\"{}\">{}</a></td></tr>", what, why, act(&format!("toggle/{}", key)), on_off(on)));
    row(&mut h, "HTTPS-only", "Upgrade http:// to https://. If a site has no secure version you get a warning page instead of a silent downgrade.", "https", s.https_only);
    row(&mut h, "Remove tracking parameters", "Strips utm_*, fbclid, gclid and similar from links before they are opened.", "strip", s.strip_params);
    row(&mut h, "Block known trackers", "Refuses to open addresses on the built-in ad / analytics list (you can still choose to continue).", "trackers", s.block_trackers);
    row(&mut h, "Send Referer", "Tell the next site which page you came from. Off is safer.", "referrer", s.send_referrer);
    row(&mut h, "Send Global Privacy Control", "Sends Sec-GPC: 1 — a legal opt-out signal some sites honour.", "gpc", s.gpc);
    row(&mut h, "Save history", "Remember the pages you visit (never for private tabs).", "history", s.save_history);
    h.push_str("</table>");
    h.push_str("<h3>Cookies</h3><p>");
    for (i, n) in ["Allow all", "Block third-party", "Block all"].iter().enumerate() {
        let cur = matches!((i, s.cookies), (0, CookiePolicy::Allow) | (1, CookiePolicy::BlockThirdParty) | (2, CookiePolicy::BlockAll));
        if cur { h.push_str(&format!("<b>● {}</b> &nbsp; ", n)); } else { h.push_str(&format!("<a href=\"{}\">○ {}</a> &nbsp; ", act(&format!("cookies/{}", i)), n)); }
    }
    h.push_str("</p><p><small>The browser passes this policy to the network backend with every request; the backend owns the cookie jar.</small></p>");
    h.push_str("<h3>JavaScript</h3><p><b>Not supported.</b> Pages are shown as documents: text, links, lists, tables, forms. Sites that need JavaScript to show content will look empty — that is also what makes this browser small and hard to fingerprint.</p>");
    h.push_str("<h3>Your data</h3><p><a href=\"kash://action/clear/history\">Clear history</a> · <a href=\"kash://action/clear/downloads\">Clear download list</a> · <a href=\"kash://action/clear/bookmarks\">Remove all bookmarks</a></p>");
    h
}

fn about(web: &WebState, cx: &PageCtx) -> String {
    format!("<h1>About Kash Browser</h1><p>A small browser for KashOS, drawn by the same Rust software renderer as the rest of the desktop.</p>\
<table><tr><td>Network backend</td><td><b>{}</b> ({})</td></tr><tr><td>Search engine</td><td><b>{}</b></td></tr><tr><td>History / bookmarks</td><td><b>{} / {}</b></td></tr></table>\
<h3>What works</h3><ul><li>Tabs, private tabs, back / forward, reload, stop, zoom</li><li>Address bar that searches, with suggestions from bookmarks and history</li><li>Find in page, bookmarks, history, downloads</li><li>Headings, paragraphs, lists, quotes, code, tables, links, simple forms (GET and POST)</li><li>HTTPS-only mode, tracking-parameter removal, tracker list, no referrer, Global Privacy Control, cookie policy handed to the backend</li><li>Camera / microphone / location / motion requests go through the permission prompts and the Sensor Kill Switches</li></ul>\
<h3>What it does not do</h3><ul><li><b>JavaScript</b> — never runs. Pages that need it show little or nothing.</li><li><b>CSS</b> — not applied; layout is the browser’s own.</li><li><b>Images</b> — shown as labelled placeholders, not decoded.</li><li>Video, audio, canvas, WebGL, WebRTC, extensions, PDF viewing, text selection.</li></ul>\
<p><a href=\"kash://settings\">Settings</a> · <a href=\"kash://sensors\">Sensor test page</a></p>", esc(&cx.net_name), if cx.online { "online" } else { "offline" }, esc(web.set.engine_name()), web.history.len(), web.bookmarks.len())
}

fn sensors(cx: &PageCtx) -> String {
    let names = ["camera", "microphone", "location", "motion"];
    let labels = ["Camera", "Microphone", "Location", "Motion sensors"];
    let mut h = String::from("<h1>Sensor test page</h1><p>Web pages can’t use your sensors here (no JavaScript), but this page lets you check the whole chain: the permission prompt, the indicator in the menu bar, and the <b>Block all sensors</b> kill switch. No data is captured — the kernel owns the devices.</p><table>");
    for i in 0..4 {
        let st = if cx.killed[i] { String::from("<b>blocked by a kill switch</b>") } else if cx.sensor_busy == Some(names[i]) { String::from("<b>in use</b> — <a href=\"kash://action/sensor/stop\">stop</a>") } else { format!("<a href=\"kash://action/sensor/{}\">Use {}</a>", names[i], labels[i].to_ascii_lowercase()) };
        h.push_str(&format!("<tr><td><b>{}</b></td><td>{}</td></tr>", labels[i], st));
    }
    h.push_str("</table><p><small>Turn kill switches on with Ctrl+Alt+S, from Control Center, or in Settings → Sensors &amp; Hardware.</small></p>");
    h
}

// ───────── error and interstitial pages ─────────

pub fn error_page(title: &str, detail: &str, url: &str, extra: &str) -> String {
    format!("<h1>{}</h1><p>{}</p><p><small>{}</small></p>{}<p><a href=\"{}\">Try again</a> · <a href=\"kash://start\">Start page</a></p>", esc(title), esc(detail), esc(url), extra, esc(&act_u("retry", url)))
}
pub fn insecure_page(url: &str, why: &str) -> String {
    let http = url.replacen("https://", "http://", 1);
    format!("<h1>This site doesn’t offer a secure connection</h1><p><b>{}</b> could not be reached over HTTPS ({}). HTTPS-only mode stopped the page from loading over plain HTTP.</p><p>Anyone on the network could read or change what you send and receive on an insecure connection. Don’t enter passwords or personal information.</p><p><a href=\"{}\">Continue to the insecure site</a> · <a href=\"kash://start\">Go back to safety</a></p>", esc(&host_of(url)), esc(why), esc(&act_u("http", &http)))
}
pub fn tracker_page(url: &str) -> String {
    format!("<h1>Blocked: known tracker</h1><p><b>{}</b> is on the built-in advertising / tracking list, so the page was not opened.</p><p><a href=\"{}\">Open it anyway</a> · <a href=\"kash://settings\">Settings</a></p>", esc(&host_of(url)), esc(&act_u("proceed", url)))
}
pub fn refused_page(scheme: &str) -> String {
    format!("<h1>Can’t open this kind of link</h1><p><code>{}:</code> links are not supported. Kash Browser opens web pages (http, https) and its own kash:// pages only; it has no JavaScript, no local-file access and no mail or phone handlers.</p><p><a href=\"kash://start\">Start page</a></p>", esc(scheme))
}
pub fn non_html_page(name: &str, ctype: &str, size: usize, body_text: Option<&str>) -> String {
    let mut h = format!("<h1>{}</h1><p><small>{} · {} bytes</small></p>", esc(name), esc(ctype), size);
    if let Some(t) = body_text { h.push_str("<pre>"); h.push_str(&esc(t)); h.push_str("</pre>"); }
    h
}
pub fn percent(s: &str) -> String { percent_decode(s) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::html::{parse, plain_text};
    fn cx() -> PageCtx { PageCtx { now: 1_791_786_000, net_name: String::from("demo"), online: true, private: false, killed: [false; 4], sensor_busy: None } }
    fn text(h: &str) -> String { let d = parse(h, &Url::parse("kash://start").unwrap()); let mut s = String::new(); plain_text(&d.blocks, &mut s, 1 << 20); s }
    #[test] fn actions_parse() {
        let p = |s: &str| parse_action(&Url::parse(s).unwrap());
        assert_eq!(p("kash://action/toggle/https"), Some(Action::Toggle(String::from("https"))));
        assert_eq!(p("kash://action/cookies/2"), Some(Action::Cookies(2)));
        assert_eq!(p("kash://action/engine/3"), Some(Action::Engine(3)));
        assert_eq!(p("kash://action/custom-engine?t=https%3A%2F%2Fs.test%2F%3Fq%3D%25s"), Some(Action::CustomEngine(String::from("https://s.test/?q=%s"))));
        assert_eq!(p("kash://action/http?u=http%3A%2F%2Fa.test%2F"), Some(Action::AllowHttp(String::from("http://a.test/"))));
        assert_eq!(p("kash://search?q=rust+book"), Some(Action::Search(String::from("rust book"))));
        assert_eq!(p("kash://action/clear/history"), Some(Action::ClearHistory));
        assert_eq!(p("kash://action/bogus"), None); assert_eq!(p("kash://history"), None); assert_eq!(p("https://action/toggle/x"), None);
    }
    #[test] fn pages_render_and_escape() {
        let mut w = WebState::default();
        w.add_bookmark("<script>alert(1)</script> & co", "https://a.test/?x=1&y=<2>");
        w.visit(1_791_786_000 - 100, "https://b.test/", "Beta");
        w.visit(1_791_786_000 - 90_000, "https://c.test/", "Gamma");
        for host in ["start", "history", "bookmarks", "downloads", "settings", "about", "sensors", "nope"] {
            let (title, html) = internal(&Url::parse(&format!("kash://{}", host)).unwrap(), &w, &cx());
            assert!(!title.is_empty());
            assert!(!html.contains("<script>"), "{}: markup in data must be escaped", host);
        }
        let (_, h) = internal(&Url::parse("kash://history").unwrap(), &w, &cx());
        let t = text(&h); assert!(t.contains("Today") && t.contains("Yesterday") && t.contains("Beta") && t.contains("Gamma"), "{}", t);
        let (_, h) = internal(&Url::parse("kash://history?q=gam").unwrap(), &w, &cx());
        let t = text(&h); assert!(t.contains("Gamma") && !t.contains("Beta"), "{}", t);
        let (_, b) = internal(&Url::parse("kash://bookmarks").unwrap(), &w, &cx());
        assert!(text(&b).contains("<script>alert(1)</script> & co"), "text survives escaping");
        let d = parse(&b, &Url::parse("kash://bookmarks").unwrap());
        assert!(d.links.iter().any(|l| l.starts_with("kash://action/unbookmark?u=")));
    }
    #[test] fn settings_links_cover_every_toggle() {
        let w = WebState::default();
        let (_, h) = internal(&Url::parse("kash://settings").unwrap(), &w, &cx());
        let d = parse(&h, &Url::parse("kash://settings").unwrap());
        for k in ["https", "strip", "trackers", "referrer", "gpc", "history"] { assert!(d.links.iter().any(|l| l == &format!("kash://action/toggle/{}", k)), "{}", k); }
        for n in 1..5 { assert!(d.links.iter().any(|l| l == &format!("kash://action/engine/{}", n))); }
        assert!(d.links.iter().any(|l| l == "kash://action/cookies/0") && d.links.iter().any(|l| l == "kash://action/cookies/2"));
        assert_eq!(d.forms.len(), 1); assert_eq!(d.forms[0].action, "kash://action/custom-engine");
    }
    #[test] fn private_start_page_says_so() {
        let w = WebState::default(); let mut c = cx(); c.private = true;
        let (_, h) = internal(&Url::parse("kash://start").unwrap(), &w, &c);
        assert!(text(&h).contains("Private tab") && !text(&h).contains("Recently visited"));
    }
    #[test] fn sensor_page_reflects_kill_switches() {
        let w = WebState::default(); let mut c = cx(); c.killed = [true, false, false, true];
        let (_, h) = internal(&Url::parse("kash://sensors").unwrap(), &w, &c);
        let d = parse(&h, &Url::parse("kash://sensors").unwrap());
        assert!(!d.links.iter().any(|l| l.ends_with("sensor/camera")) && d.links.iter().any(|l| l.ends_with("sensor/microphone")));
    }
}
