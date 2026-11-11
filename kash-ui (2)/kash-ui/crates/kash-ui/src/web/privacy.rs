//! A small built-in list of well-known advertising / analytics / tracking hosts, used to flag (and, in settings, refuse
//! to navigate to) them and to report what a page references. It is a tiny static list — not a full filter-list engine.
use super::url::host_in;

pub const TRACKERS: [&str; 56] = [
    "doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com", "googletagservices.com", "googleadservices.com", "adservice.google.com", "2mdn.net",
    "connect.facebook.net", "facebook.net", "fbcdn-analytics.com", "pixel.facebook.com", "scorecardresearch.com", "quantserve.com", "quantcount.com", "hotjar.com", "mixpanel.com", "segment.io", "segment.com", "amplitude.com",
    "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "adnxs.com", "rubiconproject.com", "pubmatic.com", "openx.net", "advertising.com", "moatads.com", "chartbeat.com", "chartbeat.net",
    "ads-twitter.com", "analytics.twitter.com", "bat.bing.com", "clarity.ms", "mc.yandex.ru", "analytics.tiktok.com", "sc-static.net", "ct.pinterest.com", "px.ads.linkedin.com", "adsrvr.org", "bluekai.com", "demdex.net",
    "krxd.net", "everesttech.net", "mathtag.com", "casalemedia.com", "hs-analytics.net", "fullstory.com", "mouseflow.com", "crazyegg.com", "optimizely.com", "newrelic-never.invalid", "adform.net", "smartadserver.com",
];

pub fn is_tracker(host: &str) -> bool { TRACKERS.iter().any(|d| host_in(host, d)) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn matches_subdomains_only() {
        assert!(is_tracker("stats.g.doubleclick.net") && is_tracker("www.google-analytics.com") && is_tracker("connect.facebook.net"));
        assert!(!is_tracker("facebook.com") && !is_tracker("example.com") && !is_tracker("mydoubleclick.net"));
    }
}
