//! Activity of one VPN client over a period, summed up from the VPN journal:
//! most visited sites, services, destinations, public IPs and sessions.

use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;

/// How many entries each top list keeps.
pub const TOP: usize = 10;

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Summary {
    pub sessions: Sessions,
    /// Sites (grouped by domain): the first ones by requests, by volume and
    /// by active time, so that each ranking can be shown.
    pub sites: Vec<Site>,
    /// Bytes per site were counted over this period.
    pub volume: bool,
    /// Services by port (HTTPS, SSH, RDP...).
    pub services: Vec<Service>,
    /// Destinations (address and port) the client opened most connections to.
    pub destinations: Vec<Destination>,
    /// Public addresses the client connected from.
    pub endpoints: Vec<Endpoint>,
    /// Connections opened per day (UTC day start, count), oldest first.
    pub per_day: Vec<(u64, u64)>,
}

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Sessions {
    pub count: u64,
    /// Seconds connected (finished sessions; the API adds the one in progress).
    pub connected: u64,
    pub rx: u64,
    pub tx: u64,
    pub last_connect: Option<u64>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Site {
    /// Domain, or the address of a destination without a known name.
    pub site: String,
    /// DNS queries and HTTPS connections.
    pub hits: u64,
    /// Bytes exchanged (both ways).
    pub bytes: u64,
    /// Minutes with real traffic (at least `ACTIVE_BYTES`).
    pub active: u64,
    /// Updates, push notifications, telemetry, certificate checks: what a
    /// device does on its own, not what its user does.
    pub background: bool,
    pub last: u64,
    /// A few host names seen under this domain.
    pub hosts: Vec<String>,
}

/// A minute counts as active for a site from this many bytes: keep-alives,
/// push notifications and telemetry stay below.
pub const ACTIVE_BYTES: u64 = 32 * 1024;

/// Host names (and their subdomains) of background services.
const BACKGROUND: &[&str] = &[
    // Apple: updates, push, certificates, telemetry, checks
    "push.apple.com",
    "mesu.apple.com",
    "swscan.apple.com",
    "swdist.apple.com",
    "swcdn.apple.com",
    "updates.cdn-apple.com",
    "gdmf.apple.com",
    "xp.apple.com",
    "gs.apple.com",
    "captive.apple.com",
    "time.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "valid.apple.com",
    "crl.apple.com",
    "metrics.apple.com",
    "configuration.apple.com",
    "iadsdk.apple.com",
    "init.itunes.apple.com",
    // Microsoft / Windows
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "data.microsoft.com",
    "telemetry.microsoft.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "wns.windows.com",
    "notify.windows.com",
    "smartscreen.microsoft.com",
    "smartscreen-prod.microsoft.com",
    // Google / Android
    "update.googleapis.com",
    "mtalk.google.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "firebaselogging-pa.googleapis.com",
    "app-measurement.com",
    "crashlytics.com",
    "google-analytics.com",
    "pki.goog",
    "android.clients.google.com",
    // Firefox
    "services.mozilla.com",
    "telemetry.mozilla.org",
    "aus5.mozilla.org",
    "detectportal.firefox.com",
    "content-signature-2.cdn.mozilla.net",
    // Certificates (revocation checks)
    "digicert.com",
    "lencr.org",
    "sectigo.com",
    "globalsign.com",
    "usertrust.com",
    "identrust.com",
    "comodoca.com",
    "entrust.net",
    // Telemetry and monitoring of applications
    "datadoghq.com",
    "sentry.io",
    "newrelic.com",
    "nr-data.net",
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "bugsnag.com",
];

/// The host is a background service of the device (see `BACKGROUND`).
pub fn background(host: &str) -> bool {
    BACKGROUND
        .iter()
        .any(|b| host == *b || host.strip_suffix(b).is_some_and(|rest| rest.ends_with('.')))
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Service {
    pub proto: String,
    pub port: u16,
    pub name: &'static str,
    pub hits: u64,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Destination {
    pub dst: String,
    pub proto: String,
    pub port: u16,
    pub hits: u64,
    /// Site name seen for this address (HTTPS), if any.
    pub name: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Endpoint {
    pub ip: String,
    pub sessions: u64,
    pub last: u64,
}

/// Multi-label public suffixes common enough to matter for grouping.
const SUFFIXES2: [&str; 24] = [
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "ne.jp", "com.br", "com.cn", "com.hk", "co.in", "co.za", "com.mx", "com.tr", "co.kr", "com.sg",
    "gouv.fr", "asso.fr", "com.ar", "com.tw",
];

/// The registrable domain of a host name: "www.youtube.com" and
/// "m.youtube.com" are both "youtube.com"; "bbc.co.uk" keeps three labels.
pub fn site_of(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host;
    }
    let last2 = labels[labels.len() - 2..].join(".");
    let keep = if SUFFIXES2.contains(&last2.as_str()) {
        3
    } else {
        2
    };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

/// Usual name of a service port.
pub fn service_name(proto: &str, port: u16) -> &'static str {
    match (proto, port) {
        ("tcp", 443) => "HTTPS",
        ("udp", 443) => "HTTPS (QUIC)",
        ("tcp", 80) | ("tcp", 8080) => "HTTP",
        (_, 53) => "DNS",
        ("tcp", 853) => "DNS over TLS",
        ("tcp", 22) => "SSH",
        ("tcp", 3389) | ("udp", 3389) => "RDP",
        ("tcp", 445) => "SMB",
        ("tcp", 25) | ("tcp", 465) | ("tcp", 587) => "SMTP",
        ("tcp", 993) | ("tcp", 143) => "IMAP",
        ("tcp", 995) | ("tcp", 110) => "POP3",
        ("udp", 123) => "NTP",
        ("tcp", 21) => "FTP",
        ("tcp", 389) | ("tcp", 636) => "LDAP",
        ("tcp", 3306) => "MySQL",
        ("tcp", 5432) => "PostgreSQL",
        ("tcp", 1433) => "SQL Server",
        ("tcp", 5900) => "VNC",
        ("udp", 51820) => "WireGuard",
        ("tcp", 8443) => "HTTPS (alt)",
        ("udp", 3478) | ("udp", 19302) => "STUN (calls)",
        ("icmp", _) => "Ping (ICMP)",
        _ => "",
    }
}

/// Host names never worth showing as a visited site.
fn ignored_host(host: &str) -> bool {
    host.ends_with(".arpa") || !host.contains('.') || host.ends_with(".local")
}

/// The site of a host name (or of an address without a name). Background
/// services stay apart from the rest of their domain: the updates of
/// apple.com are not a visit to apple.com.
fn site_entry<'m>(
    sites: &'m mut HashMap<(String, bool), Site>,
    host: &str,
    is_ip: bool,
) -> &'m mut Site {
    let (name, bg) = if is_ip {
        (host.to_string(), false)
    } else {
        (site_of(host), background(host))
    };
    let site = sites.entry((name.clone(), bg)).or_insert_with(|| Site {
        site: name,
        hits: 0,
        bytes: 0,
        active: 0,
        background: bg,
        last: 0,
        hosts: Vec::new(),
    });
    if !is_ip && site.hosts.len() < 5 && host != site.site && !site.hosts.iter().any(|h| h == host)
    {
        site.hosts.push(host.to_string());
    }
    site
}

/// The first sites of each ranking (requests, volume, active time), with and
/// without the background services, most requested first: the page sorts
/// them as asked.
fn rankings(all: Vec<Site>) -> Vec<Site> {
    type Rank = fn(&Site) -> (u64, u64);
    let ranks: [Rank; 3] = [
        |s| (s.hits, s.last),
        |s| (s.bytes, s.last),
        |s| (s.active, s.bytes),
    ];
    let mut keep = std::collections::HashSet::new();
    for rank in ranks {
        for skip_bg in [false, true] {
            let mut v: Vec<&Site> = all
                .iter()
                .filter(|s| !(skip_bg && s.background) && rank(s).0 > 0)
                .collect();
            v.sort_by_key(|s| std::cmp::Reverse(rank(s)));
            keep.extend(v.iter().take(TOP).map(|s| (s.site.clone(), s.background)));
        }
    }
    let mut out: Vec<Site> = all
        .into_iter()
        .filter(|s| keep.contains(&(s.site.clone(), s.background)))
        .collect();
    out.sort_by_key(|s| std::cmp::Reverse((s.hits, s.bytes, s.last)));
    out
}

fn top<T>(mut v: Vec<T>, key: impl Fn(&T) -> (u64, u64)) -> Vec<T> {
    v.sort_by_key(|a| std::cmp::Reverse(key(a)));
    v.truncate(TOP);
    v
}

/// Sum up the VPN journal events of one client (any order).
pub fn summarize<'a>(events: impl IntoIterator<Item = &'a Value>) -> Summary {
    let mut out = Summary::default();
    let mut sites: HashMap<(String, bool), Site> = HashMap::new();
    // Bytes per site and per minute, for the active time.
    let mut minutes: HashMap<(String, bool), HashMap<u64, u64>> = HashMap::new();
    let mut services: HashMap<(String, u16), u64> = HashMap::new();
    let mut dests: HashMap<(String, String, u16), u64> = HashMap::new();
    let mut endpoints: HashMap<String, (u64, u64)> = HashMap::new();
    let mut days: HashMap<u64, u64> = HashMap::new();
    let mut tls_names: HashMap<String, String> = HashMap::new();
    for e in events {
        let t = e["t"].as_u64().unwrap_or(0);
        let n = e["count"].as_u64().unwrap_or(1);
        let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
        let port = e["port"].as_u64().unwrap_or(0) as u16;
        match e["kind"].as_str().unwrap_or("") {
            "connect" => {
                out.sessions.count += 1;
                out.sessions.last_connect = out.sessions.last_connect.max(Some(t));
                if let Some(ip) = endpoint_ip(&s("endpoint")) {
                    let ep = endpoints.entry(ip).or_default();
                    ep.0 += 1;
                    ep.1 = ep.1.max(t);
                }
            }
            "roam" => {
                if let Some(ip) = endpoint_ip(&s("endpoint")) {
                    let ep = endpoints.entry(ip).or_default();
                    ep.0 += 1;
                    ep.1 = ep.1.max(t);
                }
            }
            "disconnect" => {
                out.sessions.connected += e["duration"].as_u64().unwrap_or(0);
                out.sessions.rx += e["rx"].as_u64().unwrap_or(0);
                out.sessions.tx += e["tx"].as_u64().unwrap_or(0);
            }
            kind @ ("dns" | "tls") => {
                // DNS names carry their query type: "github.com A".
                let name = s("name");
                let host = name.split(' ').next().unwrap_or("").to_string();
                if host.is_empty() || ignored_host(&host) {
                    continue;
                }
                if kind == "tls" {
                    tls_names.insert(s("dst"), host.clone());
                }
                let site = site_entry(&mut sites, &host, false);
                site.hits += n;
                site.last = site.last.max(t);
            }
            "usage" => {
                // Bytes exchanged with a destination during one minute.
                let bytes = e["rx"].as_u64().unwrap_or(0) + e["tx"].as_u64().unwrap_or(0);
                out.volume = true;
                let (host, is_ip) = match e["name"].as_str() {
                    Some(n) if !ignored_host(n) => (n.to_string(), false),
                    Some(_) => continue,
                    None => (s("dst"), true),
                };
                if host.is_empty() {
                    continue;
                }
                let site = site_entry(&mut sites, &host, is_ip);
                site.bytes += bytes;
                site.last = site.last.max(t);
                let key = (site.site.clone(), site.background);
                *minutes.entry(key).or_default().entry(t / 60).or_default() += bytes;
            }
            "flow" => {
                let proto = s("proto");
                *services.entry((proto.clone(), port)).or_default() += n;
                *dests.entry((s("dst"), proto, port)).or_default() += n;
                *days.entry(t - t % 86_400).or_default() += n;
            }
            _ => {}
        }
    }
    for (key, per_minute) in minutes {
        if let Some(site) = sites.get_mut(&key) {
            site.active = per_minute.values().filter(|b| **b >= ACTIVE_BYTES).count() as u64;
        }
    }
    out.sites = rankings(sites.into_values().collect());
    out.services = top(
        services
            .into_iter()
            .map(|((proto, port), hits)| Service {
                name: service_name(&proto, port),
                proto,
                port,
                hits,
            })
            .collect(),
        |s| (s.hits, 0),
    );
    out.destinations = top(
        dests
            .into_iter()
            .map(|((dst, proto, port), hits)| Destination {
                name: tls_names.get(&dst).cloned(),
                dst,
                proto,
                port,
                hits,
            })
            .collect(),
        |d| (d.hits, 0),
    );
    out.endpoints = top(
        endpoints
            .into_iter()
            .map(|(ip, (sessions, last))| Endpoint { ip, sessions, last })
            .collect(),
        |e| (e.sessions, e.last),
    );
    let mut per_day: Vec<(u64, u64)> = days.into_iter().collect();
    per_day.sort();
    out.per_day = per_day;
    out
}

/// "203.0.113.7:51544" or "[2001:db8::1]:51544" → the address alone.
fn endpoint_ip(endpoint: &str) -> Option<String> {
    if endpoint.is_empty() {
        return None;
    }
    let ip = match endpoint.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => endpoint
            .rsplit_once(':')
            .map(|(a, _)| a)
            .unwrap_or(endpoint),
    };
    Some(ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn domains_are_grouped() {
        assert_eq!(site_of("www.youtube.com"), "youtube.com");
        assert_eq!(
            site_of("rr3---sn-25ge7nsd.googlevideo.com."),
            "googlevideo.com"
        );
        assert_eq!(site_of("news.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(site_of("impots.gouv.fr"), "impots.gouv.fr");
        assert_eq!(site_of("www.impots.gouv.fr"), "impots.gouv.fr");
        assert_eq!(site_of("github.com"), "github.com");
        assert_eq!(service_name("tcp", 3389), "RDP");
        assert_eq!(service_name("tcp", 9999), "");
        assert_eq!(
            endpoint_ip("203.0.113.7:51544").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            endpoint_ip("[2001:db8::1]:5").as_deref(),
            Some("2001:db8::1")
        );
    }

    #[test]
    fn volume_and_active_time_rank_what_is_really_used() {
        let m = 60;
        let mut ev = vec![
            // An update service asked all the time, pushing a large download.
            json!({"t": 10, "kind": "dns", "name": "mesu.apple.com A", "count": 500}),
            json!({"t": 11, "kind": "usage", "name": "updates.cdn-apple.com", "rx": 1000, "tx": 3_000_000_000u64}),
            // A telemetry host: many requests, a few bytes.
            json!({"t": 12, "kind": "dns", "name": "browser-intake.datadoghq.com A", "count": 300}),
            // An address without a name.
            json!({"t": 13, "kind": "usage", "dst": "198.51.100.1", "rx": 10, "tx": 20}),
            // The visit to apple.com itself is not a background service.
            json!({"t": 14, "kind": "tls", "name": "www.apple.com", "dst": "17.0.0.1", "port": 443}),
        ];
        // Video watched 30 minutes; a chat open 40 minutes but light.
        for i in 0..30 {
            ev.push(json!({"t": 1000 + i * m, "kind": "usage", "name": "rr1.video.example", "rx": 5000, "tx": 20_000_000}));
        }
        for i in 0..40 {
            ev.push(json!({"t": 1000 + i * m, "kind": "usage", "name": "chat.example", "rx": 2000, "tx": 1000}));
        }
        ev.push(json!({"t": 5000, "kind": "dns", "name": "chat.example A", "count": 40}));
        let s = summarize(ev.iter());
        assert!(s.volume);
        let get = |name: &str, bg: bool| {
            s.sites
                .iter()
                .find(|x| x.site == name && x.background == bg)
                .unwrap()
        };
        let video = get("video.example", false);
        assert_eq!((video.active, video.bytes), (30, 30 * 20_005_000));
        let chat = get("chat.example", false);
        assert_eq!(chat.active, 0, "light traffic is not active time");
        assert_eq!(chat.hits, 40);
        let updates = get("cdn-apple.com", true);
        assert_eq!(updates.active, 1);
        assert_eq!(get("apple.com", true).hits, 500);
        assert_eq!(get("apple.com", false).hosts, ["www.apple.com"]);
        assert!(get("datadoghq.com", true).background);
        assert_eq!(get("198.51.100.1", false).bytes, 30);
        assert!(background("push.apple.com") && background("x.push.apple.com"));
        assert!(!background("www.apple.com") && !background("notpush.apple.com"));
    }

    #[test]
    fn activity_is_summed_up() {
        let day = 86_400;
        let ev = [
            json!({"t": day + 10, "kind": "connect", "endpoint": "203.0.113.7:5000"}),
            json!({"t": day + 20, "kind": "dns", "name": "www.youtube.com A", "count": 3}),
            json!({"t": day + 21, "kind": "dns", "name": "i.ytimg.com AAAA"}),
            json!({"t": day + 22, "kind": "tls", "name": "m.youtube.com", "dst": "142.250.1.1", "port": 443}),
            json!({"t": day + 23, "kind": "dns", "name": "4.3.2.1.in-addr.arpa PTR"}),
            json!({"t": day + 24, "kind": "dns", "name": "github.com A"}),
            json!({"t": day + 25, "kind": "flow", "proto": "tcp", "dst": "142.250.1.1", "port": 443, "count": 4}),
            json!({"t": 2 * day + 5, "kind": "flow", "proto": "tcp", "dst": "10.0.0.9", "port": 3389}),
            json!({"t": 2 * day + 9, "kind": "roam", "endpoint": "198.51.100.2:6000"}),
            json!({"t": 2 * day + 99, "kind": "disconnect", "duration": 3600, "rx": 10, "tx": 20}),
        ];
        let s = summarize(ev.iter());
        assert_eq!(s.sessions.count, 1);
        assert_eq!(
            (s.sessions.connected, s.sessions.rx, s.sessions.tx),
            (3600, 10, 20)
        );
        assert_eq!(s.sites[0].site, "youtube.com");
        assert_eq!(s.sites[0].hits, 4);
        assert_eq!(s.sites[0].hosts, ["www.youtube.com", "m.youtube.com"]);
        let names: Vec<&str> = s.sites.iter().map(|x| x.site.as_str()).collect();
        assert_eq!(names, ["youtube.com", "github.com", "ytimg.com"]);
        assert_eq!(s.services[0].name, "HTTPS");
        assert_eq!(s.services[0].hits, 4);
        assert_eq!(s.services[1].name, "RDP");
        assert_eq!(s.destinations[0].name.as_deref(), Some("m.youtube.com"));
        assert_eq!(s.endpoints.len(), 2);
        assert_eq!(s.per_day, [(day, 4), (2 * day, 1)]);
    }
}
