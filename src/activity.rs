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
    /// Sites by DNS queries and HTTPS connections (grouped by domain).
    pub sites: Vec<Site>,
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
    /// Seconds connected (finished sessions).
    pub connected: u64,
    pub rx: u64,
    pub tx: u64,
    pub last_connect: Option<u64>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Site {
    pub site: String,
    pub hits: u64,
    pub last: u64,
    /// A few host names seen under this domain.
    pub hosts: Vec<String>,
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

fn top<T>(mut v: Vec<T>, key: impl Fn(&T) -> (u64, u64)) -> Vec<T> {
    v.sort_by_key(|a| std::cmp::Reverse(key(a)));
    v.truncate(TOP);
    v
}

/// Sum up the VPN journal events of one client (any order).
pub fn summarize<'a>(events: impl IntoIterator<Item = &'a Value>) -> Summary {
    let mut out = Summary::default();
    let mut sites: HashMap<String, Site> = HashMap::new();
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
                let site = sites.entry(site_of(&host)).or_insert_with(|| Site {
                    site: site_of(&host),
                    hits: 0,
                    last: 0,
                    hosts: Vec::new(),
                });
                site.hits += n;
                site.last = site.last.max(t);
                if site.hosts.len() < 5 && !site.hosts.contains(&host) && host != site.site {
                    site.hosts.push(host);
                }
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
    out.sites = top(sites.into_values().collect(), |s| (s.hits, s.last));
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
