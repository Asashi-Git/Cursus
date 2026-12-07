//! Host configuration: WireGuard interface, IP forwarding and firewall.
//!
//! Default is **routed mode**: client traffic is forwarded with its own VPN
//! source address (10.0.0.x), never masqueraded, so upstream firewalls
//! (pfSense, ...) can filter per client. The upstream router only needs a
//! static route `vpn_cidr -> <server LAN IP>`.
//!
//! Only standard tools are used (`ip`, `wg`, `nft` or `iptables`), which keeps
//! Cursus portable across distributions.

use crate::state::{FirewallBackend, Net, Settings, State};
use crate::wg;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

pub const RUNTIME_DIR: &str = "/run/cursus";
const SYSCTL_FILE: &str = "/etc/sysctl.d/99-cursus.conf";

/// Runs host commands, or only records them in dry-run mode (tests, demo).
pub struct Sys {
    pub dry_run: bool,
    pub log: Mutex<Vec<String>>,
}

impl Sys {
    pub fn new(dry_run: bool) -> Self {
        Sys {
            dry_run,
            log: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, line: String) {
        if let Ok(mut l) = self.log.lock() {
            l.push(line);
        }
    }

    /// Run a command that changes the system. Skipped in dry-run mode.
    pub fn run(&self, prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
        self.record(format!("{prog} {}", args.join(" ")));
        if self.dry_run {
            return Ok(String::new());
        }
        exec(prog, args, stdin)
    }

    /// Run a read-only command. Executed even in dry-run when available.
    pub fn query(&self, prog: &str, args: &[&str]) -> Result<String> {
        if self.dry_run && !has_cmd(prog) {
            bail!("{prog} not available");
        }
        exec(prog, args, None)
    }

    fn ok(&self, prog: &str, args: &[&str]) -> bool {
        if self.dry_run {
            return false;
        }
        exec(prog, args, None).is_ok()
    }

    fn write_file(&self, path: &str, content: &str, private: bool) -> Result<()> {
        self.record(format!("write {path}"));
        if self.dry_run {
            return Ok(());
        }
        if let Some(dir) = Path::new(path).parent() {
            std::fs::create_dir_all(dir)?;
        }
        if private {
            crate::state::write_private(Path::new(path), content)
        } else {
            std::fs::write(path, content).with_context(|| format!("cannot write {path}"))
        }
    }
}

fn exec(prog: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd
        .spawn()
        .with_context(|| format!("cannot run `{prog}` (is it installed?)"))?;
    if let Some(input) = stdin {
        if let Some(mut si) = child.stdin.take() {
            si.write_all(input.as_bytes())?;
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "`{prog} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn has_cmd(prog: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    let extra = ["/usr/sbin", "/sbin", "/usr/local/sbin"];
    std::env::split_paths(&path)
        .chain(extra.iter().map(Into::into))
        .any(|d| d.join(prog).is_file())
}

// --- Network detection -------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetInfo {
    pub wan_interface: String,
    pub lan_ip: String,
    pub lan_ip6: String,
}

/// Parse `ip -4 route get 1.1.1.1` → (dev, src).
pub fn parse_route_get(out: &str) -> (Option<String>, Option<String>) {
    let toks: Vec<&str> = out.split_whitespace().collect();
    let after = |key: &str| {
        toks.iter()
            .position(|t| *t == key)
            .and_then(|i| toks.get(i + 1))
            .map(|s| s.to_string())
    };
    (after("dev"), after("src"))
}

/// Services queried, in order, to learn the public IP (like `curl ifconfig.me`).
const PUBLIC_IP_SERVICES: [&str; 3] = [
    "https://ifconfig.me/ip",
    "https://api.ipify.org",
    "https://icanhazip.com",
];

/// Public IP address of this network, as seen from the Internet.
pub fn detect_public_ip() -> Option<String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(4))
        .user_agent(concat!("cursus/", env!("CARGO_PKG_VERSION")))
        .build();
    PUBLIC_IP_SERVICES.iter().find_map(|url| {
        let body = agent.get(url).call().ok()?.into_string().ok()?;
        parse_public_ip(&body)
    })
}

/// Accept only a bare IP address (a service may answer with HTML or errors).
pub fn parse_public_ip(body: &str) -> Option<String> {
    let ip: std::net::IpAddr = body.trim().parse().ok()?;
    let private = match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    };
    (!private).then(|| ip.to_string())
}

pub fn detect_net(sys: &Sys, settings: &Settings) -> NetInfo {
    let (dev, src) = sys
        .query("ip", &["-4", "route", "get", "1.1.1.1"])
        .map(|o| parse_route_get(&o))
        .unwrap_or((None, None));
    let wan = if settings.wan_interface.is_empty() {
        dev.unwrap_or_default()
    } else {
        settings.wan_interface.clone()
    };
    let lan_ip6 = sys
        .query("ip", &["-6", "route", "get", "2001:4860:4860::8888"])
        .ok()
        .and_then(|o| parse_route_get(&o).1)
        .unwrap_or_default();
    NetInfo {
        wan_interface: wan,
        lan_ip: src.unwrap_or_default(),
        lan_ip6,
    }
}

// --- Firewall rendering (pure, unit-tested) ----------------------------------

pub fn resolve_backend(wanted: &FirewallBackend) -> FirewallBackend {
    match wanted {
        FirewallBackend::Auto => {
            // iptables first: ufw, docker and most legacy setups put their
            // FORWARD policy there; an accept in a separate nft table would not
            // override their drop.
            if has_cmd("iptables") {
                FirewallBackend::Iptables
            } else if has_cmd("nft") {
                FirewallBackend::Nftables
            } else {
                FirewallBackend::None
            }
        }
        other => other.clone(),
    }
}

/// Address family a rule applies to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Family {
    /// No address match: valid for both IPv4 and IPv6.
    #[default]
    Any,
    V4,
    V6,
}

/// One forwarding rule, rendered for nftables or iptables/ip6tables.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FwdRule {
    pub family: Family,
    pub iif: bool,
    pub oif: bool,
    pub saddr: Option<String>,
    pub daddr: Option<String>,
    pub established: bool,
    pub accept: bool,
}

/// Forwarding policy, first match wins:
/// 1. client isolation, 2. per-client restrictions, 3. clients may go out,
/// 4. replies come back, 5. LAN -> clients / site networks if allowed.
pub fn forward_rules(st: &Net) -> Vec<FwdRule> {
    let s = &st.settings;
    let vpn = s.vpn_cidr.trunc().to_string();
    let vpn6 = s.vpn_cidr6.trunc().to_string();
    let now = crate::state::now();
    let active: Vec<_> = st.peers.iter().filter(|p| p.active(now)).collect();
    let mut rules = Vec::new();
    if s.client_isolation {
        rules.push(FwdRule {
            family: Family::V4,
            iif: true,
            oif: true,
            daddr: Some(vpn.clone()),
            ..Default::default()
        });
        if s.ipv6 {
            rules.push(FwdRule {
                family: Family::V6,
                iif: true,
                oif: true,
                daddr: Some(vpn6.clone()),
                ..Default::default()
            });
        }
    }
    for p in active
        .iter()
        .filter(|p| p.restrict && p.mode == crate::state::TunnelMode::Split)
    {
        let src = format!("{}/32", p.ip);
        let mut allowed = vec![vpn.clone()];
        allowed.extend(p.split_networks.iter().map(|n| n.trunc().to_string()));
        for net in allowed {
            rules.push(FwdRule {
                family: Family::V4,
                iif: true,
                saddr: Some(src.clone()),
                daddr: Some(net),
                accept: true,
                ..Default::default()
            });
        }
        rules.push(FwdRule {
            family: Family::V4,
            iif: true,
            saddr: Some(src),
            ..Default::default()
        });
        if s.ipv6 {
            // Split networks are IPv4: over IPv6 only the tunnel is allowed.
            let src6 = format!("{}/128", s.ip6_for(p.ip));
            rules.push(FwdRule {
                family: Family::V6,
                iif: true,
                saddr: Some(src6.clone()),
                daddr: Some(vpn6.clone()),
                accept: true,
                ..Default::default()
            });
            rules.push(FwdRule {
                family: Family::V6,
                iif: true,
                saddr: Some(src6),
                ..Default::default()
            });
        }
    }
    rules.push(FwdRule {
        iif: true,
        accept: true,
        ..Default::default()
    });
    rules.push(FwdRule {
        oif: true,
        established: true,
        accept: true,
        ..Default::default()
    });
    if s.lan_to_clients {
        rules.push(FwdRule {
            oif: true,
            accept: true,
            ..Default::default()
        });
    } else {
        for net in active.iter().flat_map(|p| p.routed_networks.iter()) {
            rules.push(FwdRule {
                family: Family::V4,
                oif: true,
                daddr: Some(net.trunc().to_string()),
                accept: true,
                ..Default::default()
            });
        }
    }
    rules
}

fn nft_rule(r: &FwdRule, wg: &str) -> String {
    let mut parts = Vec::new();
    if r.iif {
        parts.push(format!("iifname \"{wg}\""));
    }
    if r.oif {
        parts.push(format!("oifname \"{wg}\""));
    }
    let ip = if r.family == Family::V6 { "ip6" } else { "ip" };
    if let Some(a) = &r.saddr {
        parts.push(format!("{ip} saddr {a}"));
    }
    if let Some(a) = &r.daddr {
        parts.push(format!("{ip} daddr {a}"));
    }
    if r.established {
        parts.push("ct state established,related".into());
    }
    parts.push(if r.accept { "accept" } else { "drop" }.into());
    parts.join(" ")
}

fn iptables_rule(r: &FwdRule, wg: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if r.iif {
        v.extend(["-i".into(), wg.into()]);
    }
    if r.oif {
        v.extend(["-o".into(), wg.into()]);
    }
    if let Some(a) = &r.saddr {
        v.extend(["-s".into(), a.clone()]);
    }
    if let Some(a) = &r.daddr {
        v.extend(["-d".into(), a.clone()]);
    }
    if r.established {
        v.extend([
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "RELATED,ESTABLISHED".into(),
        ]);
    }
    v.extend(["-j".into(), if r.accept { "ACCEPT" } else { "DROP" }.into()]);
    v
}

/// Firewall objects owned by one interface: iptables chains and nft table.
pub struct FwNames {
    pub input: String,
    pub output: String,
    pub forward: String,
    pub nat: String,
    pub nft_table: String,
}

pub fn fw_names(iface: &str) -> FwNames {
    FwNames {
        input: format!("CURSUS-IN-{iface}"),
        output: format!("CURSUS-OUT-{iface}"),
        forward: format!("CURSUS-FWD-{iface}"),
        nat: format!("CURSUS-NAT-{iface}"),
        nft_table: format!("cursus_{iface}"),
    }
}

/// Names used by Cursus <= 0.7 (one interface), removed when found.
const LEGACY_CHAINS: [(&str, &str, &str); 3] = [
    ("filter", "CURSUS-INPUT", "INPUT"),
    ("filter", "CURSUS-FORWARD", "FORWARD"),
    ("nat", "CURSUS-POSTROUTING", "POSTROUTING"),
];
const LEGACY_NFT_TABLE: &str = "cursus";

/// Copies for the VPN client journal (read by `capture`): DNS queries in
/// clear, the first data packets of HTTPS connections (site name), and the
/// first packet of every connection, and the DNS answers sent to the clients
/// (which name each address has, to name the bytes of each connection). Only
/// copies: packets are not changed.
/// (match, prefix, bytes copied)
fn log_matches() -> [(LogMatch, &'static str, u16); 4] {
    [
        (LogMatch::Dns, "dns", 512),
        (LogMatch::DnsAnswer, "dnsr", 1500),
        (LogMatch::TlsHello, "tls", 2048),
        (LogMatch::New, "new", 64),
    ]
}

#[derive(Clone, Copy)]
enum LogMatch {
    Dns,
    DnsAnswer,
    TlsHello,
    New,
}

fn nft_log_rule(m: LogMatch, prefix: &str, size: u16, wg: &str) -> String {
    let what = match m {
        LogMatch::Dns => "udp dport 53",
        LogMatch::DnsAnswer => "udp sport 53",
        // SYN, ACK, then the ClientHello (one or two segments).
        LogMatch::TlsHello => "tcp dport 443 ct original packets 3-6 meta length 80-65535",
        LogMatch::New => "ct state new",
    };
    // Answers go to the clients; everything else comes from them.
    let dir = match m {
        LogMatch::DnsAnswer => "oifname",
        _ => "iifname",
    };
    let g = crate::capture::NFLOG_GROUP;
    format!("{dir} \"{wg}\" {what} log prefix \"{prefix}\" group {g} snaplen {size}")
}

fn iptables_log_rule(m: LogMatch, prefix: &str, size: u16, wg: &str) -> Vec<String> {
    let what: &[&str] = match m {
        LogMatch::Dns => &["-p", "udp", "--dport", "53"],
        LogMatch::DnsAnswer => &["-p", "udp", "--sport", "53"],
        LogMatch::TlsHello => &[
            "-p",
            "tcp",
            "--dport",
            "443",
            "-m",
            "connbytes",
            "--connbytes",
            "3:6",
            "--connbytes-dir",
            "original",
            "--connbytes-mode",
            "packets",
            "-m",
            "length",
            "--length",
            "80:65535",
        ],
        LogMatch::New => &["-m", "conntrack", "--ctstate", "NEW"],
    };
    let dir = match m {
        LogMatch::DnsAnswer => "-o",
        _ => "-i",
    };
    let mut v: Vec<String> = [dir, wg].iter().map(|s| s.to_string()).collect();
    v.extend(what.iter().map(|s| s.to_string()));
    let g = crate::capture::NFLOG_GROUP.to_string();
    let size = size.to_string();
    v.extend(
        [
            "-j",
            "NFLOG",
            "--nflog-group",
            &g,
            "--nflog-prefix",
            prefix,
            "--nflog-size",
            &size,
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    v
}

pub fn nft_ruleset(st: &Net, wan: &str, log: bool) -> String {
    let s = &st.settings;
    let wg = &s.interface;
    let table = fw_names(wg).nft_table;
    let mut r = String::new();
    // Create-then-delete makes the reload atomic and idempotent.
    r.push_str(&format!("table inet {table}\ndelete table inet {table}\n"));
    r.push_str(&format!("table inet {table} {{\n"));
    r.push_str("  chain input {\n    type filter hook input priority filter - 5; policy accept;\n");
    if log {
        // DNS queries to a resolver running on this server.
        r.push_str(&format!(
            "    {}\n",
            nft_log_rule(LogMatch::Dns, "dns", 512, wg)
        ));
    }
    r.push_str(&format!("    udp dport {} accept\n  }}\n", s.listen_port));
    if log {
        // Answers of a resolver running on this server.
        r.push_str(&format!(
            "  chain output {{\n    type filter hook output priority filter - 5; policy accept;\n    {}\n  }}\n",
            nft_log_rule(LogMatch::DnsAnswer, "dnsr", 1500, wg)
        ));
    }
    r.push_str(
        "  chain forward {\n    type filter hook forward priority filter - 5; policy accept;\n",
    );
    if log {
        for (m, prefix, size) in log_matches() {
            r.push_str(&format!("    {}\n", nft_log_rule(m, prefix, size, wg)));
        }
    }
    for rule in forward_rules(st) {
        r.push_str(&format!("    {}\n", nft_rule(&rule, wg)));
    }
    r.push_str("  }\n");
    let nat6 = s.ipv6 && s.nat6;
    if s.nat || nat6 {
        r.push_str("  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n");
        let out = if wan.is_empty() {
            String::new()
        } else {
            format!("oifname \"{wan}\" ")
        };
        if s.nat {
            r.push_str(&format!(
                "    {out}ip saddr {} masquerade\n",
                s.vpn_cidr.trunc()
            ));
        }
        if nat6 {
            r.push_str(&format!(
                "    {out}ip6 saddr {} masquerade\n",
                s.vpn_cidr6.trunc()
            ));
        }
        r.push_str("  }\n");
    }
    r.push_str("}\n");
    r
}

pub const IPT4: &str = "iptables";
pub const IPT6: &str = "ip6tables";

/// (binary, table, chain, rule args) for the iptables backend: rules for
/// both families go to iptables and, with IPv6 on, to ip6tables.
pub type IptRule = (&'static str, &'static str, String, Vec<String>);

pub fn iptables_rules(st: &Net, wan: &str, log: bool) -> Vec<IptRule> {
    let s = &st.settings;
    let names = fw_names(&s.interface);
    let bins_for = |f: Family| -> Vec<&'static str> {
        match f {
            Family::V4 => vec![IPT4],
            Family::V6 => vec![IPT6],
            Family::Any if s.ipv6 => vec![IPT4, IPT6],
            Family::Any => vec![IPT4],
        }
    };
    let port = s.listen_port.to_string();
    let input: Vec<String> = ["-p", "udp", "--dport", &port, "-j", "ACCEPT"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut v: Vec<IptRule> = Vec::new();
    let wg = s.interface.as_str();
    if log {
        let dns = iptables_log_rule(LogMatch::Dns, "dns", 512, wg);
        let answers = iptables_log_rule(LogMatch::DnsAnswer, "dnsr", 1500, wg);
        for b in bins_for(Family::Any) {
            v.push((b, "filter", names.input.clone(), dns.clone()));
            v.push((b, "filter", names.output.clone(), answers.clone()));
        }
    }
    for b in bins_for(Family::Any) {
        v.push((b, "filter", names.input.clone(), input.clone()));
    }
    if log {
        for (m, prefix, size) in log_matches() {
            let args = iptables_log_rule(m, prefix, size, wg);
            for b in bins_for(Family::Any) {
                v.push((b, "filter", names.forward.clone(), args.clone()));
            }
        }
    }
    for rule in forward_rules(st) {
        let args = iptables_rule(&rule, &s.interface);
        for b in bins_for(rule.family) {
            v.push((b, "filter", names.forward.clone(), args.clone()));
        }
    }
    let masquerade = |src: String| {
        let mut rule = vec!["-s".to_string(), src];
        if !wan.is_empty() {
            rule.extend(["-o".to_string(), wan.to_string()]);
        }
        rule.extend(["-j".to_string(), "MASQUERADE".to_string()]);
        rule
    };
    if s.nat {
        v.push((
            IPT4,
            "nat",
            names.nat.clone(),
            masquerade(s.vpn_cidr.trunc().to_string()),
        ));
    }
    if s.ipv6 && s.nat6 {
        v.push((
            IPT6,
            "nat",
            names.nat.clone(),
            masquerade(s.vpn_cidr6.trunc().to_string()),
        ));
    }
    v
}

// --- Apply / teardown ---------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ApplyReport {
    pub backend: FirewallBackend,
    pub wan_interface: String,
    pub warnings: Vec<String>,
}

/// Configure forwarding, then every interface of the state.
pub fn apply(sys: &Sys, st: &State) -> Result<ApplyReport> {
    let mut warnings = Vec::new();
    let first = st
        .nets
        .first()
        .map(|n| n.settings.clone())
        .unwrap_or_default();
    let net = detect_net(sys, &first);

    // 1. IP forwarding (runtime + persistent), shared by all interfaces.
    sys.write_file("/proc/sys/net/ipv4/ip_forward", "1", false)
        .context("cannot enable IPv4 forwarding")?;
    let mut sysctl =
        String::from("# Managed by Cursus: route VPN client traffic\nnet.ipv4.ip_forward = 1\n");
    if st.nets.iter().any(|n| n.settings.ipv6) {
        let wan = &net.wan_interface;
        // With forwarding on, the kernel ignores router advertisements unless
        // accept_ra = 2: keep the host's own IPv6 default route (SLAAC).
        if !wan.is_empty() {
            let _ = sys.write_file(
                &format!("/proc/sys/net/ipv6/conf/{wan}/accept_ra"),
                "2",
                false,
            );
            if !wan.contains('.') {
                sysctl.push_str(&format!("net.ipv6.conf.{wan}.accept_ra = 2\n"));
            }
        }
        sys.write_file("/proc/sys/net/ipv6/conf/all/forwarding", "1", false)
            .context("cannot enable IPv6 forwarding (is IPv6 disabled on this host?)")?;
        sysctl.push_str("net.ipv6.conf.all.forwarding = 1\n");
    }
    if let Err(e) = sys.write_file(SYSCTL_FILE, &sysctl, false) {
        warnings.push(format!("forwarding not persisted: {e}"));
    }
    remove_legacy_firewall(sys);

    // 2. Interfaces set up earlier but gone from the state (renamed, or
    // removed on the primary of a high availability pair).
    remove_orphans(sys, st);

    // 3. Each interface.
    let mut backend = resolve_backend(&first.firewall);
    for n in &st.nets {
        if !n.enabled {
            // Stopped by the user: make sure nothing of it is left on the host.
            teardown_net(sys, n)?;
            continue;
        }
        let r = apply_net(sys, n, st.vpn_log.enabled)
            .with_context(|| format!("interface {}", n.name()))?;
        backend = r.backend;
        warnings.extend(r.warnings.into_iter().map(|w| format!("{}: {w}", n.name())));
    }
    Ok(ApplyReport {
        backend,
        wan_interface: net.wan_interface,
        warnings,
    })
}

/// Configure one WireGuard interface: link, keys and peers, addresses,
/// site routes and firewall.
pub fn apply_net(sys: &Sys, st: &Net, log: bool) -> Result<ApplyReport> {
    let s = &st.settings;
    let mut warnings = Vec::new();
    let net = detect_net(sys, s);
    let iface = s.interface.as_str();
    if !sys.ok("ip", &["link", "show", "dev", iface]) {
        sys.run(
            "ip",
            &["link", "add", "dev", iface, "type", "wireguard"],
            None,
        )
        .context("cannot create WireGuard interface (kernel module missing?)")?;
    }
    let conf_path = format!("{RUNTIME_DIR}/{iface}.conf");
    sys.write_file(&conf_path, &wg::render_server_conf(st), true)?;
    sys.run("wg", &["syncconf", iface, &conf_path], None)?;
    let addr = format!("{}/{}", s.server_ip(), s.vpn_cidr.prefix_len());
    sys.run("ip", &["-4", "address", "flush", "dev", iface], None)?;
    sys.run("ip", &["-4", "address", "add", &addr, "dev", iface], None)?;
    if s.ipv6 {
        let addr6 = format!("{}/{}", s.server_ip6(), s.vpn_cidr6.prefix_len());
        sys.run(
            "ip",
            &["-6", "address", "flush", "dev", iface, "scope", "global"],
            None,
        )?;
        sys.run(
            "ip",
            &["-6", "address", "add", &addr6, "dev", iface, "nodad"],
            None,
        )?;
    } else {
        // May fail on hosts without IPv6: nothing to remove then.
        let _ = sys.run(
            "ip",
            &["-6", "address", "flush", "dev", iface, "scope", "global"],
            None,
        );
    }
    let mtu = s.mtu.to_string();
    sys.run(
        "ip",
        &["link", "set", "dev", iface, "mtu", &mtu, "up"],
        None,
    )?;
    sync_site_routes(sys, st)?;

    let backend = resolve_backend(&s.firewall);
    match backend {
        FirewallBackend::Nftables => {
            sys.run(
                "nft",
                &["-f", "-"],
                Some(&nft_ruleset(st, &net.wan_interface, log)),
            )?;
        }
        FirewallBackend::Iptables => apply_iptables(sys, st, &net.wan_interface, log)?,
        FirewallBackend::None => {
            warnings.push("no firewall backend: forwarding rules not managed".into())
        }
        FirewallBackend::Auto => unreachable!(),
    }
    if firewalld_running(sys) {
        // Runtime only: re-applied at every start, nothing left behind.
        let port = format!("{}/udp", s.listen_port);
        let _ = sys.run(
            "firewall-cmd",
            &["--zone=trusted", "--add-interface", iface],
            None,
        );
        let _ = sys.run("firewall-cmd", &["--add-port", &port], None);
    }
    if (s.nat || (s.ipv6 && s.nat6)) && net.wan_interface.is_empty() {
        warnings.push("NAT enabled but no WAN interface detected".into());
    }
    if s.ipv6 && !s.nat6 {
        warnings.push(format!(
            "routed IPv6: route {} to this server on your router",
            s.vpn_cidr6.trunc()
        ));
    }
    Ok(ApplyReport {
        backend,
        wan_interface: net.wan_interface,
        warnings,
    })
}

/// Routes to the networks located behind clients (site-to-site). Cursus owns
/// the `proto static` routes of its interface: stale ones are removed.
fn sync_site_routes(sys: &Sys, st: &Net) -> Result<()> {
    let iface = st.settings.interface.as_str();
    let now = crate::state::now();
    let desired: Vec<String> = st
        .peers
        .iter()
        .filter(|p| p.active(now))
        .flat_map(|p| p.routed_networks.iter().map(|n| n.trunc().to_string()))
        .collect();
    for net in &desired {
        sys.run(
            "ip",
            &[
                "-4", "route", "replace", net, "dev", iface, "proto", "static",
            ],
            None,
        )?;
    }
    if let Ok(out) = sys.query(
        "ip",
        &["-4", "route", "show", "dev", iface, "proto", "static"],
    ) {
        for stale in out
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter(|n| !desired.iter().any(|d| d == n))
        {
            let _ = sys.run("ip", &["-4", "route", "del", stale, "dev", iface], None);
        }
    }
    Ok(())
}

fn hooks(iface: &str) -> [(&'static str, String, &'static str); 4] {
    let n = fw_names(iface);
    [
        ("filter", n.input, "INPUT"),
        ("filter", n.output, "OUTPUT"),
        ("filter", n.forward, "FORWARD"),
        ("nat", n.nat, "POSTROUTING"),
    ]
}

fn apply_iptables(sys: &Sys, st: &Net, wan: &str, log: bool) -> Result<()> {
    let iface = st.settings.interface.as_str();
    let mut bins = vec![IPT4];
    if st.settings.ipv6 {
        bins.push(IPT6);
    }
    for bin in &bins {
        for (table, chain, parent) in hooks(iface) {
            let chain = chain.as_str();
            let _ = sys.run(bin, &["-w", "-t", table, "-N", chain], None); // may exist
            sys.run(bin, &["-w", "-t", table, "-F", chain], None)
                .with_context(|| format!("{bin} is required for this configuration"))?;
            if !sys.ok(bin, &["-w", "-t", table, "-C", parent, "-j", chain]) {
                sys.run(
                    bin,
                    &["-w", "-t", table, "-I", parent, "1", "-j", chain],
                    None,
                )?;
            }
        }
    }
    if !st.settings.ipv6 {
        // IPv6 turned off: leave no rule of this interface in ip6tables.
        remove_iptables_chains(sys, IPT6, iface);
    }
    for (bin, table, chain, rule) in iptables_rules(st, wan, log) {
        let mut args = vec!["-w", "-t", table, "-A", chain.as_str()];
        args.extend(rule.iter().map(String::as_str));
        sys.run(bin, &args, None)?;
    }
    Ok(())
}

fn remove_chain(sys: &Sys, bin: &str, table: &str, chain: &str, parent: &str) {
    let _ = sys.run(bin, &["-w", "-t", table, "-D", parent, "-j", chain], None);
    let _ = sys.run(bin, &["-w", "-t", table, "-F", chain], None);
    let _ = sys.run(bin, &["-w", "-t", table, "-X", chain], None);
}

fn remove_iptables_chains(sys: &Sys, bin: &str, iface: &str) {
    if !has_cmd(bin) {
        return;
    }
    for (table, chain, parent) in hooks(iface) {
        remove_chain(sys, bin, table, &chain, parent);
    }
}

/// Firewall objects of Cursus <= 0.7 (single interface, fixed names).
fn remove_legacy_firewall(sys: &Sys) {
    for bin in [IPT4, IPT6] {
        if !has_cmd(bin) {
            continue;
        }
        for (table, chain, parent) in LEGACY_CHAINS {
            if sys.ok(bin, &["-w", "-t", table, "-S", chain]) {
                remove_chain(sys, bin, table, chain, parent);
            }
        }
    }
    if has_cmd("nft") && sys.ok("nft", &["list", "table", "inet", LEGACY_NFT_TABLE]) {
        let _ = sys.run("nft", &["delete", "table", "inet", LEGACY_NFT_TABLE], None);
    }
}

/// Names of the interfaces Cursus configured (one runtime file each in
/// /run/cursus) that the state no longer has. Interfaces created by other
/// tools have no such file and are never touched.
fn orphan_interfaces(runtime_files: &[String], st: &State) -> Vec<String> {
    runtime_files
        .iter()
        .filter_map(|f| f.strip_suffix(".conf"))
        .filter(|name| crate::state::validate_iface_name(name).is_ok())
        .filter(|name| st.net(name).is_none())
        .map(String::from)
        .collect()
}

fn remove_orphans(sys: &Sys, st: &State) {
    let files: Vec<String> = std::fs::read_dir(RUNTIME_DIR)
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let Some(template) = st.nets.first() else {
        return;
    };
    for name in orphan_interfaces(&files, st) {
        tracing::info!(iface = %name, "removing an interface that is no longer configured");
        let mut gone = template.clone();
        gone.settings.interface = name;
        let _ = teardown_net(sys, &gone);
    }
}

/// Host name of this server (shown on the dashboard).
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "?".into())
}

/// Space of the file system holding `path`, in bytes.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct DiskSpace {
    /// What can still be written (as `df` shows it in "Avail").
    pub free: u64,
    pub total: u64,
}

/// Below this, administrators are warned when they sign in.
pub const DISK_LOW: u64 = 5 << 30;

/// Free and total space of the file system of `path` (the nearest existing folder).
pub fn disk_space(path: &std::path::Path) -> Option<DiskSpace> {
    let dir = path.ancestors().find(|p| p.is_dir())?;
    disk_space_of(dir)
}

#[cfg(target_os = "linux")]
fn disk_space_of(dir: &std::path::Path) -> Option<DiskSpace> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `s` a writable statvfs.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let unit = s.f_frsize as u64;
    Some(DiskSpace {
        free: s.f_bavail as u64 * unit,
        total: s.f_blocks as u64 * unit,
    })
}

#[cfg(windows)]
fn disk_space_of(dir: &std::path::Path) -> Option<DiskSpace> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            free: *mut u64,
            total: *mut u64,
            all_free: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut free, mut total, mut all) = (0u64, 0u64, 0u64);
    // SAFETY: `wide` is NUL-terminated and the three outputs are writable u64s.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut all) } == 0 {
        return None;
    }
    Some(DiskSpace { free, total })
}

#[cfg(not(any(target_os = "linux", windows)))]
fn disk_space_of(_dir: &std::path::Path) -> Option<DiskSpace> {
    None
}

/// A network interface of that name exists on the host.
pub fn link_exists(sys: &Sys, name: &str) -> bool {
    sys.ok("ip", &["link", "show", "dev", name])
}

/// Remove one interface and its firewall rules.
pub fn teardown_net(sys: &Sys, st: &Net) -> Result<()> {
    let iface = st.settings.interface.as_str();
    let _ = sys.run("ip", &["link", "del", "dev", iface], None);
    if !sys.dry_run {
        let _ = std::fs::remove_file(format!("{RUNTIME_DIR}/{iface}.conf"));
    }
    match resolve_backend(&st.settings.firewall) {
        FirewallBackend::Nftables => {
            let table = fw_names(iface).nft_table;
            let _ = sys.run("nft", &["delete", "table", "inet", &table], None);
        }
        FirewallBackend::Iptables => {
            remove_iptables_chains(sys, IPT4, iface);
            remove_iptables_chains(sys, IPT6, iface);
        }
        _ => {}
    }
    if firewalld_running(sys) {
        let _ = sys.run(
            "firewall-cmd",
            &["--zone=trusted", "--remove-interface", iface],
            None,
        );
    }
    Ok(())
}

pub fn teardown(sys: &Sys, st: &State) -> Result<()> {
    for n in &st.nets {
        teardown_net(sys, n)?;
    }
    remove_legacy_firewall(sys);
    Ok(())
}

// --- High availability (keepalived / VRRP) --------------------------------------

const VRRP_NFT_TABLE: &str = "cursus_ha";

// --- Dependencies -------------------------------------------------------------

/// Package managers Cursus knows, by the binary that identifies them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgManager {
    Apt,
    Dnf,
    Yum,
    Pacman,
    Zypper,
    Apk,
    Xbps,
}

impl PkgManager {
    pub fn detect() -> Option<PkgManager> {
        [
            ("apt-get", PkgManager::Apt),
            ("dnf", PkgManager::Dnf),
            ("yum", PkgManager::Yum),
            ("pacman", PkgManager::Pacman),
            ("zypper", PkgManager::Zypper),
            ("apk", PkgManager::Apk),
            ("xbps-install", PkgManager::Xbps),
        ]
        .into_iter()
        .find(|(bin, _)| has_cmd(bin))
        .map(|(_, pm)| pm)
    }

    /// Package providing a command on this distribution family.
    pub fn package_for(self, cmd: &str) -> &'static str {
        match (cmd, self) {
            ("wg", PkgManager::Apk) => "wireguard-tools-wg",
            ("wg", _) => "wireguard-tools",
            ("ip", PkgManager::Dnf | PkgManager::Yum) => "iproute",
            ("ip", _) => "iproute2",
            ("nft", _) => "nftables",
            ("keepalived", _) => "keepalived",
            _ => "",
        }
    }

    /// Command line installing `pkgs`, non-interactively.
    pub fn install_command(self, pkgs: &[&str]) -> Vec<String> {
        let base: &[&str] = match self {
            PkgManager::Apt => &[
                "env",
                "DEBIAN_FRONTEND=noninteractive",
                "apt-get",
                "install",
                "-y",
                "-qq",
                "--no-install-recommends",
            ],
            PkgManager::Dnf => &["dnf", "install", "-y", "-q"],
            PkgManager::Yum => &["yum", "install", "-y", "-q"],
            PkgManager::Pacman => &["pacman", "-S", "--needed", "--noconfirm"],
            PkgManager::Zypper => &["zypper", "--non-interactive", "install", "--no-recommends"],
            PkgManager::Apk => &["apk", "add", "--no-cache"],
            PkgManager::Xbps => &["xbps-install", "-Sy"],
        };
        base.iter()
            .map(|s| s.to_string())
            .chain(pkgs.iter().map(|s| s.to_string()))
            .collect()
    }
}

/// Commands Cursus needs and that are missing, as (command, package).
pub fn missing_dependencies(pm: PkgManager) -> Vec<(&'static str, &'static str)> {
    let mut missing: Vec<(&str, &str)> = ["wg", "ip", "keepalived"]
        .into_iter()
        .filter(|c| !has_cmd(c))
        .map(|c| (c, pm.package_for(c)))
        .collect();
    if !has_cmd("iptables") && !has_cmd("nft") {
        missing.push(("nft", pm.package_for("nft")));
    }
    missing
}

/// Run a command outside the systemd sandbox of the service when there is
/// one (ProtectSystem makes /usr and /etc read-only for the service itself).
pub fn run_unconfined(sys: &Sys, argv: &[String], stdin: Option<&str>) -> Result<String> {
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let sandboxed = std::env::var_os("INVOCATION_ID").is_some() && has_cmd("systemd-run");
    if sandboxed {
        let mut wrapped = vec!["--quiet", "--wait", "--collect", "--pipe", "--"];
        wrapped.extend(&args);
        sys.run("systemd-run", &wrapped, stdin)
    } else {
        let (prog, rest) = args.split_first().context("empty command")?;
        sys.run(prog, rest, stdin)
    }
}

/// Install whatever is missing with the distribution's package manager.
/// Returns the packages installed.
pub fn ensure_dependencies(sys: &Sys) -> Result<Vec<String>> {
    if !is_root() && !sys.dry_run {
        bail!("root privileges are needed to install packages");
    }
    let pm = PkgManager::detect().context("no supported package manager found")?;
    let missing = missing_dependencies(pm);
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    let pkgs: Vec<&str> = missing.iter().map(|(_, p)| *p).collect();
    // Arch: a never-synced package database (fresh system) has to be fetched
    // once; a synced one is left alone (no partial upgrade).
    let pacman_db_empty = std::fs::read_dir("/var/lib/pacman/sync")
        .map(|mut d| d.next().is_none())
        .unwrap_or(true);
    if pm == PkgManager::Pacman && pacman_db_empty {
        let sync: Vec<String> = ["pacman", "-Sy", "--noconfirm"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let _ = run_unconfined(sys, &sync, None);
    }
    if pm == PkgManager::Apt {
        let update: Vec<String> = [
            "env",
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "update",
            "-qq",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let _ = run_unconfined(sys, &update, None);
    }
    run_unconfined(sys, &pm.install_command(&pkgs), None)
        .with_context(|| format!("cannot install {}", pkgs.join(" ")))?;
    let still: Vec<&str> = missing
        .iter()
        .filter(|(c, _)| !has_cmd(c))
        .map(|(c, _)| *c)
        .collect();
    if !still.is_empty() && !sys.dry_run {
        bail!("still missing after installation: {}", still.join(", "));
    }
    // Some distributions start keepalived on install; without a configuration
    // it only fails. It is started once high availability is enabled.
    // The sample configuration some packages ship counts as none.
    if pkgs.contains(&"keepalived")
        && std::fs::read_to_string(crate::cluster::KEEPALIVED_CONF)
            .map_or(true, |c| is_stock_keepalived_conf(&c))
        && has_cmd("systemctl")
    {
        let _ = sys.run("systemctl", &["disable", "--now", "keepalived"], None);
    }
    Ok(pkgs.iter().map(|s| s.to_string()).collect())
}

/// The example configuration of the keepalived project, installed as
/// `/etc/keepalived/keepalived.conf` by several distributions.
fn is_stock_keepalived_conf(conf: &str) -> bool {
    !conf.starts_with(crate::cluster::MANAGED_MARK)
        && (conf.contains("router_id LVS_DEVEL") || conf.contains("acassen@firewall.loc"))
}

fn service_action(sys: &Sys, action: &str, name: &str) -> Result<String> {
    if has_cmd("systemctl") && Path::new("/run/systemd/system").exists() {
        if action == "restart" {
            let _ = sys.run("systemctl", &["enable", name], None);
        }
        sys.run("systemctl", &[action, name], None)
    } else if has_cmd("rc-service") {
        if action == "restart" {
            let _ = sys.run("rc-update", &["add", name, "default"], None);
        }
        sys.run("rc-service", &[name, action], None)
    } else {
        bail!("no service manager found to {action} {name}")
    }
}

/// Write keepalived's configuration and (re)start it, or remove both when
/// high availability is off. Returns warnings to show the administrator.
pub fn apply_vrrp(
    sys: &Sys,
    cluster: Option<&crate::cluster::Cluster>,
    settings: &Settings,
    exe: &str,
    state_path: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let conf_path = crate::cluster::KEEPALIVED_CONF;
    let existing = std::fs::read_to_string(conf_path).ok();
    let ours = existing
        .as_deref()
        .map_or(true, |c| c.starts_with(crate::cluster::MANAGED_MARK));
    let Some(c) = cluster.filter(|c| c.vip.is_some()) else {
        // High availability off: undo what Cursus set up, nothing else.
        if existing.is_some() && ours {
            let _ = service_action(sys, "stop", "keepalived");
            let _ = run_unconfined(sys, &["rm".into(), "-f".into(), conf_path.into()], None);
            let _ = sys.run(
                "iptables",
                &["-w", "-D", "INPUT", "-p", "112", "-j", "ACCEPT"],
                None,
            );
            let _ = sys.run("nft", &["delete", "table", "inet", VRRP_NFT_TABLE], None);
        }
        return warnings;
    };
    if !ours {
        // The sample shipped by the keepalived package (Fedora, Rocky, Arch,
        // Alpine...) is set aside; a configuration written by hand is kept.
        let stock = existing.as_deref().is_some_and(is_stock_keepalived_conf);
        let backup = format!("{conf_path}.dist");
        let moved = stock
            && run_unconfined(
                sys,
                &["mv".into(), "-f".into(), conf_path.into(), backup.clone()],
                None,
            )
            .is_ok();
        if !moved {
            warnings.push(format!(
                "{conf_path} is not managed by Cursus: virtual IP left untouched \
                 (move this file away to let Cursus manage keepalived)"
            ));
            return warnings;
        }
        tracing::info!("sample {conf_path} of the keepalived package moved to {backup}");
    }
    if !has_cmd("keepalived") {
        // Install it on the fly (existing servers set up before it was a default).
        if let Err(e) = ensure_dependencies(sys) {
            warnings.push(format!(
                "keepalived is missing and could not be installed: {e:#}"
            ));
            return warnings;
        }
    }
    let net = detect_net(sys, settings);
    let iface = if c.vrrp_interface.is_empty() {
        net.wan_interface.clone()
    } else {
        c.vrrp_interface.clone()
    };
    let src = (!net.lan_ip.is_empty()).then_some(net.lan_ip.as_str());
    let Some(conf) = crate::cluster::keepalived_conf(c, &iface, src, exe, state_path) else {
        return warnings;
    };
    // Written outside the service sandbox: /etc is read-only for older
    // service files that predate high availability.
    let write = [
        "sh".to_string(),
        "-c".into(),
        format!("umask 077 && mkdir -p /etc/keepalived && cat > {conf_path}"),
    ];
    if let Err(e) = run_unconfined(sys, &write, Some(&conf)) {
        warnings.push(format!("cannot write {conf_path}: {e:#}"));
        return warnings;
    }
    // VRRP advertisements (IP protocol 112) must reach keepalived.
    match resolve_backend(&settings.firewall) {
        FirewallBackend::Iptables => {
            if !sys.ok(
                "iptables",
                &["-w", "-C", "INPUT", "-p", "112", "-j", "ACCEPT"],
            ) {
                let _ = sys.run(
                    "iptables",
                    &["-w", "-I", "INPUT", "1", "-p", "112", "-j", "ACCEPT"],
                    None,
                );
            }
        }
        FirewallBackend::Nftables => {
            let rules = format!(
                "table inet {VRRP_NFT_TABLE}\ndelete table inet {VRRP_NFT_TABLE}\n\
                 table inet {VRRP_NFT_TABLE} {{\n  chain input {{\n    type filter hook input priority filter - 5; policy accept;\n    ip protocol 112 accept\n  }}\n}}\n"
            );
            let _ = sys.run("nft", &["-f", "-"], Some(&rules));
        }
        _ => {}
    }
    if let Err(e) = service_action(sys, "restart", "keepalived") {
        warnings.push(format!("cannot restart keepalived: {e}"));
    }
    warnings
}

/// Does this node hold the virtual IP right now?
pub fn holds_vip(sys: &Sys, vip: &ipnet::Ipv4Net) -> bool {
    sys.query("ip", &["-4", "-o", "addr", "show"])
        .map(|o| {
            o.split_whitespace()
                .any(|w| w.split('/').next() == Some(&vip.addr().to_string()))
        })
        .unwrap_or(false)
}

fn firewalld_running(sys: &Sys) -> bool {
    has_cmd("firewall-cmd") && sys.ok("firewall-cmd", &["--state"])
}

pub fn peer_stats(sys: &Sys, iface: &str) -> std::collections::HashMap<String, wg::PeerStats> {
    sys.query("wg", &["show", iface, "dump"])
        .map(|o| wg::parse_dump(&o))
        .unwrap_or_default()
}

pub fn interface_up(sys: &Sys, iface: &str) -> bool {
    sys.query("ip", &["-o", "link", "show", "dev", iface])
        .map(|o| o.contains(",UP") || o.contains("<UP") || o.contains("state UNKNOWN"))
        .unwrap_or(false)
}

// --- Doctor -------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub ok: bool,
    pub name: String,
    pub detail: String,
}

pub fn doctor(sys: &Sys, s: &Settings) -> Vec<Check> {
    let mut c = Vec::new();
    let mut add = |ok: bool, name: &str, detail: String| {
        c.push(Check {
            ok,
            name: name.into(),
            detail,
        })
    };
    add(
        is_root(),
        "root",
        "Cursus must run as root to manage the network".into(),
    );
    for prog in ["ip", "wg"] {
        add(
            has_cmd(prog),
            prog,
            if has_cmd(prog) {
                "found".into()
            } else {
                format!("`{prog}` missing: install iproute2 / wireguard-tools")
            },
        );
    }
    let module = Path::new("/sys/module/wireguard").exists();
    add(
        module,
        "kernel module",
        if module {
            "wireguard loaded".into()
        } else {
            "not loaded yet (normally auto-loaded when the interface is created)".into()
        },
    );
    let backend = resolve_backend(&s.firewall);
    add(
        backend != FirewallBackend::None,
        "firewall backend",
        format!("{backend:?}"),
    );
    let fwd = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    add(
        fwd,
        "ip_forward",
        if fwd {
            "enabled"
        } else {
            "disabled (Cursus enables it on start)"
        }
        .into(),
    );
    let net = detect_net(sys, s);
    add(
        !net.wan_interface.is_empty(),
        "default route",
        format!("interface {:?}, LAN IP {:?}", net.wan_interface, net.lan_ip),
    );
    if !s.nat {
        // A blanket MASQUERADE on the WAN interface would hide client IPs.
        if let Ok(rules) = sys.query("iptables-save", &["-t", "nat"]) {
            let blanket: Vec<&str> = rules
                .lines()
                .filter(|l| {
                    l.contains("MASQUERADE") && !l.contains(" -s ") && !l.contains("CURSUS-NAT-")
                })
                .collect();
            add(
                blanket.is_empty(),
                "client IP preserved",
                if blanket.is_empty() {
                    "no unrestricted MASQUERADE rule found".into()
                } else {
                    format!("these rules may hide client IPs: {}", blanket.join(" | "))
                },
            );
        }
    }
    c
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
            })
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn route_hint(s: &Settings, lan_ip: &str) -> String {
    let via = if lan_ip.is_empty() {
        "<server LAN IP>"
    } else {
        lan_ip
    };
    format!("{} via {}", s.vpn_cidr.trunc(), via)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_interfaces_cursus_configured_are_orphans() {
        let mut s = State::new("k".into(), "p".into(), Settings::default());
        let mut wg1 = s.nets[0].clone();
        wg1.settings.interface = "wg1".into();
        s.nets.push(wg1);
        let files: Vec<String> = ["wg0.conf", "wg1.conf", "old7.conf", "notes.txt", "Bad.conf"]
            .iter()
            .map(|f| f.to_string())
            .collect();
        assert_eq!(orphan_interfaces(&files, &s), vec!["old7".to_string()]);
    }

    #[test]
    fn keepalived_package_sample_is_recognized() {
        let sample = "! Configuration File for keepalived\n\nglobal_defs {\n   notification_email {\n     acassen@firewall.loc\n   }\n   router_id LVS_DEVEL\n}\n";
        assert!(is_stock_keepalived_conf(sample));
        let own = "global_defs {\n   router_id lb1\n}\nvrrp_instance VI_1 {\n    virtual_router_id 51\n}\n";
        assert!(!is_stock_keepalived_conf(own));
        let ours = crate::cluster::MANAGED_MARK.to_string() + ": ...\nrouter_id LVS_DEVEL\n";
        assert!(!is_stock_keepalived_conf(&ours));
    }

    #[test]
    fn journal_copies_come_first_and_only_when_enabled() {
        let s = state_with(Settings::default());
        assert!(!nft_ruleset(&s, "eth0", false).contains("log "));
        assert!(iptables_rules(&s, "eth0", false)
            .iter()
            .all(|(_, _, _, r)| !r.contains(&"NFLOG".to_string())));
        let nft = nft_ruleset(&s, "eth0", true);
        let fwd = nft.split("chain forward").nth(1).unwrap();
        let first = fwd.lines().nth(2).unwrap().trim();
        assert_eq!(
            first,
            "iifname \"wg0\" udp dport 53 log prefix \"dns\" group 4718 snaplen 512"
        );
        assert!(fwd.contains("ct original packets 3-6 meta length 80-65535 log prefix \"tls\""));
        assert!(fwd.find("prefix \"new\"").unwrap() < fwd.find("iifname \"wg0\" accept").unwrap());
        let input = nft
            .split("chain input")
            .nth(1)
            .unwrap()
            .split("chain forward")
            .next()
            .unwrap();
        assert!(input.contains("prefix \"dns\""));
        let ipt: Vec<String> = iptables_rules(&s, "eth0", true)
            .into_iter()
            .filter(|(b, _, c, _)| *b == IPT4 && c == "CURSUS-FWD-wg0")
            .map(|(_, _, _, r)| r.join(" "))
            .collect();
        assert_eq!(
            ipt[0],
            "-i wg0 -p udp --dport 53 -j NFLOG --nflog-group 4718 --nflog-prefix dns --nflog-size 512"
        );
        assert_eq!(
            ipt[1],
            "-o wg0 -p udp --sport 53 -j NFLOG --nflog-group 4718 --nflog-prefix dnsr --nflog-size 1500"
        );
        assert!(ipt[2].contains("-m connbytes --connbytes 3:6"));
        assert!(ipt[3].starts_with("-i wg0 -m conntrack --ctstate NEW -j NFLOG"));
        // Answers of a resolver on this server: the output chain.
        assert!(nft.contains(
            "chain output {\n    type filter hook output priority filter - 5; policy accept;\n    oifname \"wg0\" udp sport 53 log prefix \"dnsr\""
        ));
        assert!(iptables_rules(&s, "eth0", true).iter().any(
            |(_, _, c, r)| c == "CURSUS-OUT-wg0" && r.join(" ").contains("--nflog-prefix dnsr")
        ));
        assert!(!nft_ruleset(&s, "eth0", false).contains("chain output"));
    }

    #[test]
    fn routed_mode_never_masquerades() {
        let s = state_with(Settings::default());
        let nft = nft_ruleset(&s, "eth0", false);
        assert!(!nft.contains("masquerade"));
        assert!(nft.contains("iifname \"wg0\" accept"));
        assert!(nft.contains("oifname \"wg0\" ct state established,related accept"));
        assert!(nft.contains("udp dport 51820 accept"));
        assert!(iptables_rules(&s, "eth0", false)
            .iter()
            .all(|(_, _, _, r)| !r.contains(&"MASQUERADE".to_string())));
    }

    #[test]
    fn dual_stack_firewall_and_nat66() {
        use crate::state::{Peer, TunnelMode};
        let mut st = state_with(Settings {
            ipv6: true,
            vpn_cidr6: "fd12:3456:789a::/64".parse().unwrap(),
            client_isolation: true,
            ..Settings::default()
        });
        st.peers.push(Peer {
            name: "laptop".into(),
            ip: "10.0.0.2".parse().unwrap(),
            mode: TunnelMode::Split,
            split_networks: vec!["192.168.60.0/24".parse().unwrap()],
            restrict: true,
            ..Default::default()
        });
        let rules = iptables_rules(&st, "eth0", false);
        let v6: Vec<String> = rules
            .iter()
            .filter(|(b, _, c, _)| *b == IPT6 && c == "CURSUS-FWD-wg0")
            .map(|(_, _, _, r)| r.join(" "))
            .collect();
        assert_eq!(
            v6,
            [
                "-i wg0 -o wg0 -d fd12:3456:789a::/64 -j DROP",
                "-i wg0 -s fd12:3456:789a::2/128 -d fd12:3456:789a::/64 -j ACCEPT",
                "-i wg0 -s fd12:3456:789a::2/128 -j DROP",
                "-i wg0 -j ACCEPT",
                "-o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            ]
        );
        // IPv4-only rules never reach ip6tables, and the reverse.
        assert!(v6.iter().all(|r| !r.contains("10.0.0.")));
        assert!(rules.iter().any(|(b, t, _, r)| *b == IPT6
            && *t == "nat"
            && r.join(" ") == "-s fd12:3456:789a::/64 -o eth0 -j MASQUERADE"));
        assert!(rules
            .iter()
            .any(|(b, _, c, _)| *b == IPT6 && c == "CURSUS-IN-wg0"));

        let nft = nft_ruleset(&st, "eth0", false);
        assert!(nft.contains("ip6 saddr fd12:3456:789a::2/128 drop"));
        assert!(nft.contains("oifname \"eth0\" ip6 saddr fd12:3456:789a::/64 masquerade"));
        assert!(
            !nft.contains("ip saddr 10.0.0.0/24 masquerade"),
            "IPv4 stays routed"
        );

        st.settings.nat6 = false;
        assert!(!iptables_rules(&st, "eth0", false)
            .iter()
            .any(|(_, t, _, _)| *t == "nat"));
        st.settings.ipv6 = false;
        assert!(iptables_rules(&st, "eth0", false)
            .iter()
            .all(|(b, _, _, _)| *b == IPT4));
    }

    fn state_with(settings: Settings) -> Net {
        Net::new("k".into(), "p".into(), settings)
    }

    fn rules_text(st: &Net) -> Vec<String> {
        iptables_rules(st, "eth0", false)
            .into_iter()
            .filter(|(b, _, c, _)| *b == IPT4 && c == "CURSUS-FWD-wg0")
            .map(|(_, _, _, r)| r.join(" "))
            .collect()
    }

    #[test]
    fn isolation_restriction_and_site_routes_are_ordered() {
        use crate::state::{Peer, TunnelMode};
        let mut st = state_with(Settings {
            client_isolation: true,
            ..Settings::default()
        });
        st.peers.push(Peer {
            name: "laptop".into(),
            ip: "10.0.0.2".parse().unwrap(),
            mode: TunnelMode::Split,
            split_networks: vec!["192.168.60.0/24".parse().unwrap()],
            restrict: true,
            ..Default::default()
        });
        st.peers.push(Peer {
            name: "site-b".into(),
            ip: "10.0.0.3".parse().unwrap(),
            routed_networks: vec!["192.168.50.0/24".parse().unwrap()],
            ..Default::default()
        });
        st.peers.push(Peer {
            name: "off".into(),
            ip: "10.0.0.4".parse().unwrap(),
            routed_networks: vec!["192.168.70.0/24".parse().unwrap()],
            enabled: false,
            ..Default::default()
        });
        let r = rules_text(&st);
        assert_eq!(
            r,
            [
                "-i wg0 -o wg0 -d 10.0.0.0/24 -j DROP",
                "-i wg0 -s 10.0.0.2/32 -d 10.0.0.0/24 -j ACCEPT",
                "-i wg0 -s 10.0.0.2/32 -d 192.168.60.0/24 -j ACCEPT",
                "-i wg0 -s 10.0.0.2/32 -j DROP",
                "-i wg0 -j ACCEPT",
                "-o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "-o wg0 -d 192.168.50.0/24 -j ACCEPT",
            ]
        );
        let nft = nft_ruleset(&st, "eth0", false);
        assert!(nft.contains("iifname \"wg0\" ip saddr 10.0.0.2/32 drop"));
        assert!(!nft.contains("192.168.70.0"), "disabled peer has no rule");

        st.settings.lan_to_clients = true;
        let r = rules_text(&st);
        assert_eq!(r.last().unwrap(), "-o wg0 -j ACCEPT");
    }

    #[test]
    fn nat_mode_masquerades_only_vpn_subnet() {
        let s = state_with(Settings {
            nat: true,
            ..Settings::default()
        });
        let nft = nft_ruleset(&s, "eth0", false);
        assert!(nft.contains("oifname \"eth0\" ip saddr 10.0.0.0/24 masquerade"));
        let nat: Vec<_> = iptables_rules(&s, "eth0", false)
            .into_iter()
            .filter(|(_, t, _, _)| *t == "nat")
            .collect();
        assert_eq!(nat.len(), 1);
        assert_eq!(nat[0].3.join(" "), "-s 10.0.0.0/24 -o eth0 -j MASQUERADE");
    }

    #[test]
    fn public_ip_answers_are_validated() {
        assert_eq!(
            parse_public_ip("203.0.113.7\n").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            parse_public_ip(" 2001:db8::1 ").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(parse_public_ip("<html>blocked</html>"), None);
        assert_eq!(parse_public_ip("192.168.1.10"), None);
        assert_eq!(parse_public_ip(""), None);
    }

    #[test]
    fn route_get_is_parsed() {
        let out = "1.1.1.1 via 192.168.0.254 dev ens18 src 192.168.0.10 uid 0\n    cache";
        let (dev, src) = parse_route_get(out);
        assert_eq!(dev.as_deref(), Some("ens18"));
        assert_eq!(src.as_deref(), Some("192.168.0.10"));
    }

    #[test]
    fn package_names_per_distribution() {
        assert_eq!(PkgManager::Apk.package_for("wg"), "wireguard-tools-wg");
        assert_eq!(PkgManager::Apt.package_for("wg"), "wireguard-tools");
        assert_eq!(PkgManager::Dnf.package_for("ip"), "iproute");
        assert_eq!(PkgManager::Pacman.package_for("ip"), "iproute2");
        assert_eq!(PkgManager::Zypper.package_for("keepalived"), "keepalived");
        assert_eq!(
            PkgManager::Apt.install_command(&["keepalived"]).join(" "),
            "env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends keepalived"
        );
        assert_eq!(
            PkgManager::Pacman
                .install_command(&["keepalived", "wireguard-tools"])
                .join(" "),
            "pacman -S --needed --noconfirm keepalived wireguard-tools"
        );
        assert_eq!(
            PkgManager::Apk.install_command(&["x"]).join(" "),
            "apk add --no-cache x"
        );
    }

    #[test]
    fn dry_run_apply_records_expected_commands() {
        let kp = wg::generate_keypair();
        let st = Net::new(kp.private, kp.public, Settings::default());
        let sys = Sys::new(true);
        apply(
            &sys,
            &State::new(
                st.server_private_key.clone(),
                st.server_public_key.clone(),
                st.settings.clone(),
            ),
        )
        .unwrap();
        let log = sys.log.lock().unwrap().join("\n");
        assert!(log.contains("wg syncconf wg0 /run/cursus/wg0.conf"));
        assert!(log.contains("ip -4 address add 10.0.0.1/24 dev wg0"));
        assert!(log.contains("write /proc/sys/net/ipv4/ip_forward"));
    }

    #[test]
    fn stopped_interface_is_removed_not_configured() {
        let kp = wg::generate_keypair();
        let mut st = State::new(kp.private, kp.public, Settings::default());
        st.nets[0].enabled = false;
        let sys = Sys::new(true);
        apply(&sys, &st).unwrap();
        let log = sys.log.lock().unwrap().join("\n");
        assert!(log.contains("ip link del dev wg0"), "{log}");
        assert!(!log.contains("syncconf wg0"), "{log}");
        assert!(!log.contains("address add 10.0.0.1/24 dev wg0"), "{log}");
        // Old state files have no flag: the interface runs.
        let old: Net = serde_json::from_str(
            &serde_json::to_string(&st.nets[0])
                .unwrap()
                .replace(",\"enabled\":false", ""),
        )
        .unwrap();
        assert!(old.enabled);
    }
}
