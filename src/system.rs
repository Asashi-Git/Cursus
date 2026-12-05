//! Host configuration: WireGuard interface, IP forwarding and firewall.
//!
//! Default is **routed mode**: client traffic is forwarded with its own VPN
//! source address (10.0.0.x), never masqueraded, so upstream firewalls
//! (pfSense, ...) can filter per client. The upstream router only needs a
//! static route `vpn_cidr -> <server LAN IP>`.
//!
//! Only standard tools are used (`ip`, `wg`, `nft` or `iptables`), which keeps
//! Cursus portable across distributions.

use crate::state::{FirewallBackend, Settings, State};
use crate::wg;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

pub const RUNTIME_DIR: &str = "/run/cursus";
const SYSCTL_FILE: &str = "/etc/sysctl.d/99-cursus.conf";
const CHAIN_IN: &str = "CURSUS-INPUT";
const CHAIN_FWD: &str = "CURSUS-FORWARD";
const CHAIN_NAT: &str = "CURSUS-POSTROUTING";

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
    NetInfo {
        wan_interface: wan,
        lan_ip: src.unwrap_or_default(),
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

pub fn nft_ruleset(s: &Settings, wan: &str) -> String {
    let wg = &s.interface;
    let mut r = String::new();
    // Create-then-delete makes the reload atomic and idempotent.
    r.push_str("table inet cursus\ndelete table inet cursus\n");
    r.push_str("table inet cursus {\n");
    r.push_str("  chain input {\n    type filter hook input priority filter - 5; policy accept;\n");
    r.push_str(&format!("    udp dport {} accept\n  }}\n", s.listen_port));
    r.push_str(
        "  chain forward {\n    type filter hook forward priority filter - 5; policy accept;\n",
    );
    r.push_str(&format!("    iifname \"{wg}\" accept\n"));
    r.push_str(&format!(
        "    oifname \"{wg}\" ct state established,related accept\n  }}\n"
    ));
    if s.nat {
        r.push_str("  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n");
        let out = if wan.is_empty() {
            String::new()
        } else {
            format!("oifname \"{wan}\" ")
        };
        r.push_str(&format!(
            "    {out}ip saddr {} masquerade\n  }}\n",
            s.vpn_cidr.trunc()
        ));
    }
    r.push_str("}\n");
    r
}

/// (table, chain, rule args) triples for the iptables backend.
pub fn iptables_rules(s: &Settings, wan: &str) -> Vec<(&'static str, &'static str, Vec<String>)> {
    let wg = s.interface.clone();
    let port = s.listen_port.to_string();
    let mut v = vec![
        (
            "filter",
            CHAIN_IN,
            vec!["-p", "udp", "--dport", &port, "-j", "ACCEPT"]
                .into_iter()
                .map(String::from)
                .collect(),
        ),
        (
            "filter",
            CHAIN_FWD,
            vec!["-i".into(), wg.clone(), "-j".into(), "ACCEPT".into()],
        ),
        (
            "filter",
            CHAIN_FWD,
            vec![
                "-o".into(),
                wg,
                "-m".into(),
                "conntrack".into(),
                "--ctstate".into(),
                "RELATED,ESTABLISHED".into(),
                "-j".into(),
                "ACCEPT".into(),
            ],
        ),
    ];
    if s.nat {
        let mut rule = vec!["-s".to_string(), s.vpn_cidr.trunc().to_string()];
        if !wan.is_empty() {
            rule.extend(["-o".to_string(), wan.to_string()]);
        }
        rule.extend(["-j".to_string(), "MASQUERADE".to_string()]);
        v.push(("nat", CHAIN_NAT, rule));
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

pub fn apply(sys: &Sys, st: &State) -> Result<ApplyReport> {
    let s = &st.settings;
    let mut warnings = Vec::new();
    let net = detect_net(sys, s);

    // 1. IP forwarding (runtime + persistent).
    sys.write_file("/proc/sys/net/ipv4/ip_forward", "1", false)
        .context("cannot enable IPv4 forwarding")?;
    if let Err(e) = sys.write_file(
        SYSCTL_FILE,
        "# Managed by Cursus: route VPN client traffic\nnet.ipv4.ip_forward = 1\n",
        false,
    ) {
        warnings.push(format!("forwarding not persisted: {e}"));
    }

    // 2. WireGuard interface.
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
    let mtu = s.mtu.to_string();
    sys.run(
        "ip",
        &["link", "set", "dev", iface, "mtu", &mtu, "up"],
        None,
    )?;

    // 3. Firewall.
    let backend = resolve_backend(&s.firewall);
    match backend {
        FirewallBackend::Nftables => {
            sys.run(
                "nft",
                &["-f", "-"],
                Some(&nft_ruleset(s, &net.wan_interface)),
            )?;
        }
        FirewallBackend::Iptables => apply_iptables(sys, s, &net.wan_interface)?,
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
    if s.nat && net.wan_interface.is_empty() {
        warnings.push("NAT enabled but no WAN interface detected".into());
    }
    Ok(ApplyReport {
        backend,
        wan_interface: net.wan_interface,
        warnings,
    })
}

fn apply_iptables(sys: &Sys, s: &Settings, wan: &str) -> Result<()> {
    let hooks = [
        ("filter", CHAIN_IN, "INPUT"),
        ("filter", CHAIN_FWD, "FORWARD"),
        ("nat", CHAIN_NAT, "POSTROUTING"),
    ];
    for (table, chain, parent) in hooks {
        let _ = sys.run("iptables", &["-w", "-t", table, "-N", chain], None); // may exist
        sys.run("iptables", &["-w", "-t", table, "-F", chain], None)?;
        if !sys.ok("iptables", &["-w", "-t", table, "-C", parent, "-j", chain]) {
            sys.run(
                "iptables",
                &["-w", "-t", table, "-I", parent, "1", "-j", chain],
                None,
            )?;
        }
    }
    for (table, chain, rule) in iptables_rules(s, wan) {
        let mut args = vec!["-w", "-t", table, "-A", chain];
        args.extend(rule.iter().map(String::as_str));
        sys.run("iptables", &args, None)?;
    }
    Ok(())
}

pub fn teardown(sys: &Sys, st: &State) -> Result<()> {
    let iface = st.settings.interface.as_str();
    let _ = sys.run("ip", &["link", "del", "dev", iface], None);
    match resolve_backend(&st.settings.firewall) {
        FirewallBackend::Nftables => {
            let _ = sys.run("nft", &["delete", "table", "inet", "cursus"], None);
        }
        FirewallBackend::Iptables => {
            for (table, chain, parent) in [
                ("filter", CHAIN_IN, "INPUT"),
                ("filter", CHAIN_FWD, "FORWARD"),
                ("nat", CHAIN_NAT, "POSTROUTING"),
            ] {
                let _ = sys.run(
                    "iptables",
                    &["-w", "-t", table, "-D", parent, "-j", chain],
                    None,
                );
                let _ = sys.run("iptables", &["-w", "-t", table, "-F", chain], None);
                let _ = sys.run("iptables", &["-w", "-t", table, "-X", chain], None);
            }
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
                    l.contains("MASQUERADE") && !l.contains(" -s ") && !l.contains(CHAIN_NAT)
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
    fn routed_mode_never_masquerades() {
        let s = Settings::default();
        let nft = nft_ruleset(&s, "eth0");
        assert!(!nft.contains("masquerade"));
        assert!(nft.contains("iifname \"wg0\" accept"));
        assert!(nft.contains("udp dport 51820 accept"));
        assert!(iptables_rules(&s, "eth0")
            .iter()
            .all(|(_, _, r)| !r.contains(&"MASQUERADE".to_string())));
    }

    #[test]
    fn nat_mode_masquerades_only_vpn_subnet() {
        let s = Settings {
            nat: true,
            ..Settings::default()
        };
        let nft = nft_ruleset(&s, "eth0");
        assert!(nft.contains("oifname \"eth0\" ip saddr 10.0.0.0/24 masquerade"));
        let nat: Vec<_> = iptables_rules(&s, "eth0")
            .into_iter()
            .filter(|(t, _, _)| *t == "nat")
            .collect();
        assert_eq!(nat.len(), 1);
        assert_eq!(nat[0].2.join(" "), "-s 10.0.0.0/24 -o eth0 -j MASQUERADE");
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
    fn dry_run_apply_records_expected_commands() {
        let kp = wg::generate_keypair();
        let st = State::new(kp.private, kp.public, Settings::default());
        let sys = Sys::new(true);
        apply(&sys, &st).unwrap();
        let log = sys.log.lock().unwrap().join("\n");
        assert!(log.contains("wg syncconf wg0 /run/cursus/wg0.conf"));
        assert!(log.contains("ip -4 address add 10.0.0.1/24 dev wg0"));
        assert!(log.contains("write /proc/sys/net/ipv4/ip_forward"));
    }
}
