//! Persistent state: server settings, admin account and VPN peers.
//!
//! Everything lives in a single JSON file (default `/var/lib/cursus/state.json`),
//! written atomically with mode 0600 because it holds private keys.

use anyhow::{bail, Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

pub const DEFAULT_STATE_PATH: &str = "/var/lib/cursus/state.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallBackend {
    /// Pick iptables if present (covers ufw/docker setups), else nftables.
    Auto,
    Nftables,
    Iptables,
    /// Do not touch the firewall at all.
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub interface: String,
    pub listen_port: u16,
    /// Public host (IP or FQDN) clients use to reach the server.
    pub endpoint: String,
    pub vpn_cidr: Ipv4Net,
    /// Masquerade client traffic behind the server IP. `false` (default) keeps
    /// the client VPN IP visible to the rest of the network ("routed" mode).
    pub nat: bool,
    pub firewall: FirewallBackend,
    /// Outgoing interface; empty = detected from the default route.
    pub wan_interface: String,
    pub default_dns: String,
    pub split_presets: Vec<Ipv4Net>,
    pub mtu: u16,
    pub keepalive: u16,
    /// Block traffic between VPN clients.
    #[serde(default)]
    pub client_isolation: bool,
    /// Let LAN hosts open connections to VPN clients (routed mode).
    #[serde(default)]
    pub lan_to_clients: bool,
    /// IPv6 inside the tunnel (dual stack).
    #[serde(default)]
    pub ipv6: bool,
    /// IPv6 network of the tunnel (a random ULA prefix by default).
    #[serde(default = "random_ula")]
    pub vpn_cidr6: Ipv6Net,
    /// Masquerade IPv6 client traffic (NAT66): needed to reach the IPv6
    /// Internet from a ULA prefix. Off = routed IPv6.
    #[serde(default = "yes")]
    pub nat6: bool,
    /// Firewall mark of the server interface (FwMark).
    #[serde(default)]
    pub fwmark: Option<u32>,
}

fn yes() -> bool {
    true
}

/// Random RFC 4193 unique local /64 prefix: fd + 40 random bits.
pub fn random_ula() -> Ipv6Net {
    use rand::RngCore;
    let mut b = [0u8; 5];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let addr = Ipv6Addr::new(
        0xfd00 | u16::from(b[0]),
        u16::from_be_bytes([b[1], b[2]]),
        u16::from_be_bytes([b[3], b[4]]),
        0,
        0,
        0,
        0,
        0,
    );
    Ipv6Net::new(addr, 64).expect("valid prefix length")
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            interface: "wg0".into(),
            listen_port: 51820,
            endpoint: String::new(),
            vpn_cidr: "10.0.0.0/24".parse().unwrap(),
            nat: false,
            firewall: FirewallBackend::Auto,
            wan_interface: String::new(),
            default_dns: "1.1.1.1".into(),
            split_presets: vec!["192.168.0.0/24".parse().unwrap()],
            mtu: 1420,
            keepalive: 25,
            client_isolation: false,
            lan_to_clients: false,
            ipv6: false,
            vpn_cidr6: random_ula(),
            nat6: true,
            fwmark: None,
        }
    }
}

impl Settings {
    /// The server takes the first host address of the VPN network.
    pub fn server_ip(&self) -> Ipv4Addr {
        self.vpn_cidr
            .hosts()
            .next()
            .unwrap_or(self.vpn_cidr.network())
    }

    /// IPv6 address matching an IPv4 address of the tunnel: the host part
    /// is kept (10.0.0.5 -> <prefix>::5).
    pub fn ip6_for(&self, v4: Ipv4Addr) -> Ipv6Addr {
        let offset = u32::from(v4).wrapping_sub(u32::from(self.vpn_cidr.network()));
        let base = u128::from(self.vpn_cidr6.trunc().network());
        Ipv6Addr::from(base + u128::from(offset))
    }

    pub fn server_ip6(&self) -> Ipv6Addr {
        self.ip6_for(self.server_ip())
    }

    /// The IPv6 prefix must hold as many addresses as the IPv4 network.
    pub fn check_ipv6_prefix(&self) -> Result<()> {
        let v4_bits = 32 - u32::from(self.vpn_cidr.prefix_len());
        let v6_bits = 128 - u32::from(self.vpn_cidr6.prefix_len());
        if v6_bits < v4_bits {
            bail!(
                "IPv6 network {} is smaller than the IPv4 network {}",
                self.vpn_cidr6,
                self.vpn_cidr
            );
        }
        Ok(())
    }
}

/// Journal of the VPN clients: sessions, new connections, DNS queries and
/// HTTPS site names seen crossing the server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnLog {
    pub enabled: bool,
    /// Days are kept this many months, then deleted.
    pub months: u8,
    /// When it was last turned on or off (Unix time).
    #[serde(default)]
    pub changed_at: u64,
}

impl Default for VpnLog {
    fn default() -> Self {
        VpnLog {
            enabled: false,
            months: 6,
            changed_at: 0,
        }
    }
}

/// What a web interface account may do.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everything, including users, interfaces, settings and updates.
    #[default]
    Admin,
    /// Only the clients of the interfaces listed in `interfaces`.
    Operator,
}

/// A web interface account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Admin {
    pub username: String,
    pub password_hash: String,
    /// Base32 TOTP secret.
    pub totp_secret: String,
    #[serde(default)]
    pub created_at: u64,
    /// Accounts of Cursus <= 0.15 have no role: they are administrators.
    #[serde(default)]
    pub role: Role,
    /// Interfaces an operator manages (unused for administrators).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// Temporary password set by an administrator: the user chooses their
    /// own at the first sign-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub must_change_password: bool,
    /// The TOTP secret was never shown: the user registers it in their
    /// authenticator app at the first sign-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub totp_pending: bool,
}

impl Admin {
    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }

    /// Something to set up before the first session.
    pub fn first_login(&self) -> bool {
        self.must_change_password || self.totp_pending
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    Full,
    Split,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub ip: Ipv4Addr,
    /// Empty when the client generated its own key pair and only gave us
    /// its public key (the private key never leaves the device).
    pub private_key: String,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub mode: TunnelMode,
    /// Split mode: networks reached through the tunnel. Full mode with
    /// `exclude_private`: private networks still reached through the tunnel.
    pub split_networks: Vec<Ipv4Net>,
    /// Comma-separated DNS servers and search domains; empty = no DNS line.
    pub dns: String,
    pub enabled: bool,
    pub created_at: u64,
    #[serde(default)]
    pub description: String,
    /// Full tunnel that leaves private (RFC 1918) networks local to the client.
    #[serde(default)]
    pub exclude_private: bool,
    /// Networks located behind this client (site-to-site): routed by the
    /// server to this peer.
    #[serde(default)]
    pub routed_networks: Vec<Ipv4Net>,
    /// Server-side enforcement: in split mode the client may only reach its
    /// networks, whatever its configuration file says.
    #[serde(default)]
    pub restrict: bool,
    #[serde(default)]
    pub keepalive: Option<u16>,
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Endpoint host for this client only (e.g. the LAN address).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Unix time after which the client is disabled.
    #[serde(default)]
    pub expires_at: Option<u64>,
    // --- wg-quick options applied on the client device ---
    /// Fixed UDP port of the client (ListenPort).
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// Routing table: "off", "auto", a number or a name (Table).
    #[serde(default)]
    pub table: Option<String>,
    /// Firewall mark of the client (FwMark).
    #[serde(default)]
    pub fwmark: Option<String>,
    #[serde(default)]
    pub pre_up: String,
    #[serde(default)]
    pub post_up: String,
    #[serde(default)]
    pub pre_down: String,
    #[serde(default)]
    pub post_down: String,
    /// Keepalive sent by the server to this client (keeps a remote NAT open).
    #[serde(default)]
    pub server_keepalive: Option<u16>,
}

/// RFC 1918 networks, excluded from a full tunnel with `exclude_private`.
pub const PRIVATE_NETS: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

impl Default for Peer {
    fn default() -> Self {
        Peer {
            name: String::new(),
            ip: Ipv4Addr::UNSPECIFIED,
            private_key: String::new(),
            public_key: String::new(),
            preshared_key: None,
            mode: TunnelMode::Full,
            split_networks: Vec::new(),
            dns: String::new(),
            enabled: true,
            created_at: 0,
            description: String::new(),
            exclude_private: false,
            routed_networks: Vec::new(),
            restrict: false,
            keepalive: None,
            mtu: None,
            endpoint: None,
            expires_at: None,
            listen_port: None,
            table: None,
            fwmark: None,
            pre_up: String::new(),
            post_up: String::new(),
            pre_down: String::new(),
            post_down: String::new(),
            server_keepalive: None,
        }
    }
}

impl Peer {
    pub fn expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }

    /// Present in the server configuration right now.
    pub fn active(&self, now: u64) -> bool {
        self.enabled && !self.expired(now)
    }

    pub fn has_private_key(&self) -> bool {
        !self.private_key.is_empty()
    }

    /// IPv6 side of AllowedIPs. Without IPv6 in the tunnel a full tunnel
    /// still claims ::/0, so that IPv6 cannot leak outside the VPN.
    fn allowed_ips6(&self, s: &Settings) -> Vec<String> {
        let vpn6 = s.vpn_cidr6.trunc().to_string();
        match (s.ipv6, self.mode, self.exclude_private) {
            (_, TunnelMode::Full, false) => vec!["::/0".into()],
            (false, TunnelMode::Full, true) => vec!["::/0".into()],
            // Global unicast only: link-local and ULA of the local LAN stay local.
            (true, TunnelMode::Full, true) => vec![vpn6, "2000::/3".into()],
            (true, TunnelMode::Split, _) => vec![vpn6],
            (false, TunnelMode::Split, _) => Vec::new(),
        }
    }

    pub fn client_allowed_ips(&self, s: &Settings) -> String {
        let vpn = &s.vpn_cidr;
        let mut nets: Vec<Ipv4Net> = match (self.mode, self.exclude_private) {
            (TunnelMode::Full, false) => vec!["0.0.0.0/0".parse().unwrap()],
            (TunnelMode::Full, true) => {
                let private: Vec<Ipv4Net> =
                    PRIVATE_NETS.iter().map(|n| n.parse().unwrap()).collect();
                subtract("0.0.0.0/0".parse().unwrap(), &private)
            }
            (TunnelMode::Split, _) => Vec::new(),
        };
        let mut wanted = vec![vpn.trunc()];
        wanted.extend(self.split_networks.iter().map(|n| n.trunc()));
        for n in wanted {
            if !nets.iter().any(|x| x.contains(&n)) {
                nets.push(n);
            }
        }
        let mut out: Vec<String> = nets.iter().map(|n| n.to_string()).collect();
        out.extend(self.allowed_ips6(s));
        out.join(", ")
    }
}

/// `net` minus every network of `excluded`, as a list of CIDR blocks.
pub fn subtract(net: Ipv4Net, excluded: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut parts = vec![net];
    for ex in excluded {
        let mut next = Vec::new();
        for p in parts {
            next.extend(subtract_one(p, ex));
        }
        parts = next;
    }
    parts
}

fn subtract_one(net: Ipv4Net, ex: &Ipv4Net) -> Vec<Ipv4Net> {
    if ex.contains(&net) {
        return Vec::new();
    }
    if !net.contains(ex) {
        return vec![net];
    }
    // `ex` is strictly inside `net`: split in halves and recurse.
    match net.subnets(net.prefix_len() + 1) {
        Ok(halves) => halves.flat_map(|h| subtract_one(h, ex)).collect(),
        Err(_) => vec![net],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    /// WireGuard interfaces (wg0, wg1...), each with its keys, settings and clients.
    #[serde(default)]
    pub nets: Vec<Net>,
    #[serde(default)]
    pub users: Vec<Admin>,
    /// Single account of state files written by Cursus <= 0.3; moved into
    /// `users` when loading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<Admin>,
    /// High availability with another Cursus server (None = standalone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<crate::cluster::Cluster>,
    /// Journal of what VPN clients do (off unless an administrator turns it on).
    #[serde(default)]
    pub vpn_log: VpnLog,
    /// Key signing the "trusted device" cookies (generated on first start).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cookie_key: String,
    // Single-interface layout of Cursus <= 0.7, moved into `nets` on load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settings: Option<Settings>,
    #[serde(default, rename = "peers", skip_serializing_if = "Vec::is_empty")]
    legacy_peers: Vec<Peer>,
}

/// One WireGuard interface: its key pair, settings and clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Net {
    pub server_private_key: String,
    pub server_public_key: String,
    pub settings: Settings,
    #[serde(default)]
    pub peers: Vec<Peer>,
    /// `false` = stopped: the interface and its firewall rules are removed
    /// from the host, its settings and clients are kept.
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Net {
    pub fn new(private_key: String, public_key: String, settings: Settings) -> Self {
        Net {
            server_private_key: private_key,
            server_public_key: public_key,
            settings,
            peers: Vec::new(),
            enabled: true,
        }
    }

    pub fn name(&self) -> &str {
        &self.settings.interface
    }

    pub fn peer(&self, name: &str) -> Option<&Peer> {
        self.peers.iter().find(|p| p.name == name)
    }

    pub fn peer_mut(&mut self, name: &str) -> Option<&mut Peer> {
        self.peers.iter_mut().find(|p| p.name == name)
    }

    /// First free host address of the VPN network (server address excluded).
    pub fn allocate_ip(&self) -> Result<Ipv4Addr> {
        let server = self.settings.server_ip();
        for ip in self.settings.vpn_cidr.hosts() {
            if ip == server || self.peers.iter().any(|p| p.ip == ip) {
                continue;
            }
            return Ok(ip);
        }
        bail!("no free address left in {}", self.settings.vpn_cidr)
    }
}

/// Interfaces given to an operator: they must exist; duplicates are dropped.
pub fn check_assignments(st: &State, list: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for i in list.iter().map(|i| i.trim()).filter(|i| !i.is_empty()) {
        if st.net(i).is_none() {
            bail!("unknown interface {i:?}");
        }
        if !out.iter().any(|o| o == i) {
            out.push(i.to_string());
        }
    }
    Ok(out)
}

/// Interface names: a letter then letters/digits, 12 characters max (they
/// also name firewall chains and nftables tables).
pub fn validate_iface_name(name: &str) -> Result<()> {
    let ok = (1..=12).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !ok {
        bail!("invalid interface name: a lowercase letter then letters/digits, 12 max (e.g. wg1)");
    }
    Ok(())
}

impl State {
    /// A state with one interface.
    pub fn new(private_key: String, public_key: String, settings: Settings) -> Self {
        State {
            version: 3,
            nets: vec![Net::new(private_key, public_key, settings)],
            users: Vec::new(),
            admin: None,
            cluster: None,
            vpn_log: VpnLog::default(),
            cookie_key: String::new(),
            server_private_key: None,
            server_public_key: None,
            settings: None,
            legacy_peers: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<State> {
        let raw = fs::read_to_string(path).with_context(|| {
            format!("cannot read {} (run `cursus init` first?)", path.display())
        })?;
        let st: State = serde_json::from_str(&raw)
            .with_context(|| format!("invalid state file {}", path.display()))?;
        Ok(st.migrated())
    }

    fn migrated(mut self) -> State {
        if let Some(a) = self.admin.take() {
            if !self.users.iter().any(|u| u.username == a.username) {
                self.users.insert(0, a);
            }
        }
        if let (Some(private), Some(public), Some(settings)) = (
            self.server_private_key.take(),
            self.server_public_key.take(),
            self.settings.take(),
        ) {
            let mut net = Net::new(private, public, settings);
            net.peers = std::mem::take(&mut self.legacy_peers);
            self.nets.insert(0, net);
        }
        self.version = self.version.max(3);
        self
    }

    pub fn net(&self, iface: &str) -> Option<&Net> {
        self.nets.iter().find(|n| n.name() == iface)
    }

    pub fn net_mut(&mut self, iface: &str) -> Option<&mut Net> {
        self.nets.iter_mut().find(|n| n.name() == iface)
    }

    /// Client names are unique within an interface; the same person can
    /// have a client of that name on several interfaces.
    pub fn peers_named(&self, name: &str) -> Vec<(&Net, &Peer)> {
        self.nets
            .iter()
            .filter_map(|n| n.peer(name).map(|p| (n, p)))
            .collect()
    }

    /// The client `name`, on `iface` if given. Several interfaces holding
    /// that name without `iface` is an error listing them.
    pub fn find_peer(&self, name: &str, iface: Option<&str>) -> Result<(&Net, &Peer)> {
        let found: Vec<_> = self
            .peers_named(name)
            .into_iter()
            .filter(|(n, _)| iface.map_or(true, |i| n.name() == i))
            .collect();
        match found.as_slice() {
            [one] => Ok(*one),
            [] => bail!("client not found"),
            many => bail!(
                "several clients are named {name}: give the interface ({})",
                many.iter()
                    .map(|(n, _)| n.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    pub fn peer_mut_in(&mut self, iface: &str, name: &str) -> Option<&mut Peer> {
        self.net_mut(iface).and_then(|n| n.peer_mut(name))
    }

    pub fn all_peers(&self) -> impl Iterator<Item = &Peer> {
        self.nets.iter().flat_map(|n| n.peers.iter())
    }

    pub fn user(&self, username: &str) -> Option<&Admin> {
        self.users.iter().find(|u| u.username == username)
    }

    pub fn user_mut(&mut self, username: &str) -> Option<&mut Admin> {
        self.users.iter_mut().find(|u| u.username == username)
    }

    pub fn admin_count(&self) -> usize {
        self.users.iter().filter(|u| u.is_admin()).count()
    }

    /// Follow an interface rename in the operators' assignments.
    pub fn rename_assignments(&mut self, from: &str, to: &str) {
        for u in &mut self.users {
            for i in &mut u.interfaces {
                if i == from {
                    *i = to.to_string();
                }
            }
        }
    }

    /// Drop a deleted interface from the operators' assignments.
    pub fn drop_assignments(&mut self, iface: &str) {
        for u in &mut self.users {
            u.interfaces.retain(|i| i != iface);
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)
                    .with_context(|| format!("cannot create {}", dir.display()))?;
                set_mode(dir, 0o700);
            }
        }
        let tmp = tmp_path(path);
        {
            let mut f = create_private(&tmp)?;
            f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(())
    }
}

/// Client and account names: letters, digits, '-', '_' and '.' (for
/// first.last), not starting with a dot.
pub fn validate_peer_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !ok {
        bail!("invalid name: 1-32 characters among letters, digits, '-', '_' and '.'");
    }
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Create (truncate) a file readable by its owner only.
pub fn create_private(path: &Path) -> Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    set_mode(path, 0o600);
    Ok(f)
}

pub fn write_private(path: &Path, content: &str) -> Result<()> {
    let mut f = create_private(path)?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

#[allow(unused_variables)]
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(name: &str, ip: &str) -> Peer {
        Peer {
            name: name.into(),
            ip: ip.parse().unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn subtract_splits_around_excluded_networks() {
        let all: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        let private: Vec<Ipv4Net> = PRIVATE_NETS.iter().map(|n| n.parse().unwrap()).collect();
        let parts = subtract(all, &private);
        // No part overlaps a private network, and the address space adds up.
        for p in &parts {
            for x in &private {
                assert!(!p.contains(x) && !x.contains(p), "{p} overlaps {x}");
            }
        }
        let total: u64 = parts.iter().map(|p| 1u64 << (32 - p.prefix_len())).sum();
        let private_total: u64 = private.iter().map(|p| 1u64 << (32 - p.prefix_len())).sum();
        assert_eq!(total + private_total, 1u64 << 32);
        assert!(parts.contains(&"11.0.0.0/8".parse().unwrap()));
        assert!(parts.contains(&"192.169.0.0/16".parse().unwrap()));
    }

    #[test]
    fn full_tunnel_without_private_networks() {
        let s = Settings::default();
        let mut p = peer("x", "10.0.0.2");
        p.exclude_private = true;
        p.split_networks = vec!["192.168.60.0/24".parse().unwrap()];
        let allowed = p.client_allowed_ips(&s);
        assert!(!allowed.contains("0.0.0.0/0"));
        assert!(
            allowed.contains("10.0.0.0/24"),
            "VPN subnet kept: {allowed}"
        );
        assert!(
            allowed.contains("192.168.60.0/24"),
            "home LAN kept: {allowed}"
        );
        assert!(!allowed.contains("192.168.0.0/16"));
        assert!(allowed.contains("8.0.0.0/7"));
        assert!(allowed.ends_with("::/0"));
    }

    #[test]
    fn accounts_without_role_are_administrators() {
        let u: Admin = serde_json::from_str(
            r#"{"username":"a","password_hash":"h","totp_secret":"s","created_at":1}"#,
        )
        .unwrap();
        assert!(u.is_admin() && u.interfaces.is_empty() && !u.first_login());
        let json = serde_json::to_value(&u).unwrap();
        assert_eq!(json["role"], "admin");
        assert!(json.get("interfaces").is_none());
        assert!(json.get("must_change_password").is_none() && json.get("totp_pending").is_none());
        let fresh = Admin {
            totp_pending: true,
            ..u
        };
        assert!(fresh.first_login());
        assert_eq!(serde_json::to_value(&fresh).unwrap()["totp_pending"], true);
    }

    #[test]
    fn operator_assignments_follow_interfaces() {
        let mut st = State::new("k".into(), "p".into(), Settings::default());
        let mut wg1 = st.nets[0].clone();
        wg1.settings.interface = "wg1".into();
        st.nets.push(wg1);
        assert_eq!(
            check_assignments(&st, &["wg1".into(), " wg1 ".into(), String::new()]).unwrap(),
            ["wg1"]
        );
        assert!(check_assignments(&st, &["wg9".into()]).is_err());
        st.users.push(Admin {
            username: "op".into(),
            password_hash: String::new(),
            totp_secret: String::new(),
            created_at: 0,
            role: Role::Operator,
            interfaces: vec!["wg0".into(), "wg1".into()],
            must_change_password: false,
            totp_pending: false,
        });
        assert_eq!(st.admin_count(), 0);
        st.rename_assignments("wg1", "office");
        assert_eq!(st.users[0].interfaces, ["wg0", "office"]);
        st.drop_assignments("wg0");
        assert_eq!(st.users[0].interfaces, ["office"]);
    }

    #[test]
    fn expiry_disables_peer() {
        let mut p = peer("x", "10.0.0.2");
        assert!(p.active(100));
        p.expires_at = Some(100);
        assert!(p.expired(100) && !p.active(100));
        assert!(p.active(99));
        p.enabled = false;
        assert!(!p.active(0));
    }

    #[test]
    fn allocation_skips_server_and_used_ips_exactly() {
        let mut st = Net::new("a".into(), "b".into(), Settings::default());
        assert_eq!(
            st.allocate_ip().unwrap(),
            "10.0.0.2".parse::<Ipv4Addr>().unwrap()
        );
        // 10.0.0.25 used must not block 10.0.0.2 (old script substring bug)
        st.peers.push(peer("x", "10.0.0.25"));
        assert_eq!(
            st.allocate_ip().unwrap(),
            "10.0.0.2".parse::<Ipv4Addr>().unwrap()
        );
        st.peers.push(peer("y", "10.0.0.2"));
        assert_eq!(
            st.allocate_ip().unwrap(),
            "10.0.0.3".parse::<Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn allocation_reports_full_network() {
        // hosts .1 (server) and .2
        let s = Settings {
            vpn_cidr: "10.9.0.0/30".parse().unwrap(),
            ..Settings::default()
        };
        let mut st = Net::new("a".into(), "b".into(), s);
        st.peers.push(peer("x", "10.9.0.2"));
        assert!(st.allocate_ip().is_err());
    }

    #[test]
    fn peer_names_are_validated() {
        assert!(validate_peer_name("asashi-01_pc").is_ok());
        for bad in ["", "../etc", "a b", "é", &"x".repeat(33)] {
            assert!(
                validate_peer_name(bad).is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn split_allowed_ips_include_vpn_and_dedupe() {
        let mut p = peer("x", "10.0.0.2");
        p.mode = TunnelMode::Split;
        p.split_networks = vec![
            "192.168.1.0/24".parse().unwrap(),
            "192.168.1.7/24".parse().unwrap(),
        ];
        let s = Settings::default();
        assert_eq!(p.client_allowed_ips(&s), "10.0.0.0/24, 192.168.1.0/24");
        p.mode = TunnelMode::Full;
        assert_eq!(p.client_allowed_ips(&s), "0.0.0.0/0, ::/0");
    }

    #[test]
    fn ipv6_addresses_follow_ipv4_and_allowed_ips() {
        let mut s = Settings {
            ipv6: true,
            vpn_cidr6: "fd12:3456:789a::/64".parse().unwrap(),
            ..Settings::default()
        };
        assert_eq!(s.server_ip6().to_string(), "fd12:3456:789a::1");
        assert_eq!(
            s.ip6_for("10.0.0.37".parse().unwrap()).to_string(),
            "fd12:3456:789a::25"
        );
        let mut p = peer("x", "10.0.0.2");
        p.mode = TunnelMode::Split;
        p.split_networks = vec!["192.168.1.0/24".parse().unwrap()];
        assert_eq!(
            p.client_allowed_ips(&s),
            "10.0.0.0/24, 192.168.1.0/24, fd12:3456:789a::/64"
        );
        p.mode = TunnelMode::Full;
        p.exclude_private = true;
        assert!(p
            .client_allowed_ips(&s)
            .ends_with("fd12:3456:789a::/64, 2000::/3"));
        s.ipv6 = false;
        assert!(p.client_allowed_ips(&s).ends_with("::/0"), "no IPv6 leak");

        // A random ULA is a /64 inside fd00::/8
        let ula = random_ula();
        assert_eq!(ula.prefix_len(), 64);
        assert_eq!(ula.network().segments()[0] & 0xff00, 0xfd00);
        // The IPv6 prefix must be large enough for the IPv4 network
        s.vpn_cidr = "10.0.0.0/16".parse().unwrap();
        s.vpn_cidr6 = "fd00::/120".parse().unwrap();
        assert!(s.check_ipv6_prefix().is_err());
    }

    #[test]
    fn single_interface_layout_is_migrated() {
        // State file written by Cursus <= 0.7: keys, settings and peers at the top.
        let legacy = serde_json::json!({
            "version": 2,
            "server_private_key": "PRIV",
            "server_public_key": "PUB",
            "settings": Settings::default(),
            "users": [],
            "peers": [peer("asashi", "10.0.0.2")],
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, legacy.to_string()).unwrap();
        let st = State::load(&path).unwrap();
        assert_eq!(st.nets.len(), 1);
        assert_eq!(st.nets[0].name(), "wg0");
        assert_eq!(st.nets[0].server_public_key, "PUB");
        assert_eq!(st.find_peer("asashi", None).unwrap().0.name(), "wg0");
        st.save(&path).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("\"server_public_key\": \"PUB\",\n  \"settings\""));
        let back: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(back.get("settings").is_none() && back.get("peers").is_none());
        assert_eq!(State::load(&path).unwrap().nets[0].peers.len(), 1);
    }

    #[test]
    fn interface_names_are_validated() {
        for ok in ["wg0", "wg12", "labo", "site2"] {
            assert!(validate_iface_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "0wg", "wg-1", "WG0", "wg_0", "averyverylongname"] {
            assert!(validate_iface_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn legacy_single_admin_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut legacy =
            serde_json::to_value(State::new("p".into(), "q".into(), Settings::default())).unwrap();
        legacy["version"] = 1.into();
        legacy.as_object_mut().unwrap().remove("users");
        legacy["admin"] =
            serde_json::json!({"username": "admin", "password_hash": "h", "totp_secret": "S"});
        fs::write(&path, legacy.to_string()).unwrap();

        let st = State::load(&path).unwrap();
        assert!(st.admin.is_none());
        assert_eq!(st.users.len(), 1);
        assert_eq!(st.user("admin").unwrap().totp_secret, "S");
        st.save(&path).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("\"admin\":"),
            "legacy field must not be written back"
        );
        assert_eq!(State::load(&path).unwrap().users.len(), 1);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/state.json");
        let st = State::new("priv".into(), "pub".into(), Settings::default());
        st.save(&path).unwrap();
        let back = State::load(&path).unwrap();
        assert_eq!(back.nets[0].server_public_key, "pub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
