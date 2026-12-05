//! Persistent state: server settings, admin account and VPN peers.
//!
//! Everything lives in a single JSON file (default `/var/lib/cursus/state.json`),
//! written atomically with mode 0600 because it holds private keys.

use anyhow::{bail, Context, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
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
}

/// A web interface account. Every account has full administrator rights.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Admin {
    pub username: String,
    pub password_hash: String,
    /// Base32 TOTP secret.
    pub totp_secret: String,
    #[serde(default)]
    pub created_at: u64,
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
    pub private_key: String,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub mode: TunnelMode,
    /// Networks routed through the tunnel in split mode.
    pub split_networks: Vec<Ipv4Net>,
    /// Empty = no DNS line in the client config.
    pub dns: String,
    pub enabled: bool,
    pub created_at: u64,
}

impl Peer {
    pub fn client_allowed_ips(&self, vpn: &Ipv4Net) -> String {
        match self.mode {
            TunnelMode::Full => "0.0.0.0/0, ::/0".into(),
            TunnelMode::Split => {
                let mut nets: Vec<String> = vec![vpn.trunc().to_string()];
                for n in &self.split_networks {
                    let s = n.trunc().to_string();
                    if !nets.contains(&s) {
                        nets.push(s);
                    }
                }
                nets.join(", ")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    pub server_private_key: String,
    pub server_public_key: String,
    pub settings: Settings,
    /// Single account of state files written by Cursus <= 0.3; moved into
    /// `users` when loading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<Admin>,
    #[serde(default)]
    pub users: Vec<Admin>,
    pub peers: Vec<Peer>,
}

impl State {
    pub fn new(private_key: String, public_key: String, settings: Settings) -> Self {
        State {
            version: 2,
            server_private_key: private_key,
            server_public_key: public_key,
            settings,
            admin: None,
            users: Vec::new(),
            peers: Vec::new(),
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
        self.version = self.version.max(2);
        self
    }

    pub fn user(&self, username: &str) -> Option<&Admin> {
        self.users.iter().find(|u| u.username == username)
    }

    pub fn user_mut(&mut self, username: &str) -> Option<&mut Admin> {
        self.users.iter_mut().find(|u| u.username == username)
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

pub fn validate_peer_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("invalid name: 1-32 characters among letters, digits, '-' and '_'");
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
            private_key: String::new(),
            public_key: String::new(),
            preshared_key: None,
            mode: TunnelMode::Full,
            split_networks: vec![],
            dns: String::new(),
            enabled: true,
            created_at: 0,
        }
    }

    #[test]
    fn allocation_skips_server_and_used_ips_exactly() {
        let mut st = State::new("a".into(), "b".into(), Settings::default());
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
        let mut st = State::new("a".into(), "b".into(), s);
        st.peers.push(peer("x", "10.9.0.2"));
        assert!(st.allocate_ip().is_err());
    }

    #[test]
    fn peer_names_are_validated() {
        assert!(validate_peer_name("marc-01_pc").is_ok());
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
        let vpn: Ipv4Net = "10.0.0.0/24".parse().unwrap();
        assert_eq!(p.client_allowed_ips(&vpn), "10.0.0.0/24, 192.168.1.0/24");
        p.mode = TunnelMode::Full;
        assert_eq!(p.client_allowed_ips(&vpn), "0.0.0.0/0, ::/0");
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
        assert_eq!(back.server_public_key, "pub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
