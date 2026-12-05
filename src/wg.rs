//! WireGuard keys, configuration rendering and runtime statistics.

use crate::state::{Peer, State};
#[cfg(test)]
use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use std::collections::HashMap;
use std::fmt::Write;

pub struct KeyPair {
    pub private: String,
    pub public: String,
}

pub fn generate_keypair() -> KeyPair {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    // Clamp like `wg genkey` does.
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    let secret = x25519_dalek::StaticSecret::from(bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    KeyPair {
        private: B64.encode(secret.to_bytes()),
        public: B64.encode(public.as_bytes()),
    }
}

#[cfg(test)]
pub fn public_from_private(private_b64: &str) -> Result<String> {
    let raw = B64.decode(private_b64.trim())?;
    let Ok(bytes) = <[u8; 32]>::try_from(raw.as_slice()) else {
        bail!("private key must be 32 bytes");
    };
    let secret = x25519_dalek::StaticSecret::from(bytes);
    Ok(B64.encode(x25519_dalek::PublicKey::from(&secret).as_bytes()))
}

pub fn generate_psk() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

/// Configuration for `wg setconf`/`wg syncconf` (no wg-quick only keys such
/// as Address, DNS or PostUp: Cursus manages addresses and firewall itself).
pub fn render_server_conf(st: &State) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[Interface]");
    let _ = writeln!(out, "PrivateKey = {}", st.server_private_key);
    let _ = writeln!(out, "ListenPort = {}", st.settings.listen_port);
    for p in st.peers.iter().filter(|p| p.enabled) {
        let _ = writeln!(out, "\n# {}", p.name);
        let _ = writeln!(out, "[Peer]");
        let _ = writeln!(out, "PublicKey = {}", p.public_key);
        if let Some(psk) = &p.preshared_key {
            let _ = writeln!(out, "PresharedKey = {psk}");
        }
        let _ = writeln!(out, "AllowedIPs = {}/32", p.ip);
    }
    out
}

/// wg-quick compatible client configuration (import into any WireGuard app).
pub fn render_client_conf(st: &State, p: &Peer) -> String {
    let s = &st.settings;
    let mut out = String::new();
    let _ = writeln!(out, "# Cursus client: {}", p.name);
    let _ = writeln!(out, "[Interface]");
    let _ = writeln!(out, "PrivateKey = {}", p.private_key);
    let _ = writeln!(out, "Address = {}/32", p.ip);
    if !p.dns.trim().is_empty() {
        let _ = writeln!(out, "DNS = {}", p.dns.trim());
    }
    if s.mtu > 0 {
        let _ = writeln!(out, "MTU = {}", s.mtu);
    }
    let _ = writeln!(out, "\n[Peer]");
    let _ = writeln!(out, "PublicKey = {}", st.server_public_key);
    if let Some(psk) = &p.preshared_key {
        let _ = writeln!(out, "PresharedKey = {psk}");
    }
    let _ = writeln!(out, "AllowedIPs = {}", p.client_allowed_ips(&s.vpn_cidr));
    let _ = writeln!(
        out,
        "Endpoint = {}",
        format_endpoint(&s.endpoint, s.listen_port)
    );
    if s.keepalive > 0 {
        let _ = writeln!(out, "PersistentKeepalive = {}", s.keepalive);
    }
    out
}

fn format_endpoint(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}") // bare IPv6
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PeerStats {
    pub endpoint: Option<String>,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Parse `wg show <if> dump`. First line is the interface, then one line per
/// peer: pubkey, psk, endpoint, allowed-ips, handshake, rx, tx, keepalive.
pub fn parse_dump(dump: &str) -> HashMap<String, PeerStats> {
    let mut map = HashMap::new();
    for line in dump.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 8 {
            continue;
        }
        map.insert(
            f[0].to_string(),
            PeerStats {
                endpoint: (f[2] != "(none)").then(|| f[2].to_string()),
                latest_handshake: f[4].parse().unwrap_or(0),
                rx_bytes: f[5].parse().unwrap_or(0),
                tx_bytes: f[6].parse().unwrap_or(0),
            },
        );
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Settings, TunnelMode};

    fn sample() -> State {
        let kp = generate_keypair();
        let mut st = State::new(kp.private, kp.public, Settings::default());
        st.settings.endpoint = "vpn.example.org".into();
        let c = generate_keypair();
        st.peers.push(Peer {
            name: "marc".into(),
            ip: "10.0.0.2".parse().unwrap(),
            private_key: c.private,
            public_key: c.public,
            preshared_key: Some(generate_psk()),
            mode: TunnelMode::Split,
            split_networks: vec!["192.168.40.0/24".parse().unwrap()],
            dns: "192.168.0.254".into(),
            enabled: true,
            created_at: 0,
        });
        st
    }

    #[test]
    fn keys_are_valid_and_consistent() {
        let kp = generate_keypair();
        assert_eq!(B64.decode(&kp.private).unwrap().len(), 32);
        assert_eq!(public_from_private(&kp.private).unwrap(), kp.public);
        // Known vector from RFC 7748 (Alice).
        let alice = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
        assert_eq!(
            public_from_private(alice).unwrap(),
            "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
        );
    }

    #[test]
    fn server_conf_lists_only_enabled_peers_as_host_routes() {
        let mut st = sample();
        let conf = render_server_conf(&st);
        assert!(conf.contains("ListenPort = 51820"));
        assert!(conf.contains("AllowedIPs = 10.0.0.2/32"));
        assert!(conf.contains("PresharedKey = "));
        assert!(!conf.contains("Address"));
        st.peers[0].enabled = false;
        assert!(!render_server_conf(&st).contains("[Peer]"));
    }

    #[test]
    fn client_conf_matches_mode() {
        let mut st = sample();
        let conf = render_client_conf(&st, &st.peers[0]);
        assert!(conf.contains("Address = 10.0.0.2/32"));
        assert!(conf.contains("AllowedIPs = 10.0.0.0/24, 192.168.40.0/24"));
        assert!(conf.contains("Endpoint = vpn.example.org:51820"));
        assert!(conf.contains("DNS = 192.168.0.254"));
        st.peers[0].mode = TunnelMode::Full;
        st.peers[0].dns.clear();
        let conf = render_client_conf(&st, &st.peers[0]);
        assert!(conf.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(!conf.contains("DNS"));
    }

    #[test]
    fn ipv6_endpoint_is_bracketed() {
        assert_eq!(format_endpoint("2001:db8::1", 51820), "[2001:db8::1]:51820");
        assert_eq!(format_endpoint("1.2.3.4", 1), "1.2.3.4:1");
    }

    #[test]
    fn dump_is_parsed() {
        let dump = "priv\tpub\t51820\toff\n\
                    PEER1\t(none)\t1.2.3.4:5555\t10.0.0.2/32\t1700000000\t100\t200\t25\n\
                    PEER2\t(none)\t(none)\t10.0.0.3/32\t0\t0\t0\toff\n";
        let m = parse_dump(dump);
        assert_eq!(m["PEER1"].endpoint.as_deref(), Some("1.2.3.4:5555"));
        assert_eq!(m["PEER1"].rx_bytes, 100);
        assert_eq!(m["PEER2"].endpoint, None);
    }
}
