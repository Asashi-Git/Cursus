//! High availability between two Cursus servers.
//!
//! - The primary pushes its whole state (interfaces with their keys, clients,
//!   users) to the secondary, sealed with ChaCha20-Poly1305 under a key derived
//!   from a shared secret. Timestamp and a growing sequence number stop replays.
//!   The payload is safe even over an unverified TLS connection.
//! - keepalived moves a virtual IP (VRRP, unicast) to the healthy node; the
//!   router forwards the WireGuard ports and routes the VPN networks to it.
//! - The secondary is read-only until it is promoted.

use crate::state::{Admin, Net};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use ipnet::Ipv4Net;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use std::time::Duration;

/// Accepted clock difference between the two nodes.
pub const MAX_SKEW: u64 = 300;
pub const KEEPALIVED_CONF: &str = "/etc/keepalived/keepalived.conf";
pub const MANAGED_MARK: &str = "# Managed by Cursus";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Primary,
    Secondary,
}

/// Cluster settings of this node (never replicated as a whole: each node
/// keeps its own role and peer address).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cluster {
    pub role: Role,
    /// URL of the other node's web interface, e.g. https://192.168.60.122.
    pub peer_url: String,
    /// Shared secret (base64url, 32 bytes).
    pub secret: String,
    /// Virtual IP with its prefix, e.g. 192.168.60.120/24 (None = no VRRP).
    #[serde(default)]
    pub vip: Option<Ipv4Net>,
    #[serde(default = "default_vrid")]
    pub vrid: u8,
    /// Interface carrying the virtual IP (empty = default route interface).
    #[serde(default)]
    pub vrrp_interface: String,
    /// Highest sequence number pushed (primary) or accepted (secondary).
    #[serde(default)]
    pub seq: u64,
    /// Incremented on each promotion: a node never accepts an older epoch.
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub last_sync: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub peer_version: Option<String>,
}

fn default_vrid() -> u8 {
    51
}

impl Cluster {
    pub fn priority(&self) -> u8 {
        match self.role {
            Role::Primary => 150,
            Role::Secondary => 100,
        }
    }
}

pub fn generate_secret() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    B64URL.encode(b)
}

pub fn validate_secret(secret: &str) -> Result<()> {
    match B64URL.decode(secret.trim()) {
        Ok(b) if b.len() == 32 => Ok(()),
        _ => bail!("invalid cluster secret (copy it from the primary)"),
    }
}

pub fn validate_peer_url(url: &str) -> Result<String> {
    let u = url.trim().trim_end_matches('/');
    let rest = u
        .strip_prefix("https://")
        .context("the other node's address must start with https://")?;
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    {
        bail!("invalid address of the other node");
    }
    Ok(u.to_string())
}

/// Host part of the peer URL, when it is an IPv4 address (VRRP unicast).
pub fn peer_ipv4(url: &str) -> Option<std::net::Ipv4Addr> {
    let host = url.strip_prefix("https://")?.split(['/', ':']).next()?;
    host.parse().ok()
}

// --- Replicated payload ------------------------------------------------------

/// What the primary replicates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Replica {
    /// State format of the sender (a node refuses a newer format).
    pub format: u32,
    pub from_version: String,
    pub epoch: u64,
    pub nets: Vec<Net>,
    pub users: Vec<Admin>,
    pub vip: Option<Ipv4Net>,
    pub vrid: u8,
    /// The secondary carries the VPN traffic after a failover: it journals
    /// it the same way. Absent from primaries older than 0.17.
    #[serde(default)]
    pub vpn_log: Option<crate::state::VpnLog>,
}

/// Sealed message on the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub seq: u64,
    pub ts: u64,
    pub nonce: String,
    pub data: String,
}

fn cipher(secret: &str) -> Result<ChaCha20Poly1305> {
    let raw = B64URL
        .decode(secret.trim())
        .context("invalid cluster secret")?;
    // Derive the AEAD key, so the secret is never used directly.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&raw).expect("HMAC accepts any key length");
    mac.update(b"cursus-cluster-sync-v1");
    let key = mac.finalize().into_bytes();
    Ok(ChaCha20Poly1305::new(Key::from_slice(&key)))
}

/// Kind of sealed message. The kind is bound to the ciphertext (AAD), so a
/// state sync can never be replayed as an update order or the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sync,
    Update,
}

fn aad(kind: Kind, seq: u64, ts: u64) -> String {
    match kind {
        // Unchanged since the first version, for nodes not yet updated.
        Kind::Sync => format!("{seq}:{ts}"),
        Kind::Update => format!("update:{seq}:{ts}"),
    }
}

pub fn seal(secret: &str, seq: u64, ts: u64, plaintext: &[u8]) -> Result<Envelope> {
    seal_kind(secret, Kind::Sync, seq, ts, plaintext)
}

pub fn open(secret: &str, env: &Envelope, now: u64, last_seq: u64) -> Result<Vec<u8>> {
    open_kind(secret, Kind::Sync, env, now, last_seq)
}

pub fn seal_kind(
    secret: &str,
    kind: Kind,
    seq: u64,
    ts: u64,
    plaintext: &[u8],
) -> Result<Envelope> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = aad(kind, seq, ts);
    let data = cipher(secret)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    Ok(Envelope {
        seq,
        ts,
        nonce: B64.encode(nonce),
        data: B64.encode(data),
    })
}

/// Check freshness and order, then decrypt. `last_seq` is the highest
/// sequence already accepted.
pub fn open_kind(
    secret: &str,
    kind: Kind,
    env: &Envelope,
    now: u64,
    last_seq: u64,
) -> Result<Vec<u8>> {
    if now.abs_diff(env.ts) > MAX_SKEW {
        bail!("message too old or clocks out of sync (check NTP on both nodes)");
    }
    if env.seq <= last_seq {
        bail!("replayed or out-of-order message");
    }
    let nonce = B64.decode(&env.nonce).context("bad nonce")?;
    if nonce.len() != 12 {
        bail!("bad nonce");
    }
    let data = B64.decode(&env.data).context("bad payload")?;
    let aad = aad(kind, env.seq, env.ts);
    cipher(secret)?
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &data,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("authentication failed: wrong cluster secret?"))
}

// --- Push to the other node ----------------------------------------------------

/// Accept any server certificate: the payload is sealed and authenticated by
/// the shared secret, so TLS only adds transport hygiene here.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn agent() -> Result<ureq::Agent> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    Ok(ureq::AgentBuilder::new()
        .tls_config(Arc::new(tls))
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("cursus/", env!("CARGO_PKG_VERSION")))
        .build())
}

/// Answer of the secondary to a push.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PushAck {
    pub version: String,
    pub role: Option<Role>,
    pub vrrp_master: bool,
    /// Random number drawn when the process starts: changes on a restart.
    #[serde(default)]
    pub boot: u64,
    /// Why the last update order failed on the secondary, if it did.
    #[serde(default)]
    pub update_error: Option<String>,
}

/// Sent by the primary: update to the latest release (the one the primary
/// is about to install), before the primary updates itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateOrder {
    pub epoch: u64,
    pub version: String,
}

/// Answer of the secondary to an update order.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateAck {
    pub version: String,
    /// false: already on that version, nothing to do.
    pub started: bool,
}

pub enum OrderError {
    /// The secondary does not answer (down, network).
    Unreachable(String),
    /// The secondary runs a version without remote update.
    Unsupported,
    Refused(String),
}

pub fn send_update(peer_url: &str, env: &Envelope) -> std::result::Result<UpdateAck, OrderError> {
    let url = format!("{}/api/cluster/update", peer_url.trim_end_matches('/'));
    let body = serde_json::to_string(env).map_err(|e| OrderError::Refused(e.to_string()))?;
    let agent = agent().map_err(|e| OrderError::Refused(format!("{e:#}")))?;
    match agent
        .post(&url)
        .set("Content-Type", "application/json")
        .send_string(&body)
    {
        Ok(resp) => {
            let text = resp.into_string().unwrap_or_default();
            serde_json::from_str(&text).map_err(|_| OrderError::Unsupported)
        }
        Err(ureq::Error::Status(404 | 405, _)) => Err(OrderError::Unsupported),
        Err(ureq::Error::Status(_, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            let msg = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(String::from))
                .unwrap_or(body);
            Err(OrderError::Refused(msg))
        }
        Err(e) => Err(OrderError::Unreachable(e.to_string())),
    }
}

pub fn push(peer_url: &str, env: &Envelope) -> Result<PushAck> {
    let url = format!("{}/api/cluster/sync", peer_url.trim_end_matches('/'));
    let body = serde_json::to_string(env)?;
    match agent()?
        .post(&url)
        .set("Content-Type", "application/json")
        .send_string(&body)
    {
        Ok(resp) => Ok(serde_json::from_str(&resp.into_string()?)?),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            let msg = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(String::from))
                .unwrap_or(body);
            bail!("the other node refused the sync ({code}): {msg}")
        }
        Err(e) => Err(anyhow::anyhow!("cannot reach the other node: {e}")),
    }
}

// --- keepalived --------------------------------------------------------------------

/// keepalived configuration: one VRRP instance holding the virtual IP, with a
/// health check that fails when a WireGuard interface of Cursus disappears.
pub fn keepalived_conf(
    c: &Cluster,
    iface: &str,
    src_ip: Option<&str>,
    exe: &str,
    state_path: &str,
) -> Option<String> {
    let vip = c.vip?;
    // VRRP authentication is a weak 8-character password; real protection
    // comes from the unicast peer list and the private LAN.
    let auth: String = B64URL
        .encode(
            <Hmac<Sha256> as Mac>::new_from_slice(c.secret.as_bytes())
                .ok()?
                .finalize()
                .into_bytes(),
        )
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let unicast = match (src_ip, peer_ipv4(&c.peer_url)) {
        (Some(src), Some(peer)) => {
            format!("    unicast_src_ip {src}\n    unicast_peer {{\n        {peer}\n    }}\n")
        }
        _ => String::new(),
    };
    Some(format!(
        "{MANAGED_MARK}: edit the high availability settings in the web interface.\n\
         global_defs {{\n    script_user root\n    enable_script_security\n}}\n\n\
         vrrp_script chk_cursus {{\n    script \"{exe} --state {state_path} cluster check\"\n    interval 2\n    fall 2\n    rise 2\n}}\n\n\
         vrrp_instance CURSUS {{\n    state BACKUP\n    interface {iface}\n    virtual_router_id {vrid}\n    priority {prio}\n    advert_int 1\n\
         {unicast}    authentication {{\n        auth_type PASS\n        auth_pass {auth}\n    }}\n    virtual_ipaddress {{\n        {vip} dev {iface}\n    }}\n    track_script {{\n        chk_cursus\n    }}\n}}\n",
        vrid = c.vrid,
        prio = c.priority(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_messages_round_trip_and_resist_tampering() {
        let secret = generate_secret();
        validate_secret(&secret).unwrap();
        let env = seal(&secret, 7, 1000, b"state").unwrap();
        assert_eq!(open(&secret, &env, 1010, 6).unwrap(), b"state");
        // Replay, old message, wrong secret, tampered sequence.
        assert!(open(&secret, &env, 1010, 7).is_err(), "replay");
        assert!(
            open(&secret, &env, 1000 + MAX_SKEW + 1, 0).is_err(),
            "too old"
        );
        assert!(
            open(&generate_secret(), &env, 1010, 0).is_err(),
            "wrong secret"
        );
        let mut bad = env.clone();
        bad.seq = 8; // AAD covers seq and ts
        assert!(open(&secret, &bad, 1010, 0).is_err(), "tampered seq");
        assert!(validate_secret("short").is_err());
    }

    #[test]
    fn sync_and_update_messages_are_not_interchangeable() {
        let secret = generate_secret();
        let order = seal_kind(&secret, Kind::Update, 3, 1000, b"order").unwrap();
        assert_eq!(
            open_kind(&secret, Kind::Update, &order, 1000, 2).unwrap(),
            b"order"
        );
        assert!(
            open(&secret, &order, 1000, 0).is_err(),
            "order read as sync"
        );
        let sync = seal(&secret, 4, 1000, b"state").unwrap();
        assert!(
            open_kind(&secret, Kind::Update, &sync, 1000, 0).is_err(),
            "sync read as order"
        );
    }

    #[test]
    fn peer_urls() {
        assert_eq!(
            validate_peer_url(" https://192.168.60.122/ ").unwrap(),
            "https://192.168.60.122"
        );
        assert!(validate_peer_url("http://x").is_err());
        assert!(validate_peer_url("https://a b").is_err());
        assert_eq!(
            peer_ipv4("https://192.168.60.122:8443").map(|i| i.to_string()),
            Some("192.168.60.122".into())
        );
        assert_eq!(peer_ipv4("https://vpn2.lan"), None);
    }

    #[test]
    fn keepalived_config_rendering() {
        let mut c = Cluster {
            role: Role::Primary,
            peer_url: "https://192.168.60.122".into(),
            secret: generate_secret(),
            vip: Some("192.168.60.120/24".parse().unwrap()),
            vrid: 51,
            vrrp_interface: String::new(),
            seq: 0,
            epoch: 0,
            last_sync: 0,
            last_error: None,
            peer_version: None,
        };
        let conf = keepalived_conf(
            &c,
            "ens18",
            Some("192.168.60.121"),
            "/usr/local/bin/cursus",
            "/var/lib/cursus/state.json",
        )
        .unwrap();
        assert!(conf.starts_with(MANAGED_MARK));
        assert!(conf.contains("priority 150"));
        assert!(conf.contains("virtual_router_id 51"));
        assert!(conf.contains("192.168.60.120/24 dev ens18"));
        assert!(conf.contains("unicast_peer {\n        192.168.60.122"));
        assert!(conf.contains(
            "\"/usr/local/bin/cursus --state /var/lib/cursus/state.json cluster check\""
        ));
        let pass = conf.lines().find(|l| l.contains("auth_pass")).unwrap();
        assert_eq!(pass.split_whitespace().nth(1).unwrap().len(), 8);
        c.role = Role::Secondary;
        assert!(keepalived_conf(&c, "ens18", None, "x", "y")
            .unwrap()
            .contains("priority 100"));
        c.vip = None;
        assert!(keepalived_conf(&c, "ens18", None, "x", "y").is_none());
    }
}
