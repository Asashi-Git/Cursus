//! Export and import of one WireGuard interface (keys, settings, clients)
//! between Cursus servers.
//!
//! The file holds private keys, so it is always encrypted: the key is derived
//! from a passphrase with Argon2id and the interface is sealed with
//! ChaCha20-Poly1305. Only the format, the interface name and the client
//! count are readable without the passphrase.

use crate::state::Net;
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "cursus-interface";
const VERSION: u32 = 1;
const AAD: &[u8] = b"cursus-interface:1";

/// Argon2id cost used for new exports: 64 MiB, 3 passes.
const M_COST: u32 = 64 * 1024;
const T_COST: u32 = 3;
/// Upper bounds accepted on import, so that a crafted file cannot make the
/// server burn memory or CPU.
const MAX_M_COST: u32 = 256 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kdf {
    pub alg: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bundle {
    pub format: String,
    pub version: u32,
    /// Cursus version that wrote the file.
    pub cursus: String,
    pub created_at: u64,
    pub interface: String,
    pub peers: usize,
    pub kdf: Kdf,
    pub nonce: String,
    pub data: String,
}

pub fn check_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < 12 {
        bail!("the passphrase must be at least 12 characters");
    }
    Ok(())
}

fn derive_key(passphrase: &str, kdf: &Kdf) -> Result<[u8; 32]> {
    if kdf.alg != "argon2id" {
        bail!("unsupported key derivation {:?}", kdf.alg);
    }
    if kdf.m_cost > MAX_M_COST || kdf.t_cost > MAX_T_COST || kdf.p_cost > MAX_P_COST {
        bail!("key derivation cost too high");
    }
    let salt = B64.decode(&kdf.salt).context("damaged file (salt)")?;
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid key derivation parameters: {e}"))?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|e| anyhow::anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypt one interface with a passphrase.
pub fn export(net: &Net, passphrase: &str, now: u64) -> Result<Bundle> {
    check_passphrase(passphrase)?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let kdf = Kdf {
        alg: "argon2id".into(),
        m_cost: M_COST,
        t_cost: T_COST,
        p_cost: 1,
        salt: B64.encode(salt),
    };
    let key = derive_key(passphrase, &kdf)?;
    let plain = serde_json::to_vec(net)?;
    let data = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    Ok(Bundle {
        format: FORMAT.into(),
        version: VERSION,
        cursus: env!("CARGO_PKG_VERSION").into(),
        created_at: now,
        interface: net.name().to_string(),
        peers: net.peers.len(),
        kdf,
        nonce: B64.encode(nonce),
        data: B64.encode(data),
    })
}

/// Decrypt an exported interface. The result still has to be validated
/// against the local state before use.
pub fn import(bundle: &Bundle, passphrase: &str) -> Result<Net> {
    if bundle.format != FORMAT {
        bail!("this is not a Cursus interface export");
    }
    if bundle.version != VERSION {
        bail!(
            "export format version {} is not supported: update Cursus",
            bundle.version
        );
    }
    let key = derive_key(passphrase, &bundle.kdf)?;
    let nonce = B64.decode(&bundle.nonce).context("damaged file (nonce)")?;
    if nonce.len() != 12 {
        bail!("damaged file (nonce)");
    }
    let data = B64.decode(&bundle.data).context("damaged file (data)")?;
    let plain = ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &data,
                aad: AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("wrong passphrase or damaged file"))?;
    serde_json::from_slice(&plain).context("damaged file (content)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Peer, Settings};

    fn net() -> Net {
        let mut n = Net::new("priv".into(), "pub".into(), Settings::default());
        n.peers.push(Peer {
            name: "phone".into(),
            ..Default::default()
        });
        n
    }

    #[test]
    fn round_trip_and_wrong_passphrase() {
        let b = export(&net(), "correct horse battery", 1).unwrap();
        assert_eq!(b.peers, 1);
        assert!(!b.data.contains("priv"));
        let back = import(&b, "correct horse battery").unwrap();
        assert_eq!(back.server_private_key, "priv");
        assert_eq!(back.peers[0].name, "phone");
        let err = import(&b, "wrong horse battery").unwrap_err();
        assert!(err.to_string().contains("wrong passphrase"));
    }

    #[test]
    fn short_passphrase_and_tampering_are_refused() {
        assert!(export(&net(), "short", 1).is_err());
        let mut b = export(&net(), "correct horse battery", 1).unwrap();
        b.kdf.m_cost = 4 * 1024 * 1024;
        assert!(import(&b, "correct horse battery").is_err());
        let mut b = export(&net(), "correct horse battery", 1).unwrap();
        let mut raw = B64.decode(&b.data).unwrap();
        raw[0] ^= 1;
        b.data = B64.encode(raw);
        assert!(import(&b, "correct horse battery").is_err());
    }
}
