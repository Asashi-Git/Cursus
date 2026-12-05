//! Admin authentication: Argon2id password + mandatory TOTP (RFC 6238),
//! server-side sessions and brute-force throttling.

use anyhow::{anyhow, bail, Result};
use argon2::password_hash::{
    rand_core::OsRng as PhOsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Sha1;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const TOTP_STEP: u64 = 30;
pub const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
pub const SESSION_MAX: Duration = Duration::from_secs(8 * 3600);
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(5 * 60);

// --- Password ----------------------------------------------------------------

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut PhOsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("hashing failed: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|parsed| {
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
        })
        .unwrap_or(false)
}

pub fn check_password_strength(password: &str) -> Result<()> {
    if password.chars().count() < 12 {
        bail!("password must be at least 12 characters");
    }
    Ok(())
}

// --- TOTP ----------------------------------------------------------------------

pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

#[cfg(test)]
pub fn totp_at(secret_b32: &str, unix_time: u64) -> Result<String> {
    let key = BASE32_NOPAD
        .decode(
            secret_b32
                .trim()
                .trim_end_matches('=')
                .to_uppercase()
                .as_bytes(),
        )
        .map_err(|_| anyhow!("invalid TOTP secret"))?;
    Ok(hotp(&key, unix_time / TOTP_STEP))
}

fn hotp(key: &[u8], counter: u64) -> String {
    let mut mac = <Hmac<Sha1>>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!("{:06}", bin % 1_000_000)
}

/// Verify a code with ±1 step tolerance. Returns the matched time step so the
/// caller can refuse replays of an already used code.
pub fn verify_totp(secret_b32: &str, code: &str, unix_time: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let key = BASE32_NOPAD
        .decode(secret_b32.trim().to_uppercase().as_bytes())
        .ok()?;
    let step = unix_time / TOTP_STEP;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .find(|s| constant_time_eq(hotp(&key, *s).as_bytes(), code.as_bytes()))
}

pub fn otpauth_url(secret_b32: &str, account: &str) -> String {
    format!(
        "otpauth://totp/Cursus:{account}?secret={secret_b32}&issuer=Cursus&algorithm=SHA1&digits=6&period={TOTP_STEP}"
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

// --- Sessions and throttling ------------------------------------------------------

struct Session {
    username: String,
    created: Instant,
    last_seen: Instant,
}

#[derive(Default)]
struct Failures {
    count: u32,
    locked_until: Option<Instant>,
}

#[derive(Default)]
pub struct Sessions {
    sessions: HashMap<String, Session>,
    failures: HashMap<IpAddr, Failures>,
    /// Last TOTP step accepted per user, to reject code replay.
    totp_steps: HashMap<String, u64>,
}

impl Sessions {
    pub fn create(&mut self, username: &str) -> String {
        self.prune();
        let token = random_token();
        let now = Instant::now();
        self.sessions.insert(
            token.clone(),
            Session {
                username: username.to_string(),
                created: now,
                last_seen: now,
            },
        );
        token
    }

    /// Username of a valid session (refreshes its idle timer).
    pub fn validate(&mut self, token: &str) -> Option<String> {
        let now = Instant::now();
        match self.sessions.get_mut(token) {
            Some(s)
                if now.duration_since(s.last_seen) < SESSION_IDLE
                    && now.duration_since(s.created) < SESSION_MAX =>
            {
                s.last_seen = now;
                Some(s.username.clone())
            }
            Some(_) => {
                self.sessions.remove(token);
                None
            }
            None => None,
        }
    }

    pub fn revoke(&mut self, token: &str) {
        self.sessions.remove(token);
    }

    /// Close every session of one user (password change, account deleted).
    pub fn revoke_user(&mut self, username: &str) {
        self.sessions.retain(|_, s| s.username != username);
    }

    /// Accept a TOTP step for `username` only once (no replay of a code).
    pub fn accept_totp_step(&mut self, username: &str, step: u64) -> bool {
        let last = self.totp_steps.entry(username.to_string()).or_insert(0);
        if step > *last {
            *last = step;
            true
        } else {
            false
        }
    }

    fn prune(&mut self) {
        let now = Instant::now();
        self.sessions.retain(|_, s| {
            now.duration_since(s.last_seen) < SESSION_IDLE
                && now.duration_since(s.created) < SESSION_MAX
        });
        self.failures
            .retain(|_, f| f.locked_until.map(|t| t > now).unwrap_or(f.count > 0));
    }

    /// Seconds left before this address may try again, if locked.
    pub fn locked(&self, ip: IpAddr) -> Option<u64> {
        let until = self.failures.get(&ip)?.locked_until?;
        let now = Instant::now();
        (until > now).then(|| (until - now).as_secs().max(1))
    }

    pub fn record_failure(&mut self, ip: IpAddr) {
        let f = self.failures.entry(ip).or_default();
        if f.locked_until.is_some_and(|t| t <= Instant::now()) {
            *f = Failures::default();
        }
        f.count += 1;
        if f.count >= MAX_FAILURES {
            f.locked_until = Some(Instant::now() + LOCKOUT);
        }
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        self.failures.remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_matches_rfc6238_vectors() {
        // RFC 6238 appendix B, SHA1 seed "12345678901234567890" (8 digits there,
        // the 6-digit value is the last 6 digits).
        let secret = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(totp_at(&secret, 59).unwrap(), "287082");
        assert_eq!(totp_at(&secret, 1111111109).unwrap(), "081804");
        assert_eq!(totp_at(&secret, 1234567890).unwrap(), "005924");
        assert_eq!(totp_at(&secret, 2000000000).unwrap(), "279037");
    }

    #[test]
    fn totp_verify_window_and_format() {
        let secret = generate_totp_secret();
        let t = 1_700_000_000;
        let code = totp_at(&secret, t).unwrap();
        assert_eq!(verify_totp(&secret, &code, t), Some(t / TOTP_STEP));
        assert!(verify_totp(&secret, &code, t + TOTP_STEP).is_some());
        assert!(verify_totp(&secret, &code, t + 3 * TOTP_STEP).is_none());
        assert!(verify_totp(&secret, "12a456", t).is_none());
        assert!(verify_totp(&secret, "", t).is_none());
    }

    #[test]
    fn password_hash_roundtrip() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not-a-hash"));
        assert!(check_password_strength("short").is_err());
    }

    #[test]
    fn lockout_after_repeated_failures() {
        let mut s = Sessions::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_FAILURES - 1 {
            s.record_failure(ip);
        }
        assert!(s.locked(ip).is_none());
        s.record_failure(ip);
        assert!(s.locked(ip).is_some());
        s.record_success(ip);
        assert!(s.locked(ip).is_none());
    }

    #[test]
    fn sessions_validate_and_revoke() {
        let mut s = Sessions::default();
        let t = s.create("alice");
        let other = s.create("bob");
        assert_eq!(s.validate(&t).as_deref(), Some("alice"));
        assert!(s.validate("nope").is_none());
        s.revoke(&t);
        assert!(s.validate(&t).is_none());
        s.revoke_user("bob");
        assert!(s.validate(&other).is_none());
    }

    #[test]
    fn totp_replay_is_tracked_per_user() {
        let mut s = Sessions::default();
        assert!(s.accept_totp_step("alice", 100));
        assert!(!s.accept_totp_step("alice", 100), "same code twice");
        assert!(!s.accept_totp_step("alice", 99), "older code");
        assert!(s.accept_totp_step("bob", 100), "other user, own counter");
        assert!(s.accept_totp_step("alice", 101));
    }
}
