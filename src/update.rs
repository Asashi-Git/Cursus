//! Self-update from the project's GitHub releases.
//!
//! The CI publishes, for each `v*` tag, a static binary per architecture and
//! its SHA-256. Updating = download, verify the checksum, check that the new
//! binary runs, atomically replace the current executable, then re-exec.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = "Asashi-Git/Cursus";
const MAX_BINARY: u64 = 64 * 1024 * 1024;

/// Latest-release endpoint. Overridable for tests and mirrors.
pub fn release_api() -> String {
    std::env::var("CURSUS_UPDATE_URL")
        .unwrap_or_else(|_| format!("https://api.github.com/repos/{REPO}/releases/latest"))
}

/// Only download assets from the official release URLs, unless the endpoint
/// was explicitly overridden by the administrator.
fn allowed_asset(url: &str) -> bool {
    std::env::var_os("CURSUS_UPDATE_URL").is_some()
        || url.starts_with(&format!("https://github.com/{REPO}/releases/download/"))
}

pub fn checks_enabled() -> bool {
    std::env::var("CURSUS_UPDATE_CHECK")
        .map(|v| v != "0")
        .unwrap_or(true)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub notes_url: Option<String>,
    pub published_at: Option<String>,
    pub checked_at: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Release {
    pub version: String,
    pub notes_url: String,
    pub published_at: String,
    pub binary_url: String,
    pub checksum_url: String,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

/// Parse "v1.2.3" / "1.2.3" (pre-release suffix ignored).
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(r)
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

pub fn arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        other => bail!("no prebuilt binary for architecture {other}"),
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("cursus/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn parse_release(json: &str, arch: &str) -> Result<Release> {
    let r: GhRelease = serde_json::from_str(json).context("unexpected release format")?;
    if r.draft || r.prerelease {
        bail!("latest release is a draft or pre-release");
    }
    let name = format!("cursus-{arch}-linux");
    let find = |n: &str| {
        r.assets
            .iter()
            .find(|a| a.name == n)
            .map(|a| a.browser_download_url.clone())
    };
    let binary_url = find(&name).with_context(|| format!("release has no {name} asset"))?;
    let checksum_url = find(&format!("{name}.sha256"))
        .with_context(|| format!("release has no {name}.sha256 asset"))?;
    Ok(Release {
        version: r.tag_name.trim_start_matches('v').to_string(),
        notes_url: r.html_url,
        published_at: r.published_at.unwrap_or_default(),
        binary_url,
        checksum_url,
    })
}

pub fn fetch_latest() -> Result<Release> {
    let body = agent()
        .get(&release_api())
        .set("Accept", "application/vnd.github+json")
        .call()
        .context("cannot reach the release server")?
        .into_string()?;
    parse_release(&body, arch()?)
}

pub fn check() -> UpdateInfo {
    let mut info = UpdateInfo {
        current: CURRENT.to_string(),
        checked_at: crate::state::now(),
        ..Default::default()
    };
    match fetch_latest() {
        Ok(r) => {
            info.available = is_newer(&r.version, CURRENT);
            info.latest = Some(r.version);
            info.notes_url = Some(r.notes_url);
            info.published_at = Some(r.published_at);
        }
        Err(e) => info.error = Some(format!("{e:#}")),
    }
    info
}

fn download(url: &str) -> Result<Vec<u8>> {
    if !allowed_asset(url) {
        bail!("refusing to download from unexpected URL {url}");
    }
    let resp = agent()
        .get(url)
        .call()
        .with_context(|| format!("download failed: {url}"))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_BINARY + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_BINARY {
        bail!("downloaded file is too large");
    }
    Ok(buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Expected hash from a `sha256sum` style line.
pub fn parse_checksum(text: &str) -> Result<String> {
    let h = text
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_lowercase();
    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("malformed checksum file");
    }
    Ok(h)
}

/// Download, verify and install the latest release over `exe`.
/// Returns the installed version.
pub fn install_latest(exe: &Path) -> Result<String> {
    let rel = fetch_latest()?;
    if !is_newer(&rel.version, CURRENT) {
        bail!("already up to date ({CURRENT})");
    }
    let binary = download(&rel.binary_url)?;
    let expected = parse_checksum(&String::from_utf8_lossy(&download(&rel.checksum_url)?))?;
    let actual = sha256_hex(&binary);
    if actual != expected {
        bail!("checksum mismatch: expected {expected}, got {actual}");
    }
    replace_executable(exe, &binary)?;
    tracing::info!(from = CURRENT, to = %rel.version, "binary updated");
    Ok(rel.version)
}

/// Write the new binary next to `exe`, check it runs, then rename over `exe`
/// (atomic on the same filesystem; the running process keeps its old inode).
pub fn replace_executable(exe: &Path, binary: &[u8]) -> Result<()> {
    let dir = exe.parent().context("executable has no parent directory")?;
    let tmp: PathBuf = dir.join(".cursus-update.tmp");
    std::fs::write(&tmp, binary).with_context(|| {
        format!(
            "cannot write to {} (read-only? re-run install.sh to refresh the service file)",
            dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    let probe = std::process::Command::new(&tmp).arg("--version").output();
    let ok = matches!(&probe, Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).starts_with("cursus "));
    if !ok {
        let _ = std::fs::remove_file(&tmp);
        bail!("the downloaded binary does not run on this machine");
    }
    std::fs::rename(&tmp, exe).with_context(|| format!("cannot replace {}", exe.display()))?;
    Ok(())
}

/// Path of the running executable, captured at startup: once the file is
/// replaced, /proc/self/exe reads "... (deleted)".
pub fn executable_path() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let s = exe.to_string_lossy();
    Ok(match s.strip_suffix(" (deleted)") {
        Some(p) => PathBuf::from(p),
        None => exe,
    })
}

/// Replace the current process with the (new) executable, same arguments.
#[cfg(unix)]
pub fn reexec(exe: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let err = std::process::Command::new(exe).args(args).exec();
    Err(err.into())
}

#[cfg(not(unix))]
pub fn reexec(_exe: &Path) -> Result<()> {
    bail!("self-update restart is only supported on Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.10.0-rc1"), Some((0, 10, 0)));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("garbage", "0.1.0"));
    }

    #[test]
    fn release_json_is_parsed() {
        let json = r#"{
          "tag_name": "v0.2.0", "html_url": "https://github.com/x/y/releases/tag/v0.2.0",
          "published_at": "2026-12-05T10:00:00Z", "draft": false, "prerelease": false,
          "assets": [
            {"name": "cursus-x86_64-linux", "browser_download_url": "https://e/bin"},
            {"name": "cursus-x86_64-linux.sha256", "browser_download_url": "https://e/bin.sha256"},
            {"name": "install.sh", "browser_download_url": "https://e/install.sh"}
          ]}"#;
        let r = parse_release(json, "x86_64").unwrap();
        assert_eq!(r.version, "0.2.0");
        assert_eq!(r.binary_url, "https://e/bin");
        assert_eq!(r.checksum_url, "https://e/bin.sha256");
        assert!(parse_release(json, "aarch64").is_err());
    }

    #[test]
    fn checksum_parsing_and_hashing() {
        let h = sha256_hex(b"abc");
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            parse_checksum(&format!("{h}  cursus-x86_64-linux\n")).unwrap(),
            h
        );
        assert!(parse_checksum("nothex  file").is_err());
    }

    #[test]
    fn official_asset_urls_only() {
        if std::env::var_os("CURSUS_UPDATE_URL").is_none() {
            assert!(allowed_asset(
                "https://github.com/Asashi-Git/Cursus/releases/download/v1.0.0/cursus-x86_64-linux"
            ));
            assert!(!allowed_asset("https://evil.example/cursus"));
        }
    }
}
