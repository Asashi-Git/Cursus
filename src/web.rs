//! HTTPS web interface and JSON API.

use crate::auth::{self, Sessions};
use crate::cluster;
use crate::metrics;
use crate::state::{self, Peer, State, TunnelMode};
use crate::system::{self, ApplyReport, Sys};
use crate::transfer;
use crate::update::{self, UpdateInfo};
use crate::wg;

mod journal;
use anyhow::{bail, Context, Result};
use axum::extract::{ConnectInfo, Path as UrlPath, Query, Request, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_CSS: &str = include_str!("../web/app.css");
const APP_JS: &str = include_str!("../web/app.js");
const LOGO_SVG: &str = include_str!("../web/logo.svg");
const THEME_JS: &str = include_str!("../web/theme.js");
const I18N_JS: &str = include_str!("../web/i18n.js");
const COOKIE: &str = "cursus_session";
const ONLINE_WINDOW: u64 = 180;

pub struct App {
    pub state: Mutex<State>,
    pub state_path: PathBuf,
    pub sys: Sys,
    pub sessions: Mutex<Sessions>,
    pub secure_cookie: bool,
    pub apply_enabled: bool,
    pub last_report: Mutex<Option<ApplyReport>>,
    pub update_info: Mutex<UpdateInfo>,
    pub updating: AtomicBool,
    pub exe: PathBuf,
    pub metrics: std::sync::Mutex<metrics::History>,
    pub metrics_path: PathBuf,
    /// Wakes the cluster pusher after a change.
    pub sync_notify: tokio::sync::Notify,
    /// Random number drawn at start: tells the primary that this node restarted.
    pub boot: u64,
    /// Why the last update ordered by the primary failed here.
    pub update_error: std::sync::Mutex<Option<String>>,
    /// Actions of the users, and the VPN client journal.
    pub journal: crate::logs::Journal,
    /// Why the packet copies of the VPN journal cannot be read.
    pub capture_error: std::sync::Mutex<Option<String>>,
    /// Sessions in progress (VPN journal on): public key → start and the
    /// byte counters (received, sent) at that time.
    pub vpn_sessions: std::sync::Mutex<std::collections::HashMap<String, (u64, u64, u64)>>,
}

type Shared = Arc<App>;

// --- Errors ---------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError(StatusCode, String);

impl ApiError {
    fn new(code: StatusCode, msg: impl Into<String>) -> Self {
        ApiError(code, msg.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

type ApiResult<T> = std::result::Result<T, ApiError>;

// --- Router -------------------------------------------------------------------------

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(|| async { html(index_html()) }))
        .route(
            "/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/theme.js",
            get(|| async { asset("text/javascript; charset=utf-8", THEME_JS) }),
        )
        .route(
            "/i18n.js",
            get(|| async { asset("text/javascript; charset=utf-8", I18N_JS) }),
        )
        .route(
            "/logo.svg",
            get(|| async { asset("image/svg+xml", LOGO_SVG) }),
        )
        .route("/api/health", get(health))
        .route("/api/login", post(login))
        .route("/api/login/totp", post(login_totp))
        .route("/api/login/first", post(login_first))
        .route("/api/login/forget-device", post(forget_device))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/status", get(status))
        .route("/api/peers", get(list_peers).post(create_peer))
        .route(
            "/api/peers/{name}",
            get(get_peer).patch(update_peer).delete(delete_peer),
        )
        .route("/api/peers/{name}/config", get(peer_config))
        .route("/api/peers/{name}/qr", get(peer_qr))
        .route("/api/peers/{name}/rotate", post(rotate_peer))
        .route("/api/peers/{name}/activity", get(journal::peer_activity))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route(
            "/api/interfaces",
            get(list_interfaces).post(create_interface),
        )
        .route(
            "/api/interfaces/{iface}",
            axum::routing::delete(delete_interface).patch(rename_interface),
        )
        .route("/api/interfaces/{iface}/export", post(export_interface))
        .route("/api/interfaces/{iface}/state", post(set_interface_state))
        .route(
            "/api/interfaces/import",
            post(import_interface).layer(axum::extract::DefaultBodyLimit::max(32 << 20)),
        )
        .route("/api/account/password", post(change_password))
        .route("/api/users", get(list_users).post(create_user))
        .route(
            "/api/users/{username}",
            axum::routing::delete(delete_user).patch(update_user),
        )
        .route("/api/users/{username}/totp", post(reset_user_totp))
        .route("/api/update", get(get_update).post(run_update))
        .route("/api/update/check", post(check_update))
        .route("/api/metrics", get(get_metrics))
        .route("/api/cluster", get(get_cluster).put(put_cluster))
        .route("/api/cluster/sync", post(cluster_sync))
        .route("/api/cluster/update", post(cluster_update))
        .route("/api/cluster/sync-now", post(cluster_sync_now))
        .route("/api/cluster/promote", post(cluster_promote))
        .route("/api/cluster/demote", post(cluster_demote))
        .route(
            "/api/logs/settings",
            get(journal::get_log_settings).put(journal::put_log_settings),
        )
        .route("/api/logs/{kind}", get(journal::get_logs))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            journal::audit_layer,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
}

/// The page, with the version in the asset URLs so that browsers load the
/// new scripts and styles right after an update instead of a cached copy.
fn index_html() -> &'static str {
    static PAGE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PAGE.get_or_init(|| {
        let v = env!("CARGO_PKG_VERSION");
        ["/app.css", "/app.js", "/i18n.js", "/theme.js"]
            .iter()
            .fold(INDEX_HTML.to_string(), |page, a| {
                page.replace(&format!("\"{a}\""), &format!("\"{a}?v={v}\""))
            })
    })
}

fn html(body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

fn asset(ctype: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, ctype),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    );
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    res
}

// --- Auth helpers ---------------------------------------------------------------------

fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
}

/// Require a valid session; mutating requests also need the `X-Cursus`
/// header, which browsers cannot send cross-site without CORS (CSRF guard).
/// Returns the logged-in username.
async fn guard(app: &App, method: &Method, headers: &HeaderMap) -> ApiResult<String> {
    let token = session_token(headers)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "not authenticated"))?;
    let username = app
        .sessions
        .lock()
        .await
        .validate(&token)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "session expired"))?;
    if method != Method::GET && headers.get("x-cursus").map(|v| v.as_bytes()) != Some(b"1") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "missing X-Cursus header",
        ));
    }
    Ok(username)
}

/// The signed-in account. Its role is read from the state at every request,
/// so a role change applies right away.
struct Caller {
    username: String,
    admin: bool,
    interfaces: Vec<String>,
}

impl Caller {
    fn manages(&self, iface: &str) -> bool {
        self.admin || self.interfaces.iter().any(|i| i == iface)
    }
}

async fn caller(app: &App, method: &Method, headers: &HeaderMap) -> ApiResult<Caller> {
    let username = guard(app, method, headers).await?;
    let st = app.state.lock().await;
    let u = st
        .user(&username)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "account no longer exists"))?;
    Ok(Caller {
        admin: u.is_admin(),
        interfaces: u.interfaces.clone(),
        username,
    })
}

/// Like `guard`, for actions reserved to administrators.
async fn guard_admin(app: &App, method: &Method, headers: &HeaderMap) -> ApiResult<String> {
    let c = caller(app, method, headers).await?;
    if !c.admin {
        return Err(forbidden_admin());
    }
    Ok(c.username)
}

fn forbidden_admin() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "only an administrator can do this")
}

/// Hash checked for unknown usernames so that every login attempt costs the
/// same time (no username enumeration through timing).
fn dummy_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| auth::hash_password(&auth::random_token()).unwrap_or_default())
}

/// Check the current user's TOTP code for sensitive actions. The caller is
/// already logged in, so the code that opened the session is accepted again
/// (replay protection applies to logins).
async fn confirm_code(app: &App, username: &str, code: &str) -> ApiResult<()> {
    let secret = app
        .state
        .lock()
        .await
        .user(username)
        .map(|u| u.totp_secret.clone())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "account no longer exists"))?;
    auth::verify_totp(&secret, code, state::now())
        .map(|_| ())
        .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "wrong authentication code"))
}

fn cookie_header(app: &App, token: &str, max_age: u64) -> HeaderValue {
    let secure = if app.secure_cookie { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    ))
    .expect("cookie header is ASCII")
}

// --- Handlers: auth ------------------------------------------------------------------------

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

const TRUST_COOKIE: &str = "cursus_trust";

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn trust_cookie_header(app: &App, value: &str, max_age: u64) -> HeaderValue {
    let secure = if app.secure_cookie { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{TRUST_COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    ))
    .expect("cookie header is ASCII")
}

fn require_cursus_header(headers: &HeaderMap) -> ApiResult<()> {
    if headers.get("x-cursus").map(|v| v.as_bytes()) != Some(b"1") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "missing X-Cursus header",
        ));
    }
    Ok(())
}

async fn check_lockout(app: &App, ip: IpAddr) -> ApiResult<()> {
    if let Some(wait) = app.sessions.lock().await.locked(ip) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!("too many attempts, retry in {wait}s"),
        ));
    }
    Ok(())
}

/// Username of a valid "trusted device" cookie, if any.
async fn trusted_user(app: &App, headers: &HeaderMap) -> Option<String> {
    let cookie = cookie_value(headers, TRUST_COOKIE)?;
    let st = app.state.lock().await;
    auth::verify_trust(&st.cookie_key, &cookie, state::now(), |u| {
        st.user(u)
            .map(|a| auth::credential_fingerprint(&a.password_hash, &a.totp_secret))
    })
}

/// Open a session; optionally remember this device for `remember` hours.
async fn open_session(
    app: &App,
    ip: IpAddr,
    username: &str,
    remember: Option<u64>,
) -> ApiResult<Response> {
    let token = {
        let mut sessions = app.sessions.lock().await;
        sessions.record_success(ip);
        sessions.create(username)
    };
    let mut res = Json(json!({ "username": username })).into_response();
    res.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(app, &token, auth::SESSION_MAX.as_secs()),
    );
    if let Some(hours) = remember {
        let st = app.state.lock().await;
        if let Some(u) = st.user(username) {
            let fp = auth::credential_fingerprint(&u.password_hash, &u.totp_secret);
            let expiry = state::now() + hours * 3600;
            let value = auth::sign_trust(&st.cookie_key, username, expiry, &fp);
            res.headers_mut().append(
                header::SET_COOKIE,
                trust_cookie_header(app, &value, hours * 3600),
            );
        }
    }
    tracing::info!(%ip, %username, remember_hours = ?remember, "logged in");
    Ok(res)
}

fn parse_remember(hours: Option<u64>) -> ApiResult<Option<u64>> {
    match hours {
        None | Some(0) => Ok(None),
        Some(h) if auth::TRUST_HOURS.contains(&h) => Ok(Some(h)),
        Some(_) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "remember must be 1, 3, 6 or 24 hours",
        )),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    /// Optional: with a code the login is done in one step.
    #[serde(default)]
    code: Option<String>,
    /// Hours during which this device skips the 2FA step (1, 3, 6, 24).
    #[serde(default)]
    remember_hours: Option<u64>,
}

/// Step 1: username and password. Answers either a session (trusted device,
/// or code given) or a challenge for the 2FA step.
async fn login(
    AxState(app): AxState<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> ApiResult<Response> {
    require_cursus_header(&headers)?;
    let ip: IpAddr = addr.ip();
    check_lockout(&app, ip).await?;
    let remember = parse_remember(req.remember_hours)?;
    let user = app.state.lock().await.user(req.username.trim()).cloned();
    // Always run the (slow) hash check, even for an unknown username.
    let pw_hash = user
        .as_ref()
        .map(|u| u.password_hash.clone())
        .unwrap_or_else(|| dummy_hash().to_string());
    let pw = req.password.clone();
    let pw_ok = tokio::task::spawn_blocking(move || auth::verify_password(&pw, &pw_hash))
        .await
        .unwrap_or(false);
    let Some(user) = user.filter(|_| pw_ok) else {
        app.sessions.lock().await.record_failure(ip);
        tracing::warn!(%ip, username = %req.username, "failed login (password)");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid username or password",
        ));
    };
    // First sign-in: own password and/or own 2FA before any session (no
    // shortcut: neither the one-step login nor a trusted device).
    if user.first_login() {
        let challenge = app.sessions.lock().await.create_pending(&user.username, ip);
        let mut body = json!({
            "first_login": true,
            "challenge": challenge,
            "username": user.username,
            "change_password": user.must_change_password,
            "setup_totp": user.totp_pending,
        });
        if user.totp_pending {
            body["enrollment"] = totp_enrollment(&user.username, &user.totp_secret);
        }
        return Ok(Json(body).into_response());
    }
    // One-step login (code given with the password): CLI, scripts, tests.
    if let Some(code) = req.code.as_deref().filter(|c| !c.trim().is_empty()) {
        return verify_code_and_open(&app, ip, &user, code, remember).await;
    }
    // Trusted device: the 2FA step is skipped until the cookie expires.
    if trusted_user(&app, &headers).await.as_deref() == Some(user.username.as_str()) {
        return open_session(&app, ip, &user.username, None).await;
    }
    let challenge = app.sessions.lock().await.create_pending(&user.username, ip);
    Ok(Json(json!({ "totp_required": true, "challenge": challenge })).into_response())
}

async fn verify_code_and_open(
    app: &App,
    ip: IpAddr,
    user: &state::Admin,
    code: &str,
    remember: Option<u64>,
) -> ApiResult<Response> {
    let step = auth::verify_totp(&user.totp_secret, code, state::now());
    let accepted = {
        let mut sessions = app.sessions.lock().await;
        let ok = step.is_some_and(|s| sessions.accept_totp_step(&user.username, s));
        if !ok {
            sessions.record_failure(ip);
        }
        ok
    };
    if !accepted {
        tracing::warn!(%ip, username = %user.username, "failed login (2FA code)");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "wrong or already used authentication code",
        ));
    }
    open_session(app, ip, &user.username, remember).await
}

#[derive(Deserialize)]
struct TotpReq {
    challenge: String,
    code: String,
    #[serde(default)]
    remember_hours: Option<u64>,
}

/// Step 2: the 2FA code for a challenge returned by step 1.
async fn login_totp(
    AxState(app): AxState<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TotpReq>,
) -> ApiResult<Response> {
    require_cursus_header(&headers)?;
    let ip: IpAddr = addr.ip();
    check_lockout(&app, ip).await?;
    let remember = parse_remember(req.remember_hours)?;
    let username = app
        .sessions
        .lock()
        .await
        .pending_user(&req.challenge, ip)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "login expired: enter your password again",
            )
        })?;
    let user = app
        .state
        .lock()
        .await
        .user(&username)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "account no longer exists"))?;
    let res = verify_code_and_open(&app, ip, &user, &req.code, remember).await?;
    app.sessions.lock().await.finish_pending(&req.challenge);
    Ok(res)
}

#[derive(Deserialize)]
struct FirstLoginReq {
    challenge: String,
    /// Code of the authenticator app (just registered, or the usual one).
    code: String,
    /// Required when the password was temporary.
    #[serde(default)]
    new_password: Option<String>,
}

/// Step 2 of a first sign-in: the user's own password and/or the first code
/// of the authenticator app they just registered, then a session.
async fn login_first(
    AxState(app): AxState<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FirstLoginReq>,
) -> ApiResult<Response> {
    require_cursus_header(&headers)?;
    let ip: IpAddr = addr.ip();
    check_lockout(&app, ip).await?;
    let expired = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "login expired: enter your password again",
        )
    };
    let username = app
        .sessions
        .lock()
        .await
        .pending_user(&req.challenge, ip)
        .ok_or_else(expired)?;
    let user = app
        .state
        .lock()
        .await
        .user(&username)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "account no longer exists"))?;
    if !user.first_login() {
        return Err(expired());
    }
    ensure_writable(&*app.state.lock().await)?;
    let new_hash = match (user.must_change_password, req.new_password) {
        (false, _) => None,
        (true, None) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "choose your own password",
            ))
        }
        (true, Some(pw)) => {
            auth::check_password_strength(&pw)?;
            let (old, pw2) = (user.password_hash.clone(), pw.clone());
            let same = tokio::task::spawn_blocking(move || auth::verify_password(&pw2, &old))
                .await
                .unwrap_or(false);
            if same {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "choose a password different from the temporary one",
                ));
            }
            Some(
                tokio::task::spawn_blocking(move || auth::hash_password(&pw))
                    .await
                    .map_err(|e| {
                        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                    })??,
            )
        }
    };
    // The code proves the authenticator app holds the secret.
    let step = auth::verify_totp(&user.totp_secret, &req.code, state::now());
    let accepted = {
        let mut sessions = app.sessions.lock().await;
        let ok = step.is_some_and(|s| sessions.accept_totp_step(&user.username, s));
        if !ok {
            sessions.record_failure(ip);
        }
        ok
    };
    if !accepted {
        tracing::warn!(%ip, %username, "failed first sign-in (2FA code)");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "wrong or already used authentication code",
        ));
    }
    {
        let mut st = app.state.lock().await;
        let mut new = st.clone();
        let u = new
            .user_mut(&username)
            .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "account no longer exists"))?;
        if let Some(h) = new_hash {
            u.password_hash = h;
        }
        u.must_change_password = false;
        u.totp_pending = false;
        new.save(&app.state_path)?;
        *st = new;
    }
    app.sync_notify.notify_one();
    app.sessions.lock().await.finish_pending(&req.challenge);
    tracing::info!(%ip, %username, "first sign-in completed");
    open_session(&app, ip, &username, None).await
}

/// Stop trusting this device: the next login asks for the 2FA code again.
async fn forget_device(AxState(app): AxState<Shared>) -> Response {
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, trust_cookie_header(&app, "", 0));
    res
}

async fn logout(AxState(app): AxState<Shared>, headers: HeaderMap) -> Response {
    if let Some(t) = session_token(&headers) {
        app.sessions.lock().await.revoke(&t);
    }
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, cookie_header(&app, "", 0));
    res
}

async fn me(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let c = caller(&app, &method, &headers).await?;
    // Only administrators can act on the disk: only they are told about it.
    let disk = if c.admin {
        system::disk_space(app.journal.dir()).map(|d| {
            json!({
                "free": d.free,
                "total": d.total,
                "low": d.free < system::DISK_LOW,
            })
        })
    } else {
        None
    };
    Ok(Json(json!({
        "username": c.username,
        "role": if c.admin { state::Role::Admin } else { state::Role::Operator },
        "interfaces": c.interfaces,
        "disk": disk,
    })))
}

#[derive(Deserialize)]
struct PasswordReq {
    current: String,
    new: String,
    code: String,
}

async fn change_password(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<PasswordReq>,
) -> ApiResult<StatusCode> {
    let username = guard(&app, &method, &headers).await?;
    ensure_writable(&*app.state.lock().await)?;
    auth::check_password_strength(&req.new)?;
    let current_hash = app
        .state
        .lock()
        .await
        .user(&username)
        .map(|u| u.password_hash.clone())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "account no longer exists"))?;
    if !auth::verify_password(&req.current, &current_hash) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "wrong password"));
    }
    confirm_code(&app, &username, &req.code).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    if let Some(u) = new.user_mut(&username) {
        u.password_hash = auth::hash_password(&req.new)?;
        u.must_change_password = false;
    }
    new.save(&app.state_path)?;
    *st = new;
    app.sessions.lock().await.revoke_user(&username);
    tracing::info!(%username, "password changed");
    Ok(StatusCode::NO_CONTENT)
}

// --- Handlers: users -------------------------------------------------------------------------

#[derive(Serialize)]
struct UserView {
    username: String,
    created_at: u64,
    you: bool,
    role: state::Role,
    interfaces: Vec<String>,
    /// Has not signed in yet to choose a password or set up the 2FA.
    first_login: bool,
}

/// Secret to show once so the user can register it in an authenticator app.
fn totp_enrollment(username: &str, secret: &str) -> serde_json::Value {
    let url = auth::otpauth_url(secret, username);
    let qr = qrcode::QrCode::new(url.as_bytes())
        .map(|c| {
            c.render::<qrcode::render::svg::Color>()
                .min_dimensions(220, 220)
                .build()
        })
        .unwrap_or_default();
    json!({ "username": username, "totp_secret": secret, "otpauth_url": url, "qr_svg": qr })
}

async fn list_users(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<UserView>>> {
    let me = guard_admin(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    Ok(Json(
        st.users
            .iter()
            .map(|u| UserView {
                username: u.username.clone(),
                created_at: u.created_at,
                you: u.username == me,
                role: u.role,
                interfaces: u.interfaces.clone(),
                first_login: u.first_login(),
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct NewUserReq {
    username: String,
    password: String,
    /// Default: administrator.
    #[serde(default)]
    role: state::Role,
    /// Interfaces of an operator.
    #[serde(default)]
    interfaces: Vec<String>,
    /// The user replaces this password at the first sign-in.
    #[serde(default)]
    temporary_password: bool,
    /// The user registers the 2FA at the first sign-in (the QR code is not
    /// shown to the administrator).
    #[serde(default)]
    self_2fa: bool,
    /// TOTP code of the user performing the action.
    code: String,
}

/// Interfaces kept for a role: an operator needs at least one, an
/// administrator manages them all.
fn role_interfaces(st: &State, role: state::Role, list: &[String]) -> ApiResult<Vec<String>> {
    if role == state::Role::Admin {
        return Ok(Vec::new());
    }
    let list = state::check_assignments(st, list)?;
    if list.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "an operator needs at least one interface",
        ));
    }
    Ok(list)
}

async fn create_user(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<NewUserReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let me = guard_admin(&app, &method, &headers).await?;
    ensure_writable(&*app.state.lock().await)?;
    let username = req.username.trim().to_string();
    state::validate_peer_name(&username).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid username: 1-32 characters among letters, digits, '-', '_' and '.'",
        )
    })?;
    auth::check_password_strength(&req.password)?;
    if app.state.lock().await.user(&username).is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("user {username:?} already exists"),
        ));
    }
    role_interfaces(&*app.state.lock().await, req.role, &req.interfaces)?;
    confirm_code(&app, &me, &req.code).await?;
    let password = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || auth::hash_password(&password))
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    let secret = auth::generate_totp_secret();
    let mut st = app.state.lock().await;
    if st.user(&username).is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "user already exists"));
    }
    let interfaces = role_interfaces(&st, req.role, &req.interfaces)?;
    let mut new = st.clone();
    new.users.push(state::Admin {
        username: username.clone(),
        password_hash: hash,
        totp_secret: secret.clone(),
        created_at: state::now(),
        role: req.role,
        interfaces,
        must_change_password: req.temporary_password,
        totp_pending: req.self_2fa,
    });
    new.save(&app.state_path)?;
    *st = new;
    app.sync_notify.notify_one();
    tracing::info!(by = %me, %username, role = ?req.role, "user created");
    // With self-enrollment the secret is shown to the user only.
    let body = if req.self_2fa {
        json!({ "username": username, "self_2fa": true })
    } else {
        totp_enrollment(&username, &secret)
    };
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(Deserialize)]
struct RoleReq {
    role: state::Role,
    #[serde(default)]
    interfaces: Vec<String>,
    code: String,
}

/// Change the role of another account, or the interfaces of an operator.
async fn update_user(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(username): UrlPath<String>,
    Json(req): Json<RoleReq>,
) -> ApiResult<Json<UserView>> {
    let me = guard_admin(&app, &method, &headers).await?;
    ensure_writable(&*app.state.lock().await)?;
    if username == me {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "you cannot change your own role",
        ));
    }
    {
        let st = app.state.lock().await;
        if st.user(&username).is_none() {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "user not found"));
        }
        role_interfaces(&st, req.role, &req.interfaces)?;
    }
    confirm_code(&app, &me, &req.code).await?;
    let mut st = app.state.lock().await;
    let interfaces = role_interfaces(&st, req.role, &req.interfaces)?;
    let mut new = st.clone();
    let u = new
        .user_mut(&username)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "user not found"))?;
    u.role = req.role;
    u.interfaces = interfaces;
    let view = UserView {
        username: u.username.clone(),
        created_at: u.created_at,
        you: false,
        role: u.role,
        interfaces: u.interfaces.clone(),
        first_login: u.first_login(),
    };
    if new.admin_count() == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot remove the last administrator",
        ));
    }
    new.save(&app.state_path)?;
    *st = new;
    app.sync_notify.notify_one();
    tracing::info!(by = %me, %username, role = ?req.role, "user role changed");
    Ok(Json(view))
}

#[derive(Deserialize)]
struct CodeReq {
    code: String,
}

async fn delete_user(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(username): UrlPath<String>,
    Json(req): Json<CodeReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    ensure_writable(&*app.state.lock().await)?;
    if username == me {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "you cannot delete your own account",
        ));
    }
    {
        let st = app.state.lock().await;
        let Some(u) = st.user(&username) else {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "user not found"));
        };
        if u.is_admin() && st.admin_count() <= 1 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot delete the last administrator",
            ));
        }
    }
    confirm_code(&app, &me, &req.code).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    new.users.retain(|u| u.username != username);
    new.save(&app.state_path)?;
    *st = new;
    app.sessions.lock().await.revoke_user(&username);
    tracing::info!(by = %me, %username, "user deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// New TOTP secret for a user who lost their authenticator (closes their sessions).
async fn reset_user_totp(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(username): UrlPath<String>,
    Json(req): Json<CodeReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let me = guard_admin(&app, &method, &headers).await?;
    ensure_writable(&*app.state.lock().await)?;
    if username == me {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "ask another user, or use `cursus reset-admin` on the server",
        ));
    }
    if app.state.lock().await.user(&username).is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "user not found"));
    }
    confirm_code(&app, &me, &req.code).await?;
    let secret = auth::generate_totp_secret();
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    match new.user_mut(&username) {
        Some(u) => {
            u.totp_secret = secret.clone();
            u.totp_pending = false;
        }
        None => return Err(ApiError::new(StatusCode::NOT_FOUND, "user not found")),
    }
    new.save(&app.state_path)?;
    *st = new;
    app.sessions.lock().await.revoke_user(&username);
    tracing::info!(by = %me, %username, "2FA reset");
    Ok(Json(totp_enrollment(&username, &secret)))
}

// --- Handlers: status ------------------------------------------------------------------------

#[derive(Serialize)]
struct PeerView {
    name: String,
    interface: String,
    ip: String,
    public_key: String,
    mode: TunnelMode,
    split_networks: Vec<String>,
    dns: String,
    enabled: bool,
    expired: bool,
    has_psk: bool,
    has_private_key: bool,
    created_at: u64,
    description: String,
    exclude_private: bool,
    routed_networks: Vec<String>,
    restrict: bool,
    keepalive: Option<u16>,
    mtu: Option<u16>,
    endpoint_override: Option<String>,
    ip6: Option<String>,
    expires_at: Option<u64>,
    listen_port: Option<u16>,
    table: Option<String>,
    fwmark: Option<String>,
    pre_up: String,
    post_up: String,
    pre_down: String,
    post_down: String,
    server_keepalive: Option<u16>,
    online: bool,
    latest_handshake: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    endpoint: Option<String>,
}

fn peer_view(
    p: &Peer,
    settings: &state::Settings,
    stats: &std::collections::HashMap<String, wg::PeerStats>,
) -> PeerView {
    let s = stats.get(&p.public_key).cloned().unwrap_or_default();
    let now = state::now();
    PeerView {
        name: p.name.clone(),
        interface: settings.interface.clone(),
        ip: p.ip.to_string(),
        public_key: p.public_key.clone(),
        mode: p.mode,
        split_networks: p.split_networks.iter().map(|n| n.to_string()).collect(),
        dns: p.dns.clone(),
        enabled: p.enabled,
        expired: p.expired(now),
        has_psk: p.preshared_key.is_some(),
        has_private_key: p.has_private_key(),
        created_at: p.created_at,
        description: p.description.clone(),
        exclude_private: p.exclude_private,
        routed_networks: p.routed_networks.iter().map(|n| n.to_string()).collect(),
        restrict: p.restrict,
        keepalive: p.keepalive,
        mtu: p.mtu,
        endpoint_override: p.endpoint.clone(),
        ip6: settings.ipv6.then(|| settings.ip6_for(p.ip).to_string()),
        expires_at: p.expires_at,
        listen_port: p.listen_port,
        table: p.table.clone(),
        fwmark: p.fwmark.clone(),
        pre_up: p.pre_up.clone(),
        post_up: p.post_up.clone(),
        pre_down: p.pre_down.clone(),
        post_down: p.post_down.clone(),
        server_keepalive: p.server_keepalive,
        online: p.active(now)
            && s.latest_handshake > 0
            && now.saturating_sub(s.latest_handshake) < ONLINE_WINDOW,
        latest_handshake: s.latest_handshake,
        rx_bytes: s.rx_bytes,
        tx_bytes: s.tx_bytes,
        endpoint: s.endpoint,
    }
}

async fn status(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let first = st.nets.first().ok_or_else(no_interface)?;
    let net = tokio::task::block_in_place(|| system::detect_net(&app.sys, &first.settings));
    let stats = tokio::task::block_in_place(|| all_stats(&app, &st));
    // With high availability the router must use the virtual IP as gateway.
    let gateway = st
        .cluster
        .as_ref()
        .and_then(|c| c.vip)
        .map(|v| v.addr().to_string())
        .unwrap_or_else(|| net.lan_ip.clone());
    let lan6 = if net.lan_ip6.is_empty() {
        "<server LAN IPv6>".to_string()
    } else {
        net.lan_ip6.clone()
    };
    let mut ifaces = Vec::new();
    let (mut total, mut online) = (0, 0);
    for n in st.nets.iter().filter(|n| c.manages(n.name())) {
        let s = &n.settings;
        let up = tokio::task::block_in_place(|| system::interface_up(&app.sys, &s.interface));
        let views: Vec<PeerView> = n.peers.iter().map(|p| peer_view(p, s, &stats)).collect();
        let n_online = views.iter().filter(|v| v.online).count();
        total += views.len();
        online += n_online;
        ifaces.push(json!({
            "interface": s.interface,
            "up": up,
            "enabled": n.enabled,
            "public_key": n.server_public_key,
            "endpoint": s.endpoint,
            "listen_port": s.listen_port,
            "vpn_cidr": s.vpn_cidr.trunc().to_string(),
            "server_ip": s.server_ip().to_string(),
            "nat": s.nat,
            "route_hint": system::route_hint(s, &gateway),
            "ipv6": s.ipv6,
            "nat6": s.nat6,
            "vpn_cidr6": s.vpn_cidr6.trunc().to_string(),
            "server_ip6": s.server_ip6().to_string(),
            "route_hint6": format!("{} via {lan6}", s.vpn_cidr6.trunc()),
            "peers_total": views.len(),
            "peers_online": n_online,
        }));
    }
    let report = app.last_report.lock().await.clone();
    let forwarding = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    // Top-level fields describe the first interface (dashboard summary).
    let mut out = ifaces.first().cloned().unwrap_or_else(|| json!({}));
    let extra = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "interfaces": ifaces,
        "firewall": report.as_ref().map(|r| format!("{:?}", r.backend).to_lowercase()),
        "warnings": if c.admin { report.map(|r| r.warnings).unwrap_or_default() } else { Vec::new() },
        "wan_interface": net.wan_interface,
        "lan_ip": net.lan_ip,
        // What the router sends the VPN networks to: the virtual IP in high
        // availability, else the LAN IP of this server.
        "gateway": gateway,
        "lan_ip6": net.lan_ip6,
        "forwarding": forwarding,
        "apply_enabled": app.apply_enabled,
        "cluster_role": st.cluster.as_ref().map(|c| c.role),
        "hostname": system::hostname(),
        // Reached through the virtual IP, this is the server answering now.
        "holds_vip": st
            .cluster
            .as_ref()
            .and_then(|c| c.vip)
            .is_some_and(|v| tokio::task::block_in_place(|| system::holds_vip(&app.sys, &v))),
        "peers_total": total,
        "peers_online": online,
    });
    if let (Some(o), Some(e)) = (out.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    Ok(Json(out))
}

fn no_interface() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "no WireGuard interface configured")
}

/// Runtime statistics of every interface, by peer public key.
fn all_stats(app: &App, st: &State) -> std::collections::HashMap<String, wg::PeerStats> {
    let mut stats = std::collections::HashMap::new();
    for n in &st.nets {
        stats.extend(system::peer_stats(&app.sys, n.name()));
    }
    stats
}

// --- Handlers: peers ------------------------------------------------------------------------

async fn list_peers(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<PeerView>>> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let stats = tokio::task::block_in_place(|| all_stats(&app, &st));
    Ok(Json(
        st.nets
            .iter()
            .filter(|n| c.manages(n.name()))
            .flat_map(|n| n.peers.iter().map(|p| peer_view(p, &n.settings, &stats)))
            .collect(),
    ))
}

async fn get_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<IfaceQuery>,
) -> ApiResult<Json<PeerView>> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let (n, p) = visible_peer(&st, &c, &name, q.interface.as_deref())?;
    let stats = tokio::task::block_in_place(|| system::peer_stats(&app.sys, n.name()));
    Ok(Json(peer_view(p, &n.settings, &stats)))
}

fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "client not found")
}

/// A client of an interface the caller manages; the others look missing.
/// The same name may exist on several interfaces: `iface` picks one, and is
/// required when the name is ambiguous.
fn visible_peer<'a>(
    st: &'a State,
    c: &Caller,
    name: &str,
    iface: Option<&str>,
) -> ApiResult<(&'a state::Net, &'a Peer)> {
    let iface = iface.filter(|i| !i.is_empty());
    let found: Vec<_> = st
        .peers_named(name)
        .into_iter()
        .filter(|(n, _)| c.manages(n.name()) && iface.map_or(true, |i| n.name() == i))
        .collect();
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(not_found()),
        many => Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "several clients are named {name}: give the interface ({})",
                many.iter()
                    .map(|(n, _)| n.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

/// Routes to networks behind a client change the routing table of the host:
/// operators cannot add or change them.
fn check_operator_input(c: &Caller, current: &[Ipv4Net], input: &PeerInput) -> ApiResult<()> {
    if c.admin {
        return Ok(());
    }
    if let Some(nets) = &input.routed_networks {
        if parse_networks(nets)? != current {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only an administrator can route networks to a client",
            ));
        }
    }
    Ok(())
}

/// Client fields sent by the UI/CLI. `None` = unchanged. For the optional
/// numeric/text overrides an empty string resets to the server default.
#[derive(Deserialize, Default)]
pub struct PeerInput {
    pub name: Option<String>,
    pub mode: Option<TunnelMode>,
    pub split_networks: Option<Vec<String>>,
    pub dns: Option<String>,
    pub preshared_key: Option<bool>,
    pub enabled: Option<bool>,
    /// Fixed VPN address (empty = first free one).
    pub ip: Option<String>,
    /// Public key generated on the device (empty = generate a key pair).
    pub public_key: Option<String>,
    pub description: Option<String>,
    pub exclude_private: Option<bool>,
    pub routed_networks: Option<Vec<String>>,
    pub restrict: Option<bool>,
    pub keepalive: Option<String>,
    pub mtu: Option<String>,
    pub endpoint: Option<String>,
    /// Unix time, empty = never.
    pub expires_at: Option<String>,
    pub listen_port: Option<String>,
    pub table: Option<String>,
    pub fwmark: Option<String>,
    pub pre_up: Option<String>,
    pub post_up: Option<String>,
    pub pre_down: Option<String>,
    pub post_down: Option<String>,
    pub server_keepalive: Option<String>,
    /// Interface of a new client (default: the first one).
    pub interface: Option<String>,
}

/// wg-quick `Table`: off, auto, a table number or a table name.
fn validate_table(raw: &str) -> Result<Option<String>> {
    let v = raw.trim();
    if v.is_empty() {
        return Ok(None);
    }
    let ok = v == "off"
        || v == "auto"
        || v.parse::<u32>().is_ok_and(|n| n > 0)
        || (v.len() <= 32
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    if !ok {
        bail!("invalid routing table {v:?} (off, auto, a number or a name)");
    }
    Ok(Some(v.to_string()))
}

/// `FwMark`: off, a decimal or 0x-hexadecimal 32-bit number.
fn validate_fwmark(raw: &str) -> Result<Option<String>> {
    let v = raw.trim();
    if v.is_empty() {
        return Ok(None);
    }
    let ok = v == "off"
        || v.parse::<u32>().is_ok()
        || v.strip_prefix("0x")
            .is_some_and(|h| u32::from_str_radix(h, 16).is_ok());
    if !ok {
        bail!("invalid firewall mark {v:?} (off, 1234 or 0x4d2)");
    }
    Ok(Some(v.to_string()))
}

/// wg-quick hook command run on the client: one line, written as typed.
fn validate_script(raw: &str, key: &str) -> Result<String> {
    if raw.contains(['\n', '\r']) {
        bail!("{key} must fit on one line (chain commands with ;)");
    }
    if raw.chars().count() > 500 {
        bail!("{key} is too long (500 characters max)");
    }
    if raw.chars().any(|c| c.is_control()) {
        bail!("{key} contains control characters");
    }
    Ok(raw.trim().to_string())
}

fn opt_number<T: std::str::FromStr>(raw: &str, what: &str) -> Result<Option<T>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse()
        .map(Some)
        .map_err(|_| anyhow::anyhow!("invalid {what}: {raw:?}"))
}

fn validate_host(host: &str) -> Result<String> {
    let h = host.trim();
    if h.is_empty()
        || h.len() > 253
        || !h
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    {
        bail!("invalid endpoint host {h:?}");
    }
    Ok(h.to_string())
}

fn overlaps(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(b) || b.contains(a)
}

/// Apply user input to `p`, validating it against the rest of the state.
pub fn apply_peer_input(st: &State, iface: &str, p: &mut Peer, input: &PeerInput) -> Result<()> {
    let net = st
        .net(iface)
        .with_context(|| format!("unknown interface {iface:?}"))?;
    let s = &net.settings;
    // Same interface: addresses must differ.
    let others = || net.peers.iter().filter(|o| o.name != p.name);
    // Any interface: keys and routed networks are global to the host.
    // Every client of the host but this one (names repeat across interfaces).
    let own_name = p.name.clone();
    let own_name = own_name.as_str();
    let everyone = || {
        st.nets.iter().flat_map(move |n| {
            n.peers
                .iter()
                .filter(move |o| !(n.name() == iface && o.name == own_name))
        })
    };
    if let Some(mode) = input.mode {
        p.mode = mode;
    }
    if let Some(nets) = &input.split_networks {
        p.split_networks = parse_networks(nets)?;
    }
    if p.mode == TunnelMode::Split && p.split_networks.is_empty() {
        bail!("split tunnel needs at least one network");
    }
    if let Some(v) = input.exclude_private {
        p.exclude_private = v;
    }
    if let Some(v) = input.restrict {
        p.restrict = v;
    }
    if let Some(dns) = &input.dns {
        p.dns = validate_dns(dns)?;
    }
    if let Some(v) = input.enabled {
        p.enabled = v;
    }
    if let Some(psk) = input.preshared_key {
        match (psk, p.preshared_key.is_some()) {
            (true, false) => p.preshared_key = Some(wg::generate_psk()),
            (false, true) => p.preshared_key = None,
            _ => {}
        }
    }
    if let Some(ip) = input.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let ip: std::net::Ipv4Addr = ip.parse().with_context(|| format!("invalid IP {ip:?}"))?;
        if !s.vpn_cidr.hosts().any(|h| h == ip) || ip == s.server_ip() {
            bail!(
                "{ip} is not a free client address of {}",
                s.vpn_cidr.trunc()
            );
        }
        if let Some(o) = others().find(|o| o.ip == ip) {
            bail!("{ip} is already used by {}", o.name);
        }
        p.ip = ip;
    }
    if let Some(key) = input
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let key = wg::validate_public_key(key)?;
        if st.nets.iter().any(|n| n.server_public_key == key)
            || everyone().any(|o| o.public_key == key)
        {
            bail!("this public key is already used");
        }
        if key != p.public_key {
            p.public_key = key;
            p.private_key.clear(); // the device keeps its own private key
        }
    }
    if let Some(d) = &input.description {
        let d: String = d.chars().filter(|c| !c.is_control()).collect();
        if d.chars().count() > 200 {
            bail!("description too long (200 characters max)");
        }
        p.description = d.trim().to_string();
    }
    if let Some(nets) = &input.routed_networks {
        let nets = parse_networks(nets)?;
        for n in &nets {
            if n.prefix_len() == 0 {
                bail!("0.0.0.0/0 cannot be routed to a client; use a full tunnel instead");
            }
            if let Some(other) = st.nets.iter().find(|x| overlaps(n, &x.settings.vpn_cidr)) {
                bail!("{n} overlaps the VPN network of {}", other.name());
            }
            if let Some(o) = everyone().find(|o| o.routed_networks.iter().any(|x| overlaps(x, n))) {
                bail!("{n} is already routed to {}", o.name);
            }
        }
        p.routed_networks = nets;
    }
    if let Some(k) = &input.keepalive {
        p.keepalive = opt_number::<u16>(k, "keepalive")?;
        if p.keepalive.is_some_and(|k| k > 3600) {
            bail!("keepalive must be between 0 and 3600 seconds");
        }
    }
    if let Some(m) = &input.mtu {
        p.mtu = opt_number::<u16>(m, "MTU")?;
        if p.mtu.is_some_and(|m| !(1280..=9000).contains(&m)) {
            bail!("MTU must be between 1280 and 9000");
        }
    }
    if let Some(e) = &input.endpoint {
        p.endpoint = if e.trim().is_empty() {
            None
        } else {
            Some(validate_host(e)?)
        };
    }
    if let Some(t) = &input.expires_at {
        p.expires_at = opt_number::<u64>(t, "expiry date")?;
    }
    if let Some(v) = &input.listen_port {
        p.listen_port = opt_number::<u16>(v, "client listen port")?;
        if p.listen_port == Some(0) {
            p.listen_port = None;
        }
    }
    if let Some(v) = &input.server_keepalive {
        p.server_keepalive = opt_number::<u16>(v, "server keepalive")?;
        if p.server_keepalive.is_some_and(|k| k > 3600) {
            bail!("server keepalive must be between 0 and 3600 seconds");
        }
    }
    if let Some(v) = &input.table {
        p.table = validate_table(v)?;
    }
    if let Some(v) = &input.fwmark {
        p.fwmark = validate_fwmark(v)?;
    }
    for (raw, slot, key) in [
        (&input.pre_up, &mut p.pre_up, "PreUp"),
        (&input.post_up, &mut p.post_up, "PostUp"),
        (&input.pre_down, &mut p.pre_down, "PreDown"),
        (&input.post_down, &mut p.post_down, "PostDown"),
    ] {
        if let Some(script) = raw {
            *slot = validate_script(script, key)?;
        }
    }
    Ok(())
}

pub fn parse_networks(list: &[String]) -> Result<Vec<Ipv4Net>> {
    let mut out = Vec::new();
    for raw in list.iter().flat_map(|s| s.split(',')) {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let net: Ipv4Net = raw
            .parse()
            .or_else(|_| raw.parse::<std::net::Ipv4Addr>().map(Ipv4Net::from))
            .with_context(|| format!("invalid network {raw:?} (expected e.g. 192.168.1.0/24)"))?;
        let net = net.trunc();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(out)
}

/// DNS servers (IP addresses) and search domains, as wg-quick accepts them.
pub fn validate_dns(dns: &str) -> Result<String> {
    let parts: Vec<&str> = dns
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for p in &parts {
        let domain = p.len() <= 253
            && p.contains(|c: char| c.is_ascii_alphabetic())
            && p.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
        if p.parse::<IpAddr>().is_err() && !domain {
            bail!("invalid DNS server or search domain {p:?}");
        }
    }
    Ok(parts.join(", "))
}

/// Build a new peer from user input (shared by the API and the CLI).
pub fn new_peer(st: &State, input: &PeerInput) -> Result<Peer> {
    let name = input.name.clone().unwrap_or_default();
    state::validate_peer_name(&name)?;
    let net = match input.interface.as_deref().filter(|s| !s.is_empty()) {
        Some(i) => st
            .net(i)
            .with_context(|| format!("unknown interface {i:?}"))?,
        None => st
            .nets
            .first()
            .context("no WireGuard interface configured")?,
    };
    // Unique within the interface; the same name may exist on another one.
    if net.peer(&name).is_some() {
        bail!("a client named {name:?} already exists on {}", net.name());
    }
    let kp = wg::generate_keypair();
    let mut p = Peer {
        name,
        ip: net.allocate_ip()?,
        private_key: kp.private,
        public_key: kp.public,
        preshared_key: input.preshared_key.unwrap_or(true).then(wg::generate_psk),
        mode: input.mode.unwrap_or(TunnelMode::Full),
        split_networks: Vec::new(),
        dns: validate_dns(input.dns.as_deref().unwrap_or(&net.settings.default_dns))?,
        created_at: state::now(),
        ..Default::default()
    };
    apply_peer_input(st, net.name(), &mut p, input)?;
    Ok(p)
}

/// Name of the downloaded configuration (and of the tunnel on the device).
/// When the same person has a client on several interfaces, the interface
/// is added so that both tunnels can live on one device.
fn conf_file_stem(st: &State, n: &state::Net, p: &Peer) -> String {
    if st.peers_named(&p.name).len() > 1 {
        format!("{}-{}", p.name, n.name())
    } else {
        p.name.clone()
    }
}

/// Interface holding a client the caller manages.
fn peer_iface(st: &State, c: &Caller, name: &str, iface: Option<&str>) -> ApiResult<String> {
    visible_peer(st, c, name, iface).map(|(n, _)| n.name().to_string())
}

/// A secondary node only takes changes from its primary.
fn ensure_writable(st: &State) -> ApiResult<()> {
    if st
        .cluster
        .as_ref()
        .is_some_and(|c| c.role == cluster::Role::Secondary)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "this node is a read-only secondary: make the change on the primary",
        ));
    }
    Ok(())
}

/// Apply `new` to the host and persist it; roll back the host on failure.
async fn commit(app: &App, current: &mut State, new: State) -> ApiResult<()> {
    ensure_writable(current)?;
    commit_unchecked(app, current, new).await?;
    // Replicate to the secondary right away.
    app.sync_notify.notify_one();
    Ok(())
}

async fn commit_unchecked(app: &App, current: &mut State, new: State) -> ApiResult<()> {
    if app.apply_enabled {
        let res = tokio::task::block_in_place(|| system::apply(&app.sys, &new));
        match res {
            Ok(report) => *app.last_report.lock().await = Some(report),
            Err(e) => {
                let _ = tokio::task::block_in_place(|| system::apply(&app.sys, current));
                return Err(ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("apply failed, changes rolled back: {e:#}"),
                ));
            }
        }
    }
    new.save(&app.state_path)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    *current = new;
    Ok(())
}

async fn create_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(mut input): Json<PeerInput>,
) -> ApiResult<(StatusCode, Json<PeerView>)> {
    let c = caller(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    // Default: the first interface the caller manages.
    let iface = match input.interface.as_deref().filter(|s| !s.is_empty()) {
        Some(i) => i.to_string(),
        None => st
            .nets
            .iter()
            .map(|n| n.name())
            .find(|n| c.manages(n))
            .ok_or_else(no_interface)?
            .to_string(),
    };
    if !c.manages(&iface) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("you do not manage the interface {iface}"),
        ));
    }
    check_operator_input(&c, &[], &input)?;
    input.interface = Some(iface.clone());
    let peer = new_peer(&st, &input)?;
    let mut new = st.clone();
    let net = new.net_mut(&iface).ok_or_else(no_interface)?;
    net.peers.push(peer.clone());
    let settings = net.settings.clone();
    commit(&app, &mut st, new).await?;
    tracing::info!(name = %peer.name, ip = %peer.ip, %iface, "client created");
    Ok((
        StatusCode::CREATED,
        Json(peer_view(&peer, &settings, &Default::default())),
    ))
}

async fn update_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<IfaceQuery>,
    Json(input): Json<PeerInput>,
) -> ApiResult<Json<PeerView>> {
    let c = caller(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let iface = peer_iface(&st, &c, &name, q.interface.as_deref())?;
    let mut p = st
        .net(&iface)
        .and_then(|n| n.peer(&name))
        .cloned()
        .ok_or_else(not_found)?;
    check_operator_input(&c, &p.routed_networks, &input)?;
    apply_peer_input(&st, &iface, &mut p, &input)?;
    let mut new = st.clone();
    if let Some(slot) = new.peer_mut_in(&iface, &name) {
        *slot = p.clone();
    }
    let settings = new
        .net(&iface)
        .map(|n| n.settings.clone())
        .unwrap_or_default();
    commit(&app, &mut st, new).await?;
    Ok(Json(peer_view(&p, &settings, &Default::default())))
}

async fn delete_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<IfaceQuery>,
) -> ApiResult<StatusCode> {
    let c = caller(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let iface = peer_iface(&st, &c, &name, q.interface.as_deref())?;
    let mut new = st.clone();
    if let Some(n) = new.net_mut(&iface) {
        n.peers.retain(|p| p.name != name);
    }
    commit(&app, &mut st, new).await?;
    tracing::info!(%name, %iface, "client revoked");
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<IfaceQuery>,
) -> ApiResult<Json<PeerView>> {
    let c = caller(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let iface = peer_iface(&st, &c, &name, q.interface.as_deref())?;
    let mut new = st.clone();
    let settings = new
        .net(&iface)
        .map(|n| n.settings.clone())
        .unwrap_or_default();
    let p = new.peer_mut_in(&iface, &name).ok_or_else(not_found)?;
    let kp = wg::generate_keypair();
    p.private_key = kp.private;
    p.public_key = kp.public;
    if p.preshared_key.is_some() {
        p.preshared_key = Some(wg::generate_psk());
    }
    let view = peer_view(p, &settings, &Default::default());
    commit(&app, &mut st, new).await?;
    Ok(Json(view))
}

async fn peer_config(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<IfaceQuery>,
) -> ApiResult<Response> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    let (n, p) = visible_peer(&st, &c, &name, q.interface.as_deref())?;
    let conf = wg::render_client_conf(n, p);
    let disposition = format!(
        "attachment; filename=\"{}.conf\"",
        conf_file_stem(&st, n, p)
    );
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "text/plain; charset=utf-8".to_string(),
            ),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        conf,
    )
        .into_response())
}

async fn peer_qr(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<IfaceQuery>,
) -> ApiResult<Response> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    let (n, p) = visible_peer(&st, &c, &name, q.interface.as_deref())?;
    if !p.has_private_key() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no QR code: the private key of this client stays on its device",
        ));
    }
    let conf = wg::render_client_conf(n, p);
    let svg = qrcode::QrCode::new(conf.as_bytes())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(280, 280)
        .build();
    Ok(([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response())
}

// --- Handlers: settings ---------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct SettingsInput {
    endpoint: Option<String>,
    listen_port: Option<u16>,
    vpn_cidr: Option<String>,
    nat: Option<bool>,
    firewall: Option<state::FirewallBackend>,
    wan_interface: Option<String>,
    default_dns: Option<String>,
    split_presets: Option<Vec<String>>,
    mtu: Option<u16>,
    keepalive: Option<u16>,
    client_isolation: Option<bool>,
    lan_to_clients: Option<bool>,
    ipv6: Option<bool>,
    vpn_cidr6: Option<String>,
    nat6: Option<bool>,
    fwmark: Option<String>,
}

#[derive(Deserialize)]
struct IfaceQuery {
    interface: Option<String>,
}

/// The interface named in `?interface=`, or the first one.
fn iface_name(st: &State, q: &IfaceQuery) -> ApiResult<String> {
    match q.interface.as_deref().filter(|s| !s.is_empty()) {
        Some(i) if st.net(i).is_some() => Ok(i.to_string()),
        Some(i) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("unknown interface {i:?}"),
        )),
        None => st
            .nets
            .first()
            .map(|n| n.name().to_string())
            .ok_or_else(no_interface),
    }
}

async fn get_settings(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<IfaceQuery>,
) -> ApiResult<Json<state::Settings>> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    let iface = iface_name(&st, &q)?;
    if !c.manages(&iface) {
        return Err(forbidden_admin());
    }
    Ok(Json(
        st.net(&iface)
            .map(|n| n.settings.clone())
            .unwrap_or_default(),
    ))
}

async fn put_settings(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<IfaceQuery>,
    Json(input): Json<SettingsInput>,
) -> ApiResult<Json<state::Settings>> {
    guard_admin(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let iface = iface_name(&st, &q)?;
    let mut new = st.clone();
    apply_settings(&mut new, &iface, input)?;
    commit(&app, &mut st, new).await?;
    Ok(Json(
        st.net(&iface)
            .map(|n| n.settings.clone())
            .unwrap_or_default(),
    ))
}

/// Settings of one interface, checked against the other interfaces.
fn apply_settings(st: &mut State, iface: &str, i: SettingsInput) -> Result<()> {
    let net = st
        .net_mut(iface)
        .with_context(|| format!("unknown interface {iface:?}"))?;
    apply_net_settings(net, i)?;
    check_no_conflict(st, iface)
}

/// Two interfaces cannot share a UDP port or overlapping VPN networks.
fn check_no_conflict(st: &State, iface: &str) -> Result<()> {
    let me = st
        .net(iface)
        .with_context(|| format!("unknown interface {iface:?}"))?;
    let s = &me.settings;
    for other in st.nets.iter().filter(|n| n.name() != iface) {
        let o = &other.settings;
        if o.listen_port == s.listen_port {
            bail!(
                "UDP port {} is already used by {}",
                s.listen_port,
                other.name()
            );
        }
        if overlaps(&o.vpn_cidr, &s.vpn_cidr) {
            bail!(
                "{} overlaps the VPN network of {} ({})",
                s.vpn_cidr,
                other.name(),
                o.vpn_cidr
            );
        }
        if s.ipv6
            && o.ipv6
            && (o.vpn_cidr6.contains(&s.vpn_cidr6) || s.vpn_cidr6.contains(&o.vpn_cidr6))
        {
            bail!(
                "{} overlaps the IPv6 network of {}",
                s.vpn_cidr6,
                other.name()
            );
        }
    }
    Ok(())
}

// --- Handlers: interfaces -----------------------------------------------------------------------

#[derive(Deserialize)]
struct NewIfaceReq {
    name: String,
    listen_port: Option<u16>,
    vpn_cidr: Option<String>,
    /// TOTP code of the user performing the action.
    code: String,
}

#[derive(Deserialize)]
struct RenameIfaceReq {
    name: String,
    /// TOTP code of the user performing the action.
    code: String,
}

/// Rename an interface. Keys, port, network and clients stay the same: the
/// interface is recreated under its new name and clients reconnect by
/// themselves within seconds.
async fn rename_interface(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(iface): UrlPath<String>,
    Json(req): Json<RenameIfaceReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    confirm_code(&app, &me, &req.code).await?;
    let name = req.name.trim();
    let mut st = app.state.lock().await;
    if st.net(&iface).is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("unknown interface {iface:?}"),
        ));
    }
    if name == iface {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the new name is the current name",
        ));
    }
    state::validate_iface_name(name)?;
    if st.net(name).is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("interface {name} already exists"),
        ));
    }
    if app.apply_enabled && tokio::task::block_in_place(|| system::link_exists(&app.sys, name)) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("a network interface named {name} already exists on this server"),
        ));
    }
    let mut new = st.clone();
    if let Some(n) = new.nets.iter_mut().find(|n| n.name() == iface) {
        n.settings.interface = name.to_string();
    }
    new.rename_assignments(&iface, name);
    commit(&app, &mut st, new).await?;
    tracing::info!(by = %me, from = %iface, to = %name, "interface renamed");
    Ok(StatusCode::NO_CONTENT)
}

/// Next free "wgN" name, UDP port and 10.N.0.0/24 network.
pub fn suggest_interface(st: &State) -> (String, u16, String) {
    let name = (0..)
        .map(|i| format!("wg{i}"))
        .find(|n| st.net(n).is_none())
        .unwrap_or_default();
    let port = (51820..u16::MAX)
        .find(|p| st.nets.iter().all(|n| n.settings.listen_port != *p))
        .unwrap_or(51821);
    let cidr = (0..=255u8)
        .map(|i| format!("10.{i}.0.0/24"))
        .find(|c| {
            let c: Ipv4Net = c.parse().unwrap();
            st.nets.iter().all(|n| !overlaps(&n.settings.vpn_cidr, &c))
        })
        .unwrap_or_else(|| "10.200.0.0/24".into());
    (name, port, cidr)
}

/// A new interface with fresh keys, copying the reusable settings of the
/// first interface (endpoint, DNS, firewall...).
pub fn new_interface(
    st: &State,
    name: &str,
    port: Option<u16>,
    cidr: Option<&str>,
) -> Result<state::Net> {
    state::validate_iface_name(name)?;
    if st.net(name).is_some() {
        bail!("interface {name} already exists");
    }
    let (_, free_port, free_cidr) = suggest_interface(st);
    let mut settings = st
        .nets
        .first()
        .map(|n| n.settings.clone())
        .unwrap_or_default();
    settings.interface = name.to_string();
    settings.listen_port = port.unwrap_or(free_port);
    settings.vpn_cidr = cidr
        .filter(|c| !c.trim().is_empty())
        .unwrap_or(&free_cidr)
        .trim()
        .parse::<Ipv4Net>()
        .context("invalid VPN network")?
        .trunc();
    if settings.vpn_cidr.prefix_len() > 30 {
        bail!("VPN network too small (max /30)");
    }
    settings.vpn_cidr6 = state::random_ula();
    settings.fwmark = None;
    let kp = wg::generate_keypair();
    let net = state::Net::new(kp.private, kp.public, settings);
    let mut probe = st.clone();
    probe.nets.push(net.clone());
    check_no_conflict(&probe, name)?;
    Ok(net)
}

async fn list_interfaces(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    let c = caller(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    let (name, port, cidr) = suggest_interface(&st);
    let list: Vec<serde_json::Value> = st
        .nets
        .iter()
        .filter(|n| c.manages(n.name()))
        .map(|n| {
            json!({
                "interface": n.name(),
                "listen_port": n.settings.listen_port,
                "vpn_cidr": n.settings.vpn_cidr.trunc().to_string(),
                "ipv6": n.settings.ipv6,
                "endpoint": n.settings.endpoint,
                "public_key": n.server_public_key,
                "peers": n.peers.len(),
                "enabled": n.enabled,
            })
        })
        .collect();
    Ok(Json(json!({
        "interfaces": list,
        "suggested": { "name": name, "listen_port": port, "vpn_cidr": cidr },
    })))
}

async fn create_interface(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<NewIfaceReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    confirm_code(&app, &me, &req.code).await?;
    let mut st = app.state.lock().await;
    let net = new_interface(
        &st,
        req.name.trim(),
        req.listen_port,
        req.vpn_cidr.as_deref(),
    )?;
    let mut new = st.clone();
    new.nets.push(net);
    commit(&app, &mut st, new).await?;
    tracing::info!(by = %me, iface = %req.name, "interface created");
    Ok(StatusCode::CREATED)
}

async fn delete_interface(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(iface): UrlPath<String>,
    Json(req): Json<CodeReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    {
        let st = app.state.lock().await;
        let net = st.net(&iface).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("unknown interface {iface:?}"),
            )
        })?;
        if st.nets.len() == 1 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot delete the last interface",
            ));
        }
        if !net.peers.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "{iface} still has {} client(s): revoke them first",
                    net.peers.len()
                ),
            ));
        }
    }
    confirm_code(&app, &me, &req.code).await?;
    let mut st = app.state.lock().await;
    let removed = st.net(&iface).cloned().ok_or_else(no_interface)?;
    let mut new = st.clone();
    new.nets.retain(|n| n.name() != iface);
    new.drop_assignments(&iface);
    commit(&app, &mut st, new).await?;
    if app.apply_enabled {
        tokio::task::block_in_place(|| system::teardown_net(&app.sys, &removed))?;
    }
    tracing::info!(by = %me, %iface, "interface deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct IfaceStateReq {
    enabled: bool,
    /// TOTP code, required to stop an interface (it cuts all its clients).
    #[serde(default)]
    code: String,
}

/// Stop or start an interface. A stopped interface is removed from the host
/// (link and firewall rules); its settings and clients are kept.
async fn set_interface_state(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(iface): UrlPath<String>,
    Json(req): Json<IfaceStateReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    if app.state.lock().await.net(&iface).is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("unknown interface {iface:?}"),
        ));
    }
    if !req.enabled {
        confirm_code(&app, &me, &req.code).await?;
    }
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    new.net_mut(&iface).ok_or_else(no_interface)?.enabled = req.enabled;
    commit(&app, &mut st, new).await?;
    tracing::info!(by = %me, %iface, enabled = req.enabled, "interface state changed");
    Ok(StatusCode::NO_CONTENT)
}

// --- Handlers: interface export / import ----------------------------------------------------

#[derive(Deserialize)]
struct ExportReq {
    code: String,
    passphrase: String,
}

async fn export_interface(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(iface): UrlPath<String>,
    Json(req): Json<ExportReq>,
) -> ApiResult<Response> {
    let me = guard_admin(&app, &method, &headers).await?;
    transfer::check_passphrase(&req.passphrase)?;
    let net = app.state.lock().await.net(&iface).cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("unknown interface {iface:?}"),
        )
    })?;
    confirm_code(&app, &me, &req.code).await?;
    let bundle =
        tokio::task::block_in_place(|| transfer::export(&net, &req.passphrase, state::now()))?;
    tracing::info!(by = %me, %iface, peers = net.peers.len(), "interface exported");
    let disposition = format!("attachment; filename=\"cursus-{iface}.json\"");
    Ok(([(header::CONTENT_DISPOSITION, disposition)], Json(bundle)).into_response())
}

#[derive(Deserialize)]
struct ImportReq {
    code: String,
    passphrase: String,
    bundle: transfer::Bundle,
    /// Optional overrides for the new server.
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    listen_port: Option<u16>,
    #[serde(default)]
    endpoint: Option<String>,
}

/// Overrides applied to an imported interface.
#[derive(Default)]
pub struct ImportOptions {
    pub name: Option<String>,
    pub listen_port: Option<u16>,
    pub endpoint: Option<String>,
}

fn non_empty(s: &Option<String>) -> Option<String> {
    s.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Check an imported interface field by field, as if it had been typed in
/// this server's interface, and against what this server already has.
pub fn import_net(st: &State, src: &state::Net, o: &ImportOptions) -> Result<state::Net> {
    let name = non_empty(&o.name).unwrap_or_else(|| src.name().to_string());
    state::validate_iface_name(&name)?;
    if st.net(&name).is_some() {
        bail!("interface {name} already exists on this server: choose another name");
    }
    let public =
        wg::public_from_private(&src.server_private_key).context("invalid server private key")?;
    if public != src.server_public_key.trim() {
        bail!("the server key pair of the file does not match");
    }
    if let Some(n) = st.nets.iter().find(|n| n.server_public_key == public) {
        bail!(
            "this interface is already here as {} (same server key)",
            n.name()
        );
    }
    let s = &src.settings;
    // An outgoing interface that does not exist here falls back to auto-detection.
    let wan = if s.wan_interface.is_empty()
        || std::path::Path::new("/sys/class/net")
            .join(&s.wan_interface)
            .exists()
    {
        s.wan_interface.clone()
    } else {
        String::new()
    };
    let mut net = state::Net::new(
        src.server_private_key.clone(),
        public,
        state::Settings {
            interface: name.clone(),
            ..Default::default()
        },
    );
    net.enabled = src.enabled;
    if s.keepalive > 3600 {
        bail!("keepalive must be between 0 and 3600 seconds");
    }
    apply_net_settings(
        &mut net,
        SettingsInput {
            endpoint: Some(non_empty(&o.endpoint).unwrap_or_else(|| s.endpoint.clone())),
            listen_port: Some(o.listen_port.filter(|p| *p > 0).unwrap_or(s.listen_port)),
            vpn_cidr: Some(s.vpn_cidr.to_string()),
            nat: Some(s.nat),
            firewall: Some(s.firewall.clone()),
            wan_interface: Some(wan),
            default_dns: Some(s.default_dns.clone()),
            split_presets: Some(s.split_presets.iter().map(|n| n.to_string()).collect()),
            mtu: Some(s.mtu),
            keepalive: Some(s.keepalive),
            client_isolation: Some(s.client_isolation),
            lan_to_clients: Some(s.lan_to_clients),
            ipv6: Some(s.ipv6),
            vpn_cidr6: Some(s.vpn_cidr6.to_string()),
            nat6: Some(s.nat6),
            fwmark: Some(s.fwmark.map(|m| m.to_string()).unwrap_or_default()),
        },
    )?;
    let mut probe = st.clone();
    probe.nets.push(net);
    check_no_conflict(&probe, &name)?;
    let opt = |v: Option<u16>| Some(v.map(|n| n.to_string()).unwrap_or_default());
    for p in &src.peers {
        let ctx = || format!("client {:?}", p.name);
        state::validate_peer_name(&p.name)?;
        if probe.net(&name).is_some_and(|n| n.peer(&p.name).is_some()) {
            bail!("a client named {:?} appears twice in the file", p.name);
        }
        if !p.private_key.is_empty()
            && wg::public_from_private(&p.private_key).ok().as_deref() != Some(p.public_key.trim())
        {
            bail!("{}: its key pair does not match", ctx());
        }
        if let Some(psk) = &p.preshared_key {
            wg::validate_public_key(psk)
                .map_err(|_| anyhow::anyhow!("{}: invalid preshared key", ctx()))?;
        }
        let input = PeerInput {
            mode: Some(p.mode),
            split_networks: Some(p.split_networks.iter().map(|n| n.to_string()).collect()),
            dns: Some(p.dns.clone()),
            enabled: Some(p.enabled),
            ip: Some(p.ip.to_string()),
            public_key: Some(p.public_key.clone()),
            description: Some(p.description.clone()),
            exclude_private: Some(p.exclude_private),
            routed_networks: Some(p.routed_networks.iter().map(|n| n.to_string()).collect()),
            restrict: Some(p.restrict),
            keepalive: opt(p.keepalive),
            mtu: opt(p.mtu),
            endpoint: Some(p.endpoint.clone().unwrap_or_default()),
            expires_at: Some(p.expires_at.map(|t| t.to_string()).unwrap_or_default()),
            listen_port: opt(p.listen_port),
            table: Some(p.table.clone().unwrap_or_default()),
            fwmark: Some(p.fwmark.clone().unwrap_or_default()),
            pre_up: Some(p.pre_up.clone()),
            post_up: Some(p.post_up.clone()),
            pre_down: Some(p.pre_down.clone()),
            post_down: Some(p.post_down.clone()),
            server_keepalive: opt(p.server_keepalive),
            ..Default::default()
        };
        let mut q = p.clone();
        q.public_key = q.public_key.trim().to_string();
        apply_peer_input(&probe, &name, &mut q, &input).with_context(ctx)?;
        probe
            .net_mut(&name)
            .context("interface vanished")?
            .peers
            .push(q);
    }
    let net = probe.net(&name).cloned().context("interface vanished")?;
    Ok(net)
}

async fn import_interface(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<ImportReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let me = guard_admin(&app, &method, &headers).await?;
    ensure_writable(&*app.state.lock().await)?;
    confirm_code(&app, &me, &req.code).await?;
    let src = tokio::task::block_in_place(|| transfer::import(&req.bundle, &req.passphrase))?;
    let opts = ImportOptions {
        name: req.name,
        listen_port: req.listen_port,
        endpoint: req.endpoint,
    };
    let mut st = app.state.lock().await;
    let net = import_net(&st, &src, &opts)?;
    let (name, peers, port) = (
        net.name().to_string(),
        net.peers.len(),
        net.settings.listen_port,
    );
    let mut new = st.clone();
    new.nets.push(net);
    commit(&app, &mut st, new).await?;
    tracing::info!(by = %me, iface = %name, peers, "interface imported");
    Ok((
        StatusCode::CREATED,
        Json(json!({ "interface": name, "peers": peers, "listen_port": port })),
    ))
}

fn apply_net_settings(net: &mut state::Net, i: SettingsInput) -> Result<()> {
    let s = &mut net.settings;
    if let Some(e) = i.endpoint {
        let e = e.trim().to_string();
        if e.is_empty() || e.contains(char::is_whitespace) || e.contains('/') {
            bail!("invalid endpoint");
        }
        s.endpoint = e;
    }
    if let Some(p) = i.listen_port {
        if p == 0 {
            bail!("invalid port");
        }
        s.listen_port = p;
    }
    if let Some(c) = i.vpn_cidr {
        let cidr: Ipv4Net = c.trim().parse().context("invalid VPN network")?;
        let cidr = cidr.trunc();
        if cidr.prefix_len() > 30 {
            bail!("VPN network too small (max /30)");
        }
        let server = cidr.hosts().next().unwrap_or(cidr.network());
        for p in &net.peers {
            if !cidr.contains(&p.ip) || p.ip == server {
                bail!("client {} ({}) does not fit in {cidr}", p.name, p.ip);
            }
        }
        net.settings.vpn_cidr = cidr;
    }
    let s = &mut net.settings;
    if let Some(n) = i.nat {
        s.nat = n;
    }
    if let Some(f) = i.firewall {
        s.firewall = f;
    }
    if let Some(w) = i.wan_interface {
        let w = w.trim().to_string();
        if !w
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))
            || w.len() > 15
        {
            bail!("invalid interface name");
        }
        s.wan_interface = w;
    }
    if let Some(d) = i.default_dns {
        s.default_dns = validate_dns(&d)?;
    }
    if let Some(p) = i.split_presets {
        s.split_presets = parse_networks(&p)?;
    }
    if let Some(m) = i.mtu {
        if !(1280..=9000).contains(&m) {
            bail!("MTU must be between 1280 and 9000");
        }
        s.mtu = m;
    }
    if let Some(k) = i.keepalive {
        s.keepalive = k;
    }
    if let Some(v) = i.client_isolation {
        s.client_isolation = v;
    }
    if let Some(v) = i.lan_to_clients {
        s.lan_to_clients = v;
    }
    if let Some(c) = i.vpn_cidr6 {
        let net: ipnet::Ipv6Net = c.trim().parse().context("invalid IPv6 network")?;
        let net = net.trunc();
        if !(48..=120).contains(&net.prefix_len()) {
            bail!("IPv6 network prefix must be between /48 and /120");
        }
        s.vpn_cidr6 = net;
    }
    if let Some(v) = i.ipv6 {
        s.ipv6 = v;
    }
    if let Some(v) = i.nat6 {
        s.nat6 = v;
    }
    if let Some(v) = i.fwmark {
        s.fwmark = match validate_fwmark(&v)?.as_deref() {
            None | Some("off") => None,
            Some(m) => Some(match m.strip_prefix("0x") {
                Some(h) => u32::from_str_radix(h, 16)?,
                None => m.parse()?,
            }),
        };
    }
    s.check_ipv6_prefix()?;
    Ok(())
}

// --- Handlers: updates ---------------------------------------------------------------------

const UPDATE_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Remove clients from the interface as soon as they expire.
async fn expiry_enforcer(app: Shared) {
    let mut last = state::now();
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let now = state::now();
        let st = app.state.lock().await;
        let expired: Vec<String> = st
            .all_peers()
            .filter(|p| p.enabled && p.expires_at.is_some_and(|t| t > last && t <= now))
            .map(|p| p.name.clone())
            .collect();
        if !expired.is_empty() {
            match tokio::task::block_in_place(|| system::apply(&app.sys, &st)) {
                Ok(r) => {
                    tracing::info!(clients = ?expired, "expired clients disabled");
                    *app.last_report.lock().await = Some(r);
                }
                Err(e) => tracing::error!("cannot disable expired clients: {e:#}"),
            }
        }
        last = now;
    }
}

async fn update_checker(app: Shared) {
    tokio::time::sleep(Duration::from_secs(5)).await;
    loop {
        refresh_update_info(&app).await;
        tokio::time::sleep(UPDATE_INTERVAL).await;
    }
}

async fn refresh_update_info(app: &App) -> UpdateInfo {
    let info = tokio::task::spawn_blocking(update::check)
        .await
        .unwrap_or_default();
    if let Some(e) = &info.error {
        tracing::warn!("update check failed: {e}");
    } else if info.available {
        tracing::info!(latest = ?info.latest, "a new version is available");
    }
    *app.update_info.lock().await = info.clone();
    info
}

fn update_json(app: &App, info: &UpdateInfo) -> serde_json::Value {
    json!({
        "current": info.current,
        "latest": info.latest,
        "available": info.available,
        "notes_url": info.notes_url,
        "published_at": info.published_at,
        "checked_at": info.checked_at,
        "error": info.error,
        "checks_enabled": update::checks_enabled(),
        "updating": app.updating.load(Ordering::SeqCst),
    })
}

async fn get_update(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard(&app, &method, &headers).await?;
    let info = app.update_info.lock().await.clone();
    Ok(Json(update_json(&app, &info)))
}

async fn check_update(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard_admin(&app, &method, &headers).await?;
    let info = refresh_update_info(&app).await;
    Ok(Json(update_json(&app, &info)))
}

async fn run_update(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard_admin(&app, &method, &headers).await?;
    if app.updating.swap(true, Ordering::SeqCst) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an update is already running",
        ));
    }
    let exe = app.exe.clone();
    tracing::info!(exe = %exe.display(), "update requested from the web interface");
    let failed = |msg: String| {
        app.updating.store(false, Ordering::SeqCst);
        tracing::error!("update failed: {msg}");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("update failed: {msg}"),
        )
    };
    // In high availability the secondary goes first: it then accepts the
    // state of the updated primary, whatever changed in its format.
    let latest = tokio::task::spawn_blocking(update::fetch_latest)
        .await
        .map_err(|e| failed(e.to_string()))?
        .map_err(|e| failed(format!("{e:#}")))?;
    if !update::is_newer(&latest.version, update::CURRENT) {
        return Err(failed(format!("already up to date ({})", update::CURRENT)));
    }
    let secondary = update_secondary(&app, &latest.version)
        .await
        .map_err(|e| failed(format!("this server was not updated: {e}")))?;
    let result = tokio::task::spawn_blocking(move || update::install_latest(&exe))
        .await
        .map_err(|e| failed(e.to_string()))?;
    let version = result.map_err(|e| failed(format!("{e:#}")))?;
    restart_after_update(&app);
    Ok(Json(json!({
        "updated_to": version,
        "restarting": true,
        "secondary_note": secondary,
    })))
}

// --- Metrics --------------------------------------------------------------------------------

/// Sample CPU, memory, connections and traffic every 10 s.
async fn metrics_sampler(app: Shared) {
    let mut ticks: u64 = 0;
    loop {
        let st = app.state.lock().await.clone();
        let reading = tokio::task::block_in_place(|| {
            let (cpu_times, mem_total, mem_used, cpus) = metrics::read_system();
            let stats = all_stats(&app, &st);
            let now = state::now();
            metrics::Reading {
                cpu_times,
                mem_total,
                mem_used,
                cpus,
                online: stats
                    .values()
                    .filter(|s| {
                        s.latest_handshake > 0
                            && now.saturating_sub(s.latest_handshake) < ONLINE_WINDOW
                    })
                    .count() as u32,
                rx_total: stats.values().map(|s| s.rx_bytes).sum(),
                tx_total: stats.values().map(|s| s.tx_bytes).sum(),
            }
        });
        let snapshot = {
            let mut h = app.metrics.lock().unwrap_or_else(|e| e.into_inner());
            h.record(state::now(), &reading);
            // Persist every 5 minutes (and on the first sample).
            (ticks % 30 == 0).then(|| h.clone())
        };
        if let Some(h) = snapshot {
            if let Err(e) = h.save(&app.metrics_path) {
                tracing::warn!("cannot save metrics: {e:#}");
            }
        }
        ticks += 1;
        tokio::time::sleep(Duration::from_secs(metrics::SAMPLE_SECS)).await;
    }
}

#[derive(Deserialize)]
struct MetricsQuery {
    range: Option<String>,
}

async fn get_metrics(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Query(q): Query<MetricsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    guard(&app, &method, &headers).await?;
    let label = q.range.unwrap_or_else(|| "1h".into());
    let range = metrics::Range::parse(&label).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "range must be 1h, 12h, 24h, 7d, 30d or 90d",
        )
    })?;
    let h = app.metrics.lock().unwrap_or_else(|e| e.into_inner());
    let now = state::now();
    let (step, points) = h.range(range, now);
    // Compact rows: [t, cpu %, memory used, online, rx B/s, tx B/s]
    let rows: Vec<serde_json::Value> = points
        .iter()
        .map(|p| {
            json!([
                p.t,
                (p.cpu * 10.0).round() / 10.0,
                p.mem,
                (p.online * 10.0).round() / 10.0,
                p.rx.round(),
                p.tx.round()
            ])
        })
        .collect();
    Ok(Json(json!({
        "range": label,
        "seconds": range.seconds(),
        "step": step,
        "now": now,
        "mem_total": h.mem_total,
        "cpus": h.cpus,
        "latest": h.latest(),
        "points": rows,
    })))
}

// --- High availability -----------------------------------------------------------------------

/// State format understood by this version (refuse replicas from the future).
const STATE_FORMAT: u32 = 4;

/// Format of the replica sent to the secondary: 4 once an operator exists,
/// so that a secondary older than the roles (which would make operators
/// administrators) refuses it instead of applying it.
fn replica_format(st: &State) -> u32 {
    if st.users.iter().all(|u| u.is_admin()) {
        3
    } else {
        STATE_FORMAT
    }
}

/// keepalived for the current cluster settings.
async fn apply_ha(app: &App, st: &State) {
    if !app.apply_enabled {
        return;
    }
    let settings = st
        .nets
        .first()
        .map(|n| n.settings.clone())
        .unwrap_or_default();
    let exe = app.exe.display().to_string();
    let state_path = app.state_path.display().to_string();
    let warnings = tokio::task::block_in_place(|| {
        system::apply_vrrp(&app.sys, st.cluster.as_ref(), &settings, &exe, &state_path)
    });
    for w in warnings {
        tracing::warn!("high availability: {w}");
        if let Some(r) = app.last_report.lock().await.as_mut() {
            if !r.warnings.contains(&w) {
                r.warnings.push(w);
            }
        }
    }
}

/// Primary side: push the state to the secondary after each change and
/// every 30 s (heals after an outage of either node).
async fn cluster_pusher(app: Shared) {
    loop {
        tokio::select! {
            _ = app.sync_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
        if let Err(e) = push_once(&app).await {
            tracing::debug!("cluster push: {e:#}");
        }
    }
}

async fn push_once(app: &App) -> Result<Option<cluster::PushAck>> {
    let (env, peer_url) = {
        let mut st = app.state.lock().await;
        let Some(c) = st
            .cluster
            .clone()
            .filter(|c| c.role == cluster::Role::Primary)
        else {
            return Ok(None);
        };
        let replica = cluster::Replica {
            format: replica_format(&st),
            from_version: update::CURRENT.to_string(),
            epoch: c.epoch,
            nets: st.nets.clone(),
            users: st.users.clone(),
            vip: c.vip,
            vrid: c.vrid,
            vpn_log: Some(st.vpn_log.clone()),
        };
        let seq = c.seq + 1;
        let env = cluster::seal(&c.secret, seq, state::now(), &serde_json::to_vec(&replica)?)?;
        if let Some(cl) = st.cluster.as_mut() {
            cl.seq = seq;
        }
        st.save(&app.state_path)?;
        (env, c.peer_url)
    };
    let result = tokio::task::spawn_blocking(move || cluster::push(&peer_url, &env)).await?;
    let mut st = app.state.lock().await;
    if let Some(c) = st.cluster.as_mut() {
        match &result {
            Ok(ack) => {
                c.last_sync = state::now();
                c.last_error = None;
                c.peer_version = Some(ack.version.clone());
            }
            Err(e) => c.last_error = Some(format!("{e:#}")),
        }
    }
    let _ = st.save(&app.state_path);
    result.map(Some)
}

/// Secondary side: receive a sealed replica from the primary.
async fn cluster_sync(
    AxState(app): AxState<Shared>,
    Json(env): Json<cluster::Envelope>,
) -> ApiResult<Json<cluster::PushAck>> {
    let mut st = app.state.lock().await;
    let c = st.cluster.clone().ok_or_else(|| {
        ApiError::new(StatusCode::NOT_FOUND, "high availability is not configured")
    })?;
    // Authenticate first (sequence checked below, once the epoch is known).
    let plain = cluster::open(&c.secret, &env, state::now(), 0)
        .map_err(|e| ApiError::new(StatusCode::UNAUTHORIZED, format!("{e:#}")))?;
    let replica: cluster::Replica = serde_json::from_slice(&plain)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("bad replica: {e}")))?;
    if c.role == cluster::Role::Primary {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "this node is the primary: demote one of the two nodes",
        ));
    }
    // A newer epoch (a promotion happened) restarts the ordering; within an
    // epoch every message must be newer than the last one accepted.
    if replica.epoch == c.epoch && env.seq <= c.seq {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "replayed or out-of-order message",
        ));
    }
    if replica.format > STATE_FORMAT {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "update this node first (the primary runs {})",
                replica.from_version
            ),
        ));
    }
    if replica.epoch < c.epoch {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "stale primary (it was replaced by a promotion): demote it",
        ));
    }
    let mut new = st.clone();
    let removed: Vec<String> = st
        .users
        .iter()
        .filter(|u| !replica.users.iter().any(|r| r.username == u.username))
        .map(|u| u.username.clone())
        .collect();
    new.nets = replica.nets;
    new.users = replica.users;
    if let Some(log) = replica.vpn_log {
        new.vpn_log = log;
    }
    let vip_changed = c.vip != replica.vip || c.vrid != replica.vrid;
    if let Some(cl) = new.cluster.as_mut() {
        cl.seq = env.seq;
        cl.epoch = replica.epoch;
        cl.vip = replica.vip;
        cl.vrid = replica.vrid;
        cl.last_sync = state::now();
        cl.last_error = None;
        cl.peer_version = Some(replica.from_version);
    }
    commit_unchecked(&app, &mut st, new).await?;
    {
        let mut sessions = app.sessions.lock().await;
        for u in removed {
            sessions.revoke_user(&u);
        }
    }
    if vip_changed {
        let snapshot = st.clone();
        apply_ha(&app, &snapshot).await;
    }
    let vrrp_master = st
        .cluster
        .as_ref()
        .and_then(|c| c.vip)
        .is_some_and(|v| tokio::task::block_in_place(|| system::holds_vip(&app.sys, &v)));
    Ok(Json(cluster::PushAck {
        version: update::CURRENT.to_string(),
        role: Some(cluster::Role::Secondary),
        vrrp_master,
        boot: app.boot,
        update_error: app
            .update_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
    }))
}

/// Secondary side: update ordered by the primary (sealed with the cluster
/// secret, same replay protection as the state sync). Answers at once and
/// installs in the background; the primary then waits for the restart.
async fn cluster_update(
    AxState(app): AxState<Shared>,
    Json(env): Json<cluster::Envelope>,
) -> ApiResult<Json<cluster::UpdateAck>> {
    let order: cluster::UpdateOrder = {
        let mut st = app.state.lock().await;
        let c = st.cluster.clone().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, "high availability is not configured")
        })?;
        let plain = cluster::open_kind(&c.secret, cluster::Kind::Update, &env, state::now(), 0)
            .map_err(|e| ApiError::new(StatusCode::UNAUTHORIZED, format!("{e:#}")))?;
        let order: cluster::UpdateOrder = serde_json::from_slice(&plain)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("bad order: {e}")))?;
        if c.role == cluster::Role::Primary {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "this node is the primary: demote one of the two nodes",
            ));
        }
        if order.epoch < c.epoch {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "stale primary (it was replaced by a promotion): demote it",
            ));
        }
        if order.epoch == c.epoch && env.seq <= c.seq {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "replayed or out-of-order message",
            ));
        }
        if let Some(cl) = st.cluster.as_mut() {
            cl.seq = env.seq;
        }
        st.save(&app.state_path)
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
        order
    };
    if !update::is_newer(&order.version, update::CURRENT) {
        return Ok(Json(cluster::UpdateAck {
            version: update::CURRENT.to_string(),
            started: false,
        }));
    }
    if app.updating.swap(true, Ordering::SeqCst) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an update is already running",
        ));
    }
    *app.update_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
    tracing::info!(to = %order.version, "update ordered by the primary");
    let bg = app.clone();
    tokio::spawn(async move {
        let exe = bg.exe.clone();
        match tokio::task::spawn_blocking(move || update::install_latest(&exe)).await {
            Ok(Ok(_)) => restart_after_update(&bg),
            Ok(Err(e)) => {
                tracing::error!("update ordered by the primary failed: {e:#}");
                *bg.update_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{e:#}"));
                bg.updating.store(false, Ordering::SeqCst);
            }
            Err(e) => {
                *bg.update_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string());
                bg.updating.store(false, Ordering::SeqCst);
            }
        }
    });
    Ok(Json(cluster::UpdateAck {
        version: update::CURRENT.to_string(),
        started: true,
    }))
}

/// Primary side, before updating itself: have the secondary install the same
/// release and wait until it runs again. Returns a note for the administrator
/// when the secondary was skipped (down, or too old for remote updates).
async fn update_secondary(app: &App, version: &str) -> std::result::Result<Option<String>, String> {
    let is_primary = app
        .state
        .lock()
        .await
        .cluster
        .as_ref()
        .is_some_and(|c| c.role == cluster::Role::Primary);
    if !is_primary {
        return Ok(None);
    }
    // Restart marker of the secondary before the order.
    let before = push_once(app).await.ok().flatten().map_or(0, |a| a.boot);
    let (sent, peer_url) = {
        // The lock is held until the order is delivered, so that no state
        // push takes a newer sequence number in between.
        let mut st = app.state.lock().await;
        let Some(c) = st.cluster.clone() else {
            return Ok(None);
        };
        let order = cluster::UpdateOrder {
            epoch: c.epoch,
            version: version.to_string(),
        };
        let seq = c.seq + 1;
        let plain = serde_json::to_vec(&order).map_err(|e| e.to_string())?;
        let env = cluster::seal_kind(&c.secret, cluster::Kind::Update, seq, state::now(), &plain)
            .map_err(|e| format!("{e:#}"))?;
        if let Some(cl) = st.cluster.as_mut() {
            cl.seq = seq;
        }
        st.save(&app.state_path).map_err(|e| format!("{e:#}"))?;
        let url = c.peer_url.clone();
        let sent = tokio::task::spawn_blocking(move || cluster::send_update(&url, &env))
            .await
            .map_err(|e| e.to_string())?;
        (sent, c.peer_url)
    };
    match sent {
        Ok(ack) if !ack.started => {
            tracing::info!(version = %ack.version, "secondary already up to date");
            return Ok(None);
        }
        Ok(_) => {}
        Err(cluster::OrderError::Unreachable(e)) => {
            tracing::warn!("secondary unreachable, not updated: {e}");
            return Ok(Some(format!(
                "the secondary ({peer_url}) could not be reached: update it once it is back"
            )));
        }
        Err(cluster::OrderError::Unsupported) => {
            return Ok(Some(
                "the secondary runs a version without remote update: update it by hand this once"
                    .to_string(),
            ))
        }
        Err(cluster::OrderError::Refused(e)) => {
            return Err(format!("the secondary refused the update: {e}"))
        }
    }
    tracing::info!(%version, "secondary is updating, waiting for its restart");
    for _ in 0..90 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Ok(Some(ack)) = push_once(app).await else {
            continue; // restarting
        };
        if let Some(e) = ack.update_error {
            return Err(format!("the secondary could not update: {e}"));
        }
        if ack.boot != before && ack.boot != 0 {
            tracing::info!(version = %ack.version, "secondary restarted");
            return Ok(None);
        }
    }
    Err(
        "the secondary did not come back within 3 minutes: check `systemctl status cursus` on it"
            .into(),
    )
}

/// Answer the request first, then restart on the new binary (same PID, same
/// arguments).
fn restart_after_update(app: &App) {
    let exe = app.exe.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        tracing::info!("restarting on the new version");
        if let Err(e) = update::reexec(&exe) {
            tracing::error!("restart failed: {e:#}; restart the service manually");
        }
    });
}

async fn get_cluster(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard_admin(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let Some(c) = st.cluster else {
        return Ok(Json(json!({
            "configured": false,
            "keepalived": system::has_cmd("keepalived"),
        })));
    };
    let holds = c
        .vip
        .is_some_and(|v| tokio::task::block_in_place(|| system::holds_vip(&app.sys, &v)));
    Ok(Json(json!({
        "configured": true,
        "role": c.role,
        "peer_url": c.peer_url,
        "vip": c.vip.map(|v| v.to_string()),
        "vrid": c.vrid,
        "vrrp_interface": c.vrrp_interface,
        "holds_vip": holds,
        "last_sync": c.last_sync,
        "last_error": c.last_error,
        "peer_version": c.peer_version,
        "epoch": c.epoch,
        "keepalived": system::has_cmd("keepalived"),
    })))
}

#[derive(Deserialize)]
struct ClusterReq {
    /// "primary", "secondary" or "off".
    mode: String,
    peer_url: Option<String>,
    /// Secret of the primary (secondary only).
    secret: Option<String>,
    /// Virtual IP with prefix (primary only; the secondary receives it).
    vip: Option<String>,
    vrid: Option<u8>,
    vrrp_interface: Option<String>,
    code: String,
}

async fn put_cluster(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<ClusterReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let me = guard_admin(&app, &method, &headers).await?;
    confirm_code(&app, &me, &req.code).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    let mut shown_secret = None;
    match req.mode.as_str() {
        "off" => new.cluster = None,
        mode @ ("primary" | "secondary") => {
            let peer_url = cluster::validate_peer_url(req.peer_url.as_deref().unwrap_or_default())?;
            let iface = req.vrrp_interface.unwrap_or_default().trim().to_string();
            if !iface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))
                || iface.len() > 15
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid interface name",
                ));
            }
            let previous = st.cluster.clone();
            let mut c = if mode == "primary" {
                let vip = match req.vip.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                    Some(v) => Some(v.parse::<Ipv4Net>().map_err(|_| {
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid virtual IP (e.g. 192.168.60.120/24)",
                        )
                    })?),
                    None => None,
                };
                let secret = previous
                    .as_ref()
                    .map(|p| p.secret.clone())
                    .unwrap_or_else(cluster::generate_secret);
                shown_secret = Some(secret.clone());
                cluster::Cluster {
                    role: cluster::Role::Primary,
                    peer_url,
                    secret,
                    vip,
                    vrid: req.vrid.unwrap_or(51).max(1),
                    vrrp_interface: iface,
                    seq: previous.as_ref().map(|p| p.seq).unwrap_or(0),
                    epoch: previous.as_ref().map(|p| p.epoch).unwrap_or(0),
                    last_sync: 0,
                    last_error: None,
                    peer_version: None,
                }
            } else {
                let secret = req.secret.unwrap_or_default().trim().to_string();
                cluster::validate_secret(&secret)?;
                cluster::Cluster {
                    role: cluster::Role::Secondary,
                    peer_url,
                    secret,
                    vip: None,
                    vrid: 51,
                    vrrp_interface: iface,
                    seq: 0,
                    epoch: 0,
                    last_sync: 0,
                    last_error: None,
                    peer_version: None,
                }
            };
            c.peer_version = None;
            new.cluster = Some(c);
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "mode must be primary, secondary or off",
            ))
        }
    }
    commit_unchecked(&app, &mut st, new).await?;
    let snapshot = st.clone();
    drop(st);
    apply_ha(&app, &snapshot).await;
    app.sync_notify.notify_one();
    tracing::info!(by = %me, mode = %req.mode, "high availability configured");
    Ok(Json(json!({ "secret": shown_secret })))
}

async fn cluster_sync_now(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard_admin(&app, &method, &headers).await?;
    push_once(&app)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("{e:#}")))?;
    Ok(Json(json!({ "ok": true })))
}

/// Change the role of this node (promotion bumps the epoch so that the old
/// primary can never overwrite the new one).
async fn set_role(app: &App, me: &str, role: cluster::Role) -> ApiResult<()> {
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    let c = new.cluster.as_mut().ok_or_else(|| {
        ApiError::new(StatusCode::NOT_FOUND, "high availability is not configured")
    })?;
    if c.role == role {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this node already has this role",
        ));
    }
    if role == cluster::Role::Primary {
        c.epoch += 1;
    }
    c.role = role;
    commit_unchecked(app, &mut st, new).await?;
    let snapshot = st.clone();
    drop(st);
    apply_ha(app, &snapshot).await;
    app.sync_notify.notify_one();
    tracing::info!(by = %me, ?role, "cluster role changed");
    Ok(())
}

async fn cluster_promote(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CodeReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    confirm_code(&app, &me, &req.code).await?;
    set_role(&app, &me, cluster::Role::Primary).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn cluster_demote(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CodeReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    confirm_code(&app, &me, &req.code).await?;
    set_role(&app, &me, cluster::Role::Secondary).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Server ---------------------------------------------------------------------------------

pub struct ServeOptions {
    /// Addresses for the web interface; the first one is the main one.
    pub listen: Vec<SocketAddr>,
    /// Plain HTTP address that only redirects to HTTPS (TLS mode only).
    pub redirect: Option<SocketAddr>,
    pub tls: Option<(PathBuf, PathBuf)>,
    pub apply: bool,
    pub dry_run: bool,
}

pub async fn serve(state_path: PathBuf, opts: ServeOptions) -> Result<()> {
    let mut st = State::load(&state_path)?;
    if st.users.is_empty() {
        bail!("no user account: run `cursus init` first");
    }
    if st.cookie_key.is_empty() {
        st.cookie_key = auth::random_token();
    }
    // Persist migrations (legacy layouts, new cookie key).
    st.save(&state_path)?;
    let sys = Sys::new(opts.dry_run);
    let mut report = None;
    if opts.apply {
        // Dependencies are installed by default, also on servers set up by
        // older versions (WireGuard tools, iproute, firewall, keepalived).
        match system::ensure_dependencies(&sys) {
            Ok(installed) if !installed.is_empty() => {
                tracing::info!(packages = ?installed, "dependencies installed")
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("cannot install missing dependencies: {e:#}"),
        }
        let r = system::apply(&sys, &st).context("cannot configure WireGuard")?;
        for w in &r.warnings {
            tracing::warn!("{w}");
        }
        tracing::info!(backend = ?r.backend, wan = %r.wan_interface, interfaces = st.nets.len(), "network configured");
        report = Some(r);
    }
    let metrics_path = state_path.with_file_name("metrics.json");
    let journal_dir = state_path.with_file_name("logs");
    let app = Arc::new(App {
        state: Mutex::new(st),
        state_path,
        sys,
        sessions: Mutex::new(Sessions::default()),
        secure_cookie: opts.tls.is_some(),
        apply_enabled: opts.apply,
        last_report: Mutex::new(report),
        update_info: Mutex::new(UpdateInfo {
            current: update::CURRENT.to_string(),
            ..Default::default()
        }),
        updating: AtomicBool::new(false),
        exe: update::executable_path().context("cannot locate the cursus executable")?,
        metrics: std::sync::Mutex::new(metrics::History::load(&metrics_path)),
        metrics_path,
        sync_notify: tokio::sync::Notify::new(),
        boot: rand::random::<u64>() | 1,
        update_error: std::sync::Mutex::new(None),
        journal: crate::logs::Journal::new(journal_dir),
        capture_error: std::sync::Mutex::new(None),
        vpn_sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
    });
    if update::checks_enabled() {
        tokio::spawn(update_checker(app.clone()));
    }
    if app.apply_enabled {
        tokio::spawn(expiry_enforcer(app.clone()));
    }
    tokio::spawn(metrics_sampler(app.clone()));
    tokio::spawn(cluster_pusher(app.clone()));
    tokio::spawn(journal::journal_keeper(app.clone()));
    journal::start_capture(app.clone());
    if app.apply_enabled {
        let st = app.state.lock().await.clone();
        apply_ha(&app, &st).await;
    }
    let router = router(app);
    let mut servers = tokio::task::JoinSet::new();
    let tls_cfg = match &opts.tls {
        Some((cert, key)) => {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
            Some(
                axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
                    .await
                    .with_context(|| format!("cannot load TLS files {}", cert.display()))?,
            )
        }
        None => {
            tracing::warn!("TLS disabled: only use behind a TLS reverse proxy");
            None
        }
    };
    for addr in &opts.listen {
        let listener = match std::net::TcpListener::bind(addr) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!("cannot listen on {addr}: {e}");
                continue;
            }
        };
        listener.set_nonblocking(true)?;
        let svc = router
            .clone()
            .into_make_service_with_connect_info::<SocketAddr>();
        match &tls_cfg {
            Some(cfg) => {
                tracing::info!("web interface on https://{addr}");
                let server = axum_server::from_tcp_rustls(listener, cfg.clone());
                servers.spawn(async move { server.serve(svc).await });
            }
            None => {
                tracing::info!("web interface on http://{addr}");
                let listener = tokio::net::TcpListener::from_std(listener)?;
                servers.spawn(async move { axum::serve(listener, svc).await });
            }
        }
    }
    if servers.is_empty() {
        bail!("could not listen on any of {:?}", opts.listen);
    }
    if let (Some(addr), Some(_)) = (opts.redirect, &tls_cfg) {
        let https_port = opts.listen.first().map(|a| a.port()).unwrap_or(443);
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!("http://{addr} redirects to HTTPS port {https_port}");
                let svc = redirect_router(https_port).into_make_service();
                servers.spawn(async move { axum::serve(listener, svc).await });
            }
            Err(e) => tracing::warn!("cannot listen on {addr} for the HTTPS redirect: {e}"),
        }
    }
    while let Some(res) = servers.join_next().await {
        match res {
            Ok(Err(e)) => tracing::error!("listener stopped: {e}"),
            Err(e) => tracing::error!("listener task failed: {e}"),
            Ok(Ok(())) => {}
        }
    }
    bail!("all web listeners stopped")
}

/// Plain HTTP server that sends every request to the HTTPS interface.
fn redirect_router(https_port: u16) -> Router {
    Router::new().fallback(move |headers: HeaderMap, uri: axum::http::Uri| async move {
        let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        match https_location(host, path, https_port) {
            Some(loc) => (
                StatusCode::PERMANENT_REDIRECT,
                [(header::LOCATION, loc)],
                "Redirecting to HTTPS",
            )
                .into_response(),
            None => (StatusCode::BAD_REQUEST, "Use https://").into_response(),
        }
    })
}

/// Build the HTTPS URL for a request; `None` if the Host header is unusable.
pub fn https_location(host: Option<&str>, path: &str, https_port: u16) -> Option<String> {
    let host = host?.trim();
    let name = if host.starts_with('[') {
        &host[..=host.find(']')?]
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => host,
        }
    };
    let valid = !name.is_empty()
        && name.len() <= 255
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c));
    if !valid || !path.starts_with('/') || path.starts_with("//") {
        return None;
    }
    Some(if https_port == 443 {
        format!("https://{name}{path}")
    } else {
        format!("https://{name}:{https_port}{path}")
    })
}

/// Create a self-signed certificate if none exists yet.
pub fn ensure_self_signed(
    cert: &std::path::Path,
    key: &std::path::Path,
    names: Vec<String>,
) -> Result<()> {
    if cert.exists() && key.exists() {
        return Ok(());
    }
    if let Some(dir) = cert.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let ck = rcgen::generate_simple_self_signed(names).context("certificate generation failed")?;
    std::fs::write(cert, ck.cert.pem())?;
    state::write_private(key, &ck.key_pair.serialize_pem())?;
    tracing::info!("self-signed certificate created: {}", cert.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operator(interfaces: &[&str]) -> Caller {
        Caller {
            username: "op".into(),
            admin: false,
            interfaces: interfaces.iter().map(|i| i.to_string()).collect(),
        }
    }

    #[test]
    fn operators_only_see_their_interfaces() {
        let mut st = State::new("k".into(), "p".into(), state::Settings::default());
        let mut wg1 = st.nets[0].clone();
        wg1.settings.interface = "wg1".into();
        st.nets.push(wg1);
        st.nets[0].peers.push(Peer {
            name: "alice".into(),
            ..Default::default()
        });
        st.nets[1].peers.push(Peer {
            name: "bob".into(),
            ..Default::default()
        });
        let op = operator(&["wg1"]);
        assert!(visible_peer(&st, &op, "alice", None).is_err());
        assert_eq!(peer_iface(&st, &op, "bob", None).unwrap(), "wg1");
        let admin = Caller {
            admin: true,
            ..operator(&[])
        };
        assert_eq!(peer_iface(&st, &admin, "alice", None).unwrap(), "wg0");
    }

    #[test]
    fn operators_cannot_route_networks() {
        let op = operator(&["wg0"]);
        let input = |nets: &[&str]| PeerInput {
            routed_networks: Some(nets.iter().map(|n| n.to_string()).collect()),
            ..Default::default()
        };
        let current: Vec<Ipv4Net> = vec!["192.168.5.0/24".parse().unwrap()];
        // Sending back the current networks (edit form) is allowed.
        assert!(check_operator_input(&op, &current, &input(&["192.168.5.0/24"])).is_ok());
        assert!(check_operator_input(&op, &[], &input(&[])).is_ok());
        assert!(check_operator_input(&op, &[], &PeerInput::default()).is_ok());
        let err = check_operator_input(&op, &current, &input(&["192.168.60.0/24"])).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        let admin = Caller {
            admin: true,
            ..operator(&[])
        };
        assert!(check_operator_input(&admin, &[], &input(&["192.168.60.0/24"])).is_ok());
    }

    #[test]
    fn replicas_with_operators_need_a_recent_secondary() {
        let mut st = State::new("k".into(), "p".into(), state::Settings::default());
        st.users.push(state::Admin {
            username: "a".into(),
            password_hash: String::new(),
            totp_secret: String::new(),
            created_at: 0,
            role: state::Role::Admin,
            interfaces: Vec::new(),
            must_change_password: false,
            totp_pending: false,
        });
        assert_eq!(replica_format(&st), 3);
        st.users[0].role = state::Role::Operator;
        assert_eq!(replica_format(&st), STATE_FORMAT);
    }

    #[test]
    fn networks_are_parsed_normalized_and_deduped() {
        let nets = parse_networks(&[
            "192.168.1.7/24, 10.1.0.0/16".into(),
            "192.168.1.0/24".into(),
            "8.8.8.8".into(),
        ])
        .unwrap();
        let s: Vec<String> = nets.iter().map(|n| n.to_string()).collect();
        assert_eq!(s, ["192.168.1.0/24", "10.1.0.0/16", "8.8.8.8/32"]);
        assert!(parse_networks(&["nope".into()]).is_err());
    }

    #[test]
    fn http_redirect_targets() {
        let loc = |h: Option<&str>, p: &str, port| https_location(h, p, port);
        assert_eq!(
            loc(Some("192.168.0.10"), "/", 443).unwrap(),
            "https://192.168.0.10/"
        );
        assert_eq!(
            loc(Some("vpn.lan:80"), "/a?b=1", 443).unwrap(),
            "https://vpn.lan/a?b=1"
        );
        assert_eq!(
            loc(Some("vpn.lan:8080"), "/x", 8443).unwrap(),
            "https://vpn.lan:8443/x"
        );
        assert_eq!(
            loc(Some("[fd00::1]:80"), "/", 443).unwrap(),
            "https://[fd00::1]/"
        );
        assert!(loc(None, "/", 443).is_none());
        assert!(loc(Some("evil.com/@x"), "/", 443).is_none());
        assert!(loc(Some("a b"), "/", 443).is_none());
        assert!(loc(Some("ok.lan"), "//evil.com", 443).is_none());
    }

    #[test]
    fn dns_validation() {
        assert_eq!(
            validate_dns(" 1.1.1.1 ,9.9.9.9").unwrap(),
            "1.1.1.1, 9.9.9.9"
        );
        assert_eq!(validate_dns("").unwrap(), "");
        assert!(validate_dns("1.1.1.1; rm -rf /").is_err());
        assert_eq!(
            validate_dns("192.168.0.254, home.lan").unwrap(),
            "192.168.0.254, home.lan"
        );
        assert!(validate_dns("bad..domain").is_err());
        assert!(validate_dns("-x.lan").is_err());
    }

    fn st() -> State {
        let kp = wg::generate_keypair();
        State::new(kp.private, kp.public, state::Settings::default())
    }

    fn named(name: &str) -> PeerInput {
        PeerInput {
            name: Some(name.into()),
            ..Default::default()
        }
    }

    #[test]
    fn interface_import_is_checked_against_the_server() {
        // Source server: wg0 with two clients.
        let mut src = st();
        for n in ["laptop", "phone"] {
            let p = new_peer(&src, &named(n)).unwrap();
            src.nets[0].peers.push(p);
        }
        src.nets[0].settings.endpoint = "vpn.example.net".into();
        let exported = src.nets[0].clone();
        let none = ImportOptions::default();

        // Same name and same port on the target: refused, then accepted renamed.
        let dst = st();
        let err = import_net(&dst, &exported, &none).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        let renamed = ImportOptions {
            name: Some("wg5".into()),
            ..Default::default()
        };
        let err = import_net(&dst, &exported, &renamed).unwrap_err();
        assert!(err.to_string().contains("UDP port"), "{err}");

        // Free port and network: everything is kept (keys, IPs, endpoint).
        let mut dst = st();
        dst.nets[0].settings.listen_port = 51900;
        dst.nets[0].settings.vpn_cidr = "10.9.0.0/24".parse().unwrap();
        let net = import_net(&dst, &exported, &renamed).unwrap();
        assert_eq!(net.name(), "wg5");
        assert_eq!(net.server_public_key, exported.server_public_key);
        assert_eq!(net.peers.len(), 2);
        assert_eq!(net.peers[1].ip, exported.peers[1].ip);
        assert_eq!(net.peers[1].private_key, exported.peers[1].private_key);
        assert_eq!(net.settings.endpoint, "vpn.example.net");
        let moved = ImportOptions {
            name: Some("wg5".into()),
            endpoint: Some("203.0.113.7".into()),
            listen_port: Some(51999),
        };
        let net = import_net(&dst, &exported, &moved).unwrap();
        assert_eq!(net.settings.endpoint, "203.0.113.7");
        assert_eq!(net.settings.listen_port, 51999);

        // Importing twice is refused (same server key, same client names).
        let mut twice = dst.clone();
        twice.nets.push(net);
        let again = ImportOptions {
            name: Some("wg6".into()),
            listen_port: Some(51998),
            ..Default::default()
        };
        assert!(import_net(&twice, &exported, &again).is_err());

        // Tampered content is refused like typed input.
        let mut bad = exported.clone();
        bad.peers[0].post_up = "echo a\n[Peer]".into();
        assert!(import_net(&dst, &bad, &renamed).is_err());
        let mut bad = exported.clone();
        bad.peers[0].private_key = wg::generate_keypair().private;
        assert!(import_net(&dst, &bad, &renamed).is_err());
        let mut bad = exported.clone();
        bad.peers[1].ip = bad.peers[0].ip;
        assert!(import_net(&dst, &bad, &renamed).is_err());
    }

    #[test]
    fn several_interfaces() {
        let mut s = st();
        let (name, port, cidr) = suggest_interface(&s);
        assert_eq!(
            (name.as_str(), port, cidr.as_str()),
            ("wg1", 51821, "10.1.0.0/24")
        );
        let wg1 = new_interface(&s, "wg1", None, None).unwrap();
        assert_eq!(wg1.settings.listen_port, 51821);
        assert_ne!(
            wg1.server_public_key, s.nets[0].server_public_key,
            "own key pair"
        );
        s.nets.push(wg1);

        // Conflicts with an existing interface are refused.
        assert!(new_interface(&s, "wg1", None, None).is_err(), "name taken");
        assert!(
            new_interface(&s, "wg2", Some(51820), None).is_err(),
            "port taken"
        );
        assert!(
            new_interface(&s, "wg2", None, Some("10.0.0.0/16")).is_err(),
            "overlap"
        );
        assert!(new_interface(&s, "Wg-2", None, None).is_err(), "bad name");
        let mut probe = s.clone();
        assert!(apply_settings(
            &mut probe,
            "wg1",
            SettingsInput {
                listen_port: Some(51820),
                ..Default::default()
            }
        )
        .is_err());

        // Clients take addresses from their own interface; names stay unique.
        let a = new_peer(&s, &named("alice")).unwrap();
        s.nets[0].peers.push(a);
        let b = new_peer(
            &s,
            &PeerInput {
                interface: Some("wg1".into()),
                ..named("bob")
            },
        )
        .unwrap();
        assert_eq!(b.ip.to_string(), "10.1.0.2");
        s.nets[1].peers.push(b);
        // The same person can have a client on each interface...
        let alice1 = new_peer(
            &s,
            &PeerInput {
                interface: Some("wg1".into()),
                ..named("alice")
            },
        )
        .unwrap();
        s.nets[1].peers.push(alice1);
        // ...but a name only once per interface.
        let twice = new_peer(
            &s,
            &PeerInput {
                interface: Some("wg1".into()),
                ..named("alice")
            },
        );
        assert!(twice
            .unwrap_err()
            .to_string()
            .contains("already exists on wg1"));
        // Without an interface, the name must say which client is meant.
        let admin = Caller {
            username: "a".into(),
            admin: true,
            interfaces: Vec::new(),
        };
        let err = visible_peer(&s, &admin, "alice", None).unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(err.1.contains("wg0, wg1"), "{}", err.1);
        assert_eq!(
            visible_peer(&s, &admin, "alice", Some("wg1"))
                .unwrap()
                .0
                .name(),
            "wg1"
        );
        assert_eq!(
            conf_file_stem(&s, &s.nets[1], s.nets[1].peer("alice").unwrap()),
            "alice-wg1"
        );
        assert_eq!(
            conf_file_stem(&s, &s.nets[1], s.nets[1].peer("bob").unwrap()),
            "bob"
        );
        assert!(s.find_peer("alice", None).is_err());
        s.nets[1].peers.retain(|p| p.name != "alice");
        state::validate_peer_name("jean.dupont").unwrap();
        assert!(state::validate_peer_name(".hidden").is_err());
        assert!(new_peer(
            &s,
            &PeerInput {
                interface: Some("nope".into()),
                ..named("carol")
            }
        )
        .is_err());
        let (n, _) = s.find_peer("bob", None).unwrap();
        assert!(wg::render_client_conf(n, n.peer("bob").unwrap())
            .contains(&format!("PublicKey = {}", s.nets[1].server_public_key)));
        assert!(wg::render_client_conf(n, n.peer("bob").unwrap()).contains(":51821"));

        // Each interface has its own firewall objects.
        let r0 = system::iptables_rules(&s.nets[0], "eth0", false);
        let r1 = system::iptables_rules(&s.nets[1], "eth0", false);
        assert!(r0.iter().all(|(_, _, c, _)| c.ends_with("-wg0")));
        assert!(r1.iter().all(|(_, _, c, _)| c.ends_with("-wg1")));
        assert!(system::nft_ruleset(&s.nets[1], "eth0", false).contains("table inet cursus_wg1 {"));
    }

    #[test]
    fn wg_quick_client_options() {
        let s = st();
        let p = new_peer(
            &s,
            &PeerInput {
                listen_port: Some("51821".into()),
                table: Some("off".into()),
                fwmark: Some("0x4d2".into()),
                post_up: Some(
                    "iptables -A FORWARD -i %i -j ACCEPT; sysctl -w net.ipv4.ip_forward=1".into(),
                ),
                server_keepalive: Some("25".into()),
                ..named("router")
            },
        )
        .unwrap();
        let mut s2 = s.clone();
        s2.nets[0].peers.push(p.clone());
        let conf = wg::render_client_conf(&s2.nets[0], &p);
        assert!(conf.contains("ListenPort = 51821"));
        assert!(conf.contains("Table = off"));
        assert!(conf.contains("FwMark = 0x4d2"));
        assert!(conf.contains("PostUp = iptables -A FORWARD -i %i -j ACCEPT; sysctl"));
        assert!(!conf.contains("PreUp"));
        assert!(wg::render_server_conf(&s2.nets[0]).contains("PersistentKeepalive = 25"));

        let bad = |input: PeerInput| new_peer(&s, &input).is_err();
        assert!(
            bad(PeerInput {
                pre_up: Some("a\nb".into()),
                ..named("x")
            }),
            "multi-line"
        );
        assert!(bad(PeerInput {
            table: Some("main table".into()),
            ..named("x")
        }));
        assert!(bad(PeerInput {
            fwmark: Some("0xZZ".into()),
            ..named("x")
        }));
        assert!(bad(PeerInput {
            listen_port: Some("70000".into()),
            ..named("x")
        }));

        let mut s3 = s.clone();
        apply_settings(
            &mut s3,
            "wg0",
            SettingsInput {
                fwmark: Some("0xca6c".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s3.nets[0].settings.fwmark, Some(0xca6c));
        assert!(wg::render_server_conf(&s3.nets[0]).contains("FwMark = 51820"));
        apply_settings(
            &mut s3,
            "wg0",
            SettingsInput {
                fwmark: Some("off".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s3.nets[0].settings.fwmark, None);
    }

    #[test]
    fn advanced_peer_options_are_validated() {
        let mut s = st();
        // Fixed IP, device key, overrides
        let device = wg::generate_keypair();
        let p = new_peer(
            &s,
            &PeerInput {
                ip: Some("10.0.0.50".into()),
                public_key: Some(device.public.clone()),
                keepalive: Some("0".into()),
                mtu: Some("1380".into()),
                endpoint: Some("192.168.60.121".into()),
                expires_at: Some("4102444800".into()),
                description: Some("Asashi's\nphone".into()),
                ..named("phone")
            },
        )
        .unwrap();
        assert_eq!(p.ip.to_string(), "10.0.0.50");
        assert_eq!(p.public_key, device.public);
        assert!(!p.has_private_key());
        assert_eq!((p.keepalive, p.mtu), (Some(0), Some(1380)));
        assert_eq!(p.description, "Asashi'sphone");
        s.nets[0].peers.push(p);

        fn bad_on(s: &State, input: PeerInput) -> bool {
            new_peer(s, &input).is_err()
        }
        let bad = |input: PeerInput| bad_on(&s, input);
        assert!(
            bad(PeerInput {
                ip: Some("10.0.0.50".into()),
                ..named("a")
            }),
            "IP taken"
        );
        assert!(
            bad(PeerInput {
                ip: Some("10.0.0.1".into()),
                ..named("a")
            }),
            "server IP"
        );
        assert!(
            bad(PeerInput {
                ip: Some("10.9.0.2".into()),
                ..named("a")
            }),
            "outside VPN"
        );
        assert!(bad(PeerInput {
            public_key: Some(device.public.clone()),
            ..named("a")
        }));
        assert!(bad(PeerInput {
            public_key: Some("abc".into()),
            ..named("a")
        }));
        assert!(bad(PeerInput {
            mtu: Some("100".into()),
            ..named("a")
        }));
        assert!(bad(PeerInput {
            keepalive: Some("x".into()),
            ..named("a")
        }));
        assert!(bad(PeerInput {
            endpoint: Some("a b".into()),
            ..named("a")
        }));

        // Site-to-site networks: no overlap with the VPN or another site
        let site = new_peer(
            &s,
            &PeerInput {
                routed_networks: Some(vec!["192.168.50.0/24".into()]),
                ..named("site-b")
            },
        )
        .unwrap();
        s.nets[0].peers.push(site);
        let routed = |n: &str| PeerInput {
            routed_networks: Some(vec![n.into()]),
            ..named("site-c")
        };
        assert!(bad_on(&s, routed("192.168.50.128/25")), "overlaps site-b");
        assert!(bad_on(&s, routed("10.0.0.0/16")), "overlaps VPN");
        assert!(bad_on(&s, routed("0.0.0.0/0")));
        assert!(new_peer(&s, &routed("192.168.51.0/24")).is_ok());

        // Empty override resets to the server default
        let mut p = s.nets[0].peer("phone").unwrap().clone();
        apply_peer_input(
            &s,
            "wg0",
            &mut p,
            &PeerInput {
                mtu: Some(String::new()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.mtu, None);
    }

    #[test]
    fn new_peer_rules() {
        let mut st = st();
        let mut input = PeerInput {
            mode: Some(TunnelMode::Split),
            split_networks: Some(vec![]),
            ..named("asashi")
        };
        assert!(new_peer(&st, &input).is_err(), "split without networks");
        input.split_networks = Some(vec!["192.168.40.0/24".into()]);
        let p = new_peer(&st, &input).unwrap();
        assert_eq!(p.ip.to_string(), "10.0.0.2");
        assert!(p.preshared_key.is_some());
        assert_eq!(p.dns, "1.1.1.1");
        st.nets[0].peers.push(p);
        assert!(new_peer(&st, &input).is_err(), "duplicate name");
    }

    #[test]
    fn settings_refuse_cidr_that_drops_clients() {
        let mut st = st();
        let input = PeerInput {
            preshared_key: Some(false),
            ..named("a")
        };
        let p = new_peer(&st, &input).unwrap();
        st.nets[0].peers.push(p);
        let change = |c: &str| SettingsInput {
            vpn_cidr: Some(c.into()),
            ..Default::default()
        };
        assert!(apply_settings(&mut st.clone(), "wg0", change("10.8.0.0/24")).is_err());
        assert!(apply_settings(&mut st, "wg0", change("10.0.0.0/16")).is_ok());
        assert_eq!(st.nets[0].settings.vpn_cidr.to_string(), "10.0.0.0/16");
    }
}
