//! HTTPS web interface and JSON API.

use crate::auth::{self, Sessions};
use crate::state::{self, Peer, State, TunnelMode};
use crate::system::{self, ApplyReport, Sys};
use crate::update::{self, UpdateInfo};
use crate::wg;
use anyhow::{bail, Context, Result};
use axum::extract::{ConnectInfo, Path as UrlPath, Request, State as AxState};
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
}

type Shared = Arc<App>;

// --- Errors ---------------------------------------------------------------------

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
        .route("/", get(|| async { html(INDEX_HTML) }))
        .route(
            "/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/logo.svg",
            get(|| async { asset("image/svg+xml", LOGO_SVG) }),
        )
        .route("/api/health", get(health))
        .route("/api/login", post(login))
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
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/account/password", post(change_password))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{username}", axum::routing::delete(delete_user))
        .route("/api/users/{username}/totp", post(reset_user_totp))
        .route("/api/update", get(get_update).post(run_update))
        .route("/api/update/check", post(check_update))
        .layer(middleware::from_fn(security_headers))
        .with_state(app)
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

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    code: String,
}

async fn login(
    AxState(app): AxState<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> ApiResult<Response> {
    if headers.get("x-cursus").map(|v| v.as_bytes()) != Some(b"1") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "missing X-Cursus header",
        ));
    }
    let ip: IpAddr = addr.ip();
    if let Some(wait) = app.sessions.lock().await.locked(ip) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!("too many attempts, retry in {wait}s"),
        ));
    }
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
    let step = user
        .as_ref()
        .and_then(|u| auth::verify_totp(&u.totp_secret, &req.code, state::now()));

    let mut sessions = app.sessions.lock().await;
    let ok = match (&user, step) {
        (Some(u), Some(step)) if pw_ok => sessions.accept_totp_step(&u.username, step),
        _ => false,
    };
    let Some(user) = user.filter(|_| ok) else {
        sessions.record_failure(ip);
        tracing::warn!(%ip, username = %req.username, "failed login");
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid username, password or code",
        ));
    };
    sessions.record_success(ip);
    let token = sessions.create(&user.username);
    tracing::info!(%ip, username = %user.username, "logged in");
    let mut res = Json(json!({ "username": user.username })).into_response();
    res.headers_mut().insert(
        header::SET_COOKIE,
        cookie_header(&app, &token, auth::SESSION_MAX.as_secs()),
    );
    Ok(res)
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
    let user = guard(&app, &method, &headers).await?;
    Ok(Json(json!({ "username": user })))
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
    let me = guard(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    Ok(Json(
        st.users
            .iter()
            .map(|u| UserView {
                username: u.username.clone(),
                created_at: u.created_at,
                you: u.username == me,
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct NewUserReq {
    username: String,
    password: String,
    /// TOTP code of the user performing the action.
    code: String,
}

async fn create_user(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<NewUserReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let me = guard(&app, &method, &headers).await?;
    let username = req.username.trim().to_string();
    state::validate_peer_name(&username).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid username: 1-32 characters among letters, digits, '-' and '_'",
        )
    })?;
    auth::check_password_strength(&req.password)?;
    if app.state.lock().await.user(&username).is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("user {username:?} already exists"),
        ));
    }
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
    let mut new = st.clone();
    new.users.push(state::Admin {
        username: username.clone(),
        password_hash: hash,
        totp_secret: secret.clone(),
        created_at: state::now(),
    });
    new.save(&app.state_path)?;
    *st = new;
    tracing::info!(by = %me, %username, "user created");
    Ok((
        StatusCode::CREATED,
        Json(totp_enrollment(&username, &secret)),
    ))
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
    let me = guard(&app, &method, &headers).await?;
    if username == me {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "you cannot delete your own account",
        ));
    }
    {
        let st = app.state.lock().await;
        if st.user(&username).is_none() {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "user not found"));
        }
        if st.users.len() <= 1 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot delete the last user",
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
    let me = guard(&app, &method, &headers).await?;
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
        Some(u) => u.totp_secret = secret.clone(),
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
    ip: String,
    public_key: String,
    mode: TunnelMode,
    split_networks: Vec<String>,
    dns: String,
    enabled: bool,
    has_psk: bool,
    created_at: u64,
    online: bool,
    latest_handshake: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    endpoint: Option<String>,
}

fn peer_view(p: &Peer, stats: &std::collections::HashMap<String, wg::PeerStats>) -> PeerView {
    let s = stats.get(&p.public_key).cloned().unwrap_or_default();
    let now = state::now();
    PeerView {
        name: p.name.clone(),
        ip: p.ip.to_string(),
        public_key: p.public_key.clone(),
        mode: p.mode,
        split_networks: p.split_networks.iter().map(|n| n.to_string()).collect(),
        dns: p.dns.clone(),
        enabled: p.enabled,
        has_psk: p.preshared_key.is_some(),
        created_at: p.created_at,
        online: p.enabled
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
    guard(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let s = &st.settings;
    let (net, up, stats) = tokio::task::block_in_place(|| {
        (
            system::detect_net(&app.sys, s),
            system::interface_up(&app.sys, &s.interface),
            system::peer_stats(&app.sys, &s.interface),
        )
    });
    let views: Vec<PeerView> = st.peers.iter().map(|p| peer_view(p, &stats)).collect();
    let report = app.last_report.lock().await.clone();
    let forwarding = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "interface": s.interface,
        "up": up,
        "public_key": st.server_public_key,
        "endpoint": s.endpoint,
        "listen_port": s.listen_port,
        "vpn_cidr": s.vpn_cidr.trunc().to_string(),
        "server_ip": s.server_ip().to_string(),
        "nat": s.nat,
        "firewall": report.as_ref().map(|r| format!("{:?}", r.backend).to_lowercase()),
        "warnings": report.map(|r| r.warnings).unwrap_or_default(),
        "wan_interface": net.wan_interface,
        "lan_ip": net.lan_ip,
        "route_hint": system::route_hint(s, &net.lan_ip),
        "forwarding": forwarding,
        "apply_enabled": app.apply_enabled,
        "peers_total": views.len(),
        "peers_online": views.iter().filter(|v| v.online).count(),
    })))
}

// --- Handlers: peers ------------------------------------------------------------------------

async fn list_peers(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<PeerView>>> {
    guard(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let stats =
        tokio::task::block_in_place(|| system::peer_stats(&app.sys, &st.settings.interface));
    Ok(Json(
        st.peers.iter().map(|p| peer_view(p, &stats)).collect(),
    ))
}

async fn get_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<Json<PeerView>> {
    guard(&app, &method, &headers).await?;
    let st = app.state.lock().await.clone();
    let p = st.peer(&name).ok_or_else(not_found)?;
    let stats =
        tokio::task::block_in_place(|| system::peer_stats(&app.sys, &st.settings.interface));
    Ok(Json(peer_view(p, &stats)))
}

fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "client not found")
}

#[derive(Deserialize)]
pub struct PeerInput {
    pub name: Option<String>,
    pub mode: Option<TunnelMode>,
    pub split_networks: Option<Vec<String>>,
    pub dns: Option<String>,
    pub preshared_key: Option<bool>,
    pub enabled: Option<bool>,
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

pub fn validate_dns(dns: &str) -> Result<String> {
    let parts: Vec<&str> = dns
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for p in &parts {
        if p.parse::<IpAddr>().is_err() {
            bail!("invalid DNS server {p:?}");
        }
    }
    Ok(parts.join(", "))
}

/// Build a new peer from user input (shared by the API and the CLI).
pub fn new_peer(st: &State, input: &PeerInput) -> Result<Peer> {
    let name = input.name.clone().unwrap_or_default();
    state::validate_peer_name(&name)?;
    if st.peer(&name).is_some() {
        bail!("a client named {name:?} already exists");
    }
    let mode = input.mode.unwrap_or(TunnelMode::Full);
    let split_networks = parse_networks(input.split_networks.as_deref().unwrap_or_default())?;
    if mode == TunnelMode::Split && split_networks.is_empty() {
        bail!("split tunnel needs at least one network");
    }
    let dns = validate_dns(input.dns.as_deref().unwrap_or(&st.settings.default_dns))?;
    let kp = wg::generate_keypair();
    Ok(Peer {
        name,
        ip: st.allocate_ip()?,
        private_key: kp.private,
        public_key: kp.public,
        preshared_key: input.preshared_key.unwrap_or(true).then(wg::generate_psk),
        mode,
        split_networks,
        dns,
        enabled: input.enabled.unwrap_or(true),
        created_at: state::now(),
    })
}

/// Apply `new` to the host and persist it; roll back the host on failure.
async fn commit(app: &App, current: &mut State, new: State) -> ApiResult<()> {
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
    Json(input): Json<PeerInput>,
) -> ApiResult<(StatusCode, Json<PeerView>)> {
    guard(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let peer = new_peer(&st, &input)?;
    let mut new = st.clone();
    new.peers.push(peer.clone());
    commit(&app, &mut st, new).await?;
    tracing::info!(name = %peer.name, ip = %peer.ip, "client created");
    Ok((
        StatusCode::CREATED,
        Json(peer_view(&peer, &Default::default())),
    ))
}

async fn update_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Json(input): Json<PeerInput>,
) -> ApiResult<Json<PeerView>> {
    guard(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    let p = new.peer_mut(&name).ok_or_else(not_found)?;
    if let Some(mode) = input.mode {
        p.mode = mode;
    }
    if let Some(nets) = &input.split_networks {
        p.split_networks = parse_networks(nets)?;
    }
    if p.mode == TunnelMode::Split && p.split_networks.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "split tunnel needs at least one network",
        ));
    }
    if let Some(dns) = &input.dns {
        p.dns = validate_dns(dns)?;
    }
    if let Some(enabled) = input.enabled {
        p.enabled = enabled;
    }
    if let Some(psk) = input.preshared_key {
        match (psk, p.preshared_key.is_some()) {
            (true, false) => p.preshared_key = Some(wg::generate_psk()),
            (false, true) => p.preshared_key = None,
            _ => {}
        }
    }
    let view = peer_view(p, &Default::default());
    commit(&app, &mut st, new).await?;
    Ok(Json(view))
}

async fn delete_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<StatusCode> {
    guard(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    if st.peer(&name).is_none() {
        return Err(not_found());
    }
    let mut new = st.clone();
    new.peers.retain(|p| p.name != name);
    commit(&app, &mut st, new).await?;
    tracing::info!(%name, "client revoked");
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_peer(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<Json<PeerView>> {
    guard(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    let p = new.peer_mut(&name).ok_or_else(not_found)?;
    let kp = wg::generate_keypair();
    p.private_key = kp.private;
    p.public_key = kp.public;
    if p.preshared_key.is_some() {
        p.preshared_key = Some(wg::generate_psk());
    }
    let view = peer_view(p, &Default::default());
    commit(&app, &mut st, new).await?;
    Ok(Json(view))
}

async fn peer_config(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<Response> {
    guard(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    let p = st.peer(&name).ok_or_else(not_found)?;
    let conf = wg::render_client_conf(&st, p);
    let disposition = format!("attachment; filename=\"{}.conf\"", p.name);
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
) -> ApiResult<Response> {
    guard(&app, &method, &headers).await?;
    let st = app.state.lock().await;
    let p = st.peer(&name).ok_or_else(not_found)?;
    let conf = wg::render_client_conf(&st, p);
    let svg = qrcode::QrCode::new(conf.as_bytes())
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(280, 280)
        .build();
    Ok(([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response())
}

// --- Handlers: settings ---------------------------------------------------------------------

#[derive(Deserialize)]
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
}

async fn get_settings(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<state::Settings>> {
    guard(&app, &method, &headers).await?;
    Ok(Json(app.state.lock().await.settings.clone()))
}

async fn put_settings(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(input): Json<SettingsInput>,
) -> ApiResult<Json<state::Settings>> {
    guard(&app, &method, &headers).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    apply_settings(&mut new, input)?;
    commit(&app, &mut st, new).await?;
    Ok(Json(st.settings.clone()))
}

fn apply_settings(st: &mut State, i: SettingsInput) -> Result<()> {
    let s = &mut st.settings;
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
        let net: Ipv4Net = c.trim().parse().context("invalid VPN network")?;
        let net = net.trunc();
        if net.prefix_len() > 30 {
            bail!("VPN network too small (max /30)");
        }
        let server = net.hosts().next().unwrap_or(net.network());
        for p in &st.peers {
            if !net.contains(&p.ip) || p.ip == server {
                bail!("client {} ({}) does not fit in {net}", p.name, p.ip);
            }
        }
        st.settings.vpn_cidr = net;
    }
    let s = &mut st.settings;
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
    Ok(())
}

// --- Handlers: updates ---------------------------------------------------------------------

const UPDATE_INTERVAL: Duration = Duration::from_secs(6 * 3600);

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
    guard(&app, &method, &headers).await?;
    let info = refresh_update_info(&app).await;
    Ok(Json(update_json(&app, &info)))
}

async fn run_update(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard(&app, &method, &headers).await?;
    if app.updating.swap(true, Ordering::SeqCst) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an update is already running",
        ));
    }
    let exe = app.exe.clone();
    tracing::info!(exe = %exe.display(), "update requested from the web interface");
    let result = tokio::task::spawn_blocking(move || update::install_latest(&exe))
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let version = match result {
        Ok(v) => v,
        Err(e) => {
            app.updating.store(false, Ordering::SeqCst);
            tracing::error!("update failed: {e:#}");
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("update failed: {e:#}"),
            ));
        }
    };
    // Answer first, then restart on the new binary (same PID, same arguments).
    let exe = app.exe.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        tracing::info!("restarting on the new version");
        if let Err(e) = update::reexec(&exe) {
            tracing::error!("restart failed: {e:#}; restart the service manually");
        }
    });
    Ok(Json(json!({ "updated_to": version, "restarting": true })))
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
    let st = State::load(&state_path)?;
    if st.users.is_empty() {
        bail!("no user account: run `cursus init` first");
    }
    // Persist the migration of a legacy single-admin state file.
    st.save(&state_path)?;
    let sys = Sys::new(opts.dry_run);
    let mut report = None;
    if opts.apply {
        let r = system::apply(&sys, &st).context("cannot configure WireGuard")?;
        for w in &r.warnings {
            tracing::warn!("{w}");
        }
        tracing::info!(backend = ?r.backend, wan = %r.wan_interface, nat = st.settings.nat, "network configured");
        report = Some(r);
    }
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
    });
    if update::checks_enabled() {
        tokio::spawn(update_checker(app.clone()));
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
    }

    #[test]
    fn new_peer_rules() {
        let kp = wg::generate_keypair();
        let mut st = State::new(kp.private, kp.public, state::Settings::default());
        let mut input = PeerInput {
            name: Some("marc".into()),
            mode: Some(TunnelMode::Split),
            split_networks: Some(vec![]),
            dns: None,
            preshared_key: None,
            enabled: None,
        };
        assert!(new_peer(&st, &input).is_err(), "split without networks");
        input.split_networks = Some(vec!["192.168.40.0/24".into()]);
        let p = new_peer(&st, &input).unwrap();
        assert_eq!(p.ip.to_string(), "10.0.0.2");
        assert!(p.preshared_key.is_some());
        assert_eq!(p.dns, "1.1.1.1");
        st.peers.push(p);
        assert!(new_peer(&st, &input).is_err(), "duplicate name");
    }

    #[test]
    fn settings_refuse_cidr_that_drops_clients() {
        let kp = wg::generate_keypair();
        let mut st = State::new(kp.private, kp.public, state::Settings::default());
        let input = PeerInput {
            name: Some("a".into()),
            mode: None,
            split_networks: None,
            dns: None,
            preshared_key: Some(false),
            enabled: None,
        };
        st.peers.push(new_peer(&st, &input).unwrap());
        let change = |c: &str| SettingsInput {
            endpoint: None,
            listen_port: None,
            vpn_cidr: Some(c.into()),
            nat: None,
            firewall: None,
            wan_interface: None,
            default_dns: None,
            split_presets: None,
            mtu: None,
            keepalive: None,
        };
        assert!(apply_settings(&mut st.clone(), change("10.8.0.0/24")).is_err());
        assert!(apply_settings(&mut st, change("10.0.0.0/16")).is_ok());
        assert_eq!(st.settings.vpn_cidr.to_string(), "10.0.0.0/16");
    }
}
