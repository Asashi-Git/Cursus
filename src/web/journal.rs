//! Journals in the web interface: what users do (always kept, 12 months)
//! and what VPN clients do (off unless an administrator turns it on).

use super::*;
use crate::capture;
use crate::logs::{self, Filter, Kind};
use axum::body::{to_bytes, Body};
use std::collections::HashMap;

// --- Actions of the users ---------------------------------------------------------------

/// Action name and target of an API request worth journaling, or None
/// (reads, and the traffic between the servers of a cluster).
pub(super) fn classify(method: &Method, path: &str) -> Option<(&'static str, String)> {
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    let m = method.as_str();
    let target = |i: usize| seg.get(i).map(|s| s.to_string()).unwrap_or_default();
    let a = match (m, seg.as_slice()) {
        ("POST", ["api", "login"]) | ("POST", ["api", "login", "totp" | "first"]) => "login",
        ("POST", ["api", "logout"]) => "logout",
        ("POST", ["api", "account", "password"]) => "account.password",
        ("POST", ["api", "users"]) => "user.create",
        ("PATCH", ["api", "users", _]) => "user.role",
        ("DELETE", ["api", "users", _]) => "user.delete",
        ("POST", ["api", "users", _, "totp"]) => "user.reset_2fa",
        ("POST", ["api", "peers"]) => "client.create",
        ("PATCH", ["api", "peers", _]) => "client.update",
        ("DELETE", ["api", "peers", _]) => "client.delete",
        ("POST", ["api", "peers", _, "rotate"]) => "client.new_keys",
        ("GET", ["api", "peers", _, "config"]) => "client.download",
        ("GET", ["api", "peers", _, "qr"]) => "client.qr",
        ("GET", ["api", "peers", _, "activity"]) => "client.activity",
        ("PUT", ["api", "settings"]) => "settings.update",
        ("POST", ["api", "interfaces"]) => "interface.create",
        ("POST", ["api", "interfaces", "import"]) => "interface.import",
        ("PATCH", ["api", "interfaces", _]) => "interface.rename",
        ("DELETE", ["api", "interfaces", _]) => "interface.delete",
        ("POST", ["api", "interfaces", _, "state"]) => "interface.state",
        ("POST", ["api", "interfaces", _, "export"]) => "interface.export",
        ("POST", ["api", "update"]) => "update.run",
        ("PUT", ["api", "cluster"]) => "cluster.configure",
        ("POST", ["api", "cluster", "sync-now"]) => "cluster.sync",
        ("POST", ["api", "cluster", "promote"]) => "cluster.promote",
        ("POST", ["api", "cluster", "demote"]) => "cluster.demote",
        ("PUT", ["api", "logs", "settings"]) => "logs.settings",
        ("GET", ["api", "logs", "vpn"]) => "logs.view_vpn",
        _ => return None,
    };
    let t = match seg.as_slice() {
        ["api", "users" | "peers" | "interfaces", x, ..] if *x != "import" => target(2),
        _ => String::new(),
    };
    Some((a, t))
}

/// Request fields never written to the journal.
const SECRET_FIELDS: [&str; 12] = [
    "password",
    "current",
    "new",
    "confirm",
    "code",
    "secret",
    "passphrase",
    "bundle",
    "challenge",
    "totp_secret",
    "private_key",
    "new_password",
];

/// The submitted fields worth keeping: secrets and empty values dropped,
/// long values cut.
pub(super) fn safe_fields(body: &[u8]) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let obj = v.as_object()?;
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if SECRET_FIELDS.contains(&k.as_str()) {
            continue;
        }
        let empty = v.is_null()
            || v.as_str().is_some_and(str::is_empty)
            || v.as_array().is_some_and(Vec::is_empty);
        if empty {
            continue;
        }
        let v = match v.as_str() {
            Some(s) if s.chars().count() > 200 => {
                serde_json::Value::String(s.chars().take(200).collect::<String>() + "…")
            }
            _ => v.clone(),
        };
        out.insert(k.clone(), v);
    }
    (!out.is_empty()).then_some(serde_json::Value::Object(out))
}

/// Journal every state-changing request (and downloads of client
/// configurations): who, from where, what, and whether it worked.
pub(super) async fn audit_layer(
    AxState(app): AxState<Shared>,
    req: Request,
    next: Next,
) -> Response {
    let Some((action, mut target)) = classify(req.method(), req.uri().path()) else {
        return next.run(req).await;
    };
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_default();
    let mut user = match session_token(req.headers()) {
        Some(t) => app.sessions.lock().await.validate(&t),
        None => None,
    };
    let query = req.uri().query().unwrap_or("").to_string();
    // Paging through the VPN journal is one consultation, not several.
    if action == "logs.view_vpn" && query.contains("cursor=") {
        return next.run(req).await;
    }
    let mut detail = None;
    let req = if action == "interface.import" || req.method() == Method::GET {
        req
    } else {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = to_bytes(body, 1 << 20).await else {
            return ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "request too large")
                .into_response();
        };
        detail = safe_fields(&bytes);
        Request::from_parts(parts, Body::from(bytes))
    };
    if action == "settings.update" || action == "logs.view_vpn" {
        let q: serde_json::Map<String, serde_json::Value> = query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .filter(|(k, v)| !v.is_empty() && *k != "limit")
            .map(|(k, v)| (k.to_string(), v.replace('+', " ").into()))
            .collect();
        if action == "settings.update" {
            target = q
                .get("interface")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
        } else if !q.is_empty() {
            detail = Some(serde_json::Value::Object(q));
        }
    }
    let res = next.run(req).await;
    let status = res.status();
    let json = res
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));
    let (res, answer) = if json {
        let (parts, body) = res.into_parts();
        let bytes = to_bytes(body, 4 << 20).await.unwrap_or_default();
        let answer: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (Response::from_parts(parts, Body::from(bytes)), answer)
    } else {
        (res, serde_json::Value::Null)
    };
    if action == "login" {
        // The password step that asks for a code is not a sign-in yet.
        if answer["totp_required"] == true || answer["first_login"] == true {
            return res;
        }
        user = answer["username"].as_str().map(String::from).or_else(|| {
            detail
                .as_ref()
                .and_then(|d| d["username"].as_str().map(String::from))
        });
        detail = None;
    }
    if target.is_empty() {
        if let Some(d) = &detail {
            target = d["name"]
                .as_str()
                .or(d["username"].as_str())
                .unwrap_or("")
                .to_string();
        }
    }
    let mut e = json!({
        "t": state::now(),
        "user": user.unwrap_or_default(),
        "ip": ip,
        "action": action,
        "target": target,
        "ok": status.is_success(),
    });
    // Interface of the client (the same client name can exist on several).
    if action.starts_with("client.") {
        let iface = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("interface="))
            .map(String::from)
            .filter(|i| !i.is_empty())
            .or_else(|| answer["interface"].as_str().map(String::from))
            .or_else(|| {
                detail
                    .as_ref()
                    .and_then(|d| d["interface"].as_str().map(String::from))
            });
        if let Some(i) = iface {
            e["iface"] = i.into();
        }
    }
    if !status.is_success() {
        e["error"] = answer["error"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| status.to_string())
            .into();
    }
    if let Some(d) = detail {
        e["detail"] = d;
    }
    if let Err(err) = app.journal.write(Kind::Audit, &[e]) {
        tracing::warn!("cannot write the journal: {err:#}");
    }
    res
}

// --- VPN clients: sessions -----------------------------------------------------------------

struct Live {
    online: bool,
    endpoint: Option<String>,
    since: u64,
    rx0: u64,
    tx0: u64,
}

/// Every 10 s: connections and disconnections of the clients, and the
/// deletion of the days past the retention period.
pub(super) async fn journal_keeper(app: Shared) {
    let mut prev: HashMap<String, Live> = HashMap::new();
    let mut watching = false;
    let mut last_prune = 0;
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tick.tick().await;
        let now = state::now();
        let st = app.state.lock().await.clone();
        if now.saturating_sub(last_prune) >= 6 * 3600 {
            last_prune = now;
            let removed = tokio::task::block_in_place(|| {
                app.journal.prune(Kind::Audit, logs::AUDIT_MONTHS, now)
                    + app.journal.prune(Kind::Vpn, st.vpn_log.months, now)
            });
            if removed > 0 {
                tracing::info!(files = removed, "old journal days deleted");
            }
        }
        if !app.apply_enabled || !st.vpn_log.enabled {
            prev.clear();
            app.vpn_sessions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            watching = false;
            continue;
        }
        let stats = tokio::task::block_in_place(|| all_stats(&app, &st));
        let mut events = Vec::new();
        let mut next = HashMap::new();
        for n in &st.nets {
            for p in &n.peers {
                let s = stats.get(&p.public_key).cloned().unwrap_or_default();
                let online = p.active(now)
                    && s.latest_handshake > 0
                    && now.saturating_sub(s.latest_handshake) < ONLINE_WINDOW;
                let base = |kind: &str| json!({"t": now, "client": p.name, "iface": n.name(), "kind": kind, "ip": p.ip.to_string()});
                let old = prev.remove(&p.public_key);
                let live = match old {
                    // First look after start: no event for who is already there.
                    None if !watching => Live {
                        online,
                        endpoint: s.endpoint.clone(),
                        since: now,
                        rx0: s.rx_bytes,
                        tx0: s.tx_bytes,
                    },
                    Some(o) if o.online == online => {
                        if online && s.endpoint.is_some() && o.endpoint != s.endpoint {
                            let mut e = base("roam");
                            e["endpoint"] = s.endpoint.clone().into();
                            e["previous"] = o.endpoint.clone().into();
                            events.push(e);
                        }
                        Live {
                            endpoint: s.endpoint.clone().or(o.endpoint),
                            ..o
                        }
                    }
                    Some(o) if !online => {
                        let mut e = base("disconnect");
                        e["endpoint"] = o.endpoint.clone().into();
                        e["duration"] = now.saturating_sub(o.since).into();
                        e["rx"] = s.rx_bytes.saturating_sub(o.rx0).into();
                        e["tx"] = s.tx_bytes.saturating_sub(o.tx0).into();
                        events.push(e);
                        Live {
                            online,
                            endpoint: o.endpoint,
                            since: now,
                            rx0: s.rx_bytes,
                            tx0: s.tx_bytes,
                        }
                    }
                    _ => {
                        if online {
                            let mut e = base("connect");
                            e["endpoint"] = s.endpoint.clone().into();
                            events.push(e);
                        }
                        Live {
                            online,
                            endpoint: s.endpoint.clone(),
                            since: now,
                            rx0: s.rx_bytes,
                            tx0: s.tx_bytes,
                        }
                    }
                };
                next.insert(p.public_key.clone(), live);
            }
        }
        *app.vpn_sessions.lock().unwrap_or_else(|p| p.into_inner()) = next
            .iter()
            .filter(|(_, l)| l.online)
            .map(|(k, l)| (k.clone(), (l.since, l.rx0, l.tx0)))
            .collect();
        prev = next;
        watching = true;
        if let Err(e) = tokio::task::block_in_place(|| app.journal.write(Kind::Vpn, &events)) {
            tracing::warn!("cannot write the VPN journal: {e:#}");
        }
    }
}

// --- VPN clients: packets ---------------------------------------------------------------------

/// Which client owns each VPN address (IPv4 and IPv6).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn owners(st: &State) -> HashMap<IpAddr, capture::Owner> {
    let mut map = HashMap::new();
    for n in &st.nets {
        for p in &n.peers {
            let o = capture::Owner {
                client: p.name.clone(),
                iface: n.name().to_string(),
            };
            if n.settings.ipv6 {
                map.insert(IpAddr::V6(n.settings.ip6_for(p.ip)), o.clone());
            }
            map.insert(IpAddr::V4(p.ip), o);
        }
    }
    map
}

/// Read the packet copies while the VPN journal is on (thread of its own).
pub(super) fn start_capture(app: Shared) {
    if !app.apply_enabled {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("vpn-journal".into())
        .spawn(move || capture_loop(app));
    if let Err(e) = spawned {
        tracing::warn!("cannot start the VPN journal: {e}");
    }
}

/// Seconds between two listings of the connection counters.
#[cfg(target_os = "linux")]
const LIST_EVERY: u64 = 20;

#[cfg(target_os = "linux")]
fn capture_loop(app: Shared) {
    use capture::socket::NflogSocket;
    let app: &App = &app;
    let enabled = |app: &App| app.state.blocking_lock().vpn_log.enabled;
    let set_error = |app: &App, e: Option<String>| {
        *app.capture_error.lock().unwrap_or_else(|p| p.into_inner()) = e;
    };
    let mut buf = vec![0u8; 1 << 16];
    loop {
        if !enabled(app) {
            set_error(app, None);
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        let sock = match NflogSocket::open(capture::NFLOG_GROUP) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("VPN journal: {e:#}");
                set_error(app, Some(format!("{e:#}")));
                std::thread::sleep(Duration::from_secs(30));
                continue;
            }
        };
        set_error(app, None);
        tracing::info!("VPN journal: reading the packet copies");
        // Bytes per connection: optional, the rest of the journal works without.
        if let Err(e) = capture::socket::enable_conntrack_accounting() {
            tracing::warn!("VPN journal: cannot turn on the connection byte counters: {e}");
        }
        let mut ct = match capture::socket::ConntrackSocket::open() {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!("VPN journal: no volume per site: {e:#}");
                None
            }
        };
        let mut ct_buf = vec![0u8; 1 << 16];
        let mut agg = capture::Aggregator::default();
        let mut map = owners(&app.state.blocking_lock());
        let mut last = state::now();
        let mut last_list = 0;
        loop {
            let n = match sock.recv(&mut buf, 0) {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!("VPN journal: {e:#}");
                    set_error(app, Some(format!("{e:#}")));
                    break;
                }
            };
            let now = state::now();
            for m in capture::parse_datagram(&buf[..n]) {
                if let capture::Message::Packet { prefix, payload } = m {
                    agg.packet(prefix, payload, now, |ip| map.get(&ip).cloned());
                }
            }
            let failed = ct.as_mut().and_then(|sock| {
                let mut read = || -> anyhow::Result<()> {
                    for e in sock.ended(&mut ct_buf)? {
                        agg.connection(&e, now, |ip| map.get(&ip).cloned());
                    }
                    if now >= last_list + LIST_EVERY {
                        last_list = now;
                        let all = sock.list(&mut ct_buf)?;
                        for e in &all {
                            agg.connection(e, now, |ip| map.get(&ip).cloned());
                        }
                        agg.listed(&all.iter().map(|e| e.id).collect());
                    }
                    Ok(())
                };
                read().err()
            });
            if let Some(e) = failed {
                tracing::warn!("VPN journal: no volume per site: {e:#}");
                ct = None;
            }
            if now >= last + 5 {
                last = now;
                let on = enabled(app);
                let events = agg.flush(now, !on);
                if let Err(e) = app.journal.write(Kind::Vpn, &events) {
                    tracing::warn!("cannot write the VPN journal: {e:#}");
                }
                if !on {
                    tracing::info!("VPN journal turned off");
                    break;
                }
                map = owners(&app.state.blocking_lock());
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn capture_loop(app: Shared) {
    *app.capture_error.lock().unwrap_or_else(|p| p.into_inner()) =
        Some("packet copies can only be read on Linux".into());
}

// --- API -----------------------------------------------------------------------------------------

pub(super) async fn get_log_settings(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    guard_admin(&app, &method, &headers).await?;
    let log = app.state.lock().await.vpn_log.clone();
    let error = app
        .capture_error
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let (audit_bytes, vpn_bytes) = app.journal.sizes();
    let disk = crate::system::disk_space(app.journal.dir()).map(|d| {
        json!({
            "free": d.free,
            "total": d.total,
            "low": d.free < crate::system::DISK_LOW,
            "audit": audit_bytes,
            "vpn": vpn_bytes,
        })
    });
    Ok(Json(json!({
        "disk": disk,
        "enabled": log.enabled,
        "months": log.months,
        "changed_at": log.changed_at,
        "audit_months": logs::AUDIT_MONTHS,
        "apply_enabled": app.apply_enabled,
        "error": error,
    })))
}

#[derive(Deserialize)]
pub(super) struct LogSettingsReq {
    enabled: bool,
    months: u8,
    code: String,
}

pub(super) async fn put_log_settings(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<LogSettingsReq>,
) -> ApiResult<StatusCode> {
    let me = guard_admin(&app, &method, &headers).await?;
    if !(1..=12).contains(&req.months) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the VPN journal is kept 1 to 12 months",
        ));
    }
    ensure_writable(&*app.state.lock().await)?;
    confirm_code(&app, &me, &req.code).await?;
    let mut st = app.state.lock().await;
    let mut new = st.clone();
    if new.vpn_log.enabled != req.enabled {
        new.vpn_log.changed_at = state::now();
    }
    new.vpn_log.enabled = req.enabled;
    new.vpn_log.months = req.months;
    commit(&app, &mut st, new).await?;
    tracing::info!(by = %me, enabled = req.enabled, months = req.months, "VPN journal settings changed");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct ActivityQuery {
    interface: Option<String>,
    /// Period in days (1 to 92), 7 by default.
    days: Option<u64>,
}

/// Activity of one client over the last days, from the VPN journal
/// (administrators, and only while the journal is on).
pub(super) async fn peer_activity(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Query(q): Query<ActivityQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let c = caller(&app, &method, &headers).await?;
    if !c.admin {
        return Err(forbidden_admin());
    }
    let st = app.state.lock().await.clone();
    let (net, peer) = visible_peer(&st, &c, &name, q.interface.as_deref())?;
    if !st.vpn_log.enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the VPN client journal is off: turn it on in Settings",
        ));
    }
    let (iface, client) = (net.name().to_string(), peer.name.clone());
    let days = q.days.unwrap_or(7).clamp(1, 92);
    let now = state::now();
    let from = now.saturating_sub(days * 86_400);
    // Names are plain (letters, digits, - _ .): the JSON text is exact.
    let needle = format!("\"client\":\"{client}\"");
    let mut events = Vec::new();
    tokio::task::block_in_place(|| {
        app.journal.scan(Kind::Vpn, from, now, &needle, |e| {
            if e["iface"].as_str() == Some(iface.as_str()) {
                events.push(e.clone());
            }
        })
    });
    let mut summary = crate::activity::summarize(events.iter());
    // The session in progress: written to the journal only when it ends.
    let live = app
        .vpn_sessions
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&peer.public_key)
        .copied();
    let mut online = false;
    if let Some((since, rx0, tx0)) = live {
        let stats = tokio::task::block_in_place(|| system::peer_stats(&app.sys, &iface));
        if let Some(s) = stats.get(&peer.public_key) {
            online = true;
            summary.sessions.connected += now.saturating_sub(since.max(from));
            summary.sessions.rx += s.rx_bytes.saturating_sub(rx0);
            summary.sessions.tx += s.tx_bytes.saturating_sub(tx0);
        }
    }
    Ok(Json(json!({
        "client": client,
        "iface": iface,
        "days": days,
        "from": from,
        "to": now,
        "since": st.vpn_log.changed_at,
        "online": online,
        "summary": summary,
    })))
}

#[derive(Deserialize)]
pub(super) struct LogQuery {
    from: Option<u64>,
    to: Option<u64>,
    who: Option<String>,
    iface: Option<String>,
    what: Option<String>,
    q: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
    format: Option<String>,
}

pub(super) async fn get_logs(
    AxState(app): AxState<Shared>,
    method: Method,
    headers: HeaderMap,
    UrlPath(kind): UrlPath<String>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Response> {
    guard_admin(&app, &method, &headers).await?;
    let kind = Kind::parse(&kind)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "unknown journal"))?;
    let filter = Filter {
        from: q.from.unwrap_or(0),
        to: q.to.unwrap_or_else(state::now),
        who: q.who,
        iface: q.iface,
        what: q.what,
        q: q.q,
    };
    let csv = q.format.as_deref() == Some("csv");
    let limit = if csv {
        100_000
    } else {
        q.limit.unwrap_or(200).clamp(1, 1000)
    };
    let cursor = q.cursor.clone();
    let page =
        tokio::task::block_in_place(|| app.journal.query(kind, &filter, limit, cursor.as_deref()));
    if !csv {
        return Ok(Json(json!({ "events": page.events, "next": page.next })).into_response());
    }
    let body = to_csv(kind, &page.events);
    let name = format!(
        "cursus-{}-{}.csv",
        if kind == Kind::Audit {
            "actions"
        } else {
            "vpn"
        },
        state::now()
    );
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body,
    )
        .into_response())
}

/// Spreadsheet export. Cells starting like a formula are prefixed with '
/// so that a crafted name cannot run in the spreadsheet.
fn to_csv(kind: Kind, events: &[serde_json::Value]) -> String {
    let cols: &[&str] = match kind {
        Kind::Audit => &[
            "t", "user", "ip", "action", "target", "ok", "error", "detail",
        ],
        Kind::Vpn => &[
            "t", "client", "iface", "kind", "proto", "dst", "port", "name", "count", "ip",
            "endpoint", "duration", "rx", "tx",
        ],
    };
    let cell = |v: &serde_json::Value| -> String {
        let s = match v {
            serde_json::Value::Null => String::new(),
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
            format!("'{s}")
        } else {
            s
        };
        if s.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s
        }
    };
    let mut out = cols.join(",") + "\n";
    for e in events {
        let row: Vec<String> = cols
            .iter()
            .map(|c| {
                if *c == "t" {
                    utc_time(e["t"].as_u64().unwrap_or(0))
                } else {
                    cell(&e[*c])
                }
            })
            .collect();
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// "2026-12-06 14:03:07" (UTC).
fn utc_time(t: u64) -> String {
    let s = t % 86_400;
    format!(
        "{} {:02}:{:02}:{:02}",
        logs::day_name(t),
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_classified() {
        let c = |m: Method, p: &str| classify(&m, p);
        assert_eq!(
            c(Method::POST, "/api/peers"),
            Some(("client.create", String::new()))
        );
        assert_eq!(
            c(Method::GET, "/api/peers/alice/config"),
            Some(("client.download", "alice".into()))
        );
        assert_eq!(
            c(Method::PATCH, "/api/users/carol"),
            Some(("user.role", "carol".into()))
        );
        assert_eq!(
            c(Method::POST, "/api/interfaces/import"),
            Some(("interface.import", String::new()))
        );
        assert_eq!(c(Method::GET, "/api/peers"), None);
        assert_eq!(c(Method::POST, "/api/cluster/sync"), None);
        assert_eq!(c(Method::GET, "/api/logs/audit"), None);
    }

    #[test]
    fn secrets_never_reach_the_journal() {
        let body = br#"{"username":"bob","password":"secret-pass-123","code":"123456",
            "role":"operator","interfaces":["wg1"],"dns":"","note":null,"description":"x"}"#;
        let d = safe_fields(body).unwrap();
        let text = d.to_string();
        assert!(!text.contains("secret-pass") && !text.contains("123456"));
        assert_eq!(d["username"], "bob");
        assert_eq!(d["interfaces"][0], "wg1");
        assert!(d.get("dns").is_none() && d.get("note").is_none());
        assert!(safe_fields(br#"{"code":"1"}"#).is_none());
        assert!(safe_fields(b"not json").is_none());
    }

    #[test]
    fn csv_cells_are_escaped() {
        let ev = vec![
            json!({"t": 86_400 + 3661, "user": "=cmd", "action": "client.create",
            "target": "a,b", "ok": true, "detail": {"name": "a\"b"}}),
        ];
        let csv = to_csv(Kind::Audit, &ev);
        let row = csv.lines().nth(1).unwrap();
        assert!(row.starts_with("1970-01-02 01:01:01,'=cmd,,client.create,\"a,b\",true,,"));
        assert!(row.ends_with("\"{\"\"name\"\":\"\"a\\\"\"b\"\"}\""));
    }
}
