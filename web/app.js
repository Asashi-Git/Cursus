"use strict";

// --- Helpers -------------------------------------------------------------------

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: { "X-Cursus": "1" } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new ApiError(401, t("Session expired"));
  }
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
    throw new ApiError(res.status, tError(msg));
  }
  if (res.status === 204) return null;
  const type = res.headers.get("content-type") || "";
  return type.includes("json") ? res.json() : res.text();
}

function toast(msg, error = false) {
  const el = document.createElement("div");
  el.className = "toast" + (error ? " error" : "");
  el.textContent = msg;
  $("#toasts").append(el);
  setTimeout(() => el.remove(), error ? 6000 : 3500);
}

function bytes(n) {
  const u = LANG === "fr" ? ["o", "Ko", "Mo", "Go", "To"] : ["B", "KB", "MB", "GB", "TB"];
  if (!n) return `0 ${u[0]}`;
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), u.length - 1);
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i];
}

function ago(ts) {
  if (!ts) return t("never");
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return t("{n} s ago", { n: s });
  if (s < 3600) return t("{n} min ago", { n: Math.floor(s / 60) });
  if (s < 86400) return t("{n} h ago", { n: Math.floor(s / 3600) });
  return t("{n} d ago", { n: Math.floor(s / 86400) });
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("Copied to the clipboard"));
  } catch {
    toast(t("Cannot copy (insecure context?)"), true);
  }
}

function setBusy(form, busy) {
  $$("button", form).forEach((b) => (b.disabled = busy));
}

// --- State ---------------------------------------------------------------------

const ui = { peers: [], settings: null, status: null, update: null, editing: null, timer: null };

// --- Auth ----------------------------------------------------------------------

function showLogin() {
  clearInterval(ui.timer);
  // Never leave a dialog (2FA secret, client config) over the login screen.
  $$("dialog[open]").forEach((d) => d.close());
  $("#app").classList.add("hidden");
  $("#login").classList.remove("hidden");
  loginChallenge = null;
  showLoginStep("password");
  $("#login-form [name=username]").focus();
}

async function showApp(username) {
  $("#login").classList.add("hidden");
  $("#app").classList.remove("hidden");
  $("#whoami").textContent = username;
  $("#whoami-2").textContent = username;
  $("#user-initials").textContent = username.replace(/[^A-Za-z0-9]/g, "").slice(0, 2) || "?";
  const me = await api("GET", "/api/me");
  setMe(me);
  // Told once, when the session opens (administrators only: the server sends
  // the disk to them alone).
  $("#disk-banner").classList.toggle("hidden", !me.disk?.low);
  if (me.disk?.low) $("#disk-banner-free").textContent = t("{free} left of {total}", { free: bytes(me.disk.free), total: bytes(me.disk.total) });
  await loadSettings();
  route();
  clearInterval(ui.timer);
  ui.timer = setInterval(refresh, 5000);
}

// Login in two steps: password, then the 2FA code (skipped on a trusted device).
let loginChallenge = null;

function showLoginStep(step) {
  $("#login-form").classList.toggle("hidden", step !== "password");
  $("#totp-form").classList.toggle("hidden", step !== "code");
  $("#first-form").classList.toggle("hidden", step !== "first");
  if (step === "code") $("#totp-form [name=code]").focus();
  else if (step === "first") $("#first-form input:not([type=hidden])")?.focus();
  else $("#login-form [name=password]").focus();
  if (step !== "first") {
    // Never leave the 2FA secret of a first sign-in in the page.
    $("#first-qr").removeAttribute("src");
    $("#first-secret").textContent = "";
  }
}

/** First sign-in: show what the user still has to set up. */
function showFirstLogin(r) {
  const f = $("#first-form");
  f.reset();
  $("#first-error").textContent = "";
  $("#first-welcome").textContent = t("Welcome {name}. Finish setting up your account.", { name: r.username });
  $(".first-totp", f).classList.toggle("hidden", !r.setup_totp);
  $(".first-password", f).classList.toggle("hidden", !r.change_password);
  f.new_password.required = r.change_password;
  f.confirm.required = r.change_password;
  if (r.setup_totp && r.enrollment) {
    $("#first-secret").textContent = r.enrollment.totp_secret;
    // SVG from our own server, shown through a data: URL (no innerHTML).
    $("#first-qr").src = "data:image/svg+xml;base64," + btoa(r.enrollment.qr_svg);
  }
  $("#first-code-label").textContent = t(r.setup_totp
    ? "Code shown by the app after the scan"
    : "Authentication code");
  showLoginStep("first");
  (r.change_password ? f.new_password : f.code).focus();
}

$("#first-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#first-error").textContent = "";
  if (f.new_password.required && f.new_password.value !== f.confirm.value) {
    $("#first-error").textContent = t("The passwords do not match.");
    return;
  }
  setBusy(f, true);
  try {
    const r = await api("POST", "/api/login/first", {
      challenge: loginChallenge,
      code: f.code.value.trim(),
      new_password: f.new_password.required ? f.new_password.value : null,
    });
    loginChallenge = null;
    $("#login-form").reset();
    f.reset();
    $("#first-qr").removeAttribute("src");
    $("#first-secret").textContent = "";
    showLoginStep("password");
    await showApp(r.username);
  } catch (err) {
    $("#first-error").textContent = err.message;
    f.code.value = "";
    if (err.status === 401 && /expired|expir/i.test(err.message)) {
      showLoginStep("password");
      $("#login-error").textContent = t("Sign-in expired: enter your password again.");
    }
  } finally {
    setBusy(f, false);
  }
});

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#login-error").textContent = "";
  setBusy(f, true);
  try {
    const username = f.username.value.trim();
    const r = await api("POST", "/api/login", { username, password: f.password.value });
    if (r.first_login) {
      loginChallenge = r.challenge;
      showFirstLogin(r);
    } else if (r.totp_required) {
      loginChallenge = r.challenge;
      $("#totp-user").textContent = username;
      $("#totp-form").reset();
      $("#totp-error").textContent = "";
      showLoginStep("code");
    } else {
      f.reset();
      await showApp(r.username);
    }
  } catch (err) {
    $("#login-error").textContent = err.message;
    f.password.value = "";
    f.password.focus();
  } finally {
    setBusy(f, false);
  }
});

$("#totp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#totp-error").textContent = "";
  setBusy(f, true);
  try {
    const r = await api("POST", "/api/login/totp", {
      challenge: loginChallenge,
      code: f.code.value.trim(),
      remember_hours: Number(f.remember.value) || 0,
    });
    loginChallenge = null;
    $("#login-form").reset();
    f.reset();
    showLoginStep("password");
    await showApp(r.username);
  } catch (err) {
    $("#totp-error").textContent = err.message;
    f.code.value = "";
    if (err.status === 401 && /expired|expir/i.test(err.message)) {
      showLoginStep("password");
      $("#login-error").textContent = t("Sign-in expired: enter your password again.");
    } else {
      f.code.focus();
    }
  } finally {
    setBusy(f, false);
  }
});

// Submit as soon as the 6 digits are typed.
$("#totp-form [name=code]").addEventListener("input", (e) => {
  if (e.target.value.length === 6) e.target.form.requestSubmit();
});

// Keep only digits in every 2FA code field.
document.addEventListener("input", (e) => {
  if (e.target.classList?.contains("otp")) e.target.value = e.target.value.replace(/\D/g, "").slice(0, 6);
});

async function logout() {
  try { await api("POST", "/api/logout"); } catch { /* ignore */ }
  showLogin();
}

// --- Routing -------------------------------------------------------------------

const VIEWS = ["dashboard", "clients", "interfaces", "settings", "ha", "logs", "users", "account"];
const ADMIN_VIEWS = ["interfaces", "settings", "ha", "logs", "users"];

const isAdmin = () => ui.me?.role === "admin";

/** Role of the signed-in account: operators only see their clients. */
function setMe(me) {
  const roleChanged = ui.me && (ui.me.role !== me.role || ui.me.interfaces.join() !== me.interfaces.join());
  ui.me = me;
  document.body.classList.toggle("operator", !isAdmin());
  $("#whoami-role").textContent = isAdmin() ? t("Administrator") : t("Operator");
  if (roleChanged) loadSettings().then(route);
}

function route() {
  let view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "dashboard";
  if (!isAdmin() && ADMIN_VIEWS.includes(view)) view = "dashboard";
  VIEWS.forEach((v) => $(`#view-${v}`).classList.toggle("hidden", v !== view));
  $$(".sidebar nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  const link = $(`.sidebar nav a[data-view="${view}"]`);
  $("#page-title").textContent = link ? link.textContent.trim() : view === "account" ? t("My account") : "Cursus";
  if (view === "settings") { fillSettings(); loadVpnLog(); }
  if (view === "logs") openLogs();
  if (view === "users") loadUsers();
  if (view === "interfaces") renderIfaces();
  if (view === "ha") loadHa();
  refresh();
}

// --- Users ---------------------------------------------------------------------

async function loadUsers() {
  try {
    const users = await api("GET", "/api/users");
    ui.users = users;
    $("#users-body").innerHTML = users
      .map((u) => {
        const n = esc(u.username);
        const actions = u.you
          ? `<span class="muted">${esc(t("Change your password in “Account”"))}</span>`
          : `<button class="btn btn-ghost btn-sm" data-action="edit-role" data-name="${n}">${esc(t("Role"))}</button>
             <button class="btn btn-ghost btn-sm" data-action="reset-user-totp" data-name="${n}">${esc(t("Reset 2FA"))}</button>
             <button class="btn btn-danger btn-sm" data-action="delete-user" data-name="${n}">${esc(t("Delete"))}</button>`;
        const role = u.role === "admin"
          ? `<span class="badge role-admin">${esc(t("Administrator"))}</span>`
          : `<span class="badge role-operator">${esc(t("Operator"))}</span>
             ${u.interfaces.map((i) => `<span class="iface-tag">${esc(i)}</span>`).join(" ") || `<span class="muted">${esc(t("no interface"))}</span>`}`;
        return `<tr>
          <td><div class="client-name"><span class="dot ${u.first_login ? "" : "on"}"></span>${n}${u.you ? ` <span class="badge full">${esc(t("you"))}</span>` : ""}${u.first_login ? ` <span class="badge new">${esc(t("first sign-in pending"))}</span>` : ""}</div></td>
          <td>${role}</td>
          <td>${u.created_at ? ago(u.created_at) : "–"}</td>
          <td class="right">${actions}</td></tr>`;
      })
      .join("");
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  }
}

/** Role select and interface checkboxes of the user and role forms. */
function fillRoleFields(f, role, interfaces) {
  f.role.value = role;
  $(".iface-checks", f).innerHTML = ui.ifaces
    .map((i) => `<label class="check"><input type="checkbox" name="iface" value="${esc(i.interface)}"${interfaces.includes(i.interface) ? " checked" : ""}> ${esc(i.interface)}</label>`)
    .join("");
  const sync = () => $(".role-ifaces", f).classList.toggle("hidden", f.role.value !== "operator");
  f.role.onchange = sync;
  sync();
}

const roleBody = (f) => ({
  role: f.role.value,
  interfaces: f.role.value === "operator" ? $$("input[name=iface]:checked", f).map((c) => c.value) : [],
});

function openRoleDialog(name) {
  const u = (ui.users || []).find((x) => x.username === name);
  if (!u) return;
  const f = $("#role-form");
  f.reset();
  $("#role-user").textContent = name;
  $("#role-error").textContent = "";
  fillRoleFields(f, u.role, u.interfaces);
  $("#role-dialog").showModal();
  f.role.focus();
}

$("#role-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const name = $("#role-user").textContent;
  $("#role-error").textContent = "";
  setBusy(f, true);
  try {
    await api("PATCH", `/api/users/${encodeURIComponent(name)}`, { ...roleBody(f), code: f.code.value.trim() });
    $("#role-dialog").close();
    toast(t("Role of {name} saved", { name }));
    loadUsers();
  } catch (err) {
    $("#role-error").textContent = err.message;
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

function showEnrollment(e, title) {
  $("#enroll-title").textContent = title;
  $("#enroll-user").textContent = e.username;
  $("#enroll-secret").textContent = e.totp_secret;
  // SVG from our own server, shown through a data: URL (no innerHTML).
  $("#enroll-qr").src = "data:image/svg+xml;base64," + btoa(e.qr_svg);
  $("#enroll-dialog").showModal();
}

function openUserDialog() {
  const f = $("#user-form");
  f.reset();
  $("#user-error").textContent = "";
  fillRoleFields(f, "admin", []);
  $("#user-dialog").showModal();
  f.username.focus();
}

$("#user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#user-error").textContent = "";
  if (f.password.value !== f.confirm.value) {
    $("#user-error").textContent = t("The passwords do not match.");
    return;
  }
  setBusy(f, true);
  try {
    const enrollment = await api("POST", "/api/users", {
      username: f.username.value.trim(),
      password: f.password.value,
      ...roleBody(f),
      temporary_password: f.temporary_password.checked,
      self_2fa: f.self_2fa.checked,
      code: f.code.value.trim(),
    });
    $("#user-dialog").close();
    if (enrollment.self_2fa) {
      toast(t("User {name} created: they set up the 2FA at the first sign-in", { name: enrollment.username }));
    } else {
      toast(t("User {name} created", { name: enrollment.username }));
      showEnrollment(enrollment, t("New user: {name}", { name: enrollment.username }));
    }
    loadUsers();
  } catch (err) {
    $("#user-error").textContent = err.message;
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

/** Ask the current user's 2FA code, then run `action(code)`. */
function withCode(title, text, okLabel, action) {
  const d = $("#code-dialog");
  const f = $("#code-form");
  f.reset();
  $("#code-title").textContent = title;
  $("#code-text").textContent = text;
  $("#code-ok").textContent = okLabel;
  $("#code-error").textContent = "";
  f.onsubmit = async (e) => {
    e.preventDefault();
    setBusy(f, true);
    try {
      await action(f.code.value.trim());
      d.close();
    } catch (err) {
      $("#code-error").textContent = err.message;
      f.code.value = "";
    } finally {
      setBusy(f, false);
    }
  };
  d.showModal();
  f.code.focus();
}

function userAction(action, name) {
  const path = `/api/users/${encodeURIComponent(name)}`;
  if (action === "delete-user") {
    withCode(t("Delete this user?"), t("{name} will no longer be able to sign in and their sessions are closed right away.", { name }), t("Delete"),
      async (code) => {
        await api("DELETE", path, { code });
        toast(t("{name} deleted", { name }));
        loadUsers();
      });
  } else if (action === "reset-user-totp") {
    withCode(t("Reset two-factor authentication?"), t("The current code of {name} will stop working. A new QR code will be shown.", { name }), t("Reset"),
      async (code) => {
        const enrollment = await api("POST", `${path}/totp`, { code });
        showEnrollment(enrollment, t("New 2FA: {name}", { name }));
      });
  }
}
window.addEventListener("hashchange", route);

async function refresh() {
  if ($("#app").classList.contains("hidden")) return;
  try {
    const [status, peers, update, me] = await Promise.all([
      api("GET", "/api/status"), api("GET", "/api/peers"), api("GET", "/api/update"), api("GET", "/api/me"),
    ]);
    setMe(me);
    ui.status = status;
    ui.peers = peers;
    ui.update = update;
    renderDashboard();
    renderClients();
    renderUpdate();
    if (!$("#view-dashboard").classList.contains("hidden")) loadMetrics();
    if (!$("#view-interfaces").classList.contains("hidden")) renderIfaces();
    if (!$("#view-ha").classList.contains("hidden")) loadHa();
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  }
}

// --- Dashboard -----------------------------------------------------------------

function renderDashboard() {
  const s = ui.status;
  if (!s) return;
  $("#st-online").textContent = `${s.peers_online} / ${s.peers_total}`;
  const ifs = s.interfaces || [s];
  // Up to 3 interfaces are listed one by one; beyond that, a summary.
  const listed = ifs.length <= 3;
  $("#st-iface-label").textContent = t(ifs.length > 1 ? "Interfaces" : "Interface");
  $("#st-endpoint-label").textContent = t(ifs.length > 1 ? "Endpoints" : "Endpoint");
  $("#st-iface").classList.toggle("stat-list", listed && ifs.length > 1);
  $("#st-endpoint").classList.toggle("stat-list", listed && ifs.length > 1);
  if (listed) {
    $("#st-iface").innerHTML = ifs.map((i) => {
      const label = i.enabled === false ? "stopped" : i.up ? "up" : "down";
      return `<span class="stat-line"><span>${esc(i.interface)}</span> <span class="badge ${i.up ? "up" : "down"}">${esc(t(label))}</span></span>`;
    }).join("");
    $("#st-endpoint").innerHTML = ifs.map((i) => ifs.length > 1
      ? `<span class="stat-line"><span class="muted">${esc(i.interface)}</span> ${esc(`${i.endpoint}:${i.listen_port}`)}</span>`
      : esc(`${i.endpoint}:${i.listen_port}`)).join("");
  } else {
    const up = ifs.filter((i) => i.up).length;
    // Green when every interface that should run is up; stopped ones do not count.
    const wanted = ifs.filter((i) => i.enabled !== false).length;
    $("#st-iface").innerHTML = `${esc(t("{n} interfaces", { n: ifs.length }))} <span class="badge ${up >= wanted && up > 0 ? "up" : "down"}">${esc(t("{n} up", { n: up }))}</span>`;
    const hosts = [...new Set(ifs.map((i) => i.endpoint))];
    $("#st-endpoint").textContent = hosts.length === 1
      ? `${hosts[0]} · ${t("{n} UDP ports", { n: ifs.length })}`
      : t("{n} endpoints", { n: ifs.length });
  }
  $("#st-host").textContent = s.hostname || "–";
  const role = $("#st-role");
  if (s.cluster_role) {
    const active = s.holds_vip;
    role.className = `badge ${active ? "up" : ""}`;
    role.textContent = `${t(s.cluster_role)} · ${t(active ? "active" : "standby")}`;
    role.title = t(active ? "This server holds the virtual IP" : "The other server holds the virtual IP");
  } else {
    role.className = "";
    role.textContent = "";
  }
  $("#st-mode").textContent = s.nat ? "NAT" : t("Routed");
  $("#st-cidr").textContent = s.vpn_cidr;
  $("#st-server-ip").textContent = s.ipv6 ? `${s.server_ip} · ${s.server_ip6}` : s.server_ip;
  $("#st-ipv6").textContent = s.ipv6 ? `${s.vpn_cidr6} (${s.nat6 ? "NAT66" : t("routed")})` : t("off");
  $("#st-wan").textContent = s.wan_interface || t("not detected");
  $("#st-lan").textContent = s.lan_ip || t("not detected");
  $("#st-fw").textContent = s.firewall || (s.apply_enabled ? "–" : t("not managed (demo mode)"));
  $("#st-fwd").textContent = t(s.forwarding ? "on" : "off");
  $("#st-pubkey").textContent = s.public_key;

  const warnings = (s.warnings || []).map(tError);
  if (!s.apply_enabled) warnings.push(t("Demo mode: the network configuration is not applied (--no-apply)."));
  $("#replica-banner").classList.toggle("hidden", s.cluster_role !== "secondary");
  $("#st-warnings").innerHTML = warnings.map((w) => `<div class="callout warn">⚠ ${esc(w)}</div>`).join("");

  const lan = `<span class="mono">${esc(s.lan_ip || "?")}</span>`;
  // Every VPN network shown (one per interface), and the gateway the router
  // must use: the virtual IP in high availability, else the server.
  const nets = ifs.length ? ifs.map((i) => i.vpn_cidr) : [s.vpn_cidr];
  const cidr = nets.map((n) => `<span class="mono">${esc(n)}</span>`).join(", ");
  const gw = s.gateway || s.lan_ip;
  const vip = !!s.cluster_role && gw !== s.lan_ip;
  const gwText = `<span class="mono">${esc(gw || t("LAN IP of the server"))}</span>`;
  $("#routing-explain").innerHTML = s.nat
    ? `<p>${t("<strong>NAT</strong> mode: clients go out with the IP of the server ({lan}). Your firewall rules cannot tell clients apart.", { lan })}</p>
       <p class="muted spaced">${esc(t("Turn NAT off in the settings to keep the IP of each client."))}</p>`
    : `<p>${t("<strong>Routed</strong> mode: each client goes out with its VPN IP ({cidr}). Your pfSense rules can target each client.", { cidr })}</p>
       <div class="callout">
         <div class="row"><span class="muted">${esc(t(ifs.length > 1 ? "Static routes to add on your router" : "Static route to add on your router"))}</span>
           <button class="btn btn-ghost btn-xs" data-action="copy" data-copy="${esc(ifs.map((i) => i.route_hint).join("\n"))}">${esc(t("Copy"))}</button></div>
         <code>${ifs.map((i) => esc(i.route_hint)).join("<br>")}</code>
       </div>
       <ol class="steps">
         <li>${vip
           ? t("pfSense: <em>System › Routing › Gateways</em>, add a gateway {ip} (the virtual IP: do not create it in pfSense).", { ip: gwText })
           : t("pfSense: <em>System › Routing › Gateways</em>, add a gateway {ip}.", { ip: gwText })}</li>
         <li>${t(nets.length > 1
           ? "<em>System › Routing › Static Routes</em>: networks {cidr} through that gateway."
           : "<em>System › Routing › Static Routes</em>: network {cidr} through that gateway.", { cidr })}</li>
         <li>${esc(t(nets.length > 1
           ? "For Internet access in full tunnel, the automatic outbound NAT of pfSense covers these networks."
           : "For Internet access in full tunnel, the automatic outbound NAT of pfSense covers this network."))}</li>
       </ol>`;
  if (s.ipv6) {
    $("#routing-explain").insertAdjacentHTML("beforeend", s.nat6
      ? `<p class="muted spaced">${esc(t("IPv6: NAT66, clients go out with the IPv6 of the server."))}</p>`
      : `<div class="callout">
           <div class="row"><span class="muted">${esc(t("Routed IPv6: route to add on your router"))}</span>
             <button class="btn btn-ghost btn-xs" data-action="copy" data-copy="${esc(s.route_hint6)}">${esc(t("Copy"))}</button></div>
           <code>${esc(s.route_hint6)}</code>
         </div>`);
  }
}

// --- Clients -------------------------------------------------------------------

const dateFmt = (ts) => new Date(ts * 1000).toLocaleDateString(LOCALE);
const dateTimeFmt = (ts) => new Date(ts * 1000).toLocaleString(LOCALE, {
  day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit",
});

/**
 * Date and time picker in the style of the forms (the browser's own calendar
 * cannot be styled). The value lives in a hidden input as Unix seconds,
 * empty meaning "never". Weeks start on Monday; keyboard: arrows move
 * between days, Enter picks, Escape closes.
 */
function dateTimePicker(root) {
  const input = $("input[type=hidden]", root);
  const field = $(".dtp-field", root);
  const pop = $(".dtp-pop", root);
  const grid = $(".dtp-grid", root);
  const hour = $(".dtp-hour", root);
  const minute = $(".dtp-minute", root);
  let sel = null; // Date or null
  let view = new Date(); // any day of the month shown
  let focusDay = null; // Date of the focused grid cell

  hour.innerHTML = Array.from({ length: 24 }, (_, h) => `<option value="${h}">${String(h).padStart(2, "0")}</option>`).join("");
  const minutes = [...Array.from({ length: 12 }, (_, i) => i * 5), 59];
  minute.innerHTML = minutes.map((m) => `<option value="${m}">${String(m).padStart(2, "0")}</option>`).join("");
  // Monday first; names from the locale (2024-01-01 was a Monday).
  $(".dtp-days", root).innerHTML = Array.from({ length: 7 }, (_, i) =>
    `<span>${esc(new Date(2024, 0, 1 + i).toLocaleDateString(LOCALE, { weekday: "short" }).replace(".", ""))}</span>`).join("");

  const sameDay = (a, b) => a && b && a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
  const startOfToday = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d; };

  function showText() {
    field.classList.toggle("dtp-none", !sel);
    $(".dtp-text", root).textContent = sel ? dateTimeFmt(sel.getTime() / 1000) : t("Never");
    input.value = sel ? String(Math.floor(sel.getTime() / 1000)) : "";
  }

  function syncTime() {
    const h = sel ? sel.getHours() : 23;
    const m = sel ? sel.getMinutes() : 59;
    if (![...minute.options].some((o) => Number(o.value) === m)) {
      minute.insertAdjacentHTML("beforeend", `<option value="${m}">${String(m).padStart(2, "0")}</option>`);
    }
    hour.value = String(h);
    minute.value = String(m);
  }

  function render() {
    $(".dtp-month", root).textContent = view.toLocaleDateString(LOCALE, { month: "long", year: "numeric" });
    const first = new Date(view.getFullYear(), view.getMonth(), 1);
    const start = new Date(first);
    start.setDate(1 - ((first.getDay() + 6) % 7)); // back to Monday
    const today = startOfToday();
    if (!focusDay || focusDay.getMonth() !== view.getMonth()) {
      focusDay = sel && sel.getMonth() === view.getMonth() && sel.getFullYear() === view.getFullYear()
        ? new Date(sel) : (today.getMonth() === view.getMonth() && today.getFullYear() === view.getFullYear() ? today : first);
    }
    let html = "";
    for (let i = 0; i < 42; i++) {
      const d = new Date(start);
      d.setDate(start.getDate() + i);
      const cls = [d.getMonth() !== view.getMonth() ? "other" : "", sameDay(d, today) ? "today" : ""].filter(Boolean).join(" ");
      html += `<button type="button" role="gridcell" class="${cls}" data-day="${d.getFullYear()}-${d.getMonth()}-${d.getDate()}"
        aria-selected="${sameDay(d, sel)}" tabindex="${sameDay(d, focusDay) ? 0 : -1}"
        aria-label="${esc(d.toLocaleDateString(LOCALE, { weekday: "long", day: "numeric", month: "long", year: "numeric" }))}"
        ${d < today ? "disabled" : ""}>${d.getDate()}</button>`;
    }
    grid.innerHTML = html;
  }

  const dayOf = (btn) => { const [y, m, d] = btn.dataset.day.split("-").map(Number); return new Date(y, m, d); };

  function pick(day) {
    const h = sel ? sel.getHours() : Number(hour.value);
    const m = sel ? sel.getMinutes() : Number(minute.value);
    sel = new Date(day.getFullYear(), day.getMonth(), day.getDate(), h, m, 0);
    focusDay = new Date(sel);
    showText();
    render();
  }

  function open() {
    view = sel ? new Date(sel) : new Date();
    focusDay = null;
    syncTime();
    render();
    pop.classList.remove("hidden");
    field.setAttribute("aria-expanded", "true");
    $("button[tabindex='0']", grid)?.focus({ preventScroll: true });
    // Inside a scrolling dialog: show the whole calendar.
    pop.scrollIntoView({ block: "nearest" });
  }

  function close(refocus = true) {
    if (pop.classList.contains("hidden")) return;
    pop.classList.add("hidden");
    field.setAttribute("aria-expanded", "false");
    if (refocus) field.focus();
  }

  field.addEventListener("click", () => (pop.classList.contains("hidden") ? open() : close()));
  $(".dtp-prev", root).addEventListener("click", () => { view = new Date(view.getFullYear(), view.getMonth() - 1, 1); focusDay = null; render(); });
  $(".dtp-next", root).addEventListener("click", () => { view = new Date(view.getFullYear(), view.getMonth() + 1, 1); focusDay = null; render(); });
  grid.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-day]");
    if (b && !b.disabled) pick(dayOf(b));
  });
  grid.addEventListener("keydown", (e) => {
    const steps = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 };
    if (!(e.key in steps)) return;
    e.preventDefault();
    const b = e.target.closest("button[data-day]");
    const d = dayOf(b);
    d.setDate(d.getDate() + steps[e.key]);
    if (d < startOfToday()) return;
    focusDay = d;
    if (d.getMonth() !== view.getMonth() || d.getFullYear() !== view.getFullYear()) view = new Date(d);
    render();
    $("button[tabindex='0']", grid)?.focus();
  });
  const setTime = () => {
    if (!sel) {
      const today = startOfToday();
      sel = new Date(today);
    }
    sel.setHours(Number(hour.value), Number(minute.value), 0, 0);
    showText();
    render();
  };
  hour.addEventListener("change", setTime);
  minute.addEventListener("change", setTime);
  $$(".dtp-quick [data-add]", root).forEach((b) => b.addEventListener("click", () => {
    const d = new Date(Date.now() + Number(b.dataset.add) * 1000);
    d.setSeconds(0, 0);
    d.setMinutes(Math.ceil(d.getMinutes() / 5) * 5); // next 5 minutes
    sel = d;
    view = new Date(d);
    focusDay = new Date(d);
    syncTime();
    showText();
    render();
  }));
  $(".dtp-clear", root).addEventListener("click", () => { sel = null; showText(); close(); });
  $(".dtp-ok", root).addEventListener("click", () => close());
  pop.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
  });
  // A click outside closes it.
  document.addEventListener("mousedown", (e) => {
    if (!root.contains(e.target)) close(false);
  });

  return {
    /** Unix seconds, or null/0 for never. */
    set(ts) { sel = ts ? new Date(ts * 1000) : null; close(false); showText(); },
  };
}

const expiryPicker = dateTimePicker($("#expires-picker"));

function renderClients() {
  const q = $("#client-search").value.trim().toLowerCase();
  const rows = ui.peers.filter((p) => !q || p.name.toLowerCase().includes(q) || p.ip.includes(q)
    || (p.description || "").toLowerCase().includes(q));
  $("#clients-empty").classList.toggle("hidden", ui.peers.length > 0);
  // Interface tags as wide as the longest name: the IPs line up after them.
  $("#clients-body").style.setProperty("--iface-ch", String(Math.max(1, ...ui.peers.map((p) => p.interface.length))));
  $("#clients-body").innerHTML = rows
    .map((p) => {
      const dot = !p.enabled || p.expired ? "off" : p.online ? "on" : "";
      let mode;
      if (p.mode === "full") {
        mode = `<span class="badge full">${esc(t("Full"))}</span>`;
        if (p.exclude_private) mode += `<span class="sub">${esc(t("without local networks"))}</span>`;
      } else {
        mode = `<span class="badge split">${esc(t("Split"))}${p.restrict ? ` · ${esc(t("enforced"))}` : ""}</span><span class="sub mono">${esc(p.split_networks.join(", "))}</span>`;
      }
      const badges = [];
      if (!p.enabled) badges.push(`<span class="badge disabled">${esc(t("disabled"))}</span>`);
      if (p.expired) badges.push(`<span class="badge disabled">${esc(t("expired"))}</span>`);
      else if (p.expires_at) badges.push(`<span class="badge">${esc(t("expires {date}", { date: dateTimeFmt(p.expires_at) }))}</span>`);
      if (p.routed_networks.length) badges.push(`<span class="badge site" title="${esc(p.routed_networks.join(", "))}">site</span>`);
      if (!p.has_private_key) badges.push(`<span class="badge key">${esc(t("device key"))}</span>`);
      const n = esc(p.name);
      const key = esc(peerKey(p));
      const sub = [p.description ? esc(p.description) : "", p.endpoint ? esc(p.endpoint) : esc(t("no connection"))]
        .filter(Boolean).join(" · ");
      return `<tr>
        <td><div class="client-name"><span class="dot ${dot}"></span><div><button type="button" class="link-btn" data-action="peer-details" data-name="${key}" title="${esc(t("Details and activity"))}">${n}</button><span class="badges">${badges.join("")}</span>
          <span class="sub">${sub}</span></div></div></td>
        <td class="mono">${(ui.status?.interfaces?.length || 1) > 1 ? `<span class="iface-tag fixed">${esc(p.interface)}</span> ` : ""}${esc(p.ip)}${p.ip6 ? `<span class="sub mono">${esc(p.ip6)}</span>` : ""}${p.routed_networks.length ? `<span class="sub mono">+ ${esc(p.routed_networks.join(", "))}</span>` : ""}</td>
        <td>${mode}</td>
        <td>${ago(p.latest_handshake)}</td>
        <td><span class="sub">↓ ${bytes(p.rx_bytes)}</span><span class="sub">↑ ${bytes(p.tx_bytes)}</span></td>
        <td class="right">
          <button class="btn btn-ghost btn-sm" data-action="show-config" data-name="${key}">${esc(t("Download config"))}</button>
          <button class="btn btn-ghost btn-sm" data-action="edit-client" data-name="${key}">${esc(t("Edit"))}</button>
          <button class="btn btn-ghost btn-sm" data-action="toggle-client" data-name="${key}">${esc(t(p.enabled ? "Disable" : "Enable"))}</button>
          <button class="btn btn-ghost btn-sm" data-action="rotate-client" data-name="${key}">${esc(t("Keys"))}</button>
          <button class="btn btn-danger btn-sm" data-action="delete-client" data-name="${key}">${esc(t("Revoke"))}</button>
        </td></tr>`;
    })
    .join("");
}
$("#client-search").addEventListener("input", renderClients);

function renderPresetChips(selected = []) {
  const presets = ui.clientSettings?.split_presets || [];
  $("#preset-chips").innerHTML = presets.length
    ? presets.map((n) => `<label class="chip"><input type="checkbox" value="${esc(n)}" ${selected.includes(n) ? "checked" : ""}><span>${esc(n)}</span></label>`).join("")
    : `<span class="muted">${esc(t("No preset networks (see Settings)."))}</span>`;
}

/** Show the options that make sense for the selected tunnel mode. */
function updateSplitBox() {
  const f = $("#client-form");
  const split = f.mode.value === "split";
  const keepLocal = !split && f.exclude_private.checked;
  $("#split-box").classList.toggle("hidden", !split && !keepLocal);
  $("#split-label").textContent = t(split ? "Networks reached through the VPN" : "Private networks still reached through the VPN");
  $$(".full-only", f).forEach((el) => el.classList.toggle("hidden", split));
  $$(".split-only", f).forEach((el) => el.classList.toggle("hidden", !split));
}
$$("#client-form [name=mode]").forEach((r) => r.addEventListener("change", updateSplitBox));
$("#client-form [name=exclude_private]").addEventListener("change", updateSplitBox);
$("#client-form [name=interface]").addEventListener("change", async (e) => {
  ui.clientSettings = await settingsFor(e.target.value);
  renderPresetChips((ui.clientSettings.split_presets || []).slice(0, 1));
  e.target.form.dns.value = ui.clientSettings.default_dns || "";
});

async function openClientDialog(peer) {
  const f = $("#client-form");
  f.reset();
  ui.editing = peer || null;
  expiryPicker.set(null);
  $("#client-error").textContent = "";
  $("#client-dialog-title").textContent = peer ? t("Edit {name}", { name: peer.name }) : t("New client");
  $("#client-submit").textContent = t(peer ? "Save" : "Create");
  f.name.disabled = !!peer;
  $$(".edit-only", f).forEach((el) => el.classList.toggle("hidden", !peer));
  // Interface: chosen at creation, fixed afterwards.
  if (!ui.ifaces.length) await loadIfaces();
  const iface = peer?.interface || ui.ifaces[0]?.interface;
  f.interface.innerHTML = ui.ifaces
    .map((i) => `<option value="${esc(i.interface)}">${esc(i.interface)} · ${esc(i.vpn_cidr)} · udp ${i.listen_port}</option>`)
    .join("");
  f.interface.value = iface;
  $("#client-iface-row").classList.toggle("hidden", !!peer || ui.ifaces.length < 2);
  ui.clientSettings = await settingsFor(iface);
  const presets = ui.clientSettings?.split_presets || [];
  const adv = $("details.advanced", f);
  if (peer) {
    f.name.value = peer.name;
    f.mode.value = peer.mode;
    f.dns.value = peer.dns;
    f.preshared_key.checked = peer.has_psk;
    f.enabled.checked = peer.enabled;
    f.exclude_private.checked = peer.exclude_private;
    f.restrict.checked = peer.restrict;
    f.custom_networks.value = peer.split_networks.filter((n) => !presets.includes(n)).join(", ");
    renderPresetChips(peer.split_networks);
    f.description.value = peer.description || "";
    f.ip.value = peer.ip;
    expiryPicker.set(peer.expires_at);
    f.routed_networks.value = peer.routed_networks.join(", ");
    f.public_key.value = peer.has_private_key ? "" : peer.public_key;
    f.keepalive.value = peer.keepalive ?? "";
    f.mtu.value = peer.mtu ?? "";
    f.endpoint.value = peer.endpoint_override || "";
    f.server_keepalive.value = peer.server_keepalive ?? "";
    f.listen_port.value = peer.listen_port ?? "";
    f.table.value = peer.table || "";
    f.fwmark.value = peer.fwmark || "";
    for (const k of ["pre_up", "post_up", "pre_down", "post_down"]) f[k].value = peer[k] || "";
    adv.open = !!(peer.description || peer.expires_at || peer.routed_networks.length || !peer.has_private_key
      || peer.keepalive != null || peer.mtu != null || peer.endpoint_override || peer.server_keepalive != null
      || peer.listen_port != null || peer.table || peer.fwmark || peer.pre_up || peer.post_up
      || peer.pre_down || peer.post_down);
  } else {
    f.dns.value = ui.clientSettings?.default_dns || "";
    renderPresetChips(presets.slice(0, 1));
    adv.open = false;
  }
  f.keepalive.placeholder = t("server: {v}", { v: ui.clientSettings?.keepalive ?? 25 });
  f.mtu.placeholder = t("server: {v}", { v: ui.clientSettings?.mtu ?? 1420 });
  f.endpoint.placeholder = ui.clientSettings?.endpoint || "";
  updateSplitBox();
  $("#client-dialog").showModal();
  (peer ? f.dns : f.name).focus();
}

$("#client-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const nets = $$("#preset-chips input:checked").map((i) => i.value);
  f.custom_networks.value.split(",").map((s) => s.trim()).filter(Boolean).forEach((n) => nets.push(n));
  const split = f.mode.value === "split";
  const body = {
    mode: f.mode.value,
    split_networks: split || f.exclude_private.checked ? nets : [],
    exclude_private: !split && f.exclude_private.checked,
    restrict: split && f.restrict.checked,
    dns: f.dns.value.trim(),
    preshared_key: f.preshared_key.checked,
    description: f.description.value.trim(),
    expires_at: f.expires_at.value,
    routed_networks: f.routed_networks.value.split(",").map((s) => s.trim()).filter(Boolean),
    keepalive: f.keepalive.value.trim(),
    mtu: f.mtu.value.trim(),
    endpoint: f.endpoint.value.trim(),
    server_keepalive: f.server_keepalive.value.trim(),
    listen_port: f.listen_port.value.trim(),
    table: f.table.value.trim(),
    fwmark: f.fwmark.value.trim(),
    pre_up: f.pre_up.value,
    post_up: f.post_up.value,
    pre_down: f.pre_down.value,
    post_down: f.post_down.value,
  };
  if (f.ip.value.trim()) body.ip = f.ip.value.trim();
  if (f.public_key.value.trim()) body.public_key = f.public_key.value.trim();
  setBusy(f, true);
  $("#client-error").textContent = "";
  try {
    if (ui.editing) {
      body.enabled = f.enabled.checked;
      await api("PATCH", peerPath(ui.editing), body);
      $("#client-dialog").close();
      toast(t("Client updated"));
    } else {
      body.name = f.name.value.trim();
      body.interface = f.interface.value;
      const p = await api("POST", "/api/peers", body);
      $("#client-dialog").close();
      toast(t("Client {name} created ({ip})", { name: p.name, ip: p.ip }));
      showConfig(p);
    }
    refresh();
  } catch (err) {
    $("#client-error").textContent = err.message;
  } finally {
    setBusy(f, false);
  }
});

// A client is named within its interface: the same name may exist on
// another interface, so the UI always says which one.
const peerKey = (p) => `${p.interface}/${p.name}`;
const peerByKey = (key) => ui.peers.find((p) => peerKey(p) === key);
const peerPath = (p, sub = "") =>
  `/api/peers/${encodeURIComponent(p.name)}${sub}?interface=${encodeURIComponent(p.interface)}`;
const sameNameElsewhere = (p) => ui.peers.some((o) => o.name === p.name && o.interface !== p.interface);

async function showConfig(p) {
  if (!p) return;
  const known = ui.peers.find((x) => peerKey(x) === peerKey(p));
  // A client created right now may not be in ui.peers yet: take what the server answered.
  const hasKey = (known || p).has_private_key !== false;
  const twin = sameNameElsewhere(p);
  const label = twin ? `${p.name} (${p.interface})` : p.name;
  $("#config-title").textContent = t("Configuration of {name}", { name: label });
  $("#config-qr-box").classList.toggle("hidden", !hasKey);
  $("#config-nokey").classList.toggle("hidden", hasKey);
  if (hasKey) $("#config-qr").src = `${peerPath(p, "/qr")}&t=${Date.now()}`;
  $("#config-download").href = peerPath(p, "/config");
  // Two tunnels of one person on one device need two names.
  $("#config-download").setAttribute("download", `${twin ? `${p.name}-${p.interface}` : p.name}.conf`);
  $("#config-text").textContent = t("Loading…");
  $("#config-dialog").showModal();
  try {
    $("#config-text").textContent = await api("GET", peerPath(p, "/config"));
  } catch (err) {
    $("#config-text").textContent = err.message;
  }
}

function confirmDialog(title, text, okLabel = t("Confirm")) {
  return new Promise((resolve) => {
    const d = $("#confirm-dialog");
    $("#confirm-title").textContent = title;
    $("#confirm-text").textContent = text;
    const ok = $("#confirm-ok");
    ok.textContent = okLabel;
    const done = (v) => { d.close(); ok.onclick = null; d.onclose = null; resolve(v); };
    ok.onclick = () => done(true);
    d.onclose = () => resolve(false);
    d.showModal();
  });
}

async function peerAction(action, p) {
  if (!p) return;
  const name = sameNameElsewhere(p) ? `${p.name} (${p.interface})` : p.name;
  try {
    if (action === "toggle-client") {
      await api("PATCH", peerPath(p), { enabled: !p.enabled });
      toast(t(p.enabled ? "{name} disabled" : "{name} enabled", { name }));
    } else if (action === "rotate-client") {
      if (!(await confirmDialog(t("Generate new keys?"), t("The current configuration of {name} stops working right away. The new one has to be imported on the device.", { name }), t("Generate")))) return;
      await api("POST", peerPath(p, "/rotate"));
      toast(t("New keys generated"));
      showConfig(p);
    } else if (action === "delete-client") {
      if (!(await confirmDialog(t("Revoke this client?"), t("{name} loses VPN access right away and its configuration is deleted.", { name }), t("Revoke")))) return;
      await api("DELETE", peerPath(p));
      toast(t("{name} revoked", { name }));
    }
    refresh();
  } catch (err) {
    toast(err.message, true);
  }
}

// --- Settings ------------------------------------------------------------------

// Settings are per interface: ui.settings is the one shown on the settings page.
ui.settingsIface = null;
ui.ifaces = [];
const settingsCache = {};

async function settingsFor(iface) {
  if (!settingsCache[iface]) {
    settingsCache[iface] = await api("GET", `/api/settings?interface=${encodeURIComponent(iface)}`);
  }
  return settingsCache[iface];
}

async function loadIfaces() {
  const r = await api("GET", "/api/interfaces");
  ui.ifaces = r.interfaces;
  ui.ifaceSuggestion = r.suggested;
  if (!ui.ifaces.some((i) => i.interface === ui.settingsIface)) ui.settingsIface = ui.ifaces[0]?.interface || null;
  const sel = $("#settings-iface");
  sel.innerHTML = ui.ifaces.map((i) => `<option value="${esc(i.interface)}">${esc(i.interface)}</option>`).join("");
  sel.value = ui.settingsIface || "";
  sel.closest("label").classList.toggle("hidden", ui.ifaces.length < 2);
}

async function loadSettings() {
  await loadIfaces();
  Object.keys(settingsCache).forEach((k) => delete settingsCache[k]);
  if (ui.settingsIface) ui.settings = await settingsFor(ui.settingsIface);
}

$("#settings-iface").addEventListener("change", async (e) => {
  ui.settingsIface = e.target.value;
  ui.settings = await settingsFor(ui.settingsIface);
  fillSettings();
});

function updateIpv6Box() {
  const f = $("#settings-form");
  $$(".ipv6-only", f).forEach((el) => el.classList.toggle("hidden", !f.ipv6.checked));
}
$("#settings-form [name=ipv6]").addEventListener("change", updateIpv6Box);
function fillSettings() {
  const s = ui.settings;
  const f = $("#settings-form");
  if (!s) return;
  f.endpoint.value = s.endpoint;
  f.listen_port.value = s.listen_port;
  f.vpn_cidr.value = s.vpn_cidr;
  f.default_dns.value = s.default_dns;
  f.split_presets.value = s.split_presets.join("\n");
  f.nat.checked = s.nat;
  f.client_isolation.checked = !!s.client_isolation;
  f.lan_to_clients.checked = !!s.lan_to_clients;
  f.ipv6.checked = !!s.ipv6;
  f.vpn_cidr6.value = s.vpn_cidr6 || "";
  f.nat6.checked = s.nat6 !== false;
  updateIpv6Box();
  f.firewall.value = s.firewall;
  f.wan_interface.value = s.wan_interface;
  f.mtu.value = s.mtu;
  f.keepalive.value = s.keepalive;
  f.fwmark.value = s.fwmark ?? "";
  $("#settings-error").textContent = "";
}

$("#settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = {
    endpoint: f.endpoint.value.trim(),
    listen_port: Number(f.listen_port.value),
    vpn_cidr: f.vpn_cidr.value.trim(),
    default_dns: f.default_dns.value.trim(),
    split_presets: f.split_presets.value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
    nat: f.nat.checked,
    client_isolation: f.client_isolation.checked,
    lan_to_clients: f.lan_to_clients.checked,
    ipv6: f.ipv6.checked,
    vpn_cidr6: f.vpn_cidr6.value.trim(),
    nat6: f.nat6.checked,
    firewall: f.firewall.value,
    wan_interface: f.wan_interface.value.trim(),
    mtu: Number(f.mtu.value),
    keepalive: Number(f.keepalive.value),
    fwmark: f.fwmark.value.trim(),
  };
  const portChanged = ui.settings && body.listen_port !== ui.settings.listen_port;
  setBusy(f, true);
  try {
    ui.settings = await api("PUT", `/api/settings?interface=${encodeURIComponent(ui.settingsIface || "")}`, body);
    settingsCache[ui.settingsIface] = ui.settings;
    fillSettings();
    toast(t(portChanged || body.endpoint !== ui.status?.endpoint
      ? "Settings applied. Send the clients their new configuration."
      : "Settings applied"));
    refresh();
  } catch (err) {
    $("#settings-error").textContent = err.message;
  } finally {
    setBusy(f, false);
  }
});

// --- Account -------------------------------------------------------------------

$("#password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#password-error").textContent = "";
  if (f.new.value !== f.confirm.value) {
    $("#password-error").textContent = t("The passwords do not match.");
    return;
  }
  setBusy(f, true);
  try {
    await api("POST", "/api/account/password", { current: f.current.value, new: f.new.value, code: f.code.value.trim() });
    f.reset();
    toast(t("Password changed, sign in again."));
    showLogin();
  } catch (err) {
    $("#password-error").textContent = err.message;
  } finally {
    setBusy(f, false);
  }
});

// --- Updates -------------------------------------------------------------------

const dismissKey = (v) => `cursus-dismiss-${v}`;

function renderUpdate() {
  const u = ui.update;
  if (!u) return;
  const v = (x) => (x ? `v${x}` : "?");
  $("#app-version").textContent = v(u.current);
  $("#update-pill").classList.toggle("hidden", !u.available);
  $("#update-pill").textContent = t("{v} available", { v: v(u.latest) });
  const dismissed = u.available && sessionStorage.getItem(dismissKey(u.latest));
  $("#update-banner").classList.toggle("hidden", !u.available || !!dismissed);
  $("#banner-version").textContent = v(u.latest);
  $("#banner-current").textContent = v(u.current);
  if (u.notes_url) $("#banner-notes").href = u.notes_url;
  $("#ver-current").textContent = v(u.current);
  const state = $("#ver-state");
  state.className = "badge " + (u.available ? "new" : u.latest ? "ok" : "");
  state.textContent = u.available ? t("{v} available", { v: v(u.latest) }) : t(u.latest ? "up to date" : "not checked");
  $("#ver-update").classList.toggle("hidden", !u.available);
  let detail;
  if (!u.checks_enabled) detail = t("Automatic checks are off (CURSUS_UPDATE_CHECK=0).");
  else if (u.error) detail = t("Last check failed: {error}", { error: u.error });
  else if (u.checked_at) detail = t("Last checked {ago}. Automatic check every 6 h.", { ago: ago(u.checked_at) });
  else detail = t("First check in progress…");
  $("#ver-detail").textContent = detail;
}

function dismissUpdate() {
  if (ui.update?.latest) sessionStorage.setItem(dismissKey(ui.update.latest), "1");
  $("#update-banner").classList.add("hidden");
}

async function checkUpdate(btn) {
  btn.disabled = true;
  try {
    ui.update = await api("POST", "/api/update/check");
    renderUpdate();
    toast(ui.update.error ? t("Check failed: {error}", { error: ui.update.error }) : ui.update.available
      ? t("New version v{v} available", { v: ui.update.latest }) : t("Cursus is up to date"), !!ui.update.error);
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
  }
}

function openUpdate() {
  const u = ui.update;
  if (!u?.available) return;
  $("#upd-current").textContent = `v${u.current}`;
  $("#upd-latest").textContent = `v${u.latest}`;
  $("#upd-notes").href = u.notes_url || "#";
  $("#update-error").textContent = "";
  $("#upd-ha").classList.toggle("hidden", ui.status?.cluster_role !== "primary");
  $("#update-ask").classList.remove("hidden");
  $("#update-progress").classList.add("hidden");
  $("#update-dialog").showModal();
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

$("#update-go").addEventListener("click", async () => {
  const target = ui.update?.latest;
  $("#update-ask").classList.add("hidden");
  $("#update-progress").classList.remove("hidden");
  $("#update-step").textContent = ui.status?.cluster_role === "primary"
    ? t("Updating the secondary server, then this one…")
    : t("Downloading and verifying the SHA-256 checksum…");
  clearInterval(ui.timer);
  try {
    const r = await api("POST", "/api/update");
    let step = t("Version v{v} installed. Restarting the service…", { v: r.updated_to });
    if (r.secondary_note) step += " " + t("Secondary not updated: {note}", { note: tError(r.secondary_note) });
    $("#update-step").textContent = step;
    if (r.secondary_note) await sleep(6000);
  } catch (err) {
    $("#update-ask").classList.remove("hidden");
    $("#update-progress").classList.add("hidden");
    $("#update-error").textContent = err.message;
    ui.timer = setInterval(refresh, 5000);
    return;
  }
  // Wait for the restarted server to answer with the new version.
  for (let i = 0; i < 60; i++) {
    await sleep(1500);
    try {
      const h = await (await fetch("/api/health", { cache: "no-store" })).json();
      if (h.version === target) {
        $("#update-step").textContent = t("Cursus v{v} is online. Reloading…", { v: h.version });
        await sleep(800);
        location.reload();
        return;
      }
    } catch { /* server restarting */ }
  }
  $("#update-step").textContent = t("The service does not answer yet. Check “systemctl status cursus”, then reload the page.");
});

// --- Metrics charts ------------------------------------------------------------
// Line charts in plain SVG: one measure per chart (no dual axis), 2px lines,
// 10% area wash, end dot with a surface ring, hairline grid, crosshair tooltip
// on pointer and keyboard, and a table view for every chart.

const RANGES = ["1h", "12h", "24h", "7d", "30d", "90d"];
ui.range = RANGES.includes(localStorage.getItem("cursus-range")) ? localStorage.getItem("cursus-range") : "1h";
ui.metrics = null;

const fmtPct = (v) => `${v.toLocaleString(LOCALE, { maximumFractionDigits: v < 10 ? 1 : 0 })}${LANG === "fr" ? " %" : "%"}`;
const fmtCount = (v) => v.toLocaleString(LOCALE, { maximumFractionDigits: 1 });
const fmtRate = (v) => `${bytes(v)}/s`;

/** Round an axis maximum up to 1, 2, 2.5 or 5 x 10^n. */
function niceMax(v) {
  if (!(v > 0)) return 1;
  const e = 10 ** Math.floor(Math.log10(v));
  const f = v / e;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * e;
}

/** Round up in the unit the axis will display (o, Ko, Mo… = powers of 1024). */
function niceBytes(v) {
  if (!(v > 0)) return 1024;
  const unit = 1024 ** Math.max(0, Math.floor(Math.log(v) / Math.log(1024)));
  return niceMax(v / unit) * unit;
}

const CHARTS = {
  online: {
    series: [{ i: 3, label: t("Connections"), cls: "s1" }],
    fmt: fmtCount,
    // Whole connections only: a multiple of 4 gives integer ticks.
    yMax: (_d, max) => Math.max(4, Math.ceil(max / 4) * 4),
    current: (p) => fmtCount(p.online),
  },
  cpu: {
    series: [{ i: 1, label: t("CPU"), cls: "s1" }],
    fmt: fmtPct,
    yMax: () => 100,
    current: (p, d) => `${fmtPct(p.cpu)}${d.cpus ? ` · ${t(d.cpus > 1 ? "{n} cores" : "{n} core", { n: d.cpus })}` : ""}`,
  },
  mem: {
    series: [{ i: 2, label: t("Memory used"), cls: "s1" }],
    fmt: (v) => bytes(v),
    yMax: (d, max) => d.mem_total || niceMax(max),
    current: (p, d) => (d.mem_total ? `${bytes(p.mem)} / ${bytes(d.mem_total)}` : bytes(p.mem)),
  },
  traffic: {
    series: [
      { i: 4, label: t("Received"), cls: "s1" },
      { i: 5, label: t("Sent"), cls: "s2" },
    ],
    fmt: fmtRate,
    yMax: (_d, max) => niceBytes(max),
    current: (p) => `↓ ${fmtRate(p.rx)} · ↑ ${fmtRate(p.tx)}`,
  },
};

function timeTick(t) {
  const d = new Date(t * 1000);
  if (ui.range === "30d" || ui.range === "90d") return d.toLocaleDateString(LOCALE, { day: "numeric", month: "short" });
  return ui.range === "7d"
    ? d.toLocaleDateString(LOCALE, { weekday: "short", day: "numeric" })
    : d.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
}

function fullTime(t) {
  return new Date(t * 1000).toLocaleString(LOCALE, {
    weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit",
  });
}

function drawChart(card, data) {
  const cfg = CHARTS[card.dataset.chart];
  const el = $(".chart", card);
  const pts = data.points;
  $(".chart-value", card).textContent = data.latest ? cfg.current(data.latest, data) : "–";
  renderTable(card, cfg, pts);
  if (!pts.length) {
    el.innerHTML = `<div class="empty-msg">${esc(t("No data yet (one point every 10 s)"))}</div>`;
    return;
  }
  const W = el.clientWidth || 400;
  const H = el.clientHeight || 170;
  const m = { l: 56, r: 12, t: 8, b: 22 };
  const iw = W - m.l - m.r;
  const ih = H - m.t - m.b;
  const t1 = data.now;
  const t0 = t1 - data.seconds;
  const max = Math.max(0, ...cfg.series.flatMap((s) => pts.map((p) => p[s.i])));
  const yMax = cfg.yMax(data, max);
  const x = (t) => m.l + ((t - t0) / (t1 - t0)) * iw;
  const y = (v) => m.t + ih - (Math.min(v, yMax) / yMax) * ih;
  const r = (n) => Math.round(n * 10) / 10;

  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">`;
  // Gridlines and y ticks (recessive hairlines, secondary ink).
  for (let k = 0; k <= 4; k++) {
    const v = (yMax * k) / 4;
    const yy = r(y(v)) + 0.5;
    svg += `<line class="${k ? "grid" : "baseline"}" x1="${m.l}" x2="${W - m.r}" y1="${yy}" y2="${yy}"/>`;
    svg += `<text class="tick" x="${m.l - 8}" y="${yy + 4}" text-anchor="end">${esc(cfg.fmt(v))}</text>`;
  }
  for (let k = 0; k <= 4; k++) {
    const t = t0 + ((t1 - t0) * k) / 4;
    const anchor = k === 0 ? "start" : k === 4 ? "end" : "middle";
    svg += `<text class="tick" x="${r(x(t))}" y="${H - 4}" text-anchor="${anchor}">${esc(timeTick(t))}</text>`;
  }
  // Break the line where samples are missing (server stopped).
  const segments = [];
  let cur = [];
  pts.forEach((p, k) => {
    if (k && p[0] - pts[k - 1][0] > data.step * 2.5) {
      segments.push(cur);
      cur = [];
    }
    cur.push(p);
  });
  segments.push(cur);
  const single = cfg.series.length === 1;
  for (const s of cfg.series) {
    for (const seg of segments) {
      const line = seg.map((p, k) => `${k ? "L" : "M"}${r(x(p[0]))},${r(y(p[s.i]))}`).join("");
      if (single && seg.length > 1) {
        const base = r(y(0));
        svg += `<path class="area ${s.cls}" d="${line}L${r(x(seg.at(-1)[0]))},${base}L${r(x(seg[0][0]))},${base}Z"/>`;
      }
      svg += `<path class="line ${s.cls}" d="${line}"/>`;
    }
    const last = pts.at(-1);
    svg += `<circle class="dot ${s.cls}" cx="${r(x(last[0]))}" cy="${r(y(last[s.i]))}" r="4"/>`;
  }
  svg += `<line class="crosshair" y1="${m.t}" y2="${m.t + ih}" x1="0" x2="0" visibility="hidden"/>`;
  for (const s of cfg.series) svg += `<circle class="dot hover ${s.cls}" r="4" visibility="hidden"/>`;
  svg += `</svg><div class="chart-tip" hidden></div>`;
  el.innerHTML = svg;
  el.tabIndex = 0;
  el._chart = { pts, cfg, x, y, m, iw, W, index: pts.length - 1 };
}

function showPoint(el, index) {
  const c = el._chart;
  if (!c) return;
  c.index = Math.max(0, Math.min(c.pts.length - 1, index));
  const p = c.pts[c.index];
  const px = c.x(p[0]);
  const cross = $(".crosshair", el);
  cross.setAttribute("x1", px);
  cross.setAttribute("x2", px);
  cross.setAttribute("visibility", "visible");
  $$(".dot.hover", el).forEach((dot, k) => {
    dot.setAttribute("cx", px);
    dot.setAttribute("cy", c.y(p[c.cfg.series[k].i]));
    dot.setAttribute("visibility", "visible");
  });
  const tip = $(".chart-tip", el);
  tip.replaceChildren();
  const time = document.createElement("div");
  time.className = "tip-time";
  time.textContent = fullTime(p[0]);
  tip.append(time);
  for (const s of c.cfg.series) {
    const row = document.createElement("div");
    row.className = "tip-row";
    const key = document.createElement("span");
    key.className = `key key-${s.cls.slice(1)}`;
    const value = document.createElement("strong");
    value.textContent = c.cfg.fmt(p[s.i]);
    const label = document.createElement("span");
    label.textContent = s.label;
    row.append(key, value, label);
    tip.append(row);
  }
  tip.hidden = false;
  // Keep the tooltip inside the chart, on the side away from the pointer.
  const left = px + 12 + tip.offsetWidth > c.W ? px - 12 - tip.offsetWidth : px + 12;
  tip.style.left = `${Math.max(0, left)}px`;
}

function hidePoint(el) {
  $$(".crosshair, .dot.hover", el).forEach((n) => n.setAttribute("visibility", "hidden"));
  const tip = $(".chart-tip", el);
  if (tip) tip.hidden = true;
}

function nearestIndex(pts, t) {
  let lo = 0;
  let hi = pts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (pts[mid][0] < t) lo = mid + 1;
    else hi = mid;
  }
  return lo > 0 && t - pts[lo - 1][0] < pts[lo][0] - t ? lo - 1 : lo;
}

$$(".chart-card .chart").forEach((el) => {
  el.addEventListener("pointermove", (e) => {
    const c = el._chart;
    if (!c) return;
    const box = el.getBoundingClientRect();
    const px = ((e.clientX - box.left) / box.width) * c.W;
    const t0 = c.pts[0][0];
    const tEnd = c.pts.at(-1)[0];
    // Invert x(): pixel -> time, then snap to the nearest sample.
    const tx = (px - c.m.l) / c.iw;
    const t = ui.metrics ? ui.metrics.now - ui.metrics.seconds + tx * ui.metrics.seconds : t0 + tx * (tEnd - t0);
    showPoint(el, nearestIndex(c.pts, t));
  });
  el.addEventListener("pointerleave", () => hidePoint(el));
  el.addEventListener("focus", () => el._chart && showPoint(el, el._chart.index));
  el.addEventListener("blur", () => hidePoint(el));
  el.addEventListener("keydown", (e) => {
    const c = el._chart;
    if (!c) return;
    const moves = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10, Home: -1e9, End: 1e9 };
    if (e.key in moves) {
      e.preventDefault();
      showPoint(el, c.index + moves[e.key]);
    }
  });
});

function renderTable(card, cfg, pts) {
  const wrap = $(".table-wrap", card);
  if (!pts.length) {
    wrap.textContent = t("No data.");
    return;
  }
  // At most 60 rows, evenly spread, newest first.
  const stride = Math.max(1, Math.ceil(pts.length / 60));
  const rows = [];
  for (let k = pts.length - 1; k >= 0; k -= stride) rows.push(pts[k]);
  const head = `<tr><th>${esc(t("Time"))}</th>${cfg.series.map((s) => `<th>${esc(s.label)}</th>`).join("")}</tr>`;
  const body = rows
    .map((p) => `<tr><td>${esc(fullTime(p[0]))}</td>${cfg.series.map((s) => `<td>${esc(cfg.fmt(p[s.i]))}</td>`).join("")}</tr>`)
    .join("");
  wrap.innerHTML = `<table><thead>${head}</thead><tbody>${body}</tbody></table>`;
}

function renderMetrics() {
  if (!ui.metrics) return;
  $$(".chart-card").forEach((card) => drawChart(card, ui.metrics));
}

function renderRangePicker() {
  $$(".range-picker button[data-range]").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.range === ui.range)));
}

async function loadMetrics() {
  try {
    if (!RANGES.includes(ui.range)) ui.range = "1h";
    const data = await api("GET", `/api/metrics?range=${ui.range}`);
    if (data.range !== ui.range) return; // a newer range was picked meanwhile
    ui.metrics = data;
    renderMetrics();
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  } finally {
    $("#metric-grid").classList.remove("loading");
  }
}

// Chart ranges only (the Logs tabs share the look, not the behaviour).
$$(".range-picker button[data-range]").forEach((b) =>
  b.addEventListener("click", () => {
    ui.range = b.dataset.range;
    localStorage.setItem("cursus-range", ui.range);
    renderRangePicker();
    // Keep the previous frame, dimmed, while the new range loads.
    $("#metric-grid").classList.add("loading");
    loadMetrics();
  }),
);
renderRangePicker();
$$(".chart-value").forEach((el) => (el.dataset.label = t("Current")));

let resizeTimer;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(renderMetrics, 150);
});

// --- Interfaces ----------------------------------------------------------------

async function renderIfaces() {
  try {
    await loadIfaces();
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
    return;
  }
  const status = new Map((ui.status?.interfaces || []).map((i) => [i.interface, i]));
  $("#ifaces-body").innerHTML = ui.ifaces
    .map((i) => {
      const n = esc(i.interface);
      const st = status.get(i.interface);
      const dot = st ? (st.up ? "on" : "off") : "";
      const online = st ? `${esc(t("{n} online", { n: st.peers_online }))} / ` : "";
      const stopped = i.enabled === false;
      const power = stopped
        ? `<button class="btn btn-ghost btn-sm" data-action="start-interface" data-name="${n}">${esc(t("Start"))}</button>`
        : `<button class="btn btn-ghost btn-sm" data-action="stop-interface" data-name="${n}">${esc(t("Stop"))}</button>`;
      const exp = `<button class="btn btn-ghost btn-sm" data-action="rename-interface" data-name="${n}">${esc(t("Rename"))}</button> `
        + `<button class="btn btn-ghost btn-sm" data-action="export-interface" data-name="${n}">${esc(t("Export"))}</button>`;
      const del = ui.ifaces.length > 1
        ? `<button class="btn btn-danger btn-sm" data-action="delete-interface" data-name="${n}">${esc(t("Delete"))}</button>`
        : "";
      return `<tr>
        <td><div class="client-name"><span class="dot ${stopped ? "off" : dot}"></span><span class="mono">${n}</span>${stopped ? `<span class="badge down">${esc(t("stopped"))}</span>` : ""}${i.ipv6 ? `<span class="badge">IPv6</span>` : ""}</div></td>
        <td class="mono">${i.listen_port}</td>
        <td class="mono">${esc(i.vpn_cidr)}</td>
        <td>${online}${i.peers}</td>
        <td><code class="mono truncate">${esc(i.public_key)}</code></td>
        <td class="right">${power} ${exp} ${del}</td></tr>`;
    })
    .join("");
}

function openRenameDialog(name) {
  const f = $("#rename-form");
  f.reset();
  $("#rename-old").textContent = name;
  $("#rename-error").textContent = "";
  f.name.value = name;
  f.onsubmit = async (e) => {
    e.preventDefault();
    const to = f.name.value.trim();
    setBusy(f, true);
    try {
      await api("PATCH", `/api/interfaces/${encodeURIComponent(name)}`, { name: to, code: f.code.value.trim() });
      $("#rename-dialog").close();
      toast(t("{old} renamed to {name}", { old: name, name: to }));
      await refresh();
      renderIfaces();
    } catch (err) {
      $("#rename-error").textContent = tError(err.message);
      f.code.value = "";
    } finally {
      setBusy(f, false);
    }
  };
  $("#rename-dialog").showModal();
  f.name.select();
}

function openIfaceDialog() {
  const f = $("#iface-form");
  f.reset();
  const s = ui.ifaceSuggestion || {};
  f.name.value = s.name || "";
  f.listen_port.value = s.listen_port || "";
  f.vpn_cidr.value = s.vpn_cidr || "";
  $("#iface-error").textContent = "";
  $("#iface-dialog").showModal();
  f.name.focus();
}

$("#iface-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  setBusy(f, true);
  $("#iface-error").textContent = "";
  try {
    await api("POST", "/api/interfaces", {
      name: f.name.value.trim(),
      listen_port: Number(f.listen_port.value),
      vpn_cidr: f.vpn_cidr.value.trim(),
      code: f.code.value.trim(),
    });
    $("#iface-dialog").close();
    toast(t("Interface {name} created. Forward UDP port {port} to this server.", { name: f.name.value.trim(), port: f.listen_port.value }));
    await refresh();
    renderIfaces();
  } catch (err) {
    $("#iface-error").textContent = err.message;
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

async function setIfaceState(name, enabled, code) {
  await api("POST", `/api/interfaces/${encodeURIComponent(name)}/state`, { enabled, code: code || "" });
  toast(t(enabled ? "Interface {name} started" : "Interface {name} stopped", { name }));
  await refresh();
  renderIfaces();
}

function stopIface(name) {
  const iface = ui.ifaces.find((i) => i.interface === name);
  withCode(
    t("Stop interface {name}?", { name }),
    t("Its {n} client(s) lose the VPN right away. The interface and its firewall rules are removed from the server; its settings and clients are kept and it can be started again.", { n: iface?.peers ?? 0 }),
    t("Stop"),
    (code) => setIfaceState(name, false, code),
  );
}

function startIface(name) {
  setIfaceState(name, true).catch((err) => toast(err.message, true));
}

function deleteIface(name) {
  withCode(
    t("Delete interface {name}?", { name }),
    t("The interface, its keys and its firewall rules are removed. It must have no clients left."),
    t("Delete"),
    async (code) => {
      await api("DELETE", `/api/interfaces/${encodeURIComponent(name)}`, { code });
      toast(t("Interface {name} deleted", { name }));
      if (ui.settingsIface === name) ui.settingsIface = null;
      await refresh();
      renderIfaces();
    },
  );
}

// --- Interface export / import -------------------------------------------------

function saveFile(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function openExportDialog(name) {
  const f = $("#export-form");
  f.reset();
  f.dataset.iface = name;
  $("#export-title").textContent = t("Export {name}", { name });
  $("#export-error").textContent = "";
  $("#export-dialog").showModal();
  f.passphrase.focus();
}

$("#export-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const name = f.dataset.iface;
  $("#export-error").textContent = "";
  if (f.passphrase.value !== f.confirm.value) {
    $("#export-error").textContent = t("The passphrases do not match.");
    return;
  }
  setBusy(f, true);
  try {
    const bundle = await api("POST", `/api/interfaces/${encodeURIComponent(name)}/export`, {
      passphrase: f.passphrase.value,
      code: f.code.value.trim(),
    });
    const day = new Date().toISOString().slice(0, 10);
    saveFile(`cursus-${name}-${day}.json`, JSON.stringify(bundle, null, 2));
    $("#export-dialog").close();
    toast(t("{name} exported: keep the file and its passphrase safe", { name }));
  } catch (err) {
    $("#export-error").textContent = err.message;
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

let importBundle = null;

function openImportDialog() {
  const f = $("#import-form");
  f.reset();
  importBundle = null;
  $("#import-info").classList.add("hidden");
  $("#import-error").textContent = "";
  $("#import-dialog").showModal();
}

$("#import-form [name=file]").addEventListener("change", async (e) => {
  importBundle = null;
  $("#import-error").textContent = "";
  const info = $("#import-info");
  info.classList.add("hidden");
  const file = e.target.files[0];
  if (!file) return;
  try {
    const b = JSON.parse(await file.text());
    if (b.format !== "cursus-interface") throw new Error();
    importBundle = b;
    info.textContent = t("{name}, {n} client(s), exported on {date} by Cursus {v}.", {
      name: b.interface, n: b.peers, date: dateFmt(b.created_at), v: b.cursus,
    });
    info.classList.remove("hidden");
    // Suggest a free name when this one is already taken here.
    if (ui.ifaces.some((i) => i.interface === b.interface)) {
      e.target.form.name.value = ui.ifaceSuggestion?.name || "";
      e.target.form.name.closest("details").open = true;
    }
  } catch {
    $("#import-error").textContent = t("This file is not a Cursus interface export.");
  }
});

$("#import-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#import-error").textContent = "";
  if (!importBundle) {
    $("#import-error").textContent = t("This file is not a Cursus interface export.");
    return;
  }
  setBusy(f, true);
  try {
    const body = { bundle: importBundle, passphrase: f.passphrase.value, code: f.code.value.trim() };
    if (f.name.value.trim()) body.name = f.name.value.trim();
    if (f.listen_port.value) body.listen_port = Number(f.listen_port.value);
    if (f.endpoint.value.trim()) body.endpoint = f.endpoint.value.trim();
    const r = await api("POST", "/api/interfaces/import", body);
    $("#import-dialog").close();
    toast(t("Interface {name} imported with {n} client(s). Forward UDP port {port} to this server.", {
      name: r.interface, n: r.peers, port: r.listen_port,
    }));
    await loadSettings();
    await refresh();
    renderIfaces();
  } catch (err) {
    $("#import-error").textContent = err.message;
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

// --- Language --------------------------------------------------------------------

function renderLangToggle() {
  $$("[data-action=toggle-lang]").forEach((btn) => {
    btn.textContent = LANG === "fr" ? "EN" : "FR";
    btn.title = LANG === "fr" ? "Switch to English" : "Passer en français";
    btn.setAttribute("aria-label", btn.title);
    btn.lang = LANG === "fr" ? "en" : "fr";
  });
}
renderLangToggle();

function toggleLang() {
  try { localStorage.setItem("cursus-lang", LANG === "fr" ? "en" : "fr"); } catch { /* storage blocked */ }
  location.reload();
}

// --- Theme and account menu ----------------------------------------------------

function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function renderThemeToggle() {
  const label = t(currentTheme() === "light" ? "Switch to dark mode" : "Switch to light mode");
  $$("[data-action=toggle-theme]").forEach((btn) => {
    btn.setAttribute("aria-label", label);
    btn.title = label;
  });
}

function toggleTheme() {
  const theme = currentTheme() === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", theme);
  try { localStorage.setItem("cursus-theme", theme); } catch { /* storage blocked */ }
  renderThemeToggle();
}
renderThemeToggle();

function openUserMenu() {
  $("#user-panel").classList.remove("hidden");
  $("#user-btn").setAttribute("aria-expanded", "true");
  $("#user-panel [role=menuitem]")?.focus();
}

function closeUserMenu() {
  $("#user-panel").classList.add("hidden");
  $("#user-btn").setAttribute("aria-expanded", "false");
}

$("#user-btn").addEventListener("click", (e) => {
  e.stopPropagation();
  if ($("#user-panel").classList.contains("hidden")) openUserMenu();
  else closeUserMenu();
});
// Close on a click elsewhere or on Escape.
document.addEventListener("click", (e) => {
  if (!e.target.closest(".user-menu")) closeUserMenu();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("#user-panel").classList.contains("hidden")) {
    closeUserMenu();
    $("#user-btn").focus();
  }
});

// --- High availability ---------------------------------------------------------

async function loadHa() {
  let c;
  try {
    c = await api("GET", "/api/cluster");
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
    return;
  }
  ui.cluster = c;
  $("#ha-status").classList.toggle("hidden", !c.configured);
  $("#ha-setup").classList.toggle("hidden", c.configured);
  const alerts = [];
  if (!c.keepalived) alerts.push(t("keepalived is not installed yet: Cursus installs it on start and when high availability is turned on."));
  if (!c.configured) {
    $("#ha-alerts").innerHTML = "";

    if (alerts.length) toast(alerts[0], true);
    return;
  }
  const primary = c.role === "primary";
  $("#ha-role").innerHTML = primary
    ? `${esc(t("Primary"))} <span class="badge ok">${esc(t("reference"))}</span>`
    : `${esc(t("Secondary"))} <span class="badge">${esc(t("read-only"))}</span>`;
  $("#ha-vip").innerHTML = c.vip
    ? `${esc(c.vip)} <span class="badge ${c.holds_vip ? "ok" : ""}">${esc(t(c.holds_vip ? "active here" : "on the other one"))}</span>`
    : esc(t("not set"));
  $("#ha-sync").innerHTML = c.last_sync
    ? `${ago(c.last_sync)} <span class="badge ${c.last_error ? "disabled" : "ok"}">${esc(t(c.last_error ? "error" : "ok"))}</span>`
    : `${esc(t("never"))} <span class="badge">${esc(t(primary ? "pending" : "waiting for the primary"))}</span>`;
  $("#ha-peer").textContent = c.peer_url + (c.peer_version ? ` · v${c.peer_version}` : "");
  if (c.last_error) alerts.push(t("Last sync failed: {error}", { error: tError(c.last_error) }));
  if (!c.vip && primary) alerts.push(t("No virtual IP: the configuration is synced but failover stays manual."));
  $("#ha-alerts").innerHTML = alerts.map((a) => `<div class="callout warn">⚠ ${esc(a)}</div>`).join("");
  $("#ha-sync-btn").classList.toggle("hidden", !primary);
  $("#ha-demote-btn").classList.toggle("hidden", !primary);
  $("#ha-promote-btn").classList.toggle("hidden", primary);
}

function haForm(formId, mode) {
  $(formId).addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    const err = $(".form-error", f);
    err.textContent = "";
    const body = { mode, peer_url: f.peer_url.value.trim(), vrrp_interface: f.vrrp_interface.value.trim(), code: f.code.value.trim() };
    if (mode === "primary") {
      body.vip = f.vip.value.trim();
      body.vrid = Number(f.vrid.value) || 51;
    } else {
      body.secret = f.secret.value.trim();
    }
    setBusy(f, true);
    try {
      const r = await api("PUT", "/api/cluster", body);
      f.reset();
      if (r.secret) {
        $("#cluster-secret").textContent = r.secret;
        $("#secret-dialog").showModal();
      }
      toast(t(mode === "primary" ? "This server is now the primary" : "This server joined the primary: the configuration is on its way"));
      await loadHa();
      refresh();
    } catch (ex) {
      err.textContent = ex.message;
      f.code.value = "";
    } finally {
      setBusy(f, false);
    }
  });
}
haForm("#ha-primary-form", "primary");
haForm("#ha-secondary-form", "secondary");

async function haAction(action) {
  if (action === "ha-sync-now") {
    try {
      await api("POST", "/api/cluster/sync-now");
      toast(t("Sync done"));
    } catch (err) {
      toast(err.message, true);
    }
    loadHa();
    return;
  }
  const texts = {
    "ha-promote": ["Promote this server to primary?", "Do this if the primary is lost. The old primary can no longer overwrite this configuration; it will have to be turned back into a secondary.", "Promote", "POST", "/api/cluster/promote"],
    "ha-demote": ["Turn this server back into a secondary?", "It becomes read-only and receives the configuration of the other server.", "Back to secondary", "POST", "/api/cluster/demote"],
    "ha-off": ["Turn off high availability?", "Sync stops and the virtual IP is removed from this server (keepalived stopped). The VPN configuration stays in place.", "Turn off", "PUT", "/api/cluster"],
  };
  const [title, text, ok, method, path] = texts[action];
  withCode(t(title), t(text), t(ok), async (code) => {
    await api(method, path, method === "PUT" ? { mode: "off", code } : { code });
    toast(t("Done"));
    await loadHa();
    refresh();
  });
}

// --- Global actions (event delegation, CSP-friendly) ------------------------------

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el) return;
  const { action, name } = el.dataset;
  switch (action) {
    case "logout": closeUserMenu(); logout(); break;
    case "toggle-theme": toggleTheme(); break;
    case "toggle-lang": toggleLang(); break;
    case "export-interface": openExportDialog(name); break;
    case "rename-interface": openRenameDialog(name); break;
    case "stop-interface": stopIface(name); break;
    case "start-interface": startIface(name); break;
    case "import-interface": openImportDialog(); break;
    case "login-back": loginChallenge = null; showLoginStep("password"); break;
    case "forget-device":
      closeUserMenu();
      api("POST", "/api/login/forget-device")
        .then(() => toast(t("This device is no longer trusted: the code will be asked at the next sign-in")))
        .catch((err) => toast(err.message, true));
      break;
    case "ha-sync-now":
    case "ha-promote":
    case "ha-demote":
    case "ha-off": haAction(action); break;
    case "close-user-menu": closeUserMenu(); break;
    case "new-client": openClientDialog(null); break;
    case "new-user": openUserDialog(); break;
    case "logs-more": loadLogs(false); break;
    case "logs-export": exportLogs(); break;
    case "disk-dismiss": $("#disk-banner").classList.add("hidden"); break;
    case "new-interface": openIfaceDialog(); break;
    case "delete-interface": deleteIface(name); break;
    case "edit-role": openRoleDialog(name); break;
    case "delete-user":
    case "reset-user-totp": userAction(action, name); break;
    case "edit-client": openClientDialog(peerByKey(name)); break;
    case "show-config": showConfig(peerByKey(name)); break;
    case "peer-details": openPeerDetails(peerByKey(name)); break;
    case "toggle-client":
    case "rotate-client":
    case "delete-client": peerAction(action, peerByKey(name)); break;
    case "close-dialog": el.closest("dialog").close(); break;
    case "open-update": openUpdate(); break;
    case "dismiss-update": dismissUpdate(); break;
    case "check-update": checkUpdate(el); break;
    case "copy": copy(el.dataset.copy ?? $(`#${el.dataset.copyFrom}`).textContent); break;
  }
});

// --- Logs ----------------------------------------------------------------------

const AUDIT_GROUPS = [
  ["login", "Sign-in"], ["logout", "Sign-out"], ["account", "Account"], ["user", "Users"],
  ["client", "Clients"], ["interface", "Interfaces"], ["settings", "Settings"],
  ["cluster", "High availability"], ["update", "Updates"], ["logs", "Logs"],
];
const ACTION_LABELS = {
  "login": "Sign-in", "logout": "Sign-out", "account.password": "Password changed",
  "user.create": "User created", "user.role": "Role changed", "user.delete": "User deleted",
  "user.reset_2fa": "2FA reset", "client.create": "Client created", "client.update": "Client changed",
  "client.delete": "Client revoked", "client.new_keys": "New client keys", "client.download": "Configuration downloaded",
  "client.qr": "QR code shown", "settings.update": "Settings changed", "interface.create": "Interface created",
  "interface.import": "Interface imported", "interface.rename": "Interface renamed", "interface.delete": "Interface deleted",
  "interface.state": "Interface started or stopped", "interface.export": "Interface exported", "update.run": "Software update",
  "cluster.configure": "High availability changed", "cluster.sync": "Sync requested", "cluster.promote": "Promoted to primary",
  "cluster.demote": "Back to secondary", "logs.settings": "VPN journal settings", "logs.view_vpn": "VPN journal consulted",
  "client.activity": "Client details consulted",
};
const VPN_KINDS = [
  ["connect", "Connection"], ["disconnect", "Disconnection"], ["roam", "Public IP changed"],
  ["flow", "Connection opened"], ["dns", "DNS query"], ["tls", "HTTPS site"], ["usage", "Data exchanged"],
];

ui.logs = { kind: "audit", next: null, count: 0 };

const dayInput = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const logTime = (t) => new Date(t * 1000).toLocaleString(LOCALE, {
  day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
function duration(s) {
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${Math.floor(s / 3600)} h ${String(Math.round((s % 3600) / 60)).padStart(2, "0")}`;
}

async function openLogs() {
  const f = $("#logs-filter");
  if (!f.from.value) {
    const today = new Date();
    f.to.value = dayInput(today);
    f.from.value = dayInput(new Date(today.getTime() - 6 * 86400000));
  }
  f.iface.innerHTML = `<option value="">${esc(t("All interfaces"))}</option>` +
    ui.ifaces.map((i) => `<option value="${esc(i.interface)}">${esc(i.interface)}</option>`).join("");
  try {
    ui.logs.settings = await api("GET", "/api/logs/settings");
    ui.logs.users = await api("GET", "/api/users");
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  }
  renderDisk(ui.logs.settings?.disk);
  setLogsKind(ui.logs.kind);
}

/** Space left on the server, beside the journal tabs. */
function renderDisk(d) {
  const box = $("#logs-disk");
  box.classList.toggle("hidden", !d || !d.total);
  if (!d || !d.total) return;
  box.classList.toggle("low", d.low);
  const used = Math.min(100, Math.max(0, Math.round(((d.total - d.free) / d.total) * 100)));
  $("#logs-disk-fill").style.width = `${used}%`;
  $("#logs-disk-text").textContent = (d.low ? "⚠ " : "") +
    t("{free} free of {total}", { free: bytes(d.free), total: bytes(d.total) });
  box.title = t("Journals: web actions {audit}, VPN clients {vpn}. A warning is shown at sign-in below 5 GB.", {
    audit: bytes(d.audit), vpn: bytes(d.vpn),
  });
}

function setLogsKind(kind) {
  ui.logs.kind = kind;
  const vpn = kind === "vpn";
  $$(".logs-tabs button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.logs === kind)));
  const s = ui.logs.settings;
  $("#logs-intro").textContent = vpn
    ? t("Sessions, connections, DNS queries and HTTPS sites of the VPN clients, kept {n} months.", { n: s?.months ?? 6 })
    : t("Actions in the web interface, kept 12 months.");
  $("#logs-vpn-off").classList.toggle("hidden", !vpn || !s || s.enabled);
  $("#logs-who-label").textContent = t(vpn ? "Client" : "User");
  $("#logs-what-label").textContent = t(vpn ? "Event" : "Action");
  const f = $("#logs-filter");
  f.who.value = "";
  f.what.innerHTML = `<option value="">${esc(t(vpn ? "All events" : "All actions"))}</option>` +
    (vpn ? VPN_KINDS : AUDIT_GROUPS).map(([v, l]) => `<option value="${v}">${esc(t(l))}</option>`).join("");
  closeCombo();
  const th = (cols) => `<tr>${cols.map((c) => `<th>${esc(t(c))}</th>`).join("")}</tr>`;
  $("#logs-head").innerHTML = vpn
    ? th(["Time", "Client", "Event", "Destination", "Name", "Details"])
    : th(["Time", "User", "IP address", "Action", "Target", "Result", "Details"]);
  loadLogs(true);
}

$$(".logs-tabs button").forEach((b) => b.addEventListener("click", () => setLogsKind(b.dataset.logs)));

// Client / user field: a list that narrows down as you type.
const combo = { input: $("#logs-filter [name=who]"), list: $("#logs-who-list"), items: [], index: -1 };

/** Clients (with their interface) or accounts (with their role), sorted. */
function comboChoices() {
  const choices = ui.logs.kind === "vpn"
    ? ui.peers.map((p) => ({ value: p.name, hint: p.interface }))
    : (ui.logs.users || []).map((u) => ({ value: u.username, hint: t(u.role === "admin" ? "Administrator" : "Operator") }));
  return choices.sort((a, b) => a.value.localeCompare(b.value));
}

function highlight(text, q) {
  const i = q ? text.toLowerCase().indexOf(q) : -1;
  if (i < 0) return esc(text);
  return `${esc(text.slice(0, i))}<mark>${esc(text.slice(i, i + q.length))}</mark>${esc(text.slice(i + q.length))}`;
}

function renderCombo() {
  const q = combo.input.value.trim().toLowerCase();
  // Names starting with the text first, then those containing it.
  const all = comboChoices().filter((c) => c.value.toLowerCase().includes(q));
  combo.items = [
    ...all.filter((c) => c.value.toLowerCase().startsWith(q)),
    ...all.filter((c) => !c.value.toLowerCase().startsWith(q)),
  ].slice(0, 50);
  combo.index = Math.min(combo.index, combo.items.length - 1);
  combo.list.innerHTML = combo.items.length
    ? combo.items.map((c, i) => `<li role="option" id="combo-${i}" data-index="${i}" aria-selected="${i === combo.index}">
        <span>${highlight(c.value, q)}</span>${c.hint ? `<span class="combo-hint">${esc(c.hint)}</span>` : ""}</li>`).join("")
    : `<li class="combo-empty">${esc(t("No match: the search keeps the text as typed"))}</li>`;
  combo.list.classList.remove("hidden");
  combo.input.setAttribute("aria-expanded", "true");
  if (combo.index >= 0) {
    combo.input.setAttribute("aria-activedescendant", `combo-${combo.index}`);
    $(`#combo-${combo.index}`)?.scrollIntoView({ block: "nearest" });
  } else {
    combo.input.removeAttribute("aria-activedescendant");
  }
}

function closeCombo() {
  combo.index = -1;
  combo.list.classList.add("hidden");
  combo.input.setAttribute("aria-expanded", "false");
  combo.input.removeAttribute("aria-activedescendant");
}

function pickCombo(i) {
  const c = combo.items[i];
  if (!c) return;
  combo.input.value = c.value;
  closeCombo();
  loadLogs(true);
}

combo.input.addEventListener("focus", renderCombo);
combo.input.addEventListener("input", () => {
  combo.index = -1;
  renderCombo();
});
combo.input.addEventListener("blur", closeCombo);
combo.input.addEventListener("keydown", (e) => {
  const open = !combo.list.classList.contains("hidden");
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (!open) return renderCombo();
    const n = combo.items.length;
    if (!n) return;
    combo.index = e.key === "ArrowDown" ? (combo.index + 1) % n : (combo.index - 1 + n) % n;
    renderCombo();
  } else if (e.key === "Enter" && open && combo.index >= 0) {
    e.preventDefault(); // pick the highlighted name instead of submitting the text
    pickCombo(combo.index);
  } else if (e.key === "Escape" && open) {
    e.preventDefault();
    closeCombo();
  }
});
// mousedown, not click: the input would lose focus (and close the list) first.
combo.list.addEventListener("mousedown", (e) => {
  e.preventDefault();
  const li = e.target.closest("li[data-index]");
  if (li) pickCombo(Number(li.dataset.index));
});

$("#logs-filter").addEventListener("submit", (e) => {
  e.preventDefault();
  loadLogs(true);
});

function logParams() {
  const f = $("#logs-filter");
  const p = new URLSearchParams();
  if (f.from.value) p.set("from", String(Math.floor(new Date(`${f.from.value}T00:00:00`).getTime() / 1000)));
  if (f.to.value) p.set("to", String(Math.floor(new Date(`${f.to.value}T23:59:59`).getTime() / 1000)));
  for (const k of ["who", "iface", "what", "q"]) if (f[k].value.trim()) p.set(k, f[k].value.trim());
  return p;
}

async function loadLogs(reset) {
  const p = logParams();
  p.set("limit", "200");
  if (!reset && ui.logs.next) p.set("cursor", ui.logs.next);
  try {
    const r = await api("GET", `/api/logs/${ui.logs.kind}?${p}`);
    const rows = r.events.map(ui.logs.kind === "vpn" ? vpnRow : auditRow).join("");
    if (reset) {
      $("#logs-body").innerHTML = rows;
      ui.logs.count = 0;
    } else {
      $("#logs-body").insertAdjacentHTML("beforeend", rows);
    }
    ui.logs.count += r.events.length;
    ui.logs.next = r.next;
    $("#logs-more").classList.toggle("hidden", !r.next);
    $("#logs-empty").classList.toggle("hidden", ui.logs.count > 0);
  } catch (err) {
    if (err.status !== 401) toast(tError(err.message), true);
  }
}

function detailText(d) {
  if (!d || typeof d !== "object") return "";
  return Object.entries(d)
    .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`)
    .join(" · ");
}

function auditRow(e) {
  const result = e.ok
    ? `<span class="badge ok">${esc(t("OK"))}</span>`
    : `<span class="badge disabled">${esc(t("Failed"))}</span> <span class="detail">${esc(tError(e.error || ""))}</span>`;
  return `<tr>
    <td class="when mono">${esc(logTime(e.t))}</td>
    <td>${esc(e.user || "–")}</td>
    <td class="mono">${esc(e.ip || "")}</td>
    <td>${esc(t(ACTION_LABELS[e.action] || e.action))}</td>
    <td class="mono">${esc(e.target || "")}</td>
    <td>${result}</td>
    <td class="detail mono">${esc(detailText(e.detail))}</td></tr>`;
}

function vpnRow(e) {
  const label = (VPN_KINDS.find(([k]) => k === e.kind) || [e.kind, e.kind])[1];
  let dest = "";
  const details = [];
  if (e.kind === "connect" || e.kind === "disconnect" || e.kind === "roam") {
    dest = e.endpoint ? t("from {ip}", { ip: e.endpoint }) : "";
    if (e.kind === "roam" && e.previous) details.push(t("before: {ip}", { ip: e.previous }));
    if (e.kind === "disconnect") {
      details.push(t("connected {d}", { d: duration(e.duration || 0) }));
      details.push(`↓ ${bytes(e.rx || 0)} ↑ ${bytes(e.tx || 0)}`);
    }
  } else if (e.kind === "usage") {
    // Bytes of one minute with a destination (by name when known).
    dest = e.dst || "";
    details.push(`↓ ${bytes(e.rx || 0)} ↑ ${bytes(e.tx || 0)}`);
  } else {
    dest = `${e.dst}${e.port ? `:${e.port}` : ""} ${e.proto || ""}`;
  }
  if (e.count > 1) details.push(t("{n} times in the minute", { n: e.count }));
  const tag = (ui.ifaces.length > 1 && e.iface) ? ` <span class="iface-tag">${esc(e.iface)}</span>` : "";
  return `<tr>
    <td class="when mono">${esc(logTime(e.t))}</td>
    <td>${esc(e.client)}${tag}</td>
    <td>${esc(t(label))}</td>
    <td class="mono">${esc(dest)}</td>
    <td class="mono">${esc(e.name || "")}</td>
    <td class="detail">${esc(details.join(" · "))}</td></tr>`;
}

function exportLogs() {
  const p = logParams();
  p.set("format", "csv");
  location.href = `/api/logs/${ui.logs.kind}?${p}`;
}

// VPN client journal settings (Settings page).
async function loadVpnLog() {
  const f = $("#vpnlog-form");
  try {
    const s = await api("GET", "/api/logs/settings");
    ui.logs.settings = s;
    f.reset();
    f.enabled.checked = s.enabled;
    f.months.innerHTML = Array.from({ length: 12 }, (_, i) => i + 1)
      .map((m) => `<option value="${m}">${esc(t(m === 1 ? "{n} month" : "{n} months", { n: m }))}</option>`).join("");
    f.months.value = String(s.months);
    const state = $("#vpnlog-state");
    state.className = "badge " + (s.enabled ? (s.error ? "disabled" : "ok") : "");
    state.textContent = s.enabled
      ? (s.error ? t("error") : !s.apply_enabled ? t("on, nothing recorded in demo mode") : t("on since {d}", { d: dateFmt(s.changed_at) }))
      : t("off");
    $("#vpnlog-error").textContent = s.enabled && s.error ? tError(s.error) : "";
    syncVpnLogAck();
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  }
}

function syncVpnLogAck() {
  const f = $("#vpnlog-form");
  const turningOn = f.enabled.checked && !ui.logs.settings?.enabled;
  $(".vpnlog-ack", f).classList.toggle("hidden", !turningOn);
  f.ack.required = turningOn;
}
$("#vpnlog-form [name=enabled]").addEventListener("change", syncVpnLogAck);

$("#vpnlog-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#vpnlog-error").textContent = "";
  setBusy(f, true);
  try {
    await api("PUT", "/api/logs/settings", {
      enabled: f.enabled.checked, months: Number(f.months.value), code: f.code.value.trim(),
    });
    toast(t(f.enabled.checked ? "VPN client journal on" : "VPN client journal off"));
    await loadVpnLog();
  } catch (err) {
    $("#vpnlog-error").textContent = tError(err.message);
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

// --- Client details and activity ---------------------------------------------------

ui.peerDays = 7;

function openPeerDetails(p) {
  if (!p) return;
  ui.peerOpen = p;
  const twin = sameNameElsewhere(p);
  $("#peer-title").textContent = twin ? `${p.name} (${p.interface})` : p.name;
  const fact = (label, value) => value ? `<div><dt>${esc(t(label))}</dt><dd>${value}</dd></div>` : "";
  const mono = (v) => `<span class="mono">${esc(v)}</span>`;
  const state = !p.enabled ? t("disabled") : p.expired ? t("expired") : p.online ? t("online") : t("offline");
  $("#peer-facts").innerHTML = [
    fact("Interface", mono(p.interface)),
    fact("VPN IP", mono(p.ip) + (p.ip6 ? `<br>${mono(p.ip6)}` : "")),
    fact("Status", esc(state)),
    fact("Public IP", p.endpoint ? mono(p.endpoint) : esc(t("no connection"))),
    fact("Last activity", esc(ago(p.latest_handshake))),
    fact("Traffic", esc(`↓ ${bytes(p.rx_bytes)} · ↑ ${bytes(p.tx_bytes)}`)),
    fact("Tunnel", esc(p.mode === "full" ? t("Full") : `${t("Split")} · ${p.split_networks.join(", ")}`)),
    fact("DNS", p.dns ? mono(p.dns) : ""),
    fact("Created", p.created_at ? esc(dateFmt(p.created_at)) : ""),
    fact("Expires", p.expires_at ? esc(dateTimeFmt(p.expires_at)) : ""),
    fact("Description", p.description ? esc(p.description) : ""),
  ].join("");
  $("#peer-activity-body").innerHTML = "";
  $("#peer-dialog").showModal();
  if (isAdmin()) loadPeerActivity();
}

$$("#peer-activity [data-days]").forEach((b) => b.addEventListener("click", () => {
  ui.peerDays = Number(b.dataset.days);
  loadPeerActivity();
}));

async function loadPeerActivity() {
  const p = ui.peerOpen;
  if (!p) return;
  $$("#peer-activity [data-days]").forEach((b) => b.setAttribute("aria-checked", String(Number(b.dataset.days) === ui.peerDays)));
  const body = $("#peer-activity-body");
  const off = $("#peer-activity-off");
  try {
    const r = await api("GET", `${peerPath(p, "/activity")}&days=${ui.peerDays}`);
    if (ui.peerOpen !== p) return; // another client was opened meanwhile
    off.classList.add("hidden");
    ui.peerActivity = r;
    body.innerHTML = activityHtml(r);
    // Sizes through the CSSOM: the CSP refuses style attributes.
    $$("[data-w]", body).forEach((el) => { el.style.width = `${el.dataset.w}%`; });
    $$("[data-h]", body).forEach((el) => { el.style.height = `${el.dataset.h}%`; });
  } catch (err) {
    if (err.status === 409 && /journal/i.test(err.message)) {
      off.classList.remove("hidden");
      body.innerHTML = "";
    } else if (err.status !== 401) {
      body.innerHTML = `<p class="form-error">${esc(tError(err.message))}</p>`;
    }
  }
}

/** Ranked bars: label, bar scaled to the first (largest) value, value. */
function rankList(items, label, value, title = () => "", fmt = fmtCount, badge = () => "") {
  if (!items.length) return `<p class="act-empty">${esc(t("Nothing recorded over this period."))}</p>`;
  const max = Math.max(...items.map(value), 1);
  return `<ol class="rank">${items.map((it, i) => {
    const v = value(it);
    return `<li title="${esc(title(it))}"><span class="pos">${i + 1}</span><span class="label"><span class="mono">${esc(label(it))}</span>${badge(it)}</span>
      <span class="track"><span class="bar" data-w="${Math.max(1, Math.round((v / max) * 100))}"></span></span>
      <span class="val">${esc(fmt(v))}</span></li>`;
  }).join("")}</ol>`;
}

// Ranking of the sites: by active time, volume or requests; background
// services (updates, notifications, telemetry) hidden or not.
const SITE_RANKS = {
  active: { label: "Active time", value: (x) => x.active, tie: (x) => x.bytes, fmt: (v) => duration(v * 60) },
  volume: { label: "Volume", value: (x) => x.bytes, tie: (x) => x.active, fmt: (v) => bytes(v) },
  requests: { label: "Requests", value: (x) => x.hits, tie: (x) => x.last, fmt: fmtCount },
};
ui.siteRank = localStorage.getItem("cursus-site-rank");
ui.hideBackground = localStorage.getItem("cursus-hide-background") !== "0";

function sitesHtml(s) {
  const rank = SITE_RANKS[ui.siteRank] && (s.volume || ui.siteRank === "requests")
    ? ui.siteRank : (s.volume ? "active" : "requests");
  const r = SITE_RANKS[rank];
  const items = s.sites
    .filter((x) => r.value(x) > 0 && !(ui.hideBackground && x.background))
    .sort((a, b) => r.value(b) - r.value(a) || r.tie(b) - r.tie(a))
    .slice(0, 10);
  const picker = `<div class="range-picker site-rank" role="radiogroup" aria-label="${esc(t("Rank the sites by"))}">${
    Object.entries(SITE_RANKS).map(([k, v]) => `<button type="button" role="radio" data-site-rank="${k}"
      aria-checked="${k === rank}"${k !== "requests" && !s.volume ? " disabled" : ""}>${esc(t(v.label))}</button>`).join("")}</div>`;
  const hide = `<label class="check site-bg"><input type="checkbox" data-site-bg${ui.hideBackground ? " checked" : ""}>${esc(t("Hide background services"))}</label>`;
  const title = (x) => [
    x.hosts.join(", "),
    t("{n} requests", { n: fmtCount(x.hits) }),
    s.volume ? `${bytes(x.bytes)} · ${t("active {d}", { d: duration(x.active * 60) })}` : "",
    t("last: {d}", { d: logTime(x.last) }),
  ].filter(Boolean).join(" · ");
  const badge = (x) => x.background ? ` <span class="badge bg-badge">${esc(t("background"))}</span>` : "";
  const note = s.volume ? "" : `<p class="act-empty">${esc(t("No volume recorded over this period: sites are ranked by requests."))}</p>`;
  return `<div class="act-head"><h5>${esc(t("Top 10 sites visited"))}</h5><div class="act-tools">${hide}${picker}</div></div>
    ${note}${rankList(items, (x) => x.site, r.value, title, r.fmt, badge)}`;
}

function renderSites() {
  const box = $("#act-sites");
  if (!box || !ui.peerActivity) return;
  box.innerHTML = sitesHtml(ui.peerActivity.summary);
  $$("[data-w]", box).forEach((el) => { el.style.width = `${el.dataset.w}%`; });
}

$("#peer-activity-body").addEventListener("click", (e) => {
  const b = e.target.closest("[data-site-rank]");
  if (!b || b.disabled) return;
  ui.siteRank = b.dataset.siteRank;
  localStorage.setItem("cursus-site-rank", ui.siteRank);
  renderSites();
});
$("#peer-activity-body").addEventListener("change", (e) => {
  if (!e.target.matches("[data-site-bg]")) return;
  ui.hideBackground = e.target.checked;
  localStorage.setItem("cursus-hide-background", ui.hideBackground ? "1" : "0");
  renderSites();
});

function activityHtml(r) {
  const s = r.summary;
  const ses = s.sessions;
  const tile = (label, value) => `<div class="act-tile"><span>${esc(t(label))}</span><strong>${esc(value)}</strong></div>`;
  const tiles = `<div class="act-tiles">
    ${tile("Sessions", fmtCount(ses.count))}
    ${tile("Time connected", ses.connected ? duration(ses.connected) : "–")}
    ${tile("Volume", ses.rx || ses.tx ? `↓ ${bytes(ses.rx)} ↑ ${bytes(ses.tx)}` : "–")}
    ${tile("Last connection", ses.last_connect ? ago(ses.last_connect) : "–")}
  </div>`;
  const sites = `<div class="act-block" id="act-sites">${sitesHtml(s)}</div>`;
  const services = `<div class="act-block"><h5>${esc(t("Services used"))}</h5>
    ${rankList(s.services, (x) => `${x.name || x.proto.toUpperCase()} ${x.port ? `· ${x.port}` : ""}`.trim(), (x) => x.hits,
      (x) => `${x.proto}/${x.port}`)}</div>`;
  const endpoints = `<div class="act-block"><h5>${esc(t("Public IPs used"))}</h5>${s.endpoints.length
    ? `<table class="act-table">${s.endpoints.map((e) => `<tr><td class="mono">${esc(e.ip)}</td>
        <td class="num">${esc(t(e.sessions > 1 ? "{n} sessions" : "{n} session", { n: e.sessions }))}</td>
        <td class="num">${esc(ago(e.last))}</td></tr>`).join("")}</table>`
    : `<p class="act-empty">${esc(t("Nothing recorded over this period."))}</p>`}</div>`;
  const dests = `<div class="act-block"><h5>${esc(t("Top 10 destinations"))}</h5>${s.destinations.length
    ? `<table class="act-table">${s.destinations.map((d) => `<tr><td class="mono">${esc(d.dst)}${d.port ? `:${d.port}` : ""} <span class="muted">${esc(d.proto)}</span></td>
        <td class="mono muted">${esc(d.name || "")}</td><td class="num">${esc(fmtCount(d.hits))}</td></tr>`).join("")}</table>`
    : `<p class="act-empty">${esc(t("Nothing recorded over this period."))}</p>`}</div>`;
  let days = "";
  if (r.days > 1) {
    // One column per day of the period, empty days included.
    const first = r.from - (r.from % 86400);
    const counts = new Map(s.per_day.map(([d, n]) => [d, n]));
    const cols = [];
    for (let d = first; d <= r.to; d += 86400) cols.push([d, counts.get(d) || 0]);
    const max = Math.max(...cols.map(([, n]) => n), 1);
    const dayLabel = (d) => new Date(d * 1000).toLocaleDateString(LOCALE, { day: "numeric", month: "short" });
    days = `<div class="act-block"><h5>${esc(t("Connections opened per day"))}</h5>
      <div class="day-bars">${cols.map(([d, n]) => `<span data-h="${Math.round((n / max) * 100)}" title="${esc(`${dayLabel(d)} · ${fmtCount(n)}`)}"></span>`).join("")}</div>
      <div class="day-axis"><span>${esc(dayLabel(cols[0][0]))}</span><span>${esc(dayLabel(cols[cols.length - 1][0]))}</span></div></div>`;
  }
  const since = r.since && r.since > r.from
    ? t("Recorded since {d} (the journal was off before).", { d: logTime(r.since) }) + " "
    : "";
  return `${tiles}${sites}<div class="act-grid">${services}${endpoints}</div>${dests}${days}
    <p class="act-note">${esc(since + t("Requests: DNS queries and HTTPS connections. Volume: bytes exchanged with each destination, named from the DNS answers and HTTPS site names (without a name, the address is shown). Active time: minutes with at least 32 KB exchanged, which leaves out keep-alives and notifications. Sites are grouped by domain; background services (updates, notifications, telemetry, certificate checks) are marked. Time and volume include the session in progress. This consultation is recorded in the journal of web actions."))}</p>`;
}

// --- Boot ------------------------------------------------------------------------

(async () => {
  translatePage();
  try {
    const me = await api("GET", "/api/me");
    await showApp(me.username);
  } catch {
    showLogin();
  }
})();
