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
    throw new ApiError(401, "Session expirée");
  }
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
    throw new ApiError(res.status, msg);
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
  if (!n) return "0 o";
  const u = ["o", "Ko", "Mo", "Go", "To"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), u.length - 1);
  return (n / 1024 ** i).toFixed(i ? 1 : 0) + " " + u[i];
}

function ago(ts) {
  if (!ts) return "jamais";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return `il y a ${s} s`;
  if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
  return `il y a ${Math.floor(s / 86400)} j`;
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copié dans le presse-papiers");
  } catch {
    toast("Copie impossible (contexte non sécurisé ?)", true);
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
  if (step === "code") $("#totp-form [name=code]").focus();
  else $("#login-form [name=password]").focus();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#login-error").textContent = "";
  setBusy(f, true);
  try {
    const username = f.username.value.trim();
    const r = await api("POST", "/api/login", { username, password: f.password.value });
    if (r.totp_required) {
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
      $("#login-error").textContent = "Session de connexion expirée : saisissez à nouveau votre mot de passe.";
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

const VIEWS = ["dashboard", "clients", "interfaces", "settings", "ha", "users", "account"];

function route() {
  const view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "dashboard";
  VIEWS.forEach((v) => $(`#view-${v}`).classList.toggle("hidden", v !== view));
  $$(".sidebar nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  const link = $(`.sidebar nav a[data-view="${view}"]`);
  $("#page-title").textContent = link ? link.textContent.trim() : view === "account" ? "Mon compte" : "Cursus";
  if (view === "settings") fillSettings();
  if (view === "users") loadUsers();
  if (view === "interfaces") renderIfaces();
  if (view === "ha") loadHa();
  refresh();
}

// --- Users ---------------------------------------------------------------------

async function loadUsers() {
  try {
    const users = await api("GET", "/api/users");
    $("#users-body").innerHTML = users
      .map((u) => {
        const n = esc(u.username);
        const actions = u.you
          ? `<span class="muted">Changez votre mot de passe dans « Compte »</span>`
          : `<button class="btn btn-ghost btn-sm" data-action="reset-user-totp" data-name="${n}">Réinitialiser la 2FA</button>
             <button class="btn btn-danger btn-sm" data-action="delete-user" data-name="${n}">Supprimer</button>`;
        return `<tr>
          <td><div class="client-name"><span class="dot on"></span>${n}${u.you ? ` <span class="badge full">vous</span>` : ""}</div></td>
          <td>${u.created_at ? ago(u.created_at) : "–"}</td>
          <td class="right">${actions}</td></tr>`;
      })
      .join("");
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  }
}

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
  $("#user-dialog").showModal();
  f.username.focus();
}

$("#user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#user-error").textContent = "";
  if (f.password.value !== f.confirm.value) {
    $("#user-error").textContent = "Les mots de passe ne correspondent pas.";
    return;
  }
  setBusy(f, true);
  try {
    const enrollment = await api("POST", "/api/users", {
      username: f.username.value.trim(),
      password: f.password.value,
      code: f.code.value.trim(),
    });
    $("#user-dialog").close();
    toast(`Utilisateur ${enrollment.username} créé`);
    showEnrollment(enrollment, `Nouvel utilisateur : ${enrollment.username}`);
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
    withCode("Supprimer cet utilisateur ?", `${name} ne pourra plus se connecter et ses sessions sont fermées immédiatement.`, "Supprimer",
      async (code) => {
        await api("DELETE", path, { code });
        toast(`${name} supprimé`);
        loadUsers();
      });
  } else if (action === "reset-user-totp") {
    withCode("Réinitialiser la double authentification ?", `L'ancien code de ${name} cessera de fonctionner. Un nouveau QR code sera affiché.`, "Réinitialiser",
      async (code) => {
        const enrollment = await api("POST", `${path}/totp`, { code });
        showEnrollment(enrollment, `Nouvelle 2FA : ${name}`);
      });
  }
}
window.addEventListener("hashchange", route);

async function refresh() {
  if ($("#app").classList.contains("hidden")) return;
  try {
    const [status, peers, update] = await Promise.all([
      api("GET", "/api/status"), api("GET", "/api/peers"), api("GET", "/api/update"),
    ]);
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
  if (ifs.length > 1) {
    const up = ifs.filter((i) => i.up).length;
    $("#st-iface").innerHTML = `${ifs.length} interfaces <span class="badge ${up === ifs.length ? "full" : "disabled"}">${up} active${up > 1 ? "s" : ""}</span>`;
  } else {
    $("#st-iface").innerHTML = `${esc(s.interface)} <span class="badge ${s.up ? "full" : "disabled"}">${s.up ? "actif" : "inactif"}</span>`;
  }
  $("#st-mode").textContent = s.nat ? "NAT" : "Routé";
  $("#st-endpoint").textContent = `${s.endpoint}:${s.listen_port}`;
  $("#st-cidr").textContent = s.vpn_cidr;
  $("#st-server-ip").textContent = s.ipv6 ? `${s.server_ip} · ${s.server_ip6}` : s.server_ip;
  $("#st-ipv6").textContent = s.ipv6 ? `${s.vpn_cidr6} (${s.nat6 ? "NAT66" : "routé"})` : "désactivé";
  $("#st-wan").textContent = s.wan_interface || "non détectée";
  $("#st-lan").textContent = s.lan_ip || "non détectée";
  $("#st-fw").textContent = s.firewall || (s.apply_enabled ? "–" : "non géré (mode démo)");
  $("#st-fwd").textContent = s.forwarding ? "activé" : "désactivé";
  $("#st-pubkey").textContent = s.public_key;

  const warnings = [...(s.warnings || [])];
  if (!s.apply_enabled) warnings.push("Mode démo : la configuration réseau n'est pas appliquée (--no-apply).");
  $("#replica-banner").classList.toggle("hidden", s.cluster_role !== "secondary");
  $("#st-warnings").innerHTML = warnings.map((w) => `<div class="callout warn">⚠ ${esc(w)}</div>`).join("");

  $("#routing-explain").innerHTML = s.nat
    ? `<p>Mode <strong>NAT</strong> : les clients sortent avec l'IP du serveur
         (<span class="mono">${esc(s.lan_ip || "?")}</span>). Vos règles de pare-feu ne peuvent pas distinguer les clients.</p>
       <p class="muted spaced">Désactivez le NAT dans les paramètres pour conserver l'IP de chaque client.</p>`
    : `<p>Mode <strong>routé</strong> : chaque client sort avec son IP VPN
         (<span class="mono">${esc(s.vpn_cidr)}</span>). Vos règles pfSense peuvent cibler chaque client.</p>
       <div class="callout">
         <div class="row"><span class="muted">Route${ifs.length > 1 ? "s" : ""} statique${ifs.length > 1 ? "s" : ""} à créer sur votre routeur</span>
           <button class="btn btn-ghost btn-xs" data-action="copy" data-copy="${esc(ifs.map((i) => i.route_hint).join("\n"))}">Copier</button></div>
         <code>${ifs.map((i) => esc(i.route_hint)).join("<br>")}</code>
       </div>
       <ol class="steps">
         <li>pfSense : <em>System › Routing › Gateways</em>, ajoutez une passerelle <span class="mono">${esc(s.lan_ip || "IP LAN du serveur")}</span>.</li>
         <li><em>System › Routing › Static Routes</em> : réseau <span class="mono">${esc(s.vpn_cidr)}</span> via cette passerelle.</li>
         <li>Pour l'accès Internet en tunnel complet, le NAT sortant automatique de pfSense couvre ce réseau.</li>
       </ol>`;
  if (s.ipv6) {
    $("#routing-explain").insertAdjacentHTML("beforeend", s.nat6
      ? `<p class="muted spaced">IPv6 : NAT66, les clients sortent avec l'IPv6 du serveur.</p>`
      : `<div class="callout">
           <div class="row"><span class="muted">IPv6 routé : route à créer sur votre routeur</span>
             <button class="btn btn-ghost btn-xs" data-action="copy" data-copy="${esc(s.route_hint6)}">Copier</button></div>
           <code>${esc(s.route_hint6)}</code>
         </div>`);
  }
}

// --- Clients -------------------------------------------------------------------

const dateFmt = (ts) => new Date(ts * 1000).toLocaleDateString("fr-FR");
const toDateInput = (ts) => {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};
// End of the chosen day, local time.
const fromDateInput = (v) => (v ? String(Math.floor(new Date(`${v}T23:59:59`).getTime() / 1000)) : "");

function renderClients() {
  const q = $("#client-search").value.trim().toLowerCase();
  const rows = ui.peers.filter((p) => !q || p.name.toLowerCase().includes(q) || p.ip.includes(q)
    || (p.description || "").toLowerCase().includes(q));
  $("#clients-empty").classList.toggle("hidden", ui.peers.length > 0);
  $("#clients-body").innerHTML = rows
    .map((p) => {
      const dot = !p.enabled || p.expired ? "off" : p.online ? "on" : "";
      let mode;
      if (p.mode === "full") {
        mode = `<span class="badge full">Complet</span>`;
        if (p.exclude_private) mode += `<span class="sub">sans réseaux locaux</span>`;
      } else {
        mode = `<span class="badge split">Partiel${p.restrict ? " · imposé" : ""}</span><span class="sub mono">${esc(p.split_networks.join(", "))}</span>`;
      }
      const badges = [];
      if (!p.enabled) badges.push(`<span class="badge disabled">désactivé</span>`);
      if (p.expired) badges.push(`<span class="badge disabled">expiré</span>`);
      else if (p.expires_at) badges.push(`<span class="badge">expire le ${dateFmt(p.expires_at)}</span>`);
      if (p.routed_networks.length) badges.push(`<span class="badge site" title="${esc(p.routed_networks.join(", "))}">site</span>`);
      if (!p.has_private_key) badges.push(`<span class="badge key">clé appareil</span>`);
      const n = esc(p.name);
      const sub = [p.description ? esc(p.description) : "", p.endpoint ? esc(p.endpoint) : "aucune connexion"]
        .filter(Boolean).join(" · ");
      return `<tr>
        <td><div class="client-name"><span class="dot ${dot}"></span><div>${n}<span class="badges">${badges.join("")}</span>
          <span class="sub">${sub}</span></div></div></td>
        <td class="mono">${(ui.status?.interfaces?.length || 1) > 1 ? `<span class="iface-tag">${esc(p.interface)}</span> ` : ""}${esc(p.ip)}${p.ip6 ? `<span class="sub mono">${esc(p.ip6)}</span>` : ""}${p.routed_networks.length ? `<span class="sub mono">+ ${esc(p.routed_networks.join(", "))}</span>` : ""}</td>
        <td>${mode}</td>
        <td>${ago(p.latest_handshake)}</td>
        <td><span class="sub">↓ ${bytes(p.rx_bytes)}</span><span class="sub">↑ ${bytes(p.tx_bytes)}</span></td>
        <td class="right">
          <button class="btn btn-ghost btn-sm" data-action="show-config" data-name="${n}">Config</button>
          <button class="btn btn-ghost btn-sm" data-action="edit-client" data-name="${n}">Modifier</button>
          <button class="btn btn-ghost btn-sm" data-action="toggle-client" data-name="${n}">${p.enabled ? "Désactiver" : "Activer"}</button>
          <button class="btn btn-ghost btn-sm" data-action="rotate-client" data-name="${n}">Clés</button>
          <button class="btn btn-danger btn-sm" data-action="delete-client" data-name="${n}">Révoquer</button>
        </td></tr>`;
    })
    .join("");
}
$("#client-search").addEventListener("input", renderClients);

function renderPresetChips(selected = []) {
  const presets = ui.clientSettings?.split_presets || [];
  $("#preset-chips").innerHTML = presets.length
    ? presets.map((n) => `<label class="chip"><input type="checkbox" value="${esc(n)}" ${selected.includes(n) ? "checked" : ""}><span>${esc(n)}</span></label>`).join("")
    : `<span class="muted">Aucun réseau prédéfini (voir Paramètres).</span>`;
}

/** Show the options that make sense for the selected tunnel mode. */
function updateSplitBox() {
  const f = $("#client-form");
  const split = f.mode.value === "split";
  const keepLocal = !split && f.exclude_private.checked;
  $("#split-box").classList.toggle("hidden", !split && !keepLocal);
  $("#split-label").textContent = split ? "Réseaux joints via le VPN" : "Réseaux privés à joindre quand même via le VPN";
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
  ui.editing = peer?.name || null;
  $("#client-error").textContent = "";
  $("#client-dialog-title").textContent = peer ? `Modifier ${peer.name}` : "Nouveau client";
  $("#client-submit").textContent = peer ? "Enregistrer" : "Créer";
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
    f.expires_at.value = toDateInput(peer.expires_at);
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
  f.keepalive.placeholder = `serveur : ${ui.clientSettings?.keepalive ?? 25}`;
  f.mtu.placeholder = `serveur : ${ui.clientSettings?.mtu ?? 1420}`;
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
    expires_at: fromDateInput(f.expires_at.value),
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
      await api("PATCH", `/api/peers/${encodeURIComponent(ui.editing)}`, body);
      $("#client-dialog").close();
      toast("Client mis à jour");
    } else {
      body.name = f.name.value.trim();
      body.interface = f.interface.value;
      const p = await api("POST", "/api/peers", body);
      $("#client-dialog").close();
      toast(`Client ${p.name} créé (${p.ip})`);
      showConfig(p.name);
    }
    refresh();
  } catch (err) {
    $("#client-error").textContent = err.message;
  } finally {
    setBusy(f, false);
  }
});

async function showConfig(name) {
  const base = `/api/peers/${encodeURIComponent(name)}`;
  const peer = ui.peers.find((p) => p.name === name);
  // A client created right now may not be in ui.peers yet: assume a server-side key.
  const hasKey = peer ? peer.has_private_key : true;
  $("#config-title").textContent = `Configuration de ${name}`;
  $("#config-qr-box").classList.toggle("hidden", !hasKey);
  $("#config-nokey").classList.toggle("hidden", hasKey);
  if (hasKey) $("#config-qr").src = `${base}/qr?t=${Date.now()}`;
  $("#config-download").href = `${base}/config`;
  $("#config-download").setAttribute("download", `${name}.conf`);
  $("#config-text").textContent = "Chargement…";
  $("#config-dialog").showModal();
  try {
    $("#config-text").textContent = await api("GET", `${base}/config`);
  } catch (err) {
    $("#config-text").textContent = err.message;
  }
}

function confirmDialog(title, text, okLabel = "Confirmer") {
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

async function peerAction(action, name) {
  const p = ui.peers.find((x) => x.name === name);
  const path = `/api/peers/${encodeURIComponent(name)}`;
  try {
    if (action === "toggle-client") {
      await api("PATCH", path, { enabled: !p.enabled });
      toast(p.enabled ? `${name} désactivé` : `${name} activé`);
    } else if (action === "rotate-client") {
      if (!(await confirmDialog("Régénérer les clés ?", `L'ancienne configuration de ${name} cessera de fonctionner immédiatement. Il faudra réimporter la nouvelle.`, "Régénérer"))) return;
      await api("POST", `${path}/rotate`);
      toast("Nouvelles clés générées");
      showConfig(name);
    } else if (action === "delete-client") {
      if (!(await confirmDialog("Révoquer ce client ?", `${name} perdra immédiatement l'accès au VPN et sa configuration sera supprimée.`, "Révoquer"))) return;
      await api("DELETE", path);
      toast(`${name} révoqué`);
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
    toast(portChanged || body.endpoint !== ui.status?.endpoint
      ? "Paramètres appliqués. Pensez à redistribuer les configurations clients."
      : "Paramètres appliqués");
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
    $("#password-error").textContent = "Les mots de passe ne correspondent pas.";
    return;
  }
  setBusy(f, true);
  try {
    await api("POST", "/api/account/password", { current: f.current.value, new: f.new.value, code: f.code.value.trim() });
    f.reset();
    toast("Mot de passe changé, reconnectez-vous.");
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
  $("#update-pill").textContent = `${v(u.latest)} disponible`;
  const dismissed = u.available && sessionStorage.getItem(dismissKey(u.latest));
  $("#update-banner").classList.toggle("hidden", !u.available || !!dismissed);
  $("#banner-version").textContent = v(u.latest);
  $("#banner-current").textContent = v(u.current);
  if (u.notes_url) $("#banner-notes").href = u.notes_url;
  $("#ver-current").textContent = v(u.current);
  const state = $("#ver-state");
  state.className = "badge " + (u.available ? "new" : u.latest ? "ok" : "");
  state.textContent = u.available ? `${v(u.latest)} disponible` : u.latest ? "à jour" : "non vérifiée";
  $("#ver-update").classList.toggle("hidden", !u.available);
  let detail;
  if (!u.checks_enabled) detail = "Vérification automatique désactivée (CURSUS_UPDATE_CHECK=0).";
  else if (u.error) detail = `Dernière vérification en échec : ${u.error}`;
  else if (u.checked_at) detail = `Dernière vérification ${ago(u.checked_at)}. Vérification automatique toutes les 6 h.`;
  else detail = "Première vérification en cours…";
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
    toast(ui.update.error ? `Vérification impossible : ${ui.update.error}` : ui.update.available
      ? `Nouvelle version v${ui.update.latest} disponible` : "Cursus est à jour", !!ui.update.error);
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
  $("#update-ask").classList.remove("hidden");
  $("#update-progress").classList.add("hidden");
  $("#update-dialog").showModal();
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

$("#update-go").addEventListener("click", async () => {
  const target = ui.update?.latest;
  $("#update-ask").classList.add("hidden");
  $("#update-progress").classList.remove("hidden");
  $("#update-step").textContent = "Téléchargement et vérification de la somme SHA-256…";
  clearInterval(ui.timer);
  try {
    const r = await api("POST", "/api/update");
    $("#update-step").textContent = `Version v${r.updated_to} installée. Redémarrage du service…`;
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
        $("#update-step").textContent = `Cursus v${h.version} est en ligne. Rechargement…`;
        await sleep(800);
        location.reload();
        return;
      }
    } catch { /* server restarting */ }
  }
  $("#update-step").textContent = "Le service ne répond pas encore. Vérifiez « systemctl status cursus » puis rechargez la page.";
});

// --- Metrics charts ------------------------------------------------------------
// Line charts in plain SVG: one measure per chart (no dual axis), 2px lines,
// 10% area wash, end dot with a surface ring, hairline grid, crosshair tooltip
// on pointer and keyboard, and a table view for every chart.

const RANGES = ["1h", "12h", "24h", "7d"];
ui.range = RANGES.includes(localStorage.getItem("cursus-range")) ? localStorage.getItem("cursus-range") : "1h";
ui.metrics = null;

const fmtPct = (v) => `${v.toLocaleString("fr-FR", { maximumFractionDigits: v < 10 ? 1 : 0 })} %`;
const fmtCount = (v) => v.toLocaleString("fr-FR", { maximumFractionDigits: 1 });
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
    series: [{ i: 3, label: "Connexions", cls: "s1" }],
    fmt: fmtCount,
    // Whole connections only: a multiple of 4 gives integer ticks.
    yMax: (_d, max) => Math.max(4, Math.ceil(max / 4) * 4),
    current: (p) => fmtCount(p.online),
  },
  cpu: {
    series: [{ i: 1, label: "Processeur", cls: "s1" }],
    fmt: fmtPct,
    yMax: () => 100,
    current: (p, d) => `${fmtPct(p.cpu)}${d.cpus ? ` · ${d.cpus} cœur${d.cpus > 1 ? "s" : ""}` : ""}`,
  },
  mem: {
    series: [{ i: 2, label: "Mémoire utilisée", cls: "s1" }],
    fmt: (v) => bytes(v),
    yMax: (d, max) => d.mem_total || niceMax(max),
    current: (p, d) => (d.mem_total ? `${bytes(p.mem)} / ${bytes(d.mem_total)}` : bytes(p.mem)),
  },
  traffic: {
    series: [
      { i: 4, label: "Reçu", cls: "s1" },
      { i: 5, label: "Envoyé", cls: "s2" },
    ],
    fmt: fmtRate,
    yMax: (_d, max) => niceBytes(max),
    current: (p) => `↓ ${fmtRate(p.rx)} · ↑ ${fmtRate(p.tx)}`,
  },
};

function timeTick(t) {
  const d = new Date(t * 1000);
  return ui.range === "7d"
    ? d.toLocaleDateString("fr-FR", { weekday: "short", day: "numeric" })
    : d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
}

function fullTime(t) {
  return new Date(t * 1000).toLocaleString("fr-FR", {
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
    el.innerHTML = `<div class="empty-msg">Pas encore de données (un point toutes les 10 s)</div>`;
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
    wrap.textContent = "Aucune donnée.";
    return;
  }
  // At most 60 rows, evenly spread, newest first.
  const stride = Math.max(1, Math.ceil(pts.length / 60));
  const rows = [];
  for (let k = pts.length - 1; k >= 0; k -= stride) rows.push(pts[k]);
  const head = `<tr><th>Heure</th>${cfg.series.map((s) => `<th>${esc(s.label)}</th>`).join("")}</tr>`;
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
  $$(".range-picker button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.range === ui.range)));
}

async function loadMetrics() {
  try {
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

$$(".range-picker button").forEach((b) =>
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
      const online = st ? `${st.peers_online} en ligne / ` : "";
      const del = ui.ifaces.length > 1
        ? `<button class="btn btn-danger btn-sm" data-action="delete-interface" data-name="${n}">Supprimer</button>`
        : `<span class="muted">dernière interface</span>`;
      return `<tr>
        <td><div class="client-name"><span class="dot ${dot}"></span><span class="mono">${n}</span>${i.ipv6 ? `<span class="badge">IPv6</span>` : ""}</div></td>
        <td class="mono">${i.listen_port}</td>
        <td class="mono">${esc(i.vpn_cidr)}</td>
        <td>${online}${i.peers}</td>
        <td><code class="mono truncate">${esc(i.public_key)}</code></td>
        <td class="right">${del}</td></tr>`;
    })
    .join("");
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
    toast(`Interface ${f.name.value.trim()} créée. Redirigez le port UDP ${f.listen_port.value} vers ce serveur.`);
    await refresh();
    renderIfaces();
  } catch (err) {
    $("#iface-error").textContent = err.message;
    f.code.value = "";
  } finally {
    setBusy(f, false);
  }
});

function deleteIface(name) {
  withCode(
    `Supprimer l'interface ${name} ?`,
    `L'interface, ses clés et ses règles de pare-feu sont supprimées. Elle doit être vide (aucun client).`,
    "Supprimer",
    async (code) => {
      await api("DELETE", `/api/interfaces/${encodeURIComponent(name)}`, { code });
      toast(`Interface ${name} supprimée`);
      if (ui.settingsIface === name) ui.settingsIface = null;
      await refresh();
      renderIfaces();
    },
  );
}

// --- Theme and account menu ----------------------------------------------------

function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function renderThemeToggle() {
  const next = currentTheme() === "light" ? "sombre" : "clair";
  $$("[data-action=toggle-theme]").forEach((btn) => {
    btn.setAttribute("aria-label", `Passer en mode ${next}`);
    btn.title = `Passer en mode ${next}`;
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
  if (!c.keepalived) alerts.push("keepalived n'est pas encore installé : Cursus l'installe automatiquement au démarrage et à l'activation de la haute disponibilité.");
  if (!c.configured) {
    $("#ha-alerts").innerHTML = "";

    if (alerts.length) toast(alerts[0], true);
    return;
  }
  const primary = c.role === "primary";
  $("#ha-role").innerHTML = primary
    ? `Primaire <span class="badge ok">référence</span>`
    : `Secondaire <span class="badge">lecture seule</span>`;
  $("#ha-vip").innerHTML = c.vip
    ? `${esc(c.vip)} <span class="badge ${c.holds_vip ? "ok" : ""}">${c.holds_vip ? "actif ici" : "sur l'autre"}</span>`
    : "aucune";
  $("#ha-sync").innerHTML = c.last_sync
    ? `${ago(c.last_sync)} <span class="badge ${c.last_error ? "disabled" : "ok"}">${c.last_error ? "erreur" : "ok"}</span>`
    : `jamais <span class="badge">${primary ? "en attente" : "attente du primaire"}</span>`;
  $("#ha-peer").textContent = c.peer_url + (c.peer_version ? ` · v${c.peer_version}` : "");
  if (c.last_error) alerts.push(`Dernière synchronisation en échec : ${c.last_error}`);
  if (!c.vip && primary) alerts.push("Aucune IP virtuelle : la configuration est synchronisée mais la bascule reste manuelle.");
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
      toast(mode === "primary" ? "Ce serveur est maintenant le primaire" : "Ce serveur a rejoint le primaire : la configuration arrive");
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
      toast("Synchronisation effectuée");
    } catch (err) {
      toast(err.message, true);
    }
    loadHa();
    return;
  }
  const texts = {
    "ha-promote": ["Promouvoir ce serveur en primaire ?", "À faire si le primaire est perdu. L'ancien primaire ne pourra plus écraser cette configuration ; il faudra le repasser en secondaire.", "Promouvoir", "POST", "/api/cluster/promote"],
    "ha-demote": ["Repasser ce serveur en secondaire ?", "Il deviendra lecture seule et recevra la configuration de l'autre serveur.", "Repasser en secondaire", "POST", "/api/cluster/demote"],
    "ha-off": ["Désactiver la haute disponibilité ?", "La synchronisation s'arrête et l'IP virtuelle est retirée de ce serveur (keepalived arrêté). La configuration VPN reste en place.", "Désactiver", "PUT", "/api/cluster"],
  };
  const [title, text, ok, method, path] = texts[action];
  withCode(title, text, ok, async (code) => {
    await api(method, path, method === "PUT" ? { mode: "off", code } : { code });
    toast("Fait");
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
    case "login-back": loginChallenge = null; showLoginStep("password"); break;
    case "forget-device":
      closeUserMenu();
      api("POST", "/api/login/forget-device")
        .then(() => toast("Cet appareil n'est plus de confiance : le code sera redemandé à la prochaine connexion"))
        .catch((err) => toast(err.message, true));
      break;
    case "ha-sync-now":
    case "ha-promote":
    case "ha-demote":
    case "ha-off": haAction(action); break;
    case "close-user-menu": closeUserMenu(); break;
    case "new-client": openClientDialog(null); break;
    case "new-user": openUserDialog(); break;
    case "new-interface": openIfaceDialog(); break;
    case "delete-interface": deleteIface(name); break;
    case "delete-user":
    case "reset-user-totp": userAction(action, name); break;
    case "edit-client": openClientDialog(ui.peers.find((p) => p.name === name)); break;
    case "show-config": showConfig(name); break;
    case "toggle-client":
    case "rotate-client":
    case "delete-client": peerAction(action, name); break;
    case "close-dialog": el.closest("dialog").close(); break;
    case "open-update": openUpdate(); break;
    case "dismiss-update": dismissUpdate(); break;
    case "check-update": checkUpdate(el); break;
    case "copy": copy(el.dataset.copy ?? $(`#${el.dataset.copyFrom}`).textContent); break;
  }
});

// --- Boot ------------------------------------------------------------------------

(async () => {
  try {
    const me = await api("GET", "/api/me");
    await showApp(me.username);
  } catch {
    showLogin();
  }
})();
