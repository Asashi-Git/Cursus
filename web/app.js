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
  $("#login-form [name=username]").focus();
}

async function showApp(username) {
  $("#login").classList.add("hidden");
  $("#app").classList.remove("hidden");
  $("#whoami").textContent = username;
  await loadSettings();
  route();
  clearInterval(ui.timer);
  ui.timer = setInterval(refresh, 5000);
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  $("#login-error").textContent = "";
  setBusy(f, true);
  try {
    const r = await api("POST", "/api/login", {
      username: f.username.value.trim(),
      password: f.password.value,
      code: f.code.value.trim(),
    });
    f.reset();
    await showApp(r.username);
  } catch (err) {
    $("#login-error").textContent = err.message;
    f.code.value = "";
    f.code.focus();
  } finally {
    setBusy(f, false);
  }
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

const VIEWS = ["dashboard", "clients", "settings", "users", "account"];

function route() {
  const view = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "dashboard";
  VIEWS.forEach((v) => $(`#view-${v}`).classList.toggle("hidden", v !== view));
  $$(".sidebar nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
  if (view === "settings") fillSettings();
  if (view === "users") loadUsers();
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
  } catch (err) {
    if (err.status !== 401) toast(err.message, true);
  }
}

// --- Dashboard -----------------------------------------------------------------

function renderDashboard() {
  const s = ui.status;
  if (!s) return;
  $("#st-online").textContent = `${s.peers_online} / ${s.peers_total}`;
  $("#st-iface").innerHTML = `${esc(s.interface)} <span class="badge ${s.up ? "full" : "disabled"}">${s.up ? "actif" : "inactif"}</span>`;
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
  $("#st-warnings").innerHTML = warnings.map((w) => `<div class="callout warn">⚠ ${esc(w)}</div>`).join("");

  $("#routing-explain").innerHTML = s.nat
    ? `<p>Mode <strong>NAT</strong> : les clients sortent avec l'IP du serveur
         (<span class="mono">${esc(s.lan_ip || "?")}</span>). Vos règles de pare-feu ne peuvent pas distinguer les clients.</p>
       <p class="muted spaced">Désactivez le NAT dans les paramètres pour conserver l'IP de chaque client.</p>`
    : `<p>Mode <strong>routé</strong> : chaque client sort avec son IP VPN
         (<span class="mono">${esc(s.vpn_cidr)}</span>). Vos règles pfSense peuvent cibler chaque client.</p>
       <div class="callout">
         <div class="row"><span class="muted">Route statique à créer sur votre routeur</span>
           <button class="btn btn-ghost btn-xs" data-action="copy" data-copy="${esc(s.route_hint)}">Copier</button></div>
         <code>${esc(s.route_hint)}</code>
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
        <td class="mono">${esc(p.ip)}${p.ip6 ? `<span class="sub mono">${esc(p.ip6)}</span>` : ""}${p.routed_networks.length ? `<span class="sub mono">+ ${esc(p.routed_networks.join(", "))}</span>` : ""}</td>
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
  const presets = ui.settings?.split_presets || [];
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

function openClientDialog(peer) {
  const f = $("#client-form");
  f.reset();
  ui.editing = peer?.name || null;
  $("#client-error").textContent = "";
  $("#client-dialog-title").textContent = peer ? `Modifier ${peer.name}` : "Nouveau client";
  $("#client-submit").textContent = peer ? "Enregistrer" : "Créer";
  f.name.disabled = !!peer;
  $$(".edit-only", f).forEach((el) => el.classList.toggle("hidden", !peer));
  const presets = ui.settings?.split_presets || [];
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
    adv.open = !!(peer.description || peer.expires_at || peer.routed_networks.length || !peer.has_private_key
      || peer.keepalive != null || peer.mtu != null || peer.endpoint_override);
  } else {
    f.dns.value = ui.settings?.default_dns || "";
    renderPresetChips(presets.slice(0, 1));
    adv.open = false;
  }
  f.keepalive.placeholder = `serveur : ${ui.settings?.keepalive ?? 25}`;
  f.mtu.placeholder = `serveur : ${ui.settings?.mtu ?? 1420}`;
  f.endpoint.placeholder = ui.settings?.endpoint || "";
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

async function loadSettings() {
  ui.settings = await api("GET", "/api/settings");
}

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
  };
  const portChanged = ui.settings && body.listen_port !== ui.settings.listen_port;
  setBusy(f, true);
  try {
    ui.settings = await api("PUT", "/api/settings", body);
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
  $("#update-pill").textContent = `↑ ${v(u.latest)} disponible`;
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

// --- Global actions (event delegation, CSP-friendly) ------------------------------

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el) return;
  const { action, name } = el.dataset;
  switch (action) {
    case "logout": logout(); break;
    case "new-client": openClientDialog(null); break;
    case "new-user": openUserDialog(); break;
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
