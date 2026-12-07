# Cursus
Like Rome's cursus publicus, a network of relay stations open only to those holding an imperial pass, Cursus links your servers through tunnels reserved for authorized peers.

[![CI](https://github.com/Asashi-Git/Cursus/actions/workflows/ci.yml/badge.svg)](https://github.com/Asashi-Git/Cursus/actions/workflows/ci.yml)

Cursus manages a WireGuard server. It is a single static binary that sets up the host (interfaces,
forwarding, firewall rules) and serves a web interface to manage clients. Signing in to the web
interface takes a password and a TOTP code.

## Features

Clients
- Create, edit, disable and revoke clients; download the `.conf` or scan a QR code; regenerate keys.
- Client names (`first.last` works) are unique per interface: the same person can have a client on
  several interfaces. Their configuration files are then named `first.last-wg1.conf` so that both
  tunnels can sit on one device. In the API and on the command line, `?interface=` or
  `--interface` picks the client when its name exists on several interfaces.
- Full or split tunnel per client, with preset networks. A full tunnel can leave the private
  networks of the client (printer, home router) outside the tunnel.
- Split tunnel can be enforced by the server firewall, whatever the client configuration says.
- Networks behind a client (site to site): the route and `AllowedIPs` are handled for you.
- The key pair can be generated on the device: the private key then never reaches the server.
- Per-client IP, keepalive, MTU, endpoint, description, expiry date and time, DNS servers and search
  domains. An expired client is cut within 30 seconds.
- wg-quick options of the client: listen port, `Table`, `FwMark`, `PreUp`/`PostUp`/`PreDown`/`PostDown`.

Server
- Several WireGuard interfaces (wg0, wg1...), each with its own keys, UDP port, VPN network,
  settings, firewall rules and clients. An interface can be stopped from the web interface (its
  clients are kept) and started again, or renamed.
- Routed mode by default: client traffic leaves the server with the client's VPN IP (`10.0.0.x`),
  so rules on your firewall (pfSense or other) can target each client. NAT is available as an option.
- Optional IPv6 inside the tunnel: random ULA prefix, each client gets the IPv6 address matching its
  IPv4 (`10.0.0.5` → `fd…::5`), NAT66 or routed. Without IPv6, a full tunnel blocks the client's
  IPv6 to prevent leaks.
- Client isolation, and optional connections from the LAN to the clients.
- Export an interface with its keys, settings and clients to a file encrypted with a passphrase
  (Argon2id, ChaCha20-Poly1305), and import it on another Cursus server. Clients keep working once
  the endpoint points to the new server. Both operations ask for the 2FA code.
- High availability between two servers (see below).
- Charts of active connections, CPU, memory and VPN throughput over 1 h, 12 h, 24 h, 7 days,
  1 month or 3 months.
- Self-update from the web interface: the binary comes from the GitHub releases and its SHA-256
  checksum is checked before it replaces the running one.

Web interface
- English or French, light or dark theme.
- The dashboard shows the host name of the server answering and, in high availability, its role
  and whether it holds the virtual IP.
- Several user accounts, each with its own password and TOTP secret. An administrator can do
  everything; an operator only sees and manages the clients of the interfaces given to it (create,
  edit, download the configuration, revoke). Networks behind a client (site to site) change the
  routes of the server and stay reserved to administrators. Administrators change roles from the
  Users page. In high availability, update the secondary to 0.16 or later before creating an
  operator: an older secondary refuses the configuration rather than treat operators as
  administrators.
- New users can get a temporary password, replaced by their own at the first sign-in, and set up
  their 2FA themselves at that first sign-in (the QR code is then never shown to the administrator).
- Logs page for administrators, with filters (dates, user or client, interface, action, free
  text) and CSV export (see below).
- Sign-in in two steps (password, then code). The code can be skipped on a trusted device for
  1, 3, 6 or 24 hours; changing the password or the 2FA revokes trusted devices.
- Argon2id password hashes, TOTP replay protection, lockout after 5 failures, short sessions,
  `HttpOnly`/`SameSite=Strict` cookies, CSRF protection, strict CSP, HTTPS by default.

Runs on any Linux distribution: static musl binaries for x86_64 and aarch64, which only need `ip`,
`wg` and `iptables` or `nftables`. CI installs it on Debian, Ubuntu, Fedora, Rocky Linux, Arch,
Alpine and openSUSE at every commit.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/Asashi-Git/Cursus/main/install.sh | sudo sh
sudo cursus init          # public endpoint, admin account, TOTP QR code to scan
sudo systemctl enable --now cursus     # Alpine: rc-update add cursus && rc-service cursus start
```

Then open `http://<server>`: port 80 redirects to the HTTPS interface on port 443. The certificate
is self-signed and created on first start; use your own with `--tls-cert`/`--tls-key`. Port 8443
stays open for older bookmarks. Change the ports with `--listen` and `--redirect-http`
(or `CURSUS_LISTEN`, `CURSUS_REDIRECT_HTTP`).

Open the WireGuard UDP port (51820 by default) on your firewall and forward it to the server.

## Keeping client IPs: the static route

In routed mode (the default), replies to clients have to come back to the Cursus server. Add a
static route on your router; the dashboard shows it:

```
10.0.0.0/24  via  <LAN IP of the Cursus server>
```

On pfSense: *System › Routing › Gateways* (add the LAN IP of the server as a gateway), then
*System › Routing › Static Routes* (network `10.0.0.0/24` through that gateway). The automatic
outbound NAT of pfSense covers this network for Internet access in full tunnel.

Cursus turns on IPv4 forwarding and adds its own rules per interface (chains
`CURSUS-IN/FWD/NAT-wg0` with iptables, or table `inet cursus_wg0` with nftables). Clients are never
masqueraded unless you turn NAT on.

## Moving an interface to another server

1. On the old server, page **Interfaces**: *Export* on the interface, choose a passphrase
   (12 characters or more) and enter your 2FA code. The browser downloads `cursus-wg0-<date>.json`.
2. On the new server: *Import*, pick the file, enter the passphrase and your 2FA code. The name,
   UDP port and endpoint can be changed during the import.
3. Point the endpoint of the clients (DNS name or port forward) to the new server. Clients keep
   their keys and IPs; if you changed the port or the endpoint, send them their new configuration.

The import refuses an interface whose name, port, VPN network, server key or client keys are
already used on the target server, and checks every field as if it had been typed in the interface.

## High availability (two servers)

Two Cursus servers share the same configuration and a virtual IP (VRRP, keepalived):

1. Install both servers (`curl -fsSL …/install.sh | sudo sh`: keepalived is included, and Cursus
   installs whatever is missing on an existing server), then run `sudo cursus init`.
2. On the first server, page **High availability**: *Enable as primary* with the address of the
   second one (`https://IP`) and a free LAN IP as virtual IP. Copy the secret it shows.
3. On the second server: *Join as secondary* with that secret. It receives the interfaces (same
   keys), the clients and the users, and becomes read-only.
4. On the router, send everything to the virtual IP (see below for pfSense).

The virtual IP is an extra address on the existing network card of the servers: virtual machines
need no additional interface. Both servers must be on the same LAN and the virtual IP must be free
(outside the DHCP range).

The secondary replaces its own interfaces, clients and users with those of the primary. If it
already serves clients, move its interfaces to the primary first (see the previous section).

The primary pushes its state after every change and every 30 s, encrypted and authenticated
(ChaCha20-Poly1305 with a key derived from the shared secret, replay protection). keepalived moves
the virtual IP within seconds if the primary goes down or loses a WireGuard interface. If the
primary is lost for good, use *Promote to primary* on the secondary: the old primary can no longer
overwrite the configuration until it is turned back into a secondary. Both servers must reach each
other over HTTPS, exchange VRRP (IP protocol 112) and keep their clocks in sync (NTP).

Updating from the web interface of the primary (or of the virtual IP) updates both servers: the
primary sends the secondary an update order sealed with the shared secret, waits until the
secondary runs the new version, then updates itself. If the secondary cannot be reached, only the
primary is updated and the web interface says so. If the secondary fails to update, the primary is
left as it is. `cursus update` on the command line only updates the server it runs on.

### Router setup (pfSense)

Do **not** create the virtual IP in pfSense (*Firewall › Virtual IPs*): pfSense would answer for it
and failover would stop working. keepalived on the Cursus servers holds it; pfSense only sends
traffic to it. In this example the servers are `192.168.60.120` and `192.168.60.121`, the virtual
IP is `192.168.60.119`, and the VPN networks are `10.0.0.0/24` (wg0) and `10.1.0.0/24` (wg1):

- *Firewall › NAT › Port Forward*: the *Redirect target IP* of every WireGuard UDP port (51820,
  and the port of each other interface) is `192.168.60.119`. pfSense updates the linked firewall
  rule.
- *System › Routing › Gateways*: add a gateway `192.168.60.119` on the interface of the servers.
  Turn gateway monitoring off, or make it monitor `192.168.60.119`.
- *System › Routing › Static Routes*: `10.0.0.0/24` and `10.1.0.0/24` go through that gateway, not
  through the address of one of the servers.

If a port forward or a route still points to one server, the clients lose the VPN as soon as that
server goes down. With everything pointing to the virtual IP, the secondary takes it within a few
seconds and the clients reconnect on their own (WireGuard retries the handshake every 5 seconds).

To check a failover, turn the primary off, then on the secondary:
`ip -4 addr show | grep 192.168.60.119` shows the virtual IP and `wg show` shows recent
handshakes. In pfSense, *Diagnostics › ARP Table* maps the virtual IP to the MAC address of the
secondary.

## Logs

The **Logs** page (administrators only) has two journals, stored as one file per day in
`/var/lib/cursus/logs/` (mode 600).

**Web actions** are always recorded and kept 12 months: sign-ins (failed ones too), changes to
clients, interfaces, settings, users and high availability, updates, configuration downloads. Each
line has the time, the account, its IP address, the target and the result. Passwords, codes and
keys are never written.

Beside the journal tabs, a box shows the free space of the disk that holds `/var/lib/cursus` (its
tooltip gives the size of each journal). When less than 5 GB is left, administrators get a
warning when they sign in: a full disk stops Cursus from saving its configuration and its journals.

**VPN clients** is off by default. An administrator turns it on in *Settings › VPN client
journal* with their 2FA code, and chooses how long to keep it (6 months by default, 1 to 12).
It records:

- sessions: connection, disconnection (duration, volume), change of public IP;
- each connection a client opens: destination, port, protocol;
- DNS queries in clear (UDP port 53) that cross the server, with the name asked: whatever the
  resolver of the client, as long as the query goes through the tunnel;
- the name of HTTPS sites, read from the start of each TLS connection;
- the bytes exchanged with each destination, per minute, named from the DNS answers the client
  received and from the HTTPS site names (a destination without a known name keeps its address).

The firewall copies these packets to Cursus (NFLOG, group 4718); they are only read, never
changed. The bytes come from the counters the kernel keeps for each connection: Cursus turns them
on (`net.netfilter.nf_conntrack_acct = 1`) and reads them over netlink, without copying more
packets. The same event within one minute is written once with a count. Encrypted DNS (DNS over
HTTPS or TLS) hides names, and the content or address of pages stays out of reach. In high
availability the setting follows the primary; each server keeps the journal of the traffic it
carried.

While this journal is on, clicking a client in the **Clients** page (administrators) shows its
activity over 24 hours, 7 or 30 days: the top 10 sites visited, the services used (HTTPS, DNS,
RDP, SSH...), the top 10 destinations, the public IPs it connected from, its sessions (count, time
connected, volume, the session in progress included) and the connections opened per day. Each
consultation is recorded in the web actions.

The sites (grouped by domain) can be ranked three ways:

- **Active time**: the minutes with at least 32 KB exchanged with the site. Keep-alives, push
  notifications and telemetry stay below, so this is the closest to what the user really used.
- **Volume**: the bytes exchanged.
- **Requests**: DNS queries and HTTPS connections. A background service asks often and ranks high
  here even when it does little.

Background services (system updates, push notifications, telemetry, certificate checks, for
Apple, Microsoft, Google, Firefox and common monitoring services) are marked and hidden by default;
they stay apart from the rest of their domain, so the updates of apple.com are not counted as a
visit to apple.com.

This journal holds personal data. Before turning it on, inform the users of the VPN, record the
purpose (network security) and the retention time in your record of processing activities and, in a
company, consult the staff representatives. The CNIL recommends 6 months to 1 year for such
journals. Each consultation of the VPN journal is itself recorded in the web actions.

## Command line

| Command | Purpose |
|---|---|
| `cursus init` | Create the server keys, the settings and the admin account (password + TOTP) |
| `cursus serve` | Configure the network and start the web interface |
| `cursus apply [--dry-run]` | Apply the network configuration (or print the commands) |
| `cursus down` | Remove the Cursus interfaces and rules |
| `cursus doctor` | Check that the host can run Cursus |
| `cursus install-deps` | Install the missing packages (WireGuard tools, firewall, keepalived) |
| `cursus peer list/add/show/remove` | Manage clients without the web interface |
| `cursus user list/add/remove` | Manage web interface accounts (`add --operator wg0,wg1` for an operator) |
| `cursus interface list/add/remove/stop/start` | Manage WireGuard interfaces (wg0, wg1...) |
| `cursus cluster status/check` | High availability status; `check` is the keepalived health check |
| `cursus update` | Install the latest release |
| `cursus reset-admin [--username X]` | New password and TOTP secret (lost phone) |

The state (settings, clients, keys) is stored in `/var/lib/cursus/state.json` with mode 600.

## Development

```sh
cargo test
cargo run -- --state ./dev/state.json init --endpoint vpn.example.org
cargo run -- --state ./dev/state.json serve --no-apply --insecure-http --listen 127.0.0.1:8080
```

`--no-apply` runs the web interface without touching the network.

The interface text is written in English in `web/index.html` and `web/app.js`; the French
translation is in `web/i18n.js`.

GitHub Actions runs on every push: formatting, clippy, unit tests, static builds for x86_64 and
aarch64, an end-to-end test with a real WireGuard tunnel in network namespaces (the LAN host must see
the client's VPN IP, then the server IP in NAT mode, and revocation must cut access), and the
install on 7 distributions. A `v*` tag publishes a release.
