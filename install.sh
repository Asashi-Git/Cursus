#!/bin/sh
# Cursus installer: works on Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE,
# Alpine and Void. POSIX sh on purpose (Alpine has no bash by default).
#
#   curl -fsSL https://raw.githubusercontent.com/Asashi-Git/Cursus/main/install.sh | sudo sh
#
# Options (environment):
#   CURSUS_BINARY=/path/to/cursus   install this binary instead of downloading
#   CURSUS_VERSION=v0.1.0           release to download (default: latest)
#   CURSUS_NO_START=1               do not enable/start the service
set -eu

REPO="Asashi-Git/Cursus"
PREFIX="/usr/local/bin"

log() { printf '\033[1;35m[cursus]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[cursus] %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run as root (sudo)"

for arg in "$@"; do
  case "$arg" in
    --no-start) CURSUS_NO_START=1 ;;
    *) die "unknown option: $arg" ;;
  esac
done

# --- Dependencies ---------------------------------------------------------------
# wireguard-tools (wg), iproute2 (ip) and a firewall tool (iptables or nftables).
have() { command -v "$1" >/dev/null 2>&1; }

extra=""
if ! have iptables && ! have nft; then extra="nftables"; fi
have curl || extra="$extra curl"
have keepalived || extra="$extra keepalived"   # high availability (virtual IP)

if have apt-get; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # shellcheck disable=SC2086
  apt-get install -y -qq --no-install-recommends wireguard-tools iproute2 ca-certificates $extra
elif have dnf; then
  # shellcheck disable=SC2086
  dnf install -y -q wireguard-tools iproute ca-certificates $extra
elif have yum; then
  # shellcheck disable=SC2086
  yum install -y -q wireguard-tools iproute ca-certificates $extra
elif have pacman; then
  # shellcheck disable=SC2086
  pacman -Syu --needed --noconfirm wireguard-tools iproute2 ca-certificates $extra
elif have zypper; then
  # shellcheck disable=SC2086
  zypper --non-interactive install --no-recommends wireguard-tools iproute2 ca-certificates $extra
elif have apk; then
  # shellcheck disable=SC2086
  apk add --no-cache wireguard-tools-wg iproute2 ca-certificates $extra
elif have xbps-install; then
  # shellcheck disable=SC2086
  xbps-install -Sy wireguard-tools iproute2 ca-certificates $extra
else
  log "unknown package manager: install wireguard-tools, iproute2 and nftables yourself"
fi
have wg || die "'wg' not found after installation"
have ip || die "'ip' not found after installation"

# --- Binary -------------------------------------------------------------------------
if [ -n "${CURSUS_BINARY:-}" ]; then
  [ -f "$CURSUS_BINARY" ] || die "CURSUS_BINARY=$CURSUS_BINARY does not exist"
  install -m 0755 "$CURSUS_BINARY" "$PREFIX/cursus"
else
  case "$(uname -m)" in
    x86_64 | amd64) arch="x86_64" ;;
    aarch64 | arm64) arch="aarch64" ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac
  version="${CURSUS_VERSION:-latest}"
  if [ "$version" = "latest" ]; then
    url="https://github.com/$REPO/releases/latest/download/cursus-$arch-linux"
  else
    url="https://github.com/$REPO/releases/download/$version/cursus-$arch-linux"
  fi
  log "downloading $url"
  tmp="$(mktemp)"
  curl -fsSL "$url" -o "$tmp" || die "download failed"
  curl -fsSL "$url.sha256" -o "$tmp.sha256" || die "checksum download failed"
  expected="$(cut -d' ' -f1 "$tmp.sha256")"
  actual="$(sha256sum "$tmp" | cut -d' ' -f1)"
  [ "$expected" = "$actual" ] || die "checksum mismatch"
  install -m 0755 "$tmp" "$PREFIX/cursus"
  rm -f "$tmp" "$tmp.sha256"
fi
log "installed $("$PREFIX/cursus" --version)"

install -d -m 0700 /var/lib/cursus
install -d -m 0755 /etc/keepalived
# keepalived only runs once high availability is enabled from the web interface.
if [ ! -f /etc/keepalived/keepalived.conf ] && have systemctl; then systemctl disable --now keepalived >/dev/null 2>&1 || true; fi

# --- Service ------------------------------------------------------------------------
if [ -d /run/systemd/system ] || have systemctl; then
  cat >/etc/systemd/system/cursus.service <<'EOF'
[Unit]
Description=Cursus WireGuard manager
Documentation=https://github.com/Asashi-Git/Cursus
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=CURSUS_STATE=/var/lib/cursus/state.json
ExecStart=/usr/local/bin/cursus serve
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=full
# /usr/local/bin stays writable so the web interface can install updates
ReadWritePaths=/etc/sysctl.d /var/lib/cursus /usr/local/bin -/etc/keepalived
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
  service="systemd"
elif have openrc-run || have rc-update; then
  cat >/etc/init.d/cursus <<'EOF'
#!/sbin/openrc-run
name="cursus"
description="Cursus WireGuard manager"
command="/usr/local/bin/cursus"
command_args="serve"
command_background=true
pidfile="/run/cursus.pid"
output_log="/var/log/cursus.log"
error_log="/var/log/cursus.log"
export CURSUS_STATE=/var/lib/cursus/state.json

depend() {
  need net
  after firewall
}
EOF
  chmod 0755 /etc/init.d/cursus
  service="openrc"
else
  service="none"
fi
log "service manager: $service"

if [ ! -f /var/lib/cursus/state.json ]; then
  log "next step: sudo cursus init   (creates the admin account with 2FA)"
fi
if [ "${CURSUS_NO_START:-0}" = "1" ]; then
  log "service not started (CURSUS_NO_START)"
elif [ -f /var/lib/cursus/state.json ]; then
  case "$service" in
    systemd) systemctl daemon-reload && systemctl enable --now cursus && systemctl restart cursus ;;
    openrc) rc-update add cursus default && rc-service cursus restart ;;
  esac
  log "web interface: http://<this-server> (redirects to https://<this-server>)"
else
  case "$service" in
    systemd) systemctl daemon-reload; log "then: sudo systemctl enable --now cursus" ;;
    openrc) log "then: sudo rc-update add cursus default && sudo rc-service cursus start" ;;
  esac
fi
