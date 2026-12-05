#!/bin/sh
# Installation smoke test inside a distribution container (CI matrix).
# Usage: sh tests/distro.sh /path/to/cursus
set -eux

BIN="$1"
chmod +x "$BIN"

# Cursus installs its own dependencies (what an existing server does on
# start-up after an update), on a bare container of each distribution.
"$BIN" install-deps
for c in wg ip keepalived; do command -v "$c"; done
command -v iptables || command -v nft
"$BIN" install-deps | grep -q "already installed"

# Then the installer: binary and service file, exactly like on a real server.
CURSUS_BINARY="$BIN" CURSUS_NO_START=1 sh ./install.sh
command -v keepalived

cursus --version
wg --version
ip -V

ST=/tmp/cursus-test/state.json
echo "distro-test-pass-1" | cursus --state "$ST" init --endpoint vpn.example.org --password-stdin
cursus --state "$ST" peer add alice
cursus --state "$ST" peer add bob --split 192.168.1.0/24,10.20.0.0/16 --dns ""
cursus --state "$ST" peer list
cursus --state "$ST" peer show bob | grep -q "AllowedIPs = 10.0.0.0/24, 192.168.1.0/24, 10.20.0.0/16"
cursus --state "$ST" peer add site --split 192.168.1.0/24 --routes 192.168.50.0/24 --keepalive 10 --description "Site B"
cursus --state "$ST" peer show site | grep -q "PersistentKeepalive = 10"
cursus --state "$ST" peer add laptop --exclude-private --keep-private 192.168.1.0/24
cursus --state "$ST" peer show laptop | grep -q "11.0.0.0/8"
cursus --state "$ST" peer remove alice
cursus --state "$ST" apply --dry-run
cursus --state "$ST" doctor

# Several web users
echo "second-user-pass-1" | cursus --state "$ST" user add bob --password-stdin
cursus --state "$ST" user list | grep -qx "bob	admin"
echo "operator-user-pass-1" | cursus --state "$ST" user add carol --password-stdin --operator wg0
cursus --state "$ST" user list | grep -qx "carol	operator	wg0"
if echo "operator-user-pass-1" | cursus --state "$ST" user add dave --password-stdin --operator wg9; then
  echo "an operator of an unknown interface must be refused"; exit 1
fi
cursus --state "$ST" user remove bob
cursus --state "$ST" user remove carol
if cursus --state "$ST" user remove admin; then echo "removing the last administrator must fail"; exit 1; fi

# Public IP detection (ifconfig.me, with fallbacks) used as the default endpoint.
echo "distro-test-pass-1" | cursus --state /tmp/cursus-auto/state.json init --endpoint auto --ipv6 --password-stdin
grep -Eq '"endpoint": "([0-9]{1,3}\.){3}[0-9]{1,3}"|"endpoint": "[0-9a-f:]+"' /tmp/cursus-auto/state.json
echo "distro OK"
cursus --state /tmp/cursus-auto/state.json apply --dry-run | grep -q "ip -6 address add fd"
echo "distro OK (with IPv6)"

# Several WireGuard interfaces
cursus --state "$ST" interface add wg1
cursus --state "$ST" interface list | grep -q "^wg1 *51821 *10.1.0.0/24"
cursus --state "$ST" peer add lab --interface wg1
cursus --state "$ST" peer show lab | grep -q "Endpoint = vpn.example.org:51821"
if cursus --state "$ST" interface remove wg1; then echo "removing a non-empty interface must fail"; exit 1; fi
cursus --state "$ST" peer remove lab
cursus --state "$ST" apply --dry-run | grep -q "ip link add dev wg1 type wireguard"
echo "distro OK (several interfaces)"
