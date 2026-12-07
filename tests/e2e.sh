#!/usr/bin/env bash
# End-to-end test, run as root on a Linux host with WireGuard support (CI).
#
# Topology built with network namespaces:
#
#   [client ns] wgc 10.0.0.x ── veth 172.30.0.0/24 ("internet") ──┐
#                                                                  │
#                                            [host] cursus + wg0 10.0.0.1
#                                                                  │
#   [lan ns] 192.168.100.2 ── veth 192.168.100.0/24 ("LAN") ───────┘
#            route 10.0.0.0/24 via 192.168.100.1  (the "pfSense static route")
#
# Checks: 2FA login, client creation over the API, real tunnel traffic, the
# LAN host sees the client's VPN IP (routed mode) then the server IP (NAT
# mode), and revocation cuts the client off.
set -euo pipefail

BIN="$(realpath "$1")"
WORK="$(mktemp -d)"
STATE="$WORK/state.json"
API="https://127.0.0.1:8443"
PASS="e2e-password-1234"
SRV_PID=""; HTTP_PID=""; REL_PID=""; HTTP6_PID=""; N2_PID=""

step() { printf '\n\033[1;35m==> %s\033[0m\n' "$*"; }
fail() { E2E_FAILED=1; printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2; exit 1; }

cleanup() {
  set +e
  [ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null
  [ -n "$REL_PID" ] && kill "$REL_PID" 2>/dev/null
  [ -n "$HTTP6_PID" ] && kill "$HTTP6_PID" 2>/dev/null
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  "$BIN" --state "$STATE" down >/dev/null 2>&1
  [ -n "$N2_PID" ] && kill "$N2_PID" 2>/dev/null
  ip netns del client 2>/dev/null; ip netns del lan 2>/dev/null; ip netns del node2 2>/dev/null
  ip link del veth-n2 2>/dev/null
  ip link del veth-lan 2>/dev/null; ip link del veth-inet 2>/dev/null
  if [ "${KEEP_LOGS:-0}" = 1 ] || [ "${E2E_FAILED:-0}" = 1 ]; then
    echo "--- server log"; cat "$WORK/serve.log" 2>/dev/null
  fi
}
trap 'E2E_FAILED=1' ERR
trap cleanup EXIT

step "Network namespaces"
ip netns add lan
ip netns add client
ip link add veth-lan type veth peer name eth0 netns lan
ip addr add 192.168.100.1/24 dev veth-lan && ip link set veth-lan up
ip -n lan addr add 192.168.100.2/24 dev eth0
ip -n lan link set eth0 up && ip -n lan link set lo up
ip -n lan route add 10.0.0.0/24 via 192.168.100.1
ip link add veth-inet type veth peer name eth0 netns client
ip addr add 172.30.0.1/24 dev veth-inet && ip link set veth-inet up
ip -n client addr add 172.30.0.2/24 dev eth0
ip -n client link set eth0 up && ip -n client link set lo up

step "cursus init"
echo "$PASS" | "$BIN" --state "$STATE" init --endpoint 172.30.0.1 --password-stdin >"$WORK/init.log"
SECRET="$(grep '^TOTP_SECRET=' "$WORK/init.log" | cut -d= -f2)"
[ -n "$SECRET" ] || fail "no TOTP secret printed"
stat -c '%a' "$STATE" | grep -qx 600 || fail "state file is not mode 600"

step "cursus serve"
"$BIN" --state "$STATE" serve --listen 127.0.0.1:8443 --redirect-http 127.0.0.1:8080 >"$WORK/serve.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do curl -skf "$API/api/health" >/dev/null && break; sleep 0.2; done
curl -skf "$API/api/health" | grep -q '"ok":true' || fail "server did not start"
ip link show wg0 >/dev/null || fail "wg0 not created"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "ip_forward not enabled"
iptables -S FORWARD | grep -q -- '-j CURSUS-FWD-wg0' || fail "FORWARD jump missing"

step "HTTP port redirects to HTTPS"
loc="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' 'http://127.0.0.1:8080/clients?x=1')"
[ "$loc" = "308 https://127.0.0.1:8443/clients?x=1" ] || fail "bad redirect: $loc"
health="$(curl -skLf http://127.0.0.1:8080/api/health)"
grep -q '"ok":true' <<<"$health" || fail "redirect not followable"

C=(curl -sk -b "$WORK/jar" -c "$WORK/jar" -H 'X-Cursus: 1' -H 'Content-Type: application/json')

step "Login: wrong code refused, 2FA login accepted"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d "{\"username\":\"admin\",\"password\":\"$PASS\",\"code\":\"000000\"}" "$API/api/login")
[ "$code" = 401 ] || fail "wrong TOTP accepted ($code)"
code=$(curl -sk -o /dev/null -w '%{http_code}' "$API/api/peers")
[ "$code" = 401 ] || fail "API reachable without session ($code)"
"${C[@]}" -f -d "{\"username\":\"admin\",\"password\":\"$PASS\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/login" >/dev/null \
  || fail "valid login refused"

step "Two-step login: password, then 2FA, then a trusted device"
T=(curl -sk -b "$WORK/tjar" -c "$WORK/tjar" -H 'X-Cursus: 1' -H 'Content-Type: application/json')
r="$("${T[@]}" -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$API/api/login")"
grep -q '"totp_required":true' <<<"$r" || fail "password alone opened a session: $r"
CH="$(sed -n 's/.*"challenge":"\([^"]*\)".*/\1/p' <<<"$r")"
code=$("${T[@]}" -o /dev/null -w '%{http_code}' "$API/api/peers")
[ "$code" = 401 ] || fail "session opened before the 2FA step ($code)"
# The code used for the first login cannot be replayed: wait for the next one.
sleep $((31 - $(date +%s) % 30))
"${T[@]}" -f -d "{\"challenge\":\"$CH\",\"code\":\"$(oathtool --totp -b "$SECRET")\",\"remember_hours\":1}" \
  "$API/api/login/totp" >/dev/null || fail "2FA step refused"
grep -q cursus_trust "$WORK/tjar" || fail "no trusted-device cookie"
"${T[@]}" -f -X POST "$API/api/logout" -o /dev/null
r="$("${T[@]}" -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$API/api/login")"
grep -q '"username":"admin"' <<<"$r" || fail "trusted device still asked for the code: $r"
r="$("${T[@]}" -d '{"username":"admin","password":"wrong-password-1"}' "$API/api/login")"
grep -q 'invalid username or password' <<<"$r" || fail "trusted device skipped the password: $r"
"${T[@]}" -f -X POST "$API/api/login/forget-device" -o /dev/null
r="$("${T[@]}" -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" "$API/api/login")"
grep -q '"totp_required":true' <<<"$r" || fail "forgotten device still trusted: $r"

step "Metrics: first sample and validation"
"${C[@]}" -f "$API/api/metrics?range=1h" >"$WORK/m1.json" || fail "metrics endpoint failed"
grep -q '"points":\[\[' "$WORK/m1.json" || fail "no metrics sample: $(cat "$WORK/m1.json")"
grep -Eq '"mem_total":[1-9]' "$WORK/m1.json" || fail "memory total not read from /proc/meminfo"
grep -Eq '"cpus":[1-9]' "$WORK/m1.json" || fail "CPU count missing"
[ -f "$(dirname "$STATE")/metrics.json" ] || fail "metrics history not saved"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' "$API/api/metrics?range=30d")
[ "$code" = 400 ] || fail "invalid range accepted ($code)"
for r in 12h 24h 7d; do "${C[@]}" -f "$API/api/metrics?range=$r" >/dev/null || fail "range $r failed"; done

step "Second user with the same rights"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d '{"username":"bob","password":"bob-password-1234","code":"000000"}' "$API/api/users")
[ "$code" = 403 ] || fail "user created with a wrong 2FA code ($code)"
"${C[@]}" -f -d "{\"username\":\"bob\",\"password\":\"bob-password-1234\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/users" >"$WORK/bob.json" || fail "user creation failed"
BOB_SECRET="$(sed -n 's/.*"totp_secret":"\([A-Z0-9]*\)".*/\1/p' "$WORK/bob.json")"
[ -n "$BOB_SECRET" ] || fail "no TOTP secret returned for the new user"
B=(curl -sk -b "$WORK/bobjar" -c "$WORK/bobjar" -H 'X-Cursus: 1' -H 'Content-Type: application/json')
"${B[@]}" -f -d "{\"username\":\"bob\",\"password\":\"bob-password-1234\",\"code\":\"$(oathtool --totp -b "$BOB_SECRET")\"}" \
  "$API/api/login" >/dev/null || fail "new user cannot log in"
"${B[@]}" -f -d '{"name":"bobs-phone","mode":"full"}' "$API/api/peers" >/dev/null || fail "new user cannot create clients"
"${B[@]}" -f -X DELETE "$API/api/peers/bobs-phone" -o /dev/null || fail "new user cannot revoke clients"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X DELETE -d "{\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/users/bob")
[ "$code" = 204 ] || fail "user deletion returned $code"
code=$("${B[@]}" -o /dev/null -w '%{http_code}' "$API/api/peers")
[ "$code" = 401 ] || fail "deleted user still has a session ($code)"

step "Create split-tunnel client over the API"
"${C[@]}" -f -d '{"name":"alice","mode":"split","split_networks":["192.168.100.0/24"],"dns":""}' "$API/api/peers" >"$WORK/alice.json"
grep -q '"ip":"10.0.0.2"' "$WORK/alice.json" || fail "unexpected client IP: $(cat "$WORK/alice.json")"
"${C[@]}" -f "$API/api/peers/alice/config" >"$WORK/alice.conf"
grep -q 'AllowedIPs = 10.0.0.0/24, 192.168.100.0/24' "$WORK/alice.conf" || fail "bad AllowedIPs"
PUB="$("${C[@]}" -f "$API/api/peers/alice" | sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p')"
wg show wg0 peers | grep -qF "$PUB" || fail "peer not loaded in wg0"

step "Bring the client tunnel up"
wg-quick strip "$WORK/alice.conf" >"$WORK/alice.wg"
ip -n client link add wgc type wireguard
ip netns exec client wg setconf wgc "$WORK/alice.wg"
ip -n client addr add 10.0.0.2/32 dev wgc
ip -n client link set wgc up
ip -n client route add 10.0.0.0/24 dev wgc
ip -n client route add 192.168.100.0/24 dev wgc

step "LAN web server records source addresses"
cat >"$WORK/srv.py" <<'EOF'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("192.168.100.2", 8000), H).serve_forever()
EOF
ip netns exec lan python3 "$WORK/srv.py" &
HTTP_PID=$!
sleep 1

seen_by_lan() { ip netns exec client curl -s --max-time 5 http://192.168.100.2:8000/ || true; }

step "Routed mode: LAN host must see the client VPN IP"
src="$(seen_by_lan)"
echo "LAN host saw: ${src:-nothing}"
[ "$src" = "10.0.0.2" ] || fail "expected 10.0.0.2, got '${src}'"
wg show wg0 latest-handshakes | grep -F "$PUB" | awk '{exit !($2 > 0)}' || fail "no handshake"
ip netns exec client ping -c1 -W3 10.0.0.1 >/dev/null || fail "server VPN IP unreachable"

step "NAT mode: LAN host must see the server IP"
"${C[@]}" -f -X PUT -d '{"nat":true,"wan_interface":"veth-lan"}' "$API/api/settings" >/dev/null
iptables -t nat -S CURSUS-NAT-wg0 | grep -q MASQUERADE || fail "MASQUERADE rule missing"
conntrack -F >/dev/null 2>&1 || true
src="$(seen_by_lan)"
echo "LAN host saw: ${src:-nothing}"
[ "$src" = "192.168.100.1" ] || fail "expected 192.168.100.1, got '${src}'"

step "Back to routed mode"
"${C[@]}" -f -X PUT -d '{"nat":false,"wan_interface":""}' "$API/api/settings" >/dev/null
if iptables -t nat -S CURSUS-NAT-wg0 | grep -q MASQUERADE; then fail "MASQUERADE still present"; fi
conntrack -F >/dev/null 2>&1 || true
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "client IP not restored after disabling NAT"

step "Server-side restriction blocks networks outside the client's list"
# The client still routes 192.168.100.0/24 into the tunnel by itself, but
# the server must drop it once that network is not in its allowed list.
"${C[@]}" -f -X PATCH -d '{"mode":"split","split_networks":["192.168.99.0/24"],"restrict":true}' "$API/api/peers/alice" >/dev/null
iptables -S CURSUS-FWD-wg0 | grep -q -- '-s 10.0.0.2/32 -j DROP' || fail "restriction rule missing"
conntrack -F >/dev/null 2>&1 || true
src="$(seen_by_lan)"
[ -z "$src" ] || fail "restricted client still reaches the LAN ($src)"
"${C[@]}" -f -X PATCH -d '{"split_networks":["192.168.100.0/24"]}' "$API/api/peers/alice" >/dev/null
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "allowed network blocked by the restriction"
"${C[@]}" -f -X PATCH -d '{"restrict":false}' "$API/api/peers/alice" >/dev/null

step "Site-to-site: networks behind a client get a route and AllowedIPs"
"${C[@]}" -f -d '{"name":"site-b","mode":"split","split_networks":["192.168.100.0/24"],"routed_networks":["192.168.200.0/24"]}' \
  "$API/api/peers" >/dev/null || fail "site client creation failed"
ip -4 route show 192.168.200.0/24 | grep -q "dev wg0" || fail "no route to the site network"
wg show wg0 allowed-ips | grep -q "192.168.200.0/24" || fail "site network not in AllowedIPs"
iptables -S CURSUS-FWD-wg0 | grep -q -- '-o wg0 -d 192.168.200.0/24 -j ACCEPT' || fail "LAN -> site rule missing"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d '{"name":"site-c","routed_networks":["192.168.200.128/25"]}' "$API/api/peers")
[ "$code" = 400 ] || fail "overlapping site network accepted ($code)"
"${C[@]}" -f -X DELETE "$API/api/peers/site-b" -o /dev/null
if ip -4 route show 192.168.200.0/24 | grep -q wg0; then fail "stale site route left behind"; fi

step "Expiry date removes the client from the interface"
"${C[@]}" -f -X PATCH -d '{"expires_at":"1"}' "$API/api/peers/alice" >/dev/null
if wg show wg0 peers | grep -qF "$PUB"; then fail "expired client still in wg0"; fi
"${C[@]}" -f -X PATCH -d '{"expires_at":""}' "$API/api/peers/alice" >/dev/null
wg show wg0 peers | grep -qF "$PUB" || fail "client not restored after clearing the expiry"
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "client cannot connect after clearing the expiry"

step "Client isolation"
"${C[@]}" -f -X PUT -d '{"client_isolation":true}' "$API/api/settings" >/dev/null
iptables -S CURSUS-FWD-wg0 | grep -q -- '-i wg0 -o wg0 -d 10.0.0.0/24 -j DROP' || fail "isolation rule missing"
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "isolation must not block the LAN"
"${C[@]}" -f -X PUT -d '{"client_isolation":false}' "$API/api/settings" >/dev/null

step "IPv6 in the tunnel: routed, then NAT66"
V6NET="fd12:3456:789a::/64"
ip addr add fd99::1/64 dev veth-lan nodad
ip -n lan addr add fd99::2/64 dev eth0 nodad
ip -n lan -6 route add "$V6NET" via fd99::1
"${C[@]}" -f -X PUT -d "{\"ipv6\":true,\"vpn_cidr6\":\"$V6NET\",\"nat6\":false}" "$API/api/settings" >/dev/null \
  || fail "cannot enable IPv6"
ip -6 addr show dev wg0 | grep -q "fd12:3456:789a::1/64" || fail "wg0 has no IPv6 address"
[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1 ] || fail "IPv6 forwarding not enabled"
ip6tables -S CURSUS-FWD-wg0 | grep -q -- '-i wg0 -j ACCEPT' || fail "ip6tables rules missing"
wg show wg0 allowed-ips | grep -q "fd12:3456:789a::2/128" || fail "client IPv6 not in AllowedIPs"
# Full tunnel for alice, so that the client claims ::/0.
"${C[@]}" -f -X PATCH -d '{"mode":"full"}' "$API/api/peers/alice" >/dev/null
"${C[@]}" -f "$API/api/peers/alice/config" >"$WORK/alice6.conf"
grep -q "Address = 10.0.0.2/32, fd12:3456:789a::2/128" "$WORK/alice6.conf" || fail "no IPv6 in client Address"
wg-quick strip "$WORK/alice6.conf" >"$WORK/alice6.wg"
ip netns exec client wg setconf wgc "$WORK/alice6.wg"
ip -n client -6 addr add fd12:3456:789a::2/128 dev wgc nodad
ip -n client -6 route add "$V6NET" dev wgc
ip -n client -6 route add fd99::/64 dev wgc
cat >"$WORK/srv6.py" <<'EOF'
import http.server, socket
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
class S6(http.server.HTTPServer):
    address_family = socket.AF_INET6
S6(("fd99::2", 8001), H).serve_forever()
EOF
ip netns exec lan python3 "$WORK/srv6.py" &
HTTP6_PID=$!
sleep 1
seen6() { ip netns exec client curl -s -g --max-time 5 "http://[fd99::2]:8001/" || true; }
src="$(seen6)"
echo "LAN host saw over IPv6: ${src:-nothing}"
[ "$src" = "fd12:3456:789a::2" ] || fail "routed IPv6: expected fd12:3456:789a::2, got '$src'"
"${C[@]}" -f -X PUT -d '{"nat6":true,"wan_interface":"veth-lan"}' "$API/api/settings" >/dev/null
ip6tables -t nat -S CURSUS-NAT-wg0 | grep -q MASQUERADE || fail "NAT66 rule missing"
conntrack -F >/dev/null 2>&1 || true
src="$(seen6)"
echo "LAN host saw over IPv6 with NAT66: ${src:-nothing}"
[ "$src" = "fd99::1" ] || fail "NAT66: expected fd99::1, got '$src'"
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "IPv4 must stay routed while NAT66 is on"
kill "$HTTP6_PID" 2>/dev/null || true
"${C[@]}" -f -X PUT -d '{"ipv6":false,"nat6":true,"wan_interface":""}' "$API/api/settings" >/dev/null
if ip -6 addr show dev wg0 scope global | grep -q inet6; then fail "IPv6 address left on wg0"; fi
if ip6tables -S 2>/dev/null | grep -q CURSUS; then fail "ip6tables rules left after disabling IPv6"; fi
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "IPv4 broken after disabling IPv6"

step "Journal of web actions: who did what, without secrets"
LOGS="$(dirname "$STATE")/logs"
"${C[@]}" -f "$API/api/logs/audit?what=client&who=admin" | grep -q '"action":"client.create".*"target":"alice"\|"target":"alice".*"action":"client.create"' \
  || fail "client creation not journaled: $("${C[@]}" "$API/api/logs/audit?what=client")"
"${C[@]}" -f "$API/api/logs/audit?what=login" | grep -q '"ok":false' || fail "failed sign-in not journaled"
if grep -rqF -e "$PASS" -e "bob-password-1234" "$LOGS"; then fail "a password reached the journal"; fi
stat -c '%a' "$LOGS" | grep -qx 700 || fail "journal directory is not private"
"${C[@]}" -f "$API/api/logs/audit?format=csv" | head -1 | grep -qx 't,user,ip,action,target,ok,error,detail' \
  || fail "CSV export broken"

step "VPN client journal: connections, DNS queries and HTTPS site names"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X PUT -d '{"enabled":true,"months":6,"code":"000000"}' "$API/api/logs/settings")
[ "$code" = 403 ] || fail "VPN journal turned on without the 2FA code ($code)"
"${C[@]}" -f -o /dev/null -X PUT -d "{\"enabled\":true,\"months\":6,\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/logs/settings" || fail "cannot turn the VPN journal on"
iptables -S CURSUS-FWD-wg0 | grep -q -- '--nflog-prefix dns' || fail "no NFLOG rule for DNS"
iptables -S CURSUS-OUT-wg0 | grep -q -- '--nflog-prefix dnsr' || fail "no NFLOG rule for the answers of a local resolver"
iptables -S CURSUS-FWD-wg0 | grep -q -- '-o wg0 -p udp -m udp --sport 53 -j NFLOG' || fail "no NFLOG rule for DNS answers"
sleep 7 # the reader opens its socket within 5 s
"${C[@]}" -f "$API/api/logs/settings" | grep -q '"error":null' || fail "VPN journal error: $("${C[@]}" "$API/api/logs/settings")"
"${C[@]}" -f "$API/api/logs/settings" | grep -q '"disk":{"audit":[0-9]*,"free":[1-9][0-9]*,"low":[a-z]*,"total":[1-9]' \
  || fail "no disk space in the log settings: $("${C[@]}" "$API/api/logs/settings")"
"${C[@]}" -f "$API/api/me" | grep -q '"disk":{"free":[1-9]' || fail "no disk space for the administrator"
# A TCP listener on 443 so that the client sends its TLS ClientHello.
ip netns exec lan python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.168.100.2", 443)); s.listen()
while True:
    c, _ = s.accept(); c.recv(4096); c.close()' &
TLS_PID=$!
sleep 1
# DNS query for e2e-test.example (type A) to a resolver on the LAN.
ip netns exec client bash -c \
  'printf "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08e2e-test\x07example\x00\x00\x01\x00\x01" >/dev/udp/192.168.100.2/53'
ip netns exec client curl -sk --max-time 3 --resolve sni-test.example:443:192.168.100.2 https://sni-test.example/ >/dev/null || true
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "client traffic broken by the VPN journal"
# Events are written once their minute is over.
vpnlog() { "${C[@]}" -f "$API/api/logs/vpn?who=alice&what=$1"; }
for _ in $(seq 30); do
  vpnlog dns | grep -q '"name":"e2e-test.example A"' && vpnlog tls | grep -q '"name":"sni-test.example"' && break
  sleep 3
done
vpnlog dns | grep -q '"name":"e2e-test.example A"' || fail "DNS query not journaled: $(vpnlog dns)"
vpnlog tls | grep -q '"name":"sni-test.example"' || fail "HTTPS site name not journaled: $(vpnlog tls)"
vpnlog flow | grep -q '"dst":"192.168.100.2"' && vpnlog flow | grep -q '"port":8000' || fail "connection not journaled: $(vpnlog flow)"
vpnlog dns | grep -q '"iface":"wg0"' || fail "interface missing from VPN events"
act="$("${C[@]}" -f "$API/api/peers/alice/activity?interface=wg0&days=1")" || fail "client activity refused"
grep -q '"site":"e2e-test.example"' <<<"$act" && grep -q '"site":"sni-test.example"' <<<"$act" \
  || fail "visited sites missing from the client activity: $act"
"${C[@]}" -f "$API/api/logs/audit?what=client" | grep -q '"action":"client.activity"' \
  || fail "consultation of a client's activity not journaled"
grep -q '"port":8000' <<<"$act" || fail "destination missing from the client activity: $act"
kill "$TLS_PID" 2>/dev/null || true

step "VPN client journal: volume per site, named from the DNS answers"
# A resolver on the LAN answering big.example → 192.168.100.2, and a web
# server there sending 3 MB.
cat >"$WORK/dns.py" <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("192.168.100.2", 53))
while True:
    q, a = s.recvfrom(512)
    r = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + q[12:]
    r += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([192, 168, 100, 2])
    s.sendto(r, a)
PY
cat >"$WORK/big.py" <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "3000000")
        self.end_headers()
        self.wfile.write(b"x" * 3000000)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("192.168.100.2", 8081), H).serve_forever()
PY
ip netns exec lan python3 "$WORK/dns.py" &
DNS_PID=$!
ip netns exec lan python3 "$WORK/big.py" &
BIG_PID=$!
sleep 1
ip netns exec client python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(bytes.fromhex("abcd01000001000000000000") + b"\x03big\x07example\x00\x00\x01\x00\x01", ("192.168.100.2", 53))
assert s.recv(512)[:2] == bytes.fromhex("abcd")' || fail "the test resolver did not answer"
sysctl -n net.netfilter.nf_conntrack_acct | grep -qx 1 || fail "connection byte counters not turned on"
ip netns exec client curl -sf --max-time 10 -o /dev/null http://192.168.100.2:8081/ || fail "download through the tunnel failed"
for _ in $(seq 30); do
  vpnlog usage | grep -q '"name":"big.example"' && break
  sleep 3
done
vpnlog usage | grep -q '"name":"big.example"' || fail "bytes of the download not journaled: $(vpnlog usage)"
act="$("${C[@]}" -f "$API/api/peers/alice/activity?interface=wg0&days=1")"
grep -q '"volume":true' <<<"$act" || fail "no volume in the client activity: $act"
grep -Eq '"active":[1-9][0-9]*,"background":false,"bytes":[0-9]{7,},"hits":[0-9]+,"hosts":\[[^]]*\],"last":[0-9]+,"site":"big.example"' <<<"$act" \
  || fail "3 MB to big.example not counted: $act"
grep -Eq '"connected":[1-9]' <<<"$act" || fail "the session in progress is not counted: $act"
kill "$DNS_PID" "$BIG_PID" 2>/dev/null || true
"${C[@]}" -f "$API/api/logs/audit?what=logs" | grep -q '"action":"logs.view_vpn"' || fail "consultation of the VPN journal not journaled"
ls "$LOGS"/vpn-*.jsonl >/dev/null || fail "no VPN journal file"

step "nftables backend renders and loads"
if command -v nft >/dev/null; then
  "${C[@]}" -f -X PUT -d '{"firewall":"nftables"}' "$API/api/settings" >/dev/null
  nft list table inet cursus_wg0 | grep -q 'iifname "wg0" accept' || fail "nft table not loaded"
  nft list table inet cursus_wg0 | grep -q 'log prefix "dns" group 4718' || fail "nft journal rules not loaded"
  nft list table inet cursus_wg0 | grep -q 'oifname "wg0" udp sport 53 log prefix "dnsr"' || fail "nft rule for DNS answers not loaded"
  "${C[@]}" -f -X PUT -d '{"firewall":"auto"}' "$API/api/settings" >/dev/null
  nft delete table inet cursus_wg0 2>/dev/null || true
fi

step "Metrics: the connected client and its traffic are counted"
# alice has exchanged traffic for a while: wait for a sample that sees it.
seen=""
for _ in $(seq 1 15); do
  seen_by_lan >/dev/null
  latest="$("${C[@]}" -f "$API/api/metrics?range=1h" | sed -n 's/.*"latest":{\([^}]*\)}.*/\1/p')"
  if echo "$latest" | grep -Eq '"online":[1-9]' && echo "$latest" | grep -Eq '"rx":[0-9]*[1-9]'; then seen=1; break; fi
  sleep 2
done
echo "latest sample: $latest"
[ -n "$seen" ] || fail "metrics never counted the online client and its traffic"
echo "$latest" | grep -Eq '"cpu":[0-9]' || fail "no CPU value"

step "Second WireGuard interface: own port, network, firewall and traffic"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d "{\"name\":\"wg1\",\"listen_port\":51820,\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/interfaces")
[ "$code" = 400 ] || fail "duplicate UDP port accepted ($code)"
"${C[@]}" -f -d "{\"name\":\"wg1\",\"listen_port\":51821,\"vpn_cidr\":\"10.1.0.0/24\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/interfaces" >/dev/null || fail "interface creation failed"
ip link show wg1 >/dev/null || fail "wg1 not created"
[ "$(wg show wg1 listen-port)" = 51821 ] || fail "wg1 does not listen on 51821"
ip -4 addr show dev wg1 | grep -q "10.1.0.1/24" || fail "wg1 has no address"
iptables -S CURSUS-FWD-wg1 | grep -q -- '-i wg1 -j ACCEPT' || fail "wg1 firewall chain missing"
iptables -S CURSUS-FWD-wg0 | grep -q -- '-i wg0 -j ACCEPT' || fail "wg0 rules lost"
"${C[@]}" -f -d '{"name":"bob-lab","interface":"wg1","mode":"split","split_networks":["192.168.100.0/24"],"dns":""}' \
  "$API/api/peers" >"$WORK/bob.json" || fail "client creation on wg1 failed"
grep -q '"ip":"10.1.0.2"' "$WORK/bob.json" || fail "wg1 client got $(cat "$WORK/bob.json")"
"${C[@]}" -f "$API/api/peers/bob-lab/config" >"$WORK/bob.conf"
grep -q "Endpoint = 172.30.0.1:51821" "$WORK/bob.conf" || fail "wg1 client endpoint is not port 51821"
BOB_PUB="$(sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p' "$WORK/bob.json")"
wg show wg1 peers | grep -qF "$BOB_PUB" || fail "client not loaded in wg1"
if wg show wg0 peers | grep -qF "$BOB_PUB"; then fail "wg1 client leaked into wg0"; fi
# The same person can have a client on each interface (names are per interface).
"${C[@]}" -f -d '{"name":"alice","interface":"wg1","mode":"full"}' "$API/api/peers" >"$WORK/alice1.json" \
  || fail "same client name refused on another interface"
grep -q '"interface":"wg1"' "$WORK/alice1.json" || fail "second alice not on wg1"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d '{"name":"alice","interface":"wg1","mode":"full"}' "$API/api/peers")
[ "$code" = 400 ] || fail "same client name accepted twice on one interface ($code)"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' "$API/api/peers/alice/config")
[ "$code" = 409 ] || fail "ambiguous client name not reported ($code)"
"${C[@]}" -f -D "$WORK/alice1.h" "$API/api/peers/alice/config?interface=wg1" | grep -q "Endpoint = 172.30.0.1:51821" \
  || fail "config of alice on wg1 not served"
grep -qi 'filename="alice-wg1.conf"' "$WORK/alice1.h" || fail "two tunnels of alice would share one file name"
ALICE1_PUB="$(sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p' "$WORK/alice1.json")"
wg show wg1 peers | grep -qF "$ALICE1_PUB" || fail "alice of wg1 not loaded"
"${C[@]}" -f -o /dev/null -X DELETE "$API/api/peers/alice?interface=wg1" || fail "cannot revoke alice of wg1"
wg show wg0 peers | grep -qF "$PUB" || fail "revoking alice of wg1 removed alice of wg0"
"${C[@]}" -f -d '{"name":"jean.dupont","interface":"wg1","mode":"full"}' "$API/api/peers" >/dev/null \
  || fail "first.last client name refused"
"${C[@]}" -f -o /dev/null -X DELETE "$API/api/peers/jean.dupont" || fail "cannot revoke jean.dupont"
# Second tunnel from the same client namespace, bound to wgc2.
wg-quick strip "$WORK/bob.conf" >"$WORK/bob.wg"
ip -n client link add wgc2 type wireguard
ip netns exec client wg setconf wgc2 "$WORK/bob.wg"
ip -n client addr add 10.1.0.2/32 dev wgc2
ip -n client link set wgc2 up
ip -n client route add 10.1.0.0/24 dev wgc2
ip -n lan route add 10.1.0.0/24 via 192.168.100.1
# Traffic sourced from 10.1.0.2 leaves through wgc2 (policy routing).
ip -n client rule add from 10.1.0.2 table 101
ip -n client route add 192.168.100.0/24 dev wgc2 table 101
ip netns exec client ping -c1 -W3 10.1.0.1 >/dev/null || fail "wg1 server address unreachable"
src="$(ip netns exec client curl -s --max-time 5 --interface 10.1.0.2 http://192.168.100.2:8000/ || true)"
echo "LAN host saw through wg1: ${src:-nothing}"
[ "$src" = "10.1.0.2" ] || fail "routed through wg1: expected 10.1.0.2, got '$src'"
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "wg0 client broken by wg1"
# Keep a copy of wg1 for the import test below.
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d '{"passphrase":"e2e export passphrase","code":"000000"}' "$API/api/interfaces/wg1/export")
[ "$code" = 403 ] || fail "export without the right 2FA code ($code)"
"${C[@]}" -f -d "{\"passphrase\":\"e2e export passphrase\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/interfaces/wg1/export" >"$WORK/wg1-export.json" || fail "export refused"
grep -q '"format":"cursus-interface"' "$WORK/wg1-export.json" || fail "export: $(head -c 200 "$WORK/wg1-export.json")"
BOB_PRIV="$(sed -n 's/^PrivateKey = //p' "$WORK/bob.conf")"
if grep -qF "$BOB_PRIV" "$WORK/wg1-export.json" || grep -q bob-lab "$WORK/wg1-export.json"; then
  fail "export file is not encrypted"
fi
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X DELETE -d "{\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/interfaces/wg1")
[ "$code" = 400 ] || fail "interface with clients deleted ($code)"
"${C[@]}" -f -X DELETE "$API/api/peers/bob-lab" -o /dev/null
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X DELETE -d "{\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/interfaces/wg1")
[ "$code" = 204 ] || fail "empty interface not deleted ($code)"
if ip link show wg1 >/dev/null 2>&1; then fail "wg1 still exists"; fi
if iptables -S 2>/dev/null | grep -q CURSUS-FWD-wg1; then fail "wg1 firewall chain left behind"; fi
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "wg0 broken after deleting wg1"

step "Interface import: wg1 comes back with its keys and clients"
import_wg1() {
  "${C[@]}" -o "$WORK/import.out" -w '%{http_code}' \
    -d "{\"bundle\":$(cat "$WORK/wg1-export.json"),\"passphrase\":\"$1\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
    "$API/api/interfaces/import"
}
code=$(import_wg1 "not the passphrase")
[ "$code" = 400 ] || fail "wrong passphrase accepted ($code)"
code=$(import_wg1 "e2e export passphrase")
[ "$code" = 201 ] || fail "import failed ($code): $(cat "$WORK/import.out")"
[ "$(wg show wg1 listen-port)" = 51821 ] || fail "imported wg1 does not listen on 51821"
wg show wg1 peers | grep -qF "$BOB_PUB" || fail "imported client not loaded in wg1"
# The client still uses the configuration made before the export.
src="$(ip netns exec client curl -s --max-time 5 --interface 10.1.0.2 http://192.168.100.2:8000/ || true)"
echo "LAN host saw through the imported wg1: ${src:-nothing}"
[ "$src" = "10.1.0.2" ] || fail "client of the imported wg1: expected 10.1.0.2, got '$src'"
code=$(import_wg1 "e2e export passphrase")
[ "$code" = 400 ] || fail "same interface imported twice ($code)"

step "Operator: manages the clients of wg1 only"
totp() { oathtool --totp -b "$SECRET"; }
code=$("${C[@]}" -o /dev/null -w '%{http_code}' \
  -d "{\"username\":\"carol\",\"password\":\"carol-password-1234\",\"role\":\"operator\",\"interfaces\":[],\"code\":\"$(totp)\"}" "$API/api/users")
[ "$code" = 400 ] || fail "operator without interface accepted ($code)"
"${C[@]}" -f -d "{\"username\":\"carol\",\"password\":\"carol-password-1234\",\"role\":\"operator\",\"interfaces\":[\"wg1\"],\"code\":\"$(totp)\"}" \
  "$API/api/users" >"$WORK/carol.json" || fail "operator creation failed"
CAROL_SECRET="$(sed -n 's/.*"totp_secret":"\([A-Z0-9]*\)".*/\1/p' "$WORK/carol.json")"
O=(curl -sk -b "$WORK/caroljar" -c "$WORK/caroljar" -H 'X-Cursus: 1' -H 'Content-Type: application/json')
"${O[@]}" -f -d "{\"username\":\"carol\",\"password\":\"carol-password-1234\",\"code\":\"$(oathtool --totp -b "$CAROL_SECRET")\"}" \
  "$API/api/login" >/dev/null || fail "operator cannot log in"
"${O[@]}" -f "$API/api/me" | grep -q '"role":"operator"' || fail "operator role not reported"
"${O[@]}" -f "$API/api/me" | grep -q '"disk":null' || fail "an operator is told about the disk"
peers="$("${O[@]}" -f "$API/api/peers")"
grep -q '"name":"bob-lab"' <<<"$peers" || fail "operator does not see the clients of wg1"
if grep -q '"name":"alice"' <<<"$peers"; then fail "operator sees a client of wg0"; fi
"${O[@]}" -f "$API/api/interfaces" | grep -q '"interface":"wg0"' && fail "operator sees wg0 in the interface list"
"${O[@]}" -f "$API/api/status" | grep -q '"interface":"wg0"' && fail "operator sees wg0 on the dashboard"
expect() { # expect CODE METHOD PATH [BODY]
  local got
  got=$("${O[@]}" -o /dev/null -w '%{http_code}' -X "$2" ${4:+-d "$4"} "$API$3")
  [ "$got" = "$1" ] || fail "operator: $2 $3 returned $got, expected $1"
}
expect 404 GET /api/peers/alice/config
expect 404 PATCH /api/peers/alice '{"enabled":false}'
expect 404 DELETE /api/peers/alice
expect 403 POST /api/peers '{"name":"carol-x","interface":"wg0","mode":"full"}'
expect 403 POST /api/peers '{"name":"carol-x","mode":"full","routed_networks":["192.168.100.0/24"]}'
expect 403 GET /api/users
expect 403 GET "/api/settings?interface=wg0"
expect 403 PUT "/api/settings?interface=wg1" '{"nat":true}'
expect 403 POST /api/interfaces "{\"name\":\"wg7\",\"listen_port\":51827,\"code\":\"$(totp)\"}"
expect 403 POST /api/interfaces/wg1/state "{\"enabled\":false,\"code\":\"$(totp)\"}"
expect 403 GET /api/cluster
expect 403 POST /api/update
expect 403 GET /api/logs/audit
expect 403 GET /api/logs/vpn
expect 403 GET /api/logs/settings
expect 403 GET "/api/peers/bob-lab/activity?interface=wg1"
"${O[@]}" -f "$API/api/settings?interface=wg1" >/dev/null || fail "operator cannot read the client defaults of wg1"
"${O[@]}" -f -d '{"name":"carol-phone","mode":"full"}' "$API/api/peers" >"$WORK/carol-phone.json" \
  || fail "operator cannot create a client"
grep -q '"interface":"wg1"' "$WORK/carol-phone.json" || fail "operator client not on wg1: $(cat "$WORK/carol-phone.json")"
"${O[@]}" -f "$API/api/peers/carol-phone/config" | grep -q "Endpoint = 172.30.0.1:51821" || fail "operator cannot download the config"
"${O[@]}" -f -X PATCH -d '{"description":"carol"}' "$API/api/peers/carol-phone" >/dev/null || fail "operator cannot edit a client"
"${O[@]}" -f -X DELETE "$API/api/peers/carol-phone" -o /dev/null || fail "operator cannot revoke a client"
wg show wg0 peers | grep -qF "$PUB" || fail "alice lost while the operator worked"
# Roles: an admin cannot change their own, a promotion applies right away.
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X PATCH -d "{\"role\":\"operator\",\"interfaces\":[\"wg0\"],\"code\":\"$(totp)\"}" "$API/api/users/admin")
[ "$code" = 400 ] || fail "admin changed their own role ($code)"
"${C[@]}" -f -o /dev/null -X PATCH -d "{\"role\":\"admin\",\"code\":\"$(totp)\"}" "$API/api/users/carol" || fail "promotion refused"
"${O[@]}" -f "$API/api/users" >/dev/null || fail "promoted operator still limited"
"${C[@]}" -f -o /dev/null -X PATCH -d "{\"role\":\"operator\",\"interfaces\":[\"wg1\"],\"code\":\"$(totp)\"}" "$API/api/users/carol" \
  || fail "demotion refused"
expect 403 GET /api/users

step "First sign-in: the user chooses a password and registers the 2FA"
"${C[@]}" -f -d "{\"username\":\"dave\",\"password\":\"temporary-pass-123\",\"temporary_password\":true,\"self_2fa\":true,\"code\":\"$(totp)\"}" \
  "$API/api/users" >"$WORK/dave.json" || fail "user creation with first sign-in failed"
grep -q '"self_2fa":true' "$WORK/dave.json" || fail "unexpected answer: $(cat "$WORK/dave.json")"
if grep -q totp_secret "$WORK/dave.json"; then fail "the 2FA secret was shown to the administrator"; fi
D=(curl -sk -b "$WORK/davejar" -c "$WORK/davejar" -H 'X-Cursus: 1' -H 'Content-Type: application/json')
r="$("${D[@]}" -d '{"username":"dave","password":"temporary-pass-123"}' "$API/api/login")"
grep -q '"first_login":true' <<<"$r" || fail "no first sign-in step: $r"
grep -q '"change_password":true' <<<"$r" && grep -q '"setup_totp":true' <<<"$r" || fail "first sign-in steps missing: $r"
DAVE_SECRET="$(sed -n 's/.*"totp_secret":"\([A-Z0-9]*\)".*/\1/p' <<<"$r")"
CH="$(sed -n 's/.*"challenge":"\([^"]*\)".*/\1/p' <<<"$r")"
[ -n "$DAVE_SECRET" ] && [ -n "$CH" ] || fail "no secret or challenge for the first sign-in"
# No shortcut: a code with the password still leads to the first sign-in.
r2="$("${D[@]}" -d "{\"username\":\"dave\",\"password\":\"temporary-pass-123\",\"code\":\"$(oathtool --totp -b "$DAVE_SECRET")\"}" "$API/api/login")"
grep -q '"first_login":true' <<<"$r2" || fail "one-step login skipped the first sign-in: $r2"
code=$("${D[@]}" -o /dev/null -w '%{http_code}' "$API/api/peers")
[ "$code" = 401 ] || fail "session before the first sign-in was finished ($code)"
first() { "${D[@]}" -o "$WORK/first.out" -w '%{http_code}' -d "{\"challenge\":\"$CH\",\"code\":\"$1\"${2:+,\"new_password\":\"$2\"}}" "$API/api/login/first"; }
[ "$(first "$(oathtool --totp -b "$DAVE_SECRET")")" = 400 ] || fail "temporary password kept: $(cat "$WORK/first.out")"
[ "$(first "$(oathtool --totp -b "$DAVE_SECRET")" temporary-pass-123)" = 400 ] || fail "same password accepted again"
[ "$(first 000000 dave-own-password-1)" = 401 ] || fail "wrong first code accepted"
[ "$(first "$(oathtool --totp -b "$DAVE_SECRET")" dave-own-password-1)" = 200 ] || fail "first sign-in refused: $(cat "$WORK/first.out")"
"${D[@]}" -f "$API/api/me" | grep -q '"username":"dave"' || fail "no session after the first sign-in"
code=$("${D[@]}" -o /dev/null -w '%{http_code}' -d '{"username":"dave","password":"temporary-pass-123"}' "$API/api/login")
[ "$code" = 401 ] || fail "temporary password still accepted ($code)"
"${D[@]}" -d '{"username":"dave","password":"dave-own-password-1"}' "$API/api/login" | grep -q '"totp_required":true' \
  || fail "own password refused, or the first sign-in came back"
"${C[@]}" -f "$API/api/users" | grep -q '"first_login":true' && fail "dave still marked as first sign-in pending"
"${C[@]}" -f "$API/api/logs/audit?who=dave&what=login" | grep -q '"ok":true' || fail "first sign-in not journaled"
"${C[@]}" -f -o /dev/null -X DELETE -d "{\"code\":\"$(totp)\"}" "$API/api/users/dave" || fail "cannot delete dave"

step "Rename an interface: wg1 becomes wglab, its client keeps working"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X PATCH -d '{"name":"wglab","code":"000000"}' "$API/api/interfaces/wg1")
[ "$code" = 403 ] || fail "rename without the right 2FA code ($code)"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X PATCH -d "{\"name\":\"wg0\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/interfaces/wg1")
[ "$code" = 400 ] || fail "rename onto an existing interface accepted ($code)"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X PATCH -d "{\"name\":\"veth-lan\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/interfaces/wg1")
[ "$code" = 400 ] || fail "invalid name accepted ($code)"
"${C[@]}" -f -o /dev/null -X PATCH -d "{\"name\":\"wglab\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/interfaces/wg1" || fail "rename refused"
if ip link show wg1 >/dev/null 2>&1; then fail "wg1 still on the host after the rename"; fi
if iptables -S 2>/dev/null | grep -q CURSUS-FWD-wg1; then fail "firewall chain of wg1 left after the rename"; fi
[ "$(wg show wglab listen-port)" = 51821 ] || fail "wglab does not listen on 51821"
wg show wglab peers | grep -qF "$BOB_PUB" || fail "client not loaded in wglab"
iptables -S CURSUS-FWD-wglab | grep -q -- '-i wglab -j ACCEPT' || fail "wglab firewall chain missing"
for _ in $(seq 10); do
  src="$(ip netns exec client curl -s --max-time 5 --interface 10.1.0.2 http://192.168.100.2:8000/ || true)"
  [ "$src" = "10.1.0.2" ] && break
  sleep 3
done
echo "LAN host saw through wglab: ${src:-nothing}"
[ "$src" = "10.1.0.2" ] || fail "client broken by the rename: expected 10.1.0.2, got '$src'"
"${C[@]}" "$API/api/peers" | grep -q '"interface":"wglab"' || fail "API still lists the client under wg1"
"${O[@]}" -f "$API/api/peers" | grep -q '"name":"bob-lab"' || fail "the operator lost wg1 when it was renamed"
"${C[@]}" -f -X DELETE "$API/api/peers/bob-lab" -o /dev/null
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X DELETE -d "{\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/interfaces/wglab")
[ "$code" = 204 ] || fail "imported interface not deleted ($code)"
[ "$("${O[@]}" -f "$API/api/peers")" = "[]" ] || fail "the operator still sees clients of a deleted interface"
"${O[@]}" -f "$API/api/status" >/dev/null || fail "dashboard of an operator without interface fails"
ip -n client link del wgc2
ip -n client rule del from 10.1.0.2 table 101
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "wg0 broken after the import test"

step "Stop and start an interface"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -d '{"enabled":false,"code":"000000"}' "$API/api/interfaces/wg0/state")
[ "$code" = 403 ] || fail "interface stopped without the right 2FA code ($code)"
"${C[@]}" -f -o /dev/null -d "{\"enabled\":false,\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/interfaces/wg0/state" || fail "stop refused"
if ip link show wg0 >/dev/null 2>&1; then fail "wg0 still on the host after stop"; fi
if iptables -S 2>/dev/null | grep -q CURSUS-FWD-wg0; then fail "wg0 firewall rules left after stop"; fi
"${C[@]}" "$API/api/interfaces" | grep -q '"enabled":false' || fail "API does not report wg0 as stopped"
src="$(seen_by_lan)"
[ -z "$src" ] || fail "client still gets through a stopped interface ($src)"
# A restart of the service must keep it stopped.
"$BIN" --state "$STATE" apply >/dev/null
if ip link show wg0 >/dev/null 2>&1; then fail "apply brought a stopped interface back"; fi
"${C[@]}" -f -o /dev/null -d '{"enabled":true}' "$API/api/interfaces/wg0/state" || fail "start refused"
ip link show wg0 >/dev/null || fail "wg0 not back after start"
# The client has to notice the server lost its session and do a new handshake.
for _ in $(seq 10); do
  src="$(seen_by_lan)"
  [ "$src" = "10.0.0.2" ] && break
  sleep 3
done
echo "LAN host saw after restart of wg0: ${src:-nothing}"
[ "$src" = "10.0.0.2" ] || fail "client broken after start: expected 10.0.0.2, got '$src'"

step "Disable then revoke: client loses access"
"${C[@]}" -f -X PATCH -d '{"enabled":false}' "$API/api/peers/alice" >/dev/null
if wg show wg0 peers | grep -qF "$PUB"; then fail "disabled peer still in wg0"; fi
"${C[@]}" -f -X PATCH -d '{"enabled":true}' "$API/api/peers/alice" >/dev/null
[ "$(seen_by_lan)" = "10.0.0.2" ] || fail "re-enabled client cannot connect"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X DELETE "$API/api/peers/alice")
[ "$code" = 204 ] || fail "delete returned $code"
if wg show wg0 peers | grep -qF "$PUB"; then fail "revoked peer still in wg0"; fi
src="$(seen_by_lan)"
[ -z "$src" ] || fail "revoked client still reaches the LAN ($src)"

wait_health() {
  for _ in $(seq 1 75); do curl -skf "$API/api/health" >/dev/null && return 0; sleep 0.2; done
  return 1
}

step "High availability: a second Cursus node in its own network namespace"
"$BIN" --state "$STATE" cluster check || fail "cluster check fails while wg0 is up"
ip netns add node2
ip link add veth-n2 type veth peer name eth0 netns node2
ip addr add 10.99.0.1/24 dev veth-n2 && ip link set veth-n2 up
ip -n node2 addr add 10.99.0.2/24 dev eth0
ip -n node2 link set eth0 up && ip -n node2 link set lo up
ip -n node2 route add default via 10.99.0.1
N2="$WORK/node2"
mkdir -p "$N2"
echo "node2-password-1234" | ip netns exec node2 "$BIN" --state "$N2/state.json" init \
  --endpoint 172.30.0.1 --password-stdin --username second >"$N2/init.log"
N2_SECRET="$(grep '^TOTP_SECRET=' "$N2/init.log" | cut -d= -f2)"
ip netns exec node2 env CURSUS_UPDATE_CHECK=0 "$BIN" --state "$N2/state.json" serve \
  --listen 10.99.0.2:8443 --no-redirect >"$N2/serve.log" 2>&1 &
N2_PID=$!
N2API="https://10.99.0.2:8443"
for _ in $(seq 1 75); do curl -skf "$N2API/api/health" >/dev/null && break; sleep 0.2; done
curl -skf "$N2API/api/health" >/dev/null || fail "second node did not start: $(cat "$N2/serve.log")"
N=(curl -sk -b "$WORK/n2jar" -c "$WORK/n2jar" -H 'X-Cursus: 1' -H 'Content-Type: application/json')
"${N[@]}" -f -d "{\"username\":\"second\",\"password\":\"node2-password-1234\",\"code\":\"$(oathtool --totp -b "$N2_SECRET")\"}" \
  "$N2API/api/login" >/dev/null || fail "cannot log in on the second node"

# Pair: this node becomes primary, node2 joins with the shared secret.
"${C[@]}" -f -X PUT -d "{\"mode\":\"primary\",\"peer_url\":\"$N2API\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/cluster" >"$WORK/cluster.json" || fail "cannot enable the primary role"
CLUSTER_SECRET="$(sed -n 's/.*"secret":"\([^"]*\)".*/\1/p' "$WORK/cluster.json")"
[ -n "$CLUSTER_SECRET" ] || fail "no cluster secret returned"
code=$("${N[@]}" -o /dev/null -w '%{http_code}' -X PUT -d "{\"mode\":\"secondary\",\"peer_url\":\"https://10.99.0.1:8443\",\"secret\":\"WRONG\",\"code\":\"$(oathtool --totp -b "$N2_SECRET")\"}" "$N2API/api/cluster")
[ "$code" = 400 ] || fail "invalid secret accepted ($code)"
"${N[@]}" -f -X PUT -d "{\"mode\":\"secondary\",\"peer_url\":\"https://10.99.0.1:8443\",\"secret\":\"$CLUSTER_SECRET\",\"code\":\"$(oathtool --totp -b "$N2_SECRET")\"}" \
  "$N2API/api/cluster" >/dev/null || fail "cannot join as secondary"
"${C[@]}" -f -X POST "$API/api/cluster/sync-now" >/dev/null || fail "sync to the second node failed"

# The second node now runs the same WireGuard configuration.
ip netns exec node2 wg show wg0 peers | grep -qF "$PUB" || fail "client not replicated to node2's wg0"
[ "$(ip netns exec node2 wg show wg0 public-key)" = "$(wg show wg0 public-key)" ] || fail "server key not replicated"
[ "$(ip netns exec node2 wg show wg0 listen-port)" = "$(wg show wg0 listen-port)" ] || fail "port not replicated"
# Its own account is replaced by the primary's users, and it is read-only.
code=$("${N[@]}" -o /dev/null -w '%{http_code}' "$N2API/api/peers")
[ "$code" = 401 ] || fail "removed account still logged in on node2 ($code)"
rm -f "$WORK/n2jar"
"${N[@]}" -f -d "{\"username\":\"admin\",\"password\":\"$PASS\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$N2API/api/login" >/dev/null || fail "primary's admin cannot log in on node2"
code=$("${N[@]}" -o /dev/null -w '%{http_code}' -d '{"name":"from-node2"}' "$N2API/api/peers")
[ "$code" = 409 ] || fail "secondary accepted a change ($code)"
# A change on the primary reaches node2 by itself.
"${C[@]}" -f -d '{"name":"ha-client","mode":"full"}' "$API/api/peers" >"$WORK/ha.json"
HA_PUB="$(sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p' "$WORK/ha.json")"
for _ in $(seq 1 25); do ip netns exec node2 wg show wg0 peers | grep -qF "$HA_PUB" && break; sleep 0.2; done
ip netns exec node2 wg show wg0 peers | grep -qF "$HA_PUB" || fail "change not pushed to node2"
"${C[@]}" -f "$API/api/cluster" | grep -q '"last_error":null' || fail "primary reports a sync error"
# Promotion: node2 becomes primary, this node is then refused until demoted.
"${N[@]}" -f -X POST -d "{\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$N2API/api/cluster/promote" -o /dev/null || fail "promotion failed"
code=$("${C[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/api/cluster/sync-now")
[ "$code" = 502 ] || fail "two primaries: push should be refused ($code)"
"${C[@]}" -f -X DELETE "$API/api/peers/ha-client" -o /dev/null
"${C[@]}" -f -X PUT -d "{\"mode\":\"off\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/cluster" >/dev/null
kill "$N2_PID" 2>/dev/null; N2_PID=""

step "Fake release server for the self-update test"
# The "new" binary is the current one plus trailing bytes: it still runs but
# has a different checksum, so we can tell whether it was installed.
REL="$WORK/release"
mkdir -p "$REL" "$WORK/bin"
cp "$BIN" "$WORK/bin/cursus"
{ cat "$BIN"; printf 'cursus-e2e-update-marker'; } >"$REL/cursus-x86_64-linux"
NEW_SHA="$(sha256sum "$REL/cursus-x86_64-linux" | cut -d' ' -f1)"
echo "0000000000000000000000000000000000000000000000000000000000000000  cursus-x86_64-linux" \
  >"$REL/cursus-x86_64-linux.sha256"
cat >"$REL/latest.json" <<EOF
{"tag_name":"v99.0.0","html_url":"http://10.99.0.1:8900/notes","published_at":"2026-01-01T00:00:00Z",
 "draft":false,"prerelease":false,"assets":[
  {"name":"cursus-x86_64-linux","browser_download_url":"http://10.99.0.1:8900/cursus-x86_64-linux"},
  {"name":"cursus-x86_64-linux.sha256","browser_download_url":"http://10.99.0.1:8900/cursus-x86_64-linux.sha256"}]}
EOF
python3 -m http.server 8900 --bind 10.99.0.1 --directory "$REL" >/dev/null 2>&1 &
REL_PID=$!

step "Restart on a copy of the binary, pointed at the fake release server"
kill "$SRV_PID"; wait "$SRV_PID" 2>/dev/null || true
CURSUS_UPDATE_URL="http://10.99.0.1:8900/latest.json" \
  "$WORK/bin/cursus" --state "$STATE" serve --listen 127.0.0.1:8443 --redirect-http 127.0.0.1:8080 >>"$WORK/serve.log" 2>&1 &
SRV_PID=$!
wait_health || fail "server did not restart"
rm -f "$WORK/jar"
"${C[@]}" -f -d "{\"username\":\"admin\",\"password\":\"$PASS\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/login" >/dev/null \
  || fail "login after restart refused"

step "Update notification"
"${C[@]}" -f -X POST "$API/api/update/check" >"$WORK/update.json"
cat "$WORK/update.json"; echo
grep -q '"available":true' "$WORK/update.json" || fail "new version not detected"
grep -q '"latest":"99.0.0"' "$WORK/update.json" || fail "wrong latest version"

step "Update with a bad checksum is refused"
code=$("${C[@]}" -o "$WORK/upd.out" -w '%{http_code}' -X POST "$API/api/update")
cat "$WORK/upd.out"; echo
[ "$code" = 500 ] || fail "bad checksum not refused ($code)"
grep -q "checksum mismatch" "$WORK/upd.out" || fail "unexpected error"
cmp -s "$BIN" "$WORK/bin/cursus" || fail "binary changed despite bad checksum"

step "Update with the right checksum installs and restarts"
echo "$NEW_SHA  cursus-x86_64-linux" >"$REL/cursus-x86_64-linux.sha256"
out="$("${C[@]}" -X POST "$API/api/update")"
echo "$out"
grep -q '"updated_to":"99.0.0"' <<<"$out" || fail "update failed"
[ "$(sha256sum "$WORK/bin/cursus" | cut -d' ' -f1)" = "$NEW_SHA" ] || fail "binary not replaced"
sleep 2
wait_health || fail "server did not come back after the update"
kill -0 "$SRV_PID" || fail "server process gone after re-exec"
grep -q "restarting on the new version" "$WORK/serve.log" || fail "no restart logged"
readlink "/proc/$SRV_PID/exe" | grep -qv deleted || fail "process still runs the old binary"
ip link show wg0 >/dev/null || fail "wg0 lost during the update"

step "High availability: the primary updates the secondary first"
# A fresh second node runs a copy of the binary and sees the same fake release.
N3="$WORK/node3"
mkdir -p "$N3" "$WORK/bin2"
cp "$BIN" "$WORK/bin2/cursus"
echo "node3-password-1234" | ip netns exec node2 "$BIN" --state "$N3/state.json" init \
  --endpoint 172.30.0.1 --password-stdin --username third >"$N3/init.log"
N3_SECRET="$(grep '^TOTP_SECRET=' "$N3/init.log" | cut -d= -f2)"
ip netns exec node2 env CURSUS_UPDATE_CHECK=0 CURSUS_UPDATE_URL="http://10.99.0.1:8900/latest.json" \
  "$WORK/bin2/cursus" --state "$N3/state.json" serve --listen 10.99.0.2:8443 --no-redirect >"$N3/serve.log" 2>&1 &
N2_PID=$!
for _ in $(seq 1 75); do curl -skf "$N2API/api/health" >/dev/null && break; sleep 0.2; done
curl -skf "$N2API/api/health" >/dev/null || fail "third node did not start: $(cat "$N3/serve.log")"
rm -f "$WORK/n2jar"
"${N[@]}" -f -d "{\"username\":\"third\",\"password\":\"node3-password-1234\",\"code\":\"$(oathtool --totp -b "$N3_SECRET")\"}" \
  "$N2API/api/login" >/dev/null || fail "cannot log in on the third node"
# The primary restarted with the update above: new session, new TOTP window.
sleep $((31 - $(date +%s) % 30))
rm -f "$WORK/jar"
"${C[@]}" -f -d "{\"username\":\"admin\",\"password\":\"$PASS\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" "$API/api/login" >/dev/null \
  || fail "login after the update refused"
"${C[@]}" -f -X PUT -d "{\"mode\":\"primary\",\"peer_url\":\"$N2API\",\"code\":\"$(oathtool --totp -b "$SECRET")\"}" \
  "$API/api/cluster" >"$WORK/cluster.json" || fail "cannot enable the primary role again"
CLUSTER_SECRET="$(sed -n 's/.*"secret":"\([^"]*\)".*/\1/p' "$WORK/cluster.json")"
"${N[@]}" -f -X PUT -d "{\"mode\":\"secondary\",\"peer_url\":\"https://10.99.0.1:8443\",\"secret\":\"$CLUSTER_SECRET\",\"code\":\"$(oathtool --totp -b "$N3_SECRET")\"}" \
  "$N2API/api/cluster" >/dev/null || fail "third node cannot join as secondary"
"${C[@]}" -f -X POST "$API/api/cluster/sync-now" >/dev/null || fail "sync to the third node failed"
# An order that is not sealed with the cluster secret is refused.
code=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"seq\":999,\"ts\":$(date +%s),\"nonce\":\"AAAAAAAAAAAAAAAA\",\"data\":\"AAAA\"}" "$N2API/api/cluster/update")
[ "$code" = 401 ] || fail "forged update order accepted ($code)"
cmp -s "$BIN" "$WORK/bin2/cursus" || fail "secondary binary changed by a forged order"
# One update on the primary updates both nodes, the secondary first.
out="$("${C[@]}" -X POST "$API/api/update")"
echo "$out"
grep -q '"updated_to":"99.0.0"' <<<"$out" || fail "update in high availability failed"
grep -q '"secondary_note":null' <<<"$out" || fail "secondary skipped by the update"
[ "$(sha256sum "$WORK/bin2/cursus" | cut -d' ' -f1)" = "$NEW_SHA" ] || fail "secondary binary not replaced"
grep -q "update ordered by the primary" "$N3/serve.log" || fail "no update order logged on the secondary"
grep -q "restarting on the new version" "$N3/serve.log" || fail "secondary did not restart"
sleep 2
wait_health || fail "primary did not come back after the update"
curl -skf "$N2API/api/health" >/dev/null || fail "secondary did not come back after the update"
ip netns exec node2 wg show wg0 >/dev/null || fail "secondary lost wg0 during the update"
kill "$REL_PID" 2>/dev/null || true

printf '\n\033[1;32mAll end-to-end checks passed.\033[0m\n'
