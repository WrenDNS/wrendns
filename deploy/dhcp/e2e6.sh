#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: OPS-908, OPS-905 (T52.5 AC1, AC2, AC4, AC5) - DHCPv6 answers against a real client (dhcpcd) and
# a real foreign server (ISC Kea) on an isolated Docker network with IPv6 (fd00:52::/64):
#   1. Switched off, a client's Information-request gets no answer.
#   2. A quiet Kea server that gives settings only: "Check now" finds it, sends one packet for one
#      press, and the guarded switch-on is refused.
#   3. Without Kea, after the guarded switch-on, dhcpcd gets the DNS servers and the search list from
#      the node's link-local address and no IPv6 address, and a Solicit stays unanswered.
#
# Usage: WRENDNS_BIN=target/bench-fast/wrendns bash deploy/dhcp/e2e6.sh  (a build with --features e2e)
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
NET=wrendns-dhcp6-e2e-net
CLIENTS_IMG=wrendns-dhcp-clients:e2e
NODE_IMG=wrendns-dhcp6-node:e2e
NODE_CTR=wrendns-dhcp6-node
KEA_CTR=wrendns-dhcp6-kea
CAP_CTR=wrendns-dhcp6-cap
NODE_IP=fd00:52::53
KEA_IP=fd00:52::fe
WORK=$(mktemp -d)
ADMIN_PASSWORD=$(python3 -c "import secrets; print('Admin-' + secrets.token_urlsafe(18))")
SETUP_DONE=

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ "$rc" -ne 0 ]; then
    for c in "$NODE_CTR" "$KEA_CTR" "$CAP_CTR"; do
      echo "--- $c (last 60 lines)"
      docker logs --tail 60 "$c" 2>&1
    done
  fi
  docker rm -f "$NODE_CTR" "$KEA_CTR" "$CAP_CTR" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  docker image rm "$NODE_IMG" >/dev/null 2>&1
  docker run --rm -v "$WORK:/w" --entrypoint rm "$CLIENTS_IMG" -rf /w/data >/dev/null 2>&1
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $1"; }
pass() { echo "ok${1:+ ($1)}"; }
bad() { echo "FAIL: $*" >&2; exit 1; }

step "Build the client image and wrap the node's binary"
docker build -q -t "$CLIENTS_IMG" -f "$HERE/clients.Dockerfile" "$HERE" >/dev/null
bin="${WRENDNS_BIN:-$ROOT/target/bench-fast/wrendns}"
[ -x "$bin" ] || bad "WRENDNS_BIN ($bin) not found; build with --features e2e first"
cp "$bin" "$WORK/wrendns"
cat >"$WORK/Dockerfile" <<'EOF'
FROM ubuntu:24.04
COPY wrendns /usr/local/bin/wrendns
RUN chmod +x /usr/local/bin/wrendns
ENTRYPOINT ["/usr/local/bin/wrendns"]
EOF
docker build -q -t "$NODE_IMG" -f "$WORK/Dockerfile" "$WORK" >/dev/null
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --driver bridge --internal --ipv6 \
  --subnet 198.51.100.0/24 --subnet fd00:52::/64 "$NET" >/dev/null
pass

mkdir -p "$WORK/data"
chmod 0777 "$WORK/data"
cat >"$WORK/wrendns.toml" <<EOF
config_version = 1

[node]
name = "node-a"
data_dir = "/data"

[access]
allowed_networks = ["127.0.0.0/8", "198.51.100.0/24", "::1/128", "fd00:52::/64", "fe80::/10"]

[[listen]]
addr = "[::]:53"
proto = "udp"

[api]
listen = "[::]:8053"

[telemetry.metrics]
listen = "[::]:9153"

[[upstream]]
name = "local-stub"
url = "udp://198.51.100.1:53"

[[upstream_group]]
name = "default"
members = ["local-stub"]

[dhcp.v6]
enabled = true
search = ["home.arpa", "lan.example"]
refresh_secs = 3600
EOF
cat >"$WORK/kea-dhcp6.conf" <<'EOF'
{
  "Dhcp6": {
    "interfaces-config": { "interfaces": ["eth0"] },
    "lease-database": { "type": "memfile", "persist": false },
    "option-data": [{ "name": "dns-servers", "data": "2001:db8::bad" }]
  }
}
EOF

# Run inside a container before anything that binds the link-local address: a new container's is
# `tentative` for a second or more, and nothing can bind it until then.
LINK_READY='until ip -6 -o addr show dev eth0 scope link -tentative | grep -q fe80; do sleep 0.2; done'

curl_in() { docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" -s "$@"; }

start_node() {
  docker rm -f "$NODE_CTR" >/dev/null 2>&1 || true
  docker run -d --name "$NODE_CTR" --network "$NET" --ip6 "$NODE_IP" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE \
    -e WRENDNS_E2E_DHCP_LISTEN_MIN_SECS=2 -e RUST_LOG=info \
    -v "$WORK/wrendns.toml:/etc/wrendns/wrendns.toml:ro" -v "$WORK/data:/data" \
    "$NODE_IMG" run -c /etc/wrendns/wrendns.toml >/dev/null
  local i
  for i in $(seq 1 40); do
    if curl_in -f -o /dev/null "http://[$NODE_IP]:9153/readyz"; then break; fi
    [ "$i" -lt 40 ] || bad "the node did not become ready"
    sleep 0.5
  done
  local setup out
  if [ -z "$SETUP_DONE" ]; then
    setup=$(docker exec "$NODE_CTR" /usr/local/bin/wrendns auth setup-token -c /etc/wrendns/wrendns.toml | tr -d '\r' | sed -n 1p)
    curl_in -f -o /dev/null -H 'Content-Type: application/json' \
      -d "{\"setupToken\":\"$setup\",\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
      "http://[$NODE_IP]:8053/api/v1/auth/setup" || bad "auth setup failed"
    SETUP_DONE=1
  fi
  out=$(curl_in -i -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" "http://[$NODE_IP]:8053/api/v1/auth/login")
  COOKIE=$(sed -n 's/^[Ss]et-[Cc]ookie: \(wrendns_session=[^;]*\).*/\1/p' <<<"$out" | tr -d '\r' | head -n 1)
  CSRF=$(sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p' <<<"$out" | head -n 1)
  [ -n "$COOKIE" ] && [ -n "$CSRF" ] || bad "admin login failed"
  # The node reads its interfaces every 30 seconds, so one whose link-local address was not ready at
  # the start listens on it a little later.
  for i in $(seq 1 80); do
    status=$(api GET /api/v1/dhcp/status)
    if jq -e '.v6.links | any(.listening)' <<<"$status" >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  bad "the node listens on no interface: $status"
}

# Prints the body; the status code goes to $WORK/code.
api() { # method path [body]
  local args=(-w '\n%{http_code}' -X "$1" -H "Cookie: $COOKIE" -H "X-CSRF-Token: $CSRF") out
  if [ -n "${3:-}" ]; then args+=(-H 'Content-Type: application/json' -d "$3"); fi
  out=$(curl_in "${args[@]}" "http://[$NODE_IP]:8053$2")
  tail -n 1 <<<"$out" >"$WORK/code"
  head -n -1 <<<"$out"
}
code() { cat "$WORK/code"; }

# dhcpcd 10 writes under /proc/sys when it starts, which Docker mounts read-only, so the throwaway
# client containers are privileged (as in e2e.sh). The node keeps NET_BIND_SERVICE only.
# dhcpcd asks for settings only (Information-request) and prints what it got; then the addresses.
inform() {
  docker run --rm --network "$NET" --privileged \
    -e LINK_READY="$LINK_READY" --entrypoint sh "$CLIENTS_IMG" -c '
      eval "$LINK_READY"
      cat >/tmp/hook <<"H"
#!/bin/sh
echo "REASON=$reason DNS=${new_dhcp6_name_servers:-} SEARCH=${new_dhcp6_domain_search:-} REFRESH=${new_dhcp6_info_refresh_time:-}"
H
      chmod +x /tmp/hook
      printf "noipv6rs\noption dhcp6_name_servers, dhcp6_domain_search, dhcp6_info_refresh_time\n" >/tmp/conf
      tcpdump -i eth0 -nn -l "udp port 546 or udp port 547" >/tmp/cap 2>/dev/null &
      sleep 1
      timeout 12 dhcpcd -6 -B -d --inform6 -f /tmp/conf -c /tmp/hook eth0 2>&1
      echo "---CAP---"; cat /tmp/cap
      echo "---ADDR---"; ip -6 -o addr show dev eth0'
}

step "AC2: a node that was not switched on answers nothing"
start_node
out=$(inform || true)
grep -q "inf-req" <<<"$out" || bad "the client sent no Information-request: $out"
if grep -q "REASON=INFORM6" <<<"$out"; then bad "answered while listen-only: $out"; fi
status=$(api GET /api/v1/dhcp/status)
jq -e '.v6.state == "listen_only" and .v6.messages.information_request > 0 and .v6.answered == 0' <<<"$status" >/dev/null \
  || bad "unexpected status: $status"
jq -e --arg ip "$NODE_IP" '.v6.links | any(.listening and (.dns == [$ip]))' <<<"$status" >/dev/null \
  || bad "the node's own address is not what devices would get: $status"
pass "heard over multicast, not answered"

step "AC1, AC5: a quiet Kea server is found by Check now, and holds the switch-on back"
docker run -d --name "$KEA_CTR" --network "$NET" --ip6 "$KEA_IP" \
  --cap-add NET_BIND_SERVICE --cap-add NET_RAW \
  -v "$WORK/kea-dhcp6.conf:/etc/kea/kea-dhcp6.conf:ro" \
  --entrypoint sh "$CLIENTS_IMG" -c "$LINK_READY; exec kea-dhcp6 -c /etc/kea/kea-dhcp6.conf" >/dev/null
docker run -d --name "$CAP_CTR" --network "container:$NODE_CTR" --cap-add NET_ADMIN --cap-add NET_RAW \
  --entrypoint tcpdump "$CLIENTS_IMG" -i eth0 -nn -l "udp src port 546" >/dev/null
for i in $(seq 1 60); do
  if docker logs "$KEA_CTR" 2>&1 | grep -q DHCP6_STARTED && docker logs "$CAP_CTR" 2>&1 | grep -q "listening on"; then break; fi
  [ "$i" -lt 60 ] || bad "Kea or the capture did not start"
  sleep 0.5
done
if docker logs "$KEA_CTR" 2>&1 | grep -q DHCPSRV_OPEN_SOCKET_FAIL; then bad "Kea could not listen"; fi
found=$(api POST /api/v1/dhcp/v6/check)
[ "$(code)" = 200 ] || bad "Check now failed: $(code) $found"
[ "$(jq '.servers | length' <<<"$found")" = 1 ] || bad "Check now did not find Kea: $found"
sleep 12
sent=$(docker logs "$CAP_CTR" 2>/dev/null | grep -c "inf-req" || true)
[ "$sent" = 1 ] || bad "one press sent $sent packets"
refused=$(api POST /api/v1/guarded/dhcp-v6-serve/preview '{"value":{"serve":true}}')
[ "$(code)" = 422 ] || bad "expected a refusal, got $(code): $refused"
grep -qF "$(jq -r '.servers[0]' <<<"$found")" <<<"$refused" || bad "the refusal does not name the server: $refused"
pass "one packet for one press; switch-on refused"

step "The guarded switch-on, without the other server"
docker rm -f "$KEA_CTR" "$CAP_CTR" >/dev/null
start_node
sleep 3 # the shortened listen-only time
preview=$(api POST /api/v1/guarded/dhcp-v6-serve/preview '{"value":{"serve":true}}')
[ "$(code)" = 200 ] || bad "preview failed: $(code) $preview"
apply=$(api POST /api/v1/guarded/dhcp-v6-serve \
  "$(jq -c '{previewId, confirm: .phrase, value: {serve: true}}' <<<"$preview")")
[ "$(code)" = 200 ] || bad "switch-on failed: $(code) $apply"
sleep 2
status=$(api GET /api/v1/dhcp/status)
[ "$(jq -r .v6.state <<<"$status")" = answering ] || bad "the node does not answer: $status"
pass

step "AC4: dhcpcd gets the DNS server and the search list from the link-local address, and no address"
out=$(inform || true)
echo "$out"
grep -q "REASON=INFORM6 DNS=$NODE_IP SEARCH=home.arpa lan.example" <<<"$out" || bad "dhcpcd did not get the settings"
grep -qE "IP6 fe80::[0-9a-f:]+\.547 > fe80::[0-9a-f:]+\.546: dhcp6 reply" <<<"$out" || bad "the reply did not come from a link-local address"
if sed -n '/---ADDR---/,$p' <<<"$out" | grep -q "dynamic"; then bad "the client got an address"; fi
pass

step "AC2: a client that wants an address gets no answer"
out=$(docker run --rm --network "$NET" --privileged -e LINK_READY="$LINK_READY" --entrypoint sh "$CLIENTS_IMG" -c '
  eval "$LINK_READY"
  printf "noipv6rs\ninterface eth0\nia_na 1\n" >/tmp/conf
  tcpdump -i eth0 -nn -l "udp port 546 or udp port 547" >/tmp/cap 2>/dev/null &
  sleep 1
  timeout 8 dhcpcd -6 -B -f /tmp/conf eth0 >/dev/null 2>&1
  cat /tmp/cap')
grep -q "solicit" <<<"$out" || bad "the client sent no Solicit: $out"
if grep -qE "advertise|reply" <<<"$out"; then bad "a Solicit was answered: $out"; fi
pass

echo "DHCPv6 end-to-end: all passed"
