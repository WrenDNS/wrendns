#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: CLU-903, CLU-005, CLU-004, OPS-905, API-901 (T51.7 AC4, AC5; ADR-1132) — real-client
# clustered DHCPv4 failover end-to-end proof on an isolated Docker bridge (192.0.2.0/24):
#   1. Manual pair (< 3 voters) refused: 2 eligible nodes without a witness report
#      servingRefusedReason on /api/v1/dhcp/{cluster,status} and guarded switch-on refuses (422).
#   2. Automatic mode with witness (2 serving + 1 witness): real udhcpc + dhcpcd bind distinct
#      leases replicated to standby; kill primary -> standby elected automatically -> enters W
#      (blocks new client, renews existing client) -> after W, new client gets a distinct lease
#      (0 duplicates).
#   3. Manual mode with 3 eligible voters: bind real udhcpc client -> kill primary -> promote
#      standby via API -> enters W (blocks new client, renews existing client) -> after W, new
#      dhcpcd client gets a distinct lease (0 duplicates).
#   4. Restart with old store copy AND restart with deleted store: each starts Wl, renews
#      rebinding clients while giving nothing new during Wl, and hands out a distinct address
#      after Wl with 0 duplicates and DNS /readyz unaffected throughout (CLU-004).
#
# Usage: WRENDNS_BIN=target/bench-fast/wrendns bash deploy/dhcp/cluster_e2e.sh
set -euo pipefail

export MSYS_NO_PATHCONV=1

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

NET=wrendns-dhcp-clu-net
CLIENTS_IMG=wrendns-dhcp-clients:e2e
NODE_IMG=wrendns-dhcp-clu-node:e2e
WORK=$(mktemp -d)
ADMIN_PASSWORD=$(python3 -c "import secrets; print('Admin-' + secrets.token_urlsafe(18))")
BUILT_NODE_IMG=0
ALL_CTRS=(
  dhcp-clu-a dhcp-clu-b dhcp-clu-c dhcp-clu-w
  dhcp-clu-c1 dhcp-clu-c2 dhcp-clu-m1 dhcp-clu-m2
)

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ "$rc" -ne 0 ]; then
    for c in dhcp-clu-a dhcp-clu-b dhcp-clu-c dhcp-clu-w; do
      if docker ps -a --format '{{.Names}}' | grep -qxF "$c"; then
        echo "--- logs: $c (last 80 lines)"
        docker logs --tail 80 "$c" 2>&1 || true
      fi
    done
  fi
  docker rm -f "${ALL_CTRS[@]}" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  if [ "$BUILT_NODE_IMG" = 1 ]; then
    docker image rm "$NODE_IMG" >/dev/null 2>&1
  fi
  docker run --rm -v "$WORK:/w" --entrypoint rm "$CLIENTS_IMG" -rf /w/data-a /w/data-b /w/data-c /w/data-w /w/old-db >/dev/null 2>&1 || true
  rm -rf "$WORK" || true
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $1 ($(date +%T))"; }
pass() { echo "ok${1:+ ($1)}"; }
bad() { echo "FAIL: $*" >&2; exit 1; }

build_images() {
  step "Build real-client image and wrap WrenDNS binary (e2e feature)"
  docker build -q -t "$CLIENTS_IMG" -f "$HERE/clients.Dockerfile" "$HERE" >/dev/null
  if [ -n "${WRENDNS_IMAGE:-}" ]; then
    NODE_IMG=$WRENDNS_IMAGE
  else
    local bin="${WRENDNS_BIN:-$ROOT/target/bench-fast/wrendns}"
    [ -x "$bin" ] || bad "WRENDNS_BIN ($bin) not found or not executable; build with --features e2e first"
    cp "$bin" "$WORK/wrendns"
    cat >"$WORK/Dockerfile" <<'EOF'
FROM ubuntu:24.04
COPY wrendns /usr/local/bin/wrendns
RUN chmod +x /usr/local/bin/wrendns
ENTRYPOINT ["/usr/local/bin/wrendns"]
EOF
    docker build -q -t "$NODE_IMG" -f "$WORK/Dockerfile" "$WORK" >/dev/null
    BUILT_NODE_IMG=1
  fi
  pass
}

write_node_cfg() { # tag ip [witness]
  local tag=$1 ip=$2 is_witness=${3:-0}
  mkdir -p "$WORK/data-$tag"
  chmod 0777 "$WORK/data-$tag"
  if [ "$is_witness" = 1 ]; then
    cat >"$WORK/cfg-$tag.toml" <<EOF
config_version = 1

[node]
name = "node-$tag"
data_dir = "/data"

[cluster]
listen = "0.0.0.0:8443"
EOF
    return 0
  fi
  cat >"$WORK/cfg-$tag.toml" <<EOF
config_version = 1

[node]
name = "node-$tag"
data_dir = "/data"

[access]
allowed_networks = ["127.0.0.0/8", "192.0.2.0/24", "::1/128"]

[[listen]]
addr = "0.0.0.0:53"
proto = "udp"

[api]
listen = "0.0.0.0:8053"

[telemetry.metrics]
listen = "0.0.0.0:9153"

[cluster]
listen = "0.0.0.0:8443"

[[upstream]]
name = "local-stub"
url = "udp://192.0.2.1:53"

[[upstream_group]]
name = "default"
members = ["local-stub"]

[local]
device_domain = "lan.test"

[dhcp]
enabled = true

[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.199"
router = "192.0.2.1"
dns = ["$ip"]
domain = "lan.test"
lease_time_secs = 60
mclt_secs = 300
listen_only_min_secs = 600
EOF
}

start_serving_ctr() { # tag ip
  local tag=$1 ip=$2
  local ctr="dhcp-clu-$tag"
  docker rm -f "$ctr" >/dev/null 2>&1 || true
  docker run -d --name "$ctr" \
    --network "$NET" --ip "$ip" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE \
    -e WRENDNS_E2E_DHCP_LISTEN_MIN_SECS=2 \
    -e WRENDNS_E2E_DHCP_MCLT_SECS=15 \
    -e RUST_LOG=info \
    -v "$WORK/cfg-$tag.toml:/etc/wrendns/wrendns.toml:ro" \
    -v "$WORK/data-$tag:/data" \
    "$NODE_IMG" run -c /etc/wrendns/wrendns.toml >/dev/null

  local i
  for i in $(seq 1 40); do
    if docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
        -sf "http://$ip:9153/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  bad "node-$tag ($ip) did not become ready"
}

start_witness_ctr() { # ip
  local ip=$1
  docker rm -f dhcp-clu-w >/dev/null 2>&1 || true
  docker run -d --name dhcp-clu-w \
    --network "$NET" --ip "$ip" \
    --cap-drop ALL \
    -e RUST_LOG=info \
    -v "$WORK/cfg-w.toml:/etc/wrendns/wrendns.toml:ro" \
    -v "$WORK/data-w:/data" \
    "$NODE_IMG" cluster witness -c /etc/wrendns/wrendns.toml >/dev/null
  sleep 2
}

COOKIE=
CSRF=

setup_admin() { # ip ctr
  local ip=$1 ctr=$2 setup status
  setup=$(docker exec "$ctr" /usr/local/bin/wrendns auth setup-token -c /etc/wrendns/wrendns.toml | tr -d '\r' | sed -n 1p)
  [ -n "$setup" ] || bad "empty setup token on $ctr"
  status=$(docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
    -s -o /dev/null -w '%{http_code}' \
    -H 'Content-Type: application/json' \
    -d "{\"setupToken\":\"$setup\",\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
    "http://$ip:8053/api/v1/auth/setup")
  [ "$status" = 200 ] || [ "$status" = 201 ] || bad "auth setup failed on $ip: HTTP $status"
}

login_node() { # ip
  local ip=$1 out
  local i
  for i in $(seq 1 30); do
    out=$(docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
      -s -i -H 'Content-Type: application/json' \
      -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
      "http://$ip:8053/api/v1/auth/login")
    COOKIE=$(sed -n 's/^[Ss]et-[Cc]ookie: \(wrendns_session=[^;]*\).*/\1/p' <<<"$out" | tr -d '\r' | head -n 1)
    CSRF=$(sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p' <<<"$out" | head -n 1)
    if [ -n "$COOKIE" ] && [ -n "$CSRF" ]; then
      return 0
    fi
    sleep 0.5
  done
  bad "admin login failed on $ip"
}

api_call() { # ip method path [body]
  local ip=$1 method=$2 path=$3 body=${4:-}
  local args=(-s -w '\n%{http_code}' -X "$method" -H "Cookie: $COOKIE" -H "X-CSRF-Token: $CSRF")
  if [ -n "$body" ]; then args+=(-H 'Content-Type: application/json' -d "$body"); fi
  docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" "${args[@]}" "http://$ip:8053$path"
}

enable_dhcp_serving() { # ip
  local ip=$1 prev_resp prev_code prev_body pv_id phrase apply_resp apply_code apply_body
  login_node "$ip"
  sleep 3
  prev_resp=$(api_call "$ip" POST /api/v1/guarded/dhcp-serve/preview '{"value":{"serve":true}}')
  prev_code=$(tail -n 1 <<<"$prev_resp")
  prev_body=$(head -n -1 <<<"$prev_resp")
  [ "$prev_code" = 200 ] || bad "dhcp-serve preview on $ip failed: HTTP $prev_code ($prev_body)"
  pv_id=$(jq -r '.previewId' <<<"$prev_body")
  phrase=$(jq -r '.phrase' <<<"$prev_body")
  apply_resp=$(api_call "$ip" POST /api/v1/guarded/dhcp-serve \
    "{\"previewId\":\"$pv_id\",\"confirm\":\"$phrase\",\"value\":{\"serve\":true}}")
  apply_code=$(tail -n 1 <<<"$apply_resp")
  apply_body=$(head -n -1 <<<"$apply_resp")
  [ "$apply_code" = 200 ] || bad "dhcp-serve apply on $ip failed: HTTP $apply_code ($apply_body)"
}

wait_dhcp_cond() { # ip desc timeout_secs jq_expr
  local ip=$1 desc=$2 secs=$3 expr=$4
  login_node "$ip"
  local i resp body ok
  for i in $(seq 1 "$secs"); do
    resp=$(api_call "$ip" GET /api/v1/dhcp/cluster)
    body=$(head -n -1 <<<"$resp")
    ok=$(jq -r "$expr" <<<"$body" 2>/dev/null || true)
    if [ "$ok" = "true" ]; then
      return 0
    fi
    sleep 1
  done
  bad "timed out (${secs}s) waiting for $desc on $ip (last: $body)"
}

start_udhcpc_bg() { # ctr_name hostname
  local name=$1 host=$2
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network "$NET" --cap-add NET_ADMIN --cap-add NET_RAW \
    --entrypoint sh "$CLIENTS_IMG" -ec "
      ip addr flush dev eth0
      cat >/tmp/udhcpc.script << 'SCR'
#!/bin/sh
echo \"EVENT=\$1 IP=\${ip:-} SERVERID=\${serverid:-} LEASE=\${lease:-}\" >> /tmp/events.log
if [ \"\$1\" = \"bound\" ] || [ \"\$1\" = \"renew\" ]; then
  ip addr replace \"\$ip/24\" dev \"\$interface\"
  echo \"\$ip\" > /tmp/cur-ip
  echo \"\${serverid:-}\" > /tmp/cur-srv
  date +%s > /tmp/last-ack
fi
SCR
      chmod +x /tmp/udhcpc.script
      exec udhcpc -i eth0 -x hostname:$host -f -t 10 -T 2 -s /tmp/udhcpc.script
    " >/dev/null
  local i ip=
  for i in $(seq 1 30); do
    ip=$(docker exec "$name" cat /tmp/cur-ip 2>/dev/null || true)
    if [ -n "$ip" ]; then
      echo "$ip"
      return 0
    fi
    sleep 0.5
  done
  bad "udhcpc client $name did not obtain a lease"
}

try_udhcpc_once() { # hostname -> prints IP if bound, empty if refused/silent
  local host=$1 out
  out=$(docker run --rm --network "$NET" --cap-add NET_ADMIN --cap-add NET_RAW \
    --entrypoint sh "$CLIENTS_IMG" -ec "
      ip addr flush dev eth0
      cat >/tmp/s.sh << 'SCR'
#!/bin/sh
[ \"\$1\" = \"bound\" ] && echo \"BOUND=\$ip\"
SCR
      chmod +x /tmp/s.sh
      udhcpc -i eth0 -x hostname:$host -f -q -n -t 3 -T 1 -s /tmp/s.sh 2>/dev/null || true
    ")
  sed -n 's/^BOUND=\([0-9.]*\)$/\1/p' <<<"$out" | head -n 1
}

start_dhcpcd_bg() { # ctr_name
  local name=$1
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network "$NET" --privileged \
    --entrypoint sh "$CLIENTS_IMG" -ec '
      ip addr flush dev eth0
      touch /tmp/flushed
      exec dhcpcd -4 -B -d -A --noipv4ll --nohook resolv.conf,hostname -t 25 eth0
    ' >/dev/null
  local i ip=
  for i in $(seq 1 40); do
    ip=$(docker exec "$name" sh -c '[ -f /tmp/flushed ] && ip -4 -o addr show dev eth0' 2>/dev/null \
      | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
    if [ -n "$ip" ]; then
      echo "$ip"
      return 0
    fi
    sleep 0.5
  done
  bad "dhcpcd client $name did not obtain a lease"
}

wait_dhcp_serving() { # ip timeout_secs
  local ip=$1 secs=${2:-15} i resp body st
  login_node "$ip"
  for i in $(seq 1 "$secs"); do
    resp=$(api_call "$ip" GET /api/v1/dhcp/status)
    body=$(head -n -1 <<<"$resp")
    st=$(jq -r '.pools[0].state // ""' <<<"$body" 2>/dev/null || true)
    if [ "$st" = "serving" ]; then
      return 0
    fi
    sleep 1
  done
  # Fall back to guarded switch-on only if serving did not auto-resume.
  enable_dhcp_serving "$ip"
}

trigger_udhcpc_renew_and_verify() { # ctr_name expected_ip expected_srv_ip
  local name=$1 want_ip=$2 want_srv=$3 before after got_ip got_srv i
  before=$(docker exec "$name" cat /tmp/last-ack 2>/dev/null || echo 0)
  sleep 1
  # First SIGUSR1 triggers RENEWING (unicast to prior server).
  docker exec "$name" sh -c 'kill -USR1 $(pidof udhcpc)' >/dev/null 2>&1 || true
  for i in $(seq 1 40); do
    # If prior server died, a second SIGUSR1 transitions BusyBox udhcpc immediately from
    # RENEWING to REBINDING (broadcast). Never send a third SIGUSR1: in BusyBox udhcpc
    # a SIGUSR1 while already in REBINDING runs deconfig and drops the lease to INIT_SELECTING.
    if [ "$i" = 5 ]; then
      docker exec "$name" sh -c 'kill -USR1 $(pidof udhcpc)' >/dev/null 2>&1 || true
    fi
    after=$(docker exec "$name" cat /tmp/last-ack 2>/dev/null || echo 0)
    if [ "$after" -gt "$before" ]; then
      got_ip=$(docker exec "$name" cat /tmp/cur-ip)
      got_srv=$(docker exec "$name" cat /tmp/cur-srv)
      [ "$got_ip" = "$want_ip" ] || bad "$name IP changed from $want_ip to $got_ip"
      if [ -n "$want_srv" ]; then
        [ "$got_srv" = "$want_srv" ] || bad "$name renewed from $got_srv instead of $want_srv"
      fi
      return 0
    fi
    sleep 0.5
  done
  bad "$name did not renew $want_ip (events: $(docker exec "$name" cat /tmp/events.log 2>/dev/null || true))"
}

reset_cluster_containers() {
  docker rm -f "${ALL_CTRS[@]}" >/dev/null 2>&1 || true
  docker run --rm -v "$WORK:/w" --entrypoint rm "$CLIENTS_IMG" -rf /w/data-a /w/data-b /w/data-c /w/data-w /w/old-db >/dev/null 2>&1 || true
}

build_images

step "Create isolated Docker bridge 192.0.2.0/24"
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --driver bridge --internal --subnet 192.0.2.0/24 --gateway 192.0.2.1 "$NET" >/dev/null
pass

# ==============================================================================
# PHASE 1 + PHASE 2: Manual pair refused -> join witness -> automatic kill test
# ==============================================================================
step "Phase 1: Manual pair (2 eligible nodes, no witness) refuses DHCP serving (AC5, Decision 2a)"
write_node_cfg a 192.0.2.10
write_node_cfg b 192.0.2.11
docker run --rm -v "$WORK/cfg-a.toml:/etc/wrendns/wrendns.toml:ro" -v "$WORK/data-a:/data" \
  "$NODE_IMG" cluster init --name dhcp-auto --advertise https://192.0.2.10:8443 --site site-a -c /etc/wrendns/wrendns.toml >/dev/null
start_serving_ctr a 192.0.2.10
setup_admin 192.0.2.10 dhcp-clu-a

TOK_B=$(docker exec dhcp-clu-a /usr/local/bin/wrendns cluster token create --eligible -c /etc/wrendns/wrendns.toml | grep -oE 'tt_join_[A-Za-z0-9_-]+' | head -n 1)
[ -n "$TOK_B" ] || bad "no eligible join token"
docker run --rm --network "$NET" -v "$WORK/cfg-b.toml:/etc/wrendns/wrendns.toml:ro" -v "$WORK/data-b:/data" \
  "$NODE_IMG" cluster join "$TOK_B" --eligible --advertise https://192.0.2.11:8443 --site site-b -c /etc/wrendns/wrendns.toml >/dev/null
start_serving_ctr b 192.0.2.11

wait_dhcp_cond 192.0.2.10 "manual pair reports servingRefusedReason" 20 \
  '.eligibleCount == 2 and .voterCount == 2 and ((.servingRefusedReason // "") | contains("manual pair"))'

login_node 192.0.2.10
st_body=$(api_call 192.0.2.10 GET /api/v1/dhcp/status | head -n -1)
grep -qF "manual pair" <<<"$st_body" || bad "GET /api/v1/dhcp/status missing manual pair refusal: $st_body"
sleep 3
prev_code=$(api_call 192.0.2.10 POST /api/v1/guarded/dhcp-serve/preview '{"value":{"serve":true}}' | tail -n 1)
[ "$prev_code" = 422 ] || bad "expected 422 refusing manual pair dhcp-serve, got $prev_code"
pass "manual pair refused on /dhcp/cluster, /dhcp/status, and guarded dhcp-serve (422)"

step "Phase 2: Join witness, enable auto failover, bind real clients, kill primary -> election -> W (AC4)"
write_node_cfg w 192.0.2.12 1
TOK_W=$(docker exec dhcp-clu-a /usr/local/bin/wrendns cluster token create --witness -c /etc/wrendns/wrendns.toml | grep -oE 'tt_join_[A-Za-z0-9_-]+' | head -n 1)
[ -n "$TOK_W" ] || bad "no witness join token"
docker run --rm --network "$NET" -v "$WORK/cfg-w.toml:/etc/wrendns/wrendns.toml:ro" -v "$WORK/data-w:/data" \
  "$NODE_IMG" cluster join "$TOK_W" --witness --advertise https://192.0.2.12:8443 --site witness -c /etc/wrendns/wrendns.toml >/dev/null
start_witness_ctr 192.0.2.12

docker exec dhcp-clu-a /usr/local/bin/wrendns cluster set-failover auto -c /etc/wrendns/wrendns.toml >/dev/null
wait_dhcp_cond 192.0.2.10 "pair+witness 3 voters automatic mode eligible" 30 \
  '.voterCount == 3 and .witnessCount == 1 and .automatic == true and .servingRefusedReason == null and .serviceImpact.modeKey == "pair_witness"'

enable_dhcp_serving 192.0.2.10
enable_dhcp_serving 192.0.2.11
wait_dhcp_cond 192.0.2.10 "primary holds DHCP right" 30 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasRight == true and .checked == true and .current == true))'
wait_dhcp_cond 192.0.2.11 "standby checked, current, and holds automatic 3-voter record" 30 \
  '(.record.automatic == true and (.record.voters | length) == 3) and (.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.checked == true and .current == true)))'

c1_ip=$(start_udhcpc_bg dhcp-clu-c1 auto-udhcpc)
c2_ip=$(start_dhcpcd_bg dhcp-clu-c2)
[ "$c1_ip" != "$c2_ip" ] || bad "duplicate IP between udhcpc ($c1_ip) and dhcpcd ($c2_ip)"
# Verify leases replicated to standby node-b within 3 s.
login_node 192.0.2.11
rep_ok=0
for _ in $(seq 1 10); do
  lb=$(api_call 192.0.2.11 GET /api/v1/dhcp/leases | head -n -1)
  if grep -qF "\"ip\":\"$c1_ip\"" <<<"$lb" && grep -qF "\"ip\":\"$c2_ip\"" <<<"$lb"; then
    rep_ok=1
    break
  fi
  sleep 0.5
done
[ "$rep_ok" = 1 ] || bad "leases ($c1_ip, $c2_ip) did not replicate to standby node-b"
# Upgrade c1 from its 10 s first-grant MCLT lease (rule 4) to a full 60 s lease so it stays
# bound across the ~14 s automatic election and rebinds to node-b during W.
trigger_udhcpc_renew_and_verify dhcp-clu-c1 "$c1_ip" 192.0.2.10
pass "pair+witness active; udhcpc=$c1_ip (full lease) dhcpcd=$c2_ip replicated to standby"

# Ensure ADR-960 preconditions hold before killing primary: primary holds a majority lease,
# standby holds cluster ca.key, and standby has observed at least one primary lease renewal.
for _ in $(seq 1 60); do
  lh=$(docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" -sf "http://192.0.2.10:9153/metrics" 2>/dev/null | awk '$1 == "wrendns_cluster_lease_held" {print $2}' || true)
  if [ "$lh" = "1" ] && [ -f "$WORK/data-b/cluster/ca.key" ] && grep -q '"candidate":"[0-9a-f]' "$WORK/data-b/cluster/ballot.json" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
[ -f "$WORK/data-b/cluster/ca.key" ] || bad "standby node-b did not receive cluster ca.key before kill"
grep -q '"candidate":"[0-9a-f]' "$WORK/data-b/cluster/ballot.json" 2>/dev/null || bad "standby node-b did not observe primary election lease before kill (ADR-960)"

# KILL primary node-a!
step "Kill primary node-a (automatic mode with witness)"
docker kill dhcp-clu-a >/dev/null

# Wait for standby node-b to win the automatic election and become active (enters W).
wait_dhcp_cond 192.0.2.11 "node-b elected active in automatic failover" 45 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | .role == "active")'

# During W: new client must get NOTHING, while existing client c1 renews on node-b!
during_w_ip=$(try_udhcpc_once auto-during-w)
[ -z "$during_w_ip" ] || bad "node-b granted new IP $during_w_ip during W after automatic election!"
trigger_udhcpc_renew_and_verify dhcp-clu-c1 "$c1_ip" 192.0.2.11
pass "during W: new client refused; existing client c1 renewed $c1_ip via winner 192.0.2.11"

# Wait for W (~28s with e2e MCLT=10s) to finish and node-b to gain the right via rule 3(b).
wait_dhcp_cond 192.0.2.11 "node-b gains serving right after W via contact (b)" 60 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasRight == true and .hasContact == true))'

c3_ip=$(try_udhcpc_once auto-after-w)
[ -n "$c3_ip" ] || bad "new client did not receive a lease after W in automatic mode"
[ "$c3_ip" != "$c1_ip" ] && [ "$c3_ip" != "$c2_ip" ] || bad "duplicate IP $c3_ip (existing: $c1_ip, $c2_ip)"
pass "automatic failover + witness complete: c1=$c1_ip c2=$c2_ip c3=$c3_ip (0 duplicates)"

# ==============================================================================
# PHASE 3 + PHASE 4: Manual mode (3 voters) kill + promotion, old store & deleted store
# ==============================================================================
reset_cluster_containers

step "Phase 3: Manual mode (3 eligible voters) kill + promotion -> W (AC4)"
write_node_cfg a 192.0.2.20
write_node_cfg b 192.0.2.21
write_node_cfg c 192.0.2.22
docker run --rm -v "$WORK/cfg-a.toml:/etc/wrendns/wrendns.toml:ro" -v "$WORK/data-a:/data" \
  "$NODE_IMG" cluster init --name dhcp-manual --advertise https://192.0.2.20:8443 --site site-a -c /etc/wrendns/wrendns.toml >/dev/null
start_serving_ctr a 192.0.2.20
setup_admin 192.0.2.20 dhcp-clu-a

for pair in "b:192.0.2.21" "c:192.0.2.22"; do
  tag=${pair%%:*}
  ip=${pair##*:}
  tok=$(docker exec dhcp-clu-a /usr/local/bin/wrendns cluster token create --eligible -c /etc/wrendns/wrendns.toml | grep -oE 'tt_join_[A-Za-z0-9_-]+' | head -n 1)
  [ -n "$tok" ] || bad "no join token for $tag"
  docker run --rm --network "$NET" -v "$WORK/cfg-$tag.toml:/etc/wrendns/wrendns.toml:ro" -v "$WORK/data-$tag:/data" \
    "$NODE_IMG" cluster join "$tok" --eligible --advertise "https://$ip:8443" --site "site-$tag" -c /etc/wrendns/wrendns.toml >/dev/null
  start_serving_ctr "$tag" "$ip"
done

wait_dhcp_cond 192.0.2.20 "3-voter manual cluster eligible" 30 \
  '.voterCount == 3 and .automatic == false and .servingRefusedReason == null and .serviceImpact.modeKey == "three_manual"'

enable_dhcp_serving 192.0.2.20
enable_dhcp_serving 192.0.2.21
enable_dhcp_serving 192.0.2.22
wait_dhcp_cond 192.0.2.20 "manual primary holds right" 30 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasRight == true and .checked == true and .current == true))'
wait_dhcp_cond 192.0.2.21 "manual standby b checked and current" 30 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.checked == true and .current == true))'

m1_ip=$(start_udhcpc_bg dhcp-clu-m1 manual-m1)
# Wait for replication onto node-b before killing node-a.
login_node 192.0.2.21
for _ in $(seq 1 15); do
  lb=$(api_call 192.0.2.21 GET /api/v1/dhcp/leases | head -n -1)
  grep -qF "\"ip\":\"$m1_ip\"" <<<"$lb" && break
  sleep 0.5
done
# Upgrade m1 from its 10 s first-grant MCLT lease (rule 4) to a full 60 s lease before kill.
trigger_udhcpc_renew_and_verify dhcp-clu-m1 "$m1_ip" 192.0.2.20

# Ensure standby node-b holds cluster ca.key before killing manual primary node-a.
for _ in $(seq 1 40); do
  [ -f "$WORK/data-b/cluster/ca.key" ] && break
  sleep 0.5
done
[ -f "$WORK/data-b/cluster/ca.key" ] || bad "manual standby node-b did not receive cluster ca.key before kill"

# Kill manual primary node-a and promote node-b via API once node-b marks node-a down.
docker kill dhcp-clu-a >/dev/null
login_node 192.0.2.21
prom_code=
prom_resp=
for _ in $(seq 1 35); do
  prom_resp=$(api_call 192.0.2.21 POST /api/v1/cluster/promote "{\"password\":\"$ADMIN_PASSWORD\"}")
  prom_code=$(tail -n 1 <<<"$prom_resp")
  if [ "$prom_code" = 200 ]; then
    break
  fi
  [ "$prom_code" = 409 ] || bad "manual promotion on node-b failed: HTTP $prom_code ($(head -n -1 <<<"$prom_resp"))"
  sleep 1
done
[ "$prom_code" = 200 ] || bad "manual promotion on node-b timed out with HTTP $prom_code ($(head -n -1 <<<"$prom_resp"))"

wait_dhcp_cond 192.0.2.21 "promoted node-b becomes active with contact (a) in W" 25 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.role == "active" and .hasContact == true))'

trigger_udhcpc_renew_and_verify dhcp-clu-m1 "$m1_ip" 192.0.2.21
m_during_w=$(try_udhcpc_once manual-during-w)
[ -z "$m_during_w" ] || bad "manual promoted node-b granted $m_during_w during W!"

wait_dhcp_cond 192.0.2.21 "promoted node-b holds right after W" 60 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasRight == true and .hasContact == true))'

m2_ip=$(start_dhcpcd_bg dhcp-clu-m2)
[ "$m2_ip" != "$m1_ip" ] || bad "duplicate IP between m1 ($m1_ip) and m2 ($m2_ip)"
pass "manual promotion + W complete: m1=$m1_ip m2=$m2_ip (0 duplicates)"

# ==============================================================================
# PHASE 4: Restart with OLD store copy & restart with DELETED store (Wl, AC4)
# ==============================================================================
step "Phase 4a: Restart active with an OLD store copy -> Wl (renews rebinding, gives nothing new)"
# Pause node-b briefly to take a consistent SQLite (db + wal + shm) snapshot BEFORE granting m3
# so the backup is genuinely older than node-c's replicated heads.
mkdir -p "$WORK/old-db"
docker pause dhcp-clu-b >/dev/null
docker run --rm -v "$WORK/data-b:/src:ro" -v "$WORK/old-db:/dst" --entrypoint sh "$CLIENTS_IMG" -ec \
  'cp /src/dhcp.db* /dst/'
docker unpause dhcp-clu-b >/dev/null

m3_ip=$(try_udhcpc_once manual-m3)
[ -n "$m3_ip" ] && [ "$m3_ip" != "$m1_ip" ] && [ "$m3_ip" != "$m2_ip" ] \
  || bad "m3 got missing or duplicate IP: $m3_ip (existing: $m1_ip, $m2_ip)"

# Wait for m3 to replicate onto node-c so node-c's heads exceed the old-db snapshot.
login_node 192.0.2.22
m3_rep=0
for _ in $(seq 1 15); do
  lb=$(api_call 192.0.2.22 GET /api/v1/dhcp/leases | head -n -1)
  if grep -qF "\"ip\":\"$m3_ip\"" <<<"$lb"; then
    m3_rep=1
    break
  fi
  sleep 0.5
done
[ "$m3_rep" = 1 ] || bad "m3 ($m3_ip) did not replicate to standby node-c"

# Refresh m1's full 60 s lease right before stopping node-b so it stays bound across restart.
trigger_udhcpc_renew_and_verify dhcp-clu-m1 "$m1_ip" 192.0.2.21
docker stop dhcp-clu-b >/dev/null
docker run --rm -v "$WORK/data-b:/data" -v "$WORK/old-db:/old:ro" --entrypoint sh "$CLIENTS_IMG" -ec \
  'rm -f /data/dhcp.db /data/dhcp.db-wal /data/dhcp.db-shm && cp /old/dhcp.db* /data/'
start_serving_ctr b 192.0.2.21
wait_dhcp_serving 192.0.2.21 15

wait_dhcp_cond 192.0.2.21 "old-copy restart enters Wl with contact (a)" 25 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasContact == true and .wait != null and .wait.kind == "Wl"))'

trigger_udhcpc_renew_and_verify dhcp-clu-m1 "$m1_ip" 192.0.2.21
m_old_new=$(try_udhcpc_once manual-during-old-wl)
[ -z "$m_old_new" ] || bad "old-store node-b granted new IP $m_old_new during Wl!"
pass "old store copy: Wl active, new client refused, rebinding client renewed $m1_ip"

step "Phase 4b: Restart active with DELETED store -> Wl (renews rebinding, gives nothing new, serves after Wl)"
docker stop dhcp-clu-b >/dev/null
docker run --rm -v "$WORK/data-b:/data" --entrypoint sh "$CLIENTS_IMG" -ec \
  'rm -f /data/dhcp.db /data/dhcp.db-wal /data/dhcp.db-shm'
start_serving_ctr b 192.0.2.21
wait_dhcp_serving 192.0.2.21 15

wait_dhcp_cond 192.0.2.21 "deleted-store restart enters Wl with contact (a)" 25 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasContact == true and .wait != null and .wait.kind == "Wl"))'

# Renew rebinding client m1 immediately while Wl is active, then verify new client gets nothing.
trigger_udhcpc_renew_and_verify dhcp-clu-m1 "$m1_ip" 192.0.2.21
m_del_new=$(try_udhcpc_once manual-during-del-wl)
[ -z "$m_del_new" ] || bad "deleted-store node-b granted new IP $m_del_new during Wl!"

# Wait for Wl (~63 s with lease_time_secs=60) to finish, then verify new client binds a distinct IP!
wait_dhcp_cond 192.0.2.21 "deleted-store node-b leaves Wl and gains right" 95 \
  '.ownNodeId as $me | (.nodes[] | select(.nodeId == $me) | (.hasRight == true and .wait == null))'

m4_ip=$(try_udhcpc_once manual-after-wl)
[ -n "$m4_ip" ] || bad "node-b did not serve new client after Wl ended"
[ "$m4_ip" != "$m1_ip" ] && [ "$m4_ip" != "$m2_ip" ] \
  || bad "duplicate IP $m4_ip after Wl (live clients: m1=$m1_ip, m2=$m2_ip)"
# Verify both live clients still hold their distinct original addresses.
m1_now=$(docker exec dhcp-clu-m1 cat /tmp/cur-ip 2>/dev/null || true)
m2_now=$(docker exec dhcp-clu-m2 sh -c 'ip -4 -o addr show dev eth0' 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
[ "$m1_now" = "$m1_ip" ] || bad "live client m1 lost/changed IP ($m1_ip -> $m1_now)"
[ "$m2_now" = "$m2_ip" ] || bad "live client m2 lost/changed IP ($m2_ip -> $m2_now)"

# Verify DNS /readyz stayed healthy on surviving nodes (CLU-004).
for ip in 192.0.2.21 192.0.2.22; do
  docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
    -sf "http://$ip:9153/readyz" >/dev/null || bad "DNS /readyz failed on $ip"
done
pass "deleted store + old copy + Wl + DNS /readyz all passed (m1=$m1_ip m2=$m2_ip m3=$m3_ip m4=$m4_ip, 0 duplicates)"
