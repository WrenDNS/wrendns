#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: CLD-901, CLD-902, CLU-004 (T36.5 Step B8; AC 1, 7) — 3-node Docker Compose acceptance test
# for WrenDNS Cloud enrolment, primary countersigning, live tunnel health/metrics, DNS isolation
# while the cloud broker is paused, and cluster-wide unlink/Disconnect confirmation.
#
#   1. Bring up fake-cloud (standalone fake portal + fake broker) and the 3-node cluster.
#   2. Verify every node starts unlinked with zero wrendns_cloud_* metrics emitted (CLD-901).
#   3. Start a single RFC 8628 device-code link on primary against https://fake-cloud.cluster3.test:8444/link/v1/,
#      verify both replicas' key fingerprints appear in the preview, approve once in fake-cloud,
#      and poll until complete.
#   4. Verify all 3 containers obtain individual Ed25519 certificates (primary via portal, both
#      replicas via primary countersigning over mTLS), dial fake-cloud:8445, report
#      `wrendns_cloud_tunnel_up 1`, report linked=true / tunnelUp=true in GET /api/v1/cloud/status,
#      and publish `NodeNames` for all 3 members.
#   5. Pause fake-cloud (`CLU-004`): verify DNS queries for a local record keep answering NOERROR
#      with zero SERVFAIL/TIMEOUT across all 3 containers while the broker is unreachable; unpause
#      and verify all 3 tunnels recover to `wrendns_cloud_tunnel_up 1`.
#   6. Call POST /api/v1/cloud/unlink on primary: verify all 3 members send Disconnect, receive
#      broker confirmation (`Close{removed}`), and drop `wrendns_cloud_tunnel_up` to 0 within 5 s
#      while DNS keeps answering on all 3 containers.
#
# Usage: deploy/cluster3/cloud_e2e.sh
#        WRENDNS_IMAGE=wrendns:cluster3-test deploy/cluster3/cloud_e2e.sh
set -euo pipefail

export MSYS_NO_PATHCONV=1

HERE=$(cd "$(dirname "$0")" && pwd)
HERE_W=$HERE
if command -v cygpath >/dev/null 2>&1; then HERE_W=$(cygpath -m "$HERE"); fi
PROJECT=wrendns-cluster3-cloud
BUILT_IMAGE=
if [ -n "${WRENDNS_IMAGE:-}" ]; then
  IMAGE=$WRENDNS_IMAGE
else
  IMAGE=wrendns:cluster3-test
  BUILT_IMAGE=$IMAGE
fi
export WRENDNS_IMAGE=$IMAGE
COMPOSE=(docker compose -p "$PROJECT" -f "$HERE_W/compose.yaml" -f "$HERE_W/compose-cloud.yaml")
PY=(python3 "$HERE_W/probe.py")
NODES=(primary replica-a replica-b)
declare -A DNS=([primary]=2153 [replica-a]=2253 [replica-b]=2353)
declare -A API=([primary]=8153 [replica-a]=8253 [replica-b]=8353)
declare -A MET=([primary]=9163 [replica-a]=9263 [replica-b]=9363)
PORTAL_BASE="https://fake-cloud.cluster3.test:8444/link/v1/"
FAKE_CTL="http://127.0.0.1:8446"

E=$(mktemp -d)
E_PY=$E
if command -v cygpath >/dev/null 2>&1; then E_PY=$(cygpath -m "$E"); fi

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ "$rc" -ne 0 ]; then
    echo "--- fake-cloud state"
    curl -s --max-time 3 "$FAKE_CTL/_e2e/state" 2>&1 || true
    echo ""
    echo "--- fake-cloud logs (last 100 lines)"
    "${COMPOSE[@]}" logs --no-color --tail 100 fake-cloud 2>&1 | sed 's/^/    /'
    for n in "${NODES[@]}"; do
      echo "--- $n cloud status"
      call "$n" GET /api/v1/cloud/status
      printf '%s\n' "$RB" | sed 's/^/    /'
      echo "--- $n logs (last 120 lines)"
      "${COMPOSE[@]}" logs --no-color --tail 120 "$n" 2>&1 | sed 's/^/    /'
    done
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
      echo "::error title=deploy/cluster3/cloud_e2e.sh::the 3-node cloud e2e run failed (logs above)"
    fi
  fi
  "${COMPOSE[@]}" unpause >/dev/null 2>&1
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1
  if [ "${KEEP:-}" != 1 ]; then
    if [ -n "$BUILT_IMAGE" ]; then docker image rm "$BUILT_IMAGE" >/dev/null 2>&1; fi
    docker image rm wrendns:cluster3-fake-cloud >/dev/null 2>&1
    rm -rf "$E"
  fi
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $1 ($(date +%T))"; }
pass() { echo "ok${1:+ ($1)}"; }
bad() { echo "FAIL: $*"; exit 1; }
now_ms() { date +%s%3N; }

metric() { # metrics-port name
  curl -s --max-time 2 "http://127.0.0.1:$1/metrics" | awk -v n="$2" '$1 == n {print $2}'
}

RS= RB=
call() { # node METHOD PATH [json-file]
  local out body=
  if [ $# -ge 4 ]; then body="$E_PY/${4#"$E"/}"; fi
  if [ -n "$body" ]; then
    out=$("${PY[@]}" req "http://127.0.0.1:${API[$1]}" "$E_PY/jar-$1.json" "$2" "$3" "$body")
  else
    out=$("${PY[@]}" req "http://127.0.0.1:${API[$1]}" "$E_PY/jar-$1.json" "$2" "$3")
  fi
  RS=$(printf '%s\n' "$out" | sed -n 1p)
  RB=$(printf '%s\n' "$out" | sed '1d')
}

jget() { printf '%s' "$RB" | python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
dnsans() { "${PY[@]}" dns "${DNS[$1]}" "$2"; }

await_dns() { # budget_ms node name ip
  local end=$(( $(now_ms) + $1 ))
  while [ "$(now_ms)" -lt "$end" ]; do
    [ "$(dnsans "$2" "$3")" = "NOERROR $4" ] && return 0
    sleep 0.2
  done
  return 1
}

put_json() { printf '%s' "$2" > "$E/$1"; }

login() { # node [setup-token]
  local status
  if [ $# -ge 2 ]; then
    status=$("${PY[@]}" login "http://127.0.0.1:${API[$1]}" "$E_PY/jar-$1.json" "$E_PY/admin.txt" "$2")
  else
    status=$("${PY[@]}" login "http://127.0.0.1:${API[$1]}" "$E_PY/jar-$1.json" "$E_PY/admin.txt")
  fi
  [ "$status" = 200 ] || [ "$status" = 201 ]
}

join_token() {
  "${COMPOSE[@]}" exec -T primary /usr/local/bin/wrendns cluster token create --ttl 30m --eligible \
    -c /etc/wrendns/wrendns.toml | tr -d '\r' | grep '^tt_join_'
}

connected_count() {
  call "$1" GET /api/v1/cluster
  jget 'sum(1 for n in d["nodes"] if n["connected"])' || echo 0
}

python3 -c "import secrets,sys; sys.stdout.write('Admin-' + secrets.token_urlsafe(18))" > "$E/admin.txt"

step "1. start fake-cloud portal + broker and wait for CA + /healthz"
"${COMPOSE[@]}" up -d --build fake-cloud >"$E/fake-cloud.log" 2>&1 || { cat "$E/fake-cloud.log"; bad "fake-cloud failed to build/start"; }
ok=
for _ in $(seq 60); do
  if curl -sf --max-time 2 "$FAKE_CTL/healthz" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 0.5
done
[ -n "$ok" ] || bad "fake-cloud did not become healthy on $FAKE_CTL/healthz"
pass

step "2. bring up 3-node cluster and join replica-a + replica-b"
if [ -n "$BUILT_IMAGE" ]; then
  BRINGUP_BUILD=--build
else
  echo "using the prebuilt image $IMAGE (no build)"
  BRINGUP_BUILD=--no-build
fi
"${COMPOSE[@]}" up -d "$BRINGUP_BUILD" --wait primary >"$E/primary-up.log" 2>&1 || { cat "$E/primary-up.log"; bad "primary did not come up healthy"; }
TOKEN=$(join_token)
[ -n "$TOKEN" ] || bad "no join token from primary"
for r in replica-a replica-b; do
  "${COMPOSE[@]}" run --rm -T --no-deps "$r" cluster join "$TOKEN" --site "$r" --eligible \
    --advertise "https://$r:8443" -c /etc/wrendns/wrendns.toml >"$E/join-$r.log" 2>&1 \
    || { cat "$E/join-$r.log"; bad "$r failed to join"; }
done
"${COMPOSE[@]}" up -d --no-build --wait replica-a replica-b >"$E/replicas-up.log" 2>&1 || { cat "$E/replicas-up.log"; bad "replicas did not come up healthy"; }

SETUP_TOK=$("${COMPOSE[@]}" exec -T primary /usr/local/bin/wrendns auth setup-token -c /etc/wrendns/wrendns.toml \
  | tr -d '\r' | sed -n 1p)
[ -n "$SETUP_TOK" ] || bad "could not read first-run setup token from primary"
login primary "$SETUP_TOK" || bad "primary initial admin setup/login failed"
for r in replica-a replica-b; do
  ok=
  for _ in $(seq 50); do
    if login "$r"; then ok=1; break; fi
    sleep 0.2
  done
  [ -n "$ok" ] || bad "$r admin login failed"
done
ok=
for _ in $(seq 60); do
  if [ "$(connected_count primary)" = 3 ]; then ok=1; break; fi
  sleep 0.5
done
[ -n "$ok" ] || bad "primary does not see 3 connected cluster members"

# Seed a local DNS record so we can verify DNS isolation (CLU-004) throughout linking, broker outage, and unlink.
put_json rec.json '{"records":[{"type":"A","value":"10.0.42.1"}]}'
call primary PUT /api/v1/records/cloud-e2e.cluster3.test "$E/rec.json"
[ "$RS" = 200 ] || bad "seeding local DNS record answered $RS: $RB"
for n in "${NODES[@]}"; do
  await_dns 10000 "$n" cloud-e2e.cluster3.test 10.0.42.1 || bad "$n does not answer cloud-e2e.cluster3.test"
done
pass "3 nodes joined, signed in, and answering DNS"

step "3. verify zero cloud state and zero wrendns_cloud_* metrics when unlinked (CLD-901)"
for n in "${NODES[@]}"; do
  call "$n" GET /api/v1/cloud/status
  [ "$RS" = 200 ] || bad "$n GET /api/v1/cloud/status answered $RS: $RB"
  [ "$(jget 'str(d["linked"])')" = False ] || bad "$n unexpectedly linked before enrolment: $RB"
  METRICS_BODY=$(curl -s --max-time 3 "http://127.0.0.1:${MET[$n]}/metrics")
  if grep -q '^wrendns_cloud_' <<<"$METRICS_BODY"; then
    bad "$n emitted wrendns_cloud_* metrics while unlinked"
  fi
done
pass

step "4. link 3-node cluster from one RFC 8628 device code on primary (T36.5 AC 1, AC 7)"
put_json link-start.json "{\"portalBase\":\"$PORTAL_BASE\"}"
call primary POST /api/v1/cloud/link/start "$E/link-start.json"
[ "$RS" = 200 ] || bad "POST /api/v1/cloud/link/start answered $RS: $RB"
ATTEMPT_ID=$(jget 'd["attemptId"]')
USER_CODE=$(jget 'd["userCode"]')
PREVIEW_FPS=$(jget 'sum(1 for m in d["members"] if m.get("fingerprint"))')
[ -n "$ATTEMPT_ID" ] && [ -n "$USER_CODE" ] || bad "missing attemptId or userCode: $RB"
[ "$PREVIEW_FPS" = 2 ] || bad "expected 2 member key fingerprints in link preview, got $PREVIEW_FPS: $RB"

# Approve the device code in fake-cloud (simulates user confirming in portal).
APPROVE_OUT=$(curl -sf --max-time 5 -X POST "$FAKE_CTL/_e2e/approve")
APPROVE_N=$(printf '%s' "$APPROVE_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['approved'])")
[ "$APPROVE_N" = 1 ] || bad "fake-cloud approve returned $APPROVE_OUT"

# Poll until primary completes the device-code exchange.
ok=
for _ in $(seq 60); do
  call primary GET "/api/v1/cloud/link/poll/$ATTEMPT_ID"
  [ "$RS" = 200 ] || bad "poll answered $RS: $RB"
  ST=$(jget 'd["status"]')
  if [ "$ST" = complete ]; then
    ok=1
    break
  elif [ "$ST" != pending ]; then
    bad "link attempt ended in status $ST: $RB"
  fi
  sleep 0.25
done
[ -n "$ok" ] || bad "link attempt did not complete within 15 s: $RB"
pass "device-code link completed (userCode=$USER_CODE, 2 member fingerprints previewed)"

step "5. verify all 3 nodes come online with individual certs, wrendns_cloud_tunnel_up=1, and NodeNames"
for n in "${NODES[@]}"; do
  ok=
  for _ in $(seq 120); do
    if [ "$(metric "${MET[$n]}" wrendns_cloud_tunnel_up)" = 1 ]; then
      ok=1
      break
    fi
    sleep 0.5
  done
  [ -n "$ok" ] || bad "$n never reached wrendns_cloud_tunnel_up=1 (current=$(metric "${MET[$n]}" wrendns_cloud_tunnel_up))"
  call "$n" GET /api/v1/cloud/status
  [ "$RS" = 200 ] || bad "$n GET /api/v1/cloud/status answered $RS: $RB"
  [ "$(jget 'str(d["linked"])')" = True ] || bad "$n linked!=true: $RB"
  [ "$(jget 'str(d["tunnelUp"])')" = True ] || bad "$n tunnelUp!=true: $RB"
  [ "$(jget 'd["slug"]')" = cluster3 ] || bad "$n wrong slug: $RB"
  [ -n "$(jget 'd.get("keyFingerprint") or ""')" ] || bad "$n missing keyFingerprint: $RB"
done

# Confirm fake-cloud observed 3 distinct connected nodes, 2 countersigned member certs, and 3 node names.
ok=
for _ in $(seq 60); do
  STATE_JSON=$(curl -sf --max-time 3 "$FAKE_CTL/_e2e/state")
  if python3 -c '
import json, sys
s = json.loads(sys.argv[1])
assert len(s["connected_nodes"]) == 3, s
assert s["member_certs_issued"] >= 2, s
assert s["heartbeats"] >= 3, s
names = set(s["node_names"].values())
assert {"primary", "replica-a", "replica-b"}.issubset(names), s
' "$STATE_JSON" 2>/dev/null; then
    ok=1
    break
  fi
  sleep 0.5
done
[ -n "$ok" ] || bad "fake-cloud state did not observe all 3 connected nodes, 2 countersigned certs, and 3 node names: $STATE_JSON"
pass "all 3 tunnels up, 2 replica certs countersigned, NodeNames synced"

step "6. pause fake-cloud and verify DNS is completely unaffected (CLU-004), then recover"
"${COMPOSE[@]}" pause fake-cloud >/dev/null
for _ in $(seq 10); do
  for n in "${NODES[@]}"; do
    [ "$(dnsans "$n" cloud-e2e.cluster3.test)" = "NOERROR 10.0.42.1" ] \
      || bad "$n failed to answer DNS while fake-cloud was paused"
  done
  sleep 0.2
done
"${COMPOSE[@]}" unpause fake-cloud >/dev/null
for n in "${NODES[@]}"; do
  ok=
  for _ in $(seq 60); do
    if [ "$(metric "${MET[$n]}" wrendns_cloud_tunnel_up)" = 1 ]; then
      ok=1
      break
    fi
    sleep 0.5
  done
  [ -n "$ok" ] || bad "$n tunnel did not recover after fake-cloud unpause"
done
pass "DNS answered 0 errors during broker pause; all 3 tunnels stayed/recovered up"

step "7. unlink cluster and verify all 3 tunnels close within 5 s with broker confirmation"
put_json unlink.json '{}'
call primary POST /api/v1/cloud/unlink "$E/unlink.json"
[ "$RS" = 200 ] || bad "POST /api/v1/cloud/unlink answered $RS: $RB"
T0=$(now_ms)
for n in "${NODES[@]}"; do
  ok=
  while [ $(( $(now_ms) - T0 )) -le 5000 ]; do
    UP=$(metric "${MET[$n]}" wrendns_cloud_tunnel_up)
    if [ "$UP" = 0 ] || [ -z "$UP" ]; then
      ok=1
      break
    fi
    sleep 0.2
  done
  [ -n "$ok" ] || bad "$n tunnel did not close within 5 s of unlink (wrendns_cloud_tunnel_up=$UP)"
done
ELAPSED_MS=$(( $(now_ms) - T0 ))

# Confirm fake-cloud received Disconnect from all 3 members and DNS still answers.
ok=
for _ in $(seq 25); do
  STATE_JSON=$(curl -sf --max-time 3 "$FAKE_CTL/_e2e/state")
  if python3 -c '
import json, sys
s = json.loads(sys.argv[1])
assert s["disconnects"] >= 3, s
assert len(s["connected_nodes"]) == 0, s
' "$STATE_JSON" 2>/dev/null; then
    ok=1
    break
  fi
  sleep 0.2
done
[ -n "$ok" ] || bad "fake-cloud did not record 3 disconnects / 0 connected nodes: $STATE_JSON"

for n in "${NODES[@]}"; do
  [ "$(dnsans "$n" cloud-e2e.cluster3.test)" = "NOERROR 10.0.42.1" ] \
    || bad "$n failed to answer DNS after cloud unlink"
done
pass "all 3 tunnels closed in ${ELAPSED_MS} ms, 3 Disconnects confirmed, DNS unaffected"
