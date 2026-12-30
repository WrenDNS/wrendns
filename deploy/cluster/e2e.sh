#!/usr/bin/env bash
# REQ: CLU-003, CLU-004 — T5.2/T5.3 acceptance on two real processes (a primary and a replica):
#   1. the replica takes the primary's configuration and lists (and drops its own);
#   2. an edit on the primary reaches the replica within 5 s;
#   3. killing the primary leaves the replica answering 100% of a steady query load;
#   4. the replica, restarted with the primary down, answers within 500 ms of starting;
#   5. failover (ADR-051): the eligible replica got the cluster key, is promoted while the
#      primary is down, and serves the last version it had; the old primary comes back, steps
#      down, follows the new primary, and keeps its unseen edit under Conflicts.
# Plus CLU-002 (T5.6): the primary's stats and query log include the replica's queries;
# (T5.7): a change made on the replica's API is forwarded to the primary, reaches both
# nodes, and the primary's audit log names the user and the entry node; (T9.1): users and
# tokens made on the primary work on the replica, and changing them there is refused; (T5.8): the
# replica's query log, in ship mode, ends up on the primary and is still searchable; (T13.4,
# OPS-010): maintenance on the replica, started from the primary, makes it not ready while DNS
# keeps answering, survives its restart, keeps node_down quiet while it's stopped, and is
# audited; a timed-out request isn't applied later; the primary in manual mode stays primary;
# (T13.1, OBS-024): a simulation on the replica covers the primary's rows and its copy of the
# replica's shipped rows, and one on the primary lists the stopped replica as missing; (T14.7,
# OBS-033): a forwarded change is a marker on both nodes with one sequence, a note made on the
# replica is in the primary's read, and the stopped replica is listed as missing there.
# (API-906, ADR-1234): a companion paired through the replica works on both nodes;
# (OPS-011, ADR-172): a cluster support package from the primary holds both nodes' parts, redacted on their
# own nodes, and refuses keepMap.
# Usage: deploy/cluster/e2e.sh [path/to/wrendns]   (default: target/debug/wrendns)
set -euo pipefail
B=${1:-target/debug/wrendns}
B=$(cd "$(dirname "$B")" && pwd)/$(basename "$B")
E=$(mktemp -d)
P_PID= R_PID= H_PID=
cleanup() {
  # A stopped replica (the maintenance step) must be woken to exit.
  [ -n "$R_PID" ] && kill -CONT "$R_PID" 2>/dev/null || true
  # Wait for both to exit: the listeners use SO_REUSEPORT, so a node still draining would
  # share its ports with the next run's (flaked locally when runs followed each other).
  [ -n "$P_PID" ] && kill "$P_PID" 2>/dev/null && wait "$P_PID" 2>/dev/null || true
  [ -n "$R_PID" ] && kill "$R_PID" 2>/dev/null && wait "$R_PID" 2>/dev/null || true
  [ -n "$H_PID" ] && kill "$H_PID" 2>/dev/null && wait "$H_PID" 2>/dev/null || true
  [ "${KEEP:-}" = 1 ] || rm -rf "$E"
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*"
  # Annotations are readable without a token (job logs aren't).
  [ -n "${GITHUB_ACTIONS:-}" ] && echo "::error title=$(basename "$0")::FAIL: $*"
  echo "--- primary log"; tail -30 "$E/p.log" || true
  echo "--- replica log"; tail -30 "$E/r.log" || true
  if [ "${KEEP:-}" = 1 ]; then echo "logs kept in $E"; fi
  exit 1
}

node_config() { # name dns-port api-port metrics-port cluster-port record list-rule
  cat <<EOF
[node]
name = "$1"
data_dir = "$E/$1"
[[listen]]
proto = "udp"
addr = "127.0.0.1:$2"
[api]
listen = "127.0.0.1:$3"
[telemetry.metrics]
listen = "127.0.0.1:$4"
[telemetry.qlog]
enabled = true
flush_interval_secs = 1
[cluster]
listen = "127.0.0.1:$5"
[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"
[[upstream_group]]
name = "default"
members = ["nowhere"]
[[list]]
name = "$1-block"
rules = ["$7"]
[[record]]
name = "$6"
type = "A"
value = "10.0.0.1"
EOF
}
mkdir -p "$E/p" "$E/r"
node_config p 25301 28001 29001 28441 a.p.test '||ads.p.test^' > "$E/p.toml"
node_config r 25302 28002 29002 28442 own.r.test '||ads.r.test^' > "$E/r.toml"
# REQ: OPS-010 — the primary evaluates alerts: node_down and maintenance, to a local webhook
# that appends each alert as a line of JSON to alerts.jsonl.
cat >> "$E/p.toml" <<EOF
[alerts]
interval_secs = 5
[[alerts.destination]]
name = "hook"
type = "webhook"
url = "http://127.0.0.1:28998/alert"
[[alerts.rule]]
name = "down"
when = "node_down"
for_secs = 0
to = ["hook"]
[[alerts.rule]]
name = "maint"
when = "maintenance"
for_secs = 0
to = ["hook"]
EOF
cat > "$E/hook.py" <<'PY'
import http.server, sys
out = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        with open(out, "ab") as f:
            f.write(body.replace(b"\n", b" ") + b"\n")
        self.send_response(204)
        self.end_headers()
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", 28998), H).serve_forever()
PY
: > "$E/alerts.jsonl"
python3 "$E/hook.py" "$E/alerts.jsonl" & H_PID=$!
# amark: the number of lines the webhook has received so far. Set ALERT_FROM to it so alert
# only sees what arrived afterwards (an earlier stop's alert must not answer a later check).
amark() { wc -l < "$E/alerts.jsonl" | tr -d ' '; }
# alert <rule> <status> <subject>: whether the webhook received it (from line ${ALERT_FROM:-0}).
alert() { python3 - "$E/alerts.jsonl" "${ALERT_FROM:-0}" "$1" "$2" "$3" <<'PY'
import json, sys
path, start, rule, status, subject = sys.argv[1:]
for n, line in enumerate(open(path)):
    if n < int(start):
        continue
    try:
        a = json.loads(line)
    except ValueError:
        continue
    if a.get("rule") == rule and a.get("status") == status and a.get("subject") == subject:
        sys.exit(0)
sys.exit(1)
PY
}
# REQ: FLT-017 — Kubernetes workloads: the primary watches a fixture file (the test hook: no
# API server), every node takes its table.
cat >> "$E/p.toml" <<EOF
[kubernetes]
enabled = true
EOF
k8s_pods() { # pod-name:ip ... -> the fixture (one Deployment per pod, in namespace e2e)
  python3 - "$@" > "$E/k8s.json.tmp" <<'PY'
import json, sys
items = []
for arg in sys.argv[1:]:
    name, ip = arg.split(':')
    items.append({"metadata": {"name": f"{name}-6c9f7b-x1", "namespace": "e2e",
                               "labels": {"pod-template-hash": "6c9f7b"},
                               "ownerReferences": [{"kind": "ReplicaSet", "name": f"{name}-6c9f7b", "controller": True}]},
                  "spec": {}, "status": {"phase": "Running", "podIPs": [{"ip": ip}]}})
print(json.dumps({"pods": {"items": items}, "namespaces": {"items": [{"metadata": {"name": "e2e"}}]}}))
PY
  mv "$E/k8s.json.tmp" "$E/k8s.json"
}
k8s_pods web:127.0.9.1 api:127.0.9.2
# REQ: API-906 — a companion, in the shared configuration; its own web address is never needed here.
cat >> "$E/p.toml" <<EOF
[[companion]]
id = "e2e-hub"
label = "Hub"
upstream = "https://hub.e2e.test"
address = ["192.0.2.40"]
record = "own"
pages = [{ id = "home", label = "Overview", path = "/" }]
EOF
# The replica ships its query log to the primary (CLU-007).
cat >> "$E/r.toml" <<EOF
[telemetry]
mode = "ship"
[telemetry.ship]
interval_secs = 10
EOF
# A record that stays on the replica (CLU-006).
cat >> "$E/r.toml" <<EOF
[[record]]
name = "mine.r.test"
type = "A"
value = "10.0.0.1"
node_only = true
EOF

# One A query over UDP; prints the first answer address (empty if none) — no dig needed.
cat > "$E/q.py" <<'PY'
import socket, struct, sys, time, random
def query(port, name, timeout=0.5):
    qid = random.randrange(65536)
    q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    q += b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(q, ('127.0.0.1', port)); r, _ = s.recvfrom(4096)
    except OSError:
        return None
    finally:
        s.close()
    an = struct.unpack('>H', r[6:8])[0]
    if an == 0:
        return ''
    return '.'.join(str(b) for b in r[-4:])
mode = sys.argv[1]
if mode == 'one':
    a = query(int(sys.argv[2]), sys.argv[3]); print(a if a is not None else 'TIMEOUT')
elif mode == 'load':  # port name seconds rate -> answered/sent
    port, name, secs, rate = int(sys.argv[2]), sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
    sent = ok = 0; end = time.time() + secs
    while time.time() < end:
        sent += 1; ok += query(port, name) == '10.0.0.1'; time.sleep(1 / rate)
    print(f'{ok} {sent}')
elif mode == 'first':  # port name timeout_s since -> seconds from `since` (Unix) to the first good answer
    port, name, limit, t0 = int(sys.argv[2]), sys.argv[3], float(sys.argv[4]), float(sys.argv[5])
    while time.time() - t0 < limit:
        if query(port, name, 0.05) == '10.0.0.1':
            print(f'{time.time() - t0:.3f}'); break
    else:
        print('never')
PY
q() { python3 "$E/q.py" one "$@"; }

"$B" cluster init --name e2e --advertise https://127.0.0.1:28441 -c "$E/p.toml" >/dev/null
# REQ: CLU-014 — the drill hooks: no 10-minute gap between drills, the "came back" check after
# 15 s instead of 15 minutes, missing parts retried for 10 s instead of 5 minutes, and the health
# check ignored (these nodes have no working upstream, so their health is severe).
WRENDNS_KUBERNETES_FIXTURE="$E/k8s.json" WRENDNS_DRILL_GAP_SECS=0 WRENDNS_DRILL_RETURN_SECS=15 \
  WRENDNS_DRILL_RETRY_SECS=10 WRENDNS_DRILL_IGNORE_HEALTH=1 \
  "$B" run -c "$E/p.toml" > "$E/p.log" 2>&1 & P_PID=$!
for _ in $(seq 50); do [ "$(q 25301 a.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
T=$("$B" cluster token create --ttl 10m --eligible -c "$E/p.toml" 2>/dev/null)
# Retries until the primary's cluster port is up (a loaded machine can take longer to start).
joined=""
for _ in $(seq 40); do
  "$B" cluster join "$T" --site r --eligible --advertise https://127.0.0.1:28442 -c "$E/r.toml" >/dev/null 2>"$E/join.err" \
    && { joined=1; break; }
  sleep 0.5
done
[ -n "$joined" ] || fail "the replica couldn't join: $(cat "$E/join.err")"
"$B" run -c "$E/r.toml" > "$E/r.log" 2>&1 & R_PID=$!

echo "== 1. the replica follows the primary"
for _ in $(seq 100); do [ "$(q 25302 a.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
[ "$(q 25302 a.p.test)" = 10.0.0.1 ] || fail "replica doesn't serve the primary's record"
[ "$(q 25302 own.r.test)" != 10.0.0.1 ] || fail "replica still serves its own record"
[ "$(q 25302 mine.r.test)" = 10.0.0.1 ] || fail "replica lost its node-only record (CLU-006)"
[ "$(q 25301 mine.r.test)" != 10.0.0.1 ] || fail "a node-only record reached the primary"
for _ in $(seq 50); do [ "$(q 25302 ads.p.test)" = 0.0.0.0 ] && break; sleep 0.1; done
[ "$(q 25302 ads.p.test)" = 0.0.0.0 ] || fail "replica doesn't block with the primary's list"
echo "ok"

echo "== cache-warm hints (CLU-011)"
# The primary answered a.p.test while starting: the replica warms its cache with it.
for _ in $(seq 150); do grep -q "cache warm: resolving" "$E/r.log" && break; sleep 0.1; done
grep -q "cache warm: resolving the cluster's hot names" "$E/r.log" ||
  fail "the replica didn't take the primary's hot names to warm its cache"
echo "ok"

echo "== federated reads (CLU-002)"
for i in $(seq 5); do q 25302 "fed$i.r.test" >/dev/null; done
API=http://127.0.0.1:28001
ST=$(cat "$E/p/setup-token")
field() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
ADMIN_PW=e2e-password-123
PCSRF=$(curl -sf -c "$E/jar" -H 'content-type: application/json' \
  -d "{\"setupToken\":\"$ST\",\"username\":\"admin\",\"password\":\"e2e-password-123\"}" \
  "$API/api/v1/auth/setup" | field 'd["csrfToken"]') || fail "couldn't set up the primary's admin"
get() { curl -sf -b "$E/jar" "$API$1"; }
found=""
for _ in $(seq 30); do
  found=$(get '/api/v1/queries?name=fed1.r.test' | field '" ".join(r.get("node","") for r in d["items"])')
  [ -n "$found" ] && break; sleep 0.5
done
[ "$found" = r ] || fail "the primary's query log doesn't show the replica's query (got '$found')"
[ "$(get '/api/v1/queries?name=fed1.r.test&scope=node:local' | field 'len(d["items"])')" = 0 ] \
  || fail "scope=node:local returned another node's rows"
both=$(get '/api/v1/stats/summary' | field 'd["queries"]')
own=$(get '/api/v1/stats/summary?scope=node:local' | field 'd["queries"]')
[ "$both" -gt "$own" ] || fail "cluster totals ($both) don't exceed this node's ($own)"
echo "ok (cluster $both queries, primary alone $own)"

# REQ: FLT-017 (T15.1, AC 4) — the primary's workload table reaches the replica: a change within
# 5 s (pushed), a replica started afterwards within 60 s (pulled); a stopped replica is listed as
# missing, never an error; and the replica names a pod's query by its workload.
echo "== Kubernetes workloads reach every node (FLT-017)"
wl() { { curl -s --max-time 2 "http://127.0.0.1:$1/metrics" || true; } | awk '/^wrendns_kubernetes_workloads / {print $2+0}'; }
for _ in $(seq 100); do [ "$(wl 29002)" = 2 ] && break; sleep 0.1; done
[ "$(wl 29002)" = 2 ] || fail "the replica doesn't have the primary's two workloads (has '$(wl 29002)')"
t0=$(date +%s.%N)
k8s_pods web:127.0.9.1 api:127.0.9.2 db:127.0.9.3
for _ in $(seq 100); do [ "$(wl 29002)" = 3 ] && break; sleep 0.1; done
pushed=$(python3 -c "import time; print(round(time.time() - $t0, 1))")
[ "$(wl 29002)" = 3 ] || fail "a new workload didn't reach the replica"
python3 -c "import sys; sys.exit(0 if $pushed <= 5 else 1)" || fail "the table took ${pushed} s to reach the replica (over 5 s)"
# A pod's query on the replica, named by its workload in the primary's federated log.
python3 "$E/q.py" one 25302 k8s.r.test >/dev/null 2>&1 || true
python3 - <<PY
import socket, struct
q = struct.pack('>HHHHHH', 5, 0x0100, 1, 0, 0, 0) + b'\x03k8s\x06e2e-db\x04test\x00' + struct.pack('>HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.9.3', 0)); s.settimeout(1)
s.sendto(q, ('127.0.0.1', 25302))
try: s.recvfrom(4096)
except OSError: pass
PY
named=""
for _ in $(seq 40); do
  named=$(get '/api/v1/queries?name=k8s.e2e-db.test' | field '" ".join(str(r.get("clientName")) for r in d["items"])')
  [ -n "$named" ] && break; sleep 0.5
done
[ "$named" = e2e/deploy/db ] || fail "the replica's query from a pod isn't named by its workload (got '$named')"
# A replica started afterwards (without its saved copy) pulls the table.
kill "$R_PID"; wait "$R_PID" 2>/dev/null || true; R_PID=
rm -f "$E/r/workloads.json"
# Stopped: the primary's workload list still answers, listing it as missing.
missing=""
for _ in $(seq 30); do
  missing=$(get '/api/v1/kubernetes/workloads' | field '",".join(d.get("missingNodes", []))') || fail "the workload list failed with the replica stopped"
  [ -n "$missing" ] && break; sleep 0.5
done
[ "$missing" = r ] || fail "the stopped replica isn't listed as missing (got '$missing')"
# REQ: OPS-010 - while it is certainly down, the primary's evaluation raises node_down.
for _ in $(seq 120); do alert down firing r && break; sleep 1; done
alert down firing r || fail "node_down didn't fire for the stopped replica (FLT-017 stop)"
t0=$(date +%s.%N)
"$B" run -c "$E/r.toml" >> "$E/r.log" 2>&1 & R_PID=$!
for _ in $(seq 650); do [ "$(wl 29002)" = 3 ] && break; sleep 0.1; done
pulled=$(python3 -c "import time; print(round(time.time() - $t0, 1))")
[ "$(wl 29002)" = 3 ] || fail "the restarted replica didn't pull the table within 65 s"
# The pull runs every 60 s from the replica's start; the clock here also counts the process
# starting and its stream connecting (CI saw 61.0 s), so allow 5 s for that.
python3 -c "import sys; sys.exit(0 if $pulled <= 65 else 1)" || fail "the restarted replica took ${pulled} s to pull the table (over 60 s plus 5 s to start)"
for _ in $(seq 100); do [ "$(q 25302 a.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
# The next steps read the replica through the primary: wait until it's connected again.
for _ in $(seq 400); do
  [ "$(get '/api/v1/cluster' | field 'next((str(n["connected"]) for n in d["nodes"] if n["site"] == "r"), "")')" = True ] && break
  sleep 0.1
done
# REQ: OPS-010 — the stop above raised node_down, and reconnecting resolved it (a baseline for
# the maintenance checks further on, which read only what arrives after their own mark).
for _ in $(seq 60); do alert down resolved r && break; sleep 1; done
alert down resolved r || fail "node_down didn't resolve after the replica came back"
echo "ok (pushed in ${pushed} s; a new replica pulled it in ${pulled} s; a stopped one is missing)"

# REQ: AGT-011, CLU-002 (T7.3) — a read scoped to a site or a node reads only those nodes.
echo "== scoped reads (AGT-011)"
for s in site:r node:r; do
  [ "$(get "/api/v1/queries?name=fed1.r.test&scope=$s" | field 'len(d["items"])')" -ge 1 ] \
    || fail "scope=$s missed the replica's query"
done
# The replica restarted above: its own totals start over, and with Kubernetes on (FLT-017) its
# analytics take a query from an address no workload holds up to 2 s late.
for _ in $(seq 20); do
  site_r=$(get '/api/v1/stats/summary?scope=site:r' | field 'd["queries"]')
  [ "$site_r" -gt 0 ] && break
  python3 "$E/q.py" one 25302 a.p.test >/dev/null 2>&1 || true
  sleep 0.5
done
{ [ "$site_r" -gt 0 ] && [ "$site_r" -lt "$both" ]; } || fail "site:r totals ($site_r) aren't a part of the cluster's ($both)"
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$E/jar" "$API/api/v1/stats/summary?scope=site:nowhere")
[ "$code" = 400 ] || fail "an unknown site answered $code"
echo "ok (site r: $site_r of $both)"

# REQ: OBS-008, CLU-002 (T9.2) — the primary's live tail shows the replica's queries, labelled,
# and latency percentiles cover both nodes (exact histogram merge).
echo "== cluster-wide live tail and latency (T9.2)"
curl -sN --max-time 8 -b "$E/jar" "$API/api/v1/queries/stream?name=tail.r.test" > "$E/tail.txt" &
TAILP=$!
sleep 2.5
# The stream may attach later than 2.5 s on a busy machine: keep asking (about 5 s) until a row
# shows up, instead of three queries at fixed times.
for _ in $(seq 17); do
  q 25302 tail.r.test >/dev/null
  sleep 0.3
  grep -q 'tail.r.test' "$E/tail.txt" 2>/dev/null && [ "$(grep -c 'tail.r.test' "$E/tail.txt")" -ge 3 ] && break
done
wait "$TAILP" 2>/dev/null || true
grep -q 'tail.r.test' "$E/tail.txt" || fail "the primary's live tail didn't show the replica's query"
grep -q '"node":"r"' "$E/tail.txt" || fail "the replica's rows in the tail don't name it ($(head -c 300 "$E/tail.txt"))"
lat_all=$(get '/api/v1/stats/latency?by=path' | field 'sum(r["count"] for r in d["items"])')
lat_own=$(get '/api/v1/stats/latency?by=path&scope=node:local' | field 'sum(r["count"] for r in d["items"])')
[ "$lat_all" -gt "$lat_own" ] || fail "cluster latency counts ($lat_all) don't exceed this node's ($lat_own)"
echo "ok (tail labelled; latency over $lat_all queries, $lat_own here)"

# REQ: CLU-003, API-003 (T9.1, ADR-045) — the primary's users and tokens reach the replica.
echo "== users and tokens replicate (T9.1)"
RAPI=http://127.0.0.1:28002
CSRF=""
for _ in $(seq 60); do
  CSRF=$(curl -sf -c "$E/rjar" -H 'content-type: application/json' \
    -d '{"username":"admin","password":"e2e-password-123"}' "$RAPI/api/v1/auth/login" 2>/dev/null \
    | field 'd["csrfToken"]' 2>/dev/null) && [ -n "$CSRF" ] && break
  sleep 0.5
done
[ -n "$CSRF" ] || fail "the primary's admin can't sign in on the replica"
TOKEN=$(curl -sf -b "$E/jar" -H "x-csrf-token: $PCSRF" -H 'content-type: application/json' \
  -d '{"name":"e2e-replicated"}' "$API/api/v1/tokens" | field 'd["token"]') || fail "couldn't make a token on the primary"
code=000
for _ in $(seq 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $TOKEN" "$RAPI/api/v1/system/info")
  [ "$code" = 200 ] && break; sleep 0.5
done
[ "$code" = 200 ] || fail "a token made on the primary doesn't work on the replica ($code)"
echo "ok (sign-in and a token work on the replica)"

# REQ: CLU-003 (ADR-045, issue #554) - a user made through the replica is made on the primary and syncs
# back; an admin made there needs the caller's own proof, which the primary checks.
echo "== identity changes from the replica (CLU-003)"
mkuser() { # mkuser <name> <role> [curl options]: prints the status; the answer is in user.json
  local body
  body=$(python3 -c 'import json, sys; n, r, w = sys.argv[1:]; print(json.dumps({"username": n, "role": r, "pass" + "word": w}))' \
    "$1" "$2" "new-$ADMIN_PW")
  shift 2
  curl -s -o "$E/user.json" -w '%{http_code}' -b "$E/rjar" -H "x-csrf-token: $CSRF" "$@" \
    -H 'content-type: application/json' -d "$body" "$RAPI/api/v1/users"
}
proof() { printf 'x-wrendns-password: %s' "$(printf %s "$1" | base64)"; }
users() { curl -sf -b "$1" "$2/api/v1/users" | field '" ".join(sorted(u["username"] for u in d["items"]))'; }
# Until each node has heard that the other can do it, the replica answers 409.
for _ in $(seq 60); do
  code=$(mkuser carol viewer)
  [ "$code" = 409 ] || break; sleep 0.5
done
[ "$code" = 201 ] || fail "making a user through the replica failed ($code: $(cat "$E/user.json"))"
grep -qw carol <<<"$(users "$E/jar" "$API")" || fail "the user made through the replica isn't on the primary"
for _ in $(seq 60); do grep -qw carol <<<"$(users "$E/rjar" "$RAPI")" && break; sleep 0.5; done
grep -qw carol <<<"$(users "$E/rjar" "$RAPI")" || fail "the new user didn't come back to the replica"
code=$(mkuser dave admin)
{ [ "$code" = 403 ] && grep -q '_required' "$E/user.json"; } \
  || fail "making an admin through the replica didn't ask for proof ($code: $(cat "$E/user.json"))"
code=$(mkuser dave admin -H "$(proof "not-$ADMIN_PW")")
[ "$code" = 403 ] || fail "making an admin with a wrong proof wasn't refused ($code: $(cat "$E/user.json"))"
if grep -qw dave <<<"$(users "$E/jar" "$API")"; then fail "a refused admin was made all the same"; fi
code=$(mkuser dave admin -H "$(proof "$ADMIN_PW")")
[ "$code" = 201 ] || fail "making an admin with the proof failed ($code: $(cat "$E/user.json"))"
grep -q 'identity.forwarded' <<<"$(get '/api/v1/audit')" || fail "the primary's audit log doesn't record the forwarded change"
echo "ok (made on the primary, back on the replica; an admin needs the caller's proof)"

# REQ: API-016, CLU-003 (ADR-1235) - a sign-in provider made through the replica: the primary asks for proof,
# makes it, and it comes back. Removing it needs none.
echo "== a sign-in provider from the replica (API-016)"
ASKS=password_required
provider() { # METHOD [curl args]
  local m=$1; shift
  curl -s -o "$E/idp.json" -w '%{http_code}' -b "$E/rjar" -X "$m" -H "x-csrf-token: $CSRF" "$@" \
    -H 'content-type: application/json' "$RAPI/api/v1/oidc-providers/e2e-idp"
}
idp='{"issuer":"https://idp.e2e.test","client_id":"wrendns","name":"E2E","default_role":"viewer"}'
idps() { curl -sf -b "$1" "$2/api/v1/oidc-providers" | field '" ".join(p["id"] for p in d["items"])'; }
code=$(provider PUT -d "$idp")
{ [ "$code" = 403 ] && [ "$(field 'd.get("code")' <"$E/idp.json")" = "$ASKS" ]; } \
  || fail "a provider through the replica didn't ask for proof ($code: $(cat "$E/idp.json"))"
if grep -qw e2e-idp <<<"$(idps "$E/jar" "$API")"; then fail "a refused provider was made all the same"; fi
code=$(provider PUT -d "$idp" -H "$(proof "$ADMIN_PW")")
[ "$code" = 200 ] || fail "making a provider with the proof failed ($code: $(cat "$E/idp.json"))"
grep -qw e2e-idp <<<"$(idps "$E/jar" "$API")" || fail "the provider isn't on the primary"
for _ in $(seq 60); do grep -qw e2e-idp <<<"$(idps "$E/rjar" "$RAPI")" && break; sleep 0.5; done
grep -qw e2e-idp <<<"$(idps "$E/rjar" "$RAPI")" || fail "the provider didn't come back to the replica"
code=$(provider DELETE); [ "$code" = 200 ] || fail "removing the provider through the replica failed ($code)"
echo "ok (asked for the caller's proof; made on the primary, back on the replica)"

# REQ: API-906, CLU-003 (ADR-1234, issue #558) - a pairing bundle made through the replica: its credential
# works on both nodes, before the identity sync and after it. The companion's address answers nothing.
echo "== a companion paired through the replica (API-906)"
code=$(curl -s -o "$E/pair.json" -w '%{http_code}' -b "$E/rjar" -X POST -H "x-csrf-token: $CSRF" \
  "$RAPI/api/v1/companions/e2e-hub/token")
[ "$code" = 200 ] || fail "pairing through the replica failed ($code: $(field 'd.get("detail")' <"$E/pair.json"))"
( umask 077; field '"Authorization: Bearer " + d["token"]' <"$E/pair.json" >"$E/hub-auth" )
[ "$(field 'len(d["members"])' <"$E/pair.json")" = 2 ] || fail "the bundle doesn't name both nodes"
rm -f "$E/pair.json"
hub() { curl -s -o "$E/hub.json" -w '%{http_code}' -H "@$E/hub-auth" "$1/api/v1/companions/self/keys"; }
missing() { curl -sf -b "$E/rjar" "$RAPI/api/v1/companions/origins" | field 'd.get("tokenMissing", {}).get("e2e-hub", [])'; }
for u in "$RAPI" "$API"; do
  code=$(hub "$u"); [ "$code" = 200 ] || fail "the new pairing doesn't work on $u ($code: $(cat "$E/hub.json"))"
done
for _ in $(seq 60); do [ "$(missing)" = "[]" ] && break; sleep 0.5; done
[ "$(missing)" = "[]" ] || fail "the pairing didn't reach both nodes ($(missing))"
for u in "$RAPI" "$API"; do
  code=$(hub "$u"); [ "$code" = 200 ] || fail "the pairing doesn't work on $u after the sync ($code: $(cat "$E/hub.json"))"
done
echo "ok (made on the primary; works on both nodes)"

echo "== write forwarding (CLU-002)"
code=$(curl -s -o "$E/fwd.json" -w '%{http_code}' -b "$E/rjar" -X PUT -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' -d '{"records":[{"type":"A","value":"10.0.0.1"}]}' \
  "$RAPI/api/v1/records/fwd.e2e.test")
[ "$code" = 200 ] || fail "a write on the replica wasn't forwarded ($code: $(cat "$E/fwd.json"))"
for _ in $(seq 50); do [ "$(q 25302 fwd.e2e.test)" = 10.0.0.1 ] && break; sleep 0.1; done
[ "$(q 25301 fwd.e2e.test)" = 10.0.0.1 ] || fail "the forwarded record isn't on the primary"
[ "$(q 25302 fwd.e2e.test)" = 10.0.0.1 ] || fail "the forwarded record didn't come back to the replica"
grep -q 'admin via r' <<<"$(get '/api/v1/audit')" || fail "the primary's audit log doesn't name the user and entry node"
echo "ok"

# REQ: OPS-011 (ADR-172) — one support package for the cluster: the primary makes a key and asks the
# replica for its part over the cluster stream; each node redacts its own data; the package holds both,
# under folders that are pseudonyms, never the nodes' real names ("p" and "r"). keepMap is refused.
echo "== a support package for the whole cluster (OPS-011)"
code=$(curl -s -o "$E/sup.tgz" -w '%{http_code}' -b "$E/jar" -H "x-csrf-token: $PCSRF" \
  -H 'content-type: application/json' -d '{"cluster":true,"keepMap":true}' "$API/api/v1/system/support-package")
[ "$code" = 400 ] || fail "a cluster package with keepMap wasn't refused ($code)"
code=$(curl -s -o "$E/sup.tgz" -w '%{http_code}' -b "$E/jar" -H "x-csrf-token: $PCSRF" \
  -H 'content-type: application/json' -d '{"cluster":true}' "$API/api/v1/system/support-package")
[ "$code" = 200 ] || fail "the cluster support package wasn't made ($code: $(head -c 300 "$E/sup.tgz"))"
tar -tzf "$E/sup.tgz" > "$E/sup.list" || fail "the cluster package isn't a tar.gz"
[ "$(grep -c '^nodes/[^/]*/MANIFEST.json$' "$E/sup.list")" = 2 ] \
  || fail "the cluster package doesn't hold both nodes: $(head -20 "$E/sup.list")"
tar -xzOf "$E/sup.tgz" MANIFEST.json | python3 -c '
import sys, json
m = json.load(sys.stdin)
assert m["kind"] == "cluster", m
assert [n["status"] for n in m["nodes"]] == ["ok", "ok"], m["nodes"]
names = [n["node"] for n in m["nodes"]]
assert len(set(names)) == 2 and all(n.startswith("node-") for n in names), names
' || fail "the cluster package's manifest isn't right: $(tar -xzOf "$E/sup.tgz" MANIFEST.json | head -c 600)"
! grep -q '^nodes/\(p\|r\)/' "$E/sup.list" || fail "a node's real name is a folder in the cluster package"
for f in $(grep '^nodes/[^/]*/config/effective.json$' "$E/sup.list"); do
  tar -xzOf "$E/sup.tgz" "$f" | python3 -c '
import sys, json
c = json.load(sys.stdin)
assert c["node"]["name"].startswith("node-"), c["node"]
' || fail "$f names its node: $(tar -xzOf "$E/sup.tgz" "$f" | head -c 300)"
done
echo "ok (both nodes made their parts; one package; node names are pseudonyms)"

# REQ: OBS-033 (T14.7) — the forwarded record is one config.applied marker on each node with the
# same sequence: the primary's names who made it, the replica's says it came from the cluster.
# A note made on the replica is the replica's own, and the primary's read shows it, labelled.
echo "== change markers across the cluster (OBS-033)"
cat > "$E/ann.py" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
mode = sys.argv[2]
items = d["items"]
if mode == "applied":
    by_seq = {}
    for a in items:
        by_seq.setdefault(a["seq"], {})[a["node"]] = a
    ok = [s for s, n in by_seq.items() if "r" in n and len(n) == 2
          and n["r"]["source"] == "cluster" and "r" not in [k for k, v in n.items() if v.get("actor")]
          and any("admin" in (v.get("actor") or "") for v in n.values())]
    sys.exit(0 if ok else 1)
if mode == "note":
    sys.exit(0 if any(a["kind"] == "note" and a["node"] == "r" and a["text"] == "e2e moved the AP" and a["actor"] == "admin" for a in items) else 1)
if mode == "page":
    sys.exit(0 if len(items) == 1 and d["truncated"] and d.get("nextBefore") else 1)
if mode == "missing":
    sys.exit(0 if "r" in d.get("missingNodes", []) else 1)
PY
annok() { get "$1" > "$E/ann.json" && python3 "$E/ann.py" "$E/ann.json" "$2"; }
ok=""
for _ in $(seq 40); do annok '/api/v1/annotations?kinds=config.applied&from=-15m' applied && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] || fail "the forwarded change isn't one config.applied marker per node with one sequence: $(cat "$E/ann.json")"
code=$(curl -s -o "$E/note.json" -w '%{http_code}' -b "$E/rjar" -X POST -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' -d '{"text":"e2e moved the AP"}' "$RAPI/api/v1/annotations")
[ "$code" = 201 ] || fail "a note on the replica answered $code: $(cat "$E/note.json")"
annok '/api/v1/annotations?kinds=note&from=-15m' note || fail "the primary's read doesn't show the replica's note: $(cat "$E/ann.json")"
annok '/api/v1/annotations?from=-15m&limit=1' page || fail "a one-marker page isn't truncated with nextBefore: $(cat "$E/ann.json")"
# The configuration sequence is the same on both nodes; the replica counted its note.
seqm() { curl -s "http://127.0.0.1:$1/metrics" | awk '/^wrendns_config_seq / {print $2}'; }
for _ in $(seq 40); do [ -n "$(seqm 29001)" ] && [ "$(seqm 29001)" = "$(seqm 29002)" ] && break; sleep 0.5; done
{ [ "$(seqm 29001)" = "$(seqm 29002)" ] && [ "$(seqm 29001)" -gt 0 ]; }   || fail "wrendns_config_seq differs: primary $(seqm 29001), replica $(seqm 29002)"
grep -q '^wrendns_annotations_total{kind="note"} 1$' <<<"$(curl -s http://127.0.0.1:29002/metrics)"   || fail "the replica's wrendns_annotations_total doesn't count its note"
echo "ok (configuration $(seqm 29001) on both nodes)"

echo "== quick rules made on the replica apply on every node (T6.12, ADR-067)"
code=$(curl -s -o "$E/rule.json" -w '%{http_code}' -b "$E/rjar" -X PUT -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' -d '{"action":"block","domain":"qr1.e2e.test","note":"cluster e2e"}' \
  "$RAPI/api/v1/rules/e2e-cluster")
[ "$code" = 200 ] || fail "a quick rule on the replica wasn't forwarded ($code: $(cat "$E/rule.json"))"
for _ in $(seq 50); do [ "$(q 25302 x.qr1.e2e.test)" = 0.0.0.0 ] && break; sleep 0.1; done
[ "$(q 25301 x.qr1.e2e.test)" = 0.0.0.0 ] || fail "the quick rule doesn't block on the primary"
[ "$(q 25302 x.qr1.e2e.test)" = 0.0.0.0 ] || fail "the quick rule doesn't block on the replica"
listed=$(curl -sf -b "$E/rjar" "$RAPI/api/v1/rules" | field '" ".join(r["id"] for r in d["items"])')
[ "$listed" = e2e-cluster ] || fail "the replica's GET /api/v1/rules doesn't list the rule (got '$listed')"
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$E/rjar" -X DELETE -H "x-csrf-token: $CSRF" \
  "$RAPI/api/v1/rules/e2e-cluster")
[ "$code" = 200 ] || fail "removing the quick rule through the replica answered $code"
for _ in $(seq 50); do [ "$(q 25302 x.qr1.e2e.test)" != 0.0.0.0 ] && break; sleep 0.1; done
[ "$(q 25301 x.qr1.e2e.test)" != 0.0.0.0 ] || fail "the removed quick rule still blocks on the primary"
[ "$(q 25302 x.qr1.e2e.test)" != 0.0.0.0 ] || fail "the removed quick rule still blocks on the replica"
echo "ok"

echo "== the Cache page lists every node's cache (T6.15)"
# The federated backend once lacked this read: the table came back empty on clustered nodes.
nodes=$(curl -sf -b "$E/rjar" "$RAPI/api/v1/cache/entries?limit=5" | field 'len([n for n in d["items"] if n.get("makeup") is not None and not n.get("error")])')
[ "$nodes" = 2 ] || fail "GET /api/v1/cache/entries on the replica listed $nodes nodes' caches, not 2"
names=$(curl -sf -b "$E/rjar" "$RAPI/api/v1/cache/entries?limit=5" | field '" ".join(sorted(str(n.get("node")) for n in d["items"]))')
echo "ok ($names)"

echo "== query-log ship mode (CLU-007)"
q 25302 ship1.r.test >/dev/null
# A part closes after interval_secs (on the next query), then the shipper delivers it. Wait
# for the part holding ship1 (an earlier part may already have arrived).
shipped="" node=""
for i in $(seq 60); do
  q 25302 "tick$i.r.test" >/dev/null
  node=$(get '/api/v1/queries?name=ship1.r.test&scope=node:local' | field '" ".join(r.get("node","") for r in d["items"])')
  [ "$node" = r ] && break; sleep 1
done
shipped=$(curl -s http://127.0.0.1:29001/metrics | awk '/^wrendns_qlog_received_segments_total/ {print $2}')
[ "${shipped:-0}" -gt 0 ] || fail "the primary never received the replica's query log"
ls "$E/p/qlog-nodes/"*/ >/dev/null 2>&1 || fail "no shipped query log under the primary's qlog-nodes"
[ "$node" = r ] || fail "the primary's own search doesn't show the shipped row as the replica's (got '$node')"
# REQ: CLU-007 (T9.3) — and its per-minute counts (dashboard history that outlives the node).
minutes=0
for _ in $(seq 90); do
  minutes=$(python3 -c "import sqlite3; print(sqlite3.connect('$E/p/rollups.db').execute('SELECT count(*) FROM shipped_minute').fetchone()[0])" 2>/dev/null || echo 0)
  [ "${minutes:-0}" -gt 0 ] && break; sleep 1
done
[ "${minutes:-0}" -gt 0 ] || fail "the replica's per-minute counts never reached the primary"
echo "ok ($shipped parts and $minutes minutes received)"

# REQ: OBS-024 (T13.1) — a simulation asked on the replica (ship mode: no log of its own) covers
# the cluster's logs: the primary replays its own rows and its copy of the replica's.
echo "== change simulation across the cluster (OBS-024)"
for _ in 1 2 3; do q 25301 simp.p.test >/dev/null; done
for _ in $(seq 40); do
  [ "$(get '/api/v1/queries?name=simp.p.test&match=exact&scope=node:local' | field 'len(d["items"])')" = 3 ] && break
  sleep 0.5
done
{ cat "$E/p.toml"; cat <<EOF
[[rule]]
id = "e2e-sim-p"
action = "block"
domain = "simp.p.test"
[[rule]]
id = "e2e-sim-r"
action = "block"
domain = "ship1.r.test"
EOF
} > "$E/cand.toml"
simcheck() { # file expected-missing-nodes(json)
  python3 - "$1" "$2" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
assert s["available"] and s["applicable"], s
names = {n["name"]: n for n in s["newlyBlocked"]["topNames"]}
assert names.get("simp.p.test", {}).get("queries") == 3, names
assert names["simp.p.test"]["list"] == "quick rule: simp.p.test", names
assert names.get("ship1.r.test", {}).get("queries") == 1, names
assert s.get("missingNodes", []) == json.loads(sys.argv[2]), s.get("missingNodes")
PY
}
WRENDNS_TOKEN=$TOKEN "$B" config simulate "$E/cand.toml" --window 1h --url "$RAPI" --json > "$E/sim.json" \
  || fail "wrendns config simulate on the replica failed: $(cat "$E/sim.json")"
simcheck "$E/sim.json" '[]' || fail "the replica's simulation: $(cat "$E/sim.json")"
WRENDNS_TOKEN=$TOKEN "$B" config simulate "$E/cand.toml" --window 1h --url "$RAPI" > "$E/sim.txt" \
  && grep -q 'newly blocked' "$E/sim.txt" && grep -q 'simp.p.test' "$E/sim.txt" \
  || fail "the text output lacks the counts: $(cat "$E/sim.txt")"
grep -q '^wrendns_simulations_total{outcome="ok"} [1-9]' <<<"$(curl -s http://127.0.0.1:29001/metrics)" \
  || fail "the primary didn't count its part of the simulation"
echo "ok ($(python3 -c "import json; s=json.load(open('$E/sim.json')); print(s['rows'], 'rows,', s['newlyBlocked']['queries'], 'newly blocked')"))"

# REQ: OPS-010 (T13.4) — maintenance is the node's own state: asked on the primary, done on the
# replica. Not ready at once, DNS answered throughout (enter, 30 s, exit), audited there.
echo "== maintenance on the replica, started from the primary (OPS-010)"
mreq() { # method node [json] -> HTTP status; the body in m.json
  curl -s -o "$E/m.json" -w '%{http_code}' --max-time 20 -b "$E/jar" -X "$1" -H "x-csrf-token: $PCSRF" \
    -H 'content-type: application/json' ${3:+-d "$3"} "$API/api/v1/nodes/$2/maintenance"
}
readyz() { curl -s -o "$E/rz.json" -w '%{http_code}' "http://127.0.0.1:$1/readyz"; }
until_ms() { python3 -c "import json;print(json.load(open('$E/r/maintenance.json'))['until_ms'])"; }
python3 "$E/q.py" load 25302 a.p.test 38 100 > "$E/mload.txt" & MLOAD=$!
sleep 2
code=$(mreq POST r '{"forSecs":600,"reason":"e2e SD card swap"}')
[ "$code" = 200 ] || fail "starting maintenance for the replica through the primary answered $code: $(cat "$E/m.json")"
grep -q '"handover":"not_needed"' "$E/m.json" || fail "a replica's maintenance needs no handover: $(cat "$E/m.json")"
[ -f "$E/r/maintenance.json" ] || fail "the replica didn't write its maintenance file"
code=$(readyz 29002)
{ [ "$code" = 503 ] && grep -q '"reason":"maintenance"' "$E/rz.json"; } || fail "the replica's /readyz answered $code: $(cat "$E/rz.json")"
[ "$(readyz 29001)" = 200 ] || fail "the primary stopped being ready"
for _ in $(seq 40); do alert maint firing r && break; sleep 0.5; done
alert maint firing r || fail "the maintenance alert didn't fire for the replica"
grep -q 'e2e SD card swap' <<<"$(curl -sf -b "$E/rjar" "$RAPI/api/v1/audit?action=node.maintenance.start")" \
  || fail "the replica's audit log doesn't record the maintenance it was asked for"
grep -q '"r"' <<<"$(get '/api/v1/audit?action=node.maintenance.start')" || fail "the primary's audit log doesn't name the replica"
sleep 30
code=$(mreq DELETE r)
[ "$code" = 200 ] || fail "ending the replica's maintenance answered $code: $(cat "$E/m.json")"
[ ! -f "$E/r/maintenance.json" ] || fail "the replica kept its maintenance file"
[ "$(readyz 29002)" = 200 ] || fail "the replica isn't ready after maintenance"
wait "$MLOAD"
read -r ok sent < "$E/mload.txt"
[ "$ok" = "$sent" ] || fail "DNS dropped answers across maintenance: $ok of $sent"
for _ in $(seq 40); do alert maint resolved r && break; sleep 0.5; done
alert maint resolved r || fail "the maintenance alert didn't resolve"
echo "ok ($ok of $sent queries answered across enter, 30 s, and exit)"

echo "== maintenance survives a restart; a stopped node in maintenance stays quiet (OPS-010)"
ALERT_FROM=$(amark)   # only alerts from here on count for the quiet-in-maintenance checks
code=$(mreq POST r '{"forSecs":900,"reason":"e2e restart"}')
[ "$code" = 200 ] || fail "starting maintenance again answered $code"
u1=$(until_ms)
kill "$R_PID"; wait "$R_PID" 2>/dev/null || true
"$B" run -c "$E/r.toml" > "$E/r_m.log" 2>&1 & R_PID=$!
for _ in $(seq 50); do [ "$(q 25302 a.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
[ "$(q 25302 a.p.test)" = 10.0.0.1 ] || fail "the replica doesn't answer DNS after restarting in maintenance"
code=$(readyz 29002)
{ [ "$code" = 503 ] && grep -q maintenance "$E/rz.json"; } || fail "the restarted replica is ready inside its window ($code)"
[ "$(until_ms)" = "$u1" ] || fail "the window changed across the restart"
[ "$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1:29002/readyz?startup=1')" = 200 ] \
  || fail "the startup probe fails inside the window"
inmaint() { get '/api/v1/cluster' | field 'next((n["maintenance"] is not None) and n["connected"] for n in d["nodes"] if n["site"] == "r")'; }
for _ in $(seq 120); do [ "$(inmaint)" = True ] && break; sleep 0.5; done
[ "$(inmaint)" = True ] || fail "the primary doesn't see the replica in maintenance after its restart"
level=$(get '/api/v1/system/health' | field 'd["level"]')
kill -STOP "$R_PID"
sleep 45
get '/api/v1/cluster' | field 'next(n["connected"] for n in d["nodes"] if n["site"] == "r")' | grep -q False \
  || fail "the stopped replica still shows as connected after 45 s"
alert down firing r && fail "node_down fired for a replica in maintenance"
get '/api/v1/alerts' | field '[f["rule"] for f in d["firing"] if f["subject"] == "r"]' | grep -q down \
  && fail "node_down is listed as firing for a replica in maintenance"
get '/api/v1/system/health' > "$E/health.json"
python3 - "$E/health.json" "$level" <<'PY' || fail "health during maintenance: $(cat "$E/health.json")"
import json, sys
h = json.load(open(sys.argv[1]))
assert [m["node"] for m in h.get("maintenance", [])] == ["r"], h.get("maintenance")
assert not [x for x in h["reasons"] if x.get("node") == "r"], h["reasons"]
assert h["level"] == sys.argv[2], (h["level"], sys.argv[2])
assert "r" not in h.get("missingNodes", []), h.get("missingNodes")
PY
# REQ: OBS-033 — the primary's change markers meanwhile name the stopped node.
annok '/api/v1/annotations?from=-1h' missing || fail "the primary's markers don't list the stopped replica as missing: $(cat "$E/ann.json")"
# REQ: OBS-024 — a simulation meanwhile covers what the primary holds and names the stopped node.
WRENDNS_TOKEN=$TOKEN "$B" config simulate "$E/cand.toml" --window 1h --url "$API" --json > "$E/sim2.json" \
  || fail "the primary's simulation with the replica stopped failed: $(cat "$E/sim2.json")"
simcheck "$E/sim2.json" '["r"]' || fail "the primary's simulation with the replica stopped: $(cat "$E/sim2.json")"
kill -CONT "$R_PID"
# Reconnecting can wait out a dial backoff (up to 30 s).
for _ in $(seq 120); do [ "$(inmaint)" = True ] && break; sleep 0.5; done
[ "$(inmaint)" = True ] || fail "the replica didn't reconnect after SIGCONT"
code=$(mreq DELETE r)
[ "$code" = 200 ] || fail "ending maintenance after the stop answered $code: $(cat "$E/m.json")"
ALERT_FROM=$(amark)   # the next check must see its own node_down, not an earlier one
echo "ok (same window after a restart; no node_down while stopped; health $level with r under maintenance)"

echo "== out of maintenance a stop raises node_down; a timed-out request isn't applied later"
kill -STOP "$R_PID"
code=$(mreq POST r '{"forSecs":600,"reason":"too late"}')
REQ_END=$(date +%s)
[ "$code" = 503 ] || fail "maintenance for a stopped node answered $code, not 503"
grep -q node_unreachable "$E/m.json" || fail "not node_unreachable: $(cat "$E/m.json")"
for _ in $(seq 90); do alert down firing r && break; sleep 1; done
alert down firing r || fail "node_down didn't fire for the stopped replica out of maintenance"
# Both attempts of the timed-out request were sent at or before REQ_END; wait until
# they are strictly past maintenance::STALE_MS (30 s) even when node_down fires early
# via STREAM_IDLE_TIMEOUT (20 s).
rem=$((REQ_END + 32 - $(date +%s)))
if [ "$rem" -gt 0 ]; then sleep "$rem"; fi
kill -CONT "$R_PID"
for _ in $(seq 30); do [ "$(readyz 29002)" = 200 ] && break; sleep 0.2; done
sleep 2
[ ! -f "$E/r/maintenance.json" ] || fail "a request the primary gave up on was applied when the replica resumed"
[ "$(readyz 29002)" = 200 ] || fail "the resumed replica isn't ready"
echo "ok"

echo "== the primary in manual failover stays primary, with a note (OPS-010)"
code=$(mreq POST local '{"forSecs":120,"reason":"e2e primary"}')
[ "$code" = 200 ] || fail "maintenance on the primary answered $code"
grep -q '"handover":"unavailable"' "$E/m.json" && grep -q 'promote another node first' "$E/m.json" \
  || fail "the primary's maintenance in manual mode lacks the note: $(cat "$E/m.json")"
[ "$(readyz 29001)" = 503 ] || fail "the primary in maintenance is still ready"
"$B" cluster status -c "$E/p.toml" | grep -q 'role       primary' || fail "the primary stepped down in manual mode"
code=$(mreq DELETE local)
[ "$code" = 200 ] || fail "ending the primary's maintenance answered $code"
code=$(curl -s -o "$E/m.json" -w '%{http_code}' -b "$E/jar" -X POST -H "x-csrf-token: $PCSRF" \
  -H 'content-type: application/json' -d '{"forSecs":90000,"reason":"x"}' "$API/api/v1/nodes/local/maintenance")
[ "$code" = 422 ] || fail "a 25-hour window answered $code"
code=$(curl -s -o "$E/m.json" -w '%{http_code}' -b "$E/jar" -X POST -H "x-csrf-token: $PCSRF" \
  -H 'content-type: application/json' -d '{"forSecs":600}' "$API/api/v1/nodes/local/maintenance")
[ "$code" = 422 ] || fail "a window without a reason answered $code"
code=$(mreq POST nowhere '{"forSecs":600,"reason":"x"}')
[ "$code" = 404 ] || fail "an unknown node answered $code"
echo "ok"

echo "== failover drill on the primary: who followed, who was stuck (CLU-014)"
# Stub resolvers like a device's: each second ask the servers in order, 1 s timeout each.
cat > "$E/stub.py" <<'PY'
import json, random, socket, struct, sys, time
out, src, dur, every = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
ports = [int(p) for p in sys.argv[5:]]
name = b'\x01a\x01p\x04test\x00'
end = time.time() + dur
with open(out, 'w') as log:
    while time.time() < end:
        t0 = time.time()
        for port in ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((src, 0)); s.settimeout(1.0)
            q = struct.pack('>HHHHHH', random.randrange(65536), 0x0100, 1, 0, 0, 0) + name + struct.pack('>HH', 1, 1)
            s.sendto(q, ('127.0.0.1', port))
            try:
                s.recvfrom(4096)
                log.write(json.dumps({"t": time.time(), "port": port}) + "\n"); log.flush()
                break
            except socket.timeout:
                pass
            finally:
                s.close()
        time.sleep(max(0.0, every - (time.time() - t0)))
PY
dreq() { # method node [json] [query] -> HTTP status; the body in d.json
  curl -s -o "$E/d.json" -w '%{http_code}' --max-time 20 -b "$E/jar" -X "$1" -H "x-csrf-token: $PCSRF" \
    -H 'content-type: application/json' ${3:+-d "$3"} "$API/api/v1/nodes/$2/drill${4:-}"
}
# The replica must have answered something (a drill with nobody to fail over to is refused).
for i in 1 2 3; do python3 "$E/q.py" one 25302 a.p.test >/dev/null 2>&1 || true; done
# A: both servers, the primary first. B: the primary only.
python3 "$E/stub.py" "$E/stubA.jsonl" 127.0.0.31 75 1 25301 25302 & SA=$!
python3 "$E/stub.py" "$E/stubB.jsonl" 127.0.0.32 75 1 25301 & SB=$!
sleep 4
TARGETS='{"clients":["127.0.0.31","127.0.0.32"]}'
for _ in $(seq 30); do
  code=$(dreq POST local "{\"forSecs\":20,\"targets\":$TARGETS,\"reason\":\"e2e drill\"}" '?dryRun=true')
  [ "$code" = 200 ] && python3 -c "import json,sys; d=json.load(open('$E/d.json')); sys.exit(0 if all(c['ok'] for c in d['checks']) else 1)" && break
  sleep 1
done
python3 - "$E/d.json" <<'PY' || fail "the dry run: $(cat "$E/d.json")"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["dryRun"] and d["id"] == "", d
assert d["targetsResolved"] == 2, d["targetsResolved"]
assert all(c["ok"] for c in d["checks"]), d["checks"]
assert {x["client"] for x in d["devices"]} == {"127.0.0.31", "127.0.0.32"}, d["devices"]
PY
code=$(dreq POST local "{\"forSecs\":20,\"targets\":$TARGETS,\"reason\":\"e2e drill\"}")
[ "$code" = 201 ] || fail "starting the drill answered $code: $(cat "$E/d.json")"
DID=$(field 'd["id"]' < "$E/d.json")
code=$(dreq POST local "{\"forSecs\":20,\"targets\":$TARGETS,\"reason\":\"twice\"}")
[ "$code" = 409 ] && grep -q drill_active "$E/d.json" || fail "a second start answered $code: $(cat "$E/d.json")"
sleep 5
[ "$(readyz 29001)" = 503 ] || fail "the drilled primary still reports ready"
get '/api/v1/nodes/local/drill' > "$E/active.json" || fail "no running drill listed"
python3 -c "import json,sys; d=json.load(open('$E/active.json')); sys.exit(0 if d['dropped'] >= 2 and d['devicesDropped'] == 2 else 1)" \
  || fail "the running drill hasn't dropped both stubs: $(cat "$E/active.json")"
# The report: 20 s of drill, 60 s of grace, then the parts are merged.
for _ in $(seq 150); do
  get "/api/v1/drills/$DID" > "$E/report.json" 2>/dev/null && grep -q '"status":"complete"' "$E/report.json" && break
  sleep 1
done
python3 - "$E/report.json" <<'PY' || fail "the drill report: $(cat "$E/report.json")"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["status"] == "complete", r["status"]
dev = {d["client"]: d for d in r["devices"]}
a, b = dev["127.0.0.31"], dev["127.0.0.32"]
assert a["verdict"] == "followed", a
assert 900 <= a["timeToFailoverMs"] <= 3000, a["timeToFailoverMs"]
assert a["nodes"] == ["r"], a["nodes"]
assert b["verdict"] == "stuck" and b["dropped"] >= 3, b
assert r["coveragePercent"] == 50.0, r["coveragePercent"]
assert r["missingNodes"] == [], r["missingNodes"]
labels = {n["node"] for n in r["nodes"]}
assert len(labels) == 2 and "r" in labels, r["nodes"]
print(f"ok: A followed in {a['timeToFailoverMs']} ms, B stuck after {b['dropped']} unanswered, coverage 50 %")
PY
[ "$(readyz 29001)" = 200 ] || fail "the primary isn't ready after the drill"
dannok() { get "/api/v1/annotations?from=-1h&kinds=$1" > "$E/dann.json" && grep -q "\"$1\"" "$E/dann.json"; }
dannok drill.started || fail "no drill.started marker"
dannok drill.ended || fail "no drill.ended marker"
curl -s http://127.0.0.1:29001/metrics > "$E/dm.txt"
grep -q '^wrendns_drill_last_coverage_percent 50' "$E/dm.txt" || fail "the coverage metric: $(grep drill "$E/dm.txt")"
grep -q '^wrendns_drills_total{result="completed"} 1' "$E/dm.txt" || fail "the drills counter: $(grep drill "$E/dm.txt")"
# Listed from the replica, with every node's answer.
curl -sf -b "$E/rjar" "$RAPI/api/v1/drills" > "$E/rdrills.json" || fail "the replica can't list drills"
python3 - "$E/rdrills.json" "$DID" <<'PY' || fail "drills listed from the replica: $(cat "$E/rdrills.json")"
import json, sys
p = json.load(open(sys.argv[1]))
assert [d["id"] for d in p["items"]][:1] == [sys.argv[2]], p["items"]
assert p["missingNodes"] == [], p["missingNodes"]
PY
# AC 5 — A asked the primary again after the drill: `returned` (checked 15 s after, test hook).
for _ in $(seq 40); do
  get "/api/v1/drills/$DID" > "$E/report.json" && grep -q '"returnedChecked":true' "$E/report.json" && break
  sleep 1
done
python3 -c "import json,sys; r=json.load(open('$E/report.json')); a=[d for d in r['devices'] if d['client']=='127.0.0.31'][0]; sys.exit(0 if r['returnedChecked'] and a.get('returned') is True else 1)" \
  || fail "A didn't come back as returned: $(cat "$E/report.json")"
wait "$SA" "$SB" 2>/dev/null || true
echo "ok: report merged from both nodes, listed from the replica, A returned"

echo "== a drill whose replica stops before the grace ends: retried, then listed missing"
python3 "$E/stub.py" "$E/stubC.jsonl" 127.0.0.31 45 1 25301 25302 & SC=$!
# The replica's heartbeat has to show it answered something in the last minute.
for _ in $(seq 30); do
  python3 "$E/q.py" one 25302 a.p.test >/dev/null 2>&1 || true
  code=$(dreq POST local '{"forSecs":15,"targets":"all","reason":"e2e drill 2"}')
  [ "$code" = 201 ] && break
  sleep 1
done
[ "$code" = 201 ] || fail "the second drill answered $code: $(cat "$E/d.json")"
DID2=$(field 'd["id"]' < "$E/d.json")
sleep 18
kill -STOP "$R_PID"
for _ in $(seq 120); do
  get "/api/v1/drills/$DID2" > "$E/report2.json" 2>/dev/null && grep -q '"status":"complete"' "$E/report2.json" && break
  sleep 1
done
kill -CONT "$R_PID"
python3 -c "import json,sys; r=json.load(open('$E/report2.json')); sys.exit(0 if r['status']=='complete' and r['missingNodes']==['r'] else 1)" \
  || fail "the second report doesn't list the stopped replica as missing: $(cat "$E/report2.json")"
wait "$SC" 2>/dev/null || true
for _ in $(seq 60); do [ "$(readyz 29002)" = 200 ] && break; sleep 0.5; done
echo "ok: the stopped replica is listed missing"

# The cluster's settings travel too: a new authority on the primary reaches the replica.
"$B" cluster set-authority gitops -c "$E/p.toml" >/dev/null
kill "$P_PID"; wait "$P_PID" 2>/dev/null || true
"$B" run -c "$E/p.toml" > "$E/p1b.log" 2>&1 & P_PID=$!
for _ in $(seq 100); do grep -q '"gitops"' "$E/r/cluster/cluster.json" && break; sleep 0.1; done
grep -q '"config_authority": "gitops"' "$E/r/cluster/cluster.json" || fail "the replica didn't learn the new config authority"
"$B" cluster set-authority api -c "$E/p.toml" >/dev/null
kill "$P_PID"; wait "$P_PID" 2>/dev/null || true
"$B" run -c "$E/p.toml" > "$E/p1c.log" 2>&1 & P_PID=$!
for _ in $(seq 100); do grep -q '"config_authority": "api"' "$E/r/cluster/cluster.json" && break; sleep 0.1; done
for _ in $(seq 50); do [ "$(q 25301 a.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
echo "ok: authority propagates"

echo "== 2. an edit on the primary propagates"
cat >> "$E/p.toml" <<EOF
[[record]]
name = "b.p.test"
type = "A"
value = "10.0.0.1"
EOF
t0=$(date +%s.%N); kill -HUP "$P_PID"
for _ in $(seq 100); do [ "$(q 25302 b.p.test)" = 10.0.0.1 ] && break; sleep 0.05; done
[ "$(q 25302 b.p.test)" = 10.0.0.1 ] || fail "edit didn't reach the replica in 5 s"
echo "ok: $(python3 -c "print(f'{$(date +%s.%N) - $t0:.2f}')") s"

echo "== 3. killing the primary: the replica keeps answering (CLU-004)"
python3 "$E/q.py" load 25302 a.p.test 6 200 > "$E/load.txt" &
LOAD=$!
sleep 2; kill -9 "$P_PID"; P_PID=
wait "$LOAD"
read -r ok sent < "$E/load.txt"
echo "answered $ok of $sent"
[ "$ok" = "$sent" ] || fail "the replica dropped answers while the primary died"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -b "$E/rjar" -X DELETE \
  -H "x-csrf-token: $CSRF" "$RAPI/api/v1/records/fwd.e2e.test")
[ "$code" = 503 ] || fail "a write on the replica with the primary down answered $code, not 503"
echo "a write with the primary down: 503, as expected"

echo "== 4. replica cold start without the primary (≤ 500 ms)"
kill "$R_PID"; wait "$R_PID" 2>/dev/null || true; R_PID=
start=$(date +%s.%N)
"$B" run -c "$E/r.toml" > "$E/r2.log" 2>&1 & R_PID=$!
first=$(python3 "$E/q.py" first 25302 b.p.test 5 "$start")
echo "first answer ${first} s after launching the process"
[ "$first" != never ] || fail "the replica never answered"
python3 -c "import sys; sys.exit(0 if float('$first') <= 0.5 else 1)" || fail "cold start took ${first} s (> 0.5)"
for _ in $(seq 40); do [ "$(q 25302 ads.p.test)" = 0.0.0.0 ] && break; sleep 0.05; done
[ "$(q 25302 ads.p.test)" = 0.0.0.0 ] || fail "the replica forgot the primary's list after a restart"
echo "== 5. failover: promote the replica, fence the old primary (ADR-051)"
[ -f "$E/r/cluster/ca.key" ] || fail "the eligible replica never received the cluster key"
# The old primary comes back and publishes an edit the replica never sees.
"$B" run -c "$E/p.toml" > "$E/p2.log" 2>&1 & P_PID=$!
for _ in $(seq 50); do [ "$(q 25301 a.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
kill "$R_PID"; wait "$R_PID" 2>/dev/null || true; R_PID=
cat >> "$E/p.toml" <<EOF
[[record]]
name = "c.p.test"
type = "A"
value = "10.0.0.1"
EOF
pubseq() { python3 -c "import json;print(json.load(open('$E/p/cluster/published.json'))['seq'])" 2>/dev/null || echo 0; }
before=$(pubseq)
kill -HUP "$P_PID"
for _ in $(seq 50); do [ "$(q 25301 c.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
[ "$(q 25301 c.p.test)" = 10.0.0.1 ] || fail "the primary didn't apply its own edit"
# Wait until the edit is actually published (a slow runner can take longer than a second):
# only a published version the replica never saw is an orphan.
for _ in $(seq 150); do [ "$(pubseq)" -gt "$before" ] && break; sleep 0.1; done
[ "$(pubseq)" -gt "$before" ] || fail "the primary never published its edit (seq still $before)"
kill "$P_PID"; wait "$P_PID" 2>/dev/null || true; P_PID=
# Promote the replica while the primary is down.
"$B" cluster promote -c "$E/r.toml" | head -1
"$B" run -c "$E/r.toml" > "$E/r3.log" 2>&1 & R_PID=$!
for _ in $(seq 50); do [ "$(q 25302 b.p.test)" = 10.0.0.1 ] && break; sleep 0.1; done
[ "$(q 25302 b.p.test)" = 10.0.0.1 ] || fail "the promoted node lost the cluster's configuration"
[ "$(q 25302 c.p.test)" != 10.0.0.1 ] || fail "the promoted node has an edit it never received"
"$B" cluster status -c "$E/r.toml" | grep -q 'role       primary' || fail "the replica isn't primary after promotion"
# The old primary returns: it must step down and follow, keeping its edit as a conflict.
"$B" run -c "$E/p.toml" > "$E/p3.log" 2>&1 & P_PID=$!
# Up to 30 s: on a slow CI runner the step-down (and the conflict record) can take a while.
for _ in $(seq 300); do ls "$E/p/cluster/conflicts/" 2>/dev/null | grep -q '\.json$' && break; sleep 0.1; done
for _ in $(seq 50); do [ "$(q 25301 c.p.test)" != 10.0.0.1 ] && break; sleep 0.1; done
[ "$(q 25301 c.p.test)" != 10.0.0.1 ] || fail "the old primary still serves its orphaned edit"
[ "$(q 25301 b.p.test)" = 10.0.0.1 ] || fail "the old primary doesn't serve the cluster's configuration"
"$B" cluster status -c "$E/p.toml" | grep -q 'role       replica' || fail "the old primary didn't step down"
ls "$E/p/cluster/conflicts/" 2>/dev/null | grep -q '^1-.*[0-9]\.json$' || {
  echo "conflicts dir: $(ls -la "$E/p/cluster/conflicts/" 2>&1 | tr '\n' ' ')"
  grep -iE 'conflict|stepping down|epoch|orphan' "$E/p3.log" | tail -15
  # Annotations are public (job logs aren't): what each side did, for the next failure.
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::warning title=old primary (p3)::$(grep -iE 'cluster|applied|sync|manifest|published|stepping|orphan|conflict|epoch|error|warn' "$E/p3.log" | tail -14 | cut -c28-200 | tr '\n' '|')"
    echo "::warning title=new primary (r3)::$(grep -iE 'cluster|applied|sync|manifest|published|promot|epoch|error|warn' "$E/r3.log" | tail -14 | cut -c28-200 | tr '\n' '|')"
    echo "::warning title=old primary files::published=$(tr -d '\n ' < "$E/p/cluster/published.json" 2>/dev/null | cut -c1-160) applied=$(python3 -c "import json;m=json.load(open('$E/p/cluster/applied.json'));print(m.get('epoch'),m.get('seq'),m.get('base'))" 2>/dev/null)"
  fi
  fail "no conflict recorded for the orphaned version (conflicts: $(ls "$E/p/cluster/conflicts/" 2>&1 | tr '\n' ' '); log: $(grep -iE 'conflict|stepping down' "$E/p3.log" | tail -3 | cut -c1-160 | tr '\n' '|'))"
}
grep -q '"record"' "$E/p/cluster/conflicts/"1-*[0-9].json || fail "the conflict doesn't name the changed setting"
grep -h 'stepping down\|kept under Conflicts' "$E/p3.log" | cut -c1-140
echo "ok"
echo "PASS"
