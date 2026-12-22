#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: OBS-006, OBS-017 (T41.3, issue #155) — end-to-end test against the real
# OpenTelemetry Collector container (`otel/opentelemetry-collector-contrib`).
# Runs three WrenDNS nodes against one collector receiving OTLP/HTTP (port 4318)
# and OTLP/gRPC (port 4317):
#   - pi-http: protobuf + gzip metrics and traces, plus plain JSON otlp_logs event sink
#   - pi-grpc: gRPC + gzip metrics and traces
#   - pi-json: plain JSON metrics and traces
# Verifies every signal arrives via the collector's file exporter with the expected
# resource attributes (service.name, service.version, host.name, service.instance.id,
# deployment.environment, site) and DNS/metric fields.
# Needs docker, python3, dig, curl.
# Usage: deploy/otel-e2e.sh [path/to/wrendns]   (default: target/debug/wrendns)
set -euo pipefail
cd "$(dirname "$0")/.."
B=${1:-target/debug/wrendns}
B=$(cd "$(dirname "$B")" && pwd)/$(basename "$B")
OTEL_IMAGE=${OTEL_COLLECTOR_IMAGE:-otel/opentelemetry-collector-contrib:0.167.0}
CID="wrendns-otel-e2e-$$"
E=$(mktemp -d)
PIDS=()

command -v docker >/dev/null || { echo "needs docker"; exit 2; }
command -v python3 >/dev/null || { echo "needs python3"; exit 2; }
command -v dig >/dev/null || { echo "needs dig"; exit 2; }
command -v curl >/dev/null || { echo "needs curl"; exit 2; }

cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do
    kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  docker rm -f "$CID" >/dev/null 2>&1 || true
  rm -rf "$E"
  exit "$rc"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*"
  [ -n "${GITHUB_ACTIONS:-}" ] && echo "::error title=$(basename "$0")::FAIL: $*"
  echo "--- collector logs"
  docker logs --tail 40 "$CID" 2>&1 || true
  echo "--- output files"
  ls -la "$E/out" 2>&1 || true
  for f in "$E"/node-*.log; do
    [ -f "$f" ] && { echo "--- $(basename "$f")"; tail -20 "$f"; }
  done
  exit 1
}
trap 'fail "line $LINENO: \`$BASH_COMMAND\` failed"' ERR

mkdir -p "$E/out"
chmod a+rX "$E" "$E/out"

cat > "$E/otel-config.yaml" <<'EOF'
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318

exporters:
  file/metrics:
    path: /out/metrics.jsonl
    format: json
    flush_interval: 100ms
  file/logs:
    path: /out/logs.jsonl
    format: json
    flush_interval: 100ms
  file/traces:
    path: /out/traces.jsonl
    format: json
    flush_interval: 100ms

service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [file/metrics]
    logs:
      receivers: [otlp]
      exporters: [file/logs]
    traces:
      receivers: [otlp]
      exporters: [file/traces]
EOF
chmod a+r "$E/otel-config.yaml"

echo "== starting collector ($OTEL_IMAGE)"
docker run -d --name "$CID" \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:24317:4317 \
  -p 127.0.0.1:24318:4318 \
  -v "$E/otel-config.yaml:/etc/otelcol-contrib/config.yaml:ro" \
  -v "$E/out:/out" \
  "$OTEL_IMAGE" --config=/etc/otelcol-contrib/config.yaml >/dev/null

ready=0
for _ in $(seq 1 60); do
  running=$(docker inspect -f '{{.State.Running}}' "$CID" 2>/dev/null || echo false)
  if [ "$running" != "true" ]; then
    fail "collector container exited before becoming ready"
  fi
  if python3 - <<'EOF' 2>/dev/null
import socket
for port in (24317, 24318):
    with socket.create_connection(("127.0.0.1", port), timeout=1):
        pass
EOF
  then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" -eq 1 ] || fail "collector did not open ports 24317 and 24318 within 60s"

cat > "$E/pi-http.toml" <<EOF
[node]
name = "pi-http"
data_dir = "$E/data-http"
[[listen]]
proto = "udp"
addr = "127.0.0.1:25996"
[api]
listen = "127.0.0.1:26996"
[telemetry.metrics]
listen = "127.0.0.1:27996"
[[record]]
name = "nas.otel.test"
type = "A"
value = "10.0.0.9"
[[list]]
name = "ads"
rules = ["ads.otel.test"]
[[client]]
name = "kitchen-tablet"
match = ["127.0.0.1"]
[[telemetry.sink]]
name = "otel-logs"
type = "webhook"
format = "otlp_logs"
url = "http://127.0.0.1:24318/v1/logs"
flush_secs = 1
[telemetry.otlp]
endpoint = "http://127.0.0.1:24318"
encoding = "protobuf"
compression = "gzip"
interval_secs = 5
traces_sample_every = 1
resource_attributes = { "deployment.environment" = "home", site = "lab" }
EOF

cat > "$E/pi-grpc.toml" <<EOF
[node]
name = "pi-grpc"
data_dir = "$E/data-grpc"
[[listen]]
proto = "udp"
addr = "127.0.0.1:25997"
[api]
listen = "127.0.0.1:26997"
[telemetry.metrics]
listen = "127.0.0.1:27997"
[[record]]
name = "nas.otel.test"
type = "A"
value = "10.0.0.9"
[[list]]
name = "ads"
rules = ["ads.otel.test"]
[telemetry.otlp]
endpoint = "http://127.0.0.1:24317"
encoding = "grpc"
compression = "gzip"
interval_secs = 5
traces_sample_every = 1
resource_attributes = { "deployment.environment" = "home" }
EOF

cat > "$E/pi-json.toml" <<EOF
[node]
name = "pi-json"
data_dir = "$E/data-json"
[[listen]]
proto = "udp"
addr = "127.0.0.1:25998"
[api]
listen = "127.0.0.1:26998"
[telemetry.metrics]
listen = "127.0.0.1:27998"
[[record]]
name = "nas.otel.test"
type = "A"
value = "10.0.0.9"
[[list]]
name = "ads"
rules = ["ads.otel.test"]
[telemetry.otlp]
endpoint = "http://127.0.0.1:24318"
encoding = "json"
compression = "none"
interval_secs = 5
traces_sample_every = 1
resource_attributes = { "deployment.environment" = "home" }
EOF

echo "== starting WrenDNS nodes (pi-http, pi-grpc, pi-json)"
for name in pi-http pi-grpc pi-json; do
  "$B" run -c "$E/$name.toml" > "$E/node-$name.log" 2>&1 &
  PIDS+=($!)
done

wait_node() {
  local name=$1 dns_port=$2 api_port=$3
  local ok=0
  for _ in $(seq 1 100); do
    if curl -sf -o /dev/null "http://127.0.0.1:$api_port/api/v1/auth/status"; then
      ok=1
      break
    fi
    sleep 0.1
  done
  [ "$ok" -eq 1 ] || fail "$name API did not start"
  ok=0
  for _ in $(seq 1 60); do
    if [[ $(dig +time=1 -p "$dns_port" @127.0.0.1 ads.otel.test 2>/dev/null || true) == *'EDE: 15'* ]]; then
      ok=1
      break
    fi
    sleep 0.25
  done
  [ "$ok" -eq 1 ] || fail "$name blocklist did not activate"
  for _ in $(seq 1 3); do
    dig +short +time=1 -p "$dns_port" @127.0.0.1 nas.otel.test >/dev/null || true
    dig +time=1 -p "$dns_port" @127.0.0.1 ads.otel.test >/dev/null || true
  done
}

wait_node pi-http 25996 26996
wait_node pi-grpc 25997 26997
wait_node pi-json 25998 26998

echo "== verifying metrics, traces and logs in collector output"
verified=0
last_err=""
for _ in $(seq 1 45); do
  if out=$(python3 - "$E/out" <<'EOF' 2>&1
import json, os, sys

d = sys.argv[1]

def load_jsonl(name):
    path = os.path.join(d, name)
    if not os.path.exists(path):
        return []
    docs = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                docs.append(json.loads(line))
            except json.JSONDecodeError:
                # Ignore an in-flight trailing line while the collector is flushing.
                continue
    return docs

def attr_map(attrs):
    out = {}
    for a in attrs or []:
        v = a.get("value") or {}
        if "stringValue" in v:
            out[a["key"]] = v["stringValue"]
        elif "intValue" in v:
            out[a["key"]] = v["intValue"]
        elif "doubleValue" in v:
            out[a["key"]] = v["doubleValue"]
        elif "boolValue" in v:
            out[a["key"]] = v["boolValue"]
    return out

def check_common_resource(ra, node):
    assert ra.get("service.name") == "wrendns", (node, ra)
    assert ra.get("host.name") == node, (node, ra)
    assert ra.get("service.instance.id") == node, (node, ra)
    assert ra.get("service.version"), (node, ra)
    assert ra.get("deployment.environment") == "home", (node, ra)
    if node == "pi-http":
        assert ra.get("site") == "lab", (node, ra)

nodes = {"pi-http", "pi-grpc", "pi-json"}

# Metrics
metrics_by_node = {}
for doc in load_jsonl("metrics.jsonl"):
    for rm in doc.get("resourceMetrics", []):
        ra = attr_map(rm.get("resource", {}).get("attributes"))
        node = ra.get("host.name")
        if node in nodes:
            entry = metrics_by_node.setdefault(node, {"ra": ra, "metrics": {}})
            entry["ra"].update(ra)
            for sm in rm.get("scopeMetrics", []):
                for m in sm.get("metrics", []):
                    entry["metrics"][m["name"]] = m

for node in sorted(nodes):
    assert node in metrics_by_node, f"missing metrics for {node}: got {sorted(metrics_by_node)}"
    entry = metrics_by_node[node]
    check_common_resource(entry["ra"], node)
    ms = entry["metrics"]
    assert "wrendns_queries_total" in ms, f"{node} missing wrendns_queries_total"
    assert ms["wrendns_queries_total"].get("sum", {}).get("isMonotonic") is True, ms["wrendns_queries_total"]
    assert "wrendns_query_duration_seconds" in ms, f"{node} missing wrendns_query_duration_seconds"
    assert "histogram" in ms["wrendns_query_duration_seconds"], ms["wrendns_query_duration_seconds"]

# Traces
traces_by_node = {}
for doc in load_jsonl("traces.jsonl"):
    for rs in doc.get("resourceSpans", []):
        ra = attr_map(rs.get("resource", {}).get("attributes"))
        node = ra.get("host.name")
        if node in nodes:
            entry = traces_by_node.setdefault(node, {"ra": ra, "spans": []})
            entry["ra"].update(ra)
            for ss in rs.get("scopeSpans", []):
                entry["spans"].extend(ss.get("spans", []))

for node in sorted(nodes):
    assert node in traces_by_node, f"missing traces for {node}: got {sorted(traces_by_node)}"
    entry = traces_by_node[node]
    check_common_resource(entry["ra"], node)
    matched = []
    for sp in entry["spans"]:
        sa = attr_map(sp.get("attributes"))
        if sa.get("dns.question.name") in {"nas.otel.test", "ads.otel.test"}:
            assert sp.get("traceId") and sp.get("spanId"), sp
            matched.append(sa["dns.question.name"])
    assert matched, f"{node} spans missing expected dns.question.name"

# Logs (from pi-http's otlp_logs event sink)
logs_by_node = {}
for doc in load_jsonl("logs.jsonl"):
    for rl in doc.get("resourceLogs", []):
        ra = attr_map(rl.get("resource", {}).get("attributes"))
        node = ra.get("host.name")
        if node:
            entry = logs_by_node.setdefault(node, {"ra": ra, "records": []})
            entry["ra"].update(ra)
            for sl in rl.get("scopeLogs", []):
                entry["records"].extend(sl.get("logRecords", []))

assert "pi-http" in logs_by_node, f"missing logs for pi-http: got {sorted(logs_by_node)}"
lentry = logs_by_node["pi-http"]
check_common_resource(lentry["ra"], "pi-http")

saw_ads = False
saw_nas = False
for rec in lentry["records"]:
    la = attr_map(rec.get("attributes"))
    if (
        la.get("dns.question.name") == "ads.otel.test"
        and la.get("wrendns.status") == "blocked"
        and la.get("wrendns.list") == "ads"
        and la.get("client.name") == "kitchen-tablet"
        and rec.get("severityText") == "WARN"
    ):
        saw_ads = True
    if (
        la.get("dns.question.name") == "nas.otel.test"
        and la.get("wrendns.status") == "local"
        and la.get("client.name") == "kitchen-tablet"
        and rec.get("severityText") == "INFO"
    ):
        saw_nas = True

assert saw_ads, f"missing blocked ads.otel.test log record in {len(lentry['records'])} records"
assert saw_nas, f"missing local nas.otel.test log record in {len(lentry['records'])} records"

print(
    f"verified: metrics={ {n: len(metrics_by_node[n]['metrics']) for n in sorted(nodes)} }, "
    f"traces={ {n: len(traces_by_node[n]['spans']) for n in sorted(nodes)} }, "
    f"logs(pi-http)={len(lentry['records'])}"
)
EOF
  ); then
    echo "$out"
    verified=1
    break
  else
    last_err=$out
  fi
  sleep 1
done

[ "$verified" -eq 1 ] || fail "collector output check timed out: $last_err"

for port in 25996 25997 25998; do
  [[ $(dig +short +time=1 -p "$port" @127.0.0.1 nas.otel.test) == *10.0.0.9* ]] || fail "DNS stopped answering on port $port"
done

echo "otel-e2e: ok"
