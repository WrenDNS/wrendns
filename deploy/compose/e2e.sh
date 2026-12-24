#!/usr/bin/env bash
# REQ: OPS-004 — the Compose bundle end to end: `deploy/compose/e2e.sh IMAGE`.
# Runs compose.yaml unchanged except for the image and an override that moves DNS to port
# 5300 and the API to 18053 (so it can run beside a real resolver), then checks DNS over
# UDP and TCP, the container healthcheck, and the read-only, capability-limited container.
# REQ: DSC-918 (T31.11c) - with a second image, `e2e.sh IMAGE CMDB_IMAGE` also runs the `cmdb`
# profile as its first run is documented (./cmdb chowned to 65532, no token yet): the companion
# turns healthy unpaired with the pull off, then, once a token file of mode 0400 is in the
# read-only secrets mount and it restarts, it reads the token and asks the node (which refuses
# that made-up token: the health reason says so).
set -euo pipefail

IMAGE="${1:?usage: e2e.sh IMAGE [CMDB_IMAGE]}"
CMDB_IMAGE="${2:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
cp "$HERE/compose.yaml" "$HERE/wrendns.toml" "$WORK/"
cat >> "$WORK/wrendns.toml" <<'EOF'

# e2e override: unprivileged ports.
[[listen]]
proto = "udp"
addr = "127.0.0.1:5300"

[[listen]]
proto = "tcp"
addr = "127.0.0.1:5300"
EOF
cat > "$WORK/compose.override.yaml" <<EOF
services:
  wrendns:
    image: $IMAGE
    pull_policy: never
    environment:
      # Override [api].listen without duplicating the [api] table that wrendns.toml defines for TLS.
      WRENDNS_API_LISTEN: "127.0.0.1:18053"
    healthcheck:
      test: ["CMD", "/usr/local/bin/wrendns", "health", "--url", "http://127.0.0.1:18053/readyz"]
      interval: 2s
      start_period: 5s
EOF
if [ -n "$CMDB_IMAGE" ]; then
  cat >> "$WORK/compose.override.yaml" <<EOF
  wrendns-cmdb:
    image: $CMDB_IMAGE
    pull_policy: never
    environment:
      WRENDNS_CMDB_LISTEN: 127.0.0.1:18090
      WRENDNS_CMDB_NODE_URL: https://127.0.0.1:18053
      WRENDNS_CMDB_NODE_CA: /run/secrets/wrendns-cmdb/node-ca.pem
    healthcheck:
      interval: 2s
      start_period: 5s
EOF
fi
cd "$WORK"
dc() { docker compose -p wrendns-e2e ${CMDB_IMAGE:+--profile cmdb} "$@"; }
cleanup() {
  dc logs --tail 30 || true
  dc down -v >/dev/null 2>&1 || true
  # ./data belongs to root (Docker created it); ./cmdb and ./cmdb-secrets to 65532 and root.
  docker run --rm -v "$WORK:/w" busybox:1.37 rm -rf /w/data /w/cmdb /w/cmdb-secrets >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

dc config -q
if [ -n "$CMDB_IMAGE" ]; then
  # The documented first-run step: Docker would create ./cmdb owned by root.
  mkdir -p cmdb cmdb-secrets
  docker run --rm -v "$WORK:/w" busybox:1.37 chown 65532:65532 /w/cmdb
fi
dc up -d wrendns
echo "== waiting for healthy"
for _ in $(seq 1 30); do
  state="$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q wrendns)")"
  [ "$state" = healthy ] && break
  sleep 1
done
[ "$state" = healthy ] || { echo "FAIL: container is $state"; exit 1; }

echo "== DNS over UDP and TCP"
dig +short +time=3 @127.0.0.1 -p 5300 example.com A | grep -qE '^[0-9.]+$' || { echo "FAIL: UDP"; exit 1; }
dig +short +tcp +time=3 @127.0.0.1 -p 5300 example.com A | grep -qE '^[0-9.]+$' || { echo "FAIL: TCP"; exit 1; }

echo "== hardening"
id="$(dc ps -q wrendns)"
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")" = true ] || { echo "FAIL: root fs writable"; exit 1; }
[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$id")" = host ] || { echo "FAIL: not host network"; exit 1; }
caps="$(docker inspect -f '{{.HostConfig.CapAdd}}' "$id")"
[ "$caps" = "[NET_BIND_SERVICE]" ] || [ "$caps" = "[CAP_NET_BIND_SERVICE]" ] || { echo "FAIL: caps $caps"; exit 1; }
dc exec -T wrendns wrendns auth setup-token -c /etc/wrendns/wrendns.toml >/dev/null

echo "== secrets key and HTTPS API"
sstatus="$(dc exec -T wrendns wrendns secrets status -c /etc/wrendns/wrendns.toml)"
grep -q -- "store: ready" <<<"$sstatus" || { echo "FAIL: secrets store not ready: $sstatus"; exit 1; }
grep -q -- "key: /var/lib/wrendns/secrets.key" <<<"$sstatus" || { echo "FAIL: secrets key not in volume: $sstatus"; exit 1; }
ca_tmp="$(mktemp)"
docker run --rm -v "$WORK:/w:ro" busybox:1.37 cat /w/data/api-tls/cert.pem > "$ca_tmp"
curl -fsS --cacert "$ca_tmp" https://127.0.0.1:18053/api/v1/auth/status >/dev/null || { rm -f "$ca_tmp"; echo "FAIL: HTTPS API check"; exit 1; }
rm -f "$ca_tmp"

if [ -n "$CMDB_IMAGE" ]; then
  docker run --rm -v "$WORK:/w" busybox:1.37 sh -c \
    'cp /w/data/api-tls/cert.pem /w/cmdb-secrets/node-ca.pem && chown 65532:65532 /w/cmdb-secrets/node-ca.pem && chmod 0444 /w/cmdb-secrets/node-ca.pem'
  dc up -d wrendns-cmdb
  wait_healthy() { # service
    local st=""
    for _ in $(seq 1 60); do
      st="$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q "$1")")"
      [ "$st" = healthy ] && return 0
      sleep 1
    done
    echo "FAIL: $1 is $st"
    exit 1
  }
  probe() { curl -fsS http://127.0.0.1:18090/.well-known/wrendns-companion/v1/health || true; }
  # Output is captured before it is searched: grep -q on a pipe can stop the writer early and
  # pipefail would read that as a failure (scripts/check-pipefail.py).
  has() { grep -q -- "$2" <<<"$1"; }
  echo "== the CMDB companion: first run, unpaired, no token"
  wait_healthy wrendns-cmdb
  h="$(probe)"
  has "$h" node_token_missing_pull_off || { echo "FAIL: health: $h"; exit 1; }
  has "$(dc logs wrendns-cmdb 2>&1)" "does not exist yet" || { echo "FAIL: the log does not say why"; exit 1; }
  cid="$(dc ps -q wrendns-cmdb)"
  [ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$cid")" = true ] || { echo "FAIL: companion root fs writable"; exit 1; }
  [ "$(docker inspect -f '{{.Config.User}}' "$cid")" = 65532:65532 ] || { echo "FAIL: companion user"; exit 1; }
  has "$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{.RW}};{{end}}' "$cid")" '/run/secrets/wrendns-cmdb false;' \
    || { echo "FAIL: the secrets mount is not read-only"; exit 1; }
  echo "== the CMDB companion: a token file (0400, owned by 65532) and a restart"
  docker run --rm -v "$WORK:/w" busybox:1.37 sh -c \
    'umask 077; echo e2e-not-a-real-token > /w/cmdb-secrets/node-token; chown 65532:65532 /w/cmdb-secrets/node-token; chmod 0400 /w/cmdb-secrets/node-token'
  dc restart wrendns-cmdb
  wait_healthy wrendns-cmdb
  # The token is read: the companion asks the node for its CMDB export, and the node refuses the
  # made-up token (401), which the health reason names.
  for _ in $(seq 1 30); do
    h="$(probe)"
    has "$h" node_import_refused && break
    sleep 1
  done
  has "$h" node_import_refused || { echo "FAIL: health after the token: $h"; exit 1; }
  if has "$(dc logs wrendns-cmdb 2>&1)" "can be read by other users"; then echo "FAIL: a 0400 token file was called open"; exit 1; fi
fi

echo "PASS"
