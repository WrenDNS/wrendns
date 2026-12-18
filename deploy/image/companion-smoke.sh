#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: DSC-918 (T31.11c; ADR-1118 point 9) - run the CMDB companion's image the way the compose
# profile and the Helm component run it, and prove it answers.
# Usage: deploy/image/companion-smoke.sh <image> [platform]   e.g. wrendns-cmdb:smoke-arm64 linux/arm64
#
# Under test: the image's user (65532), a read-only root, every capability dropped,
# no-new-privileges, a published port reaching the listener the image sets (0.0.0.0:8090), the
# image's HEALTHCHECK turning healthy (`wrendns-cmdb health`), the pages and the health probe, and a
# start with a node named but no token file (the first-run state: it runs, the pull off).
set -euo pipefail

image="${1:?usage: companion-smoke.sh <image> [platform]}"
platform="${2:-}"
name="wrendns-cmdb-smoke-$$"
port="${SMOKE_PORT:-18090}"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$name" ${platform:+--platform "$platform"} \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /var/lib/wrendns-cmdb:uid=65532,gid=65532 \
    --health-interval 2s --health-start-period 60s \
    -e WRENDNS_CMDB_NODE_URL=http://127.0.0.1:9 \
    -e WRENDNS_CMDB_NODE_TOKEN_FILE=/run/secrets/wrendns-cmdb/node-token \
    -p "127.0.0.1:$port:8090/tcp" \
    "$image" >/dev/null

# QEMU-emulated startup is slow; allow up to 90 s for the healthcheck.
state=""
for _ in $(seq 180); do
    state="$(docker inspect -f '{{.State.Health.Status}}' "$name" 2>/dev/null || true)"
    [[ "$state" == healthy ]] && break
    [[ "$(docker inspect -f '{{.State.Running}}' "$name")" == true ]] || break
    sleep 0.5
done
if [[ "$state" != healthy ]]; then
    echo "FAIL: the container is ${state:-not running}"; docker logs "$name"; exit 1
fi
echo "ok   the image's HEALTHCHECK is healthy"

fail=0
check() {  # check <desc> <expected> <cmd...>
    local desc="$1" want="$2"; shift 2
    local got; got="$("$@" 2>&1 || true)"
    if [[ "$got" == *"$want"* ]]; then echo "ok   $desc"; else echo "FAIL $desc: got '$got'"; fail=1; fi
}
check "/healthz through the published port" "ok" curl -fsS "http://127.0.0.1:$port/healthz"
check "the pages" "WrenDNS CMDB" curl -fsS --compressed "http://127.0.0.1:$port/"
check "the pages' CSP" "frame-ancestors 'none'" curl -fsSI "http://127.0.0.1:$port/"
check "the API needs a sign-in" "401" curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/api/v1/status"
check "the health probe says the pull is off (no token yet)" "node_token_missing_pull_off" \
    curl -fsS "http://127.0.0.1:$port/.well-known/wrendns-companion/v1/health"
check "the log says why" "does not exist yet" docker logs "$name"
check "runs as 65532" "65532:65532" docker inspect -f '{{.Config.User}}' "$name"
check "read-only root" "true" docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$name"
check "listener set by the image" "WRENDNS_CMDB_LISTEN=0.0.0.0:8090" docker inspect -f '{{json .Config.Env}}' "$name"
check "port 8090 exposed" "8090/tcp" docker inspect -f '{{json .Config.ExposedPorts}}' "$name"
[[ "$fail" == 0 ]] || { docker logs "$name"; exit 1; }
echo "PASS"
