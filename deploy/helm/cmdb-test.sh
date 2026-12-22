#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: DSC-918 (T31.11c; ADR-1118 point 9) - the chart's optional CMDB companion, rendered and
# linted: off by default (nothing rendered); on, a Deployment, a Service and a PVC, its own image,
# non-root with a read-only root and no capabilities, probes on /healthz, the node address and the
# token file named, the token Secret mounted read-only with mode 0400 outside the data directory,
# persistence off and an existing claim, and labels no selector of the node's picks.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
chart="$here/wrendns"
fail=0

render() { helm template cmdbtest "$chart" "$@"; }

# check <label> <want: yes|no> <pattern> <helm --set arguments...>
check() {
  local label=$1 want=$2 pattern=$3 out got
  shift 3
  if ! out=$(render "$@" 2>&1); then
    echo "FAIL: $label: helm failed"
    echo "$out" | tail -5
    fail=1
    return
  fi
  if grep -q -- "$pattern" <<<"$out"; then got=yes; else got=no; fi
  if [ "$got" = "$want" ]; then
    echo "ok:   $label"
  else
    echo "FAIL: $label: wanted $want for '$pattern', got $got"
    fail=1
  fi
}

on=(--set cmdb.enabled=true)
app=$(awk '/^appVersion:/ {gsub(/"/, "", $2); print $2}' "$chart/Chart.yaml")

check "off by default: no companion" no "wrendns-cmdb"
check "off by default: no companion Service" no "name: cmdbtest-wrendns-cmdb"
check "on: a Deployment" yes "kind: Deployment" "${on[@]}"
check "on: its Service" yes "name: cmdbtest-wrendns-cmdb" "${on[@]}"
check "on: its PVC" yes "kind: PersistentVolumeClaim" "${on[@]}"
check "on: its own image at the chart's version" yes "image: \"ghcr.io/nbacheller/wrendns-cmdb:$app\"" "${on[@]}"
check "on: non-root" yes "runAsNonRoot: true" "${on[@]}"
check "on: read-only root" yes "readOnlyRootFilesystem: true" "${on[@]}"
check "on: no privilege escalation" yes "allowPrivilegeEscalation: false" "${on[@]}"
check "on: readiness probe on /healthz" yes "readinessProbe:" "${on[@]}"
check "on: liveness probe on /healthz" yes "path: /healthz" "${on[@]}"
check "on: listens on every address in the pod" yes '"0.0.0.0:8090"' "${on[@]}"
check "on, paired use: no node URL set" no "WRENDNS_CMDB_NODE_URL" "${on[@]}"
check "on, unpaired (a Secret): pulls from this release's API Service" yes '"http://cmdbtest-wrendns-api:8053"' "${on[@]}" --set cmdb.nodeToken.existingSecret=cmdb-token
check "on: a node address set by value" yes '"https://node-a.example.test:8443"' "${on[@]}" --set cmdb.nodeUrl=https://node-a.example.test:8443
check "on: the token file named" yes "/etc/wrendns-cmdb-token/token" "${on[@]}"
check "on, no Secret: an empty token directory (the pull off)" yes "sizeLimit: 1Mi" "${on[@]}"
check "on, a Secret: mounted from it" yes "secretName: cmdb-token" "${on[@]}" --set cmdb.nodeToken.existingSecret=cmdb-token
check "on, a Secret: mode 0400" yes "defaultMode: 0400" "${on[@]}" --set cmdb.nodeToken.existingSecret=cmdb-token
check "on: the token mount is read-only" yes "mountPath: /etc/wrendns-cmdb-token" "${on[@]}"
check "on: own name label (no node selector picks it)" yes "app.kubernetes.io/name: wrendns-cmdb" "${on[@]}"
check "on: own component label" yes "app.kubernetes.io/component: cmdb" "${on[@]}"
check "on: persistence off is an emptyDir, no PVC" no "kind: PersistentVolumeClaim" "${on[@]}" --set cmdb.persistence.enabled=false
check "on: an existing claim is used, no PVC" yes "claimName: old-cmdb" "${on[@]}" --set cmdb.persistence.existingClaim=old-cmdb
check "on: an existing claim makes no PVC" no "kind: PersistentVolumeClaim" "${on[@]}" --set cmdb.persistence.existingClaim=old-cmdb
check "on: no service account token" yes "automountServiceAccountToken: false" "${on[@]}"
# REQ: DSC-918 (T31.24) - the companion's own HTTPS: the TLS Secret mounted read-only, the two
# paths named, probes over HTTPS; behind a proxy, the setting and its address list; not both.
tls=(--set cmdb.tls.existingSecret=cmdb-tls)
check "tls: the cert path is named" yes "value: /etc/wrendns-cmdb-tls/tls.crt" "${on[@]}" "${tls[@]}"
check "tls: the key path is named" yes "value: /etc/wrendns-cmdb-tls/tls.key" "${on[@]}" "${tls[@]}"
check "tls: the Secret is mounted" yes "secretName: cmdb-tls" "${on[@]}" "${tls[@]}"
check "tls: probes over HTTPS" yes "scheme: HTTPS" "${on[@]}" "${tls[@]}"
check "tls: the Service port is https" yes "name: https" "${on[@]}" "${tls[@]}"
check "no tls: no TLS paths" no "WRENDNS_CMDB_TLS_CERT" "${on[@]}"
check "no tls: probes over HTTP" no "scheme: HTTPS" "${on[@]}"
check "proxy: the setting" yes "WRENDNS_CMDB_BEHIND_TLS_PROXY" "${on[@]}" --set cmdb.behindTlsProxy.enabled=true --set "cmdb.behindTlsProxy.trustedProxies={10.0.0.0/8,192.0.2.7}"
check "proxy: the address list" yes 'value: "10.0.0.0/8,192.0.2.7"' "${on[@]}" --set cmdb.behindTlsProxy.enabled=true --set "cmdb.behindTlsProxy.trustedProxies={10.0.0.0/8,192.0.2.7}"
if render "${on[@]}" --set cmdb.behindTlsProxy.enabled=true >/dev/null 2>&1; then
  echo "FAIL: the proxy setting rendered without an address list"
  fail=1
else
  echo "ok:   the proxy setting needs an address list"
fi
if render "${on[@]}" "${tls[@]}" --set cmdb.behindTlsProxy.enabled=true --set "cmdb.behindTlsProxy.trustedProxies={10.0.0.1}" >/dev/null 2>&1; then
  echo "FAIL: TLS and the proxy setting rendered together"
  fail=1
else
  echo "ok:   TLS and the proxy setting do not go together"
fi
if out=$(render "${on[@]}" "${tls[@]}") && grep -A1 "mountPath: /etc/wrendns-cmdb-tls" <<<"$out" | grep -q "readOnly: true"; then
  echo "ok:   the TLS mount is readOnly"
else
  echo "FAIL: the TLS mount is not readOnly"
  fail=1
fi
# The token mount is read-only (the line after its mountPath).
if out=$(render "${on[@]}") && grep -A1 "mountPath: /etc/wrendns-cmdb-token" <<<"$out" | grep -q "readOnly: true"; then
  echo "ok:   the token mount is readOnly"
else
  echo "FAIL: the token mount is not readOnly"
  fail=1
fi
# A bad node address is refused by the schema.
if render "${on[@]}" --set cmdb.nodeUrl=node-a:8443 >/dev/null 2>&1; then
  echo "FAIL: the schema took a node address without a scheme"
  fail=1
else
  echo "ok:   the schema refuses a node address without a scheme"
fi
# REQ: DSC-918 (#367) - with networkPolicy.enabled and apiFrom set, this release's CMDB companion
# pod is still allowed to pull from the node API.
np=(--set networkPolicy.enabled=true --set "networkPolicy.apiFrom={10.0.0.0/8}")
check "networkPolicy: allows CMDB companion pod on apiFrom" yes "app.kubernetes.io/component: cmdb" --show-only templates/networkpolicy.yaml "${on[@]}" "${np[@]}"
check "networkPolicy: no CMDB podSelector when off" no "app.kubernetes.io/component: cmdb" --show-only templates/networkpolicy.yaml "${np[@]}"
if out=$(render --show-only templates/networkpolicy.yaml "${on[@]}" "${np[@]}") && grep -A4 -- "- podSelector:" <<<"$out" | grep -q "app.kubernetes.io/component: cmdb"; then
  echo "ok:   networkPolicy: podSelector targets CMDB companion"
else
  echo "FAIL: networkPolicy: no podSelector targeting CMDB companion"
  fail=1
fi
# Lint, on and with scaled mode (the DNS Service there selects by the node's pod labels).
for extra in "" "--set mode=scaled" "--set cmdb.tls.existingSecret=cmdb-tls" "--set networkPolicy.enabled=true --set networkPolicy.apiFrom={10.0.0.0/8}"; do
  # shellcheck disable=SC2086
  if helm lint "$chart" --strict "${on[@]}" $extra >/dev/null; then
    echo "ok:   helm lint --strict cmdb.enabled=true $extra"
  else
    helm lint "$chart" --strict "${on[@]}" $extra || true
    fail=1
  fi
done
exit "$fail"
