#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: DSC-918 (T31.11c; ADR-1118 point 9) - install.sh --with-cmdb end to end on a disposable
# systemd machine (CI runner), the way deploy/systemd/e2e.sh tests install.sh:
#   sudo deploy/systemd/cmdb-e2e.sh target/release/wrendns target/release/wrendns-cmdb
# Publishes both binaries as a fake release (SHA256SUMS signed with a throwaway minisign key) on a
# local HTTP server and checks:
#   - a release without the companion's asset stops `--with-cmdb` before anything is installed;
#   - a tampered companion is refused, nothing installed;
#   - `install.sh --with-cmdb` installs the binary, the wrendns-cmdb user, the settings file
#     (0640 root:wrendns-cmdb), the unit (no capabilities, the sandbox), starts it after the node,
#     and the companion answers on 127.0.0.1:8090: unpaired, no node URL set by default; with an
#     unpaired node URL added, its pull off with no token file yet;
#   - with a token file (0400, owned by wrendns-cmdb, outside the data directory) and a restart it
#     reads the token and asks the node, which refuses the made-up token (the health reason says so);
#   - a re-run without the flag upgrades the installed companion and keeps the settings file;
#   - `--uninstall --purge` removes the service, the unit, the binary, the settings, the data and
#     the user.
# Changes the machine (users, units): never run it on a machine you care about.
set -euo pipefail

BIN="$(realpath "${1:?usage: cmdb-e2e.sh path/to/wrendns path/to/wrendns-cmdb}")"
CMDB="$(realpath "${2:?usage: cmdb-e2e.sh path/to/wrendns path/to/wrendns-cmdb}")"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
REL="$WORK/release"
mkdir -p "$REL"
case "$(uname -m)" in
  x86_64) ASSET=wrendns-x86_64-linux ;;
  aarch64) ASSET=wrendns-aarch64-linux ;;
  *) echo "unsupported test arch"; exit 1 ;;
esac
CASSET="wrendns-cmdb-${ASSET#wrendns-}"
PORT=8766

fail() {
  echo "FAIL: $*"
  journalctl -u wrendns-cmdb --no-pager 2>&1 | tail -n 40 || true
  journalctl -u wrendns --no-pager 2>&1 | tail -n 20 || true
  echo "::error title=cmdb-e2e::FAIL: $* | journal: $(journalctl -u wrendns-cmdb --no-pager -n 6 2>/dev/null | tr '\n' ' ' | cut -c1-600)"
  exit 1
}
trap 'fail "line $LINENO: \`$BASH_COMMAND\` failed"' ERR

command -v minisign >/dev/null || { apt-get update -qq && apt-get install -y -qq minisign; }

publish() { # node-binary [companion-binary]
  rm -f "$REL"/*
  cp "$1" "$REL/$ASSET"
  if [ -n "${2:-}" ]; then cp "$2" "$REL/$CASSET"; fi
  (cd "$REL" && sha256sum wrendns-* > SHA256SUMS)
  minisign -S -s "$WORK/test.key" -m "$REL/SHA256SUMS" -t "cmdb-e2e" >/dev/null
}

minisign -G -W -p "$WORK/test.pub" -s "$WORK/test.key" >/dev/null
publish "$BIN"
(cd "$REL" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 >/dev/null 2>&1) &
SERVER=$!
cleanup() {
  kill "$SERVER" 2>/dev/null || true
  sh "$HERE/install.sh" --uninstall --purge --yes >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
for _ in $(seq 1 30); do curl -sf -o /dev/null "http://127.0.0.1:$PORT/SHA256SUMS" && break; sleep 1; done

export WRENDNS_RELEASE_URL="http://127.0.0.1:$PORT"
WRENDNS_RELEASE_PUBKEY="$(sed -n 2p "$WORK/test.pub")"
export WRENDNS_RELEASE_PUBKEY

# DNS on an address and port this test owns (see e2e.sh: a runner may hold port 53); the API on
# its default 127.0.0.1:8053-reachable port (HTTPS self-signed from compose/wrendns.toml).
install -d -m 0755 /etc/wrendns
{
  cat "$HERE/../compose/wrendns.toml"
  printf '\n[[listen]]\nproto = "udp"\naddr = "127.0.0.1:5399"\n\n[[listen]]\nproto = "tcp"\naddr = "127.0.0.1:5399"\n'
} > /etc/wrendns/wrendns.toml
chmod 0644 /etc/wrendns/wrendns.toml

echo "== a release without the companion: --with-cmdb stops before installing anything"
rc=0
out="$(sh "$HERE/install.sh" --with-cmdb --yes --no-update-helper 2>&1)" || rc=$?
[ "$rc" -ne 0 ] || fail "--with-cmdb went on without the companion's asset"
grep -q "this release may have no CMDB companion" <<<"$out" || fail "no clear refusal: $out"
[ -e /usr/local/bin/wrendns ] && fail "the node was installed although the companion was missing"
[ -e /usr/local/bin/wrendns-cmdb ] && fail "a companion appeared from nowhere"

echo "== a tampered companion is refused"
publish "$BIN" "$CMDB"
printf 'x' >> "$REL/$CASSET"
rc=0
out="$(sh "$HERE/install.sh" --with-cmdb --yes --no-update-helper 2>&1)" || rc=$?
[ "$rc" -ne 0 ] || fail "a tampered companion was installed"
grep -q "checksum mismatch for $CASSET" <<<"$out" || fail "no checksum refusal: $out"
[ -e /usr/local/bin/wrendns-cmdb ] && fail "the tampered companion was installed"

echo "== install.sh --with-cmdb"
publish "$BIN" "$CMDB"
out="$(sh "$HERE/install.sh" --with-cmdb --yes --no-update-helper 2>&1)" || fail "install.sh --with-cmdb: $(tail -n 8 <<<"$out" | tr '\n' ' ')"
grep -q "The CMDB companion is running on 127.0.0.1:8090" <<<"$out" || fail "no running line: $out"
grep -q "wrendns-cmdb pair --bundle FILE" <<<"$out" || fail "the closing message does not say how to pair: $out"
[ -x /usr/local/bin/wrendns-cmdb ] || fail "no companion binary"
cmp -s /usr/local/bin/wrendns-cmdb "$CMDB" || fail "the installed companion is not the published one"
id wrendns-cmdb >/dev/null 2>&1 || fail "no wrendns-cmdb user"
[ "$(stat -c '%a %U %G' /etc/wrendns-cmdb/wrendns-cmdb.env)" = "640 root wrendns-cmdb" ] \
  || fail "the settings file is $(stat -c '%a %U %G' /etc/wrendns-cmdb/wrendns-cmdb.env)"
[ "$(stat -c '%a %U %G' /etc/wrendns-cmdb)" = "750 root wrendns-cmdb" ] || fail "the settings directory is $(stat -c '%a %U %G' /etc/wrendns-cmdb)"
systemctl is-active --quiet wrendns-cmdb || fail "the companion is not running"
[ "$(systemctl show -p User --value wrendns-cmdb)" = wrendns-cmdb ] || fail "the companion does not run as wrendns-cmdb"
[ -z "$(systemctl show -p CapabilityBoundingSet --value wrendns-cmdb)" ] || fail "the companion keeps capabilities: $(systemctl show -p CapabilityBoundingSet --value wrendns-cmdb)"
[ "$(systemctl show -p ProtectSystem --value wrendns-cmdb)" = strict ] || fail "ProtectSystem is not strict"
[ "$(stat -c '%U' /var/lib/wrendns-cmdb)" = wrendns-cmdb ] || fail "the data directory is not the companion's"
/usr/local/bin/wrendns-cmdb health >/dev/null || fail "wrendns-cmdb health"
probe() { curl -fsS http://127.0.0.1:8090/.well-known/wrendns-companion/v1/health || true; }
h="$(probe)"
# No node URL by default: a paired companion pulls from the pairing's addresses.
grep -q '^#WRENDNS_CMDB_NODE_URL=' /etc/wrendns-cmdb/wrendns-cmdb.env || fail "the settings file sets a node URL by default"
grep -q '^WRENDNS_CMDB_NODE_URL=' /etc/wrendns-cmdb/wrendns-cmdb.env && fail "the settings file sets a node URL by default"
grep -q node_token_missing <<<"$h" && fail "health with no node URL: $h"
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/api/v1/status)" = 401 ] || fail "the API answers without a sign-in"

echo "== unpaired use: a node URL without a token file (the pull off, said so)"
install -m 0440 -o root -g wrendns-cmdb /var/lib/wrendns/api-tls/cert.pem /etc/wrendns-cmdb/node-ca.pem
echo "WRENDNS_CMDB_NODE_URL=https://127.0.0.1:8053" >> /etc/wrendns-cmdb/wrendns-cmdb.env
echo "WRENDNS_CMDB_NODE_CA=/etc/wrendns-cmdb/node-ca.pem" >> /etc/wrendns-cmdb/wrendns-cmdb.env
systemctl restart wrendns-cmdb
for _ in $(seq 1 30); do
  h="$(probe)"
  grep -q node_token_missing_pull_off <<<"$h" && break
  sleep 1
done
grep -q node_token_missing_pull_off <<<"$h" || fail "health before the token: $h"

echo "== the node token: 0400, owned by wrendns-cmdb, outside the data directory"
( umask 077; echo cmdb-e2e-not-a-real-token > /etc/wrendns-cmdb/node-token )
chown wrendns-cmdb:wrendns-cmdb /etc/wrendns-cmdb/node-token
chmod 0400 /etc/wrendns-cmdb/node-token
systemctl restart wrendns-cmdb
for _ in $(seq 1 30); do
  h="$(probe)"
  grep -q node_import_refused <<<"$h" && break
  sleep 1
done
grep -q node_import_refused <<<"$h" || fail "health after the token: $h"
logs="$(journalctl -u wrendns-cmdb --no-pager 2>&1)"
grep -q "can be read by other users" <<<"$logs" && fail "a 0400 token file was called open"

echo "== a re-run without the flag upgrades the companion and keeps its settings"
echo "# kept" >> /etc/wrendns-cmdb/wrendns-cmdb.env
out="$(sh "$HERE/install.sh" --yes --no-update-helper 2>&1)" || fail "the re-run: $(tail -n 8 <<<"$out" | tr '\n' ' ')"
grep -q "Verified wrendns-cmdb" <<<"$out" || fail "the re-run did not take the companion: $out"
grep -q "^# kept$" /etc/wrendns-cmdb/wrendns-cmdb.env || fail "the settings file was overwritten"
systemctl is-active --quiet wrendns-cmdb || fail "the companion is not running after the re-run"

echo "== a re-run without the flag and a release without the companion keeps the installed one"
publish "$BIN"
out="$(sh "$HERE/install.sh" --yes --no-update-helper 2>&1)" || fail "the re-run without companion asset failed: $(tail -n 8 <<<"$out" | tr '\n' ' ')"
grep -q "keeping the installed CMDB companion" <<<"$out" || fail "no warning about keeping companion: $out"
cmp -s /usr/local/bin/wrendns-cmdb "$CMDB" || fail "the installed companion changed"
systemctl is-active --quiet wrendns-cmdb || fail "the companion is not running after node-only upgrade"

echo "== uninstall --purge"
sh "$HERE/install.sh" --uninstall --purge --yes >/dev/null
systemctl is-active --quiet wrendns-cmdb && fail "the companion still runs"
for p in /etc/systemd/system/wrendns-cmdb.service /usr/local/bin/wrendns-cmdb /etc/wrendns-cmdb /var/lib/wrendns-cmdb; do
  [ -e "$p" ] && fail "$p is still there"
done
id wrendns-cmdb >/dev/null 2>&1 && fail "the wrendns-cmdb user is still there"

echo "PASS"
