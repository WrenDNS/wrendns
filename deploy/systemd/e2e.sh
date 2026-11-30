#!/usr/bin/env bash
# REQ: OPS-004 — install.sh end to end on a disposable systemd machine (CI runner):
#   sudo deploy/systemd/e2e.sh target/release/wrendns
# Publishes the binary as a fake release (signed with a throwaway minisign key) on a local
# HTTP server, runs install.sh against it, and checks: the service answers DNS on port 53,
# the UI port is up, the sandbox holds, re-running upgrades in place, and a tampered release
# is refused. Changes the machine (user, unit, systemd-resolved stub): never run it on a
# machine you care about.
# REQ: OPS-904 (T43.3) — the update helper's one-time step: install.sh installs its units and
# user and keeps them on a re-run, `update-helper status|disable|enable|install` and its
# refusals, install.sh stopping while a job is open and replacing the binary through
# `update-helper install-binary`, `--no-update-helper`, and the uninstall removing it all.
set -euo pipefail

BIN="$(realpath "${1:?usage: e2e.sh path/to/wrendns}")"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
REL="$WORK/release"
mkdir -p "$REL"
case "$(uname -m)" in
  x86_64) ASSET=wrendns-x86_64-linux ;;
  aarch64) ASSET=wrendns-aarch64-linux ;;
  *) echo "unsupported test arch"; exit 1 ;;
esac

# Failures become CI annotations with the installer's output and the service's journal (the
# job log isn't always at hand).
# REQ: OPS-004 - on any failure, the full journal, the sockets on the service's ports, and
# whatever else holds port 53 (name, owner, start time, parent), for the log: a bind failure
# on a CI runner can't be told apart from a slow start without them.
diagnose() {
  echo "::group::diagnostics"
  journalctl -u wrendns --no-pager 2>&1 | tail -n 200 || true
  systemctl status wrendns --no-pager -l 2>&1 | head -n 30 || true
  ss -Hlnup 'sport = :53 or sport = :8053 or sport = :9153' 2>&1 || true
  ss -Hlntp 'sport = :53 or sport = :8053 or sport = :9153' 2>&1 || true
  for pid in $(ss -Hlnup 'sport = :53' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    ps -o pid,ppid,user,lstart,args -p "$pid" 2>&1 || true
    # The systemd unit (or cgroup) says whether the holder is a service the machine ships.
    ps -o unit= -p "$pid" 2>/dev/null || cat "/proc/$pid/cgroup" 2>/dev/null || true
  done
  echo "::endgroup::"
}

fail() {
  echo "FAIL: $*"
  diagnose
  local extra=""
  if [ -f "$WORK/guided.out" ]; then
    extra=" | install.sh: $(tail -n 8 "$WORK/guided.out" | tr '\n' ' ' | cut -c1-600)"
  fi
  echo "::error title=systemd-e2e::FAIL: $*$extra | journal: $(journalctl -u wrendns --no-pager -n 8 2>/dev/null | tr '\n' ' ' | cut -c1-800)"
  exit 1
}
trap 'fail "line $LINENO: \`$BASH_COMMAND\` failed"' ERR

command -v minisign >/dev/null || { apt-get update -qq && apt-get install -y -qq minisign dnsutils; }
command -v dig >/dev/null || apt-get install -y -qq dnsutils

publish() { # binary
  cp "$1" "$REL/$ASSET"
  (cd "$REL" && sha256sum "$ASSET" > SHA256SUMS)
  rm -f "$REL/SHA256SUMS.minisig"
  minisign -S -s "$WORK/test.key" -m "$REL/SHA256SUMS" -t "e2e" >/dev/null
}

minisign -G -W -p "$WORK/test.pub" -s "$WORK/test.key" >/dev/null
publish "$BIN"
(cd "$REL" && exec python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1) &
SERVER=$!
trap 'kill $SERVER 2>/dev/null; rm -r "$WORK"' EXIT
# The server may take longer than a second to listen on a busy machine: wait for the answer
# (at most 30 s) instead of a fixed pause.
up=""
for _ in $(seq 1 60); do
  curl -sf -o /dev/null "http://127.0.0.1:8765/SHA256SUMS" && { up=1; break; }
  sleep 0.5
done
[ -n "$up" ] || fail "the local release server did not answer within 30 s"

export WRENDNS_RELEASE_URL=http://127.0.0.1:8765
WRENDNS_RELEASE_PUBKEY="$(sed -n 2p "$WORK/test.pub")"
export WRENDNS_RELEASE_PUBKEY

echo "== install"
# REQ: OPS-004 - what holds port 53 before the install, for a failed bind's log.
ss -Hlnup 'sport = :53' || true
ss -Hlntp 'sport = :53' || true
# REQ: OPS-004 - DNS listens on 127.0.0.1:53, an address this test owns, not on 0.0.0.0:53. A
# GitHub-hosted runner image runs its own resolver, `dns-resolver`, on 127.0.0.100:53 (CI
# 2026-11-21, native-lite: "Udp 0.0.0.0:53: Address already in use" with systemd-resolved's stub
# already off; `ss` named dns-resolver on 127.0.0.100:53). A wildcard bind cannot coexist with a
# listener on any one address of the machine, and the stub switch-off cannot free a port the
# image's own service holds. The starter config is the shipped one plus the [[listen]] pair; an
# existing config is never overwritten, so install.sh keeps it. Port 53 is still what is tested.
install -d -m 0755 /etc/wrendns
{
  cat "$HERE/../compose/wrendns.toml"
  printf '\n[[listen]]\nproto = "udp"\naddr = "127.0.0.1:53"\n\n[[listen]]\nproto = "tcp"\naddr = "127.0.0.1:53"\n'
} > /etc/wrendns/wrendns.toml
chmod 0644 /etc/wrendns/wrendns.toml
sh "$HERE/install.sh" --disable-resolved-stub

echo "== DNS on port 53"
ok=""
for _ in $(seq 1 20); do
  if dig +short +time=2 +tries=1 @127.0.0.1 example.com A | grep -qE '^[0-9.]+$'; then ok=1; break; fi
  sleep 1
done
[ -n "$ok" ] || { journalctl -u wrendns --no-pager | tail -30; fail "no DNS answer"; }
dig +short +tcp @127.0.0.1 example.com A | grep -qE '^[0-9.]+$' || { fail "TCP"; }
/usr/local/bin/wrendns health --url http://127.0.0.1:8053/readyz

echo "== runs as wrendns, sandboxed"
user="$(ps -o user= -C wrendns | head -1)"
[ "$user" = wrendns ] || { fail "running as $user"; }
systemd-analyze security wrendns --no-pager | tail -1
[ -f /var/lib/wrendns/setup-token ] || { fail "no setup token in the data directory"; }
sudo -u wrendns /usr/local/bin/wrendns auth setup-token -c /etc/wrendns/wrendns.toml >/dev/null

# REQ: OPS-904 (T43.3 AC 1) — the update helper after an install: both sockets and the timer
# enabled and running, the sockets there, the user made, the units version recorded.
HELPER_UNITS="wrendns-update.socket wrendns-update-job.socket wrendns-update-recover.timer"
HELPER_FILES="wrendns-update.socket wrendns-update@.service wrendns-update-job.socket wrendns-update-job@.service wrendns-update-recover.service wrendns-update-recover.timer"
JOURNAL=/var/lib/wrendns-update/private/journal.json
helper_installed() { # when
  local u
  for u in $HELPER_UNITS; do
    systemctl is-enabled --quiet "$u" || fail "$1: $u is not enabled"
    systemctl is-active --quiet "$u" || fail "$1: $u is not active"
  done
  [ -S /run/wrendns-update.sock ] || fail "$1: no /run/wrendns-update.sock"
  [ -S /run/wrendns-update-job.sock ] || fail "$1: no /run/wrendns-update-job.sock"
  id wrendns-upd >/dev/null 2>&1 || fail "$1: no wrendns-upd user"
  grep -qE '^[1-9][0-9]*$' /var/lib/wrendns-update/private/units || fail "$1: no units version recorded"
}
echo "== ops_904: the update helper after a fresh install"
helper_installed "fresh install"

echo "== re-run upgrades in place and keeps the config"
echo "# local edit" >> /etc/wrendns/wrendns.toml
sh "$HERE/install.sh" --disable-resolved-stub >/dev/null
grep -q "# local edit" /etc/wrendns/wrendns.toml || { fail "config overwritten"; }
systemctl is-active --quiet wrendns
helper_installed "re-run"

# REQ: OPS-904 (T43.3 AC 6) — the status: the state, the units version, the off switches, the
# configuration files and the last job.
echo "== ops_904: update-helper status"
st="$(/usr/local/bin/wrendns update-helper status)" || fail "update-helper status exited non-zero with no job open"
for want in "units version" "job open: no" "off switches:" "configuration files: /etc/wrendns/wrendns.toml" "last job:"; do
  grep -qF "$want" <<<"$st" || fail "update-helper status has no '$want': $st"
done

# REQ: OPS-904 (T43.3 AC 5) — disable sets the root marker (in the status and status.json),
# enable removes it. (The node's report of it is T43.4's.)
echo "== ops_904: update-helper disable and enable"
/usr/local/bin/wrendns update-helper disable >/dev/null
[ -e /var/lib/wrendns-update/disabled ] || fail "disable left no root marker"
/usr/local/bin/wrendns update-helper status | grep -q "root marker set" || fail "the status does not show the marker"
grep -q '"marker": true' /var/lib/wrendns-update/status.json || fail "status.json does not show the marker"
/usr/local/bin/wrendns update-helper enable >/dev/null
[ ! -e /var/lib/wrendns-update/disabled ] || fail "enable left the root marker"
grep -q '"marker": false' /var/lib/wrendns-update/status.json || fail "status.json still shows the marker"

# REQ: OPS-904 (T43.3 AC 4) — update-helper install's refusals, and the configuration files it
# prints.
helper_refuses() { # code what
  local out rc=0
  out="$(/usr/local/bin/wrendns update-helper install 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] || fail "update-helper install went ahead with $2"
  grep -q "$1" <<<"$out" || fail "$2: not refused with $1: $out"
}
DROPIN_E2E=/etc/systemd/system/wrendns.service.d/90-e2e.conf
echo "== ops_904: update-helper install refuses a unit running another binary"
install -d -m 0755 /etc/systemd/system/wrendns.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/bin/true run\n' > "$DROPIN_E2E"
systemctl daemon-reload
helper_refuses unit_mismatch "a unit that runs another binary"
echo "== ops_904: update-helper install prints the configuration files (two -c, WRENDNS_CONFIG)"
printf '# e2e\n' > /etc/wrendns/extra.toml
chmod 0644 /etc/wrendns/extra.toml
printf '[Service]\nExecStart=\nExecStart=/usr/local/bin/wrendns run -c /etc/wrendns/wrendns.toml -c /etc/wrendns/extra.toml\n' > "$DROPIN_E2E"
systemctl daemon-reload
out="$(/usr/local/bin/wrendns update-helper install)" || fail "update-helper install with two -c files"
first="$(grep -n '^  /etc/wrendns/wrendns.toml$' <<<"$out" | cut -d: -f1)"
second="$(grep -n '^  /etc/wrendns/extra.toml$' <<<"$out" | cut -d: -f1)"
[ -n "$first" ] && [ -n "$second" ] && [ "$first" -lt "$second" ] || fail "the two -c files are not listed in order: $out"
printf '[Service]\nExecStart=\nExecStart=/usr/local/bin/wrendns run\nEnvironment=WRENDNS_CONFIG=/etc/wrendns/extra.toml\n' > "$DROPIN_E2E"
systemctl daemon-reload
out="$(/usr/local/bin/wrendns update-helper install)" || fail "update-helper install with WRENDNS_CONFIG"
grep -q '^  /etc/wrendns/extra.toml$' <<<"$out" || fail "WRENDNS_CONFIG's file is not listed: $out"
grep -q '^  /etc/wrendns/wrendns.toml$' <<<"$out" && fail "the default file is listed beside WRENDNS_CONFIG's: $out"
rm -f "$DROPIN_E2E" /etc/wrendns/extra.toml
systemctl daemon-reload
echo "== ops_904: update-helper install refuses a group-writable /usr/local/bin"
chmod g+w /usr/local/bin
helper_refuses unsafe_prefix "a group-writable /usr/local/bin"
chmod g-w /usr/local/bin
echo "== ops_904: update-helper install refuses an unsafe wrendns-upd"
shell0="$(getent passwd wrendns-upd | cut -d: -f7)"
usermod -s /bin/bash wrendns-upd
helper_refuses unsafe_user "wrendns-upd with a login shell"
usermod -s "$shell0" wrendns-upd
usermod -aG wrendns wrendns-upd
helper_refuses unsafe_user "wrendns-upd in the group wrendns"
gpasswd -d wrendns-upd wrendns >/dev/null
/usr/local/bin/wrendns update-helper install >/dev/null || fail "update-helper install after the refusals"
helper_installed "after the refusals"
# REQ: OPS-904 (ADR-1125 point 16a) — a unit that runs as another account is refused: the
# sockets serve only wrendns.
echo "== ops_904: update-helper install refuses a unit running as another user"
install -d -m 0755 /etc/systemd/system/wrendns.service.d
printf '[Service]\nUser=root\n' > "$DROPIN_E2E"
systemctl daemon-reload
helper_refuses unit_mismatch "a unit running as root"
rm -f "$DROPIN_E2E"
systemctl daemon-reload

# REQ: OPS-904 (design 7.3; ADR-1125 point 16a) — a re-run that changes a socket's unit file
# restarts the live socket, so it takes the new text: a socket started from an older text
# (MaxConnections=2) shows the embedded one (4) after update-helper install.
echo "== ops_904: a refresh restarts the socket whose unit file changed"
sed -i 's/^MaxConnections=4$/MaxConnections=2/' /etc/systemd/system/wrendns-update.socket
systemctl daemon-reload
systemctl restart wrendns-update.socket
[ "$(systemctl show -p MaxConnections --value wrendns-update.socket)" = 2 ] || fail "the test socket did not take MaxConnections=2"
/usr/local/bin/wrendns update-helper install >/dev/null || fail "update-helper install over an older socket"
mc="$(systemctl show -p MaxConnections --value wrendns-update.socket)"
[ "$mc" = 4 ] || fail "the live socket kept MaxConnections=$mc after the refresh"
helper_installed "after the refresh"

# REQ: OPS-904 (design 4.1; ADR-1125 points 16d and 16e) — while another action holds the
# helper's lock, status exits 4 (install.sh waits) and disable and enable still work.
echo "== ops_904: a held lock: status exits 4, disable and enable are not kept waiting"
# status waits up to 10 s for the lock before it reads it as held, so the holder keeps it 20 s
# and is waited for, not killed (its sleep would keep the lock).
flock /var/lib/wrendns-update/private/lock sleep 20 &
holder=$!
sleep 1
rc=0
/usr/local/bin/wrendns update-helper status >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 4 ] || fail "update-helper status exited $rc while the lock is held, not 4"
timeout 5 /usr/local/bin/wrendns update-helper disable >/dev/null || fail "disable waited for the lock or failed"
[ -e /var/lib/wrendns-update/disabled ] || fail "disable left no root marker while the lock is held"
timeout 5 /usr/local/bin/wrendns update-helper enable >/dev/null || fail "enable waited for the lock or failed"
[ ! -e /var/lib/wrendns-update/disabled ] || fail "enable left the root marker while the lock is held"
wait "$holder" || true

# REQ: OPS-904 (T43.3 AC 4, 5 and 8) — while a job is open (a journal entry in probation, with
# no job marker so the recovery units stay off): install.sh stops with self-update's message
# and changes no file; update-helper install and remove are refused (busy); status exits 3.
echo "== ops_904: an open job stops install.sh, update-helper install and remove"
cp -p "$JOURNAL" "$WORK/journal.bak" 2>/dev/null || rm -f "$WORK/journal.bak"
sha_now="$(sha256sum /usr/local/bin/wrendns | cut -d' ' -f1)"
printf '{"version":1,"job":{"id":"e2e00000000000000000000000000001","origin":"helper","state":"probation","phase":"install","code":null,"sentence":"","from_version":"0.0.0","from_commit":"e2e","to_version":"0.0.1","to_commit":"e2e","from_sha256":"%s","to_sha256":"%s","index":null,"index_date":null,"started":{"boot_id":"e2e","boottime_ms":1,"wall":1},"ended":null,"restart":null,"helper_restarts":[],"ready":true,"start_check_boots":[]}}\n' \
  "$sha_now" "$sha_now" > "$JOURNAL"
chmod 0600 "$JOURNAL"
rc=0
/usr/local/bin/wrendns update-helper status >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 3 ] || fail "update-helper status exited $rc with a job open, not 3"
touch "$WORK/before-open-job"
sleep 1
rc=0
out="$(sh "$HERE/install.sh" --disable-resolved-stub 2>&1)" || rc=$?
[ "$rc" -ne 0 ] || fail "install.sh ran while a job is open"
grep -q "an update from the UI is in probation" <<<"$out" || fail "install.sh did not give self-update's message: $out"
changed="$(find /usr/local/bin /etc/systemd/system /etc/wrendns /var/lib/wrendns-update -newer "$WORK/before-open-job" 2>/dev/null)"
[ -z "$changed" ] || fail "install.sh changed files while a job is open: $changed"
helper_refuses busy "an open job"
rc=0
out="$(/usr/local/bin/wrendns update-helper remove 2>&1)" || rc=$?
[ "$rc" -ne 0 ] && grep -q busy <<<"$out" || fail "update-helper remove went ahead while a job is open: $out"
helper_installed "a refused remove"
if [ -f "$WORK/journal.bak" ]; then cp -p "$WORK/journal.bak" "$JOURNAL"; else rm -f "$JOURNAL"; fi

# REQ: OPS-904, OPS-004 (T43.3 AC 8) — with no job, install.sh replaces the binary through
# update-helper install-binary: a cli journal entry that ends committed, no job marker left,
# wrendns.prev the binary before.
echo "== ops_904: install.sh replaces the binary through update-helper install-binary"
cp "$BIN" "$WORK/next"
printf 'e2e-next' >> "$WORK/next"
publish "$WORK/next"
sh "$HERE/install.sh" --disable-resolved-stub >/dev/null
cmp -s "$WORK/next" /usr/local/bin/wrendns || fail "install.sh did not replace the binary"
cmp -s "$BIN" /usr/local/bin/wrendns.prev || fail "wrendns.prev is not the binary before"
grep -q '"origin": "cli"' "$JOURNAL" || fail "no cli journal entry: $(cat "$JOURNAL")"
grep -q '"state": "committed"' "$JOURNAL" || fail "the cli entry did not end committed: $(cat "$JOURNAL")"
[ ! -e /var/lib/wrendns-update/private/swapped ] || fail "install-binary left the job marker"
publish "$BIN"
sh "$HERE/install.sh" --disable-resolved-stub >/dev/null
cmp -s "$BIN" /usr/local/bin/wrendns || fail "the second replace did not put the binary back"
systemctl is-active --quiet wrendns || fail "the service is not running after the replaces"

# REQ: OPS-001 (T7.6) — the guided setup on a fresh machine: answers on stdin, the first admin
# made from the answers (its drop-in removed once the service is up), the answers in the config.
echo "== guided install, admin made now"
systemctl stop wrendns
rm -rf /etc/wrendns /var/lib/wrendns/*
# The listen answer is `2` (one address) and 127.0.0.1, for the reason given at the first install.
printf '2\n\n\n0\n2\n127.0.0.1\n\n2\nalice\ne2e-guided-pass-1\ne2e-guided-pass-1\n3\n\ny\n' \
  | sh "$HERE/install.sh" --interactive > "$WORK/guided.out" 2>&1 \
  || { cat "$WORK/guided.out"; journalctl -u wrendns --no-pager | tail -30; fail "guided install"; }
grep -q 'retention_days = 3' /etc/wrendns/wrendns.toml || { cat /etc/wrendns/wrendns.toml; fail "answers not in the config"; }
grep -q '\[\[list\]\]' /etc/wrendns/wrendns.toml && { fail "lists written for 'none'"; }
[ -f /etc/systemd/system/wrendns.service.d/10-first-admin.conf ] && { fail "the first-admin drop-in is still there"; }
grep -q 'sign in as alice' "$WORK/guided.out" || { cat "$WORK/guided.out"; fail "closing message"; }
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' \
  -d '{"username":"alice","password":"e2e-guided-pass-1"}' http://127.0.0.1:8053/api/v1/auth/login)
[ "$code" = 200 ] || { fail "alice can't sign in ($code)"; }
# The test started the service several times in a few seconds: reset systemd's start limit.
systemctl reset-failed wrendns 2>/dev/null || true
systemctl restart wrendns   # the drop-in is gone: a restart doesn't need it
for _ in $(seq 1 20); do /usr/local/bin/wrendns health --url http://127.0.0.1:8053/readyz >/dev/null 2>&1 && break; sleep 0.5; done
/usr/local/bin/wrendns health --url http://127.0.0.1:8053/readyz
# The guided install's output is for this step's failures only: a later failure must not show it
# as the installer's output (CI 2026-11-30 showed its closing message under another step's FAIL).
rm -f "$WORK/guided.out"

echo "== tampered release is refused"
cp "$BIN" "$WORK/evil" && printf 'x' >> "$WORK/evil"
cp "$WORK/evil" "$REL/$ASSET"     # binary swapped after signing
if sh "$HERE/install.sh" --no-start >/dev/null 2>&1; then fail "tampered binary installed"; fi
publish "$BIN"
printf 'x' >> "$REL/SHA256SUMS"   # checksums changed after signing
if sh "$HERE/install.sh" --no-start >/dev/null 2>&1; then fail "bad signature accepted"; fi
cmp -s "$BIN" /usr/local/bin/wrendns || { fail "binary changed by a refused install"; }
# The release is good again for the installs below (CI 2026-11-30: the --no-update-helper
# install read the tampered SHA256SUMS: "the release signature doesn't verify").
publish "$BIN"

# REQ: OPS-004 (T9.21) — uninstall: the service, unit, and binary go; systemd-resolved is put
# back as the first install found it; the config and data stay; --purge removes them too.
echo "== uninstall"
was="$(sed -n 's/^# resolv.conf was: //p' /etc/systemd/resolved.conf.d/wrendns.conf)"
[ -n "$was" ] || fail "the install didn't record what /etc/resolv.conf was"
[ -e /usr/local/bin/wrendns.prev ] || fail "no wrendns.prev before the uninstall"
touch /usr/local/bin/wrendns.old
sh "$HERE/install.sh" --uninstall --yes
# REQ: OPS-904 (T43.3 AC 1) — the update helper goes with it: its units, its user, its state
# and the two kept binaries.
for f in $HELPER_FILES; do
  [ -e "/etc/systemd/system/$f" ] && fail "$f is still there after the uninstall"
done
for u in $HELPER_UNITS; do
  systemctl is-active --quiet "$u" && fail "$u still runs after the uninstall"
done
left="$(systemctl list-units --no-legend --state=active 'wrendns-update*' 2>/dev/null)"
[ -z "$left" ] || fail "a helper unit still runs after the uninstall: $left"
id wrendns-upd >/dev/null 2>&1 && fail "the wrendns-upd user is still there"
[ -e /usr/local/bin/wrendns.prev ] && fail "wrendns.prev is still there"
[ -e /usr/local/bin/wrendns.old ] && fail "wrendns.old is still there"
[ -e /var/lib/wrendns-update ] && fail "/var/lib/wrendns-update is still there"
systemctl is-active --quiet wrendns && fail "the service still runs"
[ -e /etc/systemd/system/wrendns.service ] && fail "the unit is still there"
[ -e /usr/local/bin/wrendns ] && fail "the binary is still there"
[ -e /etc/systemd/resolved.conf.d/wrendns.conf ] && fail "the resolved drop-in is still there"
if [ "$was" != file ]; then
  [ "$(readlink /etc/resolv.conf)" = "$was" ] || fail "resolv.conf points at $(readlink /etc/resolv.conf), not $was"
fi
ok=""
for _ in $(seq 1 10); do getent hosts example.com >/dev/null && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] || fail "the machine can't resolve after uninstalling"
[ -f /etc/wrendns/wrendns.toml ] || fail "the config was deleted without --purge"
echo "== uninstall --purge (again, idempotent)"
sh "$HERE/install.sh" --uninstall --purge --yes
[ -e /etc/wrendns ] && fail "/etc/wrendns is still there"
[ -e /var/lib/wrendns ] && fail "/var/lib/wrendns is still there"
id wrendns >/dev/null 2>&1 && fail "the wrendns user is still there"

# REQ: OPS-904 (T43.3 AC 7) — install.sh --no-update-helper installs no unit of the helper and no
# user. (That the node then reports the helper absent is T43.4's.)
echo "== ops_904: install.sh --no-update-helper"
out="$(sh "$HERE/install.sh" --no-update-helper --no-start --yes 2>&1)" \
  || fail "install.sh --no-update-helper failed: $(tail -n 5 <<<"$out" | tr '\n' ' ')"
[ -x /usr/local/bin/wrendns ] || fail "--no-update-helper did not install the binary"
for f in $HELPER_FILES; do
  [ -e "/etc/systemd/system/$f" ] && fail "--no-update-helper installed $f"
done
id wrendns-upd >/dev/null 2>&1 && fail "--no-update-helper created wrendns-upd"
grep -q "Installing the update helper" <<<"$out" && fail "--no-update-helper ran the helper's install: $out"
# Exit 0 and "not installed" with no helper state: captured first, so neither `pipefail` nor an
# early-exiting `grep -q` decides the result.
rc=0
st="$(/usr/local/bin/wrendns update-helper status 2>&1)" || rc=$?
[ "$rc" -eq 0 ] || fail "update-helper status exited $rc with no helper installed: $st"
grep -q "not installed" <<<"$st" || fail "the status does not say the helper is absent: $st"
# Started, the closing message offers the root command, not the Update button the node lacks.
# DNS on 127.0.0.1:53 for the reason given at the first install (systemd-resolved is back).
printf '\n[[listen]]\nproto = "udp"\naddr = "127.0.0.1:53"\n\n[[listen]]\nproto = "tcp"\naddr = "127.0.0.1:53"\n' \
  >> /etc/wrendns/wrendns.toml
out="$(sh "$HERE/install.sh" --no-update-helper --yes 2>&1)" \
  || fail "install.sh --no-update-helper (started) failed: $(tail -n 5 <<<"$out" | tr '\n' ' ')"
grep -q "the Update button in the web UI" <<<"$out" && fail "the closing message offers the Update button with no helper: $out"
grep -q "sudo wrendns self-update --restart" <<<"$out" || fail "the closing message gives no update command: $out"
sh "$HERE/install.sh" --uninstall --purge --yes

echo "PASS"
