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
# REQ: OPS-903, NFR-003 (T43.2) — the trigger boundary on this real systemd: the node user
# reaching both sockets from inside its own unit, other uids closed, the job socket's conditions,
# the services' capabilities, descriptors and sandbox as they run, `systemd-analyze security`,
# the recovery timer, and 100 then 2,000 connections (tests/uh-client.py stands in for the node).
# REQ: OPS-903, OPS-904 (ADR-1125 point 30) — a socket systemd stopped for its trigger limit is
# restarted by the restart timer within its 60 s cadence, one stopped by hand or disabled is not,
# and `update-helper status` reports a socket that is down (exit 6).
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
# REQ: OPS-903 (T43.2) — what the T43.2 cases below change on the machine, put back by them on
# success and here when the script stops on a failure in between, so a later run on the same
# machine starts clean (an open-job journal left behind would stop install.sh at its start).
# Each flag is set when its change is made and cleared once it is put back; every step ignores
# its own failure, as this runs from the EXIT trap.
UHC_DIR=/usr/local/lib/wrendns-e2e
T432_MARKER=""
T432_JOURNAL=""
T432_PREV=""
T432_TIMER=""
T432_TRIGGER=""
T432_TRIGGER_HOLDER=""
# REQ: OPS-903 (ADR-1125 point 30) — the restart cases' drop-in (a burst of 5 on both sockets),
# a socket disabled or stopped by hand, and the restart timer: put back as installed.
T430_DROPIN=""
T430_DROPINS="/run/systemd/system/wrendns-update.socket.d/90-e2e-trip.conf /run/systemd/system/wrendns-update-job.socket.d/90-e2e-trip.conf"
# The restart service's drop-in that holds it in its run (point 30i), and root's marker.
T430_SLOW=/run/systemd/system/wrendns-update-restart.service.d/90-e2e-slow.conf
t430_restore() {
  if [ -n "$T430_DROPIN" ]; then
    systemctl stop wrendns-update-restart.timer 2>/dev/null || true
    # shellcheck disable=SC2086
    rm -f $T430_DROPINS "$T430_SLOW" || true
    /usr/local/bin/wrendns update-helper enable > /dev/null 2>&1 || true
    systemctl daemon-reload || true
    systemctl enable wrendns-update.socket wrendns-update-job.socket 2>/dev/null || true
    systemctl reset-failed wrendns-update.socket wrendns-update-job.socket wrendns-update-restart.service 2>/dev/null || true
    systemctl restart wrendns-update.socket wrendns-update-job.socket || true
    T430_DROPIN=""
  fi
}
t432_restore() {
  t430_restore
  if [ -n "$T432_MARKER" ]; then
    rm -f /var/lib/wrendns-update/private/swapped || true
    T432_MARKER=""
  fi
  if [ -n "$T432_JOURNAL" ]; then
    cp -p "$WORK/t432-journal.bak" /var/lib/wrendns-update/private/journal.json || true
    T432_JOURNAL=""
  fi
  if [ -n "$T432_PREV" ]; then
    if [ -e /usr/local/bin/.wrendns-e2e-prev ]; then
      mv -f /usr/local/bin/.wrendns-e2e-prev /usr/local/bin/wrendns.prev || true
    fi
    T432_PREV=""
  fi
  if [ -n "$T432_TIMER" ]; then
    systemctl start wrendns-update-recover.timer || true
    T432_TIMER=""
  fi
  if [ -n "$T432_TRIGGER" ]; then
    if [ -n "$T432_TRIGGER_HOLDER" ]; then
      kill "$T432_TRIGGER_HOLDER" 2>/dev/null || true
      wait "$T432_TRIGGER_HOLDER" 2>/dev/null || true
      T432_TRIGGER_HOLDER=""
    fi
    systemctl stop e2e-trigger.socket 'e2e-trigger@*.service' 2>/dev/null || true
    rm -f /run/systemd/system/e2e-trigger.socket /run/systemd/system/e2e-trigger@.service || true
    systemctl daemon-reload || true
    systemctl reset-failed e2e-trigger.socket 2>/dev/null || true
    T432_TRIGGER=""
  fi
}
trap 't432_restore; rm -rf "$UHC_DIR"; kill $SERVER 2>/dev/null; rm -r "$WORK"' EXIT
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
# REQ: OPS-014, OPS-004 (T23.14) — secrets.key created owned by wrendns (0600) and ready.
[ -f /var/lib/wrendns/secrets.key ] || { fail "no /var/lib/wrendns/secrets.key"; }
[ "$(stat -c '%a %U %G' /var/lib/wrendns/secrets.key)" = "600 wrendns wrendns" ] \
  || fail "secrets.key mode/owner is $(stat -c '%a %U %G' /var/lib/wrendns/secrets.key)"
grep -qE '^ttsk1:[A-Za-z0-9_-]{43}$' /var/lib/wrendns/secrets.key || fail "secrets.key format invalid"
sstatus="$(sudo -u wrendns /usr/local/bin/wrendns secrets status -c /etc/wrendns/wrendns.toml)"
grep -qF "store: ready" <<<"$sstatus" || fail "secrets store not ready: $sstatus"
grep -qF "key: /var/lib/wrendns/secrets.key" <<<"$sstatus" || fail "secrets key path mismatch: $sstatus"
key_hash="$(sha256sum /var/lib/wrendns/secrets.key | cut -d' ' -f1)"

# REQ: OPS-904 (T43.3 AC 1) — the update helper after an install: both sockets and the timer
# enabled and running, the sockets there, the user made, the units version recorded.
HELPER_UNITS="wrendns-update.socket wrendns-update-job.socket wrendns-update-recover.timer"
HELPER_FILES="wrendns-update.socket wrendns-update@.service wrendns-update-job.socket wrendns-update-job@.service wrendns-update-recover.service wrendns-update-recover.timer wrendns-update-restart.service wrendns-update-restart.timer"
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
[ "$(sha256sum /var/lib/wrendns/secrets.key | cut -d' ' -f1)" = "$key_hash" ] || { fail "secrets.key changed on re-run"; }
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

# REQ: OPS-903, NFR-003 (T43.2 AC 2, 3, 9, 10 and 11) — the trigger boundary on a real systemd.
# The node's own client of the sockets is T43.4's, so tests/uh-client.py stands in for it. It is
# copied out of the checkout, which the node's ProtectHome= hides, to a root-owned directory every
# sandbox can read. A dev build refuses every install, so no case here starts a job: an open job
# is a journal entry and the job marker written by hand, as in the T43.3 cases above. What these
# cases change is put back by t432_restore (above), on a failure too.
UHC="$UHC_DIR/uh-client.py"
MAIN_SOCK=/run/wrendns-update.sock
JOB_SOCK=/run/wrendns-update-job.sock
SWAPPED=/var/lib/wrendns-update/private/swapped
MAIN_UNITS='wrendns-update@*.service'
JOB_UNITS='wrendns-update-job@*.service'
RECOVER=wrendns-update-recover.service
STATUS_LINE='{"op":"status"}'
NO_JOB=e2e0000000000000000000000000000f
NO_JOB_LINE="{\"op\":\"commit\",\"job\":\"$NO_JOB\"}"
install -d -m 0755 "$UHC_DIR"
install -m 0644 "$HERE/tests/uh-client.py" "$UHC"

# The journal of the helper's units (a glob) on a failure, then fail.
ufail() { # unit-glob message
  echo "::group::journal of $1"
  journalctl -u "$1" --no-pager -n 80 2>&1 || true
  echo "::endgroup::"
  fail "$2"
}
# Each from /, as the checkout's directory may be closed to the other users.
uh_root() { (cd / && /usr/bin/python3 "$UHC" "$@"); }
uh_node() { (cd / && setpriv --reuid=wrendns --regid=wrendns --init-groups /usr/bin/python3 "$UHC" "$@"); }
# A uid that is not the node's but is in its group, so the socket's mode lets it connect and only
# the helper's peer check can close it.
uh_other() { (cd / && setpriv --reuid=nobody --regid=wrendns --clear-groups /usr/bin/python3 "$UHC" "$@"); }
# How many lines of the units' journal since a time (s) hold a text; captured before grep, so
# neither pipefail nor an early-exiting grep decides it.
journal_count() { # since unit-glob text
  local j
  j="$(journalctl --no-pager -q --since "@$1" -u "$2" 2>/dev/null || true)"
  grep -cF "$3" <<<"$j" || true
}
journal_wait() { # since unit-glob text count: at most 10 s for journald to catch up
  for _ in $(seq 1 50); do
    [ "$(journal_count "$1" "$2" "$3")" -ge "$4" ] && return 0
    sleep 0.2
  done
  return 1
}
# The main process of a running instance of a template whose image is the binary (at most 5 s).
instance_pid() { # unit-glob binary
  local u pid
  for _ in $(seq 1 50); do
    u="$(systemctl list-units --no-legend --plain "$1" 2>/dev/null | awk 'NR == 1 {print $1}')" || true
    if [ -n "$u" ]; then
      pid="$(systemctl show -p MainPID --value "$u" 2>/dev/null)" || true
      if [ -n "$pid" ] && [ "$pid" != 0 ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$2" ]; then
        echo "$pid"
        return 0
      fi
    fi
    sleep 0.1
  done
  return 1
}
# REQ: OPS-903, NFR-003 (T43.2 AC 9 and 10; design 4.9) — what a running instance started with:
# root (uid and gid 0, no supplementary group), no new privileges, exactly CAP_KILL CAP_SETGID
# CAP_SETUID (bits 5 to 7, 0xe0) bounding, permitted and effective, none ambient; the connection
# on standard input and output and passed by systemd nowhere else (no LISTEN_ variable), and
# every descriptor from 3 up close-on-exec. (With User= in units version 1, systemd left
# CAP_SETUID out of the permitted and effective sets, 0x60; ADR-1125 point 26a.)
inspect_instance() { # pid what unit-glob
  local s f v conn fd n t fl
  s="$(cat "/proc/$1/status" 2>/dev/null)" || ufail "$3" "$2: the instance ended before it was read"
  echo "$2: $(grep -E '^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' <<<"$s" | tr '\t\n' '  ')"
  for f in CapBnd CapPrm CapEff; do
    v="$(awk -v k="$f:" '$1 == k {print $2}' <<<"$s")"
    [ "$v" = 00000000000000e0 ] \
      || ufail "$3" "$2: $f is $v, not CAP_KILL CAP_SETGID CAP_SETUID (00000000000000e0): no child could drop to wrendns-upd"
  done
  v="$(awk '$1 == "CapAmb:" {print $2}' <<<"$s")"
  [ "$v" = 0000000000000000 ] || ufail "$3" "$2: ambient capabilities $v"
  v="$(awk '$1 == "NoNewPrivs:" {print $2}' <<<"$s")"
  [ "$v" = 1 ] || ufail "$3" "$2: NoNewPrivs is $v"
  v="$(awk '$1 == "Uid:" {print $2 $3 $4 $5}' <<<"$s")"
  [ "$v" = 0000 ] || ufail "$3" "$2: its uids are $v, not root's"
  v="$(awk '$1 == "Gid:" {print $2 $3 $4 $5}' <<<"$s")"
  [ "$v" = 0000 ] || ufail "$3" "$2: its gids are $v, not root's"
  # Without User= a service inherits PID 1's supplementary groups: none on a host or VM, but
  # gid 0 in a container whose init runs with `Groups: 0`. Gid 0 adds nothing to the primary
  # gid 0 above; any other group fails.
  v="$(awk '$1 == "Groups:" {$1 = ""; print}' <<<"$s" | tr -d ' ')"
  [ -z "$v" ] || [ "$v" = 0 ] || ufail "$3" "$2: it has supplementary groups ($v)"
  conn="$(readlink "/proc/$1/fd/0" 2>/dev/null)" || ufail "$3" "$2: no standard input"
  case "$conn" in
    socket:*) ;;
    *) ufail "$3" "$2: standard input is $conn, not the connection" ;;
  esac
  [ "$(readlink "/proc/$1/fd/1" 2>/dev/null)" = "$conn" ] || ufail "$3" "$2: standard output is not the connection"
  for fd in /proc/"$1"/fd/*; do
    n="${fd##*/}"
    t="$(readlink "$fd" 2>/dev/null)" || continue
    fl="$(awk '$1 == "flags:" {print $2}' "/proc/$1/fdinfo/$n" 2>/dev/null)" || continue
    echo "$2: descriptor $n -> $t (flags $fl)"
    [ "$n" -ge 3 ] || continue
    # Every descriptor from 3 up is close-on-exec (O_CLOEXEC, octal 02000000), so no child
    # inherits one (design 4.9).
    (( (8#$fl & 8#2000000) != 0 )) || ufail "$3" "$2: descriptor $n ($t) is not close-on-exec"
    if [ "$t" = "$conn" ]; then
      echo "$2: descriptor $n is the connection: the helper's own close-on-exec clone of standard input (serve.rs), not one systemd passed"
    fi
  done
  # REQ: OPS-903 (T43.2 AC 10) — systemd passes the connection only as standard input and
  # output: with StandardInput=socket it passes no descriptor from 3 up, and so sets no LISTEN_
  # variable (LISTEN_FDS, LISTEN_PID, LISTEN_FDNAMES). The initial environment is read, which
  # the helper does not change. A LISTEN_ variable fails the case.
  v="$(tr '\0' '\n' < "/proc/$1/environ" 2>/dev/null)" || ufail "$3" "$2: its environment cannot be read"
  grep -q '^PATH=' <<<"$v" || ufail "$3" "$2: its environment read empty (no PATH): $v"
  v="$(grep -E '^LISTEN_' <<<"$v" || true)"
  [ -z "$v" ] || ufail "$3" "$2: systemd passed descriptors beyond standard input and output: $(tr '\n' ' ' <<<"$v")"
  echo "$2: no LISTEN_ variable: systemd passed the connection only as standard input and output"
}
# REQ: OPS-903, NFR-003 (T43.2 AC 10; design 4.9) — the sandbox of a running instance, seen from
# its own mount namespace: $PREFIX/bin and /var/lib/wrendns-update writable, everything else
# checked read-only (root's capabilities do not pass a read-only mount), and the list of every
# writable mount printed.
# shellcheck disable=SC2016 # the path is the inner shell's $1
sandbox_paths() { # pid what unit-glob
  local p err
  for p in /usr/local/bin /var/lib/wrendns-update; do
    err="$(nsenter --target "$1" --mount -- /bin/sh -c ': > "$1" && rm -f "$1"' sh "$p/.wrendns-e2e-rw" 2>&1)" \
      || ufail "$3" "$2: $p is not writable in the unit's sandbox: $err"
  done
  for p in / /etc /etc/systemd/system /usr /usr/local/lib /var/lib /var/lib/wrendns; do
    if err="$(nsenter --target "$1" --mount -- /bin/sh -c ': > "$1"' sh "$p/.wrendns-e2e-rw" 2>&1)"; then
      rm -f "$p/.wrendns-e2e-rw"
      ufail "$3" "$2: $p is writable in the unit's sandbox"
    fi
    grep -q "Read-only file system" <<<"$err" || ufail "$3" "$2: writing in $p failed, but not as a read-only file system: $err"
  done
  # REQ: OPS-903 (T43.2 AC 10; ADR-1125 point 26c) — ProtectSystem=strict leaves /run writable,
  # and PrivateDevices=yes the host's own /dev/shm and /dev/mqueue: the units make them read-only
  # (the helper only connects to systemd's sockets there). The private /tmp and /var/tmp and the
  # kernel's API file systems stay writable.
  for p in /run /run/lock /dev/shm /dev/mqueue; do
    nsenter --target "$1" --mount -- /bin/sh -c '[ -d "$1" ]' sh "$p" || continue
    if err="$(nsenter --target "$1" --mount -- /bin/sh -c ': > "$1"' sh "$p/.wrendns-e2e-rw" 2>&1)"; then
      rm -f "$p/.wrendns-e2e-rw"
      ufail "$3" "$2: $p is writable in the unit's sandbox"
    fi
    grep -q "Read-only file system" <<<"$err" || ufail "$3" "$2: writing in $p failed, but not as a read-only file system: $err"
  done
  echo "$2: the writable mounts in its sandbox:"
  nsenter --target "$1" --mount -- findmnt -rn -o TARGET,OPTIONS | awk '$2 ~ /^rw/ {print "  " $1}'
  kill -0 "$1" 2>/dev/null || ufail "$3" "$2: the instance ended before its sandbox was read"
}
# A connection held open with no request (the helper waits 5 s for its line), the instance it
# starts read while it waits.
held_instance() { # socket unit-glob binary what
  local holder pid
  uh_node hold "$1" 4.5 > /dev/null &
  holder=$!
  pid="$(instance_pid "$2" "$3")" || {
    wait "$holder" || true
    ufail "$2" "$4: no instance running $3 within 5 s of a held connection"
  }
  inspect_instance "$pid" "$4" "$2"
  sandbox_paths "$pid" "$4" "$2"
  wait "$holder" || true
}
# The job socket closing a connection by its units' conditions: accepted by systemd, closed with
# no answer, the instance skipped (no wrendns.prev process, nothing failed), the socket listening.
# The skipped-instance lines are counted before this connection and must rise by one: the
# journal from a whole second holds the lines of the connections just before it (the flood's
# among them), so a count of one would be met before this connection. The count is taken once
# two reads 0.2 s apart agree (at most 5 s), so lines of earlier connections journald is still
# writing are not taken for this one's.
job_socket_skips() { # why
  local acc0 acc1 t0 c0 c out
  acc0="$(systemctl show -p NAccepted --value wrendns-update-job.socket)"
  t0="$(date +%s)"
  c0="$(journal_count "$t0" "$JOB_UNITS" "unmet condition")"
  for _ in $(seq 1 25); do
    sleep 0.2
    c="$(journal_count "$t0" "$JOB_UNITS" "unmet condition")"
    [ "$c" = "$c0" ] && break
    c0="$c"
  done
  out="$(uh_node ask "$JOB_SOCK" "$NO_JOB_LINE")" || true
  [ "$out" = CLOSED ] || ufail "$JOB_UNITS" "$1: the job socket did not close the connection with no answer: $out"
  acc1="$(systemctl show -p NAccepted --value wrendns-update-job.socket)"
  [ "$acc1" -gt "$acc0" ] || fail "$1: the job socket did not accept the connection (NAccepted $acc0, then $acc1)"
  journal_wait "$t0" "$JOB_UNITS" "unmet condition" $(( c0 + 1 )) \
    || ufail "$JOB_UNITS" "$1: no job service instance was skipped by its condition for this connection ($c0 such lines before it)"
  if pgrep -a -x wrendns.prev; then fail "$1: a wrendns.prev process runs"; fi
  [ -z "$(systemctl list-units --failed --no-legend --plain "$JOB_UNITS")" ] \
    || ufail "$JOB_UNITS" "$1: a job service instance is marked failed"
  systemctl is-active --quiet wrendns-update-job.socket || fail "$1: the job socket stopped listening"
  [ "$(systemctl show -p Result --value wrendns-update-job.socket)" = success ] \
    || fail "$1: the job socket's result is $(systemctl show -p Result --value wrendns-update-job.socket)"
}

# REQ: NFR-003 (T43.2 AC 9) — systemd-analyze security of each of the three services, and the
# capability bounding set each is configured with (the running ones are read below).
echo "== ops_903: systemd-analyze security of the helper's services"
for u in wrendns-update@e2e.service wrendns-update-job@e2e.service "$RECOVER"; do
  echo "::group::systemd-analyze security $u"
  systemd-analyze security --no-pager "$u" || fail "systemd-analyze security $u failed"
  echo "::endgroup::"
  caps="$(systemctl show -p CapabilityBoundingSet --value "$u" | tr ' ' '\n' | sort | tr '\n' ' ')"
  [ "$caps" = "cap_kill cap_setgid cap_setuid " ] || fail "$u is configured with the capabilities '$caps'"
done

# REQ: OPS-903 (T43.2 AC 2; design 13 point 1) — the node user, inside its own unit's mount
# namespace (ProtectSystem=strict, read-only there), gets a status from the main socket;
# with no open job the job socket closes its connection by the condition, with no wrendns.prev
# process (wrendns.prev exists now: the replaces above kept it; the job marker does not).
echo "== ops_903: the node user reaches both sockets from inside its own unit's sandbox"
[ "$(systemctl show -p ProtectSystem --value wrendns)" = strict ] || fail "wrendns.service does not have ProtectSystem=strict"
node_pid="$(systemctl show -p MainPID --value wrendns)"
{ [ -n "$node_pid" ] && [ "$node_pid" != 0 ]; } || fail "wrendns.service has no main process"
opts="$(nsenter --target "$node_pid" --mount -- findmnt -n -o OPTIONS --target /usr/local/lib)"
grep -qE '(^|,)ro(,|$)' <<<"$opts" || fail "/usr/local/lib is not read-only in the node's sandbox ($opts)"
uh_in_node() {
  nsenter --target "$node_pid" --mount --wd=/ -- \
    setpriv --reuid=wrendns --regid=wrendns --init-groups /usr/bin/python3 "$UHC" "$@"
}
out="$(uh_in_node ask "$MAIN_SOCK" "$STATUS_LINE")" || true
grep -q '^ANSWER {.*"ok":true' <<<"$out" || ufail "$MAIN_UNITS" "the node user in its sandbox got no status from the main socket: $out"
[ -e /usr/local/bin/wrendns.prev ] || fail "no wrendns.prev for the job socket's case"
[ ! -e "$SWAPPED" ] || fail "a job marker is left before the job socket's case"
uh_job_from_node() { uh_in_node ask "$JOB_SOCK" "$NO_JOB_LINE"; }
acc0="$(systemctl show -p NAccepted --value wrendns-update-job.socket)"
out="$(uh_job_from_node)" || true
[ "$out" = CLOSED ] || ufail "$JOB_UNITS" "the job socket answered the node in its sandbox with no open job: $out"
[ "$(systemctl show -p NAccepted --value wrendns-update-job.socket)" -gt "$acc0" ] \
  || fail "the job socket did not accept the node's connection from its sandbox"
job_socket_skips "no job marker"

# REQ: OPS-903 (T43.2 AC 2) — root, and a uid in the node's group that is not the node's, are
# closed with no answer by the helper itself (its log says why).
echo "== ops_903: root and another uid are closed with no answer"
t0="$(date +%s)"
out="$(uh_root ask "$MAIN_SOCK" "$STATUS_LINE")" || true
[ "$out" = CLOSED ] || ufail "$MAIN_UNITS" "root was answered on the main socket: $out"
out="$(uh_other ask "$MAIN_SOCK" "$STATUS_LINE")" || true
[ "$out" = CLOSED ] || ufail "$MAIN_UNITS" "nobody (group wrendns) was answered on the main socket: $out"
journal_wait "$t0" "$MAIN_UNITS" "a connection from another user was closed" 2 \
  || ufail "$MAIN_UNITS" "the helper did not log two closed connections from other users"

# REQ: OPS-903 (T43.2 AC 11; design 4.7 "No usable previous binary"; design 13 points 4 and 5) —
# wrendns.prev gone during an open job: the status (root's and the node's) reports
# restore_mismatch; the job socket and the recovery unit are both skipped by their condition,
# neither marked failed; the recovery timer runs within 90 s of the marker. (The 10 minutes
# with no job before it are not waited for here: see T43.2's note.)
echo "== ops_903: wrendns.prev removed during a job: skipped units, restore_mismatch"
cp -p "$JOURNAL" "$WORK/t432-journal.bak"
sha_now="$(sha256sum /usr/local/bin/wrendns | cut -d' ' -f1)"
sha_prev="$(sha256sum /usr/local/bin/wrendns.prev | cut -d' ' -f1)"
T432_PREV=1
mv /usr/local/bin/wrendns.prev /usr/local/bin/.wrendns-e2e-prev
T432_JOURNAL=1
printf '{"version":1,"job":{"id":"e2e00000000000000000000000000002","origin":"helper","state":"probation","phase":"install","code":null,"sentence":"","from_version":"0.0.0","from_commit":"e2e","to_version":"0.0.1","to_commit":"e2e","from_sha256":"%s","to_sha256":"%s","index":null,"index_date":null,"started":{"boot_id":"e2e","boottime_ms":1,"wall":1},"ended":null,"restart":null,"helper_restarts":[],"ready":true,"start_check_boots":[]}}\n' \
  "$sha_prev" "$sha_now" > "$JOURNAL"
chmod 0600 "$JOURNAL"
cond0="$(systemctl show -p ConditionTimestampMonotonic --value "$RECOVER")"
T432_MARKER=1
: > "$SWAPPED"
chmod 0600 "$SWAPPED"
marked="$(date +%s)"
rc=0
st="$(/usr/local/bin/wrendns update-helper status 2>&1)" || rc=$?
[ "$rc" -eq 3 ] || fail "update-helper status exited $rc with a job open and wrendns.prev gone, not 3: $st"
grep -qF "update_restore_mismatch (severe)" <<<"$st" || fail "the status has no restore_mismatch note: $st"
grep -qF "the previous binary is missing" <<<"$st" || fail "the status does not say wrendns.prev is missing: $st"
out="$(uh_node ask "$MAIN_SOCK" "$STATUS_LINE")" || true
grep -qF '"code":"restore_mismatch"' <<<"$out" || ufail "$MAIN_UNITS" "the node's status has no restore_mismatch: $out"
job_socket_skips "wrendns.prev gone"
fired=""
for _ in $(seq 1 90); do
  cond="$(systemctl show -p ConditionTimestampMonotonic --value "$RECOVER")"
  if [ -n "$cond" ] && [ "$cond" != 0 ] && [ "$cond" != "$cond0" ]; then fired=1; break; fi
  sleep 1
done
elapsed=$(( $(date +%s) - marked ))
systemctl list-timers --all --no-pager wrendns-update-recover.timer || true
[ -n "$fired" ] || ufail "$RECOVER" "the recovery timer did not run its service within 90 s of the job marker"
echo "ops_903 measurement: the recovery timer ran its service ${elapsed} s after the job marker appeared"
[ "$(systemctl show -p ConditionResult --value "$RECOVER")" = no ] \
  || ufail "$RECOVER" "the recovery service was not skipped by its condition with wrendns.prev gone"
systemctl is-failed --quiet "$RECOVER" && ufail "$RECOVER" "the skipped recovery service is marked failed"
if pgrep -a -x wrendns.prev; then fail "a wrendns.prev process runs with wrendns.prev gone"; fi
t432_restore
[ ! -e "$SWAPPED" ] || fail "the job marker is still there after the case"
cmp -s "$WORK/t432-journal.bak" "$JOURNAL" || fail "the journal did not come back as it was"
[ "$(sha256sum /usr/local/bin/wrendns.prev | cut -d' ' -f1)" = "$sha_prev" ] || fail "wrendns.prev did not come back as it was"

# REQ: OPS-903 (T43.2 AC 3; design 13 point 3) — whether systemd counts connections it refuses
# at MaxConnections toward the trigger limit, on a socket of this test's own (MaxConnections=1,
# TriggerLimitBurst=5): one connection held, then eight more. Recorded either way.
echo "== ops_903 measurement: connections refused at MaxConnections and the trigger limit"
T432_TRIGGER=1
printf '[Socket]\nListenStream=/run/e2e-trigger.sock\nAccept=yes\nMaxConnections=1\nTriggerLimitIntervalSec=60s\nTriggerLimitBurst=5\n' \
  > /run/systemd/system/e2e-trigger.socket
printf '[Service]\nExecStart=/bin/sleep 30\nStandardInput=socket\nStandardOutput=journal\n' \
  > /run/systemd/system/e2e-trigger@.service
systemctl daemon-reload
systemctl start e2e-trigger.socket
uh_root hold /run/e2e-trigger.sock 20 > /dev/null &
T432_TRIGGER_HOLDER=$!
for _ in $(seq 1 50); do
  [ "$(systemctl show -p NConnections --value e2e-trigger.socket)" = 1 ] && break
  sleep 0.1
done
[ "$(systemctl show -p NConnections --value e2e-trigger.socket)" = 1 ] || ufail 'e2e-trigger*' "the test socket did not take its first connection"
uh_root pace /run/e2e-trigger.sock 8 1 x
counts=""
for _ in $(seq 1 50); do
  if [ "$(systemctl show -p Result --value e2e-trigger.socket)" = trigger-limit-hit ]; then counts=yes; break; fi
  sleep 0.1
done
systemctl show -p ActiveState -p Result -p NAccepted -p NConnections -p NRefused e2e-trigger.socket | tr '\n' ' '
echo
if [ "$counts" = yes ]; then
  echo "ops_903 measurement: connections refused at MaxConnections COUNT toward the trigger limit (9 connections, 1 accepted, tripped TriggerLimitBurst=5)"
else
  echo "ops_903 measurement: connections refused at MaxConnections do NOT count toward the trigger limit (9 connections, 1 accepted, TriggerLimitBurst=5 not tripped)"
fi
t432_restore

# REQ: OPS-903, NFR-003 (T43.2 AC 9 and 10) — a main service instance as it runs: the binary,
# root with exactly the three capabilities, the connection, the sandbox's writable paths.
echo "== ops_903: a running main service instance"
held_instance "$MAIN_SOCK" "$MAIN_UNITS" /usr/local/bin/wrendns "the main service"

# REQ: OPS-903 (T43.2 AC 2, 4, 9 and 10; ADR-1124 point 1) — with the job marker there, the job
# socket runs wrendns.prev, with the same capabilities and sandbox; it answers a job verb
# no_job when the journal's job has ended, and closes root with no answer. The recovery timer is
# stopped meanwhile: its run would remove a marker that no open job backs.
echo "== ops_903: the job socket runs wrendns.prev while the job marker is there"
T432_TIMER=1
systemctl stop wrendns-update-recover.timer
for _ in $(seq 1 100); do
  case "$(systemctl is-active "$RECOVER" 2>/dev/null || true)" in
    active | activating | deactivating) sleep 0.1 ;;
    *) break ;;
  esac
done
grep -q '"state": "committed"' "$JOURNAL" || fail "the journal's job is not ended before the job socket's case: $(cat "$JOURNAL")"
T432_MARKER=1
: > "$SWAPPED"
chmod 0600 "$SWAPPED"
held_instance "$JOB_SOCK" "$JOB_UNITS" /usr/local/bin/wrendns.prev "the job service"
out="$(uh_node ask "$JOB_SOCK" "$NO_JOB_LINE")" || true
grep -qF '"code":"no_job"' <<<"$out" || ufail "$JOB_UNITS" "wrendns.prev did not answer no_job with no open job: $out"
t0="$(date +%s)"
out="$(uh_root ask "$JOB_SOCK" "$NO_JOB_LINE")" || true
[ "$out" = CLOSED ] || ufail "$JOB_UNITS" "root was answered on the job socket: $out"
journal_wait "$t0" "$JOB_UNITS" "a connection from another user was closed" 1 \
  || ufail "$JOB_UNITS" "wrendns.prev did not log the closed connection from root"
# The marker is removed before the timer starts again (t432_restore's order).
t432_restore
systemctl is-active --quiet wrendns-update-recover.timer || fail "the recovery timer did not start again"

# REQ: OPS-903 (T43.2 AC 3) — 100 connections at once on each socket, then 2,000 in 10 s on each
# (both at the same time), from the node user: every one answered or closed, no job started,
# and afterwards both sockets still listen and a valid request is served.
echo "== ops_903: 100 connections at once, then 2,000 in 10 s, on each socket"
jsha="$(sha256sum "$JOURNAL" | cut -d' ' -f1)"
for s in "$MAIN_SOCK" "$JOB_SOCK"; do
  out="$(uh_node burst "$s" 100 "$STATUS_LINE")" || fail "the burst on $s failed: $out"
  echo "ops_903: 100 at once on $s: $out"
  grep -q ' refused=0 timeout=0$' <<<"$out" || ufail 'wrendns-update*' "100 at once on $s were not all answered or closed: $out"
done
# What systemd has taken from a socket's queue so far: accepted plus refused at MaxConnections.
# (NRefused is empty on a systemd without it; then only the accepted ones are counted.)
socket_taken() { # unit
  local a r
  a="$(systemctl show -p NAccepted --value "$1")"
  r="$(systemctl show -p NRefused --value "$1")"
  echo $(( ${a:-0} + ${r:-0} ))
}
taken_main="$(socket_taken wrendns-update.socket)"
taken_job="$(socket_taken wrendns-update-job.socket)"
uh_node pace "$MAIN_SOCK" 2000 10 "$STATUS_LINE" > "$WORK/pace-main" &
pace_main=$!
uh_node pace "$JOB_SOCK" 2000 10 "$STATUS_LINE" > "$WORK/pace-job" &
pace_job=$!
wait "$pace_main" || fail "the 2,000 connections to the main socket failed"
wait "$pace_job" || fail "the 2,000 connections to the job socket failed"
echo "ops_903: 2,000 in 10 s on $MAIN_SOCK: $(cat "$WORK/pace-main")"
echo "ops_903: 2,000 in 10 s on $JOB_SOCK: $(cat "$WORK/pace-job")"
# systemd takes the queued connections at its own pace, after the clients are done: wait (at
# most 90 s) until it has taken all 2,000 from each socket, or a socket stopped, or (with no
# NRefused) its count stopped moving for 3 s.
same=0
last=""
for _ in $(seq 1 450); do
  m="$(socket_taken wrendns-update.socket)"
  j="$(socket_taken wrendns-update-job.socket)"
  if [ $(( m - taken_main )) -ge 2000 ] && [ $(( j - taken_job )) -ge 2000 ]; then break; fi
  systemctl is-active --quiet wrendns-update.socket || break
  systemctl is-active --quiet wrendns-update-job.socket || break
  if [ "$m $j" = "$last" ]; then same=$(( same + 1 )); else same=0; last="$m $j"; fi
  [ -z "$(systemctl show -p NRefused --value wrendns-update.socket)" ] && [ "$same" -ge 15 ] && break
  sleep 0.2
done
# The instances still serving finish within their 5 s read limit.
for _ in $(seq 1 150); do
  [ -z "$(systemctl list-units --no-legend --plain "$MAIN_UNITS" "$JOB_UNITS" 2>/dev/null)" ] && break
  sleep 0.1
done
for u in wrendns-update.socket wrendns-update-job.socket; do
  echo "ops_903: $u after the flood: $(systemctl show -p ActiveState -p Result -p NAccepted -p NConnections -p NRefused "$u" | tr '\n' ' ')"
done
for u in wrendns-update.socket wrendns-update-job.socket; do
  r="$(systemctl show -p Result --value "$u")"
  systemctl is-active --quiet "$u" \
    || ufail "$u" "$u stopped listening after 2,000 connections in 10 s (Result=$r)"
done
# REQ: OPS-903 (T43.2 AC 3; ADR-1125 point 26b) — the margin, not the runner's speed, keeps the
# sockets up: every connection a socket has taken since it started (accepted, or refused at
# MaxConnections, which count toward the trigger limit too) is at most half its burst, so no
# trigger-limit interval could have held the limit however fast systemd took them.
for u in wrendns-update.socket wrendns-update-job.socket; do
  burst="$(systemctl show -p TriggerLimitBurst --value "$u")"
  ivl="$(systemctl show -p TriggerLimitIntervalUSec --value "$u")"
  total="$(socket_taken "$u")"
  echo "ops_903: $u took $total connections since it started; trigger limit $burst in $ivl"
  { [ "$burst" = 6000 ] && [ "$ivl" = 1min ]; } || fail "$u runs with the trigger limit $burst in $ivl, not 6000 in 1min"
  [ $(( total * 2 )) -le "$burst" ] \
    || fail "$u took $total connections, more than half its trigger limit ($burst in $ivl): the flood case has no margin"
  # REQ: OPS-903, NFR-003 (ADR-1125 point 26f) — from systemd 255 the poll limit holds any 60 s
  # to 31 x 150 = 4,650 connections, under the burst, so a storm cannot stop the socket either.
  # An older systemd has no such property (empty): there a storm can, and the line says so.
  pb="$(systemctl show -p PollLimitBurst --value "$u")"
  pi="$(systemctl show -p PollLimitIntervalUSec --value "$u")"
  if [ -n "$pb" ]; then
    { [ "$pb" = 150 ] && [ "$pi" = 2s ]; } || fail "$u runs with the poll limit $pb in $pi, not 150 in 2s"
    [ $(( (60 / 2 + 1) * pb )) -lt "$burst" ] || fail "$u: the poll limit lets a storm reach the trigger limit"
    echo "ops_903: $u poll limit $pb in $pi: at most $(( (60 / 2 + 1) * pb )) connections in any 60 s"
  else
    echo "ops_903: $u: this systemd has no poll limit; a connection storm can stop the socket (ADR-1125 point 26f), and the restart timer starts it again a minute later (point 30)"
  fi
done
# Every one of the 2,000 connected (none refused by a full listen queue or a stopped socket).
for f in pace-main pace-job; do
  grep -q '^connected=2000 refused=0 ' "$WORK/$f" \
    || ufail 'wrendns-update*' "not all 2,000 connections were made ($f): $(cat "$WORK/$f")"
done
m=$(( $(socket_taken wrendns-update.socket) - taken_main ))
j=$(( $(socket_taken wrendns-update-job.socket) - taken_job ))
echo "ops_903: systemd took $m connections from the main socket and $j from the job socket"
if [ -n "$(systemctl show -p NRefused --value wrendns-update.socket)" ]; then
  { [ "$m" -ge 2000 ] && [ "$j" -ge 2000 ]; } || fail "systemd had not taken the 2,000 connections from each socket within 90 s ($m, $j)"
fi
[ "$(sha256sum "$JOURNAL" | cut -d' ' -f1)" = "$jsha" ] || fail "the flood changed the journal: $(cat "$JOURNAL")"
[ ! -e /usr/local/bin/.wrendns.new ] || fail "the flood staged a binary"
out="$(uh_node ask "$MAIN_SOCK" "$STATUS_LINE")" || true
grep -q '^ANSWER {.*"ok":true' <<<"$out" || ufail "$MAIN_UNITS" "no valid status after the flood: $out"
job_socket_skips "after the flood"
helper_installed "after the T43.2 cases"

# REQ: OPS-903, OPS-904 (owner decision 2026-12-01; ADR-1125 point 30) — a socket systemd stops
# for its trigger limit (a storm on a systemd before 255) comes back without an operator: the
# socket's OnFailure= starts wrendns-update-restart.timer, which runs `update-helper
# restart-sockets` 60 s later. Nothing of it has run while the sockets were healthy (every case
# above); a drop-in with TriggerLimitBurst=5, as the units fix's review did, trips the main socket
# on any systemd; `update-helper status` reports it (exit 6); it listens again within the cadence
# and serves the node user. A socket stopped by hand, and a tripped socket that is disabled, stay
# down. What these cases change is put back by t430_restore (in t432_restore), on a failure too.
RESTART_TIMER=wrendns-update-restart.timer
RESTART_SERVICE=wrendns-update-restart.service
echo "== ops_903: the restart units, and nothing of them run while the sockets are healthy"
for u in "$RESTART_TIMER" "$RESTART_SERVICE"; do
  [ -f "/etc/systemd/system/$u" ] || fail "$u is not installed"
  st="$(systemctl is-enabled "$u" 2>/dev/null || true)"
  [ "$st" = static ] || fail "$u is $st, not static (it must never be enabled)"
done
systemctl is-active --quiet "$RESTART_TIMER" && fail "the restart timer is active while both sockets are healthy"
[ "$(systemctl show -p ActiveEnterTimestampMonotonic --value "$RESTART_TIMER")" = 0 ] \
  || ufail "$RESTART_TIMER" "the restart timer was started while the sockets stayed healthy"
[ "$(systemctl show -p ExecMainStartTimestampMonotonic --value "$RESTART_SERVICE")" = 0 ] \
  || ufail "$RESTART_SERVICE" "the restart service ran while the sockets stayed healthy"
for s in wrendns-update.socket wrendns-update-job.socket; do
  [ "$(systemctl show -p OnFailure --value "$s")" = "$RESTART_TIMER" ] || fail "$s does not start $RESTART_TIMER on failure"
done
caps="$(systemctl show -p CapabilityBoundingSet --value "$RESTART_SERVICE")"
[ -z "$caps" ] || fail "$RESTART_SERVICE is configured with the capabilities '$caps', not none"
echo "::group::systemd-analyze security $RESTART_SERVICE"
systemd-analyze security --no-pager "$RESTART_SERVICE" || fail "systemd-analyze security $RESTART_SERVICE failed"
echo "::endgroup::"

echo "== ops_903: a socket stopped for its trigger limit comes back within the cadence"
T430_DROPIN=1
for f in $T430_DROPINS; do
  install -d -m 0755 "$(dirname "$f")"
  printf '[Socket]\nTriggerLimitIntervalSec=60s\nTriggerLimitBurst=5\n' > "$f"
done
systemctl daemon-reload
systemctl restart wrendns-update.socket wrendns-update-job.socket
[ "$(systemctl show -p TriggerLimitBurst --value wrendns-update.socket)" = 5 ] || fail "the drop-in's TriggerLimitBurst=5 did not take"
uh_node pace "$MAIN_SOCK" 20 1 x > /dev/null || true
for _ in $(seq 1 50); do
  [ "$(systemctl show -p Result --value wrendns-update.socket)" = trigger-limit-hit ] && break
  sleep 0.1
done
tripped="$(date +%s)"
echo "ops_903: after 20 connections with a burst of 5: $(systemctl show -p ActiveState -p Result -p NAccepted wrendns-update.socket | tr '\n' ' ')"
[ "$(systemctl show -p ActiveState --value wrendns-update.socket)" = failed ] || fail "20 connections did not trip a socket with TriggerLimitBurst=5"
[ "$(systemctl show -p Result --value wrendns-update.socket)" = trigger-limit-hit ] || fail "the socket failed, but not for its trigger limit"
systemctl is-active --quiet "$RESTART_TIMER" || ufail "$RESTART_TIMER" "the socket's failure did not start the restart timer"
[ -S "$MAIN_SOCK" ] || fail "the failed socket's file is gone: the node would read the helper absent, not unreachable"
out="$(uh_node ask "$MAIN_SOCK" "$STATUS_LINE" 2>&1)" || true
grep -q '^REFUSED' <<<"$out" || fail "the node user was not refused by the failed socket: $out"
rc=0
st="$(/usr/local/bin/wrendns update-helper status 2>&1)" || rc=$?
[ "$rc" -eq 6 ] || fail "update-helper status exited $rc with a failed socket, not 6: $st"
grep -qF "socket wrendns-update.socket: failed (failed, Result=trigger-limit-hit)" <<<"$st" \
  || fail "the status does not report the failed socket: $st"
grep -qF "$RESTART_TIMER restarts it within about a minute" <<<"$st" || fail "the status does not say the socket comes back: $st"
back=""
for _ in $(seq 1 100); do
  if systemctl is-active --quiet wrendns-update.socket; then back="$(date +%s)"; break; fi
  sleep 1
done
[ -n "$back" ] || ufail "$RESTART_SERVICE" "the tripped socket did not listen again within 100 s"
elapsed=$(( back - tripped ))
echo "ops_903 measurement: the tripped socket listened again ${elapsed} s after it failed"
# The timer's 60 s are counted on systemd's monotonic clock and this on the wall clock, which a
# virtual machine's host may step (in containers on one such host: 67 s by the wall clock for the
# whole case, and 58 s by the wall clock against 52 s of uptime for a bare socket): 45 to 90 s,
# so neither an immediate restart nor a missing one passes.
{ [ "$elapsed" -ge 45 ] && [ "$elapsed" -le 90 ]; } \
  || ufail "$RESTART_SERVICE" "the socket came back after ${elapsed} s, not within the 60 s cadence (45 to 90 s)"
journal_wait "$tripped" "$RESTART_SERVICE" "wrendns-update.socket: restarted after systemd stopped it for its trigger limit" 1 \
  || ufail "$RESTART_SERVICE" "the restart service did not log the restart"
[ "$(systemctl show -p Result --value "$RESTART_SERVICE")" = success ] || ufail "$RESTART_SERVICE" "the restart service did not succeed"
systemctl is-active --quiet "$RESTART_TIMER" && fail "the restart timer stayed active after its run"
systemctl is-active --quiet wrendns-update-job.socket || fail "the job socket, never tripped, is not listening"
out="$(uh_node ask "$MAIN_SOCK" "$STATUS_LINE")" || true
grep -q '^ANSWER {.*"ok":true' <<<"$out" || ufail "$MAIN_UNITS" "the node user is not served after the restart: $out"
/usr/local/bin/wrendns update-helper status >/dev/null || fail "update-helper status does not exit 0 after the restart"

# REQ: OPS-903 (ADR-1125 point 30i; the fix review's MEDIUM finding) — a socket that fails while
# the restart service runs is restarted by the next run. A timer stays active while its service
# runs, so such a failure started nothing and the socket stayed failed; the service now stops its
# timer first. A drop-in holds the service in its run (ExecStartPost=/bin/sleep 8) so the job
# socket can be tripped during it on any host.
echo "== ops_903: a socket that fails while the restart service runs starts the timer again"
install -d -m 0755 "$(dirname "$T430_SLOW")"
printf '[Service]\nExecStartPost=/bin/sleep 8\n' > "$T430_SLOW"
systemctl daemon-reload
uh_node pace "$MAIN_SOCK" 20 1 x > /dev/null || true
for _ in $(seq 1 50); do
  [ "$(systemctl show -p Result --value wrendns-update.socket)" = trigger-limit-hit ] && break
  sleep 0.1
done
[ "$(systemctl show -p ActiveState --value wrendns-update.socket)" = failed ] || fail "the third storm did not trip the main socket"
systemctl is-active --quiet "$RESTART_TIMER" || ufail "$RESTART_TIMER" "the main socket's failure did not start the restart timer"
up=""
for _ in $(seq 1 200); do
  if systemctl is-active --quiet wrendns-update.socket; then up=1; break; fi
  sleep 0.5
done
[ -n "$up" ] || ufail "$RESTART_SERVICE" "the tripped main socket did not listen again within 100 s"
[ "$(systemctl show -p ActiveState --value "$RESTART_SERVICE")" = activating ] \
  || ufail "$RESTART_SERVICE" "the restart service is not in its run after the restart: the case cannot trip a socket during it"
systemctl is-active --quiet "$RESTART_TIMER" && ufail "$RESTART_SERVICE" "the restart timer is still active while its service runs (point 30i)"
uh_node pace "$JOB_SOCK" 20 1 x > /dev/null || true
for _ in $(seq 1 50); do
  [ "$(systemctl show -p Result --value wrendns-update-job.socket)" = trigger-limit-hit ] && break
  sleep 0.1
done
tripped="$(date +%s)"
[ "$(systemctl show -p ActiveState --value wrendns-update-job.socket)" = failed ] || fail "20 connections did not trip the job socket"
[ "$(systemctl show -p ActiveState --value "$RESTART_SERVICE")" = activating ] \
  || fail "the job socket tripped after the restart service's run ended: the case did not test a failure during the run"
systemctl is-active --quiet "$RESTART_TIMER" \
  || ufail "$RESTART_TIMER" "a socket that failed while the restart service ran did not start the restart timer (point 30i)"
rm -f "$T430_SLOW"
systemctl daemon-reload
back=""
for _ in $(seq 1 100); do
  if systemctl is-active --quiet wrendns-update-job.socket; then back="$(date +%s)"; break; fi
  sleep 1
done
[ -n "$back" ] || ufail "$RESTART_SERVICE" "the job socket tripped during the run did not listen again within 100 s"
elapsed=$(( back - tripped ))
echo "ops_903 measurement: the job socket tripped during the restart service's run listened again ${elapsed} s after it failed"
{ [ "$elapsed" -ge 45 ] && [ "$elapsed" -le 90 ]; } \
  || ufail "$RESTART_SERVICE" "the job socket came back after ${elapsed} s, not within the 60 s cadence (45 to 90 s)"
systemctl is-active --quiet wrendns-update.socket || fail "the main socket is not listening after the second run"
/usr/local/bin/wrendns update-helper status >/dev/null || fail "update-helper status does not exit 0 after the second run"

# REQ: OPS-903 (ADR-1125 point 30j; the fix review's first LOW finding) — with root's marker set
# the restart service leaves a tripped socket failed: status promises no restart, and
# `update-helper enable` starts the restart timer, which brings the socket back about a minute
# later (not at once: systemd keeps the trigger limit's count across a restart, so a socket
# started inside the window that tripped it fails again on its next connection).
echo "== ops_903: a socket tripped while root's marker is set: status promises nothing, enable starts the restart timer"
/usr/local/bin/wrendns update-helper disable > /dev/null || fail "update-helper disable failed"
uh_node pace "$MAIN_SOCK" 20 1 x > /dev/null || true
for _ in $(seq 1 50); do
  [ "$(systemctl show -p Result --value wrendns-update.socket)" = trigger-limit-hit ] && break
  sleep 0.1
done
[ "$(systemctl show -p ActiveState --value wrendns-update.socket)" = failed ] || fail "the storm with root's marker set did not trip the main socket"
rc=0
st="$(/usr/local/bin/wrendns update-helper status 2>&1)" || rc=$?
[ "$rc" -eq 6 ] || fail "update-helper status exited $rc with a failed socket and root's marker set, not 6: $st"
grep -qF "not restarted by itself while root's marker is set" <<<"$st" || fail "the status does not say root's marker keeps the socket down: $st"
grep -qF "restarts it within about a minute" <<<"$st" && fail "the status promises a restart with root's marker set: $st"
# The restart service's run while the marker is set (the timer would run it the same way).
systemctl stop "$RESTART_TIMER"
t0="$(date +%s)"
systemctl start "$RESTART_SERVICE" || ufail "$RESTART_SERVICE" "the restart service failed with root's marker set"
journal_wait "$t0" "$RESTART_SERVICE" "root turned updates from the web UI off" 2 \
  || ufail "$RESTART_SERVICE" "the restart service did not leave both sockets for root's marker"
[ "$(systemctl show -p ActiveState --value wrendns-update.socket)" = failed ] || fail "a socket tripped with root's marker set was restarted"
systemctl is-active --quiet "$RESTART_TIMER" && fail "the restart timer is active after its run with root's marker set"
out="$(/usr/local/bin/wrendns update-helper enable 2>&1)" || fail "update-helper enable failed: $out"
enabled="$(date +%s)"
grep -qF "wrendns-update.socket: systemd stopped it after too many connections; $RESTART_TIMER restarts it within about a minute." <<<"$out" \
  || fail "update-helper enable did not say the tripped socket comes back: $out"
systemctl is-active --quiet "$RESTART_TIMER" || ufail "$RESTART_TIMER" "update-helper enable did not start the restart timer"
rc=0
st="$(/usr/local/bin/wrendns update-helper status 2>&1)" || rc=$?
[ "$rc" -eq 6 ] || fail "update-helper status exited $rc after update-helper enable with the socket still failed, not 6: $st"
grep -qF "$RESTART_TIMER restarts it within about a minute" <<<"$st" || fail "the status does not promise the restart after update-helper enable: $st"
back=""
for _ in $(seq 1 100); do
  if systemctl is-active --quiet wrendns-update.socket; then back="$(date +%s)"; break; fi
  sleep 1
done
[ -n "$back" ] || ufail "$RESTART_SERVICE" "the socket tripped with root's marker set did not listen again within 100 s of update-helper enable"
elapsed=$(( back - enabled ))
echo "ops_903 measurement: the socket tripped with root's marker set listened again ${elapsed} s after update-helper enable"
{ [ "$elapsed" -ge 45 ] && [ "$elapsed" -le 90 ]; } \
  || ufail "$RESTART_SERVICE" "the socket came back ${elapsed} s after update-helper enable, not within the 60 s cadence (45 to 90 s)"
out="$(uh_node ask "$MAIN_SOCK" "$STATUS_LINE")" || true
grep -q '^ANSWER {.*"ok":true' <<<"$out" || ufail "$MAIN_UNITS" "the node user is not served after update-helper enable: $out"
/usr/local/bin/wrendns update-helper status >/dev/null || fail "update-helper status does not exit 0 after update-helper enable"

echo "== ops_903: a socket stopped by hand, or tripped and disabled, is not restarted"
systemctl stop wrendns-update-job.socket
[ "$(systemctl show -p Result --value wrendns-update-job.socket)" = success ] || fail "a stop by hand left a Result other than success"
uh_node pace "$MAIN_SOCK" 20 1 x > /dev/null || true
for _ in $(seq 1 50); do
  [ "$(systemctl show -p Result --value wrendns-update.socket)" = trigger-limit-hit ] && break
  sleep 0.1
done
[ "$(systemctl show -p Result --value wrendns-update.socket)" = trigger-limit-hit ] || fail "the second storm did not trip the main socket"
systemctl disable wrendns-update.socket
# The restarter run by hand now (the timer would run it 60 s later, the same way).
systemctl stop "$RESTART_TIMER"
t0="$(date +%s)"
systemctl start "$RESTART_SERVICE" || ufail "$RESTART_SERVICE" "the restart service failed with nothing to restart"
journal_wait "$t0" "$RESTART_SERVICE" "left as it is" 2 || ufail "$RESTART_SERVICE" "the restart service did not log both sockets as left"
[ "$(systemctl show -p ActiveState --value wrendns-update.socket)" = failed ] || fail "a tripped socket that was disabled was restarted"
[ "$(systemctl show -p ActiveState --value wrendns-update-job.socket)" = inactive ] || fail "a socket stopped by hand was restarted"
rc=0
st="$(/usr/local/bin/wrendns update-helper status 2>&1)" || rc=$?
[ "$rc" -eq 6 ] || fail "update-helper status exited $rc with both sockets down, not 6: $st"
grep -qF "socket wrendns-update-job.socket: inactive (dead, Result=success)" <<<"$st" || fail "the status does not report the stopped socket: $st"
grep -qF "not enabled (disabled), so it is not restarted by itself" <<<"$st" || fail "the status does not say the disabled socket stays down: $st"
t430_restore
helper_installed "after the restart cases"
/usr/local/bin/wrendns update-helper status >/dev/null || fail "update-helper status does not exit 0 once the sockets are back"
rm -rf "$UHC_DIR"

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
