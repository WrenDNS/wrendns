#!/bin/sh
# WrenDNS native installer (REQ: OPS-004, spec/08 §4, ADR-038).
#
#   curl -fsSLO https://raw.githubusercontent.com/nbacheller/wrendns/main/deploy/systemd/install.sh
#   less install.sh                 # read it first
#   sudo sh install.sh              # latest release;  --edge for builds from main
#
# Downloads the static binary for this machine, verifies the release signature (minisign)
# and the binary's SHA-256, creates the `wrendns` system user, installs a hardened systemd
# unit and a starter config (an existing config is never overwritten), and starts the
# service. Re-running it upgrades the binary (or use `wrendns self-update`). It also installs
# the root update helper behind the web UI's Update button (`wrendns update-helper install`:
# its socket and timer units and the system user `wrendns-upd`), on every install and re-run.
#
# In a terminal, a new install first asks: the recommended settings (press Enter), or a walk
# through the options (builds, upstreams, blocklists, the listen address, systemd-resolved, the
# first admin, the query log), each with its default (Enter or `skip` keeps it).
#
# Options:
#   --edge                   follow builds from main instead of tagged releases
#   --yes                    ask nothing: the recommended settings
#   --interactive            ask even without a terminal, reading answers from stdin
#   --config-only FILE       ask, write the config to FILE, and stop (no root needed)
#   --disable-resolved-stub  turn off systemd-resolved's stub listener on 127.0.0.53:53
#                            (needed when it holds port 53; asked interactively otherwise)
#   --no-start               install but don't enable or start the service
#   --no-update-helper       don't install the update helper (the web UI's Update button then
#                            shows the root command instead)
#   --with-cmdb              also install the CMDB companion (wrendns-cmdb, from the same signed
#                            release) and its systemd unit, wrendns-cmdb.service, running as the
#                            system user wrendns-cmdb on 127.0.0.1:8090 (settings in
#                            /etc/wrendns-cmdb/wrendns-cmdb.env). Opt-in; a re-run upgrades an
#                            installed companion with the node, and --uninstall removes it too
#   --uninstall              stop and remove the service, its unit, the binary, the update
#                            helper (its units, its user, wrendns.prev); offers to
#                            restore systemd-resolved if the install changed it, and keeps
#                            /etc/wrendns and /var/lib/wrendns unless you say otherwise
#   --purge                  with --uninstall: also delete the config, the data, and the user
#   --keep-resolver          with --uninstall: leave systemd-resolved as the install set it
# Environment (mirrors and tests): WRENDNS_RELEASE_URL (base URL of the release files),
# WRENDNS_RELEASE_PUBKEY (minisign public key), WRENDNS_PREFIX (default /usr/local).
set -eu

REPO_RAW="https://raw.githubusercontent.com/nbacheller/wrendns/main"
# Run from a checkout (or the tests), the unit and starter config come from next to this script.
HERE="$(cd "$(dirname "$0")" && pwd)"
PUBKEY_DEFAULT="RWRXU7+PSlC/THqf7tUqrCWT0rNnxIU3Z+bxy85CoSNkTzYQzOa+qMln"
PUBKEY="${WRENDNS_RELEASE_PUBKEY:-$PUBKEY_DEFAULT}"
PREFIX="${WRENDNS_PREFIX:-/usr/local}"
CHANNEL=stable
DISABLE_STUB=ask
START=yes
INTERACTIVE=auto
CONFIG_ONLY=
UNINSTALL=no
PURGE=ask
RESTORE_RESOLVER=ask
UPDATE_HELPER=yes
WITH_CMDB=no

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --edge) CHANNEL=edge ;;
    --disable-resolved-stub) DISABLE_STUB=yes ;;
    --no-start) START=no ;;
    --no-update-helper) UPDATE_HELPER=no ;;
    --with-cmdb) WITH_CMDB=yes ;;
    --yes|-y) INTERACTIVE=no ;;
    --interactive) INTERACTIVE=yes ;;
    --config-only) shift; [ $# -gt 0 ] || die "--config-only needs a file"; CONFIG_ONLY=$1 ;;
    --uninstall) UNINSTALL=yes ;;
    --purge) PURGE=yes ;;
    --keep-resolver) RESTORE_RESOLVER=no ;;
    -h|--help) sed -n '2,/^set -eu$/{/^#/p;}' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

if [ -z "$CONFIG_ONLY" ]; then
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo sh install.sh)"
  [ "$(uname -s)" = Linux ] || die "Linux only"
  command -v systemctl >/dev/null || die "systemd is required (or use the container image)"
fi

# REQ: OPS-904 (T43.3; ADR-1124 point 6, design 4.6) — the update helper's lock. When the
# installed binary has the helper, an update job from the web UI that is still open stops the
# install before it changes any file (the message is self-update's), and the binary is replaced
# through `update-helper install-binary`, under the lock, as self-update does.
JOB_OPEN_MSG="an update from the UI is in probation: run 'sudo wrendns update-helper status', then 'sudo wrendns self-update --close-probation' to keep it or '--rollback' to go back"
HELPER_UNITS="wrendns-update.socket wrendns-update-job.socket wrendns-update-recover.timer"
HELPER_FILES="wrendns-update.socket wrendns-update@.service wrendns-update-job.socket wrendns-update-job@.service wrendns-update-recover.service wrendns-update-recover.timer wrendns-update-restart.service wrendns-update-restart.timer"
INSTALLED="$PREFIX/bin/wrendns"
HAS_HELPER=no
if [ -z "$CONFIG_ONLY" ] && [ -x "$INSTALLED" ] \
   && "$INSTALLED" update-helper install-binary --help >/dev/null 2>&1; then
  HAS_HELPER=yes
fi
# REQ: OPS-904 (ADR-1125 point 17c) — `update-helper status` exits 5 for a job a process that
# stopped left open: nothing runs it, and root's `--close-probation` settles it first.
STALE_MSG="an update job was left open by a process that stopped: run 'sudo wrendns self-update --close-probation', which settles it first and then says what is left, then run this again"
# Stops when a job is open (`update-helper status` exits 3, or 5 for one a stopped process
# left). Without `lenient`, a status that cannot be read stops too. While another update
# action holds the helper's lock (exit 4: a download from the web UI, a self-update) it waits
# and asks again, up to BUSY_WAIT seconds of real time (ADR-1125 points 16d and 17f: each ask
# itself waits up to 10 s for the lock, so the pauses alone are not the time waited).
BUSY_WAIT=900
stop_if_job_open() { # [lenient]
  [ "$HAS_HELPER" = yes ] || return 0
  started="$(date +%s)"
  told=no
  while :; do
    rc=0
    out="$("$INSTALLED" update-helper status 2>&1)" || rc=$?
    [ "$rc" -eq 4 ] || break
    if [ $(($(date +%s) - started)) -ge "$BUSY_WAIT" ]; then
      printf '%s\n' "$out" >&2
      die "another update action has held the update helper's lock for $((BUSY_WAIT / 60)) minutes: nothing was changed; run this again once it ends (sudo $INSTALLED update-helper status)"
    fi
    [ "$told" = yes ] || say "Another update action is running (a download from the web UI can take up to 10 minutes): waiting for it"
    told=yes
    sleep 5
  done
  # REQ: OPS-903, OPS-904 (ADR-1125 point 30) — exit 6: a helper socket is stopped or failed and
  # no job is open; the install goes on, and its `update-helper install` starts the sockets.
  case "$rc" in
    0 | 6) ;;
    3) printf '%s\n' "$out" >&2; die "$JOB_OPEN_MSG" ;;
    5) printf '%s\n' "$out" >&2; die "$STALE_MSG" ;;
    *)
      [ "${1:-}" = lenient ] && return 0
      printf '%s\n' "$out" >&2
      die "the update helper's state cannot be read ($INSTALLED update-helper status): nothing was changed"
      ;;
  esac
}

# Questions only for a new install, and only in a terminal (or with --interactive).
ASK=no
if [ -n "$CONFIG_ONLY" ] || { [ ! -f /etc/wrendns/wrendns.toml ] && [ ! -f /etc/telltale/telltale.toml ]; }; then # rebrand:keep
  case "$INTERACTIVE" in
    yes) ASK=yes ;;
    auto) if [ -t 0 ]; then ASK=yes; fi ;;
  esac
fi

# REQ: OPS-001, DOC-001 (T7.6) — the guided setup. In a terminal, a new install asks first:
# the recommended settings (Enter) or a walk through the options, each with its default shown
# (Enter or `skip` keeps it). Piped or automated installs (no terminal), --yes, and re-runs
# over an existing config ask nothing and behave as before. --interactive asks even without a
# terminal, reading the answers from stdin (for automation and tests).

# One answer: REPLY is the reply, or the default for Enter, `skip`, or the end of input.
ask() { # prompt default
  printf '%s [%s]: ' "$1" "$2"
  if ! IFS= read -r REPLY; then REPLY=; echo; fi
  REPLY="$(printf '%s' "$REPLY" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  case "$REPLY" in ''|skip|s|S) REPLY="$2" ;; esac
}

# A number from 1 to max (or 0 when zero is allowed); asks again on anything else, then gives up
# on the default after three tries (so piped answers can't loop).
choose() { # prompt default max [allow-zero]
  _tries=0
  while :; do
    ask "$1" "$2"
    case "$REPLY" in
      *[!0-9]*|'') ;;
      *) if [ "$REPLY" -le "$3" ] && { [ "$REPLY" -ge 1 ] || [ "${4:-}" = zero ]; }; then return; fi ;;
    esac
    _tries=$((_tries + 1))
    if [ "$_tries" -ge 3 ]; then REPLY="$2"; return; fi
    if [ "${4:-}" = zero ]; then echo "  Please type a number from 0 to $3."; else echo "  Please type a number from 1 to $3."; fi
  done
}

yes_no() { # prompt default(y/n) → 0 for yes
  ask "$1 (y/n)" "$2"
  case "$REPLY" in y|Y|yes|Yes|YES) return 0 ;; *) return 1 ;; esac
}

# The drop-in the install writes when it turns systemd-resolved's stub listener off; it also
# records what /etc/resolv.conf was, for --uninstall.
RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/wrendns.conf
RESOLV_BACKUP=/etc/resolv.conf.wrendns-backup

# REQ: OPS-004 (T9.21) — puts systemd-resolved back as it was before the install: its stub
# listener on, and /etc/resolv.conf pointing where it did (the recorded link, the backed-up
# file, or, for installs from before the record, the usual stub link).
restore_resolver() {
  was="$(sed -n 's/^# resolv.conf was: //p' "$RESOLVED_DROPIN" 2>/dev/null | head -n 1)"
  rm -f "$RESOLVED_DROPIN"
  if [ "$was" = file ] && [ -f "$RESOLV_BACKUP" ]; then
    mv -f "$RESOLV_BACKUP" /etc/resolv.conf
  elif [ -n "$was" ] && [ "$was" != file ]; then
    ln -sf "$was" /etc/resolv.conf
  elif [ -e /run/systemd/resolve/stub-resolv.conf ]; then
    ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
  fi
  systemctl restart systemd-resolved 2>/dev/null || true
  say "Restored systemd-resolved: this machine resolves through it again ($(readlink /etc/resolv.conf 2>/dev/null || echo /etc/resolv.conf))"
}

# REQ: OPS-004 (T9.21) — `--uninstall`: the reverse of an install. Asks (in a terminal) whether
# to restore systemd-resolved (if the install changed it) and whether to delete the config and
# data; without a terminal (or with --yes), restores the resolver and keeps the config and data.
uninstall() {
  [ "$(id -u)" -eq 0 ] || die "run as root (sudo sh install.sh --uninstall)"
  # REQ: OPS-904 (T43.3) — not while an update job from the web UI is open (as `update-helper
  # remove`); a state that cannot be read does not stop an uninstall.
  stop_if_job_open lenient
  asking=no
  case "$INTERACTIVE" in
    yes) asking=yes ;;
    auto) if [ -t 0 ]; then asking=yes; fi ;;
  esac
  if [ -f "$RESOLVED_DROPIN" ] && [ "$RESTORE_RESOLVER" = ask ]; then
    RESTORE_RESOLVER=yes
    if [ "$asking" = yes ]; then
      echo "The install turned off systemd-resolved's stub listener so WrenDNS could use port 53,"
      echo "and pointed this machine's own lookups at WrenDNS. Without WrenDNS, they'd go nowhere."
      yes_no "Restore systemd-resolved as this machine's resolver?" y || RESTORE_RESOLVER=no
    fi
  fi
  if [ "$PURGE" = ask ]; then
    PURGE=no
    if [ "$asking" = yes ] && { [ -d /etc/wrendns ] || [ -d /var/lib/wrendns ]; }; then
      yes_no "Also delete the configuration and data (/etc/wrendns, /var/lib/wrendns: users, query log, lists)?" n \
        && PURGE=yes
    fi
  fi

  # REQ: DSC-918 (T31.11c) - the CMDB companion, when --with-cmdb installed it: its service, unit
  # and binary; with --purge also its settings, its data and its user.
  if [ -f /etc/systemd/system/wrendns-cmdb.service ] || [ -x "$PREFIX/bin/wrendns-cmdb" ]; then
    say "Stopping and removing the CMDB companion (wrendns-cmdb)"
    systemctl disable --now wrendns-cmdb >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/wrendns-cmdb.service "$PREFIX/bin/wrendns-cmdb" "$PREFIX/bin/wrendns-cmdb.new"
    systemctl daemon-reload
    systemctl reset-failed wrendns-cmdb >/dev/null 2>&1 || true
    if [ "$PURGE" = yes ]; then
      rm -rf /etc/wrendns-cmdb /var/lib/wrendns-cmdb
      userdel wrendns-cmdb >/dev/null 2>&1 || true
      groupdel wrendns-cmdb >/dev/null 2>&1 || true
      say "Deleted /etc/wrendns-cmdb, /var/lib/wrendns-cmdb, and the wrendns-cmdb user"
    else
      say "Kept /etc/wrendns-cmdb and /var/lib/wrendns-cmdb (--purge deletes them)"
    fi
  fi

  if systemctl list-unit-files wrendns.service >/dev/null 2>&1; then
    say "Stopping and removing the wrendns service"
    systemctl disable --now wrendns >/dev/null 2>&1 || true
  fi
  # REQ: OPS-904 (T43.3; design 7.1; ADR-1125 point 16g) — the update helper: with the service
  # stopped (so the node can ask for nothing more), the sockets and the timer off, and every
  # helper instance still running stopped (`disable --now` on the sockets does not stop them),
  # its units go through the binary while it has the command (a job still open stops the
  # uninstall here: `busy`), then by name; then its user, its state, and the two kept binaries.
  # REQ: OPS-903 (ADR-1125 point 30) — the restart timer (never enabled) is stopped first, so no
  # socket that fails meanwhile is started again behind the uninstall.
  systemctl stop wrendns-update-restart.timer >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  systemctl disable --now $HELPER_UNITS >/dev/null 2>&1 || true
  systemctl stop 'wrendns-update@*.service' 'wrendns-update-job@*.service' wrendns-update-recover.service wrendns-update-restart.service >/dev/null 2>&1 || true
  if [ "$HAS_HELPER" = yes ]; then
    rc=0
    out="$("$INSTALLED" update-helper remove 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
      case "$out" in
        *"error: busy:"*)
          printf '%s\n' "$out" >&2
          die "an update job is open, so the update helper was not removed and the uninstall stopped here (the service is stopped): end the job with 'sudo $INSTALLED self-update --close-probation' or '--rollback', then run the uninstall again"
          ;;
        # A state the helper cannot read does not trap an uninstall: the units go by name below.
        *) printf '%s\n' "$out" >&2 ;;
      esac
    fi
  fi
  for f in $HELPER_FILES; do rm -f "/etc/systemd/system/$f"; done
  UPD_USER_LEFT=no
  if id wrendns-upd >/dev/null 2>&1; then
    userdel wrendns-upd >/dev/null 2>&1 || deluser wrendns-upd >/dev/null 2>&1 || UPD_USER_LEFT=yes
  fi
  groupdel wrendns-upd >/dev/null 2>&1 || delgroup wrendns-upd >/dev/null 2>&1 || true
  rm -rf /var/lib/wrendns-update
  rm -f /etc/systemd/system/wrendns.service
  rm -rf /etc/systemd/system/wrendns.service.d
  systemctl daemon-reload
  systemctl reset-failed wrendns >/dev/null 2>&1 || true
  systemctl reset-failed 'wrendns-update*' >/dev/null 2>&1 || true
  rm -f "$PREFIX/bin/wrendns" "$PREFIX/bin/wrendns.prev" "$PREFIX/bin/wrendns.old" \
    "$PREFIX/bin/wrendns.new" "$PREFIX/bin/.wrendns.new" "$PREFIX/bin/.wrendns.prev.tmp" \
    "$PREFIX/bin/.wrendns.restore.tmp"
  if [ "$UPD_USER_LEFT" = yes ]; then
    say "Removed $PREFIX/bin/wrendns and the update helper"
    say "warning: the user wrendns-upd could not be removed (a process of it may still run): remove it with: sudo userdel wrendns-upd"
  else
    say "Removed $PREFIX/bin/wrendns, the update helper and its user"
  fi

  if [ -f "$RESOLVED_DROPIN" ]; then
    if [ "$RESTORE_RESOLVER" = yes ]; then
      restore_resolver
    else
      say "Left systemd-resolved as the install set it: $RESOLVED_DROPIN still points lookups at 127.0.0.1"
    fi
  fi

  if [ "$PURGE" = yes ]; then
    rm -rf /etc/wrendns /var/lib/wrendns
    userdel wrendns >/dev/null 2>&1 || true
    groupdel wrendns >/dev/null 2>&1 || true
    say "Deleted /etc/wrendns, /var/lib/wrendns, and the wrendns user"
  else
    say "Kept /etc/wrendns and /var/lib/wrendns (a later install picks them up; --purge deletes them)"
  fi
  say "WrenDNS is uninstalled. Point your router's DNS setting back at your previous server if it used this machine."
}

if [ "$UNINSTALL" = yes ]; then
  uninstall
  exit 0
fi
[ -n "$CONFIG_ONLY" ] || stop_if_job_open

# Defaults: what a plain `sudo sh install.sh` has always installed.
UPSTREAMS=1
LISTS=1
LISTEN_IP=
STUB_ANSWER=yes
ADMIN=token
ADMIN_USER=admin
ADMIN_PASS=
RETENTION=7
PRIVACY=0
CUSTOM_URL=
CUSTOM_SNI=

upstream_label() {
  case "$1" in
    1) echo "Cloudflare and Quad9, encrypted (DNS over TLS), whichever is faster" ;;
    2) echo "Cloudflare, encrypted" ;;
    3) echo "Quad9, encrypted (also blocks known malware domains)" ;;
    4) echo "Google, encrypted" ;;
    5) echo "AdGuard, encrypted (also blocks ads)" ;;
    6) echo "Cloudflare and Quad9, plain DNS (for networks that block port 853)" ;;
    7) echo "your own: $CUSTOM_URL" ;;
  esac
}

list_label() {
  case "$1" in
    1) echo "HaGeZi Pro: ads, trackers, and more; the balanced choice" ;;
    2) echo "HaGeZi Light: fewer names, the safest picks" ;;
    3) echo "HaGeZi Pro++: stricter, may need an occasional allow" ;;
    4) echo "HaGeZi Threat Intelligence: malware, phishing, scams" ;;
    5) echo "Steven Black's unified hosts: ads and malware" ;;
    6) echo "OISD small: ads, low false positives" ;;
  esac
}

privacy_label() {
  case "$1" in
    0) echo "everything: which device asked for what" ;;
    1) echo "queries without the names asked for" ;;
    2) echo "queries without names or devices" ;;
    3) echo "counts only" ;;
  esac
}

guided() {
  echo
  echo "Press Enter (or type skip) to keep the value in [brackets]."
  echo
  echo "1. Builds"
  echo "   1) Releases (tested, tagged versions)"
  echo "   2) Edge (every build from main: newest features, less tested)"
  if [ "$CHANNEL" = edge ]; then _d=2; else _d=1; fi
  choose "   Which" "$_d" 2
  if [ "$REPLY" = 2 ]; then CHANNEL=edge; else CHANNEL=stable; fi

  echo
  echo "2. Where answers come from (upstream DNS servers)"
  for i in 1 2 3 4 5 6; do echo "   $i) $(upstream_label "$i")"; done
  echo "   7) Your own server (an address like 192.168.1.1, tls://..., or https://...)"
  choose "   Which" "$UPSTREAMS" 7
  UPSTREAMS=$REPLY
  if [ "$UPSTREAMS" = 7 ]; then
    ask "   Address" "udp://192.168.1.1"
    CUSTOM_URL=$REPLY
    case "$CUSTOM_URL" in *://*) ;; *) CUSTOM_URL="udp://$CUSTOM_URL" ;; esac
    case "$CUSTOM_URL" in
      tls://[0-9]*|quic://[0-9]*)
        ask "   Name on its TLS certificate (e.g. dns.example.com)" "none"
        [ "$REPLY" = none ] || CUSTOM_SNI=$REPLY ;;
    esac
  fi

  echo
  echo "3. Starting blocklists (more can be added later on the Lists page)"
  for i in 1 2 3 4 5 6; do echo "   $i) $(list_label "$i")"; done
  echo "   0) None for now"
  _ok=no
  _tries=0
  while [ "$_ok" = no ]; do
    ask "   Which (one or more, e.g. 1 4)" "$LISTS"
    _ok=yes
    for n in $(printf '%s' "$REPLY" | tr ',' ' '); do
      case "$n" in [0-6]) ;; *) _ok=no ;; esac
    done
    _tries=$((_tries + 1))
    if [ "$_ok" = no ] && [ "$_tries" -ge 3 ]; then REPLY=$LISTS; _ok=yes; fi
    if [ "$_ok" = no ]; then echo "  Please type numbers from 0 to 6."; fi
  done
  LISTS=$(printf '%s' "$REPLY" | tr ',' ' ' | tr -s ' ')
  case " $LISTS " in *" 0 "*) LISTS=0 ;; esac

  echo
  echo "4. Where DNS listens"
  echo "   1) Every address of this machine, port 53"
  echo "   2) One address only"
  choose "   Which" 1 2
  if [ "$REPLY" = 2 ]; then
    _ip="$(hostname -I 2>/dev/null | cut -d' ' -f1)"
    ask "   Address" "${_ip:-127.0.0.1}"
    LISTEN_IP=$REPLY
  fi

  echo
  echo "5. systemd-resolved (Ubuntu, Debian, and others run it on 127.0.0.53:53)"
  if yes_no "   If it holds port 53, turn its stub listener off so WrenDNS can use it?" y; then
    STUB_ANSWER=yes
  else
    STUB_ANSWER=no
  fi

  echo
  echo "6. The first admin"
  echo "   1) Later: open the web UI and use a one-time setup token"
  echo "   2) Now: choose a username and password"
  choose "   Which" 1 2
  if [ "$REPLY" = 2 ]; then
    ADMIN=create
    ask "   Username" "admin"
    ADMIN_USER=$REPLY
    while :; do
      printf '   Password (at least 10 characters): '
      if [ -t 0 ]; then stty -echo 2>/dev/null || true; fi
      IFS= read -r ADMIN_PASS || ADMIN_PASS=
      printf '\n   Again: '
      IFS= read -r _again || _again=
      if [ -t 0 ]; then stty echo 2>/dev/null || true; fi
      echo
      if [ "${#ADMIN_PASS}" -lt 10 ]; then echo "   Too short."
      elif [ "$ADMIN_PASS" != "$_again" ]; then echo "   They don't match."
      else break; fi
      if [ ! -t 0 ]; then echo "   Falling back to a setup token."; ADMIN=token; break; fi
    done
  fi

  echo
  echo "7. The query log"
  _tries=0
  while :; do
    ask "   Keep it for how many days" "$RETENTION"
    case "$REPLY" in *[!0-9]*|'') ;; *) [ "$REPLY" -ge 1 ] && [ "$REPLY" -le 400 ] && break ;; esac
    _tries=$((_tries + 1))
    if [ "$_tries" -ge 3 ]; then REPLY=$RETENTION; break; fi
    echo "  Please type a number of days from 1 to 400."
  done
  RETENTION=$REPLY
  echo "   What it records:"
  for i in 0 1 2 3; do echo "   $i) $(privacy_label "$i")"; done
  choose "   Which" "$PRIVACY" 3 zero
  PRIVACY=$REPLY
}

summary() {
  echo
  echo "Summary:"
  echo "  Builds:      $([ "$CHANNEL" = edge ] && echo edge || echo releases)"
  echo "  Upstreams:   $(upstream_label "$UPSTREAMS")"
  if [ "$LISTS" = 0 ]; then echo "  Blocklists:  none for now"
  else for n in $LISTS; do echo "  Blocklist:   $(list_label "$n")"; done; fi
  echo "  DNS listens: ${LISTEN_IP:-every address}, port 53"
  echo "  resolved:    $([ "$STUB_ANSWER" = yes ] && echo "turn its stub listener off if it holds port 53" || echo "leave it as is")"
  echo "  First admin: $([ "$ADMIN" = create ] && echo "$ADMIN_USER (created now)" || echo "a setup token for the web UI")"
  echo "  Query log:   $RETENTION days; $(privacy_label "$PRIVACY")"
}

# The answers as a starter wrendns.toml.
write_config() { # file
  {
    echo "# WrenDNS config written by install.sh (guided setup). Every key is optional: see"
    echo "# docs/configuration.md. Check edits with: wrendns config check /etc/wrendns/wrendns.toml"
    echo "# Upstreams, lists, and groups can also be changed in the web UI (http://<this machine>:8053/)."
    echo "config_version = 1"
    if [ -n "$LISTEN_IP" ]; then
      for p in udp tcp; do
        printf '\n[[listen]]\nproto = "%s"\naddr = "%s"\n' "$p" "$(case "$LISTEN_IP" in *:*) printf '[%s]:53' "$LISTEN_IP" ;; *) printf '%s:53' "$LISTEN_IP" ;; esac)"
      done
    fi
    echo
    echo "# Where answers come from: $(upstream_label "$UPSTREAMS")."
    up() { # name url [tls name]
      printf '[[upstream]]\nname = "%s"\nurl = "%s"\n' "$1" "$2"
      if [ -n "${3:-}" ]; then printf 'tls_server_name = "%s"\n' "$3"; fi
      echo
    }
    case "$UPSTREAMS" in
      1) up cloudflare "tls://1.1.1.1:853" cloudflare-dns.com; up quad9 "tls://9.9.9.9:853" dns.quad9.net; M='"cloudflare", "quad9"' ;;
      2) up cloudflare "tls://1.1.1.1:853" cloudflare-dns.com; up cloudflare-2 "tls://1.0.0.1:853" cloudflare-dns.com; M='"cloudflare", "cloudflare-2"' ;;
      3) up quad9 "tls://9.9.9.9:853" dns.quad9.net; up quad9-2 "tls://149.112.112.112:853" dns.quad9.net; M='"quad9", "quad9-2"' ;;
      4) up google "tls://8.8.8.8:853" dns.google; up google-2 "tls://8.8.4.4:853" dns.google; M='"google", "google-2"' ;;
      5) up adguard "tls://94.140.14.14:853" dns.adguard-dns.com; up adguard-2 "tls://94.140.15.15:853" dns.adguard-dns.com; M='"adguard", "adguard-2"' ;;
      6) up cloudflare "udp://1.1.1.1"; up quad9 "udp://9.9.9.9"; M='"cloudflare", "quad9"' ;;
      7) up mine "$CUSTOM_URL" "$CUSTOM_SNI"; M='"mine"' ;;
    esac
    case "$M" in *,*) S=fastest ;; *) S=failover ;; esac
    printf '[[upstream_group]]\nname = "default"\nmembers = [%s]\nstrategy = "%s"\n' "$M" "$S"
    HG="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock"
    if [ "$LISTS" != 0 ]; then
      for n in $LISTS; do
        echo
        echo "# $(list_label "$n")."
        case "$n" in
          1) printf '[[list]]\nname = "hagezi-pro"\nurl = "%s/pro.txt"\n' "$HG" ;;
          2) printf '[[list]]\nname = "hagezi-light"\nurl = "%s/light.txt"\n' "$HG" ;;
          3) printf '[[list]]\nname = "hagezi-pro-plus"\nurl = "%s/pro.plus.txt"\n' "$HG" ;;
          4) printf '[[list]]\nname = "hagezi-tif"\nurl = "%s/tif.txt"\n' "$HG" ;;
          5) printf '[[list]]\nname = "stevenblack"\nurl = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"\n' ;;
          6) printf '[[list]]\nname = "oisd-small"\nurl = "https://small.oisd.nl/"\n' ;;
        esac
      done
    fi
    echo
    echo "# The query log: kept $RETENTION days; it records $(privacy_label "$PRIVACY")."
    printf '[telemetry.qlog]\nretention_days = %s\n' "$RETENTION"
    if [ "$PRIVACY" != 0 ]; then printf 'privacy_level = %s\n' "$PRIVACY"; fi
  } > "$1"
}

GUIDED=no
if [ "$ASK" = yes ]; then
  echo "Welcome to WrenDNS."
  echo "  1) Install with the recommended settings (encrypted upstreams, a balanced blocklist)"
  echo "  2) Walk me through the options"
  choose "Which" 1 2
  if [ "$REPLY" = 2 ]; then
    GUIDED=yes
    guided
    summary
    if ! yes_no "Install with these settings?" y; then
      echo "Nothing was installed."
      exit 0
    fi
  fi
  DISABLE_STUB=$STUB_ANSWER
fi
if [ -n "$CONFIG_ONLY" ]; then
  if [ "$GUIDED" = yes ]; then write_config "$CONFIG_ONLY"
  else cp "$HERE/../compose/wrendns.toml" "$CONFIG_ONLY"; fi
  echo "Wrote $CONFIG_ONLY"
  exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) ASSET=wrendns-x86_64-linux ;;
  aarch64|arm64) ASSET=wrendns-aarch64-linux ;;
  armv7l|armv8l) ASSET=wrendns-armv7-linux ;;
  armv6l) die "ARMv6 (Pi Zero W / Pi 1) isn't supported; a Pi Zero 2 W, 3, 4, or 5 is" ;;
  *) die "no release binary for $(uname -m)" ;;
esac
# REQ: DSC-918 (T31.11c) - the CMDB companion's asset for this machine (wrendns-cmdb-<arch>-linux).
# An installed companion is upgraded with the node on a re-run, without the flag.
CMDB_ASSET="wrendns-cmdb-${ASSET#wrendns-}"
if [ "$WITH_CMDB" = no ] && [ -x "$PREFIX/bin/wrendns-cmdb" ]; then
  WITH_CMDB=auto
fi

if [ -n "${WRENDNS_RELEASE_URL:-}" ]; then
  BASE="$WRENDNS_RELEASE_URL"
elif [ "$CHANNEL" = edge ]; then
  BASE="https://github.com/nbacheller/wrendns/releases/download/edge"
else
  BASE="https://github.com/nbacheller/wrendns/releases/latest/download"
fi

fetch() { # url dest
  if command -v curl >/dev/null; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null; then wget -q -O "$2" "$1"
  else die "curl or wget is required"; fi
}

if ! command -v minisign >/dev/null; then
  say "Installing minisign (verifies the release signature)"
  if command -v apt-get >/dev/null; then apt-get install -y -qq minisign >/dev/null
  elif command -v dnf >/dev/null; then dnf install -y -q minisign
  elif command -v apk >/dev/null; then apk add -q minisign
  elif command -v pacman >/dev/null; then pacman -S --noconfirm --needed minisign >/dev/null
  fi
  command -v minisign >/dev/null || die "minisign is required to verify the download; install it and re-run"
fi

TMP="$(mktemp -d)"
trap 'rm -r "$TMP"' EXIT

say "Downloading $ASSET ($CHANNEL) from $BASE"
fetch "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || {
  [ "$CHANNEL" = stable ] && [ -z "${WRENDNS_RELEASE_URL:-}" ] \
    && die "no stable release found (there may not be one yet): try --edge"
  die "cannot download $BASE/SHA256SUMS"
}
fetch "$BASE/SHA256SUMS.minisig" "$TMP/SHA256SUMS.minisig"
minisign -Vq -P "$PUBKEY" -m "$TMP/SHA256SUMS" -x "$TMP/SHA256SUMS.minisig" \
  || die "the release signature doesn't verify: not installing"
fetch "$BASE/$ASSET" "$TMP/$ASSET"
want="$(awk -v a="$ASSET" '$2 == a || $2 == "*" a { print $1 }' "$TMP/SHA256SUMS")"
[ -n "$want" ] || die "SHA256SUMS has no entry for $ASSET"
got="$(sha256sum "$TMP/$ASSET" | cut -d' ' -f1)"
[ "$want" = "$got" ] || die "checksum mismatch for $ASSET: not installing"
chmod 755 "$TMP/$ASSET"
"$TMP/$ASSET" --version >/dev/null || die "the downloaded binary doesn't run on this machine"
say "Verified $("$TMP/$ASSET" --version) (signature and SHA-256)"
# REQ: DSC-918 (T31.11c, #367) - the companion comes from the same signed SHA256SUMS, checked
# before downloading: --with-cmdb stops with nothing changed if the release lacks it; an auto
# re-run for an already-installed companion warns and leaves the installed binary untouched.
if [ "$WITH_CMDB" = yes ] || [ "$WITH_CMDB" = auto ]; then
  want="$(awk -v a="$CMDB_ASSET" '$2 == a || $2 == "*" a { print $1 }' "$TMP/SHA256SUMS")"
  if [ -z "$want" ]; then
    if [ "$WITH_CMDB" = auto ]; then
      say "warning: this release has no $CMDB_ASSET: keeping the installed CMDB companion"
      WITH_CMDB=no
    else
      die "SHA256SUMS has no entry for $CMDB_ASSET (this release may have no CMDB companion): nothing was installed"
    fi
  else
    fetch "$BASE/$CMDB_ASSET" "$TMP/$CMDB_ASSET" \
      || die "cannot download $BASE/$CMDB_ASSET (this release may have no CMDB companion): nothing was installed"
    got="$(sha256sum "$TMP/$CMDB_ASSET" | cut -d' ' -f1)"
    [ "$want" = "$got" ] || die "checksum mismatch for $CMDB_ASSET: not installing"
    chmod 755 "$TMP/$CMDB_ASSET"
    "$TMP/$CMDB_ASSET" --version >/dev/null || die "the downloaded companion doesn't run on this machine"
    say "Verified $("$TMP/$CMDB_ASSET" --version) (signature and SHA-256)"
    WITH_CMDB=yes
  fi
fi

install -d -m 0755 "$PREFIX/bin"
if [ "$HAS_HELPER" = yes ]; then
  # REQ: OPS-904, OPS-004 (T43.3; design 4.6) — under the helper's lock: a `cli` journal entry,
  # wrendns.prev kept, no job marker left; refused (and nothing changed) while a job is open.
  "$INSTALLED" update-helper install-binary "$TMP/$ASSET" \
    || die "the binary was not replaced ($INSTALLED update-helper install-binary): see the error above"
else
  install -m 0755 "$TMP/$ASSET" "$PREFIX/bin/wrendns.new"
  mv -f "$PREFIX/bin/wrendns.new" "$PREFIX/bin/wrendns"   # atomic swap
fi

# ADR-1028 (T33.2): an install made before the rename is moved to the new names first: paths,
# unit, user, and the old command as a link. Running it again changes nothing.
MIGRATE="$HERE/migrate-from-telltale.sh" # rebrand:keep
if [ ! -f "$MIGRATE" ]; then
  MIGRATE="$TMP/migrate.sh"
  fetch "$REPO_RAW/deploy/systemd/migrate-from-telltale.sh" "$MIGRATE" 2>/dev/null || MIGRATE= # rebrand:keep
fi
MIGRATED=no
if [ -n "$MIGRATE" ] && sh "$MIGRATE" --detect; then
  say "Migrating the TelltaleDNS install to WrenDNS" # rebrand:keep
  sh "$MIGRATE"
  MIGRATED=yes
fi

if ! id wrendns >/dev/null 2>&1; then
  say "Creating the wrendns system user"
  useradd --system --home-dir /var/lib/wrendns --no-create-home --shell /usr/sbin/nologin wrendns 2>/dev/null \
    || adduser --system --home /var/lib/wrendns --no-create-home --shell /usr/sbin/nologin --group wrendns
fi
getent group wrendns >/dev/null || groupadd --system wrendns

install -d -m 0750 -o root -g wrendns /etc/wrendns
if [ ! -f /etc/wrendns/wrendns.toml ]; then
  say "Writing a starter config to /etc/wrendns/wrendns.toml"
  if [ "$GUIDED" = yes ]; then write_config "$TMP/wrendns.toml"
  elif [ -f "$HERE/../compose/wrendns.toml" ]; then cp "$HERE/../compose/wrendns.toml" "$TMP/wrendns.toml"
  else fetch "$REPO_RAW/deploy/compose/wrendns.toml" "$TMP/wrendns.toml"; fi
  install -m 0640 -o root -g wrendns "$TMP/wrendns.toml" /etc/wrendns/wrendns.toml
fi
"$PREFIX/bin/wrendns" config check /etc/wrendns/wrendns.toml >/dev/null \
  || die "/etc/wrendns/wrendns.toml has errors (wrendns config check /etc/wrendns/wrendns.toml)"

# REQ: OPS-014, OPS-004 (T23.14, ADR-903 §3) — pre-create the node's secrets key owned by
# wrendns (mode 0600) on a fresh install only. Never overwrite an existing key, and never
# mint a key when state.db already exists (a missing key with stored rows must lock the store).
install -d -m 0750 -o wrendns -g wrendns /var/lib/wrendns
if [ ! -e /var/lib/wrendns/secrets.key ] && [ ! -e /var/lib/wrendns/state.db ]; then
  _raw_key="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\n=' | tr '+/' '-_')"
  if [ "${#_raw_key}" -eq 43 ]; then
    _tmp_key=/var/lib/wrendns/secrets.key.tmp
    rm -f "$_tmp_key"
    ( umask 077; printf 'ttsk1:%s\n' "$_raw_key" > "$_tmp_key" )
    chown wrendns:wrendns "$_tmp_key"
    chmod 0600 "$_tmp_key"
    mv -f "$_tmp_key" /var/lib/wrendns/secrets.key
  fi
  _raw_key=
fi

UNIT=/etc/systemd/system/wrendns.service
if [ -f "$HERE/wrendns.service" ]; then cp "$HERE/wrendns.service" "$TMP/wrendns.service"
else fetch "$REPO_RAW/deploy/systemd/wrendns.service" "$TMP/wrendns.service"; fi
if [ "$MIGRATED" = yes ] && [ -f "$UNIT" ]; then
  # The unit the migration carried over from the old one holds the operator's edits: keep it.
  say "Keeping $UNIT, carried over from the old unit"
else
  sed "s#/usr/local/bin/wrendns#$PREFIX/bin/wrendns#" "$TMP/wrendns.service" > "$UNIT"
fi
# The first admin, when chosen in the guided setup: its Argon2id hash goes to the service for
# its first start only (a root-only drop-in, removed once the service is up).
DROPIN=/etc/systemd/system/wrendns.service.d/10-first-admin.conf
if [ "$ADMIN" = create ]; then
  hash="$(printf '%s\n' "$ADMIN_PASS" | "$PREFIX/bin/wrendns" auth hash-password)" \
    || die "couldn't hash the admin password"
  install -d -m 0755 "$(dirname "$DROPIN")"
  ( umask 077; printf '[Service]\nEnvironment="WRENDNS_BOOTSTRAP_ADMIN_USER=%s"\nEnvironment="WRENDNS_BOOTSTRAP_ADMIN_PASSWORD_HASH=%s"\n' \
      "$ADMIN_USER" "$hash" > "$DROPIN" )
  ADMIN_PASS=
fi

# REQ: DSC-918 (T31.11c; ADR-1118 point 9) - the CMDB companion (--with-cmdb, or already
# installed): its binary, its own system user, its settings file (never overwritten), and its
# unit. Once paired it pulls with its own token from the pairing bundle; the node token file
# (/etc/wrendns-cmdb/node-token, mode 0400, owned by wrendns-cmdb) is for an unpaired companion.
CMDB_ENV=/etc/wrendns-cmdb/wrendns-cmdb.env
if [ "$WITH_CMDB" = yes ]; then
  install -m 0755 "$TMP/$CMDB_ASSET" "$PREFIX/bin/wrendns-cmdb.new"
  mv -f "$PREFIX/bin/wrendns-cmdb.new" "$PREFIX/bin/wrendns-cmdb"
  if ! id wrendns-cmdb >/dev/null 2>&1; then
    say "Creating the wrendns-cmdb system user"
    useradd --system --home-dir /var/lib/wrendns-cmdb --no-create-home --shell /usr/sbin/nologin wrendns-cmdb 2>/dev/null \
      || adduser --system --home /var/lib/wrendns-cmdb --no-create-home --shell /usr/sbin/nologin --group wrendns-cmdb
  fi
  getent group wrendns-cmdb >/dev/null || groupadd --system wrendns-cmdb
  install -d -m 0750 -o root -g wrendns-cmdb /etc/wrendns-cmdb
  if [ ! -f "$CMDB_ENV" ]; then
    say "Writing the CMDB companion's settings to $CMDB_ENV"
    printf '%s\n' \
      '# The CMDB companion'"'"'s settings (install.sh --with-cmdb). After a change: sudo systemctl restart wrendns-cmdb' \
      '# Its listener. For its own https:// address (contract v1: the sign-in answers only over HTTPS),' \
      '# listen on the network (e.g. 0.0.0.0:8490) and name the certificate and key below; or keep' \
      '# loopback behind a TLS proxy and set WRENDNS_CMDB_BEHIND_TLS_PROXY=1 with the proxy address.' \
      'WRENDNS_CMDB_LISTEN=127.0.0.1:8090' \
      '# The served certificate (PEM chain, leaf first) and its key, both or neither; readable by' \
      '# wrendns-cmdb (key mode 0440, group wrendns-cmdb). Re-read within 30 s of a change (renewals).' \
      '#WRENDNS_CMDB_TLS_CERT=/etc/wrendns-cmdb/tls/fullchain.pem' \
      '#WRENDNS_CMDB_TLS_KEY=/etc/wrendns-cmdb/tls/privkey.pem' \
      '# Or plain HTTP behind a TLS proxy: X-Forwarded-Proto: https is believed only from these addresses.' \
      '#WRENDNS_CMDB_BEHIND_TLS_PROXY=1' \
      '#WRENDNS_CMDB_TRUSTED_PROXIES=127.0.0.1' \
      '# The node it pulls from. Leave it unset: a paired companion pulls from the paired node'"'"'s' \
      '# addresses. Set it only for an unpaired companion (with the token file below); an address the' \
      '# pairing does not list never gets the paired token.' \
      '#WRENDNS_CMDB_NODE_URL=https://node-a.example.test:8443' \
      '# Only for an unpaired companion (a paired one uses its own token from the pairing): a WrenDNS agent token with cmdb:observe and ops:cmdb_export, in a file of mode 0400 owned by wrendns-cmdb.' \
      'WRENDNS_CMDB_NODE_TOKEN_FILE=/etc/wrendns-cmdb/node-token' > "$TMP/wrendns-cmdb.env"
    install -m 0640 -o root -g wrendns-cmdb "$TMP/wrendns-cmdb.env" "$CMDB_ENV"
  fi
  if [ -f "$HERE/wrendns-cmdb.service" ]; then cp "$HERE/wrendns-cmdb.service" "$TMP/wrendns-cmdb.service"
  else fetch "$REPO_RAW/deploy/systemd/wrendns-cmdb.service" "$TMP/wrendns-cmdb.service"; fi
  sed "s#/usr/local/bin/wrendns-cmdb#$PREFIX/bin/wrendns-cmdb#" "$TMP/wrendns-cmdb.service" > /etc/systemd/system/wrendns-cmdb.service
fi
systemctl daemon-reload

# REQ: OPS-904 (T43.3; ADR-1124 point 9, design 7.1) — the update helper, on every install and
# re-run (`--no-update-helper` leaves it out). A refusal is reported and does not stop the
# install: the node runs without the Update button until it is fixed.
if [ "$UPDATE_HELPER" = yes ]; then
  if "$PREFIX/bin/wrendns" update-helper install --help >/dev/null 2>&1; then
    say "Installing the update helper (the web UI's Update button)"
    if ! "$PREFIX/bin/wrendns" update-helper install; then
      say "warning: the update helper was not installed (see above): fix the cause, then run sudo $PREFIX/bin/wrendns update-helper install"
    fi
  else
    say "This release has no update helper: the web UI shows the update command instead"
  fi
fi

# systemd-resolved's stub listener holds 127.0.0.53:53, which blocks binding 0.0.0.0:53.
if systemctl is-active --quiet systemd-resolved 2>/dev/null \
   && ! grep -qs '^DNSStubListener=no' /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/*.conf; then
  if [ "$DISABLE_STUB" = ask ] && [ -t 0 ]; then
    printf 'systemd-resolved is listening on 127.0.0.53:53. Turn its stub listener off so WrenDNS can use port 53? [Y/n] '
    read -r answer
    case "$answer" in n|N|no) DISABLE_STUB=no ;; *) DISABLE_STUB=yes ;; esac
  fi
  if [ "$DISABLE_STUB" = yes ]; then
    say "Turning off systemd-resolved's stub listener (this machine now resolves through WrenDNS)"
    install -d /etc/systemd/resolved.conf.d
    # REQ: OPS-004 (T9.21) — what /etc/resolv.conf was, so --uninstall can put it back.
    if [ -L /etc/resolv.conf ]; then was="$(readlink /etc/resolv.conf)"
    elif [ -f /etc/resolv.conf ]; then cp -p /etc/resolv.conf "$RESOLV_BACKUP"; was=file
    else was=; fi
    printf '# Written by WrenDNS install.sh; install.sh --uninstall removes it.\n# resolv.conf was: %s\n[Resolve]\nDNSStubListener=no\nDNS=127.0.0.1\n' \
      "$was" > "$RESOLVED_DROPIN"
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
    systemctl restart systemd-resolved
    # REQ: OPS-004 - the stub's sockets can close a moment after the restart returns: wait for
    # port 53 to be free (up to 10 s), and name what still holds it (CI 2026-11-20: "Address
    # already in use" with the stub turned off).
    if command -v ss >/dev/null 2>&1; then
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -z "$(ss -Hlnu 'sport = :53' 2>/dev/null)" ] && break
        sleep 1
      done
      if [ -n "$(ss -Hlnu 'sport = :53' 2>/dev/null)" ]; then
        say "Port 53 is still in use after turning the stub listener off:"
        ss -Hlnup 'sport = :53' 2>/dev/null || true
      fi
    fi
  else
    say "Leaving systemd-resolved as is: if port 53 is busy, set [[listen]] to this machine's LAN address"
  fi
fi

if [ "$START" = yes ]; then
  systemctl enable --now wrendns >/dev/null 2>&1 || true
  systemctl restart wrendns
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    "$PREFIX/bin/wrendns" health >/dev/null 2>&1 && break
    sleep 1
  done
  if [ -f "$DROPIN" ]; then rm -f "$DROPIN"; systemctl daemon-reload; fi
  if "$PREFIX/bin/wrendns" health >/dev/null 2>&1; then
    say "WrenDNS is running"
  else
    systemctl --no-pager status wrendns | tail -n 15 || true
    die "the service didn't become ready (journalctl -u wrendns)"
  fi
  ip="$(hostname -I 2>/dev/null | cut -d' ' -f1)"
  if [ "$ADMIN" = create ]; then first="sign in as $ADMIN_USER"
  else first="sudo -u wrendns $PREFIX/bin/wrendns auth setup-token -c /etc/wrendns/wrendns.toml"; fi
  # REQ: OPS-904 (design 7.1 and 7.2: a node without the helper shows the root command, not the
  # Update button) — the Update button is offered only when the helper's socket is enabled
  # (installed now or by an earlier run); with --no-update-helper, a refused helper install, or a
  # release without the helper, the command is the way to update.
  if systemctl is-enabled --quiet wrendns-update.socket 2>/dev/null; then
    updates="the Update button in the web UI, or sudo wrendns self-update --restart"
  else
    updates="sudo wrendns self-update --restart (no update helper on this machine, so the web UI
               shows this command; sudo $PREFIX/bin/wrendns update-helper install adds its Update button)"
  fi
  _ui_scheme=http
  if grep -qE '^[[:space:]]*tls[[:space:]]*=' /etc/wrendns/wrendns.toml 2>/dev/null; then
    _ui_scheme=https
  fi
  cat <<EOF

  Web UI:      ${_ui_scheme}://${ip:-<this machine>}:8053/
  First admin: $first
  Test:        dig @${ip:-127.0.0.1} example.com
  Updates:     $updates
               (--channel edge for builds from main)
  Then point your router's DHCP DNS setting at ${ip:-this machine}.
EOF
fi

# REQ: DSC-918 (T31.11c) - start the companion after the node (it pulls from it), and say what is
# left: pairing and the token.
if [ "$WITH_CMDB" = yes ] && [ "$START" = yes ]; then
  systemctl enable --now wrendns-cmdb >/dev/null 2>&1 || true
  systemctl restart wrendns-cmdb
  cmdb_listen="$(sed -n 's/^WRENDNS_CMDB_LISTEN=//p' "$CMDB_ENV" | tail -n 1)"
  # With its own TLS the probe asks https:// and accepts only the configured certificate.
  cmdb_cert="$(sed -n 's/^WRENDNS_CMDB_TLS_CERT=//p' "$CMDB_ENV" | tail -n 1)"
  set -- --listen "${cmdb_listen:-127.0.0.1:8090}"
  if [ -n "$cmdb_cert" ]; then set -- "$@" --tls-cert "$cmdb_cert"; fi
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    "$PREFIX/bin/wrendns-cmdb" health "$@" >/dev/null 2>&1 && break
    sleep 1
  done
  if "$PREFIX/bin/wrendns-cmdb" health "$@" >/dev/null 2>&1; then
    say "The CMDB companion is running on ${cmdb_listen:-127.0.0.1:8090}"
  else
    systemctl --no-pager status wrendns-cmdb | tail -n 15 || true
    die "the CMDB companion didn't become ready (journalctl -u wrendns-cmdb)"
  fi
  cat <<EOF

  CMDB companion: register it in WrenDNS (Settings, Companions), save the pairing bundle, then
                  sudo -u wrendns-cmdb env WRENDNS_CMDB_DATA_DIR=/var/lib/wrendns-cmdb \\
                    $PREFIX/bin/wrendns-cmdb pair --bundle FILE
                  then: sudo systemctl restart wrendns-cmdb
                  (nothing else: it pulls with its own token from the pairing)
EOF
fi
