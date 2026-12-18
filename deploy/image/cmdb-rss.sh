#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: DSC-918 (T31.11c; ADR-1118 point 9) - the CMDB companion's memory gates, on the shipped
# binary: `deploy/image/cmdb-rss.sh path/to/wrendns-cmdb`.
#   idle     `serve` on an empty store, 3 s after it answers: VmRSS <= 24 MiB
#   loaded   `serve` on a store that holds the 2,000-device fixture (written here as a CSV and
#            taken in with `wrendns-cmdb import`), after its start-up upkeep and 200 requests:
#            the peak (VmHWM) <= 96 MiB
# The import's own peak is printed too (not gated: it is a one-off command). Linux only (reads
# /proc). Exits 1 when a gate fails. IDLE_MIB and LOADED_MIB override the gates.
set -euo pipefail

BIN="$(realpath "${1:?usage: cmdb-rss.sh path/to/wrendns-cmdb}")"
IDLE_MIB="${IDLE_MIB:-24}"
LOADED_MIB="${LOADED_MIB:-96}"
DEVICES="${DEVICES:-2000}"
PORT="${PORT:-18190}"
WORK="$(mktemp -d)"
PID=""
cleanup() {
  if [ -n "$PID" ]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

kib() { awk -v k="$2" '$1 == k":" { print $2 }' "/proc/$1/status"; }

serve() { # data-dir
  WRENDNS_CMDB_DATA_DIR="$1" WRENDNS_CMDB_LISTEN="127.0.0.1:$PORT" "$BIN" serve >"$WORK/serve.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 100); do
    if "$BIN" health --url "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then return 0; fi
    kill -0 "$PID" 2>/dev/null || break
    sleep 0.1
  done
  cat "$WORK/serve.log"
  echo "FAIL: the companion did not start"
  exit 1
}

stop() {
  kill "$PID"
  wait "$PID" 2>/dev/null || true
  PID=""
}

fail=0
gate() { # label kib limit-mib
  local mib
  mib="$(awk -v k="$2" 'BEGIN { printf "%.1f", k / 1024 }')"
  if [ "$2" -le $(($3 * 1024)) ]; then
    echo "ok   $1: $mib MiB (gate $3 MiB)"
  else
    echo "FAIL $1: $mib MiB (gate $3 MiB)"
    fail=1
  fi
}

# Idle.
mkdir -p "$WORK/idle"
serve "$WORK/idle"
sleep 3
gate "idle RSS" "$(kib "$PID" VmRSS)" "$IDLE_MIB"
stop

# The 2,000-device fixture: one record each, with a MAC address, a serial and a model.
mkdir -p "$WORK/loaded"
{
  echo "id,name,mac,serial,manufacturer,model"
  for i in $(seq 1 "$DEVICES"); do
    printf 'dev-%05d,device-%05d,02:00:00:%02x:%02x:%02x,SN%08d,Example,Model %d\n' \
      "$i" "$i" $(((i >> 16) & 255)) $(((i >> 8) & 255)) $((i & 255)) "$i" $((i % 17))
  done
} >"$WORK/fixture.csv"
# The import's peak, from the kernel's accounting of the finished child (no GNU time needed).
peak="$(WRENDNS_CMDB_DATA_DIR="$WORK/loaded" python3 - "$BIN" "$WORK/fixture.csv" "$WORK/import.log" <<'PY'
import resource, subprocess, sys
binary, csv, log = sys.argv[1:4]
with open(log, "w") as out:
    subprocess.run([binary, "import", "--file", csv, "--format", "csv", "--source", "external_fixture",
                    "--map", "name:name,mac:mac,serial:serial,manufacturer:manufacturer,model:model"],
                   stdout=out, stderr=subprocess.STDOUT, check=True)
print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
PY
)" || { cat "$WORK/import.log"; echo "FAIL: the import"; exit 1; }
echo "     import of $DEVICES devices: $(head -n 1 "$WORK/import.log"); peak $(awk -v k="$peak" 'BEGIN { printf "%.1f", k / 1024 }') MiB (not gated)"
grep -q "stored $DEVICES new" "$WORK/import.log" || { cat "$WORK/import.log"; echo "FAIL: the fixture was not stored whole"; exit 1; }
serve "$WORK/loaded"
for _ in $(seq 1 100); do
  "$BIN" health --url "http://127.0.0.1:$PORT/healthz" >/dev/null
  "$BIN" health --url "http://127.0.0.1:$PORT/.well-known/wrendns-companion/v1/health" >/dev/null
done
sleep 2
gate "loaded peak RSS ($DEVICES devices)" "$(kib "$PID" VmHWM)" "$LOADED_MIB"
echo "     loaded RSS now: $(awk -v k="$(kib "$PID" VmRSS)" 'BEGIN { printf "%.1f", k / 1024 }') MiB"
stop
exit "$fail"
