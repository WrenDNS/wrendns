#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: CLU-903 (T51.3 stage 4, AC6) — power-cut proof on a filesystem that drops unsynced writes
# (Linux device-mapper `dm-flakey` on a loop device, ext4):
#   1. Mounts an ext4 filesystem over `dm-flakey` (up mode) and starts WrenDNS with DHCP serving on
#      an isolated veth pair (192.0.2.10 <-> 192.0.2.20, inside its own network namespace so host
#      ports/LAN are never touched).
#   2. Drives a multi-client DHCP DORA flood, recording every (MAC, IP) that received a real
#      DHCPACK on the wire.
#   3. Mid-flood: flips `dm-flakey` to `drop_writes` (discarding all unsynced page-cache writes)
#      and immediately kills WrenDNS with SIGKILL.
#   4. Unmounts, restores `dm-flakey`, remounts, restarts WrenDNS, switches serving back on, and
#      drives new clients: verifies ZERO pre-crash ACKed IPv4 addresses are handed to a new MAC.
#
# Usage: sudo WRENDNS_BIN=target/bench-fast/wrendns bash deploy/dhcp/powercut.sh
set -euo pipefail

BIN="${WRENDNS_BIN:-target/bench-fast/wrendns}"
[ -x "$BIN" ] || { echo "FAIL: WRENDNS_BIN ($BIN) not found or not executable" >&2; exit 1; }
BIN=$(readlink -f "$BIN")

NS=wrendns-dhcp-pc
NS_CLI=wrendns-dhcp-pc-cli
DM_NAME=wrendns-dhcp-flakey
WORK=$(mktemp -d /tmp/wrendns-dhcp-pc.XXXXXX)
MNT="$WORK/mnt"
IMG="$WORK/disk.img"
LOOP=
WREN_PID=
ADMIN_PASSWORD=$(python3 -c "import secrets; print('Admin-' + secrets.token_urlsafe(18))")

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ -n "$WREN_PID" ]; then
    sudo kill -9 "$WREN_PID" >/dev/null 2>&1 || true
    wait "$WREN_PID" >/dev/null 2>&1 || true
  fi
  sudo umount -lf "$MNT" >/dev/null 2>&1 || true
  sudo dmsetup remove --force "$DM_NAME" >/dev/null 2>&1 || true
  if [ -n "$LOOP" ]; then
    sudo losetup -d "$LOOP" >/dev/null 2>&1 || true
  fi
  sudo ip netns delete "$NS" >/dev/null 2>&1 || true
  sudo ip netns delete "$NS_CLI" >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ] && [ -f "$WORK/wrendns.log" ]; then
    echo "--- wrendns powercut log (last 60 lines)"
    tail -n 60 "$WORK/wrendns.log" || true
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $1"; }
pass() { echo "ok${1:+ ($1)}"; }
bad() { echo "FAIL: $*" >&2; exit 1; }

step "Create loop device and dm-flakey ext4 filesystem"
mkdir -p "$MNT"
truncate -s 64M "$IMG"
LOOP=$(sudo losetup --find --show "$IMG")
SECTORS=$(sudo blockdev --getsz "$LOOP")
sudo dmsetup create "$DM_NAME" --table "0 $SECTORS flakey $LOOP 0 180 0"
sudo mkfs.ext4 -q "/dev/mapper/$DM_NAME"
sudo mount "/dev/mapper/$DM_NAME" "$MNT"
sudo mkdir -p "$MNT/data"
sudo chmod 0777 "$MNT/data"
pass "$LOOP -> /dev/mapper/$DM_NAME"

step "Create isolated network namespaces with veth pair named eth0 (192.0.2.10 <-> 192.0.2.20)"
sudo ip netns delete "$NS" >/dev/null 2>&1 || true
sudo ip netns delete "$NS_CLI" >/dev/null 2>&1 || true
sudo ip netns add "$NS"
sudo ip netns add "$NS_CLI"
sudo ip netns exec "$NS" ip link set lo up
sudo ip netns exec "$NS_CLI" ip link set lo up
# Named eth0 inside each namespace (WrenDNS skips veth* container/overlay names).
sudo ip link add eth0 netns "$NS" type veth peer name eth0 netns "$NS_CLI"
sudo ip netns exec "$NS" ip addr add 192.0.2.10/24 dev eth0
sudo ip netns exec "$NS_CLI" ip addr add 192.0.2.20/24 dev eth0
sudo ip netns exec "$NS" ip link set eth0 up
sudo ip netns exec "$NS_CLI" ip link set eth0 up
sudo ip netns exec "$NS" ip route add 255.255.255.255/32 dev eth0
sudo ip netns exec "$NS_CLI" ip route add 255.255.255.255/32 dev eth0
pass

cat >"$WORK/wrendns.toml" <<EOF
config_version = 1

[node]
name = "node-a"
data_dir = "$MNT/data"

[access]
allowed_networks = ["127.0.0.0/8", "192.0.2.0/24", "::1/128"]

[[listen]]
addr = "127.0.0.1:5353"
proto = "udp"

[api]
listen = "127.0.0.1:8053"

[telemetry.metrics]
listen = "127.0.0.1:9153"

[[upstream]]
name = "local-stub"
url = "udp://127.0.0.1:5354"

[[upstream_group]]
name = "default"
members = ["local-stub"]

[dhcp]
enabled = true

[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.220"
router = "192.0.2.1"
lease_time_secs = 600
mclt_secs = 300
listen_only_min_secs = 600
EOF

start_wrendns() {
  sudo ip netns exec "$NS" env WRENDNS_E2E_DHCP_LISTEN_MIN_SECS=1 RUST_LOG=info \
    "$BIN" run -c "$WORK/wrendns.toml" >>"$WORK/wrendns.log" 2>&1 &
  WREN_PID=$!
  local i
  for i in $(seq 1 40); do
    if sudo ip netns exec "$NS" curl -sf http://127.0.0.1:9153/readyz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  bad "wrendns did not become ready"
}

switch_serving_on() {
  local setup out cookie csrf prev pv_id phrase apply_code
  if [ -z "${PC_SETUP_DONE:-}" ]; then
    setup=$(sudo ip netns exec "$NS" "$BIN" auth setup-token -c "$WORK/wrendns.toml" | tr -d '\r' | sed -n 1p)
    sudo ip netns exec "$NS" curl -sf -H 'Content-Type: application/json' \
      -d "{\"setupToken\":\"$setup\",\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
      http://127.0.0.1:8053/api/v1/auth/setup >/dev/null
    PC_SETUP_DONE=1
  fi
  out=$(sudo ip netns exec "$NS" curl -si -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
    http://127.0.0.1:8053/api/v1/auth/login)
  cookie=$(sed -n 's/^[Ss]et-[Cc]ookie: \(wrendns_session=[^;]*\).*/\1/p' <<<"$out" | tr -d '\r' | head -n 1)
  csrf=$(sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p' <<<"$out" | head -n 1)
  sleep 2
  prev=$(sudo ip netns exec "$NS" curl -sf -X POST \
    -H "Cookie: $cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d '{"value":{"serve":true}}' http://127.0.0.1:8053/api/v1/guarded/dhcp-serve/preview)
  pv_id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["previewId"])' <<<"$prev")
  phrase=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["phrase"])' <<<"$prev")
  apply_code=$(sudo ip netns exec "$NS" curl -s -o /dev/null -w '%{http_code}' -X POST \
    -H "Cookie: $cookie" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
    -d "{\"previewId\":\"$pv_id\",\"confirm\":\"$phrase\",\"value\":{\"serve\":true}}" \
    http://127.0.0.1:8053/api/v1/guarded/dhcp-serve)
  [ "$apply_code" = 200 ] || bad "switch-on failed with HTTP $apply_code"
  sleep 0.5
}

wait_or_switch_serving_on() {
  local out cookie csrf i st
  out=$(sudo ip netns exec "$NS" curl -si -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
    http://127.0.0.1:8053/api/v1/auth/login)
  cookie=$(sed -n 's/^[Ss]et-[Cc]ookie: \(wrendns_session=[^;]*\).*/\1/p' <<<"$out" | tr -d '\r' | head -n 1)
  csrf=$(sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p' <<<"$out" | head -n 1)
  # If dhcp_serve=true survived in settings.db, reconcile_serving auto-promotes after 1s listen-only.
  for i in $(seq 1 20); do
    st=$(sudo ip netns exec "$NS" curl -sf -H "Cookie: $cookie" http://127.0.0.1:8053/api/v1/dhcp/status \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("pools") or [{}])[0].get("state",""))' 2>/dev/null || true)
    if [ "$st" = "serving" ]; then
      return 0
    fi
    sleep 0.5
  done
  switch_serving_on
}

cat >"$WORK/driver.py" <<'PY'
import json, socket, struct, sys, time

MAGIC = bytes([99, 130, 83, 99])

def build_pkt(xid, mac, msg_type, req_ip=None, server_id=None, ciaddr=b"\0\0\0\0"):
    buf = bytearray(240)
    buf[0], buf[1], buf[2] = 1, 1, 6
    buf[4:8] = struct.pack("!I", xid)
    buf[10:12] = struct.pack("!H", 0x8000)
    buf[12:16] = ciaddr
    buf[28:34] = mac
    buf[236:240] = MAGIC
    buf.extend([53, 1, msg_type])
    if req_ip:
        buf.extend([50, 4])
        buf.extend(socket.inet_aton(req_ip))
    if server_id:
        buf.extend([54, 4])
        buf.extend(socket.inet_aton(server_id))
    buf.append(255)
    if len(buf) < 300:
        buf.extend(b"\0" * (300 - len(buf)))
    return bytes(buf)

def parse_reply(data):
    if len(data) < 240 or data[0] != 2 or data[236:240] != MAGIC:
        return None
    xid = struct.unpack("!I", data[4:8])[0]
    yiaddr = socket.inet_ntoa(data[16:20])
    mtype, sid = None, None
    i = 240
    while i < len(data):
        c = data[i]
        if c == 255:
            break
        if c == 0:
            i += 1
            continue
        ln = data[i + 1]
        v = data[i + 2 : i + 2 + ln]
        if c == 53 and ln == 1:
            mtype = v[0]
        elif c == 54 and ln == 4:
            sid = socket.inet_ntoa(v)
        i += 2 + ln
    return xid, mtype, yiaddr, sid

mode = sys.argv[1]
start_idx = int(sys.argv[2])
count = int(sys.argv[3])
out_path = sys.argv[4]

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
sock.bind(("0.0.0.0", 68))
sock.settimeout(0.6)

acked = {}
for n in range(start_idx, start_idx + count):
    mac = bytes([0x02, 0xaa, 0xbb, 0x00, (n >> 8) & 0xFF, n & 0xFF])
    mac_s = ":".join(f"{b:02x}" for b in mac)
    xid = 0x51000000 + n
    try:
        sock.sendto(build_pkt(xid, mac, 1), ("255.255.255.255", 67))
        offer_ip, sid = None, None
        t_end = time.monotonic() + 0.6
        while time.monotonic() < t_end:
            data, _ = sock.recvfrom(1500)
            p = parse_reply(data)
            if p and p[0] == xid and p[1] == 2:
                offer_ip, sid = p[2], p[3]
                break
        if not offer_ip or not sid:
            continue
        sock.sendto(build_pkt(xid, mac, 3, offer_ip, sid), ("255.255.255.255", 67))
        t_end = time.monotonic() + 0.6
        while time.monotonic() < t_end:
            data, _ = sock.recvfrom(1500)
            p = parse_reply(data)
            if p and p[0] == xid and p[1] == 5:
                acked[mac_s] = p[2]
                with open(out_path, "w") as f:
                    json.dump(acked, f)
                break
    except (socket.timeout, OSError):
        if mode == "pre":
            break
with open(out_path, "w") as f:
    json.dump(acked, f)
PY

step "Start WrenDNS on dm-flakey mount and switch DHCP serving on"
start_wrendns
switch_serving_on
# Flush settings.db (dhcp_serve=true) before the power-cut flood so only lease commits race dm-flakey.
sudo sync
pass

step "Drive pre-crash DORA flood and trigger dm-flakey drop_writes + SIGKILL mid-flood"
sudo ip netns exec "$NS_CLI" python3 "$WORK/driver.py" pre 1 30 "$WORK/pre.json" &
DRIVER_PID=$!
# Wait until at least 5 leases are ACKed on the wire, then cut power mid-flood.
for _ in $(seq 1 40); do
  if [ -f "$WORK/pre.json" ]; then
    cnt=$(python3 -c "import json; print(len(json.load(open('$WORK/pre.json'))))" 2>/dev/null || echo 0)
    if [ "$cnt" -ge 5 ]; then break; fi
  fi
  sleep 0.1
done
sudo dmsetup suspend "$DM_NAME"
sudo dmsetup load "$DM_NAME" --table "0 $SECTORS flakey $LOOP 0 0 1 1 drop_writes"
sudo dmsetup resume "$DM_NAME"
sudo kill -9 "$WREN_PID" || true
wait "$WREN_PID" >/dev/null 2>&1 || true
WREN_PID=
wait "$DRIVER_PID" >/dev/null 2>&1 || true
pre_count=$(python3 -c "import json; print(len(json.load(open('$WORK/pre.json'))))")
[ "$pre_count" -ge 5 ] || bad "expected at least 5 pre-crash ACKed leases, got $pre_count"
pass "$pre_count pre-crash ACKed leases recorded before power cut"

step "Restore dm-flakey, remount ext4, restart WrenDNS, and verify zero duplicate addresses"
sudo umount -lf "$MNT"
sudo dmsetup suspend "$DM_NAME"
sudo dmsetup load "$DM_NAME" --table "0 $SECTORS flakey $LOOP 0 180 0"
sudo dmsetup resume "$DM_NAME"
sudo mount "/dev/mapper/$DM_NAME" "$MNT"

start_wrendns
wait_or_switch_serving_on
# Verify every pre-crash ACKed lease survived the power cut in GET /api/v1/dhcp/leases.
out=$(sudo ip netns exec "$NS" curl -si -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
  http://127.0.0.1:8053/api/v1/auth/login)
cookie=$(sed -n 's/^[Ss]et-[Cc]ookie: \(wrendns_session=[^;]*\).*/\1/p' <<<"$out" | tr -d '\r' | head -n 1)
sudo ip netns exec "$NS" curl -sf -H "Cookie: $cookie" http://127.0.0.1:8053/api/v1/dhcp/leases >"$WORK/restored_leases.json"
python3 - "$WORK/pre.json" "$WORK/restored_leases.json" <<'PY'
import json, sys
pre = json.load(open(sys.argv[1]))
raw = json.load(open(sys.argv[2]))
items = raw["items"] if isinstance(raw, dict) else raw
restored = {r["mac"].lower(): r["ip"] for r in items}
missing = [(m, ip) for m, ip in pre.items() if restored.get(m.lower()) != ip]
print(f"restored leases matching pre-crash ACKs: {len(pre) - len(missing)}/{len(pre)}")
if missing:
    print(f"LOST ACKed LEASES AFTER POWER CUT: {missing}", file=sys.stderr)
    sys.exit(1)
PY
sudo ip netns exec "$NS_CLI" python3 "$WORK/driver.py" post 101 30 "$WORK/post.json"

python3 - "$WORK/pre.json" "$WORK/post.json" <<'PY'
import json, sys
pre = json.load(open(sys.argv[1]))
post = json.load(open(sys.argv[2]))
pre_ips = {ip: mac for mac, ip in pre.items()}
dups = [(mac, ip, pre_ips[ip]) for mac, ip in post.items() if ip in pre_ips and pre_ips[ip] != mac]
print(f"pre-crash ACKed: {len(pre)}, post-crash ACKed: {len(post)}, duplicates: {len(dups)}")
if dups:
    for mac, ip, prev_mac in dups:
        print(f"DUPLICATE: {ip} given to {mac} after {prev_mac} held an ACK!", file=sys.stderr)
    sys.exit(1)
if len(post) < 5:
    print(f"expected at least 5 post-crash leases to prove allocator avoided pre-crash IPs, got {len(post)}", file=sys.stderr)
    sys.exit(1)
PY
pass "AC6 power-cut proof passed: zero duplicate IPv4 addresses"
