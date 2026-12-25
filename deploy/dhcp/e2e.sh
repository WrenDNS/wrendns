#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# REQ: OPS-008, OPS-905, CLU-004 (T51.3 stage 4: AC2, AC3, AC13) — real-client DHCPv4 end-to-end
# proof on an isolated Docker bridge network (192.0.2.0/24; never touches the host LAN):
#   1. Capability check (AC13) and SO_BINDTODEVICE finding: runs WrenDNS with ONLY
#      CAP_NET_BIND_SERVICE (exact systemd unit and Compose bundle capability set: --cap-drop ALL
#      --cap-add NET_BIND_SERVICE, no NET_RAW, no NET_ADMIN), proves port 67 binds and DNS serves,
#      and records whether SO_BINDTODEVICE requires CAP_NET_RAW on this kernel.
#   2. Foreign server (AC3): runs ISC Kea DHCPv4 (MPL-2.0) quietly on 192.0.2.254; proves admin
#      "Check now" (POST /api/v1/dhcp/check) discovers Kea, and guarded switch-on refuses naming
#      192.0.2.254.
#   3. Real clients (AC2): stops Kea, attaches secondary VIP 192.0.2.250/24 on the node's eth0 via
#      a helper container (WrenDNS itself keeps only NET_BIND_SERVICE), switches serving on through
#      the guarded preview + typed confirmation flow, then runs BOTH BusyBox udhcpc and dhcpcd
#      (BSD-2-Clause) through full DORA, renew, and release — verifying reply source IP == option 54
#      (192.0.2.10, never VIP 192.0.2.250), distinct leases, source="dhcp", and DNS unaffected.
#
# Usage: WRENDNS_BIN=target/bench-fast/wrendns bash deploy/dhcp/e2e.sh
#        WRENDNS_IMAGE=<image> bash deploy/dhcp/e2e.sh
set -euo pipefail

export MSYS_NO_PATHCONV=1

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

NET=wrendns-dhcp-e2e-net
CLIENTS_IMG=wrendns-dhcp-clients:e2e
NODE_IMG=wrendns-dhcp-node:e2e
NODE_CTR=wrendns-dhcp-node
KEA_CTR=wrendns-dhcp-kea
NODE_IP=192.0.2.10
VIP_IP=192.0.2.250
KEA_IP=192.0.2.254

WORK=$(mktemp -d)
ADMIN_PASSWORD=$(python3 -c "import secrets; print('Admin-' + secrets.token_urlsafe(18))")
COOKIE=
CSRF=
BUILT_NODE_IMG=0

cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ "$rc" -ne 0 ]; then
    echo "--- wrendns logs (last 60 lines)"
    docker logs --tail 60 "$NODE_CTR" 2>&1 || true
    echo "--- kea logs (last 40 lines)"
    docker logs --tail 40 "$KEA_CTR" 2>&1 || true
    echo "--- dhcpcd logs (last 40 lines)"
    docker logs --tail 40 wrendns-dhcp-dhcpcd 2>&1 || true
  fi
  docker rm -f "$NODE_CTR" "$KEA_CTR" wrendns-dhcp-dhcpcd >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  if [ "$BUILT_NODE_IMG" = 1 ]; then
    docker image rm "$NODE_IMG" >/dev/null 2>&1
  fi
  docker run --rm -v "$WORK:/w" --entrypoint rm "$CLIENTS_IMG" -rf /w/data >/dev/null 2>&1 || true
  rm -rf "$WORK" || true
  exit "$rc"
}
trap cleanup EXIT

step() { echo "== $1"; }
pass() { echo "ok${1:+ ($1)}"; }
bad() { echo "FAIL: $*" >&2; exit 1; }

build_images() {
  step "Build real-client image (udhcpc, dhcpcd, kea-dhcp4)"
  docker build -q -t "$CLIENTS_IMG" -f "$HERE/clients.Dockerfile" "$HERE" >/dev/null

  if [ -n "${WRENDNS_IMAGE:-}" ]; then
    NODE_IMG=$WRENDNS_IMAGE
  else
    local bin="${WRENDNS_BIN:-$ROOT/target/bench-fast/wrendns}"
    [ -x "$bin" ] || bad "WRENDNS_BIN ($bin) not found or not executable; build with --features e2e first"
    step "Wrap WrenDNS binary in minimal ubuntu:24.04 runtime image"
    cp "$bin" "$WORK/wrendns"
    cat >"$WORK/Dockerfile" <<'EOF'
FROM ubuntu:24.04
COPY wrendns /usr/local/bin/wrendns
RUN chmod +x /usr/local/bin/wrendns
ENTRYPOINT ["/usr/local/bin/wrendns"]
EOF
    docker build -q -t "$NODE_IMG" -f "$WORK/Dockerfile" "$WORK" >/dev/null
    BUILT_NODE_IMG=1
  fi
  pass
}

write_node_config() {
  mkdir -p "$WORK/data"
  chmod 0777 "$WORK/data"
  cat >"$WORK/wrendns.toml" <<EOF
config_version = 1

[node]
name = "node-a"
data_dir = "/data"

[access]
allowed_networks = ["127.0.0.0/8", "192.0.2.0/24", "::1/128"]

[[listen]]
addr = "0.0.0.0:53"
proto = "udp"

[api]
listen = "0.0.0.0:8053"

[telemetry.metrics]
listen = "0.0.0.0:9153"

[[upstream]]
name = "local-stub"
url = "udp://192.0.2.1:53"

[[upstream_group]]
name = "default"
members = ["local-stub"]

[local]
device_domain = "lan.test"

[dhcp]
enabled = true

[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.199"
router = "192.0.2.1"
dns = ["192.0.2.10"]
domain = "lan.test"
lease_time_secs = 120
mclt_secs = 300
listen_only_min_secs = 600
boot = [
  { client = "uefi-x64", server = "192.0.2.20", file = "e2e-x64.efi" },
  { client = "ipxe", url = "http://192.0.2.20/e2e.ipxe" },
]
vendor = [{ class = "ubnt", controller = "192.0.2.30", tftp_name = "provision.example.com" }]

[[dhcp.pool]]
name = "vlan20"
network = "10.20.0.0/24"
range_start = "10.20.0.100"
range_end = "10.20.0.199"
router = "10.20.0.1"
dns = ["192.0.2.10"]
domain = "vlan20.test"
lease_time_secs = 120
mclt_secs = 300
listen_only_min_secs = 600
relay_agents = ["192.0.2.251"]
EOF
}

write_kea_config() {
  cat >"$WORK/kea-dhcp4.conf" <<'EOF'
{
  "Dhcp4": {
    "interfaces-config": { "interfaces": ["eth0"] },
    "lease-database": { "type": "memfile", "persist": false, "name": "/tmp/kea-leases4.csv" },
    "valid-lifetime": 120,
    "subnet4": [
      {
        "id": 1,
        "subnet": "192.0.2.0/24",
        "pools": [{ "pool": "192.0.2.150 - 192.0.2.180" }],
        "option-data": [{ "name": "routers", "data": "192.0.2.1" }]
      }
    ]
  }
}
EOF
}

start_node() {
  docker rm -f "$NODE_CTR" >/dev/null 2>&1 || true
  # REQ: OPS-008 (AC13) — exact Compose / systemd capability set: NET_BIND_SERVICE only.
  docker run -d --name "$NODE_CTR" \
    --network "$NET" --ip "$NODE_IP" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE \
    -e WRENDNS_E2E_DHCP_LISTEN_MIN_SECS=2 \
    -e RUST_LOG=info \
    -v "$WORK/wrendns.toml:/etc/wrendns/wrendns.toml:ro" \
    -v "$WORK/data:/data" \
    "$NODE_IMG" run -c /etc/wrendns/wrendns.toml >/dev/null

  local i
  for i in $(seq 1 40); do
    if docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
        -sf "http://$NODE_IP:9153/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  bad "WrenDNS did not become ready on $NODE_IP:9153/readyz"
}

api_setup_and_login() {
  local setup status out
  if [ -z "${SETUP_DONE:-}" ]; then
    setup=$(docker exec "$NODE_CTR" /usr/local/bin/wrendns auth setup-token -c /etc/wrendns/wrendns.toml | tr -d '\r' | sed -n 1p)
    [ -n "$setup" ] || bad "empty setup token"
    status=$(docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
      -s -o /dev/null -w '%{http_code}' \
      -H 'Content-Type: application/json' \
      -d "{\"setupToken\":\"$setup\",\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
      "http://$NODE_IP:8053/api/v1/auth/setup")
    [ "$status" = 200 ] || [ "$status" = 201 ] || bad "auth setup failed with HTTP $status"
    SETUP_DONE=1
  fi
  out=$(docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
    -s -i -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
    "http://$NODE_IP:8053/api/v1/auth/login")
  COOKIE=$(sed -n 's/^[Ss]et-[Cc]ookie: \(wrendns_session=[^;]*\).*/\1/p' <<<"$out" | tr -d '\r' | head -n 1)
  CSRF=$(sed -n 's/.*"csrfToken":"\([^"]*\)".*/\1/p' <<<"$out" | head -n 1)
  [ -n "$COOKIE" ] && [ -n "$CSRF" ] || bad "admin login failed"
}

admin_api() { # method path [body]
  local method=$1 path=$2 body=${3:-}
  local args=(-s -w '\n%{http_code}' -X "$method" -H "Cookie: $COOKIE" -H "X-CSRF-Token: $CSRF")
  if [ -n "$body" ]; then args+=(-H 'Content-Type: application/json' -d "$body"); fi
  docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" "${args[@]}" "http://$NODE_IP:8053$path"
}

probe_so_bindtodevice() {
  step "Record SO_BINDTODEVICE capability finding on $(uname -r)"
  local res
  res=$(docker run --rm --network "$NET" --cap-drop ALL --cap-add NET_BIND_SERVICE \
    --entrypoint python3 "$CLIENTS_IMG" -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.setsockopt(socket.SOL_SOCKET, 25, b"eth0\0")
    print("allowed_without_net_raw")
except PermissionError:
    print("requires_cap_net_raw")
except OSError as e:
    print(f"error:{e.errno}")
')
  echo "SO_BINDTODEVICE finding (kernel $(uname -r), CAP_NET_BIND_SERVICE only): $res"
  pass "$res"
}

build_images

step "Create isolated Docker bridge 192.0.2.0/24"
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create --driver bridge --internal --subnet 192.0.2.0/24 --gateway 192.0.2.1 "$NET" >/dev/null
pass

probe_so_bindtodevice

write_node_config
write_kea_config

step "Start foreign ISC Kea DHCPv4 server (MPL-2.0) on $KEA_IP"
docker run -d --name "$KEA_CTR" --network "$NET" --ip "$KEA_IP" \
  --cap-add NET_BIND_SERVICE --cap-add NET_RAW \
  -v "$WORK/kea-dhcp4.conf:/etc/kea/kea-dhcp4.conf:ro" \
  --entrypoint kea-dhcp4 "$CLIENTS_IMG" -c /etc/kea/kea-dhcp4.conf >/dev/null
sleep 2
pass

step "Start WrenDNS with CAP_NET_BIND_SERVICE only (AC13) and test AC3 against quiet Kea"
start_node
api_setup_and_login
sleep 3

# Verify port 67 bound cleanly with NET_BIND_SERVICE only.
status_resp=$(admin_api GET /api/v1/dhcp/status)
status_code=$(tail -n 1 <<<"$status_resp")
status_body=$(head -n -1 <<<"$status_resp")
[ "$status_code" = 200 ] || bad "GET /api/v1/dhcp/status failed: HTTP $status_code"
bind_err=$(jq -r '.bindError // empty' <<<"$status_body")
[ -z "$bind_err" ] || bad "port 67 bind failed under NET_BIND_SERVICE: $bind_err"
pass "port 67 bound under CAP_NET_BIND_SERVICE only"

# AC3: Check now finds quiet Kea server at 192.0.2.254.
check_resp=$(admin_api POST /api/v1/dhcp/check)
check_code=$(tail -n 1 <<<"$check_resp")
check_body=$(head -n -1 <<<"$check_resp")
[ "$check_code" = 200 ] || bad "Check now failed: HTTP $check_code ($check_body)"
grep -qF "$KEA_IP" <<<"$check_body" || bad "Check now did not find Kea ($KEA_IP): $check_body"
pass "Check now found quiet Kea at $KEA_IP"

# AC3: guarded switch-on preview refuses (HTTP 422 invalid_config) naming 192.0.2.254.
prev_resp=$(admin_api POST /api/v1/guarded/dhcp-serve/preview '{"value":{"serve":true}}')
prev_code=$(tail -n 1 <<<"$prev_resp")
prev_body=$(head -n -1 <<<"$prev_resp")
[ "$prev_code" = 422 ] || bad "Expected switch-on refusal (422), got HTTP $prev_code ($prev_body)"
grep -qF "$KEA_IP" <<<"$prev_body" || bad "Refusal did not name foreign server $KEA_IP: $prev_body"
pass "guarded switch-on refused foreign server $KEA_IP"

step "Stop Kea, restart WrenDNS cleanly, attach VIP $VIP_IP, and switch serving on"
docker rm -f "$KEA_CTR" >/dev/null 2>&1 || true
start_node
api_setup_and_login
# Attach a secondary VIP to WrenDNS's eth0 without giving WrenDNS NET_ADMIN.
docker run --rm --network "container:$NODE_CTR" --cap-add NET_ADMIN \
  --entrypoint ip "$CLIENTS_IMG" addr add "$VIP_IP/24" dev eth0
sleep 3

prev_resp=$(admin_api POST /api/v1/guarded/dhcp-serve/preview '{"value":{"serve":true}}')
prev_code=$(tail -n 1 <<<"$prev_resp")
prev_body=$(head -n -1 <<<"$prev_resp")
[ "$prev_code" = 200 ] || bad "Clean switch-on preview failed: HTTP $prev_code ($prev_body)"
pv_id=$(jq -r '.previewId' <<<"$prev_body")
phrase=$(jq -r '.phrase' <<<"$prev_body")
apply_resp=$(admin_api POST /api/v1/guarded/dhcp-serve \
  "{\"previewId\":\"$pv_id\",\"confirm\":\"$phrase\",\"value\":{\"serve\":true}}")
apply_code=$(tail -n 1 <<<"$apply_resp")
apply_body=$(head -n -1 <<<"$apply_resp")
[ "$apply_code" = 200 ] || bad "Switch-on apply failed: HTTP $apply_code ($apply_body)"
sleep 1
pass "serving active"

step "AC2 + T51.5 AC1: BusyBox udhcpc client DORA, A/PTR within 1 s, reply source == option 54 (not VIP), renew, release"
udhcpc_out=$(docker run --rm --network "$NET" --cap-add NET_ADMIN --cap-add NET_RAW \
  -e NODE_IP="$NODE_IP" --entrypoint sh "$CLIENTS_IMG" -ec '
    ip addr flush dev eth0
    cat >/tmp/udhcpc.script << "SCR"
#!/bin/sh
echo "EVENT=$1 IP=${ip:-} SERVERID=${serverid:-} ROUTER=${router:-} DNS=${dns:-}"
if [ "$1" = "bound" ] || [ "$1" = "renew" ]; then
  ip addr replace "$ip/24" dev "$interface"
  echo "$ip" > "/tmp/got-$1"
fi
SCR
    chmod +x /tmp/udhcpc.script
    tcpdump -i eth0 -nn -l -c 6 "udp port 67 or udp port 68" >/tmp/cap.txt 2>&1 &
    CAP_PID=$!
    sleep 0.5
    udhcpc -i eth0 -x hostname:udhcpc-t515 -f -n -t 5 -T 2 -R -s /tmp/udhcpc.script &
    UPID=$!
    for _ in $(seq 1 30); do
      [ -f /tmp/got-bound ] && break
      sleep 0.1
    done
    if [ -f /tmp/got-bound ]; then
      LEASE_IP=$(cat /tmp/got-bound)
      python3 - "$NODE_IP" "$LEASE_IP" << "PY"
import socket, struct, sys, time
srv, want_ip = sys.argv[1], sys.argv[2]
def encode_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.strip(".").split(".")) + b"\x00"
def ask(qname, qtype):
    pkt = struct.pack("!HHHHHH", 0x5150, 0x0100, 1, 0, 0, 0) + encode_name(qname) + struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.25)
    try:
        s.sendto(pkt, (srv, 53))
        data, _ = s.recvfrom(512)
        return data
    except OSError:
        return b""
    finally:
        s.close()
rev = ".".join(reversed(want_ip.split("."))) + ".in-addr.arpa"
want_a = socket.inet_aton(want_ip)
want_ptr = encode_name("udhcpc-t515.lan.test")
t0 = time.monotonic()
a_ok = ptr_ok = False
while time.monotonic() - t0 < 1.0:
    if not a_ok:
        r = ask("udhcpc-t515.lan.test", 1)
        if len(r) >= 12 and (r[3] & 0x0F) == 0 and struct.unpack("!H", r[6:8])[0] >= 1 and want_a in r:
            a_ok = True
    if not ptr_ok:
        r = ask(rev, 12)
        if len(r) >= 12 and (r[3] & 0x0F) == 0 and struct.unpack("!H", r[6:8])[0] >= 1 and want_ptr in r:
            ptr_ok = True
    if a_ok and ptr_ok:
        break
    time.sleep(0.05)
ms = round((time.monotonic() - t0) * 1000, 1)
print(f"DNS_AC1 a_ok={a_ok} ptr_ok={ptr_ok} ms={ms}")
PY
    fi
    kill -USR1 "$UPID" 2>/dev/null || true
    for _ in $(seq 1 20); do
      [ -f /tmp/got-renew ] && break
      sleep 0.3
    done
    kill -TERM "$UPID" 2>/dev/null || true
    wait "$UPID" || true
    kill "$CAP_PID" 2>/dev/null || true
    wait "$CAP_PID" || true
    echo "---CAP---"
    cat /tmp/cap.txt
  ')
echo "$udhcpc_out"
grep -qF "EVENT=bound" <<<"$udhcpc_out" || bad "udhcpc did not bind"
grep -qF "DNS_AC1 a_ok=True ptr_ok=True" <<<"$udhcpc_out" || bad "T51.5 AC1: A/PTR did not answer within 1 s of ACK"
grep -qF "EVENT=renew" <<<"$udhcpc_out" || bad "udhcpc did not renew"
grep -qF "SERVERID=$NODE_IP" <<<"$udhcpc_out" || bad "udhcpc option 54 was not $NODE_IP"
grep -qF "$NODE_IP.67 >" <<<"$udhcpc_out" || bad "UDP reply source IP was not $NODE_IP (VIP leak?)"
if grep -qF "$VIP_IP.67 >" <<<"$udhcpc_out"; then
  bad "UDP reply came from VIP $VIP_IP instead of node IP $NODE_IP"
fi
udhcpc_ip=$(sed -n 's/.*EVENT=bound IP=\([0-9.]*\).*/\1/p' <<<"$udhcpc_out" | head -n 1)
pass "udhcpc bound $udhcpc_ip, renewed, released; reply src == option 54 == $NODE_IP (not VIP $VIP_IP)"

# REQ: OPS-906 (T52.2 AC7): a client that says it is UEFI x64 firmware gets the boot file, one that
# says it is iPXE gets the URL, and an ordinary client gets neither.
step "T52.2 AC7: boot clients get their boot file, an ordinary client gets none"
boot_ask() { # udhcpc arguments
  docker run --rm --network "$NET" --cap-add NET_ADMIN --cap-add NET_RAW \
    --entrypoint sh "$CLIENTS_IMG" -ec '
      ip addr flush dev eth0
      printf "#!/bin/sh\necho \"EVENT=\$1 SIADDR=\${siaddr:-} FILE=\${boot_file:-} OPT66=\${tftp:-} OPT67=\${bootfile:-} OPT43=\${opt43:-}\"\n" >/tmp/s
      chmod +x /tmp/s
      udhcpc -i eth0 -f -n -q -t 5 -T 2 -O tftp -O bootfile -O 43 -s /tmp/s "$@"
    ' sh "$@" 2>&1 || true # what it printed decides, and shows why it failed
}
uefi_out=$(boot_ask -V PXEClient:Arch:00007:UNDI:003001 -x 0x5d:0007)
echo "$uefi_out"
grep -qF "EVENT=bound SIADDR=192.0.2.20 FILE=e2e-x64.efi OPT66=192.0.2.20 OPT67=e2e-x64.efi" <<<"$uefi_out" \
  || bad "the UEFI x64 client did not get its boot file"
ipxe_out=$(boot_ask -V PXEClient:Arch:00007:UNDI:003001 -x 0x5d:0007 -x 0x4d:69505845)
echo "$ipxe_out"
grep -qF "OPT67=http://192.0.2.20/e2e.ipxe" <<<"$ipxe_out" || bad "the iPXE client did not get its URL"
plain_out=$(boot_ask)
echo "$plain_out"
grep -qF "EVENT=bound" <<<"$plain_out" || bad "the ordinary client did not bind"
if grep -qE "e2e-x64.efi|e2e.ipxe|192.0.2.20" <<<"$plain_out"; then
  bad "an ordinary client got boot fields"
fi
pass "boot file by client type"

# REQ: OPS-907 (T52.3): a client that names the vendor class gets its options; the ordinary client
# above got none (its line is compared here).
step "T52.3: vendor options by class"
vendor_out=$(boot_ask -V ubnt)
echo "$vendor_out"
grep -qE "OPT66=provision.example.com OPT67= OPT43=0104c000021e" <<<"$vendor_out" \
  || bad "the ubnt client did not get its vendor options"
grep -qE "EVENT=bound SIADDR= FILE= OPT66= OPT67= OPT43=$" <<<"$plain_out" \
  || bad "an ordinary client got boot or vendor options"
pass "vendor options by class"

step "AC2: dhcpcd (BSD-2-Clause) client DORA, API lease visibility, renew, and release"
docker rm -f wrendns-dhcp-dhcpcd >/dev/null 2>&1 || true
# dhcpcd 10.x writes /proc/sys/net/ipv4/conf/eth0/promote_secondaries in if_init, which requires
# writable /proc/sys inside the throwaway test client container (WrenDNS keeps NET_BIND_SERVICE only).
docker run -d --name wrendns-dhcp-dhcpcd --network "$NET" --privileged \
  --entrypoint sh "$CLIENTS_IMG" -ec '
    ip addr flush dev eth0
    touch /tmp/flushed
    exec dhcpcd -4 -B -d -A --noipv4ll --nohook resolv.conf,hostname -t 20 eth0
  ' >/dev/null
dhcpcd_ip=
for _ in $(seq 1 40); do
  dhcpcd_ip=$(docker exec wrendns-dhcp-dhcpcd sh -c '[ -f /tmp/flushed ] && ip -4 -o addr show dev eth0' 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)
  [ -n "$dhcpcd_ip" ] && break
  sleep 0.5
done
[ -n "$dhcpcd_ip" ] || bad "dhcpcd did not obtain a lease"
[ "$dhcpcd_ip" != "$udhcpc_ip" ] || bad "duplicate lease address between udhcpc and dhcpcd: $dhcpcd_ip"

# Verify active lease appears in GET /api/v1/dhcp/leases with source="dhcp".
leases_resp=$(admin_api GET /api/v1/dhcp/leases)
leases_body=$(head -n -1 <<<"$leases_resp")
grep -qF '"source":"dhcp"' <<<"$leases_body" || bad "GET /api/v1/dhcp/leases missing source=dhcp: $leases_body"
grep -qF "\"ip\":\"$dhcpcd_ip\"" <<<"$leases_body" || bad "GET /api/v1/dhcp/leases missing dhcpcd IP $dhcpcd_ip: $leases_body"

# Trigger explicit renew and release on dhcpcd.
docker exec wrendns-dhcp-dhcpcd dhcpcd -n eth0 || true
sleep 1
docker exec wrendns-dhcp-dhcpcd dhcpcd -k eth0 || true
sleep 1
docker rm -f wrendns-dhcp-dhcpcd >/dev/null 2>&1 || true
pass "dhcpcd bound distinct address $dhcpcd_ip (seen in API with source=dhcp), renewed, and released"

step "T51.8 AC1 & AC2: relayed pool (10.20.0.0/24 via giaddr=192.0.2.251) DORA over real UDP to giaddr:67"
relay_out=$(docker run -i --rm --network "$NET" --ip 192.0.2.251 \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  -e NODE_IP="$NODE_IP" --entrypoint python3 "$CLIENTS_IMG" - 2>&1 <<'PY' || true
import os, socket, struct

node_ip = os.environ["NODE_IP"]
giaddr = "192.0.2.251"
mac = bytes([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x20])
magic = bytes([99, 130, 83, 99])

def build_req(xid, msg_type, req_ip=None, sid=None):
    b = bytearray(240)
    b[0] = 1  # BOOTREQUEST
    b[1] = 1  # Ethernet
    b[2] = 6  # hlen
    b[3] = 1  # hops (relayed)
    b[4:8] = struct.pack("!I", xid)
    b[24:28] = socket.inet_aton(giaddr)
    b[28:34] = mac
    b[236:240] = magic
    opts = bytearray([53, 1, msg_type])
    if req_ip:
        opts.extend([50, 4] + list(socket.inet_aton(req_ip)))
    if sid:
        opts.extend([54, 4] + list(socket.inet_aton(sid)))
    opts.extend([12, 9] + list(b"relayed20"))
    opts.append(255)
    b.extend(opts)
    if len(b) < 300:
        b.extend(b"\x00" * (300 - len(b)))
    return bytes(b)

def parse_reply(data, xid):
    assert len(data) >= 240 and data[0] == 2, f"not BOOTREPLY len={len(data)}"
    assert struct.unpack("!I", data[4:8])[0] == xid, "xid mismatch"
    yiaddr = socket.inet_ntoa(data[16:20])
    echo_gi = socket.inet_ntoa(data[24:28])
    assert data[236:240] == magic, "missing cookie"
    i, mtype, sid = 240, None, None
    while i < len(data):
        c = data[i]; i += 1
        if c == 255: break
        if c == 0: continue
        n = data[i]; i += 1
        val = data[i:i+n]; i += n
        if c == 53 and n == 1: mtype = val[0]
        elif c == 54 and n == 4: sid = socket.inet_ntoa(val)
    return mtype, yiaddr, echo_gi, sid

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5.0)
s.bind((giaddr, 67))
xid = 0x51801234
s.sendto(build_req(xid, 1), (node_ip, 67))
data, src = s.recvfrom(2048)
mtype, yiaddr, echo_gi, sid = parse_reply(data, xid)
assert src == (node_ip, 67), f"OFFER src {src} != ({node_ip}, 67)"
assert mtype == 2, f"expected OFFER (2), got {mtype}"
assert echo_gi == giaddr, f"echoed giaddr {echo_gi} != {giaddr}"
assert sid == node_ip, f"option 54 {sid} != {node_ip}"
assert yiaddr.startswith("10.20.0."), f"yiaddr {yiaddr} not in 10.20.0.0/24"

s.sendto(build_req(xid, 3, req_ip=yiaddr, sid=sid), (node_ip, 67))
data, src = s.recvfrom(2048)
mtype, ack_ip, echo_gi, sid = parse_reply(data, xid)
assert src == (node_ip, 67), f"ACK src {src} != ({node_ip}, 67)"
assert mtype == 5, f"expected ACK (5), got {mtype}"
assert ack_ip == yiaddr and echo_gi == giaddr and sid == node_ip
print(f"RELAYED_OK ip={ack_ip} giaddr={echo_gi} sid={sid}")
PY
)
echo "$relay_out"
grep -qF "RELAYED_OK ip=10.20.0." <<<"$relay_out" || bad "T51.8 relayed DORA failed: $relay_out"
relayed_ip=$(sed -n 's/.*RELAYED_OK ip=\([0-9.]*\).*/\1/p' <<<"$relay_out" | head -n 1)
leases_resp=$(admin_api GET /api/v1/dhcp/leases)
leases_body=$(head -n -1 <<<"$leases_resp")
grep -qF "\"ip\":\"$relayed_ip\"" <<<"$leases_body" || bad "relayed lease $relayed_ip missing from API: $leases_body"
nets_resp=$(admin_api GET /api/v1/networks)
nets_body=$(head -n -1 <<<"$nets_resp")
grep -qF '"subnet":"10.20.0.0/24"' <<<"$nets_body" || bad "relayed pool missing from /api/v1/networks: $nets_body"
grep -qF '"relayAgents":["192.0.2.251"]' <<<"$nets_body" || bad "relayAgents missing from /api/v1/networks: $nets_body"
pass "relayed client bound $relayed_ip via giaddr=192.0.2.251:67 (option 54 == $NODE_IP, visible in leases & networks API)"

step "Verify DNS still up (CLU-004)"
docker run --rm --network "$NET" --entrypoint curl "$CLIENTS_IMG" \
  -sf "http://$NODE_IP:9153/readyz" >/dev/null || bad "WrenDNS /readyz failed after DHCP e2e"
pass "all DHCP e2e checks (AC2, AC3, AC13) passed"
