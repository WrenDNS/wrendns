# Running WrenDNS

> **Status:** stable releases are listed on the [releases page](https://github.com/WrenDNS/wrendns/releases). This page describes `main`; each release's notes say what it contains. Releases before 1.0 can still change configuration keys and APIs, and their notes call out every such change. What stands between 0.x and 1.0 is tracked in [`docs/v1-gate.md`](v1-gate.md).

## Start
```sh
wrendns run                         # uses $WRENDNS_CONFIG, else /etc/wrendns/wrendns.toml, else defaults
wrendns run -c wrendns.toml        # explicit config file(s); later files override earlier ones
```
A minimal working config:
```toml
[[listen]]
proto = "udp"
addr = "127.0.0.1:5300"

[[listen]]
proto = "tcp"
addr = "127.0.0.1:5300"

[[upstream]]
name = "cloudflare"
url = "udp://1.1.1.1"

[[upstream]]
name = "quad9"
url = "udp://9.9.9.9"

[[upstream_group]]
name = "default"          # queries that match no route use this group
members = ["cloudflare", "quad9"]
strategy = "fastest"      # failover | round_robin | weighted | fastest | parallel
```
```sh
wrendns run -c dev.toml
dig @127.0.0.1 -p 5300 example.com
```
Defaults without `[[listen]]`: UDP and TCP port 53 on `0.0.0.0` and `[::]`, with one worker thread per available CPU (container CPU limits are respected). Ports below 1024 need root or `CAP_NET_BIND_SERVICE`. DoT, DoH, DoQ, and DoH3 listeners are described in "[Encrypted DNS for your devices](#encrypted-dns-for-your-devices-dot-doh-and-doq)".

## Container image
`ghcr.io/wrendns/wrendns:latest` is the newest stable release (also `:X.Y.Z`, `:X.Y`, and `:X`; `:edge` is built from every commit on `main`), for `linux/amd64`, `linux/arm64` (Raspberry Pi 3/4/5 with a 64-bit OS), and `linux/arm/v7` (32-bit Pi OS). It contains one static binary, CA certificates, and time-zone data, about 13 MiB compressed, with no shell. It runs as user `65532:65532`.
```sh
docker run -d --name wrendns --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 -p 9153:9153 \
  -v "$PWD/wrendns.toml:/etc/wrendns/wrendns.toml:ro" \
  -v wrendns-data:/var/lib/wrendns \
  ghcr.io/wrendns/wrendns:latest
```
- The config is read from `/etc/wrendns/wrendns.toml` when it exists; otherwise the built-in defaults apply. `/var/lib/wrendns` is the only path written to.
- With `-p` (bridge networking), port 53 works with every capability dropped: Docker lets unprivileged users bind low ports inside the container's own network namespace.
- With `--network host` (useful on a Pi, so the logs show real client addresses), that exception doesn't apply. Let unprivileged users bind port 53 on the host:
  ```sh
  echo 'net.ipv4.ip_unprivileged_port_start=53' | sudo tee /etc/sysctl.d/50-wrendns.conf && sudo sysctl --system
  ```
  Alternatively, run the container as root with only that one capability: `--user 0:0 --cap-drop ALL --cap-add NET_BIND_SERVICE`. Adding `NET_BIND_SERVICE` while running as `65532` doesn't work, because Docker doesn't pass added capabilities to non-root users.
- Reload with `docker kill -s HUP wrendns`; stop with `docker stop` (a graceful drain, see [Stop](#stop)).

Build it yourself with `docker buildx build -t wrendns:dev .` (add `--platform linux/amd64,linux/arm64,linux/arm/v7` for all three). The build cross-compiles, so it doesn't need QEMU.

## Raspberry Pi and Linux
Two ways, both with real client addresses (host networking) and port 53 without running as a full root process. Pi 3, 4, 5, and Zero 2 W are supported (64-bit or 32-bit OS); ARMv6 boards (Pi 1, Zero W) aren't.

**Docker Compose (recommended):** `deploy/compose/` has `compose.yaml` and a starter `wrendns.toml` (encrypted upstreams, one balanced blocklist, a 7-day query log).
```sh
mkdir wrendns && cd wrendns
curl -fsSLO https://raw.githubusercontent.com/WrenDNS/wrendns/main/deploy/compose/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/WrenDNS/wrendns/main/deploy/compose/wrendns.toml
docker compose up -d
docker compose exec wrendns wrendns auth setup-token     # then open https://<pi>:8053/ (accept the self-signed cert)
```
The container uses the host network, a read-only root filesystem, and only `NET_BIND_SERVICE`, as root inside the container by default. The starter `wrendns.toml` enables `[api] tls = { self_signed = true }` so credentials entered in the UI cross the LAN over HTTPS (health probes still answer plain HTTP); on first start WrenDNS creates `./data/secrets.key` (mode `0600`) to encrypt [stored secrets](#stored-secrets) (or mount an external key with `WRENDNS_NODE_SECRETS_KEY_FILE`, commented out in `compose.yaml`). To run it as the image's unprivileged user, set `net.ipv4.ip_unprivileged_port_start=53` on the host (`echo net.ipv4.ip_unprivileged_port_start=53 | sudo tee /etc/sysctl.d/50-wrendns.conf && sudo sysctl --system`) and switch `user:` in `compose.yaml`. Updates: `docker compose pull && docker compose up -d`. Reload the config without a restart: `docker compose kill -s HUP`.

**Native (systemd):** `deploy/systemd/install.sh` downloads the static binary for your CPU, checks the release signature (minisign) and its SHA-256, creates a `wrendns` system user, installs a sandboxed systemd unit (`ProtectSystem=strict`, only `CAP_NET_BIND_SERVICE`, `MemoryMax=256M`) and the starter config (an existing `/etc/wrendns/wrendns.toml` is kept; on fresh installs it also creates `/var/lib/wrendns/secrets.key` owned by `wrendns`, mode `0600`, and enables self-signed HTTPS on port 8053 in the starter config), then starts the service and waits until it's ready.
```sh
curl -fsSLO https://raw.githubusercontent.com/WrenDNS/wrendns/main/deploy/systemd/install.sh
less install.sh                     # read before running as root
sudo sh install.sh                  # the latest release; --edge: builds from main
sudo -u wrendns wrendns auth setup-token -c /etc/wrendns/wrendns.toml
```
**Guided setup.** Run in a terminal on a new machine, the installer asks one question first: press Enter for the recommended settings (the starter config above), or choose **Walk me through the options**. Each step shows its default in `[brackets]`; Enter or `skip` keeps it:
1. **Builds:** releases or edge.
2. **Upstreams:** Cloudflare and Quad9 (encrypted, the default), one provider (Cloudflare, Quad9, Google, AdGuard), plain DNS for networks that block port 853, or your own server.
3. **Starting blocklists:** one or more of HaGeZi Pro (the default), Light, Pro++, Threat Intelligence, Steven Black's hosts, and OISD small, or none (add lists later on the Lists page).
4. **Where DNS listens:** every address, or one.
5. **systemd-resolved:** turn its stub listener off if it holds port 53.
6. **The first admin:** a setup token for the web UI (the default), or a username and password now.
7. **The query log:** how many days to keep, and how much it records (privacy level 0 to 3).

A summary comes before anything is installed. The answers become `/etc/wrendns/wrendns.toml`, checked with `wrendns config check` before the service starts.
- **No questions** when stdin isn't a terminal (`curl … | sh`, automation), with `--yes`, or when `/etc/wrendns/wrendns.toml` already exists (re-runs only upgrade). To see the questions again on a machine that already has WrenDNS, run `sh install.sh --config-only /tmp/test.toml` (it changes nothing), or uninstall first (below).
- **Automation:** `--interactive` asks even without a terminal and reads the answers from stdin; `--config-only FILE` writes the config and stops (no root needed), to see what the answers produce.
- **The first admin "now"** is created on the service's first start from an Argon2id hash in a root-only systemd drop-in, which the installer removes once the service is up. The password itself isn't stored.

Re-running it upgrades the binary in place. `sudo wrendns self-update --restart` does the same check-and-swap from the binary itself. Without `--channel` it follows the channel the build was made from (an edge build from main stays on `edge`, a stable or dev build on `stable`); `--channel edge` or `--channel stable` overrides that, and `--check` only looks: it verifies the signature with the release key built into the binary and the binary's SHA-256, test-runs the download, swaps it in atomically, and keeps the previous binary as `wrendns.prev` (it removes a `wrendns.old` left by older builds). `sudo wrendns self-update --rollback` puts `wrendns.prev` back (with `--restart` it restarts the service too, and says so; a restart that fails is reported as an error). It makes the same checks as the root update helper that will install updates from the web UI: it needs root (it keeps its lock and a record of each update in `/var/lib/wrendns-update`, which it creates), and before it downloads the binary it checks that the binary is named `wrendns` and that the directory it is in, and every directory above it, is root's and not writable by its group or others; otherwise it refuses. It needs free space beside the binary for about one copy of the download, as before (the helper's own jobs need twice the download plus 64 MiB). A `self-update` that was interrupted is finished or undone by the next one. In containers it refuses (pull a new image instead). `sudo wrendns update-helper status` shows the update helper, the target version of the last update, and its two sockets: one that is stopped or failed is named with its state, and the command exits 6. On systemd before 255 a flood of connections from the node can make systemd stop a helper socket; the helper starts it again by itself about a minute later, unless updates from the web UI are turned off with `update-helper disable` (after `update-helper enable` it comes back about a minute later). A socket you stop while it listens, or disable (`systemctl disable --now`, or `update-helper remove`), stays stopped; a plain `systemctl stop` of a socket systemd has already stopped this way does not keep it down (systemd leaves it in the same failed state), so disable it to keep it stopped.

**Uninstalling:** `sudo sh install.sh --uninstall` stops and disables the service and removes its unit and the binary (`wrendns.old` too).
- **The system resolver:** if the install turned off systemd-resolved's stub listener, it asks to restore it (the default). `/etc/resolv.conf` is put back as the install found it (the install records the link it replaced, or keeps a copy of the file), and systemd-resolved is restarted, so the machine resolves names again without WrenDNS. Without a terminal or with `--yes` it restores without asking; `--keep-resolver` leaves it as the install set it. Installs from before this was recorded get the usual stub link (`/run/systemd/resolve/stub-resolv.conf`).
- **Config and data** (`/etc/wrendns`, `/var/lib/wrendns`: users, query log, lists) are kept, so a later install picks them up. It asks whether to delete them; `--purge` deletes them and the `wrendns` user without asking.
- Point your router's DNS setting back at your previous server if it handed out this machine.

**Port 53 already in use:** on Ubuntu and some Debian setups, systemd-resolved's stub listener holds `127.0.0.53:53`. `install.sh` offers to turn it off (`--disable-resolved-stub` does it without asking: the machine then resolves through WrenDNS); for Compose, add `DNSStubListener=no` under `[Resolve]` in `/etc/systemd/resolved.conf.d/wrendns.conf` and `sudo systemctl restart systemd-resolved`. Alternatively listen on the LAN address only with `[[listen]]`. Pi-hole or another resolver on the same machine must be stopped first.

**Small Pis and SD cards:** the query log writes continuously; keep `[telemetry.qlog] retention_days` short (the starter config uses 7) or put `/var/lib/wrendns` on a USB SSD. On a Pi Zero 2 W (512 MB) also set `[node] workers = 2` and `[cache] max_bytes = "16MiB"`, and prefer smaller blocklists.

Then point your router's DHCP DNS server setting at the Pi's address so every device uses it.

## Names with HTML codes

Names that a router, a UniFi console or Home Assistant gives a device, and the comments in a Pi-hole export, are read with their HTML codes decoded once (`&#039;` becomes `'`, `&amp;` becomes `&`), and control characters are dropped. The console prints every name as text, never as markup (`npm run check` fails the build on `{@html}` in the UI). A device or group that an earlier import stored with the codes in its name (`Alex&#039;s PC`) is repaired once, automatically, on the primary shortly after it starts: the stored name is decoded, the groups, quick rules and routes that name it follow, and the change is one entry in the audit log (`names.repair`, by the system) that lists each rename. The repair runs once per database (the node records that it has; a node that is later made primary may run it once more): a name you type afterwards, or a name that keeps one layer of codes, is never decoded again. A device or group that is renamed carries along the entries that name it (the zone, anomaly-mute, drill, Kubernetes-map and log-exclusion lists too); a group an agent token is limited to, or a name a configuration file still uses elsewhere, is left as it is and logged. Replicas follow the primary's version like any change. A name that a configuration file defines is never rewritten: the node's health lists it as degraded (`names_in_files`, naming the file) so you can change it in the file.

## Moving from Pi-hole
`wrendns import pihole PATH -o pihole.toml` turns a Pi-hole setup into WrenDNS configuration. PATH is a Teleporter export (Settings → Teleporter → Export: a `.zip` from Pi-hole v6, a `.tar.gz` from v5), a `gravity.db`, or a copy of `/etc/pihole`. The output is checked to load before it's written. The same import is on the admin page, **Settings → Pi-hole and Unbound** (admins only; agents can't import): upload the export, read the preview of what would be added, changed or skipped, and apply it by typing `IMPORT`. The apply is one configuration change, audited as `import.pihole`, and undone by deleting the entries it added. The preview's Points-to column shows where each entry goes: a file list reads a file on this machine, and the notes say so, so check an export from someone else before you apply it. A preview belongs to the admin who made it, expires after ten minutes, and Discard forgets it without a change. The uploaded file is read by a separate, short-lived process with no access to the node's secrets or state. The upload is kept for the preview only, in a private directory (`import-tmp`) under the data directory, so it works with the image's read-only root and no `/tmp`, and it is removed when the preview ends. The dnsmasq lines Pi-hole keeps in `dnsmasq.d` (and `misc.dnsmasq_lines` in v6) are read too: `address=/name/ip` becomes a record for that exact name (a `0.0.0.0`, `::` or empty target becomes a block of the name and its subdomains, for every group), `server=/domain/ip` becomes a conditional forward, `host-record=` and `cname=` become records. Plain `server=ip` lines are the upstreams Pi-hole already wrote to its setup, so they aren't repeated. Anything else is named in the header.

`wrendns import pihole PATH --compare PIHOLE` then resolves a sample of names (A and AAAA) through the Pi-hole at `PIHOLE` (`ip` or `ip:port`) and through WrenDNS at `--wrendns ADDR` (the node's resolver, `127.0.0.1:53` by default; run it with the imported configuration first, or the report shows what it answers now). The sample is the imported local names, the CNAME names and up to 20 exact deny entries; add more with `--sample NAME`. The report counts the names that agree and lists each difference. A server that doesn't answer five queries in a row is named and not asked again, and the whole comparison stops after a minute. The admin page takes the same addresses and extra names.

| Pi-hole | WrenDNS |
|---|---|
| Upstream DNS servers (`IP#port`) | `[[upstream]]` `pihole-N` in the `default` upstream group, strategy `fastest` (Pi-hole also prefers the fastest server) |
| Conditional forwarding (rev servers) | an upstream, an upstream group, and a `[[route]]` for the local domain and every reverse zone of the network (a /23 is two /24 zones), with a DNSSEC negative trust anchor |
| Local DNS records, CNAME records | `[[record]]` A/AAAA and CNAME (with the CNAME's TTL) |
| Adlists (`https://`, `file://`) | `[[list]]` named `pihole-<id>-<file>`, with `url` or `path`; switched-off ones stay with `enabled = false`; v6 allowlists become `kind = "allow"` |
| Allowed / denied domains, exact and regex | inline lists `pihole-allow-exact`, `pihole-deny-regex`, ..., one per set of groups. Exact entries match only that name (`match = "exact"`). Regexes keep `;querytype=` and `;invert` |
| Groups (Default → `default`) | `[[group]]` with exactly the lists Pi-hole gave it. A switched-off group gets no lists |
| Clients (IP, CIDR, MAC) | `[[client]]` named by the Pi-hole comment (Pi-hole stores comments HTML-escaped, so `Alex&#039;s PC` is imported as `Alex's PC`: the codes are decoded once, and the same goes for group names and adlist comments, never for domains or regexes; two devices with one name are told apart by the tail of their address, `Laptop (1.21)` or `Laptop (ee:0f)`, and a name that lost characters, a `?` or a replacement character, is listed in the import's notes), in the same groups. Clients in no group (nothing is blocked for them in Pi-hole) go to `pihole-no-group`, which has no lists |
| DHCP reservations | named devices: the MAC and IP join a matching client, or become a new one named by the host name |
| DNSSEC, rate limit, blocking mode (NULL, NXDOMAIN, NODATA) | `[dnssec] mode = "validate"`, `[ratelimit]`, each group's `block_mode` |
| Never forward non-FQDN queries (`dns.domainNeeded`, v5 `DNS_FQDN_REQUIRED`); iCloud Private Relay and Firefox canary blocking (`dns.specialDomains`, v5 `BLOCK_ICLOUD_PR`, `MOZILLA_CANARY`) | `[special] single_label_nxdomain`, `block_icloud_private_relay`, `block_firefox_canary`, written only where Pi-hole differs from the defaults |

The header lists what has no equivalent, by setting name (values, such as password hashes, are never copied):
- clients matched by host name or network interface (add their IP or MAC instead);
- the DHCP server (WrenDNS leaves DHCP to your router);
- privacy level, web-server, and other Pi-hole-only settings. From v6, only settings marked as changed from their defaults are listed;
- the `IP` blocking modes, entries switched off, and domain entries our regex engine can't run (backreferences and lookaround).

Query history, the admin password, and API tokens aren't imported. The output is a complete starting configuration: on a fresh install, use it as is next to your node settings (`wrendns run -c wrendns.toml -c pihole.toml`). Into an existing one, merge by hand: both define the `default` upstream group and group. Upstreams on the Pi-hole machine itself (`127.0.0.1#5335`, usually unbound) are flagged: keep that resolver running next to WrenDNS, or let WrenDNS take over its work: a `recursive://` upstream resolves from the root servers itself (see [Recursive resolution](#recursive-resolution-no-forwarder)), and [Coming from Unbound](#coming-from-unbound) imports its configuration. CI imports real exports from the official Pi-hole v6 and v5 images and checks the answers (`deploy/pihole-import-e2e.sh`).

## Failover with a VIP (keepalived)
Two nodes can answer for one address, the **VIP**. keepalived (VRRP) holds it on whichever node is healthy, so devices keep one DNS server address and the other node takes over when the first stops answering. This is what a Pi-hole pair does with its keepalived VIP, and WrenDNS needs nothing new for it: its DNS listeners bind the **wildcard address** (the default, `0.0.0.0` and `::`), so the node that holds the VIP answers on it, and each node also answers on its own address. A listener bound to one specific address doesn't answer the VIP.

**What hands the VIP over.** The node's check (`check-wrendns.sh` in [`deploy/keepalived`](../deploy/keepalived/README.md)) is one call to `/readyz`, which answers 200 only while the node's own listener answers a DNS probe ([`/readyz` asks the listener](#readyz-asks-the-listener)). Point your own check at `/readyz` too, not at a DNS query for `localhost`: the probe is never logged, and a query for `localhost` every two seconds fills the query log with client 127.0.0.1. A node that stops answering loses the VIP within a few seconds. So does a node in maintenance: `/readyz` answers 503 then, while the node keeps answering the queries that still arrive, which drains a node before work on it.

**Try it in Docker first.** [`deploy/keepalived`](../deploy/keepalived/README.md) runs a two-node cluster with a witness and the VIP on an internal Docker network, and [`deploy/keepalived/e2e.sh`](../deploy/keepalived/e2e.sh) proves the failover: it kills the master, times the takeover, restarts it, and puts it into maintenance. It takes about five minutes and touches no other network.

**Two nodes that must agree.** Without a cluster, keep the same settings in both files, as a Pi-hole pair does. With a cluster, the primary's settings are the cluster's, so the other node keeps only its own: `[node]`, the listeners, `[api]` and `[cluster]`. Automatic promotion of a two-node cluster needs a witness (see automatic failover in [Clusters](#clusters)); the VIP moves on health whatever the cluster decides.

### Moving a Pi-hole pair's VIP
This moves the address your devices already use. The Pi-holes keep working until you stop their keepalived, so plan a short window, and roll back if the first checks fail.

1. **Prepare two nodes.** Two Linux hosts (a Pi, a small VM) that aren't the Pi-holes, each with WrenDNS (for example [`deploy/systemd/install.sh`](../deploy/systemd/install.sh)) and keepalived (`apt install keepalived`) and `wget` (the check uses it; a minimal Pi image may lack it: `wrendns health` does the same without it). Import the Pi-hole setup with `wrendns import pihole` and check its answers with `--compare` ([Moving from Pi-hole](#moving-from-pi-hole)). Give both nodes the same `wrendns.toml`, or join them into a cluster.
2. **Check each node on its own address** before anything moves: `dig @<node address> example.com` and a name from your local records, on both nodes.
3. **Write `/etc/keepalived/keepalived.conf` on each node**, modelled on [`deploy/keepalived/keepalived/node-a.conf`](../deploy/keepalived/keepalived/node-a.conf): the VIP the Pi-holes use, the same `virtual_router_id` the Pi-holes used, the master's priority above the backup's, and a `track_script` running a copy of [`check-wrendns.sh`](../deploy/keepalived/check-wrendns.sh). Change `interface eth0` to the LAN interface of each host (it differs between hosts, and the sample's value is only for the Docker example). Use `unicast_src_ip` and `unicast_peer` if the LAN doesn't carry multicast; the peer's address goes in `unicast_peer` on each side.
   The sample sets `enable_script_security` and `script_user root`, so keepalived runs the check as root and refuses it unless the file is owned by root and not writable by anyone else. Install it that way: `sudo install -o root -g root -m 0755 check-wrendns.sh /usr/local/bin/check-wrendns.sh`, then point `script` at that path.
4. **Cut over.** On each Pi-hole, `sudo systemctl stop keepalived`: it lets go of the VIP. On the WrenDNS nodes, `sudo systemctl enable --now keepalived`. On the master, `ip -4 addr show` lists the VIP, `dig @<VIP> example.com` answers, and the answer is your new resolver's.
5. **Roll back** if anything is wrong: `sudo systemctl stop keepalived` on the WrenDNS nodes, then `sudo systemctl start keepalived` on the Pi-holes. The VIP comes back within a few seconds.
6. **Leave the Pi-holes off the VIP** once you are happy: their keepalived stays stopped or is removed, so no two nodes claim one address.

For a pair that serves several VLANs, see [Serving several networks](#serving-several-networks): the routed way (one VIP, the gateway carries the queries) and the direct way (a tagged interface and a VIP per VLAN).

To drain a node for maintenance, start a maintenance window on it (`wrendns ctl maintenance start --for 30m --reason "…"`, with an API token in `WRENDNS_TOKEN`): its `/readyz` turns 503, the VIP moves to the peer, and `wrendns ctl maintenance end` brings it back.

Caveats:
- In a container, keepalived and the node share a network namespace (the example does this). Restart them together (`docker compose restart keepalived-a wrendns-a`): a restarted keepalived leaves the node listening in a namespace that no longer carries the VIP. A host install has no such pair.
- VRRP here isn't authenticated (keepalived's `auth_pass` is deprecated, so the sample has none). Keep it on the LAN interface, and don't route it out of the LAN. To limit it further, put the two nodes on a dedicated VLAN, or on each node drop VRRP from anyone but the peer: `sudo iptables -A INPUT -p vrrp ! -s <peer address> -j DROP`.
- A move takes a few seconds. In the Docker example, the peer answered for a killed master's VIP after 3 to 7 seconds across the test runs, with up to two probes lost; a client with a second DNS server fails over the same way.

## Serving several networks
A home with VLANs (a main LAN, an IoT network, a guest network) can serve them all from one WrenDNS pair in two ways: **routed**, where the gateway carries each VLAN's queries to the pair's one address, or **direct**, where each node also has an address on every VLAN. Start with routed. Move to direct only for a reason in [Which one](#which-one).

### The routed way
Each network's DHCP hands out the pair's VIP ([Failover with a VIP](#failover-with-a-vip-keepalived)) as its DNS server, and the gateway routes the queries to it. The pair needs nothing new; the work is on the gateway.

1. **DHCP on each network hands out the VIP**, not the gateway. A network whose DHCP hands out the gateway (a UniFi network's default: `203.0.113.1` on an IoT VLAN) sends its devices' queries to the gateway's own forwarder, and WrenDNS then sees one client, the gateway, for the whole network: no per-device names, groups, rules or history. The "Client IPs appear masked" banner says so when it happens ([Seeing real client IPs](#seeing-real-client-ips)). In UniFi, set the network's DHCP **DNS Server** to the VIP (and a second server only if it is another WrenDNS node, not a public resolver, or the filtering has a hole).
2. **The gateway's firewall must allow each network to reach the VIP on port 53, UDP and TCP.** A network built to be isolated (IoT, guest) usually blocks its traffic to the main LAN, and the pair sits on the main LAN. Add an allow rule above the block, for the VIP only and for port 53 only (and 853 or 443 when you serve encrypted DNS to that network). TCP matters: answers over 512 bytes and large DNSSEC answers fall back to it.
3. **Check from a device on each network**: `dig @<VIP> example.com` answers, and so does `dig +tcp @<VIP> example.com`. A timeout on both is the firewall; an answer to `dig` only is a rule that forgot TCP.
4. **`[access] allowed_networks`** must contain each VLAN's subnet. The default list is every private range (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12 and the others in [Who can query](#who-can-query-and-how-often)), which covers them; a list you narrowed does not.

**What WrenDNS still knows about a device on another network.** The gateway routes without rewriting the source address, so the query arrives from the device's own address. That keeps:

- the address itself: the query log, the per-device history, the rate limits, device anomalies, and any group whose `networks` holds the subnet (a group per VLAN is the routed way to give each network its own filtering);
- the name the router gives it, when a `[[router]]` (UniFi, OPNsense, Home Assistant) reports its DHCP lease: the DNS names under [Groups and devices](#groups-and-devices) (`laptop.home.arpa`), a client or group matched by `hostname:<name>`, and the names shown for the address everywhere;
- the MAC the router's lease gives it: the device identity (what is this device, from its vendor), and a client keyed by MAC (`[[client]] match = ["aa:bb:cc:dd:ee:ff"]`). This last one needs the router's lease on the node that answers: WrenDNS adds the lease MACs to its address-to-MAC map for addresses the kernel's neighbor table does not hold (T24.32, ADR-1000), refreshed every few seconds and only while some client is keyed by MAC. A replica takes the leases from the primary's polls for names but does not yet use them for this map, so a MAC-keyed client behind a router matches on the node that polls the router.
- a client ID from an encrypted-DNS device (DoT, DoH, DoQ), which is in the connection, not the network.

What a router in the middle takes away:

- **The kernel neighbor table has no entry for the device.** It holds only the machines on the node's own wire; for a routed device the table holds the gateway's MAC against the gateway's address. So the MAC is never read from the wire (the `neighbor MAC` identification source), and a device with a static address that the router has no lease for has no MAC or router name at all: only its address.
- **mDNS names** (`Kitchen-HomePod.local`) do not cross a router, since mDNS is link-local multicast. Names for that network come from the router's leases, or from the gateway's mDNS reflector if you turn one on (UniFi: **Multicast DNS** per network), which repeats the announcements into the VLAN the node is on.
- **An EDNS MAC** is only trusted from a proxy you list in `[clients] trust_edns_mac_from`; a gateway does not add one.

### The direct way
The nodes are on each VLAN themselves: a tagged interface per VLAN, an address on it, and a VIP per VLAN. Then a device queries a server on its own wire, the node reads its MAC from the neighbor table and hears its mDNS announcements, and the network's DNS does not depend on the gateway. The cost is the switch, the interfaces and one more VIP to keep for every VLAN.

The listeners need nothing for this: they bind the wildcard address (`0.0.0.0` and `::`), so they answer on every interface address and every VIP. The node reads the neighbor table of every interface, joins the mDNS group on every interface (T24.32, ADR-1000), and the Networks page lists each network the node is on, marked **this node** (not inside a bridged Docker container, whose `eth0` is a container network, not a LAN; set `WRENDNS_HOST_NETWORK=1` if the container is on the host network. The list is that of the node answering the API, so through a replica it differs from the primary's). A listener you narrowed to one address answers only there.

**1. The switch port carries the VLANs tagged.** On each Pi's port, set the native (untagged) VLAN to the main LAN and add the other VLANs as tagged (UniFi: the port profile's **Tagged VLAN Management** allows the networks you pick; other switches call it a trunk). Check this first: until the port carries the VLAN tagged, nothing below can work. This is the reason an extra address on the Pi's plain `eth0` (an alias such as `198.51.100.5` or `203.0.113.5` on the untagged interface) times out from the VLAN: its frames go out untagged, onto the main LAN's wire.

**2. A tagged interface per VLAN on each node.** For VLAN 100 on `eth0`, address `198.51.100.<n>` where `<n>` is different on each node. **If `nmcli general status` works** (Raspberry Pi OS since Bookworm, and Debian with NetworkManager or a desktop):

```sh
sudo nmcli con add type vlan con-name eth0.100 ifname eth0.100 dev eth0 id 100 \
  ipv4.method manual ipv4.addresses 198.51.100.<n>/24 \
  ipv4.never-default yes ipv6.method disabled
sudo nmcli con up eth0.100
```

**On a plain Debian 12 or 13 server install** (no desktop) the network is ifupdown, not NetworkManager. Install the `vlan` package (it loads the `8021q` module; or `modprobe 8021q` and add `8021q` to `/etc/modules`) and add to `/etc/network/interfaces` (no `gateway` line):

```
auto eth0.100
iface eth0.100 inet static
    address 198.51.100.<n>/24
    vlan-raw-device eth0
```

then `sudo ifup eth0.100`.

The same for each further VLAN (`eth0.200`, `203.0.113.<n>/24`). Give no gateway to a VLAN interface (`ipv4.never-default yes` says it outright; with ifupdown, leave the `gateway` line out): the node keeps its one default route on the main LAN, and the VLAN interface answers its own network by the connected route. A default route on a VLAN interface would send the node's own upstream queries (and every reply to a client on another network) out of the wrong interface. `ipv6.method disabled` keeps router advertisements on that VLAN from giving the node addresses; drop it if you serve IPv6 there.

**3. Remove the untagged alias addresses**, the addresses added to plain `eth0` for those networks, so nothing answers on the wrong wire and the node does not hold two addresses in one subnet:

```sh
nmcli -f ipv4.addresses con show "<the eth0 connection>"
sudo nmcli con mod "<the eth0 connection>" -ipv4.addresses 198.51.100.<n>/24 -ipv4.addresses 203.0.113.<n>/24
sudo nmcli con up "<the eth0 connection>"
ip -4 addr show eth0          # only the main LAN's address is left
```

**4. Check the node on each VLAN**: `ip -d link show eth0.100` says `vlan protocol 802.1Q id 100`; from a device on that VLAN, `dig @198.51.100.<n> example.com` and `dig +tcp @198.51.100.<n> example.com` answer; on the node, the Networks page lists `eth0.100` as a network of this node, and, with `[clients] mdns` on, `journalctl -u wrendns` says `mDNS naming: listening for device announcements interfaces=3` (the main interface and two VLANs).

**5. A VIP per VLAN with keepalived.** One `vrrp_instance` per VLAN, on that VLAN's interface, each with its own `virtual_router_id` (and none the Pi-holes still use), its own VIP and its unicast addresses on that VLAN, and all of them tracking the same health check, so a node that fails gives up every VIP and the peer takes every one. Extending [the runbook above](#moving-a-pi-hole-pairs-vip), on each node in `/etc/keepalived/keepalived.conf`, one block per network:

```
vrrp_instance DNS_VIP_VLAN100 {
    state BACKUP
    interface eth0.100
    virtual_router_id 54            # one per VLAN: 53 main LAN, 54 VLAN 100, 55 VLAN 200 ...
    priority 150                    # 100 on the backup node
    advert_int 1
    unicast_src_ip 198.51.100.<n>  # this node's address on the VLAN
    unicast_peer {
        198.51.100.<m>             # the other node's
    }
    virtual_ipaddress {
        198.51.100.249/24          # the VIP of this VLAN
    }
    track_script {
        chk_wrendns
    }
}
```

[`deploy/keepalived/keepalived/node-a.conf`](../deploy/keepalived/keepalived/node-a.conf) has two such instances (the main network and a second one). Each VLAN's DHCP then hands out **that VLAN's VIP**. Do not also point a VLAN's devices at the routed address of the main LAN (`192.0.2.249`): the node would answer on the VLAN interface (it has a connected route there) a query that arrived through the gateway, so the reply takes another path than the query and a stateful firewall drops it.

**6. Close the node's other ports on the VLANs.** The wildcard listeners also answer the node's API (`[api] listen`, port 8053 by default) and its cluster port (8443) on every interface, so a device on the IoT VLAN could reach them. Bind them to the main LAN address in `wrendns.toml`, or drop everything but DNS in the node's firewall on the VLAN interfaces. With nftables (a complete table; merge the rules into yours if you already have one), allowing DNS (53), mDNS (UDP 5353, which the direct way listens to) and, if you serve encrypted DNS there, 853 and 443, and keeping VRRP for the unicast adverts:

```
table inet filter {
    chain input {
        type filter hook input priority 0; policy accept;
        ct state established,related accept
        iifname "eth0.200" ip protocol vrrp accept
        iifname "eth0.200" tcp dport { 53, 853, 443 } accept
        iifname "eth0.200" udp dport { 53, 5353 } accept
        iifname "eth0.200" icmp type echo-request accept
        iifname "eth0.200" drop
    }
}
```

Load it with `sudo nft -f /etc/nftables.conf` (and `systemctl enable nftables`).

**Try it in Docker first.** [`deploy/keepalived/e2e.sh`](../deploy/keepalived/e2e.sh) runs a pair on two isolated Docker networks with a VIP on each (one interface and one VRRP instance per network, the shape of the pair above) and checks that the listeners answer UDP and TCP on both VIPs, that both VIPs move to the peer when the master is killed or in maintenance, and that both come back. It touches no other network. It does not tag VLANs (that needs a switch); the NetworkManager and ifupdown steps above were not run from here, on any real node or anywhere else.

### Which one
- **Routed**: one VIP, nothing to configure on the nodes or the switch, and one place (the gateway's firewall) for the rules. It needs the gateway to carry DNS, a router integration to name devices and read their MACs, and an mDNS reflector for mDNS names. If the gateway is down, the networks it routes lose DNS with everything else. This is the owner's choice for now.
- **Direct**: the node reads MACs and mDNS names on every VLAN without a router integration, answers on the wire (no firewall rule, no hairpin through the gateway), and a VLAN's DNS survives a gateway restart. It costs a trunk on the switch port, an interface, an address and a VIP per VLAN per node, another VRRP instance to keep, and closing the node's management ports on every VLAN, and a Pi on the IoT VLAN is a Pi the IoT devices can reach. Choose it when a network's devices must be told apart by MAC without the UniFi integration, or when DNS must not depend on the gateway.

Both can run together: direct on the VLANs that need it, routed on the others.

## Pi-hole compatible API
Tools that already talk to Pi-hole (the Home Assistant Pi-hole integration, phone apps, dashboards) can talk to WrenDNS instead. WrenDNS answers the part of Pi-hole's API they use: the **statistics** (queries and blocked today, the percentage, cached and forwarded, clients, the top domains and clients, the upstreams, the version) and **blocking on or off** (off for a number of seconds, then back on by itself). Nothing else is reachable through it: lists, rules, groups and settings stay on [the API](#api).

It is **off by default**. An admin turns it on in **Settings → Pi-hole → Pi-hole compatible API**, which also makes its token:

- Turning it on makes the token if there is none. The token is **shown once** and only its hash is kept (a lost token is replaced with **Make a new token**; the old one stops working at once and every open session ends). **Remove the token** deletes it and turns the API off.
- The same token is Pi-hole v6's *password* and Pi-hole v5's *API token* (`auth`). It opens nothing else: it is not an API token for `/api/v1`, and an API token or a signed-in session opens nothing here.
- **Longest pause** (default 60 minutes, up to 1,440): Pi-hole's "disable" with no timer means "until enabled"; here it pauses for this long, and a longer timer is cut to it, so a phone or a script cannot leave filtering off for good. The answer says the real `timer`.
- Setting it up in Home Assistant: **Settings → Devices & services → Add integration → Pi-hole**, host and port of this server's API address (for example `192.168.1.10` and `8053`), location `admin`, SSL as the API is served, and the token as the API key. The integration tries v6 first and falls back to v5; either works. Its `Status` binary sensor, the sensors, and the switch (and the `pi_hole.disable` service with a duration) read and drive WrenDNS.
- It is served on the same listener as the rest of the API, so `[access] allowed_networks` applies, and so does HTTPS when the API listener has TLS. Failed attempts count toward the same lockout as sign-in (after five misses an address waits, 30 seconds and growing, and the first lock is in the audit log as `auth.lockout`). While it is off, or has no token, every one of these paths answers the API's ordinary 404.
- Each pause or resume made this way is the same one `POST /api/v1/blocking/pause` and `/resume` make (every node, the change marker, the audit log: `blocking.pause` and `blocking.resume`, by `token:pihole-api`, with `via: pihole-api`). Turning it on or off, making or removing the token, and changing the longest pause are audited as `pihole_api.enable`, `pihole_api.disable`, `pihole_api.token_rotate`, `pihole_api.token_revoke` and `pihole_api.settings` (never the token). A write attempt refused for a missing or wrong token or session is `pihole_api.denied` (at most one a minute per client network and ten a minute in all; nothing is audited while the API is off). A correct token is never refused because of other clients' failures from the same address. Resume ends every pause, group pauses too. A v6 session ends 24 hours after sign-in.

What it answers (the same token for both):

| Pi-hole v6 (`/api`) | Pi-hole v5 (`/admin/api.php`) |
|---|---|
| `POST /api/auth` with `{"password": "<token>"}` gives a session (`sid`, valid 300 s, renewed by each use); send it as `X-FTL-SID`. `DELETE /api/auth` signs out. | `auth=<token>` on each request |
| `GET /api/stats/summary`, `/api/stats/top_domains?blocked=true&count=10`, `/api/stats/top_clients`, `/api/stats/upstreams`, `/api/info/version` | `?summaryRaw`, `?summary`, `?topItems=10`, `?status`, `?versions` (no token) |
| `GET /api/dns/blocking`, `POST /api/dns/blocking` with `{"blocking": false, "timer": 300}` or `{"blocking": true}` | `?disable=300`, `?disable` (the longest pause), `?enable` |

The numbers are for the last 24 hours, over every node of a cluster: `queries.total` is every query, `blocked` the blocked ones, `cached` the cache answers (fresh, stale, refreshed), `forwarded` the ones sent upstream, `domains_being_blocked` the names in the active filter. Two are bounded counts: `unique_domains` counts the names among the 1,000 most queried, and `clients.total` (`clients_ever_seen`) the devices of the last 30 days up to 10,000. The statistics are cached for 10 seconds. `status` is `disabled` while any node has blocking paused for everyone (`timer` is the seconds left), `enabled` otherwise; a pause of one group does not count. The top lists and client names follow the node's privacy level. Update information is never offered (the "latest version" is empty).

Prefer v6: v5 puts the token in the address (and v6 accepts `?sid=` the same way: send `X-FTL-SID` instead), which a proxy or an access log may keep. If that happened, make a new token. The setting belongs to the node it is turned on at: in a cluster, turn it on where the tool should look (a pause made there still reaches every node). Decision record: ADR-961 in `spec/11-decisions.md`. The agent catalog has a read-only tool, `pihole_api_status`; an agent can't turn it on or make a token.

## Coming from Unbound
`wrendns import unbound /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf -o unbound.toml` turns an `unbound.conf` into WrenDNS configuration (API-903, ADR-1203). Give the main file first, then the files it includes. The output is checked to load before it's written. The same import is in the web UI, **Settings → Pi-hole and Unbound → Import from Unbound** (admins only; agents can't import): choose the files together, read the preview, and apply it as one change, which the audit log records as `import.unbound`.

Only the files you give are read. An `include:` of any other file, an unknown option, and an option without an equivalent are listed with their file and line, and never stop the import.

| Unbound | WrenDNS |
|---|---|
| `forward-zone` for `.` (`forward-addr`, `forward-tls-upstream`, `IP@port#name`) | `[[upstream]]` `unbound-N` in the `default` group, strategy `fastest`; the name after `#` becomes `tls_server_name` |
| no `forward-zone` for `.` | a `recursive://` upstream: WrenDNS resolves from the root servers itself |
| `forward-zone` for a domain | an upstream group and a `[[route]]` (a forward on the Local DNS page) |
| `stub-zone` (`stub-addr`) | a `recursive://` upstream with `stub_zone` and `stub_servers`, and a route. A server on this machine is allowed for that zone only |
| `qname-minimisation`, `use-caps-for-id`, `do-ip6: yes`, `do-not-query-localhost: no` | `[upstream.recursive]` `qname_minimization`, `case_randomization`, `ipv6`, `allow_local_servers` |
| `local-data`, `local-data-ptr` | `[[record]]` |
| `local-zone` `static` | a `[[zone]]` with its records: other names in it are NXDOMAIN |
| `local-zone` `redirect` with an address | a `$dnsrewrite` rule: the zone and every name below it get that address |
| `local-zone` `always_nxdomain`, `refuse`, `always_refuse`, `always_nodata` | `$dnsrewrite` rules with NXDOMAIN, REFUSED or no data. `deny` is answered REFUSED, not with silence |
| `local-zone` `transparent`, `typetransparent`, `nodefault` | nothing needed: only their records are imported |
| `auto-trust-anchor-file` | `[dnssec] mode = "validate"`; the built-in root keys follow the root's changes (RFC 5011) |
| `trust-anchor-file`, `val-permissive-mode`, `domain-insecure`, `aggressive-nsec: no` | `trust_anchors_file`, `mode = "permissive"`, `negative_trust_anchors`, `aggressive_nsec = false` |
| `cache-min-ttl`, `cache-max-ttl`, `cache-max-negative-ttl`, `prefetch`, `serve-expired` and its TTLs, `msg-cache-size` + `rrset-cache-size` | `[cache]` (one size for both) |
| `access-control` | `[access] allowed_networks`; a refused network inside an allowed one is cut out of it, and everyone else is refused |
| `answer-cookie: yes`, `edns-tcp-keepalive: yes` | `[edns] cookies`, `keepalive` |
| `pad-responses: yes` or `pad-queries: yes` | `[edns] padding`: one switch for both |
| `auth-zone` for `.` (unless `for-upstream: no`), without a `forward-zone` for `.` | `local_root = true` on the `recursive://` upstream: a verified copy, fetched from the root servers and not from the sources in the file |
| `private-address`, `private-domain` | the default group's `rebinding_protection` and `rebinding_allow` |

**Worth knowing:**
- In the web UI, allowed networks and cache settings are shown but not applied: nobody is let in by an import, and the cache is each node's own setting. The file from the command line holds them.
- `prefetch` and `serve-expired` are off in Unbound unless you turn them on, and on in WrenDNS. The import says so when the file does not set them.
- Unbound pads encrypted messages unless `pad-responses` and `pad-queries` are off; WrenDNS pads only when you turn it on.
- A `cookie-secret` is not imported or shown: WrenDNS makes its own.
- In a cluster, an import that turns on cookies, padding, keepalive or the copy of the root zone waits until every node runs a version that knows them.
- Listeners, any other `auth-zone`, `rpz`, `view`, `dnstap` and rate limits are not imported; the notes say where each one is set.

**Names that never leave the network.** Unbound answers a list of special names itself (RFC 6761, RFC 6303). WrenDNS does the same for `localhost`, `invalid`, `onion`, `resolver.arpa`, and the reverse names of private, loopback, link-local, `100.64.0.0/10` and documentation addresses, `255.255.255.255` and `::` ([Special names](#special-names)). What you configure for one of them wins. These it does **not** answer itself, because networks use them, so they go upstream unless you add a rule:

| Name | RFC |
|---|---|
| `test` | RFC 6761 |
| `home.arpa`, when it is not your device domain or a zone | RFC 8375 |

To keep one at home, add a rule to a list, for example `||test^$dnsrewrite=NXDOMAIN;;`.

## Moving from Technitium
`wrendns import technitium http://192.168.1.2:5380 -o technitium.toml` reads a running Technitium DNS Server through its API and writes WrenDNS configuration. In Technitium, create an API token (Administration → Sessions → Create Token). Pass it in `TECHNITIUM_TOKEN`, or in a file with `--token-file`; it's never a command-line argument, so it doesn't show up in `ps`. The output is checked to load before it's written, and the token never appears in it.

| Technitium | WrenDNS |
|---|---|
| Forwarders (UDP, TCP, TLS, HTTPS; `name (ip:port)` pins the address) | `[[upstream]]` `technitium-N` in the `default` group; concurrent forwarding becomes `parallel` with the same fan-out |
| Primary zones | `[[record]]` A, AAAA, CNAME, PTR, TXT, MX, SRV, with their TTLs (SOA and apex NS aren't needed) |
| Forwarder zones (conditional forwarding) | upstreams by priority, a group, and a `[[route]]` for the zone. A negative trust anchor applies unless every forwarder of the zone validated |
| Block list URLs (`!` = allow list), blocked and allowed zones | `[[list]]`; the zones become inline lists `technitium-blocked` / `technitium-allowed` (subtree, like Technitium) |
| Blocking type (NXDOMAIN, custom address) | each group's `block_mode` |
| Advanced Blocking app groups | `[[group]]` with the group's URL lists (shared when groups use the same URL), names, and regexes. The group for `0.0.0.0/0` becomes `default`; other networks become the group's `networks`. Server-wide lists apply to every group |
| Blocking bypass list | a `technitium-bypass` group with those networks and no lists |
| DHCP reservations | named devices (MAC and IP) |
| DNSSEC validation, per-address rate limit, saving the cache | `[dnssec]`, `[ratelimit]` (queries per minute), `[cache] persist` |

The header lists what isn't imported:
- secondary and stub zones;
- forwarders given only by name;
- record types we don't serve locally;
- groups chosen by listener or DoH host name;
- per-list blocking answers;
- the DHCP server;
- encrypted listeners (set them up under Encrypted DNS for your devices);
- recursion ACLs, TSIG, zone transfers, the outgoing proxy, and other apps.

Technitium's backup files use a private binary format, so the importer reads the documented API instead (ADR-062). CI runs it against the official Technitium image (`deploy/technitium-import-e2e.sh`).

## Versions and updates
Every build says exactly what it is, the same way on every architecture:
```
$ wrendns --version
wrendns 0.1.0-edge.64 (commit 3f46fd4, built 2026-10-05T12:00:00Z, channel edge, aarch64-unknown-linux-musl)
```

**Version formats:**
- releases are `0.1.0`;
- builds of `main` are `0.1.0-edge.<run>`;
- a local build is the crate version with a `-dev` suffix (for example `0.8.0-dev`) and its commit. Its peers read it as that version, so a cluster of local builds passes the version gates.

The same build identity, and how the node was installed (`native`, `container`, or `helm`), shows in the web UI's sidebar (with the node's name and, in a cluster, whether it's the **primary** or a **replica**: changes saved on a replica's UI go to the primary) and **Settings → System → Version and updates**, in `GET /api/v1/system/info` (`build`, `update`), in `wrendns_build_info{version,commit,channel,target}`, and on the Cluster page for every node.

**Update checks:**
- **How:** at an interval (below), a node reads its channel's `releases.json` (published with every release, signed with the release key) and compares versions: `up_to_date`, `available`, `newer` (a dev build), or `unknown` (not checked yet, or failing). An index whose signature doesn't verify is ignored.
- **When:** a minute after the node starts, then every hour on the edge channel and every 24 hours on stable, or at `[updates] check_interval_secs` (900 to 604800 seconds; set it under **Settings → System → This node's logs and updates → How often to look for a new build**, 15 minutes to 7 days). A failed check is tried again after the interval or an hour, whichever is shorter. The interval applies on reload, with no restart. To look now, an admin clicks **Check now** under **Settings → System → Version and updates** (`POST /api/v1/system/update-check`). It's handy on the edge channel, which publishes several builds a day. Clicks less than a minute apart show the last result without fetching again. Nothing is installed.
- **In a cluster the primary is the source** (issue #323, ADR-1125 point 31): every node shows the newest release the primary verified, with the time the primary checked it, so every node's page says the same and the Update cluster button shows on all of them together. The primary publishes it in its heartbeat. **Check now** on a replica makes the primary read the index (within the one-minute limit, shared by every caller), and opening the update plan, or asking for one, makes the primary read it first when its last check is a minute old or more; the plan is always the primary's own, made from an index it verified itself. A replica never installs or trusts anything because of what it shows. The primary's `check_interval_secs` decides how fresh the shown release is. During a rolling upgrade a node whose primary is from an older build (which sends no release) shows its own index, as before. On a single node nothing changes except the interval setting.
- **Where it shows:** an **update** pill next to the version in the sidebar, the Version and updates panel (with the step for your install), the Cluster page (each node's version), and `wrendns_update_available` (1 when an update exists).
- **Air-gapped:** `[updates] check = false` means nothing leaves the node; `[updates] index_url` points at a mirror (still verified with the built-in key).

**Checking what you run** (NFR-005):
- **Binaries:** `SHA256SUMS` is signed with the release key (minisign; `install.sh` and `wrendns self-update` check it for you). The public key is `deploy/release/wrendns-release.pub`.
- **Images** are signed with [cosign](https://docs.sigstore.dev/) through GitHub's keyless signing: the signature names the repository's image workflow, and is in Sigstore's public log.
  ```sh
  cosign verify ghcr.io/wrendns/wrendns:<version> \
    --certificate-identity-regexp '^https://github\.com/WrenDNS/wrendns/\.github/workflows/image\.yml@' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```
- **What's inside:** each binary carries its dependency list (`cargo audit bin wrendns` reads it), and every release has a CycloneDX SBOM per binary (`wrendns-<arch>-linux.cdx.json`, listed in the signed `SHA256SUMS`).
- **Rebuilding:** a release builds the same bytes from the same commit. The build date in `--version` is the commit's time. To compare, build the Dockerfile's `bin` stage with the build arguments `--version` shows (`WRENDNS_BUILD_VERSION`, `WRENDNS_BUILD_COMMIT`, `WRENDNS_BUILD_DATE`, `WRENDNS_BUILD_CHANNEL`) and `SOURCE_DATE_EPOCH` set to the commit's Unix time, then compare checksums. A nightly job builds every commit twice from scratch and fails if the two differ. The Dockerfile compiles the crates.io dependencies in their own layer, which depends only on the manifests, `Cargo.lock` and the toolchain pin, so a change to the workspace's own sources reuses it. That layer carries its own timestamp, `DEPS_DATE_EPOCH`: the commit time of the last change to those inputs, which `deploy/image/deps-epoch.sh` prints from a clone with full history (a shallow clone gets the commit's own time). The image workflow passes it, so the layer's cache key holds from one commit to the next. To rebuild a published image's binary byte for byte, pass the same `DEPS_DATE_EPOCH` as well; left out, it defaults to `SOURCE_DATE_EPOCH`, which is what the nightly check does, and the same commit still gives the same bytes either way. The image workflow also keeps each architecture's build cache in the GitHub Actions cache (scope `image-<arch>`), written only by runs on main, on tags and by hand, never by a pull request; it only speeds a build up, and a build without it gives the same bytes.

On a native node whose update helper is installed, the panel's **Update cluster** (or **Update this node**) button is the way; the command waits under *Update by hand instead*. For the other installs the panel shows the step:
- **Native:** `sudo wrendns self-update --restart` (`--channel edge` for edge nodes; a node on an older build defaults to stable, so it needs the flag).
- **Container:** `docker compose pull && docker compose up -d`.
- **Helm:** `helm upgrade`, or bump the chart version in your GitOps values.

In a cluster, upgrade replicas first.

**The check** (T27.11): Settings → System has *Check for new builds* (`[updates] check`) for this node, and *How often to look for a new build* (`[updates] check_interval_secs`: the default, 15 minutes, 1 hour, 6 hours, 24 hours or 7 days). Admins change them; turning the check on or off applies after a restart of the node, the interval at once. Both belong to the node; in a cluster set the interval on the primary. API: `PUT` and `DELETE /api/v1/updates-settings/{node}`, and `GET /api/v1/node-settings` for the state of this node.

## Upgrading to WrenDNS

<!-- rebrand:keep-start -->
TelltaleDNS is now **WrenDNS** (T33.2, ADR-1026, ADR-1028). The command, the paths, the service, the container image, the Helm chart, the environment variables and the metrics changed with it. The old names keep working for **one release**, each with a warning that says what to use, so you can upgrade now and tidy up later. Then they are removed.

| Before | Now | Until the release after the rename |
|---|---|---|
| `telltale` (the command) | `wrendns` | `telltale` is a link to `wrendns` and prints a deprecation warning |
| `/etc/telltale/telltale.toml` | `/etc/wrendns/wrendns.toml` | read when the new file doesn't exist, with a warning |
| `/var/lib/telltale` | `/var/lib/wrendns` | used when the new directory doesn't exist and the old one does |
| `telltale.service`, user `telltale` | `wrendns.service`, user `wrendns` | the migration script moves both |
| `TELLTALE_*` environment variables | `WRENDNS_*` | read when the new name isn't set, with a warning; the new name wins when both are set |
| metrics `telltale_*` | `wrendns_*` | `/metrics` exports both; the bundled dashboards and alerts use `wrendns_*` |
| header `X-Telltale-Reason`, `X-Telltale-Client`; cookie `telltale_session` | `X-Wrendns-Reason`, `X-Wrendns-Client`; `wrendns_session` | both are read, so open sessions stay signed in and agent scripts keep working; responses carry both backup headers |
| Kubernetes label `telltaledns.io/group` | `wrendns.com/group` | read as well while `[kubernetes] label` is the default |
| `probe.telltale.invalid` | `probe.wrendns.invalid` | both are recognised as the node's own probe |
| container image `ghcr.io/paimonsoror/telltale` (upstream's) | `ghcr.io/wrendns/wrendns` | none: pull the new name |

**A cluster can be upgraded node by node.** The nodes of both versions talk to each other: the cluster certificates keep their names while any node may still be old (and each version accepts the other's), and nothing on the wire between nodes changed spelling. Upgrade replicas first and the primary last, as before. `deploy/cluster3/e2e.sh` checks this with an image from before the rename (check **l**): DNS answers on at least two nodes throughout, and no one signs in again.

What stays as it was, because it is stored in files you already have: backup files and their format name, the secrets key format, the audit chain, and the API token prefixes. A backup made before the rename restores on the new version.

### Native install (systemd)

Run the installer again (`sudo sh install.sh`). It installs the new binary and then migrates the old install. **Don't use the old `telltale self-update` for this upgrade**: it looks at upstream's TelltaleDNS releases, not this project's, and would install that over your data. Use `install.sh`. To do the migration alone, or to see what it would change first:

```sh
sudo sh deploy/systemd/migrate-from-telltale.sh --dry-run    # says what it would do, changes nothing
sudo sh deploy/systemd/migrate-from-telltale.sh              # does it
```

Before it stops anything it checks that `/etc/wrendns` and `/var/lib/wrendns` aren't in the way, and if a later step fails it starts the old service again, so DNS isn't left stopped. It stops `telltale.service` (and any `telltale-*.service` unit of yours that runs as the `telltale` user, such as a witness; their `User=` and `Group=` are changed to `wrendns` and the units started again); renames the `telltale` user and group to `wrendns` (the same IDs, so every file keeps its owner); moves `/var/lib/telltale` to `/var/lib/wrendns` and `/etc/telltale` to `/etc/wrendns`; renames `telltale.toml` to `wrendns.toml` and rewrites the old paths inside it (the original is kept as `wrendns.toml.pre-wrendns`); installs `wrendns.service` from your old unit, so your edits and drop-ins carry over (with `TELLTALE_` variables renamed); keeps a copy of the old unit in `/etc/wrendns/pre-wrendns/`; and starts the new service if the old one was running. The old paths stay behind as links, and `/usr/local/bin/telltale` becomes a link to `wrendns`, so a keepalived check, a cron job or a script that still names them keeps working; it lists the keepalived files that do. It lists any other file that still names the old user, unit or command (under `/etc/systemd/system`, `/usr/local/sbin`, `/etc/cron.d` and `/etc/sudoers.d`: scripts, `sudo -u telltale` rules) and leaves it for you to change. `install.sh` keeps the unit the migration carried over; it writes its stock unit only on a fresh install. Running it again changes nothing. If `/etc/wrendns` or `/var/lib/wrendns` already holds files, it stops and says so instead of mixing the two.

To roll back (as root), in this order:

```sh
systemctl stop wrendns && systemctl disable wrendns
rm /var/lib/telltale /etc/telltale                  # the links the migration left; the directories move back next
mv /var/lib/wrendns /var/lib/telltale
mv /etc/wrendns /etc/telltale
usermod -l telltale wrendns && groupmod -n telltale wrendns
rm /usr/local/bin/telltale && mv /usr/local/bin/telltale.pre-wrendns /usr/local/bin/telltale
mv /etc/telltale/pre-wrendns/telltale.service* /etc/systemd/system/
rm /etc/systemd/system/wrendns.service && rm -rf /etc/systemd/system/wrendns.service.d
systemctl daemon-reload && systemctl enable --now telltale
```

The config file inside is `wrendns.toml` (the original is `wrendns.toml.pre-wrendns`): move that back to `telltale.toml` too (`mv /etc/telltale/wrendns.toml.pre-wrendns /etc/telltale/telltale.toml`; remove the `telltale.toml` link first). A `telltale-*.service` unit of yours that was changed is kept as `<name>.pre-wrendns` next to it.

### Docker Compose

Take the new `compose.yaml` and `wrendns.toml` (the image is `ghcr.io/wrendns/wrendns`; the project is named `wrendns`). Stop the old project first (`docker compose down` in the old directory) so two projects don't fight over port 53, and keep your `./data` directory: it is mounted at `/var/lib/wrendns` now and is read as it is. A setup that keeps its data in a named volume should copy it once: `docker run --rm -v <old volume>:/from -v wrendns-data:/to busybox cp -a /from/. /to/`.

### Helm

The chart is `wrendns` now. Resource names come from the release name and the chart name, so an existing release named `telltale` would get new names (and a new StatefulSet and volumes) unless you keep the old ones. Upgrade in place with the old names pinned:

```sh
helm upgrade telltale oci://ghcr.io/wrendns/charts/wrendns --version <version> --reuse-values \
  --set nameOverride=telltale --set fullnameOverride=telltale
```

(The selector labels of a StatefulSet can't change, so `nameOverride` keeps `app.kubernetes.io/name` as it was.) Or install a new release named `wrendns` and restore a backup into it. Namespaces and pods labelled `telltaledns.io/group` keep their groups while `[kubernetes] label` is the default.

### Monitoring and automation

Move your own dashboards, alert rules and recording rules from `telltale_*` to `wrendns_*` within the release: the old names stop being exported after it. The bundled Grafana dashboard (`deploy/grafana/wrendns-dashboard.json`), the Helm chart's rules and `deploy/prometheus/wrendns-slo-rules.yaml` already use the new names. Scripts that send `X-Telltale-Reason` should send `X-Wrendns-Reason`. The Home Assistant integration has its own breaking change: see its [changelog](../integrations/home-assistant/CHANGELOG.md).
<!-- rebrand:keep-end -->

## Backups and moving to a new machine
```sh
wrendns backup create -o pi.ttbk               # safe while WrenDNS runs
wrendns backup create --include-qlog -o pi.ttbk # also the query log (can be large)
wrendns backup create --secrets-passphrase-file pass.txt -o pi.ttbk  # with the stored secrets, encrypted
wrendns backup show pi.ttbk                     # check it and list what's in it
wrendns backup restore pi.ttbk                  # on the new machine, WrenDNS stopped
wrendns backup restore --secrets-passphrase-file pass.txt pi.ttbk  # a backup that holds secrets
```
Admins can also make one in the web UI (**Settings → System → Backup**) or with `GET` / `POST /api/v1/backup` from a signed-in session (a backup holds the user database, so an API token, HTTP Basic or an agent token gets `403`; for scripts and cron run `wrendns backup create` on the node). **Opt-in `backup:read` token scope:** an admin signed in to the web UI can tick **Also let this token download backups** when making an `admin` user token (`POST /api/v1/tokens` with `"scope": "admin", "backupRead": true`, from a session). That token may call `GET` and `POST /api/v1/backup`; **a backup holds every password hash, and with a passphrase every stored secret, so the token can download all of it**. The scope is never in a default or a preset, an agent token or a companion can never hold it, a token can never grant it, and the audit log records the grant (`token.create`, `backupRead`) and each download (`backup.create`, `viaToken`). Each one is recorded in the audit log as `backup.create`. `GET` leaves out the query log and the stored secrets; `POST` takes `{"includeQlog": true, "passphrase": "..."}` (see [Stored secrets in a backup](#stored-secrets-in-a-backup)). The query log is included from the web UI only when it is under 256 MiB; the command has no limit.

**In a backup:**
- the config files the node was started with;
- users (password hashes, two-factor secrets) and API tokens;
- devices, names, and forwarded domains made in the UI;
- the audit log, statistics history, and anomaly baselines;
- the query log, with `--include-qlog`.

**Left out:**
- sign-in sessions (everyone signs in again);
- [stored secrets](#stored-secrets) unless you give a passphrase ([below](#stored-secrets-in-a-backup)), and always the node's secrets key: they're encrypted with a key no backup holds, so a restored node without the passphrase has none (set them again);
- downloaded lists, compiled snapshots, and the cache, which are rebuilt;
- the cluster identity and its CA key. A restored cluster member starts on its own: run `wrendns cluster init` or join it again;
- certificates that WrenDNS got by itself, their keys and the Let's Encrypt account. A restored node orders new ones only after an admin used **Renew now** ([below](#certificates-for-your-own-names));
- the DHCPv4 lease store and its side files (`data/dhcp.db`, `data/dhcp-record.json`, `data/dhcp-first-start`, `data/dhcp-settle.json`). A restored node waits before it gives out addresses: see [Restoring a single-node DHCP server](#restoring-a-single-node-dhcp-server) below.

The file is zstd-compressed tar with a manifest of BLAKE3 checksums, written owner-only (`0600`); keep it private.

**Restore:**
- **Companions that set their own DNS names** come back on hold: their records are answered, and nothing about them changes until an administrator confirms each. One that you removed after the backup was made is among them, and WrenDNS can't tell which.
- Every file is checked before anything is written, so a damaged or truncated backup changes nothing.
- Existing files are only replaced with `--force`.
- Data goes back to the directory it came from, or `--data-dir`. Config files go back where they were, or `--config-dir`.
- It refuses while WrenDNS is running on that data directory (it can't take the directory's lock): stop the service first.
- Files are given the data directory's owner, so a restore run as root works for the `wrendns` service user.
- If you restore into a different data directory, the restored config still names the old one: restore says so, and you set `data_dir` (or add a small file that does).

### Stored secrets in a backup
A backup carries the [stored secrets](#stored-secrets) only when you give a passphrase of at least 12 characters (the command takes it from `--secrets-passphrase-file FILE` or `--secrets-passphrase-stdin` (the first line), or asks for it on the terminal with `--secrets-passphrase-prompt`, twice and not shown; never as an argument or a variable). The secrets are encrypted into `data/secrets.enc` with ChaCha20-Poly1305, under a key made from the passphrase with Argon2id (19 MiB, 2 passes, 1 lane; the salt, nonce and these costs are in the manifest). Without a passphrase the command, the API (header `X-Wrendns-Backup-Secrets: omitted; count=N`) and the web UI all say "N stored secrets were left out". The backup also warns when the configuration files, or entries made in the UI or API, hold a credential inline: a backup copies those as they are (a stored secret or a credential file keeps one out).

### Restoring a single-node DHCP server
On a **single node** that serves DHCPv4 (`[dhcp] enabled = true`), two restore cases are a **documented exception** (`docs/design/dhcp.md` §4.5 A6, rows C13, C14 and C18; ADR-1132 point 17) when performed **without** the typed **Mark lease store restored** action:

1. **Restoring from an old disk image** (or restoring an older copy of the data directory / SD card outside `wrendns backup restore`). Because the restored image carries a matching older `dhcp.db` and `dhcp-record.json` from the same snapshot, the node cannot tell from disk alone that newer leases were handed out after the image was taken.
2. **Rebuilding or restoring from a configuration backup taken before a raise of a pool's lease time** (`lease_time_secs`). Because a single node's disk holds its configuration too, the restored backup carries the older, shorter lease time with no `previous_lease_time_secs`, so the long safety wait (`Wl`) is computed from the shorter value while devices on the LAN still hold leases of the longer time.

**What can happen:** no extra automatic wait is added for a disk image or a copied directory, and the wait after `wrendns backup restore` can be too short for the second case, so **one IPv4 address can be handed out to two devices at once** until the earlier lease expires or conflict detection catches it.

**How to restore safely:** after restoring a disk image, data directory, or configuration backup on a single-node DHCP server (and after updating `lease_time_secs` if the backup predated a lease-time raise), open **DHCP → Safety wait actions** and run the guarded typed action **Mark lease store restored** (`dhcp-store-restored`) before handing out new addresses. That starts the long safety wait (`Wl`), holding back new grants while existing clients continue renewing.

`wrendns backup restore` writes `<data_dir>/dhcp-restore-note` itself. When the DHCP server next starts, it waits (`Wl`), with the restored configuration's lease time, and removes the note. It does so also when DHCP was off and you turn it on later. An admin can end the wait with **End long wait early** (`dhcp-wait-end`), only when certain that no device holds a lease that the node does not know.

- **Format.** A backup with secrets is format version 2, which builds before this one refuse; one without stays version 1, so older builds still restore it. `wrendns backup show` says which and how many.
- **Restore** needs the passphrase (`--secrets-passphrase-file`, `--secrets-passphrase-stdin`, `--secrets-passphrase-prompt`) or `--skip-secrets` (everything else is restored, and you enter the secrets again). A version 2 backup with neither is refused before anything is written, and so is a wrong passphrase ("wrong passphrase or damaged archive"). The secrets are stored under the restored node's own key, taken from the same place the server takes it: `WRENDNS_SECRETS_KEY`, `[node] secrets_key_file` in the files you give with `-c` (without `-c`, in the configuration files that are in the backup, which are the ones the restored node starts with; a `sudo` that drops `WRENDNS_SECRETS_KEY` is the reason to give `-c`), or `secrets.key` in the data directory (made if there is none, and given the data directory's owner, so a restore run as root works for the `wrendns` service user). A configured key that can't be read stops the restore rather than making another; it prints which key (its source and `key_id`) it used. The restored rows are stamped again from the start, as this node's own. A restore refuses a backup that asks for more than 256 MiB, 10 passes or 8 lanes of key derivation.
- **Nothing in the file can be changed without the passphrase.** The configuration files, the databases, the list of entries and the node's name are part of what the encryption authenticates, so a backup edited by someone who doesn't know the passphrase (to point a router's URL at their own host, say) is refused as "wrong passphrase or damaged archive". An edited backup restores only with `--skip-secrets`.
- **At the terminal,** `--secrets-passphrase-prompt` turns the echo off with `stty` and turns it on again when it finishes or fails; if the process is killed while asking, run `stty echo`.
- **Through the API,** `POST /api/v1/backup` with a passphrase is for an admin's signed-in session that signed in within the last 10 minutes (403 `reauth_required` otherwise; the web UI then asks for the password again), over HTTPS or from the node itself (403 `insecure_transport`; `[api] allow_secrets_over_http` lifts that), never an agent token. One key derivation runs at a time on a node: a second backup with a passphrase gets 429 until it finishes (before any work is done). On a cluster replica a backup with a passphrase is refused (409): make it on the primary, which holds the same secrets and is the node that raises the alert. An API token, even an admin's, can't make one: run the command on the node.
- **Audit and alert.** `backup.create {secretsIncluded, count}` (never the passphrase). A backup that carried secrets raises the alert condition `secrets_exported` (once per backup).
- **Keep the passphrase apart from the file.** Anyone with both can read every secret in it. There is no way to recover the secrets from a backup whose passphrase is lost; the rest of it restores with `--skip-secrets`.

**Query history** (T27.11): the backup page's *Include the query history* choice is the same as `--include-qlog` on the command line. A backup with the history can be over 256 MiB, and the API then refuses it.

## Guarded changes
Some settings can lock every admin out, put passwords on the wire, re-encrypt your stored secrets, or replace a node's configuration: the listeners (`[[listen]]`), the API address, its TLS certificate and trusted proxies (`[api]`), the secret key and the directories secret files may be read from, `allow_secrets_over_http` and `allow_insecure_basic`, the watchdog and the file paths the server reads, a node's name and data directory, and the cluster actions (init, join, leave, Git source). The web UI changes them only through one framework, **guarded changes** (ADR-914, ADR-956); each setting's own form (Settings, Cluster) uses it, and **Settings → System → Guarded settings** shows what is pending on a node and, where a change needs a restart, **Restart now**.

- **Who.** Admins, from an interactive session. An AI agent token is refused whatever its scopes (403 `agent_not_allowed`; there is no tool, plan or scope), any other API token is 403 `reauth_required` with a hint to the file or the CLI, and operators and viewers see no control. The server checks all of it.
- **Two requests.** First a **review** (`POST /api/v1/guarded/{id}/preview`): what the change does, which node it reaches, the checks that failed, warnings, a red "weakens security" mark when it does, and the **phrase** to type (the node's name and the setting, for example `pi-a listen`; in a cluster the name is the node's ID, since a site label is shared by every node in the site). The review changes nothing, is bound to you, the node, the value and the configuration version, and lives 5 minutes (a changed value is 409 `preview_stale`). Then the change (`POST /api/v1/guarded/{id}`) with the preview ID, the phrase (the server compares it) and a reason. Five failed phrases or tokens in ten minutes block the session (429).
- **A change that weakens security** (adding a secret-file directory or a trusted proxy, turning on `allow_secrets_over_http` or `allow_insecure_basic`, turning off the watchdog, removing or downgrading TLS, moving the API from loopback to a wider address) also needs a sign-in within the last 10 minutes (403 `reauth_required`; the UI asks for your password again).
- **How it takes effect.** *Immediate*: written and applied by the same reload the API uses; a failed reload keeps the previous configuration. *Window* (the listeners, the API address, TLS, trusted proxies): applied as pending next to the old sockets and kept only if you confirm it **through the new address** within `[api] confirm_window_secs` (default 120, 30 to 600, file-only): the answer carries a single-use token that the UI puts in the new address's `#fragment` (never sent to a server or a log); if you cannot reach the new address you do nothing, and the change rolls back, audited with the reason (`expired`, `cancelled`, `commit_failed`, `bind_failed`). One pending change per node. A window change that opens DNS sockets has no new address to confirm through: the node sends its own test query (`probe.wrendns.invalid`, A) to each new socket over its own protocol, at once and every 5 seconds while the window is open and once more when you confirm, and Confirm is accepted only when every one is answered (on a listener that needs a device key, the gate's refusal is the answer); a failing probe refuses the confirm with a 403 naming the listener and the error, and does not count toward the five failed confirmations. The countdown shows each probe's last result and how many other hosts have sent a query to the new socket (distinct clients, other than the node itself, at most 64 per socket); that count is shown and never required. `GET /api/v1/guarded/pending/{id}` (the confirm token in the `X-Confirm-Token` header, or the same admin's session; never an agent) returns the seconds left and those lines. *Staged*: written at once, applied at the next start, listed as "pending restart". *Action* (cluster init, join, leave, Git, restart): one operation with its own preview, phrase and audit.
- **Restart now.** Offered only where a supervisor will start the node again, **declared** by `WRENDNS_SUPERVISOR=systemd|docker|kubernetes|none` (set by the shipped unit, Compose bundles and Helm chart; nothing is guessed from other variables). It has its own phrase (`pi-a restart`), needs a sign-in from the last 10 minutes, is audited before the node exits, and drains for at most 5 seconds and exits with status 75. The node cannot check that your supervisor restarts it; the page says so.
- **Probation.** A node that starts with a staged or restored change marks it on probation and drops it after two starts that did not become healthy (the API bound, its own DNS answering, the secret store unlocked), so a bad value never crash-loops the node.
- **A file wins.** A value a configuration file sets cannot be changed here (409 `set_by_file`); the control says "set by file". `[auth.oidc] disable_local_login` and `allowed_admin_networks` stay in the file.
- **Clusters.** Every guarded setting belongs to one node, named by its node ID; Settings → System → Guarded settings has a node picker for a change on another node, and shows the other nodes' pending, restart and outcome items; there is no "all nodes" change. Only the primary forwards a request for another node, with an assertion signed by the cluster key that the target checks again itself; the pending change and its confirmation stay on the target, and the entry is recorded through the primary (409 `primary_unreachable` when it cannot be reached).
- **Audit and alert.** `settings.guarded`, `settings.guarded_rolled_back`, `settings.guarded_refused` (no values) and `settings.guarded_restart`; the alert condition `guarded_setting_changed` goes out on a change and on its outcome.

### Listeners
Settings, System, Listeners (admins edit; operators and viewers read) changes the addresses and ports this node answers DNS on: the `listen` setting (T27.14c; ADR-914, ADR-956, ADR-1090, ADR-1098). The value is the node's whole list, replaced as a list: for each listener `proto` (`udp`, `tcp`, `dot`, `doh`, `doh3`, `doq`), `addr`, for the encrypted ones `tls` (`cert` and `key`, absolute paths of regular files on the node, not symbolic links, not a path the credential rules refuse; the preview shows the names and the expiry and never the contents), for DoH and DoH3 a `path`, and the two connection limits. `proxyProtocol` and `requireClientId` are refused with a sentence naming where each is set (the file; Settings, System, Listener access). A file that sets any `[[listen]]` wins and locks the card (409 `set_by_file`); on Kubernetes the Helm chart writes `[[listen]]`, so the card is read-only there, and Service and pod ports belong to the chart.

- **Window and proof.** The change is applied as pending: each new listener is bound next to the running ones (a changed listener, or a specific address that overlaps a wildcard on the same TCP or QUIC port, is first tried on a temporary port, and swapped onto the real one at the commit, a gap of a few milliseconds on that one listener), and the node asks each new listener a test question itself right away and every 5 seconds. **Confirm** is enabled when every one is answered (on a gated listener the gate's own refusal is the answer); the number of other hosts that have used a new listener is shown and never required. The API does not move, so you confirm on the page you applied from. If you do not confirm, or the file starts to set `[[listen]]`, the new sockets close and the old ones were never touched, so DNS keeps answering throughout.
- **Rules.** A listener may not take a port of `[api] listen`, `[api] http_redirect`, `[telemetry.metrics] listen` or `[cluster] listen` (the review names the setting). For each address family and transport (UDP, TCP) on which the node answers on port 53 today, the new list must keep one (409 `would_disconnect_you`, saying which); an empty list is refused too. A node that does not run port 53 is not held to it, and moving DNS off port 53 stays a file change. A witness has no listeners to change.
- **Removing is said out loud.** A removed address stops answering when you confirm; the review warns and names it, and offers **Add only (recommended)** as the first choice for a change that adds and removes: add the new listener now, point your clients at it, remove the old one in a later change.
- **The device key gate.** A new listener starts on its default (`require_client_id` unset, ADR-1090) judged with fresh facts about this host, and the review says what each gate will be and why; an explicit setting on an address that is removed is dropped, and named. If this host's addresses change between the review and the confirm, the confirm is 409 `preview_stale` and you review again. A Listener access change is refused (409 `guarded_change_pending`) while a listener change is pending.
- **Weakening.** The change is marked in red and needs a sign-in from the last 10 minutes when it removes TLS from an address that stays served, replaces a gated encrypted listener with an ungated one of its protocol, or adds a socket reachable from the internet that answers without a device key: plain UDP or TCP on a public address, an encrypted listener with the gate off there, or any such listener on a wildcard when the host holds a public IPv4 address (or its addresses cannot be read).
- **Warnings.** Docker or Kubernetes (published ports are not changed), an address on no interface of the host (bind the wildcard unless it is a floating address), a certificate that is expired or near expiry (`[probe] cert_warn_days`), a new listener gated by default, and the only healthy resolver of a site.
- **Not here.** No agent token, MCP tool or plan changes it (a plan step that names `listen` is refused as `guarded_only`). `[access] allowed_networks` is one list for the whole cluster, shown read-only on the card with a link to its own control.
- **Another node, and confirming through the primary** (T27.14g0, T27.14g; ADR-1113, ADR-1116). On the primary an admin can pick another node above the card and change its listeners. The change is confirmed on that node itself: the countdown links to the address the node announces (see `[api] public_url` below when it is wrong), with the one-time token in the link's `#fragment`. When your browser cannot open that address (the node's API listens on loopback or a cluster-only network, or the address is behind a shared Service), the countdown also offers **Confirm through the primary** in a closed section ("Can't open the node's web UI?"; open by itself when the node announces no address): `POST /api/v1/guarded/pending/{id}/confirm-relay` with `{"confirmToken"}`, an admin's interactive session only (never an agent or an API token), on the primary (a replica answers 421 `not_primary`). It is narrow on purpose. It is for `listen` only, for a member other than the primary, and only by the admin who made the change through this primary; `api-address`, `api-tls`, `trusted-proxies` and every other row are refused (403 `relay_refused`) by the primary and again by the node, and the trusted proxies confirm is never relayed because the node must see the request through its new list. Your session alone is not enough: the change's one-time token goes along. The primary writes `settings.guarded_confirm_relayed` before it sends (no record, no relay) and after, signs a 30-second request for this one change and sends it over the cluster channel; the node checks it itself (who sent it, that it is this change and this admin, the token, the time, that it was not used before, a sign-in within 10 minutes for a change that weakens security, and no more than 5 refused relays per change) and then **still asks its own test question to every new listener**, so a listener that does not answer is not kept (a refusal only because a test question has not been answered yet is not counted). The window is not lengthened and an unconfirmed change rolls back as ever. The node records `settings.guarded` with `confirmedVia: "primary"` and the alert says the change was confirmed through the primary. What a relayed confirm does not prove: that you, or your devices, can reach the node afterwards (only the node's own test queries ran, from the node itself), and a compromised primary could confirm a listener change it applied (it can already replace that node's configuration, so this is one fewer human step, not new reach); opening the node and confirming there is the stronger proof and stays the first choice. A member whose build does not announce the `guarded_confirm_relay` feature is refused (409 `upgrade_required`, naming it, before anything is sent) and the card says so.

### Recovering from a guarded change
If a change leaves a node unreachable, the way back never needs the UI: set the value in the configuration file and restart (the file wins), run `wrendns guarded list` and `wrendns guarded clear <id>|--all` on the stopped node (audited as `cli:<os user>`), or start the node once with `WRENDNS_IGNORE_GUARDED=1` (it ignores every stored guarded entry without deleting any, and shows the health reason `guarded_ignored`). The symptom-by-symptom table, for systemd, Compose and Kubernetes, is in [docs/recovery.md](recovery.md).

## Support package
When something goes wrong, the most useful thing to attach to an issue is a **support package**: one `.tar.gz` with what a maintainer needs to see, and nothing that identifies you. It holds build and platform facts; your settings without secrets; the cluster view and its timeline; health checks and listener checks; upstream state; list names and counts (no domains); a snapshot of the metrics; aggregate statistics; this node's recent log; and the newest [watchdog dump](#when-a-node-stops-answering-the-watchdog), if the node wrote one (without its log lines at the `strict` level). Nothing is uploaded: you make it, look it over, and attach it yourself.

**Making one**
- In the web UI: **Settings → System → Support package** (admins). **Preview what it holds** lists every file with its size and what would be replaced; **Make the package** downloads it.
- From a shell: `wrendns support-package` (it asks the running node, with an admin's API token in `WRENDNS_TOKEN` or `--token-file`). Add `--list` to see what it would hold and write nothing.
- With no token, or with `--offline`, it is made from the configuration files and the log files instead, without asking a running node: use that when the node won't start. It has no live state (no cluster, health, upstreams, or metrics), and says so.
- Over the API: `POST /api/v1/system/support-package` with `{"level": "strict"}` (admin; `?dryRun=true` answers with the manifest only; `"cluster": true` for every node's part). It isn't an MCP tool and no agent scope covers it.

```sh
wrendns support-package                               # strict (the default): ./wrendns-support-<node>-<time>.tar.gz
wrendns support-package --level standard --query-sample 200 --reveal pi
wrendns support-package --keep-map map.txt            # also write what each pseudonym stands for (keep it private)
wrendns support-package --offline -c /etc/wrendns/wrendns.toml
wrendns support-package --cluster                     # every node's part, in one package
```

**A package for the whole cluster** (`--cluster`, or "Every node in the cluster" on the page)
- The node you ask makes a key for this one package and sends it to every reachable node over the cluster's own authenticated connection (it is never stored). **Each node makes and redacts its own part**, so no real name or address crosses the network, and sends it back compressed. The package holds `nodes/<node>/` for each, laid out like a package from that one node, and a `MANIFEST.json` that lists every node and whether it answered.
- A device, group, or host has **the same pseudonym on every node** (`device-a3f9c2e1`: a few bytes of a keyed hash, so the nodes agree without comparing notes), and addresses are permuted the same way everywhere. A single-node package numbers its names instead (`device-3`).
- A node that doesn't answer in 45 seconds, is older than this feature, is busy making another package, or has no open connection is listed as missing, with a fixed reason; the rest of the package is complete. Ephemeral members (pods that come and go) are asked like the others but can't ask.
- The 20 MiB cap is shared: each node's part gets an equal share, the largest files are cut first, and a part is also cut to fit what the cluster connection carries (about a mebibyte compressed). The manifest says what was cut.
- Not with `--keep-map` (there is no map: the names never leave their nodes), and not with `--offline`.

**Levels** (`--level`, or the choice on the page)
| Level | What it does |
|---|---|
| `strict` (default) | IP and MAC addresses, host, device, client, group, node, pod and namespace names, e-mail addresses, URL hosts, and home paths become pseudonyms (`device-1`, `group-2`, `10.4.7.9`). No query names, no local zone contents, no free text; the log has warnings and errors only. |
| `standard` | As strict, plus the log's INFO lines, top lists with pseudonymized names, and (with `--query-sample N`, up to 1,000) a sample of recent queries with their names pseudonymized. |
| `none` | Real values. Secrets are still removed. Read it before you share it. |

In every level **secrets are removed**: passwords and hashes, API and session tokens, two-factor secrets, OIDC client secrets, private keys, the bootstrap secret, and credentials in URLs. A setting that holds a secret (an OIDC `client_secret`, an upstream's extra headers) is dropped, a `*_file` setting keeps its path and never the file's content, and a setting nobody classified is dropped and named in the manifest. `--reveal NAME` (repeat for several) keeps one name readable.

**Pseudonyms** are the same inside one package (`device-3` is one device in every file) and can't be turned back into the real value from the package. They keep what triage needs: two addresses on one /24 (or /64) stay on one, a private address stays private and a public one stays public, loopback, link-local and the well-known public resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9, ...) stay as they are, and a MAC keeps its maker (its first three bytes) unless it is a randomized one. A public domain name keeps its last label (`site-4.com`); URL paths keep their words (`/dns-query`) and lose anything with a digit or a capital. `--keep-map FILE` writes the pseudonym map (`pseudonym<TAB>real value`) to a file only you hold; in the web UI **Let me download the key to the pseudonyms** keeps it in the node's memory for one download within ten minutes (never on disk). It has your real names: don't attach it.

**What's inside**
- `MANIFEST.json` lists every file, which part wrote it, whether it is whole (`ok`, `truncated`, or `missing`, with the reason), and how many values of each kind were replaced or removed (counts, never the values); `README.txt` says what the level means.
- A part that is slow or fails (each has five seconds; the whole run, 30) is marked `missing` and the rest is complete. The package is at most 20 MiB: over that, the largest files are cut first (the newest log lines are kept). It runs on a worker thread and never touches the query path.
- Free text (log lines, error messages) is redacted by pattern: the names and secrets your settings hold are replaced wherever they appear, then addresses, MACs, e-mail addresses, URLs, host names, home paths, PEM blocks and long token-looking strings are caught by shape. That is best effort, not a guarantee: look it over.

**The log.** No platform lets a process read its own stderr back (a systemd unit has no journal access, a container's log is outside it, the Helm chart's root file system is read-only), so WrenDNS keeps its own small log: the last 2,000 lines at INFO and above in memory from the first line it logs, whatever `WRENDNS_LOG` says, and two rotating files of about 1 MiB under `<data_dir>/logs/` (directory `0750`, files `0640`), so lines from before a restart reach the package. About 21 KB a day on a quiet node. The files are **not** redacted (they hold client addresses): the package redacts when it is made. `[support] persist_logs = false` keeps only the in-memory lines (read at start); a read-only data directory does the same on its own and the manifest says so. Writing the log never blocks DNS: a full queue drops the line and counts it.

**Who can, and the record.** Admins only. Each package is recorded in the audit log as `support.package` (the level and counts, never the content) and each map download as `support.package.map`. One package at a time per node (a second request gets 409).

**Keeping logs** (T27.11): Settings → System has *Keep support logs on disk* (`[support] persist_logs`) for this node. Admins change it; it applies after a restart. API: `PUT` and `DELETE /api/v1/support-settings/{node}`.

## When a node stops answering (the watchdog)
Rarely, a process can hang with its service still `active`: DNS, the web UI, the metrics and the cluster port all go quiet and nothing exits, so nothing restarts it. A **watchdog** looks for that. A thread of its own, outside the runtime that serves everything, makes two checks every 5 seconds: the runtime can run a task, and this node's own first UDP listener answers a question (`probe.wrendns.invalid`, the name the listener checks use; it is answered without asking an upstream and kept out of the query log and analytics). When a check hasn't passed for `stall_secs` (60 by default), the node is called stuck. The watchdog then writes a **dump** and, by default, ends the process with exit status 70 so its supervisor starts it again: systemd (`Restart=on-failure`, which the unit has), Docker or Podman Compose (`restart: unless-stopped`), or Kubernetes (a container restarts). A node started by hand in a terminal just exits.

```toml
[watchdog]                  # restart-only; each node has its own
enabled = true
stall_secs = 60             # 20 to 600
action = "restart"          # "dump": write the dump and keep running
max_restarts_per_hour = 6   # past it, only the dump is written; 0 never restarts
```

It watches only whether the node answers. A node that is slow, or busy for a few seconds, still passes; one that is stuck never does. A restart is limited to `max_restarts_per_hour` (counted from `<data_dir>/watchdog/restarts`), so a false alarm can't become an endless loop.

**The dump** is `<data_dir>/watchdog/hang-<UTC time>.txt` (directory `0750`, files `0640`, the newest five kept). It says which check failed and for how long, the build, the uptime, memory and load, every thread (its name, state, what the kernel has it waiting on, its CPU time), **each thread's stack as raw addresses**, the executable's mappings, and the last 200 lines of the log (see Support package). It holds no client data and no settings. A support package includes the newest dump. The log says at start when the previous run ended by the watchdog, and `wrendns_watchdog_last_action_timestamp_seconds` holds the time.

**Reading the stacks.** The release binary is stripped, so the dump has addresses, not names. Every release and edge build publishes the matching debug file next to the binary, `wrendns-<arch>-linux.debug.zst` (`x86_64`, `aarch64`, or `armv7`), covered by the signed `SHA256SUMS`. Take the one from the same release or edge build as `wrendns --version` shows, then:

```sh
zstd -d wrendns-x86_64-linux.debug.zst -o wrendns.debug
addr2line -e wrendns.debug -f -C -i 0x4a1b2c3 0x4a1b2d4      # function and file:line for each address
```
The addresses are the ones in the dump, as they are in a static (non-relocated) binary; if the mappings show the binary loaded at a base other than `00400000`, subtract that base first. The first frame of each thread is the call it is stuck in, and the next ones are who called it. A thread that shows "no answer" couldn't run the handler at all, which means it is stuck inside the kernel. Attach the dump (or the support package) to an issue.

**Metrics:** `wrendns_watchdog_enabled`, `wrendns_watchdog_check_age_seconds{check="runtime"|"listener"}` (seconds since each check last passed: near `stall_secs` means the node is about to be called stuck), and `wrendns_watchdog_last_action_timestamp_seconds`.

## Kubernetes (Helm)
The chart is published with every release as an OCI artifact (k8s 1.26+, amd64 and arm64).
Use a release version, or `0.1.0-edge.<n>` builds that follow `main`. Its source is in
`deploy/helm/wrendns`, and `helm install wrendns deploy/helm/wrendns` from a checkout works too:
```sh
helm install wrendns oci://ghcr.io/wrendns/charts/wrendns --version <version> \
  -n wrendns --create-namespace \
  --set service.dns.annotations."metallb\.universe\.tf/loadBalancerIPs"=192.168.1.53
kubectl -n wrendns get svc wrendns-dns          # EXTERNAL-IP: point clients (DHCP) here
```
**Every option** is in the chart's commented values file:
`helm show values oci://ghcr.io/wrendns/charts/wrendns --version <version> > values.yaml`
(or [`deploy/helm/wrendns/values.yaml`](../deploy/helm/wrendns/values.yaml); the site's
[Helm values](https://wrendns.com/helm-values.html) page lists each key
with its default). Keep only what you change in your own file and install with `-f my-values.yaml`;
the chart's schema rejects a mistyped value with its path.
- **One LoadBalancer Service, UDP and TCP 53**, with `externalTrafficPolicy: Local` so the query log and per-device rules see real client addresses (verified in CI: a query through the LoadBalancer is logged with the sender's address). `Cluster` hides clients behind node addresses, and the install notes warn about it. Use your LB's annotation for a fixed IP: MetalLB `metallb.universe.tf/loadBalancerIPs`, Cilium `io.cilium/lb-ipam-ips`, kube-vip `kube-vip.io/loadbalancerIPs`.
- **`hostNetwork: true`** answers on port 53 of the node itself (no LoadBalancer, MAC addresses visible). Binding 53 there needs root with only `NET_BIND_SERVICE` kept; on Ubuntu nodes turn off systemd-resolved's stub listener first. k3s's CoreDNS doesn't conflict.
- **The UI and API**: `service.api.type: LoadBalancer`, or `ingress.enabled` with `ingress.host` (set `[api] trusted_proxies` in `config` to your ingress's network).
- **Configuration**: `config:` is merged after the chart's own settings (listeners, data directory, ports): upstreams, lists, groups, `[auth.oidc]`, everything in `docs/configuration.md`.
- **Secrets**: `auth.bootstrapAdmin.existingSecret` creates the first admin (keys `username` and `password` or `password-hash`); `secretMounts` mounts Secrets at `/etc/wrendns-secrets/<name>` (for example an OIDC `client_secret_file`). The key of the [stored secrets](#stored-secrets) is, by default, `secrets.key` on the controller's volume; better, give your own Secret with `secretsKey.existingSecret` (entry `secretsKey.key`, default `secrets.key`, holding `ttsk1:` and 43 base64url characters): it is mounted read-only on the controller only, with `[node] secrets_key_file` set, and never on resolver pods, which hold no stored secrets. `secretsKey.generate: true` makes that Secret with the chart and keeps it (Helm `lookup`), which doesn't work under `helm template` or Argo CD: each render would make a new key and lock the store. With `persistence.enabled: false` stored secrets are lost at every restart, and health says `secrets_ephemeral`. See [`deploy/helm/wrendns/README.md`](../deploy/helm/wrendns/README.md#stored-secrets-key-secretskey).
- **Monitoring**: `serviceMonitor.enabled`, `prometheusRule.enabled` (down, all upstreams down, SERVFAIL rate, stale lists, dropped telemetry, masked client IPs, device anomalies), and `grafanaDashboard.enabled` (a ConfigMap for the Grafana sidecar).
- **`networkPolicy.enabled`** limits who may query (`dnsFrom`), reach the UI (`apiFrom`; when `cmdb.enabled` is true, this release's CMDB companion pod is also allowed), and scrape (`metricsFrom`).
- **Encrypted DNS**: `encrypted.dot.enabled` (853), `encrypted.doh.enabled` (443, plus `encrypted.doh.http3`), and `encrypted.doq.enabled` add DoT, DoH, and DoQ to the DNS Service; the certificate comes from `encrypted.tls.secretName` or a cert-manager `Certificate` (`encrypted.tls.certManager.issuerRef` and `dnsNames`; add a wildcard for client IDs) and is reloaded when renewed. `encrypted.proxyProtocol` accepts PROXY protocol v2 on TCP, DoT, and DoH.
- **One replica or many.** `mode: allInOne` (the default) is one StatefulSet with a volume for lists, the query log, and users. **`mode: scaled`** adds resolver pods:
  ```sh
  helm install wrendns deploy/helm/wrendns -n wrendns --set mode=scaled --set resolvers.replicas=3
  ```
  - The StatefulSet becomes the cluster's **controller**: it creates the cluster on first start, keeps the volume, and serves the UI and API.
  - Each **resolver pod** joins it automatically with a Secret the chart generates (48 random characters; with `cluster.bootstrapSecret.existingSecret`, use at least 32, or the log warns). It takes the controller's configuration and compiled lists, and ships its query log to the controller's volume.
  - Resolver pods are trusted less than the controller: they never get the cluster's signing key, can't vote or be promoted, can't step the primary down, and can't change anything on other nodes (forward configuration changes, pause blocking, or flush caches). Make those changes on the controller.
  - A resolver pod reports ready only once it has the configuration, so it never answers unfiltered. Pods come and go: one that's gone for `resolvers.ephemeralTtlSeconds` (default 600) leaves the cluster's list of nodes. The Cluster page shows them grouped by site ("k8s: 3 resolver pods").
  - The DNS Service spreads queries over the controller and every resolver pod.
  - **A node outside Kubernetes** (a Pi) can join the same cluster:
    - expose the cluster port with `cluster.service.type: LoadBalancer`;
    - list that address in `cluster.advertise` (e.g. `["https://10.50.5.100:9443"]`);
    - create a token on the controller (`kubectl exec sts/wrendns -- wrendns cluster token create --url https://10.50.5.100:9443 -c /etc/wrendns/00-chart.toml -c /etc/wrendns/10-values.toml -c /etc/wrendns/20-controller.toml`);
    - then run `wrendns cluster join <token>` on the Pi.
  - **Staged rollouts** (off by default): `cluster.rollout.canaries: [ephemeral]` gives each change
    to the resolver pods (with the controller) first and to a node outside Kubernetes after a
    5-minute bake, pinning the cluster back if the pods start failing. See
    [Rolling a change out in stages](#rolling-a-change-out-in-stages).
  - With Argo CD (which can't keep a generated Secret stable), create the join Secret yourself and set `cluster.bootstrapSecret.existingSecret`. A changed secret applies without restarting the controller.
  - `daemonSet` (host-network resolvers on every node) comes later.
  - **Don't raise the replica count of a workload that shares one volume.** Every copy would
    share one node identity, `state.db`, and query log. Each WrenDNS process locks its data
    directory (`<data_dir>/wrendns.lock`) for as long as it runs. A second process pointed at
    the same directory waits up to 10 s for it, then exits with an error naming the holder (pid,
    host or pod, and since when). The lock is released when the process exits, even after a
    crash. Use `mode: scaled` for more pods. With your own manifests, give a single-volume
    Deployment `strategy: Recreate`, or the new pod can't start until the old one stops.

### Scaling in Kubernetes
- **`allInOne` or `scaled`.** `allInOne` is one pod with one volume. It's simple, and it's
  enough for a home network: one pod answers tens of thousands of queries per second.
  `scaled` adds resolver pods for availability: a pod can restart or move while the others keep
  answering. The controller keeps the volume (users, the query log, lists) and the
  configuration. Resolver pods hold no state, so add or remove them freely
  (`resolvers.replicas`).
- **Don't raise `replicas` on a workload with one volume.** The pods would share one node
  identity, `state.db`, and query log. The data-directory lock stops the second pod (see
  above), so use `mode: scaled` instead.
- **Each pod has its own cache and rate limits.** A new pod starts with an empty cache, so its
  hit rate is low for its first minutes. The Cluster page shows each pod's hit rate. Per-client
  rate limits apply per pod, so a client spread over three pods can send up to three times the
  limit.
- **Spread the pods.** With `externalTrafficPolicy: Local` (needed to see real client
  addresses), each Kubernetes node sends queries only to its own pods. Use
  `resolvers.affinity` (for example podAntiAffinity on `app.kubernetes.io/component: resolver`)
  to put them on different nodes. The Cluster page's **Load balance** check flags a pod that
  takes more than twice its fair share of its site's queries.
- **What one Kubernetes node protects against:** a pod crash, an upgrade, or a pod being
  rescheduled. The other pods keep answering. It doesn't protect against the node itself going
  down. For that, run pods on several nodes, or add a node outside Kubernetes (a Pi) as a
  replica that clients use as their second DNS server.
- **On the Cluster page**, the topology shows each site with its nodes and its pods grouped by
  Kubernetes node. Each line's thickness is that node's share of the queries; amber means not
  ready or behind on configuration, and red means down. Select a pod to jump to its row (pod
  name, Kubernetes node, share of queries, cache, and restarts) and its machine. The events
  count pods joining, pods gone, and restarts in the last hour.
- **One IP for DNS, the UI, and the cluster port.** Don't give the `api` or cluster Service
  the DNS Service's IP (Cilium's `lb-ipam-sharing-key`, MetalLB's `allow-shared-ip`). With
  `externalTrafficPolicy: Local`, both only share an IP between Services that select the same
  pods. In `mode: scaled` the DNS Service also selects the resolver pods, so it loses the IP
  and DNS stops on that address. Instead set `service.dns.alsoServe.api: true` (and
  `.cluster: true` for a node outside Kubernetes). The DNS Service then carries those ports
  too, but only the controller listens on them. Keep `service.api` on `ClusterIP` (it still
  serves the ingress). The install notes warn when an `api` or cluster Service is a
  LoadBalancer in scaled mode.
  - **With pods on more than one node, take care.** With `externalTrafficPolicy: Local`, the
    load balancer announces the IP from a node that has a ready pod of that Service, and that
    node delivers only to its own pods. If it's a node that runs only a resolver pod, DNS on
    port 53 keeps working but the UI and cluster ports go nowhere, and which node announces can
    change after any restart. A node outside Kubernetes that joined through that address then
    can't reach the controller.
  - **Safe setups:** a single-node cluster; the controller on every node that can announce
    the address (`affinity`); a LoadBalancer Service with its own address for the port
    (`cluster.service.type: LoadBalancer` for the cluster port, with the nodes' `--url` pointing
    at it, and `service.api.type: LoadBalancer` or an ingress for the UI); or no resolver pods
    (`resolvers.replicas: 0`). The install notes warn when `alsoServe` is combined with
    `externalTrafficPolicy: Local` and resolver pods.
- **Pods that shut down leave the cluster.** On SIGTERM (scaled in, replaced by a rollout,
  or deleted) a resolver pod tells the controller it's leaving, and it's dropped from the
  Cluster page at once (event **Left**). A pod that dies without shutting down (a crash, an
  out-of-memory kill, a lost node) can't say so: it shows as down and expires after
  `resolvers.ephemeralTtlSeconds`, as before. Only resolver pods leave this way; the
  controller and nodes outside Kubernetes stay members across restarts.
- **Rollouts without lost lookups.** On shutdown a pod reports not ready, then keeps answering
  for `drainDelaySeconds` (default 5; passed as `WRENDNS_DRAIN_DELAY_SECS`, which is
  `[node] drain_delay_secs`) while the Service stops
  sending it queries, and only then stops. Outside Kubernetes the default is 0.
- **Metrics.** With `serviceMonitor.enabled`, Prometheus scrapes the controller and every
  resolver pod (a headless `<release>-resolver-metrics` Service), so query, SERVFAIL, and
  latency metrics cover all the traffic, and so do the alerts and SLO rules of
  `prometheusRule.enabled` (both jobs, `<release>-metrics` and `<release>-resolver-metrics`;
  before 0.5.0 they watched only the controller). With the kube-prometheus-stack
  chart, give the rules its `release` label so Prometheus loads them
  (`prometheusRule.labels: {release: <its release name>}`). On the controller, per member:
  `wrendns_cluster_peer_info{kube_node, pod}`,
  `wrendns_cluster_peer_queries_per_second`, `wrendns_cluster_peer_cache_hit_ratio`, and
  `wrendns_cluster_peer_restarts`, per member.

### Kubernetes workloads as devices
Your cluster's pods can be devices like any laptop or TV: named by the workload that runs
them, grouped, filtered, and watched. WrenDNS reads each pod's owner and calls the pod's
address by its **workload**: `media/deploy/jellyfin` for the Deployment `jellyfin` in the
namespace `media`, and likewise `sts`, `ds`, `job`, `cronjob` (every run of a CronJob is one
device), and `pod` for a bare pod. A Deployment's three replicas are one device, before and
after every rollout, so its top domains, anomaly baseline, rhythm, and timeline carry on when
its pods are replaced.

A new pod often asks DNS before Kubernetes reports its address. The query log still names those
first queries by the workload. The dashboard and the anomaly engine wait up to 2 seconds for an
address they don't know yet, so a CronJob's short runs count under the CronJob. While this is on,
those numbers run up to 2 seconds behind for devices outside the cluster. A restart of
WrenDNS keeps all of it: each node saves its workload counts hourly and at shutdown
(`workload-counts.json` in the data directory), and the restored top lists name workloads, not
the pods' addresses.

Turn it on in the chart's values:
```yaml
kubernetes:
  enabled: true
  clusterDns: 10.43.0.10     # kubectl -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}'
  podCidr: 10.42.0.0/16      # optional: PTR lookups for pod and Service addresses go to CoreDNS too
  serviceCidr: 10.43.0.0/16  #   (leave both out if the nodes' own DNS includes WrenDNS, below)
service:
  dns:
    clusterIP: 10.43.0.53    # a fixed address inside the Service network, for the kubelet setting
```
The controller (or the `allInOne` pod) then gets a service-account token and a ClusterRole that
can only `get`, `list`, and `watch` pods and namespaces. Resolver pods get no token. The
controller sends the workload table to every node in the cluster (a Pi included, so it names
the rows it ships), and the nodes ask for it again every minute. The chart also sends
`cluster.local` (and the reverse zones of `podCidr` and `serviceCidr`) on to CoreDNS, so
Service names keep working. That route is `node_only` (CLU-006): a Pi in the same cluster
doesn't get it, since it can't reach CoreDNS, and answers `cluster.local` like any other name.
Set Kubernetes options through these values, not as a `[kubernetes]` table in `config`: the
chart writes that table.

**Pods must ask WrenDNS directly.** If they ask CoreDNS and CoreDNS forwards to
WrenDNS, every query comes from CoreDNS's address. Two ways to do it:
1. **The whole cluster (recommended).** Point the kubelet's cluster DNS at WrenDNS's DNS
   Service first and CoreDNS second. On k3s, in `/etc/rancher/k3s/config.yaml` on every
   node, then restart k3s:
   ```yaml
   kubelet-arg:
     - "cluster-dns=10.43.0.53,10.43.0.10"   # service.dns.clusterIP, then CoreDNS
   ```
   Use `kubelet-arg`, not k3s's own `cluster-dns` option, which also moves CoreDNS's
   Service (k3s keeps its own value in the kubelet's configuration file, and the flag wins).
   Restarting k3s leaves running pods running; new pods use the setting, so restart workloads
   (`kubectl -n media rollout restart deploy`) to move the ones that are running. On kubeadm
   clusters, set `clusterDNS` in the kubelet's configuration. WrenDNS keeps answering
   the cluster's names through CoreDNS, so Services resolve as before. CoreDNS second keeps
   lookups working if the DNS Service has no ready pods; images based on Alpine (musl) ask
   both servers at once, so some of their lookups arrive through CoreDNS and count under it.
   To start new clusters this way, have the install script write the file before installing
   k3s (`sudo install -D -m 0600 k3s-config.yaml /etc/rancher/k3s/config.yaml`).
   WrenDNS's own pods keep asking CoreDNS (`kubernetes.ownPodsUseClusterDns`, on by
   default), so they never depend on their own Service.
2. **One workload at a time** (a good first step before the whole cluster). Give its pods
   their own DNS settings:
   ```yaml
   spec:
     dnsPolicy: "None"
     dnsConfig:
       nameservers: ["10.43.0.53"]
       searches: ["media.svc.cluster.local", "svc.cluster.local", "cluster.local"]
       options: [{ name: ndots, value: "5" }]
   ```
**The nodes' own DNS.** CoreDNS sends everything outside the cluster to the node's DNS
servers (its `forward . /etc/resolv.conf`), so give each node two, for example a Pi and
WrenDNS's LoadBalancer address. On Ubuntu with NetworkManager, add the second to the
netplan file's `nameservers.addresses`, apply it without taking the link down (`sudo netplan
generate && sudo nmcli connection reload && sudo nmcli device reapply <interface>`), then
`kubectl -n kube-system rollout restart deploy/coredns`. Once the nodes' DNS includes
WrenDNS, leave `kubernetes.podCidr` and `serviceCidr` out: CoreDNS passes reverse names it
doesn't know (`fallthrough in-addr.arpa`) to the node's servers, so an unknown pod address's
PTR would loop between WrenDNS and CoreDNS.

Traffic from a pod to a Service address keeps the pod's own address (kube-proxy and Cilium don't
rewrite it), so "Client IPs appear masked" isn't affected. With `ndots: 5` you'll see
questions like `grafana.com.media.svc.cluster.local`. They go to CoreDNS and come back
NXDOMAIN: that's how Kubernetes searches, and the traffic map shows it as it is.

**Groups.** A workload's group is the first of:
1. the label `wrendns.com/group=<group>` on its pods;
2. the same label on its namespace (`kubectl label namespace media wrendns.com/group=media`);
3. the first matching rule of `kubernetes.map` (`[{namespace: "media*", group: "iot"}]`, with
   optional `kind` and `name`), or one made in the UI;
4. `kubernetes.defaultGroup`;
5. otherwise its network's group, or `default`, like any device you haven't named.

A label naming a group that doesn't exist is logged once and ignored. Labels take effect within
seconds, on every node, with no configuration change. Everything a group does then applies to
the namespace: lists, quick rules, blocked services, schedules, upstreams. A `$client` rule
names a workload by its name (`||ads.example^$client=media/deploy/jellyfin`).

**In the UI**, the Clients page gets a **Workloads** tab: each workload with its kind,
namespace, group and where it came from, its pods, its queries and blocks in the last 24 hours,
and when it last asked. Click one for its day on the timeline. Everywhere a device shows, a
workload has a small cube and its name, with the pod and address on hover. "Name this device…"
is off for workloads, because Kubernetes names them. "Add to group…" previews and then saves a
rule for exactly that workload. A label is the Git way to do the same. Explain says which
workload and pod asked and where the group came from. The query log keeps each pod's own
address. Each row is named by the workload that held that address when the query was made, so
an address reused after a rollout doesn't relabel the past. Filter it by workload with
`?client=media/deploy/jellyfin`.

**API and agents.** `GET /api/v1/kubernetes/workloads` lists the workloads (filter by
`namespace` or `group`), and `GET /api/v1/kubernetes/status` says whether this node watches or
takes the table from the cluster. `PUT /api/v1/kubernetes/map/{namespace}/{kind}/{name}` with
`{"group": "iot"}` writes a rule (`*` for any kind or name). The MCP tools are `list_workloads`
and `get_workload`. `plan_assign_client` with a workload's name plans a rule. A workload's name
works as `client` in the query log, the timeline, rhythm, identity, and explain.

**When the API server can't be reached**, DNS answers as always. Pods keep the names they had,
and new pods are plain addresses until the watch is back. After 15 minutes the health level
turns **degraded** (`kubernetes_stale`), and the `WrenDNSKubernetesWatchStale` alert
fires. Metrics: `wrendns_kubernetes_pods`, `wrendns_kubernetes_workloads`,
`wrendns_kubernetes_table_age_seconds`, `wrendns_kubernetes_watch_errors_total`,
`wrendns_kubernetes_sync_total{result}`, and `wrendns_kubernetes_watching`.

Limits: one Kubernetes API per cluster; pods on the host network are the node's address and
stay that; a deleted pod's address stays its own for 30 seconds (queries still in flight), then
the history keeps who held it for 30 days; at most 20,000 pod addresses (the metric
`wrendns_kubernetes_addresses_dropped` says when more are left out). WrenDNS doesn't answer
`cluster.local` itself: CoreDNS does.

## Seeing real client IPs
Per-device statistics, groups, and rules need each query's real sender. WrenDNS checks this continuously: when more than 90% of the last 10 minutes' queries (at least 100) came from 3 or fewer *infrastructure* addresses, the UI shows a "Client IPs appear masked" banner, `GET /api/v1/system/info` includes `clientIpsMasked` with the evidence, the metric `wrendns_client_ips_masked` is 1, and the log says so once.

Infrastructure addresses are loopback, this host's default gateways (a Docker bridge or a Kubernetes pod's gateway; on the LAN, a router), the node addresses the Helm chart passes in `WRENDNS_NODE_IPS`, and any networks in `[clients] infrastructure`:
```toml
[clients]
infrastructure = ["10.42.0.0/16"]   # e.g. your cluster's pod network
```
Common causes and fixes:
- **Kubernetes, `externalTrafficPolicy: Cluster`**: the node rewrites the sender. Use `Local` (the chart's default) or `hostNetwork: true`.
- **Docker with a userland proxy** (IPv6 or `127.0.0.1` port publishing): run with `network_mode: host`, or publish on the LAN address.
- **A router that forwards DNS** (its own resolver points at WrenDNS and clients use the router): hand out WrenDNS's address in DHCP instead. If you can't, enable the router's EDNS MAC option (dnsmasq `add-mac`) and list the router in `[clients] trust_edns_mac_from` so devices are recognized by MAC.

## Upstream presets
Instead of looking up addresses, start from a preset:
```sh
wrendns presets list                                   # Cloudflare, Google, Quad9, AdGuard, Control D, NextDNS, ...
wrendns presets show quad9 --proto tls,https --group default >> wrendns.toml
wrendns presets show nextdns --param profile=abc123    # templated presets need your account ID
```
`show` prints explicit `[[upstream]]` entries plus a `fastest` group. Your config always lists exactly what's used and never depends on the catalog, which only helps you write it. The catalog covers every Pi-hole preset plus the common encrypted resolvers; a nightly job checks that every entry still answers. That includes the DoQ (`quic://`) endpoints.

### Choosing public upstreams in the UI
The **Upstreams** page opens on a simple view, like Pi-hole's: tick the public resolvers you want (Cloudflare, Cloudflare for Families, Google, Quad9, OpenDNS, AdGuard, CleanBrowsing, and others), each with a note on what it filters and what it does with your queries. Choose **Encrypted** (DNS over TLS, recommended; DNS over HTTPS where a provider has no TLS address) or **Plain**, and IPv4, IPv6 or both. IPv6 is greyed out, with the reason, when the node has no IPv6 route. The **Custom** row takes a bare IP (plain DNS), a `tls://` or `https://` address, or a `quic://` one; an IP-literal `tls://` address also needs the name on its certificate.

Saving writes one upstream per address, named `pub-<provider>-<protocol>-<n>` (for example `pub-cloudflare-tls-1`), and sets the `default` upstream group to the `fastest` strategy over them. Entries the simple view didn't make (from your config files, a Pi-hole import, or the Advanced view) are listed under "Also set up" and left alone; they stay in the `default` group. **Advanced** is the technical list and forms, unchanged: the simple view's entries show there too, and switching views loses nothing. Each upstream on the page says where it is defined: the config file, the API or UI, or both. The catalog is `presets/upstreams.toml`; `GET /api/v1/upstream-presets` (and the MCP tool `list_upstream_presets`) read it with whether this node has an IPv6 route.

## Encrypted DNS for your devices (DoT, DoH, and DoQ)
Phones, laptops, and browsers can reach WrenDNS over DNS over TLS (Android's "Private DNS", RFC 7858), DNS over HTTPS (browsers, iOS and macOS profiles, RFC 8484), or DNS over QUIC (RFC 9250; AdGuard and other apps, some routers), so nobody on the network path can read or change their lookups:
```toml
[[listen]]
proto = "dot"
addr = "0.0.0.0:853"
tls = { cert = "/etc/wrendns/tls.crt", key = "/etc/wrendns/tls.key" }

[[listen]]
proto = "doh"
addr = "0.0.0.0:443"
path = "/dns-query"                     # default; /dns-query/<client-id> also works
tls = { cert = "/etc/wrendns/tls.crt", key = "/etc/wrendns/tls.key" }

[[listen]]
proto = "doq"
addr = "0.0.0.0:853"                    # UDP 853 (DoT uses TCP 853: both fit)
tls = { cert = "/etc/wrendns/tls.crt", key = "/etc/wrendns/tls.key" }

[[listen]]
proto = "doh3"                          # DoH over HTTP/3: UDP 443 next to the TCP one
addr = "0.0.0.0:443"
tls = { cert = "/etc/wrendns/tls.crt", key = "/etc/wrendns/tls.key" }
```
- **Certificate:** a PEM chain (leaf first) and key, valid for the name devices use, e.g. `dns.example.com` from Let's Encrypt (DNS-01 works for internal names). Both files are re-read within 10 seconds of changing, so renewals (certbot, cert-manager) need no restart; a broken renewal keeps the old certificate and logs a warning.
- **No certificate of your own** (linked to WrenDNS Cloud): leave `tls` out, and the listener uses the certificate that the node gets for its DNS site, `<slug>-dns.<suffix>` and every name below it. Until there is one the listener refuses every connection, and health says so (`hosted_certificate_waiting`); it starts to answer when the certificate comes, without a restart. A listener with `tls` keeps its own certificate, and uses the DNS site's for the site's names only. In the web UI, a listener with both fields left empty is accepted once the node has the certificate. An older version of WrenDNS refuses a configuration with such a listener.
- **DoH** speaks HTTP/2 and HTTP/1.1, `GET ?dns=` and `POST application/dns-message`, and answers with `Cache-Control: max-age` set to the answer's smallest TTL. DoT uses ALPN `dot` with RFC 7766 pipelining, like plain TCP. With a `doh3` listener, DoH also speaks HTTP/3 (ALPN `h3`, the same paths and client IDs), and HTTP/2 answers carry `Alt-Svc: h3=":443"` so browsers and apps that support it switch. DoQ uses ALPN `doq`: each query has its own QUIC stream, so a slow answer never holds up the others, and an idle connection closes after 30 s. 0-RTT is off (an early query could be replayed).
- **Devices identify themselves:** with a wildcard certificate (`dns.example.com` and `*.dns.example.com`), a device configured with `kids-tablet.dns.example.com` (Android Private DNS, DoT, DoH, or DoQ) or the URL `https://dns.example.com/dns-query/kids-tablet` gets the client ID `kids-tablet`, which `[[client]] match = ["id:kids-tablet"]` recognizes wherever the device is, even on mobile data. The path wins over the name.
- **Behind a load balancer:** `proxy_protocol = true` on a `tcp`, `dot`, or `doh` listener makes it read the client's address from a PROXY protocol v2 header (HAProxy, Traefik, AWS NLB, ...). Every connection must then start with one, so only enable it when the balancer sends it, and don't let clients reach the listener directly. `LOCAL` connections (the balancer's health checks) keep the socket address.
- **Slow and silent clients:** on `tcp` and `dot` listeners a connection that sends nothing for the idle timeout (10 s) is closed, and so is one whose client stops reading answers, so a stalled client can't hold one of the 1,024 connection slots. A query longer than 4,096 bytes (the UDP receive buffer's size; real queries are a few dozen bytes) closes the connection. Closures are counted in `wrendns_tcp_idle_closed_total` and `wrendns_tcp_stalled_closed_total`.
- **Connection limits, per listener** (`tcp`, `dot`, `doh`, `doh3`, `doq`): `max_connections` (default 1,024) is how many connections it holds open at once, and `max_connections_per_address` (default 32, `0` = no limit) is how many one client address may hold, so a single host can't take every slot. An IPv6 client counts per /64, and with `proxy_protocol = true` the client's address is the one in the PROXY header. Connections over a limit are refused (counted in `wrendns_tcp_rejected_per_address_total`, `wrendns_doh_rejected_per_address_total`, `wrendns_doq_rejected_per_address_total`, next to the `*_rejected_total` counters for the overall limit). **Behind a load balancer that hides client addresses** (no PROXY protocol, source NAT, or Kubernetes `externalTrafficPolicy: Cluster`), every client looks like the balancer, so raise `max_connections_per_address` or set it to `0`. Changing a limit restarts that listener (open connections finish first).
  ```toml
  [[listen]]
  proto = "dot"
  addr = "0.0.0.0:853"
  tls = { cert = "/etc/wrendns/tls.crt", key = "/etc/wrendns/tls.key" }
  max_connections = 2048
  max_connections_per_address = 64
  ```
- **Device keys on a public listener (`require_client_id`, DNS-901):** a DoT, DoH, DoH3 or DoQ listener that devices reach from the internet should not rely on `[access] allowed_networks` alone. With `require_client_id = true` (the default for a listener on a public address, see below) it answers only a query that carries a known device key: the last part of the DoH or DoH3 path (`/dns-query/<key>`; on a gated listener the server name is not read for DoH) or the first label of the DoT or DoQ server name (`<key>.dns.example.com`, which needs the wildcard certificate above). A key in a server name travels in clear and is treated as leaked: DoT and DoQ answer public names only (no local, device, zone or CMDB records, no group address rewrites, no list `$dnsrewrite` to an address that is not public, no private-range reverse lookups), while a DoH path key, inside TLS, gets the device's full policy. A key is at least 128 random bits written as 26 or more characters of `a` to `z` and `2` to `7`, and it is the `id:` match key of a device under `[[client]]` (Clients in the UI); a readable ID such as `kids-tablet` is never accepted on such a listener. Make one with `head -c 16 /dev/urandom | base32 | tr A-Z a-z | head -c 26` and treat it as a password (a DoT name travels in clear). The node's own listener probes skip a gated listener (they carry no key). A missing, an unknown and a removed key are refused the same way: DoH answers 404 before it reads the request, DoT and DoQ answer REFUSED with extended error 18 ("device key required"); a refused query never reaches the cache, a list or an upstream. A source that keeps trying (20 refusals a minute from one address, an IPv6 /64 counting as one, or 60 for one key) is not answered at all on DoT and DoQ. A known key is answered from **any** address, outside `allowed_networks` too, so turn the flag on only for a listener meant for devices away from home: a LAN device without a key is refused on it. The setting has three states. **Unset** means on for a listener bound to a public address and off otherwise; `true` forces it on; `false` turns it off. A public address is any address that is not loopback, RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT (100.64/10), link-local (169.254/16, fe80::/10) or unique-local (fc00::/7); an address that is none of those, a documentation range included, counts as public. A wildcard bind (`0.0.0.0`, `[::]` or `[::ffff:0.0.0.0]`) follows the host (owner decision 2026-11-25, ADR-1090 point 9): it is gated by default only when the host holds a public IPv4 address on an interface that is up (any IPv4 address that is not loopback, RFC 1918, CGNAT or link-local; judged by the same test as above). A host with private IPv4 addresses only does not gate it, and a global IPv6 address alone does not gate it either: the node warns instead (set `true` if the listener is reachable over IPv6 from the internet). If the node cannot read its interface list, it fails closed: the wildcard listener is gated and the log says so. The interface list is read at start and at every reload (a SIGHUP, a file change, a change made through the API or the web UI), not continuously: an address that appears or goes away later is picked up at the next reload. In between, the health report shows `listener_gate_stale` (degraded) when the host's public IPv4 address changed since a listener was bound and its default would now resolve the other way (the message names those listeners and the new default of those only). Settings, System, Listener access and the node's probes follow the socket that is running, not the configuration. `false` is always honoured, and it warns: at start and at every reload the node logs a warning for every explicit `false` on a listener that is public, or that a public address reaches (a wildcard bind on a host with a public IPv4 address, or whose interface list could not be read), whether the file or the web UI set it, and Listener access shows the warning. Only `dot`, `doh`, `doh3` and `doq` are gated; `udp` and `tcp` carry no key and are unchanged (`true` there is a configuration error). **Upgrading:** a configuration from before 1.1.0 that has a listener on a public address, or a `0.0.0.0` or `[::]` listener on a host with a public IPv4 address, and never set the flag starts refusing clients without a key (the common `0.0.0.0:853` listener on a home Pi behind a router is not affected: the Pi has a private address only). The node logs a line naming the listener and `require_client_id`, adds the health note `listener_gate_default` and a notice under Listener access, and counts every refusal in `wrendns_client_id_refused_total`; set the flag to `true` to keep it or `false` to open the listener, and the note clears. Set it in the configuration file (a configuration reload applies a change without a restart), or in Settings, System, Listener access (admins): one control per listener with Default (what the address implies, with the reason), On and Off, changed through the guarded flow (T27.14): a review of what changes, the phrase `<node> listen-access`, a sign-in within 10 minutes when a gate is turned off (a weakening), and an audit record; it is `immediate` (no window), the reload closes and binds a changed listener again (its open connections end, and when its certificate cannot be loaded or its bind fails, a listener whose gate was turned on is closed rather than left answering without the gate, the change is reported as failed and rolled back, and the health report shows `listener_not_applied` naming it; a listener whose gate was turned off keeps running gated, with the same reason), and a failed reload puts the previous value back. A file that sets `require_client_id` on any `[[listen]]` wins and locks the control (set by file); `wrendns guarded clear listen-access` removes the stored value. The listeners themselves (address, port, protocol, TLS) are still file-only until the rest of T27.14. Counted in `wrendns_client_id_refused_total{transport="doh"|"dot"|"doq"}` and `wrendns_client_id_limited_total`.
  ```toml
  [[listen]]
  proto = "dot"
  addr = "203.0.113.5:853"
  tls = { cert = "/etc/wrendns/tls.crt", key = "/etc/wrendns/tls.key" }
  require_client_id = true
  ```
- **Connection limits of the QUIC and DoH listeners (ADR-1144):**
  - *DoQ and DoH3:* a connection whose handshake is not done holds one of 128 pending places (not one of the 1,024 connection places) and is given up after 10 s. While at least half of the pending places are in use, a client from an address the listener has not yet validated is answered with a QUIC Retry first (one extra round trip, no state kept); below that nobody sees one. One client address (an IPv4 address or an IPv6 /64) that has answered a Retry may hold at most 8 pending places; more are refused, so a single host cannot use them all up. A connection the listener has no place for is closed with the error code `EXCESSIVE_LOAD` (DoQ 0x4, HTTP/3 0x107), which asks the client not to retry at once. An established connection with no stream (request) open for 30 s is closed even if its client keeps sending PINGs. A DoQ query has 30 s to arrive, 30 s to be answered and 30 s for its answer to be taken; a DoH3 request has 10 s for its headers, for the rest of a POST body (else 408) and for each part of its answer.
  - *DoH over HTTP/2 and HTTP/1.1:* the HTTP/2 limits are set by WrenDNS: 200 streams open at once, 16 KiB of headers, 16 KiB frames, 1 MiB flow-control windows. A POST has 10 s for its whole body (else 408; the connection's other requests go on), an answer has 10 s for room to send each 16 KiB of it, and a connection with no open request is closed after 30 s. On a stalled answer or an idle connection the listener sends GOAWAY, gives the other requests 10 s, then closes. The stalled-answer check does not cover an answer's last frame, which ends with the connection's idle limit and the 10 s grace (about 40 s at most). A client that opens and resets streams faster than the listener takes them up, or sends many malformed requests, has its connection closed with a GOAWAY after about 20 resets and about 1,024 malformed requests respectively (the exact count depends on the HTTP/2 library version).
  - Counted in `wrendns_doq_handshake_timeouts_total`, `wrendns_doq_idle_closed_total`, `wrendns_doq_retries_total` (DoQ), `wrendns_doh_handshake_timeouts_total` and `wrendns_doh_retries_total` (DoH3), `wrendns_doh_idle_closed_total` and `wrendns_doh_stalled_closed_total` (all DoH).
- Metrics: queries are counted per transport (`wrendns_queries_total{proto="dot"|"doh"|"doq"}`), plus `wrendns_doq_connections_total`, `wrendns_doq_rejected_total` and `wrendns_doh_rejected_total` (connections refused at the 1,024 cap, which `doq` and `doh3` enforce like `tcp`, `dot`, and `doh`), `wrendns_doq_protocol_errors_total`, `wrendns_doh_requests_total`, `wrendns_doh_bad_requests_total`, `wrendns_tls_handshake_failures_total`, and `wrendns_proxy_protocol_rejected_total`.
- In Kubernetes, enable `encrypted.dot` / `encrypted.doh` (plus `encrypted.doh.http3`) / `encrypted.doq` in the chart with a certificate from an existing Secret or cert-manager (`encrypted.tls.certManager`); the ports join the DNS LoadBalancer, so client addresses survive (`externalTrafficPolicy: Local`).

## Recursive resolution (no forwarder)
WrenDNS can resolve names itself, from the root servers down, like `unbound` next to a Pi-hole, so no public resolver sees your lookups:
```toml
[[upstream]]
name = "recursive"
url = "recursive://"

[[upstream_group]]
name = "default"
members = ["recursive"]

# Optional (these are the defaults):
# [upstream.recursive]
# qname_minimization = true    # each server sees only as much of the name as it needs (RFC 9156)
# case_randomization = false   # 0x20: random letter case, checked in answers (spoofing defense)
# ipv6 = false                 # also ask servers over IPv6 (needs an IPv6 route)
# allow_local_servers = false  # also ask loopback and link-local servers (see below)
# allow_private_servers = false  # also ask private-address servers outside the stub zone
# local_root = false           # keep a checked copy of the root zone (see below)
# cookies = false              # send DNS cookies to the servers asked: see DNS cookies, padding and keepalive
# stub_zone / stub_servers     # start one zone at its own servers: see Stub zones
```
The same options are on the Upstreams page (Advanced view): they appear when the address is `recursive://` and are not shown for any other upstream.
- **Private by default:** with QNAME minimization the root servers see only `com`, the `com` servers only `example.com`, and only `example.com`'s own servers see `www.example.com`. If a server mishandles the shortened question, the full one is sent (relaxed mode).
- **Safe:** a random port and ID per query; records are only accepted from servers responsible for them, and server addresses ("glue") only from the zone that delegates to them. With `case_randomization` (off by default), each query asks for a random mix of upper and lower case, and only an answer that echoes it exactly is accepted: it adds about one bit of entropy per letter to the 32 bits of ID and port an off-path spoofer must guess, so it is worth turning on for a recursive resolver. An answer with the case changed is ignored like any other stray packet while the real one is awaited; only a server that never echoes the case is remembered (after one timeout) and asked without it.
- **Never aimed at your own machine or network** (Unbound's `do-not-query-localhost`): a recursive upstream does not ask a server at a loopback (`127.0.0.0/8`, `::1`), unspecified, link-local, multicast or broadcast address, whatever the glue, a server-name lookup or its cache says, and asks private addresses (RFC 1918, `100.64.0.0/10`, `fc00::/7`) only inside its stub zone. A public zone that delegates only to such addresses can't make WrenDNS send queries there: the lookup fails with SERVFAIL (Extended DNS Error 22, no upstream answered), and "Why?" names the rule. `allow_local_servers` and `allow_private_servers` lift them (on an upstream with a stub zone, `allow_local_servers` covers only the names at or under that zone and the servers it hands them to: a name outside it that delegates to a loopback or link-local address is still refused): use them only for a test setup or an authoritative server on this host or network, and give a server on your network as a stub zone instead (its servers may be private). The built-in root server addresses are always asked.
- **A lame server stops coming first:** a server that answers REFUSED, FORMERR or a referral that leads nowhere counts as a failure for that server, however fast it answered, so a quick but lame server is no longer asked before a good one.
- **It remembers its servers** (DNS-903, ADR-1100; Unbound's infrastructure cache): each authoritative server's round-trip time and what it has shown are kept for 15 minutes after its last answer or failure (at most 20,000 servers). A server that failed to answer sorts after every server that is not down but is asked first once every 10 seconds, so one that comes back is noticed, and one answer puts it back where its speed belongs. A server that answers FORMERR or NOTIMP to a query with EDNS gets the question again without it and is asked without EDNS for the next 15 minutes (its answers carry no DNSSEC records); a server seen answering with EDNS is not downgraded by one FORMERR, and a REFUSED or SERVFAIL to the plain query proves nothing. A server that answered before and then leaves two UDP queries unanswered is asked over TCP, and TCP goes first for a while. None of this has a setting.
- **You can see what it does** (DNS-904, ADR-1102): `wrendns_recursor_queries_total{outcome="answer"|"referral"|"nodata"|"nxdomain"|"lame"|"timeout"|"error"}` counts the queries sent to authoritative servers by what came back, `wrendns_recursor_case_mismatch_total` the replies whose letter case came back changed (0x20), `wrendns_recursor_unwanted_replies_total` the replies with the wrong ID or question that were ignored while the real one was awaited (a stray or spoofed packet; Unbound's `unwanted-reply-threshold` flush of the caches is not done), and `wrendns_recursor_zone_cuts_cached` the delegations cached. They are totals over every `recursive://` upstream; no server and no upstream is a label, so the series stay seven plus three however many servers answer. `resolver = true` under `[telemetry.dnstap]` copies each query to an authoritative server and its answer as `RESOLVER_QUERY` and `RESOLVER_RESPONSE` (see dnstap below). **Why?** has a **Trace the lookup** button that shows the walk of one name: where it began and every query to every server with its outcome and time (see Explain, below).
- **DNSSEC-proven NXDOMAINs end the walk (RFC 8020); unsigned ones do not:** when DNSSEC validation is on, a minimised query whose `NXDOMAIN` is cryptographically proven (with `NSEC`, or with non-opt-out `NSEC3` within the 50-iteration limit, and never for a CNAME chain, empty non-terminal, or name involving a negative trust anchor) ends the walk immediately without asking the full name (`T40.12`, Proposed `ADR-1170`). Unsigned `NXDOMAIN`s (including servers that answer `NXDOMAIN` for an empty non-terminal) and validation-off lookups keep asking the full name next (`ADR-074`).
- **Upgrading from 1.0:** a configuration that sets `ecs` on a `recursive://` upstream no longer loads, and a stub zone whose servers are loopback or link-local needs `allow_local_servers = true` (the configuration check warns). A forward saved with "These servers only know this domain" in the web UI, the API or an agent can carry it (**Allow WrenDNS to ask a server on this machine for this zone only**, `allowLocalServers`). Each allowance needs a server it is for: the API refuses `allowLocalServers` with no loopback or link-local server listed and `allowPrivateServers` with no private one, and an allowance a re-save leaves unmentioned is dropped when the servers no longer include such a server, so none stays stored out of sight.
- **`ecs` is refused:** a recursive upstream asks authoritative servers, which never get a client subnet, so a `recursive://` upstream with `ecs` set to anything but `strip` is rejected when the configuration is checked.
- **Fast after the first time:** zone cuts and server addresses are remembered (bounded, by their TTLs), answers go to the normal cache, and servers are picked by measured response time. A first lookup in a new zone takes a few round trips (about 30 to 400 ms); after that, one.
- **Hedged:** when a server is slower than usual (1.5 times its usual response time, at least 150 ms), the next server is asked too, and the first good answer wins, so one sluggish server doesn't hold up a lookup.
- **Root priming** (RFC 8109): on first use, the built-in root server addresses are only used to ask for the root's current list, which is then remembered for a day. A root server that changes address doesn't need a new WrenDNS.
- **A local copy of the root zone** (DNS-909, ADR-1201, RFC 8806; `local_root = true`, or **Keep a local copy of the root zone** on the upstream in the Advanced view; off by default): each node keeps the whole root zone and answers the first step of every lookup from it, so the root servers see no question at all, not even for mistyped names. Turn it on for privacy or for a quicker first lookup.
  - *Where it comes from:* a zone transfer (AXFR, TCP port 53) from the root servers whose operators allow it (b, c, d, f, g and k), from the upstream's `source` address when it has one, and over IPv6 too with `ipv6 = true`. About 2 MB is fetched at start and whenever the root changes (about twice a day); in between, a node asks one server for the serial number every half hour or so. The copy is in memory only (about 2 MB), so a restart fetches it again.
  - *When it is trusted:* only when its ZONEMD checksum (RFC 8976) matches the zone received, and the checksum, the SOA record and the zone's keys are signed by a chain that ends at this node's root trust anchor (the same anchors as DNSSEC validation, `trust_anchors_file` included). This check is done with `[dnssec] mode = "off"` too.
  - *When there is none:* a copy that is missing, refused, or older than the zone's own expiry (a week without news) is not used, and the root servers are asked as usual: DNS goes on. The health reason `root_copy_unavailable` says why; `root_copy_not_refreshed` says that a copy still in use has had no news for more than a day.
  - *To see it:* the upstream's row on the Upstreams page (`rootCopy` in `GET /api/v1/upstreams`) shows the state, the serial number and how many questions it answered; the metrics are `wrendns_root_copy_usable` and `wrendns_root_copy_answers_total`, and **Trace the lookup** shows `Local root zone copy` in place of a server.
  - *In a cluster:* each node fetches its own copy. The setting waits until every node runs a build that knows it.
- **DNSSEC:** with `[dnssec] mode = "validate"` the signatures come along and are checked from the root's trust anchor, as for forwarded answers.
- It's an upstream like any other: mix it into a group with forwarders (for example `strategy = "failover"` with a public resolver as the fallback), or route only some domains through it.
- Limits that stop loops and broken zones: 16 CNAME hops, 32 referrals, 96 queries per question; servers get at most 1.2 s each.
- Non-existent names that validated NSEC records already cover are answered without asking (RFC 8198; see DNSSEC below).
- Moving from Pi-hole with unbound: import both, see [Coming from Unbound](#coming-from-unbound). Technitium's import uses `recursive://` directly when it has no forwarders.

### Device keys
WrenDNS can make the key that a device needs on a listener with `require_client_id` (CLD-923). In the web UI: **Clients**, **Keys** at the device (admins). The value is shown **once**: set it on the device before you close the panel.

Over the API, `POST /api/v1/clients/{id}/keys` with `{"transport": "doh"}` or `{"transport": "dot"}` makes a key for a configured device (`{id}` is its registry ID, from `GET /api/v1/clients`). The answer holds the value, 26 characters, **once**: write it down or set it on the device at once.

- A **DoH key** is the last part of the DoH address, `https://dns.example.net/dns-query/<key>`. It is sent inside TLS. The node keeps only its SHA-256.
- A **DoT label** is the first label of the server name, `<label>.dns.example.net`, which is what a phone's Private DNS setting takes. A server name is sent in clear, so the label opens DoT and DoQ only, never DoH.
- `GET /api/v1/clients/{id}/keys` lists a device's keys by key ID, without the values. A device has at most 8 keys, and a cluster 1,024.
- `POST /api/v1/clients/{id}/keys/{keyId}/rotate` makes a new value. The old one works for `graceSecs` more (24 hours when absent, at most 30 days, 0 ends it at once).
- `DELETE /api/v1/clients/{id}/keys/{keyId}` revokes a key. Every node refuses it as soon as it has the new configuration version, also while the cluster is pinned to a version. A revoked key cannot be taken back.
- Only an admin can do this. An agent can list the keys and send `"dryRun": true` for a plan. The audit log has `device_key.create`, `device_key.rotate` and `device_key.revoke`, with the key ID.
- In a cluster, the first key waits until every node runs a version that knows device keys.
- A key belongs to the device: a new name keeps it, and removing the device ends it, also when you add the device again. A device that is only missing for a while, because an entry has an error, gets its key back when you repair it. A backup holds the DoT labels and the hashes, so restoring an old backup brings back keys that were revoked after it was made: revoke them again.
- **With WrenDNS Cloud linked**, the primary tells the cloud the DoT labels and their key IDs, and which of them are revoked, so that the cloud passes a known device on to your node and refuses the rest. It never tells a DoH key, a device's name or an address. **Settings → WrenDNS Cloud** shows under **Device keys** whether the cloud has the current ones. If the cloud still has a key as revoked that your node accepts, for example after you restored a backup, the device's **Keys** panel says so: revoke it there too. After you restore a backup, the phones' keys can show as out of date ("stale") in the cloud: your node keeps answering the keys it has, and the cloud keeps the newer list it had. A later version adds the step that sends the restored list.

### Linking a computer
A **device link** lets the Wren app in one profile on one computer read that computer's own state and its own recent blocks, and report what its network side looks like (API-909, API-907). It can allow no name, pause nothing and change no setting. Only an administrator who is signed in makes a link: open **Links** at a device under **Clients**.

**[Linking a computer](device-link.md)** has the whole of it: the questions, the fingerprint, shared computers, managed links, what a report is, how links end, every finding, and the API.

Three things to know before the first link:
- The app needs HTTPS. A reverse proxy that ends TLS must be in `[api] trusted_proxies`, or every link ends at its first call.
- The app shows a computer its own data only when the device is matched by a MAC address, a client ID, a device key, or an address that you marked as fixed to it.
- After you restore a backup, look at the links of each device: a backup that is older than a revoke brings the link back.

## DNS cookies, padding and keepalive
Three options that a client can ask for in its query (DNS-908, ADR-1202). All are off by default, apply without a restart, and change nothing for a client that does not ask. Set them under **Settings → Query handling → Cookies, padding and keepalive** (operators), with `PUT /api/v1/edns-settings/default`, or in the file:
```toml
[edns]
cookies = false     # DNS cookies over UDP and TCP (RFC 7873, RFC 9018)
padding = false     # fixed sizes for encrypted messages (RFC 7830, RFC 8467)
keepalive = false   # tell TCP and DoT clients the idle timeout (RFC 7828)
```
- **Cookies.** A client that sends a cookie gets a server cookie back and repeats it from then on, so someone who can't see the traffic can't forge an answer to it. A wrong, old or foreign cookie never causes a refusal: the query is answered, with a fresh cookie. Only a cookie option of an impossible length is answered FORMERR, as the RFC asks. A server cookie is good for an hour, and the secret behind it changes daily. Check it with `dig +cookie example.com @<node>`: from the second query on, the COOKIE line ends in `(good)`.
- **In a cluster the nodes share the secret,** so behind a shared address a cookie from one node is good at the others. The primary makes it, replaces it every day and hands it to the members with the other stored secrets, encrypted on each node. It is on no list: nobody sets, clears or reads it, and it is in no backup or support package. DNS never waits for it. A node that has none (a standalone node, a resolver pod, a node whose secrets store is locked, or any node until every member's build knows the shared secret) uses one of its own, and a client that moves there gets a fresh cookie. Without a primary the members go on with the last one.
- **Padding.** Over DoT, DoH, DoH3 and DoQ, the answer to a client that pads is filled up to a multiple of 468 bytes. Queries to `tls://`, `https://`, `h3://` and `quic://` upstreams are filled up to a multiple of 128. Plain DNS is never padded: anyone on the path can read it anyway.
- **Keepalive.** Over TCP and DoT, a client that asks is told that an idle connection stays open for 10 seconds.
- **Cookies towards authoritative servers** are a switch of their own: `cookies = true` under `[upstream.recursive]`, or **Send DNS cookies to servers** on a `recursive://` upstream. A reply that carries another cookie is dropped, and a server that insists on cookies (BADCOOKIE) is asked again with the one it gave. Servers without cookies are asked as before.
- **In a cluster** the settings are shared, and wait until every node runs a build that knows them.

#### The key that linked computers know
A linked computer recognises each node by the key of its API certificate. The link string and every answer to the computer carry these keys as pins (`sha256/…`).

- **The node's own certificate** (`tls = { self_signed = true }`): the key stays the same when the certificate is made again. Its files are `api-tls/key.pem` and `api-tls/cert.pem` in the data directory. If you delete `key.pem`, the node makes a new key and every linked computer loses this node.
- **To change that key:** **Settings → System → Key for linked computers → Change the key**. The node makes the new key and announces it at once. It changes to it by itself when linked computers could read the new pin for 30 days. Only time in which the node was running counts, whatever its clock says, so the date on the card is an estimate. A computer that does not connect in that time needs a new link.
- **Your own certificate** (`tls = { cert = "…", key = "…" }`): announce its key on the same card 30 days before you install it (paste the certificate or its pin; the date on the card holds when the node's clock was right), and keep the key when you renew the certificate. Linked computers then follow. If you don't announce it, they check the certificate by its chain, which works only for computers that were linked while it was in use and that trust its issuer.
- If a key comes into use that was not announced, the card and the log warn. Put the earlier certificate back and announce the new key, or make new links.
- Each node has its own key and its own card. Only an admin's signed-in session on the local network can change this. Over the API: `GET /api/v1/api-key`, `POST` and `DELETE /api/v1/api-key/next`, `PUT /api/v1/api-key/announced`, `DELETE /api/v1/api-key/unannounced`. The audit log has `api_key.next.create`, `.cancel`, `api_key.announce` and `api_key.warning.dismiss`.

## Encrypted upstreams
```toml
[[upstream]]
name = "cloudflare-dot"
url = "tls://1.1.1.1"                       # DNS over TLS, port 853
tls_server_name = "cloudflare-dns.com"      # name on the certificate

[[upstream]]
name = "quad9-doh"
url = "https://dns.quad9.net/dns-query"     # DNS over HTTPS (HTTP/2, or HTTP/1.1 if that is all the server speaks)
bootstrap = ["9.9.9.9", "149.112.112.112"]  # how to look up dns.quad9.net itself

[[upstream]]
name = "google-h3"
url = "h3://8.8.8.8/dns-query"              # DoH over HTTP/3 (or https:// with http_version = "3")
tls_server_name = "dns.google"

[[upstream]]
name = "adguard-doq"
url = "quic://94.140.14.14"                 # DNS over QUIC, port 853
tls_server_name = "dns.adguard-dns.com"
```
- Certificates are verified against the built-in Mozilla root set, so no CA files are needed, even in a minimal container. `tls_insecure_skip_verify = true` turns verification off (a warning is logged; don't use it on untrusted networks).
- **Hostname upstreams** are looked up through `bootstrap` servers, or the system resolvers from `/etc/resolv.conf` when `bootstrap` is empty (never through WrenDNS itself), and the result is cached for its TTL. To skip the lookup, put the IP in the URL and set `tls_server_name`.
- Connections are kept open and reused: many queries share one DoT connection (`pool_size`, default 4; closed after `idle_timeout_ms`, default 30 s), and DoH multiplexes every query over a single HTTP/2 connection (or, with an HTTP/1.1-only server, uses up to `pool_size` connections, one request at a time on each). A new connection finishes its handshake even when the query that started it runs out of time, so the next query finds it ready. A connection that stops answering altogether (queries waiting 3 s with nothing coming back, as when something along the way drops it silently) is closed, and its queries retry at once on a new one. The `wrendns_upstream_connections_*` metrics show how often connections open, why they close, and whether TLS sessions resume. DoQ keeps one QUIC connection per upstream with a stream per query, reconnects when it closes, and never uses 0-RTT; DoH over HTTP/3 does the same with a request per query.
- **DoQ and DoH over HTTP/3 upstreams** keep one QUIC connection. A query that finds the connection it reused already closed by the server (closed, reset, or timed out) is sent once more on a new connection within the same attempt (counted in `wrendns_upstream_connection_retries_total`). A query on a connection it just opened is not retried, nor one whose stream the server reset or stopped, nor one on a connection the server closed for excessive load. A DoQ handshake runs in a task of its own (3 s at most), so a query that runs out of time does not abandon it and the next query waits for it instead of starting another.
- `http_version = "3"` on an `https://` upstream uses HTTP/3 only; `"2"` offers HTTP/2 only; `"auto"` (the default) offers HTTP/2 and HTTP/1.1 in the TLS handshake and speaks whichever the server selects, so a DoH server that only speaks HTTP/1.1 (the `CleanBrowsing` presets) works. Over HTTP/1.1 each connection carries one request at a time, kept alive between queries, and up to `pool_size` connections are open at once; the rest of the queries wait for a free one. Certificate checks, `spki_pins`, bootstrap, `source`, proxies, timeouts and health checks are the same on both. Metrics and the query log call both `doh`.
- `doh_method = "get"` sends DoH queries as `GET /dns-query?dns=…` (RFC 8484 §4.1) instead of POST, for providers or HTTP caches that prefer it. The query ID is 0 either way, so identical questions make identical URLs.

### DNSCrypt and DNS stamps
Use a DNSCrypt server (as dnscrypt-proxy does next to a Pi-hole), or any server from a DNS stamp list (the public list at dnscrypt.info), by pasting its `sdns://` stamp as the URL:
```toml
[[upstream]]
name = "adguard-dnscrypt"
url = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"
```
- **DNSCrypt stamps** become a DNSCrypt v2 upstream: the server's certificate is fetched and checked against the provider key in the stamp, then every query is encrypted (X25519 with XChaCha20-Poly1305 or XSalsa20-Poly1305, whichever the certificate offers) and padded, over UDP with TCP for large answers. Certificates are refreshed hourly and when they expire. The whole certificate fetch (the UDP query and the TCP retry for a large set) ends at the upstream's timeout, and a query that finds a fetch under way uses the certificate it has while that is still valid. When a refresh fails and the certificate has not yet expired, queries go on with it (a debug line in the log says so) and no new refresh is tried for 30 seconds.
- **DoH, DoT, and DoQ stamps** become the matching `https://`, `tls://`, or `quic://` upstream, with the stamp's host name as the TLS name and its address (if any) pinned, so no bootstrap lookup is needed.
- **Certificate hashes in stamps are enforced:** when a DoH, DoT, or DoQ stamp lists hashes, some certificate in the chain the server presents (usually an intermediate CA) must match one of them, on top of the normal certificate check (and even with `tls_insecure_skip_verify`). If a provider changes CAs before its published stamp is updated, the upstream fails with "no certificate in the server's chain matches the stamp's hashes": take the newer stamp, or use the plain `https://` / `tls://` URL, which checks the certificate the usual way.
- Tested against AdGuard, OpenDNS, CleanBrowsing, Comodo, and cryptostorm's DNSCrypt servers. *Not supported:* DNSCrypt over IPv6-only paths without an IPv6 route.

**Anonymized DNSCrypt.** Add a relay, and the queries go through it: the relay sees your address but can't read the queries, and the resolver reads the queries but sees only the relay's address. Pick a relay run by someone other than the resolver (the public relay list at dnscrypt.info has stamps):
```toml
[[upstream]]
name = "adguard-anon"
url = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"
relay = "sdns://gQ8yMDMuMC4xMTMuNzo0NDM"     # a relay stamp (this one is 203.0.113.7:443), or "ip:port"
```
- Everything goes through the relay, the certificate fetch included, over UDP and over TCP for large answers.
- `relay` is only valid on a DNSCrypt (`sdns://`) upstream.

### Client subnet (ECS)
Some CDNs pick a server near the client by the subnet a resolver sends along (EDNS Client Subnet, RFC 7871). WrenDNS never sends your devices' subnets. When a far-away public resolver gets you slow CDN answers, you can send a subnet of your choice instead, for example your ISP's public block:
```toml
[[upstream]]
name = "quad9-ecs"
url = "tls://9.9.9.11"            # Quad9's ECS-enabled service
tls_server_name = "dns11.quad9.net"
ecs = "203.0.113.0/24"            # sent with every query (default: "strip", nothing sent)
```
- The same subnet goes with every query, so cached answers stay valid for everyone and no device's address leaves your network.
- ECS options from your devices are never forwarded, and an upstream's ECS reply never reaches them.

When WrenDNS serves clients on public addresses (a hosted resolver, or a VPS for a family spread over several ISPs), `ecs = "client"` sends each client's own subnet instead:
```toml
[[upstream]]
name = "quad9-ecs"
url = "tls://9.9.9.11"
tls_server_name = "dns11.quad9.net"
ecs = "client"                    # each client's /24 (IPv4) or /56 (IPv6)
```
- Only the subnet goes out: the address cut to /24 or /56, the privacy defaults RFC 7871 recommends.
- Clients on private, loopback, link-local, CGNAT (100.64.0.0/10), or ULA (fc00::/7) addresses send nothing, since their subnet would tell a CDN nothing. On a home network that's every device, so `"client"` only matters for public clients.
- Answers from an upstream group with a `"client"` member are cached per subnet, so one subnet's answer never reaches another. They're also left out of the cache file kept across restarts.
- The subnet comes from the client's address (after PROXY protocol, if enabled). ECS options your clients send are still never forwarded.

### Through a proxy (Tor)
Send an upstream's traffic through a SOCKS5 or HTTP proxy, for example Tor, so the resolver never sees your address:
```toml
[[upstream]]
name = "quad9-tor"
url = "tls://dns.quad9.net"                 # the proxy resolves the name: no bootstrap, no leak
proxy = "socks5://127.0.0.1:9050"           # or "http://127.0.0.1:3128", with optional user:pass@
```
- Works with `tcp://`, `tls://`, and `https://` upstreams, and with `udp://` through a SOCKS5 proxy that supports UDP ASSOCIATE (RFC 1928 §7, e.g. Dante). A truncated UDP answer is asked again over TCP through the same proxy. A few associations are kept open and reused.
- Tor and HTTP proxies don't carry UDP: use `tcp://` (or `tls://`) with them.
- A hostname in the URL is passed to the proxy as a name, so the lookup happens at the proxy's end (with Tor, at the exit).
- Credentials in the proxy URL (`socks5://user:pass@host:port`) never appear in logs.

### Pinning and client certificates
```toml
[[upstream]]
name = "office-dot"
url = "tls://10.0.0.53"
tls_server_name = "dns.office.example"
tls_ca = "/etc/wrendns/office-ca.pem"      # trust this CA for this upstream only
tls_client_cert = "/etc/wrendns/client.pem" # servers that require a client certificate (mTLS)
tls_client_key = "/etc/wrendns/client.key"
spki_pins = ["kXbB2F3...base64...="]        # the server's key must be one of these
```
- **Pins** are the base64 SHA-256 of the server certificate's public key (SPKI), checked after the usual verification. With `tls_insecure_skip_verify = true` only the pin is checked, which suits a self-signed server you pin. List two pins (current and next key) to rotate keys without an outage. To get a server's pin:
  ```sh
  openssl s_client -connect 10.0.0.53:853 -servername dns.office.example </dev/null 2>/dev/null \
    | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary | base64
  ```
- The files are read when the configuration loads (and on every reload); a missing or unreadable file is a configuration error.

### Plugin upstreams
Anything that can answer DNS can be an upstream, in any language, without linking into WrenDNS: a plugin speaks plain DNS messages over a stream (a 2-byte length, then the message, as DNS over TCP does) on a Unix socket.
```toml
[[upstream]]
name = "magicdns-bridge"
url = "unix:///run/magicdns.sock"           # a socket another service listens on

[[upstream]]
name = "consul"
url = "exec:///usr/local/bin/consul-dns-plugin"
args = ["--datacenter", "home"]
```
- With `exec://`, WrenDNS starts the program and tells it where to listen in `WRENDNS_PLUGIN_SOCKET` (under `<data_dir>/plugins/`; `WRENDNS_UPSTREAM` has the upstream's name; for this release the pre-rename names `TELLTALE_PLUGIN_SOCKET` and `TELLTALE_UPSTREAM` are set too, so an older plugin keeps working). If it exits, it's restarted after 1 s, then 2, 4, ... up to 60 s (back to 1 s once it has run for a minute). Its output goes to WrenDNS's log. It's stopped when the configuration changes or WrenDNS stops. <!-- rebrand:keep -->
- The plugin gets WrenDNS's environment except every `WRENDNS_*` variable but the two above: settings given through the environment can hold credentials (an upstream's headers, an OIDC `client_secret`), besides `WRENDNS_SECRETS_KEY`, `WRENDNS_SECRETS_PREVIOUS_KEY`, `WRENDNS_BOOTSTRAP_ADMIN_PASSWORD`, `WRENDNS_BOOTSTRAP_ADMIN_PASSWORD_HASH` and `WRENDNS_TOKEN` (the self-update's checks and restart don't get those five either). Its `args` are treated as credentials: the API and `wrendns config check --print` show them as `<redacted>`.
- A plugin can't hurt the resolver: it's another process, every exchange has the upstream's timeout, and a dead plugin is a failing upstream like any other (health, breaker, the group's other members).

## Commercial filters behind WrenDNS
*(REQ: UPS-013; ADR-997)* Devices ask WrenDNS (DHCP hands out its address), and WrenDNS asks a commercial filter for the names it doesn't answer itself. You keep WrenDNS's per-device policy and visibility, and the commercial categories apply on top.

### With a gateway that filters traffic (UniFi content filtering, CyberSecure)
A gateway's content filtering may work on DNS, not on traffic. On UniFi gateways tested in 2026, the content filter answers filtered names with a sinkhole address and intercepts DNS a device sends straight to the internet on port 53. But it does **not** touch queries sent to a resolver on the LAN (WrenDNS or Pi-hole), and it doesn't block a connection to a filtered site's real address. Check your own gateway the same way: ask its DNS, an outside resolver on port 53, and WrenDNS for a name the filter should block, then try the site's address directly. On such a gateway:
- **A device that uses WrenDNS is filtered only by WrenDNS** (its lists and categories), unless WrenDNS forwards that device's group to the gateway's DNS from the device's own network (the `source` setting below, with the node on that VLAN, see "Serving several networks"), so the gateway applies that network's profile.
- **WrenDNS** decides what a name resolves to, per device and group, and records who asked what.
- **The gateway** catches a device that bypasses the LAN resolver with plain DNS to the internet; DoH or DoT in an app bypasses both unless the gateway blocks encrypted DNS.
- Group devices in both places. WrenDNS groups are in **Groups**; UniFi's profiles are in its own console. They are not synchronised by this feature.

- **What the gateway sees of WrenDNS's lookups:** only the encrypted DoT or DoH connections from the WrenDNS node to the commercial resolver, never which device asked for which name (that is visible only to WrenDNS, and to the resolver). If the gateway's encrypted-DNS or DoH blocking applies to the network the WrenDNS node is on, it can block those upstream connections and every query to that upstream then fails. Exempt the WrenDNS node (by its address or its device) from that blocking in the UniFi console.

### Commercial DoH and DoT filters, one per group
Send a group's questions to a commercial resolver with [per-group upstreams](#upstream-servers-per-group): an `[[upstream]]` for the service, an `[[upstream_group]]` holding it, and `upstreams = "..."` on the group. Their privacy terms are theirs, and every one sees the names that group looks up. Forms below were checked on 2026-11-18 against each provider's own documentation, except where a cell says it comes from a community forum.

| Service | DoH form | Device name in the URL | Privacy, in one line |
|---|---|---|---|
| NextDNS | `https://dns.nextdns.io/<profile>` | Yes: `https://dns.nextdns.io/<profile>/<device-name>` (URL-encoded). The DoT form (`<device-name>-<profile>.dns.nextdns.io`, spaces as `--`), the `device_name` query parameter and the `X-Device-Name` header come from NextDNS's help forum, not its documentation: try them before relying on them | Logs nothing unless you turn on a feature that needs it; you choose what, how long and where (nextdns.io/privacy). |
| Control D | `https://dns.controld.com/<resolver-id>` | Yes: a client name after the resolver ID, `https://dns.controld.com/<resolver-id>/<name>` (DoT: `<resolver-id>-<name>.dns.controld.com`; docs.controld.com/docs/device-clients). The resolver ID itself stands for one device in your account, so one Control D device per WrenDNS group still works | Its policy names website data it collects; it states no DNS log retention, so ask Control D (controld.com/privacy). |
| CleanBrowsing | `https://doh.cleanbrowsing.org/doh/family-filter/` (also `adult-filter`, `security-filter`) | No (the free filters are fixed; paid plans have their own endpoints) | Its filters page states no query logging terms: read its privacy policy before relying on it. |
| Cloudflare for Families | `https://family.cloudflare-dns.com/dns-query` (malware only: `https://security.cloudflare-dns.com/dns-query`) | No profiles at all | The public resolver's logs and truncated IPs are deleted within 25 hours (developers.cloudflare.com/1.1.1.1/privacy). |

The catalog has all of them as templates (`wrendns presets list`; nothing is active until you add it): `nextdns`, `controld`, `controld-free`, `cleanbrowsing-family`, `cleanbrowsing-adult`, `cleanbrowsing-security`, `cloudflare-family`, `cloudflare-security`.
```sh
wrendns presets show nextdns --param profile=abc123 --proto https --group kids >> wrendns.toml
```
A device name in the NextDNS path: after `show`, append `/Kids-iPad` to that upstream's `url` (one upstream per name).

### Sending a group's queries from a chosen address
Some filters know a network by the address its queries come from, and a node on several networks (a VLAN, a second NIC) may need to pick one. Set `source` on the upstream (`udp://`, `tcp://`, `tls://`, `https://`; not with a `proxy`):
```toml
[[upstream]]
name = "family-filter"
url = "tls://family-filter-dns.cleanbrowsing.org"
source = "198.51.100.0/24"      # or one address: "198.51.100.252" or "198.51.100.252:0"
```
- A network means *the address this node holds in it*, so one shared upstream works on every node even though their addresses differ (.11 on one, .12 on another). An address is for one node.
- The address must be on an interface of the node (for another network to see it, a real interface such as a VLAN interface, not an alias). **Saving** an upstream (UI, API, MCP) whose `source` names no address the node holds is refused (422) before anything is stored. A configuration that already holds one (a VLAN interface that isn't up yet at boot, an address lost later, a replica or a pod without that network) never stops the node: that upstream's queries fail fast and it shows the problem on **Upstreams** and in the health icon (`upstream_source_lost`), every other upstream keeps answering, and it recovers on its own (the address is looked up again every few seconds). `wrendns config check` and **Test it** report it too. An existing pooled DoT or DoH connection stays open until it closes, so a removed address shows up when the next connection is made.
- **In a cluster, name a network, not an address.** An address is one node's; every other node would run that upstream degraded. A network (`198.51.100.0/24`) resolves to the address each node holds in it, and a node with none shows the problem on its own row.
- **Containers and Kubernetes:** under the Docker bridge or in a pod, the node's own addresses are the container's, so there is no VLAN address to bind. Use host networking (`network_mode: host`, `hostNetwork: true`) on a node that needs a `source`, or leave `source` off.
- **Binding an address does not choose the interface.** Linux routes by the *destination*: with the default route on `eth0`, a query bound to `198.51.100.252` still leaves through `eth0`, untagged, carrying a VLAN-100 source address. The gateway may drop it as spoofed, or the reply comes back by the other path. Add a routing rule so traffic from that address uses the VLAN's own route table (the runbook below).
- A query to a hostname upstream is sent to the first address of the source's IP version (an IPv6 source needs an AAAA record, an IPv4 source an A record); with none, the upstream shows that as its problem. An IPv6 link-local source (`fe80::`) is refused: it needs an interface scope a `source` doesn't carry.
- The lookup of an upstream's *hostname* (bootstrap) is sent from the node's default address, not from `source`: a filter keyed on the source address sees only the queries themselves from it.
- The port, if written, must be 0: each query still uses a random source port.
- **A `recursive://` upstream** takes `source` too: every query it sends to an authoritative server (UDP and TCP, root priming and the stub zone's health check included) leaves from that address. It asks only servers of the address's IP version, so an IPv4 source needs `ipv6` off or leaves the IPv6 servers unasked (DNS-903, ADR-1100).
- **In the UI:** Upstreams → Add or Edit → Advanced → **Source address**; the node's own addresses and networks are offered.
- This is not what makes a gateway's traffic filtering apply (see above).

#### Runbook: a VLAN address on Debian 12 or 13 with NetworkManager
This gives the node `198.51.100.252` on VLAN 100 (gateway `198.51.100.1`) and makes traffic from that address leave by the VLAN. Change the interface, VLAN ID and addresses to yours.
```sh
sudo nmcli con add type vlan con-name vlan100 dev eth0 id 100 \
  ipv4.method manual ipv4.addresses 198.51.100.252/24 ipv4.never-default yes \
  ipv4.route-table 100 ipv4.routes "0.0.0.0/0 198.51.100.1 table=100" \
  ipv4.routing-rules "priority 100 from 198.51.100.252 table 100" ipv6.method ignore
sudo nmcli con up vlan100
```
Check it:
```sh
ip -br addr show eth0.100 || ip -br addr show vlan100   # the address is up
ip rule                                                  # 100: from 198.51.100.252 lookup 100
ip route show table 100                                  # default via 198.51.100.1 dev ...
ip route get 1.1.1.1 from 198.51.100.252                # leaves by the VLAN interface
```
Then set `source = "198.51.100.0/24"` on the upstream. The VLAN must also be allowed on the switch port the node is plugged into. The systemd unit starts `After=network-online.target`; with NetworkManager that target waits only if `NetworkManager-wait-online.service` is enabled (`systemctl is-enabled NetworkManager-wait-online`). Even so, a node that starts before the VLAN is up now starts and picks the address up when it appears.

## How a query is answered
```mermaid
flowchart LR
  Q[query] --> P{parse}
  P -- malformed --> E[FORMERR / NOTIMP / BADVERS]
  P --> C{cache}
  C -- fresh hit --> A[answer, TTLs counted down]
  C -- miss / expired --> U[upstream group]
  U -- answer --> S[cache + answer]
  U -- slow or failing, have stale data --> ST[stale answer + EDE 3]
  U -- all failed --> SF[SERVFAIL + EDE 22]
```
- **Cache:** answers are cached for their TTL (clamped by `[cache] min_ttl`/`max_ttl`). Negative answers are cached when the upstream includes an SOA. SERVFAIL is cached for 5 seconds, and never served stale afterwards: an expired failure is asked again. Hot entries are refreshed in the background just before they expire.
- **Upstreams:** if an upstream is slow, the next one is tried *in parallel* rather than after a timeout, and the first good answer wins. The last healthy upstream left to try (the only one, in a group of one) may wait for its answer for the rest of the query's 2 s (not just `timeout_ms`, 400 ms by default), so a name the upstream has to look up itself (often several hundred milliseconds) isn't cut short and answered SERVFAIL. An upstream that fails 3 times in a row (or more than half the time) is benched for 10 seconds, doubling up to 5 minutes, then probed again. A SERVFAIL or REFUSED answer counts toward "more than half the time" but not toward "3 in a row", so a client retrying one broken domain can't bench a healthy upstream. Identical concurrent questions share one upstream request. Under `strategy = "parallel"` every member started together waits for its answer like that last healthy one (none of them has anyone to hand over to), so the fastest member is not cut off on a name it has to look up itself. A query that ends at its deadline (or with only a SERVFAIL in hand) lets the attempts still running finish in the background, each within its own timeout, so a silent upstream is benched after three such queries instead of never. An upstream whose breaker is open takes its half-open probe from the next active health check once the wait has run out, so one that no query reaches (a node with no clients) is brought back when it answers again.
- **Serve-stale:** if upstreams don't answer within 1.8 s (`[cache] stale_answer_client_timeout_ms`) and an expired answer is still in the cache (up to a day old by default), it's served with TTL 30 and Extended DNS Error 3 ("Stale Answer"), while the refresh continues in the background.
- **Answering recently expired names at once:** devices keep answers themselves, so most repeat questions reach the resolver just after the answer expired, and a plain cache misses them. With `stale_answer_client_timeout_ms = 0` an expired answer is given at once (TTL 30, EDE 3) while it's refreshed in the background, the way Pi-hole's cache optimizer works by default. `stale_max_age` bounds how old it may be (an hour matches Pi-hole), and `min_ttl` keeps short-lived answers a little longer (Technitium's default is 10 s):
  ```toml
  [cache]
  min_ttl = 10
  stale_answer_client_timeout_ms = 0   # answer an expired name at once, refresh it in the background
  stale_max_age = 3600
  ```
  These answers have the status `refreshed`, so `stale` keeps meaning "upstreams failed or were slow" (or the resolver was too busy to start the refresh). They cost about as much as a fresh cache hit. The trade-off is that a name whose address changed within the hour is answered once with the old address (for 30 s) while the new one is fetched. `[cache]` is per node: set it on every node of a cluster.
- **What the dashboard counts:** the **Cache hits** tile is every answer given from the cache: fresh, `refreshed`, or `stale`, out of the answers that weren't blocked or local. In the Advanced view its second line splits it ("41% fresh · 22% refreshed") and the status chart shows `refreshed` on its own. The Cache page's "Answered from the cache" is the same number per node, with the fresh share beside it. Prometheus counts a refreshed or stale answer as a cache miss plus one `wrendns_cache_stale_served_total`; the Grafana dashboard's **Answered from cache** panel shows both lines.
- **Privacy:** queries to upstreams carry a fresh random ID and source port, and none of the client's EDNS options (no client subnet, cookies, or MAC addresses are forwarded).
- **Loop protection:** outbound queries carry a random per-process tag. If one comes back to us (an upstream that forwards to WrenDNS), it's dropped and an error is logged instead of looping forever.

## Local records
Names on your network, answered by WrenDNS itself (authoritatively, before cache and upstreams):
```toml
[[record]]
name = "nas.home.arpa"
type = "A"                      # A, AAAA, CNAME, PTR, TXT, MX, SRV
value = "192.168.1.10"

[[record]]
name = "*.dev.home.arpa"        # wildcard: every name below dev.home.arpa
type = "A"
value = "192.168.1.20"

[[record]]
name = "_sip._udp.home.arpa"
type = "SRV"
value = "0 5 5060 pbx.home.arpa" # priority weight port target (MX: "preference exchange")

[local]
hosts_files = ["/etc/wrendns/hosts"]   # "IP name [alias...]" lines
auto_ptr = true                          # reverse lookups for every A/AAAA (default)
default_ttl = 300
```
- A name with no record of the requested type gets an empty authoritative answer (NODATA). Names that aren't local go to the upstreams as usual.
- CNAMEs are followed within local data; if the target is elsewhere, the client follows it.
- Hosts files skip `0.0.0.0`, `::`, and loopback entries (those are blocklists or this machine, not network hosts).
- `wrendns config check` validates record values and reads the hosts files.
- **In the web UI:** **Names on your network** lists every local name grouped by domain. Operators can add, edit, and remove names (A, AAAA, and CNAME in Simple; every type in Advanced), each with an optional TTL and an **Only on this node** box (a cluster doesn't share that name), run **Set up your home domain** (home.arpa by default) for a first device, **Send a domain to another server** (conditional forwarding, optionally only for some client groups or query types, with the DNSSEC trust anchor and the node-only box), and **Add a zone** (an authoritative zone with its records, its groups and its negative TTL; see [local zones](#local-zones)). Each change is previewed in a sentence and a diagram before it's saved, and every name has a **Test** link to Explain. Names and zones from the config files are shown read-only. Through the API: `GET /api/v1/records`, `PUT`/`DELETE /api/v1/records/{name}` with `{"records": [{"type": "A", "value": "192.168.1.10", "ttl": 60, "nodeOnly": false}]}`, `GET /api/v1/forwards`, `PUT`/`DELETE /api/v1/forwards/{domain}` with `{"servers": ["10.0.0.53"]}` (add `"stub": true` for a [stub zone](#stub-zones-the-zones-own-servers), `"matchGroup": ["Kids"]`, `"matchQtype": ["PTR"]`, `"dnssecNta": false` or `"nodeOnly": true` as needed), and `GET /api/v1/zones`, `PUT`/`DELETE /api/v1/zones/{name}` with `{"groups": [], "negativeTtlSeconds": 300, "records": [{"name": "printer.lab.example.com", "type": "A", "value": "10.0.0.20"}]}`; all take `?dryRun=true`, `If-Match`, and `Idempotency-Key` like devices. Agents with `config:write:records` may write zones too.
- **Moving from another DNS server:** `wrendns import zone exported.zone > records.toml` converts a zone file (Technitium's Zones → Export Zone, BIND, PowerDNS) into `[[record]]` entries for your config. The header lists anything with no local equivalent (SOA and NS aren't needed: WrenDNS answers these names itself). Names under the zone that you don't import still resolve normally, so a split-horizon domain keeps working: internal names answer locally, everything else publicly.

### Device names in DNS
Whether your router hands out addresses or you switch on WrenDNS's opt-in DHCPv4 server, WrenDNS can answer for your devices' names, so `ping kitchen-tablet.home.arpa` works and reverse lookups name your devices:
```toml
[local]
device_domain = "home.arpa"   # off when unset (RFC 8375's domain for homes; `lan` works too)
device_ttl = 60               # seconds; names follow DHCP, so keep it short
device_mdns = false           # also the names devices announce over mDNS ([clients] mdns)
companion_discovery = true    # companions find WrenDNS by themselves (companion.<device_domain>)
# shared_name = "dns.home.example.net"   # the name of the address that your nodes share
# home_domain_answer = true   # the domain itself answers: not set = automatic, true = always, false = never
```
- `companion_discovery` and `shared_name` are explained in [Companion pages, section 7E](companions.md#7e-how-a-companion-finds-wrendns). `home_domain_answer` is explained below, in [the domain itself](#the-domain-itself).
- Every device WrenDNS knows by name gets an A record and a PTR: devices you named (by one address, or by MAC at whatever address the router gives it), your routers' DHCP clients and reservations, and Home Assistant's devices. In a cluster, every node answers the names any node's routers know.
- Names become one label: `Kitchen Tablet` → `kitchen-tablet.home.arpa`, `Alex's iPhone` → `alexs-iphone.home.arpa`. When two devices end up with the same label (two phones called *android*), one keeps it: a device you named, then a router's or Home Assistant's name, then an mDNS name, then the lower address. The log counts these collisions; name one of the devices to settle it.
- Your own records win: a `[[record]]`, a hosts-file entry, or a zone's own record for the same name answers instead. Inside a [zone](#local-zones), a device name answers before the zone's NXDOMAIN.
- **IPv6 (T24.8):** a device a router reports with IPv6 addresses also answers AAAA for each of them, and each address has an `ip6.arpa` PTR for the same name, under the same label rules and the same offline rule as its IPv4 address. UniFi gives the addresses (`ipv6_addresses` of a connected client); a Home Assistant name takes the addresses UniFi has for the same MAC. Only usable ones are kept: link-local (`fe80::/10`), loopback, multicast, unspecified and IPv4-mapped addresses never name a device, up to four per device, and one address names one device (the better-ranked keeps it). A device the routers know only by an IPv6 address (no IPv4) isn't named yet, and SNMP's `ipNetToPhysicalTable` joins when M25's poller exists. `GET /api/v1/dhcp/leases` lists the addresses as `ipv6`; the **Clients → Discovered** table and a network's device list show them. Router names for client matching (`hostname:`) stay IPv4-only.
- Names appear within about 10 seconds of a router read. `GET /api/v1/dhcp/leases` shows each device's `dnsName`, and **Explain** says when a device name answered.
- `local` isn't accepted as the domain: it belongs to mDNS. No device gets the names `wpad` or `isatap` (a device that calls itself that could redirect other computers' proxy or tunnel settings), or `localhost`. A name that a device gave itself is never the domain itself (a [location](#locations) above the domain could make it so).
- In the UI: **Local DNS → Device names in DNS** shows the domain, the TTLs, the reverse-name switch, the mDNS switch, and how many names are answered now. *Change device names* checks each change before it's applied (an empty domain turns names off). The mDNS switch for names is disabled, with a link, while `[clients] mdns` is off. The **Listen for mDNS announcements** switch on the same card is an admin's, because it opens multicast listening on every node; an operator sees it read-only, and no agent can change it. It takes effect after a restart on every node (the listener starts once, at start-up), and the dry run says so. `mdns_port` and `hosts_files` are shown read-only (set in the file). API: `PUT`/`DELETE /api/v1/local-settings/default` (operator; agents with `config:write:local`) and `PUT`/`DELETE /api/v1/clients-settings/default` (admin only; no agent scope). MCP: `plan_set_device_names`.
- The file's fields win over the UI's, field by field: a field `[local]` or `[clients]` sets in the file shows "set by file" and can't be changed in the UI, and a change that would set it there is refused (409 `set_by_file`).

### The domain itself
The domain itself, such as `home.example.net`, can answer too, so the name leads to your nodes. The UI listens on port 8053 by default, so the address is `http://home.example.net:8053`; without a port only if the UI listens on 80 or 443.

`home_domain_answer` has three choices:

| In the UI | In the file | What happens |
|---|---|---|
| **Automatic** (default) | not set | The domain answers, unless your upstream servers give it another address. A site that works is left alone. |
| **Always** | `true` | The domain answers, also when your upstream servers give it another address. |
| **Never** | `false` | WrenDNS adds nothing at the domain, and SOA and name servers stay as they were. |

- **A site that works today is left alone.** On Automatic, WrenDNS asks your upstream servers for the `A` and `AAAA` of the domain: every upstream group that a client can be sent to for it, the groups of your client groups too. It skips its own names and its cache. When one of them gives an address that is not WrenDNS's own, public or private, WrenDNS adds nothing: that can be your public web site, or a server at home that your gateway or internal DNS server names (split DNS). WrenDNS's own are the addresses of your nodes (those of the node's interfaces, and those that the nodes of a cluster give each other), the shared address and what WrenDNS itself would answer there. An address that only `[api] public_url` leads to does not count, because it can be a proxy's. Loopback, link-local and unspecified addresses (also all of `0.0.0.0/8`, as blocking answers use) do not count.
- **The card says which it is.** *A public address exists*, or *another server answers for it* when the addresses are private ones, and it shows them. To lead devices at home to your nodes instead, choose **Always**. To keep what you have, there is nothing to do.
- **Until it knows, it adds nothing.** After a first start, or a change of the domain, WrenDNS answers only after a lookup said "no such name" or "no data" (or gave only its own addresses and addresses that do not count). This is so for every domain, also one that no public zone can have, such as `home.arpa` or `home.lan`, because a gateway can name a server of yours there. So a node that has never had an answer from your upstream servers adds nothing: choose **Always** if you want the answer without a lookup. Only a domain that is a [zone](#local-zones) of yours for all clients answers at once: nobody is asked for it.
- **A lookup without an answer changes nothing.** This is so when one of the upstream groups gives no answer and none gives an address of another server. A home whose internet connection is down keeps what it has. The last answer is kept in the data directory (`home_domain.json`), so a restart goes on with it.
- **It looks again** every 10 minutes, within seconds of a change of the domain or your upstreams, and every 30 seconds while there is no answer. When another address appears, Automatic stops answering. Devices can hold the old answer for 60 seconds. Each node of a cluster looks for itself.

- **Which addresses.** The address that your nodes share: the record of `shared_name`, else `[cloud] home_addresses`. Without one of these, the address of each node that is up. A node that is down leaves that list; a shared address stays. These are the same addresses that `companion.<device_domain>` answers.
- **Who is answered.** Only a client at home: a private address, or an IPv6 address in a network of the node's own. A client outside, and a program on the node itself, get the same answer as before.
- **Your own setting wins.** Any record of yours at the domain (of one type only, too), a wildcard above it, a public name, a `[[route]]` that sends the domain to another server (unless a zone of yours for all clients has the name), or a rewrite of it: then WrenDNS adds no address, whatever the choice. A route or a rewrite does not count where a [location](#locations) covers the domain (next but one point): the location answers before anything is forwarded or rewritten, so neither is ever used for the domain. So does a device that you name in `[[client]]` when a [location](#locations) above the domain makes that exactly the domain. A name that a device gave itself (from DHCP, a router or mDNS) never gets the domain: such a device has no name then.
- **A location of the same name is not such a setting.** A location `home` with the domain `example.net` has its device names under `home.example.net` (such a location needs `flat_names = false`). The domain itself answers as above, and the location's devices answer as before. A type that has no address there gets no data, with the location's `SOA`. So it is with a location above the domain.
- **A location covers the domain also while WrenDNS adds nothing.** While WrenDNS adds no address (**Never**, no lookup yet, or another server has the domain), the location answers the domain itself: a location of the same name with no data, one above it with "no such name". Queries of your devices are not forwarded, so a public web site or another server at that name is not reached at home, and the card says so. Choose **Always** for your nodes, or add your own record for the domain with that server's address.
- **Other names and types.** Names below and above the domain resolve as before. At the domain, `AAAA` or `A` without an address, `HTTPS` and `SVCB` get no data. `MX`, `TXT` and the other types: when no public zone can have the name (see below), they get no data too, so that nothing says the name does not exist; elsewhere they resolve as before.
- **What happens now** is shown under **Local DNS → Device names in DNS**: the addresses it answers with, or why it adds none (your own record, wildcard record, public name, route or rewrite is used, or a device name of a location; a public address exists; another server answers for it; no lookup yet). If the domain is your public web site and you choose Always, clients at home get WrenDNS in place of the site.
- **One limit.** For a domain that may be public but that the public DNS does not have, a question for another type (such as `MX`) still gets "no such name" from your upstream. Some clients then keep that for the whole name until it expires. A record of your own at the domain, or a domain such as `home.arpa`, avoids this.
- **SOA and name servers.** WrenDNS made these up with `localhost`. They now name your nodes, for a client at home: a name in the domain that a node announces or that its reverse record gives, else the shared name, else `companion.<device_domain>`. Without such a name nothing changes. This is so for a [zone](#local-zones) without its own SOA or NS (a reverse zone too) and for the subtree of a [location](#locations); these two get no address. A zone file's own SOA and NS stay. A location's subtree answers its `SOA` and `NS` only when no public zone can have its name (the rule below); otherwise the question gets no data, as before, and the SOA that comes with it names your node.
- **SOA and name servers of the domain itself** are answered only when no public zone can have that name: one label (`lan`), or a name under `home.arpa`, `internal`, `lan`, `home` or `corp`. Elsewhere the public answer stays, so tools that look for the public zone (such as ACME clients) still find it. While Automatic holds back, these questions too go on to your upstream servers.
- In the UI: **Local DNS → Device names in DNS → The domain itself answers**. Through the API, `home_domain_answer` is `null` (automatic), `true` or `false`. In a cluster, choosing Always or Never waits until every member runs a version that knows the setting; going back to Automatic never waits.

### Locations
*(T36.10a; ADR-1081, ADR-1096; DSC-908 to DSC-913 and DSC-916.)* One `device_domain` is enough for a house. A location gives a part of the network, such as a second site, a lab or a VLAN of its own, a device-name subtree of its own, so `nas.home.example.net` and `nas.lab.example.net` are two devices:
```toml
[local]
device_domain = "example.net"

[[location]]
slug = "home"                              # the DNS label; devices answer as <device>.home.example.net
label = "Home"
networks = ["192.0.2.0/24", "vlan:30"]     # CIDRs, or a VLAN the routers report (or this node has an interface on)
# nodes = ["pi-a", "pi-b"]                 # who serves it; empty: every node
# domain = "example.net"                   # the parent domain; default: [local] device_domain
# visibility = "private"                   # shared (default), or answered only to clients in its networks
# flat_names = true                        # default: keep answering the old <device>.example.net names

[[location]]
slug = "lab"
networks = ["198.51.100.0/24"]

[[client]]
name = "Lab laptop"
match = ["192.0.2.9"]
location = "lab"                           # pin a device to a location whatever its address
```
- **Where a device is.** The location whose `networks` hold the device's address, from the configuration and the router network reads only (a `vlan:30` entry becomes the subnets the routers and this node's VLAN interfaces report for it; one nothing reports matches nothing, and the API says so), never from the CMDB. The most specific network wins; two locations claiming the same network apply to neither until one is changed. A `location` on a `[[client]]` wins over the address until it is removed. A device that moves is renamed within 10 seconds of the router read.
- **Names.** A device in a location answers as `<device>.<slug>.<domain>` (A, AAAA, and one PTR, the same name). A device on no location's network keeps `<device>.<device_domain>`, and with no `[[location]]` the answers are exactly as before.
- **Flat names.** While a location's `flat_names` is on, which it is by default, the old name `<device>.<device_domain>` keeps answering (A and AAAA, no PTR) for the location's devices, so bookmarks and scripts keep working. `GET /api/v1/locations` counts, per location, how many queries those names answered over the last 7 days on that node (a restart starts the count again): turn the switch off when it reaches zero.
- **Collisions.** When two devices want the same name, the device ADR-901 ranks first keeps it (a device you named, then a router's name, then mDNS, then the lowest address) and the others get nothing at that name; that goes for a flat name too (a device that loses only its flat name keeps its location name). A location's slug is never a device name under the same domain. One location's names may not sit inside another's (a location `lab` with `domain = "site.home.arpa"` beside `site` is refused), and `[local] device_domain` may not sit inside any location's names while any location answers flat names. `GET /api/v1/locations` lists every collision with the device that kept the name.
- **Private locations.** A private location's names, their PTRs and its flat names answer only to a client whose source address is in the location's networks. It is a split-horizon convenience, not access control: the source address is the only test. Every other name in a location's subtree gets "no such name" from this node, with the subtree's SOA, whoever asks, so a private name looks to an outsider like a name that does not exist, and no device name under a location is ever sent to an upstream.
- **API and agents.** `GET /api/v1/locations` and `/{slug}` (what each location composes, its devices, collisions and flat-name use); `PUT` and `DELETE /api/v1/locations/{slug}` for operators (with `dryRun`, `Idempotency-Key` and a reason; a location the files define is read-only: 409 `set_by_file`; deleting one a device is pinned to is refused until the device is unpinned); `location` on `PUT /api/v1/clients/{name}`, and `location` and `locationName` on each device. MCP: `list_locations`, `get_location`, and the plan tools `plan_set_location` (scope `config:write:locations`) and `plan_set_device_location` (a device's own `location`; scopes `config:write:clients` and `config:write:locations`, both needed to set, change or remove a pin, so a token that writes devices only gains nothing; a write that leaves the pin as it is passes and keeps it). Every write is audited (`location`, `client`).
- **Rolling upgrades.** An older replica refuses a shared section it does not know and keeps its last configuration, so the first location (a device `location` needs a location, so it is judged there) is refused while any cluster member's build does not announce locations: the API answers 409 `upgrade_required` naming the member and its version (dry runs too), and a reload (a signal, an API change or a Git commit) that adds the first one is refused on the primary and the previous configuration keeps serving (a Git commit's refusal shows on the cluster's Git source), and health shows the reason `upgrade_gate_holding`; a Git commit that was refused is applied again at the Git source's next poll once the members allow it, with no manual reload. **Start-up:** a primary that starts with a location (or a device `location`) in its file while the members have not all been heard, or one does not announce the feature, starts and serves DNS without the locations and device pins and does not publish them, and health shows `locations_held` naming the member or saying it is waiting to hear from the members; when every member is heard and announces the feature the held entries are applied without a restart and the reason clears; if the reload that applies them does not, the hold is kept (health still shows it, with "the reload that applies them failed; see the log") and judged again, backing off from two seconds to a minute. A restart of a cluster that already runs locations holds nothing (the last published version carried them, so every member knew them). The held entries stay out of the data members receive too, `GET /api/v1/locations`, `GET /api/v1/locations/{slug}` and the MCP read tools show the configured locations marked `held` with the reason, and a replica promoted during the hold holds them the same way until the member is upgraded. While the hold stands, a device you made through the API keeps its location pin when you rename it, regroup it or change its kind, and you can still pin one to a location the files define. A node with no cluster is never held. The version number never decides, because development builds of one version differ; the build announces what it knows. Upgrade the member, then repeat the change.
- **The Locations page** (T36.10c; DSC-914). **Devices → Locations** lists each location with its networks as resolved now, the nodes that serve it, the names it composes, every collision with the device that kept the name, and the flat-names switch with its 7-day count. Operators create, change and delete locations made through the API (Check is a dry run; turning flat names off asks for a reason); a location the file defines is read-only there. While the start-up hold stands the page shows why. A location that exists only in a primary's config file is not carried to a new primary when a failover happens during a start-up hold: the file is your own source, so give every node that should serve those locations the same file. The old primary's health reason, shown on the page too, says its held file entries were not published before it stopped leading. A device's edit form (click an address, **Name this device**) has a **Location** control that pins it or, with **From its address**, removes the pin. A location badge and filter show on the Clients lists, the Networks page (its table and a network's devices) and the CMDB list, which can also be grouped by location; a CMDB item is matched to its device by name, since the CMDB never places a device (DSC-910).
- **Not in this release.** Certificates, dynamic DNS and public names (T36.10d, e, f; the DNS-provider table itself is under DNS providers below, stored but not yet used); node names (`<node>.<slug>.<domain>`) under a location.
- Changing `[local] device_domain` renames every device in a location that has no `domain` of its own (it composes under that domain), and clearing it is refused while such a location exists.

### DNS providers
*(T36.10b steps 1 to 5; CLD-904, CLD-919, ADR-1084, ADR-1104, ADR-1112, ADR-1115.)* A DNS provider is an account at a DNS host (Azure DNS, Cloudflare, Amazon Route 53) or a self-run server that takes RFC 2136 updates signed with TSIG, where WrenDNS may write a few record sets: the challenge that proves a certificate's name, a changing home address. **This release stores and validates the table, and brings the write engine every change will go through, the Test action and the ownership ledger.** **All four kinds have provider code** (see their own sections below), and a fifth kind, `delegated`, covers a host with no usable API (Delegation, below). (Only a test-only entry named `nocode...` has none: its Test answers "no provider code for this kind yet" and it reads `not_used`.) Nothing calls the engine for a write until the certificate and dynamic-DNS work does, so a Test (which only reads) is the only call a provider receives today.
```toml
[[dns_provider]]
name = "azure-home"            # unique; locations and the certificate work refer to it
kind = "azure_dns"             # azure_dns, cloudflare, route53 or rfc2136
zone = "example.net"           # the zone the provider serves; names outside it are never written
credential_ref = "dns.azure-home.credential"   # the NAME of a stored secret; there is no inline credential and no file field
subscription = "00000000-0000-0000-0000-000000000000"   # Azure DNS: subscription, resource_group, tenant, client_id
resource_group = "rg-dns"
tenant = "00000000-0000-0000-0000-000000000000"
client_id = "00000000-0000-0000-0000-000000000000"
# route53: hosted_zone_id (optional); rfc2136: server = "ns1.example.net" (or "192.168.1.53:53"), key_name = "acme-key"
# a `delegated` entry (a DNS host with no usable API, GoDaddy and others) stores no credential and names the provider whose zone takes the challenge:
#   [[dns_provider]]
#   name = "godaddy-home"
#   kind = "delegated"
#   zone = "example.net"                  # the zone at the host with no API
#   delegated_to = "azure-home"           # the provider entry that holds the validation zone
dry_run = true                 # the default: compute and record changes, never write
max_writes_per_hour = 30       # 1 to 1000
max_writes_per_minute = 5      # 1 to 60
```
- **Credentials are names.** `credential_ref` names a stored secret (Settings → Integrations & secrets, `docs/secrets.md`): a client secret, an API token, an access key pair as `id:secret`, or a TSIG key. The table has no `credential` or `credential_file` field, so a credential never sits in a file, a body, an audit record, a support package or an MCP result. A reference to a secret this node does not store is refused through the API (422 `secret_missing`) and warned about at file load; the secret cannot be deleted while a provider names it.
- **Who may change it.** Admins only, through `PUT` and `DELETE /api/v1/dns-providers/{name}` (with a dry run, `Idempotency-Key` and a reason, every write audited as `dns_provider`). An operator and a viewer get 403, and an agent token gets 403 `agent_not_allowed` whatever its owner's role and scopes; there is no plan tool for the table. `GET /api/v1/dns-providers` and `/{name}` show each provider's settings with the credential as a name, whether this node stores that secret, whether the files define it, and its state; the MCP tool `list_dns_providers` reads the same (`config:read`) and there is no tool that writes one. A provider the configuration files define is read-only through the API (409 `set_by_file`).
- **Dry run first.** A new entry starts with `dry_run = true` and the card says so. A dry run reads the zone, records what it would have written as an audit entry marked dry run (old and new values, never the credential) and sends nothing. **The first successful Test ends it** (the entry is stored again with `dry_run = false`, on every node, audited as `dns_provider.dry_run_ended`); an entry the configuration file defines keeps the file's setting, and Test says so. An entry reads `not_used` (no provider code; every real kind has code, so only a test-only entry reads this), `dry_run` or `ready`.
- **Test and show scope.** `POST /api/v1/dns-providers/{name}/test` (the card's **Test and show scope** button; admins only, never an agent; it runs on the primary, which a replica forwards to) asks the provider what the credential may change and shows the zone, the record types, the record sets it is limited to, and a warning when it reaches further than WrenDNS needs. Nothing is written. The credential is in no answer, audit entry or health reason: a provider's own error text is scrubbed of it (the whole value and each part of an `id:secret` pair). An entry with no provider code (test-only; every real kind has code) answers `supported: false`.
- **Ownership (CLD-919).** The node changes or deletes only record sets it created itself or that an admin adopted. A record set that exists at the provider and is neither is refused (409) until you **Adopt** it (`POST .../records/adopt`; the **Records** table on the card lists the zone's `TXT`, `A` and `AAAA` record sets with who owns each). Adopting sends nothing to the provider, is audited as `dns_provider.adopt`, and works in dry run. The ledger lives in `state.db`, survives a restart and replicates to the other full members in the cluster's node-managed state, so a promoted replica keeps it; the first use waits until every member's build announces the ledger (409 `upgrade_required`). **Release** (`POST .../records/release`, the **Release** button on an owned row of the Records table; admins only, never an agent; a confirm first) is the inverse of Adopt: it removes the ledger row and sends nothing to the provider, so the record stays as it is there (in dry run too), and the node refuses to change or delete it (409) until an admin adopts it again. A record set the ledger does not hold is 409 and nothing is released. It is audited as `dns_provider.release`, target `<provider>/<name>/<type>`, with the previous owner (`adopted` or `created`) in the detail, and it waits for every member's build to announce `dns_provider_release` (409 `upgrade_required`). Nothing in this build starts a provider write that a release must wait for: the write engine checks ownership when a write starts, so a write that already passed that check when the release lands completes, and the next write sees the release.
- **Limits and failures.** Each entry limits its own writes (default 30 an hour and 5 a minute); a refusal says when to come back (429 with `Retry-After`), and a provider's own 429 backs the entry off by its `Retry-After` (doubling to 15 minutes when it sends none). A failing provider is a degraded health reason (`dns_provider_failing`) and never changes a DNS answer. Every write the engine makes is audited as `dns_provider.ensure` or `dns_provider.delete`, target `<provider>/<name>/<type>`, with the change ID the provider returned.
- **Rolling upgrades.** The table is shared by the cluster and an older replica refuses a section it does not know, so the first provider is refused (409 `upgrade_required`, naming the member and its version, dry runs too) while any member's build does not announce DNS providers, and the same judgement runs when a reload, a signal or a Git commit would add the first one. **Start-up:** a primary that starts with a `[[dns_provider]]` in its file while the members have not all been heard, or one does not announce the table, serves DNS without the providers and does not publish them; health shows `locations_held` (the one reason for everything the start-up hold keeps out) naming the member or saying it is waiting to hear from the members, and the providers are applied without a restart once every member knows them. A restart of a cluster whose last published version already carried providers holds nothing; a cluster that runs locations but not providers holds only the providers. A node with no cluster is never held.
- **The tab.** **Settings → DNS providers** (admins) lists each provider with its kind, zone, source (file or UI), the credential's stored secret and whether this node stores it, dry-run state, a "not used yet" mark for an entry with no provider code (none of the four kinds), the **Test and show scope** button with its result, and the **Records** table (folded, with a count) with **Adopt** on unowned rows and **Release** on owned ones. Add walks through the kind's scope instructions before the secret field: the `az role assignment create --scope` command for one Azure record set, the second `Reader` command for Azure and the note that the record set must exist, the Cloudflare token advice (zone read and DNS edit for one zone, and delegation when the zone holds anything else), the Route 53 IAM policy, the BIND `update-policy` grant. The gate's refusal is shown in the form with the member named.
- **Azure DNS (`kind = "azure_dns"`).** WrenDNS signs in to Microsoft Entra ID with the application's client credentials (the stored secret is the application's **client secret**; `tenant` and `client_id` are in the entry) and calls the Azure DNS REST API (`2018-05-01`) to read the zone's record sets and to PUT one. A delete empties the record set (a PUT with no records) instead of deleting it: a role on one record set cannot create it again, and Azure removes a resource's role assignments with it. The access token is kept in memory until two minutes before it expires, never longer than a day, and asked for again; a 401 from the API drops it and tries once with a new one. **Least privilege:** Azure can scope a role to one record set, so give the application `DNS Zone Contributor` on `.../providers/Microsoft.Network/dnszones/<zone>/TXT/_acme-challenge.<name>` (`az role assignment create --assignee <client_id> --role "DNS Zone Contributor" --scope <that path>`; Settings → DNS providers prints it filled in) and the read-only `Reader` role on the zone, because the engine reads the zone before it writes so it never replaces a record it does not own. **The record set must exist first**: create an empty `TXT` record set with the challenge name, because a role on one record set cannot create it (a write answered 403 says so). **Test and show scope** signs in, reads the zone and asks Azure for the application's effective permissions on it: write rights across the zone are reported as broader than needed (and what to move), a read-only grant at the zone is reported as sign-in accepted but write not proven (any write grant is on individual record sets, which Azure does not list for this credential, and a write is refused until DNS Zone Contributor is given on the challenge record set), and an answer without permissions says the limit is not known. The client secret expires on the date Entra gave it; store the new value under the same name before then. The login and management endpoints are fixed; nothing in the table changes them.
- **Cloudflare (`kind = "cloudflare"`).** WrenDNS uses a bearer **API token** (the stored secret) with the v4 API: it finds the zone by name (once per Test or write), lists the zone's `TXT`, `A` and `AAAA` records, and creates, patches and deletes records (Cloudflare holds one record per value, so a record set is made by re-using, changing, creating and deleting records until the values match; a TTL under Cloudflare's lowest, 60 seconds, is sent as 60). **Least privilege:** create the token with `Zone: Zone: Read` (to find the zone) and `Zone: DNS: Edit`, limited to this one zone. Cloudflare cannot narrow a token to one record, so the token can change every record in the zone: when the zone holds anything else of value, delegate the challenge name to a small separate zone instead (Delegation, below). **Test and show scope** checks the token (`/user/tokens/verify`; an account-owned token, which has its own verify path, is accepted with a note when the zone list works) and lists the zones it can edit (when Cloudflare's zone list says what the token may do per zone) or can read (when it does not; the note says which): more than one is reported as broader than needed, naming them, and a list longer than five pages is reported as "more than N". A token that cannot see the entry's zone (looked up by name) fails the test. A zone with more records than the node reads (50 pages of 100 per type) makes a listing fail instead of showing part of it.
- **Amazon Route 53 and RFC 2136 (step b4; ADR-1084 point 6).** The Test, the engine's writes and the Records table work for these two kinds as for the other two.
  - **`route53`.** The credential is one stored text secret, `ACCESS_KEY_ID:SECRET_ACCESS_KEY`. Requests are signed with AWS Signature Version 4, hand-rolled on `ring` (no AWS SDK, no new crate) and checked against AWS's published test-suite vectors, and go through the bounded HTTP client (response size cap, timeouts, no redirects) to `route53.amazonaws.com`. A write is one `ChangeResourceRecordSets` with an `UPSERT` or a `DELETE` (a delete repeats the set's current TTL and values, which Route 53 requires); a read is `ListResourceRecordSets`, paged. `hosted_zone_id` is optional: left out, the public zone of that name is found with `ListHostedZonesByName`. A record set that is an alias or has a routing policy is shown in Records as not made by WrenDNS and is never changed or deleted. TXT values are written as quoted strings of at most 255 characters and read back whole; a TXT value outside ASCII is refused. **Test** reads the hosted zone and one record set with the key and reports that the key is accepted for the zone (and notes a private zone, which cannot validate a public certificate); Route 53 does not report what an IAM policy allows, so the policy the form shows (the challenge name, `TXT`, `UPSERT` and `DELETE`, with `ListResourceRecordSets`, `GetHostedZone`, `GetChange` and `ListHostedZonesByName` for reading) is what limits the key, and a change it does not allow is refused when it is made (403, shown as "the credential may not do this").
  - **`rfc2136`.** The credential is the TSIG key's secret as base64 (the `secret` of a BIND `key` clause, HMAC-SHA256 only); `server` is the host (port 53 unless given) and `key_name` the key's name on the server. Every request is signed (RFC 8945) and an answer is believed only when its TSIG verifies against the request's MAC (one message, or the chain of a zone transfer); a missing, forged or out-of-time signature is an error, never a success. Messages travel over TCP. A write is one UPDATE message (opcode 5) that deletes the record set and adds every value, which the server applies atomically. Dynamic update cannot list a zone, so reads are a zone transfer (AXFR) signed with the same key, bounded in time, size and record sets: the key needs `allow-transfer` as well as the update grant. **Test** sends a signed update with one prerequisite (the zone's apex is in use) and no change, then reads the first message of a signed zone transfer, and reports whether the server accepts the key for both; a server does not report what a key may change, so the grant for a name and a type is checked when a record is written (REFUSED, shown as "the credential may not do this"). Example for BIND: `update-policy { grant acme-key name _acme-challenge.home.example.net. TXT; };` and `allow-transfer { key acme-key; };`.
- **Delegation (`kind = "delegated"`; step b5, ADR-1115).** For a DNS host with no usable API there is no GoDaddy kind and no GoDaddy key is ever stored. Add a provider of the kind **Delegated**: its `zone` is the zone at that host, it has **no `credential_ref`** (one is refused), and `delegated_to` names **another provider entry** that holds a small validation zone you control at a provider that can limit a key narrowly (a Delegated entry cannot name itself, another Delegated entry, or a provider with the same zone, and the provider it names cannot be removed while it is named). You then create, once for each location whose domain is in that zone, one CNAME at your host: `_acme-challenge.<slug>.<domain>. CNAME <slug>.<validation zone>.` (for the location `home` in `example.net` with the validation zone `acme-validation.example.org`: `_acme-challenge.home.example.net. CNAME home.acme-validation.example.org.`). The card shows each exact record (and a `<slug>` template until a location is in the zone). Only the challenge name is delegated: the node writes the challenge TXT only in the validation zone, through the provider named, so a leaked key can change nothing else, and A and AAAA records at the delegated host are not written.
  - **Verify** (`POST /api/v1/dns-providers/{name}/verify`, the card's **Verify** button; admins only, never an agent; reads of the table stay open to any signed-in role) looks each record up at the zone's **own authoritative name servers**: it asks your configured upstreams for the zone's `NS` set and for each server's addresses, then asks each server directly (UDP, TCP when truncated, no recursion), never the node's own local data and never its cache (the node owns the location subtree and would answer itself). The record is **verified** only when every name server of the zone answers with authority and has exactly the expected target; the card shows **Verified** or **Not verified** with the reason (which server has no CNAME, has another target, answered without authority or could not be asked). A name server at a loopback, private, link-local, unique-local or shared address is never asked, whatever the upstreams say. The lookup is bounded (3 s a try, 2 tries, 20 s in all, at most 8 server addresses, answers up to 8 KiB) and is an asynchronous lookup on the management path: it runs inside the API request that asked for it and shares the node's runtime, and never runs on the query path (one Verify checks at most 16 records, so its worst case is long, but it is bounded). The result is kept in memory on the node that ran the check (it reads DNS and writes nothing, so it runs on the node asked, whatever its role, and is audited as `dns_provider.verify`). **A check that fails is a degraded health reason only** (`dns_provider_delegation_unverified`, naming the entry, the record and why) and never changes a DNS answer. Test, Records and Adopt do not apply to a Delegated entry (409 or `supported: false`: there is no account).
  - **Rolling upgrades.** A build that does not know the kind would refuse the whole `[[dns_provider]]` section, so the first Delegated entry (and any change to one) waits until every cluster member announces `dns_provider_delegation`, as the first provider does for the table (409 `upgrade_required` naming the member; the same judgement on a reload, and a start-up hold keeps only the delegated entries out when the cluster already runs providers). Removing one is never held.

### Dynamic DNS

A location can have a public name in your own domain that follows the WAN address of its router (DSC-915, ADR-1083, ADR-1230). It is off until an admin sets it up: **Network, Locations**, open the location, **Public address (dynamic DNS)**, or in the file:

```toml
[[dynamic_dns]]
location = "home"
name = "wan.example.net"   # public: anyone can look it up
provider = "main"          # a [[dns_provider]] whose zone holds the name
# router = "gateway"       # needed when more than one router could answer
# wan = "wan1"             # default: the interface the router says is active
# ipv6 = true              # also an AAAA record; off by default
```

- **Where the address comes from.** The router itself: a UniFi console (`stat/device`, which UniFi gives to administrators only) or OPNsense (the interface overview; the key's user needs the *Status: Interfaces* privilege). WrenDNS asks no outside service what your address is. Without a router read nothing is published.
- **Not confirmed on real routers.** The names of the fields that hold the WAN address have been tested only against hand-written answers. Compare the address on the panel with the one the router shows before you rely on it. If the panel says that there is no address, please report these fields of your router's answer (names, not values): on UniFi `wan1`, `wan2` with `ip`, `ipv6`, `up`, `ifname`, `is_uplink`, and `uplink` with `ip`, `name`, `ifname`; on OPNsense `identifier`, `addr4`, `addr6`, `ipv4`, `ipv6`, `status`, `gateways`.
- **What is never published.** A carrier-grade NAT address (100.64.0.0/10), a private, link-local, loopback, documentation or other reserved one, and any IPv6 address outside global unicast. The panel says why.
- **When it is written.** A new address must stand for `debounce_secs` (120), and a record is written at most once in `min_interval_secs` (60). The router is read every `interval_secs` of its `[[router]]` entry (300 by default), so a change is public after up to about 7 minutes with the defaults. **Publish now** skips the wait, not the checks.
- **Your other records are safe.** WrenDNS changes a record only when it made it or an admin adopted exactly that one (**Settings, DNS providers**, the provider's **Records**). When someone changes the record at the DNS host, WrenDNS leaves it alone until an admin adopts it again.
- **Nothing is deleted by itself.** Turning the entry off, removing it, or an address that can no longer be published leaves the old record in public DNS. To take it away: turn the entry off, then **Remove the record**.
- **Dry run.** While the provider is in dry run the change is in the audit log and nothing is sent. **Preview** (`POST /api/v1/dynamic-dns/{location}/update?dryRun=true`) shows the change at any time.
- **In a cluster** the primary writes, and the job moves with it after a failover. A primary that has lost touch with the cluster writes nothing. A new primary never takes over a record that the ledger it inherited does not vouch for: an admin adopts it. The first entry waits until every member's build knows the table (409 `upgrade_required`).
- **Failures** are the health reason `dynamic_dns_not_written` (or the provider's own), and no DNS answer changes.
- **Who.** Admins only for every write; never an agent token. Everyone who may read the configuration sees the state; an address that was not published is shown to admins only. Agents read it with `get_dynamic_dns_status`.
- **The name** can't be inside a private location's names. The address last published is answered at home too, from the ownership ledger, so a name inside a shared location's own names works there as well.

### Published names

An admin can publish a chosen local name in public DNS, one name at a time (DSC-917, ADR-1097, ADR-1231). **A published name and its address are visible to everyone on the internet.** It opens nothing in a firewall. It is off until an admin adds a name: **Network, Locations, Published names**, or in the file:

```toml
[[public_name]]
name = "nas.example.net"       # public: anyone can look it up
provider = "main"              # a [[dns_provider]] whose zone holds the name
device = "nas"                 # a [[client]]; its address is followed
mac = "02:00:00:00:00:01"      # the device you mean, as confirmed by you
# address6 = "..."             # needed when the device has several public addresses
```

or, for a record, `record = "nas.lan"` with `address6` (or `ipv4 = true` and `address4`) instead of `device` and `mac`.

- **What can be published.** A device you configured, at the address your router reports for it, or an A or AAAA record you configured. A name that only a router, DHCP or mDNS gave is never published.
- **What you confirm.** Saving the entry writes down the device's MAC address or the record's address. A new address that the router reports for that device is followed after the debounce. When someone changes the device's MAC or the record, or removes them, nothing more is written, the old record stays, and the card says that an admin has to confirm. **Change or confirm**, **Check**, **Save** confirms what the check showed; when it changed again before the save, the save is refused and you check again.
- **What is never published.** A private, carrier-grade NAT, link-local, loopback, documentation or other reserved address, and any IPv6 address outside global unicast. Nothing of a private location: not its names, not its devices, not an address in its networks. The save is refused with the reason, and the check runs again before every write.
- **Your home's own address.** For port forwarding a name can stand for a location's router instead: `location = "home"` with `ipv4 = true` and `ipv6 = false` (and `router` or `wan` as for dynamic DNS) in place of `device` and `mac`. **The name and your home's internet address are then visible to everyone.** Each such name is added one by one, and only from an admin's signed-in session or the file: API tokens, Basic credentials and agents are refused. It follows the WAN address with the checks, timing and limits of dynamic DNS, and opens no port: you forward that on the router.
- **Several addresses.** A device often has several IPv6 addresses. WrenDNS does not choose: the save is refused and lists them, and you put one in **Only this IPv6 address**. Pick one that stays, not a temporary privacy address. When that address is gone, nothing else is published in its place.
- **Nothing is deleted by itself.** To take a name away: turn it off, then **Remove the record**.
- **At home** the published address is answered for the name too. A record or zone of yours for the same name, and a device's own local name, win.
- **Timing, dry run, your other records, the cluster, failures and who may do it** are as for dynamic DNS above. The health reason is `public_name_not_written`; agents read the state with `get_public_name_status` and can change nothing.

### Certificates for your own names

WrenDNS can get a certificate from Let's Encrypt for your own names and renew it by itself (CLD-903, ADR-1082, ADR-1232), so that DoT, DoH, DoH3 and DoQ listeners answer under a name of yours that phones and computers trust. It is off until an admin adds one: **Network, Locations, Certificates**, or in the file:

```toml
[[certificate]]
name = "home"                  # a location's slug
names = ["*.home.example.net", "home.example.net"]  # its two names, as you confirm them
provider = "main"              # a [[dns_provider]] that can write to the zone
agree_terms = true             # you agree to the Let's Encrypt subscriber agreement
staging = true                 # test certificates first; set false when the first one came

[[listen]]
proto = "dot"
addr = "0.0.0.0:853"
certificate = "home"           # instead of tls = { cert = ..., key = ... }
```

For names that belong to no location, use `name = "cluster"` with `names = ["dns.example.net"]`.

- **The names are public for ever.** Every certificate is in public logs. A location's certificate names its wildcard and its base name only, never a device.
- **Only an admin decides which names are ordered.** Adding the entry in the UI or API confirms the location's names as they are then; in a file you write them as `names`, and nothing is ordered without them. A later change through the API that leaves `names` out keeps the confirmed ones. When somebody changes the location's domain later, nothing new is ordered: the certificate stays, and is renewed, for the confirmed names. The card shows the new ones with **Confirm these names**, and health says `certificate_unconfirmed` until an admin does.
- **The proof.** WrenDNS writes a TXT record at `_acme-challenge.<name>` through the DNS provider, waits until every name server of the zone shows it, and removes it afterwards. It never changes a record that it did not make: when one is in the way, the order fails and says so.
- **Test certificates first.** With `staging = true` the certificate comes from Let's Encrypt's staging service and no browser or phone trusts it. Turn it off once the state is "test certificate": a trusted one is then ordered at once. Turned on again it changes nothing for a trusted certificate that is still valid: that one stays, and it is not renewed until you turn test certificates off.
- **Renewal** happens when Let's Encrypt asks for it, or with a third of the certificate's life left. The listeners take the new one over without a restart, and open connections go on.
- **A failure** changes nothing for DNS: the certificate in use stays in use. The next try waits a day, then longer, up to a week (an hour to a day for test certificates). Health says `certificate_overdue` when a renewal is a day late, and `certificate_expiring` (severe) with less than 7 days left. **Renew now** skips the wait; it does not get round Let's Encrypt's limit of 5 certificates for the same names in 7 days. **Preview** orders nothing and says whether an order is possible. A warning that the certificate is ending also comes for the file that a listener serves when nothing is stored for it, as after a restore in place.
- **A count that can't be read.** The count of the orders of the last 7 days is kept for the whole cluster. When it can't be read, nothing is ordered for that entry, and the card says so: an admin uses **Clear the count** there (or `POST /api/v1/certificates/{name}/clear-count`). WrenDNS then counts from zero; Let's Encrypt's own limit still applies. A count that can be read can't be cleared.
- **The cluster.** The primary orders, while it holds its lease. The account key and the certificates are stored secrets, so they reach every full member and a new primary goes on with them; it orders nothing before it has taken over the former primary's count of orders. A member that does not take a new certificate over, for example because its clock is wrong, keeps the one it has, and health says `certificate_refused` with the reason when one of its listeners uses it. A node writes the pair to `<data_dir>/acme/<name>.pem`, readable only by WrenDNS, while one of its listeners uses it.
- **The key** is in no page, API answer, MCP result, `ctl` output or support package, and there is no way to download it.
- **After a restore** from a backup the node orders nothing by itself, because the machine that the backup was made on may still run and order the same names. The card and health (`certificate_unconfirmed`) say so. When the old machine is gone, use **Renew now** on one certificate: that is your yes for all of them. A node that joins a cluster takes the primary's certificates and needs no yes.
- **Removing the entry** stops the renewal. Listeners that use the certificate serve it until it ends, so give them another one first.
- **Device keys in names.** On a DoT, DoQ or DoH listener the first label below the wildcard can carry a device key (`<key>.home.example.net`), as with any wildcard certificate.
- **Not covered yet:** the web page's own certificate (`[api.tls]`), a name for each node, and other certificate authorities.
- **Who.** Only an admin, never an agent. Agents read the state with `get_certificate_status`.

### Certificates for companions

A companion with names of its own ([companions](companions.md#7c-a-companion-that-sets-its-own-dns-names)) can get a certificate from Let's Encrypt for its name, such as `films.home.example.net` (API-918, ADR-1241). WrenDNS orders and renews it; the companion makes the private key and keeps it. DNS answering depends on none of this.

**First condition: a domain that you own.** A public authority issues only for a public domain. When the home's domain (`[local] device_domain`) is a single label, `home.arpa`, or below `local`, `lan`, `home`, `internal`, `localhost`, `test`, `invalid` or `example`, there are no certificates, and the approval says so. The name is **public for ever**, in the certificate logs: it says that your home has such an app, not where. WrenDNS writes no address into the public zone for this, only the proofs.

#### Which right at the DNS provider

WrenDNS proves each name with a TXT record at `_acme-challenge.<name>`. It needs a [DNS provider](#dns-providers) that covers the name and isn't `delegated`. At Azure DNS there are three ways to give the application the right; all work the same in WrenDNS:

| Way | Once | For each new companion | What a stolen credential can do |
|---|---|---|---|
| **A public zone of its own for the home's domain** (`home.example.net`), with a role for TXT records on it. Recommended | make the zone, 4 NS records in the parent, 1 role | nothing | change the TXT records of the home's zone, and get certificates for names in it. The parent with mail and web is safe |
| The role for TXT records on the parent zone (`example.net`) | make the role and assign it | nothing | change every TXT record, so also SPF, DKIM and other proofs, and get certificates for any name in the zone. Not A, MX, CNAME or CAA |
| A role on each challenge record | nothing | create the record and give the role: 2 commands | get certificates for these names only |

*DNS Zone Contributor* on a whole zone that also has your mail and web works too and is not recommended: it opens all of it.

**The zone of its own, made once.** The order matters, so that nothing stops:

1. Make the public zone `home.example.net`. Nothing uses it yet.
2. Give the application *Reader* on it and the role below. Do the same for each other program that gets certificates below the home's domain.
3. Add the zone to WrenDNS as a DNS provider of its own, choose it in the certificate entries, and change the zone in the other programs.
4. Copy **every** other record that the parent has below `home`. **Test and show scope** ends the new provider's dry run; a record that WrenDNS wrote itself (dynamic DNS, a published name) has to be adopted for the new provider and its entry has to name it.
5. Add the 4 NS records `home` to the parent. From now on the new zone answers.
6. Test each program, then remove the old records and rights from the parent.

Certificates in use go on during all of this. A renewal between the steps fails once and is tried again. A record that you forget in step 4 stops renewals or names that work today.

**The role for TXT records.** Save this as `wrendns-txt.json`:

```json
{
  "Name": "WrenDNS TXT records",
  "Description": "Write TXT records for certificate proofs",
  "Actions": ["Microsoft.Network/dnsZones/TXT/read", "Microsoft.Network/dnsZones/TXT/write"],
  "AssignableScopes": ["/subscriptions/<subscription>/resourceGroups/<group>"]
}
```

```sh
az role definition create --role-definition wrendns-txt.json
az role assignment create --assignee <application ID> --role "WrenDNS TXT records" \
  --scope /subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.Network/dnszones/home.example.net
```

For the role on the parent zone, the scope ends in `example.net`. The application keeps *Reader* on the zone. No right to delete is needed, because WrenDNS empties a record in Azure and doesn't delete it. **Test and show scope** tells a right for TXT records only from a wider one.

**A role on each record.** The record has to exist first. When WrenDNS may not write it, the companion's page, the certificates card and the Health page show the record, the application and both commands with your values (`az network dns record-set txt create …`, `az role assignment create … --role "DNS Zone Contributor" …`). Run them, wait up to 10 minutes and choose **Order now**.

Other providers need this right: Cloudflare, an API token with *Zone, DNS, Edit* for the zone; Route 53, a policy that allows `route53:ChangeResourceRecordSets` for TXT at `_acme-challenge.<name>`; RFC 2136, a grant of the key that covers TXT at `_acme-challenge.<name>`.

#### Turning it on

The cluster's consent is one entry with the reserved name `_companions`, for admins only:

```toml
[[certificate]]
name = "_companions"
provider = "home-zone"         # a [[dns_provider]] that covers the companions' names; not `delegated`
agree_terms = true             # you agree to the Let's Encrypt subscriber agreement
staging = false                # must be written: companions get trusted certificates only
```

`names` is left out: an admin allows each companion's name. Without an entry, the approval of a companion that can use a certificate has a small form for the provider and the terms, and **Approve** saves the entry first. Then the box **Give it a certificate that browsers trust**, ticked, gives the right. The companion's page has the same box, to give it later, or to take it away (**Take it away** confirms it); **Set it up** there saves the entry when a companion has the right and the cluster has none yet. While the companion has a finding, tick **I have seen them** first. Through the API, only `"certificate": {"allowed": true}` gives the right. A cluster takes the entry when every member knows the feature; until then only this entry waits, and your own certificates go on.

WrenDNS first writes a trial value at the record, so a missing right costs no order. A trial value never stays.

#### A further lock: CAA (you decide)

A stolen DNS credential can prove any name of its zone to any certificate authority. A CAA record that names WrenDNS's Let's Encrypt account stops that, and the role for TXT records can't change it. The certificates card shows the account's address:

```
home.example.net. CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=<the account's address>"
```

Two warnings before you add it. **Every other program** that gets certificates in the zone, from Let's Encrypt or another authority, needs a line of its own first. And a node that was rebuilt from a backup has a **new account**, so you have to change the line. WrenDNS neither requires nor writes it. When a CAA record stops an order, the page shows the authority's words.

#### When it asks you

Requests, renewals and new chains run by themselves. You are asked when a **new key** doesn't come from the confirmed address (for a companion with [a separate address](companions.md#7c-a-companion-that-sets-its-own-dns-names): the confirmed pair), when the router gives that address to another MAC, or while the companion has a finding that you haven't seen: **Allow** or **Refuse** on the companion's page (first choose **I have seen this** at its findings: **Allow** is refused while one is unseen). The certificate in use goes on meanwhile. A refused key stays refused; the companion sends another one only when its own administrator asks for it. After a change of the home's domain nothing is ordered until you choose **Order for the new name**.

**Limits:** 3 orders in 7 days for one name, 20 for all companions, and at most 8 valid certificates for a name. Your own `[[certificate]]` entries keep their own count and go first. **Order now** skips the wait after a failure, not the limits.

**Revoke** (the companion's page or the certificates card, also for a companion that was removed) revokes every certificate of the name and the companion makes a new key. It needs a recent sign-in, and the password on a node that isn't the primary. **Also revoke** when you remove a companion is not ticked. Many phones and TVs don't check for revoked certificates: a removed companion goes on showing its certificate until its own admin changes it.

#### What an outage does

| What is away | What happens |
|---|---|
| WrenDNS | the companion serves the certificate that it has until it ends. A renewal starts about 21 days before the end of a 64-day certificate and 15 days before the end of a 45-day one, so there are about three weeks, later two, to bring WrenDNS back. When a certificate has ended, the companion serves its self-signed one and browsers warn again |
| the DNS provider | nothing is ordered; the trial is repeated after 15 minutes, doubling to a day |
| Let's Encrypt, or an order fails | the certificate in use stays; the next try is after a day, doubling to 7 |
| the primary | the new primary goes on. An order that was running is lost and counted |
| the companion | it is renewed while its records are answered (up to 7 days of silence). Its first call afterwards puts a due renewal in the queue |

**After a restore** from a backup the right is off for every companion: give it again on its page. The companion keeps its certificate meanwhile and makes a new key then. As for your own certificates, a restored node orders nothing until an admin says so.

**Health** (none of these affects DNS): `companion_certificate_dns` (the trial write was refused), `companion_certificate_waiting` (a new key or name waits for you), `companion_certificate_overdue` (a renewal or a revocation is more than a day late), `companion_certificate_not_fetched` (3 days after a new certificate that the companion hasn't fetched), `companion_certificate_expiring` (severe: less than 7 days left, for a companion that isn't silent). The alert condition `companion_names` sends these too.

### Local zones
A zone makes WrenDNS the authority for a whole domain: names in it are answered from it, and names it doesn't have get NXDOMAIN (instead of going to the upstreams, as names not in `[[record]]` do).
```toml
[[zone]]
name = "lab.example.com"
file = "/etc/wrendns/lab.example.com.zone"   # an RFC 1035 zone file (BIND, Technitium, PowerDNS)

[[zone]]
name = "corp.example.com"
groups = ["office"]                 # split horizon: only these groups see this zone
negative_ttl = 300
[[zone.record]]
name = "intranet.corp.example.com"
type = "A"
value = "10.10.0.5"
```
- Answers are authoritative (AA). The zone's apex and names that only have names below them exist (no data, not NXDOMAIN). Negative answers carry the zone's SOA, owned by its apex, with `negative_ttl`.
- **Zones made in the UI.** **Names on your network** → **Add a zone** (or `PUT /api/v1/zones/{name}`) makes a zone with the same fields as the file (groups, negative TTL, records with their TTLs and node-only flags), kept in the state database and applied on every node without a restart. A zone the files define is read-only in the UI, and its `file` can only be set in the file.
- **SOA and NS at the apex** (`dig SOA home.example`, `dig NS home.example`) answer with the zone file's own records. Without a file, or a file without them, they're made up as resolvers serving local zones do: `localhost.` as the name server, `hostmaster.<zone>` as the contact, and `negative_ttl` as the SOA minimum. A client at home gets the names of your nodes in place of `localhost.` when they are known: see [the domain itself](#the-domain-itself).
- **Split horizon:** with `groups`, only those groups' devices see the zone; everyone else resolves the domain normally (the public answer). Several zones for the same domain can serve different groups.
- The most specific zone wins (`a.corp.example.com` over `corp.example.com`). Zones are answered before filtering, like local records.
- Zone files use the record types local records support (A, AAAA, CNAME, PTR, TXT, MX, SRV), plus the apex's SOA and NS. Changes need a reload (`SIGHUP`).

## Filter lists
> **Status:** lists are downloaded, compiled, and **enforced** per client group, including names reached through a CNAME.

```toml
[[list]]
name = "hagezi-pro"                     # ID: lowercase letters, digits, - and _
url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"

[[list]]
name = "family-allow"
kind = "allow"                          # block (default) or allow
match = "exact"                         # subtree (default: the name and everything below it) or exact
path = "/etc/wrendns/allow.txt"        # a local file, re-read on every refresh

[[list]]
name = "manual"
rules = ["||ads.example.com^", "@@||cdn.example.com^"]

[filter]
refresh_secs = 86400                    # every 24 h (per-list `refresh_secs` overrides; minimum 900)
fetch_concurrency = 4
fetch_timeout_secs = 120                # per attempt, including the download
fetch_retries = 3                       # network errors, HTTP 5xx, and 429 are retried with backoff
max_list_bytes = "64MiB"                # per-list `max_bytes` overrides
max_invalid_percent = 50                # refuse a download if more than this % of its rule lines are invalid
max_shrink_percent = 50                 # hold a download that lost more than this % of the list's lines (100 = off)
compile_threads = 0                     # 0 = auto (first compile: half the cores, 1-4; recompiles: 1)
compile_memory = "128MiB"               # sort budget before spilling to disk
fsync = true                            # sync a compiled snapshot to disk before publishing it
max_regexes = 1000                      # regex rules kept per snapshot (0 = no limit); the rest are reported
allow_link_local_urls = false           # true: allow list URLs on 169.254.0.0/16 or fe80::/10
```

**A list that failed to download** says why on its Lists row. Over its size limit: the row names the limit (and the size the server announced) and **Raise the limit to N MiB** sets that list's own `max_bytes` (the announced size plus a quarter, or double the old limit, up to 128 MiB for one list) and downloads it again; past 128 MiB, remove the list or use a smaller one. Not found (HTTP 404 or 410): the maintainer moved or deleted it, so **Remove it** or edit its address in Manage lists. A list whose every name is also in another list says so, with **Turn it off** and **Remove it**. In a Pi-hole import, a GitHub page address (`github.com/.../blob/...`) is imported as its raw file and the preview says so, and a regex list (such as `regex.list`) is not imported as a list: add its patterns as regex deny rules.
- **Link-local and cloud-metadata addresses are refused** (169.254.0.0/16, fe80::/10, AWS's fd00:ec2::254), whatever name or redirect leads there, so a list URL can't read what a cloud instance serves there. Private LAN addresses are fine. When an agent's pre-save check can't reach a list or an upstream, it's told only that it was unreachable; the UI and the audit log show why.
- **Downloads are polite:** after the first download, a refresh sends `If-None-Match`/`If-Modified-Since`, so an unchanged list costs one small request. Redirects are followed, except from `https` to `http`.
- **A failed refresh never loses a list.** The last good copy stays in use. A failing list is retried after 5 minutes, then 10, 20, and so on up to hourly, instead of waiting a whole day. Responses that can't be a list are rejected: an empty body, an HTML page from a captive portal, a compressed body (`Content-Encoding` other than `identity`), or text that is mostly not rules (a JSON error from a CDN, a mirror that changed format). "Mostly" is `[filter] max_invalid_percent` (default 50: more invalid lines than rules); cosmetic and unsupported rules don't count as invalid, and `100` turns the check off.
- **A list that suddenly shrinks waits for a second look.** When a URL list's new download has lost more than `[filter] max_shrink_percent` of the stored copy's lines (default 50: a list of 2 million names arriving with fewer than 1 million), it isn't used yet: a truncated mirror or a source caught mid-rewrite would otherwise drop half your blocking. The previous copy keeps answering, the Lists page says why, and the next scheduled refresh accepts the smaller list if the source serves the same content again. **Update now** (or `POST /api/v1/lists/refresh`) accepts it at once. Lists under 1,000 lines, local files, and inline rules are never held; `100` turns the check off.
- Lists are stored compressed in `<data_dir>/lists/` (`<name>.src.zst` plus `<name>.meta.json`). Removing a list from the config deletes its files; `enabled = false` keeps them.
- List hostnames are looked up through the system resolvers (minus WrenDNS's own listeners). If the system resolver *is* WrenDNS, the lookup goes through it, which is safe because DNS is answering before downloads start.
- Downloads run in the background. DNS starts and answers without waiting for them, and a failing download never affects answers.
- Adding, removing, or editing lists applies on reload (`SIGHUP`). `[filter]` changes need a restart.
- **Update lists now** instead of waiting for `refresh_secs` (like Pi-hole's Update Gravity, `pihole -g`): the **Update now** button on the Lists page (operators; every enabled list), or a list's own **Update now** in its row (one list, operators; an off list can't be updated until it's on), `wrendns ctl lists refresh` (add list names to refresh only those, `--dry-run` to see what would be downloaded, `--wait` to wait for the downloads: it exits non-zero if they haven't ended after 5 minutes or a replica can't read the primary, `--reason` for the audit log), `POST /api/v1/lists/refresh` (body `{}` or `{"names": ["hagezi-pro"]}`; answers `202` with the lists queued), or `SIGUSR1` (`kill -USR1 <pid>`, or `docker kill -s USR1 wrendns`). Unchanged lists cost one conditional request each, and the filter is recompiled only if something changed. Disabled lists are left out. While a list downloads, its row says **updating** (`refreshing` in `GET /api/v1/lists`), and `lastSuccessUnixSeconds` moves on when it's confirmed current, which the page's **Confirmed current** column shows for each list (inline rules have no download, so they show "inline"). The page says which lists failed to download (they keep their last good copy). On a replica the page and `GET /api/v1/lists` show the primary's download state; if the primary doesn't answer, `missingNodes` names it and the state shown is the replica's own. The API refresh is audit-logged as `lists.refresh`; agents need the `config:write:lists` scope and a reason.
- **In a cluster** the primary downloads and compiles the lists every node serves, so a refresh asked on a replica is forwarded to the primary, and a replica's Lists page shows the primary's download state, and its hits are every node's added up (OBS-009). With the primary unreachable, a replica answers 503 and keeps serving the last lists. `SIGUSR1` refreshes only on the node that gets it (on a replica that follows the primary, it does nothing).

Fetch now, outside the server (same config and data directory):
```sh
wrendns lists fetch -c wrendns.toml
# list                     result            bytes      lines  note
# hagezi-pro               updated         5049934     227434
# manual                   unchanged            39          2
```
### List syntax
Every common format works, and formats can be mixed in one list:

| Line | Meaning |
|---|---|
| `0.0.0.0 ads.example.com` (any IP, several names allowed) | hosts file: block `ads.example.com` (`localhost` and similar lines are skipped) |
| `ads.example.com` | the name and everything below it (or only the name, with `match = "exact"`) |
| `*.example.com` or `.example.com` | everything below `example.com`, but not `example.com` itself |
| `\|\|ads.example.com^` | AdBlock: the name and everything below it |
| `\|ads.example.com^` | AdBlock: only the name |
| `@@\|\|cdn.example.com^` | exception: allow, even in a blocklist |
| `\|\|ads.example.com^$important` | wins over ordinary allow rules |
| `\|\|example.com^$dnstype=AAAA\|~A` | only for these query types (`~` excludes) |
| `\|\|example.com^$client=192.168.1.0/24\|'Kids tablet'` | only for these clients (`~` excludes) |
| `\|\|example.com^$denyallow=mail.example.com` | block `example.com` except these names below it |
| `\|\|ads.example.com^$badfilter` | cancels the same rule without `$badfilter` |
| `\|\|nas.example^$dnsrewrite=192.168.1.20` | answer with this address instead (also an IPv6 address, a name for a CNAME, `NXDOMAIN`/`REFUSED`, or the full `NOERROR;A;…`, `NOERROR;AAAA;…`, `NOERROR;CNAME;…`, `NXDOMAIN;;` forms) |
| `@@\|\|nas.example^$dnsrewrite` | turns rewrites off for these names |
| `/^ad[0-9]+\./` | AdBlock regex |
| `(^\|\.)doubleclick\.net$` | Pi-hole regex; add `;querytype=A,AAAA` (or `=!A` to exclude) or `;invert` |
| `# ...`, `! ...`, `[Adblock Plus 2.0]` | comments |

(A response policy zone has its own syntax and is a list of its own: see [Response policy zones (RPZ)](#response-policy-zones-rpz).)

**Rewrites in lists** (`$dnsrewrite`, AdGuard's syntax): a matching rewrite wins over blocking, and `$client`, `$dnstype`, and `$denyallow` narrow it as for other rules. Several address rewrites for one name answer together. A name rewritten only to IPv4 answers an IPv6 question with an empty NOERROR (and the other way round). A CNAME rewrite is resolved like any name. The query log shows the list. Rewrites of other record types (MX, TXT, HTTPS, …) are counted as unsupported. Rewrites in the configuration (`[[group.rewrite]]`) are per group, and come after list blocking.

Names are lowercased, internationalized names are converted to punycode, and a trailing dot is ignored. Regexes match the lowercase query name and can't use backreferences or lookaround: the regex engine runs in linear time, so a pattern can't stall a query.

Rules that only make sense in a browser are counted as *unsupported* and skipped, not treated as errors: cosmetic rules (`##`), URL paths (`||example.com/ads.js`), wildcards inside names (`ads*.example.com`), IP rules (`||192.0.2.1^`, which filter answers rather than names), and modifiers such as `$third-party` or `$ctag`. A rule with a modifier WrenDNS doesn't support is skipped entirely. Applying it without the modifier would block more than the list author intended.

See what a list contains and which lines were skipped:
```sh
wrendns lists check -c wrendns.toml
# adguard-dns: 179561 lines, 177414 rules, 1658 comments, 0 ignored, 489 unsupported, 0 invalid
#   L79 unsupported: IP address rule (response IP filtering): ||194.63.143.96^
wrendns lists check -c wrendns.toml --list manual --rules   # every rule in canonical form
```
It exits non-zero if any list has invalid lines.

### Compiling
Whenever a list's content changes, a list is added or removed, or a list's `kind`/`match`/`format` changes, WrenDNS compiles every enabled list into a new **filter snapshot** in `<data_dir>/snapshots/<version>/`. The three newest snapshots are kept. A restart with unchanged lists reuses the newest snapshot instead of compiling again, and a failed compile keeps the previous one.

- Compiling runs in the background at the lowest CPU priority (`SCHED_IDLE` on Linux), and never pauses or locks query handling. The new snapshot replaces the old one atomically: queries in flight finish with the old one, and the old one is freed on a background thread.
- **A list change answers before the snapshot is written.** Once the lists are parsed and merged, the new rules start answering ("filter active (new rules from the merge; writing the snapshot)" in the log), and the snapshot's files are written after that; the finished snapshot then takes over with the same lookup index. If writing it fails (a full disk), the previous rules answer again, so a node never serves rules it has no snapshot of. Cluster replicas get the finished snapshot, as before.
- Thread count, `[filter] compile_threads`: the default, `0`, uses half the cores (between 1 and 4, so 2 on a Pi 4) when nothing is filtering yet, so blocking starts quickly on a first start. Once a filter is serving, a recompile (list refresh, reload) uses **one** thread: it takes longer, but nobody waits for it, and more threads compete with queries for cores and memory bandwidth even at the lowest priority. Set a number to use it for every compile.
- **Regex rules are capped.** `[filter] max_regexes` (default 1,000) is the most regex rules a snapshot keeps; the ones past it, in list order, are left out, counted per list on the Lists page ("N regex rules left out"), and named in the log (the first 20) and by `wrendns lists compile`. Every query that no exact or suffix rule settles is tried against all the regexes, about a microsecond per thousand (200 cost 0.4 µs at the median, 1,000 cost 1.1 µs). The matcher's automaton does not scale past a few thousand patterns that share a prefix: in a synthetic test, 1,500 cost 1.6 µs per query and 41 MiB, but 2,000 grew past 5 GiB of memory within two minutes. Raise the limit only after measuring your own lists (`matcher_bench`), and prefer plain domain rules where a list offers both.
- **Power cuts.** A snapshot's files and its directory are synced to disk (`fsync`) before it counts as published, so a power cut can't leave a snapshot whose files are short; on an SD card that adds a few hundred milliseconds to a large compile, off the query path. `[filter] fsync = false` skips it. If the newest snapshot can't be opened at a start anyway (a snapshot made with `fsync = false` before a crash, say), it is renamed `<version>.broken`, the next newest is used, and the `.broken` directory is deleted after the next successful compile. Without an older snapshot, the resolver starts unfiltered until lists compile.
- Memory stays bounded. List entries are sorted within `[filter] compile_memory` (default `"128MiB"`), and anything beyond that spills to temporary files in the snapshot directory. Each list's text is read only while it's being parsed.
- **Sizing memory limits.** Steady state, the filter costs about 20 bytes per blocked name on top of a ~17 MiB base: 30–35 MiB with HaGeZi Pro + OISD big + StevenBlack (430k names), about 70 MiB with 2.7M names. Compiling needs much more for a few seconds: about 110 MiB peak for those three lists, and about 300 MiB for 2.7M names. If you set a container memory limit, leave room for that peak (at least 256 MiB for list sets over ~1M names), or the process can be killed mid-compile. Limiting compile memory automatically is planned (ADR-025).
- Size and speed: about 9 bytes per blocked name. On a Raspberry Pi 4, a recompile of 2 million names on one thread (the default) answers with the new rules after about 4.7 s and finishes writing the snapshot at about 12.8 s. A laptop-class machine makes 2.7M names answer in about 2 s on one thread.

```sh
wrendns lists compile -c wrendns.toml     # compile now and show per-list numbers
# snapshot 1 in /var/lib/wrendns/snapshots/1
#   names 2597518 (subtree 2597518, exact 0, subdomains 0), regexes 0, modifier rules 0, list sets 7, $badfilter removed 0
#   8.98 bytes/name; 4.56s total (parse 2.03s, merge 2.49s, tables 9.10ms) on 1 thread(s); 0 sort runs spilled
#   hagezi-tif               entries   2376001  unique   2213895  unsupported      0  invalid      0
#   hagezi-pro               entries    227420  unique    102069  unsupported      0  invalid      0
#   oisd-big                 entries    244348  unique     55809  unsupported      0  invalid      0
```
`unique` counts the names no other list has. A list with few unique names adds little beyond your other lists.

The **Lists** page and `GET /api/v1/lists` show the same per list: `unique`, `hits` (queries it decided since each node started; in a cluster, every node's added up), and `overlap` (the lists it shares names with, and how many). A list that's 95% or more inside another is marked, and one with no hits is marked "none yet".

#### Finding lists that add little (prune)
Overlap is counted by name, while the lists are compiled (once per compile, never on a query). A name a block list and an allow list both have is not "shared": they do opposite things, so a block list is only compared with other block lists. Regexes and modifier rules can't be compared, so they count as the list's own (`rules`), and wildcard coverage (`||example.com^` already blocks `ads.example.com`) isn't seen, which only makes a list look more useful than it is. `GET /api/v1/lists/overlap` has, per enabled list, `unique`, `rules`, `addsPercent` (unique names plus rules, as a share of its entries), `coveredBy` (the lists with the rest of it) and `groups` (the groups that name it).

**Prune…** on the Lists page (operators) previews the lists to turn off: you set the threshold (default 1, 0 to 50), and a block list in enforce mode is proposed when it adds at most that percent of its own entries. The list is a plan: lists are added least-adding first, and each has to keep the whole set within the threshold, so two lists that mirror each other are never both proposed. Never proposed: allow lists, shadow lists, lists not compiled yet, and lists a group names in its own `lists` (that group may not use the lists that cover them); the preview says why each stays. "Could lose" is an upper bound on the names that would stop being blocked. A list whose covering list was just turned off, or whose cover isn't blocking now, is not judged covered; while a compile is pending after a change the plan proposes nothing and says so. After you confirm, the lists are written back with `enabled = false`; they stay in the configuration, and **Undo** on the notice (or turning one on in **Manage lists**) brings them back. If the configuration or the compiled lists changed between the preview and the confirmation, nothing is turned off (409): preview again. A cluster replica reads the primary's numbers and its writes go to the primary, like any list edit.

```sh
curl -s 'http://127.0.0.1:8053/api/v1/lists/prune-plan?thresholdPercent=1' -H "Authorization: Bearer $TOKEN"   # the plan; changes nothing
curl -s -X POST http://127.0.0.1:8053/api/v1/lists/prune -H "Authorization: Bearer $TOKEN"   -d '{"thresholdPercent": 1, "names": ["oisd-small"], "snapshotVersion": 7, "configVersion": 12}'   # the plan's versions; a person's: agent tokens get agent_not_allowed
```
Agents read the plan (`config:read`; the MCP tool `list_overlap`) and propose it; they can't apply it. A prune is audit-logged as `lists.prune`, and each list's own change as `list.put`.

Cost: the overlap is a table of counters per pair of lists (a few KiB for 40 lists, at most 64 KiB; more than 128 lists use a map of the pairs that share a name) updated while the compile merges the lists. With 40 lists and 2 million names it adds no measurable time to the compile and no memory (peak 146 MiB with or without it, on one thread); see ADR-992.

### Blocking
A query is checked against the filter after local records and before the cache, so a blocked name never reaches an upstream:
```
$ dig @192.168.1.53 ads.example.com
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
; EDE: 15 (Blocked): (blocked by list hagezi-pro)
ads.example.com.   60   IN   A   0.0.0.0
```
How blocked names are answered is set per group (the client's highest-priority group decides):

```toml
[[group]]
name = "kids"
block_mode = "null_ip"      # default: A → 0.0.0.0, AAAA → ::, other types → no records
                            # or "nxdomain", "nodata", "refused", "custom_ip"
block_ips = ["192.168.1.2", "fd00::2"]   # for "custom_ip", e.g. a "blocked" page
block_ttl = 60              # how long clients may cache the block
ede = "filtered"            # "blocked" (EDE 15, default) or "filtered" (EDE 17: parental controls)
ede_text = true             # name the list in the EDE text (set false to hide list names)
```
In the web UI these are the group's **Blocked answer**, **Block addresses**, **Block TTL (seconds)**, **Extended DNS Error** and **Name the list in the error** fields (Groups → Manage groups → Edit). The TTL takes 0 to 86400 seconds.

`null_ip` is the default, as in Pi-hole and Technitium. Apps treat it as "unreachable" and give up quickly, while NXDOMAIN makes some apps retry or fall back to another resolver.

**CNAME inspection:** if an answer leads through a CNAME to a blocked name (`www.microsoft.com` → `…edgekey.net` → `….akamaiedge.net`), the answer is replaced with the client's block answer, with EDE text `CNAME target blocked by list …`. This also applies to answers served from the cache, which is shared by every group, so one group's policy never leaks into another's.

**Pause:** blocking can be paused for everyone or for one group, for a set time, and resumes on its own. Pause and resume through the API or `wrendns ctl pause --minutes 10` (`ctl resume`); the metric `wrendns_filter_paused_until_seconds{group}` shows active pauses.
When rules disagree, the most important one wins:

| Wins | Rule | Example |
|---|---|---|
| 1 | important allow | `@@\|\|cdn.example.com^$important` |
| 2 | important block | `\|\|ads.example.com^$important` |
| 3 | allow (allowlists, `@@` rules) | `@@\|\|cdn.example.com^`, or a `kind = "allow"` list |
| 4 | block | everything else |

Among rules of the same kind, the one reported is an exact-name rule first, then the longest matching domain, then a regex, then the list listed first in the config.

Lookups take well under a microsecond: about 0.3 µs typically and under 1 µs at p99 on an x86 server with 2.6M blocked names. They use an in-memory index built from the snapshot (about 10 bytes per name, on top of the snapshot's 9). A new snapshot is served the moment it's loaded, and the index is swapped in about a second later, without pausing queries. Memory with HaGeZi Pro + TIF + OISD big + StevenBlack + AdGuard (2.7M names): about 85 MiB in total; HaGeZi Pro alone (227k names): about 10 MiB.

Metrics: `wrendns_queries_total{status="blocked"}` (including CNAME blocks), `wrendns_filter_paused_until_seconds{group}`, `wrendns_filter_lookup_index_bytes` (0 while the index is being built), `wrendns_filter_snapshot_version`, `wrendns_filter_rules`, `wrendns_filter_compile_seconds`, `wrendns_list_entries{list}`, `wrendns_list_source_bytes`, `wrendns_list_last_success_timestamp_seconds`, `wrendns_list_last_change_timestamp_seconds`, and `wrendns_list_fetch_consecutive_failures`, each labeled `{list}`. Inline lists (`rules = [...]`) are never fetched, so they have no `wrendns_list_last_success_timestamp_seconds`. To alert on a list that has failed for two days:
```
time() - wrendns_list_last_success_timestamp_seconds > 172800
```

### The node's own downloads and its own block lists
The node itself fetches things: list files, the GeoIP database, update checks, alert and telemetry endpoints, and the DNS provider, router and Kubernetes APIs. Each of them finds its server's address through one resolver, in this order:

1. the `bootstrap` servers that your upstreams name (`[[upstream]] bootstrap`);
2. your configured upstreams, asked directly, with no filter and no policy (the way a cache miss reaches them);
3. the system's name servers (`/etc/resolv.conf`, read at each lookup) minus this node's own listen addresses;
4. the operating system's resolver, as the last resort.

Step 2 comes before step 3 on purpose. On many nodes `/etc/resolv.conf` points at a peer node, the cluster's address, a local stub (`127.0.0.53`) or CoreDNS that forwards to WrenDNS. None of these is one of this node's own addresses, so they would still reach a resolver with the same block lists, and a list that blocks the host the node needs (the GeoIP source, an update server) stopped the node's own work. An answer of `0.0.0.0` or `::`, or of an address this node itself listens on, is a block answer and is not used.

The SMTP alert server is found this way too. The TCP and TLS syslog sink, the router certificate probe and the redirect probe still use the operating system's resolver, because they reach names your own network answers.

The switch is `[filter] own_fetches_bypass_lists` (on by default) and the card **The node's own downloads** on the **Upstreams** page (operators). The key is under `[filter]` and not under `[upstream]` because `upstream` is the array of `[[upstream]]` tables. Turn it off when you block, on purpose, a host the node itself contacts: its fetches then follow the block lists (steps 3 and 4 only). Either way a fetch that fails because one of this node's lists blocks the host reports `blocked_by_own_list` with the list's name: the GeoIP card (`lastError`, `blockedHost`, `blockedList` in `GET /api/v1/map/geoip`), the Lists page and the log show it, with the action **Allow this name** (an operator's quick rule for the name; it allows the name for every device).

### Lists that stopped changing
A list whose maintainer gave up can keep answering HTTP 200 with the same content forever: it downloads fine, so nothing fails, but it stops keeping up. A URL list whose content hasn't changed in 30 days is called **stale**:
- the **Lists** page says *unchanged for N days*, the health icon shows `list_stale` (degraded), and the alert rule `list_stale` can tell you;
- `GET /api/v1/lists` has `staleDays` for it.

Change the limit for every list, or for one that rarely changes on purpose (0 = never stale):
```toml
[filter]
stale_after_days = 30

[[list]]
name = "my-small-list"
url = "https://example.com/rarely-changes.txt"
stale_after_days = 0
```
Files and inline rules change when you change them, so they're never stale. The days count from the last time the content changed (identical downloads don't count), which is also `wrendns_list_last_change_timestamp_seconds`.

### Response policy zones (RPZ)
A list can be a **response policy zone**: a DNS zone file (the format of threat feeds and of Unbound's `rpz` and BIND's `response-policy`) in which each record says what happens to a name. Choose **Format: rpz** in the list's form, or set `format` in the file; the list then needs a `url`, a `path` or inline `rules` as any list does (one record per rule).

```toml
[[list]]
name = "threat-feed"
url = "https://feeds.example.org/threats.rpz"
format = "rpz"                          # auto (default: each line's syntax is detected) or rpz
```

A list with `format = "rpz"` must be a block list (`kind = "block"`, the default) and takes no `match`: each record says whether it covers the name only or the names below it, and a passthru record is the allow.

| Record | What WrenDNS does |
|---|---|
| `bad.example.com CNAME .` | answers NXDOMAIN for `bad.example.com` (the name only) |
| `bad.example.com CNAME *.` | answers NOERROR with no records (NODATA) |
| `bad.example.com CNAME rpz-passthru.` | lets the name through: an exception to the zone's other records, to other block lists, and to `$dnsrewrite` rules of any list |
| `bad.example.com CNAME rpz-drop.` | answers REFUSED (ADR-1110: a name the zone drops is blocked and the device gets an immediate refusal; WrenDNS never stays silent, so the device does not wait and look like an outage) |
| `*.bad.example.com CNAME .` (or any action above) | the same for every name below `bad.example.com`, **not** for `bad.example.com` itself |
| `www.example.com CNAME portal.example.net.` | answers with a CNAME to that name, resolved like any name |
| `www.example.com A 192.0.2.7` / `AAAA 2001:db8::7` | answers with that address (several records answer together; the other family answers empty) |

These are the same answers `$dnsrewrite` rules give (see [List syntax](#list-syntax)), so a name the zone rewrites is rewritten whatever the group's other lists say, and Explain names the list and the line of the record that decided. The zone's `$ORIGIN`, `$TTL`, SOA and NS records are read and set aside; an owner name left out reuses the previous one, a record may span lines in parentheses, and an owner written with the zone's own name on the end (`bad.example.org.rpz.example.net.` in a zone named `rpz.example.net`) is cut back to `bad.example.org`. The zone's name is learned from `$ORIGIN` or from the SOA record's owner; a zone that only writes `@` has no known name, and its absolute owners are counted as not applied instead of being guessed. An ordinary allow list does not undo an RPZ answer (a rewrite wins over blocking); to let a name through that a zone rewrites, add `@@||bad.example.com^$dnsrewrite` to a list or your custom rules.

**What is not applied** is counted as *unsupported*, not as an error, and shown on the Lists row and in `GET /api/v1/lists` (`unsupported`): response-IP triggers (`32.1.2.0.192.rpz-ip`), NSDNAME and NSIP triggers (`.rpz-nsdname`, `.rpz-nsip`), client-IP triggers (`.rpz-client-ip`), `rpz-tcp-only.` and other `rpz-` actions, a wildcard for the whole zone (`* CNAME .`), a CNAME to a wildcard target (`x CNAME *.garden.example.`), `$INCLUDE` and `$GENERATE`, and every other record type (TXT, MX, and so on). The response-IP filter (FLT-015) is a per-group list of networks, not a per-list one, so an RPZ's response-IP triggers have nowhere to go yet. `wrendns lists check` and the check on the list form show the first few of them with the line.

**In a cluster**, a list with `format = "rpz"` is replicated, and a member whose build does not know the format would refuse the whole lists section. So saving the first RPZ list (or editing one) answers 409 `upgrade_required` and names the member until every member's build announces `rpz_lists`; the same holds for a reload of a file that adds or changes one. DNS is unaffected. The zone is read as one piece, never split between compile threads.

### Trying a list first (shadow mode)
Not sure a list is safe for your network? Add it in **shadow mode**: it's downloaded and checked like any other, but never blocks.
```toml
[[list]]
name = "hagezi-ultimate"
url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate.txt"
mode = "shadow"          # enforce (the default) or shadow
```
- **What you see:** the **Lists** page marks it *shadow*, and **Would have blocked** shows, per shadow list, how many queries it would have blocked, from how many devices, the names most often, and the last one. When those are names you want gone, change `mode` to `enforce` (or edit the list on the Lists page). `GET /api/v1/analytics/shadow-lists`, the MCP tool `shadow_lists`, and `wrendns_list_shadow_hits_total{list}` have the same.
- **How:** shadow lists sit in the compiled snapshot but in no group's enforcing set. For each query answered normally, the telemetry thread asks the filter again with the device's group's lists plus its shadow lists; a block by a shadow list is counted. It respects groups (a shadow list only counts for groups that would use it), allow lists, and `$client`-style rules. It never runs on the query path; with no list in shadow mode it does nothing. A very busy server may skip some (dropped events are counted), never slow down. Counts start at each restart. In **explain**, a shadow list's rules say *shadow*.
- **Likely over-blocking** (on the same page, `GET /api/v1/analytics/overblocking`, the MCP tool `overblocking_suspects`): blocked names that someone seems to want. *Allowed soon after* counts devices that got the name answered within 10 minutes of a block (you paused blocking, or allowed it); *retry bursts* count devices asking for it 10 or more times within a minute while it was blocked (apps that break retry; ad libraries do too, so it's the weaker sign). With the lists that blocked them: candidates for an allowlist, or a sign a list is too aggressive.
- Names follow the query log's privacy level (hashed at 1 and above); devices aren't counted at 2 and above.
- Like every list, a shadow list is checked once the snapshot is compiled (a few seconds after start or a change): queries answered before that aren't counted. `wrendns explain` marks its rules with `~`.

**Limits** (T27.11): each list takes a largest download (`max_bytes`, for example `64MiB`) and a stale age (`stale_after_days`, 0 for never) in its own form. The Lists page holds the refresh interval and the default stale age (`[filter] refresh_secs` and `stale_after_days`), which apply after a restart. API: `PUT` and `DELETE /api/v1/filter-settings/default`.

## Groups and devices
Decide which lists apply to which devices:
```toml
[[group]]
name = "kids"
lists = ["hagezi-pro", "family-extra"]   # omit `lists` to use every list
priority = 10                            # highest-priority group's settings win

[[group]]
name = "default"                         # optional: what unknown devices get
lists = ["hagezi-pro"]                   # (without it, unknown devices get every list)

[[client]]
name = "Kids tablet"
match = ["aa:bb:cc:dd:ee:01", "192.168.1.50", "id:kids-tablet"]
groups = ["kids"]

[[client]]
name = "Office"
match = ["10.0.5.0/24"]                  # no groups: its network's group, else "default"
```
- A device in several groups gets every list of all of them. Other settings, such as block mode, come from its highest-priority group.
- **How a query's device is recognized,** first match wins: client ID (`id:…`, from the DoH URL path `/dns-query/<id>` or the DoT/DoH server name `<id>.dns.example.com`) → MAC address, from a trusted router's EDNS option or from the kernel neighbor table → exact IP → the most specific CIDR (a `[[client]]` network or a group's `networks`) → the name the router gave the device (`hostname:…`, or a group's `router_names`) → `default`.
- **MAC addresses** survive DHCP changes and IPv6 privacy addresses, which makes them the most dependable key for a home network. While any `[[client]]` matches by MAC, WrenDNS reads the kernel's neighbor table (ARP and IPv6 NDP) every 60 s (`[clients] neighbor_refresh_secs`); without one it isn't read, and `wrendns_neighbors` stays 0. The table only holds devices on the node's own subnets, and only with host networking (as on a Pi): in a container's bridge network or a Kubernetes pod, every query appears to come from the gateway. Device recognition also gets MAC addresses from router integrations and mDNS, with or without the table.
- If your router forwards queries with dnsmasq's `add-mac`, trust it explicitly. Any device could send that option and impersonate another, so it's ignored by default:
  ```toml
  [clients]
  trust_edns_mac_from = ["192.168.1.1/32"]
  ```
- **Router names.** A router that hands out addresses (`[[router]]`, UniFi or OPNsense) names each device by its DHCP host name, and a device can keep that name when its address changes. Write the name in label form (`Kitchen Tablet` is `kitchen-tablet`, the form device names take in DNS) and match it with `match = ["hostname:kitchen-tablet"]` on a `[[client]]` beside its address, or list it in a group's `router_names`, where a device the router named this belongs to that group the way a network's devices do. A `[[client]]` naming the device by address or MAC still wins, and so does any network that contains the device: a router name decides only for a device no address, network or MAC names. A rule can name the device too: `devices = ["hostname:kitchen-tablet"]`. The name is read from the leases the routers report now: an offline device, or one whose name the router no longer gives, isn't matched. The query log's **Client by → router name** filter does the same: it shows the queries of the addresses that name has now.

**A router name can be claimed.** The router takes the name from the device's DHCP host name, and the device chooses it, so any device on the network can call itself `kids-ipad` or `kitchen-tablet`. A router name ranks below a network, so a device on a restricted network can't take a looser client's identity by naming itself after it; outside every network it still can, so where it matters, key the rule by MAC (`aa:bb:cc:dd:ee:ff`) or by the address the device keeps (a DHCP reservation), not by its name. Router names are matched only for IPv4 addresses; an IPv6 client is never matched by one. The explain output (`router_name`) shows the name that matched.
  ```toml
  [[client]]
  name = "Kitchen tablet"
  match = ["192.168.1.21", "hostname:kitchen-tablet"]
  groups = ["kids-devices"]

  [[group]]
  name = "kids-devices"
  router_names = ["kids-ipad", "kids-phone"]
  ```
- `$client=` rules match the device's name (`$client='Kids tablet'`), its client ID, or its IP or CIDR.
- A group can also send its questions to its own upstream servers (for example, a family-filtering resolver): see [Upstream servers per group](#upstream-servers-per-group).
- Changes apply on reload (`SIGHUP`). Metric: `wrendns_neighbors` (entries in the neighbor table).

### Groups for your networks (VLANs)
A group can own networks: every device on them belongs to it, with no per-device setup. That
makes groups a way to see *which kinds of devices* make which traffic:
```toml
[[group]]
name = "IOT"
networks = ["10.20.2.0/24"]
# color = "#22c55e"                      # optional: overrides the brand colour for its place

[[group]]
name = "Surveillance"
networks = ["192.168.7.0/24"]

[[group]]
name = "Trust"
networks = ["192.0.2.0/24"]
```
- **Its colour:** groups take the brand's five group colours (sky, tangerine, plum, leaf, rose) in the order the configuration lists them, and every group after the fifth, and `default`, a neutral grey. A group keeps its colour when you filter. A `color` set on the group overrides it.
- **Which group a device gets:** the group of the most specific matching network. A
  `[[client]]` entry with its own `groups` still wins. Naming a device (in the UI or with a
  `[[client]]` entry without `groups`) keeps it in its network's group. Devices outside every
  network are in `default`.
- **Filtering doesn't change** unless you give the group `lists`: a group without `lists` uses
  every list, like `default`.
- **A network belongs to one group:** the same CIDR in two groups is a configuration error.
  Nested networks are fine; the most specific wins.
- **Where it shows:**
  - the dashboard's **Traffic by group** chart (in the Advanced view), and a group selector for its top lists;
  - each group's card on the **Groups** page: networks, queries and block rate over 24 hours,
    devices this hour, top names and top blocked;
  - a group chip on every query-log row, and a **Group** filter;
  - `group=` on `/api/v1/stats/top` and `/api/v1/queries`, and `byGroup` / `blockedByGroup` in
    timeseries buckets;
  - the metric `wrendns_group_queries_total{group,status}`.
- **In a cluster**, groups and networks are shared configuration, so every node attributes devices
  the same way.

### Upstream servers per group
Each group can send its questions to its own `[[upstream_group]]` instead of `default`: a
family-filtering resolver for the kids, a privacy resolver for the trusted network, or the
ISP's resolver for streaming boxes that care where they're answered from. Make the upstream
groups first, from [presets](#upstream-presets) or by hand:
```sh
wrendns presets show cloudflare-family --proto tls --group family >> wrendns.toml
wrendns presets show quad9 --proto tls,https --group privacy >> wrendns.toml
```
Then point groups at them:
```toml
[[group]]
name = "Kids"
networks = ["192.168.20.0/24"]
upstreams = "family"
priority = 10

[[group]]
name = "Trust"
networks = ["192.0.2.0/24"]
upstreams = "privacy"
```
- **In the UI:** Groups → Edit → **Upstream servers**. *(default)* means the `default` upstream
  group. The group's card shows the choice.
- **What wins,** most specific first:
  1. a `[[route]]` for a domain (`match_suffix`), such as `home.arpa` to your router, applies
     to every group, so local names keep working;
  2. a `[[route]]` with `match_group` naming the group (for example, only its `TXT`
     questions);
  3. the group's `upstreams`;
  4. `default`.
- **A device in several groups** (a network group plus a `[[client]]` group) goes where its
  highest-priority group with `upstreams` says.
- **Caching is per upstream group.** An answer one group got from its resolver is never served
  to a group that uses another, so a family resolver's answers stay with the family group.
- **Removing an upstream group** that a group (or a route) still uses is refused; pick other
  upstream servers for that group first.
- No cost on cached answers: the choice is made only when a question goes upstream.

### Example: a home with VLANs
Networks, lists, schedules, and upstream servers combine. Each VLAN gets its own rules, and
every chart and log line shows which one a question came from:
```toml
[[group]]
name = "Trust"                    # laptops and phones
networks = ["192.0.2.0/24"]
lists = ["hagezi-pro"]
upstreams = "privacy"

[[group]]
name = "Kids"
networks = ["192.168.20.0/24"]
lists = ["hagezi-pro", "family-extra"]
blocked_services = ["tiktok", "fortnite"]
safe_search = true
schedules = ["bedtime"]
upstreams = "family"
priority = 10

[[group]]
name = "IoT"                      # TVs, plugs, cameras
networks = ["192.168.30.0/24"]
lists = ["hagezi-pro", "smart-tv"]
rebinding_protection = true

[[group]]
name = "Guest"
networks = ["192.168.40.0/24"]
lists = ["hagezi-light"]
block_mode = "nxdomain"
```
- IoT has no `upstreams`, so it uses `default`.
- To see the effect, filter the query log by group, or ask
  `from -24h | where group = Kids | top 10 upstream` (see
  [Analytics in one query](#analytics-in-one-query-vqlog)).
- Devices must reach WrenDNS **with their own addresses** for their network to count: route
  the VLANs to it rather than through a forwarder that rewrites them (see
  [Seeing real client IPs](#seeing-real-client-ips)).

### Blocked services
Block a whole service for a group with one setting, without finding its domains:
```toml
[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
blocked_services = ["tiktok", "roblox", "fortnite"]
```
- `wrendns services list` (or `GET /api/v1/services`, or the Groups page) shows every service with the domains it blocks: social networks (TikTok, Instagram, Snapchat, ...), video and music (YouTube, Netflix, Twitch, Spotify, ...), games (Roblox, Fortnite, Minecraft, Steam, Xbox, PlayStation, Discord), messaging and AI chat.
- A service blocks its domains and everything under them, for that group only. A group that uses every list still doesn't get other groups' services.
- Blocks say which service did it: the query log shows the service, and the EDE text reads `blocked service TikTok`.
- In the UI: **Groups → Manage groups → Edit → Blocked services**.
- The catalog is part of the binary (`presets/services/*.toml`); services change with updates. To block one service's extra domain, add a quick rule.

### Rewrites
Answer a name differently for a group, for example a split-horizon name or a test server:
```toml
[[group]]
name = "default"

[[group.rewrite]]
domain = "nas.example.com"           # this name...
answer = "192.168.1.10"              # ...answered with this address (A, or AAAA for IPv6)

[[group.rewrite]]
domain = "*.dev.example.com"         # every name under dev.example.com
answer = "10.1.1.1"

[[group.rewrite]]
domain = "tv.example"
answer = "cdn.example.net"           # answered as a CNAME to that name, with its addresses
```
- An exact name wins over a wildcard; the most specific wildcard wins over others. A wildcard covers names under the domain, not the domain itself.
- An address rewrite answers the other address family and other record types with no data.
- Blocks still win: a blocked name isn't rewritten. For a name everyone should get, use [local records](#local-records) instead.

In the web UI, open Groups → Manage groups → Edit: the **Rewrites** box takes one rewrite per line, `name answer` (for example `nas.example.com 192.168.1.10`). The form checks each line before Check, as the server does, and the group's card lists its rewrites. Explain shows which rewrite answered a name.

### DNS64
For IPv6-only devices behind a NAT64 gateway: names without an IPv6 address get one made from their IPv4 address (RFC 6147), so the gateway can reach them.
```toml
[[group]]
name = "ipv6-only"
networks = ["2001:db8:64::/64"]
dns64 = true
# dns64_prefix = "64:ff9b::/96"     # the default (well-known prefix); your NAT64's /96 otherwise
# dns64_exclude = ["2001:db8:bad::/48", "198.51.100.0/24"]
```
- An AAAA question with no AAAA answer is asked again as A, and each A record becomes an AAAA in the prefix (`192.0.2.33` → `64:ff9b::c000:221`); CNAMEs come along. Names that have real AAAA records are left alone.
- Only for the group's devices, and never for clients that set CD (they validate DNSSEC themselves, and made-up records don't validate).
- Check it with `dig AAAA ipv4only.arpa`: through DNS64 it answers `64:ff9b::c000:aa` and `64:ff9b::c000:ab`.
- Addresses that can't work through NAT64 (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`) aren't turned into AAAA.
- **Exclusions** (`dns64_exclude`, RFC 6147 §5.1.4): IPv6 addresses in these networks count as missing, for names whose IPv6 addresses your devices can't reach (a broken tunnel, a provider's unreachable range); the name gets made-up AAAA records instead, or keeps its other real ones. IPv4-mapped addresses (`::ffff:0:0/96`) are always excluded. IPv4 networks listed here are never turned into AAAA, so those destinations stay unreachable from IPv6-only devices.
- **Reverse lookups** for addresses in the prefix follow the IPv4 address: `dig -x 64:ff9b::c000:221` answers with a CNAME to `33.2.0.192.in-addr.arpa` and that name's PTR (RFC 6147 §5.3.1). Private IPv4 addresses inside the prefix get NXDOMAIN locally, as their in-addr.arpa names would.

### No IPv6 addresses for a group
The opposite of DNS64: a network whose IPv6 is broken or half set up (pages hang, then fall back to IPv4). Answer the group's IPv6 (AAAA) questions with nothing, so its devices use IPv4 at once:
```toml
[[group]]
name = "guest"
networks = ["192.168.50.0/24"]
filter_aaaa = true
```
- AAAA questions get NOERROR with no records, from WrenDNS itself (no upstream asked); A and every other type are unchanged. The query log shows them as `special`.
- Your [local records](#local-records) and zones still answer AAAA (you configured those addresses), and blocked names stay blocked.
- HTTPS records (type 65) can still carry IPv6 hints, which some browsers use; this setting leaves them alone.
- Not with `dns64` (which makes AAAA answers on purpose). In the UI: **Groups**, edit the group, *No IPv6 addresses* (Advanced view).

### Rebinding protection
A website can make your browser attack devices on your network by pointing its own name at a private address (DNS rebinding). Turn on the protection per group:
```toml
[[group]]
name = "default"
rebinding_protection = true                   # refuse private answers for public names
rebinding_allow = ["plex.direct", "home.example.com"]   # names allowed to answer private addresses
block_answer_ips = ["203.0.113.0/24"]         # answers in these networks are refused for any name
```
- With `rebinding_protection`, answers in private (10/8, 172.16/12, 192.168/16, fc00::/7), loopback, link-local, CGNAT (100.64/10), and unspecified ranges are blocked, with the block answer and the reason in the query log. Your [local records](#local-records) and domains with a `[[route]]` (conditional forwarding to your router or AD server) are never affected.
- `block_answer_ips` refuses answers in any network you list, whatever the name (a known-bad range, or your own WAN address).
- Cached answers are checked too, and a paused group isn't filtered.

### Safe search
Make search engines show only safe results for a group, whatever the browser's settings:
```toml
[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
safe_search = true
youtube_restrict = "strict"                 # or "moderate", or "off" to leave YouTube alone
```
- Google (every country domain), Bing, DuckDuckGo, Yandex, and Pixabay answer as a CNAME to their own safe-search service (`forcesafesearch.google.com`, `strict.bing.com`, ...), with that service's addresses, so the engine enforces it. YouTube gets Restricted Mode (`restrict.youtube.com`, or `restrictmoderate.youtube.com`).
- HTTPS records for those names get no data, so browsers use the safe-search addresses rather than hints for the normal ones.
- It applies to the group's devices only; the table is part of the binary (`presets/safesearch.toml`).
- Browsers using their own encrypted DNS bypass it (as they bypass all filtering): WrenDNS answers `use-application-dns.net` with NXDOMAIN so Firefox turns its own DoH off, and iCloud Private Relay's names with NXDOMAIN so Apple devices turn Private Relay off on this network ([Special names](#special-names)).
- In the UI: **Groups → Manage groups → Edit → Safe search**.

### Schedules
Change a group's filtering by the time of day and the day of the week: block everything at bedtime, or add a list or a service only at certain times.
```toml
[[group]]
name = "kids"
networks = ["192.168.20.0/24"]
schedules = ["bedtime", "school-hours"]

[[schedule]]
name = "bedtime"
action = "block_all"                        # everything is blocked during the windows
tz = "Europe/Berlin"                        # default: the system's time zone (the image ships the
                                            # normal zones, not the leap-second `right/...` ones)
window = [
  { days = ["sun", "mon", "tue", "wed", "thu"], start = "21:00", end = "07:00" },
  { days = ["fri", "sat"], start = "22:30", end = "08:00" },
]

[[schedule]]
name = "school-hours"
action = "block_services"                   # or "enable_lists" with `lists = [...]`
services = ["tiktok", "youtube", "roblox"]
window = [{ days = ["weekdays"], start = "08:00", end = "15:00" }]
```
- **Windows** are weekly: the days they start on (`mon` … `sun`, `weekdays`, `weekends`, `daily`) and local `HH:MM` times. An end at or before the start runs past midnight, so `21:00`–`07:00` on Sunday covers Sunday night into Monday morning.
- **`block_all`** blocks every name for the group (the answer says `blocked by schedule bedtime`). Quick allow rules still win, so a homework site can stay reachable, and local names (`nas.home.arpa`) still answer. Pausing a group's blocking pauses its schedules too.
- **`enable_lists`** and **`block_services`** add lists or services during the windows. A list a schedule turns on is off outside its windows for every group, even one that uses every list, unless a group names it in its own `lists`.
- Schedules are checked every 15 seconds, so a window starts or ends within 15 s of its time. No query does any time maths, and nothing is recompiled.
- The Groups page shows each group's schedules and which are **on now**; the query log shows blocks as **schedule**.
- **In the UI:** **Groups → Schedules** adds, changes, or removes schedules (windows one per line, like `weekdays 21:00-07:00`), and a group's editor picks the schedules it follows. Through the API: `PUT`/`DELETE /api/v1/schedules/{name}` with the same fields as `[[schedule]]` (agents need `config:write:groups`, and AI agents can plan one with the MCP tool `plan_set_schedule`).

<a id="routers"></a>
### Names from your router (UniFi, OPNsense)
When your router serves DHCP (WrenDNS's own [DHCPv4 server](#dhcpv4-server-opt-in) is opt-in and off by default), WrenDNS can read its client list so devices show up by name without typing them in.

**In the UI:** an admin sets routers up on the **Routers** page (Devices → Routers): pick the kind, the address, and the credentials, then **Fetch the console's certificate** and **Trust this certificate** for a self-signed console. Trusting saves the certificate chain the console presents (its certificate and any CA certificates it sends, so a console signed by a private CA is trusted too); nothing else is trusted for that router. **Check it** reads the router once and saves nothing. Each router's card shows its last read on this node, what it reported, and where each credential comes from. Changes made there take effect at the next read, with no restart. Its credentials are entered once, stored encrypted on the node (`api_key_ref`), and never shown again. Operators and viewers see the cards read-only. The API is `PUT`/`DELETE /api/v1/routers/{name}` (admins only; a router the files define is read-only there), and `GET /api/v1/routers` lists them with their status.

Or in the configuration file:
```toml
[[router]]
name = "udm"
type = "unifi"                         # UniFi OS consoles (UDM, UCG, Cloud Key) and the Network application
url = "https://192.168.1.1"            # the classic Network application: https://controller:8443
api_key_file = "/etc/wrendns/unifi-key"   # UniFi Network 9+ (Settings → Control Plane → Integrations)
# username = "wrendns"                # or a local read-only user...
# password_file = "/etc/wrendns/unifi-pass"
# site = "default"
# offline_days = 30                    # also name clients that are offline now, if UniFi saw them this recently (0: only connected ones)
tls_ca = "/etc/wrendns/udm.pem"       # the console's own certificate (self-signed)
tls_server_name = "unifi.local"        # the name in it (UniFi consoles name themselves unifi.local)
# tls_ca_pem = "-----BEGIN CERTIFICATE-----…"   # the same certificate as text (the Routers page stores it this way); exclusive with tls_ca

[[router]]
name = "firewall"
type = "opnsense"
url = "https://opnsense.lan"
api_key_file = "/etc/wrendns/opn-key"     # System → Access → Users → API keys
api_secret_file = "/etc/wrendns/opn-secret"
```
- UniFi: the connected clients, plus the offline clients UniFi still knows (its client history, within `offline_days`: 30 by default, 0 for only the connected clients, at most 365), named by the alias you gave them in UniFi, else their host name. A device with a fixed IP (a DHCP reservation) keeps its name while it's offline, whatever `offline_days` says; and the networks (see [Networks your routers report](#networks-your-routers-report)). An offline client is listed only with a name, at its last address, and never over a connected client's address; at most the 1,024 most recently seen are kept. It names the device in the query log, but it doesn't count as seen for device identification, it gives no address to the device inventory, it isn't published as a DNS name, and it isn't counted in the networks' device totals (it is listed in `/dhcp/leases` with `"offline": true`). OPNsense: the DHCP leases (Dnsmasq, Kea, or ISC, whichever is running).
- A UniFi key or user that can read the client list but not the reservations, the history or the networks still names connected devices; the log says once which reads it skipped.
- A self-signed console: save its certificate (`openssl s_client -connect 192.168.1.1:443 </dev/null | openssl x509 > udm.pem`) as `tls_ca`. Its certificate names `unifi.local`, not the address you reach it at, so set `tls_server_name` to the name in it (`openssl x509 -in udm.pem -noout -ext subjectAltName` shows it): the console is then verified, and only that certificate is trusted. `tls_insecure_skip_verify = true` also works, but then anything on your network could pose as the console and receive the API key.
- Read every `interval_secs` (300); a router that doesn't answer is asked again after 15 seconds and keeps its last list meanwhile.
- Names you give devices in WrenDNS win; then the routers'. `GET /api/v1/dhcp/leases` lists them (`source = router`). An offline client is listed too, with `"offline": true` and no `dnsName`: it names nothing in DNS, gives no discovery binding and isn't counted in a network's devices. Connected and reserved rows have `"offline": false`.
- Credentials can stay in files (`api_key_file`), or be stored (`api_key_ref = "udm"`, the name the Routers page gives them). A change made on the Routers page takes effect at the next read; a change to the file takes effect on a reload (`SIGHUP`) or a restart.
- In a cluster, only one node needs to read the router (or hear mDNS). Every node asks the others for the device names they know, once a minute, so a resolver pod without the router's key names devices the same way the primary does.
- **Through a replica** (T24.41): a router whose credential is stored is read by the primary only, so a replica asks the primary for what it found. The replica's Networks page lists the router's networks (VLAN, gateway, DHCP pool, domain) with the networks the replica is directly on added for any subnet no router reported, its network drawer lists the router's clients, and its Routers page shows the primary's state of each such router (reading or failing, last read, devices, networks), marked "Read by the primary". The credential never leaves the primary and nothing is polled from a replica. If the primary does not answer (down, or an older version) the replica shows its own data and a note naming the primary (`missingNodes` in the API); DNS is not affected.
- **UniFi configuration backups** (`config_backup = true`, opt-in, off by default; ADR-1135): when enabled on a UniFi `[[router]]` entry (or via **Configuration backups** on its **Routers** card), WrenDNS reads the console's settings, networks, wireless networks, firewall rules/groups, port profiles, static routes, port forwards, and adopted device slices, canonicalises them, encrypts each changed snapshot at rest in `state.db` under the node's `secrets.key` (ChaCha20-Poly1305, deduplicated by content hash, up to 50 versions per router), and never writes back to the console or restores from a backup. Secret fields (passwords, PSKs, private keys, API tokens, `x_*`) are stripped completely before any diff is rendered; the diff notes whether secret fields changed without showing their values. Backups are administrator-only (`GET /api/v1/routers/{name}/config-backups`, `GET .../diff`, `POST .../snapshot`, `DELETE ...`), refused to agent tokens (`403`), never included in configuration backups or support packages, and never affect DNS.

### Names from Home Assistant
Home Assistant knows your IoT devices by the names you gave them ("Porch light", "Living room TV"). WrenDNS can read those names, read-only, and use them for the same devices on the network:
```toml
[[router]]
name = "home-assistant"
type = "home_assistant"
url = "http://homeassistant.local:8123"
api_key_file = "/etc/wrendns/ha-token"   # Profile → Security → Long-lived access tokens
```
On the Routers page, choose **Home Assistant** and enter the address and the token (stored, never shown again). The token belongs to an administrator's account; Home Assistant renders the template only with one.
- Home Assistant knows devices by **MAC address** (Shelly, ESPHome, Sonos, Chromecast, TVs; Zigbee, Z-Wave, and Thread devices never use DNS, so they don't matter here). The address comes from your other `[[router]]` entries, else from Home Assistant's own `device_tracker` entities (its UniFi, Fritz!Box, or nmap integrations). A device whose MAC has no address anywhere is skipped.
- **Which name wins** for one address: a name you gave the device in Home Assistant, then the routers' names (in the order of your `[[router]]` entries), then the name a Home Assistant integration gave it (often the model, like *Shelly Plus 1PM*). Names you give devices in WrenDNS win over all of them.
- WrenDNS reads the registry with one request to `/api/template` (Home Assistant renders a fixed, read-only template), so the token must belong to an **administrator**. Use a dedicated Home Assistant user for it, and keep the token in a file.
- `GET /api/v1/dhcp/leases` shows which `[[router]]` named each device (`router`). Read every `interval_secs` like the routers.

### Port forwards of a UniFi gateway

The **Routers** page (under Devices) shows the gateway's port forwards, read only, with the time of the read (`GET /api/v1/routers/{name}/port-forwards`, administrators only). It is the list that a companion with the right reads; see [Companions](companions.md#which-ports-the-gateway-opens-to-the-internet). WrenDNS asks the console for `rest/portforward` with each poll of the router, and only while a companion has the right or an administrator looked in the last 15 minutes. So the first look can say that there is no read yet. The list is kept in memory only, for at most 24 hours after the last good read. It needs no settings backup. OPNsense and Home Assistant are not supported. It is what the gateway's settings say, not a proof that a port can be reached.

### Networks your routers report
The **Networks** page in the web UI (Devices, beside Clients) shows this list: each row has the group that covers the network, how many devices are on it and how full it is, and a row opens its devices with their DNS names. An operator can use **Make a group from this network** on a network no group covers; it opens the Groups editor with the network filled in.

`GET /api/v1/networks` (and the MCP tool `list_networks`) lists the LANs and VLANs your UniFi console reports (name, subnet, VLAN, gateway, DHCP pool, domain), then any group's `networks` no router reported. For each: the group that covers it, its host addresses, the known devices in it (from the routers, Home Assistant, and mDNS), the share used, and how many devices sit outside the DHCP pool (reservations and fixed addresses). Agent tokens need `config:read`.

### Network inventory (devices that never ask DNS)
Some devices never ask WrenDNS for anything: a printer with a fixed address, a switch, a camera. The network inventory (off by default) lists them from what your network already knows, and only reads: it never scans the network itself (ADR-907).

- Turn it on in **Network inventory** (under Devices; administrators only). Name the **designated node** (leave it blank for the primary, or for a standalone node), and list the **subnets** it may read, one per line, in private IPv4 space (`192.168.1.0/24`). IPv6 and networks outside `10/8`, `172.16/12` and `192.168/16` are refused.
- Turning it on needs `telemetry.qlog.privacy_level` 0 or 1: the inventory needs the client addresses that levels 2 and 3 hide.
- **Which node runs it.** The status (`GET /api/v1/discovery/status`, `node`), the 503 hint of a node that does not run it and an SNMP test's result name the node `[discovery] node` names. At privacy level 1 they show the node's label, not its name (a node ID stays clear), the same label as the CMDB's status (owner decision 2026-12-02), and `nodeIsLabel` says so. The designated node's own Network inventory page says "Runs on this node", and the **Designated node** field shows the name as you configured it: it is your own setting, and the settings are shown as written at every level.
- The inventory runs in its own threads and in separate worker processes, so a worker that crashes, hangs or runs out of memory never slows DNS. The page shows each worker's state; a worker that keeps stopping raises a degraded health reason (`discovery_worker_failing`), and one built from another version is refused (`discovery_worker_version_mismatch`). A worker holds no capability, even under the systemd unit's `CAP_NET_BIND_SERVICE`, and can't gain one. It can't open a listening socket, trace a process or read its parent's memory: a seccomp filter refuses those calls, including the x32 and io_uring routes (ADR-934). It has a cleared environment (one variable stays, `MIMALLOC_ARENA_RESERVE=0`, so the memory limit counts what the worker really holds: ADR-988), and the kernel kills it before DNS when memory runs short. While discovery runs, WrenDNS itself is not dumpable, so it refuses core dumps and debugger attach. The cost for an operator: a non-root administrator can't read this process's `/proc/<pid>/io`, `environ` or `mem`, or attach `strace` or `gdb` to it, until it restarts. Root still can. The host's write-rate metric (`wrendns_write_bytes_per_second`) is unaffected; it reads `/proc/self/io` through a file opened before the change (ADR-934). It runs as the same user as WrenDNS, so the systemd unit, the image and the Helm chart run it unchanged; on 32-bit ARM the filter uses the ARM system-call table (ADR-933).
- In the file, the section is `[discovery]`, with `[[discovery.subnet]]` entries (see [Sections](configuration.md#sections)). Fields the file sets show "set by file" in the UI.
- **The node's own DNS name wins over the router's** (DSC-925). A device's names are ranked: the name you gave it, Home Assistant's name set by a person, then a local record this node serves for the device's current address (a `[[record]]` A, AAAA or PTR, or a hosts-file line; a PTR wins over an A record, then the first name alphabetically; wildcards and the names the node makes for devices itself do not count), then the router's name, then the rest. So a host renamed in your local records but still reported under its old name by the router (a static address never tells the router its new name) shows the new name. The router's name is kept beside it. When two sources give different names (the first label compared, any case: `nas` and `NAS.home.arpa` agree; UniFi's client history takes no part), the inventory marks a **name conflict**, with each name's source, when it was last seen and when its value last changed; the mark clears by itself once they agree. The local records are read again at every configuration change. A PTR from a forwarded zone is a name kind of its own (`dns_ptr`) ranked below a local record; the inventory fills it from fresh positive PTR answers already in this node's DNS cache for local addresses (RFC 1918, RFC 3927 link-local, RFC 6598 CGNAT, IPv6 ULA and link-local) without sending any queries of its own. Until the inventory's device list and device page exist (T25.12), the names, the conflict and the times are kept in `inventory.json` only.
- **A router's name contradicted by newer device evidence is marked stale** (DSC-925, T44.7). When the network inventory runs and a device's only name source is the router (`router_alias`), a newer DHCP hostname (`dhcp_hostname`) or mDNS name for the same non-randomised MAC marks the router's name stale. The newer name is shown on **Clients → Discovered** (`GET /api/v1/dhcp/leases`, `staleRouterName`) with the router's old name beside it marked `stale` and the time it was last confirmed (until the inventory's own device page exists in T25.12). A router name confirmed or updated after the newer evidence clears the stale mark; routine polls do not clear it. Names set by a person (configured `[[client]]` names and Home Assistant's user-set names) are never displaced, and randomised (locally administered) MAC addresses never match for this rule. At privacy level 1, the newer name and the stale router name beside it are hashed, and at level 2 and above they are omitted.

- **SNMP agents.** The inventory can read your gateway's ARP table, a switch's forwarding table (which port and VLAN each device is on) and its LLDP neighbours over SNMP: add each device under **SNMP agents** with an **SNMP credential** (administrators; everyone can read the list, with each agent's last poll, its tables and its capability record). It only reads: the client has no write request, polls one agent at a time, at most 20 requests a second and at least 50 ms apart, and stops a poll after three timeouts in a row. A credential names files under `[node] secret_file_dirs` that hold the community or the SNMPv3 passwords; it never holds a password itself, and the page has no field for one. Press **Test** on a saved agent to probe it: a table the device doesn't answer is skipped until the next test, never assumed. A poll that fails never affects DNS: three in a row raise the degraded health reason `discovery_agent_failing`, and `wrendns_discovery_agent_*` metrics show each agent. ARP entries count only inside the listed subnets. See [SNMP setup](snmp-setup.md).

### SNMP setup (the gateway and the switches)
Turn on SNMPv3 in the gateway and the managed switches (SHA with AES), allow only the DNS host's address, put each password in a file under the node's secret directories, then add a credential and an agent on the **Network inventory** page and press **Test**. The step-by-step page, with a UniFi gateway, managed switches, the file form and the rules for placing a device on a switch port, is [SNMP setup](snmp-setup.md). A gateway that still answers SNMP v1/v2c with the community `public` once v3 works is a finding to turn off on the device. On Kubernetes outside the host network, devices see the node's address after source translation: allow that address.

### CMDB: one record for each thing on the network
The CMDB (off by default) keeps one **configuration item** (CI) for each real thing on your network, built from every source that reports on it, and remembers what each source said. It only reads: it writes to no router, switch or device, never probes, and never changes a DNS answer, a filtering decision, client matching or a device's name in DNS (DSC-901, ADR-1004). The design is `docs/design/cmdb.md`.

- Turn it on in **CMDB** (under Devices; administrators change the settings, operators and viewers read the page). In the file it is `[cmdb]` with `enabled`, `disappear_after_days` (14), `detect_settle_secs` (600), `unconfirmed_alert_hours` (24), `plan_expiry_days` (30), `history_days` (90), `macd_retention_days` (365) and `require_second_approver` (false); fields the file sets show "set by file". None of the seven numeric and approval settings is read yet: they belong to the change records and value history that arrive with the next parts of the milestone, and the page says so; they are stored and checked now.
- **Where it runs.** On the node `[discovery]` designates: the node `[discovery] node` names, else the primary, or the standalone node (never a resolver pod or a witness), even when the network inventory itself is off. Other nodes answer 503 with a hint naming it, and the status (`GET /api/v1/cmdb/status`, `node`) names it too. At privacy level 1 both show the node's label, not its name (a node ID stays clear): the same label as the node's own records in the CMDB. The designated node's own CMDB page says "Runs on this node", so open the page on each node to tell which one it is, or read the **Designated node** field of Network inventory (`[discovery] node`). The status's `nodeIsLabel` says when `node` is a label, and only then does the page explain it. With a node **named** and that node down, nothing runs and there is no failover: the CMDB's writes answer 503 until an administrator clears or changes the name, and DNS is unaffected. With no node named, a lost primary fails over and the new designated node already holds the authored data (below).
- **Privacy.** `enabled = true` is a validation error at `telemetry.qlog.privacy_level` 2 and 3 (it needs client addresses and names). At level 1 every name is hashed in the page and the API, as the query log's are: the device names and host names, the access point, the switch port and neighbours' names, the LAN or VLAN name a router reports for a device, a network's domain, a configured client's groups and client IDs, a configured upstream's URL, the keys built from a name (`client:<name>`, `upstream:<name>`, a network's `net:<cidr>|<name>`, a workload's `namespace/kind/name`) and the host and network names in a merge proposal, the names you gave your sources in the configuration (a router's, an SNMP agent's or an import's name, hashed whole whatever characters it holds, `#` and `|` included: shown as one hashed label in a record's `source`, in device keys, in a port's key and owner, in a pin's subject and in the status's counts per source, the same label everywhere so a source's records still group; a source no longer in the configuration has everything after its kind hashed, so its label then differs from the one the observation feed sent while it was configured), a pin's user and reason (each hashed whole), the node's own name (`[node] name`, else the host name: a name a person gave, owner decision 2026-12-01) wherever it shows (in a listener's `service:<node>|<protocol>:<address>` key and its `node` attribute, and in a standalone node's `node:<name>` record), one label in every place so that on a standalone node a listener still joins its node record (on a cluster member a listener's `node` holds the node's name while the member's record is `node:<node ID>`, so the two do not join; a follow-up), a key the node did not build from a MAC, an address, a CIDR or a node ID (hashed whole), a `mac` that is not a MAC, and any attribute the node does not know (an unknown one is treated as a name and its key is hashed too, and so is a key spelt in another case, such as `Key` or `Address`; the keys of a map inside one are hashed too). What stays clear are identifiers and fixed words, not names a person gave: MACs, addresses (a node's cluster address too, when it is an IP address; anything else in an address or gateway field is hashed, inside lists too), CIDRs (anything else in a CIDR field is hashed), VLAN IDs (the numbers), port numbers and protocols, serials, models, firmware, roles, a network's purpose, the device's own part of a device key (a device key, owner or parent that does not start with the record's own source is hashed whole), interface IDs as the switch reports them, the cluster's ID, a cluster member's node ID (exactly the 16 lowercase hex digits the cluster makes; any other text is treated as a name) and version, and a listener's protocol and address. Hashing changes only what is shown: matching a device to its network still uses the stored name. A search (`q`) then finds ids, MACs, serials and addresses only (not device keys, which name their source), so it cannot confirm that a name exists. At level 0 it also finds names and host names. A link, unlink or split at level 1 names a record by the source and key the page shows (the page sends them as shown); a record named by its clear name is not found, and the answer, its moves and the log line show the same labels as the page. The labels change when the node takes a new hash key (a member adopting the primary's) or another privacy level: the detail of a device carries `labels`, the page sends it back with the change, and a change made with labels the node no longer uses is refused with 409 `labels_changed`, on which the page reloads the inventory (choose the record again). A change sent without `labels` then gets the 404 of a reference to nothing, whose hint says to reload. A refused split names the record at level 0 and says only that a chosen record is not on this device at level 1. The `queries` source is read at levels 0 and 1 only.
- **Sources.** Each source's record is kept as it said it. The router leases (`unifi:<router>`, `opnsense:<router>`), the extra UniFi reads (`unifi:<router>#devices`, `#history`, `#fields`), Home Assistant (`home_assistant:<router>` and its entity-less devices), the kernel neighbour table (`neighbor`), an SNMP agent (`snmp:<agent>`), mDNS (`mdns`), the clients that asked DNS in the last hour (`queries`, read from the aggregator once a minute, never from the query path), the configuration (`config`: your `[[client]]` entries, `[[discovery.subnet]]`, `[[upstream]]` and this node's listeners), the cluster (`cluster`: the nodes and the networks they are on), and Kubernetes workloads (`k8s`) only when the Kubernetes feature is on. An import's rows are `import:<id>`. There is **no Pi-hole importer source**: what that importer brings reaches the CMDB only as the configuration it becomes (`config`). Every feed is read from memory the other tasks keep; the CMDB adds no request to any poller.
- **No credentials.** An upstream's address and a cluster node's advertised address are kept as the configuration page shows them: a password in the URL (or, without one, the user name) and a secret query or fragment value (exactly the names listed under [Credentials are never shown](#credentials-are-never-shown)) become `<redacted>`, at every privacy level, so the CMDB page, its API and a search never show or find them. An upstream's headers, arguments, proxy and relay, and a router's URL, are never stored. A node upgraded from an earlier version rewrites, when the CMDB starts and before its first pass, the stored address of **every** record, whatever its source and state (also one no source reports any more, such as an upstream since removed or a member that left), and no copy of the old value stays behind: `cmdb.db` overwrites the bytes a record no longer uses (`secure_delete`), and its WAL is emptied once that first pass is written (tried again on every pass until a reader lets it finish, with one warning). Nothing has to be done by hand.
- **Types.** `device`, `interface` (a `nic`, or a switch or access point `port`), `network`, `node`, `service` and `upstream`. A MAC identifies an **interface**, not a device: every MAC makes an interface CI inside a device CI, and one MAC is one device until a serial, a stable device key or a person says otherwise. Ids are random (`ci_` and 32 hex digits) and never derived from a MAC.
- **How records are matched** (in this order, device and interface level resolved separately): a manual link or unlink (R1); the MAC (R2, the same normalisation as the inventory's merge; a randomised MAC matches like any other); the serial (R3); a source's own stable device key that survives a MAC change (R4: a Home Assistant device id, an SNMP agent, a UniFi infrastructure device id, never a UniFi client `_id`, because UniFi keys a client by MAC); and a host name on a network (R5), which only **proposes** a merge and is never applied alone. A record that carries no key attaches through an address that a current binding (router, neighbour table, SNMP ARP) holds, or becomes an **unconfirmed** CI of its own; two devices holding the address leave it unlinked with a proposal. When a record's MAC belongs to one device and its serial or key to another, nothing is linked at the device level and a **merge proposal** is raised. The result is the same whatever order the batches arrive in.
- **Ports.** A switch or access point port is a CI keyed by its device and a normalised port id (`Gi1/0/5` is `gi1/0/5`, `Port 5` is `port5`), so an SNMP `ifName` and a UniFi `port_idx` are one port once an alias joins them. An alias is learned only from evidence on the same device (a trailing number that equals the UniFi port, on a device matched by a serial or a manual decision). A port seen by one source that no alias joins to another's is its own CI marked `unmapped_port`: it is shown, never a conflict.
- **Fixing a wrong link.** Open a CI. Each column is one source's record; a row where they differ is marked. **Move to…** puts a record (a record with a MAC takes its whole interface, with every record of that MAC) under another device; **Unlink** takes a record away and writes a never-match pin, so the next batch does not link it back (a record with a MAC leaves with a device of its own); **Merge into another device** folds a device into another and leaves the old id as an alias that redirects for 90 days; **Split** moves the ticked records to a new device. Each shows a preview of the records that would move before anything is written; the reason you give is kept with the pin and the audit entry. These are authored data: they replicate to the standby nodes and survive a restart and a failover, unlike source records, which are rebuilt. A pinned interface is not moved by a serial or a key.
- **Caps** (`GET /api/v1/cmdb/status`): 16,384 CIs, 65,536 source records, 8 per CI at its own level, 24 attributes of at most 255 bytes per record, and 2 KiB of attributes in all (the largest attribute that is not an identity goes first). At the record cap the oldest absent records go first; at the CI cap the oldest CIs that nothing present backs and nothing authored holds are evicted, and a new CI is refused when every one left is authored (counted in `wrendns_cmdb_dropped_total{kind="ci"}`, and a degraded health reason `cmdb_ci_cap`). Measured at the caps with representative records (about a dozen attributes, 500 bytes of JSON, as a UniFi or SNMP client sends them): +7.1 MiB resident after a bulk load, +4.0 MiB after a restart, 58 MiB on disk (ADR-1023). A stable network writes next to nothing: a record is written only when its content changes, and `last_seen` is flushed in one batch every 15 minutes for rows older than 6 hours.
- **Retention.** A source record absent for two complete batches is marked absent, and removed after 7 days (imports 30). An unconfirmed CI with nothing left is removed after 30 days; one with a manual decision on it never is. The registry's `last_seen` and `days_seen` outlive the records.
- **API.** `GET /api/v1/cmdb/status`, `/cmdb/cis` (cursor pages, `type`, `q`), `/cmdb/cis/{id}`, `/cmdb/proposals`; `POST /cmdb/cis/{id}/link`, `/unlink`, `/merge` and `/split` (each with `?dryRun=true`, an `Idempotency-Key` and `X-Wrendns-Reason`; operators). The settings are `PUT /api/v1/cmdb-settings/default` (administrators; no agent scope). No agent scope reaches any of these yet. Metrics: `wrendns_cmdb_cis{type}`, `wrendns_cmdb_records{source}` (at privacy level 1 the source's label, as the status shows it), `wrendns_cmdb_proposals_open`, `wrendns_cmdb_dropped_total{kind}`, `wrendns_cmdb_queue_depth`, `wrendns_cmdb_batch_seconds`.

### The CMDB companion's observation feed
The CMDB is moving out of the node into a **companion**, a separate program (ADR-1118, `docs/design/cmdb-companion.md`). The node feeds it: it turns what its sources read into `wrendns.observation/1` records and keeps them in memory until the companion **pulls** them. The node never connects to the companion and never writes to disk for it. The feed is off by default. The companion is packaged as its own image, a compose profile, an optional Helm component and an opt-in native install: see [Running the CMDB companion](#running-the-cmdb-companion).

- Turn it on in **Settings → CMDB companion** (administrators; operators see the status). In the file it is `[cmdb_feed]` with `enabled` (false) and optional `ring_mib` (1 to 16; defaults to 2 MiB, or 4 MiB while `[discovery] enabled` is also on): the memory that holds observations nobody has read yet. Omitting `ring_mib` keeps N−1 rolling-upgrade compatibility with older members. Fields the file sets show "set by file". No agent can change it.
- **Where it runs.** On the node `[discovery]` designates (the named node, else the primary, or the standalone node; never a resolver pod or a witness), even when the network inventory and the CMDB are off: then the node opens no CMDB database, it only produces observations. Any node answers the routes below: a node that is not the producer asks it over the cluster channel. A producer that runs an older version answers 503 "unknown call", naming the producer as the cluster does (its pod, else its site, else its node ID); at privacy level 1 a pod or a site is shown by its label, the same label as the CMDB's status (a node ID stays clear).
- **What is sent.** One record per source, per source record, per hour: a record that changed is sent in full (its normalised fields and the source's record as it said it, without credentials, at most 16 KiB; an upstream's or a node's address is sent as the CMDB keeps it, its password, or user name, and the values of the nine query parameters named under **No credentials** replaced by `<redacted>`, at every privacy level), an unchanged one is sent once an hour as `seen` (about 300 bytes), and one that two complete reads left out is sent as `gone`. The sources are the CMDB's (routers, SNMP, Home Assistant, the neighbour table, mDNS, the clients that asked DNS, the configuration, the cluster and Kubernetes). While both `[discovery] enabled` and `[cmdb_feed] enabled` are on (at privacy levels 0–1), SNMP and UniFi `stat/device` also emit bounded **topology facts** (ADR-1131): device `macs`, `bssids`, `sys_name`, `model`, `role`, and `addresses` (with no client `parent` on infrastructure devices); port records with numeric-only identifiers (`if<index>` or `port<idx>`), `if_index`, `if_name`, `alias`, `mac`, `oper`, `speed_mbps`, `wan`, `uplink`, `uplink_reason`, `mac_count`, `wifi_mac_count`, bounded `port_macs` (VLANs, `randomised`, `is_infra`), and bounded `neighbours` (including non-MAC LLDP neighbours with `remote_port_subtype`; bulk `port_macs` and `neighbours` stay in `attrs` and are omitted from `raw` to fit 4,096 changed ports in the default 4 MiB ring); and transient Wi-Fi/ARP hints (`ap_mac`, `ssid`, `band`, `arp_owner`, `arp_if_index`). `source_instance` is `<cluster id>/<router or source>`; the location is stamped from a current address when exactly one `[[location]]` holds it. The Wren desktop app's device reports join the feed when the node stores them (T42.7); their resolvers and encrypted-DNS servers never leave the node.
- **Privacy.** `enabled = true` is a validation error at `telemetry.qlog.privacy_level` 2 and 3, and a node at level 2 or 3 refuses the reads (422 `privacy_level`) rather than pass on another node's. A member that is not the producer also refuses them when its own level is above the producer's (a member at level 1 does not pass on a level-0 producer's clear names; the member's level travels with the read and the producer checks it with the read itself), and its status then says `refused_here` (the Settings card says so). At level 1 every name is hashed as the CMDB's inventory view hashes it, in the records, in the source's record (at any depth) and in the record id: a configured client's `client:<name>`, an upstream's `upstream:<name>`, the name part of a network's `net:<cidr>|<name>` (the CIDR stays) and a workload's `namespace/kind/name` are sent hashed, and so are access points, port labels, neighbours, `sys_name`, `if_name`, `chassis_name`, `alias`, `ssid`, non-MAC/non-IP `remote_port` values (trimmed and lower-cased before hashing), namespaces, a configured client's groups and client IDs, a configured upstream's URL, a device's LAN or VLAN name, a network's domain, the location, a Wren app report's host name and any attribute the node does not know (an unknown one is treated as a name, never sent clear, and so is a key spelt in another case; the keys of a map inside one are hashed too); the FQDN is left out, and a Wren app report's serial is left out. The names you gave your sources in the configuration (a router's, an SNMP agent's or an import's name) are hashed too, as one label wherever they appear: in `source_instance` (after the cluster's ID, which stays clear; a feed's `#devices` suffix stays), in a device key, in a port's record ID and owner, in `arp_owner`, in `batches[].source`, and in a device's `parent`; a name is hashed whole whatever characters it holds (`#` and `|` included), and a device key, owner, `arp_owner`, parent or stable key that does not start with the record's own source is hashed whole. Because the label is the same everywhere, the companion still groups a source's records, joins a port to its device and a device to its port, and matches by MAC, serial and stable key as at level 0. What stays clear, as in the inventory view, are identifiers and fixed words validated strictly at level 1 (malformed shapes are hashed): MACs, `bssids`, `ap_mac`, addresses (a node's cluster address too, when it is an IP address; anything else in an address or gateway field is hashed, inside lists too), CIDRs (anything else in a CIDR field is hashed), VLAN IDs and `vlans` numbers, numeric-only port IDs (`if<u32>` or `port<u32>` in `source_record_id`, `parent.source_record_id`, `port`, `port_id`, and `attached_port`), `if_index`, `arp_if_index`, `speed_mbps`, `mac_count`, `wifi_mac_count`, `remote_port_subtype`, booleans (`wan`, `uplink`, `randomised`, `is_infra`), closed word lists (`oper`, `uplink_reason`, `band`), protocols, serials, models, firmware, roles, a network's purpose, the device's own part of a device key, the cluster's ID, a node's version, a member's node ID in `node:<id>` when it comes from the cluster and is exactly the 16 lowercase hex digits the cluster makes, and a listener's protocol and address in `service:<node>|<protocol>:<address>` when it comes from the configuration in that form (a `node:` or `service:` key in any other shape or from any other source is hashed whole, and so is a record's `key` attribute that is not text). The node's own name (`[node] name`, else the host name) is a name a person gave (owner decision 2026-12-01): at level 1 it is hashed as one label wherever it shows, in those keys, in a listener's `node` attribute and, on a standalone node, in the `source_instance` prefix, the `collector` and the `producer` the reads name, so on a standalone node a listener still joins its node record (on a cluster member it does not yet: the listener names the node, the member's record its ID; a follow-up). Level 0 is unchanged. **Changing the level makes the companion read everything again:** record identifiers (`source_record_id`, `source_instance`, `obs_id`) differ between level 0 and level 1, so a change of level starts a new epoch with an empty ring and snapshot store (nothing written at the old level is kept), the companion's cursor answers 410 `snapshot_required`, and the snapshot gives every present record under its new identifiers; the companion sees each record as new once. A new hashing key at level 1 (a member that becomes the producer adopting the primary's key) changes every label, so it starts a new epoch too. When the node cannot store its hashing key it hashes with a key held in memory until the next start (never without a key), so labels change at a restart then. The status names who pulled by token or user name, hashed at level 1. A source's `source_instance` is the cluster's ID, `/`, the source's configured name and a feed suffix such as `#devices`, and the feed refuses it at level 0 when the whole of it is longer than 128 bytes (so the room left for the name depends on the cluster's ID and the feed), or when the name holds a control, hidden format or bidirectional character or begins or ends with a space. Such a router is accepted by the configuration, but its records are refused by the feed: the node logs a warning once for that source, with the field and the reason the feed gives (`field="source_instance"`, naming this rule), and counts them in `wrendns_cmdb_feed_refused_total`; rename the router. A record refused for another field (a record key longer than 255 bytes or with a leading or trailing space, say) is counted the same way and logged once per source and field with its field and reason, without the advice to rename: renaming the source would not help. A read made while the node's level has just changed answers 503 until the producer has restarted at the new level.
- **The memory.** When `ring_mib` is full the oldest observations go (`wrendns_cmdb_feed_dropped_total`); the companion notices the gap and takes a snapshot. A restart, a failover, a new producer, toggling discovery while the feed is on, or a change of `ring_mib` starts a new epoch, with the same effect. With the feed off nothing is kept. The producer also keeps the latest full record of each source record for the snapshot: at most 16,384 records and at least 4 MiB normally, or at most 20,480 records (up to 4,096 port records) and at least 8 MiB while topology collection is on (`wrendns_cmdb_feed_snapshot_bytes`, `wrendns_cmdb_feed_port_records`). A record past either limit is not sent and is counted (`untracked`, plus `left_out_room` and `left_out_tracked` in the status, again for each batch that leaves it out); one that grows past it stops being sent until there is room again, but is still followed, so it is sent `gone` when it leaves. While the latest batch of a source leaves records out, a new device may not reach the companion: the node raises the degraded reason `cmdb_feed_full` (never a DNS one) until there is room, and its words name the active floor (4 or 8 MiB) and tracked cap (16,384 or 20,480). A configuration change clears the reason until each source's next batch counts again, so a removed router does not hold it up. A node serves two reads of the observations or the snapshot at once; a third gets 503 until one ends.
- **API.** The observations and the snapshot are read only with an API token that holds the scope `cmdb:observe` (an agent token whose owner is an operator or an administrator; no default or wildcard grant holds it, and OAuth for MCP never grants it): a session, Basic credentials and a user token get 403, whatever their scope. The status is readable by operators too. `GET /api/v1/observations?after=<epoch>.<seq>&limit=500` gives `{producer, epoch, floor, next, more, items}` (at most 500 items and 1 MiB); ask again with `after=<next>` while `more` is true. A missing cursor, one of another epoch, or one older than the memory holds answers 410 `snapshot_required`: page `GET /api/v1/observations/snapshot` (its `next` is the next page's token), then resume from the first page's `cursor`. `GET /api/v1/observations/live` returns the latest in-memory health snapshot (infrastructure device two-round presence and CPU/memory/temperature, port state/speed/duplex and 1-hour state changes, and Wi-Fi signal/channel and 24-hour roam counts with no place stored), under the same `cmdb:observe` scope and privacy level rule (422 at levels 2 and 3). `GET /api/v1/observations/status` gives the producer, its epoch, floor and head, the memory's fill and size, `topology`, `default_ring_mib`, `port_records`, `max_tracked`, `left_out_room`, `left_out_tracked`, per-source complete-batch markers (`batches`: `{source, batch_seq, end_cursor, at_unix_ms}`), the schema versions served, when it was last pulled and by which token, and the node's privacy level (`privacy_level`); reading it is not a pull. Every pull is counted per token, and the token's rate limit applies.
- **Network health store (`GET /api/v1/discovery/health`).** While `[discovery] enabled` is on (even with `[cmdb_feed]` off), the designated node keeps a bounded in-memory health store (at most 256 devices, 128 ports per device / 4,096 ports total, and 4,096 Wi-Fi clients; under 1 MiB). It holds device presence (two-round check), CPU, memory, storage (`storage_pct`), and temperature; port oper state, speed, duplex, 1-hour state changes, rx/tx bit rates (`rx_bps`, `tx_bps`), cumulative and per-round error counts (`rx_errors`, `tx_errors`, `err_delta`), and PoE draw (`poe_watts`); and Wi-Fi signal, channel, and 24-hour roam counts. Rates come from ascending octet counter deltas (from the opt-in SNMP tables `if_counters`, `etherlike`, `host_resources`, `entity_sensor` or the UniFi `stat/device` response already fetched): a counter that goes backwards produces no rate for that round, and a rate above twice the port's link speed is dropped as a glitch. It stores no AP MAC, AP name, SSID, or port label, clears whenever discovery stops or privacy rises to level 2 or 3, and feeds the Clients and Network inventory summaries (device and port health tables) as well as the upcoming device pages and alert rules.
- **Health and metrics.** A feed that is on and has not been pulled for 24 hours raises the degraded reason `cmdb_feed_unpulled` (never a DNS one), and a feed whose latest batches left records out for want of room raises `cmdb_feed_full`. Metrics: `wrendns_cmdb_feed_ring_bytes`, `wrendns_cmdb_feed_ring_capacity_bytes`, `wrendns_cmdb_feed_ring_entries`, `wrendns_cmdb_feed_dropped_total`, `wrendns_cmdb_feed_records`, `wrendns_cmdb_feed_port_records`, `wrendns_cmdb_feed_snapshot_bytes`, `wrendns_cmdb_feed_snapshot_capacity_bytes`, `wrendns_cmdb_feed_refused_total`, `wrendns_cmdb_feed_pulls_total` and `wrendns_cmdb_feed_last_pull_seconds`, on the producer only.

### Names devices announce (mDNS)
Phones, speakers, printers, and NAS boxes announce themselves on the local network (`Kitchen-HomePod.local`). WrenDNS can listen and use those names for devices you haven't named:
```toml
[clients]
mdns = true
```
- Listen only: WrenDNS never sends mDNS. It shares port 5353 with avahi or the system's responder.
- It has to hear the LAN: a native install, the Pi bundle, or a pod with host networking. In a bridge or pod network nothing arrives.
- Names you give devices win, then the routers' DHCP leases, then mDNS. Names are lowercase, as mDNS compares them. At most 4096 devices are remembered (until a restart).
- `GET /api/v1/dhcp/leases` lists them with `source = mdns` (no MAC), and **Clients → Discovered** shows every device found by a router or mDNS. Naming one from there (or from any address in the UI) suggests the name it gave.
- Changing it needs a restart.

### Naming devices in the UI
The Clients page's **Last hour** tab lists every address that asked in the last hour, busiest first, with every node's queries added up. It moves with the clock in 5-minute steps rather than starting again on the hour, so at 10:02 it still shows what asked at 9:30; it always covers the full hour (60 to 65 minutes back). Its counts are exact. A node that doesn't answer (one still on an older version during an upgrade) is named above the list, as its clients aren't in it. (The API: `GET /api/v1/stats/top?kind=clients&hour=rolling`, optionally with `group`.)

Click a device's address anywhere (the dashboard's top clients, the query log, the live view, Clients) and choose **Name this device…** or **Add to group…**. The name shows everywhere at once, including on past queries: names are looked up when data is read, never written into the query log, so renaming relabels history and forgetting a device brings the address back.

Devices named this way are stored in `state.db` (next to users and the audit log) and merged with `[[client]]` entries from the config files. The files win: a device defined in a file is read-only in the UI, and the UI can't reuse its name. If a stored device stops being valid (say its group was removed from the file), WrenDNS logs why and runs with the file config alone until it's fixed. Operators and admins can name devices; viewers see the names.

The same through the API, for scripts and agents:
```sh
curl -X PUT 'https://dns.example.com/api/v1/clients/Living%20room%20TV?dryRun=true' \
  -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
  -d '{"match": ["192.168.1.42"], "groups": ["default"]}'   # what would change; nothing is saved
```
Without `dryRun` the change is saved, applied, and audited. `GET /api/v1/clients` returns the config version as `ETag`; send it back as `If-Match` to refuse the write if someone changed the config meanwhile (412). An `Idempotency-Key` header makes retries safe: the same key replays the first answer for 24 hours. To rename, send the new `name` in the body; `DELETE /api/v1/clients/{name}` forgets a device.

**When a name changed, and who changed it.** Each device on the **Devices** tab says when its name last changed and what changed it; `GET /api/v1/clients` gives the same as `nameChangedAt` (Unix seconds) and `nameOrigin`: `admin_session` (an administrator's session in the UI), `operator` (another signed-in user), `agent` (an agent token, through the API or an MCP `apply_plan`), `api_token`, `basic` (Basic credentials), `import` (the Pi-hole import), `restore` (a backup restore: every name is marked at the next start), `config_file` (a `[[client]]` entry read from the files at start or reload), or `unknown` (a name set before this was recorded, or by the node's own repair of stored names). The record is kept per name: editing a device's groups, addresses, kind or location leaves it as it was, and a rename starts a new one. It lives in `state.db` on the node that takes the writes (outside the configuration version and configuration exports) and is carried to replicas in the cluster's node-managed blob so every node answers with the same origin and time. An older member skips the entry, and a replica following an older primary answers `unknown`.

#### Device IDs
Every configured device has a device ID, such as `dev_6f1c2a9e0b7d4c3f8a5e1d2c3b4a5f60`: `dev_` (or `ci_`) and 32 lowercase hexadecimal characters. The node gives it once and never gives it again, and the device keeps it when it is renamed, gets another MAC address, or moves to another group, so a script or tool that has to find the same device again should keep the ID, not the name. It means nothing by itself: never read anything into it, its prefix included.

- **Devices named in the UI or through the API** get their ID when they are made, stored with them. Renaming one keeps it, and the rename form says so.
- **Devices in a config file** can carry it themselves: `id = "dev_…"` in their `[[client]]` entry. One without `id` gets an ID that the node keeps for the entry's *name*, so renaming it in the file makes a new device with a new ID. The **Devices** tab says so beside each such device and offers the line to add to its entry, with a copy button: add it before renaming (or in the same edit), and the device keeps its ID. From then on the ID is the entry's own, and the copy the node kept for the name is marked as such: a later entry under the old name, once the renamed entry carries the ID, is a new device with an ID of its own, and removing the `id` line again (reverting the file, say) gives the entry its old ID back. For such an entry the name *is* the device's identity: remove it and add an entry of the same name later, for other hardware too, and it gets the same ID back; give the new hardware another name, or its own `id`, to make it a new device. An `id` that doesn't have the form above, or that another device already has, is a configuration error naming the field (`client[2].id`). If you paste a device's `id` line into the wrong entry, the device it belonged to is left without an ID and the log names it until you remove the line; it then gets its ID back.
- **A file entry with the same name as a device made in the UI** wins (the files win), even when the two are identical. The device keeps the ID it had in the UI, now kept by the node for the file's entry; the stored device is left as it was and comes back, with its ID, if the file's entry is removed.
- **The upgrade that adds IDs** gives every configured device one. A device whose MAC address belongs to a device in the CMDB (`cmdb.db`, when the CMDB was on) takes that device's id (`ci_…`) as it is, so both keep using one value; every other device gets a new `dev_` ID. This happens once: a device added later gets a new `dev_` ID, and removing `cmdb.db` changes no ID.
- **Who gives them:** the running server only, as soon as it holds its data directory and before it serves anything (on a node's very first start it makes its state database for them). A command such as `wrendns audit list` or `wrendns auth setup-token` reads the IDs and writes none, so it never races the server; when two of the server's own builds overlap, the first to store an ID wins and the other keeps it.
- **In a cluster** the primary gives the IDs and every member gets them with the configuration. While a member still runs an older version that does not know them, the primary sends the configuration without them (that member would refuse it otherwise) and health names that member; the other members still get every ID, a file entry's own `id` included, through the node-managed entries.

The **Devices** tab shows each device's ID with a **Copy** button. Through the API, `id` is on each device of `GET /api/v1/clients`, and every `/api/v1/clients/{id}` path takes the ID as well as the name: `GET /api/v1/clients/dev_6f1c…` (or `GET /api/v1/clients/Living%20room%20TV`) gives the one device, and `PUT`, `DELETE`, `/policy`, `/identity` and `/rhythm` take either. A write addressed by ID goes to the device that holds the ID when the node applies it, even if a device was renamed in the meantime (404 if none holds it then, with or without a `name` in the body: the node gives IDs, a caller never chooses one, so a write by the ID of a deleted device makes nothing); a node that does not know the ID yet (a replica a few seconds behind its primary) passes it on as an ID. A dry run of a new device shows no `id`: the device gets it when it is saved. A name that looks like an ID is read as an ID, so the API, the group editor and the Pi-hole import refuse such a name for a new device, and the configuration check warns about one in a file. `idFromNodeMap: true` marks a file's device whose ID is the node's (no `id` in its entry). In support packages the ID is replaced by a pseudonym, like names.

#### Device owner
A configured device can name the person it belongs to: the **Owner** field of the **Name this device…** form, or `owner = "Alex Example"` in its `[[client]]` entry (at most 128 bytes; a blank one, or one holding hidden or text-direction characters such as zero-width spaces, soft hyphens or bidirectional controls, is a configuration error naming the field). It is shown with the device on the **Devices** tab and in `GET /api/v1/clients` as `owner`, and nothing else reads it: it never names the device in DNS, matches a client, chooses a group or changes a policy. At privacy level 1 and above (`[telemetry.qlog] privacy_level`) the web UI and the API show it as a hashed label, as they show names, with `ownerHidden: true`; the form then leaves it as it is unless you type a new one. Through the API, a `PUT /api/v1/clients/{id}` without `owner` keeps the owner the device has, and `"owner": ""` removes it; at privacy level 1 and above, sending back the hashed label the API showed (a script that reads a device and writes it back whole) keeps it too. Each field is hashed apart: an owner and a hint's name with the same text show different labels. In support packages the owner is replaced by a pseudonym. In a cluster, while a member still runs a version that does not know the field, the primary sends the configuration without owners (that member would refuse it otherwise; a replica promoted meanwhile keeps the stored ones) and refuses to set a new one, naming the member (409 `upgrade_required`).

#### Running the CMDB companion
The companion (`wrendns-cmdb`, ADR-1118) is published with each release beside the node, as the binaries `wrendns-cmdb-<arch>-linux` under the same signed `SHA256SUMS`; `install.sh --with-cmdb` installs them. Its container image is not public. For Docker Compose or Kubernetes, build it yourself: in a checkout of the release's tag, run `docker build --target companion -t ghcr.io/wrendns/wrendns-cmdb:latest .` (Compose then finds it on that host), or give it a name in a registry of yours and set `cmdb.image.repository` in the Helm chart. It answers on port 8090 (`WRENDNS_CMDB_LISTEN`): the image listens on every address in its container, a native install on `127.0.0.1:8090`. Its API answers nothing without a sign-in through WrenDNS, and that sign-in works only over HTTPS: give the companion its own certificate (below, "The CMDB companion's own HTTPS"), or put a TLS proxy in front of it and declare it. The `https://` address is the one you register in WrenDNS. `wrendns-cmdb health` checks it (the image's healthcheck), and its own pages (a sign-in page, **Status** and **Settings**) are at its address.

A first start needs nothing but a data directory: unpaired it runs, its pull off, and says why (its log and its **Status** page). Then pair it:
1. In WrenDNS, register the CMDB in **Settings → Companions**; save the pairing bundle WrenDNS shows, and run `wrendns-cmdb pair --bundle <file>` beside the companion (below).
2. Restart the companion. Nothing else is needed: the pull and the first import of the node's CMDB use the companion's own token from the pairing bundle (the CMDB's registration grants it `cmdb:observe` and `ops:cmdb_export`), and the companion keeps it current when the node rotates it. Do not make an API token for it: a token made under **Settings → API tokens** for a companion does not hold those scopes, and the node refuses it (403). A paired companion needs no node URL: leave `WRENDNS_CMDB_NODE_URL` unset (the shipped compose file, `install.sh` and the Helm chart leave it unset) and it pulls from the addresses in the pairing bundle. Set it only for an unpaired companion, or to one of the paired node's addresses; the companion sends its paired token to no other host. Its **Status** page shows the pull, the credential it uses (`paired`, `token_file` or `none`; never the token) and the import; **Settings** shows what it runs with, each value with the variable that sets it, and offers **Pull without importing the node's CMDB**.

Which credential the pull uses (an empty `WRENDNS_CMDB_NODE_URL` counts as unset):
- **Paired, with no node URL or with one of the pairing's addresses**: the companion's own paired token. The token file is not read for the pull.
- **Paired, with another node URL**: only the token file's token, sent to that URL (never the paired token). Without a usable token file the pull is off, the node's **Settings → Companions** card shows `pull_off_node_url_not_paired`, and the companion's **Status** and **Settings** pages say why, with the token file's problem. Unset the node URL (or set it to one of the pairing's addresses) to pull with the paired token.
- **Not paired** (a test setup): the token file's token, sent to the node URL; with no node URL there is no pull. With a node URL and no usable token file the pull is off and the card shows `node_token_missing_pull_off`.

The token file (`WRENDNS_CMDB_NODE_TOKEN_FILE`, or `WRENDNS_CMDB_NODE_TOKEN`) holds an agent token with the scope `cmdb:observe` (and `ops:cmdb_export` for the first import), read-only for the companion's user and outside its data directory (mode 0400).

- **Docker Compose**: `deploy/compose/compose.yaml` has the service under the profile `cmdb`, on the host network. `WRENDNS_CMDB_NODE_URL` has no default: a paired companion pulls from the pairing's addresses; set it in `.env` only for an unpaired companion. First run: `mkdir -p cmdb cmdb-secrets && sudo chown 65532:65532 cmdb` (Docker would create `./cmdb` owned by root, and the companion runs as 65532), then `docker compose --profile cmdb up -d`. Pair with `docker compose exec wrendns-cmdb wrendns-cmdb pair --bundle /var/lib/wrendns-cmdb/bundle.json` (save the bundle as `cmdb/bundle.json`, owned by 65532), then `docker compose --profile cmdb restart wrendns-cmdb`. Only an unpaired companion needs a token in `cmdb-secrets/node-token` (`sudo chown 65532:65532` and `sudo chmod 0400` it), mounted read-only at `/run/secrets/wrendns-cmdb/`.
- **Kubernetes**: `--set cmdb.enabled=true` adds a Deployment, a Service (port 8090) and a volume beside the node; paired, it pulls from the pairing's addresses and no node URL is set. For an unpaired companion, name a Secret holding the token with `cmdb.nodeToken.existingSecret` (key `cmdb.nodeToken.key`, default `token`; mounted read-only with mode 0400): it then pulls from `cmdb.nodeUrl`, or the release's API Service when that is empty. Pair with `kubectl exec deploy/<release>-wrendns-cmdb -- wrendns-cmdb pair --bundle /var/lib/wrendns-cmdb/bundle.json` after copying the bundle there (`kubectl cp`).
- **Native (systemd)**: `sudo sh install.sh --with-cmdb` installs the companion from the same signed release, the system user `wrendns-cmdb`, its settings in `/etc/wrendns-cmdb/wrendns-cmdb.env` (never overwritten; `WRENDNS_CMDB_NODE_URL` is left commented out there, for unpaired use only) and `wrendns-cmdb.service`, and starts it after the node. Pair with `sudo -u wrendns-cmdb env WRENDNS_CMDB_DATA_DIR=/var/lib/wrendns-cmdb wrendns-cmdb pair --bundle <file>`; the token file is `/etc/wrendns-cmdb/node-token` (`sudo chown wrendns-cmdb: ` and `sudo chmod 0400`), then `sudo systemctl restart wrendns-cmdb`. A later `install.sh` upgrades it with the node; `--uninstall` removes it (`--purge` also its settings, data and user).

#### The CMDB companion's own HTTPS
Companions run on their own HTTPS origin (contract v1): the node's shell frames the companion's own `https://` name, and the companion's contract endpoints under `/.well-known/wrendns-companion/v1/` (the sign-in's `pre-session`, `handoff`, `session` and `end`, the `embed` page and `frame-origins`) answer **404 over plain HTTP**; only `health` (and `manifest` and `revoke` once they exist), which the node probes, answer there too. Its session cookie is a `__Host-` cookie (`Secure`), which browsers keep only for HTTPS. So a companion people sign in to needs HTTPS, in one of two ways:

- **Its own certificate (recommended).** `--tls-cert <file>` and `--tls-key <file>` (`WRENDNS_CMDB_TLS_CERT`, `WRENDNS_CMDB_TLS_KEY`): the certificate chain (PEM, leaf first) and its private key (PEM: PKCS#8, PKCS#1 or SEC1). Name both or neither; one alone stops the start with an error. With them the listener serves **HTTPS only** (TLS 1.2 and 1.3; HTTP/2 and HTTP/1.1), every answer carries `Strict-Transport-Security: max-age=31536000` (one year, this host only, no `includeSubDomains`), and the sign-in is on. HSTS holds for the host name on **every port**: a browser that has seen it sends `http://<name>:<any port>` to `https://` instead. So the companion's name must not also serve plain HTTP elsewhere (another port, another program on the same name); give anything that stays on plain HTTP a name of its own. The listener holds at most 1,024 connections at once (one more is closed at once), pings HTTP/2 clients every 20 s (20 s for the answer), and closes a connection after 60 s with no request in progress (HTTP/1.1 keep-alive included). The companion checks both files every 30 seconds by their content, so a renewal is served to new connections within 30 s without a restart and without dropping open ones (a renewal that keeps the same modification time is seen too). A new pair that does not load (a cut file, a key of another certificate) is refused with a warning in the log and the previous pair stays in use. The **Status** API (`GET /api/v1/status`, `https`), the **Settings** page and the node's health probe show the certificate's end date; under 14 days the health probe answers `degraded` with `tls_certificate_expires_soon` (`tls_certificate_expired` after it), and the log warns once a day. The health probe lists every reason that holds in `reasons`, most severe first (an ended certificate, no sign-in, the node refusing the import, a paired companion's node URL that is not a pairing address, no node token, a failing import, a certificate ending soon); `reason` is the first of them, so an ending certificate is never hidden behind another reason.
- **A TLS proxy in front.** Keep plain HTTP and set `--behind-tls-proxy` (`WRENDNS_CMDB_BEHIND_TLS_PROXY=1`) with `--trusted-proxies <list>` (`WRENDNS_CMDB_TRUSTED_PROXIES`, addresses or networks separated by commas, such as `127.0.0.1` or `192.0.2.10`: list only the proxies' own addresses, because every listed address is skipped as a proxy, so a client inside a listed network is never counted as itself). A request to a contract endpoint then counts as HTTPS only when it comes from a listed address and carries exactly one `X-Forwarded-Proto: https`; anything else gets the 404. The sign-in's limits (60 sign-in starts a minute per client address, and the caps on starts waiting) count the client the proxy reports: from a listed address, the right-most `X-Forwarded-For` entry that is not itself a listed proxy; without the header, or with one it cannot read, the proxy's own address (so every client behind it shares one limit: have the proxy send `X-Forwarded-For`, appending the address it saw to the header or replacing the header, never passing a client's own header on unchanged, since the right-most entry is the one trusted). An `X-Forwarded-For` from an address that is not listed is never read. The setting needs the list, the list needs the setting, and neither goes with `--tls-cert`. The proxy sends HSTS itself, and the same rule holds: no plain HTTP on the companion's name, on any port.

Without either, the companion serves plain HTTP (development, or a proxy you have not declared): its pages, its API with a WrenDNS token, and the node's health probe work, but nobody can sign in through WrenDNS. The log says so at start, the status shows `https.signin: false` with `signin_off_reason: no_https`, the sign-in page says the CMDB needs HTTPS, and once the companion is paired the node's Companions card shows it `degraded` with `signin_off_no_https`.

`wrendns-cmdb health` (the image's healthcheck) follows the setting: with `WRENDNS_CMDB_TLS_CERT` it asks `https://127.0.0.1:<port>/healthz` and accepts only the certificate in that file (verification is pinned, not turned off). Right after a renewal, until the companion has re-read the files, one check can fail; the healthcheck's retries cover it.

- **Docker Compose**: put `fullchain.pem` and `privkey.pem` in `./cmdb-tls` (owned by 65532, the key mode 0400); it is mounted read-only at `/run/secrets/wrendns-cmdb-tls/`, like the node token. In `.env`: `WRENDNS_CMDB_LISTEN=0.0.0.0:8490`, `WRENDNS_CMDB_TLS_CERT=/run/secrets/wrendns-cmdb-tls/fullchain.pem`, `WRENDNS_CMDB_TLS_KEY=/run/secrets/wrendns-cmdb-tls/privkey.pem`.
- **Kubernetes**: `--set cmdb.tls.existingSecret=<name>` with a Secret of type `kubernetes.io/tls` (`tls.crt`, `tls.key`; cert-manager writes one and renews it in place). It is mounted read-only, the probes ask `https://`, and the Service port is named `https`. Behind an Ingress that ends TLS instead: `cmdb.behindTlsProxy.enabled=true` and `cmdb.behindTlsProxy.trustedProxies` (the Ingress controller's pod network).
- **Native (systemd)**: `/etc/wrendns-cmdb/wrendns-cmdb.env` has the entries, commented out: `WRENDNS_CMDB_TLS_CERT`, `WRENDNS_CMDB_TLS_KEY` (files the `wrendns-cmdb` group can read: the key `root:wrendns-cmdb`, mode 0440), or `WRENDNS_CMDB_BEHIND_TLS_PROXY` and `WRENDNS_CMDB_TRUSTED_PROXIES`. `install.sh` passes the certificate to its own health check.

**Example: the companion beside another web server, on port 8490.** A Docker host already runs a web server that owns ports 80 and 443. The companion gets its own name, `cmdb.example.net`, and listens on `https://cmdb.example.net:8490`, so nothing changes for the other server. Its certificate comes from an ACME CA through the DNS-01 challenge (no port 80 needed), renewed by a systemd timer on the host; here with [lego](https://go-acme.github.io/lego/) and a DNS provider it supports (set the provider's credentials in the service's environment).

```sh
# /usr/local/bin/cmdb-cert-renew: obtain or renew, then hand the files to the companion.
set -eu
lego_args="--accept-tos --email admin@example.net --dns <provider> --domains cmdb.example.net --path /var/lib/lego"
if [ -f /var/lib/lego/certificates/cmdb.example.net.crt ]; then
  lego $lego_args renew --days 30   # renews only within 30 days of the end
else
  lego $lego_args run
fi
install -m 0444 -o 65532 -g 65532 /var/lib/lego/certificates/cmdb.example.net.crt /srv/wrendns/cmdb-tls/fullchain.pem
install -m 0400 -o 65532 -g 65532 /var/lib/lego/certificates/cmdb.example.net.key /srv/wrendns/cmdb-tls/privkey.pem
```

```ini
# /etc/systemd/system/cmdb-cert-renew.service
[Service]
Type=oneshot
EnvironmentFile=/etc/cmdb-cert-renew.env
ExecStart=/bin/sh /usr/local/bin/cmdb-cert-renew

# /etc/systemd/system/cmdb-cert-renew.timer
[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
```

Enable it with `systemctl enable --now cmdb-cert-renew.timer`, run the service once to get the first certificate, then start the companion from `/srv/wrendns` with `.env` holding `WRENDNS_CMDB_LISTEN=0.0.0.0:8490` and the two paths above (`docker compose --profile cmdb up -d`). Create the DNS record `cmdb.example.net` for the host, register `https://cmdb.example.net:8490` in WrenDNS (**Settings → Companions**), and allow port 8490 in the host's firewall. Each renewal lands in `cmdb-tls/` and the companion serves it within 30 seconds; no restart, no hook into the companion.

#### The CMDB companion's sign-in, import and backup
The CMDB companion (`wrendns-cmdb`) is its own program; these commands run beside it, on its data directory (`--data-dir`, default `/var/lib/wrendns-cmdb`).

- **Sign-in through WrenDNS.** After you register the companion in **Settings → Companions**, WrenDNS shows its pairing bundle once. Save it to a file and run `wrendns-cmdb pair --bundle <file>`; the companion keeps its own owner-only copy (`signin.json`), so delete the file. People then sign in to the companion through WrenDNS: the node signs a one-time ticket, and the companion opens its own session for at most 8 hours, never past your WrenDNS session. Signing out of WrenDNS, or a change of your role there, ends it within a minute or two. If the companion cannot reach any WrenDNS node for 15 minutes, it ends the sessions that node made and refuses new sign-ins until it can check sign-outs again. Programs use a WrenDNS token limited to the companion (scope `companion:cmdb:viewer`, `operator` or `admin`); a full WrenDNS token is refused. If your cluster links to WrenDNS Cloud or unlinks, the companion refuses sign-ins until an admin accepts the change with `wrendns-cmdb accept-tenant --iss <issuer> --tenant <id>` (or `--none`).
- **Bringing over the node's CMDB.** On its first start against a node that offers the CMDB export, the companion imports it before anything else: the node's configuration item IDs stay the same, your manual links and unlinks are kept as decisions, and merged IDs keep pointing at the item they were merged into, for good. Until that import has succeeded, the companion does not pull the node's records, so it never makes new IDs for devices the node's CMDB already names: when the import fails (the node is down, or sends an export the companion can't read), the log says `the node's CMDB could not be imported` with the reason, and the companion tries again after 30 seconds, then twice as long each time, at most an hour apart. When the node refuses the companion's credential (401 or 403: an unpaired companion's token file lacks the scope `ops:cmdb_export`; a paired companion's own token has it), the log says `the node refused the import of its CMDB` at every try, the companion's status (`GET /api/v1/status`, `node_import.waiting`) shows the error, and the node's **Settings → Companions** card shows the companion degraded with the reason `node_import_refused_grant_ops_cmdb_export` (`node_import_failing_pull_waits` for other failures). Pair the companion (or grant the scope to an unpaired companion's token) and the next try imports. If you would rather not import the node's CMDB, run `wrendns-cmdb skip-node-import` on the companion's data directory (a running companion starts pulling within 5 seconds), or start it with `--skip-node-import` (`WRENDNS_CMDB_SKIP_NODE_IMPORT=1`); the choice is recorded and kept. Pulling without the import may give devices the node's CMDB already names new IDs; `wrendns-cmdb import-node` can still import it later, and `wrendns-cmdb skip-node-import --undo` forgets the choice. The pull starts as soon as the import succeeds (the log says `imported the node's CMDB`), or when the node answers that it has no CMDB (404, or an empty export). `wrendns-cmdb import-node` runs it again (it changes nothing the second time); `--file <export>` reads a saved export. An export in a format the companion does not know is refused and nothing is imported; upgrade the companion or the node so both use the same format.
- **Backup.** `wrendns-cmdb backup --output <file>` writes your decisions, links and aliases; add `--with-observations` for the stored observations too. A backup is always encrypted with a passphrase of at least 12 characters, which the command asks for (or reads from `--passphrase-file <file>`, `--passphrase-stdin` or `WRENDNS_CMDB_BACKUP_PASSPHRASE`; never on the command line). `wrendns-cmdb restore --file <file>` puts it back into an empty data directory (`--force` replaces what is there). After a restore the companion takes a fresh snapshot from the node at its next pull, with or without observations in the backup (`--snapshot` takes it at once); with observations, the restored records join the snapshot under their IDs, and none is marked gone until two snapshots after the restore have missed it. A wrong passphrase or a changed file is refused and nothing is written. The node's own backup no longer carries CMDB data.

#### The CMDB companion's pages and matching
Once signed in, the companion opens on **CIs** (`#/cis`) with links to **Review**, **Quarantine**, **Conflicts**, **Changes**, **Sources**, **Status**, and **Settings**:

- **CIs (`#/cis`).** Server-side search, filters (category, class, location, source, state, and badges for conflict, fallback, open MACD, unexpected change, protected, quarantine, review, randomised MAC, and confirmed), sorting, and cursor paging. Searching by an IP address lists matching source records in a separate panel below rather than treating the address as an identity key.
- **CI detail (`#/ci/<uid>`).** Header with permanent aliases (and revert), registry device link (**Open in WrenDNS** when embedded), **Effective DNS policy** (for CIs joined to a canonical WrenDNS registry device ID `^(ci|dev)_[0-9a-f]{32}$`, proxied live from the node's `GET /api/v1/clients/{id}/policy` via `cmdb:observe`; omitted on unjoined CIs and after the registry record is unlinked), **Merged attributes & definitive sources** (deciding source, resolution step 1–5, fallback badge with last value and age, stale hold, `Unexpected change` badge with human-only **Clear flag** button, manual values capped at 32 per CI, source pins, and admin-only `protected` flags), **Per-CI override list** (pins plus overrides capped at 64 per CI), **MACD changes** and **Value history** cards, side-by-side source columns with differing fields highlighted, on-demand raw JSON, observation timeline, and operator actions: confirm name/class (optionally writing a display-only hint back to WrenDNS via `PUT /api/v1/clients/{id}/cmdb-hint`), link, unlink, merge, and split with dry-run previews and `Idempotency-Key` retries. Desktop app reports (`wren_app`) stay redacted for Viewers, excluded from precedence and conflicts, and their raw JSON is restricted to Operator and Admin.
- **Review queue (`#/review`).** Holds ambiguous matches (`fqdn_match`, `name_addr_flag`, `mac_review_band`, `mac_multi_location`, `class_incompatible`, `stack_churn`, `two_registry_devices`, `non_auth_contradiction`, `wren_app_claim`, `keyless`, and grouped `address_group` items for keyless address-only records). Automated agents can preview resolutions with `dry_run: true`, while applying changes requires a signed-in human operator or admin. Items expire after 30 days; past `review_cap` (default 2,000), dropped items are counted and the companion's health endpoint reports `review_queue_full`.
- **Quarantine (`#/quarantine`).** Holds matched records whose identity serial, manufacturer, or model (on `network`, `server`, or `hypervisor_host` CIs) disagrees with the item instead of overwriting it. Operators can accept the replacement, split the record into a new CI, or reject it from that CI. Capped at 1,000 open conflicts with overflow counted on **Status**.
- **Conflicts (`#/conflicts`).** Lists single-valued attributes where fresh, non-`wren_app` sources disagree after normalisation (`set` attributes such as `addresses`, `member_of`, and `tags` never conflict), alongside `source_silent` findings for polled source instances silent for over 24 hours. Operators can **Accept** (pin a differing source; human-only apply), **Keep** (mute with optional expiry in hours; capped at 1,024 rows), **Unmute**, or **Raise a MACD** (linking directly to **Changes**). The list shows 100 rows at a time; **Load more** adds the next ones. When a definitive source goes silent, `silent = "next"` falls back to the next fresh source with a badge (holding the last value marked stale if none is fresh), while `silent = "hold"` keeps the last value marked stale for `hold_days` (default 7).
- **Changes (`#/changes`).** Lists **Pending agent plans** (10-minute plan-only proposals created via `POST /api/v1/plans` or MCP `plan_cmdb_*`, with a preview that names each CI and record and the values it replaces, and human-only **Apply** / **Discard**; agent tokens receive `403 agent_not_allowed` on apply. If the CMDB changed after the plan was made, **Apply** answers `409`: discard the plan and ask for a new one. An agent token may have 10 pending plans and make 20 an hour; past that it gets `429` with `Retry-After`) above the MACD lifecycle inbox (`move`, `add`, `change`, `delete`) for both detected and planned records. After an empty start, detection pauses during the learning period (default 24 h) so the baseline settles cleanly, requires 2 matching batches across `detect_settle_secs`, and marks open detected changes that revert to the acknowledged baseline as **Withdrawn**. Operators can submit planned changes, bulk-approve detected `add` records after a dry-run count preview, and **Approve**, **Reject** (advancing the baseline and setting an `Unexpected change` flag on detected records), or **Mark done** (planned records). Agent tokens may submit planned requests only via `POST /api/v1/macd` or `request_cmdb_macd` (requiring a reason and capped at 50 open and 10 per rolling hour, returning `429` with `Retry-After`) and can never approve, reject, close, clear flags, or raise MACDs from conflict rows. Past 200 open detected records, additional detections count toward `macd_detected_overflow`.
- **Sources (`#/sources`).** Shows pull status, observed sources (with `Silent` badges after 24 h) with Admin toggles for authority and identity-bearing serials (`wren_app` stays locked non-authoritative), the **Location crosswalk** editor mapping raw source site IDs to canonical location slugs, and manual JSONL/CSV import.
- **Status (`#/status`).** Shows CI, review, quarantine, conflict, MACD, and pending agent plan counts (with learning/overflow badges), an **API & MCP** card linking to `/api/v1/openapi.json` (OpenAPI 3.1) and documenting `POST /mcp` (Streamable HTTP MCP with 15 tools authenticated via `companion:cmdb:<role>` bearer tokens; device-supplied strings marked as untrusted data per `DSC-015`), and **Alerts to WrenDNS** delivery state for `unconfirmed_change` and `review_queue_full` notices sent via `POST /api/v1/alerts/companion` (scrubbing URLs/emails, handling `421` primary redirects and `pull.epoch` re-fires, and surfacing privacy-level suppression). When the WrenDNS node is unreachable, existing signed-in pages continue reading from SQLite and display a warning banner explaining that new sign-ins, agent token checks, and live DNS policy reads wait until a node answers.
- **Settings (`#/settings`).** Keeps the node-import skip action first, shows pull credential and HTTPS status, and lets Admins tune matching thresholds (`link_strength` 0.3–0.9, `review_strength` 0.05 to `< link_strength`, `review_cap` 200–20,000, and `window_minutes` 15–1,440), **MACD & history settings** (`PUT /api/v1/macd/settings`: `disappear_after_days` 1–365, `detect_settle_secs` 0–86,400, `unconfirmed_alert_hours` 1–720, `plan_expiry_days` 1–365, `history_days` 1–3,650, `macd_retention_days` 1–3,650, and `require_second_approver`), and **Definitive source precedence** rules (cap 256; scoped rules for `group:<id>`, `network:<id>`, or `location:<slug>`, `silent = "next" | "hold"`, and `hold_days` 1–365). Built-in defaults match ADR-910 (`device.name` and `interface.addresses`).

#### The CMDB hint
The CMDB companion (`wrendns-cmdb`, when one is installed) may write back one thing per configured device: a *hint* with its configuration item's `uid`, the name it confirmed and, optionally, the class it confirmed. The **Devices** tab shows it beside the configured name, marked **from the CMDB**, with **Use this name**: a button that renames the device to the hint's name through the usual device write, so it is your change, audited as any rename (for a device in a config file, change the name there). The button reads the device again first and sends that read's version, so a change made since the page loaded (its groups, matchers, kind or location) is kept; if the device changed between that read and the write, nothing is renamed and the page says so. The configured name always comes first: the order of names is the configured name, then the hint, then the name the inventory found, and since every configured device has a name the hint is only ever shown beside it. A hint never names a device in DNS, matches a client, chooses a group or changes a policy. A hint more than 7 days old is shown marked **stale**; it is never removed because of its age, only when the device itself is removed. At privacy level 1 and above its name is a hashed label and cannot be copied.

The companion writes it with `PUT /api/v1/clients/{id}/cmdb-hint` and a body of `uid` (`ci_` and 32 lowercase hexadecimal characters), `name` (at most 64 bytes once control and hidden characters are taken out) and optionally `class` (`computer`, `phone`, `tablet`, `tv`, `iot`, `camera`, `printer`, `server`, `hypervisor_host`, `virtual_machine`, `workload`, `network` or `unknown`). `{id}` must be a device ID the node holds (404 otherwise; a name is not taken). It needs the operator role, or an agent token with the `cmdb:writeback` scope, which no default or `config:write:*` grant includes and which a token restricted to a group cannot use. Each write replaces the device's hint, is audited as `client.cmdb_hint`, and reaches every node with the next configuration version (a replica passes it to the primary, which checks the write again: the caller's role or scope, the ID and the body). The same hint confirmed again within a day is not stored again (no new configuration version); after a day it is, so a hint the companion keeps confirming never turns stale. Like a device write, it is refused on a cluster whose configuration comes from Git or that is pinned to a version.

#### Device last seen
At privacy level 0, WrenDNS records when each configured device (and each of its matchers or keys) last sent a DNS query, off the query hot path. In a cluster, the primary merges every reachable member's local observations every 5 minutes and flushes them to `state.db` (`meta` key `device_last_seen`) at most every 15 minutes and on clean shutdown, without bumping the configuration version. The **Devices** tab shows `Last seen …` (`lastSeenAt` in `GET /api/v1/clients`) and the `device_quiet` alert rule (`quiet_after_hours`, default 24, 1 to 720) alerts once when a previously seen device stays quiet past its threshold and resolves when seen again; no CMDB companion is required. At privacy level 1 and above (ADR-102), recording stops, stored timestamps are cleared, `lastSeenAt` is omitted, and `device_quiet` stays off.

### What is this device?
WrenDNS guesses what each address is, so a new one isn't just a number. It uses what it already sees:
- the maker of the device's network card: its MAC address's vendor in the IEEE registry (from the neighbor table or your router);
- the name the device announces (to WrenDNS's DHCPv4 server, to your router's DHCP, or over mDNS);
- the domains it talks to (a Roku asks `roku.com`, a Sonos speaker `sonos.com`).

These are scored against a catalog of common home devices that ships with WrenDNS (phones, TVs and streamers, speakers, cameras, plugs, consoles, printers, NAS boxes, network gear, and more). The Clients page then says, under the device: "Looks like a **Roku player** (likely) · Roku". **Likely** and **possibly** say how sure it is; when nothing fits, only the maker is shown. **Why?** lists the evidence: the domains that matched, the vendor and MAC prefix, the name, and a close second guess if there is one.

- **Naming:** "Name this device…" fills in the guess ("Roku player") when the device hasn't told your router a name, so you only add "living room". A guess never becomes a name by itself.
- **Groups:** give a group the kinds of device that belong in it under **Groups → Manage groups → Device classes** (or in the config file), and devices of that kind that aren't in it yet get it suggested ("iot suggested"); "Add to group…" pre-selects it. Nothing moves on its own.
  ```toml
  [[group]]
  name = "iot"
  device_classes = ["camera", "doorbell", "plug", "bulb", "hub", "thermostat", "vacuum"]
  ```
  A kind belongs to one group at most (saving a duplicate is refused with HTTP 422 naming the field), and `unknown` cannot be claimed.
- **Settings:** admins can turn identification on or off and change the per-node cap (`enabled` and `max_clients`, 1 to 65,536, default 1,024) under **Clients → Device identification** (or `PUT /api/v1/identify-settings/default` and `DELETE /api/v1/identify-settings/default`). Operators see the card read-only, and agents cannot change it. Changes apply on every node on reload without a restart; fields set in the config file always win.
- **Wrong guess?** Name the device and set **What it is** (`[[client]] kind = "camera"`, or `"unknown"` to stop guessing). That always wins and shows as set rather than guessed.
- **More devices:** `[identify] signatures_file = "/etc/wrendns/devices.toml"` stays file-only (shown read-only under **Clients → Device identification**) and adds signatures in the catalog's own shape (`presets/devices.toml` in the source): an `id` the catalog uses replaces that signature, and `enabled = false` on it removes it.
  ```toml
  [[device]]
  id = "our-bike"
  name = "Exercise bike"
  class = "appliance"
  vendors = ["Acme Fitness"]          # words in the MAC vendor
  hostname_patterns = ["BIKE-*"]      # globs on the names it announces
  domains = [{ name = "acmefit.example", weight = 1.0 }]
  ```

How it works: every 10 minutes, on a thread of its own at background priority, each node scores the devices it saw in the last day (`[identify] max_clients`, 1,024 by default), from what it already keeps in memory; for a device it doesn't hold, it reads the query log (a few devices per pass). The score is 60% domains, 25% maker, 15% name: **likely** from 0.6, **possibly** from 0.35. Results are kept in `<data_dir>/devices.json` across restarts. In a cluster each node identifies the devices it sees, and the most confident guess per device is shown. It never changes how a query is answered.

Limits: phones use private Wi-Fi addresses, so their maker is unknown and the domains and name decide. Behind a router or proxy that hides client addresses, many devices look like one. It's off at query-log privacy level 1 and above, where names are hashed, and with `[identify] enabled = false`.

Through the API: `identity` on each device of `GET /api/v1/clients`, `GET /api/v1/clients/identities` for every device seen, `GET /api/v1/clients/{address or name}/identity` with the evidence, and `PUT`/`DELETE /api/v1/identify-settings/default` (admin only, no agent scope) for `enabled` and `max_clients`. Agents: `identify_device`, and `identity` in `get_client_profile`. New-device alerts and anomaly findings say what the device looks like. Metrics: `wrendns_devices_by_class{class}`.

The MAC vendor table is built from the IEEE Registration Authority's public registry by `presets/build-oui.py`.

## Content categories and filter profiles
Instead of picking blocklists by name, you can pick **what to block**: adult content, gambling, malware, social networks, newly registered domains and so on. Each category is backed by an open list its maintainer publishes (HaGeZi, StevenBlack, Perflyst and a bundle we author for AI services), downloaded once by the node that owns lists (the primary), shared by everything that uses it, and removed when nothing does. The catalog ships in the binary; **Lists, Categories** shows it with each category's sources, size and licence. Nothing is selected until you choose.

A **filter profile** is a group (see Groups and devices above) that says which categories apply to which devices and networks:
```toml
[[group]]
name = "kids"
content = { level = "basic" }            # adult, malware, phishing and scam
safe_search = true

[[group]]
name = "default"
content = { ads = true }                 # Ad Block only (the tier is [filter] ads_tier)

[[group]]
name = "teens"
content = { level = "enhanced", categories = ["adult", "gambling", "social", "bypass"], tiers = { gambling = "light" } }
```
- `level`: `off`, `basic` (the preset above) or `enhanced` (exactly the `categories` you list). `ads = true` adds Ad Block. `tiers` picks a size for a category that has several (they are exclusive, or additive for threats). `safe_search_engines = ["google", "youtube"]` restricts only those engines.
- A device in two profiles gets the **union** of both (the Groups page says so). A category's list serves only the profiles that select it, never the default group unless that group selects it.
- In the web UI, **Groups, New profile** edits all of this with the shared picker for networks and devices. A device that appears only with a private Wi-Fi address shows a warning, because the address changes and the profile may stop following it; select it by network, by hostname or by a stable address instead.
- An allow rule, a quick rule or a group's own allow list beats a category block, and **Explain** names the category and the list that blocked. A category can be set to shadow (counts what it would block, blocks nothing) from the Lists page.
- **Limits of DNS blocking.** A category blocks names, not content: a site served from a name that is also used for something else (a CDN, a video host) is blocked or allowed with it. Encrypted DNS in a browser or app, a VPN and a hard-coded resolver skip this resolver; turn on the Networking, DoH, VPN and proxy bypass category and your gateway's DNS redirect to narrow that. Lists lag new sites by hours or days, and no category list is complete. Safe Search and YouTube restrictions are DNS rewrites and depend on the engine not changing its names.
- **Memory.** Every distinct name in every selected source costs about 12 bytes in the snapshot, and the compile needs several times the source text for a short while. `[filter] entry_budget` (default 1,000,000 names, **Settings, Filtering**) is the total you accept; a source above 500,000 names is **heavy** (refreshed once a day, and asks you to confirm); a selection that would use more than half of a small node's memory is refused with the numbers. The compile's sort memory is capped at a quarter of the node's memory limit. On a Pi 4 the Basic profile peaks at about 74 MiB and settles at about 31 MiB; every light category plus Ad Block settles at about 56 MiB, and newly registered domains (7 days, 2.4 million names) at about 65 MiB.
- **Aggregate lists (blocklist.packettale.com).** The last group of the Categories view offers five categories that have no other source here: Stalkerware, Typosquatting, Violence and gore, Remote-access tools and Push notifications, each marked "(packettale)". [blocklist.packettale.com](https://blocklist.packettale.com/) is an aggregator: it republishes other maintainers' lists, and every list keeps its upstream's terms, which differ (the five here are CC BY 4.0, the Unlicense and Dandelion Sprout's own licence, whose AdGuard part is to be treated as GPL-3.0; the site's source table shows the rest, some of them copyleft or non-commercial, and none of those is offered). They are off until you tick them; your node then downloads each one straight from the site, once a day (the publisher asks automated clients to poll no more than once every five minutes), and WrenDNS ships and redistributes nothing. Remote-access tools includes AnyDesk, and Typosquatting can block a real site now and then, so each says so on its row. **Sources and licences** in the Categories view lists the upstream and licence of every one.
- **API and agents.** `GET /api/v1/categories`, `GET` and `PUT /api/v1/groups/{name}/content`; the MCP tools `categories_list`, `get_group_content` and `plan_set_group_content`. An agent token can read and plan a content change, but only an operator can apply it, and an agent is refused a heavy selection.
- **Cluster.** Content replicates with the groups. Only the primary downloads and compiles; replicas receive the snapshot. A change to content waits until every member runs a version that understands it.
- **Upgrading a bundle.** The Compose and Docker Desktop bundles no longer define `hagezi-pro` as a list: the default group sets `content = { ads = true }`, which uses the same list through Ad Block. A list you manage through the API with the same URL is adopted by Ad Block (no second download). A list your config files define is left alone and shown as provided by that list.

## Quick rules
A quick rule allows or blocks a site, and everything under it, for one device, a group, or everyone. It can last for a while or until you remove it. Some uses:
- unblock a game's server on one phone for an evening;
- block a video site on the kids' tablets until tomorrow;
- allow something a list blocks by mistake while you report it.

**Making one:**
- In the **query log**, press **Why?** on a query and use **Make a quick rule**. The site, the device, and its group are filled in.
- From the **⋯** menu on a query log row: Allow or Block for this device, its group or everyone, for 1 hour, until midnight or always, in two clicks, with Undo for 10 seconds.
- On the **Quick rules** page (Filtering & DNS), which also lists what's in effect with a countdown, who made each rule, and Edit and Remove buttons.

**Changing one:** press **Edit** on the rule. The form opens filled in, with the same preview as for a new rule, and **Save changes** replaces the rule under the same ID, so it applies on the next query. The rule keeps who made it and when (the audit log records who changed it, with the rule before and after). The end time stays as it was (**Keep the current end**) unless you pick a new duration, which counts from now. There is no Edit for rules in a config file (change the file), or for a rule made through the API for several devices or groups (use `PUT /api/v1/rules/{id}`).

**How they decide:**
- Quick rules decide **before any list**, on the next query. The lists aren't recompiled.
- When several match, a rule for the **device** beats a rule for its **group**, which beats a rule for **everyone**.
- Within one of those, the more specific site wins (`docs.example.com` over `example.com`; for the same name an exact rule over a subdomains rule), then allow over block. A rule that names a site beats a regular-expression rule in the same scope; of two regular-expression rules, allow beats block.
- They also decide CNAME targets, so blocking `videos.example` catches a name that's a CNAME to it.
- A group whose blocking is paused gets no blocks from quick rules either.

**What a rule matches (`match`):**
- `subdomains` (the default, and what every rule before this option meant): the name and everything under it.
- `exact`: only that name, not its subdomains.
- `regex`: a regular expression, matched against the **whole name** as WrenDNS holds it (lower case, dotted, no final dot; an internationalized name is in its `xn--` form). It is read as bytes with ASCII classes (`\w` is `[0-9A-Za-z_]`), `.` matches every byte (a raw newline or a byte that is not UTF-8 too), and upper case in the pattern matches both cases (`(?-i)` turns that off), so `\S` keeps its meaning. Unicode is refused: `(?u)`, `\p{..}` and Unicode classes. It is at most 256 characters, with no backreferences or look-around, and it must become a table of states under a size limit, so that matching is one step a byte whatever the pattern: `.*a.{30}` (a long repetition after `.*`) is refused, with the reason, where `.*a.{8}` is fine. At most 200 quick rules, and 200 log-exclusion names, may be regular expressions. `^([a-z0-9-]+\.)*events\.data\.microsoft\.com$` blocks `mobile.events.data.microsoft.com` and `events.data.microsoft.com`, and not `events.data.microsoft.com.example`. Explain and the query log name the expression that matched.
- The quick rule form has a **Match** choice, and for a regular expression it shows, before you save, which of the last 1,000 logged names the pattern matches (`GET /api/v1/queries/match-preview?match=regex&pattern=...`, viewer role).
- The regular expressions of each scope (everyone, groups, devices) are one automaton, built once when the configuration loads and checked together; a query reaches only the automata of its own client's scopes. Measured per query, 200 expressions that match nothing cost about 0.1 µs more than 200 name rules (a query one of them blocks, about 0.15 µs more), and the worst the limits allow (50 expressions at the widest repetition, 247-byte names, a client they apply to) costs 0.8 µs.
- **In a cluster**, `exact` and `regex` rules (and `names` in the log exclusions) wait until every member runs a build that knows them: the API answers 409 `upgrade_required` naming the member, and a config-file reload that adds one is held the same way. A rule that keeps the default is never held.

**Expiry and history:**
- A rule with an end time stops applying at that moment on every node, by each node's clock (the Cluster page flags clock drift).
- Within seconds it's removed, and the audit log records `rule.expire`.
- The query log shows decisions as **quick allow** or **quick block**, with the rule's note.

**Limits** (DNS can only do so much):
- DNS sees **sites, not pages**: blocking a page means blocking its whole site.
- An app often uses many sites, some shared with other apps. Unblocking one game server is precise; blocking a whole app is best done with a list.
- A rule follows a device only as well as WrenDNS **recognizes** it. Give the device a fixed address (a DHCP reservation), or turn off its private Wi-Fi address for your network.
- Devices keep answers they already have for a few minutes, so a change can take that long to show on the device. Unblocking needs no cache flush, because blocked answers are never cached here.
- **Mobile data, a VPN, or a hard-coded DNS server** go around WrenDNS. To close that, have your router block outgoing DNS (ports 53 and 853) to anything but WrenDNS.

Quick rules aren't parental controls: there's no screen time and no content categories.

In a config file (useful with GitOps), `[[rule]]` takes the same fields. The API can't remove these rules.
```toml
[[rule]]
id = "kids-videos"
action = "block"                 # or "allow"
domain = "videos.example.com"    # and its subdomains (match = "exact" for this name only)
groups = ["kids"]                # or devices = ["Mom phone", "192.168.1.40"]; neither = everyone
expires = "2026-10-06T07:00:00Z" # optional (RFC 3339)
note = "school night"

[[rule]]
id = "ms-telemetry"
action = "block"
domain = '^([a-z0-9-]+\.)*events\.data\.microsoft\.com$'   # a regular expression (single quotes keep the backslashes)
match = "regex"
```
Through the API (operators, or agent tokens with `config:write:rules`):
```sh
curl -X PUT https://dns.example.com/api/v1/rules/mom-game \
  -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
  -d '{"action": "allow", "domain": "game.example.com", "devices": ["Mom phone"], "forMinutes": 120, "note": "Mom'"'"'s game"}'
curl https://dns.example.com/api/v1/rules -H "authorization: Bearer $TOKEN"   # what's in effect
```
`?dryRun=true` shows what would change and how many recent queries it affects. `DELETE /api/v1/rules/{id}` removes a rule.

### A device's policy
**Clients → a device → Policy** (also **Policy** on a row of the Devices tab, and on a map node or the Explain page) shows every filter and rule that applies to one device, and why:
- **Which group, and which key.** The group whose settings apply, where it came from (the device's own `groups`, its network, a router name, a Kubernetes workload, or the `default`), and the key that matched (`id:kids-tablet`, a MAC, an address, a network, `hostname:tv`). The ladder underneath lists every rung in order (client ID, MAC, workload, exact address, most specific network, router name, default) and marks the one that decided.
- **Sections.** The block response; the lists the device is checked against (a shadow list is marked: counted, never enforced); blocked services; SafeSearch and YouTube; answer filtering (rebinding protection, refused ranges, no IPv6, DNS64); rewrites; schedules, each marked **in effect now**, **not in effect** or **not applied** (a block-everything schedule on a device's second or later group never blocks: only the first group's does); services a schedule is blocking now appear under blocked services; quick rules that apply (the device's, its groups' and everyone's), with the time each ends and **expired** for one the sweep has not removed yet; and the upstream group, with the routes that send some names elsewhere. Each line links to the group, list, rule or upstream it comes from. New kinds of policy appear as new sections.
- **It is Explain's answer.** The device is identified by the same code a query and **Explain** use, so the group and key here are the ones Explain names for a query from that device. A device known only by a MAC, a client ID or a network range, with no address to read it at, is read at a stand-in address: a network group that would apply once it is seen is not shown, and the panel says so.
- **In a cluster** a replica asks the primary, so every node shows the primary's configuration applied to what this node saw of the device (its address and neighbor-table MAC); router names and Kubernetes workloads are read on the primary. If the primary does not answer (down, or an older version) the panel shows this node's copy and says which node did not answer.
- **API and agents.** `GET /api/v1/clients/{device name, address or workload}/policy` (scope `config:read`; a token limited to a group sees that group's devices only), the MCP tool `get_client_policy`, and `policy` in `get_client_profile`. The network map's device panel shows a compact version with a link to this one: the group, the key, and for each section its one-sentence summary with up to three items as links and "+N more" for the rest. Every summary stands alone (it names the group and the count and never says "below"), so the API and the MCP tool read well without the panel. A route's destination is named in words (see the map's labels), not by an internal ID. The Flow page (with a device chosen) names the group and key beside the diagram.

## Why was it blocked? (explain)
`wrendns explain` shows what happens to a name for a given device, and why. It lists:
- who the device is recognized as, the key it matched on, and its groups (and where the first one came from), with a link to the device's [policy](#a-devices-policy);
- every rule in every list that matches, with its file line, in precedence order;
- which rule decides;
- where the query would be forwarded.

To see how a recursive lookup walked to its answer, press **Trace the lookup** under the route (or run `wrendns ctl trace www.example.com`, `GET /api/v1/recursor/trace?name=www.example.com`, or the `trace_recursion` MCP tool; the API and tool need `analytics:read`). It resolves the name again through the first `recursive://` upstream of the node you asked (`upstream` names another; `qtype` another type) and lists where the lookup began (the root, a stub zone or a cached zone cut), then each query: the server, the name asked (cut down by QNAME minimization), the zone it was asked of, the outcome (`referral` with the zone it points to, `answer`, `nodata`, `nxdomain`, `lame`, `timeout`, `error`, `case-mismatch`), the transport and the time. It is a real lookup: it sends queries to authoritative servers and updates the resolver's zone cuts and server timings (answers are not put in the answer cache). A name whose zone cuts are cached starts below the root; empty them first (`wrendns ctl flush --recursor cuts`) to see the whole walk. The trace is built only when asked, so ordinary lookups pay nothing for it. A node with no `recursive://` upstream says so.

It follows the same steps as the server, in the same order: access checks, local records and authoritative zones, quick rules, a schedule that blocks everything for the group, list `$dnsrewrite` rules (which win over blocking), the lists, then the group's `[[group.rewrite]]` entries and safe search. When one of the later steps answers the query instead of a list, the outcome and summary say which.

```sh
wrendns explain ad.doubleclick.net --client 192.168.1.50 -c wrendns.toml
# ad.doubleclick.net A from 192.168.1.50
# client   tablet (identified by ip); groups: kids
# outcome  ALLOWED: allowed by list family-allow; resolved normally
# rules    snapshot 1, in precedence order (* decides, - list not used by this client, ~ shadow list: counted, never blocks)
#   * allow  family-allow         doubleclick.net (and subdomains)
#              family-allow:1  @@||doubleclick.net^
#   - block  stevenblack          ad.doubleclick.net (and subdomains)
#              stevenblack:7102  0.0.0.0 ad.doubleclick.net
# route    upstream group default (default)
```
- Options: `-t AAAA` for another query type, `--mac aa:bb:cc:dd:ee:ff` or `--client-id` to explain for a device recognized that way, and `--json` for the same data as JSON (the format the API's `GET /api/v1/explain` returns).
- `-` marks rules from lists the device's groups don't use, so you can see what another group would get. `!` after `allow`/`block` marks `$important` rules.
- It reads the config and the data directory (the newest compiled snapshot and the stored lists), so it works whether or not the server is running. A server that hasn't loaded the newest snapshot yet may still be using the previous one.
- Line numbers come from the stored copy of each list. If a list was downloaded again after the snapshot was compiled, the output says so.
- Explain covers the query name only. CNAME targets in an upstream answer are checked too when the server answers (see [Blocking](#blocking)); explain a target name to see its rules.

## Trying a change against yesterday's traffic
Explain answers for one name. A simulation answers for a whole change: before you save it, the queries already in the query log are decided again with the change and without it, and only the differences are reported.

- **In the UI:** the quick-rule form, the device drawer ("Add to group…"), and the checked preview of a list, group, upstream, or schedule have a **What would this have done?** button. It shows four counts (newly blocked, newly allowed, a changed route, a changed answer), the names behind each with the list or rule that decided, and the devices and groups. A name links to the query log. Nothing is saved until you save the change.
- **Any dry run:** add `simulate` to a change's `?dryRun=true`. The value is a window, or `true` for the default one. The response gains `simulation`:
  ```sh
  curl -X PUT 'https://dns.example.com/api/v1/rules/kids-tiktok?dryRun=true&simulate=24h' \
    -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
    -d '{"action":"block","domain":"tiktok.com","groups":["kids"]}'
  # "simulation": {"rows": 183204, "newlyBlocked": {"queries": 412, "devices": 2,
  #   "topNames": [{"name": "www.tiktok.com", "queries": 300, "devices": 2, "list": "quick rule: tiktok.com"}]}, ...}
  ```
  `simulateUntil` moves the end of the window back (`-24h`, or an RFC 3339 time). A change that can't affect an answer, such as an alert rule or the exclusions, answers `"applicable": false` instead of replaying anything.
- **A whole configuration:** `POST /api/v1/simulate` takes the shared sections as JSON, the way a Git commit's TOML becomes. `wrendns config simulate` reads the TOML for you, so you can test a commit before pushing it:
  ```sh
  WRENDNS_TOKEN=... wrendns config simulate shared.toml --window 24h --url https://dns.example.com:8053
  # 183204 logged queries from 2026-10-08T12:00:00.000Z to 2026-10-09T12:00:00.000Z
  #                  QUERIES  DEVICES
  # newly blocked    412      2
  # ...
  ```
  Node-local sections in the file are ignored.

How it works, and its limits:
- **Only the change is compiled.** The running filter is reused. Lists the change adds or edits are compiled on the side, in a temporary snapshot that is removed afterwards, and their matches are merged with the running ones by the usual precedence. A list being removed simply stops taking part.
- **What is decided again:** who may query, local records and zones, quick rules (at each query's own time), schedules (likewise), list rewrites, the lists, the AAAA filter, group rewrites and safe search, and the upstream group a query would go to. Rate-limited, malformed, and dropped queries never reached those steps and count as unchanged. A pause of blocking isn't replayed: both sides are decided as if nothing were paused.
- **Devices** are recognized again by address. A device that was recognized by its MAC address or client ID when it asked keeps the group its queries were logged with, and the result notes it.
- **Bounds:** one simulation runs at a time per node (a second one gets `409 simulation_busy`, retry in a few seconds). Each node reads at most `[simulate] max_rows` queries, newest first, for at most `max_secs` seconds, at background priority; past either bound the answer says `partial`. The window is at most 7 days.
- **Clusters:** every node replays its own log, and a controller also replays the logs its resolver pods ship to it. The counts are added up, and a node that didn't answer is listed in `missingNodes`.
- **Privacy:** at query-log privacy level 1 names are stored hashed, so a change that depends on names can't be replayed (`"available": false, "reason": "privacy_level"`). Moving a device between groups still can: its queries count as unchanged when the new groups decide alike, else as undetermined. At level 2 and above nothing can be replayed.
- DNS answering never waits for a simulation, and a simulation never asks an upstream or touches the cache. It's about decisions: it can't count names nobody asked, and it doesn't predict latency or what an upstream would answer.

Settings: `[simulate]` (Settings → Query handling → Change simulation in the UI): `enabled`, `plans_by_default` (agents' plans simulate even when they don't ask, see [Plans and approval](#plans-and-approval)), `max_secs` (1 to 300, default 20), `max_rows` (at least 1,000, default 2,000,000), and `default_window` (default `24h`, at most `7d`). Metrics: `wrendns_simulations_total{outcome}`, `wrendns_simulation_duration_seconds`, `wrendns_simulation_rows_total`.

## Who can query, and how often
```toml
[access]
# Default: private ranges, CGNAT/Tailscale (100.64/10), link-local, loopback. Everyone else: REFUSED.
allowed_networks = ["192.168.0.0/16", "fd00::/8", "127.0.0.0/8"]

[ratelimit]
queries = 1000          # per client per window (bursts allowed up to this)
window_secs = 60
action = "refused"      # or "drop"
exempt = ["127.0.0.0/8", "::1/128"]
ipv6_prefix = 64        # a device's rotating IPv6 privacy addresses share one budget
```
WrenDNS is never an open resolver by default. If you widen `allowed_networks` to everything, a warning is logged at startup.

- **Allowed networks in the UI (T27.14h):** **Settings, System, Allowed networks** shows the list in effect and, for admins, edits it: one list for the whole cluster, saved on the primary (or through it from a replica) and applied on every node within a few seconds, with no restart. The list limits who gets a DNS answer and also who reaches the web UI and the API. The built-in default (private ranges, CGNAT, link-local and loopback) shows when nothing sets the list; **Revert to the file** goes back to it. Each entry is a network (`10.0.0.0/8`) or one address. **Check** says what the change does first. Adding a **public range** (any range with an address that is not loopback, RFC 1918, CGNAT, link-local or unique-local, so `0.0.0.0/0` and `::/0` too) warns that plain DNS (UDP and TCP) carries no device key, so the resolver then answers that range from the internet. A list that leaves out the address your own request came from (or, behind a proxy, the proxy's address) is refused (409 `would_disconnect_you`), and so is **Revert to the file** when the file's list would leave you out; change it in the configuration file if you really mean it. Only admins change it, operators and viewers read it, and no agent token or MCP tool changes it. A configuration file that sets `[access] allowed_networks` wins and locks the control (**Set by file**); the change is audited with the list before and after. The Listener access card shows the list read-only and links here.

Zone transfer requests (AXFR, IXFR) are answered `REFUSED` (with the extended error "Not Supported") and never forwarded: WrenDNS serves no zones to transfer. An old DNS server still trying to sync a zone through WrenDNS shows in the query log as `TYPE252` or `TYPE251`, status special.

`[ratelimit]` applies on reload, with no restart. The default of 1,000 queries a minute per address suits homes where each device has its own address. A router or proxy that forwards for a whole network shows up as one address, and would be refused above about 17 queries a second: add it to `exempt`, or raise `queries`.

The table of addresses holds 32,768 at most. When it is full and every entry is still in use, a new address shares one overflow limit with the other new addresses that find no room, and that limit can refuse a real client that has been idle. A flood of spoofed or rotating addresses causes this on purpose, since the limit must hold for every address; it ends when the flood does. `wrendns_ratelimit_overflow_total` and `wrendns_ratelimit_overflow_refused_total` show how often it happens.

- **Adjust it in the UI:** **Settings → Query handling → Rate limit** shows the limit in effect (from the config file, or changed here) and edits it: queries per window, the window, what a limited client gets (`refused` or `drop`), the addresses never limited, and in the Advanced view how clients are grouped (`ipv4_prefix`, `ipv6_prefix`). **Check** shows what the change does first. **Revert to the file** goes back to `[ratelimit]` in the configuration. A change replaces the whole section, so fields left out take the defaults, not the file's values, and the list of exempt addresses is replaced too (keep `127.0.0.0/8` and `::1/128`).
- **Through the API:** `PUT /api/v1/ratelimit/default` with the same fields as `[ratelimit]` (add `?dryRun=true` to preview), and `DELETE` to revert; `GET /api/v1/config/entries?kind=ratelimit` shows the limit in effect and its source. Agents need `config:write:ratelimit`, and AI agents can plan a change with the MCP tool `plan_set_ratelimit`. On a node whose configuration comes from Git, the response says what to add to the repository.

### The advertised UDP size
```toml
[dns]
edns_payload = 1232     # 512 to 4096; needs a restart
```
This is the UDP payload size announced in EDNS(0) answers (RFC 6891), and the largest UDP answer sent to a client that announces at least as much; bigger answers are cut and flagged truncated, and the client retries over TCP. 1232 is the DNS Flag Day 2020 value and avoids IP fragmentation on almost every path. Raise it only on a network known to carry larger datagrams (jumbo frames, an IPv6-only network that doesn't fragment). The ceiling is 4096, the size of the UDP workers' send buffer.

### Which node answered (NSID)
```toml
[dns]
nsid = true
```
Answers carry this node's name in the NSID option (RFC 5001) when a query asks for it, so you can tell which node or pod answered when several share one address (a load balancer, resolver pods):
```
$ dig +nsid example.com @10.50.5.112
; NSID: 74 65 6c 6c 74 61 6c 65 64 6e 73 2d 72 65 73 6f 6c 76 65 72 ... ("wrendns-resolver-786d9bf5df-c6pr8")
```
- The name is `[node] name`, or the host name (a pod's name in Kubernetes). It's added only to answers whose query asked for NSID; others are unchanged.
- Off by default: any client allowed to query sees the name. In a cluster, `[dns]` is shared, so one setting turns it on everywhere, and each node answers with its own name.

## Special names
In the UI, **Settings → Query handling → Special names** has a switch for each of the switches below, and the encrypted DNS name (DDR). A change applies to the next query on every node, with no restart; a field the config file sets shows "set by file" and can't be changed there. The DDR name is admin-only: an operator sees it read-only, and no agent can change it. Explain names the rule that answered a query (`special`), and links to its switch and to the query log filtered to `special`. API: `PUT`/`DELETE /api/v1/special-names/default` (operator; agents with `config:write:special`, never `ddr_name`). MCP: `plan_set_special_names`.

Handled before anything else. Each can be turned off under `[special]`, except `*.invalid`, `onion` and `resolver.arpa`, which are always answered here:

| Name | Answer | Why |
|---|---|---|
| `localhost`, `*.localhost` | 127.0.0.1 / ::1 | RFC 6761 |
| `*.invalid` | NXDOMAIN | RFC 6761 |
| `onion` and `*.onion` | NXDOMAIN | Tor names: no DNS server can answer them, and asking one shows it what you wanted to visit (RFC 7686). A local record, a zone, a rewrite, or a `[[route]]` with `onion` in its `match_suffix` still wins; a route for a whole group of devices doesn't take them along |
| `use-application-dns.net` | NXDOMAIN | stops Firefox from silently switching to its own DoH (`block_firefox_canary`) |
| CHAOS class (`version.bind`, …) | REFUSED | no fingerprinting (`refuse_chaos`) |
| reverse lookups for private IPs | NXDOMAIN | never leaks your LAN layout to public resolvers, unless a local record, a zone, a rewrite or a `[[route]]` covers it (`private_ptr_nxdomain`) |
| reverse lookups for addresses no device has: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `255.255.255.255`, `::`, `2001:db8::/32` | NXDOMAIN | the documentation networks and the like (RFC 6303); the same rule and the same switch as the private ones |
| `mask.icloud.com`, `mask-h2.icloud.com` | NXDOMAIN | Apple devices then turn iCloud Private Relay off on this network, so their lookups keep coming here and are filtered (`block_icloud_private_relay`) |
| `resolver.arpa` and its subdomains | no data, or the DDR records below | never forwarded (RFC 9462): an upstream's own DDR answer would point your devices past WrenDNS |
| single-label names (`nas`, `printer`) asked for A, AAAA, or HTTPS | NXDOMAIN | **off by default** (`single_label_nxdomain = true`, Pi-hole's "never forward non-FQDN"): bare names never leave your network. Local records, zones, device names, and a `[[route]]` that matches the name still answer it |

`.local` names are passed through unchanged (many Active Directory domains use them; route them with `[[route]]`).

```toml
[special]
block_icloud_private_relay = true   # default
single_label_nxdomain = false       # default; true = domain-needed
ddr_name = "dns.example.com"        # optional: advertise encrypted DNS (below)
```

**iCloud Private Relay.** Apple's documented way for a network to opt out: when these two names don't resolve, devices tell their user that Private Relay is off for this network and use the network's DNS. Set `block_icloud_private_relay = false` to let Private Relay work; Apple devices with it on then bypass WrenDNS, as any relay or VPN does. Explain and the query log show these answers as `special`.

**Discovery of Designated Resolvers (DDR, RFC 9462).** With `ddr_name` set to the host name in your encrypted listeners' certificate, a device that asks `_dns.resolver.arpa` for SVCB (Windows 11, iOS 16 and macOS 13 and later, among others) learns this node's DoT, DoH, DoH3, and DoQ listeners: one record per listener, with its port, its DoH path (`/dns-query{?dns}` unless the listener sets `path`), and its address when the listener binds a specific one (not `0.0.0.0` or `::`). Listeners bound to loopback and listeners with `proxy_protocol = true` are left out: other devices can't use them directly, and a device told about a resolver it can't reach may lose DNS altogether. Devices upgrade to encrypted DNS only when the certificate also lists the IP address they reach WrenDNS on (an IP SAN), so include it when you issue the certificate. Behind Docker or Kubernetes port mappings, the advertised ports are the listeners' own. Without `ddr_name`, or on a node with no encrypted listener, `_dns.resolver.arpa` gets no data. `[special]` is shared in a cluster; each node advertises its own listeners.

## Routing (conditional forwarding)
```toml
[[upstream]]
name = "home-router"
url = "udp://192.168.1.1"

[[upstream_group]]
name = "lan"
members = ["home-router"]

[[route]]
match_suffix = ["home.arpa", "168.192.in-addr.arpa"]   # local names and reverse lookups
upstream_group = "lan"
```
The longest matching suffix wins; routes can also match `match_qtype = ["PTR"]`, and `match_group = ["kids"]` limits a route to some client groups. `dnssec_nta` (on by default for an API forward) adds a DNSSEC negative trust anchor for the suffixes, and `node_only = true` keeps a route, its group and its servers on the node that has them (CLU-006). In the UI, the **Send a domain to another server** form sets the same fields.

### Stub zones (the zone's own servers)
Forwarding asks a server to look the name up for you (recursion desired). A zone's own
**authoritative** servers won't: they answer only for their zones, refuse everything else,
and hand delegated sub-domains to other servers with a referral that a forwarder can't
follow. For those, make the domain a **stub zone** (BIND's `static-stub`, Unbound's
`stub-zone`): WrenDNS resolves names under it itself, starting at the zone's servers
instead of the root, and follows their delegations.
```toml
[[upstream]]
name = "corp-stub"
url = "recursive://"
[upstream.recursive]
stub_zone = "corp.example"
stub_servers = ["10.0.0.53", "10.0.0.54"]   # IP addresses, port 53

[[upstream_group]]
name = "corp"
members = ["corp-stub"]

[[route]]
match_suffix = ["corp.example"]
upstream_group = "corp"
dnssec_nta = true             # internal zones are usually unsigned
```
- **The configured servers win**, whatever the public delegation for the zone says, so an
  internal view (split horizon) is what clients get. They're asked without recursion, the
  fastest first, and a slow one is hedged.
- **Delegations are followed:** a sub-domain the servers delegate (`branch.corp.example` to
  `10.1.0.53`) is asked of its own servers, with the same bailiwick and glue checks as
  `recursive://`.
- **Names outside the zone** that an answer leads to (a CNAME to a cloud service, a server
  name in another domain) are resolved from the root servers, like `recursive://`. The root
  never sees the stub zone's own names.
- **Health checks** ask the stub's servers for the zone's SOA rather than the root's NS
  (which authoritative servers refuse, so a plain forward to them gets benched), and any
  answer except SERVFAIL counts as up, even REFUSED from servers that host only zones below
  it (a server that says it is failing for its own zone isn't up). A name under a delegated
  server that fails is a failed lookup, like with `recursive://`.
- From the UI: **Names on your network → Send a domain to another server**, and tick **These
  servers only know this domain**. Through the API:
  `PUT /api/v1/forwards/corp.example` with `{"servers": ["10.0.0.53"], "stub": true}`
  (agents: `plan_forward_domain` with `stub: true`).
- Unlike BIND's `type stub`, the zone's NS set isn't fetched from the servers: they're used
  as listed (`static-stub`). List every server you want asked.

## A warm cache after restarts
With `[cache] persist = true`, WrenDNS writes its cache to `<data_dir>/cache.bin` when it
stops, and reloads it when it starts. Upgrades and restarts then start with a warm cache
instead of a cold one.
- Only answers that can still be served come back (fresh, or within the serve-stale
  window), and the time spent down counts against them.
- A dump taken under different upstreams or routes isn't loaded, so an answer never reaches
  a client through the wrong upstream group.
- The file is owner-only, since it shows what was looked up. It's removed once loaded, so a
  crash never reloads old data.

**In a cluster**, a node that starts with an empty cache (a new resolver pod, a replica
after a restart) also asks the other nodes for their most-queried names, this hour and the
last, and resolves them in the background (20 a second, A and AAAA), so its first clients
find them cached. `[cache] warm_names = 300` sets how many; `0` turns it off.

## Cache tools
The **Cache** page (under System) shows each node's cache. In a cluster that's one card per
node; Kubernetes pods are told apart by pod name.
- **Per node:** the hit rate over the last hour and since start. How many answers it holds,
  and how much of its memory budget that uses. The last hour's lookups, prefetches, stale
  answers served, and evictions. Whether it started warm (how many answers it reloaded from
  the dump, or why it didn't). The `[cache]` settings in effect.
- **Settings:** each node's card has the node's `[cache]` settings. Operators change them: the form
  checks the change first (what it does, and any warning), then saves it. Every field applies when the
  node restarts, so the card shows **pending restart** until then. The fields the configuration files
  set are locked ("set by file"), and a field the form leaves out keeps the file's value. A viewer sees
  the same values read-only. The API: `GET /api/v1/node-settings` (this node) and
  `GET /api/v1/node-settings/{node}`, `PUT` and `DELETE /api/v1/cache-settings/{node}` (add `?dryRun=true`
  to check). The stored change is a node-managed entry, named by the node, that replicates to the cluster's
  nodes; each node applies its own.
- **Charts:** the hit rate and the lookups per 15 s over the last hour, one line per node. A
  pod that just started shows a low hit rate while its cache fills.
- **What's cached:** what each cache holds by kind (answers, names that don't exist, no data,
  SERVFAIL, stale answers kept for serving stale, DNSSEC-validated), and its top 25 entries
  by hits, size, or nearest expiry. These walk the whole cache (a few milliseconds per 100,000
  entries, one shard at a time, off the query path), so they load when you open the page or
  press **Refresh**, not every few seconds. Select a name to look it up.
- The query log's **Why?** drawer has the same lookup for the name you clicked.

Each node samples its cache counters every 15 s and keeps an hour of samples (about 15 KiB).
API: `GET /api/v1/cache/stats` (with `settings`, `warmStart`, and `history`) and
`GET /api/v1/cache/entries?sort=hits|bytes|expiring&limit=25&node=`, which needs a viewer or
the agent scope `analytics:read`.
- **Look up** lists every cached answer for exactly that name: the query type (and the
  variants for clients that set DO or CD), the response code, the number of answers, whether
  DNSSEC validated it, how long it stays fresh (or how long it has been stale), and its hits.
  Looking doesn't count as a hit.
- **Flush this name** removes it; tick *and everything under it* to flush a whole subtree
  (`example.com` takes `www.example.com` with it). **Flush everything…** empties the cache
  after a confirmation. Flushing needs the operator role and is audit-logged as `cache.flush`.
- **Flush by type or kind.** Under the name box, *Query type* with a name flushes just that
  type for the name (`AAAA` for `www.example.com` leaves its `A` answer cached) and runs at
  once; with no name, *Flush this type everywhere…* asks first. *Flush negative answers…*
  removes only the names that don't exist (NXDOMAIN) and the names with no record of the type
  asked (no data). *Flush failed lookups…* removes the cached SERVFAILs, which is how a DNSSEC
  validation failure is answered (a bogus answer is never cached as such). All three ask first
  when no name is given.
- **Flush the recursive resolver.** If an upstream is `recursive://`, *Flush zone cuts…* makes
  it forget the delegations and server addresses it learned, so the next lookup starts from the
  root servers again (use it after a delegation changed and you don't want to wait for the
  record to expire); *Flush round-trip times…* makes it forget how fast each server answered,
  so it re-learns the fastest. Neither touches cached answers. Both ask first. The notice says
  how many entries each node dropped; with no `recursive://` upstream there is nothing to drop.
- In a cluster, each node has its own cache. Stats and lookups show one row per node, and a
  flush applies to every node unless you pick one. A node that can't be reached is listed with
  the error, and the others still flush.
- Flushing doesn't clear devices' own caches; a phone or browser may keep the old answer for a
  few minutes. Blocked answers are never cached, so unblocking needs no flush. To change what a
  name resolves to, use a local record instead.

API: `GET /api/v1/cache/stats`, `GET /api/v1/cache/lookup?name=`, and
`POST /api/v1/cache/flush` with `{"name": "example.com", "subtree": true, "node": "pi"}` (every
field optional; an empty body empties every node's cache). `"type": "AAAA"` limits it to one
query type, `"kind": "negative"` or `"bogus"` to that kind of entry, and `"recursor": "cuts"`,
`"rtts"` or `"all"` flushes the recursive resolver's memory instead of answers (it can't be
combined with `name`, `subtree`, `type` or `kind`). On the command line:
`wrendns ctl flush --type AAAA --name example.com`, `--kind negative`, `--recursor cuts`,
`--node pi`. Agents need `analytics:read` to look and `ops:cache` to flush (the `flush_cache`
tool takes the same fields). In a cluster, a node that is not yet on this version refuses a
typed or recursor flush instead of flushing more than asked; it is listed with the error.

### Is the cache the right size?
Each node's card on the Cache page has a **Size** line: whether a bigger cache would answer
noticeably more lookups from memory, or a smaller one would do.
- **How it's estimated:** the cache follows a fixed sample of names (1 in 16) after they're
  evicted. When one of them is asked again while its answer would still have been fresh, the
  number of evictions in between says how much bigger the cache needed to be to still hold it.
  That gives the extra hits a cache 25%, 50%, and 100% larger would have had (the sample's count
  times 16). This is the SHARDS technique: a uniform sample of names keeps their reuse distances
  exact, so the estimate is good with a small fraction of the memory. It runs when an answer is
  stored or evicted, never on a lookup, and needs about 3 bytes per cached answer.
- **The verdict:** *could grow* when a size 25%, 50%, or 100% larger would have answered at least
  1% more lookups from memory (the smallest such size is suggested, with the `max_bytes` to set);
  *could shrink* when, after 100,000 lookups, nothing was ever evicted and the cache never held
  half its budget (it suggests the peak plus half, at least 4 MiB); *right size* otherwise;
  *learning* before 10,000 lookups.
- Since start: a restart starts the estimate over. In a cluster each node judges its own cache.
- `GET /api/v1/cache/stats` has it as `sizing`, the MCP tool `cache_advice` reads it, and
  `/metrics` has `wrendns_cache_ghost_hits_total{size="1.25x"|"1.5x"|"2x"}` (estimated, cumulative)
  and `wrendns_cache_peak_bytes`.

## DNSSEC validation
WrenDNS can check DNSSEC signatures on forwarded answers itself, instead of trusting the
upstream:
```toml
[dnssec]
mode = "validate"            # off (default) | validate | permissive
negative_trust_anchors = ["corp.example"]   # internal zones that aren't signed
aggressive_nsec = true       # answer from proven non-existence ranges (default on)
```
The three settings are on Settings > Query handling (DNSSEC card): the mode, the domains not validated and a switch for `aggressive_nsec`.
- **Signed and valid:** the answer carries AD, for clients that ask (DO or AD set).
- **AD with validation off:** every query WrenDNS forwards asks the upstream for the AD bit (RFC 6840 section 5.7), so a client that sets AD without DO (`dig +adflag +nodnssec`) gets the upstream's AD, whichever client asked for the name first. With validation on, only answers validated here carry AD, so one fetched without validation (a client that set CD, a name under a negative trust anchor) never does.
- **Unsigned:** it's answered as usual, without AD.
- **Signed but broken** (forged, expired, or tampered): SERVFAIL with Extended DNS Error 6
  (DNSSEC Bogus). In `permissive` mode it's answered anyway and only counted, which is
  useful for trying validation out.
- **NXDOMAIN and "no such record"** answers are checked too, using the zone's NSEC or NSEC3
  proofs.
- **Opting out:**
  - a client that sets CD (checking disabled) gets the unvalidated answer;
  - names under a negative trust anchor, or under a route with `dnssec_nta = true`, aren't
    validated. Domains forwarded from the UI's "Send a domain to another server" set that
    automatically.
- **Speed:** it works on cache misses only, and a validated answer is cached with its AD bit.
  The first lookup in a new zone fetches its keys, and a cold start fetches the root's and
  the TLD's; after that they're cached.
- **Counted** in `wrendns_dnssec_validation_total{result="secure|insecure|bogus|indeterminate"}`.
  In `permissive` mode each bogus answer is also logged at INFO with its name, type, and
  EDE code (`DNSSEC: bogus answer served (permissive mode)`), so a trial shows which names
  `validate` would refuse.
- **Indeterminate** (validation couldn't finish, such as the validator's depth limit): the
  answer is fetched again without validation and served without AD, in both modes.
- **Unsigned zones:** before refusing an answer, WrenDNS proves whether its zone is
  simply unsigned (the parent's signed denial of the zone's DS, which must also show that
  the name is a delegation: NS present, SOA and DS absent; or, from a parent signed with
  NSEC3 opt-out such as `com`, `net` and `org`, a signed closest encloser proof whose next
  closer span is marked opt-out, RFC 5155 section 8.9), and if so serves it as
  insecure. A denial whose NSEC3 records exceed the iteration limit below proves nothing
  here: it only makes that one answer unsigned. This corrects the validation library's verdict on CNAME chains in unsigned zones
  (`www.netflix.com`, `www.amazon.com`) and on unsigned zones whose servers fail some
  questions (`score.senderscore.com`); proven zones are remembered for 15 minutes (ADR-098).
  Zones are compared label by label, so a label that holds a dot (`x\.example.com`) is never
  taken for a name inside `example.com`; negative trust anchors match the same way.
  The whole validation, proof included, ends within twice the query budget (4 s by default),
  at most 8 proofs run at once, and a name that couldn't be proven isn't tried again for a
  minute: when it can't be proven, the answer stays bogus (or, with no answer at all, stale
  or SERVFAIL as for any upstream failure).
- **Before switching to `validate`:** run `permissive` for a while and read the log; only
  names that are really broken (like `dnssec-failed.org`) should show up.
- **Non-existent names answered locally** (RFC 8198, `aggressive_nsec`, on by default): a validated "no such name" from a zone signed with NSEC proves a whole range of names absent. A later question inside a proven range is answered from it: NXDOMAIN (or NODATA for a missing type), signed, with AD, and without asking upstream. A typical win is a home network's stray queries for made-up top-level names (`printer.lan`, `wpad.home`), which the root zone's NSEC records cover. Only proofs that validated as secure are used, only for as long as their TTL and the zone's negative TTL allow, and never below a delegation. Zones signed with NSEC3 (hashed names) work the same way: the validated NSEC3 records are kept per zone with the zone's hash parameters (salt and iterations), and a later question is hashed with them: a name whose hash matches a kept record lacking the type gets NODATA, and a name whose closest encloser, next closer name and wildcard the kept records prove absent gets NXDOMAIN, both with the records and signatures as proof. Records that hash with more iterations than the validator accepts (50, RFC 9276) are never kept, a span marked opt-out never denies a name (it may hide an unsigned delegation, RFC 5155 section 6), and nothing is answered below a delegation. Counted in `wrendns_dnssec_synthesized_total`; `[dnssec] aggressive_nsec = false` turns it off.
- **NSEC3 iteration limit** (RFC 9276): a "no such name" or "no such record" answer whose NSEC3 records hash with more than 50 iterations is not checked: it is answered as unsigned (no AD), because every extra iteration costs a validating resolver a hash per name and no honest zone needs them. Above 500 iterations it is refused as bogus. Either answer carries Extended DNS Error 27 (Unsupported NSEC3 Iterations Value, RFC 9276 §3.2), and the unsigned one is not cached. Both limits are fixed, not settings (ADR-1094).
- **Why it failed:** a bogus answer's SERVFAIL says why when its signatures show it: EDE 7 (signature expired), 8 (signature not yet valid), 10 (signatures missing), else 6. A clock that's far off shows up as 7 or 8 everywhere, which is worth checking first.
- **Trust anchors:** the root's 2017 and 2024 keys are built in, so the root key rollover needs nothing from you. To use other anchors (a future key before WrenDNS is updated, or a test root), give a file of DNSKEY records in zone-file form, as `dig DNSKEY . +noall +answer` prints them or Unbound's `root.key` holds:
  ```toml
  [dnssec]
  mode = "validate"
  trust_anchors_file = "/etc/wrendns/root.key"
  ```
  It replaces the built-in anchors; a file that can't be read or holds no key is logged and the built-in anchors stay. A file also turns the automatic tracking below off: its keys are the anchors, and nothing changes them.
- **Root key rollover (RFC 5011, DNS-906):** without a file, each node follows the root's key changes on its own, so a node left running for years still validates after the root changes its key-signing key. The node reads the root's DNSKEY set through its default upstream group (about once a day: half the records' lifetime, at least hourly and at most every 15 days; a failed reading is retried in an hour) and accepts it only if a key it already trusts signed it. Then:
  - a **new key** is *pending*: it is not trusted until it has been seen for **30 days** in a row (the add hold-down; a pending key that disappears starts over);
  - a key with the **revoke bit** that signed the set itself is *revoked* at once and never trusted again; a revoke bit that is not self-signed is ignored;
  - a trusted key the last reading **did not list** is *missing* and stays trusted (a failed or odd reading never removes an anchor).

  The state is kept in the data directory (`rfc5011.toml`), so a restart goes on where it left off. A file that can't be read is set aside as `rfc5011.toml.corrupt`, a warning is logged and the built-in anchors are used again. The 30 days are fixed, not a setting. Each node keeps its own state; nothing is copied between nodes. While a key is in its hold-down, or within 30 days of a revocation, the health summary shows a *degraded* reason (`dnssec_anchor_pending`, `dnssec_anchor_revoked`; DNS is unaffected). Settings → Query handling → **DNSSEC** lists each node's anchors, their states and when a pending key becomes trusted; the API is `GET /api/v1/dnssec/anchors` (one entry per node; a node on an older build shows `unsupported`) and the MCP tool is `dnssec_trust_anchors`. If the root revokes every anchor a node trusts at once, validation on that node fails until it is updated; the health summary says so.

**The settings** (T27.11): Settings → Query handling shows the validation mode (`[dnssec] mode`: off, validate, or validate and count) and the negative trust anchors (domains not validated, one per line). The change applies on every node within seconds. API: `PUT` and `DELETE /api/v1/dnssec-settings/default`.

## Clusters

Nodes can form a cluster: the first node creates it and holds the cluster's certificate
authority (it's the **primary**); others join with a token and then keep an encrypted,
mutually authenticated link (mTLS over HTTP/2) to it. **The primary's configuration and
blocklists reach every node within seconds.** Failover is manual, or automatic with a third
voter such as a small witness (below), and **every node's
dashboard and query log show the whole cluster**. Changes made in any node's UI or API go to
the primary. DNS never depends on the cluster: a node answers the same whether its peers are
up or not.

**Finding the primary.** A node dials the addresses it joined with and the ones the primary
advertises; if none answers, it attaches to another eligible node, so it still gets the
cluster's state. While it is attached to a node that isn't the primary, it looks for the
primary again every 2 to 30 seconds (jittered, backing off) and moves back as soon as it
answers, with `cluster: the primary answers again` in the log. It never moves to an address
of a node it knows is not the primary. Only the node's own link counts: the primary also opens
links to eligible nodes, and one of those doesn't stop the search. Configuration and blocklist
files always come from the primary (another replica has none to give), over the node's own
link when that's to the primary, else from the primary's addresses directly. Each time the
link comes up the log says where: `cluster: linked to a peer` with its URL and node ID.

**One view of the whole cluster.** Open any node's UI and the dashboard, top lists, latency,
groups, query log, and live query stream cover every node:
- The node you're on asks its peers over the cluster link and merges what they send:
  - counts add up;
  - top lists merge their counts and error bounds;
  - latency percentiles are exact: the nodes send their latency histograms, and the merged
    histogram gives the percentiles (a node on an older version sends percentiles, which are
    weighted by its query count instead);
  - query-log rows interleave by time, and each row shows the node that answered it.
- A node that doesn't answer within 2 seconds is left out, and the page says so ("Partial
  results: pi didn't answer"). It never hangs. The API lists those nodes in `missingNodes`.
- `scope` on a stats or query-log request narrows it: `cluster` (the default, every node),
  `site:<name>` (the nodes of one site, e.g. `site:k8s`), `node:<name or ID>` (one node, by
  site, pod, or node ID), or `node:local` (the node you're asking). For example
  `GET /api/v1/stats/summary?scope=site:home-pi`. An unknown site or node is a 400;
  `missingNodes` lists only nodes inside the scope that didn't answer.
- The live query stream follows every node too, about half a second behind for other nodes,
  each row naming its node. The rate cap is shared between the nodes. `scope=node:local`
  watches only the node you're on.
- Settings and Explain are always this node's own.
- Nodes answer each other's reads whether or not their own API is on.

**Per-node guarded assertion keys.** Each cluster member generates its own Ed25519 signing key (`<data_dir>/cluster/assertion.key`, mode `0600`) when it initializes or joins the cluster. The private key never leaves its node and is never shared with eligible replicas; the public key is registered in `nodes.json` (and rotated when a node rejoins). The primary signs forwarded guarded requests and relayed confirms with its own assertion key, and targets accept an assertion only under the key registered for the primary's node ID, so a compromised CA-holding replica cannot forge one by minting a certificate. The Cluster page displays the first 16 hex characters of each member's SHA-256 key fingerprint (hover for all 64).

**Keeping a node's query log on another node (ship mode).** A node with little or
wear-sensitive storage, such as a Pi on an SD card or a pod without a volume, can hand its
query log to another node:
```toml
[telemetry]
mode = "ship"
[telemetry.ship]
# to = "k8s"            # a node ID or site; default: the primary
# buffer_bytes = "64MiB" # kept here while the target is unreachable; the oldest goes first
# interval_secs = 300    # how often the log is closed and sent
```
- The node writes its query log as usual, but keeps at most `buffer_bytes`. At least every
  `interval_secs` it closes the current file and sends it to the target over the cluster
  link. Once the target has checked and stored the whole file, the node deletes its copy.
- The target keeps shipped logs under `<data_dir>/qlog-nodes/<node-id>/`, with its own
  retention. Its query-log search includes them, and each row shows the node it came from.
- Every row lives in one place at a time: the sender's buffer until it's delivered, then the
  target. So cluster-wide searches never count a row twice, and recent rows are searchable
  from the sender through the cluster until they're delivered.
- If the target is down, files wait in the buffer and go out when it's back; beyond
  `buffer_bytes` the oldest are dropped. Metrics: `wrendns_qlog_ship_pending_segments`,
  `wrendns_qlog_ship_errors_total`, and on the target
  `wrendns_qlog_received_segments_total`.
- Dashboard counts go too: every `interval_secs` (at most a minute) the node sends its last
  30 minutes of per-minute counts to the target, which keeps them for 7 days. While the node
  answers, the dashboard uses its own numbers; once it's gone (a Kubernetes resolver pod
  replaced in a rollout), the target's copy keeps its traffic in the cluster's history
  instead of the totals dropping. Ranges past 7 days use what each node kept itself.
- To spare an SD card entirely, put the buffer on a RAM disk: the query log lives in
  `<data_dir>/qlog`.

**What's shared and what stays per node.** The primary shares upstreams, routes, local
records, lists, groups, devices, access rules, rate limits, and special names, including
what was added in its UI or API. Each node keeps its own `[node]`, `[[listen]]`, `[cluster]`,
`[api]`, `[auth]`, `[telemetry]`, and `[cache]` from its own config file. So:
- **Change configuration in any node's UI or API.** On a replica, a change to devices, local
  names, or forwarded domains is passed to the primary:
  - the primary applies it, and it reaches every node within seconds;
  - the answer you get is the primary's;
  - the primary's audit log shows who made it and where, e.g. `alice via pi`, and the
    replica's audit log shows it too.
  - `If-Match` uses the primary's configuration version, so it works the same on every node.
  - If the primary can't be reached, the change is refused with 503 and nothing changes; DNS
    keeps answering.
  - Config *files* are different: edit the primary's file. The shared sections of a
    replica's own file are ignored once it has synced.
- **Replicas don't download lists.** The primary compiles them, and replicas fetch only the
  parts that changed.
- **A replica keeps serving what it last received** if the primary is down, including after a
  restart (it starts answering from `<data_dir>/cluster/applied.json` in milliseconds).
- **Every version is signed** by the cluster's key; a replica rejects anything else.
- **Users and tokens are the primary's, everywhere.** Users (passwords, roles, two-factor
  settings, recovery codes) and API and agent tokens are made and changed on the primary, and
  every node takes them within seconds, so you sign in to any node with the same account and a
  token works against any node. Only hashes travel, over the cluster's encrypted channel.
  - On a replica, changing a user, a password, two-factor settings, or a token is refused with
    a pointer to the primary.
  - Sessions stay per node: signing in to a second node is a second sign-in (with SSO, a silent
    redirect).
- **Acknowledged anomalies are the primary's, everywhere** too ([Acknowledging findings](#acknowledging-findings)):
  any node takes an acknowledgement and passes it to the primary, and every node gets the set
  with the next version.
  - Users that exist only on a replica (an admin made before it joined) keep working there. If
    the primary has a user of the same name, the primary's account (and password) takes over on
    every node.
  - A promoted replica becomes the place to manage users, with everything it had synced.
- **Records for one node only:** `node_only = true` on a `[[record]]` keeps it on the node whose
  file has it. The primary doesn't share it, and a replica keeps it next to the cluster's records.
  An example is a name that should only resolve on the Pi:
  ```toml
  [[record]]
  name = "pi.home.arpa"
  type = "A"
  value = "10.30.3.2"
  node_only = true
  ```
- **Upstreams and routes for one node only:** `node_only = true` works the same way on
  `[[upstream]]`, `[[upstream_group]]`, and `[[route]]`, for a server only some nodes can reach.
  The Helm chart marks its route to CoreDNS this way (`kubernetes.enabled`), so a Pi in the
  same cluster doesn't try to reach `cluster.local` it can't get to. Nothing shared may point
  at a node-only entry: a shared group can't list a node-only upstream, and a shared route, a
  client group's `upstreams`, or `upstream_check.reference` can't name a node-only group. If a
  node's own node-only upstream or group has the same name as a shared one, the node's own is
  used.
- **Leftovers in a replica's file:** if its file still sets shared sections (upstreams, lists,
  records, groups…), the primary's replace them. The node logs a warning naming them, and the
  Cluster page's **node_settings** check fails until they're removed.

**When the primary is gone: promote another node (manual failover).**
- **Who can be promoted:** a node joined with `--eligible` using a token made with
  `wrendns cluster token create --eligible` (a plain token brings a plain member). The primary
  shares the cluster's signing key with eligible nodes once they connect, so one of them can
  take over. A node that joined with the Helm chart's bootstrap secret (a resolver pod) is
  always an ephemeral member: it can't be eligible or a witness, whatever its settings say.
  Give eligible nodes `--advertise` URLs, so a returning old primary can be reached and told
  to step down.
- **How:** use **Promote this node…** on the Cluster page (admin, live; it asks for your
  password again, and your authenticator code if you use two-factor sign-in), or stop the node,
  run `wrendns cluster promote`, and start it. Through the API, a signed-in session sends
  `password` (and `totp`); an API token with admin scope doesn't need them. It's refused while the primary is up, except
  over an emergency primary: a node that can publish (a Git-managed node, under the `gitops`
  authority) may take over from it while it runs.
- **What happens:**
  - the node takes a new *epoch* and continues from the last version it applied;
  - every node follows it;
  - an old primary that comes back steps down by itself when it sees the newer epoch.
- **Changes the old primary made in the meantime aren't applied anywhere.** They're listed under
  **Conflicts** on that node's Cluster page, with the settings they touched, so you can make them
  again on the current primary.

**Removing a node.** A node that is gone for good stays in the member list as a down node: it
counts as a voter in automatic failover and keeps `WrenDNSClusterPeerDown` firing. This
happens when you rebuild a machine and join it again, because it comes back under a new node
ID. The Cluster page lists such a record as a down node (a record that hasn't connected since
the node you're looking at started appears after about a minute and a half). Remove it:
- **How:** **Remove** on the node's row of the Cluster page (admin), `wrendns ctl remove-node
  <node-id>`, or `DELETE /api/v1/cluster/nodes/<node-id>`. Use the node ID the Cluster page
  shows, not the site name. Add `--dry-run` (`?dryRun=true`) to see what would happen first. It
  works from any node (a replica sends it to the primary) and under a Git config authority,
  since the member list isn't configuration.
- **A node that is up** is refused unless you add `--force` (`?force=true`; the page asks you to
  confirm). Its connection is closed, and every node refuses it from then on, even though its
  certificate is still valid for up to 90 days. Stop it and clear its cluster directory before
  it joins again with a new token.
- **The primary can't be removed.** Promote another node first.
- **Voters:** a removed node stops voting. Automatic failover needs three voters, so removing
  one of three turns it into manual until another eligible node or a witness joins; the answer
  says so.
- **The cluster key:** an eligible node holds a copy of it. Removing the node stops the cluster
  accepting it, but if the machine is lost or can't be trusted, also run `wrendns cluster
  rotate-ca`. For a record whose machine is gone, there is nothing more to do.

**Upgrading a cluster.** Upgrade one node at a time, **replicas first, then the primary**.
DNS keeps answering throughout if your clients have two DNS servers (each node is one).
- Versions one cluster protocol apart work together (N and N−1, either way round), so a
  half-upgraded cluster is fine.
- The Cluster page's **versions** check lists the mix until the last node is upgraded.
- A replica older than its primary keeps working, unless the primary starts using settings
  the older version doesn't know. Then the replica keeps serving its last version, and its
  sync status says to upgrade it.
- Entries made through the API or UI (lists, groups, devices, local names, forwards, upstreams
  and the rest) survive an upgrade and a failover on either side of it. A node that is primary
  after taking over from an older version's primary, or that was already primary in that state
  when it was upgraded, adopts the entries it serves that its own config files don't define as
  its own on its first start or reload (the log says `it adopted them as its own`, with counts by
  kind). Until that has happened it answers any change with 409 and the reason, and changes
  nothing, rather than publish a version without them.

**Certificates renew themselves.** Each node's cluster certificate lasts 90 days, and a node
renews it when fewer than 30 days remain (checked every 6 hours). It keeps its key and node
ID. Nodes holding the cluster key issue their own; others ask the primary over the cluster
link, which signs only for the node asking. A renewal that fails (for example, with the primary
down) is retried every 10 minutes, and shows in the Cluster page's events and in
`wrendns_cluster_cert_expiry_timestamp_seconds`. The certificate check on the Cluster page and the
Helm chart's alert warn below 14 days.

**Rotating the cluster CA.** The cluster CA lasts 10 years. To replace it (a suspected leak of
a node holding the cluster key, or policy), run on the primary while it runs:
```sh
wrendns cluster rotate-ca            # start
wrendns cluster rotate-ca --status   # phase, and which members it waits for
```
The primary drives three steps, each only when every member is ready, so no link breaks and
DNS keeps answering:
1. Every node trusts the new CA next to the old one (sent in the signed configuration).
   Eligible nodes also get the new key.
2. The new CA signs. Every node renews its certificate from it within a minute, keeping its
   key and node ID.
3. Every certificate is from the new CA, so the old one is retired and its key is deleted.

Trust only moves forward. Each node remembers the version of the configuration it last took the
trusted CAs from (the file `cluster/ca.version`, next to `ca.crt`), and ignores the CAs of an older
one. So an old configuration that a former primary sends again after a failover can't make a node
trust the retired CA again, or drop the CA a rotation is adding. A witness follows the rotation
too, with no restart. A node that joins after step 2 gets a certificate from the new CA.

Files in the node's `cluster/` directory that belong to this: `ca.version` (the mark), `ca.retired`
(the CAs that signed here and were replaced: they never sign or get trusted again; written before
`ca.crt` changes, and trust doesn't move while it can't be read), `rotation.lock` (the rotation lock,
below) and `ca.reset` (a short-lived flag from the reset below). Don't edit them by hand.

If a node refuses the primary's CA steps or configuration because the version it holds is wrong
(for example after a forged manifest raised it), run `wrendns cluster rotate-ca --reset-trust-mark`
on that node. It resets the mark, so the node's next configuration from the primary is taken. On a
replica it also resets the version of the configuration it holds (`applied.json` goes back to
version 0; the configuration stays until the primary's next version replaces it), and the running
node picks the reset up without a restart. Use it only for that; it is not part of a normal
rotation. During the switch window, manifests and key shares are accepted only from an eligible
member listed in the registry (or the node joined through before the first manifest arrives),
epoch jumps are bounded against elected/voter-attested epochs rather than peer claims, manifests
with an empty CA bundle go through the same cluster ID, epoch, signing-CA, and order checks, and a
verified switch to the newly promoted CA automatically clears any same-epoch version pinned by the
retiring CA. During a rotation, `--status` lists members on an older build (they take any CA bundle
that verifies, so upgrade them first). One `rotate-ca` run starts a rotation at a time: a second
waits on the rotation lock (an OS file lock on `rotation.lock`), and the primary's steps wait one
tick while it is held. A step the node can't run because it can't open that file is logged once a
minute.

A member that's away holds the rotation until it's back; the Cluster page shows the rotation
and whom it waits for. Ephemeral members (resolver pods) don't hold it up. A node that's away
for the whole rotation can't connect afterwards and must join again with a token. Join tokens
made before a rotation pin the old CA, so make new ones afterwards.

Rotation helps when the cluster key may have leaked but hasn't been used. Whoever holds the
current key can sign configuration and rotate trust to a CA of their own, exactly as the
primary does. If that may already have happened (configuration or a rotation you didn't make),
re-create the cluster: `wrendns cluster init` on one node, and join the others with new tokens.

**Automatic failover (with a witness or three eligible nodes).** Two nodes can't tell "the
other node is down" from "the link between us is down", so automatic failover needs a third
vote: another eligible node, or a **witness**, a tiny vote-only process that can run on a NAS,
router, or small VM.
```sh
# On the witness host (a config with [node] data_dir and [cluster] listen is enough):
# The token from `wrendns cluster token create --witness` on the primary.
wrendns cluster join <token> --witness --advertise https://witness.lan:8443 -c witness.toml
wrendns cluster witness -c witness.toml      # run it as a service
# On the primary (a running one adopts it with no restart):
wrendns cluster set-failover auto
```
- **Turning it on needs no restart, and the order doesn't matter.** Run `set-failover auto` on
  the primary of a running cluster at any time: the primary takes the mode up within a second,
  signs it into its next record, and renews its lease at once, in the epoch it already has. A
  replica stands for election only after it has seen a lease from the primary and that lease has
  lapsed, so a primary that has just adopted `auto` is not deposed, and a replica that has never
  seen a lease (the cluster has only just turned `auto` on) waits for one. A replica that sees no
  lease at all (for example `auto` was set while the primary was already down) doesn't stand; promote
  one by hand with `set-failover manual`, `promote`, then `set-failover auto` again.
- **How it decides:** every eligible node and witness is a voter. The primary renews a 15 s
  *lease* with a majority every 5 s, and publishes only while the lease holds. If it disappears,
  the eligible nodes wait for the lease to run out, and one is elected by a majority vote in a
  new epoch, typically within 15–25 s. The fallback below makes the usual case quicker.
- **The fallback (REQ: CLU-005, T24.46, ADR-1130):** the primary names one replica as its
  *fallback* in each lease renewal. The fallback is the node that stands first if the primary
  fails. The Cluster page marks it with a **Fallback** badge on its row, and the Failover line
  shows the site and the time it was named. The primary chooses the fallback by itself. It takes
  a replica that is up, not in maintenance, still granting its vote and most caught up with the
  configuration. A Git-managed replica comes first when the configuration comes from Git. The name
  moves when the fallback falls behind for longer than 15 s, or stops granting its vote. Each move
  is logged as a **Fallback named** event. It is not an alert. Nothing is stored: a restarted
  primary names a fallback again at its next renewal. You do not set the fallback. A replica
  shows the fallback it last heard in a renewal it granted, while that renewal still matches its
  vote, so the Cluster page on a replica may show none for a moment after an election. Under
  manual failover nobody stands automatically, and the line says so; only the primary names a
  fallback then, and the promotion plan of a replica repeats the name it last heard.
- **What a failover does now:** when the primary's lease runs out, the fallback stands at once.
  The other replicas wait a further 2.5 to 3.5 s before they try, so they do not race it. If the
  fallback's first try fails, it tries again every quarter second for up to 20 s. A replica whose
  try fails gives up its own claim at once, so a split vote does not hold the cluster for another
  full lease. The votes and the leases work as before: a voter grants one vote per epoch, and at
  most one node can write at a time. In the simulator's tests, a new primary was writable about
  one second after the lease ran out.
- **A witness on the Cluster page:** a witness only votes (REQ: CLU-009), so its row says
  "witness, votes only" and shows *not applicable* for configuration, secrets and DNS. It shows
  whether it is up and linked, its version and uptime, and its vote: when it last answered the
  primary's vote request or lease renewal, and the epoch it voted in. It is never "behind" or
  "not serving", and the Health checks, rollouts and Compare leave it out for those. One that
  is unreachable still fails the "nodes up" check and raises the `node_down` health reason and
  alert, because automatic failover needs its vote.
- **Every voter reaches every other voter** (REQ: CLU-005, T24.38). Voting needs a link
  between each pair, so the nodes keep one beside the one a replica holds to the primary: a replica
  that moves to another replica while the primary restarts, and back when the primary answers,
  keeps its voter links. The Cluster page's Failover line counts the voters this node reaches, and
  shows a warning (the **Voter links** check on the Health tab) when one voter's link has dropped
  three or more times in ten minutes: it is up now but can't be counted on, so look at the network
  between the nodes. A drop counts only when the link ended while both nodes' processes stayed
  up: each node says which process it is (a random id, new at each start) when a link comes up,
  so a voter that comes back as a restarted process, and this node's own restart, are not
  counted, and a rolling upgrade raises no warning. A voter that is down and not back yet counts
  one drop until it returns. A node on a version older than this check sends no id; its drops
  count as before (a restart is one drop), and its upgrade is seen as a restart. The log's
  `cluster: the main link ended` lines say how long a replica's link to its primary, or to the
  replica it moved to, lasted and why it ended. Before this fix a rolling restart (replicas, then
  the primary) could leave two replicas with no usable link to each other for good: the Failover
  line then read "2 of 3 voters reachable" and the replicas kept moving between the primary and
  each other; a restart of the replica that shows it (or of the other) cleared it.
- **Never two primaries writing:** a voter votes once per epoch and won't vote for anyone else
  while the lease it granted runs. A primary that loses its majority (for example, cut off by a
  network split) stops taking changes before anyone else can be elected. Proven by a simulator
  that runs 10,000 random partition, crash, and clock-drift schedules on every CI run.
- **Clock changes don't matter.** Leases are timed on a clock that never jumps, so a Pi (no
  battery-backed clock) setting its time from NTP after boot, or a machine resuming from sleep,
  can't cut a lease short. A voter that restarts keeps any lease it granted for a full 15 s.
- **DNS never waits for any of this.** Every node keeps answering from its last configuration;
  only configuration changes pause (503) until a primary with a lease exists.
- **Seeing it:** the Cluster page's **Failover** line (voters reachable, the lease, the latest
  vote) and the `failover` check. Metrics: `wrendns_cluster_primary`, `wrendns_cluster_epoch`,
  `wrendns_cluster_failover_auto`, `wrendns_cluster_lease_held`.
- **A node that is asked too much says "busy".** A node answers a bounded number of requests
  from its peers at once, per peer and over all peers, with separate room for state-changing orders, the election's own
  messages and a resolver pod leaving. A request over the bound is answered "busy" and the
  peer tries again later (a federated read then lists the node as one that didn't answer, a
  vote is asked again in the next round). `wrendns_cluster_rpc_busy_total{lane}` counts them
  (`reads`, `orders`, `control`, `leave`) and the log says so once a minute per lane. An order
  (a forwarded change, an update step) answered busy is sent again a few times by the sender
  and then fails like any other failed call, so a change made through a busy replica can answer
  an error once. On a healthy cluster
  it stays at 0; a rising `reads` count means a peer is asking for more than its share.
- **Automatic failover before the first version.** A cluster that turns automatic failover on
  right after nodes joined, before they applied a first configuration version, elects its
  primary: a voter that holds no member list yet answers the node it joined through. Once it
  has a member list, the list decides.
- **A node that wins but can't save its role** (a failing disk) steps down and waits 30 seconds
  before it stands again, then 60, doubling up to 8 minutes, so a healthy node can be elected.
- **Manual promotion is refused while automatic failover runs**; `wrendns cluster
  set-failover manual` on the primary switches back. With fewer than three voters, `auto` acts
  as `manual`, and the Cluster page says so.
- **Under a Git config authority,** an elected node that isn't Git-managed becomes an emergency
  primary: it keeps the cluster coordinated on the last version. While a Git-managed node is
  up, the other nodes leave the election to it (they still vote), so the emergency primary
  exists only while no Git-managed node can be primary. When one is back, it takes the role
  back through the election: it asks the emergency primary to hand over (see *Where
  configuration comes from*, below).

**Configuration from a Git repository.** The cluster can take its shared settings
(upstreams, lists, groups, devices, records…) from one file in a Git repository. The primary
fetches it, checks it, and hands it to every node, so all nodes serve the same commit:
```toml
# On every node that may become primary:
[cluster.git]
repo = "https://github.com/me/homelab"
ref = "main"                              # branch, tag, or commit
path = "wrendns/shared.toml"             # the shared settings, in WrenDNS's format
# credentials_file = "/etc/wrendns/git-token"   # private repositories: a token, or user:password
# credentials_ref = "git-token"                 # or a stored secret set on the Cluster page
# poll_secs = 60
# webhook_secret_file = "/etc/wrendns/git-hook" # then add a push webhook to /api/v1/hooks/git
# webhook_secret_ref = "git-hook"               # or a stored secret (16+ characters)
# require_signed = true                          # only SSH-signed commits by...
# allowed_signers_file = "/etc/wrendns/allowed_signers"   # ...these keys (git's format)
# allow_rewind = false                           # refuse force-pushes and rewinds
# max_bytes = "1MiB"                             # largest file; at most 64MiB
```
- **Limits:** `repo` is an `https://` URL; plain `http://` is accepted only when the host is this machine (`127.0.0.1`, `localhost` or `[::1]`, with an optional port and no user name), for testing. `max_bytes` (default 1 MiB) is at most 64 MiB, because a fetch reads up to 16 times it in all: each instruction of a packed object is checked against the size it declares as it is applied, the pack as a whole has a byte and an object budget, and it is read on a thread of its own after the response is released. A file must be a regular file (not a link or a submodule).
- **Safe by default:** a commit is used only if its file loads and validates (merged with
  each node's own settings), and it descends from the commit in use. Anything else is
  refused: the cluster stays on the last good commit, and the Cluster page, the event log,
  and the `WrenDNSGitCommitRefused` alert say why.
- **Signed commits:** with `require_signed`, only commits SSH-signed by a key in
  `allowed_signers_file` are accepted (`git config gpg.format ssh`; Ed25519 keys).
- **Webhook:** point the repository's push webhook at `https://<node>/api/v1/hooks/git` with
  the secret from `webhook_secret_file` or `webhook_secret_ref` (stored secrets must be at least
  16 characters). Changes then apply within seconds, not at the next poll. A refused webhook
  gets a plain 401 (the log says why: a wrong signature, an unreadable file or missing secret),
  and an empty secret file refuses every webhook.
- **Outages don't matter to DNS:** with the repository unreachable, every node keeps serving
  the last commit (`wrendns_cluster_git_failing` and an alert after 15 minutes).
- **What you see:** the Cluster page shows the repository, the commit in use (author,
  message, signer), each node's commit, and the status of the Git credentials and webhook
  secret. When `[cluster.git]` uses `credentials_ref` or `webhook_secret_ref`, admins can set
  or replace those stored secrets right on the Cluster page (even under GitOps authority,
  since secrets are replicated state, never in Git). File-backed credentials stay read-only.
  `wrendns_cluster_config_commit{commit=…}` on every node should be the same.
- **Changes go through Git:** with a Git source the cluster is GitOps-managed, so the UI and
  API don't change shared settings (409 `gitops_managed`).
- **Failover:** any eligible node with the same `[cluster.git]` can take over and keep
  following the repository. A node configured with a different repository, ref, or path
  refuses to fetch, since the cluster is pinned to its source.
- No `git` program is needed: WrenDNS speaks Git's protocol over HTTPS and fetches only
  that one file.

**Where configuration comes from (config authority).**
- **Choosing it:** `wrendns cluster init --config-authority gitops` (or `wrendns cluster
  set-authority gitops` on the primary, then restart) says the cluster's configuration comes from
  Git.
- **What it changes:**
  - only nodes whose own configuration is Git-managed (`[cluster] config_source = "gitops"`,
    set for the Kubernetes node by its Helm values) may then publish it;
  - configuration changes through the API or UI are refused on every node (409
    `gitops_managed`), with one exception: an admin can delete, on the primary, a stored event
    sink or OTLP export that the node left out at load because its URL holds a credential (see
    [Event sinks](#event-sinks));
  - another node can only be promoted as an *emergency* primary, which keeps the cluster
    coordinated on the last version and publishes nothing new until a Git-managed node is back.
    When one is back, it takes over by itself after a minute (an eligible, Git-managed node
    that sees the emergency primary up), and the emergency primary steps down. With
    `failover = manual` you can also promote it right away from its Cluster page or with
    `wrendns cluster promote`.

  The default is `api`: the primary's own file and UI.

- **Taking over with automatic failover.** With `failover = auto` a role can't be set by hand
  (the votes decide, and a promoted node would hold no lease, so it couldn't publish). The
  Git-managed node takes over through the election instead: after seeing the emergency primary
  up for a minute, it asks that node to hand over. The emergency primary stops renewing its
  lease, keeps answering DNS, and the Git-managed node is elected within the usual 15 to 25
  seconds (configuration changes wait for that, DNS doesn't). Nodes that aren't Git-managed
  don't stand in that election. If the Git-managed node can't win (for example it hasn't
  received the cluster key yet), the emergency primary keeps the role after a minute and is
  asked again later; the Cluster page's event list shows `takeover` and `handover` events.
  Only an eligible, Git-managed node that is up can ask.
- **Which failover mode?** With the `gitops` authority only a Git-managed node can publish, so
  `manual` failover is enough for many clusters: replicas keep serving the last version while
  that node is away, and you promote an emergency primary only if you need the cluster
  coordinated for a long outage (certificate renewal waits for a primary). `auto` does that
  without anyone present, and the Git-managed node takes the role back by itself.

Run these as the user wrendns runs as (`sudo -u wrendns` for native installs,
`docker compose exec wrendns` for Compose), then restart wrendns.

```sh
# On the first node: create the cluster. List every URL other nodes might use to reach it.
wrendns cluster init --name home --advertise https://10.30.3.2:8443 --site home-pi

# Still on the first node: a join token (reusable until it expires; treat it like a password).
wrendns cluster token create --ttl 1h              # brings a plain member (follows, can't be promoted)
wrendns cluster token create --ttl 1h --eligible   # may bring a node that can be promoted
wrendns cluster token list              # the tokens still valid: their IDs and expiry
wrendns cluster token revoke 3f9c2a1b7d0e   # stop one early (nodes that joined stay members)

# On the joining node: join, then restart it.
wrendns cluster join tt_join_... --site k8s

# On any node: this node's identity.
wrendns cluster status
```

- **The cluster port** is `[cluster] listen` (default `0.0.0.0:8443`). It opens only once the node
  is in a cluster. Only the first node's port must be reachable: joining nodes connect out
  to it, so they can sit behind NAT. If you also serve DoH on 8443, change one of them
  (`wrendns config check` warns about the clash).
- **Trust:** the token carries the fingerprint of the cluster's CA, so a joining node can't be
  tricked into joining another server; the token's secret proves the node may join. Each node
  gets a certificate valid for 90 days.
- **State** lives in `<data_dir>/cluster/` (keys are readable only by their owner). Removing
  that directory takes a node out of the cluster.
- **The Cluster page** (and `GET /api/v1/cluster`) answers "is the cluster healthy and
  serving?" on any node. It shows:
  - every node's role and site, whether it's up, its link and round-trip time;
  - each node's configuration version and how far and for how long it's behind;
  - whether each node is serving DNS (ready, queries per second, SERVFAIL share, upstream p90),
    its version, uptime, and certificate expiry;
  - six checks (peers up, primary present, in sync, no sync errors, serving, certificate) with
    what to do when one fails;
  - a timeline of joins, connections, published and applied versions, and failures.

  The cluster's summary stays at the top; the rest is in tabs: **Nodes** (the topology and the
  node table, with Maintenance…), **Health** (checks, conflicts, machines), **Rollouts**
  (staged rollouts and versions), and **Events**. A tab with something wrong says so (failing
  checks and conflicts, a version baking or a pin, failures in the last hour), and a pin shows
  on every tab. The tab is in the address (`#/cluster?tab=health`), so it can be linked. The
  page refreshes every 5 seconds.
- **Metrics:**
  - `wrendns_cluster_peers{state}`;
  - per peer: `wrendns_cluster_peer_up`, `wrendns_cluster_peer_rtt_seconds` and
    `wrendns_cluster_peer_config_lag`;
  - this node: `wrendns_cluster_config_seq`, `wrendns_cluster_behind_seconds`,
    `wrendns_cluster_sync_error` and `wrendns_cluster_cert_expiry_timestamp_seconds`.

  The Helm chart's PrometheusRule alerts on a peer down for over a minute, configuration behind
  for over 30 s, failing syncs, and a certificate within 14 days of expiry.

### Compare nodes
**Cluster → Compare** puts every node side by side over the same window (1 hour to 30 days), for when "something seems odd with that node":
- One row per measure: queries per second, the SERVFAIL share, the slow share (answers over the latency objective's threshold), the share answered from the cache, the share of upstream exchanges that failed, p50 and p99. Each cell has the window's number and a sparkline; the sparklines of a row share one scale.
- **A node that deviates is outlined**, with one line saying how and since when. With three or more nodes, a node is odd when it sits at least 3 robust standard deviations (from the median and MAD of the *other* nodes, with a floor) away from them and its own 95 % interval leaves their median out. With two nodes, it's odd when the two 95 % intervals don't overlap by a clear margin, and the worse one is marked. **Since** is when its excess over the others began.
- **A grey note** says when a node only looks worse: the same number of failures as the others on a much smaller base, such as a Pi with a tenth of the traffic.
- **Table** shows the same numbers with their 95 % intervals, such as `0.04 % (0.02–0.06 %)`: a wide interval means few answers. **Open in dashboard** opens the dashboard for that node alone. On a phone, pick one measure at a time.
- The tab says **1 odd** from any tab of the Cluster page. It's a lens, not an alarm: it doesn't change the health icon or alert. Nodes that don't answer are listed and the rest compared; one node alone has nothing to compare.
- `GET /api/v1/cluster/compare?from=-24h` and the MCP tool `compare_nodes` return the numbers and the findings. Grafana's **Nodes** row has the SERVFAIL and slow shares by node and a table that highlights a node with little traffic.

### Replicated secrets

A secret entered in the UI (see [Stored secrets](#stored-secrets)) is kept by **every full
member** of the cluster: the primary and each replica that isn't a resolver pod or a witness.
Each member holds it encrypted under its own key ([`docs/secrets.md`](secrets.md#replication-in-a-cluster)).

- **Set it anywhere.** A secret set on a replica goes to the primary first, so the primary is
  the one place a change is made; the replica's copy follows within seconds.
- **Deleting** a secret leaves a tombstone, so a member that was offline learns of it when it
  comes back. A delete is refused while any member's field still names the secret (`secret_in_use`).
- **A deletion stays.** If a new primary lists a secret this node deleted as live with a stamp
  older than the deletion (a write the deletion superseded), the deletion is kept and the name is
  reported as a conflict (audited as `secret.conflict`). Delete it again on the primary to settle
  it. A secret created again on the primary after the deletion replicates as a new value.
- **Partitions keep the last set.** A member that can't reach the primary keeps the secrets it
  has. Nothing is removed because it went missing from an answer.
- **Failover moves nothing.** A replica promoted to primary keeps every secret; a member that
  was behind on the old primary catches up from the new one.
- **Resolver pods hold none.** A Kubernetes resolver pod never gets a stored secret: an
  integration that needs one there uses a file, or runs on a full member.
- **Every node shows the same list.** `GET /api/v1/secrets` (Settings -> Integrations & secrets, **Cluster
  members**) lists, for each stored secret, every full member of the cluster with the stamp it holds and
  whether it has it (`applied`), can't read it (`unreadable`), holds an older or newer version (`behind`,
  `ahead`), lacks it (`missing`) or didn't answer (`unknown`). Whichever node you ask asks every other
  full member for its stamps and health, so the primary and a replica show the same thing; no value or
  ciphertext crosses the cluster for it. A member that is offline, or an older version that can't answer,
  is `unknown` and named in `missingNodes` (the list is the asking node's own, marked `stale`, when the
  primary is among them). A resolver pod and a witness are listed as holding none, by design. A full member
  that lacks a secret shows a warning (`warnings`), and after a minute raises the health reason
  `secret_not_held` (degraded, never severe: DNS doesn't use a stored secret). The newly elected primary
  reads a router with its own copy of the key within one poll interval of the election.
- **The Cluster page** has a Secrets column per node: its head (`epoch.seq`), the head it has
  applied from the primary, whether it's in sync, and how many secrets it can't read here or
  holds only as the primary's "held" copy.

A node that **joins** a cluster offers its own stored secrets to the primary, which takes the
ones the cluster doesn't hold. Where the cluster holds a secret of the same name, the node's own
copy is kept (shadowed, not used). It comes back when the cluster removes this node, which purges
the cluster's copies. A full member keeps its copies until then: nothing else purges them.

If a primary loses its key, the replicas keep their secrets; the primary refills its own from a
replica that holds every one of them at the same stamp. Until then it reports the store locked
and refuses secret writes, and DNS is unaffected.


**Testing a cluster.** `deploy/cluster3/` runs a primary and two replicas in containers and checks joining, replication, forwarding, secrets, routers, the network-inventory settings, federated reads, failover, and rolling restarts. It's a throwaway test cluster, separate from any node you run (see its README). CI runs it on every change to the cluster code.

## Taking a node down for maintenance
Swapping a Pi's SD card, moving a box, or upgrading a node by hand: put the node in maintenance
first. For a bounded time (an hour by default, a day at most) it:

- **reports not ready:** `/readyz` answers 503 with `{"ready":false,"reason":"maintenance"}`, so
  load balancers and Kubernetes stop sending it new queries;
- **keeps answering** every query that still arrives (a router's secondary DNS entry, a device
  with the address typed in): no listener closes;
- **is left out** of alerts (`node_down`, `sync_lag`, `probe_failing`, `cert_expiring`,
  `disk_full`, and its share of `servfail_rate`), the health level, and the Cluster page's
  checks; an alert about it that was firing resolves with "(maintenance)";
- **isn't elected** primary (it still votes);
- **stays in maintenance across a restart:** the window is in `<data_dir>/maintenance.json`,
  so a node rebooted inside it comes back not ready until the window ends or someone ends it.

Everything else carries on: the cache, lists, replication, the query log, probes (they keep
measuring), the API and UI. The Cluster page, `cluster_status`, and the health panel show the node,
its window, and its real figures the whole time.

```sh
wrendns ctl maintenance start --for 30m --reason "SD card swap"           # this node
wrendns ctl maintenance start --for 2h --reason "kernel upgrade" --node pi   # another node
wrendns ctl maintenance status
wrendns ctl maintenance end --node pi
```

Or on the Cluster page: a node's **Maintenance…** (how long, why) and **End maintenance**.
Over the API it's `POST /api/v1/nodes/{id}/maintenance` with `{"forSecs": 1800, "reason": "…"}`
and `DELETE` to end it (`id` is `local`, or a node's ID, site, or pod name). Maintenance is the
node's own state, not configuration: any node passes the request to the node it's for (a node
that's down answers 503 `node_unreachable`), it works in a GitOps-managed cluster, and it's
audit-logged as `node.maintenance.start` and `.end` on that node. AI agents use
`start_maintenance` and `end_maintenance` (`ops:maintenance`, at most 2 hours). Starting again
replaces the window. `[node] maintenance_default_secs` sets the default length.

**The primary.** Under automatic failover with another eligible node online, maintenance on the
primary hands the role over first: the primary stops renewing its lease, another node is elected
within the lease window (configuration changes pause for about 30 s, as in any failover), and the
old primary follows for the rest of the window. The form shows this as a checked box
("hand the primary role to another node first"; `handover: false` over the API keeps the role).
In manual failover, or with no other eligible node online, the primary stays primary and keeps
publishing; the answer says so. Promote another node first if you're taking it offline.

**Kubernetes.** One readiness probe serves every Service that selects a pod. A resolver pod in
maintenance leaves the DNS Service, which is the point. The controller pod in maintenance also
leaves the API Service: use another node's UI or `kubectl port-forward`. A StatefulSet rollout
waits for readiness, so a pod in maintenance holds a rollout until its window ends. The chart's
startup probe asks `/readyz?startup=1`, which leaves maintenance out, so a pod restarted inside
its window isn't killed for it. For routine controller work, `kubectl drain` and rollouts remain
the usual path; maintenance mode is for the Pi and individual pods.

**Docker Compose.** The healthcheck uses `/readyz`, so the container shows as unhealthy during
maintenance (Compose doesn't restart it for that).

**Alerts and metrics.** An alert rule with `when = "maintenance"` tells a destination when a node
enters maintenance and when it leaves (not in the defaults). `/metrics` has
`wrendns_node_maintenance` (0/1), `wrendns_node_maintenance_until_seconds`, and
`wrendns_node_maintenance_total`, plus `wrendns_cluster_peer_maintenance_until_seconds{node,site}`
for peers. The Helm chart's node alerts leave out a node whose last reported window is still open
(also when it stopped reporting), and the Grafana dashboard has a **Maintenance** timeline.

A node that's really failing during its window stays quiet until the window ends: keep windows
short.

### Entries made through the API after a failover
Upstreams, lists, groups, devices, local names, forwards, quick rules and the other entries made
through the API or UI are stored on the primary that took the write and published with every
version. A node that takes over as primary adopts them as its own (the primary's last published
set, once per version it inherits), so afterwards you can edit or delete every one of them on
the new primary, none comes back, and a node that returns with older entries of its own has them
replaced by the cluster's. If the node that took over runs from a version published by an older
primary (a release before this hand-over existed), it holds nothing of the old primary's entries
as its own. It adopts them from what it serves, once, when it takes over or starts as primary in
that state: every entry of that version that its own config files don't define becomes its own
(marked `adopted:<version>`), and it publishes them with the next version, so a later failover
keeps them. An entry its config files define stays the file's: edit it in the file, or with an
override through the API. A change that arrives before the adoption could happen (the data
directory can't be written, say) is refused with 409 and nothing changes.

## Failover drills
Your router hands devices two DNS servers, say the Pi and a second machine. On a healthy network
a device only ever uses its first one: most systems switch to the second only when the first stops
answering. So nothing shows whether the second one works for every device, until the day the Pi's
SD card dies. A **drill** finds out on purpose, for a short time.

For 15 seconds to 5 minutes (60 by default), one node stops answering the devices you choose
(some devices, a group, or everyone) while the other nodes keep serving:

- **UDP queries get no answer** and TCP and DoT connections are closed without one: to a device,
  the node looks dead. DoH and DoQ queries get no answer (their connections stay open, since
  other queries share them). Each such query is logged with the status **drilled**.
- **Never left unanswered:** the node itself (`127.0.0.1`, `::1`: its probes and local programs),
  its infrastructure (the default gateways, `WRENDNS_NODE_IPS`, `[clients] infrastructure`), the
  cluster's nodes, and [excluded](#keeping-names-and-devices-out-of-the-log) devices.
- **It's a maintenance window too:** the node reports not ready, its alerts pause, and a primary
  hands its role over first (as for [maintenance](#taking-a-node-down-for-maintenance)). Unlike
  maintenance, **a restart cancels a drill**: the node comes back answering everyone.

Every node keeps a record of who asked it while the drill runs, including nodes the drilled one has
no direct connection to (a resolver pod only talks to the controller, and a node outside
Kubernetes to no resolver pod): the primary passes the notice and the request for the records on
to them. A minute after the drill ends, the
drilled node gathers them into a **report**:

| Verdict | Meaning |
|---|---|
| **followed** | another node answered it after its first unanswered query, before the drill ended or within 5 seconds after: its second server works. With the time it took (`timeToFailoverMs`). |
| **stuck** | 3 or more unanswered queries and no such answer: it has no working second server, or its second server is the same node. |
| **quiet** | nothing unanswered, or too little to tell (it may have been idle, or asked only the other node). An answer elsewhere after the drill is over proves nothing: the drilled node answers again by then. |
| **elsewhere** | not targeted, but it asked another node during the drill: for information. |

**Coverage** is followed / (followed + stuck). Fifteen minutes after the drill, the report also
says whether each device that followed **came back** to the drilled node or **stayed** on the other
one (Windows stays for about 15 minutes; that's normal).

Start small: one device of your own for 30 seconds, then a group, then everyone. Devices without
a working second server lose DNS for the drill's length.

**REFUSED instead of silence.** With `"mode": "refused"` (the form's "REFUSED at once"), the
node answers its targets REFUSED (extended error 14, "failover drill") instead of nothing. It's
faster: no device waits out a timeout. It's also less realistic: some devices try their next
server on REFUSED, others just fail the lookup, so a device that is `stuck` here may still fail
over from a dead server. Use the default for the real question.

**Every month, at night.** A `[drill]` section schedules drills:

```toml
[drill]
schedule = "monthly"      # "off" (the default)
nodes = ["home-pi"]       # the nodes that drill themselves: sites, pod names, or node IDs
for_secs = 30             # 15 to 300
hour = 3                  # local hour it starts in
tz = "Europe/Berlin"      # default: the system's zone
# group = "iot"           # or clients = ["192.168.1.20"]; neither: everyone
# mode = "refused"        # default "drop"
```

Each named node drills itself once a month, during that hour, on a day in the first week picked
from its name and the month (so the day moves, and two nodes rarely share it). It tries once a
minute through the hour; if a precondition fails all hour, it skips the month. It never drills
within 7 days of another drill on the same node. To get the report, add an alert rule with
`when = "drill_report"` (it covers drills started by hand too), for example to an email
destination.

```sh
# on the Cluster page: a node's Drill… (how long, whom, why), Preview, then Start drill
curl -X POST https://pi:8443/api/v1/nodes/pi/drill?dryRun=true -d '{"forSecs":30,"targets":{"clients":["192.168.1.20"]},"reason":"does the second server work?"}'
```

A drill is refused (409 `drill_refused`, with the reason) when no other node is ready and
answering (a drill would be an outage), the node is in maintenance, a drill ran in the cluster in
the last 10 minutes, a rollout is baking or the cluster is pinned, or health is severe. Unknown
targets, or targets no device seen on the node in the last hour matches, are 422 `drill_targets`.
`?dryRun=true` runs every check and lists the devices without dropping anything. `DELETE
/api/v1/nodes/{id}/drill` ends it early (the report still comes); the **Drills** tab on the Cluster
page lists every node's reports (`GET /api/v1/drills`, `GET /api/v1/drills/{id}`). Drills are
audited as `drill.start` and `drill.end`, leave `drill.started` and `drill.ended` markers on the
charts, and need an operator; AI agents plan one with `plan_failover_drill` (the `ops:drill`
scope, which no token has by default) and read reports with `drill_report`. At privacy level 2 and
above, reports have counts only.

**Kubernetes.** A drill on a resolver pod behind one balancer address tests the balancer, not the
devices: they never see a server change. The pod reports not ready, the Service stops sending it
queries, and the report's `balancerSwitchMs` says how long that took: about 4 seconds with the
chart's readiness probe (every 2 seconds, 2 failures). For two real servers (the Pi and the
cluster's address), drill the Pi.

**Metrics.** `wrendns_drill_active`, `wrendns_drill_dropped_total`,
`wrendns_drill_last_coverage_percent`, `wrendns_drill_last_stuck`,
`wrendns_drill_last_failover_ms{quantile}`, and `wrendns_drills_total{result}`. A drill never
changes the health level. An alert rule with `when = "maintenance"` hears about drills too (the
reason starts with "failover drill").

**Which servers devices use.** In the Advanced view, the Clients page has a **Servers** column:
each device's queries per node over the last week, and its share on the node it uses most ("mostly
pi", "both"; `GET /api/v1/clients/affinity?window=7d`). A device that has only used one server
may still have a second one configured; most systems use their first server until it stops
answering. Run a drill to find out.

**The schedule** (T27.11): the Cluster page shows the scheduled drills (`[drill] schedule`: off, or once a month on the nodes named in `nodes`, at `hour`). Admins change it there; the scheduler reads it at each check, so no restart is needed. API: `PUT` and `DELETE /api/v1/drill-settings/default`.

## Rolling a change out in stages
A bad change (a typo in an upstream, a list that blocks the bank) normally reaches every node
within seconds. With **canary nodes** set, a change reaches them (and the primary) first, and
every other node only after a **bake** of 5 minutes, and only if nothing went wrong meanwhile.
If something did, the cluster is **pinned** to the version before the change (next section)
and you're told why, while the other nodes never saw the bad version.

**Off until you set it.** `[cluster.rollout] canaries` is empty by default: changes reach
every node at once, as before. Name canaries in **Settings → Cluster → Staged rollouts** (a
picker with the cluster's nodes, each site, and "resolver pods"), in the config file, or in
the Helm chart's `cluster.rollout`:

```toml
[cluster.rollout]
canaries = ["ephemeral"]   # node IDs, "site:<name>", or "ephemeral" (the Kubernetes resolver pods)
bake_secs = 300            # at least 5
servfail_pct = 5           # fail when the canaries' SERVFAIL share is over max(before + 2 points, this)
require_traffic = false    # true: keep baking until the canaries answered 50 queries, then judge
max_bake_secs = 3600       # the longest bake (with require_traffic, or waiting for a canary to apply)
fail_on_disconnect = true  # a canary gone for a minute after applying fails the change
history = 20               # versions the primary keeps for pinning back to
```

`[cluster.rollout]` is shared, so every node knows the canaries. A change to these settings
is published at once and never staged itself, so a bad canary list can always be fixed.

**The primary runs a change at once.** It's where the change was made, and it serves the
version it publishes, so it's judged with the canaries. During the bake the Cluster page says
"version 125 runs on k8s-resolver-0, k8s-resolver-1 and the primary; the others stay on 124".

**The guard.** Every 5 seconds the primary looks at what each canary reports in its heartbeats.
These fail a version at once:
- a canary that can't apply it;
- a canary not ready for 15 seconds after applying it;
- a canary whose listener checks fail after applying it;
- a canary gone for a minute after applying it (with `fail_on_disconnect`).

The SERVFAIL share of the canaries and the primary during the bake is compared with their share
in the same length of time before it, as soon as there are 50 answers: the version fails when
it's over `servfail_pct` and over the earlier share by more than 2 points, so a bad change is
usually pinned back seconds after it went out, before the bake ends. A version passes at the end
of the bake. With fewer than 50 answers by then there's nothing to compare: it passes (only the
checks above apply), unless `require_traffic` keeps it baking until there are 50, or until
`max_bake_secs`, when it fails.
Latency isn't judged: a Pi and a Kubernetes pod differ too much for "slower than before" to mean
anything.

A pass gives the version to every node, as a new version number with the same content. A fail
pins the cluster to the version before it, fires the `rollout_failed` alert, and records the
reason and the readings with the version.

**Promote or abort by hand.** On the Cluster page while a version bakes: **Promote now**
(everyone gets it without waiting) or **Abort** (pin to the version before it; the primary and
the canaries ran the change, so they go back too). Both need an admin.

**Good to know:**
- **A newer change during a bake** replaces the version baking: the canaries get the newer one,
  and the bake starts over.
- **Users, tokens, and the member list** wait for the bake to end before they're published (a
  version for everyone would carry the canary's configuration).
- **No canary online:** a change waits up to a minute after the primary starts (a canary may
  still be reconnecting), then goes to every node at once ("rollout skipped: no canary online"
  in the log and on the Cluster page). Canaries set but none online for 10 minutes is the
  health condition `rollout_stuck`: changes are reaching every node without a bake.
- **A restart of the primary during a bake** starts the rollout over.
- **Older nodes** (from before this release) are never canaries, even when their site is named:
  they get each change after the bake.
- **Kubernetes** (`mode: scaled`): with `canaries: [ephemeral]` the resolver pods take each change
  at once with the controller, under the guard's watch, and nodes outside Kubernetes (a Pi that
  joined) wait out the bake. A pod rescheduled during a bake counts as a canary gone; unpin to
  try again.

```sh
wrendns ctl rollout status     # the version baking, the canaries and what each runs, the time left, the guard
wrendns ctl rollout promote
wrendns ctl rollout abort
```

Over the API: `GET /api/v1/cluster/rollout`, `POST /api/v1/cluster/rollout/promote` and
`/abort` (admin; audited as `rollout.promote` and `rollout.abort`); the settings are
`PUT`/`DELETE /api/v1/cluster/rollout-settings/default`. AI agents read `rollout_status`.

**Metrics** (the primary reports them): `wrendns_cluster_rollout_stage` (1 while a version
bakes), `wrendns_cluster_rollout_info{version,started}`, and
`wrendns_cluster_rollouts_total{outcome}` (`started`, `promoted`, `failed`, `aborted`,
`skipped`, `pinned`, `unpinned`). The Helm chart's PrometheusRule has `WrenDNSRolloutFailed`.

## Pinning the cluster to a version
A pin makes every node serve an older version again: its shared configuration and its filter
snapshot. The guard pins by itself when a rollout fails; an admin can pin any kept version.

- **A pin is a new version.** Pinning to version 124 publishes, say, version 131 with 124's
  content (version numbers never go backwards), and the primary serves it too.
- **While pinned, changes wait.** Configuration changes (the UI, the API, agents' plans) answer
  409 `cluster_pinned`, with a `diff` of what the pin holds back (JSON Patch, and in the hint one
  sentence per section). A dry run still works. A Git source keeps checking the repository but
  publishes nothing; list updates still download, but no new filter snapshot goes out.
- **It's loud.** A banner on the Cluster page (pinned to what, since when, by whom, why, and what
  it holds back), the health condition `cluster_pinned`, and the alert `cluster_pinned` (a rule
  with `when = "cluster_pinned"`; the Helm chart's `WrenDNSClusterPinned` fires after an hour).
- **It survives failover.** A replica promoted to primary keeps the pin, and keeps serving the
  pinned version until someone unpins it there.
- **Unpin** publishes the current configuration again, through a staged rollout when canaries are
  set. A pin doesn't rewrite your files, the entries made in the UI, or Git: undo the bad change
  there (the diff says what it was), or right after unpinning, while the new version bakes on the
  canaries.

On the Cluster page: the **Versions** table lists the kept versions (when, what made each, its
outcome and the guard's readings), with **Pin…** on each (a reason, then a preview of what
changes on every node). The pin banner has **Unpin**.

```sh
wrendns ctl versions                                           # newest first; * = what every node runs
wrendns ctl pin 3.124 --reason "the new list blocks the bank" --dry-run
wrendns ctl pin 3.124 --reason "the new list blocks the bank"
wrendns ctl unpin
```

Over the API: `GET /api/v1/cluster/versions`, `POST /api/v1/cluster/versions/{epoch}.{seq}/pin`
with `{"reason": "…"}` (`?dryRun=true` shows the diff), and `DELETE /api/v1/cluster/pin` (admin;
audited as `cluster.pin` and `cluster.unpin`). Problems: `version_unknown` (404),
`version_blobs_missing` (409, its files are no longer kept), `no_rollout` (409, promote or abort
with nothing baking). AI agents use `plan_pin_version` and `plan_unpin` (`cluster:admin`), only
where an operator approves each plan (`[agents] require_approval = true`), as for promotion.

**What's kept.** The primary keeps the last `history` versions (20) in
`<data_dir>/cluster/versions.json`, and their files in its blob store: a configuration is a few
kilobytes, and filter files that didn't change between versions are stored once. A node promoted
to primary starts its own history (plus the version it was running), so versions only the old
primary kept can't be pinned there.

**Metrics:** `wrendns_cluster_pinned` (0/1) and `wrendns_cluster_pinned_to{version}`.

## Monitoring
**Tuning in the UI (T27.5, ADR-1007).** The objectives (`[slo]`) are on the SLO card, and the listener checks (`[probe]`) on Settings → System, both for operators. Second opinions (`[upstream_check]`) are on the Upstreams page and device anomaly settings (`[telemetry.anomaly]`) on the Anomalies page, and the query log's store, retention and privacy level (`[telemetry.qlog]`) on the Query log page. The per-client metric series (`[telemetry.metrics]`) are on Settings → System. The last four are admin-only, since privacy and retention are at stake, and apply on every node: the privacy level, the answer address (`record_answers`) and the anomaly and metric settings within a few seconds, the query log's store after a restart. The API: `PUT`/`DELETE /api/v1/slo-settings/default`, `/probe-settings/default`, `/upstream-check-settings/default`, `/anomaly-settings/default`, `/qlog-settings/default` and `/metrics-settings/default`, with the fields of the file's section as JSON.

**The dashboard across restarts and upgrades.**
- Charts over time come from `<data_dir>/rollups.db`, kept by minute (7 days), hour (400 days)
  and day. That includes traffic by group, which goes by the group's name, so renaming or
  reordering groups doesn't mislabel history. A renamed group starts at zero, and the past stays
  under the old name. Minutes saved before this release have no group
  breakdown.
- The figures for each upstream (latency, the query flow, bad answers, answer quality, the live
  map) go by the upstream's name too: a reload that adds, removes, or reorders upstreams leaves
  them with their upstream, and a renamed upstream starts at zero. The query log is the exception:
  a row keeps the upstream's place in the configuration, so after such a reload an older row can
  show another upstream's name.
- The top lists (Top domains, Top blocked, Top clients) and **Active clients** follow the time
  range, by whole hours: each hour's busiest 100 are saved in `rollups.db` (400 days), and the
  hours the range overlaps are added up, with this hour from memory. So **15 min** and **1 h**
  show the hours they touch ("since 14:00"). Stored hours keep their busiest 100 only, so over
  long ranges a name or device that was never in an hour's top 100 is missing, and Active
  clients undercounts on networks with more than 100 devices an hour. With **Top lists for**
  set to a group, the lists cover this hour only (groups' lists aren't saved).
- The current and previous hour's top lists and latency are rebuilt at start from the query
  log, in the background within seconds. This needs the query log on, kept locally, at
  privacy level 0. Otherwise they start empty, and completed hours still come from the
  rollups.
- Prometheus counters restart from zero, as Prometheus expects.

**Top clients' colours.** Each device's bar in the dashboard's **Top clients** is split the way
the status chart is: red for blocked, green for answered from the cache (stale and refreshed
answers included), blue for forwarded to an upstream, and grey for the rest (local records,
special names, refused queries). Hover over a bar for the numbers. They come from the same
hourly top list as the bar's length, so a device that only just made the list (common on networks
with more than 1,000 devices) shows the queries before it joined in grey. A node on an older
version sends no split: in a cluster view its queries count in the grey. Each hour's split is
saved with its top lists in `rollups.db`.

An HTTP listener (default `0.0.0.0:9153`, set with `[telemetry.metrics] listen`) serves:

| Path | Use |
|---|---|
| `/metrics` | Prometheus scrape |
| `/livez` | the process is alive (Kubernetes liveness) |
| `/healthz` | the process is healthy |
| `/readyz` | 200 once every DNS listener is bound and the node's own UDP listener answers a probe, 503 while starting, with the node's listener silent (`dns_unanswered`), shutting down, or in [maintenance](#taking-a-node-down-for-maintenance), with the reason as JSON (Kubernetes readiness); `?startup=1` leaves maintenance out (the startup probe) |

This listener needs no sign-in and answers only clients inside `[access] allowed_networks`. The same `/metrics` is on the API port for signed-in users (a viewer token, or HTTP Basic for scrapers that can't send one).

Main metrics:

| Metric | What it tells you |
|---|---|
| `wrendns_queries_total{proto,status}` | queries by outcome: `cached`, `refreshed` (an expired answer given at once while it's refreshed), `forwarded`, `stale`, `local`, `special`, `blocked`, `refused`, `rate_limited`, `malformed`, `servfail`, `dropped` |
| `wrendns_query_duration_seconds{path}` | latency histogram per path (`cache`, `upstream`, `local`, `synthesized`) |
| `wrendns_stage_duration_seconds{stage}` | time spent waiting for upstreams, per query that waited (`stage="upstream"`) |
| `wrendns_responses_total{rcode}`, `wrendns_queries_by_qtype_total{qtype}` | answers by RCODE; queries by type |
| `wrendns_cache_*` | hits, misses, stale answers served, prefetches, entries, bytes, evictions |
| `wrendns_upstream_requests_total{upstream,outcome}` | attempts per upstream, `outcome` = `success` or `failure` (timeouts, errors, SERVFAIL/REFUSED) |
| `wrendns_upstream_failures_total{upstream,kind}` | the failures by kind: `timeout`, `network` (connection, TLS, socket, or an HTTP status other than 200 from a DoH or DoH3 upstream), `bad_response` (mismatched or malformed), `unresolved` (the upstream's hostname), `servfail`, `refused`, `other_rcode` |
| `wrendns_upstream_duration_seconds{upstream,protocol}` | exchange-time histogram per upstream (p50/p95/p99 in Grafana) |
| `wrendns_upstream_breaker_state`, `wrendns_upstream_latency_ewma_seconds` | circuit breaker (0 closed = healthy, 1 half-open = probing, 2 open = benched; the web UI says Healthy, Probing, Benched); smoothed latency |
| `wrendns_upstream_connections_opened_total{upstream,outcome}`, `wrendns_upstream_connect_seconds_total{upstream}` | connections opened to TCP, DoT, and DoH upstreams (`ok` or `failed`), and the time spent opening them: their ratio is the mean connect time, TCP and TLS together. Many opens per minute mean the pool keeps closing them (see below) |
| `wrendns_upstream_tls_handshakes_total{upstream,kind}` | TLS handshakes, `full` or `resumed` (from a stored session, a round trip shorter) |
| `wrendns_upstream_connections_closed_total{upstream,reason}`, `wrendns_upstream_connections{upstream}` | pooled TCP and DoT connections ended: `idle` (unused for `idle_timeout_ms`), `server` (closed or reset by the upstream), `write_failed`, `unanswered` (queries waited 3 s with nothing at all coming back: a connection dropped silently along the way; its queries retry at once on a new one), `unused`; and how many are open |
| `wrendns_upstream_connection_retries_total{upstream}` | queries sent again on a new connection because the pooled one closed just before answering |
| `wrendns_blocked_total{group,list}` | blocks by the client's group and the deciding list (`list` is `quick`, `schedule`, or `answer_ip` when a quick rule, a schedule, or rebinding protection decided instead) |
| `wrendns_client_queries_total{client}` | queries per client: off by default; turn on with `[telemetry.metrics] per_client = true` (at most `per_client_cap` clients, default 100; the rest are `client="other"`) |
| `wrendns_list_entries{list}`, `wrendns_list_regex_skipped{list}`, `wrendns_filter_*` | list sizes, regex rules a list ships that the snapshot leaves out (over `max_regexes`), snapshot version, rule count, compile time, and `wrendns_filter_lookup_mode{mode="indexed"|"walk"}` (1 for the lookup in use; `walk` is the slower fallback when a snapshot has more distinct list combinations than the index holds, 65,536, which is also logged as a warning) |
| `wrendns_telemetry_dropped_total`, `wrendns_qlog_*`, `wrendns_ratelimited_total`, `wrendns_ratelimit_overflow_total`, `wrendns_ratelimit_overflow_refused_total` | analytics that fell behind (answers never wait), query-log writes, rate limiting; the last two count the queries that drew on the shared overflow bucket of a full rate-limit shard, and the ones it refused (see the `[ratelimit]` section) |
| `wrendns_udp_*`, `wrendns_tcp_*` | listener counters |
| `wrendns_resident_memory_bytes`, `wrendns_uptime_seconds`, `wrendns_build_info` | process |
| `wrendns_config_seq`, `wrendns_annotations_total{kind}`, `wrendns_annotation_write_failures_total` | the configuration sequence this node applied; [change markers](#change-markers) written, and those that couldn't be |
| `wrendns_process_starts_total`, `wrendns_process_unclean_starts_total` | starts on this data directory, and those after a run that didn't stop cleanly (a crash, an OOM kill, a power cut); kept in `<data_dir>/runs.json`, so they count across restarts (a new pod with an empty volume starts from 1). Settings → System shows them too. |
| `wrendns_host_*`, `wrendns_cgroup_*`, `wrendns_data_*`, `wrendns_open_fds` | the machine it runs on: see [Host resources](#host-resources) |

Counters are kept per thread and summed on scrape, so recording never slows a query or allocates memory. The per-upstream, per-list, and per-client series are built by the analytics thread from query events, off the query path.

### Traffic map
**Monitor → Traffic map** answers "what is the network reaching right now?" in one picture, which suits a wall screen:
- Each tile is a service, a site, or a name, sized by how often it was looked up this hour (or the previous clock hour). Blue tiles were answered, red ones were blocked; a stronger colour means busier.
- **Services** folds names into the services of the [blocked-services](#blocked-services) catalog (all of YouTube's names make one YouTube tile) and shows other names by site. **Sites** folds each name into its base domain (`rr3.googlevideo.com` → `googlevideo.com`). **Names** shows them as devices asked.
- It refreshes every 5 seconds. The five tiles that grew most since the previous refresh get an amber ring and a `+N`.
- Point at a tile for the names behind it; select it to open them in the query log.
- It draws the busiest 100 names (less their blocked queries) and the busiest 100 blocked names, every node of a cluster, from the same approximate top lists as the dashboard, so it adds no work to answering queries. Each hour starts every count again, so the map looks sparse just after the hour.
- Uptime monitors, phones checking their connection, and other background lookups can crowd it: [keep them out](#keeping-names-and-devices-out-of-the-log).

### Network map
**Monitor → Network map** draws the gateway, your networks and VLANs, devices, WrenDNS nodes (with their answer kinds: cache, local, blocked) and upstreams, joined by flows. It is built from a sample of lookups on the aggregator thread (never the query path), over the last 60 seconds, and refreshes every 2 seconds. The data API is `GET /api/v1/map`, `/api/v1/map/stream` and `/api/v1/map/health` (scope `analytics:read`). Upstreams carry words, not internal IDs: a forwarded domain reads "home.example names", its reverse zone "Reverse lookups, 192.168.x.x", a stub zone adds "(stub zone)", and the server's address is the node's address. The server writes these labels, so the map, the policy panel's route detail, the world view and the MCP tool `network_health` (whose flows also carry `fromLabel` and `toLabel`) agree.
- **Pulses.** Each flow with a rate has dashes moving along it: one per half query a second (at most six), wider as the rate grows. At most the 150 busiest flows move (60 on a host with 4 cores or fewer); the rest are drawn still. Motion stops when the tab is hidden, stops for good under your system's **reduce motion** setting (the rate is then written on each flow, and there is no switch to turn motion back on), and **Pause motion** stops it for the session.
- **States.** Every node has a shape and a word as well as a colour: a circle with a check is **OK**, a triangle **Warning**, an octagon with a cross **Failing**, a dashed circle **Idle** (too few answers in the window to say). Select a node, or Tab to it and press Enter, for its numbers, the reasons for its colour and links: a device shows its [policy](#a-devices-policy) (group, where it came from, the key that matched, and what applies) with a link to the full panel, and opens its queries, Explain, anomalies and device page; an upstream opens Upstreams, a resolver Cluster, a network Networks.
- **A dead spare doesn't make a node fail.** A resolver is **Failing** only when a whole upstream group fails (every member down) or its own health is severe. When one member of a group is down and another still answers, the resolver is at most **Warning**, and its reasons name the dead member and the one that answers. The dead upstream's own node stays red.
- **No route.** An upstream given by IP address that this node has no route to (an IPv6 address on a host with no IPv6 default route, or IPv4 likewise) says **this node has no IPv6 route** (or IPv4) on its node and on the Upstreams page. WrenDNS checks at start and every 30 seconds with a `connect()` on a UDP socket, which sends nothing and never runs on the query path. A spare nobody has asked yet shows **Warning** instead of **Idle** for that reason. The Pi-hole import notes every IPv6 upstream, so you can drop it when the hosts have no IPv6.
- **Filters** (network, group, node, state, and a device's name or address) are in the page's address, so a view can be linked. Network, group, node and device narrow the read on the server (the map then updates by polling, as the stream carries everything); state narrows what is drawn.
- **Table** shows the same flows and nodes as text, for a screen reader or a quick scan.
- **Banners.** "Sampled, 1 in N" says the rates are estimates; "Partial" lists a cluster node that didn't answer; at privacy level (`telemetry.qlog.privacy_level`) 2 devices are hidden (one node stands for them) and at 3 only totals show. No domain name ever appears on the map.
- The page loads on its own, so the rest of the console doesn't carry its code; it uses no map tiles, fonts or scripts from outside.
- **World view** (the link in the page's header, or **Monitor → World view**) shows where answers point: [World view](#world-view).

### World view
**Monitor → World view** draws a dot-grid world map with an arc from your network (or from the `home_country` you set) to each country answers point at. A wider, denser pulse is more lookups a second; the colour **and** the shape and word at the country's end (OK, Warning, Failing, Idle) say how large a share of the answers was slow (a region is Warning from `[map] warn_slow_pct`, default 10%). Diamonds mark where your upstreams are (the **Upstream locations** switch hides them). The map is drawn from data baked into the console (a land mask and a point per country, about 5 KiB compressed): no tiles, fonts or scripts from outside. Motion stops when the tab is hidden and for good under your system's **reduce motion** setting (the rate is then written on each arc); **Pause motion** stops it for the session; **Table** lists the countries as text.
- **It needs the GeoIP database.** Without it the page says so, with a link for an admin to the setting (and "ask an admin" for everyone else): [GeoIP database](#geoip-database). Each node places answers with its own database, so the node that answers the page needs it.
- **Where the addresses come from (T26.7, ADR-1122).** The node notes the first A or AAAA address of each answer it sends, for A and AAAA questions only: after a CNAME chain, in the order the upstream sent, from the cache or from the upstream. A blocked, truncated or rewritten answer, an HTTPS or SVCB answer (its `ipv4hint` and `ipv6hint` are hints, not the answer) and an answer without an address note none; an answer DNS64 made from an A record notes that IPv4 address. The map keeps each address only as its /24 (IPv4) or /48 (IPv6) prefix, in memory, for the last 60 seconds, at most 256 prefixes in each 5-second slot and inside the map's own 1 MiB cap; it is never written to disk by the map, never shown whole and not kept at privacy level 3. Nothing is looked up on the DNS path: the country is found when the page is read. A node of an older version in a cluster still says `address_not_recorded` for itself, and the page then shows only where its upstreams are ("Upstream locations, not where answers point").
- **Upstreams in three groups (OBS-902).** The list beside the map sorts the upstreams: **on a country** (one point per country on the map, with a count, and the names and states in the list; the list is keyboard reachable), **Anycast (no single location)** for the well-known public anycast resolvers (Cloudflare, Google, Quad9, OpenDNS and AdGuard service addresses and names, a short built-in table in `crates/wrendns-api/src/map/anycast.rs`; one address of such a service is answered from many sites, so a country database's single country for it would be wrong), and **Not placed** with the reason in words (a private address, an address not in the country database, or a host name). "Your network" is drawn on the map only when a home country is set (Settings, Query handling, GeoIP database, **Home country**, a two-letter code such as NL); without one it is in the list with a **Set your home country** link, which opens that field.
- **Cities and owners (T26.12, ADR-1122 section 6).** With the City database on, each country in `regions` lists its `cities` (at most 16: `name`, `lat`, `lon`, `weighted`, busiest first; a city's prefixes add) and the map draws a dot at each, bigger for more lookups, under a **Cities** layer switch (`cities=0` in the URL hides them; the Table view lists them). With the Network owner database on, `owners` lists the owners of the networks answers pointed at (at most 16: `asn`, `name`, `weighted`, `slow`, busiest first), in the **Owners** tab. Without those databases the keys are absent. Both come from the same answer prefixes as the countries (a /24 or /48, never an address), so they follow the same privacy levels: none at level 3. `partial` is true when the node's quarter of a second ran out (or its turn at the databases), so the countries, cities and owners may be missing some of the busiest answers; the page says so. Names are a downloaded file's text and are shown as text.
- **No location.** Failed, blocked and local answers have no address, and an address can have no country; they are counted apart ("N of M lookups have no location"), not drawn. At query-log privacy level 3 nothing per lookup is kept, so everything is counted there.
- **Filters.** `Node` narrows the read to one WrenDNS node (`?node=`); **State** narrows what is drawn. The network, group and device filters of the network map don't apply: answers are counted per node, not per device. The filters are in the page's address.
- `GET /api/v1/map/world` (scope `analytics:read`; `?node=`) returns `available`, `reason` (`geoip_off`, `geoip_missing`, `address_not_recorded` (only from a node of an older version), `privacy`), the countries (`cc`, `qps`, `count`, `slowPct`, `health`, and with a city database `cities`), `owners` (with a network owner database), `partial`, the upstream `markers` (each with `cc`, or `anycast: true`, or `unplaced`: `private_address`, `no_country`, `host_name`), `unplacedUpstreams` (the markers with `unplaced`), `unlocated` and `homeCountry`. A footer carries the database's attribution (IP geolocation by DB-IP.com, CC BY 4.0).

### GeoIP database
The world view places answers with a country database. It is **never bundled** with WrenDNS and **nothing is downloaded until an admin turns it on**: **Settings → Query handling → GeoIP database** (or `[map.geoip] enabled = true`). Everyone who can see the map sees the status (state, source month, when it was built here, size, the next check and the last error); only an admin changes the settings, fetches now or deletes it, and no agent can (the actions are audited as `map.geoip.update` and `map.geoip.delete`, a settings change as a `[map]` change).
- **Source and licence.** DB-IP's "IP to Country Lite", a monthly CSV (`start,end,CC`, gzip, about 5 MB) published under CC BY 4.0. It is downloaded by each node from `https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz` (this month's file, and last month's if this month's isn't published yet), never redistributed by WrenDNS. Attribution ("IP geolocation by DB-IP.com", the licence link) is on the card, in the world view's footer and in [Third-party notices](third-party-notices.md). DB-IP's terms are re-checked at each release. For a site with no internet access, set `source_url` to your own HTTPS mirror.
- **Settings** (`[map.geoip]`, shared by the cluster; an admin's): `enabled` (default off), `source_url` (HTTPS only, no credentials, no query string or fragment, because the URL is shown to everyone who can see the map; unset: the publisher's), `sha256` (pin the download to a digest: useful only with a fixed mirror URL whose content you control, as the publisher's file changes every month), `home_country`, the **Home country** field (two letters; arcs start there, else at "Your network"; an admin can set it even on a node with no database). A write to `[map]` that leaves out `geoip` keeps the current one; an operator's change to thresholds therefore never touches it, but going back to the configuration file's `[map]` (`DELETE /map-settings/default`) also takes `geoip` back to the file's, so it is refused (403) for an operator while it would change it.
- **When it is fetched.** In the background, never on the query path and never by a worker, on each node that serves the console (a resolver pod never fetches): at once when you turn it on or press **Update now**, then at most once a day, and only when the stored month is older than the current one; a node starts its scheduled checks up to 6 hours late (a stable amount from its name) so a cluster doesn't hit the publisher together. A failure backs off one hour, doubling to a day, and shows its code. A changed source is fetched once.
- **Limits and checks.** HTTPS only; at most 5 redirects, never to HTTP; 30 s to connect, then no byte for 60 s ends the attempt and the whole download has 10 minutes and one more per 100 MiB (at most 6 hours); the file is at most `max_size` compressed (default 2 GiB; see **Downloads go to disk** below) and 96 MiB uncompressed, and at most 1,200,000 rows (700,000 of them IPv6; the real file has about 600,000), so the build's memory is bounded (about 50 MiB above idle at its peak for a real-sized file, freed afterwards). The file must parse as `start,end,CC` rows, have no overlapping ranges, at least 100,000 rows and 150 countries, both IPv4 and IPv6, a row count within 30% of the database it replaces, a good gzip checksum, and the pinned digest if you set one. These guard against a truncated or tampered-with file; they don't prove who made it (the publisher gives no signature). A failed file keeps the old database and shows the reason as a code: `corrupt_download`, `malformed_row`, `overlapping_ranges`, `too_few_rows`, `too_few_countries`, `missing_family`, `size_changed`, `digest_mismatch`, `too_large`, `unsupported_format` (not a gzip CSV: a `.mmdb`, a zip, a database of another kind), `not_found`, `redirect_refused`, `tls_failed`, `timeout` and so on (never a response body). The source must be the country-level CSV, gzipped; a `source_url` whose file name says `.mmdb`, an archive, an uncompressed `.csv`, or the provider's `-city-` or `-asn-` file is refused when the setting is saved, and the log line carries a `hint` with the limits.
- **Downloads go to disk (T26.9).** The body is never held in memory: it is written in 64 KiB pieces to `<dir>/country.part` while a small `country.part.json` (the address, the `ETag` or `Last-Modified`, the length, the bytes synced) follows it, and the digest is taken as the bytes stream. Before the first byte the node knows the size (the response's `Content-Length`; the card's **Check size** asks for it without taking the file) and judges it: a file longer than `max_size` is refused as `too_large`, and a volume without room as `no_space`, each with both numbers in the message (`lastErrorDetail` in the status). The room needed is the download, the unpacked file (estimated as 8 times a CSV and 3 times a MaxMind-format file, until the gzip trailer's `ISIZE` gives the real length, which wraps at 4 GiB and is then not believed), the old file when it is kept, and a reserve (`min_free`; unset: the larger of 64 MiB and a tenth of the rest, so the country update needs about 64 MiB plus its own need and works on a small volume). The query log lives on the same volume by default (its `retention_bytes` is 2 GiB, the chart's volume 2Gi): when it has filled the volume the update is refused as `no_space` and the message says how much the log holds; lower the log's retention or raise the volume. A server that announces no length is judged as the body arrives: the download stops when less than the reserve is free. Where the free space is not read (Windows) the check is skipped and the card says so; a full disk then fails the write and the old database stays. A dropped link is resumed (`Range` with the validator as `If-Range`; a `206` appends, a `200` starts again, a `416` starts again once) up to three times in the attempt and again at the next one; a `.part` cut mid-body resumes from the smaller of its length and the synced count, so a torn tail is cut, not trusted. A scheduled update goes ahead on its own only when the file is within 30 % of the size of the last download; otherwise it waits (`needs_download`) for an admin's **Download**. A changed source URL is an admin's act and is taken at once. A rejected file leaves no `.part`. The write is paced (`write_rate`, default 8 MiB a second) and after every 8 MiB the range is synced (`fsync`) and dropped from the page cache (`posix_fadvise(DONTNEED)` on Linux), so a big install does not push the node's own pages out; there is no safe binding for `sync_file_range` or the idle I/O class in the tree, so those two calls are not made. The unpacking is a stream too (`inflate_to_file`: 64 KiB in, 16 KiB out, the inflater's 32 KiB window), as is the CSV's, which reads the `.part` through `Read` and keeps only the rows. Heap use does not grow with the file: `obs_902_geoip_download_memory_is_flat` measures the peak of a process that writes 16 MiB and one that writes 1 GiB, within 1 MiB of each other.
- **Settings of a download** (`[map.geoip]`, an admin's, each a field of the card's **Limits**): `max_size` (16 MiB to 4 GiB, default 2 GiB), `min_free` (0 to 64 GiB; unset: scaled), `keep_previous` (`auto`: keep the old file as `.prev` up to 256 MiB, `always`, `never`), `dir` (an absolute path; unset: `geoip` in the data directory; a Pi can keep it on a USB disk) and `write_rate` (1 MiB to 1 GiB a second, default 8 MiB). **A volume for a bigger edition:** the chart's `persistence.size` (2Gi) holds the query log as well; a city or larger database needs the download, the unpacked file and its `.prev` on top (for a 130 MB city file about 0.5 GB, for a 1 GiB file about 3 GiB, for a 4 GiB file about 12 GiB), so raise `persistence.size` before turning one on, or set `dir` to a volume of its own; the card shows what an edition needs before it starts, and a `max_size` of 2 GiB cannot fit on the default volume.
- **Databases (T26.10).** `[map.geoip] databases` has three switches, the card's **Databases**: `country` (the default, the CSV above), `city` and `network_owner`. The last two are DB-IP's "IP to City Lite" (about 60 MB to download, 127 MB on disk: country, region, city and coordinates) and "IP to ASN Lite" (about 5 MB, 10 MB on disk: the network owner and AS number), CC BY 4.0, in the MaxMind DB format, fetched as `dbip-city-lite-YYYY-MM.mmdb.gz` and `dbip-asn-lite-YYYY-MM.mmdb.gz` from `download.db-ip.com` (this month's, else last month's). Each has its own file (`city.mmdb`, `network_owner.mmdb` in `dir`), `.prev`, status (`editions` in `GET /api/v1/map/geoip`), **Check size**, **Download** and **Delete database**; the actions take `?edition=city` or `?edition=network_owner` (`country` is the default). They go to disk through the same path as the country file (size and space first, resume, the stream inflated to `<edition>.mmdb.tmp`). The reader is WrenDNS's own and reads the file by position (no library, no memory map), so a file of any size costs disk, not memory: before a file replaces the one in use its metadata is checked and the whole search tree is read once, every record checked (a bad marker, record size, tree past the end, pointer out of bounds, pointer to a pointer, deep nesting, a huge size, text that is not UTF-8, a data type the format reserves or a fixed type of the wrong size is refused with a code such as `mmdb_bad_pointer` and the old file is kept). A lookup keeps at most 64 pages of 4 KiB (256 KiB) for the request and 250 ms of lookup time. With the country file switched off the city file answers the world view's country. The first non-default `databases` waits until every cluster member's build announces `geoip_databases` (CLU-010). A volume for them: a city file needs its download, about 2.1 times that unpacked, and the old copy; `max_size` 2 GiB is the default and 4 GiB the most (the format's own limit). DB-IP's files have no region code and no accuracy radius, so none is shown.
- **Providers (T26.11).** `[map.geoip] provider` selects how databases are obtained (default `dbip_lite`):
  - `dbip_lite`: DB-IP's free monthly files above (Country CSV plus optional City and ASN MMDBs).
  - `maxmind`: MaxMind GeoLite or GeoIP2 `.tar.gz` archives fetched from MaxMind's permalink API using HTTP Basic Auth (`account_id` and `license_key_ref`, referencing a secret in the encrypted secret store). Default edition IDs are `GeoLite2-Country`, `GeoLite2-City` and `GeoLite2-ASN`; override any of them with `maxmind_editions` (`country`, `city`, `network_owner`) for paid GeoIP2 products. Downloads verify the companion `.sha256` file before extracting the single regular `.mmdb` member (symlinks, hard links, special files, `..`, backslashes and absolute paths are refused; `Authorization` is stripped permanently on cross-origin redirects). When the secret store is locked, scheduled and manual downloads stop with `secrets_locked` without making any HTTP request and without affecting DNS; HTTP `401`/`403` yields `auth_failed` and `429` yields `rate_limited`. To comply with MaxMind's GeoLite EULA (old copies destroyed within 30 days), MaxMind `.prev` backups are deleted automatically after 7 days regardless of `keep_previous`.
  - `url`: custom HTTPS URLs per edition in `url` (`country`, `city`, `network_owner`; `source_url` remains a fallback for `country`). URLs must be HTTPS with no credentials, query string or fragment. Optional `sha256` pins the download digest. Accepts `.mmdb`, `.mmdb.gz` or `.tar.gz` (and gzipped CSV for `country` when using `source_url`).
  - `file`: local files already placed on disk, configured with absolute paths in `path` (`country`, `city`, `network_owner`, no `..`). Files are copied into `dir` through the same size, space, extraction, checksum and MMDB tree verification checks, so subsequent in-place edits do not disturb the live database until the next refresh.
  - `attribution` (optional, max 256 bytes, no control characters) overrides the credit line shown in the GeoIP card and world view footer. When unset, DB-IP displays its CC BY 4.0 credit and MaxMind displays *"This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com."* In mixed-version clusters, setting provider fields waits until every member announces `geoip_providers` (CLU-010).
- **Storage.** `<dir>/country.ttgeo` (`dir` is `<data_dir>/geoip` unless set), built on the node (about 1 to 5 MiB; the node refuses over 16 MiB), written to `country.ttgeo.tmp`, synced, then swapped in: the current file is hard-linked as `.prev` (when kept), the new file is renamed over the current name in one step, and the directory is synced, so a power loss at any point leaves the old file or the new one under the current name, never neither (`obs_902_geoip_swap_survives_a_crash_at_each_step`). A file that fails its checksum is ignored (the world view says `geoip_missing`) and fetched again. **Nothing of it is held in memory**: a lookup reads a few rows of the file by position through the operating system's page cache, only when the world view is built (at most 256 prefixes and the upstreams), never for a query. The resident set does not grow with the database.
- **States.** `off` (nothing fetched, the file stays), `missing` (on, no database here yet or deleted), `downloading`, `ready`, `failed` (there is no database here and the last attempt failed; a failed refresh while a database exists keeps it `ready` and shows the error). A database older than 90 days still works and is flagged. **Delete database** (with a confirmation) removes the files and stops fetching until you press **Update now** or turn the setting off and on.
- `GET /api/v1/map/geoip` (scope `config:read`), `POST /api/v1/map/geoip/update` (202; admin; the card calls it **Download**), `POST /api/v1/map/geoip/check` (admin; audited as `map.geoip.check`), `PUT /api/v1/map/geoip/file?edition=` (admin session only, never an agent; audited as `map.geoip.upload`; streams `.mmdb`, `.mmdb.gz` or `.tar.gz` directly to disk bounded by `max_size`, returning `413` if exceeded and leaving the live database untouched on failure) and `DELETE /api/v1/map/geoip` (admin) act on the node that answers. The status also carries `freeBytes` and `freeChecked` (the volume's free space), `downloadedBytes` and `downloadTotalBytes` (the running download), `attribution` and `lastErrorDetail` (the numbers of a refusal). **Check** asks the source for the length of the file and answers `sizeBytes`, `inflatedEstimateBytes`, `needBytes`, `minFreeBytes`, `freeBytes`, `maxSizeBytes`, `dir`, `dirWritable` and `ok` (with `code` and `detail` when the install would be refused); nothing is written but a test file that is removed. The card offers **Download** once a check says the install can go ahead.

### Network map settings
**Settings → Query handling → Network map** holds the map's switch, its sampling rate and the thresholds that colour it. Operators change them; viewers see the values and no control (the server refuses a viewer's change too). A change applies to every node within a few seconds, with no restart, and never changes an answer, an alert or a block: it changes only what the map shows. The same settings are `[map]` in the configuration file, `PUT`/`DELETE /api/v1/map-settings/default` (operator; agents with `config:write:map`) and the MCP tool `plan_set_map`; on a node whose configuration comes from Git, the card shows the TOML to add instead. The page's **Map settings** link opens the card.
- **Run the network map** (`enabled`, default on). Off: nothing is sampled and the map routes answer `404 map_disabled`.
- **Lookups sampled per second** (`event_rate`, 10 to 2,000, default 200). Each node samples up to this many lookups a second for the map. Above it, the node keeps every Nth lookup and counts each kept lookup for N, so rates are estimates and the page says **Sampled, 1 in N**. The estimate's error shrinks as the sample grows: a device or flow with 20 sampled answers is read to within roughly a fifth, with 400 to within about 5%. The rate is a ceiling for the work a node does for the map, not a target: a quiet home network never reaches it. A higher rate costs a little aggregator CPU on every node.
- **Answers needed before colouring** (`min_sample`, 1 to 1,000, default 20). It counts real sampled answers in the last 60 seconds, not the scaled estimate. Fewer: the device, flow or upstream is **Idle** (grey, a dashed circle), never green.
- **Slow above** (`warn_latency_ms`, 1 to 60,000). An answer slower than this is slow. Empty: it follows the latency objective, `[slo] latency_ms` (the dashboard's **Service level** card), so the map and the objective agree.
- **The thresholds.** All are a percent of the answers in the window, 1 to 100:

| Setting | Default | Turns | When |
|---|---|---|---|
| `warn_slow_pct` | 10 | Warning | this share of a flow's answers are slow |
| `warn_error_pct` | 5 | Warning | this share are SERVFAIL or time out (not for an answer kind such as cache or blocked) |
| `error_pct` | 25 | Failing | this share are SERVFAIL or time out; at least `warn_error_pct` |
| `warn_blocked_pct` | 60 | Warning | this share of a device's answers are blocked (devices only: a network full of blocked ads is the filter working) |

Other things colour the map as well, and no threshold changes them: an upstream whose breaker is open or a node that can't be reached is Failing; a breaker half open, a rate-limited device, an open unacknowledged anomaly, and a router integration that reports an error are Warning. A network or resolver takes the worst colour of what it holds; the gateway is never Failing, because DNS doesn't depend on it.

**Preview.** While you type, a sentence under the fields says what the current map would look like with those values ("2 of 14 would change: camera Warning to Failing"). It reclassifies the flows of the map as it is now, so it is the same decision the server makes, with two limits: it can't know about the rate limiter, anomalies or a breaker (they keep their colour), and the slow share it reads was counted with the *current* slow threshold, so a new `warn_latency_ms` shows only after it is applied. Check shows what the change does before Apply; a value outside its range is refused with the field named (`map.event_rate: from 10 to 2000 lookups per second`).

**What the map shows at each privacy level** (`telemetry.qlog.privacy_level`, one setting for the cluster): at 0 and 1 devices are shown by address and name (no domain name ever appears on the map, and the click-through to queries follows the level's own rules); at 2 devices are hidden (the sampler never receives a client key; one node per network stands for them) and flows are per resolver, upstream and answer kind; at 3 there is no per-event data, so only network and resolver totals are shown. Anomaly-based yellow is off at level 1 and above. A banner says why part of the map is missing.

**In a cluster**, every node samples its own lookups and the node you ask gathers the others' maps in the background (a dead node never delays the map). A node that has stopped answering is shown Failing (**unreachable**) once its grace of a few seconds has passed, and listed in the **Partial** banner; until then, and for a node that has just joined, it is **pending** (Idle), not red. Counts for the same device or flow on several nodes are added. The settings are shared by every node.

**GeoIP** (the world view, an admin's) is off by default and fetches nothing until an admin turns it on. It uses DB-IP's "IP to Country Lite" database, published monthly under the Creative Commons Attribution 4.0 licence (https://creativecommons.org/licenses/by/4.0/): each install downloads it from the publisher (nothing is bundled), and the world view carries the credit "IP geolocation by DB-IP.com". The download is checked (a truncated or tampered file is refused and the current database kept) but the publisher gives no signature, so the checks guard against damage, not against a publisher you don't trust. It never runs on the query path. See [World view](#world-view) and [GeoIP database](#geoip-database) (an admin turns it on in **Settings → Query handling → GeoIP database**, under these map settings).

### Where does time go?
The dashboard's **Where time goes** section (Advanced view) has two views:
- **Percentiles:** this hour's p50, p90, p99, and max per answer path and transport, and the time spent waiting for upstreams.
- **Heatmap:** answers over time (minutes for 1 to 24 hours, hours for 7 days) in the bands of `wrendns_query_duration_seconds` (50 µs to 5 s, and slower), darker where more answers landed; one path or several (**cache**, **upstream**, **local names**, **blocked & special**). The dashed line is the [latency objective](#service-level-objectives)'s threshold. Dots are real queries (exemplars): select one to open it in the query log. The ticks along the top are [change markers](#change-markers). **Table** lists the counts.
- On the **Upstreams** page, **Answer time over time** shows the same for one upstream.
- `GET /api/v1/stats/latency/heatmap?from=-6h&by=path|upstream&step=minute|hour` (minutes back 48 hours, hours back 400 days) and `GET /api/v1/stats/latency/exemplars` (the last 512 per node, newest first; agents need `querylog:read`) return the data; the MCP tool `latency_breakdown` with `histogram: true` adds the last hour's bands. Each node counts its answers into the bands as it already does for `/metrics`, once per minute bucket; older builds' minutes have no bands and the answer says `partial`.

### Heatmap
**Monitor → Heatmap** shows when queries happen: one row per day (or, with **Typical week**, one per weekday, each cell the mean of those days), one column per hour, 15 minutes, or minute of the day, in your browser's local time.
- **Network** counts every query exactly, from the dashboard's per-minute and per-hour counts: hours back 400 days, 15-minute and minute slots back 7 days. **Blocked** colours blocked queries instead.
- **Device** (an address) and **Name** come from each hour's top lists (the busiest 100), by hour. While it's in the list the count is exact; hatched hours had it below the list, so its count there is unknown, not zero. Open one from the Clients page (**When**) or the Traffic map.
- Point at a cell (or move with the arrow keys) for its count; select it (or press Enter) to open the query log from that time. The bars on the right and at the bottom sum each row and column; the small ticks are [change markers](#change-markers). **Table** shows it by hour.
- `GET /api/v1/stats/heatmap?from=-7d&grain=15m` (`kind=client|name`, `key`, `measure=blocked`) and the MCP tool `activity_heatmap` return the same as parallel arrays. A name needs privacy level 0, a device level 1 or lower.

### Flow
**Monitor → Flow** shows where queries go, as one diagram: **groups** → **decision** (cached, forwarded, blocked, local, …) → **upstream** → **response code**. The width of each band is the number of answers, and red bands end in a SERVFAIL.
- Every band is a count kept for exactly that pair as queries were answered, never an estimate: each minute counts group → decision for every answer, then decision → upstream → response code for the answers an upstream was asked for, and decision → response code for the rest. A dropped query has no response code, so it ends at its decision.
- **Network** reads those minute counts, every node of a cluster (15 minutes to 7 days). Minutes from a build before 0.5 have no flow counts: the card says some answers are missing.
- **Device** (an address) reads that device's queries in the query log, at most the last 24 hours, and names the group it is in and the key that matched, with a link to its [policy](#a-devices-policy). If the read stops early, the card says so. It needs query-log privacy level 1 or lower.
- Point at a band for its count and share (of every answer, and of where it comes from); select a node to open what's behind it (a group's settings, the lists for **blocked**, the upstreams, or the query log for a decision or a response code). Nodes under 0.5 % fold into **other** until you tick **Show small**. **Live** refreshes it every 15 seconds and shows when it last did. **Table** lists every band. On a phone the stages run top to bottom.
- `GET /api/v1/stats/flow?from=-6h` (`client` for one device) and the MCP tool `query_flow` return the nodes and links. Grafana has no built-in Sankey panel; a community Sankey plugin can draw the same from that endpoint.

### Wall display
`#/wall` (the **Wall display** button at the top right, between pause and the theme, in the Advanced view) is a full-screen page for a monitor on the wall or a tablet on a shelf: no menu, one panel at a time on a timer, and the live query stream as a ticker along the bottom.
- Panels: `map` (this hour's busiest names as tiles that move as they grow), `flow` (the last hour's query flow, with dots travelling along the bands), `slo` (each service-level objective's budget left as a ring, the last hour's burn rate under it (amber from 1×, red from 6×), and the devices that spent it), `latency` (the last hour's answer-time heatmap), and `heat` (the network's week).
- The address chooses them: `#/wall?panels=slo,flow&every=30` shows those two, in that order, 30 seconds each (default: all six, 20 seconds; 5 to 600). The sixth, `kpi`, is the "right now" tile: the last hour's queries per second, blocked share, answers from the cache, and the health word.
- **The layout fits the screen** (`?layout=auto`, the default), from the wall's size:
  - a phone or small tablet (shorter side under 600 px): one panel at a time, as before;
  - a portrait screen: two panels stacked;
  - a TV (16:9 or 16:10): a large panel and two small ones beside it (the "right now" tile and the service level);
  - an ultrawide screen (more than 2.1 × as wide as tall): a large panel in the middle and four around it;
  - a large screen (2560 × 1300 and up): all six at once, nothing rotating, and the live queries as a column beside them.

  Panels that don't fit rotate in the large panel every `every` seconds; the arrow keys move it. `?layout=single` keeps one panel at a time on any screen, `?layout=grid` the large screen's grid, and `?layout=portrait` (or `compact`, `standard`, `ultrawide`, `large`) forces one. A wall display's link can carry it. `?motion=off` (or the system's reduced-motion setting) stops every animation; the panels still change.
- **Space** pauses, the arrow keys move between panels, **Esc** or a click goes back to the dashboard. Nothing animates while the tab is hidden.
- It needs a signed-in session like any page. For a screen nobody sits at, make it a **wall display** instead (**Settings → Users → Wall displays**, admins): give it a name and, best, the screen's address or network (`10.20.2.40`, `10.20.2.0/24`), and open the link it shows once on that screen's browser. The screen then stays signed in until you revoke it (or until the days you set run out), with no idle sign-out, but it can only show the wall: the traffic map, the flow, the service level, the heatmaps, the change markers, and the live queries (it does see live query names, like a viewer). Every other page and every change is refused, and from an address outside its networks it's refused too. The link is shown once; making, opening, and revoking one is in the audit log. In a cluster, make it on the primary; every node accepts it. `POST /api/v1/displays` makes one from a script; the code only works as a link, never as an API token.
- The Grafana dashboard is the other wall.

### Change markers
Every time chart (the dashboard's, the Cache page's) draws a thin line for each thing that was done to a node, or that the node did to itself, so a change lines up with what it did to the graph:

| Marker | When it's written |
|---|---|
| Configuration applied | a change took effect: its version, where it came from (`ui` for a signed-in user, `api` for an API token, `agent`, `gitops`, `file` when the config files were reloaded), who made it, and which sections changed. On a cluster replica: the version, and `gitops` or `cluster` (a replica can't tell who; the primary's marker says) |
| Build started, node restarted | every start, and a new build the first time it starts (`uncleanShutdown` after a crash, an out-of-memory kill, or a power cut) |
| Lists refreshed | a list download changed the rules: which lists, and how many blocked names were gained or lost (a refresh that changed nothing writes none) |
| Rollout | a [staged rollout](#rolling-a-change-out-in-stages) reached its canaries, was promoted, failed and was pinned back, aborted, pinned, or unpinned (the primary's) |
| Maintenance, pauses, cache flushes | [maintenance](#taking-a-node-down-for-maintenance) entered or left; blocking paused or resumed; the cache flushed (the node asked, naming the nodes it applied to) |
| Upstream benched or recovered | an upstream was benched (its circuit breaker opened) or is answering again (at most one per upstream every 5 minutes) |
| Note | what an operator or an agent wrote (below) |

- **Hover** a marker (or tab to it) for what happened, when, who, and on which nodes; select it to open where it happened (Settings, Cluster, Lists, Upstreams). One change applied on several nodes is one marker naming them. Where more than 40 would crowd a chart, close ones share a marker with a count (`×3`).
- **Changes** in the dashboard header turns them off and on (remembered in this browser). In the Advanced view, chips pick the kinds. The node picker shows one node's markers only.
- **Settings → System → Changes** lists the last 200 from every node, filterable: the table view of every chart's markers. `GET /api/v1/annotations?from=-24h&kinds=config.applied,note` returns them (newest first, at most 2,000 a page, `nextBefore` for the next page), and the MCP tool `list_annotations`; `get_overview` includes how many fell in its window and the latest three.
- **Notes:** the **Note…** button (operators) puts your own marker on every chart of every node: a new access point, an ISP outage, a migration. 1 to 200 characters on one line, now or up to 7 days back. `POST /api/v1/annotations` with `{"text": "moved the AP", "time": "2026-10-16T14:05:00Z"}` does the same, and so does the MCP tool `annotate` (agents need the `ops:annotate` scope, which isn't in the default set). Notes are audit-logged (`annotation.note`) and can't be edited or deleted: add a correcting note. They aren't configuration, so a GitOps-managed cluster takes them too.
- Each node keeps its own in `<data_dir>/annotations.jsonl`: at most 20,000 lines and 90 days, trimmed at start and once a day. They're written beside the work they describe, never on the query path. If the file can't be written (a full or read-only disk), the node logs it once an hour, counts it in `wrendns_annotation_write_failures_total`, and carries on.
- **Prometheus and Grafana:** `wrendns_config_seq` is the configuration sequence the node applied (the cluster's, or a standalone node's configuration version), and `wrendns_annotations_total{kind}` counts the markers written. The Grafana dashboard draws `changes(wrendns_config_seq[5m]) > 0` (configuration), `changes(wrendns_filter_snapshot_version[5m]) > 0` (lists), and `changes(wrendns_process_starts_total[5m]) > 0` (restarts) as annotations on every panel, with no Grafana credentials.

### Host resources
Every node samples its machine every 15 seconds (off the DNS path, from `/proc`, `/sys`, and the cgroup files) and shows it on the **Cluster** page, one card per node, with the last hour as a line under each bar. A standalone node shows its own card there too. In a cluster, the samples travel in the nodes' heartbeats, so any node's page shows every machine.

| What | Where it comes from | Metric |
|---|---|---|
| Memory: total, available, swap | `/proc/meminfo` | `wrendns_host_memory_bytes{kind}` |
| The container's memory limit and use, OOM kills | cgroup v2 (`memory.max`, `memory.current`, `memory.events`) or v1 | `wrendns_cgroup_memory_bytes{kind}`, `wrendns_cgroup_oom_kills_total` |
| CPU busy, load average, cores | `/proc/stat`, `/proc/loadavg` | `wrendns_host_cpu_busy_ratio`, `wrendns_host_load{window}`, `wrendns_host_cpus` |
| The container's CPU quota, and how often it throttles | `cpu.max`, `cpu.stat` (v1: `cpu.cfs_*`) | `wrendns_cgroup_cpu_quota_cores`, `wrendns_cgroup_throttled_ratio` |
| Free space where the data lives; query log and list sizes; write rate | `statvfs` of `data_dir`; `/proc/self/io` | `wrendns_data_filesystem_bytes{kind}`, `wrendns_data_bytes{kind}`, `wrendns_write_bytes_per_second` |
| Temperature (the hottest sensor; a Pi's SoC) | `/sys/class/thermal` | `wrendns_host_temperature_celsius` |
| Open files against the limit, threads | `/proc/self` | `wrendns_open_fds`, `wrendns_max_fds`, `wrendns_threads` |
| OS, kernel, architecture, machine uptime | `/etc/os-release`, `/proc` | `wrendns_host_info{os,kernel,arch}`, `wrendns_host_uptime_seconds` |
| Clock offset between nodes | heartbeat timestamps and round-trip time | (Cluster page) |

The card says what looks wrong, and the Cluster page's `host_resources` check turns red with it:
- the data disk 90% full or more;
- the host's memory, or the container's limit, 90% used or more;
- an out-of-memory kill in the last hour;
- 80 °C or more;
- a clock 2 s or more away from this node's.

With `prometheusRule.enabled`, the chart adds matching alerts:
- `WrenDNSDataDiskLow` (under 10% free for 10 minutes);
- `WrenDNSMemoryPressure` (over 90% of the limit);
- `WrenDNSOutOfMemoryKill`;
- `WrenDNSCpuThrottled` (over 25% of periods);
- `WrenDNSRunningHot`.

`deploy/helm/alerts-test.sh` checks them with `promtool`.

**What a node can't read is left out, not shown as zero:**
- the `FROM scratch` image has no `/etc/os-release`;
- most PCs and VMs have no temperature sensor;
- outside a container there's no cgroup limit.

The card lists what's unavailable. Older nodes in a mixed-version cluster simply show no card.

**Grafana:** import `deploy/grafana/wrendns-dashboard.json` (service level, traffic by status, answer-time percentiles, where time goes, upstream latency/share/failures/breakers, blocks by list and group, cache, top clients, and the health of WrenDNS itself). Pick the Prometheus data source, job, and instance at the top.

**History:** once a minute, completed minutes are saved to `<data_dir>/rollups.db` (SQLite): per-minute counts for 7 days, per-hour for 400 days, per-day forever, and each hour's top domains, blocked names, NXDOMAIN names, clients, and latency percentiles. The dashboard's 7- and 30-day views, `GET /api/v1/stats/timeseries?step=hour|day`, and long `stats/summary` ranges read them, and they survive restarts. If the file can't be opened, history is limited to the 48 hours kept in memory; DNS is unaffected.

### Service-level objectives
Two promises about DNS, each with an **error budget**: the bad answers it still allows over a window (30 days by default).
```toml
[slo]
enabled = true
availability_target = 99.9   # percent of answers that aren't SERVFAIL
latency_target = 99          # percent of answers sent within latency_ms
latency_ms = 250             # 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, or 5000
window_days = 30             # 1 to 90
```
- **What counts:** availability counts every answer (any response code) and the SERVFAIL ones; latency counts every query that got an answer and the ones slower than `latency_ms`. Queries dropped without an answer (rate limits, junk) count for neither. DNSSEC failures and domains broken at their own servers are SERVFAIL too: that's what your devices saw.
- **Burn rate:** how fast a budget is being spent. 1 spends exactly the budget over the window; 14.4 spends 2% of a 30-day budget in an hour. Each objective shows it over 5 minutes, 30 minutes, 1 hour, 6 hours, and 3 days.
- **When it warns:** a long and a short window both burn too fast (the Google SRE workbook's pairs): **fast**, 14.4× over 1 hour and 5 minutes; **slow**, 6× over 6 hours and 30 minutes; **ticket**, 1× over 3 days and 6 hours (shown only). Fast and slow turn the [health](#health) icon amber (`slo_burn`) and fire `slo_burn` [alert rules](#alerts). A pair needs at least 50 answers in its short window and 10 bad answers in its long one, so a single SERVFAIL on a quiet network doesn't warn.
- **Where:** the dashboard's **Service level** card (in the Advanced view: the Simple | Advanced switch at the top; in the menu on a phone), `GET /api/v1/stats/slo`, and the MCP tool `slo_status`. In a cluster the objectives cover every node's answers. They're worked out from the per-minute and per-hour counts the dashboard already keeps, so they cost nothing on the query path; slow answers are counted in the rollups from this release on (older hours count none).
- **Prometheus:** `wrendns_slo_objective_ratio{slo}` and `wrendns_slo_latency_threshold_seconds` publish the settings. With `prometheusRule.enabled`, the Helm chart adds recording rules (`wrendns:slo_availability_errors:ratio_rate5m` … `_3d`, and `wrendns:slo_latency_errors:…`) and alerts (`WrenDNSSLOAvailabilityBurnFast`, `…BurnSlow`, `…BurnTicket`, and the same for latency) with the same windows and minimums; set `prometheusRule.slo` to the same targets as `[slo]`. Without Kubernetes, load `deploy/prometheus/wrendns-slo-rules.yaml` (the same rules, for a scrape job named `wrendns-metrics`). The Grafana dashboard's **Service level** row shows the SLIs, the budget left over the dashboard's time range, and the burn rate.

#### Who spent it?
**Who spent it?** under each objective on the Service level card (or **Analyze → Error budget**) breaks the window's bad answers down:
- **Budget left** over the window as a line (one per node below it), with the [change markers](#change-markers), so a drop lines up with what changed.
- **Clients** and **names** that got the bad answers: approximate top lists (each count may be up to its "±" over, Space-Saving's bound), kept per hour for 400 days. Select one to open its bad answers in the query log, where the log still has them (it keeps fewer days than the window).
- **Upstreams** (`none`: no upstream on the answer, such as a SERVFAIL served from the cache), **status** (`refreshed`, `forwarded`, ...), **response code**, and **nodes**: exact, from the per-minute counts.
- In a cluster every node is asked. A node on an older build, or a resolver pod that's gone (counted from the minutes it shipped, 7 days), adds to the totals without client and name lists, and is named as partial. The lists follow the query log's privacy level: names as hashes at 1, no clients at 2, only the timeline at 3.
- `GET /api/v1/stats/slo/attribution?objective=availability&from=-30d` returns it, and the MCP tool `slo_attribution`. Counting it costs nothing on the query path: the analytics thread counts bad answers only.

### Listener checks
A listener can be bound and still not answer: a stuck TLS stack, a firewall rule, a load balancer in front of it. So every node asks each of its own DNS listeners a question the way a device would, through the listener's own protocol:
```toml
[probe]
enabled = true
interval_secs = 30
timeout_ms = 2000
cert_warn_days = 14                      # a certificate expiring sooner degrades the health level
targets = ["udp://10.50.5.112:53"]     # extra: by IP, e.g. a load balancer's address
```
- **What's asked:** `probe.wrendns.invalid`, type A, which WrenDNS answers NXDOMAIN itself (no upstream). Any well-formed answer counts. A listener bound to `0.0.0.0` or `[::]` is asked on loopback; DoH on its `path`. Targets take `udp://`, `tcp://`, `tls://`, `https://…/dns-query`, `h3://`, and `quic://` with an IP address. Certificates aren't checked by name (probes connect by IP); a listener with `proxy_protocol = true` is skipped, since probes don't send the PROXY header.
- **Certificates:** each DoT/DoH/DoH3/DoQ listener's certificate file is read for its expiry, its SHA-256 fingerprint, and the names it covers.
- **The web UI:** with `[api] tls`, the web UI and API are checked too (`proto="api"`): a `GET /livez` over HTTPS, and their certificate like a listener's. A self-signed one shows as such (it doesn't expire); compare its fingerprint on this page with the one your browser shows before trusting it. Your own certificate's expiry warns and alerts like a DNS listener's.
- **Health:** a probe that fails twice in a row degrades the level (`probe_failing`); when every DNS listener of a node fails, the node isn't serving DNS (`not_serving`, severe unless other nodes serve; the web UI's check doesn't count toward it). A certificate within `cert_warn_days` degrades (`cert_expiring`); an expired one is severe (`cert_expired`), since encrypted clients can't connect.
- **Alerts:** `probe_failing` and `cert_expiring` rules (below); with `prometheusRule.enabled`, the Helm chart adds `WrenDNSListenerNotAnswering` (2 minutes) and `WrenDNSListenerCertExpiring` (under 14 days).
- **Where:** **Settings → System → Listener checks**, `GET /api/v1/system/probes` (every node), the MCP tool `probe_status`, and `/metrics`: `wrendns_probe_success{target,proto}`, `wrendns_probe_duration_seconds`, `wrendns_probe_failures_total`, and `wrendns_listener_cert_expiry_timestamp_seconds{target}`.
- **Cost:** a handful of queries a minute, from a background task. They count in `wrendns_queries_total` like any query, but stay out of the query log, the dashboard's top lists, device analytics, and event sinks. dnstap still sees them as client queries from loopback.

#### Network DNS checks
Opt-in checks of the *other* DNS servers on your network (off by default because queries leave WrenDNS for servers it does not own): router and WrenDNS DHCP gateways, DHCP-advertised DNS servers (UniFi `dhcpd_dns_1`..`4` / `dhcpd_dnss` when `dhcpd_dns_enabled` is true), and extra `IP` or `IP:port` entries under `[probe.network_dns] targets` (at most 32 extras, 64 deduplicated servers total):
```toml
[probe.network_dns]
enabled = true
interval_secs = 60
timeout_ms = 2000
slow_ms = 500
external_name = "example.com"
# local_name = "nas.home.arpa"   # optional; defaults to first static [[record]] A/AAAA
# targets = ["192.168.1.1", "192.168.1.2:53"]
```
- **What's asked:** each round sends a UDP `A` query for `external_name` (must return `NOERROR` with at least 1 answer). To private, loopback, link-local, CGNAT (`100.64/10`), and IPv6 ULA servers only, it also sends a local-name lookup (`local_name`, or the alphabetically first non-wildcard `[[record]]` `A`/`AAAA` entry, verifying expected IPs when known). Local names are never sent to public IPs.
- **Health isolation:** failures never degrade WrenDNS's own health level, `/readyz`, or staged rollouts.
- **Alerts:** `dns_down` (2 consecutive external failures), `dns_slow` (2 consecutive external answers slower than `slow_ms`, or a rule's `threshold` in ms), and `dns_local` (2 consecutive local failures while external succeeds).
- **Where:** **Settings → System → Network DNS checks**, `GET /api/v1/system/network-dns` (every node), the MCP tool `network_dns_status`, and `/metrics`: `wrendns_network_dns_up{server,role}`, `wrendns_network_dns_duration_seconds`, `wrendns_network_dns_local_ok`, and `wrendns_network_dns_failures_total`.

### Upstream truth checks
Are your upstreams telling the truth? The **Upstreams** page's **Answer quality** card (and `GET /api/v1/analytics/upstream-checks`, the MCP tool `upstream_checks`) shows, per node and upstream since start:
- **DNSSEC verdicts** on its answers, when `[dnssec] mode` validates: secure, unsigned, bogus, undecided. An upstream with bogus answers others don't have may be tampering, or broken.
- **Error codes** it attached to its answers (Extended DNS Errors, RFC 8914). EDE 15 (Blocked), 16 (Censored), and 17 (Filtered) mean the upstream filters names itself: expected from a family filter, a surprise from a "plain" resolver.
- **Second opinions** (off by default):
  ```toml
  [upstream_check]
  sample_every = 1000          # one forwarded question in 1,000 is asked again (0 = off)
  # reference = "quad9-only"   # an upstream group to ask; default: another member of the same group
  keep = 100                   # disagreements kept
  ```
  After the device has its answer, a background task asks another upstream the same question and compares: **same**; **other addresses** (both had addresses, none in common: CDNs and geo-DNS answer differently per resolver, usually harmless); **other response** (a different response code); **filtered** (one side had addresses, the other none, or only `0.0.0.0`, `::`, or loopback: one of them filters that name); **no second answer**. The latest disagreements are listed with both answers; names follow the query log's privacy level. A group with a single upstream gets no second opinions unless `reference` names another group. At most 8 run at once; more are skipped.
- **Privacy:** the second upstream sees the sampled names, which is why it's off by default. One in 1,000 adds 0.1% to upstream traffic.
- `/metrics`: `wrendns_upstream_dnssec_total{upstream,result}`, `wrendns_upstream_ede_total{upstream,code}`, `wrendns_upstream_check_total{upstream,result}`, for the upstreams that are configured now.
- Cost: on the path to an upstream only (never for cached or blocked answers): one look for an EDE in each upstream answer and a counter per DNSSEC verdict.

### Query events
Besides counters, every query also produces a detailed **event**: the time, the client and its group, the name and type, the outcome, the response code, which list and rule blocked or allowed it, and the timings. Every upstream exchange produces one too. Events feed the query log, top lists, and per-client analytics, which the web UI and the API (`GET /api/v1/queries`, `/api/v1/stats/...`) read.
- Each thread writes events into its own buffer without waiting or locking, and a background thread collects them every 25 ms. If a buffer ever fills, events are dropped and counted, and DNS answers are never held back. Counters and the metrics above never drop.
- `[telemetry] ring_slots` sets the buffer size per thread, in events of about 128 bytes (default `4096`, 512 KiB). That's about 170 ms of a fully loaded worker. Raise it if `wrendns_telemetry_dropped_total` ever grows.
- Collected so far, in memory: per-second counts for the last 15 minutes and per-minute counts for the last 48 hours; for the current and previous hour, the top domains, blocked domains, NXDOMAIN names, clients, and each recent client's top domains; and latency percentiles by path, query type, client, and upstream.

| Metric | What it tells you |
|---|---|
| `wrendns_telemetry_events_total{ring}` | events written, per thread name (`udp-<port>-<n>` for the UDP workers; Tokio's workers share `wrendns-rt` and are summed) |
| `wrendns_telemetry_dropped_total{ring}` | events dropped because a buffer was full (should stay 0) |
| `wrendns_clock_steps_total`, `wrendns_clock_last_step_seconds` | times the event clock followed a step of the system clock (a Pi setting its clock from NTP after WrenDNS started, a resume from suspend), and the latest step. Events, the query log, and the rollups stay on the wall clock across a step. |

### Query log
Every query event is also written to the **query log** on disk, in `<data_dir>/qlog/YYYY/MM/DD/HH-<node>-<part>.seg`: one file per hour, compressed by column, about 14 bytes per query, 16 with the answer address (50 million queries take about 690 MB, 800 MB with it).
```toml
[telemetry.qlog]
enabled = true
retention_days = 30          # delete older hours
retention_bytes = "2GiB"     # and the oldest hours beyond this total
privacy_level = 0            # 0 full; 1 hide domains; 2 hide domains and clients; 3 no per-query log
record_answers = true        # keep the address each A or AAAA answer pointed at (privacy level 0 only)
flush_interval_secs = 10     # write at least this often (a crash loses at most this much detail)
fsync = false                # true: sync every write (slower on SD cards)
```
- Writes are sequential and batched, about one every 10 seconds on a quiet network, so it's gentle on SD cards. A slow or full disk never slows DNS: if the writer falls behind, rows are dropped and counted (`wrendns_qlog_rows_dropped_total`). The store reports on itself too: `wrendns_qlog_block_write_seconds` (the time block writes take; `rate(..._sum) / rate(..._count)` is the average), `wrendns_qlog_segments` (segment files on disk), and `wrendns_qlog_write_errors_total`.
- `privacy_level = 1` stores each name as a hash, so identical names still group together but can't be read back; `2` also drops client addresses; `3` keeps no per-query log at all (counters, top lists, and graphs still work).
- **The answer address (`record_answers`, T26.7, ADR-1122).** For an A or AAAA question the row also keeps `answer`, the first A or AAAA record of the answer as it was sent to the client (after any CNAME chain; the node does not reorder records), as plain text in the form of `client`: no zone, no brackets, an IPv4-mapped IPv6 address shown as IPv4. It is left out for every other question type (the `ipv4hint` and `ipv6hint` of an HTTPS or SVCB record are hints, not the answer), for a blocked, truncated, rewritten, NODATA or NXDOMAIN answer, and for a DNS64-synthesized one it holds the IPv4 address the synthesis used. It is on by default, after an upgrade too, and it changes what a node keeps: the log now says where each device's lookups pointed, for as long as it keeps rows (the release notes say so, and an admin sees a one-time notice on the Query log page with a link to the switch, which an admin can dismiss). The Query log page shows it as the **Destination** column (an address links to every query that pointed there) and has a **Destination** filter that takes one address or several, comma-separated; where this node is not keeping addresses (`recordAnswers` false) the page says why the column is empty, and the live view shows the address of a new row at privacy level 0 with the switch on but does not filter by it. `record_answers = false`, or the switch under Settings, Query log ("Keep the address each answer pointed at"), stops storing it from the next row, with no restart; privacy levels 1 and above store none at any setting, decided when the row is written as names and clients are (a rise of the level does not rewrite old rows). The live map keeps address prefixes (a /24 or /48, never the whole address) whatever this says. `GET /api/v1/system/info` has `recordAnswers`: true when the log is on, `record_answers` is on and the privacy level is 0, so a reader that sees a row without `answer` can tell whether the node stores answers now (rows older than the feature never have one). Cost: segment version 2 adds a dictionary of the distinct addresses and one column, about 2 bytes a row after compression on a home-network-shaped corpus (13.9 bytes before, 16.0 after; the same rows with no answers still cost 13.9), and the block index holds the address too, so a rare answer address is found as a rare name is: `GET /api/v1/queries?answer=192.0.2.7` (a list, comma-separated, at most 100) and the `answer` argument of the MCP tool `search_queries` read the blocks the index allows, not the whole window. The support package treats `answer` as it does `client`: the address is replaced at the default levels. A node in ship mode writes segment version 1, with no answers, until the node it ships to announces that it reads version 2 (the `qlog_answers` feature of the version exchange); older segments are still read.
- **Where answers point (`locate`, T26.12, ADR-1122 sections 2 and 6).** The Query log page has a **Where answers point** switch (in the URL as `locate=true`, kept by a search): each Destination then shows its country code beside the address and, on hover, the city, region, network owner and AS number and the database that placed it. The log stores only the address; the place is found when the page is read, in the GeoIP databases of the node you are connected to (the country file, the city file for region, city, coordinates and accuracy, the network owner file for `asn` and `networkOwner`), so a newer database places an old row again and `location.db` (`dbip-city-lite 2026-11`) says which database did. `GET /api/v1/queries?locate=true` and the `locate` argument of the MCP tool `search_queries` add `location` (`country`, `region`, `city`, `lat`, `lon`, `accuracyKm`, `asn`, `networkOwner`, `db`) to each row that has an `answer` and an entry, and the page's `locationUnavailable` says why a row has none: `geoip_off`, `geoip_missing`, `privacy` (the query-log privacy level is above 0: no address is placed, also for rows written before a rise) or `budget` (some rows were left out). It needs the same scopes as the page and is never sent to another node: in a cluster the node that serves the request places every row, a peer's too. The work is bounded so that DNS is never slowed: a page asks about at most 1,000 distinct addresses; all locate work on a node (pages, streams and the world view) goes through one semaphore of two permits (one on a node of two cores or fewer), each permit holds one page set of at most 256 KiB, a request that waits more than 250 ms for a permit, or whose lookups take more than 250 ms, answers `budget` for the rows it did not reach, and the page is returned whole. The live stream (`/api/v1/queries/stream?locate=true`) keeps a table of its last 1,024 addresses, asks about at most 200 new ones a second, and marks a row past that `locationUnavailable: "budget"` (the next row with that address is placed); its rows carry `answer` at privacy level 0 with `record_answers` on, as stored rows do. Names in a `location` come from a downloaded file (cleaned where they are read, never markup): show them as text. The place is a database's best guess, not a street address.
- What the levels cover: everything WrenDNS keeps or shows, as on Pi-hole. The query log, the live tail, [event sinks](#event-sinks), the dashboard's top lists, a device's page, and the hourly top lists kept in `rollups.db` all show hashed names at 1 and above, and no client addresses at 2 and above (every query then counts as one client). Anomaly detection and new-device alerts are off at 1 and above: their findings name domains and devices. The masked-client warning is off at 2 and above. Counts, graphs, and latency keep working at every level.
- What level 1 protects against: the hash is keyed with a random key kept in `<data_dir>/privacy.key` (in a cluster, the primary's, which every node adopts so logs group the same everywhere). When the file can't be written the node hashes with a random key held in memory, publishes that key to the members, and stores it once the directory can be written; if the node restarts before that, labels change. Someone holding the log but not the key can't check whether a name they suspect was queried. Anyone with the key and the log can; keep the data directory private, or use level 3.
- Search it in the web UI's **Query log**, through the API (`GET /api/v1/queries`), or from the command line:
  ```sh
  wrendns qlog search doubleclick -c wrendns.toml                  # names containing "doubleclick"
  wrendns qlog search --client 192.168.1.50 --status blocked --since 3600
  wrendns qlog search '*.example.org' --match glob -t AAAA --json    # JSON lines
  wrendns qlog search --min-ms 500 --limit 20                      # slow queries
  wrendns qlog search doubleclick --not-name --since 3600          # the last hour, except names containing "doubleclick"
  wrendns qlog search --status blocked --not-status --since 600    # everything that was not blocked
  ```
  Results come newest first; the last line prints a `--cursor` for the next page. `--match` is `substring` (default), `exact`, `suffix` (the name or anything below it), `glob`, or `regex`.
- **"Everything except":** each filter can be turned around to keep the queries that do *not* match it: `--not-name`, `--not-client`, `--not-status`, `--not-qtype` on the command line; `nameNot`, `clientNot`, `statusNot`, `qtypeNot`, `rcodeNot` (`=true`) on `GET /api/v1/queries` (the Live stream takes all but `rcodeNot`); and on the Query log page the **Match** menu's "does not contain", "is not", "is not, or under", "does not match wildcard", "does not match regex", the **not** boxes beside Client, Type, and Rcode, and the **not** chip before the statuses. A flag needs its filter (`nameNot` needs `name`). A negated `rcode` also keeps the queries that got no response code. A negated search can't use the per-block name index (that only says "maybe here", never "not here"), so it reads every block the time range and the other filters leave, like a "contains" search does: on a long log, add a time range or another filter. In a cluster, nodes older than this version don't answer a negated search or Live view and are listed as not reached, rather than answering rows that weren't negated.
- Searching is fast because it looks at the list of names first and skips whole files that can't match: on a Raspberry Pi 4, finding a rare name in 50 million queries over 30 days takes about 0.2 s, and the slowest searches about 2 s. Searches use up to 4 threads at the lowest CPU priority, so they never slow DNS down.
- Metrics: `wrendns_qlog_rows_written_total`, `_rows_dropped_total`, `_bytes_written_total`, `_segments_removed_total`, `_write_errors_total`.
- **The row menu (T58.2, ADR-1148).** Each row of the query log, and of the live view, has a **⋯** button. Its menu offers **Allow** and **Block**, each for this device, its group or everyone, for 1 hour, until midnight or always (a [quick rule](#quick-rules) for the row's name and its subdomains; a rule that already covers that name for that scope is changed, not duplicated), **Hide this name from the log** and **Hide this device from the log** (added to `[exclusions.log]`, see [keeping names and devices out of the log](#keeping-names-and-devices-out-of-the-log); the queries are still answered and counted), and **More options…**, which opens the **Why?** drawer with the quick rule form filled in. An entry shows only if your role may use it (rules and exclusions are an operator's). After each action a message says what changed, with a link to the rule or the exclusions and **Undo** for 10 seconds. The live view holds new rows while the menu is open. The menu works from the keyboard: Enter or Space opens it, the arrow keys move, Left or Backspace goes back, Escape closes it.

### Keeping names and devices out of the log
Noise drowns out what matters: phones checking their connection, time servers, a monitoring probe asking every few seconds. Keep them out of the log and the statistics:
```toml
[exclusions]
enabled = true                                           # off keeps the lists, logs everything again
names = ["connectivitycheck.gstatic.com", "ntp.org"]     # each with its subdomains
clients = ["192.168.1.10", "10.20.0.0/24"]               # addresses or networks
```
- Their queries are still answered as usual and still counted in Prometheus (`wrendns_queries_total`), but left out of the query log, the live view, the dashboard and top lists, device pages, anomalies, the event sinks, OTLP traces, and exemplars. `wrendns_queries_excluded_total` counts them.
- The dashboard's totals leave them out, so they'll be lower than Prometheus's.
- From the next query on, on every node of a cluster (`[exclusions]` is shared). Queries logged before stay (and the top lists rebuilt after a restart skip them too).
- In the UI: **Settings → Query handling → Kept out of the log**, with a toggle, checked before it's applied, and *Revert to the file*. Under a Git-managed configuration, change `[exclusions]` in Git; the UI shows the TOML to commit. API: `PUT /api/v1/exclusions/default`; MCP: `plan_set_exclusions`.

**Known limit: names after a reload.** A row keeps the place that its group, its list and its upstream had in the configuration, and is shown with the names of now. When a change moves one of them (a group or a list is added before it or removed, say), the rows from before that change can show and filter under another's name. The name asked for, the device, the time and the answer are not affected, and neither are the dashboard's numbers by group. A later version will keep the names in the log (ADR-1207).

### Keeping queries out of the query log only
Some queries you want counted but not listed: the node's own lookups. keepalived's health check, a watchdog, and programs on the host ask the node every few seconds, and all of them show up as client `127.0.0.1`, group `default`, name `localhost` (the check's own question), burying the real traffic in the log. `[exclusions.log]` leaves them out of the **query log** while the statistics keep counting them:
```toml
[exclusions.log]
own_lookups = true                          # loopback and this node's own addresses
clients = ["kitchen-tablet", "10.20.0.0/24"]  # device names, addresses or networks
domains = ["localhost", "*.lan"]            # localhost is that name only; *.lan is every name under lan

[[exclusions.log.names]]                    # a name with a match kind (ADR-1148)
name = '^([a-z0-9-]+\.)*events\.data\.microsoft\.com$'
match = "regex"                             # "subdomains" (the default), "exact" or "regex"
```
- **What stays out:** the query log, the live view and the event sinks. **What still counts:** the dashboard, top lists, device pages, anomalies, the live map and Prometheus (`wrendns_queries_total`). `wrendns_queries_log_excluded_total` counts what the log skipped. To remove a query from the statistics too, use `[exclusions]` above (ADR-1014).
- **`own_lookups`** (off by default) covers `127.0.0.0/8`, `::1`, the addresses this node's listeners are bound to, `WRENDNS_NODE_IPS` (the Helm chart sets it), and the address the kernel would use to reach the outside. It does not cover the addresses of other nodes or of the gateway.
- **Device names** are the names under Clients (`[[client]] name`, any case); a name no client has matches nothing. Domains are exact (`localhost`) or `*.` for everything below a name, never the name itself. `[[exclusions.log.names]]` entries say what they match: `subdomains` (the name and everything under it; the default), `exact`, or `regex` (a regular expression matched against the whole lower-case name, with the limits of a quick rule's; refused with the reason when it does not compile). In the UI each is one line of **Log only: names by match** (`regex <pattern>`, `exact <name>` or a name), with the same preview of the last 1,000 logged names. An older cluster member refuses `names` until it is upgraded.
- It applies when the event is written, on the node's background thread: nothing is added to answering a query beyond what was there. It takes effect on the next query on every node (`[exclusions]` is shared); queries logged before stay.
- In the UI: **Settings → Query handling → Kept out of the log**, the three "Log only" fields. API: the `log` object of `PUT /api/v1/exclusions/default`; MCP: `plan_set_exclusions` (`log`). The Pi-hole importer maps Pi-hole's excluded domains and clients here (`webserver.api.excludeDomains` and `excludeClients`, or `API_EXCLUDE_DOMAINS` and `API_EXCLUDE_CLIENTS`) and lists them in its preview; patterns that aren't plain are named as not imported.
- **A health check that is never logged:** point keepalived, a load balancer or a monitor at `GET /readyz` (or run `wrendns health`) instead of querying the node's DNS yourself: see [`/readyz` asks the listener](#readyz-asks-the-listener).

### `/readyz` asks the listener
`GET /readyz` (on the API port and the metrics port) answers 200 only while the node's own UDP listener answers a DNS question: the node sends one to its first UDP listener on loopback (a wildcard bind is asked on `127.0.0.1`) and waits up to 1.5 seconds. It answers 503 otherwise, with `{"ready":false,"reason":"dns_unanswered"}`, and for the other reasons as before (starting, shutting down, maintenance). The body says nothing else about the node or its configuration, and the route needs no sign-in (it answers only clients in `[access] allowed_networks`).
- The question is the probe name `probe.wrendns.invalid`, answered locally and never forwarded. Like the watchdog's and the synthetic probes' queries, it is kept out of the query log, the live view and the statistics (OBS-020), however often a balancer asks. It is the one thing about it that is still counted: `wrendns_queries_total` on `/metrics` counts it, because that counter sits on the answer path, which is left alone.
- What it proves, and what it does not: that the node's first UDP listener receives a query and replies (any reply counts, REFUSED included). It does not exercise the cache, the filter or the upstreams, and it does not check the TCP, DoT or DoH listeners. Pair it with an upstream check (`/api/v1/health`) if you need those.
- The answer is reused for one second, so many callers add no more than one question a second.
- With no UDP listener (DNS over TLS only, say) there is nothing to ask and the listeners being bound is the answer. Before the listeners are bound it is 503 `starting` as before.
- `wrendns health` (default `--url http://127.0.0.1:8053/readyz`) exits 0 on a 200: use it where `wget` is missing. [`deploy/keepalived/check-wrendns.sh`](../deploy/keepalived/check-wrendns.sh) is this one call.

### Internal names
Some names are your own network talking to itself: reverse lookups of private addresses (`20.1.168.192.in-addr.arpa`) and, in Kubernetes, the cluster's names (`postgres.db.svc.cluster.local`). A pod's search list alone turns one lookup of `api.github.com` into three failed ones under `cluster.local` first. These **internal names** get their own top list, so the dashboard's **Top domains** shows what your network reaches outside:
- The dashboard's **Top domains** list switches between **Internet** and **Internal**. The NXDOMAIN list leaves internal names out too.
- Long names stay on one line. A Kubernetes service shows as its name with the namespace beside it (`postgres` and `db` for `postgres.db.svc.cluster.local`); a pod's search-list variants of one name are a single row marked **search suffix ×3**; long hash labels are shortened and reverse lookups show the address. Tap a row's count for the full name (with a **Copy** button) and, for a merged row, each variant with its count.
- They're still in the query log, the live view, a device's own top domains, the blocked list, exports, and Prometheus: nothing is hidden, only sorted.
- Internal by default: reverse lookups of private and local addresses (the same ranges as `[special] private_ptr_nxdomain`), and `cluster.local` with `[kubernetes] enabled`. Add your own, each with its subdomains, per node (`[telemetry]` isn't shared):
  ```toml
  [telemetry]
  internal_names = ["lan", "home.arpa"]   # a Kubernetes cluster domain other than cluster.local goes here too
  ```
- API: `GET /api/v1/stats/top?kind=internal`; MCP: `top_items` with `kind: internal`. At privacy level 1 and above the list holds hashed names, sorted the same way. Top lists rebuilt from a privacy-hashed query log after a restart count those names as domains.

### OpenTelemetry (OTLP)
Push the metrics to an OpenTelemetry collector (the OpenTelemetry Collector, Grafana Alloy, a hosted backend) instead of, or as well as, having Prometheus scrape them:
```toml
[telemetry.otlp]
endpoint = "http://otel-collector:4318"    # OTLP/HTTP; metrics go to <endpoint>/v1/metrics
interval_secs = 60
# headers = { "x-api-key" = "..." }        # for hosted collectors
```
- The metric set is exactly what `/metrics` serves: counters become cumulative monotonic sums, gauges stay gauges, and histograms keep their buckets. Resource attributes: `service.name = wrendns`, `service.version`, `host.name` (the node name), `service.instance.id` (the node name again, so the nodes of a cluster are told apart) and, on a cluster member, `wrendns.cluster.name`. These five are reserved.
- **Encoding.** `encoding = "json"` (the default) is OTLP/HTTP with JSON, which every OTLP/HTTP receiver accepts. `encoding = "protobuf"` sends the same messages as OTLP/HTTP protobuf (`Content-Type: application/x-protobuf`), smaller on the wire, for backends that take protobuf only. `encoding = "grpc"` makes the same protobuf messages a gRPC unary call over HTTP/2 to the collector's `MetricsService/Export` and `TraceService/Export` methods (use the collector's gRPC port, usually 4317; `https://` negotiates `h2` by ALPN, `http://` speaks HTTP/2 with prior knowledge). The address is the base address in every case; WrenDNS adds the path. The three encodings carry the same content: the protobuf is made from the same document the JSON is. Event sinks' logs stay OTLP/HTTP JSON.
- **Compression.** `compression = "gzip"` sends the metrics and trace requests gzip-compressed (`Content-Encoding: gzip`; for gRPC the message is compressed inside its frame, `grpc-encoding: gzip`); the default is `none`. An event sink's logs have their own request path and are not compressed.
- **Resource attributes of your own.** `resource_attributes = { "deployment.environment" = "home" }` adds attributes to metrics, traces and `otlp_logs` event sinks (at most 16; a name is letters, digits, `.`, `_` or `-`, at most 64 characters; a value is 1 to 256 characters; the reserved names above are refused). `otlp_logs` sinks also carry `wrendns.cluster.name` on a cluster member and pick up changes without a restart.
- **A private CA for the collector.** An `https://` endpoint is checked against the built-in public roots and, in addition, the certificates in `tls_ca` (a PEM file; file only) or `tls_ca_ref` (the name of a [stored secret](#stored-secrets) of the `pem` kind holding the CA certificate; set it with the UI or the API). It is read again at every export, so a rotated CA applies at the next one. One of the two, and the endpoint must be `https://`. A `tls_ca` in the file also applies when the destination is set in the UI (a CA is not a destination); a `tls_ca_ref` chosen on the card replaces it. A file with no certificate in it is an error, not "no extra trust"; the export logs it once and sends nothing until it works. A resolver pod holds no stored secrets, so it doesn't export when `tls_ca_ref` names one.
- Settings -> Telemetry has a control for each. In a cluster, the first save with gzip, and the first save with a protobuf or gRPC encoding, resource attributes or a private CA, waits until every member's build knows the option (409 `upgrade_required` names the member); plain JSON with none of them is never held.
- Next to the Home Assistant OpenTelemetry Collector add-on: see [home-assistant-otel.md](home-assistant-otel.md). The add-on exports only, so WrenDNS sends to the same backend or to a collector of your own.
- For **query events as OpenTelemetry logs**, add an event sink with `format = "otlp_logs"` (below), pointed at `<collector>/v1/logs`. Each record has a one-line body (`A example.com from 192.168.1.5: blocked`) and attributes (`dns.question.name`, `dns.question.type`, `dns.response_code`, `client.address`, `client.name`, `wrendns.status`, `wrendns.list`, ...); blocks are `WARN`, the rest `INFO`.
- A collector that's down costs only that interval's points; DNS never waits for it.
- **Without a restart, from the UI.** Settings -> Telemetry (an admin changes it; operators see it read-only) sets the collector's address, the interval and the headers. A header's value is a [stored secret](#stored-secrets) named in `header_refs`, entered through the write-only secret field and read again for every export, so a rotated key goes out from the next one. The change applies on every node within seconds. `PUT` and `DELETE /api/v1/otlp/default` do the same (`GET /api/v1/otlp` reads it; the MCP tool `list_event_sinks` reads it too); the body is `endpoint`, `interval_secs`, `header_refs`, `compression` (`none` or `gzip`), `encoding` (`json`, `protobuf` or `grpc`), `resource_attributes` (a map) and `tls_ca_ref`. The API refuses a `tls_ca` path (a path the API can set is a path an admin can point at any readable file; the file sets it). The API takes no inline `headers`, no password in the address and no trace settings: those stay in the file, which also wins whenever it sets an `endpoint`, `headers` or `header_refs` (409 `set_by_file`; an inline header reads `<redacted>`). A resolver pod holds no stored secrets, so it doesn't export when a header names one.
- A change to the file (or a SIGHUP) now applies the collector, interval and headers as well; the trace settings are still read at start.

### Exemplars and traces
From a latency graph to the query behind it.

- **Exemplars:** each bucket of `wrendns_query_duration_seconds` carries an *exemplar*, a recent query that landed in it (its trace ID, its latency, and when it happened). They're in the OpenMetrics format, which Prometheus asks for by default. Prometheus keeps them when started with `--enable-feature=exemplar-storage`, and Grafana then shows them as dots on the latency panels (the bundled dashboard turns them on). Each bucket's exemplar is replaced at most once a second, so it's a recent example from that bucket, not the slowest query. `[telemetry.metrics] exemplars = false` turns OpenMetrics off; `/metrics` then always answers the plain Prometheus text format.
- **From the dot to the query:** in Grafana's Prometheus data source, under *Exemplars*, add a link with label name `trace_id` and URL `https://<your WrenDNS>/#/queries?trace=${__value.raw}` (or point it at your Tempo data source when traces go there).
- **The query behind a trace ID:** open the query log with `#/queries?trace=<ID>` (or `GET /api/v1/queries?trace=<ID>`, the MCP tool `search_queries` with `trace`). The ID holds the query's start time and a hash of its query-log fields, keyed with the cluster's privacy key, so it finds the row on whichever node logged it and can't be used to confirm a guessed name.
- **Traces:** send some queries to your OpenTelemetry collector as traces (Grafana Tempo, Jaeger, and the like):
  ```toml
  [telemetry.otlp]
  endpoint = "http://otel-collector:4318"   # traces go to <endpoint>/v1/traces
  traces_sample_every = 1000                # 1 query in 1,000 (0: none, the default)
  traces_slow_ms = 250                      # and every query that took at least 250 ms (0: none)
  ```
  Each query is a server span (`DNS A`, with `dns.question.name`, `dns.question.type`, `dns.response_code`, `client.address`, `network.transport`, `wrendns.status`, `wrendns.group`, `wrendns.node`) and, when upstreams were asked, a client span for the wait (`upstream quad9`, with `wrendns.upstream` and `wrendns.attempts`; it's placed at the end of the query, since the event records how long the wait was, not when it began). A SERVFAIL marks the span as an error. Its trace ID is the same as the exemplar's and the query log's.
- Spans are built from the query event on the analytics thread and sent every 5 seconds, at most 512 queries per request. At most 4,096 wait; more are dropped, never slowing DNS. `wrendns_traces_total{result="sent"|"dropped"|"failed"}` counts them.
- Names and clients follow the query log's privacy level: names hashed at 1 and above, no client address at 2 and above.

### dnstap
Stream client queries and responses, as the DNS messages themselves, to a dnstap reader (`dnstap-read`, `fstrm_capture`, Vector, Logstash, a network-security monitor):
```toml
[telemetry.dnstap]
socket = "/run/dnstap.sock"     # a reader listening on a Unix socket, or:
# address = "tcp://10.0.0.5:6000"
sample_every = 1                # 1 = every query; 10 = one in ten
buffer = 10000                  # copies held while the reader is slow
```
- Each sampled query becomes a `CLIENT_QUERY` and a `CLIENT_RESPONSE` message with the client's address, the transport (UDP, TCP, DoT, DoH, DoQ), the times, and the full query and response messages.
- Frame Streams with the usual handshake; if the reader isn't there, WrenDNS keeps retrying (every few seconds) and drops copies meanwhile. A reader that accepts the connection but stops reading is given up on after 5 seconds and reconnected, with a warning in the log. DNS never waits for it: copies go through a bounded queue (`buffer`), and with dnstap off the query path does nothing extra. Dropped copies are counted in `wrendns_dnstap_dropped_total`.
- **Upstream traffic too** (`forwarder = true` under `[telemetry.dnstap]`): each query WrenDNS sends to an upstream and its answer become `FORWARDER_QUERY` and `FORWARDER_RESPONSE` messages with the upstream's address, port, and protocol (UDP, TCP, DoT, DoH, DoQ, DNSCrypt), sampled like client messages. The built-in recursive resolver's own queries aren't included here: with `resolver = true` (off by default) each query it sends to an authoritative server and the answer become `RESOLVER_QUERY` and `RESOLVER_RESPONSE` messages with the server's address, port and transport (UDP or TCP), sampled on their own count like the others (a truncated answer repeated over TCP is one exchange, over TCP; a server asked again because it did not echo the letter case is a second exchange; a query that went unanswered is a query with no response).
- **Change it from the web UI or the API** (OBS-007, API-905, ADR-1107): Settings → System has a **dnstap output** card with every field (`socket`, `address`, `sample_every`, `buffer`, `forwarder`, `resolver`), and `PUT /api/v1/dnstap-settings/default` (a dry run first with `?dryRun=true`) and `DELETE` (back to the file) do the same. **The settings are each node's own**: a change is for one node, the one whose card you are on (a replica's card is that replica's, not the primary's) or the one the API call is sent to, and it is judged against what that node will run after its next start (its config file plus its own saved value). Another node's settings, and the cluster's member list, play no part, and the same socket path on two hosts is two settings. Only an admin can change them: the copies carry client addresses and names, so a viewer, an operator and an agent token are all refused (an agent can read the settings with the `get_dnstap_settings` MCP tool). Turning the tap on, pointing it at another socket or address, copying more kinds of exchange (`forwarder`, `resolver`) or sampling more often counts as sending more out of the process, so it goes through the same guarded review as the other settings that weaken security (the setting is called `dnstap-output`): a preview that says what it does and marks it "weakens security", a phrase you type (`<node> dnstap-output`, which the server checks), a sign-in within the last 10 minutes (an API token has none: use the web UI), and an audit record `settings.guarded`. The card hands the change to that review by itself when you press **Check**; through the API the ordinary `PUT` refuses it with 409 `guarded_only`, and `POST /api/v1/guarded/dnstap-output/preview` followed by `POST /api/v1/guarded/dnstap-output` (with the `previewId` and the phrase) makes it. The review is for one node (the one you are on, or the one picked in Settings → System → Guarded settings). Turning it off, sampling less, a feed off and a different queue size only narrow what is copied, so they stay an ordinary admin write, with no phrase; the change is saved as that node's own entry and takes effect after that node restarts (the card says **Restart needed**, and shows the settings the node will run). A change that is not a widening is accepted for a replica too, judged on that replica's own files (the replica sends them along with the request), and it never touches another node's settings. `DELETE` gives the node's config-file values back after its restart, and is judged the same way: when the file's values copy more than the node will run now, it is refused with 409 `guarded_only` and the card opens the review with the file's values for you; otherwise it just removes that node's saved value. The review the card opens for a refused revert saves a value equal to the file's values today; it is not a return to the file: if the file later drops one of those values the node keeps the saved value; while the file sets a field the file's value wins, and if that would copy more than both the saved value and the file alone, the saved value is not applied until the file changes back. Remove the saved value to follow the file again. An ordinary write on a node whose saved (confirmed) value would be dropped by it, because the config file sets a feed, a sampling or a reader that displaces it, is refused with 409 `conflict` rather than saved: remove the saved value first (`DELETE`, or Remove on the card) or change the file. A node that has set a replicated value aside after failed starts counts it as not run, so removing it is not held for the review. A `DELETE` on a node with no saved value is 404. A config file that sets only the reader's socket locks that field only: the feeds and the sampling still go through the review (and the file's socket stays). A `socket` set from the API or the card is an absolute path (a relative one in the file loads, with a warning). The values are bounded as the file's are, and the API and the card also cap `buffer` at 1,000,000 because the queue is allocated at its full size when the node starts (a file that sets more still loads, with a warning; `buffer` 100 to 1,000,000, `sample_every` at least 1, a socket or an address but not both). A field the config file sets stays as the file sets it. The change is audited with the node it was for and that node's old and new values (a change forwarded from a replica names the replica), and a cluster holds the first write until every member's build announces the dnstap settings (409 `upgrade_required`).
- **Read at startup: a saved change applies after a restart of the node it was made on (each node has its own).** The tap and its writer start once. Until a node restarts it keeps the tap it started with, and the card (and the entry's `restart_needed`) says **Restart needed**; deleting the API's values brings the file's back, again after a restart.

### Event sinks
Copy every query event to your own log pipeline (Loki, Elastic, Splunk, Graylog, a SIEM) as it happens:
```toml
[[telemetry.sink]]
name = "archive"
type = "file"                            # JSON lines, rotated
path = "/var/log/wrendns/queries.jsonl"
max_bytes = "100MiB"                     # then queries.jsonl.1, .2, ...
keep = 3

[[telemetry.sink]]
name = "siem"
type = "syslog"                          # RFC 5424
address = "udp://192.168.1.20:514"       # or tcp:// (octet-counted frames), or tls://host:6514
# tls_ca = "/etc/wrendns/siem-ca.pem"   # tls://: a private collector's CA (public roots always work)
facility = 16                            # local0
format = "cef"                           # json_lines (default), cef, leef (2.0), or ecs (8.x)
events = ["block", "audit"]              # query, block, audit; empty means query and block
statuses = ["blocked"]                   # filter query events by status; empty means all

[[telemetry.sink]]
name = "loki"
type = "webhook"                         # batched HTTP POST
url = "https://logs.example.net/ingest"
format = "json_lines"                    # or json_array, otlp_logs, cef, leef, or ecs
token_file = "/run/secrets/ingest-token" # sent as "Authorization: Bearer <token>"
# token_scheme = "Splunk"                # for Splunk HEC
batch = 500                              # events per POST
flush_secs = 5                           # or whatever arrived in 5 s
# spill_max_bytes = "64MiB"              # keep refused batches on disk until the collector is back
```
- Each JSON event is the same JSON object as a row of `GET /api/v1/queries` (`time`, `client`, `clientName`, `group`, `name`, `qtype`, `status`, `rcode`, `proto`, `list`, `rule`, `totalMs`, `upstreamMs`, `answers`, `node`), with the query log's `privacy_level` applied (names hashed at 1, clients removed at 2).
- **SIEM formats (`format`, REQ: OBS-905, ADR-1139):** `json_lines` (default), `cef` (CEF version 0), `leef` (LEEF 2.0 with `^` delimiter) and `ecs` (Elastic Common Schema 8.x, one JSON object per line) work on `file`, `syslog` and `webhook` sinks; `json_array` and `otlp_logs` are for webhooks only. Webhooks send `application/x-ndjson` for `json_lines` and `ecs`, `text/plain; charset=utf-8` for `cef` and `leef`, and `application/json` for `json_array` and `otlp_logs`. Every untrusted value (queried name, client name, actor, target, reason, detail, node name) is capped in character count before escaping, stripped of control characters and Unicode line separators, and escaped so it cannot end a record or forge a field. Privacy levels 1 and 2 hold in every format (domains hashed at 1; client IP and client name omitted at 2).
- **Severity table (ADR-1139 point 9):** CEF (`0–10`), LEEF `sev` (`1–10`) and ECS `event.severity` use the same numbers: allowed or cached query `1`, blocked query `3`, blocked by a security/malware/threat list `5`, routine audit entry `2`, security change in the audit log `5`, refusal or failed sign-in `6`.
- **Events (`events`, REQ: OBS-906, ADR-1139 point 10):** choose `query` (non-blocked DNS queries), `block` (blocked DNS queries) and `audit` (this node's own audit log entries). Empty or omitted means `query` and `block`; audit events are off unless named. Audit entries are not replicated — each node exports its own. A full sink buffer drops and counts audit events in `wrendns_sink_dropped_total{sink}` without delaying the audit write or DNS. In a cluster, `cef`/`leef`/`ecs` and non-empty `events` wait until every member announces `siem_sinks` (`409 upgrade_required`).
- Syslog messages keep RFC 5424 framing: `<PRI>1 <time> <host> wrendns - query - <payload>` for queries (severity *notice* for blocks, *informational* for the rest) and `<PRI>1 <time> <host> wrendns - audit - <payload>` for audit entries (severity *warning* for refusals/failed sign-ins, *notice* for security changes, *informational* for routine entries).
- **Syslog over TLS** (`tls://`, RFC 5425) sends the same octet-counted frames as `tcp://`, encrypted. The collector's certificate must name the host in `address` and come from a public CA or the one in `tls_ca`.
- **When a TCP or TLS collector is down,** the event in hand waits and the connection is retried with a growing pause (0.25 s up to 10 s); new events queue in the sink's buffer (`max_buffer`). Events that no longer fit, and any still waiting when the sink stops, are counted as dropped (the "dropped since start" figure on the sink in the UI, and `wrendns_sink_dropped_total`). A UDP datagram that can't be sent is counted as dropped too.
- Sinks never slow DNS: each one has its own buffer (`max_buffer`, 10,000 events) and thread. When a destination is slow or down, the buffer fills and new events are dropped, logged once a minute (`event sink fell behind`), and counted in `wrendns_sink_dropped_total{sink}`. A webhook batch that fails is retried twice (after 1 s and 2 s), then dropped.
- **Spill to disk** (webhook sinks, `spill_max_bytes`): instead of being dropped, a refused batch is appended to `<data_dir>/sinks/<name>.spill`. Once the collector accepts a batch again (or on the next quiet moment), the kept events go first, oldest first, up to 20 batches at a time; the file is removed when it's empty. Past `spill_max_bytes`, batches are dropped as before. The file survives restarts. Off by default, and best kept modest on an SD card.
- **Changed without a restart.** Add, change or remove a sink in Settings -> Telemetry (an admin; operators see the list read-only), with `PUT` and `DELETE /api/v1/sinks/{name}` (`GET /api/v1/sinks` lists them with whether this node runs each and its dropped count; the MCP tool `list_event_sinks` reads the same), or in the configuration file followed by a reload. It applies on every node within seconds. A webhook's token is a [stored secret](#stored-secrets) (`token_ref`), entered through the write-only secret field and read for every batch. A sink made in the UI is stored on the primary and replicated to every full member with the rest of the cluster's configuration, as one more part of the signed version (references only: a secret travels by the secrets' own replication). A file sink made in the UI is a file name, written under each node's `<data_dir>/sinks/`. The API never takes `token_file`, `tls_ca`, a password in a URL or a directory: those stay in the file. A sink the file defines (by name) wins: it is read-only in the UI, and a `PUT` to its name is refused (409 `set_by_file`). A copy of that name stored through the API (made before the file defined it) is hidden by it and does not run. The list shows the copy beside the file's sink: Settings -> Telemetry marks it "hidden by the configuration file" with a **Remove** button, and `GET /api/v1/sinks` (and `list_event_sinks`) lists it with `source` `api`, `running` false, `hiddenByFile` true and its URL redacted. `DELETE /api/v1/sinks/{name}` removes that stored copy, credential and all, and only the copy: on the nodes whose files define the name, the sink the file defines stays and keeps running, and the batches it kept on disk stay. The telemetry settings are per node, so a member whose files do not define the name runs the stored copy, and the delete stops it there (the dry run and the confirmation in the UI warn about it on a cluster). Only an admin can do it, only on the primary, a dry run answers the same, and the audit log records it. With no stored copy, the `DELETE` is refused as before (409 `set_by_file`). A URL with any credential (see [What in a URL is a credential](#credentials-are-never-shown)) counts as a password here, for a sink's `url` or `address` and the OTLP export's `endpoint`. **At upgrade** from a version that counted fewer parameter names, a sink made in the UI whose URL uses one of the names this version added (`?secret=`, `?jwt=` and the like) is **left out**: the node starts and runs everything else, the sink is not running, and it stays in the list (Settings -> Telemetry and `GET /api/v1/sinks`) marked not running with the reason (`left out at load, not running: ...`), the URL shown redacted and what to do; the log says the same (`left out the stored event sink`). Save it again without the credential (the token as a stored secret in `token_ref`) or define it in the configuration file. An OTLP export made in the UI whose `endpoint` holds such a credential (`?jwt=`) is checked at start the same way: it is left out (nothing is exported), and the export's page (`GET /api/v1/otlp`) shows it as not exporting with the reason; save it again with the endpoint without the credential (the token as a header from a stored secret, `header_refs`). Either can also be removed: **Remove** in the sink editor (`DELETE /api/v1/sinks/{name}`) or **Turn it off** (`DELETE /api/v1/otlp/default`) deletes the stored entry, credential and all (the node then empties the state database's write-ahead log, so the old bytes are not left in `state.db` or `state.db-wal`; while another program holds the database open for reading, such as a `sqlite3` shell or a backup tool, the bytes can stay in both files until the database is free, and the node tries again every few seconds and logs a warning once), and a save replaces it; the answer and the audit log show the stored entry with its URL redacted. On a cluster whose configuration comes from Git (the [config authority](#clusters) `gitops`) the delete still works: it is the one change the API takes there, because it removes a stored credential and changes nothing Git manages. Only an entry the node itself left out at load because its URL holds a credential can be deleted this way, only by an admin, and only on the primary (a replica refuses it, as before); a dry run answers the same, and the audit log records it. Everything else stays refused there (409 `gitops_managed`): an entry left out for another reason (more sinks than a node takes, no URL, any other problem), a save that replaces the left-out entry, deleting a stored sink or export that runs, and deleting a stored sink that a sink in the files hides. Other ways out under Git: delete the stored entry first with the `DELETE` above, then define the sink (or, for the export, `[telemetry.otlp]`) in the configuration file. While the file sets the OTLP destination, the `DELETE` of the export is refused (409, under either config authority), and the stored export stays in `state.db`, credential included, until the file's setting is removed and the `DELETE` is run. A sink is not like that: the `DELETE` removes the stored copy while the file defines the sink (see above), except under the Git authority, where it is refused. Or switch the config authority back to `api` (`wrendns cluster set-authority api` on the primary, then restart). Resolver pods hold no stored secrets, so a sink that names one isn't started there (the list says so).
- **What a change does to a running sink.** A new sink starts at once and gets events from the next batch. A sink whose settings change is stopped and started again with them. A sink that is removed sends what it holds (one try, no retries) and ends within 2 seconds; the batches it kept on disk are deleted. Kept batches belong to a name **and its URL** (`<data_dir>/sinks/<name>-<hash of the URL>.spill`): a name re-used for another collector never replays the old one's events to it, and a change that keeps the URL keeps them. The dropped-event counter of a name keeps counting across reloads, changes and removal, so `wrendns_sink_dropped_total{sink}` only ever grows. A sink that can't be built (a bad CA file, say) is left out with the reason; the others carry on. None of this runs on the query path.

## Device anomalies
WrenDNS learns how each device usually behaves and points out when that changes (the **Anomalies** page, `GET /api/v1/analytics/anomalies`, and the metric `wrendns_anomalies_total{kind}`, with `wrendns_anomalies_muted_total{kind}` for findings a [mute](#muting-a-kind-of-finding-for-a-device) matched):
- **Many more queries than usual** (`rate_spike`): this hour's queries against the device's usual count for this hour of the day.
- **Unusual traffic to one domain** (`domain_volume`): queries to one registrable domain in an hour against that device's usual volume for it. A spike one domain explains is reported once, as this.
- **Many new domains** (`drift`): registrable domains the device has never contacted, per day, against its usual number of new ones.
- **Regular phone-home** (`beacon`): a domain queried at a regular interval (low jitter) for at least 4 hours, when it wasn't periodic while the device was being learned.
- **Burst of failed lookups** (`nxdomain_storm`): in one minute, at least 30 NXDOMAIN answers to a device that are at least half its queries (malware probing generated names, or a broken app). This one needs no learning period; it's reported at most once an hour per device.
- **Chatty loop** (`chatty_loop`, for your information): a device asks one domain at a steady rhythm faster than every 30 seconds for an hour, such as a time-sync client every 2.5 s (at least 120 queries in the hour, 80 % of the gaps in one [rhythm](#a-devices-rhythm) column from 1 to 25 seconds). Reported once until the loop stops and starts again, with its rhythm strip. It's not counted as an anomaly: the sidebar badge and the `anomaly` alert leave it out, and an alert rule with `when = "chatty_loop"` asks for it.
- **Machine-generated-looking domains** (`dga`): new domains whose names look generated (`xjwqkzpvb.com`, `a8f3k2j9x1.org`), at least 2 in an hour. The score (0 to 1) uses how English-like the letter pairs are, letter/digit mixing, consonant runs, and character variety; 0.6 and up counts (0.75 at `low` sensitivity, 0.5 at `high`). Names made of real words score low even when generated.

**New domains:** the Anomalies page also lists each device's first-seen domains (after its first day), with their scores; `GET /api/v1/analytics/new-domains?since=-24h&client=<ip>` and the MCP tool `new_domains` return the same.

Every finding shows its evidence (what was seen, the usual value ± spread, the threshold, the window). Devices are quiet for their first `learning_days` (7) while their baseline forms; an alerted spike doesn't become the new normal. Findings never block anything: act on them yourself (look at the device's queries, move it to a stricter group).
```toml
[telemetry.anomaly]
enabled = true
learning_days = 7
sensitivity = "normal"         # low | normal | high
ignore_domains = ["apple.com"] # never reported (e.g. expected connectivity checks)
nxdomain_per_minute = 30       # NXDOMAIN storm: answers per minute...
nxdomain_percent = 50          # ...that are at least this share of the device's queries
```
The engine runs on the telemetry thread, never on the query path, keeps a few KiB per device (at most `max_clients`, 1024 by default), and saves its baselines to `<data_dir>/anomaly.json` hourly and on shutdown, so restarts don't restart the learning period. It's off when `[telemetry.qlog] privacy_level` is 1 or above (names and devices are hidden). Replaying the same queries always gives the same findings (fixed arithmetic on event timestamps, no machine learning).

### A device's rhythm
**Clients → Last hour → Rhythm** shows how regularly a device asks for each domain it talks to most (the ones the engine tracks, up to 16): one row per domain, one column per gap between two queries, on a log scale from under a second to two hours and longer, darker where more of the gaps fall.
- A timer is one dark, outlined cell with its period in words: a time-sync loop every 2.5 s, a phone-home every 5 min. A person browsing is a smear across many columns.
- **Recent** (the default) weighs the last couple of hours (each hour's close halves what was there and adds that hour); **This hour** shows only this hour. **Table** lists the counts.
- **usual** marks a rhythm the device already had while it was being learned; **new rhythm** one that has been regular for 4 hours or more and wasn't (the beacon detector reports it on the Anomalies page, where a beacon finding shows its own strip as it was when reported).
- Select a row for that device's queries to the domain. In a cluster, every node's view of the device is added together.
- It's measured, not judged: what alerts is still the beacon detector (30 s to an hour, low jitter, 4 hours). `GET /api/v1/clients/<ip>/rhythm` returns the bins and the words; the MCP tool `get_client_profile` includes the period and share per domain, and `find_anomalies` a beacon's bins. It needs the anomaly engine, so privacy level 0.

### A device's day
**Clients → Last hour → Day** (or **See the day** on an anomaly finding, or **Day timeline** on a device's heatmap) shows one device over a window (6 hours to 7 days) as swimlanes, from the query log:
- One lane per domain it talks to (the 30 busiest; the rest in **other**), one cell per bin (5 minutes over a day), darker for more queries. A red underline marks blocked answers, an amber tick answers slower than the latency objective. A **new** tag marks where a domain was first contacted.
- Under the lanes, the device's p99 answer time per bin; above them, dots for first contacts (hollow), anomaly findings (amber), blocked bursts (red, 10 or more blocked in a bin), and a diamond when the device's [identity](#what-is-this-device) changed (it now looks like a different product or class: "now looks like Roku player (was unknown)"), and grey ticks for changes. Select a dot for the page behind it, a lane's name for that device's queries to it.
- Point at a cell for its numbers. **Table** sums the bins into at most 24 columns. Nothing older than the query log keeps can be shown: that part is grey. If a read stops early, the drawer says so.
- In a cluster it reads the query log of the node you're on, with every node's rows that reach it. The same view within 30 seconds is answered from memory. At privacy level 1 the lanes have no names; from level 2 it isn't available.
- `GET /api/v1/clients/<ip>/timeline?from=-24h` and the MCP tool `device_timeline` (24 bins by default: hours over a day) return the lanes and the events; agents need `querylog:read`.

### Acknowledging findings
Once you've looked at a finding, acknowledge it: **Acknowledge** on its card (or **Acknowledge all**), `POST /api/v1/analytics/anomalies/acknowledge` with its `id`, or the MCP tool `acknowledge_anomalies`. It stops counting as new: the sidebar badge and anomaly alerts skip it, and the page hides it unless **Show acknowledged** is on, where it shows who acknowledged it, when, and the note. **Undo acknowledge** takes it back. Acknowledging blocks nothing and changes no configuration.
- It needs the operator role (agents: `ops:anomalies`) and is recorded in the audit log as `anomaly.ack` or `anomaly.unack`.
- **In a cluster** every node learns from the queries it answers, and the Anomalies page shows every node's findings (**Found by** names them; the same finding on two nodes is one entry). An acknowledgement made on any node is recorded by the primary and reaches every node within seconds, with the next configuration version; a node that was down gets it when it reconnects. It works in a GitOps-managed cluster too. On a replica that can't reach the primary, acknowledging fails with 503, like other changes.
- Acknowledgements are kept for 60 days from the finding's window.

### Muting a kind of finding for a device
Acknowledging clears one finding; a device that does something harmless every hour makes a new one every hour (two TVs that look up the reverse name of every address on the network answer a few hundred NXDOMAINs a minute, which is a real storm to the detector and nothing to worry about). A **mute** says: this kind of finding, for this device, stops counting. On the Anomalies page choose **Mute for this device…** on a finding: the device and the kind are filled in, you pick how long (a day, a week, or until you remove it) and write why, and the preview says what it will do before you save. The list of mutes below the findings has **Remove**.
```toml
[[anomaly_mute]]
name    = "lg-tv-ptr-sweep"
devices = ["lg-tv-living", "lg-tv-bedroom"]   # device names ([[client]]), IPs or CIDRs
# groups  = ["iot"]                           # or groups: their networks and the devices that name them
kinds   = ["nxdomain_storm"]                  # rate_spike, domain_volume, drift, beacon, nxdomain_storm, dga, chatty_loop
expires = "2026-12-31T00:00:00Z"              # optional: it stops applying (a finding created later counts again)
note    = "hourly reverse-DNS sweep"
```
- **Recorded, not counted.** The finding is made as before and listed (turn on **Show muted** on the page, or `GET /api/v1/analytics/anomalies?muted=true`), marked with the mute that matched (`mutedBy`). It isn't counted in the sidebar badge, the `anomaly` alert rule, the health level, or `wrendns_anomalies_total`; `wrendns_anomalies_muted_total{kind}` counts it, so a mute never hides that something happened. The same kind of finding for any other device counts as usual.
- **Decided when the finding is created.** Removing a mute or letting it expire doesn't change findings already recorded; ones made afterwards count. Muting is not blocking: nothing about the device's queries changes.
- **Narrow on purpose.** A mute names at least one device or group and at least one kind: there is no mute for everyone or for every kind (to switch the detector off, `[telemetry.anomaly] enabled = false`). A MAC address isn't accepted: a device's address changes with its lease, and findings are made from addresses. Name the device (a `[[client]]` with an IP or network in its `match`) or give its IP. A group means its networks and the devices that name it.
- **In a cluster** a mute is shared like groups and schedules: set on the primary, it reaches every node, including ones that were down. In a cluster whose configuration comes from Git the page and the API refuse the change (409 `gitops_managed`): add the `[[anomaly_mute]]` block to the repository (or the Helm values' `config:`) instead. On a single node that loads its configuration from Git, a mute made here is saved and the response includes the TOML to keep.
- **Through the API:** `PUT /api/v1/anomaly-mutes/<name>` with the same fields (add `?dryRun=true` to preview), `DELETE` to remove, `GET /api/v1/config/entries?kind=anomaly_mute` to list. The operator role; agents need `config:write:anomalies` (a mute can hide a compromised device, so it isn't part of any other scope, though `config:write:*` includes it) and use `plan_set_anomaly_mute` / `plan_remove_anomaly_mute`. Every change is audited as `config.anomaly_mute`.

## Alerts
WrenDNS can tell you when something needs attention: by email, on your phone through [ntfy](https://ntfy.sh), Gotify or [Pushover](https://pushover.net), in a Slack-compatible channel (Slack, Mattermost, Discord's `/slack` webhook URL), or on any webhook.
```toml
[alerts]
interval_secs = 30                       # how often rules are checked

[[alerts.destination]]
name = "phone"
type = "ntfy"                            # webhook | ntfy | gotify | pushover | slack | email
url = "https://ntfy.sh/my-home-dns"
# token_file = "/run/secrets/ntfy-token" # an access token, kept out of the config

[[alerts.rule]]
name = "Upstream down"
when = "upstream_down"                   # an upstream is benched (its circuit breaker is open)
for_secs = 60                            # only if it lasts a minute
to = ["phone"]

[[alerts.rule]]
name = "Too many failures"
when = "servfail_rate"
threshold = 5                            # percent of queries over the last 5 minutes
to = ["phone"]
```
The destination types:

| `type` | Sends | `url` | Secrets |
|---|---|---|---|
| `webhook` | a JSON POST | the receiver | none |
| `ntfy` | text to a topic | the topic URL | optional `token_file` / `token_ref` |
| `gotify` | a message to your Gotify server | the server | `token_file` / `token_ref` (application token) |
| `pushover` | a push through Pushover | empty (pushover.net), or a proxy's `https://` URL | `token_file` / `token_ref` (application token) and `user_key_file` / `user_key_ref` (user or group key) |
| `slack` | a Slack-compatible message | the webhook URL | none (the URL is the secret) |
| `email` | an email over SMTP | `smtp://host:587`, `smtps://host:465` | `password_file` / `password_ref` |

**Pushover.** Create an application on pushover.net (Your Applications, Create an Application/API Token) for its API token, and copy your user key from the dashboard. Both are secrets: keep them in files (`token_file`, `user_key_file`) or in the node's encrypted store (`token_ref`, `user_key_ref`; **Alerts** → the destination's token fields), where they replicate to every cluster member and are never shown again. Optional: `device` (one of your devices by name; empty is all of them), `sound`, and the priority per state, `priority_firing` (default 0) and `priority_resolved` (default -1, no sound), each from -2 to 1; emergency priority (2) is not offered. A message has the rule and subject as its title, the summary with the node and the time as its text, and, for a `new_device` alert on a node with `[auth.oidc] public_url`, a link to the device in the UI; Pushover's limits (250 characters for the title, 1024 for the text) cut a long one with an ellipsis. A refusal from Pushover (a wrong token or key) shows its reason in the last-delivery list, without the secrets. A `url` other than Pushover's must be `https://` (`http://` only to this machine, for a test server), and changing it is an admin's, as for any destination that holds a credential.
```toml
[[alerts.destination]]
name = "pushover"
type = "pushover"
token_ref = "pushover-app"               # or token_file = "/run/secrets/pushover-token"
user_key_ref = "pushover-user"           # or user_key_file = "/run/secrets/pushover-user"
# device = "iphone"
# sound = "siren"

[[alerts.rule]]
name = "New device"
when = "new_device"                      # what Pi-hole's DHCP hook used to send
to = ["pushover"]
```
Rules watch:

| `when` | Alerts when | One alert per |
|---|---|---|
| `upstream_down` | an upstream is benched (its circuit breaker is open) | upstream |
| `node_down` | a cluster node isn't connected | node |
| `list_failing` | a list fails to update | list |
| `list_stale` | a URL list's content hasn't changed in `stale_after_days` (default 30; see [Lists that stopped changing](#lists-that-stopped-changing)) | list |
| `servfail_rate` | SERVFAIL above `threshold` % (default 5) over 5 minutes, at least 50 queries | node |
| `anomaly` | a [device anomaly](#device-anomalies) is found, unless it is acknowledged or [muted](#muting-a-kind-of-finding-for-a-device) | finding |
| `update_available` | a newer WrenDNS build is out | version |
| `sync_lag` | a replica is behind the primary's configuration (set `for_secs`, say 300, so a normal sync stays quiet) | node |
| `primary_unreachable` | a replica hasn't reached its primary for `threshold` seconds (default 60, from 15 to 86400), so a silent split shows; witnesses and resolver pods are left out. It also shows as a degraded health reason and on the Cluster page | node |
| `new_device` | a device WrenDNS has never seen starts asking, on any node (quiet for the first day after a fresh start, while every device is new) | device |
| `disk_full` | a node's data disk is more than `threshold` % full (default 90) | node |
| `plan_pending` | an AI agent's change waits for approval (`[agents] require_approval`) | plan |
| `slo_burn` | a [service-level objective](#service-level-objectives) spends its error budget fast (14.4× over 1 hour and 5 minutes, or 6× over 6 hours and 30 minutes) | objective |
| `probe_failing` | a [listener check](#listener-checks) (or an extra target) got no answer twice in a row, on any node | node and target |
| `dns_down` | a [network DNS check](#network-dns-checks) failed its external lookup twice in a row, on any node | node and server |
| `dns_slow` | a [network DNS check](#network-dns-checks) answered externally slower than `slow_ms` (default 500 ms, or `threshold` in ms, 50 to 10000) twice in a row | node and server |
| `dns_local` | a private [network DNS check](#network-dns-checks) answered externally but failed its local-name lookup twice in a row | node and server |
| `device_quiet` | a configured device has not been seen on any of its matchers or keys for `quiet_after_hours` hours (default 24, 1 to 720); off at privacy level 1 and above (ADR-102); never fires before a device is seen once; works with no companion | device |
| `infra_offline` | an infrastructure device in the health store missed two consecutive poll rounds; off at privacy level 2 and above | device |
| `half_duplex` | an active port in the health store is running at half duplex; off at privacy level 2 and above | device and port |
| `interface_errors` | a port recorded at least `threshold` new receive + transmit errors in the latest poll round (default 1, 1 to 1000000; backwards counters contribute 0); off at privacy level 2 and above | device and port |
| `link_flapping` | a port changed operational state at least `threshold` times in the last hour (default 3, 2 to 16); off at privacy level 2 and above | device and port |
| `infra_cpu` | an infrastructure device's CPU usage is at or above `threshold` % (default 90, 1 to 100); off at privacy level 2 and above | device |
| `infra_memory` | an infrastructure device's memory usage is at or above `threshold` % (default 90, 1 to 100); off at privacy level 2 and above | device |
| `infra_temperature` | an infrastructure device's temperature is at or above `threshold` °C (default 80, 20 to 150); off at privacy level 2 and above | device |
| `ip_conflict` | two MAC entries claimed the same IP address in the inventory (unmuted finding; no device names at level 1; off at level 2 and above) | address |
| `new_devices_burst` | at least `threshold` unmuted new devices joined the inventory in 10 minutes (default 5, 2 to 1000; count only; off at privacy level 2 and above) | inventory |
| `dhcp_pool_full` | a DHCP address pool (WrenDNS DHCP server when active, else router-reported `dhcp_start`–`dhcp_end`) is at or above `threshold` % full (default 85, 1 to 100; CIDR and counts only at privacy level 1 and above) | subnet |
| `cert_expiring` | a DoT/DoH/DoQ listener's certificate expires within `threshold` days (default 14), on any node | node and listener |
| `maintenance` | a node is in [maintenance](#taking-a-node-down-for-maintenance) (resolves when it leaves; use `for_secs = 0` to hear at once) | node |
| `rollout_failed` | a [staged rollout](#rolling-a-change-out-in-stages)'s guard failed a version and pinned the cluster to the one before, with the reason | version |
| `cluster_pinned` | the cluster is [pinned](#pinning-the-cluster-to-a-version) to an older version, so changes wait (raise `for_secs` if you pin on purpose for long) | cluster |
| `chatty_loop` | a device asks a domain at a steady rhythm faster than every 30 s (an informational finding the `anomaly` rule leaves out; see [Device anomalies](#device-anomalies)) | finding |
| `drill_report` | a [failover drill](#failover-drills)'s report is ready, scheduled or started by hand: followed, stuck, quiet, coverage | drill |
| `credential_redirected` | an admin changed where an entry's credential is sent (an upstream's URL or TLS name, an alert destination's URL; see [Who may point a credential somewhere](#who-may-point-a-credential-somewhere)) | change |
| `guarded_setting_changed` | an admin changed a [guarded setting](#guarded-changes) (a listener, the API address, TLS, proxies, secret keys, cluster, restart): once when it is applied or staged and again on its outcome (confirmed, rolled back with the reason, restarting); never the value (read from the audit log of the node that applied it, for an hour) | change |
| `secrets_exported` | a backup with the stored secrets was made through the API (`backup.create` with `secretsIncluded`; once per backup, naming who and how many; read from the audit log of the node that made it, for an hour). See [Stored secrets in a backup](#stored-secrets-in-a-backup) | backup |
| `update_failed` | an update rollout from the web UI restored a node, or could not restore it (warning; once per rollout, while the rollout last changed within the hour). The primary sends it to every alert destination whatever the rules; a rule for it can add destinations, never take one away | rollout |
| `update_action` | the primary started an update, retried a node or continued without one (naming the account, the node it was entered on, the kind of proof and the operation), or refused a node's forwarded proofs after too many failures (once each, from the primary's audit log, for an hour). The primary sends it to every alert destination whatever the rules (a rule for it can add destinations, never take one away): it is how you learn of an update you did not make | action |
| `cmdb_companion` | alerts raised by the CMDB companion (`companion:cmdb` with scope `cmdb:alert`) through `POST /api/v1/alerts/companion`. Uses this node's fixed wording and destinations; no threshold or `quiet_after_hours`. At privacy level 1, `unconfirmed_change` is dropped and count-carrying kinds (`review_queue_full`, `link_speed_low`, `unmanaged_segment`) carry fixed subjects and counts only; at level 2 and above the route answers `409 privacy_level` | kind and subject |
| `companion_names` | a companion that [sets its own DNS names](companions.md#7c-a-companion-that-sets-its-own-dns-names) needs you: silent for more than an hour, a new address together with a new MAC, two copies with one key, an address or a name that belongs to somebody else now, a new address that waits for you, a confirmation after a restore, or names that end within 14 days. No threshold. It clears when it is settled or you mark it as seen | companion |
| `companion_key_changed` | a companion that [sets its own DNS names](companions.md#7c-a-companion-that-sets-its-own-dns-names) changed its key (once each, from the primary's audit log, for an hour). The primary sends it to every alert destination whatever the rules (a rule for it can add destinations, never take one away): somebody with a copy of the key would do the same | change |

- **Nodes in maintenance** are left out of the per-node conditions, and an alert about one that was firing resolves with "(maintenance)". When the window ends, `for_secs` counts from zero. The Alerts page says whose alerts are paused, until when.
- A condition must hold for `for_secs` (60 by default) before the alert goes out, so a short blip stays quiet; when it clears, a "Resolved" message follows. Anomalies, updates, new devices, pending plans, failed rollouts, credential redirects, and secret exports go out once each.
- In a cluster, the primary checks the rules against the whole cluster's data and sends the alerts, so you get one message, not one per node.
- Formats: `webhook` posts JSON (`rule`, `status` = `firing` or `resolved`, `subject`, `summary`, `node`, `time`); `ntfy` posts the text with a title and priority (a token from `token_file` as a Bearer token); `gotify` posts to `<url>/message` with the application token from `token_file`; `slack` posts `{"text": ...}`. Companion alerts keep caller values inside a `companion` object on webhooks, send inert plain text (never high priority, Slack `&`/`<`/`>` escaped, no `html=1`), and never put the caller's subject in titles or email subjects.
- Alerts never affect DNS: a destination that's down is logged (`alert not delivered`) and skipped.
- **In the UI:** **Alerts** (under System) shows what's firing now and how the last delivery to each destination went, and adds, changes, or removes destinations and rules like other configuration (a dry run first; on a Git-managed cluster it says what to add to Git). **Send test** on a destination sends a test message and shows the result, a wrong password or an unreachable server included. Admins also see **Close companion alerts** when companion alerts are open.
- **API:** `GET /api/v1/alerts` (firing alerts, deliveries, and `companionAlertsOpen`), `PUT`/`DELETE /api/v1/alerts/destinations/{name}` and `/api/v1/alerts/rules/{name}` (same fields as the configuration, with `?dryRun=true`, `If-Match`, and `Idempotency-Key`), `POST /api/v1/alerts/destinations/{name}/test`, and admin-only `POST /api/v1/alerts/companion/close-all`. The CMDB companion posts alerts to `POST /api/v1/alerts/companion` (primary only, `421 not_primary` on replicas; scope `cmdb:alert`, refused on user/agent tokens with `422 scope_not_grantable`; 4 KiB max body; 1 req/s burst 10, 120 req/h, 256 open alerts; 10 deliveries/h and 40/d with hourly rollup; 15 min flap window; 7 d auto-expiry; counted in `wrendns_cmdb_alerts_total`). Agent tokens need `config:write:alerts`, which doesn't cover a destination's `token_file` or `password_file` (or `token_ref` or `password_ref`), nor the address of one that has a credential (403: those are an admin's, see [Who may point a credential somewhere](#who-may-point-a-credential-somewhere)). Passwords and tokens stay in files on the node: only their paths go through the API, and a file set there must be in `[node] secret_file_dirs` (`/run/secrets` by default).

### Email
Any mail account that allows SMTP sign-in works; you don't need a mail server of your own:
```toml
[[alerts.destination]]
name = "inbox"
type = "email"
url = "smtp://smtp.gmail.com:587"        # STARTTLS; smtps://host:465 for TLS from the start
from = "you@gmail.com"
to = ["you@gmail.com"]                   # one or more
username = "you@gmail.com"
password_file = "/run/secrets/smtp-password"
```
- **Gmail:** turn on 2-Step Verification, then make an app password (Google Account → Security → App passwords) and put it in `password_file`. Outlook.com, Fastmail, iCloud, and most providers work the same way with their SMTP host and an app password.
- **Encryption is required** whenever a password is sent: `smtp://` must offer STARTTLS (there's no fallback to plain), and `smtps://` is TLS from the first byte. Certificates are checked against the built-in public roots; for a private mail server, give its CA in `tls_ca`.
- `smtp+insecure://host:port` sends without encryption and without a password: only for a local mail catcher such as [Mailpit](https://mailpit.axllent.org) while testing (`docker run -p 8025:8025 -p 1025:1025 axllent/mailpit`, then `url = "smtp+insecure://127.0.0.1:1025"` and open http://127.0.0.1:8025).
- The message is plain text: the summary, then the rule, status, subject, node, and time (UTC). The subject starts with `[WrenDNS]`, which makes a mail filter easy.
- **Limits:** a reply line is read within 2 KiB and a reply has at most 100 lines; a greeting error is cut at 200 characters; a reply that is not SMTP is reported as "not an SMTP reply" without its text. The server's name is resolved by the node (see above), addresses that are link-local or the cloud metadata address (169.254.0.0/16, `fe80::/10`, `fd00:ec2::254`) are never connected to (loopback and private addresses are fine), and each address gets 10 seconds to answer before the next is tried.
- In Kubernetes, keep the password in a Secret mounted as a file, never in the values or Git.

## Web UI
Open `http://<server>:8053/` in a browser. On first start it asks for the setup token (see [Users and sign-in](#users-and-sign-in)) and creates the first admin.

| Page | What it shows |
|---|---|
| Dashboard | queries, blocked %, cache hits, upstream latency, active clients, each with its change against the previous period; one chart whose hover gives the exact figures for each moment (totals and blocked, or the split by status; the Advanced view adds traffic by group and upstream exchanges), with a **Table** view and the change markers; the [service level](#service-level-objectives) (each objective's last 30 days, error budget left, and burn rates); where time goes; top domains, blocked names, and clients with their groups, one line each (click a name to open the query log, tap a count for the full name); upstream share and health. In a cluster, **Showing** switches between every node together, one node, or one site's nodes (remembered in your browser) |
| Query log | search by name (contains, exact, subdomains, wildcard, regex, or none of these), client, status, type, response code (each can be turned around: "not"), slowness, and time; each row shows how long it took and how much of that was the upstream; **Why?** explains the decision. Filters live in the URL, so a search can be bookmarked or shared. **Live** streams new matching queries as they happen (the newest 500 stay on screen) |
| Explain | why any name is or isn't blocked for any device |
| Clients, Groups, Lists, Upstreams | devices seen and configured; groups and their lists; list download state and size; upstream health (Healthy, Benched, or Probing: the circuit breaker's closed, open, and half-open), traffic, failures by kind (timeouts, connection errors, SERVFAIL, ...), and latency |
| Settings | your password and two-factor sign-in, how domain names are drawn ([Domain icons](#domain-icons)), API tokens, users and the audit log (admins), system information, and the cache ([Cache tools](#cache-tools)) |

Every chart has a **Table** view. The UI follows the system's light or dark theme (or pick one in the header) and works on phones. Upstreams, lists, and groups can be added and changed on their pages ([Changing the configuration in the UI](#changing-the-configuration-in-the-ui)).

The menu ends with the health icon ([Health](#health)), links to the project on GitHub and its site (plain links: the UI fetches nothing from the internet), then this node's name and version.

### Domain icons
A small mark sits left of each name in the dashboard's **Top domains** and **Top blocked** lists and in the query log. The page draws it from data it already has, so nothing is fetched and nothing about your queries is sent to anyone: no favicon service is involved, and the page's content security policy still allows images only from itself.
- A **brand** WrenDNS knows gets its colour and logo mark: `netflix.com`, `www.youtube.com`, and a CDN name such as `nflxso.net` (Netflix). About a hundred and twenty brands are known, from two packs: [Simple Icons](https://simpleicons.org) (CC0) first, and [Bootstrap Icons](https://icons.getbootstrap.com) (MIT) for the marks Simple Icons has dropped (Microsoft and Teams, Amazon, LinkedIn, Slack, OpenAI, Xbox, Bing, Skype, Windows, Nintendo); see the [third-party notices](third-party-notices.md). A few large companies' marks are in neither (Disney+, Hulu, Minecraft, Adobe, the BBC, Walmart, AWS): their names get a monogram.
- Every other name gets a **monogram**: its owner's first letter, in a colour that is always the same for that owner. A name of your own network (`.arpa`, `.lan`, `.local`, Kubernetes) gets a small house. A blocked name's mark is drained of most of its colour. When a privacy level hides names, there are no icons.
- **Settings → Account → Domain icons** picks the style (**Brand and monogram**, **Monogram only**, or **Off**) and the size (**Default**, 20 px, or **Small**, 16 px). The choice is kept for you in this browser. With **Monogram only** or **Off**, the brand marks aren't even downloaded.

### Health
The icon at the bottom of the menu says how WrenDNS is doing, for every node of a cluster, and changes shape as well as color:

| Icon | Level | When |
|---|---|---|
| circle with a check (quiet) | healthy | nothing below |
| triangle with "!" (amber) | degraded | DNS answers, but something needs a look: one upstream isn't answering while its group still has others; a cluster node is unreachable, not serving, or behind on configuration for a minute; a list fails to download, or [hasn't changed in 30 days](#lists-that-stopped-changing); a device was rate-limited in the last 5 minutes; SERVFAIL for 5% or more of the last 5 minutes' queries; a data disk is over 90% full; a [service-level objective](#service-level-objectives) burns its error budget fast; a [listener check](#listener-checks) fails twice in a row; a listener's certificate expires within 14 days; the [stored secrets](#stored-secrets) are locked (`secrets_locked`), or kept in a data directory that doesn't survive a restart (`secrets_ephemeral`); a cluster member [lacks a stored secret](#replicated-secrets) for a minute (`secret_not_held`); a configuration file defines a device or group whose name holds HTML codes (`names_in_files`, naming the file) |
| octagon with "×" (red) | severe | DNS is failing for some devices: no upstream in a group answers, no node serves DNS (its listeners aren't bound, or none answers its own check), SERVFAIL for 25% or more, or a listener's certificate has expired |

Click it for every reason, its node, and a link to the page to look at. On a phone, where the menu is hidden, a dot on the menu button shows when the level isn't healthy. Device anomalies don't change the level; they have their own badge. A node in [maintenance](#taking-a-node-down-for-maintenance) is left out of the level (its conditions, and its being unreachable) and listed instead ("1 node in maintenance until 14:00 (SD card swap)"); a node in maintenance that still answers counts as serving. The same answer is at `GET /api/v1/system/health` and in the MCP tool `health`. Each condition is judged over a window it already has (the upstream's circuit breaker, the last 5 minutes, the cluster heartbeat), so one failed lookup doesn't change the icon.

The UI is part of the binary (about 100 KiB compressed). The page is served with a strict Content Security Policy and can't be framed.

### Changing the configuration in the UI
The Upstreams page (servers and upstream groups), the Lists page, and the Groups page each end with a **Manage** table: every entry with where it comes from.

| Badge | Meaning |
|---|---|
| config file | defined in `wrendns.toml`; **Edit** makes an override, **Remove** hides it |
| added here | made in the UI or API; **Remove** deletes it |
| overrides the file | the UI's version replaces the file's entry of that name; **Revert to the file** brings the file's version back |
| hidden | the file's entry is left out; **Revert to the file** brings it back |

Each change is checked first: **Check** shows what it will do and any warnings (an upstream group that would lose its last member, a list no group uses), and nothing is saved until **Apply**. For upstreams and lists, **Test it** also tries the draft from this node: an upstream is asked for the root's NS records (it shows the answer and the time, or the error: a bad URL, a TLS name that doesn't match, a timeout), and a list is downloaded and parsed (how many rules, and the first lines it can't use). The API calls are `POST /api/v1/checks/upstream` and `POST /api/v1/checks/list`, with the same body as saving; agents use the MCP tools `check_upstream` and `check_list`. An agent's list check says how many lines couldn't be used and why, but not their text, since that is whatever the URL served; people see the lines in the UI. A change that would leave the configuration invalid is refused with the reason. Operators and admins can make changes; every change is audited and reaches every node in a cluster.

Changes are stored in `state.db`, next to named devices and local names. **The config files are never rewritten**: what's in the files stays as written, and `wrendns config check` on the files alone still shows the file configuration. Simple view shows the common fields; switch to Advanced for timeouts, TLS names, refresh intervals, blocked-answer modes, priorities, and colors.

**Keep it in Git.** On a node whose configuration comes from Git (`[cluster] config_source = "gitops"`, as with the Helm chart and Argo CD or Flux), the change works at once, but a rebuild from Git won't have it. After **Apply** the UI shows the TOML to add to the repository (with the Helm chart: under `config:` in the values) with a **Copy** button, or which block to remove. Once Git has it, **Revert to the file** removes the UI's copy. The API returns the same text as `keepInGit`.

The same through the API: `PUT` or `DELETE` on `/api/v1/upstreams/{name}`, `/api/v1/upstream-groups/{name}`, `/api/v1/lists/{name}`, and `/api/v1/groups/{name}`, with `?dryRun=true` to preview. The body has the same fields as the TOML section. `GET /api/v1/config/entries?kind=list` lists the entries with their sources.

#### Credentials are never shown

Some fields hold credentials: an upstream's `headers` (a DoH API token) and `args` (an `exec://` plugin's command line), a password in any URL (`https://me:password@doh.example/dns-query`: an upstream's `url`, `proxy` and `relay`, an alert destination's or a list's `url`, `[cluster.git] repo`, a router's or a sink's `url`, `[telemetry.otlp] endpoint`, and the other URL settings), an OIDC provider's `client_secret`, and `[telemetry.otlp] headers`. WrenDNS never sends one back once it has it:
- `GET /api/v1/config/entries` shows each as `<redacted>` (a URL keeps its user and host: `https://me:<redacted>@doh.example/dns-query`), and the entry's `redacted` lists which fields (`headers.Authorization`, `args[1]`, `url`). A replica shows the primary's entries the same way, even from an older primary.
- **What in a URL is a credential.** One rule, used both to redact and to recognise `<redacted>` sent back (so a copy read from the API and saved unchanged always keeps the stored value): (1) the **user information**: the password, or without one the user name (a token can be the user name); the whole of it when the user name holds `@ / ? # ; & =`. When the authority (the text between `://` and the first `/`, `?` or `#`) holds an `@`, everything from the start of the password (or of the user name) up to the **last** `@` of the authority is secret, whatever follows that `@`: an IPv6 address with a zone (`[fe80::1%25eth0]`), a non-ASCII name, an empty or odd port, or no host at all does not stop it. The last `@` before the first `?` or `#` counts too, even past a `/` (what earlier versions redacted, kept as the floor), so a password may hold a raw `/`; and when the authority holds an `@`, or a `:` that is not a port (a password with a raw `?` or `#`), the last `@` further on that a host follows (else the last `@`) counts too, so a password may hold a raw `@`, `:`, `/`, `?`, `#`, `;`, `&`, `=` or `%`. Every reading is redacted, so an unclear address hides more, never less. Without a scheme (`user:password@host:port`, a member's advertised address) the same, but only when a host and a port follow the `@`: `token@192.0.2.6:7443` shows as `<redacted>@192.0.2.6:7443`, while `name@example.com` (no port) is shown as written. (2) the **value of each parameter** whose name, percent-decoded and in any case, is exactly one of `token`, `key`, `apikey`, `api_key`, `api-key`, `access_token`, `access-token`, `auth`, `bearer`, `jwt`, `sig`, `signature`, `password`, `pass`, `passwd`, `pwd`, `secret` or `client_secret`, wherever a name can start: after `?`, `&`, `;`, `/` or `#`, so a second `?`, path parameters (`/a;token=…`) and a fragment with its own path and query (`#/cb?access_token=…`) are covered. A secret value ends only at `&`, or at `#` while it is in the query; never at `/`, `?` or `;`, so a value holding those, `=` or base64 padding is hidden whole (`?key=Zq9X/w7Kp=` shows as `?key=<redacted>`, `?token=a;b=c&x=1` as `?token=<redacted>&x=1`). A raw `&` ends the value (`?token=a&b` shows `&b`), and so does a raw `#` in a query value (`?token=a#b` shows `#b`): percent-encode them (`%26`, `%23`). **Not covered:** any other parameter name (shown as written, so a credential under another name belongs in a header or a stored secret, `_ref`); a password of digits only followed by a raw `/` and later a raw `?` or `#` before its `@` (`https://me:12/3?4@h/`), which reads as a host with a port, a path and a query; a user-name token (no password) holding a raw `/` and later a raw `?` or `#` before its `@` (`https://tok/e?n@h/`), which reads as a host, a path and a query (covering it would hide every plain address with an `@` in its query, `https://h/p?m=a@b`); a secret anywhere else in the path. (A user-name token with a raw `/` and no raw `?` or `#` before its `@`, `https://tok/en@h/`, is covered now.) **The cost of redacting more:** an address with an `@` later in its path or query shows everything up to that `@` as the user information, hiding the real host in the display: `https://me:pw@h.example/p/@x` shows as `https://me:<redacted>@x`, `https://me:pw@h.example/p?m=a@b.example` as `https://me:<redacted>@b.example`, and `https://cdn.example/gh/o/r@latest/list.txt` (no user information at all) as `https://<redacted>@latest/list.txt`, as earlier versions showed it. The real host, hidden that way, still counts as the destination, so changing it needs the credential typed again.
- So do write responses, the audit log (both records of a change made on a replica), the TOML to keep a change in Git, agents' plans (`GET /api/v1/plans` and `list_plans`: the write a plan replays is kept for `apply_plan` but shown redacted), the Cluster page's Git repository, pin and version diffs (a change to a credential alone shows as a `replace` whose value is `<redacted>`), every MCP read tool and resource, and `wrendns config check --print` (add `--show-secrets` to print them on the node itself).
- **Sending `<redacted>` back keeps the value.** The UI and agents edit an entry by sending the definition they read back, markers included: each `<redacted>` keeps the stored value, as long as the entry still points where it did (`url`, `proxy`, `host`, `tls_server_name`, `tls_ca`, `bootstrap`, `tls_insecure_skip_verify`, `spki_pins`, and an alert destination's `type` unchanged; the scheme is part of the URL). Change any of those and the credential has to be typed again: the write is refused with 422 `credential_reentry_required`, naming the field. That's the same for an agent's `plan_update_upstreams` that moves an upstream. A `<redacted>` with nothing stored behind it is 422 too. `POST /api/v1/checks/upstream` and `/checks/list` never use stored values: a draft with `<redacted>` is refused (422), so **Test it** on an existing upstream with headers, or a list whose URL has a password, needs the credential typed into the draft.
- **On a replica**, a change that sends `<redacted>` back is forwarded only to a primary that runs this version or later. An older primary would store `<redacted>` itself as the value, so the change is refused with 409 `upgrade_required` until the primary is upgraded (or the credential is typed).
- **Retries keep no request.** An `Idempotency-Key` record keeps a keyed hash of the request (keyed with the node's secrets key, below) and the redacted response, so a request that differs only in a header value is a different request (409). If the key can't be read, a write with an `Idempotency-Key` that sets a credential is refused (503 `secrets_locked`); send it without the header.
- **Older records.** Upgrading deletes the retry records kept before (they held request bodies), with `secure_delete` on and the WAL truncated. Audit entries written before this version may hold an upstream's headers: the audit log's hash chain forbids rewriting them, so treat an older `state.db` (and its backups) as sensitive.

**The node's secrets key.** Each full member has one key, which encrypts the [stored secrets](#stored-secrets) and keys those hashes. It comes from the first of `WRENDNS_SECRETS_KEY`, a file named by `[node] secrets_key_file` (`WRENDNS_NODE_SECRETS_KEY_FILE`, for a mounted Kubernetes Secret), or `<data_dir>/secrets.key`, which the first start creates while no secret is stored (mode 0600, written whole through `secrets.key.tmp`; never replaced). A key is `ttsk1:` and 43 base64url characters. Prefer a file to the variable, and on Kubernetes a `secretKeyRef` to a literal `value`. A configured key that can't be read leaves the store locked: DNS is unaffected, the log says why, and the node tries again at most every 30 seconds (a key mounted after the start is picked up without a restart). Resolver pods need none. Custody, rotation and recovery: [docs/secrets.md](secrets.md).

#### Stored secrets

A credential that comes from a file can instead name a **stored secret**: a value kept in `state.db`, encrypted with the node's key (ChaCha20-Poly1305), and never shown again, not even to admins. Each such field has a `_ref` beside its `_file`, holding the secret's name (lowercase letters, digits, `.`, `_` and `-`, up to 63):

| Credential | File | Stored secret |
|---|---|---|
| a router's API key, API secret, password | `api_key_file`, `api_secret_file`, `password_file` | `api_key_ref`, `api_secret_ref`, `password_ref` |
| an alert destination's token, password | `token_file`, `password_file` | `token_ref`, `password_ref` |
| an OIDC provider's client secret | `client_secret` (inline), `client_secret_file` | `client_secret_ref` |
| an event sink's token | `token_file` | `token_ref` |
| OTLP headers | `headers` (inline) | `header_refs = { api-key = "otlp" }` |
| the Git source's credentials, webhook secret | `credentials_file`, `webhook_secret_file` | `credentials_ref`, `webhook_secret_ref` |

```toml
[[router]]
name = "unifi"
type = "unifi"
url = "https://192.168.1.1"
api_key_ref = "router-key"   # the secret named `router-key`
```

- **One source per credential.** A field takes its inline value, its `_file`, or its `_ref`: setting two is a configuration error. `<redacted>` (what a redacted copy shows) is never a value: in the files it is an error too.
- **The files win.** A credential the configuration files set (inline or by file) can't be set, replaced or removed through the UI or API: a change that tries is refused with 409 `set_by_file`, and so is hiding a destination the files define with a credential. An override that changes other fields keeps the files' credential. Should an override hold a reference the files have since set a file for, the file is used.
- **A reference to a secret that isn't stored** is a warning when the configuration loads (DNS never depends on the store) and 422 `secret_missing` on an API write. An integration whose secret can't be read on this node (missing, encrypted with another key, damaged, or the store locked) reports itself "not configured: secret `<name>` can't be read on this node (why)", logged once until that changes. Setting a reference is an admin's change, like a file; pointing one at a secret an entry of another kind uses is audited as `credential.redirect`.
- **Resolver pods** hold no stored secrets: an integration there that names one isn't configured (use a file).
- **`wrendns secrets status`** (on the node, with its `-c` files) shows the store (`ready`, `locked` with why, or `ephemeral` on a resolver pod), the key's source and `key_id` (never the key), each stored secret without its value (readable, `unreadable`: another key made it, or `corrupt`), and every credential field with its source and whether this node can read it (a file is opened without being read). It exits 1 while the store is locked, and changes nothing (no key or database made, no leftover `secrets.key.new` finished or dropped, nothing re-encrypted), so it's safe beside a running node.
- **`wrendns secrets rotate-key`** replaces the data-directory key with WrenDNS stopped (it refuses while the node runs): every stored secret is re-encrypted under a new key in one transaction, then the new key replaces `secrets.key`. An interrupted rotation is finished, or undone, at the next start. A key from `WRENDNS_SECRETS_KEY` or `[node] secrets_key_file` is rotated by setting the new key there and the old one as `WRENDNS_SECRETS_PREVIOUS_KEY` (or `[node] secrets_previous_key_file`): the next start re-encrypts and logs that the previous key can go.
- **Locked.** With the configured key unreadable, `secrets.key` missing while secrets are stored (a new key is never made then), or no stored secret readable with the key, the store is locked: secret writes get 503 `secrets_locked`, health is degraded (`secrets_locked`), status reads work, and DNS and `/readyz` are unaffected. A replica whose stored secrets all came from the cluster drops them, makes a new key, and gets them again from the primary.
- **Backups hold them only under a passphrase** (T23.9, [Stored secrets in a backup](#stored-secrets-in-a-backup)): the rows, their deletion records, the head and the node key are never copied as they are; with `--secrets-passphrase-file` (or the web UI's passphrase) the secrets travel encrypted with a key made from that passphrase, and a restore stores them under the new node's own key. Without a passphrase a restored node has no stored secrets; set them again.
- **Metrics:** `wrendns_secrets{state="readable|unreadable|corrupt"}`.

##### Setting a stored secret

Values go in through the UI, the API or `wrendns ctl secrets`, and come back out nowhere: every answer, read, log line and audit entry holds only the secret's name, kind, stamp, who set it when, and which fields use it.

**Settings → Integrations & secrets** (operators and admins) lists this node's secrets store (its state, the key's source and ID, and why it's locked or ephemeral), every stored secret with the fields that use it and the nodes that hold it, and every credential field of this node with its source (a stored secret, or a file or inline value the configuration sets, and whether this node can read the file). Admins also add a secret (its name and value), replace one, or delete one. A delete that a field still uses is refused and names the fields; when only a cluster member that can't be asked is in the way, the page offers "Delete anyway". The health reasons `secrets_locked` and `secrets_ephemeral` link there.

**Who may change a credential in a form.** Only an admin changes where a credential is read from or sent to. An operator sees those fields read-only with "Only an admin can change this.": an alert destination's address and type when it holds a token or password, an upstream's address and TLS server name when it keeps a header or a password, and any address that runs a program (`exec://`, `unix://`), for an upstream or a forwarded domain. A value the node keeps is never shown again; its entry says **kept: re-enter to change**. If a change would send a kept credential somewhere new, the server refuses it and the message names the field: enter the value again (on the form, as an admin), or, where the form has no field for it (an upstream's headers), use `wrendns ctl` or the configuration file. See the help topic "Who may change a credential".

Every password or token field in the UI (an alert destination's token or password, and the other forms that take a credential) is a **secret field**: it shows whether a secret is set, never its value. An admin can save a value (it becomes a stored secret named for the entry, such as `alert.phone.token`, which you can rename), replace it, or clear it: clearing stops the entry using the secret when you apply the change, and the value stays on the page until it's deleted there. A file the configuration sets shows as read-only. Over plain HTTP from another machine the server refuses the value, and the field says how to turn on HTTPS.

```sh
wrendns ctl secrets set unifi --from-file /root/unifi-key   # or pipe it in: `... set unifi < key`
wrendns ctl secrets list                                     # names, users, readable per node; never a value
wrendns ctl secrets clear unifi                              # refused while a field names it
```

| Endpoint | What it does |
|---|---|
| `GET /api/v1/secrets` | every stored secret (name, kind, `stamp`, `updated`, `updatedBy`, `origin`, `usedBy`, `nodes` with whether each can read it), names a `*_ref` uses that aren't set (`set: false`), this node's store (state, key source and `key_id`), and every credential field of this node with its source (`inline`, `file`, `stored`) and whether it's readable here. Operators and admins; agents with `config:read` (MCP `secrets_status`). The ETag is the secrets head |
| `GET /api/v1/secrets/<name>` | one of them |
| `PUT /api/v1/secrets/<name>` with `{"value": "...", "kind": "text"}` | set or replace it (admins) |
| `DELETE /api/v1/secrets/<name>` | delete it (admins); `?force=true` when a cluster member's references can't be read |

- **Admins only, never agents.** An operator gets 403; an agent token gets 403 `agent_not_allowed` whatever its scopes (a value would sit in its plan and transcript), and has no MCP tool to set one.
- **HTTPS or the node itself.** A `PUT` or `DELETE` over plain HTTP from another host is refused with 403 `insecure_transport`: turn on `[api] tls = { self_signed = true }` (or your own certificate), put a TLS proxy in front (listed in `[api] trusted_proxies`, sending `X-Forwarded-Proto: https`), or run the command on the node (`http://127.0.0.1` counts; a request a proxy forwarded doesn't). For this check a proxy on the same host counts only when it is listed too (`127.0.0.1/32`): a plain-HTTP proxy or relay there would otherwise pass a remote client's `X-Forwarded-Proto: https` through. `wrendns ctl secrets set` reads the value from `--from-file` or a pipe, never from a terminal (it would echo). `[api] allow_secrets_over_http = true` in the node's own files lifts the check; the value then crosses the network in clear.
- **Checks.** `?dryRun=true` checks the name, kind and value and answers `wouldCreate` or `wouldReplace` with the fields that would use it, storing nothing. `Idempotency-Key` replays the first answer for the same value (the record keeps the request line and a hash keyed with the node's secrets key, never the value; another value with the same key is 409). `If-Match` takes the ETag of `GET /api/v1/secrets` (412 when another change came first). `X-Wrendns-Reason` goes into the audit log, which records `secret.put` and `secret.delete` with the name, kind, stamp and users, never the value or its length. Answers carry `Cache-Control: no-store`.
- **Values.** One line of text (kind `text`), or PEM blocks only with their line breaks (kind `pem`: an admin stores one through `PUT /api/v1/secrets/{name}` or the PEM form on Settings → Integrations & secrets, once every cluster member's build knows the kind; the secrets API refuses any write or delete of the five names the certificate issuer keeps, `acme.account`, `cert.<name>.key`, `cert.<name>.chain`, `cert.cluster.key` and `cert.cluster.chain`, with 409; no API, MCP or `ctl` path returns a `pem` value, a credential field cannot name one, a backup leaves it out), at most 8 KiB, trimmed; empty, control characters in a text value, `<redacted>` and a `pem` value that is not PEM blocks are refused (400), and so is a 129th secret. A secret a `webhook_secret_ref` names needs at least 16 characters. The name the UI gives a credential (`<kind>.<entry>.<field>`, such as `router.unifi.api_key`) is refused with 409 `set_by_file` when the configuration files already set that credential.
- **Deleting** a secret a field still names, on any node, is refused with 409 `secret_in_use`, listing the fields (a node-local one, such as an OIDC provider in a replica's own files, with its node). When a full member can't be asked (it's offline, or too old to say), the delete needs `?force=true`; fields that are known to use it refuse even then.
- **In a cluster** the primary keeps the set: a replica sends the change there over the cluster channel (`secret.put`, `secret.delete`) and logs only the operation and the name. With no primary reachable the answer is 409; a primary too old to know the call gives 409 `upgrade_required`. Secret writes go through while the configuration is managed in Git (secrets are state, never in Git) and while the cluster is pinned or a rollout is baking (they aren't configuration versions); an emergency primary and a primary without its lease refuse them (409). Every full member replicates the encrypted rows over the cluster channel and re-encrypts each with its own key (`GET /api/v1/secrets` shows each member's status; resolver pods and witnesses never receive secrets). `GET /api/v1/secrets` on a replica shows the primary's list (with `stale: true` when the primary can't be asked).
- **Mixed versions.** An older replica forwards no secret writes (it doesn't know the call), and an older primary refuses them.

#### Who may point a credential somewhere

Operators can't read a credential, and they can't send one somewhere else either. These changes need the **admin** role, through the UI or the API (agent tokens never make them, whatever their scopes):
- **Which file holds a credential:** an alert destination's `token_file` and `password_file`, and an upstream's `tls_client_key` (adding, changing or removing one).
- **Where an entry with a credential sends it:** its `url` (the scheme counts), `proxy`, `host`, `tls_server_name`, `tls_ca` or `bootstrap`, how the other end is checked (`tls_insecure_skip_verify`, `spki_pins`: with checks off, anyone on the network path could receive it), or an alert destination's `type`, when the entry has headers, arguments, a password in a URL, or a credential file. Other edits of such an entry (its weight, a rule's recipients) stay an operator's. An entry without a credential can be moved by an operator.
- **Programs:** creating an `exec://` or `unix://` upstream, switching one to it, or changing a plugin's program or `args`. **Test it** (`POST /api/v1/checks/upstream`) on such a draft, or on one with a `tls_client_key`, needs admin too.

An operator gets 403 (`forbidden`), dry runs included, naming the field.

**Where a path set through the UI or API may point.** Every path an entry sets (`token_file`, `password_file`, `tls_ca`, `tls_client_cert`, `tls_client_key`, a list's `path`) is checked with its symbolic links followed, for admins too: it may not be under `/proc`, `/sys`, `/dev` or the data directory, nor be the secrets key (`[node] secrets_key_file`, the previous key), `[cluster] bootstrap_secret_file`, or a listener's or the API's TLS key, nor be under `/var/run/secrets/kubernetes.io` (the pod's service-account token). A path that isn't a credential's (`tls_ca`, `tls_client_cert`, a list's `path`) may not name a credential file the node's own configuration uses, and a list's `path` may not be in `secret_file_dirs` at all (a list's lines are shown back as rules and errors). A file holding a credential must be in one of `[node] secret_file_dirs`:
```toml
[node]
# The default: where Docker, Kubernetes and the packages put secrets.
secret_file_dirs = ["/run/secrets", "/var/run/secrets", "/etc/wrendns/secrets"]
```
A refused path is 422 `path_not_allowed`. `secret_file_dirs` comes from the node's own files (never from the cluster), and paths in the configuration files aren't limited by it. A path an override keeps from the files' entry of the same name counts as the files'.

**Paths stored before this version.** A path set through the API that breaks these rules is no longer read: a list or alert destination fails as with a missing file; an upstream runs without it (without a refused `tls_ca` it checks the server against the system's roots, and without a refused client certificate or key it connects without one, so a server that requires one refuses it), since an upstream file that can't be read would stop the whole configuration from loading. The log says why at each reload, and `GET /api/v1/config/entries` lists it in the entry's `credentialIssues` (the UI marks the row "not read"). An admin sets another path (or moves the file) to fix it.

**Redirects are audited.** When an admin changes where an entry's credential goes, the dry run warns, and the change gets its own audit record, `credential.redirect` (which field, from where to where, passwords as `<redacted>`). The alert condition `credential_redirected` sends it, once per change, naming only the new address's scheme and host (the audit record has the rest). It is read from the audit log of the node that applied the change, for an hour: a change applied just before a failover isn't alerted by the new primary (its audit record stays on the old one).

**In a cluster**, a replica forwards the change with the role of whoever made it, and the primary checks again. A change that touches a credential forwarded by a replica that's too old to say (0.7) is refused with 409 `upgrade_required`; other changes from it still go through. Upgrade the replicas, or make the change on the primary.

## API
A REST API (JSON) listens on `0.0.0.0:8053` by default and also serves `/metrics` and the health probes (`:8053` is only the default `[api] listen`; nodes published on HTTPS port 443 serve the same API and MCP endpoints there without `:8053`):
```toml
[api]
enabled = true
listen = "0.0.0.0:8053"
```
- The full description is at `/api/v1/openapi.json` (OpenAPI 3.1), so any OpenAPI tool or AI agent can explore it. The same document is in the repository as `docs/api/openapi.json`.
- Every endpoint except sign-in, `/auth/status`, the OpenAPI document, and the probes needs a sign-in ([Users and sign-in](#users-and-sign-in)). The listener also answers only clients inside `[access] allowed_networks`.
- Times take RFC 3339 (`2026-10-03T12:00:00Z`) or a relative offset (`-24h`, `-15m`). Lists come back as `{"items": [...]}`; the query log pages backward with `nextCursor` → `cursor`, or polls forward with `order=asc` and `nextCursor` → `after` (returning `hasMore` and a stable row `id`; omit a sliding `from` when polling with `after`, or keep fixed `from`/`to` for bounded exports). Errors are `application/problem+json` with a stable `code` and a `hint` saying what to change.

| Endpoint | What it returns |
|---|---|
| `GET /api/v1/system/info` | version, node, uptime, listeners, query log on/off, active filter snapshot |
| `GET /api/v1/system/health` | `healthy`, `degraded`, or `severe`, with every reason, its node, and where to look ([Health](#health)) |
| `GET /api/v1/analytics/anomalies?acknowledged=false` | device anomalies from every node, each with its `id` and who acknowledged it; `POST /api/v1/analytics/anomalies/acknowledge` (or `/unacknowledge`) with `{"ids": [...], "note": "..."}` marks them seen ([Acknowledging](#acknowledging-findings)); `muted=true` also lists findings an [anomaly mute](#muting-a-kind-of-finding-for-a-device) matched, each with `mutedBy` |
| `PUT` / `DELETE /api/v1/anomaly-mutes/<name>` | mute kinds of finding for devices or groups, or remove the mute ([Muting](#muting-a-kind-of-finding-for-a-device)); listed by `GET /api/v1/config/entries?kind=anomaly_mute` |
| `GET /api/v1/stats/summary?from=-24h` | queries, blocked %, cache hit %, NXDOMAIN/SERVFAIL, active clients, latency by path |
| `GET /api/v1/stats/timeseries?step=minute&from=-1h` | counts per second or minute by status, type, and response code |
| `GET /api/v1/stats/top?kind=blocked&limit=10` | top `domains`, `blocked`, `nxdomain`, or `clients` (add `client=IP` for one device's domains; `hour=previous` for the last complete hour, and for clients `hour=rolling` for the last hour whatever the clock hour) |
| `GET /api/v1/stats/latency?by=upstream` | percentiles by `path`, `qtype`, `upstream`, or `stage` |
| `GET /api/v1/queries?name=ads&status=blocked&from=-1h` | the query log, newest first by default or oldest first with `order=asc` (page forward with `after` ← `nextCursor`, `hasMore` indicates more matching rows waiting, and each row carries a stable `id`; unreachable peers keep their prior watermark so late rows appear on recovery). Filters: `name` + `match`, `client`, `answer` (the address an answer pointed at; a list; rows from this version on), `status`, `qtype`, `rcode`, `upstream`, `minLatencyMs`, `from`, `to`; `locate=true` places each row's `answer` now: `location`, and the page's `locationUnavailable`; `nameNot`, `clientNot`, `statusNot`, `qtypeNot`, `rcodeNot` keep what a filter does not match |
| `GET /api/v1/audit?action=user.`, `GET /api/v1/audit/verify` | the audit log, newest first, and a check of its hash chain (admins) |
| `GET /api/v1/queries/stream?status=blocked` | live queries as Server-Sent Events (`event: query` with a query-log row, `event: dropped` with how many matching queries were skipped). Filters: `name` + `match` (not regex), `client`, `group`, `status`, `qtype`, `upstream`, `minLatencyMs`, and `nameNot`, `clientNot`, `statusNot`, `qtypeNot` to keep what a filter does not match; `rate` caps events per second (default 500, at most 2000); `locate=true` places each row's `answer` (200 new addresses a second at most, a table of the last 1,024). At most 16 streams per node; follows the query-log privacy level (level 3: off) |
| `GET /api/v1/map` (filters `network`, `group`, `device`, `node`), `GET /api/v1/map/stream`, `GET /api/v1/map/health`, `GET /api/v1/map/world` | the live network map as data: the gateway, networks, devices, WrenDNS nodes and upstreams as nodes, and the flows between them as edges with their rate over the last 60 seconds, the shares of slow, failing and blocked answers, and a health (`green`, `yellow`, `red`, or `idle` when too few answers to say). Built from a sample of recent lookups on the aggregator thread, never on the query path (`sampleRate` says how thin); no domain name is in it; devices are hidden at privacy level 2 and totals only at 3; in a cluster a node that doesn't answer is a red resolver and `partial` is set. The stream sends one `snapshot` every 2 seconds (at most 8 streams per node). `health` is the short version, also the MCP tool `network_health`. The world view (`/map/world`, `?node=`) draws where answers point from the answer prefixes the sampler keeps (a /24 or /48 of the first A or AAAA address of each answer sent), and says `geoip_off` or `geoip_missing` without the GeoIP database (`GET /api/v1/map/geoip`, `POST /api/v1/map/geoip/update` and `DELETE /api/v1/map/geoip`, the last two admin-only). Settings: `GET`, `PUT` and `DELETE /api/v1/map-settings/default` (`[map]`, see the configuration reference). The map page comes with the Monitor menu in a later release |
| `GET /api/v1/explain?name=ads.example.com&client=192.168.1.20` | why a name is or isn't blocked for a device ([explain](#why-was-it-blocked-explain)) |
| `GET /api/v1/lists`, `/groups`, `/clients`, `/upstreams` | the running configuration with list download state and upstream health (each upstream's `failuresByKind` says whether its failures were timeouts, connection errors, bad replies, unresolved names, SERVFAIL, REFUSED, or other errors) |

The `upstream` filter (on `/queries`, the live tail, and in vqlog) takes an upstream's ID from `/api/v1/upstreams` and finds the forwarded queries it answered. When several devices ask the same name at once, one upstream answer serves them all, and each of their queries names that upstream. Queries logged by earlier builds carry none.

```sh
curl -sN -H "Authorization: Bearer $TOKEN" 'http://dns.lan:8053/api/v1/queries/stream?status=blocked'   # watch blocks live
TOKEN=tt_...   # create one under "API tokens" below
curl -s -H "Authorization: Bearer $TOKEN" 'http://dns.lan:8053/api/v1/stats/top?kind=blocked&limit=5'
curl -s -H "Authorization: Bearer $TOKEN" 'http://dns.lan:8053/api/v1/queries?client=192.168.1.20&limit=20'
```

### From the shell: `wrendns ctl`
The same API from a terminal, with an API token (Settings → API tokens, or `POST /api/v1/tokens` from a signed-in session):
```sh
export WRENDNS_TOKEN=tt_...                 # or --token-file /path/to/token
wrendns ctl status                          # version, uptime, the last day's numbers
wrendns ctl queries --status blocked --from -1h
wrendns ctl top blocked --limit 20
wrendns ctl block tiktok.com --group kids --for 120 --note "homework time"
wrendns ctl allow cdn.example.com --device living-room-tv
wrendns ctl rules                           # quick rules; `ctl unrule <id>` removes one
wrendns ctl pause --minutes 10              # `ctl resume` to undo
wrendns ctl maintenance start --for 30m --reason "SD card swap"   # `ctl maintenance end` to undo
wrendns ctl flush --name example.com --subtree
wrendns ctl flush --kind negative           # or --type AAAA, or --recursor cuts|rtts|all
wrendns ctl lists                           # with unique names and hits
wrendns ctl lists refresh --wait            # download every list again now (or name some)
wrendns ctl plans                           # agents' pending changes; `ctl approve <id>` / `ctl reject <id>`
wrendns ctl secrets list                    # stored secrets, never a value; `secrets set NAME --from-file F`, `secrets clear NAME`
wrendns ctl get stats/latency by=upstream   # any endpoint (raw JSON)
wrendns ctl put groups/kids --data '{"lists": ["oisd-small"]}'
```
- It talks to the node in `[api] listen` from your config (or `--url http://dns.lan:8053`), prints tables, and `--json` prints the API's own JSON for scripts. Errors show the API's explanation and hint; the exit status is non-zero.
- `block` and `allow` take `--dry-run` to see what would change. Rule IDs come from the domain (`block-tiktok-com`).

## AI agents and automation
Give an AI assistant (or any automation) an **agent token** instead of your own account. Create one in **Settings → API tokens → for an AI agent**, or with `POST /api/v1/tokens` from a signed-in session (the session cookie and `X-CSRF-Token`: a token can't create tokens):
```json
{"name": "assistant", "kind": "agent", "scopes": ["analytics:read", "config:read"], "group": "kids", "ratePerMinute": 60}
```

| Scope | Allows |
|---|---|
| `analytics:read` | statistics, top lists, latency, anomalies, explain, cluster status |
| `querylog:read` | the query log and live tail: who asked for what |
| `config:read` | lists, groups, devices, upstreams, local names, forwarded domains |
| `config:write:clients`, `config:write:records`, `config:write:forwards`, `config:write:rules`, `config:write:lists`, `config:write:groups`, `config:write:upstreams`, `config:write:ratelimit`, `config:write:anomalies`, `config:write:locations` (`config:write:*` for all) | name and regroup devices; change local names; send domains to other servers; make quick rules; change lists (and download them again now), groups, and upstreams; change the rate limit; mute kinds of device anomaly; change locations (parts of the network with their own device names); with `config:write:clients`, pin a device to a location or take the pin off (an agent that sets, changes or removes a pin needs both); `config:write:*` covers `config:write:locations`, so an MCP OAuth grant that names it can write locations and pin devices (a stored token keeps the scopes it was created with) |
| `ops:pause`, `ops:cache`, `ops:anomalies`, `ops:maintenance`, `ops:annotate` | pause blocking; flush the cache; acknowledge device anomalies; start and end [node maintenance](#taking-a-node-down-for-maintenance) (at most 2 hours); leave [notes](#change-markers) on the time charts |
| `ops:drill` | start and end [failover drills](#failover-drills) (at most 5 minutes; never a default scope) |
| `cluster:admin` | promote a node to primary |

The default is `analytics:read` and `config:read`: read-only, without the query log. A token never gets more than its owner's role allows.

**What an agent can't do:**
- Anything not listed above is refused. That covers users, tokens, passwords, backups, and the audit log.
- Setting or clearing a [stored secret](#setting-a-stored-secret), taking a backup, and checking a router are refused with 403 `agent_not_allowed` whatever the scopes: a value would sit in the agent's plan and transcript. Reading the secrets' metadata (`GET /api/v1/secrets`, the tool `secrets_status`) needs `config:read`.
- With `group`, it sees and changes only that group's devices and queries, and other views are refused.

**Every change from an agent:**
- needs an `X-Wrendns-Reason` header (refused with 400 without one);
- is recorded in the audit log as `agent:<token> (owner: <you>)`, with the agent software from `X-Wrendns-Client`;
- can be tried first with `?dryRun=true`. That works for every change (devices, names, forwarded domains, quick rules, lists, groups, upstreams, promotion); the answer says what would change, with the numbers behind it (`impact`, `recentQueries`), and nothing changes.

**Limits:** agents get 120 requests a minute each (`[agents] rate_per_minute`, or the token's `ratePerMinute`). Over the limit, they get 429 with `Retry-After`.

**Kill switch:** `[agents] enabled = false` refuses every agent token at once, on every node of a cluster, while people and their own tokens keep working.

### MCP (Model Context Protocol)
Every node serves MCP at `http://<node>:8053/mcp` (Streamable HTTP), so agents like Claude can use WrenDNS directly. Authenticate with an agent token (`Authorization: Bearer tt_…`).

For agents that start their tools as a subprocess, use the stdio transport. It relays to a node (`WRENDNS_TOKEN` or `--token-file`; the address comes from `--url` or the config files):
```json
{"mcpServers": {"wrendns": {"command": "wrendns", "args": ["mcp", "--stdio", "--url", "http://192.168.1.2:8053"],
                             "env": {"WRENDNS_TOKEN": "tt_…"}}}}
```

| Tool | What it answers |
|---|---|
| `get_overview` | queries, blocked %, cache hits, NXDOMAIN, clients, latency for a window |
| `top_items` | top domains / blocked / NXDOMAIN / clients, per client or group |
| `search_queries` | the query log, filtered and paged (needs `querylog:read`) |
| `explain_decision` | why a name was blocked or routed for a client |
| `get_client_profile` | a device: identity, groups, recent and slow queries |
| `latency_breakdown` | percentiles by stage, upstream, client, or query type |
| `health` | healthy, degraded, or severe, and why (start here when something seems wrong) |
| `upstream_health` | upstream health (healthy, benched, probing), latency |
| `list_effectiveness` | list sizes, updates, errors, hits, unique names, and overlap |
| `list_overlap` | which lists add little: each list's unique names and who covers the rest, and the plan that would turn the least-adding lists off (read-only; a person applies it in **Lists**) |
| `find_anomalies` | device anomalies from every node with evidence (including NXDOMAIN storms and DGA-like names), optionally only the unacknowledged ones, or with `muted` also the ones a mute matched |
| `list_anomaly_mutes` | the [anomaly mutes](#muting-a-kind-of-finding-for-a-device): devices or groups, kinds, end time, note (needs `config:read`) |
| `list_locations`, `get_location` | the [locations](#locations): networks as resolved, devices and the names they answer as, collisions, flat-name use (needs `config:read`) |
| `acknowledge_anomalies` | marks findings as seen on every node, or takes it back with `undo` (needs `ops:anomalies`; changes at once, audited) |
| `new_domains` | domains devices contacted for the first time, with DGA scores |
| `vqlog` | any count, top list, percentile, or time series over the query log, in one query (needs `querylog:read`; below) |
| `cluster_status` | members, roles, sync, versions, checks, each node's maintenance window |
| `list_annotations` | what changed and when: every node's [change markers](#change-markers), newest first (needs `analytics:read`) |
| `annotate` | leave a note on every time chart (needs `ops:annotate`; changes at once, audited) |
| `start_maintenance`, `end_maintenance` | put a node in [maintenance](#taking-a-node-down-for-maintenance) for up to 2 hours (not ready, still answering, alerts paused), or end it (needs `ops:maintenance`; changes at once, audited) |
| `plan_failover_drill` | plan a [failover drill](#failover-drills): the preview lists every precondition, the baseline, and the devices (needs `ops:drill` to apply; never a default scope) |
| `drill_report` | the newest drills, or one report: who followed, who was stuck, time to failover, who came back |
| `get_config` | one configuration section (no secrets) |
| `secrets_status` | the [stored secrets](#setting-a-stored-secret): names, who set them when, the fields that use them, which nodes can read them, never a value; and every credential field with its source (needs `config:read`; there's no tool to set one) |
| `pihole_api_status` | the [Pi-hole compatible API](#pi-hole-compatible-api): whether it is on, whether a token has been made and when, when it was last used, and the longest pause it may start; never the token. No tool turns it on or makes a token |

### Analytics in one query (vqlog)
`vqlog` is a small query language over the query log, for agents and for you: one query instead of many narrow tools, and never SQL. Stages are separated by `|`:
```text
from -24h | where status = blocked and group = kids | top 10 name
from -7d | where client = 192.168.1.20 | bucket 1h | stats count, p95(latency)
where name under roku.com | by client | stats count, distinct(name)
from -1h | where latency > 200 | by upstream | stats count, p50(latency), p99(latency)
from -1d | where status = blocked and (client = 192.168.1.20 or name under roku.com) | top 10 name
from -180d | where status = blocked | bucket 1d | stats count
```
| Stage | |
|---|---|
| `from TIME [to TIME]` | `-30m`, `-24h`, `-7d`, or RFC 3339 (default: the last 24 hours) |
| `where FIELD OP VALUE [and …] [or …]` | `and` binds tighter than `or`; a group in parentheses, `(A or B and C)`, is one term (one level deep). Fields `name`, `client`, `group`, `status`, `qtype`, `rcode`, `upstream`, `proto`, `latency`, `upstream_latency`; `=`, `!=`, `in (a, b)`, `not in (a, b)`; names also `~` (glob: `"*.tiktok.*"`), `has` (part of the name), `under` (the name and below); a client can be a CIDR (`10.20.2.0/24`); latencies `>`, `>=`, `<`, `<=` in ms |
| `bucket 5m` (`1h`, `1d`) | a time series: one row per bucket |
| `by KEY, …` | `name`, `domain` (the registrable domain), `client`, `group`, `status`, `qtype`, `rcode`, `upstream`, `proto` (up to three) |
| `stats …` | `count`, `distinct(KEY)`, and `avg`, `min`, `max`, `p50`, `p90`, `p95`, `p99` of `latency`, `upstream_latency`, `answers`, or `bytes` |
| `top N KEY` | the same as `by KEY \| stats count \| sort count desc \| limit N` |
| `sort COLUMN [asc\|desc]`, `limit N` | by any column; at most 200 rows (default 50) |

In the web UI, **Analyze** (under Monitor) runs vqlog: type a query or pick an example, run it or only estimate its cost, and click a name, domain, or client in the result to open those queries in the query log. The URL keeps the query, so a result can be shared.

`GET /api/v1/analytics/vqlog?q=…` (or the MCP tool `vqlog`) answers with a table (`columns`, `rows`; a `client` column comes with `clientName`), the query as it was understood (`query`, with the defaults filled in), and what it cost (`cost`: the rows it could read at most, then the rows scanned and matched). `dryRun=true` (`estimateOnly` in MCP) only estimates. Mistakes come back as 400 with a hint listing the choices (the groups, the statuses, …).

**Long windows.** The query log keeps `retention_days` (30 by default). For a window that reaches back further, or with the query log off, counts by at most one of `status`, `qtype`, `rcode`, `proto`, or `group` (as the key, the filter, or both, with buckets of `1h` or longer) come from the rollups instead, which keep hours for 400 days and days for good. The answer says so (`source: "rollups"`). Other queries over such a window cover what the query log still has, and say that in `note`.

**Limits:** a query that could read more than 100 million logged queries is refused (narrow the time or filter first). A scan stops at 2 million matching queries, 100,000 groups, or 25 seconds, and says so (`truncated`, `truncatedReason`); the numbers then cover the newest queries. It needs `querylog:read`, isn't available to agents restricted to a group, and sees what the privacy level lets the query log keep. On a cluster's primary it covers the query logs replicas ship to it.

**Signing in with SSO (OAuth).** Instead of pasting an agent token, an MCP client can sign you in through your OIDC provider (MCP's OAuth 2.1 flow). Set the provider and register the MCP client with it:
```toml
[auth.oidc]
public_url = "https://dns.example.com"
mcp_provider = "keycloak"            # one of your [[auth.oidc.provider]] ids
# mcp_audience = "https://dns.example.com/mcp"   # the default
```
- WrenDNS publishes `/.well-known/oauth-protected-resource` (RFC 9728) naming the provider as the authorization server, and answers an unauthenticated `/mcp` with a `WWW-Authenticate` header pointing there, so MCP clients find the sign-in on their own.
- At the provider, give the MCP client an audience of `https://dns.example.com/mcp` (Keycloak: an audience mapper; Authentik and others: the resource or audience setting) and offer the WrenDNS scopes (`analytics:read`, `config:write:rules`, ...) as optional client scopes. You consent to the ones the agent gets; with none, it gets the read-only default.
- The access token must be a JWT signed by the provider. It's checked for signature, issuer, audience, and expiry on every request; opaque tokens aren't supported.
- It acts as an agent for **your account**: never above your role, audited as `agent:oauth:<client> (owner: <you>)`. You must have signed in to the web UI with that provider once, so your account exists.

**Resources and prompts.** Besides tools, the server offers three read-only **resources** (JSON documents an assistant can attach) and four **prompts** (ready-made requests that walk the assistant through the right tools):

| Resource | What it holds |
|---|---|
| `wrendns://cluster/status` | members, roles, sync, versions, checks, each node's machine |
| `wrendns://config` | the running configuration without secrets: upstreams, lists, groups (with their sources), devices, local names, forwarded domains, quick rules |
| `wrendns://reports/daily` | the last 24 hours: totals, top domains, blocked names and clients, upstream health, anomalies |

| Prompt | Arguments | What it does |
|---|---|---|
| `investigate_device` | `client`, `window` | profile, anomalies, explanations, and latency for one device |
| `weekly_network_report` | | the week's numbers and the three things most worth attention |
| `tune_blocklists` | | dead or failing lists, likely false positives, and proposed plans |
| `upstream_health_review` | `window` | upstream health and latency, and a proposed strategy change |

Resources read the same REST routes with the agent's token, so scopes apply: a part the token can't read shows as an error. Prompts only suggest changes as plans; they never apply them.

**Changing things.** Write tools never change anything directly: each makes a *plan* (see [Plans and approval](#plans-and-approval)).

| Tool | Plans to | Scope |
|---|---|---|
| `plan_block_domain`, `plan_allow_domain` | block or allow a domain for everyone, devices, or groups, optionally for a while (a quick rule) | `config:write:rules` |
| `plan_rename_client`, `plan_assign_client` | rename a device; name a device and set its groups | `config:write:clients` |
| `plan_set_local_name`, `plan_remove_local_name` | answer a local name with your own records, or stop | `config:write:records` |
| `plan_forward_domain` | send a domain to other DNS servers | `config:write:forwards` |
| `plan_add_list` | add a filter list (URL or inline rules) | `config:write:lists` |
| `plan_update_group` | change a group's networks, lists, blocked answer, priority, or schedules | `config:write:groups` (+ `config:read`) |
| `plan_set_schedule` | make or change a weekly schedule (a bedtime, extra lists, blocked services) | `config:write:groups` |
| `plan_set_location` | make or replace a [location](#locations) (networks, nodes, domain, visibility, flat names) | `config:write:locations` |
| `plan_set_device_location` | pin a named device to a location, or take the pin off | `config:write:clients` and `config:write:locations` (+ `config:read`) |
| `plan_set_anomaly_mute`, `plan_remove_anomaly_mute` | mute kinds of device anomaly for devices or groups (at least one device or group and one kind; give a note and prefer an end time), or remove the mute | `config:write:anomalies` (+ `config:read`) |
| `plan_set_ratelimit` | change the per-client rate limit (queries per window, the action, exempt addresses, how clients are grouped) | `config:write:ratelimit` (+ `config:read`) |
| `plan_update_upstreams` | change or add an upstream server or upstream group | `config:write:upstreams` (+ `config:read`) |
| `apply_plan`, `discard_plan`, `list_plans` | make the planned change; drop a plan; list yours | the plan's scope |

A few low-risk operations act at once, without a plan, and are audited like any change: `flush_cache` (`ops:cache`), `pause_blocking` for 1 to 60 minutes and `resume_blocking` (`ops:pause`), `acknowledge_anomalies` (`ops:anomalies`), `refresh_lists` (download the filter lists again now, every enabled one or some by name, with `dryRun` to see which; `config:write:lists`), and `start_maintenance` for up to 2 hours and `end_maintenance` (`ops:maintenance`; the reason is shown with the window). Two checks change nothing but reach out from the node, so they're audited too and need the scope that would save the entry: `check_upstream` (`config:write:upstreams`) and `check_list` (`config:write:lists`) try a draft before a plan adds it. Every write tool needs a `reason`.

**How the tools behave:**
- **Cluster-wide by default.** `get_overview`, `top_items`, `search_queries`, `latency_breakdown`, and `get_client_profile` take `scope` (`cluster`, `site:<name>`, `node:<name>`, `node:local`), and every result has `missingNodes`: the nodes in scope that didn't answer within 2 seconds, so a partial answer is never mistaken for a whole one. Upstream health and anomalies are the connected node's own.
- **Side effects are stated.** Each tool's description starts with what it does ("Read-only.", "Plans a change", "Changes at once"), and its MCP annotations agree (`readOnlyHint`, `destructiveHint`).
- **Same checks as REST.** Every tool calls the REST API with the agent's own token, so its scopes, group restriction, rate limit, privacy level, and the kill switch all apply. A tool the token can't use answers with an error. The rate limit counts tool calls (requests to `/mcp`, and each message of a JSON-RPC batch, which holds at most 16), not the REST reads a tool makes, and the audit log records the agent's own address for changes made through a tool.
- **Capped results.** Results stop at 200 rows / 32 KiB, with a note to narrow or page.
- **Stable catalog.** It's committed as `docs/api/mcp-tools.json`, and CI checks it with the official MCP SDK (`deploy/mcp-e2e.sh`).

### Plans and approval
A `plan_*` tool asks the node what the change would do (the same dry run as `?dryRun=true`) and keeps the answer as a plan for 10 minutes. The agent gets a `planId` and a preview: before and after, how many recent queries it affects, and any warnings.

- **`apply_plan`** makes the change exactly as planned, on every node. If anything in the configuration changed since the plan was made, the plan is **stale** and nothing happens; the agent plans again. Applying twice changes nothing more.
- **Approval:** with `[agents] require_approval = true`, a plan waits for a person. Operators see **N agent changes to review** in the header and approve or reject on the **Agent changes** page (or `POST /api/v1/plans/{id}/approve` and `/reject`). Agent tokens can't approve anything, their own plans included. Approvals and rejections are audited.
- **Who did it:** the change is audited as the agent, with its owner, its MCP client, and the plan's reason. The approval is a separate audit entry under the operator's name.
- **What it would have done:** a plan tool takes `simulate` (`"24h"`, up to `"7d"`): the preview then carries `simulation`, the change replayed over the query log (see [Trying a change against yesterday's traffic](#trying-a-change-against-yesterdays-traffic)). Plans don't simulate unless the agent asks, because a simulation costs CPU on every node; an operator can make every plan simulate with `[simulate] plans_by_default = true` (Settings → Query handling → Change simulation). No agent tool can turn that on. If the node is busy with another simulation, the plan is made without it and its `note` says so. `simulate_change` previews a change's simulation without making a plan. Simulating needs the `querylog:read` scope too.
- `GET /api/v1/plans` lists plans for the last day (an agent token sees only its own).
- Plans live in the memory of the node that made them: a restart drops open plans (the agent just plans again). In a cluster, point agents at the node whose UI you use (normally the primary).

### The assistant's settings and key
The troubleshooting assistant (M59, ADR-1149, `docs/design/assistant.md`) runs on the node with your own Anthropic API key. It is off by default and costs nothing until an admin stores a key, sets a monthly cap and turns it on: with any of the three missing no task runs and no outbound connection is made.

- **Where:** Settings → Assistant (admins change it, operators read it), or `[assistant]` in the configuration file (the file wins field by field). `GET`/`PUT /api/v1/assistant/settings` and `GET /api/v1/assistant/usage` are for signed-in sessions only: an API token, an agent token, a companion or HTTP Basic gets `403 session_required`. There is no MCP tool. `PUT /api/v1/assistant/settings` is the only route that writes `[assistant]`.
- **The key** is the secret `assistant.anthropic_key` (Settings → Assistant, or `wrendns secrets set` on the node). Setting, replacing or clearing it needs a sign-in from the last 10 minutes (`403 reauth_required`; an API token never has one), whatever the spelling of the name (`assistant.anthropic_key ` or `Assistant.Anthropic_Key` get the same rule). It is never returned by any route, never logged, never in a support package, and sent only to `api.anthropic.com` over TLS with the built-in roots: no proxy variable is read, no redirect is followed. Use a key of its own in its own Anthropic workspace with a spend limit set in the Anthropic Console.
- **Through the remote connection** (WrenDNS Cloud) no setting and not the key can be changed (`403 remote_not_allowed`); the card is read-only there.
- **Using it through the remote connection** is off on every node. Each node has two switches of its own, `[api] assistant_remote_chat` (chat with the assistant through the relay) and `[api] assistant_remote_approve` (approve its proposals through the relay; needs the first). They are a guarded change (`assistant-remote`, Settings → Assistant → Through the remote connection): a review with the typed phrase, a sign-in from the last 10 minutes to turn either on, and never through the relay, whatever `allow_remote_guarded` says. A configuration file that sets them wins.
- **No other integration can name the key.** A `*_ref` field anywhere in the configuration (a webhook sink's `token_ref`, a router's `api_key_ref`, an OTLP `header_refs` value) that names `assistant.anthropic_key`, or any secret under `assistant.`, is refused, and the secrets store gives those secrets only to the assistant's own client: the key goes to the Anthropic API and nowhere else.
- **Settings:** `enabled`; `model` (`claude-sonnet-5-5`, the default, or `claude-opus-5-5`); `effort` (`low`, `medium` the default, `high`); `monthly_cap_usd` (no default, needed to turn it on, at most 10,000; raising it needs a sign-in from the last 10 minutes); `daily_budget_usd` (each person's spending per UTC day; unset, 20 % of the cap); `conversation_budget_usd` (0.05 to 10, default 0.50); `retention_days` (0 to 90, default 30); `pseudonymize` (placeholders for device names and addresses by default, on); `viewers` (viewers may ask questions, off).
- **Money:** before each model call the worst case is reserved: the request's input at the cache-write rate, counted twice because a refusal fallback reads it again, plus 16,000 output tokens, counted twice for the month and the day because a refusal part-way through an answer bills what the first model wrote and the fallback model may write 16,000 more; a call that would pass the month's cap or the person's day is refused before anything is sent. The month and the day are reserved at the price table's highest rate, because a refusal fallback may answer from another model; the conversation's budget at the requested model's price. A complete answer is charged its real cost (every attempt at its own model's rate) and the rest released; a cut stream keeps its whole reservation; a request the API refused before answering is released. 429 and 529 are retried twice after `retry-after`; 401, 402, 403, other 5xx errors and Anthropic's own spend limit are not. A call that is stopped (Stop, or the browser going away) keeps its whole reservation, like a cut stream, and so does a connection that fails after the request was sent (the API may have billed it); only a connection that fails before anything is sent is released; a reservation open across UTC midnight counts against the new day until it closes. While the assistant is on, the monthly cap and each person's daily budget must hold one call's largest reservation ($0.825), and a conversation budget one call on Claude Opus 5.5 ($0.34): smaller values are refused with the reason. The monthly cap and each person's daily budget are stored on the primary in `state.db` and replicated to full members with node-managed state (`assistant_ledger`), so the count is cluster-wide and survives restarts and promotions (open reservations orphaned by a restart or promotion are settled in full, and reservations idle past 10 minutes are reaped as spent). Replicas reserve and settle against the primary over the cluster channel (`assistant.ledger`, and read live usage over `assistant.usage`); when the primary cannot be reached, each full member falls back to its own persisted 10 % local allowance once per calendar month (bounded by each person's daily budget) and reports that spend back idempotently once the primary is reachable again. The price table was checked on 2026-12-18 (Settings → Assistant shows it); after 180 days the card says to rely on the Console's limit. Keep a spend limit set in the Anthropic Console as the backstop.
- **Model API:** `POST /v1/messages`, streamed, `anthropic-version: 2026-10-21`, the refusal fallback beta `server-side-fallback-2026-07-01`. One stream event is at most 1 MiB; 60 seconds without data ends a call.

### Assistant conversations and privacy
The lazy-loaded **Assistant** page (`#/assistant`) runs troubleshooting conversations on the serving node using only the signed-in person's session (API tokens, agent tokens, companions, and HTTP Basic receive `403`, and relayed calls require `[api] assistant_remote_chat = true`). Admins can switch to **All conversations** to inspect other people's conversations read-only. When the assistant is on with a key and monthly cap and your role may use it, **Ask the assistant about this** also appears in the query log row menu, in a device's drawer, and on health reasons, opening a conversation with that item attached as its first read (`initial_read_1`). See [docs/assistant.md](assistant.md) for the full user guide.

- **Session-only routes:** `GET`/`POST /api/v1/assistant/conversations`, `GET`/`DELETE /api/v1/assistant/conversations/{id}`, `POST /api/v1/assistant/conversations/{id}/messages` (SSE stream), `POST /api/v1/assistant/conversations/{id}/answers`, and `GET /api/v1/assistant/conversations/{id}/sent`.
- **Read tools and `trace_recursion`:** Read calls execute in-process against the read-only REST handlers with the session principal re-resolved before each tool call and the request's `RelayContext` forwarded. At most 2 read tools run in parallel, capped at 25 tool calls per user message, 120 tool calls/min, 20 model calls/min, and 2 active conversations per node. `trace_recursion` allows only exact whole names already seen in name fields or typed by the person, refuses placeholders and free-text substrings, accepts an enum `qtype` and a configured upstream, audits every allowed call as `assistant.trace_recursion`, and stops after 5 calls per conversation.
- **Questions and findings:** `ask_user` shows 2 to 4 options plus a free-text box with a standing reminder never to enter passwords, keys, authenticator codes, or recovery codes, and refuses steered calls requesting credentials (heuristic only). `report_finding` verifies every cited evidence item against stored tool outputs on the node and drops and counts anything no read returned.
- **Placeholders and "What was sent":** With placeholders on (chosen once at conversation start; default from `[assistant] pseudonymize`), a per-conversation map replaces device, host, workload, and user names (including multi-word names and `hostname:<label>`), client/LAN IPs, MAC addresses, local domains, reverse DNS (`in-addr.arpa` and `ip6.arpa`), `.local`, and DNS-SD names, escapes literal placeholder shapes (`DEVICE_1`), leaves public queried names and public upstream resolver IPs intact, and strips `serial`, `sysDescr`, `sysName`, and serial/asset-tag-bearing `model` fields. Queried public names, public upstream IPs, list names, rule text, and MAC OUI vendor names are not replaced. User text passes through a heuristic secret masker before sending or storing. **What was sent** rebuilds every call's exact messages, response, prefix hash, tokens, and cost from per-call offsets into the single stored transcript.
- **Safe rendering:** Replies render limited Markdown with zero raw HTML, zero images, autolinking off, and links enabled only for a fixed allowlist of in-app `#/...` routes. Placeholders are substituted strictly as text nodes after parsing so hostile device names can never become markup or links.
- **Retention, storage, and kill switch:** Conversations stay on the serving node's `state.db` only (not replicated, not in backups or support packages). Retention is capped at the query log's retention (`[assistant] retention_days`, 0–90, default 30), and tightening `[telemetry.qlog] privacy_level` purges conversations recorded at looser levels. Stopping a turn or closing the browser cancels the model call immediately. Setting `[assistant] enabled = false` stops active turns at their next step and discards open proposals; `[agents] enabled = false` does not stop the assistant.

### Assistant proposals and approvals
The assistant never writes configuration directly. When a fix fits the reviewed version 1 allowlist of 12 `x-assistant-proposable` route templates, `propose_change` runs local validation and an outbound-free dry run (`dryRun=true`, plus `simulate=24h` where applicable) and stores an in-memory proposal for the starter to review. Everything outside the allowlist, guarded routes, `/api/v1/plans*`, `/api/v1/assistant*`, `/api/v1/secrets*`, or restricted DNS targets is refused or turned into a link-only card (`link_to_page`) with no Approve button.

- **Allowlisted route templates (12):** `PUT`/`DELETE /api/v1/rules/{id}`, `PUT /api/v1/exclusions/default` (`log.*` only), `POST /api/v1/cache/flush`, `PUT /api/v1/clients/{id}`, `PUT`/`DELETE /api/v1/records/{name}` (`A`, `AAAA`, `PTR`, `CNAME` under local domains with private/LAN targets), `PUT`/`DELETE /api/v1/forwards/{domain}` (local domains or private reverse zones with private/LAN targets), `PUT /api/v1/upstream-groups/{name}` (configured upstreams or built-in presets only), `PUT /api/v1/lists/{name}` (`enabled` only), and `PUT /api/v1/groups/{name}` (filter toggles only).
- **Session-only approval routes:** `POST /api/v1/assistant/proposals/{id}/approve` (with the card's canonical SHA-256 `hash` and, for high-impact proposals, the exact node-written `confirmation` phrase) and `POST /api/v1/assistant/proposals/{id}/reject`. API tokens, agent tokens, companions, and HTTP Basic receive `403 session_required`. Proposals never enter `/api/v1/plans` or MCP tools (`apply_plan`/`discard_plan`), expire after 10 minutes (max 5 open per conversation), clear on node restart (`gone`), and become `stale` (`409 stale`) if `config_version` moves before Approve.
- **Starter-only and relay rules:** Only the person who started the conversation may approve or reject (`403 not_your_proposal` for other users and admins reading read-only). Over the WrenDNS Cloud relay, approval requires `[api] assistant_remote_approve = true`, and high-impact proposals are always refused remotely (`403 remote_not_allowed`). Concurrent double-Approves execute at most one write and return identical responses.
- **High-impact default, masking, and warnings:** High impact is the default and shows a red banner with a node-written typed confirmation phrase; only named-device quick rules expiring within 24 hours and existing device renames/group changes are low impact (never when matched by host name). Open confirmation phrases are masked (`[redacted confirmation phrase]`) and rotated if model text mentions them; bidi, hidden, control, and non-ASCII names render in punycode (`xn--...`) with left-only truncation and a warning; targets appearing in stored tool results display a warning banner.
- **Undo and audit:** Cards whose route supports undo show a 10-second Undo toast after Approve (e.g., `DELETE` for a newly added quick rule). Creation, approval, and rejection are audited (`assistant.proposal.create`, `assistant.proposal.reject`, and the replayed write with `via = assistant:<conversation>` and reason `"proposed by the assistant, approved by <user>"`).

## Users and sign-in
In a cluster, users, passwords, two-factor settings, API tokens, wall displays and custom roles live on the primary and reach every node within seconds. You can make these changes on any node: a replica sends them to the primary, which checks your role and sign-in again and answers. A new token or recovery codes are shown once, as on the primary. Changing your own password keeps you signed in where you made the change and ends your other sign-ins.

**Your password for admin changes.** On a node that isn't the primary, a change that gives somebody admin rights, or that changes an admin's sign-in, also asks for your password; the primary checks it. The password step covers these changes, and no others: adding or changing a sign-in provider, a new admin, an admin token, another admin's password or two-factor settings, enabling a disabled admin, a role with more rights than an operator, and the same for WrenDNS Cloud sign-ins. On the primary nothing extra is asked. If your account has no password (you sign in through a provider), make these changes on the primary. Scripts get 403 `password_required` and can send the password as base64 in `X-Wrendns-Password`.

**What the primary trusts.** The primary takes a replica's word for who is signed in there. The password step protects the changes listed above; it does not make a replica that somebody else controls harmless. Such a replica can make other changes in any user's name, and can read a password that is typed on it. Every full member needs the same protection as the primary.

- **503:** the primary can't be reached or didn't take the change, or the clocks of the two nodes are more than 5 minutes apart (the message says so). Nothing was changed; retry when that is fixed (DNS keeps working).
- **504 `outcome_unknown`:** the change was sent and no answer came back. It may have been applied. Look at the list, or at the audit log on the primary, before you try again. If a new token is there, revoke it: its value can't be shown again. If you changed your password, try the new one first.
- **401 "this sign-in has ended on the cluster's primary":** your password was changed or your account was disabled, and this node has not heard of it yet. Sign in again.
- **409:** a member runs a version that can't forward these changes, or you signed in with HTTP Basic or through WrenDNS Cloud. Make the change on the primary, which the message names. A hosted user's own two-factor enrolment is made there too. Approve a waiting hosted sign-in request on the node it came through; if that node is a replica, add the person on any node with their subject ID instead (`PUT /api/v1/cloud/hosted/subjects/{subject}`).

Agent tokens can't make these changes on any node.

There is no default password. On first start the server creates a one-time **setup token** and saves it in `<data_dir>/setup-token` (readable by its owner only). The log says where it is, never the token itself, because logs often end up in shared collectors. Cluster members other than the primary have no setup token: their users come from the primary.
```sh
wrendns auth setup-token          # prints it
curl -s -c jar -H 'content-type: application/json' \
  -d '{"setupToken":"<token>","username":"admin","password":"a long passphrase"}' \
  http://dns.lan:8053/api/v1/auth/setup
```
That creates the first admin and signs them in; the token file is then deleted. Passwords need at least 10 characters.

For a deployment that must come up configured (Kubernetes, Ansible), create the first admin from a secret instead. These are read only while no user exists:
```sh
WRENDNS_BOOTSTRAP_ADMIN_USER=admin
WRENDNS_BOOTSTRAP_ADMIN_PASSWORD_HASH='$argon2id$v=19$...'   # from: echo 'a long passphrase' | wrendns auth hash-password
# or WRENDNS_BOOTSTRAP_ADMIN_PASSWORD=...
```

**Forgot the password.** With no admin able to sign in, stop WrenDNS and reset the password on the machine that runs it. `wrendns auth reset-password <user>` takes the new password on stdin (one line, from a pipe or a file) or asks for it twice in a terminal, with echo off. It refuses while `wrendns run` holds the data directory, so stop the service first (a container: stop the container, then run the command in a one-off container that mounts the same data volume), and it refuses on a cluster replica, whose users come from the primary. The user's web sessions end, their other sessions and tokens are kept as they are, and the reset is in the audit log as `user.password` by `auth reset-password`. It doesn't print the password.
```sh
printf '%s\n' "$NEW_PASSWORD" | wrendns auth reset-password alice -c /etc/wrendns/wrendns.toml
```

**Roles.** `viewer` sees dashboards and the query log; `operator` can also pause, flush the cache, and manage lists, clients, and groups; `admin` can do everything, including users. Admins manage users at `/api/v1/users`: reading the list works with an admin token, but adding, changing, and deleting a user need a signed-in session (the web UI, or `POST /api/v1/auth/login` and its cookie and CSRF token), like the other changes to an account; a token, HTTP Basic or an agent token gets `403`. The same holds for adding, changing and removing a sign-in provider (`PUT`/`DELETE /api/v1/oidc-providers/{id}`): a provider decides who gets a session and with what role, so a leaked token must not be able to register one. The last admin can't be removed or demoted. To stop a leaked token without disabling its owner, an admin opens **Settings → Users → Tokens** for that user and revokes it (`GET /api/v1/users/{id}/tokens`, `DELETE /api/v1/users/{id}/tokens/{tokenId}`, audited as `token.revoke`).

### Custom roles

Admins can define up to 64 custom RBAC roles under **Settings → Users → Roles** or `/api/v1/roles` (`GET /api/v1/roles`, `GET /api/v1/roles/{name}`, `POST /api/v1/roles`, `PATCH /api/v1/roles/{name}`, `DELETE /api/v1/roles/{name}`). Each custom role is a named set of `<kind>:<verb>` permissions over managed object kinds (`read`, `create`, `update`, `remove`), while the built-in `viewer`, `operator`, and `admin` presets stay read-only with unchanged behavior.

- **Create vs. update on the primary:** When a custom role writes an upsert resource (such as `PUT /api/v1/records/{name}`), the primary checks `If-Match` first (`412 Precondition Failed` on a stale ETag) and then decides whether the entry is new (`<kind>:create`) or already exists (`<kind>:update`). Writes forwarded from a replica resolve the caller's role on the primary so permission edits take effect cluster-wide.
- **Token and hosted-role intersection:** A user API token (`read`, `write`, `admin`) or agent token (`scopes`) is intersected live with its owner's effective role permissions on every request, so a token never exceeds its owner's current custom role. Hosted OIDC subjects assigned a custom role are likewise capped by the node's `max_role` setting.
- **Guarded and admin-only invariance:** Guarded settings (`/api/v1/guarded/*`), secret writes, user and custom-role management, and every other admin-only or never-for-agents route remain strictly restricted to the built-in `admin` role (`403 Forbidden`), even if a custom role lists those kinds.
- **Deletion safety and fail-closed lookup:** Deleting a built-in role or a custom role still assigned to any local user or hosted subject returns `409 Conflict`. If a user somehow references an unknown role name, lookup fails closed with empty permissions (`403`) rather than falling back to `viewer`.
- **Cluster replication and mixed-version gate:** Custom roles replicate with users and hosted subjects on the `Identities` channel. Creating a custom role or assigning one to a user or hosted subject requires every cluster member to announce the `custom_roles` feature (`409 upgrade_required` until older replicas are upgraded). Agents have only the read-only `list_roles` MCP tool (`config:read`); role creation, updates, and deletion are refused for agents (`403 agent_not_allowed`).

**Ways to sign in:**
- **Web UI / browser:** `POST /api/v1/auth/login` sets an `HttpOnly; SameSite=Strict` session cookie (`Secure` when the request came over HTTPS) and returns a CSRF token, which must be sent as `X-CSRF-Token` on every change. Sessions end after 7 days, or after a day unused.
- **API tokens** for scripts, dashboards, and agents: `POST /api/v1/tokens` with `{"name": "grafana", "scope": "read"}` returns `tt_<id>_<secret>` once; send it as `Authorization: Bearer ...`. Scope `read` acts as viewer, `write` as operator, `admin` as admin, never above the owner's role. Only a hash is stored. Tokens are created and revoked from a signed-in session (the web UI, or `POST /api/v1/auth/login` and its cookie and CSRF token), and so are password and two-factor changes and adding, changing, or deleting a user: a token, or HTTP Basic, can use the account but not change it.
- **HTTP Basic**, for scrapers and widgets that can't send a token: off per user until an admin sets `allowBasicApi`, and refused over plain HTTP unless `[auth] allow_insecure_basic = true`. Verified credentials are cached for a minute.

**Two-factor sign-in (TOTP):** `POST /api/v1/auth/totp/setup` returns a secret and an `otpauth://` URL for an authenticator app, and `POST /api/v1/auth/totp/enable` with a current code turns it on and returns ten single-use recovery codes. To require it for a role:
```toml
[auth]
totp_required_roles = ["admin"]
session_ttl_hours = 168
session_idle_hours = 24
allow_insecure_basic = false
```

**Lockout:** after 5 failed sign-ins for a username or from an address, through the sign-in form or HTTP Basic alike, each further attempt waits 30 s, doubling up to 15 minutes (HTTP 429). A successful sign-in clears the count.

**Busy:** checking a password takes about 19 MiB of memory, so at most four checks run at once. Beyond that a sign-in (or an uncached HTTP Basic request) is answered 503 with `Retry-After: 1`, which doesn't count as a failed sign-in. A burst of sign-in attempts can't run the node out of memory, so DNS keeps answering.

**Prometheus:** the metrics listener (`:9153`) is unchanged: no sign-in, limited to `allowed_networks`. `/metrics` on the API port needs a viewer token or Basic.

Users, sessions, and tokens are kept in `<data_dir>/state.db` (SQLite). If it can't be opened, the API stays off and DNS keeps answering.

**Sign in with Keycloak, Authentik, or another OpenID Connect provider.** Each provider gets a "Sign in with ..." button. People are created in WrenDNS the first time they sign in, and their role comes from their groups at every sign-in:
```toml
[auth.oidc]
public_url = "https://dns.example.com"     # where people open the UI

[[auth.oidc.provider]]
id = "authentik"                           # used in URLs
name = "Authentik"                         # the button label
issuer = "https://auth.example.com/application/o/wrendns/"
client_id = "wrendns"
client_secret_file = "/run/secrets/oidc"   # or client_secret = "..."
groups_claim = "groups"                    # Keycloak realm roles: "realm_access.roles"

[[auth.oidc.provider.role]]
group = "dns-admins"
role = "admin"

[[auth.oidc.provider.role]]
group = "family"
role = "viewer"
```
At the provider, create a confidential client with the redirect URI `<public_url>/api/v1/auth/oidc/<id>/callback` (here `https://dns.example.com/api/v1/auth/oidc/authentik/callback`) and allow `<public_url>/` after sign-out. Make sure the ID token carries the groups: Authentik's `profile` scope includes `groups`; in Keycloak add a "Group Membership" mapper (full group path off) to the client.

- Someone in several mapped groups gets the highest role; someone in none can't sign in unless you set `default_role`. `require_verified_email = true` refuses addresses the provider hasn't verified.
- The username comes from `preferred_username` (or `username_claim`). WrenDNS never attaches a provider account to an existing local user: if the name is taken, the new account is called `name@provider`.
- Signing out also signs out at the provider (Keycloak asks "Do you want to log out?"; Authentik shows its own "logged out" page).
- **Limits on sign-in starts.** One client address (an IPv6 client by its /64) may have 20 sign-ins in progress at a time; the next start gets `429` with `Retry-After` (a browser lands on the sign-in page with the reason and the wait), and nothing else in the table is given up for it. A start from a loopback address is not counted (a proxy on this host that is not in `[api] trusted_proxies` would otherwise make everyone one client; list it so each person counts on their own address). **A reverse proxy that is not on the other side of loopback and is missing from `trusted_proxies` makes everyone behind it one client**: 20 attempts in ten minutes then block sign-in for all of them. The node logs this once every ten minutes and **Settings, Sign-in** shows a notice naming the proxy; list it in `[api] trusted_proxies` (the limit is not raised). A listed proxy that sends an `X-Forwarded-For` it cannot read is counted as one shared client too, and is not given break-glass sign-in. The provider's discovery document and keys are fetched one fetch at a time in a task of their own that ends after 60 s; after a failed fetch with nothing held the provider is asked again after 10 s (60 s with a document held), the sign-in page says in a short sentence why and when, and the cause is in the log. A held document keeps serving sign-ins, while the provider can't be asked, up to a day past its hour.
- Provider accounts have no WrenDNS password; they can still create API tokens.
- **What a sign-in accepts.** The ID token must be signed with an RSA key of at least 2048 bits (RS256, RS384, RS512, PS256, PS384 or PS512), an EC key on P-256 (ES256) or P-384 (ES384), or an Ed25519 key (EdDSA). Shorter RSA keys and other curves are refused, so a provider that offers only those can't sign people in; the sign-in page then says why. The token must be for this client alone: `aud` is the client ID, and `azp`, when present, is the client ID too. `exp` has no grace period, and `iat` may be at most a minute ahead of this server's clock. If the provider lists the algorithms it signs ID tokens with, only those are used.
- **Discovery.** When the issuer is `https://`, the provider's authorization, token and key-set endpoints must also be `https://`, or sign-in is refused. A plain `http://` issuer is accepted for local testing and gets the usual configuration warning.
- **Token dates.** `exp`, `iat` and `nbf` must be whole numbers of seconds; a fractional value (`1700000000.5`, or `1.7e9`) is refused, though RFC 7519 allows one. Keycloak, Authentik and the other providers tested send whole numbers. A base64url part with `=` padding, and a JWK whose `key_ops` lacks `verify`, are refused. If the provider is down after the one-hour discovery cache expires, the cached copy is used and a reload is tried at most once a minute.
- **Client authentication.** With a `client_secret`, the token request authenticates with HTTP Basic (or with the secret in the form body, when the provider lists only `client_secret_post`). Without a secret, the client is public: it sends its client ID alone, so a PKCE-only client works.
- **Key rotation.** When a token's key isn't in the cached key set, or its signature fails against the cached keys, WrenDNS fetches the key set again, at most once a minute per provider. A failed fetch keeps the keys it has.
- `disable_local_login = true` turns off password sign-in and HTTP Basic, except for admins from `allowed_admin_networks`: a break-glass way in when the provider is down. **If you leave `allowed_admin_networks` out, break-glass is loopback only** (`127.0.0.1` and `::1`, ADR-944). Set it to your LAN (for example `["192.168.1.0/24"]`) if you want a password from other devices. An explicit list replaces the default, and `[]` allows nothing.
  - **Reverse proxy on this host:** a proxy on the same machine connects as loopback, so its clients would look like loopback too. WrenDNS refuses break-glass for any request that carries `X-Forwarded-*`, `X-Real-IP` or `Forwarded` headers from an untrusted peer, so such clients can't use it. To have the real client address checked, list the proxy in `[api] trusted_proxies`.
  - **Docker port publishing:** the peer is the Docker bridge gateway, not loopback, so break-glass is refused from the host. To use it from the host, add the bridge gateway to `allowed_admin_networks` and restart: find it with `docker network inspect <network> --format '{{(index .IPAM.Config 0).Gateway}}'` (often `172.17.0.1`, or the compose network's gateway), then set for example `allowed_admin_networks = ["127.0.0.0/8", "::1/128", "172.17.0.1/32"]`. `docker exec` doesn't help here: the image has no browser or curl, and `wrendns ctl` signs in with a token, not a password.
  - **Upgrading:** before ADR-944 the default also included private networks. If you use `disable_local_login` from your LAN, set `allowed_admin_networks` explicitly; the server logs a warning at startup while it is unset and `disable_local_login` is on. Your file is not rewritten.
- The provider is only contacted while signing in; sessions are local afterwards. A provider added, changed or removed, in the file (reload with `SIGHUP`) or in the UI (below), applies without a restart: it is read again, the sign-ins already started carry on, and a provider that can't be read keeps the settings it had (or is left out, with the reason on **Settings → Sign-in**). `public_url`, `disable_local_login` and `allowed_admin_networks` are read at start. If a provider can't be set up (for example its secret file is missing), it's logged, the other providers keep working, and so does password sign-in.

**Providers in the UI (admins).** **Settings → Sign-in** adds, changes and removes providers with no file edit and no restart, on every node of a cluster within seconds (`PUT` and `DELETE /api/v1/oidc-providers/{id}`, `GET /api/v1/oidc-providers`; admins only, never an agent, and no MCP tool writes one):
- The client secret is entered through the write-only secret field and stored encrypted by name (`client_secret_ref`, for example `oidc.keycloak.client_secret`); it is replicated to the cluster's full members like any [stored secret](#stored-secrets), so every node signs in with it. The API takes no inline `client_secret` and no `client_secret_file`: those stay in the file.
- A provider the configuration file defines (by ID) always wins and is read-only in the UI (**Set by file**); the API refuses to change it (409 `set_by_file`).
- Each node is opened at its own address, so `[auth.oidc] public_url` stays in each node's file. A node without it shows the providers as **Inactive on this node** and says why; nothing else is affected. Register each node's redirect URI (shown on the provider's card) with the provider.
- In a cluster the providers made in the UI are *node-managed* entries: the primary publishes them as references only (a secret's name, never its value) in the signed version, every member validates them apart from the shared configuration and merges them under its own files, and a bad entry is dropped alone with one log line (the shared part and DNS carry on). A node promoted to primary keeps them. Members older than this version ignore them. Under a Git source the write is refused (409 `gitops_managed`): put the provider in the repository's file.
- On a node that isn't the primary, adding or changing a provider also asks for your password, which the primary checks; removing one doesn't. While a member runs a version that doesn't know this, add and change providers on the primary.
- Pinning the cluster to an earlier version, or aborting a staged rollout, leaves the providers as they are now: a removed one doesn't come back, and neither does an earlier role or group rule. This needs a primary with this version. Release a pin before you upgrade, and upgrade the primary first.
- **Keep one admin who signs in with a password.** An account made by a provider can't sign in while that provider is gone, so removing the provider that all admins use locks them all out, and resetting such an account's password doesn't help. The way back: put a provider with the same ID, issuer and client ID in the primary's configuration file (`[[auth.oidc.provider]]`, and `public_url`), restart it, and the accounts work again there.
- Removing a provider ends the sessions it opened, on every node. The users it created stay. Password sign-in, the break-glass admin and every other provider's sessions are not touched.
- A resolver pod (Kubernetes) holds no stored secrets and serves no sign-in, so it skips providers that need one.

**HTTPS without a proxy.** Out of the box the UI and API on port 8053 are plain HTTP, so on a home network the sign-in form's password crosses the LAN in the clear. WrenDNS can serve them over HTTPS itself:
```toml
[api]
tls = { self_signed = true }                 # a certificate made on first start
# tls = { cert = "/etc/wrendns/api.crt", key = "/etc/wrendns/api.key" }   # or your own
```
- **Self-signed:** made once and kept in `<data_dir>/api-tls/` (`cert.pem`, `key.pem`), for `localhost`, the host's name (and `<name>.local`), and its addresses. Browsers warn until you trust it: accept the warning once, or import `cert.pem` into your computer's or browser's trusted certificates to make it go away. Delete the directory to make a new one (for a new address).
- **Your own certificate** (from your CA, or Let's Encrypt with a DNS challenge): PEM files, the server's certificate first; a renewal is picked up within 10 s, and a broken one keeps the previous certificate. With your own certificate the UI also sends HSTS (`Strict-Transport-Security`), so browsers stick to HTTPS for that name. A self-signed one doesn't: with HSTS a browser stops offering to proceed past the warning.
- The same port answers both: `http://` requests are redirected to `https://` (307, so turning TLS off later leaves no cached redirect), except `/livez`, `/readyz`, and `/healthz`, which keep answering health checks (`wrendns health`, the Compose healthcheck) over plain HTTP.
- Over HTTPS the session cookie is `Secure` and HTTP Basic works, as behind a TLS proxy.
- `wrendns ctl` and `wrendns mcp --stdio` on the node use `https://` and trust its self-signed certificate by themselves. From another machine, copy `cert.pem` and pass `--ca-file cert.pem` (with `--url https://<node>:8053`).
- Changing `[api] tls` needs a restart. If the certificate can't be made or loaded, the API stays off (it's logged), rather than falling back to plain HTTP; DNS keeps answering.
- **Port 80 to HTTPS.** With the UI on 443, `http://dns.example.com/` on port 80 can be sent to it too: set `[api] http_redirect` (off by default; it needs `[api] tls`):
  ```toml
  [api]
  listen = "0.0.0.0:443"
  tls = { cert = "/etc/wrendns/api.crt", key = "/etc/wrendns/api.key" }
  http_redirect = "0.0.0.0:80"
  ```
  A second, plain-HTTP listener answers every request with a `308` to `https://<the request's host, without its port>/<same path and query>` (with `:<port>` added when the UI isn't on 443), and `/livez`, `/readyz` and `/healthz` as on the UI's port. It serves nothing else, every response is `no-store`, and a `Host` that isn't a plain hostname or IP address (userinfo, a path, spaces, or a trailing dot such as `dns.example.com.`) gets a `400`, so it can't redirect anywhere but this host. It also shows in **Listener checks** (`/livez` must answer 200, `/` must redirect). It is set on **Settings → System → HTTP to HTTPS redirect** (a guarded change: review, the phrase, and it takes effect at the next start) or in the file, which wins.
  - **systemd:** port 80 is below 1024; the shipped unit grants `CAP_NET_BIND_SERVICE` (`AmbientCapabilities`), so nothing else is needed. A node started another way without that capability logs `[api] http_redirect ...: Permission denied` and carries on: DNS and the UI are not affected, only port 80 isn't redirected.
  - **Docker Compose and Helm:** there is no default port 80 mapping. Publish it yourself (Compose: `ports: ["80:80"]` with `http_redirect = "0.0.0.0:80"` in the file; Helm: add a container port and a Service or ingress rule for it) if you want it.
- **Settings → System → Listener checks** shows the web UI's certificate: self-signed or yours, the names it covers, its SHA-256 fingerprint (compare it with your browser's before trusting it), and for your own, the days left, with the same health level and alerts as the DNS listeners' certificates ([Listener checks](#listener-checks)).

<a id="behind-a-reverse-proxy-or-ingress"></a>
**Behind a reverse proxy or ingress,** tell WrenDNS which addresses are proxies so sign-in lockouts, break-glass networks, and the audit log use the real client address from `X-Forwarded-For` (otherwise everyone looks like the proxy, and one person's failed sign-ins lock out everyone). The client is the rightmost entry that is not a listed proxy; an entry that is not a bare IPv4 or IPv6 address (one with a port, in brackets, a word such as `unknown`, an empty entry, or one that is not text) stops the search there, and the client is then the address the request came from, the proxy's: make the proxy write bare addresses:
```toml
[api]
trusted_proxies = ["10.0.0.0/8"]   # e.g. the Kubernetes pod network your ingress runs in
```
**A node behind NAT or a load balancer** announces an address its own settings work out (its API address, or the host of its cluster `advertise` URL), which is not the one you open. Set the address people use:
```toml
[api]
public_url = "https://pi-a.example.com"   # per node; replaces the address this node announces
```
`[api] public_url` (T27.14g, ADR-1116) is plain `http://` or `https://`, a name or an address, an optional port, no user name or password, no path, at most 255 bytes (the file is refused otherwise). It replaces the address the node announces to the cluster as its web UI and API, so the node list (`apiUrl` in `GET /api/v1/cluster`), the guarded listing and the link that confirms a guarded change on that node use it. Nothing listens on it: it only has to reach the node's API. In the UI, **Settings, System, Web UI and API** shows the address the picked node announces (and whether it was set here or worked out) and sets or clears it as the guarded setting `api-public-url` (`POST /api/v1/guarded/api-public-url/preview` and `POST /api/v1/guarded/api-public-url`, value `{"url": "https://pi-a.example.com"}`, an empty or null `url` clears it; admins' sessions only, forwarded by the primary for another node; `immediate`, with no confirmation window). Setting or changing it counts as weakening security (a red mark and a sign-in within the last 10 minutes), because the confirm link carries a single-use token to that address: use only a name you control. A file that sets `[api] public_url` wins and locks the control. No gate feature is needed: it travels in the address field every member already announces. An IP-literal `public_url` is accepted for the web UI and the confirm link, but it is not used as a companion origin (a companion pairing bundle takes only a name there); use `companion_origins` below for an address.

**Companion origins** (`[api] companion_origins`, issue 310, API-906) are the `https` origins a paired companion should call this node's API at, for a node whose derived names do not resolve from the companion's network (a wildcard certificate, a companion in a container, a resolver that is not WrenDNS):
```toml
[api]
companion_origins = ["https://192.0.2.11", "https://node-a.example.com:8443"]   # per node
```
One to four entries, each `https://` and a name or an address (an IPv6 address in brackets) with an optional port, no path, user name, password or query; none twice once written in the normal form (lower case, port 443 left out); the file is refused otherwise. They are listed first in this node's `members[].api` in the companion pairing bundle and in `GET /api/v1/companions/self/keys`, in the order written, then the names the node derives (a one-label wildcard certificate name `*.example.com` becomes `https://<node name>.example.com`, using the `[node] name` or the host name, not the cluster node ID; then `<node name>.<device_domain>` with that same name), the rest, and last `public_url`, which always keeps a place unless this list has four entries; up to four in all. An origin that several members list goes last on each; one in this list only when every member has it in its own. A node without other members lists `public_url` second. They are API-call origins only: never web UI launch or shell origins, never in `frame-ancestors`, never in the confirm link. Every origin must reach this node's API certificate key (the member's `tls_pins`): a companion that holds an `spki_sha256` pin accepts any host, an IP address included; with only `webpki` the host must be in the certificate. Nothing makes a name resolve. In the UI, **Settings, System, Web UI and API, Companion API origins** shows and sets the list as the guarded setting `api-companion-origins` (`POST /api/v1/guarded/api-companion-origins/preview` and `POST /api/v1/guarded/api-companion-origins`, value `{"origins": ["https://192.0.2.11"]}`, an empty or null list clears it; `immediate`, admins' sessions only, per node, forwarded by the primary for another node). Adding or changing an origin counts as weakening security (a red mark and a sign-in within the last 10 minutes), because a companion sends its bearer token to these origins first: use only names and addresses you control. A file that sets `[api] companion_origins` wins and locks the control.

**In the UI (admins).** **Settings, System, Web UI and API** lists the node's trusted proxies and changes them as a guarded setting (`trusted-proxies`, through `POST /api/v1/guarded/trusted-proxies/preview` and `POST /api/v1/guarded/trusted-proxies`, value `{"proxies": ["10.0.0.0/8", "192.0.2.7"]}`; admins' sessions only, never an API token or an agent). Each entry is an address or a network. The review says what the server sees you as today, and an entry that is added marks the change as weakening (a sign-in within the last 10 minutes), with a warning for a public range, `0.0.0.0/0` or `::/0`, and for a list that drops the proxy the request came through. The new list takes no effect until you confirm: during the window it is used only to judge the confirming request; the list in force keeps serving sign-in lockouts, break-glass networks, loopback checks and the audit log, so a newly trusted host cannot spoof `X-Forwarded-For` into them. The change is confirmed in the same browser tab (no new address), and it passes when the request arrives through one of the new proxies that forwards a different client address, **or when the request reaches the node directly**, from a host that is in neither the old list nor the new one (so a direct admin can add or remove proxies, and a change that only removes entries can be confirmed). A request that came in through a proxy the new list drops, or from a proxy in the new list that forwarded no client, cannot confirm it. If nothing confirms it in the window (`[api] confirm_window_secs`), the change rolls back and nothing was stored. A confirmed list is live at once, with no restart. A file that sets `[api] trusted_proxies` wins and locks the list. The change is for one node, and the confirm is never relayed through the primary: the node must see the confirming request itself. The node's own `GET /api/v1/system/info` reports the list in force in its `api` block (admins only). **Another node's list (cluster, T27.14g0).** On the primary, an admin can pick another node above the card: the card then shows that node's list (and its address, certificate and redirect), read through the primary with `GET /api/v1/guarded/nodes/{node}/api` (an admin's session only: no agent, API token, operator, viewer or wall display; the answer also carries that node's DNS listeners with their admin-only paths and limits, which the Listeners card shows and stages the same way), and the change is previewed and applied for that node through the primary as any guarded change is. Each member announces the URL its web UI answers on (`apiUrl`, from its API address and its cluster `advertise` host; empty when it can name none) in its cluster hello and every heartbeat, so a move of the API address is seen within seconds, and the cluster node list (`GET /api/v1/cluster`) and the guarded listing carry it. The change is **confirmed on that node itself**: the card links to the node's announced address with the single-use token in the `#fragment`, and says so plainly when the node announces none. A member that runs a build from before this feature does not announce the `member_api_address` feature: the read is refused with 409 `upgrade_required` naming it, and the card says it cannot show or change that node from here (nothing is sent to it); a replica answers 421 `not_primary` (open the UI on the primary).

The same list decides whose `X-Forwarded-Proto: https` counts: it is what lets HTTP Basic work and marks the session cookie `Secure` behind a TLS-terminating proxy. From anyone else the header is ignored, so a client on plain HTTP can't claim HTTPS. A proxy on the same host (Caddy or nginx on `127.0.0.1`) always counts, except for setting a stored secret, where it must be listed as well ([Setting a stored secret](#setting-a-stored-secret)).

### Audit log
Every change to users, passwords, two-factor sign-in, and API tokens, every sign-in, each account or address lockout, and every configuration reload that changed something is recorded: who (for API tokens, the token and its owner: `token:grafana (owner: ana)`), when, from which address, what changed (`role: viewer → operator`; reloads list the changed settings, never their values), and why, if the caller sent an `X-Wrendns-Reason` header. Admins see it under **Settings → Audit log** or `GET /api/v1/audit`.

If the audit log can't be written (a full disk, a broken database), the change that failed to be recorded is logged as an error, and the next change first writes an `audit.gap` entry saying how many went unrecorded and why. Until that works, changes through the API and UI are refused with 503; DNS keeps answering.

Entries are kept for `[auth] audit_retention_days` (365 by default; 0 keeps them forever). Older ones are removed hourly, and each removal is itself recorded as `audit.trim` with a checkpoint hash. Otherwise entries can't be edited or deleted, and each is chained to the previous one with a BLAKE3 hash, so tampering with the database is detectable (after a trim, the chain is checked from the checkpoint):
```sh
wrendns audit list -n 20                  # newest first; --action user. or config.reload
wrendns audit verify                      # "ok: 42 entries, head 9f3c…" or "BROKEN at entry 17" (exit 1)
curl -s -H "Authorization: Bearer $TOKEN" http://dns.lan:8053/api/v1/audit/verify
```
Keep the `head` hash somewhere else from time to time: a later `verify` with a different head and fewer entries means entries were removed from the end.

## Reload without restarting
Edit the config file, then send `SIGHUP` (`kill -HUP <pid>`, or `docker kill -s HUP wrendns`):
- The whole config is validated first. If anything is wrong, the errors are logged and the **previous configuration keeps serving**.
- Applied immediately, with no dropped queries: upstreams, groups, routes, local records and hosts files, `[access]`, `[ratelimit]`, `[special]`, and `[[listen]]` (new listeners are bound before removed ones are closed).
- Applied at the next restart (a warning names them): `[cache]`, `[telemetry]`, `[node]`. The cache is kept across reloads, so warm answers aren't lost. Each upstream group keeps its own, wherever it stands in the file after the change. When you give a group other upstreams, answers it already has stay until they expire: flush the cache (Cache page) to see the change at once.
- Upstream health starts fresh after a reload and is re-learned within a few queries.

## Stop
`SIGTERM` or `SIGINT` (Ctrl-C) shuts down gracefully:
1. `/readyz` turns 503, so load balancers stop sending new queries.
2. TCP listeners stop accepting and finish the queries already received.
3. Upstream lookups still in flight get up to 3 seconds to complete and reply.
4. UDP workers stop.

For planned downtime longer than a restart, [put the node in maintenance](#taking-a-node-down-for-maintenance) first: balancers move away early, and no alert fires while it's off.

In Kubernetes, pair this with a short `preStop` sleep so endpoints are removed before the drain begins (the Helm chart will set this).

## Logging
Logs go to stderr. Set the level with `WRENDNS_LOG` (`error`, `warn`, `info` (default), `debug`, `trace`), or per module, for example `WRENDNS_LOG=info,wrendns_cluster::failover=debug`. To trace a primary's lease lapse without debug logging for the whole server, use that example: each renewal round and each vote answer (with `took_ms`) is logged at debug. The Cluster page's event list shows `Lease lapsed` and `Lease renewed` (with how long publishing paused); a node that is no longer the primary logs that the lapse ended instead. A slow ballot store (500 ms or more) logs a warning at most once a minute.

## Error responses
| Query | Response |
|---|---|
| Opcode other than QUERY | NOTIMP |
| Malformed (bad name, QDCOUNT ≠ 1, bad OPT, …) | FORMERR |
| EDNS version > 0 | BADVERS with an OPT record of version 0 (RFC 6891) |
| No upstream group applies (none configured) | REFUSED + EDE 14 "no upstreams configured" |
| Shorter than a DNS header, or a response (QR=1) | Silently dropped |

Responses larger than the client's UDP limit are truncated (TC=1) so the client retries over TCP. TCP follows RFC 7766: pipelined queries, answers in completion order, a 10-second idle timeout, at most 64 outstanding queries per connection, and at most 1024 connections.

## DHCPv4 server (opt-in)
WrenDNS includes an opt-in DHCPv4 server (`[dhcp]`, off by default) for single nodes and clusters (ADR-1132). DNS never depends on DHCP: DHCP runs on its own thread and a bind failure, store error, or packet flood leaves DNS unaffected.

```toml
[dhcp]
enabled = true

[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.199"
router = "192.0.2.1"
domain = "home.arpa"
lease_time_secs = 86400
mclt_secs = 900
listen_only_min_secs = 600

[[dhcp.reservation]]
mac = "02:00:00:00:00:50"
ip = "192.0.2.50"
hostname = "printer"
```

- **Supported platforms (ADR-1132 point 10).** **Native systemd** and **Docker Compose on the host network** (`network_mode: host`) are supported for direct LAN and relayed pools. **Kubernetes** is **relay-only and untested** (pods do not run host-network broadcast DHCP; if you experiment with it, configure a router DHCP relay pointing at the serving pods' routable addresses).
- **Listen-only first.** Every start opens UDP port 67 in listen-only mode (no `SO_REUSEADDR`/`SO_REUSEPORT`, nothing sent) and passively watches for foreign DHCP servers, overlapping UniFi router DHCP ranges, neighbour-table / DNS-client / `DECLINE` conflicts, and client renewal claims.
- **Guarded switch-on and file-wins.** Switching serving on (`dhcp-serve`, on the **DHCP** page) is a guarded admin-only change (refused to agent tokens). You may also set `[node] dhcp_serve = true` in the node's config file (file wins, API-901); either way the node always starts listen-only and serves only after its own switch-on guard passes (listen-only has run for at least `listen_only_min_secs`, default 10 minutes, no other DHCP server was observed, and no configured UniFi router reports an overlapping active DHCP range), raising `DHCPServingHeldBack` until clear. When a configured UniFi gateway cannot be read, the guarded preview warns naming the gateway and requires an extra acknowledgement (recorded in the audit log), and `DHCPUnifiUnreadable` fires until the gateway reads cleanly. Use **Check now** (`POST /api/v1/dhcp/check`, admin-only, never scheduled, never open to agents) before switch-on to send one active `DHCPDISCOVER` from port 68 with this node's locally administered probe MAC and find a quiet server.
- **Durability and safety waits.** Leases are stored in `<data_dir>/dhcp.db` (`0600`, SQLite WAL, `synchronous=FULL`) with `<data_dir>/dhcp-record.json` committed before any reply is sent. Neither file is included in backups or support packages. After a lost, unreadable, or restored store (or a pool takeover), WrenDNS runs a long safety wait (`Wl`, about 24 h 15 min with 24 h leases and 15 min MCLT) during which no new addresses are handed out while existing clients continue renewing up to `MCLT`. Use **Mark lease store restored** (`dhcp-store-restored`) after restoring a host disk image outside WrenDNS or rebuilding from a configuration backup taken before a lease-time raise (see [Restoring a single-node DHCP server](#restoring-a-single-node-dhcp-server)), or **End long wait early** (`dhcp-wait-end`) only when certain the store is not an older copy.
- **Capabilities and reply source.** Only `CAP_NET_BIND_SERVICE` is needed (already granted by the shipped systemd unit and Compose bundle). Replies always use this node's own interface IPv4 address (never a floating VIP) for both option 54 and the UDP source address (`IP_PKTINFO`).
- **Names, inventory, CMDB feed, and Clients page (T51.5).** Active leases rank with routers in ADR-902's name order (configured `[[client]]` entries still win) and answer A and PTR within a second of their ACK when `[local] device_domain` is set; own leases also feed the network inventory as a class 1 source and the CMDB observation feed as `dhcp:<node>` from the `[discovery]`-designated node. On the **Clients** page, admins can click **Reserve this address** to create a reservation linked to a `[[client]]` by its `id` (display link only; it never changes the client's group, and the CMDB never writes reservations).
- **Cluster lease replication and serving record (T51.6, T51.7).** Eligible non-witness cluster nodes replicate committed lease rows over a dedicated bounded lane on the existing mTLS cluster channel (`Body::Dhcp`, tag 8; control RPCs and `elect.ask` always preempt DHCP). Each serving node persists its serving record and settle deadline under `<data_dir>/cluster/dhcp-record.json` and `<data_dir>/cluster/dhcp-settle.json`, exchanges generation heads on every connection and every 5 s, pulls missed rows on reconnect, detects an older store both at start and later (`Wl` starts once), and exports `DHCPStoreUnchecked`, `DHCPReplicationLag`, and `DHCPNoRight`. Clustered DHCP serving requires at least three voters (three eligible nodes, or two serving nodes plus a witness); a **manual pair does not serve**. Removing a serving member from the cluster runs DHCP removal first and waits for the removed node's acknowledgement; if the node is permanently off, an admin first runs **Remove from DHCP by statement** (`dhcp-member-remove-statement`, starting `Wl` and recording a confirm-by deadline) on the **Cluster** page, or **Start new DHCP serving record** (`dhcp-record-new`) when recovering without a reachable prior active (both refuse agent tokens). Members without `dhcp_replication` must be upgraded before cluster DHCP serving (`CLU-010`).
- **Relayed pools (T51.8).** Setting `relay_agents` (one or more IPv4 addresses or IPv4 CIDRs, e.g. `["10.20.0.1"]`) on a `[[dhcp.pool]]` marks it as a relayed pool for a remote subnet or VLAN. WrenDNS does not require a local interface on `pool.network`; incoming relayed requests (`giaddr != 0`) match exclusively by `giaddr` against `relay_agents`, replies are sent unicast to `giaddr:67` with option 54 and `IP_PKTINFO` source set to this node's own non-VIP IPv4 address, and direct-unicast T1 renewals (`giaddr == 0`, `ciaddr` inside the pool) are honoured. Point the router's DHCP relay at each eligible serving node's own IPv4 address (never a floating VIP). Direct LAN pools leave `relay_agents` empty and never match relayed traffic. Every cluster member must run a build announcing `dhcp_relay` before a relayed pool is written (`CLU-010`).
- **Network boot (T52.2).** `boot` on a `[[dhcp.pool]]` tells devices that boot from the network what to load, one entry per client type: `bios`, `uefi-x86`, `uefi-x64` and `uefi-arm64` take `server` (a TFTP server's IPv4 address) and `file`; `http-x64` and `http-arm64` take an `http` or `https` `url`; `ipxe` takes either. Example: `boot = [{ client = "uefi-x64", server = "192.0.2.20", file = "ipxe.efi" }, { client = "ipxe", url = "http://192.0.2.20/menu.ipxe" }]`. The type is what the device says of itself (options 60, 77 and 93); a device that says nothing of the kind gets the same reply with and without entries. WrenDNS serves no boot files, and does not answer boot requests beside another DHCP server. **A device that boots this way runs the file with full control, and network boot has no proof of who answers:** use `https` or Secure Boot where the firmware has it. A reply that would not fit the device's message size goes out without any boot field and is counted in `wrendns_dhcp_boot_left_out_total`. Admins only, never an agent; every cluster member must run a build announcing `dhcp_boot` first (`CLU-010`).
- **DHCPv6, listening (T52.4).** `[dhcp.v6] enabled = true` (off by default, set in the configuration file, independent of `[dhcp] enabled`) makes each eligible node listen on UDP 547 and join the servers' multicast group on its LAN interfaces. Listening alone answers nothing. The DHCP page and `GET /api/v1/dhcp/status` (`v6`) show the messages heard (only one that comes from a link-local address on a LAN interface is read; the others are counted as `not_local`, and above 2,000 messages a second the rest is left unread and uncounted, so a flood never costs DNS its processor time), other DHCPv6 servers that devices named in the last 24 hours (their identifiers at privacy levels 0 and 1, the count above), and per interface whether the router tells devices to ask for DHCPv6 settings (`set`, `not_set`, or `unknown` when this host took no router advertisement). A server that gives settings only is not named by devices, so listening does not show it; **Check now** does. Metrics: `wrendns_dhcp6_listening`, `wrendns_dhcp6_other_server_seen` and `wrendns_dhcp6_messages_total`; the alert is `DHCPv6OtherServerSeen`. When port 547 is taken the page says so, the node tries again every 30 seconds, and DNS and DHCPv4 go on. Every cluster member must run a build announcing `dhcp_v6` first (`CLU-010`).
- **DHCPv6 answers: DNS settings, no addresses (T52.5).** With `[dhcp.v6] enabled`, an administrator can switch answers on for a node on the DHCP page (`dhcp-v6-serve`: preview, typed phrase, audit; refused to agent tokens), or with `[node] dhcp_v6_serve = true` in its file. It is separate from the DHCPv4 switch. The active node then answers a device's Information-request with DNS servers, the search list and a refresh time. **It never gives an address or a prefix**, and stays silent to everything else (Solicit, Request, relayed and unicast messages), so devices keep their addresses from the router.
  - *What devices get:* `dns` (at most 4 IPv6 addresses), `search` (at most 8 domains) and `refresh_secs` (600 to 604800, default 86400) in `[dhcp.v6]`, all in the configuration file. With `dns` empty, devices get the answering node's own stable addresses on their network, unique-local first. An own address counts only when a `udp` listener on port 53 covers it and `[access] allowed_networks` contains it; the default list has unique-local addresses and **not global ones**, so add your global prefix there if you use only that. After a failover the new active node gives its own addresses, and devices learn them at their next question; set `dns` to every node's address to avoid that wait.
  - *The checks:* refused, and held back after every start, until the node listened for 10 minutes, while another DHCPv6 server was seen since the node started (24 hours at most), with no DNS server to give, and in a cluster that DHCPv4 could not serve either (`CLU-903`). The page and `heldBack` in the status say which. A server seen after the answers began raises the alert and does not stop them, as for DHCPv4. To clear a server that you removed, restart the node.
  - ***Check now*** (`POST /api/v1/dhcp/v6/check`, administrators only, at most once in 10 seconds, never on a schedule) sends one Information-request on each interface that the node listens on, from port 546, and lists the servers outside the cluster that answer. When a DHCPv6 client of the host holds port 546, nothing is sent and it says so.
  - *Your router decides whether devices ask:* its advertisement must set the "other configuration" flag. Android does not use DHCPv6 for DNS. Metrics: `wrendns_dhcp6_held_back`, `wrendns_dhcp6_answers_total` and `wrendns_dhcp6_unanswered_total`; the alert is `DHCPv6AnswersHeldBack`. Every cluster member must run a build announcing `dhcp_v6_answers` before `dns`, `search` or `refresh_secs` is set (`CLU-010`).
- **Vendor options (T52.3).** `vendor` on a `[[dhcp.pool]]` gives options to devices of a named vendor class. `class` matches a device whose option 60 starts with it (case matters; the longest match wins). An entry holds `controller` (a UniFi controller's IPv4 address, sent as option 43, sub-option 1) or `sub_options` (option 43: up to 16 of a `code` and one of `ipv4`, `text`, `u8`, `u16` and `u32`, 255 bytes in all), `tftp_name` (option 66) and `tftp_servers` (option 150). Example: `vendor = [{ class = "ubnt", controller = "192.0.2.30" }, { class = "examplephone", tftp_name = "provision.example.com" }]`. There are no raw bytes and no other option numbers, and a device without a match gets the same reply as before. Boot clients use `boot`, not this list. Options that would not fit the device's message size are left out together and counted in `wrendns_dhcp_vendor_left_out_total`. A device may take all its settings from the server named here, so check every address. Admins only, never an agent; every cluster member must run a build announcing `dhcp_vendor` first (`CLU-010`). The class `ubnt` has not been checked on a real device yet.
- **Privacy levels.** Level 0 stores and displays host names; level 1 answers DNS but hashes lease host names everywhere shown (API, MCP tools, UI, inventory, and CMDB feed); level 2+ omits host names, excludes lease names from DNS, inventory, and the feed, and shows per-lease and conflict rows to admins only (counts per pool for everyone else).
- **AI agents and MCP (T51.9).** Agents with the non-default `dhcp:read` scope can call `list_dhcp_leases` and `get_dhcp_status` (both honour privacy levels: hashed names at level 1, counts only at level 2+). An admin-owned agent token with `config:write:dhcp` (never in default scopes or `config:write:*`) can call `plan_set_dhcp_reservation` to plan adding, updating, or removing a reservation via `apply_plan`. Pool writes (`PUT`/`DELETE /api/v1/dhcp/pools/{name}`), `Check now`, lease release, and all five guarded/typed actions (`dhcp-serve`, `dhcp-store-restored`, `dhcp-wait-end`, `dhcp-member-remove-statement`, `dhcp-record-new`) have no MCP tool and return `403 agent_not_allowed` to every agent token.

### What devices see during cluster failures (24 h leases, 15 min MCLT)

Only the active node answers DHCP. With default 24-hour leases and 15-minute MCLT (other lease times scale proportionally):

| Event | 3 voters (automatic) or Pair + witness | 3 voters (manual failover) |
|---|---|---|
| **Primary dies** | Existing devices keep renewing; new devices wait ~16 min (`W`) | Nothing answers until promoted (devices drop from 12 h); after promotion, renewals at once and new devices wait 15½ min |
| **Primary dies, then survivor restarts** | Renewals continue as 15-min leases; new devices wait up to 24 h 15 min (`Wl`) | Same, from the promotion |
| **Power cut, every node returns** | Renewals within seconds; new devices wait 15½ min (`W`) | Same |
| **Power cut, one node never returns** | Same as primary dies + survivor restarts | Lost primary: same once promoted. Lost replica: nothing answers until removed by statement, then renewals at once and new devices wait 24 h 15 min |
| **Replica dies** | Renewals continue as 15-min leases; new devices keep working | Renewals stop and devices drop from 12 h until the replica returns or is removed by statement |
| **Network partition, then heal** | Majority side serves as when primary dies; isolated side drops; brief 15½-min new-lease pause on heal | No answers until heal or promotion; brief 15½-min new-lease pause on heal |

### Documented exceptions and accepted costs (ADR-1132)
- **Manual pair refused:** two eligible nodes with no witness cannot serve DHCPv4.
- **Early end of `Wl` (ADR-1132 point 12):** an admin can end `Wl` early by typing in a guarded preview that the lease store was not restored from an old copy; if that phrase is false, one address can be given to two devices.
- **Removal of an unreachable member by statement (ADR-1132 point 14):** an admin can remove an unreachable serving node by typing that it is permanently off and will not serve again (then `Wl`); if that node is still serving, one address can be given to two devices.
- **Single-node restore without the typed action (ADR-1132 point 17):** on a single node, restoring from an old disk image or rebuilding from a configuration backup taken before a lease-time raise without running **Mark lease store restored** adds no extra wait and can give one address to two devices (see [Restoring a single-node DHCP server](#restoring-a-single-node-dhcp-server)).

Every `[dhcp]` setting is documented in `docs/config-schema.json`, and the web walkthrough lives in the [DHCPv4 server guide](../site/guide-dhcp.html).

## WrenDNS Cloud
WrenDNS Cloud is an optional outbound tunnel (`CLD-901`, `CLD-902`) connecting full members of a WrenDNS cluster to `tunnel.<suffix>:443` using mutual TLS 1.3 over HTTP/2. Resolver pods and witnesses never dial the cloud.

- **Linking and unlinking.** Start linking on the cluster primary from **Settings → WrenDNS Cloud** or `wrendns cloud link` (interactive RFC 8628 device code), or pass `--token-file <path>` for headless and Kubernetes installs (enrolment tokens are read only from a file, never from configuration, environment variables, or the UI). A standalone node must first initialize a cluster identity (`wrendns cluster init`). Before confirming in the portal, verify the grouped 8×8 SHA-256 cloud key fingerprint shown in the Cloud panel and on the portal confirmation page. Unlinking from the primary (`POST /api/v1/cloud/unlink` or `wrendns cloud unlink`) writes an unlink marker to the cluster's cloud binding so each member sends `Disconnect` and removes its local cloud key only after the broker confirms denial; retiring the slug binding itself happens in the portal.
- **The certificate of the DNS site.** Each full member of a linked cluster gets a publicly trusted certificate for `<slug>-dns.<suffix>` and every name below it, once WrenDNS Cloud offers it to your account. The node makes the private key, and the key never leaves it; only the request goes through the tunnel. The node renews the certificate by itself, with a third of its life left or earlier when the authority asks for it. `wrendns cloud status` shows the site and the certificate's last day; `GET /api/v1/cloud/status` (`hostedCertificate`) also shows the cloud's last answer and why a renewal failed. Health warns when a renewal is more than a day late (`hosted_certificate_overdue`) and is severe with 7 days left and after the end (`hosted_certificate_expiring`). The node serves the certificate it has until a better one has passed every check, and plain DNS never depends on it. After you unlink, the node serves the certificate until it ends and does not renew it, so move your phones to another DNS setting before then (see the next point). When the slug moves to another cluster, the certificate is deleted at once.
- **The names of the web UI.** Away from home, `https://<slug>.<suffix>` opens the web UI of your cluster through WrenDNS Cloud, and `https://<label>.<slug>.<suffix>` that of one node. The label is made from the node's ID (for example `n-yl4ylhz6`) and stays when you rename the node. It isn't the node's name, because every name in a certificate is public for good. **Settings → WrenDNS Cloud** and `wrendns cloud status` show both names. Each full member asks for a certificate for its two names once WrenDNS Cloud offers it; until then the status says `not offered yet` and the browser warns, as before. The key, the renewal, the unlink and the move of a slug follow the rules of the DNS site's certificate above, with health reasons of their own: `hosted_ui_certificate_overdue` and `hosted_ui_certificate_expiring`. `GET /api/v1/cloud/status` has it as `hostedUiCertificate`. The API's own HTTPS listener uses it for these names too, and sends HSTS for them only while it is valid.
- **The web UI by the same name at home.** At home, `https://<slug>.<suffix>` goes through WrenDNS Cloud unless a node of yours serves it. To have it served at home, turn on **Also open the web UI at home by its WrenDNS Cloud name** for a DoH listener on port 443 (**Settings → System → Listeners**), or set it in the file:

  ```toml
  [[listen]]
  proto = "doh"
  addr = "0.0.0.0:443"
  ui = true
  ```

  - **It has an effect once the node has the certificate for the names** (see the point above). From then on the node also answers the names itself with the home address: `<slug>.<suffix>` with `[cloud] home_addresses`, or the node's own address without that setting, and its own label always with its own address.
  - **Only for clients at home:** those in the networks of the node's own interfaces and of `[cloud] lan_networks`. In a Kubernetes pod (also with `hostNetwork`), or in a container that does not set `WRENDNS_HOST_NETWORK`, no interface network counts, IPv4 or IPv6, because a published port can hide every client behind it; name your home's networks in `lan_networks` there. A container on the host's network counts its interfaces like any other node when it sets `WRENDNS_HOST_NETWORK=1`, as the Compose bundle does; if that network is inside 172.16.0.0/12, set `home_addresses` too. A connection for the names from anywhere else is closed before a certificate is sent (`wrendns_doh_ui_refused_total`). Sign-in limits, admin networks and `[access] allowed_networks` hold as on the web UI's own port.
  - **What it needs:** HTTPS on the web UI's own listener (`[api] tls`), and an `[api] listen` that is not loopback. It is refused with `proxy_protocol` and with a device key (`require_client_id`), and stops when a device key is turned on later. An older version of WrenDNS refuses a configuration file with `ui`.
  - **DNS keeps its places:** the web UI has 64 connections of its own for each listener, 24 for each address.
  - **In a cluster with a home address,** turn it on for every member that can hold the address. A member that lacks it while another one has it says so in health (`hosted_ui_not_served`). A session belongs to the node that made it, so you sign in again when the address moves to another node, or when you go from home to away. Each node accepts only the passkeys that were made on it.
- **The record of your certificates.** Your nodes write down every key that they ask WrenDNS Cloud for a certificate with, and the certificate that came for it. `GET /api/v1/cloud/certificates` shows the record of the whole cluster (hashes and dates, never a key). It needs no account and contacts nobody. To check it by hand, search a Certificate Transparency service for `<slug>-dns.<suffix>` and compare the SHA-256 of each certificate's public key with `keySha256`: a certificate with a key that isn't in the record wasn't asked for by your nodes. If you use the cloud resolver, its own certificates also show up there. A member with an older version can't answer, and the list names it. **A node that you removed** stays in the list with `removed`: its certificate is good until `notAfter`, so if the node was lost or stolen, whoever has it can pose as your DNS site until that day. WrenDNS Cloud asks the certificate authority to revoke the certificate once it offers that, but many devices, phones above all, never check for it. If the node was stolen, also give your devices new keys.
- **The certificate watch.** It tells you when a certificate exists for your cloud names that your nodes didn't ask for. It is off until you give it an API key of your own: make a free account with SSLMate (Cert Spotter), and enter its API key under **Settings → WrenDNS Cloud → Certificate watch**, or store it as the secret `cloud.ct_search_key`. From then on the cluster's primary asks SSLMate once an hour for `<slug>.<suffix>` and `<slug>-dns.<suffix>`. SSLMate then sees these names and your home's address. Clear the key to stop it. DNS never depends on it.
    - **The account is yours.** You accept [SSLMate's terms](https://sslmate.com/policies/tos) when you make it. SSLMate may name its customers and their domain names in its advertising, unless you opt out by email to sslmate@sslmate.com. It can change or end the service at any time. The watch keeps to the free plan's limit of 10 such questions an hour; use the key for one home only, because homes with the same key share that limit.
    - **Alarm:** a certificate for the web UI's name that no node of yours asked for, or one that is good for other homes' names too. Remote sign-in is blocked on every member until an admin acknowledges that certificate while signed in at home. Find out who asked for it before you do: ask WrenDNS Cloud's support.
    - **Severe:** a certificate for the DNS site that nobody here asked for. Whoever has its key can pose as your DNS site until it ends. It doesn't block remote sign-in. **If you linked this home before WrenDNS kept its own record** (see the point above), certificates that your nodes got before that update show up here once, because nobody wrote their keys down. The panel says so beside a certificate that began before the record. Acknowledge those that you can explain.
    - **Warning:** a certificate from before you linked this home, for example of a node that you built anew, or the cloud resolver's own if you use it.
    - `GET /api/v1/cloud/ct-watch` shows the same list. An acknowledgement covers only the certificates that it names, and never works through the cloud or with an agent's token.
    - A certificate can take up to a day to show up in the public logs, so this notices a wrong certificate and doesn't prevent it.
- **Before you unlink: move your devices.** The unlink question under **Settings → WrenDNS Cloud** lists the devices that used the DNS site's names in the last 30 days, with when each last connected at home and away; `GET /api/v1/cloud/hosted-devices` gives the same list, also after an unlink. From the unlink on the names don't work away from home, and at home they stop on the day that the question names. Bookmarks to the web UI's hosted name stop working away from home too, and a passkey that was made under that name works under no other one. Set each device to something else before then:
    - **Android:** Settings → Network → Private DNS → **Automatic**, or the name of a certificate of your own that a `dot` listener has.
    - **iPhone, iPad and Mac:** remove the DNS profile, or install one with your own name.
    - **Chrome, Edge and Firefox:** set "secure DNS" back to the system's setting, or to your own `https://…/dns-query` address.
    - **Every device at home** also finds WrenDNS without a setting of its own when your router's DHCP names it as the DNS server.

  The list counts connections, so a device that kept one open since before the list began can be missing, and so can those of a cluster member that did not answer (the list names it). At privacy level 1 and above WrenDNS keeps no list of devices: check each phone by hand.
- **The DNS site at home.** Once a node has that certificate and a `dot` or `doh` listener, it answers the site's names itself, so a phone uses one setting (`<label>.<slug>-dns.<suffix>`) at home and away: at home it reaches the node directly, and DNS goes on when the internet is down. Block lists don't change these answers, and a query that comes through WrenDNS Cloud never gets them.
  - **Which address:** a client on one of the node's own networks gets the node's address there, when a DoT listener on port 853 or a DoH listener on port 443 answers at that address. Run both listeners if you use both kinds of phone.
  - **Set `[cloud] home_addresses` yourself** when that is not the right one: with a shared address (VIP), when WrenDNS runs in a container with its own network or in Kubernetes, or when your devices are on other networks (VLANs) than the node. Give one IPv4 and one IPv6 address at most, for example `home_addresses = ["192.0.2.10"]`; the whole cluster uses it. You can also set it with `PUT /api/v1/cloud/settings` (`homeAddresses`). Every member must run a version that knows the setting.
  - **A device at home that uses another DNS server** gets the public address. It still reaches your node, with the same rules, but through WrenDNS Cloud: it needs the internet for that, and has no DNS while the internet is down. Point your router's DHCP at WrenDNS to avoid that.
- **The cluster key.** The Cloud panel and `wrendns cloud status` also show the fingerprint of the cluster key, the key that signs your cluster's manifests. WrenDNS Cloud keeps its public half, so that it can tell later that something really comes from your cluster. The private half never leaves the cluster. A new link sends it, and you compare it on the portal's page with the other fingerprints. A cluster that was linked before this version shows **confirm in the portal** until a tenant admin confirms it there once. After `wrendns cluster rotate-ca` the cloud follows by itself; the rotation never waits for it. Nothing else depends on this key yet, and DNS at home never does.
- **LAN-only guarded defaults and relay refusal.** Every WrenDNS Cloud write action (`link`, `unlink`, `key/new`, `move-slug`, `retry`, and `settings`) is admin-only, audited, never available to agent tokens (`403 agent_not_allowed`), and refused over the cloud relay (`403 remote_not_allowed`) by default. Read-only status (`GET /api/v1/cloud/status` and `/cloud/hosted-devices`, and MCP `cloud_status` with `cloud:read`) never returns private keys, tokens, or raw DER. Relayed streams carrying private, loopback, link-local, shared, special-purpose, or local LAN addresses (this node's interface prefixes plus replicated `[cloud] lan_networks`, IPv4 `/8–/32`, IPv6 `/32–/128`) are refused at the node. Node-local relay opt-ins (`allow_remote_admin` and `allow_remote_guarded`) default to `false` and should remain off unless remote administration is explicitly required.
- **Certificate renewal and key recovery.** Cloud client certificates renew automatically at two-thirds of their lifetime with the same Ed25519 key; an offline node within the 180-day grace renews on a renew-only tunnel. If a node's key is removed or refused (`cloud_node_removed`, `key_in_use`, or `key_denied`), use **Make a new cloud key** (`POST /api/v1/cloud/key/new` or `wrendns cloud key new`) for manual recovery (never automatic): a primary or sole member links again by device code, while a replica requests a new first certificate through the primary and waits for confirmation in the portal. Use **Retry now** (`POST /api/v1/cloud/retry`) to clear refusal waits or wake a stopped tunnel immediately.
- **Platform keys and companion entitlements (`CLD-912`, `API-906`).** Off the DNS query hot path, the node fetches the offline-root-signed key manifest (`key-manifest.json`) and hourly freshness statement (`timestamp.json`) from `https://wrendns.com/platform/v1/` over HTTPS through `NodeResolver` (`UPS-009`), verifies signatures and revocations (`compromised_after`), and persists verified state in `state.db`. `GET /api/v1/cloud/status` and **Settings → WrenDNS Cloud** report the manifest version, active/revoked key counts, timestamp freshness, and verified companion entitlements. Expired platform keys (`platform_keys_expired`) or stale freshness (`platform_stale`) raise degraded health reasons only when platform state is loaded or the cluster is linked—never on an unlinked offline node on first boot—and never interrupt local DNS.
- **Hosted sign-in, subject approvals, and node-held factors (`API-004`, `API-016`, `CLD-902`).** When linked, the node manages the `wrendns-cloud` OIDC provider with allowlisted redirect URIs for `<slug>.<suffix>` and `<node>.<slug>.<suffix>`, uses `__Host-` session/OIDC/factor cookies over HTTPS, and ignores all cloud group claims. Unmapped portal subjects (`sub`) receive no access (`403 pending_approval`) and appear in the **Pending approvals** queue under **Settings → WrenDNS Cloud** with their cloud-reported email explicitly labelled `unverified, from the cloud`. A LAN administrator approves or rejects pending subjects, adjusts roles in the **Approved subjects** table, and caps effective hosted permissions with **Maximum hosted role** (`max_role`, default `operator`). Every relayed sign-in requires a node-held second factor—TOTP or a WebAuthn passkey scoped to `<slug>.<suffix>`—enrolled on the LAN (`POST /api/v1/auth/hosted/verify`), and sessions created on the LAN are refused over the relay (`403 session_not_relayed`). Admin routes over hosted cloud names remain off by default (`allow_remote_admin = false`) unless allowed on a verified custom domain, direct writes to synced configuration kinds over hosted names require signing (`403 signing_required`), and an active Certificate Transparency alert blocks relayed sign-in (`403 ct_alert_active`) until inspected and acknowledged on the LAN (`POST /api/v1/cloud/hosted/ct-alert/ack`). Every hosted sign-in write requires an interactive session created directly on the LAN (never relayed, never through a public or `proxy_protocol` listener) and is refused to agent tokens with zero MCP tools.
- **Policy sync (`[cloud.sync]`, off by default).** With it, WrenDNS Cloud holds a signed copy of your filtering policy, so that your devices away from home are filtered in the same way while your home cannot be reached. An admin turns it on under **Settings → WrenDNS Cloud → Policy sync**, on the LAN.
  - **What leaves the house:** groups, quick rules, schedules and rewrites to public addresses; the whole text of the filter lists in use, once WrenDNS Cloud takes filter lists for your account (today it takes them from no account, see below); and for each device with a key an ID, its groups, its DoT labels and the SHA-256 of each DoH key. **What stays:** the names and addresses of your devices, local records, zones, routes, upstreams, users, passwords, notes, and where a list comes from. The page shows the exact copy before you agree, and the node refuses the change when the policy is another one by then.
  - **A list that is not public** (typed in, read from a file, or from an address with a token) stays home until you allow it by name, because its text goes word for word. An address under one of your own names (a record, zone, route, location or the device domain) counts as not public. The permission is for the list's source: when somebody gives the list another address or file, or changes its typed rules, it stays home again until an admin allows it once more.
  - **What the cloud does with it:** it keeps no log of the names that your devices ask for. What it reports to your node waits encrypted in memory for 24 hours at most. It counts for each device key and day how many queries it answered, blocked and refused, for 30 days; at privacy level 2 and above it counts nothing and deletes the old counts. After you turn the sync off it deletes the copy; encrypted backups can hold it for up to 35 more days.
  - **What is left out does not apply away from home,** so a device can be blocked less there than at home. The page counts it, with the groups.
  - **Where the copy is:** the page shows when the newest copy was made, what the cloud said about it, which nodes it waits for, and which copy your devices away from home are filtered by. A new copy is used only when every node of the cluster has the same version. When the cloud refuses one, the page says why, with the limit and your value where a limit is the reason, and the earlier copy stays in use.
  - **When the cloud does not offer the policy sync yet,** the page says so, the sync cannot be turned on, and a sync that a file turns on sends nothing.
  - **Filter lists are not sent yet.** WrenDNS Cloud will take the text of a list only from accounts that it has cleared for that, and today it takes it from no account. The page says **WrenDNS Cloud does not take filter lists for your account yet**. No list is sent, and a copy that holds a list is not sent at all. A list that the copy leaves out (it stays home, or this node has no text of it yet) does not hold the copy back.
  - **How a list's text goes,** once the cloud takes it from your account: the cloud asks your primary for a text that it does not hold, by the hash in the copy. It cannot ask for anything else. The node sends the stored, compressed file and checks first that it holds that text. One list goes at a time, the same one at most every 10 minutes, and at most 512 MiB in 24 hours. When you switch the sync off or unlink, a list that is on its way stops. It also stops when you take back a list's permission, switch the list off, remove it, or give it another address or file. A list's text counts only when its address, file or typed rules gave that very text: after you change the source, the list is left out until the new source was read. A list of more than 64 MiB stays home. WrenDNS Cloud can have lower limits of its own for lists; it then refuses the whole copy, and the page shows the limit and your value. A few lists of the catalog may not be passed on, by their terms or because we promised their author. They stay home, also when you allow them. So does a list of your own with the address of such a list, in another spelling too, or with an address in the repository that it is made from (also through jsDelivr). A copy at another address is not recognised. For a list that is not in the catalog WrenDNS cannot know the terms: let it go only if you may pass its text on. After a failover the new primary may not have a text yet. The cloud then goes on with the copy before until the list is fetched.
  - **After an upgrade to this version** a list that the version before fetched is left out of the copies until it was read once more. Devices away from home can be blocked less than at home until then, and the page counts what is left out. To shorten this, update the lists now (**Update now** on the Lists page, or `wrendns ctl lists refresh`). A new copy is made with the next version of the configuration. A list whose text changed makes one by itself. When no text changed, the next change of your rules, lists or groups that you save makes one.
  - **After a restore from a backup** the cloud can hold a later copy, or later device keys, than the cluster. For a later copy the node raises `cloud_view_stale`. It sends nothing by itself. An admin looks at the preview and uses **Start again from this cluster's policy** (`POST /api/v1/cloud/sync/send`, on the LAN, with a recent sign-in). `cloud_view_unsupported` means that the cloud does not know a part of the policy yet. Both are degraded reasons; DNS at home is not affected.
  - **In a file:** `[cloud.sync] enabled = true` and `lists = [{ name = "my list", source = "<fingerprint>" }]`. The answer of `POST /api/v1/cloud/sync/preview` with `{"lists": ["my list"]}` has the fingerprint, under `staysHome.listSources`. A key that a file sets is locked on the page. Every member must run a version that knows the section.
  - **With the sync off** none of this is sent. A linked cluster then sends only its public signing key, and the ID and DoT label of each device key.
  - Agents can read the status (MCP `cloud_sync_status`, `cloud:read`), not the copy, and cannot change anything.
- **DNS independence (`CLU-004`).** Nothing on the DNS query hot path reads cloud state or waits on the tunnel. Cloud outages, expired cloud certificates, untrusted tunnel CA mismatches, or unlinking only raise degraded health reasons and never interrupt local DNS answering.

## Companion pages (`[[companion]]`)
WrenDNS can register companion web tools (such as CMDB or WrenHub) in cluster-wide shared configuration (`[[companion]]`, API-906, ADR-1121). With zero enabled companions, the background `wrendns-companion` thread does not start, the shell's CSP is byte-equal to the default policy, and `/metrics` emits no companion series.

- **Managed local DNS and collision rules.** Setting `record = "managed"` with `address = [...]` creates an automatic local A/AAAA + PTR record for the companion's `upstream` hostname and reserves that name against device names (`device_dns`). The **Names on your network** page marks it **Managed by companion \<label\>** with no Edit or Remove controls, and `PUT`/`DELETE /api/v1/records/{name}` refuse it with `409 managed_by_companion`. During discovery (`POST /api/v1/companions/discover`), an existing ordinary API A/AAAA record with matching addresses is marked `adoptable` so the guarded registration can adopt it atomically (`options.adoptRecords`). A name held by a configured record, a zone's record, a hosts-file name, another companion or this node's public host is refused, and the refusal names the holder; a device name that composes the same label loses to the companion. Removing a companion deletes its managed record by default; pass `?keepRecord=true` (or tick **Keep the name as an ordinary local DNS record**) to preserve it as an ordinary record.
- **Guarded registration and same-site hardening.** Adding a companion or widening `upstream`, `address`, `record`, `tls_pin`, `min_role`, `claims`, `scopes`, `allow_relay`, or re-enabling a companion goes through the cluster-wide guarded row `/api/v1/guarded/companions` (interactive admin session, confirmation phrase, recent sign-in; refused to agent tokens and over the remote tunnel). A companion's `address` may not be any address of a cluster member (cookies ignore ports; an IPv4-mapped IPv6 form counts), nor may its name resolve to one. The preview refuses the first; for every new or moved entry the write checks the node's own data (records, zone records, hosts files, managed names) and then looks the name up through the node's resolver, which also sees the node's own listener address, all under one 5 s budget before the write lock is taken. A name that does not resolve is accepted. These checks, and the hosts-file clash, are point-in-time and per node (another member's hosts files are not read); the probe checks the address again on every connect. Only a new or moved entry is held to them, so an old line never blocks an unrelated write. Non-weakening edits (`label`, `section`, `icon`, `pages`, `cert_warn_days`, `header_timeout_s`, `enabled: false`) use `PATCH /api/v1/companions/{id}`; on **Settings → Companions**, **Edit** saves those at once and sends every other field through the confirmation step, with a red mark on each field that widens. Over HTTPS, node sessions use `__Host-wrendns_session` with `SameSite=Strict`; duplicate session cookies, cross-site API/MCP requests (`Sec-Fetch-Site`), and mismatched `Origin` headers are refused (`400 duplicate_session_cookie`, `403 cross_site_refused`, `403 origin_refused`), UI documents carry `Cross-Origin-Opener-Policy: same-origin`, and `/api/v1` + `/mcp` carry `Cross-Origin-Resource-Policy: same-origin`.
- **Health probing off the DNS path.** While at least one companion is enabled, the lowered-priority `wrendns-companion` thread (nice 10) probes `/.well-known/wrendns-companion/v1/health` every 30 s with a 2 s timeout, 1 KiB body cap, TLS pin verification, certificate expiry warning, and clock-skew check, exporting `wrendns_companion_up{companion="<id>"}`. A failing companion never degrades node readiness or DNS answering (`CLU-004`).
- **Pairing from any node** (issue #558, ADR-1234). `POST /api/v1/companions/{id}/token` (**Pairing bundle** on the companion's row) works on every node: a replica passes it to the primary over the cluster channel, and gives the bundle back only when the primary has stored the token. 503 means that nothing was changed, 504 `outcome_unknown` that a token may have been made (make another bundle), and 409 names the primary while a member runs an older version. It needs no password from a replica: a companion token never has more than the operator role, on the routes and scopes of its registration. `GET /api/v1/companions/origins` lists the members that don't hold a companion's current token (`tokenMissing`), and the row shows them. A replica asks the primary about a companion token that it doesn't know, at most 30 times a minute, before it answers `token_invalid`.
- **An app that is only a link** (issue #555, ADR-1236). `link = true` on a `[[companion]]` entry, or **Only a link** in the form, gives an app a menu entry that opens its own address in a new tab, with no token, scopes, sign-in or frame. Its state comes from `HEAD /` at its address. See [An app that is only a link](companions.md#6a-an-app-that-is-only-a-link).
- **Licensed companions.** Entries that declare a `product` ID (such as WrenHub) require a linked WrenDNS Cloud cluster and a cloud-signed entitlement (`T36.18` / `T31.21`) before they can be enabled.
- **What the node keeps of a licence.** A statement from the cloud is kept in the node's own `state.db`, never in the configuration or in a cluster message. Unlinking, or linking to another tenant, deletes it. A statement whose licence ended more than 90 days ago is deleted too; the node keeps its stream, its sequence and its key ID. A companion whose statement gives no licence (other clusters, or an ended one) still gets it from `GET /api/v1/companions/self/entitlement`, with that state, and no ticket. Each change of a licence state or end date is in the audit log as `companion.entitlement_changed` (product, sequence, `not_after`, both states), and clearing one product's licence as `companion.entitlement_cleared`. Nothing here touches DNS. The node does not ask the cloud for licences yet.
- **Licence metrics.** `wrendns_companion_entitlement_days_left{companion}` for each licensed companion with a number of days (0 when it ended). While linked: `wrendns_cloud_entitlement_refused_total{reason}` (refused objects of the cloud's sets; each object is logged once, without its contents) and `wrendns_cloud_entitlement_last_set_timestamp_seconds`.
- **Full guide and developer contract.** See [Companion pages](companions.md) for setup, HTTPS prerequisites, new-tab fallback, and troubleshooting, and [WrenDNS Companion Contract v1](companions/contract-v1.md) (with the standalone conformance suite in `tools/companion-conformance/`) for building companion apps.
