# WrenDNS with Docker Compose (Raspberry Pi / any Linux)

```sh
docker compose up -d
docker compose exec wrendns wrendns auth setup-token   # then open https://<host>:8053/ (accept the self-signed cert)
```

- `compose.yaml`: host networking (real client IPs and MAC addresses), read-only root
  filesystem, only `NET_BIND_SERVICE`, a healthcheck, and `./data` for lists, the query log,
  users, `api-tls/`, and `secrets.key`.
- `wrendns.toml`: a starter config (DNS over TLS to Cloudflare and Quad9, one balanced
  blocklist, a 7-day query log, and `[api] tls = { self_signed = true }` so the UI and stored
  secrets use HTTPS on the LAN). Edit it and reload with `docker compose kill -s HUP`.
- `WRENDNS_TAG=0.1.0 docker compose up -d` pins a release (default: `latest`, the newest stable release; `edge` follows main).
- `e2e.sh IMAGE [CMDB_IMAGE]` is the CI test of this bundle (with a second image, also of the `cmdb` profile's first run).
- The optional CMDB companion is the `cmdb` profile: `mkdir -p cmdb cmdb-secrets && sudo chown 65532:65532 cmdb`, then
  `docker compose --profile cmdb up -d`. It starts unpaired and without its node token and says so; the pairing and
  token steps are in the comment above the service and in [docs/running.md](../../docs/running.md#running-the-cmdb-companion).

Port 53 busy, running unprivileged, SD-card tips: see "Raspberry Pi and Linux" in
[docs/running.md](../../docs/running.md#raspberry-pi-and-linux).

## Stored secrets

On first start, WrenDNS generates `./data/secrets.key` (mode `0600`) to encrypt credentials entered in the UI (**Settings → Integrations & secrets**). Back up that file alongside `./data`: without it, stored secrets cannot be decrypted. To keep the key outside `./data`, mount it read-only and set `WRENDNS_NODE_SECRETS_KEY_FILE` (commented out in `compose.yaml`). See [docs/secrets.md](../../docs/secrets.md).

## Networks and VLANs

The bundle sets `WRENDNS_HOST_NETWORK=1` because it runs on the host network: the Networks page then lists the Pi's own networks (its LAN and any tagged VLAN interface) as "this node". Docker marks every container with `/.dockerenv`, and without the variable WrenDNS would treat the container as bridged and list none. Keep the variable if you copy the `network_mode: host` setup into your own file.
