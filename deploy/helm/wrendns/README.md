# WrenDNS Helm Chart

Installs **WrenDNS** on Kubernetes (`1.26+`, `amd64` and `arm64`). Full documentation is in [docs/running.md](../../../docs/running.md#kubernetes-helm) and [docs/secrets.md](../../../docs/secrets.md); every configurable key is documented in [`values.yaml`](values.yaml) and validated by [`values.schema.json`](values.schema.json).

## Quick install

Single pod (`mode: allInOne`, default):

```sh
helm install wrendns oci://ghcr.io/nbacheller/charts/wrendns --version <version> \
  -n wrendns --create-namespace
```

Controller + horizontally scaled resolver pods (`mode: scaled`):

```sh
helm install wrendns oci://ghcr.io/nbacheller/charts/wrendns --version <version> \
  -n wrendns --create-namespace \
  --set mode=scaled --set resolvers.replicas=3
```

Keep `service.dns.externalTrafficPolicy: Local` (the default) or `hostNetwork: true` so WrenDNS sees real client IP addresses.

## Stored secrets key (`secretsKey`)

Credentials entered through the web UI (**Settings → Integrations & secrets**, **Devices → Routers**, **Settings → Sign-in**) are stored encrypted in `state.db` on the **controller** (or `allInOne` pod) using a 32-byte per-node key formatted as `ttsk1:<43 base64url chars>`.

| Mode | Configuration | Behavior |
|---|---|---|
| **Volume key (default)** | `secretsKey.existingSecret: ""` and `secretsKey.generate: false` | On first start the controller creates `/var/lib/wrendns/secrets.key` (mode `0600`) on its PVC. Back up that file; losing the PVC loses the key. |
| **Existing Secret (recommended)** | `secretsKey.existingSecret: <name>` (optional `secretsKey.key`, default `secrets.key`) | Mounts the Secret read-only at `/etc/wrendns-secrets-key/<key>` and sets `WRENDNS_NODE_SECRETS_KEY_FILE` so the key lives separately from `state.db`. |
| **Chart-generated Secret** | `secretsKey.generate: true` | Creates a Secret with Helm `lookup` and `helm.sh/resource-policy: keep`. **Unsafe under `helm template` and Argo CD**, where `lookup` returns empty and every render generates a new key that locks the store. |

Generate a key and create the Secret:

```sh
KEY="ttsk1:$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\n=' | tr '+/' '-_')"
kubectl -n wrendns create secret generic wrendns-secrets-key \
  --from-literal=secrets.key="$KEY"
```

Then install or upgrade with `--set secretsKey.existingSecret=wrendns-secrets-key`.

### Security and lifecycle notes

- **Controller only.** The key is mounted only on the controller (`allInOne` or `mode: scaled` StatefulSet). Resolver pods never hold stored secrets and never receive `WRENDNS_NODE_SECRETS_KEY_FILE` or the Secret mount.
- **Persistence off (`persistence.enabled: false`).** The chart sets `WRENDNS_DATA_EPHEMERAL=1` on the controller; stored secrets are lost on every restart and health reports `secrets_ephemeral`. Enable persistence for stored secrets, or mount credentials as files via `secretMounts`.
- **Key rotation.** Place the new key in the Secret mounted at `secretsKey.existingSecret` and supply the old key as `WRENDNS_SECRETS_PREVIOUS_KEY` (via `extraEnv` using `valueFrom.secretKeyRef`) or `[node] secrets_previous_key_file`, then restart the controller. Once logs confirm re-encryption completed, remove the previous key. See [docs/secrets.md#rotation](../../../docs/secrets.md#rotation).
- **Template verification.** `bash deploy/helm/secrets-key-test.sh` checks that the key is mounted read-only on the controller only, never on resolver pods, with persistence both on and off.
