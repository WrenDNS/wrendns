// Starts a real WrenDNS for the Playwright suite (REQ: API-005, T3.9 AC): a fresh data
// directory, DNS, the API and UI and every other e2e port from ports.ts (one base, E2E_HTTP_PORT),
// an inline blocklist, and a local record, so tests don't depend on the internet.
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
// REQ: T24.19: every port comes from ports.ts (one base, E2E_HTTP_PORT, and offsets).
import { E2E_ROOT, HTTP_PORT, PORTS } from './ports.ts';

const here = dirname(fileURLToPath(import.meta.url));
const root = E2E_ROOT;
rmSync(root, { recursive: true, force: true });
mkdirSync(resolve(root, 'data'), { recursive: true });

const cfg = resolve(root, 'wrendns.toml');
writeFileSync(
  cfg,
  `[node]
data_dir = "${resolve(root, 'data')}"
name = "home-dns"

[[listen]]
proto = "udp"
addr = "127.0.0.1:${PORTS.dns}"

# Nothing listens here: tests use only blocked and local names.
[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"

[[upstream_group]]
name = "default"
members = ["nowhere"]

# T6.13 — a stub (below) that answers every name with 192.0.2.7, so there's something to cache.
[[upstream]]
name = "router"
url = "udp://127.0.0.1:${PORTS.upstream}"

[[upstream_group]]
name = "router"
members = ["router"]

[[route]]
match_suffix = ["cache.e2e.test"]
upstream_group = "router"
dnssec_nta = true

# ADR-050 — every e2e query comes from 127.0.0.1: a network group puts them in "lab".
[[group]]
name = "lab"
networks = ["127.0.0.0/8"]
color = "#22c55e"

# T8.6 — a group no test device is in, carrying the answer settings the Groups page shows.
[[group]]
name = "ipv6only"
networks = ["10.99.0.0/16"]
dns64 = true
rebinding_protection = true
block_answer_ips = ["203.0.113.0/24"]
[[group.rewrite]]
domain = "tv.e2e.test"
answer = "192.168.1.30"

# T8.6 — a zone for the Names page (only ipv6only sees it, so DNS tests aren't affected).
[[zone]]
name = "zone.e2e.test"
groups = ["ipv6only"]
[[zone.record]]
name = "www.zone.e2e.test"
type = "A"
value = "192.168.1.40"

[[list]]
name = "e2e-block"
rules = ["||ads.e2e.test^"]

# T11.5 — a list in shadow mode (the stub upstream answers names under cache.e2e.test).
[[list]]
name = "e2e-shadow"
rules = ["||shadow.cache.e2e.test^"]
mode = "shadow"

[[record]]
name = "nas.e2e.test"
type = "A"
value = "192.168.1.10"

[telemetry.metrics]
listen = "127.0.0.1:${PORTS.metrics}"

# T8.6 — mDNS naming on a test port (the test sends an announcement there).
[clients]
mdns = true
mdns_port = ${PORTS.mdns}

[telemetry.qlog]
flush_interval_secs = 1

[api]
listen = "127.0.0.1:${HTTP_PORT}"

# REQ: AGT-007 — agents' plans wait for an operator (the Agent changes test).
[agents]
require_approval = true

# T9.6 — rules made in the Alerts test are checked every 5 s.
[alerts]
interval_secs = 5

# T23.6 — a destination whose token file the configuration sets: the UI shows it read-only.
[[alerts.destination]]
name = "file-ntfy"
type = "ntfy"
url = "http://127.0.0.1:${PORTS.ntfy}/file"
token_file = "/run/secrets/e2e-ntfy-token"

# T11.3 — the listener probe's first round runs a few seconds after start. The interval is left to
# the default so the UI can change it (obs_020 change probe interval, T27.5).
[probe]
enabled = true

# REQ: FLT-017 — Kubernetes workloads, from the fixture below (no API server).
[kubernetes]
enabled = true

# REQ: DSC-906 (T31.2) — the CMDB's settings: one field set here shows "set by file" and is locked in the
# UI; the test turns the CMDB itself on and off through the settings panel.
[cmdb]
history_days = 120
`,
);

// REQ: FLT-017 — the test hook's pods: their addresses are loopback ones, so a test can query
// as a pod. jellyfin has no group of its own (its network's: lab), postgres's pod label and
// kube-system's namespace label give theirs.
const pod = (ns, name, owner, ip, labels = {}) => ({
  metadata: { name, namespace: ns, labels, ownerReferences: owner ? [{ ...owner, controller: true }] : [] },
  spec: {},
  status: { phase: 'Running', podIPs: [{ ip }] },
});
const fixture = resolve(root, 'k8s.json');
writeFileSync(
  fixture,
  JSON.stringify({
    pods: {
      items: [
        pod('media', 'jellyfin-6c9f7b-abcde', { kind: 'ReplicaSet', name: 'jellyfin-6c9f7b' }, '127.0.0.81', {
          'pod-template-hash': '6c9f7b',
          'app.kubernetes.io/name': 'jellyfin',
        }),
        pod('media', 'jellyfin-6c9f7b-fghij', { kind: 'ReplicaSet', name: 'jellyfin-6c9f7b' }, '127.0.0.82', {
          'pod-template-hash': '6c9f7b',
          'app.kubernetes.io/name': 'jellyfin',
        }),
        pod('db', 'postgres-0', { kind: 'StatefulSet', name: 'postgres' }, '127.0.0.83', { 'wrendns.com/group': 'lab' }),
        pod('kube-system', 'cilium-x7k2p', { kind: 'DaemonSet', name: 'cilium' }, '127.0.0.84'),
      ],
    },
    namespaces: {
      items: [
        { metadata: { name: 'media' } },
        { metadata: { name: 'db' } },
        { metadata: { name: 'kube-system', labels: { 'wrendns.com/group': 'lab' } } },
      ],
    },
  }),
);

// OIDC end-to-end (T3.6): OIDC_E2E=keycloak,authentik adds those providers (see ../oidc/),
// reachable at E2E_IDP_HOST (default 127.0.0.1).
const oidc = (process.env.OIDC_E2E ?? '').split(',').filter(Boolean);
if (oidc.length) {
  const host = process.env.E2E_IDP_HOST ?? '127.0.0.1';
  const issuers = {
    keycloak: [`http://${host}:8080/realms/wrendns`, 'Keycloak'],
    authentik: [`http://${host}:9000/application/o/wrendns/`, 'Authentik'],
  };
  let extra = `\n[auth.oidc]\npublic_url = "http://127.0.0.1:${HTTP_PORT}"\n`;
  for (const id of oidc) {
    const [issuer, name] = issuers[id];
    extra += `
[[auth.oidc.provider]]
id = "${id}"
name = "${name}"
issuer = "${issuer}"
client_id = "wrendns"
client_secret = "wrendns-secret"
scopes = ["openid", "profile", "email"]
[[auth.oidc.provider.role]]
group = "dns-admins"
role = "admin"
[[auth.oidc.provider.role]]
group = "family"
role = "viewer"
`;
  }
  writeFileSync(cfg, readFileSync(cfg, 'utf8') + extra);
}

// The stub upstream: NOERROR, one A record (TTL 300) for whatever was asked.
const stub = createSocket('udp4');
stub.on('message', (q, from) => {
  if (q.length < 17) return;
  let end = 12;
  while (end < q.length && q[end] !== 0) end += q[end] + 1;
  end += 5; // the root label, QTYPE, QCLASS
  if (end > q.length) return;
  const head = Buffer.from([q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
  const answer = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
  stub.send(Buffer.concat([head, q.subarray(12, end), answer]), from.port, from.address);
});
stub.bind(PORTS.upstream, '127.0.0.1');

const bin = process.env.WRENDNS_BIN ?? resolve(here, '../../../target/debug/wrendns');
const child = spawn(bin, ['run', '-c', cfg], {
  stdio: 'inherit',
  env: {
    ...process.env,
    WRENDNS_KUBERNETES_FIXTURE: fixture,
    // REQ: DNS-909 - an e2e build asks this address for the root zone, never a real root server.
    WRENDNS_E2E_ROOT_SERVER: `127.0.0.1:${PORTS.rootServer}`,
    // REQ: API-902 (T27.13, ADR-956 §3, §4a) - the guarded framework's end-to-end hooks, which exist only
    // in a server built with the cargo feature `e2e` (`cargo build -p wrendns --features e2e`): a
    // declared supervisor (so "Restart now" is offered), the simulated restart (the test never kills its
    // own server), and a short confirmation window (a rollback can be watched).
    WRENDNS_SUPERVISOR: 'systemd',
    // REQ: OBS-902 (T26.4, ADR-959 section 8) - the GeoIP tests' allowances, honoured only by a debug build
    // (a release build ignores both): a small fake database is accepted, and the fake source's
    // certificate is trusted besides the built-in roots.
    WRENDNS_GEOIP_TEST: '1',
    WRENDNS_GEOIP_TEST_CA: resolve(here, 'fixtures/geoip-source-cert.pem'),
    // REQ: OBS-902 (T26.10) - the city and network owner files come from the same fake source.
    WRENDNS_GEOIP_TEST_EDITION_BASE: `https://127.0.0.1:${PORTS.geoipSource}/`,
    // REQ: OBS-902 (T26.11) - MaxMind permalink API served by the same fake HTTPS source.
    WRENDNS_GEOIP_TEST_MAXMIND_BASE: `https://127.0.0.1:${PORTS.geoipSource}/maxmind/`,
    TT_E2E_RESTART_HOOK: '1',
    TT_E2E_CONFIRM_WINDOW_SECS: '15',
    // REQ: FLT-901 (T24.29) - a build with the `e2e` feature downloads the category lists from this fake instead of
    // the internet (the categories spec serves it on this port).
    WRENDNS_E2E_CATALOG_BASE: `http://127.0.0.1:${PORTS.catalog}/`,
  },
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => child.kill('SIGTERM'));
child.on('exit', (code) => process.exit(code ?? 0));
