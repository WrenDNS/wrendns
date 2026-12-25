# 12 — Clustering, HA, and the Single Management Plane

## 1. Requirements recap
CLU-001..011. Design driver: **the owner's topology is two nodes in two failure domains (a Raspberry Pi on bare metal + a Kubernetes deployment).** Two-voter consensus cannot survive losing either voter, so pure Raft is the wrong default. The design must:
1. keep **DNS answering** on every node regardless of cluster state,
2. give **one management plane** reachable from either site,
3. make **config writes** safe (no split-brain) and simple to recover,
4. scale up to Raft-style automatic failover when ≥ 3 voters (or a witness) exist.

## 2. Topology concepts
| Concept | Meaning |
|---|---|
| **Cluster** | Nodes sharing a cluster ID, a CA, and a config history |
| **Node** | One `wrendns` process with a persistent identity (key pair). Kubernetes pods are nodes too |
| **Site** | A display/grouping label (e.g. `home-pi`, `k8s`) used for aggregation and placement (where alerts route, which nodes are "the same place") |
| **Eligible node** | Role `all` or `controller` with persistent storage; can become primary |
| **Primary** | The one eligible node that accepts config writes, compiles snapshots, issues certs, and evaluates alerts |
| **Replica** | Every other node: it applies snapshots, serves DNS, and serves the UI/API (read locally, writes proxied to the primary) |
| **Witness** (optional) | A tiny `wrendns witness` process (or any eligible node) that only votes in promotions; ~5 MiB RSS; can run on a NAS, router, or VPS |

## 3. Joining (CLU-001)
```
# on the first node (becomes primary, creates the CA)
wrendns cluster init --name home --advertise https://pi.lan:8443
wrendns cluster token create --ttl 1h                # prints vgl_join_…  (contains CA fingerprint + primary URLs + secret)

# on another node (or via Helm value / Secret in k8s)
wrendns cluster join vgl_join_… --advertise https://wrendns-ctl.k8s.lan:8443 --site k8s --eligible
```
- Join flow: the node generates an Ed25519 key, then connects to any listed URL and pins the CA fingerprint from the token. It proves the token secret and receives a node certificate (SAN = node ID + advertise names), valid 90 days and auto-renewed at 2/3 of its life.
- All node-to-node traffic is **mTLS over HTTP/2** on the cluster port (default 8443), with protobuf (`prost`) messages. One persistent bidirectional stream per peer pair, with reconnect plus jittered backoff.
- **Kubernetes:** a long-lived join token lives in a Secret. Resolver pods join as **ephemeral** members (CLU-009): no persistent identity, so they get a fresh identity per pod start, auto-expire after `ephemeral_ttl` (default 10 min) without heartbeats, and display aggregated under their site.
- **NAT/cross-site:** only the primary's (and eligible nodes') cluster ports must be reachable. Replicas dial out. Advertise multiple URLs (LAN IP, LB IP, ingress with TLS passthrough).

### 3.1 The cluster CA, its rotation and who follows it (CLU-001, ADR-066, ADR-1143)
- `wrendns cluster rotate-ca` runs three steps on the primary (trust the new CA beside the old, switch the signer, retire the old one); each step is a manifest whose `ca_bundle` is the bundle every node trusts after it. A node holding the cluster key also holds the next key during the rotation (`ca-next.key`, or `ca-pending.key` until its CA is trusted).
- **Trust moves forward only.** A node takes the CAs of a manifest only if its epoch is not older than the epoch the node knows, and its `(epoch, seq)` is not lower than the version it last took CAs from, kept in `cluster/ca.version` (`{cluster_id, epoch, seq}`, written after `ca.crt`). The same version is taken again, so a re-sent manifest finishes a step a crash cut short. A manifest that is refused this way is not applied either. A mark of another cluster, or none, blocks nothing, and `init` and `join` remove a stale one.
- **One lock for the key and trust files.** The key-share handler, the manifest trust path, the primary's rotation step and the join route's issue step take one lock per cluster directory (`node::key_files_lock`) for their whole run. Every file in the directory is written through `node::write`: a temporary name per write, owner-only from the first byte for a secret, then renamed.
- **Every reader of manifests checks them against the CAs on disk now**, not the ones the process started with (`net::verify_now`): the replica's follower, `follow_trust` and the witness.
- **Who may move trust.** Only a manifest from the node this one believes is the primary (the frame handler drops the rest, as it does a key share), signed by the CA that signs in this node's bundle (or by the CA a switch promotes), at an epoch no more than 4 above any it knows of, and in order. With no mark the configuration the node runs is the floor. `cluster/ca.retired` lists CAs that signed and were replaced: they never sign or get trusted again. `wrendns cluster rotate-ca --reset-trust-mark` is the operator's recovery. The primary names members on older builds in the rotation's status.
- **A join is signed by the CA that signs now:** the join route issues from the identity as it is on disk, so a node joining after the switch gets a certificate from the new CA and the bundle as it is now.

## 4. Config replication (CLU-003)
- Config state is a **change log** of `Change { epoch, seq, author, ts, op (JSON-Patch on the config document or a typed op), checksum }` held in the primary's SQLite. Every N changes or on list compile, the primary produces a **snapshot** (see `02 §5`) stamped `(epoch, seq)` and **signed with the cluster signing key** (Ed25519, held by eligible nodes, rotated with the CA).
- Replicas track `applied = (epoch, seq)`. On connect, a replica sends its version. The primary streams the missing changes if it still has them; otherwise it sends the latest full snapshot manifest. Blobs are fetched by hash, and the replica already has most of them (content addressing).
- The replica verifies the signature, chain, and schema version, writes to disk, applies via `ArcSwap`, and acks. The primary tracks per-node lag (CLU-008).
- **Node-local overrides (CLU-006):** `node.toml` (or the `wrendns.node.*` Helm values) is merged *after* the cluster config and is never replicated. Allowed keys are listen addrs, cache size, qlog retention, worker count, `site`, and local-only records. Attempts to override non-allowed keys are rejected at startup with a clear error.
- **GitOps mode:** the primary loads the config from a file/ConfigMap and produces changes from the diff. API writes are rejected (`409 gitops_managed`) except for operational actions (pause blocking, flush cache) and stored-secret writes (`PUT`/`DELETE /api/v1/secrets/{name}`, ADR-903).
- **Stored secrets (CLU-015, ADR-903 §6):** stored secrets replicate outside `ClusterManifest` versions via `secrets.fetch`/`secrets.adopt` over the mTLS channel to registry-verified full members (never ephemeral pods or witnesses), re-encrypted under each member's own key, stamped `(epoch, seq)` under the lease and fence, and ungated by pins or canary rollouts.

### 4.1 Staged rollouts and pins (CLU-013, ADR-116)
- **Heads:** the primary keeps a `stable` head and, during a rollout, a `canary` head. Canary manifests are sent only to canary peers; a peer that asks for the latest version gets the head for its set. Older nodes (no `rollout` support) are non-canary and never see a canary version.
- **Canaries:** `[cluster.rollout] canaries` = node IDs, `site:<name>`, or `ephemeral`; **default empty = no rollouts** (off until set). A shared one-of section edited in Settings → Cluster → *Staged rollouts* (`PUT /api/v1/cluster/rollout-settings`, ADR-111 pattern; GitOps shows the TOML). The primary applies its own configuration at once (as today) and is counted as a canary for the guard.
- **Stages:** `canary` → (bake `bake_secs`, default 300, under the guard) → `all` (the same content as a new `seq`). Guard inputs come from heartbeats: apply error, not ready, listener probes failing, gone for a minute after applying (fail at once); a SERVFAIL share above `max(before + 2 points, servfail_pct)` once there are ≥ 50 answers (fails during the bake). Too little traffic passes at the end of the bake unless `require_traffic`. `POST /api/v1/cluster/rollout/promote|abort` for operators. No canary online for a minute: the change goes to every node (`rollout_stuck` after 10 minutes). Heartbeats carry `rollouts`, `sync_error`, `probe_failing`, and `canary_of` (lag counts stable versions only).
- **Pins:** a failed guard, or `POST /api/v1/cluster/versions/{epoch}.{seq}/pin`, makes the primary publish that version's blobs as the stable head (a **new** `seq`; versions never go backwards), apply them to itself, and refuse configuration writes with `409 cluster_pinned` and the diff. `pinned` travels in the manifest (a new primary stays pinned). `DELETE /api/v1/cluster/pin` resumes from the current source. Git polling continues while pinned and publishes nothing.
- **Node-managed entries (T23.10, ADR-968):** the entries of the node-managed kinds (`oidc_provider`, and, with T23.11 and ADR-984, `sink` and `otlp`) travel as one more blob of the manifest, `node_managed`, holding references only. Each member persists it with the applied manifest and merges it apart from the shared part under its own files; a bad blob or entry drops only itself (CLU-004); an older node ignores it (CLU-010). A promoted primary seeds its own rows from the blob it inherited, once, and publishes from them.
- **A stored change and its reload go out as one version:** an API configuration write commits its rows to `state.db` and then reloads the live configuration, under one write lock, and the write runs to its end whether or not the client stays connected. The publisher (every 500 ms) queues for the same lock (it is first in line behind the write in flight, so back-to-back writes cannot starve it) for its gather and publish, so while a write is in flight it publishes nothing and the next version carries the rows and the reloaded configuration together (through the bake when canaries are set). It waits at most 30 s; a write stuck longer stops holding the publisher back (one warning per episode, then it publishes without the lock). A write whose reload fails ends too, and the stored rows are then published as they are: next to the live configuration that did not take them, in a stable version that goes to every node without a bake, and a promoted primary adopts those rows. Emergency and pinned primaries read no live state and don't wait.
- **History:** the last `history` (20) manifests in `<cluster dir>/versions.json`, their blobs protected; `GET /api/v1/cluster/versions`.
- Alerts `rollout_failed`, `cluster_pinned`; health `cluster_pinned` and `rollout_stuck` (degraded); timeline events; `wrendns_cluster_rollout_stage`, `wrendns_cluster_rollout_info`, `wrendns_cluster_rollouts_total{outcome}`, `wrendns_cluster_pinned`, `wrendns_cluster_pinned_to`; MCP `rollout_status`, `plan_pin_version`, `plan_unpin` (with approval only); CLI `wrendns ctl rollout|versions|pin|unpin`. Design: `docs/design/staged-rollouts.md`; amendments in ADR-116.

## 5. Primary election, failover, and fencing (CLU-005)
**Epoch** = a monotonically increasing u64, persisted. Every change and snapshot carries the epoch of the primary that created it.

### Modes
| Mode | When | Behavior |
|---|---|---|
| `manual` (default with 2 eligible nodes and no witness) | The owner's 2-site setup | If the primary is unreachable, replicas keep serving DNS, and the UI on any node shows a **read-only banner** with the "Promote this node" action (admin + TOTP confirm, or `wrendns cluster promote`). Promotion sets `epoch = max_seen + 1`. |
| `witness` | 2 eligible nodes + 1 witness | Automatic. A candidate must obtain votes from a majority of {eligible nodes + witness} for `epoch+1`, and promotes only after the old primary's **lease** (default 15 s, renewed every 5 s) has expired from its perspective. |
| `quorum` | ≥ 3 eligible nodes | The same lease + epoch-vote protocol across all eligible nodes (a simplified Raft-style election; no log replication by vote, because the change log replicates as above). |

### Fencing rules (split-brain prevention)
1. A primary accepts writes only while it holds a valid lease: in `witness`/`quorum` modes, renewed with a majority; in `manual`, an implicit lease that is lost as soon as it sees any peer with a higher epoch.
2. Any node receiving a message with a higher epoch immediately demotes itself to replica.
3. When an old primary returns and discovers a higher epoch, any local changes with its stale epoch that the new primary never saw become **orphaned changes**. They are *not* applied. They are kept and shown in the UI under "Conflicts" with a one-click "re-apply on current primary" (each change is a semantic op, so re-applying is usually clean). This is the honest trade-off for availability in a 2-node setup.
4. Snapshots with a lower epoch than a replica's applied epoch are rejected.

### Who may ask for votes, and how many requests a node answers (ADR-1141)
- **The voter rule.** A voter grants a vote request only to a node its member list (`nodes.json`) names as eligible and not a witness. One exception, for a cluster whose voters have not yet applied a first version (and so hold no member list): a voter (eligible or witness) that holds no `nodes.json` also answers the one node whose certificate answered its join (`joined_via` in `cluster.json`). Once a member list exists it decides alone; a node that does not vote, or that joined with a build from before the field, never takes the exception. One vote per epoch, the stored ballot, the lease refusal and the applied-version check are unchanged. A voter that has applied no version is in manual mode, so it grants the primary it follows its renewals (the first lease after `auto` is switched on) and pre-votes, and no real vote for a new epoch.
- **A winner that cannot store its role** steps down, stops renewing, and does not stand again for 30 s, doubling per failure in a row up to 8 minutes.
- **Bounded RPC (CLU-002, CLU-004).** Requests on a cluster stream take room without waiting, per stream and per node, in four lanes: reads (512 a stream, 2,048 a node), orders (the state-changing kinds, listed by name: 32, 128), control (the election's `elect.ask` and `elect.handover`: 16, 128) and leave (`cluster.leave`: 8, 64). A request that finds no room is answered "busy" (an ordinary RPC error with a fixed text, so nothing on the wire changes) and counted in `wrendns_cluster_rpc_busy_total{lane}`; the caller sends an order again up to three times (100, 200, 400 ms), a read is not retried, and a handler that runs past 120 s (900 s for the long kinds) is dropped and its places given back. A federated read sends at most 16 calls at once to one peer and a time-series read at most 256 windows. The election's frames travel on a second channel of each stream that the writer takes before the first, so a vote does not wait behind a read's answers. Host samples are kept for at most 256 nodes and dropped with the node.

### Under a GitOps authority (ADR-048, ADR-154)
Only a Git-managed node publishes. An elected node that isn't Git-managed is an **emergency primary**: it coordinates on the last version and publishes nothing new. While an eligible, Git-managed node is up, the other nodes don't stand in elections (they still vote), for at most 60 s with no primary up. When a Git-managed node sees an emergency primary up for a minute, it takes the role back: with `manual` failover by promoting itself, with `auto` by asking the emergency primary to hand over (it stops renewing its lease, as in maintenance, ADR-118) and winning the election, so the lease rules above hold for the takeover too.

### What fails over, and what doesn't
| Function | Primary down |
|---|---|
| DNS resolution, filtering, caching | **Unaffected** on all nodes (last snapshot) |
| List refresh | Paused (replicas keep the last compiled lists). In P1, eligible replicas can compile locally from cached list sources if the primary has been down > 24 h, *without* producing a new cluster version |
| UI/API read (dashboards, query log) | Works on any node. Federation covers reachable nodes, and the UI shows which nodes are missing |
| UI/API config writes | Read-only until promotion (manual) or ≤ 30 s (witness/quorum) |
| Alerts | Evaluated by the new primary after promotion; replicas raise a local "primary unreachable" alert via their own sinks |
| Cert issuance | Existing certs keep working (90-day validity); renewal waits for a primary |

## 6. Single management plane (CLU-002)
- Every node serves the same UI and API. A request carries an optional `scope` (`node:<id>`, `site:<name>`, `cluster`; default `cluster`).
- **Reads:**
  - Config reads are local, since every node has the replicated config.
  - `GET /api/v1/secrets` queries full members for metadata/status (proxying to the primary with `stale` fallback; ADR-903 §4).
  - Analytics reads are **federated**: the receiving node fans out to the peers in scope over the cluster channel, then merges.
  - Merging rules: counters sum; top-K merges by summing Space-Saving counters (bounded error, shown as approximate); HDR histograms merge exactly; query-log searches are k-way merged by timestamp with per-node cursors.
  - Per-peer timeout is 2 s. Partial results are returned with `missing_nodes: [...]`, so a dead node never hangs the UI.
- **Writes:** the receiving node forwards to the primary over the cluster channel with the user's identity (signed by the receiving node, so the audit log shows both the user and the entry node). Forwarded writes carry `role` and `agent` so the primary re-checks credential rules (API-014); stored-secret writes use dedicated `secret.put`/`secret.delete` RPCs (never `api.write`, never logged with values; ADR-903 §4). Users/RBAC/OIDC config are part of the replicated config, so login works on every node even with the primary down (read-only).
- **Device links (CLU-901; ADR-1123, ADR-1220):** the link rows are runtime state of the primary, not configuration, and travel on their own path (`crates/wrendns/src/device_links.rs`).
  - The primary's heartbeat names the version of its rows and goes out at once when they change; a member that has another version reads the rows from the primary. The path takes no part in the rollout heads or the configuration-write lock, so a pinned and an emergency primary publish on it too.
  - A member is *current* for 15 s after a heartbeat, from a live primary of the highest epoch it has seen, that names the version it has applied. A member that is not current answers an unknown link token with 503 `identities_stale`, never 401; 15 minutes after it stopped being current, and after a restart until it is current again, it answers every link token so. A primary without its lease is judged in the same way.
  - Link writes are forwarded to the primary, also under a GitOps authority. The primary checks who may do it, and a link token's own state, against its own rows. With no primary the answer is 503 `unavailable`, `reason: "primary_unreachable"`.
  - A new primary (or one restored from a backup) puts its version above every one it hears of and records the gap. A member that holds a link made or ended in that gap hands it to the primary, where it waits under Conflicts (§5 rule 3).
- **Recommended access:** point a DNS name (`wrendns.lan`) at both nodes (or use the k8s Ingress + Pi IP) so the UI is reachable from either site.

## 7. Telemetry topology (CLU-007)
Per node, configurable:
| Mode | Raw query log | Rollups | Use when |
|---|---|---|---|
| `local` (default for eligible nodes) | Stored locally | Local; federated on read | Pi with SSD/USB storage; controller pods with a PVC |
| `ship` (default for k8s resolver pods) | Streamed to a target node (the primary, or a designated `store` node); spilled to a local buffer (default 64 MiB, memory or disk) when the target is unreachable, then replayed | Shipped as per-minute aggregates | Ephemeral pods; Pi on an SD card (avoids write wear) |
| `both` | Both | Both | Belt and braces |

Shipping uses the same mTLS channel, in batches of columnar blocks (the same encoding as on-disk blocks, so the receiver appends them without re-encoding). Receiving nodes store shipped data in per-source-node segments, so federation and dedup stay correct.

## 8. Client-facing HA (documented in `08`)
- Hand out **both** node IPs via DHCP (primary + secondary DNS). Most OSes fail over within 1–5 s. WrenDNS's job is to make both nodes behave identically (same config, same lists, same client→group mapping).
- Optional VIP: keepalived/VRRP on Linux nodes (docs + example), MetalLB L2/BGP in k8s. WrenDNS exposes `/readyz` for health scripts.
- **Client identity across nodes:** groups are keyed by IP/MAC/client ID, so they behave the same whichever node a client hits. MAC-based identification requires L2 adjacency (a k8s pod usually can't see client MACs). The UI warns when a group relies on MAC and a node can't resolve MACs. Remedy: use IP reservations or EDNS MAC from the router.
- **Drills (CLU-014, ADR-151):** on a healthy network a device never touches its second DNS server, so nothing shows whether it works. A drill makes one node silent for chosen devices (UDP dropped after identification, streams closed without an answer, counted as status `drilled`) for 15–300 s, as a maintenance window that hands over the primary role and mutes alerts, and is cancelled, never resumed, by a restart. Every node keeps a per-device window map while any node drills (learned from the heartbeat's `drill_id`), and the drilled node merges the parts 60 s after the end into a report: `followed` (with time to failover and whether it returned), `stuck`, `quiet`, `elsewhere`, and coverage = followed / (followed + stuck). A resolver pod behind one balancer address measures the balancer instead (`balancerSwitchMs`). Preconditions: another node ready and answering, no drill in the cluster in the last 10 minutes, no pinned or baking rollout, health not `severe`, targets seen on the node in the last hour.

## 9. Protocol versioning (CLU-010)
- The cluster RPC uses protobuf with a `protocol_version`; the snapshot manifest has a `schema_version`.
- A node accepts N and N-1. The primary refuses to emit features unsupported by the oldest connected node and warns in the UI (the "cluster minimum version" concept).
- Upgrade order: replicas first, then the primary. Helm upgrades handle this via hooks or separate releases.

## 10. Test matrix (must pass in CI, see `09`)
Partition primary ↔ replica for 1 h → DNS keeps serving, and convergence after heal is ≤ 10 s. Kill the primary in witness mode → new primary ≤ 30 s and no dual-writer window (Jepsen-style checker over the change log). Old primary returns with orphaned writes → they appear under Conflicts, and nothing is applied silently. Device links (CLU-901): a link row and its end reach both members within 30 s of the write, (1) with no configuration write, (2) with an API configuration write held in flight; (3) a revoke and an exchange followed by a failover before anyone saw them appear under Conflicts on every node, change nothing by themselves, and take effect when an administrator re-applies them. Rolling upgrade N-1 → N with live traffic → 0 failed queries at clients with two DNS servers configured.

## 11. Network inventory: the designated discovery node (M25, DSC-001, ADR-907)
- Discovery (SNMP polling, the inventory merge, imports and the `public` pass) runs on one node: `[discovery] node` when it is set, else the primary, else the standalone node. Ephemeral pods and witnesses never run it.
- When the designated node changes (a failover, ADR-051/056), the inventory starts empty on the new node, learns again, and imports must be uploaded again (ADR-913). Nothing is replicated as configuration; `inventory.json` stays on the node that writes it.
- Other nodes ask the designated node for a filtered page of inventory rows (`Read::Discovery`, federated, at most 500 rows and 256 KiB per answer, `missingNodes` for nodes that don't answer, ADR-910). Their own DNS answers never depend on it (CLU-004).
- The designated node's own queries are unaffected by the inventory thread. The thread runs on its own OS thread at idle priority.

