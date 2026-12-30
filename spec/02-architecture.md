# 02 — Architecture

## 1. Process model: one binary, three roles
```
wrendns run --role=all          # default: Pi / single node / small k8s install
wrendns run --role=resolver     # data plane only (scale horizontally)
wrendns run --role=controller   # control plane only (API, UI, compiler, analytics store, cluster primary candidate)
```
- Every cluster **node** runs a resolver. A node with role `all` or `controller` is *eligible* to be the cluster **primary** (see `12`).
- The reference homelab topology:
  ```
   ┌─────────────── Site "home-pi" ───────────────┐    ┌──────────── Site "k8s" ─────────────────────────┐
   │ Raspberry Pi 4  (container or systemd)       │    │ controller StatefulSet (1 pod, PVC)  role=controller│
   │ wrendns role=all  ── replica OR primary ───────┼─mTLS┼─ resolver Deployment (N pods)        role=resolver  │
   │ local snapshot + local query store           │    │ LoadBalancer :53 (MetalLB, ETP=Local)              │
   └──────────────────────────────────────────────┘    └────────────────────────────────────────────────────┘
          ▲ clients get both IPs via DHCP option 6 (Pi IP, k8s LB IP) ▲
  ```

## 2. Crate layout (Cargo workspace)
| Crate | Responsibility | Notes |
|---|---|---|
| `wrendns-proto` | Zero-copy DNS wire parser/writer for the hot path (header, question, EDNS, answer walk for CNAME/IP inspection, TTL patching) | `forbid(unsafe)`. Uses `hickory-proto` only for full decode/encode off the hot path (DNSSEC, zone files). |
| `wrendns-net` | Listeners: UDP (SO_REUSEPORT, recvmmsg/sendmmsg), TCP, TLS (rustls), DoH (hyper/h2 + h3 via quinn), DoQ (quinn), PROXY protocol | The only crate allowed `unsafe` (syscalls). |
| `wrendns-cache` | Sharded S3-FIFO cache of wire responses; serve-stale; prefetch queue; persistence | |
| `wrendns-filter` | List parsers, rule compiler, snapshot format (FST + regex DFA), matcher | Compiler runs in the controller (or locally in `all`). |
| `wrendns-policy` | Client identification, group resolution, schedules, rate limiting, rewrites, safe search | |
| `wrendns-verdict` | The order of the filtering verdict (quick rules, schedules, list rewrites, lists, no-IPv6, group rewrites, safe search), the check of an answer's CNAME targets and addresses, and the answers they give (ADR-1172) | `forbid(unsafe)`; on the hot path, no I/O and no allocation (`03 §3` step 6). The node's pipeline has no second copy of the order. |
| `wrendns-upstream` | Upstream transports, pools, strategies, health, breakers, bootstrap, proxies, plugin upstreams | |
| `wrendns-recursor` | Iterative resolver + DNSSEC validator | P1; may build on `hickory-resolver`/`hickory-recursor` components where mature. |
| `wrendns-telemetry` | QueryEvent, ring buffers, aggregator, rollups, histograms, top-K, Prometheus/OTLP/dnstap exporters | |
| `wrendns-store` | Query-log segment store (columnar, zstd) + SQLite for config/rollups/audit | |
| `wrendns-cluster` | Membership, CA/join tokens, snapshot replication, fencing, federation RPC | |
| `wrendns-snmp` | SNMP BER codec and the v2c and v3 USM client (read PDUs only), run in the `discovery-worker` process (M25) | `forbid(unsafe)`; off the hot path. Not a crate until T25.4 (DSC-003, ADR-908). |
| `wrendns-api` | axum REST API, auth, OpenAPI, WebSocket/SSE tail, embedded UI assets | |
| `wrendns-config` | Config schema (serde), validation, env overrides, GitOps mode, migrations | |
| `wrendns-observation` | The observation record `wrendns.observation/1` and its normalisers (serials, MACs, FQDN, status, strings), `SafeString` and the DSC-015 cleaning; shared by the node and the CMDB companion (DSC-918, ADR-1118) | `forbid(unsafe)`; off the hot path. Depends on no part of the DNS path or the node's runtime; `wrendns-config` re-exports `SafeString` from it (T31.9a). |
| `wrendns-sqlite` | The SQLite base the node's stores and the CMDB companion share: the private file (0600), WAL and `secure_delete`, migrations and the compressed-column helper of ADR-1023 (DSC-918, ADR-1118 note (a)) | `forbid(unsafe)`; off the hot path. Depends on no other WrenDNS crate. |
| `wrendns-cmdb` (bin) | The CMDB companion: the pull loop, the store of observations, the crosswalk and uids, `rebuild` (DSC-918, DSC-920, ADR-1118) | `forbid(unsafe)`; off the DNS path. Never linked into `wrendns`, and links none of `wrendns-net`, `wrendns-proto`, `wrendns-filter`, `wrendns-api` or `wrendns-store` (`tests/deps.rs`). |
| `wrendns` (bin) | CLI, role wiring, signal handling, `ctl` subcommands | |
| `ui/` | SPA (Svelte 5 + Vite + uPlot); built output embedded with `rust-embed` | Target ≤ 620 KiB gzipped (ADR-1020, ADR-1137, ADR-1147, ADR-1151, ADR-1200, ADR-1238). |

## 3. Threading and I/O model
- **Runtime:** tokio multi-thread runtime for control, upstream, TLS, and HTTP work. The UDP fast path runs on **N dedicated worker threads** (N = available cores, configurable). Each worker owns its own SO_REUSEPORT UDP socket per listen address and loops `recvmmsg → process batch → sendmmsg`. That gives no cross-thread contention for the common case.
- **Fast path inside a worker (synchronous, allocation-free):**
  `parse header+question → identify client → policy/filter decision → cache lookup → write response into the per-worker send buffer`.
  Only a **cache miss** (or prefetch) crosses into async land: the worker sends a request to the upstream manager through a bounded MPSC channel, and the answer is sent from the async task with `send_to` on the worker's socket (`Arc<UdpSocket>`).
- **TCP/DoT/DoH/DoQ** run as tokio tasks and call the same synchronous `Pipeline::handle()` first, so behavior is identical across transports.
- **Shared read-mostly state** (filter snapshot, policy tables, config) sits behind `arc_swap::ArcSwap`, so readers never lock. A swap is a pointer store, and old snapshots are freed when the last reader drops.
- **Allocator:** `mimalloc`. **Per-worker scratch arenas** for response building.
- **Platform notes:** Linux is the first-class target. On macOS and other non-Linux platforms, fall back to plain `recv_from`/`send_to` loops. `io_uring` is a P2 experiment behind a feature flag.

## 4. Data flow (single query)
```
packet ──► listener ──► Pipeline::handle(ctx)
                         │ 1 parse (wrendns-proto)                 [t_parse]
                         │ 2 client id + group (wrendns-policy)    [t_policy]
                         │ 3 rate limit
                         │ 4 local records / rewrites / safe-search
                         │ 5 filter decision (wrendns-filter)      [t_filter]
                         │ 6 cache lookup (wrendns-cache)          [t_cache]
                         │   hit → patch ID/TTL → respond
                         │   miss → upstream router ───────────► wrendns-upstream (async)   [t_upstream]
                         │                                         │ DNSSEC validate         [t_dnssec]
                         │ 7 response policy: CNAME inspection, IP filter   ◄───┘
                         │ 8 cache insert
                         │ 9 respond                              [t_send]
                         └► QueryEvent → per-worker ring ─► aggregator thread ─► rollups / store / exporters / live tail / cluster shipper
```
Stage timings use a monotonic TSC-based clock (`quanta`), recorded as u32 microseconds (u16 granularity is not enough for upstream times).

## 5. Control plane flow
```
config edit (UI/API/GitOps) ─► primary: validate ─► append to change log (epoch, seq) ─► audit
                                     │
                                     ├─► list fetcher (ETag) ─► compiler ─► snapshot vN (content-addressed blobs)
                                     ▼
                       replication stream (mTLS, HTTP/2) ─► replicas fetch missing blobs ─► verify signature ─► ArcSwap
```
- A **snapshot** = a manifest (version, epoch, config hash, blob hashes, signature) + blobs: `config.cbor`, `filter-<group>.fst`, `regex-<set>.dfa`, `rules.idx`, `local-zones.cbor`.
- Blobs are **content-addressed** (BLAKE3), so a list change ships only the changed FST. Large FST blobs are zstd-compressed on the wire.
- The resolver writes the applied snapshot to `data/snapshots/` and **mmaps** the FSTs. Cold start loads them directly (DNS works before cluster contact: CLU-004, cold start ≤ 500 ms).

## 6. Storage layout (per node)
```
/var/lib/wrendns/
  snapshots/<version>/manifest.json, *.fst, *.dfa, ...   # last 3 kept
  state.db              # SQLite (WAL): local node identity, cluster state, rollups, audit (replica copy), users (primary authoritative)
  qlog/<yyyy>/<mm>/<dd>/<hh>.seg                          # query-log segments (06)
  cache.bin             # optional cache persistence
  pki/                  # node key, node cert, cluster CA cert
```
In Kubernetes: the controller uses a PVC. Resolver pods use `emptyDir` (snapshot re-fetched on start, local qlog optional because they ship to the controller by default).

## 7. Key dependencies (pin in Cargo.toml; justify any additions in an ADR)
`tokio`, `socket2`, `quanta`, `arc-swap`, `crossbeam` (or `rtrb`), `mimalloc`, `rustls` + `tokio-rustls` + `rustls-platform-verifier`, `quinn`, `h3`/`h3-quinn`, `hyper` + `h2`, `axum`, `fst`, `regex-automata`, `aho-corasick`, `hickory-proto` (+ `dnssec-ring`), `rusqlite` (bundled), `zstd`, `blake3`, `ed25519-dalek`, `rcgen`, `serde` + `toml` + `ciborium`, `prost` (cluster RPC messages), `hdrhistogram`, `argon2`, `totp-rs`, `ring` (OIDC signature checks, ADR-951), `tracing`, `rust-embed`, `clap`.

M25 adds `aes` for SNMPv3 AES-128-CFB privacy only (ADR-911; T25.5). It is pinned exactly, `=0.8.4`, with its `zeroize` feature, so the key schedule is zeroized on drop. `wrendns-snmp` is the only crate that depends on it. `wrendns-snmp` also uses `ring` (digests, HMAC, `SystemRandom`) and `zeroize`; neither is new to the workspace.

## 8. Error-handling and resilience rules
1. The DNS path never panics on input. Every parse failure produces FORMERR or a drop, and increments a counter.
2. No `.unwrap()` outside tests and startup config validation.
3. Every external I/O has a timeout. Upstream budgets are derived from the client's remaining time budget (default 2 s total, 400 ms per attempt).
4. Back-pressure: bounded queues everywhere. When the upstream queue is full, serve stale, else return SERVFAIL with EDE 23 (Network Error) and count it.
5. A failure in a telemetry sink, store, or cluster link must never degrade DNS answering.
