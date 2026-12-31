# 07 — API and UI

## 1. API conventions (API-001, API-002)
- Base path `/api/v1`. JSON (camelCase). Errors use RFC 9457 `application/problem+json` with a stable `code`.
- OpenAPI 3.1 is generated from handler types (`utoipa`), served at `/api/v1/openapi.json`, and a CI test fails if the committed spec drifts.
- Every list endpoint has cursor pagination (`?cursor=&limit=`). Every analytics endpoint accepts `scope=cluster|site:<s>|node:<id>` (default `cluster`, see `12 §6`) and `from`/`to` (RFC 3339 or relative `-24h`). Federated responses include `meta.missingNodes`.
- Mutations accept `If-Match: <config-version>` for optimistic concurrency (`412` on conflict) and return the new version. Mutations on a replica are transparently forwarded to the primary. When no primary is reachable, they return 503 `unavailable` with a hint to retry when the primary is back or to make the change on the primary (`crates/wrendns/src/forward.rs`; corrected by ADR-1123, which adds the `reason` `primary_unreachable` to this answer for the device-link writes).
- Auth: session cookie (UI) or `Authorization: Bearer <token>`.

## 2. Resource map
| Area | Endpoints (abridged) |
|---|---|
| Auth | `POST /auth/login`, `POST /auth/logout`, `POST /auth/totp/verify`, `GET /auth/oidc/*`, `GET/POST/DELETE /tokens` |
| Users/RBAC | `/users`, `/users/{id}/roles` |
| Dashboard | `GET /stats/summary`, `/stats/timeseries?metric=&step=`, `/stats/top?kind=domains\|blocked\|clients\|nxdomain&limit=`, `/stats/latency?by=upstream\|client\|qtype\|stage` (percentiles), `/stats/slo` (objectives, error budgets, burn rates; OBS-016) |
| Query log | `GET /queries` (filters: client, group, qname (substring/glob/regex), status[], qtype[], rcode[], upstream, node, minLatencyMs, cursor), `GET /queries/stream` (SSE), `GET /queries/export` |
| Explain | `GET /explain?name=&client=&qtype=` |
| Clients | `/clients` (CRUD; merge identities), `/clients/{id}/profile` (analytics), `/clients/{id}/rhythm` (inter-arrival histogram per tracked domain: OBS-031), `/clients/{id}/timeline` (the device's day as lanes and events: OBS-034), `/clients/discovered` |
| Device links | For an administrator's session: `GET/POST/PATCH /clients/{id}/links`, `PATCH/DELETE /clients/{id}/links/{linkId}`, and `POST` on its `/confirm`, `/remove`, `/clear-installs` and `/conflict`; the list is readable by viewers and with `config:read`. `GET /clients/{id}/links/{linkId}/report` for operators (API-909, DSC-922). For the linked computer: `POST /auth/link` with a code, and with the link token `GET/DELETE /self`, `GET /self/blocked`, `PUT /self/report` (API-907, API-908). The API certificate's key: `GET /api-key`, `POST/DELETE /api-key/next`, `PUT /api-key/announced`, `DELETE /api-key/unannounced` |
| Groups | `/groups` CRUD, `/groups/{id}/pause` (POST `{minutes}`), `/groups/{id}/schedules` |
| Lists | `/lists` CRUD, `POST /lists/refresh`, `/lists/{id}/stats`, `/lists/overlap` |
| Rules | `/rules` (manual allow/deny, regex), bulk import/export |
| Upstreams | `/upstreams`, `/upstream-groups`, `/routes`, `/upstreams/presets`, `/upstreams/{id}/health`, `POST /upstreams/test` (run a query through a candidate upstream) |
| Local DNS | `/records`, `/zones`, `/rewrites`, `/safesearch`, `/services` |
| Cache | `GET /cache/stats`, `POST /cache/flush` (`{name?, subtree?, type?, kind?, recursor?, node?}`, DNS-905) |
| Blocking | `POST /blocking/pause`, `POST /blocking/resume` (global) |
| Settings | `GET/PATCH /config` (whole document, JSON-Patch), `GET /config/schema`, `POST /config/validate` |
| Cluster | `GET /cluster` (members, roles, versions, lag, epochs), `GET /cluster/compare` (every node side by side, odd-one-out findings: OBS-028), `POST /cluster/tokens`, `POST /cluster/promote`, `DELETE /cluster/nodes/{id}`, `GET /cluster/conflicts`, `POST /cluster/conflicts/{id}/reapply` |
| Analytics | `/analytics/new-domains`, `/analytics/suspicious`, `/analytics/anomalies` (every node's, `acknowledged=false`), `POST /analytics/anomalies/acknowledge` and `/unacknowledge` (`{ids, note?}`, OBS-014), `/analytics/lists/effectiveness`, `/analytics/cache` |
| Alerts | `/alerts/rules`, `/alerts/destinations`, `/alerts/history` |
| Ops | `/backup`, `/restore`, `/import/pihole`, `/import/technitium`, `/audit`, `/system/info`, `/system/health` (healthy, degraded, or severe, and why; OBS-015), `/healthz`, `/readyz`, `/livez`, `/metrics` |

## 3. UI scope (API-005)
Tech: Svelte 5 + Vite + TypeScript, uPlot for charts (fast, tiny), no CSS framework (design tokens + CSS variables), embedded in the binary. Budget: ≤ 620 KiB gzipped total (ADR-1238; 600 KiB before, ADR-1200; 560 KiB before, ADR-1151; 536 KiB before that, ADR-1147; 520 KiB before that, ADR-1137; 512 KiB before that, ADR-1020; 400 KiB at first) and first paint < 1 s on a Pi-served LAN. Responsive down to 360 px (phone use is common for "pause blocking").

| Page | Must show |
|---|---|
| **Dashboard** | The numbers as plain text (queries, blocked %, cache hit %, upstream p90, active clients, each with its change against the previous period); one smoothed chart with the exact figures on hover (totals and blocked, or the status split; Advanced adds traffic by group and upstream exchanges); "where time goes" (percentiles or the heatmap) and the service level in the Advanced view; top domains/blocked/clients, one line a row, a tap for the full name (ADR-157); upstream share + health; scope selector (cluster/site/node) |
| **Traffic map** | A treemap of the busiest allowed and blocked names this hour, grouped by service, site, or name; live, with the fastest-growing tiles marked (OBS-026) |
| **Wall** | `#/wall?panels=map,flow,slo,latency,heat&every=20&motion=off`: full screen without navigation, laid out for the screen (`?layout=auto|single|grid|<class>`: one panel on a phone, two stacked on portrait, a hero and two side panels on a TV, five on an ultrawide, all six at once on a large screen with the tail as a column; others rotate in the hero), a `kpi` "right now" tile, the live tail along the bottom; Space pauses, arrows move, Esc exits; the header's Wall button (Advanced) opens it; **wall displays** (Settings → Users, admin): a revocable link (`#/display?code=…`) whose session shows only the wall, optionally limited to some networks (OBS-035, ADR-140) |
| **Flow** | Groups → decision → upstream → response code as a Sankey diagram (SVG), for the network or one device; links table; a node opens the page behind it (OBS-032) |
| **Latency heatmap** | Answer time per bucket over time (Dashboard → Where time goes → Heatmap; per upstream on the Upstreams page), with exemplar dots that open their query and the latency objective's line (OBS-030) |
| **Heatmap** | Days (or a typical week) × time of day for the network, one device, or one name; cells link to the query log; the change markers as ticks (OBS-029) |
| **Query log** | Virtualized table; live-tail toggle; a filter bar with chips; per-row stage-timing bar; "Why?" (explain) drawer; quick actions (allow/block domain for this client's group) |
| **Clients** | Discovered vs. named; merge identities (IP + MAC + client ID → one device); per-client profile page (traffic, top domains, new domains, latency, groups, protocols); device drawer with **Rhythm** (a strip per tracked domain, also inline on beacon findings: OBS-031) and **Timeline** (swimlanes per domain, latency lane, events rail with identity changes; `#/clients?device=…&view=timeline`: OBS-034) |
| **Groups** | Lists, rules, upstream group, block mode, schedules (weekly grid editor), safe search, services, pause |
| **Lists** | Add by URL/preset; stats, overlap, dead-list hints; refresh |
| **Upstreams** | Presets gallery; groups + strategy; routes; live health (sparklines, breaker state); "test" button |
| **Local DNS** | Records, zones, rewrites |
| **Cluster** | Topology view (sites → nodes), versions, lag, roles, epoch, heartbeat age; join-token wizard; promote; conflicts; **Compare** tab: a small multiple per metric and node with the odd node outlined and since when, small-base notes, a table with intervals, one metric at a time on a phone (OBS-028) |
| **Analytics** | New domains, suspicious (DGA/NXDOMAIN storms), anomalies, list effectiveness, cache efficiency |
| **Settings** | Listeners/TLS, DNSSEC, cache, privacy level, telemetry/exporters, alerts, users/2FA/OIDC, backup/import, audit log |

UX rules:
- A banner shows cluster state: read-only (no primary), GitOps-managed, client IPs masked, or a node lagging.
- Every chart has a table view.
- Every time chart shows change markers (OBS-033, `06` §3.1): thin vertical lines for configuration versions, builds, restarts, list refreshes, rollouts, maintenance, pauses, cache flushes, breakers, and notes, from one shared store per page, with a Changes toggle in the dashboard header.
- A domain name in the dashboard's top lists and the query log has a small mark left of it (OBS-039, ADR-167): a brand tile (colour and glyph, from a curated map; a lazy chunk), a monogram in a stable colour per owner, a house for names of the network itself, nothing for a name the privacy level hid. It is drawn from what the UI holds: no request is made for it. Settings → Account picks Brand and monogram (the default), Monogram only, or Off, and Default (20 px) or Small (16 px), per user in the browser.
- The UI requires JavaScript and is not prerendered.
