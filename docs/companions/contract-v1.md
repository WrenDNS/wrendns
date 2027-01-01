<!-- SPDX-License-Identifier: Apache-2.0 -->
# WrenDNS Companion Contract v1

Status: **Normative, Contract Major Version 1** (`REQ: API-906`, `ADR-1121` Accepted 2026-12-05).

This document is the public specification for building companion applications (such as WrenCMDB, WrenXDR, WrenHub, and third-party companions) that integrate into the WrenDNS web shell. WrenDNS lists and vets nothing: any administrator may register a companion that implements this contract.

**Licence:** this contract, its schemas, its test vectors and the browser helper are licensed under the [Apache License, Version 2.0](LICENSE), so a companion may include them under any licence of its own. JSON files carry no licence line; this rule covers every file in this directory. WrenDNS itself is AGPL-3.0-or-later.

- **JSON Schemas (Draft 2020-12):** [`docs/companions/schemas/`](schemas/)
  - [`manifest.schema.json`](schemas/manifest.schema.json), [`health.schema.json`](schemas/health.schema.json), [`revoke.schema.json`](schemas/revoke.schema.json)
  - [`messages.schema.json`](schemas/messages.schema.json), [`ticket-claims.schema.json`](schemas/ticket-claims.schema.json), [`assertion-claims.schema.json`](schemas/assertion-claims.schema.json)
  - [`pairing-bundle.schema.json`](schemas/pairing-bundle.schema.json), [`self.schema.json`](schemas/self.schema.json), [`keys.schema.json`](schemas/keys.schema.json), [`ended-sessions.schema.json`](schemas/ended-sessions.schema.json), [`endpoints.schema.json`](schemas/endpoints.schema.json), [`node-facts.schema.json`](schemas/node-facts.schema.json)
- **Deterministic Test Vectors:** [`vectors/ticket-vectors.json`](vectors/ticket-vectors.json) (v1 tickets, checks 1–11) and [`vectors/assertion-vectors.json`](vectors/assertion-vectors.json) (Stage 2 assertions), [`vectors/name-grant-vectors.json`](vectors/name-grant-vectors.json) (names of its own, [Section 17](#17-names-of-its-own-optional)), [`vectors/node-facts-samples.json`](vectors/node-facts-samples.json) (samples of [node facts](#18-node-facts-optional))
- **Reference Browser Helper:** [`wrendns-companion.js`](wrendns-companion.js) (framework-neutral ES module; not bundled into WrenDNS)
- **Conformance Stub & Test Runner:** [`tools/companion-conformance/`](../../tools/companion-conformance/) (`node tools/companion-conformance/test.mjs`)

---

## 1. Scope, Embedding Model, and Versioning

### 1.1 Version 1 Architecture (Option A + New-Tab Fallback C)

In Contract v1, companions run on their own HTTPS origin under the cluster's home domain with a browser-trusted certificate (for example, `https://xdr.home.example.net` beside nodes `https://pi-01.home.example.net` and `https://pi-02.home.example.net`).

- **Same-site HTTPS shell (`open: "frame"`):** The WrenDNS shell frames the companion's own HTTPS origin (`/.well-known/wrendns-companion/v1/embed`) inside a sandboxed `<iframe>`, performs a one-time Ed25519 ticket handoff over `postMessage` bound to a companion-issued nonce and `__Host-` pre-session cookie, and lets the browser talk directly to the companion. No companion page traffic crosses the WrenDNS node.
- **Cross-site HTTPS shell (`open: "tab_signin"`):** When the administrator opens WrenDNS on an IP address (e.g. `https://192.0.2.11:8053`), a `.local` name, or another domain, the shell opens the companion in a new tab and delivers the same single-use ticket via a form `POST` to `callback` (never in a URL).
- **Plain HTTP shell or untrusted companion (`open: "tab"`):** The menu opens the companion's own address in a new tab with no ticket (the companion uses its own sign-in).
- **Relayed shell away from home (`open: "home_only"` or `"pass"`):** Companions with `allow_relay = false` (default) show *"Available at home"*. When `allow_relay = true`, relayed shells open the companion through the **Stage 2 sandboxed pass-through (Option B4)** (live; see [Section 15](#15-stage-2-pass-through-b4-rules-live)).

### 1.2 Normative Keywords and Terms

- **MUST** and **MUST NOT** are mandatory requirements; **SHOULD** is a strong default; **MAY** is optional.
- **The shell** is the WrenDNS web UI document running in the browser.
- **The node** is a WrenDNS cluster member serving the API and UI.
- **The frame** is a companion document loaded inside the shell's pane `<iframe>`.
- **The companion's server** is the HTTPS origin registered in WrenDNS (`upstream`).
- **A ticket-made session** (`source: "wrendns"`) is a companion browser session minted from a WrenDNS handoff ticket.
- **A local session** (`source: "local"`) is a companion browser session minted by the companion's own sign-in.

### 1.3 Versioning Rules

`contract` is a major integer (`1`). Within major version 1, fields, headers, and message types are only added, and both sides MUST ignore unknown fields, claims, and message types. A future major version will be supported beside major 1 for at least one WrenDNS release.

### 1.4 Example Conventions

All examples in this contract and its fixtures use only the placeholder host names `pi-01`, `pi-02`, `k8s-a`, `node-a`, the reserved domains `example.com` and `example.net`, and documentation IP ranges from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`).

---

## 2. Global Endpoint Rules

These rules apply to every endpoint in Contract v1 unless an endpoint states otherwise:

1. **HTTPS only.** All node endpoints require HTTPS unless noted. All companion endpoints under `/.well-known/wrendns-companion/v1/` answer only over HTTPS, except `manifest`, `health`, and `revoke`, which the node probes over the registered `upstream` (HTTPS in v1). A plain-HTTP listener on the companion MUST answer `404` on all other contract endpoints and MUST keep its own unprefixed cookie name separate from HTTPS.
2. **Literal contract paths.** The companion's server MUST answer `404` for any contract endpoint whose raw request path contains percent-encoded path characters (for example `%2E`, `%2e`, `%2F`, or `%2f`).
3. **JSON encoding.** Requests and responses are UTF-8 JSON objects (`Content-Type: application/json`) unless noted. Unknown fields MUST be ignored by both sides. An optional field that is `null` means the same as absent.
4. **Error shape.** Every JSON error response has the shape:
   ```json
   {"error": "<human-readable message>", "code": "<closed_code>"}
   ```
   Clients MUST branch on `code`, never on `error`.
5. **Timestamps.**
   - **NumericDate** (integer Unix seconds since `1970-01-01T00:00:00Z`): inside handoff tickets (`iat`, `exp`, `auth_time`, `session_exp`, `step_up_at`), Stage 2 assertions, `Ended` entries (`at`), `TicketAnswer` (`expires_at`, `session_exp`), and `introspect` (`exp`).
   - **RFC 3339 UTC strings** (e.g. `"2026-11-29T10:00:00Z"`): everywhere else (`Self.time`, `Keys.time`, `Pairing.created_at`, `Health.time`, `HandoffAnswer.expires_at`, `Entry.checkedAt`, `Discovery.tls`).
6. **Identifiers.**
   - Companion `id`: `^[a-z][a-z0-9-]{1,31}$`
   - Page `id`: `^[a-z][a-z0-9-]{0,31}$`
   - Node name: `^[a-z0-9][a-z0-9-]{0,62}$`
   - `nonce`, `jti`, `sid`, `pending`: 22 unpadded base64url characters (`^[A-Za-z0-9_-]{22}$`; 16 random bytes for `nonce`, `jti`, `pending`)
   - `request_id`: `^[A-Za-z0-9_-]{1,32}$`
   - `Origin`: `https://` + lower-case host + `:port` ONLY when port is not `443`, with no path and no trailing `/` (e.g. `https://pi-01.home.example.net`, `https://192.0.2.11:8053`)
   - `health.reason`: `^[a-z0-9_]{1,64}$`
7. **Same-origin enforcement on companion endpoints.**
   - `POST pre-session`, `POST handoff`, and `POST end` MUST refuse any request whose `Origin` header is absent or not equal to the companion's own origin (`403 origin_refused`), and SHOULD refuse any request whose `Sec-Fetch-Site` header is present and not `same-origin`.
   - `GET session` MUST refuse (`403 origin_refused`) when `Sec-Fetch-Site` is present and not `same-origin`, OR when `Origin` is present and not the companion's own origin. An absent `Origin` MUST be allowed (browsers omit `Origin` on same-origin `GET`). `GET session` MUST send `Cache-Control: no-store` and MUST NOT send CORS headers.
   - `POST callback` validates `Origin` against `launch_origins` ([Section 10](#10-new-tab-fallback-p5)).
   - `GET manifest`, `GET health`, `GET embed`, `GET launch`, and `GET frame-origins` do not require `Origin`.

---

## 3. Endpoints on the Node

| Method and Path | Caller | Request | Response (200 unless noted) | Error Codes |
|---|---|---|---|---|
| `GET /api/v1/companions` | Session (viewer+) | none | `{"companions": [Entry]}` | `unauthenticated` |
| `POST /api/v1/companions/discover` | Admin session, CSRF | `{"upstream": string, "address"?: [string]}` | `Discovery` | `bad_upstream`, `address_refused`, `companion_unreachable`, `bad_manifest` |
| `POST /api/v1/guarded/companions` | Admin session, guarded confirm | Existing guarded preview/apply shape | Existing guarded shape | Existing guarded codes, `name_taken`, `primary_unreachable` |
| `PATCH /api/v1/companions/{id}` | Admin session, CSRF | Non-weakening fields (`label`, `section`, `icon`, `pages`, `cert_warn_days`, `enabled: false`) | Updated entry | `bad_request`, `companion_not_found`, `weakening_needs_guarded` |
| `DELETE /api/v1/companions/{id}?keep_record=<bool>` | Admin session, CSRF | none | `204` | `companion_not_found` |
| `POST /api/v1/companions/{id}/token` | Admin session, CSRF | none | New `Pairing` bundle | `companion_not_found` |
| `POST /api/v1/companions/{id}/ticket` | Interactive session, CSRF, `Sec-Fetch-Site: same-origin` | `TicketRequest` | `TicketAnswer` | See Ticket Refusals table below |
| `GET /api/v1/companions/self` | Companion token | none | `Self` | 401 `token_invalid`, `token_rotated`, `companion_removed` |
| `GET /api/v1/companions/self/keys` | Companion token | none | `Keys` | Same as `self` |
| `GET /api/v1/companions/self/ended-sessions?since=<cursor>` | Companion token | `since` optional | `Ended` | Same as `self`; 410 `cursor_expired` |
| `POST /api/v1/companions/self/introspect` | Companion token | `{"token": string}` | `{"active": false}` or active object | Same as `self` |
| `POST /api/v1/companions/self/token/rotated` | Old companion token (once, 24 h window) | none | `{"token": string}` | Same as `self`; 409 `token_already_pulled` |
| `GET /api/v1/companions/self/entitlement` | Companion token | none | 404 `not_in_version_1` until T36.18 / T31.21 entitlement lands | Same as `self` |
| `GET /api/v1/companions/self/blocks` | Companion token (`block:write`) | none | `CompanionBlocksList` | Same as `self`; 403 `companion_token_refused` without `block:write` |
| `PUT /api/v1/companions/self/blocks/{entry}` | Companion token (`block:write`) | `CompanionBlockInput` | `CompanionBlockEntry` | Same as `self`; 400 `invalid_parameter`, 403 `companion_token_refused` / `forbidden`, 422 `invalid_config`, 429 `rate_limited` |
| `DELETE /api/v1/companions/self/blocks/{entry}` | Companion token (`block:write`) | none | `204` | Same as `self`; 400 `invalid_parameter`, 403 `companion_token_refused`, 404 `not_found`, 429 `rate_limited` |
| `GET /api/v1/companions/self/node-facts` | Companion token | none | `NodeFacts` (`Cache-Control: no-store`), [Section 18](#18-node-facts-optional) | Same as `self`; 403 `companion_node_facts_off`, 429 `rate_limited`; 404 from a node that doesn't know the call |
| `GET /api/v1/companions/{id}/node-facts` | Admin session or admin token | none | `NodeFacts` | 403 `forbidden`, 404 `companion_not_found` |
| `GET /api/v1/companions/{id}/insight?client=…` or `?domain=…` | Interactive session (viewer+) over HTTPS, `Sec-Fetch-Site: same-origin` (a missing header is refused); no token of any kind | exactly one of the two | What the page shows of the companion's answer ([Section 21](#21-what-a-companion-knows-about-a-device-or-a-domain-optional); Proposed) | 400 `invalid_parameter`, 403 `companion_needs_https`, `cross_site_refused`, `session_not_interactive`, `below_min_role`, `companion_insight_off`, `companion_not_relayed`, `privacy_level`, 404 `companion_not_found`, 429 `rate_limited` |
| `GET /api/v1/companions/{id}/blocks` | Admin session or admin token | none | `CompanionBlocksList` | 400 `invalid_parameter`, 403 `forbidden`, 404 `companion_not_found` |
| `DELETE /api/v1/companions/{id}/blocks/{entry}` | Admin session or admin token | none | `204` | 400 `invalid_parameter`, 403 `forbidden`, 404 `not_found` |
| `DELETE /api/v1/companions/{id}/blocks` | Admin session or admin token | none | `CompanionBlocksRemoved` | 400 `invalid_parameter`, 403 `forbidden`, 404 `companion_not_found` |

| `POST /api/v1/companions/self/name-key` | Companion token (`names:own`) | `{"publicKey": string}` | `{"issuer", "names", "members"}` | Same as `self`; 403 `companion_token_refused`, 409 `name_taken`; see [Section 17](#17-names-of-its-own-optional) |
| `/api/v1/name-grants/…` | The companion's own signature, no token | | | [Section 17](#17-names-of-its-own-optional) |

**Companion token isolation:** A companion token belongs to built-in principal `companion:<id>` (role Operator) and MUST be refused with `403 companion_token_refused` on every node route other than the `self` routes above (`/self/node-facts` among them, which answers `403 companion_node_facts_off` without that right) and the routes explicitly granted by its closed `scopes` list (`companion:self`; for `cmdb`: `cmdb:observe`, `cmdb:writeback`, `ops:cmdb_export`, `cmdb:alert`; for any entry: `dns:queries:read`, `block:write`). `block:write` is never in a default grant.

### 3.1 Node Wire Shapes

#### `Entry` (item in `GET /api/v1/companions`)

```json
{
  "id": "xdr",
  "label": "XDR",
  "icon": "anomalies",
  "section": "Monitor",
  "pages": [
    {"id": "alerts", "label": "Alerts", "path": "/alerts"}
  ],
  "origin": "https://xdr.home.example.net",
  "open": "frame",
  "state": "available",
  "reason": null,
  "checkedAt": "2026-11-29T10:00:00Z"
}
```

`open` is computed server-side by the node for the request's shell origin (`"frame" | "tab_signin" | "tab" | "home_only" | "link"`). `state` is `"available" | "degraded" | "unavailable" | "licence_ended"`.

#### `Discovery` (`POST /api/v1/companions/discover`)

```json
{
  "status": 200,
  "manifest": { "...": "Manifest" },
  "manifest_errors": [],
  "tls": {
    "verified_by_name": true,
    "names": ["xdr.home.example.net"],
    "issuer": "Example ACME CA",
    "not_before": "2026-11-01T00:00:00Z",
    "not_after": "2027-01-30T00:00:00Z",
    "leaf_spki_sha256": "...",
    "ca_spki_sha256": "..."
  },
  "resolved": ["192.0.2.30"],
  "proposed_name": "xdr.home.example.net",
  "name_holder": null
}
```

`link_hint` is present when the app fits a link better: `"no_manifest"`, `"no_sign_in"` (it has a manifest and `GET frame-origins` isn't there) or `"manifest"` (its `open_hint`).

When `address` is provided, discovery connects to that IP address using `proposed_name` as the TLS SNI server name and `Host` header. A `3xx` response is never followed; `location` is returned so the admin can register the target origin.

#### `TicketRequest` & `TicketAnswer` (`POST /api/v1/companions/{id}/ticket`)

Request:
```json
{
  "nonce": "3q2o7Yy4c2Zq0m9T1mB1Vw",
  "purpose": "signin"
}
```
For `purpose: "step_up"`, `reason`, optional `action`, optional `require_second_factor`, and `reauth` (`{"password": "...", "otp"?: "..."}` or `{"oidc_proof": "..."}`) are supplied by the node's own step-up dialog.

Response (`TicketAnswer`, NumericDate integers):
```json
{
  "ticket": "<compact-jws>",
  "sid": "aBcDeFgHiJkLmNoPqRsTuV",
  "expires_at": 1795860060,
  "session_exp": 1795888800
}
```

**Ticket Refusals:**

| Status | Code | Condition |
|---|---|---|
| 400 | `bad_request`, `bad_nonce` | Malformed body; nonce is not 22 unpadded base64url chars |
| 401 | `unauthenticated` | No live node session |
| 403 | CSRF code, `cross_site_refused` | Missing/invalid `X-CSRF-Token` or Fetch Metadata gate failure |
| 403 | `companion_needs_https` | Shell origin is not HTTPS |
| 403 | `session_not_interactive` | Caller is an API token, HTTP Basic, or wall display |
| 403 | `below_min_role` | User's node role is below `min_role` |
| 403 | `companion_not_licensed`, `companion_needs_cloud_link` | Licensed entry without valid entitlement or cloud link |
| 403 | `step_up_failed` | Wrong password or OTP (counts toward node sign-in lockout) |
| 403 | `no_second_factor` | `require_second_factor: true` and user has no second factor |
| 404 | `companion_not_found` | Unknown or disabled companion |
| 429 | `rate_limited` | > 10 tickets/min per session and companion (`Retry-After` set) |
| 429 | `step_up_too_soon` | Step-up requested within 30 s of the last step-up for this companion |
| 503 | `secrets_locked` | Node secret store is locked |

#### `Self` (`GET /api/v1/companions/self`, [`self.schema.json`](schemas/self.schema.json))

```json
{
  "schema": "wrendns.companion.self/1",
  "contract": 1,
  "companion_id": "xdr",
  "label": "XDR",
  "issuer": "wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw",
  "node": "pi-01",
  "enabled": true,
  "upstream": "https://xdr.home.example.net",
  "record": "managed",
  "min_role": "viewer",
  "claims": ["name"],
  "scopes": ["companion:self", "dns:queries:read"],
  "product": null,
  "linked": false,
  "node_facts": true,
  "frame_origins": [
    "https://pi-01.home.example.net",
    "https://pi-02.home.example.net"
  ],
  "launch_origins": [
    "https://pi-01.home.example.net",
    "https://pi-02.home.example.net",
    "https://192.0.2.11:8053",
    "https://pi-01.local:8053",
    "https://192.0.2.12:8053",
    "https://pi-02.local:8053"
  ],
  "shells": [
    {
      "node": "pi-01",
      "frame": ["https://pi-01.home.example.net"],
      "launch": ["https://pi-01.home.example.net", "https://192.0.2.11:8053", "https://pi-01.local:8053"]
    },
    {
      "node": "pi-02",
      "frame": ["https://pi-02.home.example.net"],
      "launch": ["https://pi-02.home.example.net", "https://192.0.2.12:8053", "https://pi-02.local:8053"]
    }
  ],
  "time": "2026-11-29T10:00:00Z"
}
```

- `frame_origins` (max 64): every member's HTTPS shell origins that are same-site with `upstream` (PSL check performed by the node).
- `launch_origins` (max 128): every member's HTTPS shell origins of any kind, including `frame_origins`.
- `shells`: per-member breakdown so a tab session originated in a pane knows which member's launch origin to use.
- `product`: `null` for free companions (and until licensed companion entitlements land in T36.18 / T31.21).
- `node_facts` (optional): whether this companion may read [node facts](#18-node-facts-optional). A node that doesn't know the call leaves it out.

#### `Ended` (`GET /api/v1/companions/self/ended-sessions?since=<cursor>`, [`ended-sessions.schema.json`](schemas/ended-sessions.schema.json))

```json
{
  "node": "pi-01",
  "cursor": "1795860000:42",
  "more": false,
  "ended": [
    {"sid": "aBcDeFgHiJkLmNoPqRsTuV", "at": 1795859940, "reason": "signed_out"}
  ]
}
```

At most 500 entries per response, oldest first. Without `since`, returns the last 24 hours. Each member retains entries for 24 hours for sessions whose tickets it signed; a cursor older than 24 hours answers `410 cursor_expired`. Valid `reason` values: `signed_out`, `expired`, `revoked`, `password_changed`, `role_changed`, `user_disabled`, `user_deleted`.

#### `Introspect` (`POST /api/v1/companions/self/introspect`)

Answers `{"active": false}` unless the submitted bearer token is a live WrenDNS API token whose **only** scope is `companion:<id>:<max_role>` for the calling companion (a token refused everywhere else on the node). When active:
```json
{"active": true, "sub": "token:tok_01", "owner": "user:usr_01", "name": "ci-runner", "role": "viewer", "exp": 1798452000}
```

#### Companion Block Entries (`block:write`, `API-912`, `ADR-1139`)

Companions granted the opt-in `block:write` scope (never granted by default) can create, list, replace, and delete time-limited DNS block entries:

- **`GET /api/v1/companions/self/blocks`** and **`GET /api/v1/companions/{id}/blocks`** (admin): return `{"companion": string, "blocks": [CompanionBlockEntry], "limit": 500}` (`Cache-Control: no-store` on `/self/blocks`).
- **`PUT /api/v1/companions/self/blocks/{entry}`**: `{entry}` matches `^[a-z0-9][a-z0-9._-]{0,63}$` without `..`. Body:
  ```json
  {
    "domain": "bad.example.net",
    "reason": "C2 beacon observed on workstation",
    "forMinutes": 60,
    "devices": [],
    "groups": []
  }
  ```
  `reason` is required (1–200 Unicode characters, no control, bidi, or format characters). Give either `expires` (RFC 3339) or `forMinutes` (1–43,200), not both; when omitted, defaults to 24 hours. `action`, if sent, must be `"block"`. `devices` and `groups` default to `[]` (everyone); `null` is treated as absent.
- **`CompanionBlockEntry`:** `{"entry", "id": "c-<id>-<entry>", "companion", "domain", "reason", "devices"?, "groups"?, "expires": rfc3339, "expiresInSeconds", "created"?}`.
- **`DELETE /api/v1/companions/self/blocks/{entry}`** and **`DELETE /api/v1/companions/{id}/blocks/{entry}`** (admin): `204`. **`DELETE /api/v1/companions/{id}/blocks`** (admin): `{"companion": string, "removed": int}`.
- **Limits & refused names:** 500 active entries per companion (counting toward 1,000 total quick rules); 60 `PUT`/`DELETE` requests per minute per token (per receiving node, `429 rate_limited` with `Retry-After`, counted before JSON body parsing). Refuses the root, single-label TLDs, reverse lookup names (under `in-addr.arpa` or `ip6.arpa`), two-label `.arpa` names such as `home.arpa`, 2-label ccTLD/shared-hosting public suffixes, `localhost`/`*.localhost`, `wrendns.internal`/`*.wrendns.internal`, `device_domain`, node names, `public_url`, `companion_origins`, cluster member hostnames, the cluster's WrenDNS Cloud names, the API certificate's non-wildcard names, and their ancestors. One entry takes at most 32 `devices` and `groups` together (`422 invalid_config`). Block writes are refused while the cluster is pinned (`409 cluster_pinned`), while its configuration comes from Git (`409 gitops_managed`), and while the primary has no lease (`503 unavailable`).
- **Isolation & audit:** Entries are stored as quick rules (`created_by = "companion:<id>"`, `match = "subdomains"`). Ownership checks compare `created_by` exactly (preventing hyphenated-ID prefix collisions). Non-admin callers receive `403` on `/api/v1/rules/{id}` for any `c-`-prefixed ID. Adds, removals, and expiries emit `companion.block.add`, `companion.block.remove` (with `"via": "companion.removed"` when deleting a companion removes its entries), and `companion.block.expire`.

---

## 4. Endpoints on the Companion

All companion contract paths live under `/.well-known/wrendns-companion/v1/`. They MUST be routed before any single-page application fallback and without redirects, and MUST return `404` when the raw request path is non-literal (e.g. contains `%2E` or `%2F`).

| Method and Path | Caller | Request | Response | Error Codes |
|---|---|---|---|---|
| `GET manifest` | Node discovery | none | `Manifest` (max 16 KiB) | none (a manifest with mistakes -> node `bad_manifest`; a body that is no companion manifest -> `link_hint`) |
| `GET health` | Node probe (30 s) | none | `Health` (HTTP 200, max 1 KiB, within 2 s) | none |
| `POST revoke` | Node (empty body) | empty (0 bytes) | `204` immediately; refreshes `self` + `keys` | none |
| `GET embed?route=...&theme=...` | Shell iframe | Query params | Static HTML (no inline script) | none |
| `GET launch?return=...&route=...` | Shell new tab | Query params | Static HTML (no inline script); refuses `step_up=1` with *"Start this from `<label>`'s own page"* | none (`step_up=1` refused) |
| `GET frame-origins` | Companion pages | none | `{"frame_origins": [Origin]}`, `Cache-Control: max-age=60` | none |
| `GET session` | Companion pages | none | `Session`, `Cache-Control: no-store`, no CORS | 403 `origin_refused` |
| `POST pre-session` | Companion pages | `PreSessionRequest` | `PreSessionAnswer` + sets binding cookie | 400 `bad_request`, `bad_return`, `bad_route`; 403 `origin_refused`, `not_registered`, `no_session`; 429 `rate_limited` (`Retry-After`) |
| `POST handoff` | Companion pages | `{"ticket"}` or `{"confirm", "pending"}` | `HandoffAnswer` + sets session cookie; `409 LocalChoice`; `204` for `keep_local` | Section 9.4 table; 400 `bad_request`; 403 `not_registered` |
| `POST callback` | Node launch view (`application/x-www-form-urlencoded`) | `ticket=<jws>` | Generated HTML page holding escaped `data-ticket` | 400 `bad_request`, 403 `origin_refused`, 403 `not_registered` (small HTML page) |
| `POST end` | Companion pages | `{"sid": string}` | `204` always (clears matching `wrendns` session cookie) | 400 `bad_request`, 403 `origin_refused` |
| `POST insight` (optional, Proposed) | Node, signed | `{"request": string}` | `Insight` (max 8 KiB, within 1 s), [Section 21](#21-what-a-companion-knows-about-a-device-or-a-domain-optional) | 21.3 table; 404 from a companion that doesn't offer it |

### 4.1 Manifest (`GET manifest`, [`manifest.schema.json`](schemas/manifest.schema.json))

Maximum size 16 KiB. Unknown fields are ignored; invalid optional fields are dropped and reported in `Discovery.manifest_errors`.

| Field | Type | Required | Rule |
|---|---|---|---|
| `schema` | string | yes | `"wrendns.companion.manifest/1"` |
| `contract` | int | yes | Highest contract major spoken (`1`) |
| `id` | string | yes | `^[a-z][a-z0-9-]{1,31}$` (proposed registry `id`) |
| `name` | string | yes | 1–64 chars (proposed `label` if ASCII label rule passes) |
| `version` | string | yes | 1–32 printable ASCII chars |
| `publisher` | string | yes | 1–64 chars, displayed as plain text |
| `pages` | array | yes | 1–16 objects `{id: ^[a-z][a-z0-9-]{0,31}$, label: ^[A-Za-z0-9 _.&()-]{1,32}$, path: starts with /, <= 256 bytes, no ? or #}` |
| `section_hint` | string | no | One of `Monitor`, `Devices`, `Filtering & DNS`, `System`, `Companions` |
| `icon_hint` | string | no | One of the published node icon names below |
| `open_hint` | string | no | `"link"`: offers the app as a link only (below) |
| `roles` | object | no | `{"viewer", "operator", "admin"}` -> display role names (preview only) |
| `product` | string | no | `^[a-z][a-z0-9.-]{1,63}$` for licensed companions ([Section 14](#14-licensed-companions-and-entitlements)) |
| `request_headers`, `blocked_paths` | arrays | no | **Stage 2 (B4 pass-through)** — optional extra `x-*` request headers and blocked path prefixes |

**Published `icon_hint` names:** `dashboard`, `queries`, `explain`, `anomalies`, `clients`, `groups`, `networks`, `lists`, `upstreams`, `names`, `rules`, `cluster`, `settings`, `search`, `sun`, `moon`, `auto`, `menu`, `pause`, `cache`, `book`, `logout`, `analyze`, `traffic`, `map`, `world`, `heatmap`, `flow`, `wall`, `bell`, `inbox`, `health-healthy`, `health-degraded`, `health-severe`, `health-info`, `workload`, `x`, `chevron-right`, `chevron-down`, `check`, `alert`, `star`, `up`, `down`, `router`, `cmdb`, `inventory`, `wrench`, `film`.

**`open_hint`:** an app that has no use for the sign-in through WrenDNS may send `"link"`. The registration form then offers to add it as a link ([Section 10.1](#101-open-mode-selection-matrix)). It is an offer: the administrator decides, and nothing else is a valid value. There is no hint for more access.

### 4.2 Health (`GET health`, [`health.schema.json`](schemas/health.schema.json))

```json
{"status": "ok", "version": "1.4.0", "time": "2026-11-29T10:00:00Z"}
```

- MUST answer HTTP `200` within 2 s and <= 1 KiB — including when `status` is `"degraded"` or `"down"`. Any non-200 status, redirect, or non-matching body is treated by the node as unavailable (`bad_health_answer`).
- Unauthenticated and reveals no sensitive data.
- `reason` (optional) MUST match `^[a-z0-9_]{1,64}$`. Standard contract reason codes: `poll_failing`, `pairing_needed`, `token_refused` ([Section 6.2](#62-companion-token-reactions)).
- `time` (optional, RFC 3339 UTC) drives the node's > 5 s clock-skew warning.
- `insight` (optional, Proposed): the kinds of subject that the companion answers questions about, `["device", "domain"]` or one of them ([Section 21](#21-what-a-companion-knows-about-a-device-or-a-domain-optional)). Without it the node never asks. A value that the node doesn't know is ignored, and a field of a wrong form counts as not there; neither changes the state.

### 4.3 Companion Auth Endpoint Shapes ([`endpoints.schema.json`](schemas/endpoints.schema.json))

- **`PreSessionRequest`:** `{"purpose": "signin" | "step_up", "mode": "frame" | "tab", "return"?: Origin, "route"?: string, "action"?: string, "reason"?: string, "require_second_factor"?: bool}`. `return` and `route` are valid ONLY when `mode: "tab"` (else `400 bad_request`); `action`, `reason`, `require_second_factor` ONLY when `purpose: "step_up"` (else `400 bad_request`). Server validates `return` against `launch_origins` (`400 bad_return`) and `route` by the route rule (`400 bad_route`). `purpose: "step_up"` requires a live `wrendns` session (`403 no_session`). Disabled/removed companions answer `403 not_registered`.
- **`PreSessionAnswer`:** `{"nonce": string, "expires_in": 120 | 600, "companion_id": string, "label": string, "session": {"source": "none" | "local" | "wrendns", "name"?: string}}`.
- **`HandoffAnswer`:** `{"source": "wrendns", "name": string, "sid": string, "role": string, "expires_at": rfc3339, "route"?: string, "return"?: Origin}`. `role` is the companion's mapped role name; `name` falls back to `sub` when `name` is not released. In `mode: "tab"`, both `HandoffAnswer` and any error response (when the pre-session was found) include `route` and `return`.
- **`LocalChoice`** (`409 local_session`): `{"error": string, "code": "local_session", "pending": string, "label": string, "local_name": string, "wrendns_name": string, "expires_in": int}` (sent ONLY after all 11 ticket checks pass).
- **`Session`** (`GET session`): `{"companion_id": string, "label": string, "source": "none" | "local" | "wrendns", "name"?: string, "sid"?: string, "role"?: string}`.
- **`POST end`:** `{"sid": string}` ends THIS browser's session only if `source === "wrendns"` and `session.sid === sid`, clears the `__Host-` session cookie, and answers `204`.
- **`POST revoke`:** Empty body (0 bytes; [`revoke.schema.json`](schemas/revoke.schema.json)). Has no authority of its own; returns `204` immediately and triggers a refresh of `self` and `keys` from every member on the current member list (rate-limited to at most once per minute).

---

## 5. The Handoff Ticket and Verification Order

### 5.1 Envelope

A handoff ticket is a compact JWS (RFC 7515) of at most **4,096 bytes**. Its protected header MUST be **exact** (no extra members such as `jku`, `x5u`, `jwk`, `crit`, or others):

```json
{"alg": "EdDSA", "typ": "wrendns-companion-ticket+jwt", "kid": "<kid>"}
```

### 5.2 Claims ([`ticket-claims.schema.json`](schemas/ticket-claims.schema.json))

| Claim | Type | Present | Meaning | Verification |
|---|---|---|---|---|
| `iss` | string | always | `wrendns:reg:<registry_id>` | Equals pairing bundle `issuer` |
| `aud` | string (never array) | always | `wrendns-companion:<id>` | Equals companion's own `id` |
| `node` | string | always | Signing member name | Key `kid` belongs to `node` AND `node` is in `members` |
| `via` | string | always | `"lan"` in v1 | Must equal `"lan"` |
| `kind` | string | always | `"user"` | Must equal `"user"` |
| `tenant` | string (`^[A-Za-z0-9._-]{1,64}$`) | linked cluster only | Cloud tenant ID, byte-for-byte | Checked by P4 rule ([Section 7.4](#74-user-key-and-tenant-rule-p4)) |
| `sub` | string | always | `user:<user_id>` (never reused) | Part of user key `(iss, sub)` |
| `name` | string (1–64 chars) | when `claims` includes `name` | Unique current username; may change | Display only; fallback to `sub` |
| `email` | string | when `claims` includes `email` | User email | Display only; never keyed |
| `role` | string | always | `viewer`, `operator`, or `admin` | Valid preset; mapped via companion role table |
| `perms` | array of `"<kind>:<verb>"` | always (empty for preset) | ADR-1049 custom-role permissions | Optional |
| `amr` | non-empty array of strings | always | `pwd`, `otp`, `oidc`, `mfa` (RFC 8176) | Audit / policy as needed |
| `auth_time` | int (NumericDate) | always | When node session was created | `auth_time <= iat + 10` |
| `sid` | string (22 b64u) | always | `b64u(SHA-256("wrendns/companion/sid/v1" ‖ registry_id ‖ companion_id ‖ session_id)[0..16])` | Ties companion session |
| `session_exp` | int (NumericDate) | always | Latest end of node session | `session_exp > now` |
| `purpose` | string | always | `"signin"` or `"step_up"` | Equals pre-session `purpose` |
| `step_up_at` | int (NumericDate) | when `purpose == "step_up"` | When node step-up dialog verified user | Action enforces window |
| `step_up_amr` | non-empty array of strings | when `purpose == "step_up"` | `["pwd"]`, `["pwd","otp"]`, `["oidc"]`, or `["oidc","mfa"]` | Action enforces `otp`/`mfa` |
| `step_up_action` | string (1–64 printable ASCII) | frame `step_up` with `action` only; NEVER in tab | Opaque companion action string | When present, equals pending step-up record's `action` |
| `nonce` | string (22 b64u) | always | Pre-session nonce | Check 8 |
| `iat`, `exp` | int (NumericDate) | always | `exp = iat + 60` | Check 6 |
| `jti` | string (22 b64u) | always | Single-use identifier (128 random bits) | Check 7 |

`cip`, `htm`, and `htu` MUST NOT appear in a v1 handoff ticket. Unknown claims are ignored.

### 5.3 Normative 11-Step Verification Order

Companions MUST execute these checks **in exact order**. The first failing check determines the HTTP status and error code (tested by [`vectors/ticket-vectors.json`](vectors/ticket-vectors.json)):

1. **Envelope & header (`400 ticket_invalid`):** Ticket is a UTF-8 string <= 4,096 bytes, has exactly three base64url parts, valid JSON header and payload, and header has **only** keys `alg === "EdDSA"`, `typ === "wrendns-companion-ticket+jwt"`, and non-empty string `kid`.
2. **Key lookup (`401 ticket_key`):** `kid` exists in the companion's key set. If missing, refresh `keys` once (at most once per minute; parallel requests to each member, 2 s timeout per member, 3 s total cap) and check again.
3. **Key-to-node binding & membership (`401 ticket_key`):** The JWK's `node` equals the payload's `node` claim, AND that `node` is on the current member list.
4. **Signature (`400 ticket_invalid`):** The Ed25519 signature over `<part0>.<part1>` verifies under the JWK's public key.
5. **Core claims & types (`400 ticket_invalid`):** `iss` equals pairing bundle `issuer`; `aud` is a string (not an array) equal to `wrendns-companion:<companion_id>`; `via === "lan"`; `kind === "user"`; `role` in `["viewer", "operator", "admin"]`; `cip`/`htm`/`htu` absent; all required claims present with valid types and formats (`step_up_at` and `step_up_amr` required when `purpose === "step_up"`).
6. **Time & skew (`401 ticket_time` then `401 ticket_expired`):** With **10 s leeway on both sides**:
   - First check clock skew: `iat <= now + 10` AND `auth_time <= iat + 10` — else `401 ticket_time`.
   - Next check freshness: `exp >= now - 10` AND `exp - iat <= 60` AND `session_exp > now` — else `401 ticket_expired`.
7. **Replay (`401 ticket_replayed`):** `jti` has not been seen before. Record `jti` in a cache shared across all companion instances until `max(exp + 10, now + 80)`. Checking `jti` before `nonce` guarantees a duplicate POST of the same ticket returns `ticket_replayed`.
8. **Pre-session & nonce (`401 ticket_nonce` or `401 presession_expired`):** Look up `nonce` bound to this request's `__Host-wrendns_companion_pre` cookie:
   - Unknown, already used, missing binding cookie, or owned by another browser's binding cookie -> `401 ticket_nonce` (**MUST NOT** consume another browser's pre-session).
   - Owned by this browser's binding cookie, but already ended (remembered for 10 min) -> `401 presession_expired` (include `route` and `return` if `mode === "tab"`).
   - Owned by this browser's binding cookie and live, but `pre.purpose !== claims.purpose` -> consume pre-session and answer `401 ticket_nonce`.
   - Otherwise, consume the matching pre-session (whatever fails in checks 9–11).
9. **Tenant rule P4 (`403 ticket_tenant`):** Enforce the tenant rule of [Section 7.4](#74-user-key-and-tenant-rule-p4).
10. **Step-up subject & action (`403 ticket_subject`):** When `purpose === "step_up"`: browser MUST hold a live `wrendns` session with the exact same user key `(iss, sub)` and `sid`; and **when the ticket carries `step_up_action`**, it MUST equal the pending step-up record's `action`. The effective action recorded on the session is ALWAYS taken from the pending step-up record (never invented from the ticket or a URL). A step-up ticket NEVER mints a session.
11. **Revocation & poll reach (`401 session_ended`, then `503 poll_failing`):**
    - If a remembered `ended` entry exists for `claims.sid` with `at >= claims.iat` -> `401 session_ended`.
    - If the poll for `claims.node` is failing, or `claims.node` refuses the companion token ([Section 6.2](#62-companion-token-reactions)), or the companion is in `pairing_needed` -> `503 poll_failing`.

The `jti` cache, pre-session store (including pending replacements and pending step-up records), and remembered `ended` store MUST be shared across every instance of a multi-replica companion.

---

## 6. Keys, Members, Majority Merging, Token Rotation, and Pairing

### 6.1 `Keys` ([`keys.schema.json`](schemas/keys.schema.json))

```json
{
  "schema": "wrendns.companion.keys/1",
  "node": "pi-01",
  "keys": [
    {"kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "...", "alg": "EdDSA", "use": "sig", "node": "pi-01", "status": "current"},
    {"kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "...", "alg": "EdDSA", "use": "sig", "node": "pi-02", "status": "current"}
  ],
  "members": [
    {"node": "pi-01", "api": ["https://pi-01.home.example.net:8443"], "tls_pins": ["webpki"]},
    {"node": "pi-02", "api": ["https://pi-02.home.example.net:8443"], "tls_pins": ["spki_sha256:..."]}
  ],
  "time": "2026-11-29T10:00:00Z"
}
```

- `kid`: first 16 bytes, unpadded base64url (22 chars), of `SHA-256(raw_32_byte_ed25519_public_key)`.
- `status`: `"current"`, `"next"` (announced 24 h before signing), or `"retiring"` (kept 24 h after last use). **Any key in the set verifies tickets** if its `node` is a current member; `status` is for display only.
- Bounds: <= 3 keys per member, <= 32 members, <= 4 `api` origins and <= 2 `tls_pins` (`webpki` or `spki_sha256:<43-char-b64u>`) per member.
- **`api` order and use (additive, still v1):** `api` is ordered by the member's preference. A companion SHOULD try a member's origins in the listed order, and SHOULD remember the last origin that worked for each member and try it first the next time, only while that origin is still in the member's current `api` list. A companion MUST call only origins in a member's current `api` list, and MUST forget a remembered origin as soon as it is no longer listed (so removing an origin from a node stops the companion's bearer token going there). Every origin of a member reaches the same TLS key set, the one in that member's `tls_pins`. A match of an `spki_sha256` pin authenticates the member whatever the origin's host, so an IP-literal origin (`https://192.0.2.11`, `https://[2001:db8::7]`) is valid; with only `webpki`, the origin's host MUST be covered by the member's certificate.
- **A shared name (additive, still v1):** the last origins in a member's `api` MAY be ones that other members list too, such as one name for the whole cluster. A call to such an origin can reach any of those members, and with `webpki` the pins do not show which. A member's own origins come before the shared ones.
- **Which member answered (MUST):** `self`, `self/keys` and `self/ended-sessions` answers carry `node`. A companion MUST check that `node` is the member it called. If it is not, the answer is not that member's: the companion MUST NOT use it for that member (not its keys, not its vote, not its ended sessions or cursor, not as a successful poll), and MUST try the member's next origin. When no origin gives the member's own answer, the member counts as unreachable.
- *Informative: what this check is for.* `node` is the member's own statement, and nothing in the answer proves it. The check finds a call that was led to the wrong member. It does not protect against a member that lies: every member receives the companion's token and could answer for another one at a shared origin. An answer signed with the member's key would close that; it is a possible later addition to this contract, and no node sends one today.
- *Informative: how a node derives its origins.* In order, at most four: the node's own `[api] companion_origins` list (set by the operator, for a companion whose resolver cannot reach the derived names); the names it works out from its own certificate and settings (a one-label wildcard name `*.<rest>` in the certificate becomes `<node name>.<rest>`, where `<node name>` is the node's own name (`[node] name`, or the host name) and not its cluster node ID; then `<node name>.<device_domain>` with the same own name); then the other certificate names, the addresses and `<member>.local`, where `<member>` is the member's `node` value (the cluster node ID in a cluster); and last what it shares with another member, with the `https` `[api] public_url` as the last one. An origin of the `companion_origins` list counts as shared only when every member has it in that list. A node without other members lists its `public_url` second. When there are more than four, `.local` is left out first, and then the last names and addresses that the node worked out: the `public_url` keeps its place, and only four `companion_origins` leave no room for it. A companion MUST NOT rely on this derivation, only on the list it receives.
- **Pin rotation:** A member using `spki_sha256` announces its next pin in `tls_pins` at least 24 h before serving the new certificate key.
- **Per-member key merging (MUST):** The trusted keys for member `N` come **only** from `N`'s own `/self/keys` answer (or `N`'s last stored answer / pairing bundle when `N` is unreachable). Keys reported by another member for `N` MUST be ignored.
- **Majority rule for member list & `Self` (MUST):** An answer from member `N` counts only if `N` appears in its own `members` list. Two member lists are equal when identical after sorting by `node`. The companion adopts a new `members` list — or changes any field of `Self` (`enabled`, `frame_origins`, `launch_origins`, `shells`, `label`, `min_role`) — ONLY when a strict majority (`> floor(current_members.length / 2)`) of members on its current list return that exact value. (On a 1-member cluster, 1 is the majority; on a 2-member cluster removing 1 member has no strict majority, so the admin supplies a new pairing bundle.) A removed member's keys leave the key set immediately upon adopting the new list.
- **Refresh schedule:** Hourly, on unknown `kid` (<= 1/min, 2 s/member parallel, 3 s total), and on `POST revoke` (<= 1/min). At startup, if no member is reachable, load the last stored key set or the pairing bundle.

### 6.2 Companion Token Reactions

Every call to a node carries `Authorization: Bearer <token>`:

| Node Response | Required Companion Action |
|---|---|
| `401 token_rotated` | Call `POST /api/v1/companions/self/token/rotated` once with the old token on a member of the current/new list, persist the returned `token` as a secret, and retry. Also do this after accepting a member list that dropped a member. A `503` to that call means that no token was handed out: try again, also on another member. After no answer or a `504`, try again too: if the token was handed out, the answer is `409`. |
| `409 token_already_pulled` | Old token was raced by a removed node. If another instance of the companion pulled the new token, use that one, as after a pull of your own. Otherwise stop calling the node and enter `pairing_needed` for good. |
| `401 token_invalid` | This member refuses the token: it was replaced, or the cluster's primary does not know it. Judge it by all members, as described below. |
| `503 unavailable` | This member can't check the token now: it is behind, or the cluster's primary gives no answer. It says nothing about the token, so it is not a refusal. Try again after `Retry-After`, also on another member. The 15-minute rule of [Section 7.3](#73-session-lifetime-and-ended-sessions-poll-duty) goes on as with a member that doesn't answer. |
| `401 companion_disabled` | Companion is disabled in WrenDNS (pairing token is kept so re-enabling restores access without re-pairing). Do not enter `pairing_needed` or stop polling permanently. |
| `401 companion_removed` | When a majority of reachable members answer `companion_removed`: set `frame-ancestors 'none'`, end all ticket-made sessions, drop pending records, refuse `handoff` with `403 not_registered`, stop polling, and keep companion data. |

**A refused token is judged by all members (MUST).** One member can be wrong about the token, so one refusal does not end the pairing:

1. On the first `token_invalid`, ask every member (for example with `GET /api/v1/companions/self/keys`) and count. A member **refuses** the token when it answers `401 token_invalid` or `401 companion_removed`. It **accepts** the token when it answers with a `2xx`, `403 companion_token_refused` or `401 companion_disabled` (it knows the token), and only when the answer is certainly its own: the answer names it in `node`, or it came over an origin that no other member lists. Any other answer says nothing about the token. A member that has said nothing counts as **neither**.
   - **Rounds:** ask all members in one round, at most once a minute, and again for as long as a refusal stands. The last word of each member stands while it is asked again. It MUST NOT be cleared first, or a refusing member would take sign-ins for a moment. A member that gives no answer, or a `5xx`, in two rounds in a row counts as neither from then on; one missed round changes nothing. Silence does not end a member's **own** refusal in steps 4 and 5.
2. Enter `pairing_needed` when at least as many members refuse the token as accept it. A tie counts as refused.
3. Otherwise go on calling, the refusing member too, so that the companion sees when it accepts the token again.
4. From the first refusal until each member that refused the token itself accepts it, report health `{"status": "degraded", "reason": "token_refused"}` (or another reason that is more severe).
5. The refusing member takes no new sign-ins **at once**: tickets and confirms from it are answered `503 poll_failing` (check 11). Only an answer in which **that member accepts** the token ends this (or another token, or its removal from the member list). A member that refuses and then gives no answer still takes no sign-ins, so there is no gap before the 15-minute rule. Its running sessions go on until the 15-minute poll-failing rule of [Section 7.3](#73-session-lifetime-and-ended-sessions-poll-duty) ends them.
6. **Patience:** only after a rotated token that the companion pulled itself, it MAY wait at most **10 minutes** from the pull before step 2 applies, because members learn of the token one after another. Steps 4 and 5 apply during that time. Patience MUST NOT delay the reactions to `companion_removed` and `companion_disabled`.
7. A refusal carries no `node`. When it came over an origin that more than one member lists, it does not show which member refused: try the member's next origin. If there is no other answer, it counts in step 2 only while no member accepts the token, and steps 4 and 5 apply to the member that was called. But it is not that member's own refusal: once the member has given no answer of its own and drawn no such refusal in two rounds in a row, it lapses for steps 4 and 5 too. Otherwise a member that is reachable only over a shared name would stay blocked for good.

*Informative: a companion built to the earlier text* stopped at the first `token_invalid`. It still works: it asks for a new pairing bundle sooner than it has to. The list of origins has the same form and limits as before, and a new health `reason` needs no change on either side.

In **`pairing_needed`**: keep last good `frame-ancestors` and keys, immediately refuse new tickets/confirms with `503 poll_failing` (because no ended-sessions poll can run), report health `{"status": "degraded", "reason": "pairing_needed"}`, and wait for a companion admin to import a new pairing bundle.

**Trying the same token again (MAY).** While in `pairing_needed`, a companion MAY ask all members once more with the token it has: one round of `GET /api/v1/companions/self/keys`, 5 to 15 minutes after the last one, at a random moment in that time. It leaves the state only when a strict majority of its current members (`> floor(members.length / 2)`) accepts the token in answers that name their node. When a strict majority answers `401 token_rotated`, each at an origin that no other member lists, the token was rotated in the meantime: pull it once, as in the table above, and leave the state with the new token. It makes no other call in this state. It MUST NOT try again after a majority answered `companion_removed`, or after `token_already_pulled`.

### 6.3 Pairing Bundle (`wrendns.companion.pairing/1`, [`pairing-bundle.schema.json`](schemas/pairing-bundle.schema.json))

```json
{
  "schema": "wrendns.companion.pairing/1",
  "contract": 1,
  "companion_id": "xdr",
  "label": "XDR",
  "issuer": "wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw",
  "token": "wdt_example_secret_token_value",
  "upstream": "https://xdr.home.example.net",
  "members": [
    {"node": "pi-01", "api": ["https://pi-01.home.example.net:8443"], "tls_pins": ["webpki"]}
  ],
  "jwks": {
    "keys": [
      {"kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "...", "alg": "EdDSA", "use": "sig", "node": "pi-01", "status": "current"}
    ]
  },
  "frame_origins": ["https://pi-01.home.example.net"],
  "launch_origins": ["https://pi-01.home.example.net", "https://192.0.2.11:8053"],
  "shells": [
    {"node": "pi-01", "frame": ["https://pi-01.home.example.net"], "launch": ["https://pi-01.home.example.net", "https://192.0.2.11:8053"]}
  ],
  "created_at": "2026-11-29T10:00:00Z"
}
```

The bundle contains the secret `token` and MUST be stored encrypted/protected as a secret. Stage 2 adds optional `prefix_shape`, which v1 companions ignore.

---

## 7. Pre-Sessions, Sessions (P1), Step-Up (P2), User Key (P4), Cookies, and Polling

### 7.1 Pre-Session Rules

Every ticket — first frame load, `reauth`, `step_up`, and `tab_signin` — MUST be bound to a fresh 16-byte random nonce obtained from `POST /.well-known/wrendns-companion/v1/pre-session` (P2).

| `purpose` and `mode` | `expires_in` | Reason |
|---|---|---|
| `signin`, `frame` | `120` s | Automated message handoff |
| `signin`, `tab` | `600` s | Interactive node sign-in + MFA may intervene |
| `step_up`, `frame` or `tab` | `600` s | Interactive step-up dialog or OIDC re-login |

- **Browser binding cookie:** `__Host-wrendns_companion_pre=<32-byte-b64u>; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=1800` (30 minutes). Created when absent and **refreshed on every `pre-session` and `handoff` call**.
- **Remembered ended pre-sessions:** An ended pre-session (expired by time or evicted by the 8-per-binding limit) is remembered (nonce, binding, `mode`, `return`, `route`) for **10 minutes** after it ended so a late ticket receives `401 presession_expired` (with `route` and `return` for tabs) rather than `ticket_nonce`. Remembered entries have their own cap of 10,000 (oldest evicted first) and do not count toward live caps.
- **Limits:** At most **8 live pre-sessions per binding** (oldest evicted into remembered ended store); at most **60 calls/minute per client IP** (IPv6 counted by `/64`; answered `429 rate_limited` with `Retry-After`); at most **10,000 live pre-sessions globally** (when full, refuse the busiest client address / `/64` with `429 rate_limited` rather than evicting other users' live pre-sessions).
- Pages MUST NOT log the nonce or send it anywhere except `hello`, `reauth`, `step_up`, and the `#/c-launch/<id>` shell route.

### 7.2 One Session Per Browser (P1 Rules 1–8)

1. **Single session:** A companion holds at most one session per browser, marked `source: "local"` or `source: "wrendns"`. A `wrendns` session records `node`, `sid`, user key `(iss, sub)`, and (for tabs) `return`.
2. **Replacing a `wrendns` session:** A verified ticket for a different user key or `sid` replaces an existing `wrendns` session immediately.
3. **Updating in place:** A verified ticket for the same user key and `sid` updates the live session in place (`name`, `role`, `perms`, `amr`, `auth_time`, `session_exp`, and step-up fields) without rotating the session cookie, so concurrent tabs keep working.
4. **Local session protection (no silent replacement):** When `handoff` verifies all 11 checks while the browser holds a `local` session:
   - Do **not** delete the local session.
   - Store a single-use **pending replacement** for this browser binding (random 22-char `pending` id, 5-minute TTL, one per binding — a newer verified ticket replaces the older pending record and invalidates its `pending` id), capturing `sid`, `node`, `iat`, `session_exp`, verified claims, and `route`/`return`.
   - Answer `409 local_session` with `LocalChoice`.
   - Only the embed entry (in a frame) and the callback page (in a tab) show: *"You are signed in to `<label>` as `<local_name>`. Continue as `<wrendns_name>`, signed in through WrenDNS?"* with **Continue** and **Cancel**.
   - **Continue** posts `POST handoff {"confirm": "replace_local", "pending": "<id>"}`. The server verifies `pending` is still the live id (else `409 nothing_pending`), `session_exp > now` (else `401 ticket_expired`), and re-runs check 11 (`401 session_ended` or `503 poll_failing`, dropping pending), then atomically deletes the local session and mints the `wrendns` session. A failed or late ticket NEVER destroys the local session.
   - **Cancel** posts `POST handoff {"confirm": "keep_local", "pending": "<id>"}`, which drops the pending record if present and ALWAYS returns `204`. In a frame, offer *"Open `<label>` in a new tab"* via `open_tab`.
   - After `nothing_pending`, the embed entry reloads itself (`location.reload()`); the callback page navigates back to `launch`.
5. **Local sign-in availability and framing:** Local sign-in replaces any session and MUST stay reachable when no WrenDNS node is reachable. Local sign-in, first-run, password, and MFA views MUST NEVER render in a frame: (a) document loads for those routes MUST return `frame-ancestors 'none'`; (b) an embedded document (`window.parent !== window`) MUST NOT route to those views or display password/code inputs (use `reauth`/`step_up` instead).
6. **Embedded session headers and frame redirect:** Embedded application documents send `WrenDNS-Embedded: 1` and `WrenDNS-Sid: <sid>` on every call to the companion's application API (NEVER on `/.well-known/wrendns-companion/`). The server MUST answer `409 local_session` when the browser holds a local session and `409 session_changed` when the browser holds a `wrendns` session with a different `sid`.
   - On `409 local_session`, the embedded application document does NOT call `reauth`; it calls `location.replace('/.well-known/wrendns-companion/v1/embed?route=' + encodeURIComponent(currentRoute))` so the embed entry runs S1/S11.
   - On `409 session_changed`, it stops and displays: *"`<label>` is now signed in as someone else in another tab. Reload to sign in again here."*
   - Any document load with `Sec-Fetch-Dest: iframe` arriving with a local session MUST answer `303` to `/.well-known/wrendns-companion/v1/embed?route=<encoded path+query>`.
7. **Tab indicator and local-account isolation:** A top-level tab with a `wrendns` session MUST display an unhideable banner *"Signed in through WrenDNS as `<name>`"*. Its local Sign out ends only the companion session and tells the user *"You are still signed in to WrenDNS"*. Local-account-only routes (password change, local MFA setup, recovery codes) MUST refuse a `wrendns` session with `403 local_account_only`.
8. **Last-admin exclusion:** WrenDNS-backed identities MUST NOT count toward a companion's "cannot remove last local admin" invariant.

### 7.3 Session Lifetime and Ended-Sessions Poll (Duty)

- **Hard maximum lifetime:** A ticket-made session ends at the earliest of: `session_exp` from the latest ticket; the companion's own hard cap, which **MUST be <= 12 hours** from the session's first ticket (8 hours for WrenCMDB); `signed_out` message (`POST end`); a matching `ended` entry; the poll-failing rule; or companion sign-out.
- **Polling duty:** While a companion holds ANY live ticket-made session, pending replacement, or pending step-up record, it MUST poll `GET /api/v1/companions/self/ended-sessions?since=<cursor>` on every member on its list at least every **5 minutes** and at most every **1 minute** (per-member cursor). Immediately follow `more: true` without waiting.
- **Remembering ended entries:** An entry `{sid, at}` ends every session for `sid` whose latest ticket `iat <= at` and drops pending replacements and pending step-up records for `sid`. The companion MUST remember `(sid, node, at)` for **15 minutes** and refuse tickets or confirms for that `sid` with `iat <= at` (`401 session_ended`, check 11).
- **Poll-failing rule (15 minutes):** For each member `M`, the companion polls `M` immediately when creating the first live session, pending replacement, or pending step-up record signed by `M`. The 15-minute window counts from `max(M.last_successful_poll, M.first_active_record_at)`. If `M` has not returned a successful poll response for 15 minutes (network error, timeout, 401, or 5xx):
  - Mark `M` **failing**;
  - End every live ticket-made session whose stored `node` is `M`, and drop all pending replacements and pending step-up records from `M`;
  - Answer `GET health` with `{"status": "degraded", "reason": "poll_failing"}`;
  - Refuse every ticket or confirm from `M` with `503 poll_failing` (check 11) until `M` answers a poll successfully again.
- **After `410 cursor_expired`:** End every ticket-made session from that member whose latest `iat` is older than 24 hours, clear the cursor, and re-poll without `since`.
- `expiring {seconds}` is advisory only and never extends a session.

### 7.4 User Key and Tenant Rule (P4)

> **P4 Amendment Note:** Earlier drafts keyed users by `(tenant, iss, sub)`. Owner-confirmed point **P4** amends this to key users by **`(iss, sub)`** and **check `tenant`** rather than keying on it, so linking an existing unlinked cluster to WrenDNS Cloud does not split users into duplicate accounts.

- Key every WrenDNS user by **`(iss, sub)`** (`iss` identifies the cluster registry; `sub` is never reused).
- Record the last seen `tenant` per `iss`:
  - No tenant recorded -> ticket with `tenant`: accept and record `tenant` (cluster linked).
  - Tenant recorded -> ticket with same `tenant`: accept.
  - Tenant recorded -> ticket **without** `tenant` (unlinked) OR with a **different** `tenant`: refuse with `403 ticket_tenant` until a companion administrator explicitly accepts the tenant change in the companion's own settings.
- **Actor attribution:** Always store a structured `source` record (`iss`, `sub`, `node`) separately from `name`, display a clear source mark (e.g. `alice (WrenDNS)`), refuse new local usernames ending in that mark, and NEVER auto-link a WrenDNS user to a local account by matching `name`. Sign-in audit entries SHOULD record `node` and `amr`.

### 7.5 Role Mapping (§8.13)

The node sends only node roles (`viewer`, `operator`, `admin`) plus optional ADR-1049 `perms`. Companions own their role table and MUST NOT grant higher privilege than their table specifies:

| WrenDNS Role | CMDB Default | XDR Default |
|---|---|---|
| `viewer` | Viewer | `viewer` |
| `operator` | Operator | `analyst` |
| `admin` | Admin | `admin` |

When custom roles exist (ADR-1049), `role` is the highest built-in preset whose permissions are fully contained in the custom role (at least `viewer`), and `perms` lists the full permission set.

### 7.6 Step-Up Re-Authentication (P2)

- **Pending step-up record:** The companion's own page, holding a live `wrendns` session, calls `POST pre-session {purpose: "step_up", mode, reason, action?, require_second_factor?, return?, route?}`. The server stores `{nonce, binding, action, reason, require_second_factor}` for 600 s.
- **In a frame:** Page posts `step_up {doc_id, reason, nonce, request_id, action?, require_second_factor?}`. The shell displays the node's own dialog outside the frame quoting `reason` (*"`<label>` says: ..."*) and re-authenticates the user (password + OTP, or OIDC `prompt=login max_age=0`).
- **In a tab:** Page calls `pre-session` with `mode: "tab"`, `return`, and `route`, then navigates to `<return>/#/c-launch/<companion_id>?nonce=<nonce>&step_up=1[&second_factor=1]`. `GET launch` MUST refuse `step_up=1`. The shell shows fixed wording (*"`<label>` asks you to confirm it is you"*) and puts no `action` in the URL; after `callback` -> `handoff`, check 10 binds the step-up to the pending record's `action`, and the tab returns to `route` as a view so the user re-triggers the action.
- **Enforcement at the action:** `handoff` records `step_up_at`, `step_up_amr`, and the pending record's `action` (single-use) on the live session. The destructive endpoint checks its own freshness window (2–5 minutes recommended), consumes `action` if used, and rejects missing `otp`/`mfa` in `step_up_amr` when a second factor is required (*"This needs a second factor on your WrenDNS account."*).

### 7.7 Cookies on HTTPS

- On HTTPS, every companion session cookie (both `local` and `wrendns`) MUST be `__Host-` prefixed (`__Host-<name>; Path=/; Secure; HttpOnly; SameSite=Strict`, no `Domain`).
- On HTTPS, the companion MUST read **only** its `__Host-` session cookie and **ignore** all other cookie names (including any legacy unprefixed name). It MUST NOT refuse a request because an unprefixed cookie is present (otherwise a sibling host under the home domain could cause a permanent lockout).

---

## 8. Embed Entry, Documents, `postMessage` Protocol, and Sequences

### 8.1 Embed Entry URL & Route Validation

Frame URL: `https://<companion>/.well-known/wrendns-companion/v1/embed?route=<encoded>&theme=<light|dark>` (total URL <= 8 KiB).

- `route` (required): companion-relative URL (`path` <= 1,024 bytes, `query` <= 2,048 bytes, `fragment` <= 256 bytes), encoded once with `encodeURIComponent`.
- `theme` (optional): `"light"` or `"dark"`.

**Mandatory `route` validation (client and server):** Decode the query parameter once, then validate:
1. Starts with exactly one `/` (reject `//...`, schemes, relative paths).
2. Contains no `\` and no ASCII control character (`0x00`–`0x1F`, `0x7F`).
3. `new URL(route, location.origin).origin === location.origin`.
4. `decodeURIComponent(url.pathname).toLowerCase()` does NOT start with `/.well-known/wrendns-companion/`.
5. Byte lengths: path <= 1,024, query <= 2,048, fragment <= 256.

On failure, open the companion's first page with a notice (and `POST pre-session` returns `400 bad_route`).

- `embed` and `launch` MUST be static HTML files with no inline scripts (`script-src 'self'`).
- At top level (`window.parent === window`), `embed` makes no pre-session and immediately runs `location.replace(checkedRoute)`.
- **Embed detection:** Decided per document strictly by `window.parent !== window`, NEVER by a URL parameter. Theme is kept in memory; the scheme MAY be cached in `sessionStorage` and read ONLY when `window.parent !== window` (never written into lasting user preferences).
- **Sandbox and new tabs:** The shell iframe uses `sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-downloads"` (NO `allow-popups-to-escape-sandbox`, NO `allow-top-navigation*`, NO `allow-modals`). Because tabs opened directly from the frame remain sandboxed for life, companions MUST open their own pages in a new tab via the `open_tab` message.

### 8.2 `doc_id` and `targetOrigin`

- Every document loaded inside the frame generates a fresh random 16-byte base64url `doc_id` (22 chars) and includes it in every message.
- Before `init`: repeat `hello` every **500 ms** up to **20 times**, posting once to EACH origin in `GET frame-origins` as exact `targetOrigin` (**NEVER `"*"`**).
- After `init`: lock to `event.origin` of `init` and post only to that exact origin.
- Accept messages ONLY when `event.source === window.parent`, `event.origin` is in `frame_origins` (and equals locked `parentOrigin` after `init`), `data.wrendns === 1`, and `data.doc_id === doc_id`. Drop `handoff` unless awaiting a ticket for that `request_id` (`null` for the embed entry's initial handoff).

### 8.3 `postMessage` Protocol `wrendns.companion/1` ([`messages.schema.json`](schemas/messages.schema.json))

Every message is a JSON object `{"wrendns": 1, "type": "<type>", ...}` of at most **8 KiB**. Unknown types and oversized messages are dropped and counted.

| Direction | Type | Sent By | Fields | Rules / Limits |
|---|---|---|---|---|
| frame → shell | `hello` | Every document | `contract`, `doc` (`"embed" \| "app"`), `doc_id`, `nonce` (`"embed"` only) | Every 500 ms until `init` (max 20) |
| shell → frame | `init` | Shell (per new `doc_id`) | `doc_id`, `contract`, `companion`, `label`, `node`, `via` (`"lan"`), `route` (`{path,query,fragment}`), `route_from` (`"load"\|"menu"\|"frame"`), `theme` (`{scheme,tokens}`), `locale` | Sent before `handoff`; app doc never navigates on `init.route` |
| shell → frame | `handoff` | Shell | `doc_id`, `ticket`, `request_id` (`string \| null`) | Only after a nonce from this `doc_id` |
| shell → frame | `ticket_refused` | Shell | `doc_id`, `request_id`, `code` (closed 10-code list), `retry_after?` | Within 10 s of request |
| frame → shell | `handoff_failed` | Document receiving `handoff` | `doc_id`, `request_id`, `code` (closed 18-code list) | Companion server refused ticket; no automatic retry |
| frame → shell | `navigated` | Application document | `doc_id`, `path`, `query`, `fragment`, `title` (<= 80 chars) | <= 10/s (keep last); once immediately after `init` |
| shell → frame | `route` | Shell | `doc_id`, `path`, `query`, `fragment`, `route_from` | Shell hash changed within same companion |
| shell → frame | `theme` | Shell | `doc_id`, `scheme`, `tokens` | Live scheme/token update |
| frame → shell | `reauth` | App doc or embed | `doc_id`, `nonce`, `request_id` | <= 1/min per frame element; single-flight on 401 |
| frame → shell | `step_up` | Application document | `doc_id`, `reason` (<= 64 chars), `nonce`, `request_id`, `action?`, `require_second_factor?` | <= 1 per 30 s |
| shell → frame | `step_up_cancelled` | Shell | `doc_id`, `request_id` | User closed step-up dialog |
| frame → shell | `open_tab` | Any document | `doc_id`, `path`, `query`, `fragment` | Shell opens companion URL in unsandboxed new tab |
| frame → shell | `open_node` | Application document | `doc_id`, `route` (`"queries"\|"clients"\|"device"`), `params` | Device ID matches `^(ci\|dev)_[0-9a-f]{32}$` |
| shell → frame | `expiring` | Shell | `doc_id`, `seconds` | Warning only; save drafts |
| shell → frame | `signed_out` | Shell | `doc_id`, `sid` | Frame calls `POST end {sid}` and stops polling |

- **Contract negotiation:** `hello.contract` is highest major spoken; `init.contract` is highest major both speak.
- **On `rate_limited`:** Keep document state (do not reload), wait `retry_after` seconds, request a fresh pre-session, and retry once.
- **Current menu entry:** Longest `page.path` matching `navigated.path` at a `/` boundary (`/` matches only `/`).

### 8.4 Sequences (S1–S12)

- **S1 (First load):** Shell draws frame (`embed?route=...&theme=...`), starts 10 s timer -> embed fetches `frame-origins`, `POST pre-session {signin, frame}`, loops `hello {doc:"embed", doc_id, nonce}` -> shell sends `init`, requests ticket, sends `handoff {request_id: null}` -> embed calls `POST handoff {ticket}` -> `location.replace(checkedRoute)` (or S11 on `409 local_session`, or `handoff_failed`) -> app doc posts `hello {doc:"app", doc_id}` -> shell sends `init {route_from: "load"|"menu"}` -> app posts `navigated`.
- **S2 (In-frame navigation):** SPA route changes post `navigated`. Full page navigation/reload starts new `doc_id`, posts `hello {doc:"app"}`, receives `init {route_from:"frame"}` (no new ticket).
- **S3 (Deep link):** `#/c/<id>/<path>?<query>` -> S1 with `route_from: "load"`. MUST render as a view only (never perform a state-changing action on load).
- **S4 (Re-auth):** API returns `401` (coalesced single-flight) -> `POST pre-session {signin, frame}` -> `reauth {nonce, request_id}` -> `handoff` -> `POST handoff` -> retry API request without reloading frame. If node session ended, shell sends `ticket_refused {code:"signed_out"}` and shows node sign-in.
- **S5 (Step-up):** Live `wrendns` session calls `POST pre-session {step_up, frame, reason, action?, require_second_factor?}` -> posts `step_up` -> shell prompts user -> `handoff` -> `POST handoff` records step-up -> app invokes destructive endpoint.
- **S6 (Node sign-out):** Shell posts `signed_out {sid}` -> app calls `POST end {sid}` and shows notice. Other tabs learn via `ended-sessions` poll within 5 min.
- **S7 (Companion sign-out):** Hidden in embed mode; in a tab, ends only the companion session and tells user *"You are still signed in to WrenDNS"*.
- **S8 (Unreachable):** No `hello` within 10 s -> pane shows *"`<label>` did not answer"* with Reload and health reason (or *"has not yet learned this address of WrenDNS"* if `frame_origins` changed within 1 h and companion hasn't called `self`).
- **S9 (Handoff failed):** Frame posts `handoff_failed {code}`; strip shows text from [Section 9](#9-closed-failure-code-tables) with Reload; no automatic retry.
- **S10 (New-tab fallback):** [Section 10](#10-new-tab-fallback-p5).
- **S11 (Local session choice):** `409 local_session` -> show choice -> Continue (`replace_local`) / Cancel (`keep_local` + `open_tab`) / `nothing_pending` -> reload.
- **S12 (Session changed under open pane):** Next API call gets `409 local_session` (-> `location.replace(embed)`) or `409 session_changed` (-> stop with notice).

---

## 9. Closed Failure Code Tables

### 9.1 Companion Server Codes (`POST handoff`, `handoff_failed`, callback errors)

| Code | HTTP Status | User-Facing Text |
|---|---|---|
| `ticket_invalid` | 400 | "`<label>` could not read the sign-in from WrenDNS." |
| `ticket_key` | 401 | "`<label>` does not know this WrenDNS node's key yet. It checks every hour; an admin can give it a new pairing bundle." |
| `ticket_time` | 401 | "The clocks of WrenDNS and `<label>` differ by more than 10 seconds." |
| `ticket_expired` | 401 | "The sign-in arrived too late. Reload." |
| `ticket_nonce` | 401 | "This sign-in was not started in this browser, or was already used. Reload." |
| `presession_expired` | 401 | "The sign-in took longer than `<N>` minutes. Start again." |
| `ticket_replayed` | 401 | "This sign-in was already used. Reload." |
| `ticket_tenant` | 403 | "`<label>` belongs to another WrenDNS Cloud account, or its admin must accept the change." |
| `ticket_subject` | 403 | "The step-up was for another sign-in or another action. Try the action again." |
| `not_licensed` | 403 | "`<label>` says it has no licence." |
| `not_registered` | 403 | "`<label>` is not registered with WrenDNS, or is turned off." |
| `session_ended` | 401 | "Your WrenDNS sign-in ended or changed. Reload." |
| `poll_failing` | 503 | "`<label>` cannot reach WrenDNS to check sign-outs, so it cannot sign you in through WrenDNS now." |
| `local_session` | 409 | *(Not shown as error; render P1 `LocalChoice` prompt)* |
| `nothing_pending` | 409 | *(Not shown as error; reload embed entry or return to `launch`)* |
| `origin_refused` | 403 | "`<label>` refused a request from another page." |
| `bad_request` | 400 | "`<label>` could not read the request." |
| `internal` | 500 | "`<label>` could not sign you in." |

### 9.2 Node `ticket_refused` Codes (Closed 10-Code List)

| Code | Node Refusals Covered | Shell / Pane Behaviour |
|---|---|---|
| `signed_out` | `unauthenticated` | Show node sign-in |
| `rate_limited` | `rate_limited`, shell 1/min `reauth` limit | Companion keeps state, waits `retry_after`, retries once |
| `step_up_too_soon` | `step_up_too_soon` | "Wait half a minute, then try again." |
| `no_second_factor` | `no_second_factor` | "`<label>` needs a second factor. Turn one on in WrenDNS under your account." |
| `below_min_role` | `below_min_role` | "Your WrenDNS role does not reach `<label>`." |
| `not_licensed` | `companion_not_licensed`, `companion_needs_cloud_link` | Licence notice |
| `not_found` | `companion_not_found` | Entry removed on next refresh |
| `secrets_locked` | `secrets_locked` | "WrenDNS cannot sign in to companions until its secret store is unlocked." |
| `node_unreachable` | No node response within 10 s | "WrenDNS did not answer. Reload." |
| `internal` | All other node refusals | "WrenDNS could not sign you in to `<label>`." |

---

## 10. New-Tab Fallback (P5)

### 10.1 Open-Mode Selection Matrix

| Shell Origin | Companion | `open` | Ticket Delivery |
|---|---|---|---|
| HTTPS, same-site with companion | Trusted HTTPS name | `frame` | `postMessage` (S1) |
| HTTPS, cross-site (IP, `.local`, other domain; in `launch_origins`) | Trusted HTTPS name | `tab_signin` | Form `POST` to `callback` (below) |
| Plain HTTP | Any | `tab` | None (companion's own sign-in) |
| Any | Plain HTTP or untrusted cert | `tab` | None (companion's own sign-in) |
| Cloud relay name | Any | `home_only` | None (*"Available at home"*) |
| Any (not the Cloud relay) | Registered as a link | `link` | None: the menu entry is an ordinary link to the app's own address, in a new tab with `noopener` |

**An app that is only a link** (`link: true` on the entry) isn't a companion in the sense of this contract. It has no token, pairing bundle, scopes, claims, ticket, frame or pass-through, and needs none of the endpoints of [Section 4](#4-endpoints-on-the-companion). The node asks its address with `HEAD /` every 30 seconds, sends no credentials, and follows no redirect. Every answer below 500, and 501, counts as available. When a paired companion is made a link, its token answers `companion_removed` from then on.

### 10.2 Six-Step `tab_signin` Flow (Form POST, Never Ticket in URL)

1. Shell opens (`noopener`, `noreferrer`): `https://xdr.home.example.net/.well-known/wrendns-companion/v1/launch?return=https%3A%2F%2F192.0.2.11%3A8053&route=%2Falerts%2F4711`.
2. Static `launch` page validates `route`, calls `POST pre-session {purpose: "signin", mode: "tab", return, route}` (server verifies `return` in `launch_origins`), and navigates via `location.replace("<return>/#/c-launch/<companion_id>?nonce=<nonce>")`.
3. Shell reads `nonce`, strips it from the address bar immediately via `replaceState`, signs the user in if needed (pre-session lives 600 s), and shows a confirmation button: *"Open `<label>` (`https://xdr.home.example.net`) as `<name>`"*.
4. On click, shell requests `POST /api/v1/companions/{id}/ticket {nonce, purpose: "signin"}`, sets `<meta name="referrer" content="strict-origin">` so the browser sends the real shell `Origin` header, and submits a form `POST` (`application/x-www-form-urlencoded`, single field `ticket`) to `/.well-known/wrendns-companion/v1/callback` (shell CSP `form-action` lists enabled companion origins beside `'self'`).
5. Companion `POST callback` validates:
   - `Origin` is present, not `"null"`, and listed in `launch_origins` (else `403 origin_refused` HTML page);
   - Companion is registered and enabled (else `403 not_registered` HTML page);
   - `ticket` matches `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$` and length <= 4,096 (else `400 bad_request` HTML page).
   Otherwise it returns a **generated** HTML page with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`, holding the HTML-escaped ticket in `data-ticket="..."` and loading its external callback script (`startCallback`). Never log the POST body.
6. The callback script calls same-origin `POST handoff {ticket}` (browser attaches `__Host-wrendns_companion_pre`). On `200`, store `return` on the session and `location.replace(checkedRoute)`. On `409 local_session`, render the P1 choice. On any error, `location.replace("launch?error=<code>&return=...&route=...")` showing the failure text and a *"Start again"* button.

**Tabs opened from a pane** (`open_tab` or strip *"Open in new tab"*) have no launch `return`; use the first `launch` origin of the session's `node` from `Self.shells`.

---

## 11. `frame-ancestors` Lifecycle, Managed Name, and Certificates

### 11.1 `frame-ancestors` States

While `Self.enabled === true`, companion application pages and `embed` send `Content-Security-Policy: ...; frame-ancestors <space-separated frame_origins>` (taken ONLY from pairing bundle / `Self`, NEVER from a request header) and drop `X-Frame-Options`. Local sign-in, `launch`, and `callback` ALWAYS send `frame-ancestors 'none'`.

- **First start:** Use `frame_origins` and `launch_origins` from the pairing bundle.
- **Disabled (`enabled: false`):** Node token calls answer `401 companion_disabled` (keeping the token for re-enable without re-pairing). Immediately switch to `frame-ancestors 'none'`, end all ticket-made sessions, drop pending replacements and pending step-up records, and refuse `handoff` / `pre-session` / `callback` with `403 not_registered`.
- **Removed (`401 companion_removed` majority):** Same as disabled, plus stop polling while keeping companion data. (Nodes maintain a 30-day removal tombstone.)
- **Unreachable (no member answers):** Keep last good `Self`, keys, and member list indefinitely while retrying; ticket-made sessions end after 15 minutes under the poll-failing rule.
- **Origin list changed:** Node sends `POST revoke`; companion refreshes within 1 minute (or within 1 hour if the hint is missed).

### 11.2 Managed Record and Certificate

- Registering a companion with `record = "managed"` creates `<id>.<location>.<domain>` (or `<id>.<device_domain>`) as a managed local DNS record in the same guarded write (`409 managed_by_companion` on manual edits). An identical ordinary A/AAAA record may be adopted in place (P3). Removing the companion removes the record by default unless the admin selects `keep_record=true` (P3).
- The companion serves HTTPS with a browser-trusted certificate. It obtains one itself (files that its administrator installs, or its own ACME client, e.g. DNS-01 scoped to `_acme-challenge.<name>`), or, when it has [names of its own](#17-names-of-its-own-optional), WrenDNS orders one for its host name ([17.8](#178-a-certificate-optional)). In both cases the node never holds the companion's TLS private key. A companion MUST work without a certificate from WrenDNS, and MUST NOT replace one that its administrator installed unless that administrator chose WrenDNS. The Companions card warns when less than one-third of the certificate's lifetime remains (or per-companion `cert_warn_days`, 1–60).

---

## 12. Chrome and Frozen Theme Tokens

Embedded documents drop their brand header, user menu, sign-in, and password screens. They MAY keep a compact in-pane section navigation and search bar.

`init` and `theme` carry `{scheme: "light" | "dark", tokens: {...}}`. Companions apply tokens as CSS custom properties on `document.documentElement` (never as stylesheet text) and load their own fonts. Within Contract v1, names are only added.

All **38 frozen tokens** from WrenDNS (`ui/src/brand.css`) with their Day (`light`) and Night (`dark`) reference values:

| Token | Day (`light`) | Night (`dark`) |
|---|---|---|
| `--brand-surface` | `#f5f9fc` | `#0e1822` |
| `--brand-surface-raised` | `#ffffff` | `#15222f` |
| `--brand-surface-sunken` | `#e9f1f8` | `#0a121a` |
| `--brand-line` | `#d5e2ed` | `#243545` |
| `--brand-line-strong` | `#71879c` | `#677d92` |
| `--brand-ink` | `#16273a` | `#e9f1f8` |
| `--brand-ink-muted` | `#4a5e72` | `#a3b5c6` |
| `--brand-sky` | `#a8d2f2` | `#5f9fd6` |
| `--brand-on-sky` | `#16273a` | `#0e1822` |
| `--brand-sky-soft` | `#dcebf8` | `#1a3048` |
| `--brand-sky-strong` | `#22609c` | `#8cc4f2` |
| `--brand-on-sky-strong` | `#ffffff` | `#0e1822` |
| `--brand-ok` | `#0b7360` | `#5fcfad` |
| `--brand-ok-soft` | `#dcf1ea` | `#11342a` |
| `--brand-warn` | `#865700` | `#f0bc55` |
| `--brand-warn-soft` | `#fbedcc` | `#3a2c0d` |
| `--brand-alert` | `#b03a0c` | `#ff9566` |
| `--brand-alert-soft` | `#fbe4d9` | `#3d1e12` |
| `--brand-focus-ring` | `#22609c` | `#8cc4f2` |
| `--brand-font-sans` | `Figtree, ui-sans-serif, system-ui, sans-serif` | `Figtree, ui-sans-serif, system-ui, sans-serif` |
| `--brand-font-mono` | `"IBM Plex Mono", ui-monospace, Menlo, monospace` | `"IBM Plex Mono", ui-monospace, Menlo, monospace` |
| `--type-body-size` | `16px` | `16px` |
| `--type-body-sm-size` | `14px` | `14px` |
| `--type-label-size` | `13px` | `13px` |
| `--type-h1-size` | `36px` | `36px` |
| `--type-h2-size` | `24px` | `24px` |
| `--type-h3-size` | `18px` | `18px` |
| `--space-1` | `4px` | `4px` |
| `--space-2` | `8px` | `8px` |
| `--space-3` | `12px` | `12px` |
| `--space-4` | `16px` | `16px` |
| `--space-6` | `24px` | `24px` |
| `--space-8` | `32px` | `32px` |
| `--space-12` | `48px` | `48px` |
| `--radius-sm` | `6px` | `6px` |
| `--radius-md` | `12px` | `12px` |
| `--radius-lg` | `20px` | `20px` |
| `--radius-full` | `999px` | `999px` |

---

## 13. Browser Floor and Measured Safari Differences

### 13.1 Browser Floor

Companion embedding requires **Chromium 83+**, **Firefox 90+**, or **Safari 16.4+** (the first versions supporting both `Cross-Origin-Opener-Policy` and Fetch Metadata `Sec-Fetch-*`).

### 13.2 Measurement Provenance

Browser behaviour was measured across:
- **Chromium 158/159** and **Firefox 159** (Playwright headless),
- **Playwright WebKit 27.2 (Windows build)** — *not real Safari*,
- **Real macOS 27.2.1 / Safari 27.2 (22625.2.8.11.9)** — both automated (`safaridriver`) and normal-window hand run with trusted CA and real user clicks (2026-12-01),
- **iOS 27.2 iPhone 17 Simulator** — hand run with trusted CA (2026-12-01).

**Remaining verification:** A hand re-check on a physical iPhone/iPad and the remaining Safari checklist lines (`BT-A3` shell-side popup lines, `BT-A7` iOS line 8, and non-loopback macOS `M9` HTTPS echo) are tracked for T31.25 against the built node.

### 13.3 Safari Differences 3–8 and Mandatory Companion Rules

| Diff | Measured Behaviour | Evidence | Contract Rule |
|---|---|---|---|
| **3** | Same-site frame receives companion's `__Host-` `SameSite=Strict` cookie on navigation and `fetch`, **but `localStorage` is partitioned from a direct visit** (`null`). | macOS Safari 27.2 (automated + normal window), iOS 27.2 Simulator | **MUST NOT** rely on sharing `localStorage` between an embedded frame and a direct tab; persist user state and preferences server-side behind the `__Host-` session cookie. |
| **4** | *(Stage 2 B4 only)* An image with `referrerpolicy="unsafe-url"` inside an opaque sandboxed frame sent the full URL (path + query) cross-origin. | Playwright WebKit 27.2, macOS Safari 27.2 (both runs), iOS 27.2 Simulator | Stage 2 companions MUST treat `WrenDNS-Prefix` as a secret and MUST NOT relax `Referrer-Policy` on cross-origin subresources. |
| **5 & 8** | Script `top.location` is blocked (`SecurityError`), **but a real user click on `<a target="_top">` or `<form target="_top">` inside the sandboxed frame navigates the shell tab away**, and Safari carries the frame's sandbox into that tab so WrenDNS's `COOP: same-origin` blocks navigating back to WrenDNS in that tab (Back/reload fail; user must open a new tab). | macOS Safari 27.2 (normal window, real clicks) and iOS 27.2 Simulator | **MUST NOT** render `<a target="_top">` or `<form target="_top">` in embedded companion documents. Use `open_node`, `open_tab`, or `target="_blank"` instead. |
| **6** | On non-loopback plain HTTP, `__Host-` cookies are neither visible to `document.cookie` nor sent back on plain HTTP, and no `Sec-Fetch-*` headers are sent (whether stored silently for HTTPS remains to verify via `/m9/echo` in T31.25). | macOS Safari 27.2 (automated) and iOS 27.2 Simulator | Plain-HTTP shells never embed frames or issue tickets. |
| **7** | *(Stage 2 B4 only)* Playwright WebKit stalled the node page behind 6 slow frame requests (~19 s), whereas real macOS Safari 27.2 (2–3 ms) and iOS 27.2 Simulator (8 ms) did not stall through the bench proxy/tunnel. | Playwright WebKit 27.2 vs macOS Safari 27.2 & iOS 27.2 Simulator | Stage 2 keeps the 4-in-flight ceiling defensively until the node API speaks HTTP/2. |

*(Note: Playwright WebKit's cross-site `SameSite=Strict` cookie leak — Difference 1 — does **not** occur in real Safari 27.2.)*

---

## 14. Licensed Companions and Cloud-Signed Entitlements

- **Free companions** omit `product` and work on unlinked clusters with no cloud dependency.
- **Licensed companions** (such as WrenHub or commercial third-party companions) declare `product` (`^[a-z][a-z0-9.-]{1,63}$`). Licensed companions require the cluster to be linked to WrenDNS Cloud; uploaded licence files on unlinked nodes are never supported.
- **Version 1 status (before T36.18 / T31.21 entitlement lands):** `GET /api/v1/companions/self/entitlement` answers `404 not_in_version_1`, and nodes refuse enabling entries with `product` (`companion_needs_cloud_link` / `companion_not_licensed`).
- **Companion enforcement once entitlements are live:** Because WrenDNS is AGPL, the node's daily entitlement check is UX only — **enforcement lives in the licensed companion**:
  1. Fetch the cloud-signed entitlement statement and ADR-1062 platform key manifest from `GET /api/v1/companions/self/entitlement` (using the companion token).
  2. Verify the key manifest against the published offline root Ed25519 public keys, verify the entitlement signature under a non-revoked key authorized for scope `entitlement`, verify `product`, optional `clusters`, monotonic `sequence`, and `not_after` plus grace bounds (capped at **7 days billing grace** and **30 days offline grace**).
  3. Verify on every ticket (and Stage 2 assertion) that `tenant` is present and equals the entitlement's `tenant`; refuse missing or mismatched `tenant` with `403 ticket_tenant` (or `403 not_licensed` when unlicensed/expired).

### 14.1 What the answer carries

`GET /api/v1/companions/self/entitlement` answers with `signed` (the statement's envelope, key ID and signature), `payload` (the statement's bytes, base64), `manifest` (the key manifest, signed by a root key) and, when the node holds one, `timestamp` (`statement`, `key_id`, `signature`: the latest timestamp statement that the node verified and that it uses for this licence, as the cloud signed it). Older nodes leave `timestamp` out. `statement`, `status` and `days_left` beside them are the node's reading and are not signed: decide from the signed parts.

**Two additions** (Proposed, ADR-1249 point 17; they come with the node's build). `cluster` is the ID that this cluster has at the cloud, as 16 lowercase hexadecimal characters: compare the statement's `clusters` with it. It is not signed, because only the node knows it. And the node answers `200` whenever it holds a statement for your product, also one that gives no licence: with the `status` `other_clusters`, or one that begins with `ended_`. So you get the newest statement also when it ends the licence. An older node leaves `cluster` out, and answers `403 companion_not_licensed` when there is no licence.

**The answer may have dates that have passed:** `not_after` (during a grace), the envelope's `expires`, the manifest's `expires` and the timestamp's `expires`. A node that was offline sends what it holds.

Every signature is made over a domain string, one zero byte and the JCS form (RFC 8785) of the signed object. Signatures and public keys are base64. A key's `alg` is `ed25519` or `ecdsa_p256`. An `ecdsa_p256` signature is over SHA-256 and is the 64 bytes r and s, not DER. Support both: the cloud signs statements and timestamps with `ecdsa_p256`.

| Signed object | Domain string | Signed by |
|---|---|---|
| `manifest.manifest` | `wrendns-manifest-v1` | a published root key |
| `signed.envelope` (its `sha256` and `size` must match the bytes of `payload`) | `wrendns-content-v1` | a manifest key with scope `entitlement` |
| `timestamp.statement` | `wrendns-timestamp-v1` | a manifest key with scope `timestamp` |

### 14.2 The timestamp

**To verify a new one:** the manifest verifies; `key_id` names a key in it with scope `timestamp`; the signature verifies; `issued` is inside the key's `not_before` to `not_after`; `expires` is after `issued` and at most 24 hours after it.

**Revocation** (the one rule for it): when the manifest's `revoked` lists `key_id`, refuse or drop the timestamp if its `issued` is at or after that entry's `compromised_after`. One with an earlier `issued` stays good. The node treats a timestamp that it holds the same way.

**Which statement it belongs to:** `streams` is a list of stream names and their newest sequences at the time `issued`. Your stream is `signed.envelope.stream`; compare `streams[signed.envelope.stream]` with `signed.envelope.seq` (equal to the statement's `sequence`). The name is opaque text that the cloud chooses. The rule below needs a stream that belongs to one tenant and one product: with a shared stream, another customer's renewal would look like yours. The cloud signs the timestamp for one tenant, so its entries are that tenant's. The list can have entries that are not your product's. Ignore them: don't store them apart, show them or log them.

**What proves "the cloud was reached after `not_after`"** (the node's own rule): the timestamp verifies, its `issued` is later than `not_after`, and `streams[signed.envelope.stream]` exists and **equals** the sequence that you hold. Then there is no renewal. A larger number means "fetch again" and starts no grace. A smaller number, or no entry for your stream, proves nothing.

**Age:** there is no limit. Its `expires` does not end the proof: what was true at `issued` stays true. Don't refuse a timestamp because it has expired.

**Never go back:** keep the verified timestamp with the latest `issued`. Take another one only when its `issued` is later and its `manifest_seq` is not smaller. When the one that you hold has an entry for your stream, a new one that has no entry for your stream, or a smaller number for it, does not replace it. The very same `statement` again changes nothing and is no fault.

**When it is missing or does not verify:** act as if there is none. Nothing proves that there is no renewal, so the offline grace is the outer bound. A missing or bad timestamp never takes a right from a paying customer, and it never removes a good one that you hold. Only the revocation rule above removes a held one.

### 14.3 The decision

The time `now` is the later of your clock and the latest `issued` of the signed objects that you hold (and of your count of running time, 14.4 point 4). The billing grace is the smaller of `billing_grace_days` and 7, the offline grace the smaller of `offline_grace_days` and 30. A day is 86400 seconds; a grace is over when `now` reaches its end. In this order:

1. The entitlement key is in the manifest's `revoked`. Compare the envelope's `issued` with that entry's `compromised_after` (ADR-1062 point 2):
   - **Signed at or after it:** drop the statement at once, without a grace. The last good statement that you verified before it counts again: start again at point 1 with that one, within the bound below. When there is none, you are not licensed until you get a new one.
   - **Signed earlier:** the licence ends the billing grace after the earlier of `not_after` and the time when you first saw the revocation. A timestamp that names a newer sequence does not change this. The `issued` of a statement whose key is revoked is no proof of when it was signed, so this grace is the most that it gives.
2. `now` is at or before `not_after`: licensed.
3. A held timestamp proves that there is no renewal (14.2): licensed until `not_after` plus the billing grace.
4. Otherwise: licensed until `not_after` plus the offline grace. This includes "fetch again".

**The bound for a statement that counts again** (Proposed, ADR-1249 point 12). After a drop, the earlier statement gives a licence by the points above, but never for longer than its billing grace after the time when you first saw the revocation. And only a timestamp that was issued after that time can prove "no renewal" for it (point 3); an older one means "fetch again". The bound ends when you take a statement of a good key (14.4 point 3). The dropped statement may have ended the licence earlier than the one before it, so the older one never gets its full time back.

**A statement for other clusters** (Proposed, ADR-1249 point 17). When a statement has `clusters` and your cluster (14.1) is not in the list, it gives no licence. When it passes every other check and has a higher `sequence`, it still replaces the one that you hold: you are not licensed until a newer statement lists your cluster again. Do not go on with the older one.

**By which time a new manifest is judged:** by the time `now` without a timestamp that this manifest itself revokes. First check its root signature and its `seq`. Then take `now` as above, but leave out the held timestamp when the manifest's `revoked` drops it (14.2), and a held statement that it drops (point 1). Judge the manifest's `expires` by that time. When you take the manifest, drop them. When you refuse it, nothing changes.

**After a drop, ask again.** When a revocation reaches a statement that you hold, fetch the node's answer again soon. Go on asking, with a growing wait of at most an hour, until you hold a statement of a good key. The cloud signs every live statement again with a new key, and sends it, before it publishes a revocation. The earlier statement is no safe rest: after a renewal it is the paid period before, and its grace is often over.

### 14.4 After a restart

1. Store the last statement that you fully verified, with its payload, its manifest, its `sequence`, the highest manifest `seq`, the timestamp, and each revocation that you saw with the time you first saw it. Store earlier good statements too, at least the one before and better the last 4: a revocation can make one of them count again (14.3 point 1). After a drop, store also the highest `sequence` that you dropped and which statement counts again. Check the signatures again after a restart. A timestamp that you verified stays verified: keep the manifest under which you first verified it, and check the signature against that one, without the key's window or the manifest's end. A later manifest changes nothing for it except by the revocation rule (14.2).
2. A stored licence ends by `not_after` plus the grace, or by a revocation. The end of the envelope or of the manifest alone does not end it.
3. A first statement is checked strictly: the envelope and the manifest have not expired. The same is true for a newer statement and a newer manifest. Never take a lower `sequence` or manifest `seq` than you hold. **A statement whose key is revoked never holds up a new one of a good key** (Proposed, ADR-1249 point 12): the `sequence` that a new statement must be above is the highest one among those that you hold and whose key is not revoked; with none, any. The new one must then also be newer than every statement of the revoked key that you held, dropped or not: its `sequence` is higher, or its `issued` is at or after the revocation's `compromised_after`. When you take it, it alone counts. An admin can clear one licence on the node when a sequence had to start again at the cloud. Your product does not see this, so give it a way of its own to clear a stored licence, for example with a new pairing.
4. `now` never goes before the latest **signed** time that you hold. Do not store the highest clock reading that you saw: one wrong reading, far ahead, would end a paid licence. The signed time alone does not stop a clock that is set back at each start while no newer signed object arrives: time then stands still. So you SHOULD also count the time that you run, by a monotonic clock, since you took that signed time. Store the count at least once an hour, and take `now` as the latest of your clock, the signed time and the signed time plus the count. **With a later signed time, carry over what is left:** the new count is the old signed time plus the old count, minus the new signed time, and at least 0. So time does not go back when a newer signed object arrives, and the count is never ahead of the real time. When you drop the object that gave the signed time, keep the count as it is and add it to the latest signed time that is left. A copy of your storage that is put back (a machine snapshot) still puts the count back.
5. The node's answer may have dates that have passed (14.1). That alone is not a reason to refuse it.

### 14.5 Samples

[`vectors/entitlement-vectors.json`](vectors/entitlement-vectors.json) has signed samples: root keys, manifest, statement and timestamp for paid, billing grace, offline grace, ended and revoked, and ones to refuse (a changed signature, another tenant, an older sequence, a wrong scope, a revoked timestamp key). Each names the time `now`. `expect` is what the node's own code gives. Where a companion's result is otherwise ("fetch again", which the node names as a state of its own), `companion_expect` gives the result of 14.3: use it.

**The rules of ADR-1249** have samples in two further lists of the same file, so that a reader of `cases` alone passes over them. The format of the signed objects does not change, and nor does what a companion makes of the samples in `cases`.

`rule_cases` are signed with `ecdsa_p256` test keys, which is what the cloud signs with. The signatures are stored in the file, because a P-256 signature differs each time. Each sample has the fields of a sample in `cases`, and some of these:

- `earlier`: statements (`signed`, `payload`) that you verified before the one in `answer`, the oldest first;
- `held_timestamp`: a timestamp that you took before the one in `answer`;
- `later_manifest` and `revocation_seen`, as in `cases`: a manifest that arrives next, and your clock when it arrives;
- `next`: a statement that arrives after that manifest.

Take them in this order: `earlier`, the statement in `answer`, `held_timestamp`, the timestamp in `answer`, `later_manifest`, `next`. Then judge at `now`. `expect` has these too: `sequence` (of the statement that counts, left out when there is none), `timestamp_issued` (of the timestamp that you hold for your stream), and `later_manifest` and `next` (`accepted`, or the node's word for the refusal). As in `cases`, `timestamp` is `key_revoked` when the later manifest drops the one that you hold.

The samples cover:

- *the manifest's time:* a new manifest that revokes the key of the held timestamp is judged by the clock without that timestamp, and taken; one that has expired by that time too is refused, and the timestamp stays;
- *which timestamp to keep:* a later one without an entry for the stream, and a later one with a smaller number, do not replace the held one; a later one with the same number does;
- *a revoked entitlement key:* a statement signed at `compromised_after`, and one signed after it, are dropped and the one before counts again; the same with none before; a new statement with the next sequence after the drop is taken; one signed earlier keeps the billing grace, also when a timestamp names a newer sequence;
- *what counts again:* a drop whose earlier statement has a later `not_after` than the dropped one gives a licence for the billing grace after the revocation was first seen, and no longer; a drop with a held timestamp from before the revocation that names the earlier statement gives "fetch again", and not "no renewal";
- *a new statement after a revocation:* one of a good key with a lower sequence than the revoked key's statement, issued after `compromised_after`, is taken; one that is older by both is refused;
- *other clusters:* a newer statement whose `clusters` does not list the cluster replaces the held one and gives no licence; a newer one that lists it again gives the licence back;
- *`ecdsa_p256`:* paid, billing grace, "fetch again", a changed statement signature and a changed timestamp signature; and a statement and a timestamp with a signature in DER, which are refused.

`running_time` is for the count of 14.4 point 4, as numbers only: `clock`, the `signed_time` and the `count` that you hold, and in `then` the next `signed_time`. With `dropped`, the object that gave the old one is dropped and the new one is the latest that is left. `expect` gives the time before (`now_before`), then the new `count` and `now`. The node counts no running time, so these are for companions.

**The sample keys are for tests only, and their private halves are public:** they come from fixed seeds in this repository, so anyone can sign with them. A product MUST refuse them. The real root keys do not exist yet; they will be published for companion authors (`docs/design/companion-plugins.md` section 8.18, need 9).

---

## 15. Stage 2 Pass-Through (B4) Rules (Live)

> **Stage 2 (B4 pass-through) is live** for relayed shells when an administrator enables `allow_relay: true` (T31.26–T31.29). Stage 1 (Option A) remains the home-network default; companions that do not use remote pass-through may omit `request_headers` and `blocked_paths` and ignore `prefix_shape`.

When Stage 2 is enabled for relayed shells (`allow_relay: true`):

- **URL space:** Browser traffic is proxied under `/c/<id>/p/<pass>/<path>?<query>` (stripped to `/<path>?<query>` upstream); API-client traffic with single-scope `companion:<id>:<max_role>` tokens uses `/c/<id>/a/<path>?<query>`.
- **Added headers:** `WrenDNS-Assertion`, `WrenDNS-Prefix`, `WrenDNS-Embed` (`frame` or `client`), `WrenDNS-Theme` (`light` or `dark`), `WrenDNS-Origin` (exact shell origin), `WrenDNS-Contract: 1`, `WrenDNS-Request-Id`.
- **`WrenDNS-Assertion`** ([`assertion-claims.schema.json`](schemas/assertion-claims.schema.json), [`vectors/assertion-vectors.json`](vectors/assertion-vectors.json)): compact JWS (`alg: "EdDSA"`, `typ: "wrendns-companion-assertion+jwt"`), `exp - iat <= 30` (10 s leeway; failed time check MUST return code `assertion_time`), `via: "lan" | "relay"`, `kind: "user" | "client"`, `cip` (client IP; `X-Forwarded-For` never sent), `htm` (method), `htu` (exact raw upstream request-target bytes, no `?` on empty query), `jti` single-use cache (60 s).
- **Mandatory B4 companion rules:**
  1. Write `<base href="<WrenDNS-Prefix>">` on every HTML response (root and SPA fallback) and use prefix-relative URLs.
  2. Route by query or hash, never by path (WebKit throws `SecurityError` on `pushState` path changes in opaque frames).
  3. Write explicit origin from `WrenDNS-Origin` in CSP `connect-src` / `base-uri` — never `'self'` (WebKit blocks `connect-src 'self'`). Send no `frame-ancestors` or `sandbox` (node strips them and appends its own).
  4. Keep no browser storage (`localStorage`, `sessionStorage`, `document.cookie`, IndexedDB all throw in opaque frames); key session state server-side by `sid` and preferences by user key.
  5. Keep at most **4 requests in flight** per page (SSE included); SSE heartbeats at least every 15 s; no WebSocket (`501 upgrade_unsupported`).
  6. Static asset `Cache-Control` `max-age` <= 8 hours (pass lifetime); note that under opaque `Origin: null`, Firefox reuses immutable assets across fetches while Chromium and WebKit refetch them (BT27). Handle `401` + `WrenDNS-Proxy-Error: pass_expired` with `reauth`.
  7. Declare local sign-in/setup prefixes in `blocked_paths` (max 8) and custom `x-*` headers in `request_headers` (max 8).
  8. Never leak `WrenDNS-Prefix` or `location.href` to third parties or relax `Referrer-Policy` (Safari Difference 4).
  9. Show the companion's own address (never `location.origin`) when giving clients connection URLs (MCP, CA cert).
  10. Use server-streamed `Content-Disposition: attachment` responses for downloads (client-side `blob:` `<a download>` links fail in opaque frames in Firefox/WebKit, BT4/BT30), and provide a selectable text fallback when `navigator.clipboard.writeText` throws `NotAllowedError` (Chromium opaque frame, BT11).

---

## 16. Common Rules, Option A Summary, and Companion Checklist

### 16.1 Common & Option A Duties

- **Common (A and Stage 2):** Serve `manifest` and `health` before SPA fallback without redirects; never change state on `GET`/`HEAD` (access logging allowed) and render `route_from: "load"` as view-only; keep role table and hourly key refresh; keep companion's own console off every node's host; use `<dialog>` instead of `alert`/`confirm`/`prompt`/`print` (no `allow-modals`); never treat the node's IP as proof a browser is local; keep endpoint-agent listeners completely outside this contract and independent of node availability; never ask for a WrenDNS password or code inside the pane.
- **API clients under A:** Companion API clients and MCP servers stay at the companion's own address with the companion's own tokens, or may optionally verify single-scope `companion:<id>:<max_role>` node tokens via `POST /api/v1/companions/self/introspect`. A companion NEVER receives a full WrenDNS token.

### 16.2 Version 1 Implementation Checklist

1. Serve `manifest`, `health`, and `revoke` before any SPA fallback without redirects; return `404` on non-literal encoded contract paths.
2. Serve static `embed` and `launch` (refusing `step_up=1`), generated `callback`, `frame-origins`, `session`, `pre-session`, `handoff`, and `end` over HTTPS only.
3. Implement the 11 ticket checks in exact order with shared `jti`, pre-session, pending-replacement, pending-step-up, and remembered-`ended` stores; pass all vectors in [`vectors/ticket-vectors.json`](vectors/ticket-vectors.json).
4. Implement per-member key merging, strict-majority `Self` and member-list merging, `revoke` refresh, the check that `node` in an answer is the member called, token rotation reactions (`token_rotated`, `token_already_pulled`, `companion_removed`), the count over all members in rounds for `token_invalid`, and encrypted storage of the pairing bundle.
5. Provide companion admin settings to import a new pairing bundle and accept a P4 tenant change.
6. Implement P1 one-session rules (`LocalChoice` pending replacement + confirm, `WrenDNS-Embedded`/`WrenDNS-Sid` 409 responses, `303` to `embed` on framed local session, `__Host-`-only cookie reading on HTTPS, ended-sessions polling every 1–5 min, and 15-min poll-failing enforcement).
7. Implement per-document embed mode (`window.parent !== window`, `doc_id`), `wrendns.companion/1` messages (using [`wrendns-companion.js`](wrendns-companion.js) or equivalent), single-flight `401 -> reauth`, `open_tab`, `step_up`, server-side state (Safari Difference 3), and zero `target="_top"` links/forms (Safari Differences 5 & 8).
8. Drive `frame-ancestors` strictly from `Self` / pairing bundle (`'none'` when disabled, removed, or on local sign-in/`launch`/`callback`).
9. Store actor source (`iss`, `sub`, `node`) separately from `name`, display a source mark, refuse local usernames ending in that mark, and key users by `(iss, sub)` with P4 tenant checking.

### 16.3 Running the Conformance Suite

```bash
node tools/companion-conformance/test.mjs
```

The conformance stub (`tools/companion-conformance/stub.mjs`) is reusable as a live HTTPS companion server for node and Playwright integration tests (T31.22, T31.24, T31.25).

---

## 17. Names of Its Own (Optional)

*(REQ: API-917, ADR-1237. Added to major version 1. A companion that doesn't know this section changes nothing. A node that doesn't know it answers `404`, and the companion goes on without names. Nothing in the manifest is needed, and a companion needs no pairing for it.)*

A companion with an address of its own, or one that is reached at another address than it calls from ([17.7](#177-reached-at-another-address-than-it-calls-from)), can set its own DNS names in the home's domain, and only these three:

| Name | Records |
|---|---|
| `<label>.<zone>` | A, AAAA: at most 2 of each |
| `_<id>._tcp.<zone>`, `_<id>._udp.<zone>` | SRV: at most 2 each, with `<label>.<zone>` as the target; one TXT record each with at most 10 `key=value` strings, 512 octets in all, printable ASCII |

An `id` that is in IANA's service name registry, or longer than 15 characters, has no service names.

### 17.1 Rules for Every Call

1. **HTTPS, straight to a node's own listener.** The node refuses plain HTTP (`403 insecure_transport`), a call through a proxy and a call whose source isn't the stated address (`422 address_refused`; the exception is [17.7](#177-reached-at-another-address-than-it-calls-from)).
2. **Which nodes.** Before the approval the administrator gives the companion one node's address, and the companion notes the SHA-256 of the SPKI of the certificate that it sees. Afterwards it calls only a member of its trusted list (rule 3) whose certificate has a key in that member's `pins`, or, where the pins have `webpki`, one that is valid for its name.
3. **The trusted list (MUST).** It starts as the `members` of the approval's result (for a [paired companion](#176-a-paired-companion), of the answer to its key). `members` in a later answer is only what that one member says, with the keys that each member has and will use next. One member can lie, so:
   - The companion adds a member, drops one, or changes one's `api` or `pins` only when a **strict majority of the members that it trusts now** (`> floor(trusted.length / 2)`) says the same, each in an answer of its own: over a certificate with that member's pin, at an origin that no other trusted member lists. A member that isn't trusted yet has no say, also not about itself.
   - When an answer differs from the trusted list, the companion sends its set again through each of the other trusted members, one a minute, and counts the last word of each. A member that gives no answer, or one without `members`, says nothing and still counts in `trusted.length`.
   - The majorities for the clock ([17.3](#173-a-signed-call)) and for `name_grant_removed` ([17.4](#174-duties)) are counted over the trusted list only, never over `members` of an answer.
   - **With one trusted member** that one's word is enough. That member can then add members of its own, and with them reach every majority: such a companion is only as safe as that node. It still can't sign a call for the companion, whose private key never leaves it. In the same way the first list is the word of the node that took the approval, which the administrator chose.
   - With two, both have to agree. When one of them is gone for good, the list stays as it is; the companion goes on with the other, and a new approval starts a new list.
4. **Trying again.** Use the members in turn. After `503` wait 5 seconds, then twice as long each time up to 5 minutes. After `429` wait as `Retry-After` says. Never call more often than once in 5 seconds.
5. All binary values are base64url without padding.

### 17.2 The Approval

1. Make an Ed25519 key pair at the first start. Keep the private key in the data volume in a file with mode `0600`: never in an environment variable, an image, a log or a page.
2. `POST /api/v1/name-grants/requests` with `publicKey`, `id`, `label`, `displayName`, `address`, `mac` (lowercase; left out when unknown, and behind a container bridge), `commit = SHA-256("wrendns-names-commit/1" ‖ nonce_c)`, where `nonce_c` is 32 random octets, and optionally `reads`, a list of what it would like to read ([17.5](#175-reads-optional)). The answer has `requestId`, `nonceN`, `issuer` and `expires`. `404` means that nobody approves a companion now: show *Open "Approve a companion" in WrenDNS*, and ask again after 5 seconds.
3. `POST /api/v1/name-grants/requests/{requestId}/reveal` with `nonceC`.
4. Compute the code and show it as `K7QD-9MXA` with the address and the MAC, **in the companion's log** and in its page. The log is the place to trust, and the companion's guide MUST say so. Stop showing it when the request ends.
5. `GET /api/v1/name-grants/requests/{requestId}`, signed, every 5 seconds: `state` is `waiting`, `approved` (with `names`, `members` and the `reads` that were given) or `refused`. `404`: the request has ended, begin again.

**The code** is the first 40 bits of
`SHA-256("wrendns-names-code/1" ‖ P(issuer) ‖ P(node_spki) ‖ P(public key) ‖ P(id) ‖ P(label) ‖ P(address) ‖ P(nonce_c) ‖ P(nonce_n))`
in Crockford's base32 (`0-9A-HJKMNP-TV-Z`), 8 characters. `P(x)` is the length of `x` as 4 octets, big endian, and then `x`. `node_spki` is the 32-octet hash that the companion noted, and `address` is the text of the address that it stated, in its shortest form.

### 17.3 A Signed Call

```
X-Wrendns-Name-Grant: id=films-app;address=192.0.2.80;mac=02:00:5e:10:00:01;counter=1767100000000;instance=AAECAwQFBgcICQoLDA0ODw;sig=…
```

- `counter`: the time in milliseconds, and always higher than in the call before. It may be at most **5 minutes** from the node's clock. `409 name_counter_old` (not higher, or too old) and `400` with the `field` `counter` (too far ahead) have as their `reason` where to go on: the higher of the last counter and the node's time. A companion whose own clock is wrong corrects its counter with it, but only when a strict majority of its trusted members ([17.1](#171-rules-for-every-call) rule 3) say about the same time (with one, that one), because a member could name a time ahead and use the calls later. It MUST NOT sign a counter that is further ahead than that.
- `instance`: 16 to 64 characters of `A-Za-z0-9-_`, random, made at each start.
- `sig`: the Ed25519 signature over `"wrendns-names-call/1" ‖ P(method) ‖ P(path) ‖ P(SHA-256(body)) ‖ P(issuer) ‖ P(id) ‖ P(address) ‖ P(mac) ‖ P(counter) ‖ P(instance)`. The path has no query. Without a `mac` its part is empty. The counter is its decimal text.

| Call | What it does |
|---|---|
| `PUT /api/v1/name-grants/{id}/records` | Replaces everything: `{"addresses": [..], "tcp": {"ports": [..], "txt": [..]}, "udp": {..}, "ttl": 60}`. What isn't in it goes away. |
| `DELETE /api/v1/name-grants/{id}/records` | Signs off. The names stay reserved. |
| `POST /api/v1/name-grants/{id}/key` | A new key: `{"publicKey", "proof"}`, signed with the old one. `proof` is the new key's signature over `"wrendns-names-key/1" ‖ P(issuer) ‖ P(id) ‖ P(the new key as sent) ‖ P(counter)`, with the counter of this call. The old key ends with the first call that uses the new one; a new key that isn't used within an hour lapses. |
| `DELETE /api/v1/name-grants/{id}` | Gives the names up. |

Each answers `{"state", "names", "records", "unconfirmed"?, "newKeyWanted"?, "members", "reads"?}`.

### 17.4 Duties

1. Send the full set at each start, when an address of the interface changes (look at least every 30 seconds), and every 10 minutes. After 7 days of silence the records stop, and after 90 days the grant ends.
2. `addresses` MUST have the stated address (the address of the call, except as in [17.7](#177-reached-at-another-address-than-it-calls-from)). An address of the other family counts once a call has come from it, so send the same set over each family. `unconfirmed` lists those that are missing.
3. `state: "waiting_for_admin"`: the new address waits for an administrator, and the old records are still answered. Go on as usual.
4. `newKeyWanted`: make a new key and send it.
5. **`401 name_grant_removed` is judged by all members (MUST).** One member can make it up. On the first one the companion keeps its key, shows "not approved", and asks every member of its trusted list ([17.1](#171-rules-for-every-call) rule 3) with a signed call, each at an origin that no other of them lists, as [Section 6.2](#62-companion-token-reactions) counts: a member that gives no answer or a `5xx` says nothing.
   - The names are gone when a **strict majority** of the trusted members (`> floor(trusted.length / 2)`) answered `name_grant_removed` themselves. With one member that one decides, asked again after 5 to 15 minutes. Then delete the key, and ask for a new approval only when the companion's administrator wants it.
   - Until then ask again every 5 to 15 minutes, with the same key. One `2xx` ends it: the companion is approved.
   - Any other `401` is never final: a member on the way may have changed the call. Ask another member.
   - `503` says nothing about the approval, also when it stays for long: what is stored of the names may not be readable, and an administrator has to look.
6. `409 name_grant_in_use`: another copy with the same key was there first. Show it to the administrator. `409 name_grant_on_hold`: WrenDNS was restored from a backup, and an administrator has to confirm the companion.
7. Sign off when the companion is removed for good, not at a restart.

### 17.5 Reads (Optional)

A companion MAY ask for two narrow reads in its request: `"reads": ["devices", "home_assistant"]`. The administrator sees a box for each and can untick it, and can take a read away or give one later. A node ignores a value that it doesn't know. `reads` in the answer to every call of 17.3 and in the result of the request is what the companion has now; without the field it has none. The approval's code doesn't cover `reads`, so a companion goes by the answers, never by what it asked for.

| Call | Answer |
|---|---|
| `POST /api/v1/name-grants/{id}/devices` with `{"addresses": ["192.0.2.31", ..]}` | `{"devices": [{"address", "name"?, "mac"?, "cmdbId"?}]}` |
| `GET /api/v1/name-grants/{id}/home-assistant` | `{"homeAssistant": [{"name", "url"}]}` |

1. Both are signed as in 17.3. They are answered only to a call from an address that the companion's records have: set the records first (`422 address_refused` with the reason `not_registered`).
2. `403 name_read_not_granted`: the companion doesn't have this read. It MUST go on without it, and SHOULD ask again only when `reads` has it. Its names are not touched.
3. **`devices`:** 1 to 32 single private addresses of the companion's **own clients**. A companion MUST NOT send addresses that it hasn't been called from or doesn't serve. There is no list of all devices, no range and no wildcard. An address that isn't in the answer is unknown, or nothing may be told of it; the node doesn't say which. At most 64 different addresses in any hour, known or not (`429` with `Retry-After`, and nothing is answered); an address that was asked about in the last hour costs nothing. `name` is a keyed hash at query-log privacy level 1, and at level 2 and above the list is empty. `cmdbId` is there only when the CMDB runs on the node that answers.
4. **`home_assistant`:** the Home Assistant entries of WrenDNS, with scheme, host and port of each. No credential and no other integration. The list is empty when there is none.
5. A companion SHOULD keep what it got no longer than it needs it, and MUST delete it when the read or the names are taken away.

### 17.6 A Paired Companion

A companion whose entry has the scope `names:own` needs no code. It sends its public key with its companion token (`POST /api/v1/companions/self/name-key`), and gets the names for its own `id` and the host name of its entry, which must be directly in the home's domain. Its calls are then the same signed ones. It gets no read with it: an administrator gives one in WrenDNS. When it sends another public key later, the reads of the old key end, and the change is told to the administrators. A grant with two addresses ([17.7](#177-reached-at-another-address-than-it-calls-from)) keeps them: the new key is bound to the same two. After its pair was lost, the token gets `409 conflict`, and only a new approval by code goes on.

### 17.7 Reached at Another Address than It Calls From

*(REQ: API-917, ADR-1243.)* A companion behind a container bridge or NAT calls from one address (its host's) and is reached at another (one that its ports are published on). It can't tell the first from inside, so it says only the second. A node that doesn't know this section answers `422 address_refused`.

1. **The request** has `"separateAddress": true` and, as `address`, the address where the companion is reached. `mac` is left out. A request without the field, whose `address` isn't the address of the call, gets `422 address_refused` with the reason `not_the_source`. With the field, and `address` equal to the address of the call, it is a request like any other.
2. **The code** of [17.2](#172-the-approval) covers that `address`, and the certificate's key, so somebody between the companion and the node is found. The address that the call comes from is **not part of the code**: the companion's guide MUST say that the administrator compares it on the page.
3. **Every signed call** states that address too: `address=` in the header is the second address, not the one that the connection comes from. The records have it in `addresses`; no other address of the set is answered.
4. **The administrator sees both** and ticks a box for the second one. The grant keeps the pair. A call has to come from the first and state the second.
5. **If either changes**, a `PUT …/records` with the new pair answers `state: "waiting_for_admin"` and the old records stay until an administrator accepts it, also when *Ask me first* is off. Sign off, give up, a new key and the reads answer `422 address_refused` with the reason `not_the_pair` meanwhile. A pair whose two addresses are the same, once accepted, makes it a companion like any other.
6. **The second address** passes every check of the first (private, in a home network, no node, shared address, router or WrenDNS service) and MUST NOT be one that another companion's grant has (`another_grant`).
7. **Silence** and the reads go by the calls from the first address.
8. **What a copied key can do.** It works for every program or device whose calls come from the first address: every program on the host, or, when that address is a NAT device's, everything behind it. A call from another address waits for an administrator, and the key can't move the name.
9. **Older members** don't take such a request: it answers `409 upgrade_required` while a member doesn't know this section.
10. **The second address is checked against the router and the DHCP server,** because no call comes from it. When they give it to another MAC than before, the records stop (`address_lost`), also while the companion calls. A `PUT …/records` then answers `waiting_for_admin` until the address is the same device's again or an administrator accepts it. When they show no MAC, nothing can be compared; the first one that they show later is kept, and the administrators are told of it.
11. **A lost pair.** A node of an older build that writes the approval again drops the pair. From then on every signed call answers `422 address_refused` with the reason `pair_lost`, and the companion asks for a new approval.
12. **With the scope `names:own`** ([17.6](#176-a-paired-companion)) a new key by companion token keeps the pair of the grant that is there. Once the grant was given up or ended, the token makes a new one without a pair: whoever has the token then sets the names for the address that it calls from.

### 17.8 A Certificate (Optional)

*(REQ: API-918, ADR-1241. A companion with names of its own can have WrenDNS get a certificate from Let's Encrypt for `<label>.<zone>` and renew it. The companion makes the key and keeps it. A node that doesn't know this section ignores `certificate` in the request for an approval and has no such routes; the companion goes on without.)*

#### The right

A companion that can use a certificate adds `"certificate": {"port": 443}` to its request for an approval ([17.2](#172-the-approval), step 2), with the port where it serves HTTPS. The code doesn't cover it: only the companion's key can use the right. The administrator sees a box, ticked, which says that the name becomes public for ever in the certificate logs, and can untick it, and can give or take the right later. A paired companion ([17.6](#176-a-paired-companion)) gets no right with its names: an administrator gives it on the companion's page.

The right is for one name, the one that the administrator allowed. A new approval decides again. A change of the key that the old key signed keeps it; a paired companion that sends another key with its token loses it.

#### The calls

All three are signed as in [17.3](#173-a-signed-call), follow the rules of [17.1](#171-rules-for-every-call), and are answered only by the primary, and only to a call from an address that the companion's records have (`422 address_refused` with the reason `not_registered`): set the records first. A companion that is reached at another address than it calls from ([17.7](#177-reached-at-another-address-than-it-calls-from)) states the grant's pair: with another pair all three calls answer `422 address_refused` with the reason `not_the_pair`, until an administrator has confirmed the new pair, which a records call asks for.

| Call | What it does |
|---|---|
| `PUT /api/v1/name-grants/{id}/certificate` with `{"csr": "…", "port": 443}` | Sends the certificate request. `csr` is its DER form in base64url without padding, at most 1024 octets of DER. |
| `GET /api/v1/name-grants/{id}/certificate` | State and chain in one answer. |
| `DELETE /api/v1/name-grants/{id}/certificate` | The companion doesn't want it any more: request and chain go and renewal stops; the right stays. Only from a confirmed address, otherwise `422 address_refused` with the reason `not_confirmed`. |

A `PUT` isn't refused because something isn't set up: the request is kept, and the order follows when the administrator has done it. The same request (the same public key for the same name) again changes nothing and orders nothing, although its bytes differ, because an ECDSA signature is random.

**The answer to all three** (`name` and `state` are always there, the rest when it applies; times are RFC 3339):

```json
{
  "state": "ready",
  "name": "films.home.example.net",
  "requestKey": "spki_sha256:…",
  "chain": "-----BEGIN CERTIFICATE-----\n…",
  "chainKey": "spki_sha256:…",
  "leaf": "sha256:…",
  "notBefore": "2027-03-01T10:00:00Z",
  "notAfter": "2027-05-04T09:59:59Z"
}
```

- `name` is the name that the administrator allowed. The companion puts this one into its request, not one from `names`.
- `requestKey` is the key of the request in use: `spki_sha256:` and the SHA-256 of the request's `SubjectPublicKeyInfo` (the 91 octets that begin with `30 59` below).
- `waitingKey` is the key of a request that waits for an administrator. The certificate in use goes on meanwhile.
- `chain` is PEM, the certificate first; `chainKey` is the key that it is for, written as `requestKey`; `leaf` is `sha256:` and the SHA-256 of the certificate's DER.
- `askAgain` is in seconds: 30 when something is under way, 3600 in `waiting` for another reason; not there in `ready`.
- `reason` and `detail` come with `waiting`, `nextTry` with the reason `failed`.
- `detail` is a sentence for people. It never has the DNS provider's words, a credential or a command.

| `state` | Meaning | What the companion does |
|---|---|---|
| `request_needed` | there is no request for `name` | makes a **new** key and sends a request |
| `revoked` | the certificate was revoked | stops using that key **at once**, serves its self-signed pair, then as `request_needed` |
| `waiting` | a request is there, or an administrator refused the key that came last; `reason` says why nothing is ordered | asks again after `askAgain` seconds |
| `ordering` | it is being ordered | the same |
| `ready` | the chain fits the request in use | fetches it when `leaf` is new |

| `reason` of `waiting` (the first that applies) | Meaning |
|---|---|
| `not_set_up` | WrenDNS has no consent to order for companions, or it is off |
| `outside_zone` | no DNS provider of WrenDNS covers the name |
| `restored` | WrenDNS was restored from a backup |
| `name_changed` | the home's domain changed, and an administrator has to allow the new name |
| `admin` | a new key waits for an administrator, an administrator refused the key, or the companion's names aren't answered |
| `limit` | the limit of orders is reached |
| `dns` | WrenDNS couldn't write the proof at the DNS provider |
| `failed` | an order failed; `nextTry` says when the next one is |
| `queued` | it is its turn soon |

**The records answer** ([17.3](#173-a-signed-call)) has `"certificate": {"state", "name", "requestKey"?, "waitingKey"?, "leaf"?}` while the companion has the right. So a companion needs no poll of its own: it sends a request in `request_needed` and `revoked`, and also when neither `requestKey` nor `waitingKey` is its own key; it fetches when `leaf` differs from the certificate that it has. When the object is gone, it asks once with `GET` for the reason.

**Two exceptions to that rule.**

- A companion that reads `revoked` and finds its **own key in `waitingKey`** waits. It MUST NOT make another key: its request is there and an administrator has to allow it. This happens when it sent the request from one address family and calls from the other.
- **After a refusal** the answer to the address that sent the refused key is `waiting` with the reason `admin` and neither `requestKey` nor `waitingKey` for it (with a certificate in use, `requestKey` is still the key of that one). The companion MUST NOT send the refused key again (it gets `csr_key_refused`) and MUST NOT make another one by itself: only when its own administrator asks for it.

**Errors.**

| Answer | When |
|---|---|
| `403 name_certificate_not_granted` | the right isn't there. The names go on, and so does the certificate that the companion has. With the `reason` `revoked`: the certificate was revoked, stop using its key |
| `400 invalid_parameter`, `field` `csr`, `reason` `csr_form` | the bytes differ from the template below. The message names the expected name |
| the same, `reason` `csr_signature` | the signature is wrong, or the key isn't a point of the curve |
| the same, `reason` `csr_key_revoked` | a certificate with this key was revoked for this name. Make a new key |
| the same, `reason` `csr_key_refused` | the administrator refused this key. Don't send another one unless the companion's administrator asks for it |
| `409 name_grant_on_hold`, `409 name_grant_in_use`, `401 name_grant_removed` | as for the names ([17.4](#174-duties)) |
| `400 invalid_parameter`, `field` `port` | `port` is 0 (in the request for an approval, the `field` is `certificate`) |
| `422 address_refused`, `reason` `not_registered`, `not_confirmed` or `not_the_pair` | see above. `not_confirmed` is for `DELETE` only |
| `429` with `Retry-After` | the limit for changes that the records have: 6 a minute and 60 an hour |
| `503` | no primary, or one that doesn't know these calls. Keep what you have |

#### A new key, and renewal

WrenDNS orders a key that has no certificate yet **without a question** only when all of these are true: the call comes from a **confirmed address** (that of the approved request, or the addresses that the grant had when an administrator last gave the right, accepted an address or allowed a key; for a companion reached at another address than it calls from, [17.7](#177-reached-at-another-address-than-it-calls-from), the confirmed **pair**: the call comes from the confirmed calling address and states the confirmed address); the router or the DHCP server gives that address to the same MAC as then, as far as both are known; and the companion has no finding that nobody has seen. Otherwise the request waits (`waitingKey`, reason `admin`) until an administrator allows or refuses that key. A companion sends its requests from the address family that it used for the approval.

WrenDNS renews by itself with the stored request, so with the same key, also while the companion sleeps, as long as its records are answered. The companion learns of the new chain from `leaf`. A companion MAY send a new key at any time, and SHOULD when it thinks that somebody has the old one; the old chain stays until the new one is there, and one day after the companion fetched the new one from a confirmed address WrenDNS revokes the certificates of its earlier keys. Certificates last 90 days today and will last less (64 days from 2027-02-10, 45 from 2028-02-16); a companion MUST NOT depend on the number.

#### The certificate request (CSR)

WrenDNS passes the request on to Let's Encrypt unchanged, so it takes **one form only**: it builds the signed part itself, from the allowed name and the 65 octets of the public key, and compares byte for byte.

- PKCS#10, version 0, an **empty subject**, an EC **P-256** key as an uncompressed point;
- one attribute, the extension request, with one extension, `subjectAltName`, **not marked critical**, with exactly one DNS name, the allowed one, in lowercase;
- the signature algorithm ECDSA with SHA-256 without parameters, a right signature, and nothing after it;
- at most 1024 octets of DER. Every length is DER's shortest form.

The request for `films.home.example.net` (22 octets), in hex; `X`, `Y` and the signature differ from key to key:

```
30 81 EF                                 CertificationRequest
  30 81 96                               certificationRequestInfo (what is signed)
    02 01 00                             version 0
    30 00                                subject: empty
    30 59                                SubjectPublicKeyInfo
      30 13
        06 07 2A 86 48 CE 3D 02 01       id-ecPublicKey
        06 08 2A 86 48 CE 3D 03 01 07    prime256v1
      03 42 00 04 <X: 32> <Y: 32>        the point
    A0 34                                attributes
      30 32
        06 09 2A 86 48 86 F7 0D 01 09 0E     extensionRequest
        31 25
          30 23                              Extensions
            30 21                            one Extension
              06 03 55 1D 11                 subjectAltName, with no "critical"
              04 1A
                30 18
                  82 16 66 69 6C 6D 73 2E 68 6F 6D 65 2E 65 78 61 6D 70 6C 65 2E 6E 65 74
  30 0A 06 08 2A 86 48 CE 3D 04 03 02    ecdsa-with-SHA256, no parameters
  03 48 00 30 45 02 21 00 … 02 20 …      BIT STRING: the DER signature over certificationRequestInfo
```

With another name the lengths change with it. For a name of `n` octets: `82 n`, `30 n+2`, `04 n+4`, `30 n+11`, `30 n+13`, `31 n+15`, `30 n+28`, `A0 n+30`, and certificationRequestInfo has `n+128` octets. The signature's length (usually 70 to 72 octets) sets the length of the BIT STRING and of the whole request.

The `PUT` call in [`vectors/name-grant-vectors.json`](vectors/name-grant-vectors.json) has a whole request for this name, and `answers` has the answers (`certificateReady`, `certificateWaiting`, `recordsCertificate`).

**How to make it.** Make the key once, keep it in the data volume (mode `0600`), and never send it anywhere.

*OpenSSL* (3.x), which makes the key and the request:

```sh
openssl req -new -sha256 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem \
  -subj / -addext "subjectAltName=DNS:films.home.example.net" -outform DER -out csr.der
```

In Git Bash on Windows, set `MSYS_NO_PATHCONV=1`, or `-subj /` is taken for a path. An OpenSSL configuration that adds request extensions of its own makes another form.

*.NET:*

```csharp
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest(new X500DistinguishedName(""), key, HashAlgorithmName.SHA256);
var names = new SubjectAlternativeNameBuilder();
names.AddDnsName("films.home.example.net");
request.CertificateExtensions.Add(names.Build()); // not critical
byte[] der = request.CreateSigningRequest();
```

*Rust, rcgen:* rcgen marks `subjectAltName` **critical** when the subject is empty, so a request made with `subject_alt_names` is refused as `csr_form`. Leave those empty and add the extension whole:

```rust
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut out = vec![tag];
    match n {
        0..=127 => out.push(n as u8),
        128..=255 => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
let mut params = rcgen::CertificateParams::default();
params.distinguished_name = rcgen::DistinguishedName::new();
let names = der(0x30, &der(0x82, name.as_bytes()));
params.custom_extensions
    .push(rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 17], names));
let csr = params.serialize_request(&key)?.der().to_vec();
```

#### The companion's duties

1. **One source of its certificate at a time, chosen in the companion:** its own self-signed certificate (the start), files that its administrator installed, its own ACME client, or WrenDNS.
2. **WrenDNS is chosen by the companion's administrator.** A new companion that has only its self-signed certificate MAY choose it by itself when it is approved with the right. One with installed files or its own ACME client MUST NOT change by itself; it MAY offer it.
3. **It always has something to serve:** it MUST keep its self-signed pair as the fallback.
4. **It MUST check a chain before it uses it:** `chainKey` is a key that it has, the certificate fits that key, has the name, is valid now, and came over a call to a trusted member ([17.1](#171-rules-for-every-call)). It writes the pair to a new file, tries to load it, and only then changes over, without a restart.
5. **It MUST NOT drop a working certificate because of what WrenDNS said,** with one exception: `revoked`. After any other `403`, `401`, `503` or silence it goes on with what it has.
6. **It MUST make a new key for every `request_needed` and `revoked`,** and never send an old request again after the right was away.
7. **It MUST NOT send `Strict-Transport-Security`** while WrenDNS is its source: with it, browsers refuse the self-signed fallback and offer no way to go on. Its settings stay reachable by its IP address.
8. **To change to WrenDNS:** choose it, send the request, and serve the old certificate until the new chain is checked. **To change away:** set up the other source, check it, change over, then send `DELETE`.
9. **When WrenDNS goes away** (removed, right taken away, or not reachable) it serves the certificate until its end. From a third of its life left it warns its administrator and names the other sources. When it has ended, it serves the self-signed one.
10. The certificate is for the name, not for an address. A companion SHOULD lead a browser that opened it by its IP address to the name.

### 17.9 Finding WrenDNS and Other Companions (Optional)

*(REQ: API-919, ADR-1242.)* A companion that nobody told an address can look for WrenDNS, in the home's domain `<zone>`:

| Question | Answer |
|---|---|
| `_wrendns._tcp.<zone>` SRV | the name and the port of the nodes' HTTPS listener: one record for the shared name, or one for each node |
| `_wrendns._tcp.<zone>` TXT | `v=1`, `path=/api/v1` |
| `companion.<zone>` A, AAAA | the shared address, or the nodes', for an app that can't ask for SRV |
| `_services._dns-sd._udp.<zone>` PTR | the service types in the home that can be found (RFC 6763), `_wrendns._tcp` among them |
| `_<id>._tcp.<zone>` PTR | `<id>._<id>._tcp.<zone>`, the companion's service as an instance with its own SRV and TXT, for apps that browse. The SRV and TXT records of 17 at `_<id>._tcp.<zone>` itself stay |
| `GET https://companion.<zone>/.well-known/wrendns` | the same as JSON, without a sign-in |

```json
{
  "v": 1,
  "wrendns": { "url": "https://dns.home.example.net", "api": "/api/v1", "approval": true },
  "services": [
    { "id": "films", "name": "Films", "type": "_films._tcp", "host": "films.home.example.net", "port": 443, "url": "https://films.home.example.net" }
  ]
}
```

1. **Where to look, in this order:** an address that the companion's administrator typed; the domain that DHCP gave, or the container's search domain; the domain of the companion's own reverse name; mDNS (`_wrendns._tcp.local`), which no node announces yet. The companion shows what it found and lets its administrator change it.
2. **It is only a hint (MUST).** Anybody on the network could answer such a question. A companion that isn't approved goes on with [17.2](#172-the-approval), whose code covers the key of the certificate that it saw: a false WrenDNS gives a code that doesn't match. A companion that is approved MUST NOT call another member, or change its trusted list ([17.1](#171-rules-for-every-call) rule 3), because of what it finds here.
3. An SRV record has the name that the certificate is most likely to cover. `companion.<zone>` may not be in the certificate. Before the approval a companion notes the key that it sees, as in 17.1 rule 2.
4. `approval` says that this WrenDNS can approve companions, not whether it takes a request now. Nothing here tells a version, a node's name as such, a device or a state.
5. **`services`** has only approved companions that an administrator lets be found, an entry for each port. `url` is left out when WrenDNS doesn't know how the port is opened; an app MUST NOT guess. `name` is text from the companion: show it as text. An app still checks the certificate of the service.
6. Clients outside the home's networks, over the remote connection or through a proxy get no answer, and neither does anybody when it is switched off (`404`, as from a node that doesn't know this section). At most 30 calls a minute from one address (`429` with `Retry-After`). Ask at the start and when a call fails, not all the time.
7. New fields can come within `v` 1: ignore those that you don't know.

---

## 18. Node Facts (Optional)

*(REQ: API-920, ADR-1248. Added to major version 1. A companion that doesn't know this section changes nothing.)*

A companion that watches the network sees a node ask public resolvers and name servers. With this call it learns from each node that this is the node's normal work.

`GET /api/v1/companions/self/node-facts` with the companion token. **Each node answers only for itself:** call each member (`members[].api`, [Section 6](#6-keys-members-majority-merging-token-rotation-and-pairing)) and keep one answer for each node.

| Answer | Meaning |
|---|---|
| `200` | the facts ([`node-facts.schema.json`](schemas/node-facts.schema.json), samples in [`vectors/node-facts-samples.json`](vectors/node-facts-samples.json)), with `Cache-Control: no-store` |
| `403` `companion_node_facts_off` | this companion doesn't have the right. Go on without, and say so to the administrator |
| `404` | the node doesn't know this call. Go on as before |
| `429` `rate_limited` | more than 60 calls a minute for one token on one node; wait as `Retry-After` says |
| `401` | as for [`self`](#3-endpoints-on-the-node) |

**The right.** A setting of the companion's entry. Not set, the companion with the id `xdr` has it and every other one doesn't. An administrator can turn it on for another one (a guarded change) and can turn it off. `Self.node_facts` says which it is. While a node doesn't know that every member of its cluster knows this setting, the default gives nothing on it: `Self.node_facts` is `false` and the call answers `403 companion_node_facts_off`. A right that is turned on counts. So a companion asks again later, and judges each node by its own answer.

### 18.1 The Fields

| Field | Content |
|---|---|
| `schema` | `wrendns.companion.node-facts/1` |
| `issuer`, `node` | as in `Self`: the cluster and the node that answers |
| `time`, `valid_for_s` | when the node made the answer, and for how many seconds it counts (300) |
| `addresses` | the node's own addresses (at most 16). No loopback or link-local address |
| `dns_server`, `listeners` | the node answers DNS: protocol (`udp`, `tcp`, `dot`, `doh`, `doh3`, `doq`), port and addresses of each configured listener (at most 16) |
| `shared_addresses` | the shared addresses that the node knows (at most 8), each with `held`: whether this node has it now |
| `resolves_from_root` | the node asks the root servers and the name servers below them itself |
| `upstreams` | at most 64: `name`, `protocol` (`udp`, `tcp`, `tls`, `https`, `h3`, `quic`, `dnscrypt`, `recursive`), `host` (`null` for `recursive`), `port`, `addresses` (at most 8; those the node knows now, which can be none), `host_shortened`, `through_proxy` |
| `dns_traffic` | the other DNS traffic that is configured: `kind`, `servers` (`host`, `port`, `addresses`), `zones` |
| `links` | `cloud_tunnel` with host and port, when the cluster is linked to WrenDNS Cloud |
| `planned` | `update_rollout` or `certificate_renewal`: `state` (`running`, `scheduled`), `start` and `end` (RFC 3339, or `null` when not known) |

| `dns_traffic.kind` | What the node does |
|---|---|
| `name_lookup` | plain DNS (port 53) to these servers, to find the address of a server that it calls (an upstream named by host, a list's site, the update check) |
| `certificate_check` | asks the name servers of these zones for the proof of a certificate |
| `record_check` | asks the name servers of these zones for a delegation record |
| `dns_update` | DNS UPDATE and zone transfer (RFC 2136) to these servers; this is how certificate and dynamic DNS records are written to a server of your own |
| `network_dns_check` | checks these DNS servers of the network |
| `listener_probe` | probes these extra listener addresses |
| `root_zone_copy` | transfers the root zone (TCP port 53) from these root servers |

The checks and updates at a DNS provider come only from the node that makes them (the primary). The name servers of a zone are listed only after the node has looked them up for its own work; it makes no lookup for this answer, so `servers` can be empty while `zones` isn't. Records at a provider with an HTTPS API, dynamic DNS among them, are written over that API and make no DNS query.

**What the answer never holds:** a path, a query or a user part of an upstream's address; a header, a TLS name, a credential or a proxy's address; anything of filter lists, clients, tokens, other nodes or other companions.

**Host names that may hold an account ID.** Some services put the account into the host name (`abc123.dns.example.org`). The node gives a host name in full only when it is one of its public presets (or `one.one.one.one`), or when every label before the registrable domain is one of `dns`, `doh`, `dot`, `doq`, `ns`, `resolver`, `public`, `secure`, `security`, `family`, `unfiltered`, `home`, with at most two digits after it. Otherwise it gives the registrable domain only and sets `host_shortened`. The registrable domain is the last two labels, or three under a two-letter country domain with a common second level (`co.uk`). The addresses are given as usual. A companion MUST NOT read a shortened host as "every host of this domain"; it goes by the addresses. An upstream's `name` is the administrator's own text, and an address literal is given as it is.

### 18.2 How a Companion Uses It (MUST)

1. **It is the node's statement, not a proof.** A changed node could name any address as its upstream.
2. Use it **only for DNS traffic from that node** (its `addresses`, and a `shared_addresses` entry with `held`) **to what is stated**: the upstreams, and the servers of `dns_traffic`, `links`, each on the stated port and protocol. Everything else that the node does is checked as before. Inbound traffic to `listeners` is expected of a DNS server.
3. **Show such traffic as expected. Don't hide it.**
4. **Tell the administrator when the list changes** (upstreams, `resolves_from_root`, the kinds of `dns_traffic`, `links`). New addresses of an unchanged host are not a change of the list.
5. **It lapses** `valid_for_s` seconds after `time`, and with the pairing: after `401` `companion_removed`, or after `403` `companion_node_facts_off`, drop it at once. Don't keep it for a node that no longer answers beyond that time.
6. With `resolves_from_root`, "what is stated" is every name server **on port 53**, and nothing else: no other port, and no other protocol than plain DNS over UDP and TCP.
7. `planned` explains restarts and certificate traffic. It widens nothing.
8. Ignore fields that you don't know. Treat a list entry with a `protocol` or `kind` that you don't know as not stated. Text from the node (names) is data: show it as text.

---

## 21. What a Companion Knows about a Device or a Domain (Optional)

*(REQ: API-922, ADR-1255. **Proposed: no node asks yet, and the text can still change.** It will be an addition to major version 1. A companion that doesn't know this section changes nothing, and is never asked. Section numbers 19 and 20 are kept for other texts.)*

When somebody opens the page of a device, or the details of a domain, WrenDNS shows a few lines of what a companion knows about it. For this the **node asks the companion's server**, at that moment and for that one subject. The companion sends nothing by itself, and there is no call for a list.

**The companion says that it offers the call** with `insight` in its health answer ([4.2](#42-health-get-health-healthschemajson)). A node sends no subject to a companion that doesn't say so, or of a kind that isn't named there. Nothing in the manifest or the pairing is needed. An administrator gives WrenDNS the right to ask, for each companion ([21.5](#215-the-right-and-when-a-node-asks)).

### 21.1 The Question

`POST /.well-known/wrendns-companion/v1/insight`, over HTTPS to the registered `upstream`, with the entry's TLS pin. `Content-Type: application/json`, at most 4 KiB:

```json
{"request": "<compact JWS>"}
```

There is no cookie, no `Authorization` and no `Origin`. The JWS is at most 2,048 bytes and is signed with the key that the node signs tickets with ([6.1](#61-keys-keysschemajson)). Its header is exact:

```json
{"alg": "EdDSA", "typ": "wrendns-companion-insight+jwt", "kid": "<kid>"}
```

The payload, for a device:

```json
{
  "iss": "wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw",
  "aud": "wrendns-companion:xdr",
  "node": "pi-01",
  "role": "viewer",
  "subject": {"kind": "device", "address": "192.0.2.40", "mac": "02:00:5e:10:00:28"},
  "iat": 1798727520,
  "exp": 1798727550,
  "jti": "AAECAwQFBgcICQoLDA0ODw"
}
```

and for a domain `"subject": {"kind": "domain", "name": "cdn.example.com"}`.

| Claim | Rule |
|---|---|
| `iss`, `aud`, `node` | as in a ticket ([5.2](#52-claims-ticket-claimsschemajson)) |
| `role` | `viewer`, `operator` or `admin`: the role of the person who looks. A custom role is sent as the highest of these that it contains |
| `subject.kind` | `device` or `domain` |
| `subject.address` | `device` only, required: one IPv4 or IPv6 address of the home, in its shortest form |
| `subject.mac` | `device` only, optional: lower case with colons, when the node knows it now. What it means for the answer is below |
| `subject.name` | `domain` only, required: lower case, ASCII (A-labels), no last dot, 1 to 253 characters, at least two labels |
| `iat`, `exp` | NumericDate, `exp - iat` at most 30 |
| `jti` | 22 characters (16 random bytes), used once. The answer repeats it |

The question doesn't name the person: there is no `sub`, `name`, `email`, `sid` or address of the browser. A companion MUST NOT ask for them. The role, the node and the time are in it, and in a small home they can be enough to tell who it is, so [21.6](#216-duties-of-the-companion-must) holds for them too.

**Which device it is.** An address can pass to another device, and an answer about the wrong one is worse than none. So the companion:

1. answers with `matched: "mac"` when the question has a MAC and the companion's present record of the address has the same one;
2. answers `found: false`, `not_known`, when the question has a MAC and that record has another one;
3. otherwise (no MAC in the question, no record of the address, or none with a MAC) answers only when it saw the device at this address in the last **15 minutes**, with `matched: "address"`. If not, `found: false`, `not_known`.

### 21.2 The Checks (MUST)

In this order; the first one that fails decides. Leeway for the time is 10 s on both sides, and the key set is refreshed as in [5.3](#53-normative-11-step-verification-order), check 2.

1. The raw path is the literal one, the connection is HTTPS, and there is no `Origin` header: no browser makes this call. No CORS header is sent.
2. Envelope and header as in check 1 of 5.3, with this `typ` only and the limit of 2,048 bytes → `400 insight_invalid`. A ticket or an assertion is refused here, and this JWS MUST be refused at `handoff` and as a `WrenDNS-Assertion`.
3. `kid` is known, its key belongs to `node`, and `node` is on the current member list → `401 insight_key`.
4. The signature → `400 insight_invalid`.
5. `iss`, `aud`, `role`, `subject` and the types → `400 insight_invalid`.
6. `iat <= now + 10` → else `401 insight_time`. `exp >= now - 10` and `exp - iat <= 30` → else `401 insight_expired`.
7. `jti` wasn't seen before → else `401 insight_replayed`. Keep it until `exp + 10`, shared by all instances of the companion.
8. The companion is registered and enabled → else `403 not_registered`. It isn't in `pairing_needed` and the node doesn't refuse its token → else `503 poll_failing`.
9. Then the companion's own role table: what this role may see there. What it may not see is left out of the answer as a **whole field**. `alerts` is given whole or left out whole: a companion MUST NOT leave out or lower the number of one class because of the role. The same holds for `affected_devices`. A title that the role may not see is left out of `newest`, and the numbers stay. When the role may see nothing of the subject, or not even whether it is known, the answer is `found: false` with `not_for_this_role`, and this check comes before the subject is looked up.

### 21.3 The Answer

`200`, `Content-Type: application/json`, `Cache-Control: no-store`, at most **8 KiB**, within **1 second**. The companion answers from what it has. It MUST NOT start a scan, or ask a third party, because of this call. When it can't answer in time it says `503 unavailable`.

```json
{
  "schema": "wrendns.companion.insight/1",
  "jti": "AAECAwQFBgcICQoLDA0ODw",
  "found": true,
  "matched": "mac",
  "as_of": "2026-12-31T14:32:00Z",
  "device": {"id": "dev-0042", "last_seen": "2026-12-31T14:31:40Z", "agent": "online", "isolated": false},
  "alerts": {
    "open": {"critical": 0, "high": 1, "medium": 0, "low": 3, "info": 0},
    "newest_at": "2026-12-31T13:58:10Z",
    "newest": [
      {"title": "Unusual outbound connection", "class": "high", "time": "2026-12-31T13:58:10Z"}
    ]
  },
  "vulnerabilities": {"confirmed": 2, "possible": 5},
  "link": "/devices/dev-0042"
}
```

| Field | For | Rule |
|---|---|---|
| `schema` | both | required, exactly this text |
| `jti` | both | required, the one of the question |
| `found` | both | required. With `false` only `schema`, `jti`, `reason` and `as_of` count |
| `reason` | both | required with `found: false`: `not_known` (the companion has no record that fits), `not_for_this_role` (the role may see nothing of it, known or not), `not_this_kind` (it doesn't answer for this kind of subject) |
| `matched` | device | required with `found: true`: `mac` or `address`, [21.1](#211-the-question) |
| `as_of` | both | required: when what it says was true, by the companion's clock. Mostly now; earlier when it comes from a store that isn't up to date |
| `device.id` | device | optional, the companion's own ID of the device, `^[A-Za-z0-9._:-]{1,64}$` |
| `device.last_seen` | device | optional, or `null` when never |
| `device.agent` | device | optional, `none`, `online` or `offline` |
| `device.isolated` | device | optional, `true` or `false` |
| `affected_devices` | domain | optional, how many devices have an open alert that names the domain. Left out when the companion can't or may not say it. That is **not** "none", and the node says so |
| `alerts` | both | optional; for a domain it has only `newest`. For a device it is left out when the companion can't or may not say how many there are, with the same meaning |
| `alerts.open` | device | required in `alerts`, with a number for **each of the five classes**, also when it is 0 |
| `alerts.newest_at` | device | optional, the time of the newest open alert |
| `alerts.newest` | both | optional, at most **3**, the newest first: `title`, `class`, `time`, all required. It is empty or left out when every number of `open`, or `affected_devices`, is 0 |
| `vulnerabilities.confirmed`, `.possible` | device | optional |
| `link` | both | optional, where to read more in the companion, [21.4](#214-what-the-node-refuses) |

- **Classes** are a closed list: `critical`, `high`, `medium`, `low`, `info`. **Agent states** are the three above. A later text can add values: the node counts and shows a class that it doesn't know as "other", and an agent state that it doesn't know as "unknown".
- **What the node says.** "No open alerts" only when `open` is there and every number is 0, and for a domain "no device" only when `affected_devices` is there and 0. Each `reason` has words of its own, and so has `found: true` with nothing else to show: none of them reads as "nothing is wrong".
- **Numbers** are whole, 0 to 99,999. A companion that has more sends 99,999.
- **`title`** is plain text of 1 to 120 characters, without control, bidirectional or invisible characters. It can hold text from the network, so the companion shortens and cleans it. The node does so again and shows it as text.
- **All times** are RFC 3339 in UTC.
- **Never in the answer,** for any role: command lines, user names, file paths, raw events, notes, AI reports, settings. The node can't check this in a title, so the companion MUST.

| Refusal | Code | The node |
|---|---|---|
| 400 | `insight_invalid` | says "not available" |
| 401 | `insight_key`, `insight_time`, `insight_expired`, `insight_replayed` | the same |
| 403 | `not_registered` | the same |
| 429 | `rate_limited`, with `Retry-After` | waits that long, at most 5 minutes |
| 503 | `unavailable`, `poll_failing` | says "not available" |
| 404 | (any body) | takes it that the companion doesn't offer the call now, whatever its health answer says, and asks again after 10 minutes |

The node reads at most 1 KiB of a refusal and compares `code` with this table. Any other code is `unknown`, and no text of a refusal is shown. Any other status is an answer that the node refuses.

### 21.4 What the Node Refuses

The node takes only a `200` with a JSON object of this form. It follows no redirect and reads no more than 8 KiB. **The whole answer counts as "not available"** when `schema` or `jti` isn't the expected one, a required field is missing, a type or a bound is wrong, `reason` or `matched` isn't a value of 21.3, `matched` is `mac` for a question without one, alerts are listed although every number is 0, or `as_of` is more than 10 seconds ahead of the node's clock or more than 1 hour behind it. Between 5 minutes and 1 hour the page shows it as old. Unknown fields are ignored and not passed on.

**The `link`** is a path in the companion, which WrenDNS opens under the companion's registered origin, as a menu entry ([8.1](#81-embed-entry-url--route-validation)). **The route rule of 8.1 holds for it, with all its steps and limits:** it is resolved against the companion's origin and has to stay there, and the path is decoded once and compared in lower case after that. Three things are added: the text is printable ASCII, the path has no `//`, and nothing under `/.well-known/` is allowed, not only the contract's own paths. The node drops a link that breaks this, and shows the rest. It never fetches a link. The node and its page use the same samples for the rule of 8.1 (21.7).

### 21.5 The Right, and When a Node Asks

- **The right** is a setting of the companion's entry, `insight`, apart from those of other sections, because the question tells the companion which device or domain somebody looks at, with the person's role, the node and the time. *(Proposed: not set, the companion with the id `xdr` has it and every other one doesn't.)* Giving it is a guarded change, taking it away is simple. A link has no right.
- A node asks only for a signed-in person who opens a page, never for a token, an agent or a display, and never in the background. The page has to be open over HTTPS, and WrenDNS has to be the one that signs this person in at the companion: `open` is `frame`, `tab_signin` or `pass` ([10.1](#101-open-mode-selection-matrix), [15](#15-stage-2-pass-through-b4-rules-live)).
- It asks only for a device that it knows now, from its DHCP, router or client tables, and never for a name of the home. One user causes questions for at most 64 different devices and 128 different domains an hour on a node, as [17.5](#175-reads-optional) limits the other direction.
- It asks for the same subject and role at most once in 30 seconds (10 after a failure), at most 120 times a minute, and has at most 4 questions open. A companion MUST allow that much for each node, and MAY answer `429` above it.
- **Each node asks for itself,** with its own key. Two nodes can ask the same question.
- The query log's privacy level decides what may be asked: at level 0 devices and domains, at level 1 devices only (and the node drops the titles and the link), at levels 2 and 3 nothing.

### 21.6 Duties of the Companion (MUST)

1. Use the question for the answer only. Don't store or log the subject, don't make an event, an alert or a profile of it, don't work out who the person is, and don't pass it on. The `jti` is kept for check 7.
2. Answer for the one subject that was asked for. No other device and no list.
3. Change nothing because of the call.
4. Decide by `role`. Don't take the question as a sign-in: it makes no session, and nothing but this answer may depend on it.

### 21.7 Schema, Samples and Conformance (to Come with T31.45)

- `schemas/insight-request.schema.json`: the payload of 21.1, with `subject` as one of the two forms.
- `schemas/insight-answer.schema.json`: the answer, with every bound of 21.3, and `alerts.open` with the five classes, all required, and room for more. `schemas/health.schema.json` gets `insight`.
- `vectors/insight-samples.json`:
  - **valid answers**, each with what the page says: a full device; one without an agent; every class 0; `alerts` left out; `found: true` with nothing else; `matched` by MAC and by address; `found: false` with each of the three reasons; a domain; a domain with 0 devices; an old answer; a class that isn't known yet;
  - **answers to refuse:** another `jti`; `found: false` without a reason or with an unknown one; a device without `matched`; `mac` for a question without one; a class without a number; `alerts` of a device without `open`; alerts listed with every number 0; four alerts; a number out of bounds; a time ahead; more than 1 hour old; more than 8 KiB;
  - **links**, kept or dropped: plain ones, with a query and a fragment, each at its limit and over it, and percent-encoded, upper-case and dot-segment forms of every rule in 21.4;
  - **refusals:** each code of 21.3, an unknown code, a body that is too long and one that isn't JSON.
- `vectors/insight-vectors.json`: signed questions with fixed test keys and a fixed time, one for each check of 21.2, each with the expected status and code, and one for each case of "which device it is" in 21.1.
- The stub offers the call in its health answer and answers it, or does neither like an older companion, and the test runner has the samples and the vectors.
