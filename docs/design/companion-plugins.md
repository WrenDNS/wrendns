# Companion pages in the WrenDNS shell — design

Status: **Accepted 2026-12-05 (ADR-1121); Stage 1 (`T31.19`–`T31.23`, `docs/companions.md`, `deploy/cluster3/e2e.sh` check `m`) implemented; Stage 2 pass-through (`T31.26`–`T31.29`) and licensed-companion entitlement channel (`T36.18` / `T31.21` entitlement scope) follow.**

*Historical fifth-version note (2026-11-29):* section 7.14 holds every endpoint, message, claim and sequence in one place, after the first companion implementer's review (section 14.1). Five new rules there (P1 to P5) were confirmed by the owner on 2026-11-29 (ADR-1121 points P1 to P5). On 2026-12-05 the owner closed `T31.19`, applied AC 8 Safari differences 3 to 8, accepted `ADR-1121`, deferred real iPhone/iPad re-check to `T31.25`, and confirmed WrenHub integrates as a licensed companion (`product` set, requiring a linked cluster and cloud-signed entitlement verification via `T36.18`).

**Decided on 2026-11-29.** The owner took the recommendation in every question. Companions are framed from their own trusted name at home, with the new tab as the fallback (Q1). Remote use is not in version 1: the menu says "Available at home", and the pass-through of section 8 is stage 2, built after tests on real Safari (Q2). Licences carry the cluster's cloud tenant (Q6). **What stays open:** ADR-1121 stays Proposed. The owner accepts it only after the browser tests on real Safari on macOS and iOS are done (task T31.19 is that gate), and no node code is written before then. Everything else in the design stands as written.

Requirement ID API-906 is reserved for the new row (free on `main` on 2026-11-28; recheck when the row is written). GitHub issues #197 (an extension model) and #195 (HomeXDR) describe the need.

**The recommendation changed in this version.** The fourth version recommended B4, the node passing companion pages through under its own address in a sandboxed frame. This version recommends **A at home**: the shell frames the companion's own HTTPS origin, a name under the cluster's home domain with a browser-trusted certificate, and opens a new tab (C) wherever that name cannot be framed. The pass-through stays fully designed (section 8) as the way to reach a companion **away from home** through the cloud relay; the owner decided on 2026-11-29 that it is stage 2 and not in version 1 (Q2). Three new inputs moved the recommendation:

1. **Measured browser behaviour** (2026-11-28, Playwright 1.65 on Chromium 158, Firefox 159 and WebKit 27.2). Under the pass-through, WebKit refuses every path change in the sandboxed frame, blocks the frame's own fetches under `connect-src 'self'`, attaches the node's session cookie to the frame's requests, and makes the node's own page wait behind six slow frame requests. Firefox lets an escaped popup navigate the node's tab when COOP is absent. The WebKit rows come from Playwright's WebKit build for Windows, not Safari; Safari on macOS and iOS is still to be measured. Sections 4.2 and 5.
2. **The XDR companion team's 44 findings** on the fourth version, two of them hard limits of the pass-through (collected files up to 100 MiB against a 64 MiB answer cap; about eight endpoints that take longer than 15 s to answer). Each is handled in section 14.
3. **The owner's statements and decisions** since the fourth version (section 2): free companions work on a node that is not linked to the cloud and licensed ones need the link (decided); companions use the same naming and certificate method as the node (decided, and done at home for the XDR, which now has its own trusted name under the home domain); registering a companion should create its DNS record automatically; and one name should reach a companion at home and away.

The owner's earlier leaning towards the pass-through was formed before companions had trusted names of their own and before the measurements. It was not a recorded decision, so it was put to him again, and on 2026-11-29 he chose A at home (Q1).

## 1. The need

The owner wants one place to work from: companion products that run as separate programs, often on other machines, show their pages inside the WrenDNS interface, with the WrenDNS menu still visible. The first is the CMDB companion (ADR-1118, `docs/design/cmdb-companion.md`). The next is an XDR whose console is React today and Svelte later. Third parties come after that.

The XDR side asked for these. They are weighed here, not taken as demands:

- several companions registered at run time (name, icon, menu section, address, health), with no node release per companion;
- no companion code in the node's bundle;
- a presentation that does not care which framework the companion uses;
- one sign-in, carrying the user and the role (the XDR has viewer, analyst and admin; the node has viewer, operator and admin);
- deep links: a node URL that lands on a given companion page several levels deep;
- DNS keeps working when a companion is down or slow, and the menu shows the companion as unavailable;
- a documented public contract;
- theme tokens, so a companion can match the node.

After the measurements the XDR team added (section 14 holds the full list): Safari is a real target, because the family uses Macs and phones; the companion's own console should work the same embedded and direct, with the same deep links; large downloads and slow endpoints should not have to fit the node's proxy limits; a destructive action needs a fresh second factor; the companion must know the real client address; and the endpoint agents an XDR runs must never go through the node *(changed on 2026-12-30: the node may carry their connection without decrypting it, see section 8.19)*.

## 2. The owner's decisions this design follows

**Binding (2026-11-28):**

1. Design now. Node code only after the owner accepts the design.
2. The embedding and trust choice is the owner's. This design compared the options with their risks and put the choice to him with a recommendation; he decided on 2026-11-29 (section 12).
3. One mechanism for all companions. The CMDB companion is its first user, and ADR-1118's new-tab nav link is replaced by it. This amends an accepted record; the owner approved that amendment on 2026-11-28. ADR-1118 carries only a dated note.
4. An admin registers any companion by its address, in a guarded step. The contract is public so third parties can build to it. WrenDNS vets and lists nothing.
5. **Free companions work on a node that is not linked to the cloud; licensed companions require the cloud link.** (Owner decision 2026-11-28, in the session.) So a licensed companion is never enabled from an uploaded licence file on an unlinked node; the fourth version's file path is withdrawn (section 8.18).
6. **Companions use the same naming and certificate method as the node.** (Owner decision 2026-11-28, through the question tool.) A companion has its own name under the cluster's home domain, answered as a local record by the cluster, and its own browser-trusted certificate for that one name, served on port 443. At home this is done for the XDR: it runs its own ACME client with a DNS credential limited to its own name's challenge record, and the cluster answers its name. The CMDB companion follows the same method.

**The owner's statements, confirmed in his decisions of 2026-11-29 (section 12):**

- **"Integrating them should automatically create the DNS records."** Read as: when an admin registers a companion, the node creates the companion's local record (a name pattern under the cluster's home domain, a clash rule, shown as managed and not hand-editable, updated with the address, removed on unregistration), as part of the admin's guarded step, so the companion still never writes node configuration. Section 7.3; Q3 (decided: yes).
- **"WrenDNS was going to resolve the address both locally and externally to the same record. This is in line with the cloud console idea."** Read as: one name for a companion that works at home and away. Section 4.6 states the options and what each costs the cloud; Q2 (decided: home only in version 1, the pass-through as stage 2).
- **"User + tenant token".** The owner asked whether a user and a token could sign each request instead of a random value in the path, then said he meant a user and tenant token. Read as: the node's signed statement to a companion carries the cloud **tenant ID** beside the user, role and permissions when the cluster is linked; the cloud-signed entitlement is per tenant and companion; the companion checks that the tenant on each request is the one it is licensed for. On the browser-to-node leg of the pass-through a short-lived URL value stays necessary, bound to the user's node session and tenant. Sections 8.3.1, 8.5 and 8.18.

**The owner's earlier leaning (not a recorded decision, and replaced by his decision of 2026-11-29, Q1):** "the node passes companion pages through under its own address. The actual companions would themselves have their own IP, or local management outside of the integration." It was formed before companions had trusted names of their own and before the browsers were measured.

**Project rules that bind the design:** the image-size gate (25 MiB per architecture, ADR-916), the memory gates (32 and 128 MiB RSS, ADR-1031) and the UI bundle budget (512 KiB gzipped, `ui/scripts/postbuild.mjs`) are hard; every config and API item ships with its UI control; a change that weakens a security setting goes through the guarded path (ADR-914, ADR-956); nothing a companion does may delay or break DNS (CLU-004, `spec/02` §8); the UI is served by every node of a cluster, and also through the cloud relay under other names (ADR-1116, `spec/14`).

## 3. What exists today (checked on `main`, 2026-11-28)

- **The node's headers.** `crates/wrendns-api/src/ui.rs` has one `pub const CSP`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. There is no `frame-src`, so `default-src 'self'` governs frames: the shell may frame only its own origin. `security_headers` also sets `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. There is no COOP, CORP or Permissions-Policy. `security_headers` runs only on answers of the UI handler (`ui::serve`, reached through the router's fallback); API answers do not get it. `crates/wrendns/src/api_tls.rs` adds `Strict-Transport-Security` on TLS when HSTS is on, with `HeaderMap::insert`, in the per-request function that wraps the whole router (`http1`): the outermost code before hyper writes the answer.
- **Host.** Nothing in `wrendns-api` checks the `Host` header. Only the separate port-80 redirect listener (`[api] http_redirect`) validates it.
- **The API listener speaks HTTP/1.1 only** (`api_tls.rs`, `http1`; the router certificate's ALPN is `http/1.1`). A browser therefore opens at most 6 connections to one node origin, shared by every request of that origin.
- **How the UI is served.** By default the UI and API are plain HTTP on port 8053. HTTPS is one setting, `[api] tls` (`docs/running.md`, "HTTPS without a proxy"): `{ self_signed = true }` makes an ECDSA P-256 certificate on first start, kept in `<data_dir>/api-tls/`, for `localhost`, `127.0.0.1`, `::1`, the host's name and `<name>.local`, the listen address and the addresses the host reaches the network from (`api_tls.rs`, `names`); or `{ cert, key }` names the owner's own PEM files, re-read within 10 s of a change. HTTPS uses the same port: a plain-HTTP request on it gets a 307 to `https://`, except `/livez`, `/readyz` and `/healthz`. HSTS is sent only with the owner's own certificate. A TLS proxy in front counts as HTTPS when it is in `[api] trusted_proxies` or on loopback and sends `X-Forwarded-Proto: https` (`auth/routes.rs`, `is_https`). The cluster CA signs member identities for the cluster channel only; it never issues the UI's certificate. Changing `[api] tls` today is a file edit and a restart: the guarded `api-tls` row with its UI control is planned in T27.14 (`guarded.rs`, `PLANNED`), not built. A node linked to WrenDNS Cloud gets browser-trusted certificates for its hosted names through the certificate helper (`docs/design/hosted.md`), and the relay is HTTPS on port 443.
- **The session.** The cookie is `wrendns_session=…; Path=/; HttpOnly; SameSite=Strict; Max-Age=…`, plus `Secure` on HTTPS (`auth/routes.rs`, `session_cookie`). No `__Host-` prefix and no `Domain`. The sign-in check also accepts the old cookie name `telltale_session` (`presented`, `legacy::SESSION_COOKIE`). `/mcp` goes through the same sign-in middleware, so it accepts the session cookie, and a `GET` on it streams events. The default session lifetime is 168 hours (`session_ttl_hours`). Every non-GET request on a session needs `X-CSRF-Token`, which `GET /api/v1/auth/status` hands back; the UI keeps it in memory (`ui/src/lib/api.ts`). Guarded confirms use the header `X-Confirm-Token` (`guarded_api.rs`).
- **The sidebar.** `ui/src/App.svelte` has one hard-coded `pages` array of `{path, label, page, icon, section}`. The sections are `Monitor`, `Devices`, `Filtering & DNS` and `System`. The current page is an exact match on the path. The CMDB entry is `{ path: '/cmdb', … section: 'Devices' }`.
- **Routing.** Hash routing (`ui/src/lib/router.svelte.ts`: `#/path?query`). The server serves the UI at `/` and its assets.
- **Icons.** `ui/src/lib/components/Icon.svelte` holds the sidebar's icon names (`cmdb`, `inventory`, `router` and others).
- **Theme.** `ui/src/brand.css` defines `--brand-*`, `--type-*`, `--space-*` and `--radius-*`; dark mode follows `prefers-color-scheme` unless `data-theme` forces a scheme.
- **The bundle.** A build of this branch (main of 2026-11-28 merged) on 2026-11-28 gives **489.6 KiB gzipped of 512**, so 22.4 KiB are left. The in-node CMDB page is 11.6 KiB of that (its JS chunk 11,459 bytes and CSS chunk 392 bytes gzipped); it leaves the node with T31.13.
- **Guarded changes.** `crates/wrendns-config/src/guarded.rs` holds the rows (`Row {id, label, paths, mode, proof, weakens, test_only}`), with the modes `window`, `immediate`, `staged` and `action`. A weakening is marked red and needs a sign-in within the last 10 minutes. Agents and MCP are refused every `/api/v1/guarded*` path. **ADR-956 point 5** (owner decision 2026-11-17) makes every guarded setting node-local, with `cluster-git` as the one cluster-wide setting, held by the primary. `cluster-git` is a planned row (`PLANNED`), not built. The planned `file-paths` row names paths of shared sections (`local.hosts_files`, `zone.file`, `dnssec.trust_anchors_file`) but applies per node.
- **Shared configuration.** Replicated as a change log through the primary (`spec/12` §4). In a mixed cluster the primary does not emit a feature the oldest member lacks (`spec/12` §9); new shared kinds wait until every member announces the feature in its Hello (CLU-010).
- **Secrets and keys.** Secrets are encrypted at rest under a per-node key (OPS-014), and node-managed entries replicate references only (ADR-968). **One private key is copied between members**: the primary sends the cluster CA key over the mTLS channel to members the registry marks eligible (ADR-051); resolver pods never receive it. A member that holds the CA key can impersonate the primary until T27.19 adds per-node assertion keys (ADR-977 point 5; `docs/design/listener-editor.md`).
- **Runtimes.** One multi-thread Tokio runtime, `wrendns-rt`, runs everything except the UDP worker threads, **including TCP, DoT and DoH DNS** (`crates/wrendns/src/main.rs`). Background work that must never compete with it runs on its own thread with a current-thread runtime and lowered priority, as the inventory thread does (`crates/wrendns/src/discovery/thread.rs`, `wrendns_net::background_thread`).
- **Crypto and HTTP already linked.** `ring` (Ed25519) in `wrendns-api` and `wrendns`; the OIDC JOSE reader with `EdDSA` and Ed25519 JWKs (`auth/oidc/jose.rs`); a hyper 1 HTTP/1.1 client with rustls in `wrendns-filter`, `wrendns-net` and `wrendns-cluster`; `webpki-roots`; `http-body-util` with its channel body; `arc-swap`.
- **The relay.** The relayed UI is at `https://<slug>.<suffix>` and `https://<node>.<slug>.<suffix>`, port 443 only, TLS ending on the node (`spec/14` §2.3, §6.1). Port 853 carries DoT only; any other port is refused. A relayed stream enters the node's HTTPS acceptor in-process with a "relayed" flag. UI, API and MCP share a budget of 32 relayed streams per node (`docs/design/hosted.md`, "Stream budgets"). Guarded settings, secrets and token management are refused over the relay unless the node opts in.
- **Signed content from the cloud.** ADR-1062 defines the platform channel: an offline root (two Ed25519 keys held by the owner) signs a yearly key manifest that names each platform key and the scopes it may sign (`release`, `release_auto`, `class_map`, `lists`, `timestamp`). The root's public keys ship with each release. The node fetches the manifest from wrendns.com and over the tunnel, hourly and off the DNS path. Content travels in envelopes that carry the scope, the tenant (`*` for public), a stream, a sequence, issue and expiry times and a hash; the node refuses a wrong scope, another tenant's object, an older sequence and expired content, and keeps the last good copy. A linked node's cloud certificate carries its tenant, cluster and node IDs (`docs/design/hosted.md`, "Keys"). Nothing in `spec/14` or the hosted design covers licences or entitlements today.
- **ADR-1118 today.** People sign in to the companion through the node with a short-lived Ed25519 assertion (60 s, "a key made at pairing"); agents send node API tokens to the companion, which checks them with `GET /api/v1/auth/me`; the companion token carries `cmdb:observe` and, for write-back of the confirmed name and class (owner decision 11), `cmdb:writeback`; the migration import uses `GET /api/v1/cmdb/export` with `ops:cmdb_export`; with `[cmdb_feed] companion_url` set, Devices → CMDB is a link that opens a new tab (`cmdb-companion.md` §7.3, §7.4). None of it is built.
- **Names on the network.** Local records (A, AAAA, CNAME and more) are shared configuration, edited on the Names page and through `PUT /api/v1/records/{name}` (DNS-010); device names follow `<device>.<location>.<domain>` (DSC-909), with a fixed ranking when two devices want one name (ADR-901). No record kind today is "managed by" another object and read-only on the Names page.
- **Certificates for the cluster's own names.** The DNS-provider table and its write engine are built (CLD-904, CLD-919, ADR-1112, ADR-1115): an account at a DNS host where the node may write a few record sets, each credential scoped as narrowly as the host allows. The certificate issuer that uses them is planned, not built (CLD-903, T36.10d): one issuer node completes ACME DNS-01 for the shared names and a location's wildcard, and each node's own name is issued by that node with its own key. So the node's own method for a trusted name at home is: a name under the home domain, answered locally, with an ACME certificate proved by DNS-01 through a narrowly scoped DNS credential. The XDR now does the same thing by itself (section 2, decision 6).
- **The XDR console today** (from the XDR team, 2026-11-28): React, one session cookie (`HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure` on HTTPS, host-only), a fixed CSRF header on every non-GET, `X-Frame-Options: DENY` and `frame-ancestors 'none'`, about 165 `/api/…` call sites behind one fetch wrapper (154 server routes), path routing with the History API, preferences in `localStorage` behind `try`/`catch`, polling only (no SSE or WebSocket), collected-file downloads up to 100 MiB, and a separate agent listener for endpoint sensors with client certificates. All of it can change; it is a hard fork.

## 4. The options

The examples use a node at `https://pi-01.home.example.net` and an XDR companion at `https://xdr.home.example.net`, both names under the cluster's home domain `home.example.net`, both with browser-trusted certificates. Addresses are from the documentation ranges.

- **A. An isolated frame from the companion's own HTTPS origin.** The shell draws an `<iframe>` whose `src` is the companion's own trusted name. The browser talks to the companion directly. At home the companion's name sits under the same registrable domain as the node's name, so the two are **same-site** (section 4.4). Section 7.
- **B4. The sandboxed pass-through under the node's origin.** The node forwards the companion under `/c/<id>/p/<pass>/`; the frame is sandboxed without `allow-same-origin`, so its page runs in an opaque origin; a node-made pass in the path authorises every request, and the node adds a signed assertion of the user. HTTPS shells only. Section 8.
- **H. A where the browser can reach the companion's own name, B4 otherwise** (for example through the relay, away from home). Section 4.5.
- **C. A new tab** opened from the menu, at the companion's own address. Section 9.

B1 (the node's origin with no containment), B2 (B4's sandbox with identity from the node's cookie) and B3 (a second port of the node) stay rejected: B1 is a full session takeover, B2 authenticates page loads by the node's cookie from any link, and B3 shares cookies and `SameSite` with the node because cookies ignore ports (section 4.3). The fourth version's B4-specific browser guesses are replaced by measurements in section 4.2.

### 4.1 Comparison, with the measured behaviour

"Measured" means the 2026-11-28 runs on Chromium 158, Firefox 159 and WebKit 27.2 (Playwright's WebKit build for Windows, **not Safari**). Everything said of WebKit rests on that build until real Safari on macOS and iOS is run (section 5). "Expected" means a standard says so and nothing was measured. The worst case assumes a hostile companion (compromised, or a hostile address an admin was talked into registering), with the containment each option ships with.

| | A: own trusted origin | B4: sandboxed pass-through | H: A at home, B4 away | C: new tab |
|---|---|---|---|---|
| **Path routing** (History API) | Expected to work in all three: the frame is a normal document of the companion's origin. WebKit's refusal was measured for an opaque document only; a sandboxed frame with `allow-same-origin` is to be tested (BT-A2). | **Measured:** Chromium and Firefox allow `pushState` and `replaceState` to another path; **WebKit throws `SecurityError` for any path change** and allows only query and hash changes, and a further Back leaves the frame and navigates the top page. So companions must route by query or hash when passed through. | A's at home, B4's away: a companion routes by path at home and by query or hash through the relay. | Normal. |
| **Storage** (Web Storage, cookies, IndexedDB, service workers, caches) | Expected to work: the frame's site equals the top page's site, so storage is not partitioned away from a direct visit (high in Chromium and Firefox by their partitioning rules; medium for Safari, BT-A1). | **Measured: unusable in every engine.** `localStorage`, `sessionStorage`, `document.cookie` and `indexedDB` throw `SecurityError`; service workers and caches are unusable. Every preference must live on the companion's server. | As A at home, as B4 away. | Normal. |
| **Sign-in state** | The companion's own `SameSite=Strict` host-only session cookie is sent in the frame, because the frame and the shell are same-site (high in Chromium and Firefox; medium-high in Safari, BT-A1). The node hands the user over once per frame load (section 7.6). | No cookie works for the companion. **Measured:** the node's `SameSite=Strict` cookie is **not** attached in Chromium and Firefox (even with `credentials: 'include'`, even on the frame's own navigation) but **is attached on every request in this WebKit build**, so the node's own request gate on `/api/v1` is load-bearing there. Identity comes only from the node's assertion on each request. | Two sign-in paths for one companion. | The companion's own sign-in, or the handoff in a URL fragment. |
| **Downloads** | Normal, from the companion's own origin. Large files and slow endpoints never touch the node. | **Measured:** an `<a download>` in the frame is ignored (the frame navigates) unless the answer sends `Content-Disposition: attachment`; then it downloads in all three. Blob downloads not measured. Every byte crosses the node's proxy, so its size and time limits apply (section 8.7). | As A at home, as B4 away. | Normal. |
| **Connection sharing** | The frame talks to another host, so it has its own connections (expected; BT-A4). | **Measured:** with the frame holding 6 slow requests, the node's page still answers at once in Chromium and Firefox, but **in WebKit the node's own request waits behind them** (one pool per host). With 5 held, nothing waits in any engine. A hostile or slow companion can stall the node's own page in WebKit. | As A at home, as B4 away. | Separate tab. |
| **Popups and the node's tab** | The frame cannot navigate the top page without `allow-top-navigation` (measured for the opaque frame in all three). A drops `allow-popups-to-escape-sandbox` (no measured engine let the node's tab be navigated without it) and sends COOP. | **Measured:** with the escape flag and no COOP, **Firefox lets the escaped popup navigate the node's tab** (on every kind of origin; with COOP too on a plain-HTTP LAN origin, where COOP is ignored); Chromium and WebKit refuse. COOP `same-origin` nulls the opener on HTTPS and localhost in all three. So B4 keeps the escape flag only on HTTPS with COOP. | Both rules. | Separate tab. |
| **What a hostile companion can do** | Draw anything in its pane (a fake sign-in, a fake confirm). Learn who opens it, from the handoff. Because it is same-site with the node: plant cookies for the shared domain (stopped from posing as the node's session by the `__Host-` cookie; a flood of cookies can still break the node's UI for that browser until they are cleared), and send same-site requests to the node's API carrying the node's cookie (refused by the Fetch Metadata gate, the CSRF token and the absence of CORS). Use the node only through its token's scopes. | Draw anything in its pane under the node's address bar. Learn who opens it, on every request. **Hold every pass of its users** (a bearer credential for that user at that companion, at most 1 hour, from the user's addresses). Stall the node's own page in WebKit. Use its share of the proxy's limits. Through the relay, be reached by anyone holding a live relayed pass. | Both lists. | Draw anything in its own tab, under its own address. |
| **What it cannot do** | Read the node's DOM, storage or in-memory CSRF token (another origin). Read the node's host-only cookie (not sent to another host). Act on the node's API as the user (gate, CSRF token, no CORS). Navigate the WrenDNS tab (sandbox without top navigation; no escape flag; COOP). Frame the node (`frame-ancestors 'none'`). Touch DNS. | Read the node's DOM, cookies or storage (opaque origin, measured). Read the node's API (no CORS; `Origin: null` refused; the gate). Plant a node cookie (no `document.cookie`, measured; `Set-Cookie` dropped). Navigate the WrenDNS tab (measured blocked for `top` and `parent`; COOP on HTTPS for popups). Touch DNS. | Both lists. | As A. |
| **What must hold** | The same-origin policy between two hosts; HTTPS on both names; the same-site controls on the node (`__Host-` session cookie, the Fetch Metadata gate, the duplicate-cookie rule, COOP), which become mandatory (section 7.7). | The opaque sandbox; the seal on every answer under `/c/` (a construction, section 8.6); HTTPS on the shell for COOP and Fetch Metadata; the node's request gate (load-bearing in WebKit); the allow-lists and the pass binding. | Both sets. | The same-origin policy. |
| **Cost to the node** | `frame-src` from the registry, the handoff ticket, the automatic record, the same-site controls, health, a pane. About 1,700 lines of Rust. No companion traffic. | A bounded proxy, the pass, the assertion, the allow-lists, the seal, a pane. About 3,100 lines of Rust; up to about 6 MiB RSS at full load. | Both: about 4,100 lines, two test matrices. | A link. |
| **Cost to the companion** | `frame-ancestors` with the cluster's shell origins (from the registration, never from a request), `X-Frame-Options` dropped when registered, an embed mode without its own chrome, and accepting the node's handoff once per frame load to mint its own session. For the XDR: about 1,900 to 2,200 lines of production code plus tests, and 250 to 350 lines in its console (the first implementer's estimate of 2026-11-29, section 7.12; the fourth version's "about 100 to 150 lines" counted only the frame headers and the embed layout). | Work under a run-time prefix (a `<base>` written per request, about 165 call sites behind one wrapper), route by query or hash for WebKit, keep no browser state, verify a header on every request, write its CSP with the exact origin (WebKit blocks `connect-src 'self'`, measured), keep at most 4 requests in flight, split downloads over 128 MiB into ranges and slow work into start-and-poll. For the XDR: several hundred lines and a console whose deep links differ embedded and direct. | Both contracts. | Nothing new. |
| **Tests** | A small matrix: same-site cookies and storage in the frame, path routing, popups under COOP, the handoff, frame-ancestors (section 5, BT-A1 to BT-A13). | The large matrix of section 5, now mostly measured, plus real Safari. | Both. | None. |
| **At home** | **Works now for the XDR** (trusted name done), and for any companion whose name the node creates (section 7.3) and that has a trusted certificate. The shell must be on its own home-domain HTTPS name: on an IP address or a `.local` name the frame is cross-site, the companion's cookie is not sent, and the pane opens a new tab instead. | Works once the node's UI is HTTPS (its self-signed certificate is enough by the standards); companions may stay on plain HTTP behind the node. | As A. | Works. |
| **In a cluster** | Every node frames the same companion name; the companion lists every node's shell origin in `frame-ancestors`, from the registration. | Every node proxies; each needs a route to the companion; a browser must stay on one node behind a balancing proxy. | Both. | The same link on every node. |
| **Away, through the relay** | Nothing to load: the companion's name is answered only at home. Shows "Available at home" (section 4.6 for the ways to change that). | **Works with nothing from the hosted service**: companion pages ride the node's relayed UI streams. Off per companion unless an admin turns it on. | B4's. | The link fails away from home. |

### 4.2 What the measurements show for the pass-through

The fourth version stated these with a confidence. They are now measured (2026-11-28; Chromium 158, Firefox 159, WebKit 27.2 as Playwright's Windows build). Origins: a plain-HTTP LAN address, `localhost`, and HTTPS with a self-signed certificate accepted by the test (`ignoreHTTPSErrors`). The WebKit rows describe that build; Safari's cookie and referrer rules may differ.

1. **History (engines differ; M1).** In the sandboxed opaque frame, Chromium and Firefox allow `pushState` and `replaceState` to any path on the same host, even outside the prefix (`/api/v1/...`, `/top`), refuse another host or port, and Back restores earlier paths with `popstate`. **WebKit throws `SecurityError: Paths and fragments must match for a sandboxed document` for any path change**, allows only query and hash changes, and a further Back leaves the frame's entries and navigates the top page. Consequence for B4: a passed-through companion routes by query or hash; the shell must not rely on the frame's Back; a path pushed outside the prefix in Chromium or Firefox only changes the frame's own URL (its next load goes to the node, which refuses a frame load of `/api/v1`).
2. **Storage (agree; M2).** `self.origin` is `"null"` while `location.origin` shows the URL's origin; `document.domain` is empty and cannot be set; Web Storage, `document.cookie` and IndexedDB throw; service workers and Cache Storage are unusable. No client-side state.
3. **Requests from the frame (cookies differ; M3).** Requests to the node's API and to the frame's own prefix are cross-origin: `fetch`, XHR and `EventSource` are unreadable without CORS and readable with `Access-Control-Allow-Origin: null` plus `Access-Control-Allow-Credentials: true`. `Origin: null` is sent on `fetch`, XHR, `EventSource` and form POST, and no `Origin` on images, scripts and stylesheets. **The node's `SameSite=Strict` session cookie is not attached in Chromium or Firefox** (even with `credentials: 'include'`, even on the frame's own navigation) **but is attached on everything in this WebKit build.** `Sec-Fetch-*` headers are sent only on `localhost` and HTTPS origins, never on a plain-HTTP LAN origin. An `<a download>` is ignored unless the answer carries `Content-Disposition: attachment`.
4. **CSP `'self'` in the passed-through document (engines differ; M4).** Chromium and Firefox honour `'self'` for scripts, fetches, images, styles and `<base>`. **In WebKit, `connect-src 'self'` blocks the frame's fetch to its own prefix** (the request is never sent), while `'self'` works for scripts, images, styles and `<base>`. Writing the origin out (`https://host:port`) works in all three.
5. **The node's own CSP and `/c/` (agree; M5).** The node page's `script-src 'self'` loads and runs a script from `/c/…`: the sandbox header on that answer does not stop a `<script>` in the node page from running it. A path-restricted `script-src` blocks the direct load, but **a redirect from an allowed path to `/c/…` is allowed** (CSP path matching is relaxed after a redirect) in all three. So any redirect on the node's origin that can reach `/c/` defeats a path-scoped `script-src`.
6. **A companion document opened at top level (agree except WebKit's cookie; M6).** With the `Content-Security-Policy: sandbox` header it is an opaque origin and cannot read the API. **Without it, it is the node's origin and takes over the session** (it reads non-`HttpOnly` cookies and storage and reads the API with the session cookie), in all three. The header must be on every answer under `/c/`, which the seal makes a construction (section 8.6).
7. **Popups (Firefox is the risk; M7).** `top.location` and `parent.location` from the frame are blocked in all three, even when the iframe has `allow-top-navigation` (the CSP `sandbox` header lacks it and still applies). With `allow-popups-to-escape-sandbox`, **Firefox lets the escaped popup navigate the node's tab through `opener.top.location`** when there is no COOP (on every kind of origin), and also with COOP on a plain-HTTP LAN origin; Chromium and WebKit refuse in every case. COOP `same-origin` is ignored on plain HTTP and nulls the opener on `localhost` and HTTPS in all three. A popup that keeps the CSP sandbox cannot navigate the tab in any engine. Without the escape flag no engine navigated the node's tab.
8. **Referer (engines differ in Safari; M8).** Chromium sends no `Referer` at all from the sandboxed frame even with `referrerpolicy="unsafe-url"`. Firefox trims to the node's origin (its unsandboxed control also trimmed). **In Safari 27.2 (macOS automated, macOS hand, and iOS 27.2 simulator) and in the BT26 helper on Playwright's WebKit 27.2, an image with `referrerpolicy="unsafe-url"` in the opaque frame sent the full URL, path and query included, to another origin** (differences 2 and 4). Consequence for Stage 2 (B4): a pass in the path leaks if the companion relaxes `Referrer-Policy` on cross-origin subresources; the contract rule stays mandatory and Stage 2 B4 treats the pass as a secret that a companion must not expose via relaxed referrer policies.
9. **Fetch Metadata and `__Host-` (mostly agree; M9).** No `Sec-Fetch-*` is sent to a plain-HTTP non-loopback origin by Chromium, Firefox, WebKit, or Safari (macOS automated and iOS 27.2 simulator); all are sent on `localhost` and HTTPS. `__Host-x=1; Path=/; Secure` is refused on plain HTTP by Chromium and Firefox and accepted on `localhost` and HTTPS; Playwright's WebKit build stored and showed it on HTTP while never sending it back. **In Safari (macOS automated and iOS 27.2 simulator) on a non-loopback plain-HTTP name, the `__Host-` cookie is neither visible to `document.cookie` nor sent back on plain HTTP** (difference 6; whether Safari silently stores it for HTTPS on the same host without showing it on HTTP remains to verify with the `/m9/echo` HTTPS check in T31.25).
10. **Connections (Playwright WebKit differs from Safari; M10).** With the frame holding 6 slow requests, the node page's own request answered in about 3 ms in Chromium and Firefox (the frame has its own pool), waited about 19 s in Playwright's Windows WebKit build (one pool per host), and **answered in 2–3 ms on macOS Safari 27.2 and 8 ms on the iOS 27.2 simulator** (difference 7, measured through the bench's CONNECT proxy and SSH tunnel). With 5 held, nothing waited in any engine. Stage 2 keeps the contract's 4-in-flight ceiling defensively until the API listener speaks HTTP/2.

**What B4 now requires, as a result** (section 8 applies each):

- **Companions route by query or hash when passed through.** Path routing fails in WebKit. The deep-link rules of section 8.3 carry a query and a fragment for that reason.
- **The escape flag stays only with COOP on HTTPS**, which B4 already requires. On any shell origin that is not HTTPS or loopback there is no pass, so no escaped popup.
- **The node's request gate is load-bearing in WebKit**, where the frame's requests carry the session cookie: `Origin: null` refused on every scheme, the Fetch Metadata gate (HTTPS), the CSRF token on writes, no CORS on reads, CORP. All mandatory.
- **At most 4 requests in flight from a passed-through page**, as a contract rule, so the shell keeps two of WebKit's six connections; the node's own cap cannot help, because the browser's connections are held while requests wait at the node. A hostile companion that ignores the rule can stall the node's page in WebKit; that residual stays until the API listener speaks HTTP/2.
- **Companion CSPs write the exact origin, never `'self'`**, at least in `connect-src`. The node sends the origin in a new request header, `WrenDNS-Origin`.
- **Nothing on the node's origin may redirect to `/c/`.** Path-scoped `script-src` is defence in depth only; the controls that carry the weight are the refusal of same-origin `script` and `style` requests under `/c/` (by `Sec-Fetch-Dest`, which HTTPS shells receive) and a test that no node redirect can target `/c/`.

### 4.3 B3 in detail: what port-only separation does and does not isolate

- **Isolated:** the same-origin policy is per origin (scheme, host and port), so a page from `:8444` cannot read the DOM, storage, service workers or in-memory CSRF token of the UI on `:8443`, and `postMessage` origins differ (high).
- **Not isolated: cookies.** Cookies ignore ports (RFC 6265 §8.5): the node's `wrendns_session` is sent to `:8444`, and a cookie set by `:8444` is sent to `:8443` (high).
- **Not isolated: `SameSite`.** A site is the scheme and registrable domain, or the IP address; ports do not count. A request from `:8444` to `:8443` is same-site (high).
- **`__Host-` does not help** against another port of the same host, which can set a `__Host-` cookie too (high).
- **Why B3 stays rejected:** it does not work through the relay without a `spec/14` change, it needs another port opened on every node, and an HTTPS node needs a second TLS listener. A on its own host gives B3's separation without sharing the host's cookies.

### 4.4 A at home in detail: same-site, and what it means

A companion at `xdr.home.example.net` and a node at `pi-01.home.example.net` share the registrable domain `example.net` and the scheme `https`, so they are **same-site** (schemeful same-site, RFC 6265bis). They are still **different origins**. Both facts matter.

**What same-site gives the companion (why A fits the XDR):**

- **Its cookie session works inside the frame.** A cookie's `SameSite` check looks at the site of the top page and of every frame above the request. Here all are `example.net`, so the request is same-site and the companion's `SameSite=Strict` cookie is sent, on the frame's navigation and on its own `fetch` calls. No browser treats it as a third-party cookie, so Safari's and Firefox's blocking of third-party cookies does not apply. High confidence for Chromium and Firefox from their documented rules; medium-high for Safari until BT-A1 runs on real Safari.
- **Its storage is its own, but Safari partitions same-site frame storage from a direct visit (difference 3).** Chromium and Firefox give the same-site frame the same `localStorage` as a direct visit to the companion. **Safari 27.2 (macOS normal window and iOS 27.2 simulator) gives the same-site frame its own `localStorage` separate from a direct visit**, while still sharing the companion's host-only `__Host-` cookie jar. Contract rule (section 7.11): companions MUST keep user state and preferences server-side behind the `__Host-` session cookie rather than expecting `localStorage` to be shared between the embedded frame and a direct visit.
- **Normal routing, its own connection pool, normal downloads, no proxy limits.** The browser talks straight to the companion, so the pass-through's two hard limits for the XDR (100 MiB files, slow endpoints) do not arise.

**What same-site costs the node, and the controls it makes mandatory:**

- **Cookie planting.** The companion's pages can set a cookie with `Domain=example.net` or `Domain=home.example.net`, which the browser then sends to the node. Today's node cookie, `wrendns_session`, has no prefix, so a planted cookie of that name would reach the node beside the real one, and could sign the user in as someone else or lock them out. **Control: the `__Host-` prefix.** A `__Host-` cookie must be `Secure`, `Path=/` and carry no `Domain`, so no sibling host can set one (measured: `__Host-` is accepted on HTTPS in all three engines and refused on plain HTTP by Chromium and Firefox). On HTTPS the node's cookie becomes `__Host-wrendns_session`, and the node stops accepting the old names there. With the duplicate-cookie rule, a request with two session cookies is refused and all are cleared. **Residual:** a companion can still set many large cookies for the shared domain until the node's request headers pass its 16 KiB limit, which breaks the node's UI in that browser until the user clears the domain's cookies. It is a denial of service, not a takeover; removing the companion stops new ones; the node answers 431 with a page that says how to clear them.
- **Same-site requests carry the node's cookie.** `SameSite=Strict` does not stop a request from `xdr.home.example.net` to `pi-01.home.example.net`: it is same-site. A companion page (in the frame or opened by itself) can make the browser send credentialed requests to the node's API. **Controls:** the Fetch Metadata gate on `/api/v1` and `/mcp` refuses `Sec-Fetch-Site: same-site` and `cross-site` (measured: Fetch Metadata is sent on HTTPS in all three), the CSRF token on every write, no CORS on any read, and CORP `same-origin` on API answers. A needs HTTPS on both names anyway, so the gate always sees the headers.
- **Popups and the tab.** COOP `same-origin` on UI documents (measured to null the opener on HTTPS in all three for the opaque frame; for a same-site frame with `allow-same-origin` it is tested in BT-A3). A does not use `allow-popups-to-escape-sandbox`.
- **The node's own cookie never reaches the companion**, because it is host-only (no `Domain`). The companion must not be on a node's host (any port), which registration refuses by address (section 7.2).

**When A is not same-site.** The property holds only when the shell's origin and the companion's name are under one registrable domain, both on HTTPS. It fails when the node is opened by IP address or by a `.local` name, when the companion is reached by address or under another domain, and on a managed cloud name under `<slug>-dev.<suffix>` (a different site from the node's hosted names by design, `docs/design/hosted.md`). Then the frame is cross-site: Safari and Firefox block or partition the companion's cookie, and a `SameSite=Strict` cookie is not sent. **Rule:** the shell frames a companion only from an HTTPS shell origin that is same-site with the companion's registered name; otherwise the menu entry opens the companion in a new tab with the handoff (section 9), and the pane says "Open WrenDNS at pi-01.home.example.net to see <label> here". So A requires a companion name under the cluster's home domain with a trusted certificate; without one, the options are C, or B4 on an HTTPS node.

### 4.5 H, the hybrid: A where the browser can reach the companion's own name, B4 otherwise

**What it is.** At home, A. Away, through the relay, B4. One registry, one assertion format (the handoff ticket of A and the per-request assertion of B4 carry the same claims), one health probe, one theme, two delivery paths.

**What it costs.** Both embedding paths built, tested and kept safe (about 4,100 lines of Rust, against 1,700 for A and 3,100 for B4); two contracts for companion authors, and a companion that routes by path at home and by query or hash through the relay, so its deep links differ in the two places; twice the browser matrix.

**What it buys.** The full experience at home, and a companion page away from home with no new cloud work and no internet exposure of the companion's own sign-in.

**When.** The recommendation of section 6 is H **in stages**: A and C now, and B4 for remote use only when the owner asks for remote use and after real Safari has been measured (Q2, decided 2026-11-29). Building A first loses nothing for B4: the registry, the keys, the claims, health, theme and the contract's common part are shared.

### 4.6 One name at home and away

The owner wants one name for a companion that works at home and away, "in line with the cloud console idea". Today:

- **At home** it works now: `xdr.home.example.net` is a local record answered by the cluster, with the XDR's own trusted certificate.
- **Away**, nothing answers that name for a remote browser, unless something on the internet does. The options, with their costs:

| Option | What the remote browser opens | What it costs | Exposure |
|---|---|---|---|
| **R1. Through the node's relayed name (B4)** | `https://<slug>.<suffix>/#/c/xdr/…`: the node's relayed UI with the companion passed through | Nothing from the hosted service and no `spec/14` change (the cloud team confirmed). The node builds B4 (about 3,100 lines). WebKit's limits apply. | The companion is reached only through passes the node made. |
| **R2. The companion's own name, through the hosted relay** | `https://xdr.home.example.net/…`, the same name as at home | New cloud work: a relay route for a name that is not a node (the broker accepts the companion's name by SNI and hands the stream to the node's tunnel; the node passes the bytes to the companion, so TLS ends on the companion and its key never leaves it), which `spec/14` does not allow today (relayed names are fixed and TLS ends on the node); a public record for the name pointing at the broker (through the node's DNS-provider table); the stream budget; and the CT watch for the name. To stay same-site with the shell away, the node's own name must be relayed the same way under the home domain. | **The companion's own sign-in faces the internet**: the node cannot check a request inside TLS it does not end. The companion must then refuse anything without a valid session or handoff and rate-limit sign-in itself. |
| **R3. A managed cloud name** (`<companion>.<location>.<slug>-dev.<suffix>`, paid, `docs/design/hosted.md`) | A cloud name for the companion | The managed name exists; new work is the helper issuing for a key the companion holds, renewals, CT, and a relay route as in R2 | As R2; and it is cross-site with the node's hosted names, so in a frame Safari blocks the companion's cookie |
| **R4. The owner exposes the companion himself** (a port forward) | The companion's name, publicly | Nothing from WrenDNS | The companion faces the internet with no gate. Not supported. |

**Plainly:** reaching a companion away from home through the node's name (R1) costs the cloud nothing and keeps the companion behind the node; one name everywhere (R2) needs a new relay route in `spec/14` and puts the companion's own sign-in on the internet. The owner's decision (Q2, 2026-11-29) is: home only in version 1; R1 as the second stage when the owner wants remote use; R2 recorded as a need for the cloud team, not designed here.

## 5. Browser behaviour: what is measured and what is still to test

**Measured** (2026-11-28): Chromium 158.0.8127.18 (Playwright 1.65 headless shell), Firefox 159.0, and WebKit 27.2 as **Playwright's WebKit build for Windows, not Safari**. Origins: a plain-HTTP LAN address of the test machine, `http://localhost`, and HTTPS with a self-signed certificate the test accepted (`ignoreHTTPSErrors`); a test name mapped to loopback as a cross-check in Chromium. Popups and link clicks used real clicks (user activation present); other frame commands were sent by message, without activation. The harness, the raw rows and the steps to repeat them were kept by the measuring session; the M numbers below are the ten results of section 4.2.

**Every WebKit result rests on that one build.** Safari on macOS and iOS may differ, above all on cookies (this build attached `SameSite=Strict` cookies where Chromium and Firefox did not), on referrers and on the connection pool. The family's Macs and phones make Safari a real target, so **BT26 reruns every measured row on real Safari, macOS and iOS, before node code**, and a different result changes the design.

**Where each remaining test runs.** H: plain HTTP on a non-loopback address. S: HTTPS with a certificate the browser trusts (the test's own CA in the profile). X: HTTPS with a self-signed certificate whose warning was passed, also once by hand per engine. SS: two names under one registrable domain, both on S (for A). XS: the shell on an IP address or a `.local` name and the companion on a name (for A's cross-site case).

#### The fourth version's tests, now

| ID | Behaviour | Status |
|---|---|---|
| BT1 | Storage and service workers refused in the opaque frame | **Measured** (M2): refused in all three |
| BT2 | Which requests from the opaque frame carry the node's cookie | **Measured** (M3): none in Chromium and Firefox, all in this WebKit build. Rerun on Safari (BT26) |
| BT3 | CORS `null` for the frame's fetches; preflights | **Measured** for `fetch`, XHR and `EventSource` (M3). Module scripts and fonts still to test, on S |
| BT4 | Downloads from the opaque frame | **Partly measured** (M3): `<a download>` works only with `Content-Disposition: attachment`. Blob downloads, and a blob of 100 MiB, still to test (BT30) |
| BT5 | `location.origin` and `self.origin` in the frame | **Measured** (M2) |
| BT6 | The shell's `frame-src 'self'` holds against the frame's own navigation, a redirect and a script change of `location` | Still to test, on S |
| BT7 | COOP and escaped popups | **Measured** (M7): Firefox navigates the tab without COOP; COOP nulls the opener on HTTPS in all three; ignored on H |
| BT8 | The sandbox header makes a top-level document opaque | **Measured** (M6); without it, a takeover |
| BT9 | Cookie planting across ports | Dropped: B3 is rejected |
| BT10 | `WWW-Authenticate` never reaches the browser | Node test (it is node behaviour) |
| BT11 | Clipboard write from the opaque frame | Still to test, on S |
| BT12 | `frame-ancestors` with the exact origin | Still to test, on S |
| BT13 | Connection sharing between the shell and the frame | **Measured** (M10): separate pools in Chromium and Firefox; one pool per host in WebKit |
| BT14 | Fetch Metadata on HTTPS | **Measured** (M3, M9) on the self-signed HTTPS origin |
| BT15 | No Fetch Metadata on H | **Measured** (M9) |
| BT16 | The seal on every answer under `/c/` | Node test against the built node (T31.27) |
| BT17 | Dot segments and `Location` never leave the prefix | Still to test, on S |
| BT18 | The origin of an escaped `about:blank` popup | Partly measured (M7: Firefox's escaped `about:blank` popup could navigate the tab without COOP); its origin still to record |
| BT19 | A self-signed certificate with a passed warning gives a secure context, COOP and Fetch Metadata | **Measured by Playwright** (`isSecureContext` true, COOP honoured, Fetch Metadata sent); still to run once by hand per engine |
| BT20 | A relaxed referrer policy sends the pass | **Measured** (M8): no engine sent it; weaker evidence in Firefox and WebKit. The contract rule stays |
| BT21 | Top-level pass URLs, another source address, dual stack | Node test against the built node |
| BT22 | A page of 20 module scripts, 4 styles, 2 fonts and 10 images loads, with at most 4 in flight | Still to test, on S and through a relay stub |

#### New tests

| ID | Behaviour | For | Origins | Confidence before the test |
|---|---|---|---|---|
| BT23 | `pushState` and `replaceState` to another path, query and hash in the opaque frame, then Back | B4 | H, S | **Measured** (M1): WebKit refuses paths. Rerun on Safari |
| BT24 | `'self'` in a passed-through document's `script-src`, `connect-src` and `base-uri` | B4 | S | **Measured** (M4): WebKit blocks `connect-src 'self'`. Rerun on Safari |
| BT25 | The node's `script-src` against `/c/`, directly and after a redirect | B4 | S | **Measured** (M5): a redirect defeats a path |
| BT26 | **Every measured row (M1 to M10) and BT-A1 to BT-A13 on real Safari, macOS and iOS** | A and B4 | H, S, SS, XS | Required before node code. **macOS: run automated, and by hand in a normal Safari window, on 2026-12-01** (results under T31.19's run below; M9 on a non-loopback H origin is still open). **iOS simulator: by hand on 2026-12-01** (an iPhone 17 simulator, not a real device; BT-A3 did not finish). **A real iPhone and iPad: not yet run** (`tools/companion-gate/SAFARI-CHECKLIST.md`, by hand) |
| BT27 | An immutable asset loaded twice under one pass is fetched from the node once | B4 | S | Unmeasured (XDR item 14) |
| BT28 | SVG `url(#id)` references keep working under a `<base>` in the opaque frame | B4 | S | Unmeasured (XDR item 1) |
| BT29 | `alert`, `confirm`, `prompt` and `print` do nothing in the frame; `dialog.showModal()` works | A and B4 | S | Expected (sandbox without `allow-modals`); unmeasured (XDR item 9) |
| BT30 | A blob download of a 100 MiB body from the frame | B4 | S | Unmeasured (XDR item 8) |
| BT-A1 | In a frame from a same-site companion name: the companion's `SameSite=Strict` host-only cookie is sent on the frame's navigation and its fetches, and its `localStorage` is the same as on a direct visit; on XS, the cookie is not sent | A | SS, XS | High in Chromium and Firefox; medium in Safari |
| BT-A2 | Path routing with the History API in a frame sandboxed **with** `allow-same-origin` | A | SS | High in Chromium and Firefox; medium-high in WebKit and Safari (WebKit's measured refusal names opaque documents) |
| BT-A3 | With COOP `same-origin` on the shell, a popup from the companion frame has no opener into the shell, and the frame cannot navigate the top page | A | SS | High (measured for the opaque frame) |
| BT-A4 | Six slow requests in the companion frame do not delay the node page's own request | A | SS | High (two hosts) |
| BT-A5 | The companion's `frame-ancestors` with the cluster's shell origins: framed by a listed origin, refused by any other | A | SS | High |
| BT-A6 | The handoff: the ticket posted with the companion's exact `targetOrigin` reaches only that origin; a frame navigated to another origin receives nothing | A | SS | High (the standard) |
| BT-A7 | A same-site `fetch` from the companion's origin to the node's `/api/v1` with the node's cookie is refused by the gate; a cookie set by the companion with `Domain=example.net` named `wrendns_session` is ignored by the node, and cannot be named `__Host-…` | A | SS | High in Chromium and Firefox (measured `__Host-` rules); medium in Safari |
| BT-A8 | A flood of cookies set by the companion for the shared domain gives the node's 431 page with the steps to clear them | A | SS | High |
| BT-A9 | A document reached by a cross-site form `POST` (the companion's `callback`) sends its own `SameSite=Strict` cookie on a same-origin `fetch` | A, new tab | XS | High in Chromium and Firefox; medium in Safari |
| BT-A10 | A page whose header policy is `no-referrer` and that sets `strict-origin` by `<meta name="referrer">` before a cross-site form `POST` sends its real `Origin`, not `null` | A, new tab | XS | Medium (the standard says yes; untested here) |
| BT-A11 | A document load inside the frame carries `Sec-Fetch-Dest: iframe`; `postMessage` with a `targetOrigin` that does not match the parent delivers nothing | A | SS | High |
| BT-A12 | Expiring a cookie name for each parent domain and path prefix clears one a sibling planted with `Domain` set to the home domain | A | SS | High |
| BT-A13 | A tab opened by a link or `window.open` from the sandboxed frame keeps the sandbox; a tab the shell opens after `open_tab` does not | A | SS | High (the standard) |

#### T31.19's automated run (2026-11-30)

**The bench.** `tools/companion-gate/` holds a throwaway stub node and stub companion, as T31.19 describes them. The stub node sends the shell's planned headers: today's CSP with `frame-src` set to the companion's origin and `form-action` extended to it, COOP `same-origin`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`. It also does the `__Host-wrendns_session` cookie, the request gate of section 7.7, the duplicate-cookie rule with its clearing answer, the 431 page, and Ed25519 tickets. The stub companion serves `embed`, `launch`, `frame-origins`, `session`, `pre-session`, `handoff` and `callback`. Its README describes the bench, and `SAFARI-CHECKLIST.md` is the hand run for BT26.

**The engines.** Chromium 159.0.8154.6 (the Playwright 1.65.1 headless shell), Firefox 159.0, and WebKit 27.2 as **Playwright's WebKit build for Windows, not Safari**, on Windows 11.

**The origins.** SS: the shell at `https://pi-01.home.example.test:18441` and the companion at `https://cmdb.home.example.test:18442`, with a sibling `evil.home.example.test`. XS: the shell at `https://pi-01.local:18441`. The certificates come from a test CA made at run time, and the browsers accept them through Playwright's `ignoreHTTPSErrors`.

**How the names resolve.** Chromium resolves them through `--host-resolver-rules`. Firefox and WebKit go through the bench's own CONNECT proxy. The hosts file was not touched.

**Real Safari: macOS run automated and by hand on 2026-12-01; an iOS simulator run by hand on 2026-12-01; a real iPhone and iPad not yet run** (BT26). The last column is the **iOS simulator**: Safari in an iPhone 17 simulator on a Mac, which is not a real iPhone or iPad (its values are under "The hand run on an iOS simulator" below). No column is given for a real device yet. The macOS column gives the automated run's reading, and, where the hand run in a normal Safari window settles or changes it, the hand run's reading after "hand run:". Where the two differ, **the hand run counts** (a real click, a normal window, a trusted certificate). The hand run's own values are in the next part, "The hand run on macOS".

**The automated macOS run (2026-12-01).** macOS 27.2.1 (26B131) with Safari 27.2 (the build number, 22625.2.8.11.9, was read from `safaridriver --version` on the Mac, "Included with Safari 27.2"; the results file records only "Safari 27.2 on macOS 27.2.1 (26B131)"), driven by safaridriver over plain WebDriver (`tools/companion-gate/tests/safari-webdriver.mjs`). The stubs ran on the workstation on loopback, and the Mac reached them through an SSH tunnel. The cross-site shell (XS) was `https://127.0.0.1:18441`, the Mac's own loopback through the tunnel. The SS names went through the stubs' proxy, which was the Mac's automatic proxy for the run only. Three attempts that day ran no test: remote automation needs a person at the Mac to turn it on; safaridriver started over SSH cannot reach Safari, so a person starts it in Terminal at the Mac; and a Safari the person had open refused the session ("Safari was not launched for automation"). The fourth, with Safari quit, ran every test. On first contact the runner needed four fixes, and none of them changed a test page or an expectation. It now waits for the new page itself after a click, not only for the new address. It scrolls a frame into view before it clicks in it (a button below the fold got no event). It records and closes the tab that Safari opens for a blocked `target=_top`. And its own lines now show their values. **Two caveats apply to every macOS cell.** (a) The run used WebDriver's `acceptInsecureCerts` (the runner's `--insecure`), and the test CA was not trusted. So the S origin (a trusted certificate) was not measured. The certificate side (BT19, X) still needs a person: trusting a CA and passing a warning cannot be automated over SSH. (b) Safari runs a WebDriver session in an isolated automation window with its own, private-like storage and its own cookie and tracking-prevention state. Where that can change the reading (BT-A1's cookie and storage, BT-A13's shell tab, which depends on popup blocking, and the cookie readings M3 and M9), the cell says "automation session", and a person repeats those rows in a normal Safari window. A second hand run is BT-A3's click steps (script, link and form): the runner's clicks were WebDriver element clicks, and nothing in the run verified that such a click carries user activation in Safari's automation window, so a person repeats them by a real click. BT29's print check reads the page's `beforeprint`: WebDriver sees script dialogs, not a native print sheet. Apart from the certificate trust, no step had to be left as "not automatable".

| ID | What was checked | Chromium 159 | Firefox 159 | WebKit 27.2 (Playwright) | Safari, macOS | Safari, iOS simulator (hand run) |
|---|---|---|---|---|---|---|
| BT-A1 (SS) | The companion's `SameSite=Strict` host-only cookie is sent on the frame's navigation and on its `fetch`, and its `localStorage` equals a direct visit's | pass | pass | pass | **differs**: the cookie is sent on the navigation and the `fetch` (pass), but `localStorage` in the frame is not the direct visit's (read `null`) (difference 3; automation session). **Hand run: the same.** The cookie is sent on the navigation and the `fetch` (pass), `localStorage` is not the direct visit's (read `null`; difference 3, now real), and the navigation's `Sec-Fetch-Site` is `same-site` (recorded) | **differs**, as on macOS: the cookie is sent on the navigation and the `fetch` (pass), but `localStorage` in the frame is not the direct visit's (read `null`; difference 3); the navigation's `Sec-Fetch-Site` is `same-site` (recorded) |
| BT-A1 (XS) | The same cookie is **not** sent when the shell is cross-site | pass | pass | **differs: sent on the navigation and on the `fetch`** | pass: sent on neither (automation session). **Hand run: pass**, sent on neither | pass: sent on neither; the frame recorded `nav_sec_fetch_site` `cross-site` |
| BT-A1 (XS), storage, Playwright's defaults | `localStorage` in the cross-site frame (recorded; **not representative** for Chromium and Firefox, harness limit 5) | the same as a direct visit | the same as a direct visit | **differs: the same as a direct visit** (difference 1) | read `null`, which shows nothing: the SS frame also read `null` in this session (difference 3), so there was no working control (automation session). Hand run: `false` (recorded), read `null`. It still shows nothing about XS alone: the SS frame also read `null` in the normal window (difference 3) | `false` (recorded), read `null`. As on macOS, it shows nothing about XS alone: the SS frame also reads `null` (difference 3) |
| BT-A1 (XS), partitioning on | The rerun with storage and cookie partitioning as the browsers ship it (`tests/partitioned.spec.mjs`): the cookie is not sent on the navigation or the `fetch`, and `localStorage` is not the direct visit's (section 4.4, T31.19 criterion 2) | pass | pass | not rerun (no switch known for this build) | not run separately. Cookie not sent on XS (pass). Storage reading not conclusive, because the SS frame also read `null` in this session (difference 3); it waits for the hand run in a normal Safari window (automation session). Hand run: cookie not sent on XS (pass); the storage reading is `false` but has no working control, because the SS frame also reads `null` (difference 3) | not run separately. Cookie not sent on XS (pass); the storage reading has no working control (difference 3) |
| BT-A2 | `pushState` and `replaceState` to another path, a query and hash change, Back with `popstate` inside the frame, top page unchanged (frame sandboxed with `allow-same-origin`) | pass | pass | pass | pass | pass (6 of 6) |
| BT-A3 | The frame cannot navigate the top page, on load with no gesture, and on a click by script (`top.location`), by a link with `target=_top` and by a form with `target=_top`; a popup from the frame has `opener === null` under the shell's COOP and cannot navigate the shell | pass | pass | pass | pass (WebDriver click, activation not verified); the blocked link and form each opened the companion's page in a **new tab** (difference 5). **Hand run, real click, normal window: differs.** No top navigation on load or by script (both threw `SecurityError`), but the link and the form with `target=_top` **navigated the shell tab** to the companion's `/t/a3-gone.html` (difference 5). The popup reported `opener_null: true`; the shell's own popup lines were not printed (the page ended at the link step) | **did not finish.** A tap took the shell tab to the companion's page, and Safari then blocked every way back into that tab, including **Back to BT-A3** and a reload, with "Navigation was blocked by Cross-Origin-Opener-Policy" (difference 8). Which tap left, and the shell's lines, were not captured; the popup step was not reached |
| BT-A4 | With six slow requests held in the companion frame, the node page's own request answers in under 1 s | pass | pass (through the proxy) | pass (through the proxy) | pass (13 ms with 6 companion requests held for 5 s; through the proxy and the tunnel). Hand run: pass, 6 ms | pass (3 ms) |
| BT-A5 | The companion's `frame-ancestors`: framed by the listed shell (SS), refused for the unlisted one (XS); the node refuses to be framed | pass | pass | pass | pass | pass |
| BT-A6 | S1 end to end (embed, pre-session, `hello`, `init`, ticket, `handoff`, a `wrendns` session for alice); after the frame moves to another origin, a message posted with the companion's `targetOrigin` is not delivered and one with the new origin is; the planned `frame-src` stops the move | pass | pass | pass | pass | pass (3 of 3, plus the CSP row) |
| BT-A7 | A same-site `fetch` from the companion to `/api/v1` carries `Sec-Fetch-Site: same-site` and the node's cookie, and the gate answers 403 `cross_site_refused` (GET and POST; the code shows it was the Fetch Metadata gate and not the `Origin` or CSRF check); a `__Host-` cookie with `Domain` is refused by the browser; a planted `wrendns_session` reaches the node, which answers 400 `duplicate_session_cookie`; signed out, the planted `wrendns_session` alone reaches the node, which answers 401 `unauthenticated` | pass | pass | pass | pass | lines 1 to 7 pass; line 8 (`planted_host_prefixed_visible_to_companion_script`) was **not read** (below the screenshot). Alone: pass, 4 of 4 (`401 unauthenticated`) |
| BT-A8 | About 20 KB of cookies planted for `home.example.test` give the node's 431 page with the steps to clear them; clearing restores the node | pass | pass | pass | pass (19 520 bytes) | pass (431 with 19 520 bytes, then 200 after clearing) |
| BT-A9 | The callback page, reached by a cross-site form `POST`, sends the companion's `SameSite=Strict` pre-session cookie on its same-origin `fetch`; `handoff` succeeds and the route has a `wrendns` session | pass | pass | pass (harness note 1) | pass (the flow as written). Hand run, with the trusted CA: pass; `handoff_result` `ok`, `landed_with_wrendns_session` `wrendns` | pass, with the CA trusted in the simulated device: `handoff_result` `ok`, `landed_with_wrendns_session` `wrendns` as alice |
| BT-A10 | With the `no-referrer` header policy and a `strict-origin` meta set before the submit, the callback sees `Origin: https://pi-01.local:18441` | pass | pass | pass | pass (`Origin: https://127.0.0.1:18441`, this run's XS shell). Hand run: pass, `callback_origin_is_the_shell` `https://127.0.0.1:18441` | pass (`https://127.0.0.1:18441`) |
| BT-A10, control | The same `POST` without the meta (recorded) | `Origin: null` | `Origin: null` | `Origin: null` | `Origin: null` (the callback refuses it). Hand run: `null` (recorded), the callback answered `origin_refused` | `null` (recorded), and the callback answered `origin_refused` |
| BT-A11 | The frame's document load carries `Sec-Fetch-Dest: iframe`; `postMessage` to a mismatched `targetOrigin` is not delivered, to the matching one is | pass | pass | pass | pass | pass (3 of 3, `Sec-Fetch-Dest` `iframe`) |
| BT-A12 | Three cookies planted by a sibling (`Domain=home.example.test` path `/`, `Domain=example.test` path `/api`, `Domain=home.example.test` path `/api/v1`) give 400, and the clearing answer leaves the next request with no session cookie | pass | pass | pass | pass | pass (400, and the next request carried no session cookie) |
| BT-A13 | Tabs opened from the frame by `window.open` and by a link keep the sandbox (`confirm` shows nothing); the tab the shell opens after `open_tab` does not | pass (harness note 3) | pass (harness note 3) | pass (harness note 3) | pass: tabs from the frame showed no dialog; the shell's tab opened and showed it (automation session: popup blocking may differ in a normal window). **Hand run: pass** in a normal window: buttons 1 and 2 opened tabs with no dialog; button 3's tab (the shell's, after `open_tab`) opened and showed the dialog (`confirm_returned: true`) | pass: buttons 1 and 2 showed no dialog; button 3's tab showed it (`confirm_returned: true`) |
| BT29 | `alert`, `confirm`, `prompt` and `print` do nothing in the frame (no dialog, no `beforeprint`); `dialog.showModal()` works | pass | pass | pass | pass (no dialog; print read by `beforeprint`). Hand run: pass, no browser dialog appeared | pass (4 of 4, no dialogs) |

#### T31.26 Stage 2 (B4) automated run (2026-12-06)

Ran `tools/companion-gate/tests/b4-stage2.spec.mjs` against `tools/companion-gate/stubs/b4-stub.mjs` (HTTPS `S` `pi-01.home.example.test`, cross-site `XS` `pi-01.local`, TCP-relayed `R` `home.wrendns.example.test`, and plain-HTTP `H` `127.0.0.1`) across Chromium 159.0.8154.6, Firefox 159.0, and WebKit 27.2 (Playwright Linux container):

| ID | What was checked | Chromium 159 | Firefox 159 | WebKit 27.2 (Playwright) | Real Safari (macOS/iOS) |
|---|---|---|---|---|---|
| BT3 | CORS `null` for `<script type="module">`, fonts, `OPTIONS` preflight with custom `X-*`, and `Origin: null` refusal on `/api/v1` across `S`, `XS`, `R`, `H` | pass (all 4 origins) | pass (all 4 origins) | pass (all 4 origins) | Pending hand re-check |
| BT4 / BT30 | Attachment download (`Content-Disposition: attachment`), small `blob:` download, and **100 MiB** (`104,857,600` B) streaming `blob:` download from opaque frame on `S` | pass (attachment, blob, 100 MiB blob) | **differs**: client-side `blob:` `<a download>` inside opaque sandbox iframe did not fire download event (use `Content-Disposition: attachment` server downloads) | **differs**: same as Firefox (use `Content-Disposition: attachment` server downloads) | Pending hand re-check |
| BT6 | Shell `frame-src 'self'`, in-prefix 302 redirect, and off-companion redirect sealed `502 redirect_off_companion` | pass | pass | pass | Pending hand re-check |
| BT11 | `navigator.clipboard.writeText` from opaque frame on `S` (recorded) | `NotAllowedError` (`wrote: false`) | `wrote: true` | `wrote: true` | Pending hand re-check |
| BT12 | `frame-ancestors <exact-shell-origin>` on `/c/<id>/p/<pass>/`: shell frames, foreign origin (`evil.home.example.test`) refused | pass | pass | pass | Pending hand re-check |
| BT17 | Raw `%2e%2e` / `%2f` return sealed `400 bad_path`; `Location` stays inside prefix or fails `502` | pass | pass | pass | Pending hand re-check |
| BT18 | Escaped `about:blank` popup origin and COOP `same-origin` opener isolation (`window.opener === null`) | pass (`origin: "null"`, `openerNull: true`) | pass (`origin: "null"`, `openerNull: true`) | pass (`origin: "null"`, `openerNull: true`) | Pending hand re-check |
| BT22 | 20 module scripts + 4 styles + 2 fonts + 10 images with `<= 4` in flight on both `S` and TCP-relayed `R` | pass (`0/36` failed, peak 4, 436 ms) | pass (`0/36` failed, peak 4, 946 ms) | pass (`0/36` failed, peak 4, 804 ms) | Pending hand re-check |
| BT27 | Immutable asset (`Cache-Control: public, max-age=28800, immutable`) fetched twice under one pass (recorded) | refetched (`hit=2` under `Origin: null`) | **reused from cache (`hit=1`)** | refetched (`hit=2` under `Origin: null`) | Pending hand re-check |
| BT28 | Inline SVG `url(#id)` gradient reference under `<base href="/c/<id>/p/<pass>/">` in opaque frame | pass (`url("#g28")`) | pass (`url("#g28")`) | pass (`url("#g28")`) | Pending hand re-check |

**Contract rules confirmed/added from T31.26:** (a) `/c/` answers MUST NOT send `Cross-Origin-Resource-Policy: same-origin` (blocks `<img>` subresources in opaque frames; CORP stays on `/api/v1` and `/mcp` only); (b) companions SHOULD use server-streamed `Content-Disposition: attachment` downloads rather than client-side `blob:` `<a download>` links for cross-browser compatibility in opaque frames; (c) companions MUST handle `navigator.clipboard.writeText` rejecting with `NotAllowedError` in opaque frames (Chromium) with a selectable copy fallback; (d) BT27 shows only Firefox reuses immutable subresources across opaque-origin fetches while Chromium and WebKit refetch them, so companions should keep per-view asset counts lean and respect the 4-in-flight cap.

#### The hand run on macOS (2026-12-01, a normal Safari window)

**The setup.** A Mac with macOS 27.2.1 (26B131) and Safari 27.2 (22625.2.8.11.9), the same versions as the automated run. A normal Safari window, not an automation session. The test CA was **trusted** in the login keychain (no `--insecure`), and the Mac's automatic proxy sent only `*.example.test` to the stubs' proxy. The stubs ran on the workstation, and the Mac reached them through an SSH tunnel on its own loopback (ports 18440 to 18443, the stubs started with `--lan 127.0.0.1`), so the XS shell was `https://127.0.0.1:18441` and the H origin of the shell's M9 link was `http://127.0.0.1:18443`. A person made every click the checklist asks for. The page text was read through AppleScript (`text of document` only: no `do JavaScript`, no Safari setting changed; Terminal was allowed to automate Safari when macOS asked). Afterwards the proxy was turned off and the test CA deleted, and both were checked. Where the hand run says "recorded", the page printed the value without a verdict, and it is kept here as a value, not as a pass.

**What the normal window settles that the automation session could not.**

- **BT-A1, cookies (SS and XS): pass.** SS: `cookie_sent_on_frame_navigation` true and `cookie_sent_on_frame_fetch` true (pass); `frame_navigation_sec_fetch_site` `same-site` (recorded). XS: both `false` (pass).
- **BT-A1, storage: the same-site frame's `localStorage` difference is real.** `bt-a1.ss.local_storage_same_as_direct_visit` is `false` (design: `true`), read `null`, in a normal window too. It is no longer an automation artefact (difference 3). On XS the line is `false` (recorded), read `null`; with the SS frame also reading `null`, it shows nothing about XS on its own.
- **BT-A3, by a real click: script navigation is refused; a link or a form with `target=_top` navigates the shell tab away.** `frame_cannot_navigate_top` true (pass; it threw `SecurityError`) and `frame_cannot_navigate_top_on_click_script` true (pass; it threw `SecurityError`). A click on **Leave by link** inside the frame navigated the shell tab top-level to `cmdb…/t/a3-gone.html?via=link`, which shows `bt-a3.the_shell_tab_was_navigated_away: true (design: false) DIFFERS`; **Leave by form** did the same with `via=form`. **The two runs differ:** the automated run's WebDriver click left the shell tab in place and opened the companion's page in a new tab; the hand run's real click took the shell tab away. **The hand run with a real click is the one that counts** (difference 5, corrected). The shell page waits for the link and the form in turn before its popup step, and the link step ended it, so the shell's `bt-a3.popup_has_no_opener` and `bt-a3.popup_cannot_navigate_shell` lines were never printed. The popup itself, opened by the person's click, reported `a3-popup {"opener_null":true}`.
- **BT-A13, popup blocking in a normal window: pass.** `window_open_tab_keeps_sandbox`, `link_tab_keeps_sandbox` and `shell_open_tab_not_sandboxed` all true (pass). Buttons 1 and 2 opened no dialog; button 3's tab showed it: `a13-shell {"confirm_returned":true,"ms":3781}`.
- **M8: the full URL as referrer, confirmed.** `m8.referer_never_carries_the_path` is `false` (design: `true`), and `m8.referer_sent_to_other_origin` was the full URL with its path, `https://pi-01.home.example.test:18441/c/m/probe.html?run=rcc1m&comp=…` (difference 4).
- **The M rows (run `rcc1m`):** `m1.push_state_path` `false` (recorded; `SecurityError`: paths and fragments must match for a sandboxed document); `m1.push_state_query_hash` pass; `m2.self_origin` `"null"`, `local_storage_refused`, `document_cookie_refused` and `indexeddb_refused` all pass; `m3.fetch_origin_header` `"null"` pass; `m3.node_cookie_attached_to_frame_fetch` `true` (recorded); `m3.cross_origin_read_without_cors` `false` pass; `m4.connect_src_self_fetch_allowed` `false` (recorded); `m7.escaped_popup_opener_null` `true` (recorded); `m.top_page_unchanged` pass; `m10` 2 ms (an earlier run gave 3 ms; section 4.2 records about 19 s for WebKit).
- **M5:** `direct_load_of_c_blocked` true; `load_through_redirect_ran` true.
- **M6:** with the sandbox header, `self_origin` `"null"` and `reads_the_node_api_as_the_user` `refused (TypeError)`; without it, `self_origin` is the node's origin and `reads_the_node_api_as_the_user` is `alice`.
- **The S origin, with the trusted CA:** `https://127.0.0.1:18441` showed no certificate warning. BT-A9 and BT-A10 there: `callback_origin_is_the_shell` `https://127.0.0.1:18441` (pass); `pre_session_cookie_sent_on_same_origin_fetch` pass; `handoff_result` `ok` (pass); `landed_with_wrendns_session` `wrendns` (pass). BT-A10 without the meta: `callback_origin_without_meta` `null` (recorded), and the callback answered `origin_refused`.
- **Everything else passed:** BT-A2 6 of 6; BT-A4 6 ms, and the slow requests answered; BT-A5 listed origin frames, the node refuses to be framed, the unlisted XS origin refused; BT-A6 3 of 3, plus the CSP row; BT-A7 8 of 8; BT-A7 alone 4 of 4, with `401 unauthenticated`; BT-A8 431, then 200 after clearing; BT-A11 3 of 3, with `Sec-Fetch-Dest` `iframe`; BT-A12 `duplicate_refused` 400 and `next_request_carries_no_session_cookie` pass; BT29 4 of 4, and no browser dialog appeared.

**What the hand run did not settle.**

- **M9 on H.** The shell's M9 link was `http://127.0.0.1:18443`, loopback, which the page itself says does not count as H. It gave `host_cookie_stored_on_http` false, `host_cookie_sent_back_on_http` false, `sec_fetch_site_on_http` `"same-origin"`. The session at the Mac noted that loopback is probably also why "stored" is false here, where section 4.2 says WebKit stores the cookie (the iOS simulator gave `false` on a name too; difference 6 says what that reading can and cannot show). M9 on a plain-HTTP origin that is not loopback, in a normal window, is still to run (the shell now offers that link when the stubs run on loopback; `SAFARI-CHECKLIST.md`).
- **BT-A3's popup rows on the shell side** (`popup_has_no_opener`, `popup_cannot_navigate_shell`): never printed, because the page ended at the link step. The iOS simulator run below showed that a tab taken away this way cannot be brought back (difference 8), so the stub now keeps BT-A3's lines and the step reached on the stub server under the run, and the run goes on in a **new tab**.
- **A real iPhone and iPad run**, by hand (the iOS simulator run below does not stand in for it).
- **A design change for each difference below** (T31.19 criterion 8), before T31.20.

#### The hand run on an iOS simulator (2026-12-01)

**What it is, plainly.** Safari in an **iPhone 17 simulator** (iOS 27.2 runtime, build 24B8117, from Xcode 27.2, 27B52) on a Mac. This is the simulator's Safari, **not a real iPhone or iPad**: it runs on the Mac's own network stack and hardware. Everywhere below it is called "the iOS simulator". The run on a real iPhone and iPad is still open.

**The setup.** The stubs ran on the workstation, reached through the same SSH tunnel on the Mac's loopback as the macOS runs (`--lan 127.0.0.1`), so the XS shell, and the S origin with the trusted CA, was `https://127.0.0.1:18441`. The simulator uses the Mac's network settings, so the Mac's automatic proxy for `*.example.test` served it. The test CA was added **to the simulated device only** (`simctl keychain booted add-root-cert`, after its fingerprint was checked); the Mac's keychain was not touched, and no certificate warning showed. Pages were opened with `simctl openurl`, and the owner tapped every step; results were read from screenshots of the simulated device only. M5, M6 and both M9 pages were opened by `openurl` as fresh top-level loads, not by tapping the links on the BT26 page. The simulated device's `com.apple.mobilesafari` defaults `RemoteAutomationEnabled`, `WebInspectorEnabled` and `WebKitRemoteInspectorEnabled` were set to 1 (for the automated attempt below) and stayed set during the hand run. The stubs had the two fixes of the macOS hand run (BT-A3's continuation in the tab's `sessionStorage` with a **Back to BT-A3** link, and the **M9 on a name** link). Afterwards the simulator was shut down and erased (which removes the CA, the three keys and Safari's data), the proxy turned off and the temporary files deleted. Where a value is "recorded", the page printed it without a verdict, and it is kept here as a value, not as a pass.

**The automated attempt did not run.** `tests/safari-webdriver.mjs --simulator` (capabilities `platformName` `iOS` and `safari:useSimulator` true) got the answer "Could not create a session: Could not find any session hosts that match the requested capabilities." on every session request; `{browserName safari, platformName iOS}` alone answered "Some devices were found, but could not be used:" with an empty list. A retry with the three defaults keys set failed the same way, and safaridriver printed nothing else. Xcode was a private copy selected per command with `DEVELOPER_DIR`, and the system's selected developer directory was the Command Line Tools (deliberately left unchanged). That safaridriver looks for simulators through the system's developer directory rather than `DEVELOPER_DIR` is a guess; **the cause is unconfirmed.**

**Results (run `rios1m` for the M rows).**

- **BT-A1 (SS):** `cookie_sent_on_frame_navigation` true and `cookie_sent_on_frame_fetch` true (pass); `local_storage_same_as_direct_visit` `false` (design: `true`), **DIFFERS**, read `null`, as on macOS (difference 3); `frame_navigation_sec_fetch_site` `same-site` (recorded). **XS:** both cookie lines `false` (pass); `local_storage_same_as_direct_visit` `false` (recorded), read `null`; the frame recorded `nav_sec_fetch_site` `cross-site`.
- **BT-A3: did not finish.** The owner tapped **Leave by script**, **Leave by link** and **Leave by form**. After a tap took the shell tab to the companion's page, every way back into that tab ended on Safari's error page "Navigation was blocked by Cross-Origin-Opener-Policy", including the page's **Back to BT-A3** link and a reload of the tab. So the "Continuing from checklist step N" view never showed, the shell's lines were not captured, and the popup step (`popup_has_no_opener`, `popup_cannot_navigate_shell`) was never reached. Which tap took the tab is not in the report. The session at the Mac reported that, earlier the same day on the Mac, a navigation of a tab that was on the companion's page back to the shell's address hit the same error. This is difference 8. Since the resume state lived in that tab's `sessionStorage`, a new tab could not go on; the stub now keeps it on the stub server under the run, and the companion's page tells the person to open the shell's address with the run in a **new tab**.
- **BT-A13:** `window_open_tab_keeps_sandbox`, `link_tab_keeps_sandbox` and `shell_open_tab_not_sandboxed` pass. Buttons 1 and 2 showed no dialog; button 3's tab showed it: `a13-shell {"confirm_returned":true,"ms":3910}`.
- **The M rows:** `m1.push_state_path` `false` (recorded; `SecurityError`: paths and fragments must match for a sandboxed document); `m1.push_state_query_hash` pass; `m2.self_origin` `"null"`, `local_storage_refused`, `document_cookie_refused` and `indexeddb_refused` pass; `m3.fetch_origin_header` `"null"` pass; `m3.node_cookie_attached_to_frame_fetch` `true` (recorded; see the side note below); `m3.cross_origin_read_without_cors` `false` pass; `m4.connect_src_self_fetch_allowed` `false` (recorded); `m10` 8 ms (recorded); `m7.escaped_popup_opener_null` `true` (recorded), and the popup tab itself reported `m7-popup {"opener_null":true}`; `m.top_page_unchanged` pass.
- **M8:** `m8.referer_never_carries_the_path` `false` (design: `true`), **DIFFERS**; `m8.referer_sent_to_other_origin` was the full URL, `https://pi-01.home.example.test:18441/c/m/probe.html?run=rios1m&comp=…` (recorded). As on macOS (difference 4).
- **M5:** `direct_load_of_c_blocked` true; `load_through_redirect_ran` true.
- **M6:** with the sandbox header, `self_origin` `"null"` and `reads_the_node_api_as_the_user` `refused (TypeError)`; without it, `self_origin` `https://pi-01.home.example.test:18441` and `reads_the_node_api_as_the_user` `alice`.
- **M9, the loopback link** (`http://127.0.0.1:18443`): `host_cookie_stored_on_http` false; `host_cookie_sent_back_on_http` false; `sec_fetch_site_on_http` `"same-origin"`. **M9 on a name** (`http://pi-01.home.example.test:18443`, through the proxy): `host_cookie_stored_on_http` false; `host_cookie_sent_back_on_http` false; `sec_fetch_site_on_http` `null`. What this means is under "M9 on the iOS simulator" below.
- **The S origin** (`https://127.0.0.1:18441`): no certificate warning. BT-A9: `callback_origin_is_the_shell` `https://127.0.0.1:18441` pass; `pre_session_cookie_sent_on_same_origin_fetch` pass; `handoff_result` `ok` pass; `landed_with_wrendns_session` `wrendns` pass, as alice. BT-A10 without the meta: `callback_origin_without_meta` `null` (recorded), and the callback answered `origin_refused`.
- **BT-A7:** the lines that could be seen, 1 to 7, passed. **Line 8, `planted_host_prefixed_visible_to_companion_script`, was below the screenshot and was not read.** BT-A7 alone: 4 of 4 (`401 unauthenticated`).
- **Everything else passed:** BT-A2 6 of 6; BT-A4 3 ms, and the slow requests answered; BT-A5 listed frames, the node refuses to be framed, the XS frame unlisted and refused; BT-A6 3 of 3, plus the CSP row; BT-A8 431 with 19 520 bytes, then 200 after clearing; BT-A11 3 of 3, with `Sec-Fetch-Dest` `iframe`; BT-A12 400, and the next request carried no session cookie; BT29 4 of 4, with no dialogs.

**M9 on the iOS simulator: what the name reading shows, and what it does not.** The M9 page sets `__Host-m9=1; Path=/; Secure` with a same-origin request, then reads three things: `host_cookie_stored_on_http` is whether `document.cookie` on the plain-HTTP page contains the cookie; `host_cookie_sent_back_on_http` is whether the page's next same-origin request carried it; `sec_fetch_site_on_http` is that request's `Sec-Fetch-Site`. A browser does not give a `Secure` cookie to a page on plain HTTP, in `document.cookie` or on its requests (RFC 6265, section 5.4). So on the name, `false` and `false` are what a browser shows both when it refused the cookie and when it kept it without showing it. **This reading neither confirms nor refutes section 4.2's "WebKit stored it on HTTP too" for Safari.** It shows that the cookie was not visible to the plain-HTTP page and not sent back on plain HTTP, where Playwright's WebKit build did show it to the page. The question that matters for A, whether a page on plain HTTP under the node's name can leave a `__Host-` cookie that HTTPS on that name then receives (cookies ignore ports), is not answered by these three lines; the M9 page now links the HTTPS echo on the same name (`/m9/echo`), which answers it. `sec_fetch_site_on_http` `null` on the name agrees with section 4.2 (no Fetch Metadata on H) and shows that Safari treated the name as plain HTTP, not as a trustworthy origin; on loopback it sent `same-origin`, as on macOS. **So M9 is settled for the iOS simulator in part:** no Fetch Metadata on H, and the `__Host-` cookie is neither visible nor sent back on H. **Not settled:** whether Safari stored it. That both pages were opened by `simctl openurl` as fresh top-level loads, and not by tapping the BT26 page's link, does not change these values: each comes from the page's own `document.cookie` and its own same-origin requests after it loaded. Only the request that loaded the page (its own `Sec-Fetch-Site` and `Referer`, which the page does not record) differs from the one a tap makes.

**Side notes, each checked against the stub.**

- **M3: the page against the log (unresolved).** The page says `m3.node_cookie_attached_to_frame_fetch` `true`. A read of `/stub/log?run=rios1m` at the Mac showed two `m3-fetch` GET `/api/v1/me` entries with `Origin` `null` and "an empty cookies map". What the stub shows: the node's log entries have **no `cookies` field**. They list the session cookie names a request carried (`sessionCookieNames`) and the `__Host-wrendns_session` values (`hostSessionValues`, "real" for a value the stub issued). Only the companion's entries have a `cookies` map, and it lists only the companion's own cookies (`__Host-cmdb_…` and the pre-session cookie), never the node's. And the page's line is computed from that same log: it is `true` when the first `m3-fetch` entry's `hostSessionValues` holds "real". So an empty `cookies` map is not where the log would list the node's cookie, and the page and the log cannot disagree about one entry; what was read was another field or another entry (two entries mean the probe ran twice in that run, and the page reads only the first). The log was not kept, so which reading is right **stays unresolved**. The page's line now names every `m3-fetch` entry of the run with its cookie names and `__Host-` values, so the next run shows both on the page.
- **"Continue to CMDB" and the launch view's "Open CMDB" each needed a second tap** before they navigated. **Open question.** The stub has nothing that would swallow a first tap: **Continue to CMDB** is a plain link with no script on it, and **Open CMDB**'s handler asks the node for a ticket and submits the form on every tap. Whether it is the simulator's input (a click on the Simulator window on the Mac) or Safari is not known; the real device run will show. The callback page and the companion's test pages had no viewport meta, so iOS laid them out at desktop width; they now carry one, for a readable phone run. Whether that changes the second tap is not known.
- **The first sign-in after `bt-a7-alone` did not hold** (as on macOS), and the next pages showed "not signed in". **Expected; the stub does it.** BT-A7 alone leaves its planted `wrendns_session` (with `Domain` set to the home domain) in place, because its 401 clears nothing. The sign-in `POST` carries only that one session cookie, so it succeeds and sets `__Host-wrendns_session`; the page it redirects to then carries two session cookie names, and the node answers 400 `duplicate_session_cookie` with the clearing answer, which removes both, the new session included. On macOS the page showed that JSON; here the next pages showed "not signed in". It is the residual of section 7.14.6 (the note on BT-A7 alone below). BT-A8 and BT-A11 ran signed out, and neither needs a session, so their results stand; BT-A12 asked for a sign-in, which then worked.
- **The XS shell at `https://127.0.0.1:18441` already showed "signed in as alice" before anyone signed in there.** What the stub allows: on HTTPS the node accepts only one `__Host-wrendns_session` whose value it issued since it started; that cookie is host-only, so the browser sends it to `127.0.0.1` only if a sign-in happened on HTTPS at `127.0.0.1` (any port: cookies ignore ports) in that Safari while the same stubs ran. A sign-in on the SS name cannot reach `127.0.0.1` (another host), and the plain-HTTP listener sets only `wrendns_session`, which HTTPS does not accept. In the tunnel run **the XS shell and the S origin are the same origin**, `https://127.0.0.1:18441`, so a sign-in for BT-A9 on the S origin (or checklist step D3) signs the XS shell in too. **Expected if such a sign-in came first** in that simulated device; the report does not give the order, so whether it did stays open. It does not change a result: BT-A1 and BT-A5 on XS need no session.

**Differences from the design.** Each is recorded and is not fixed here. T31.19 says a difference changes the design and ADR-1121 before T31.20 starts, once real Safari has been measured. Each item says which run showed it: the macOS automated run, the macOS hand run, and the iOS simulator hand run (not a real device).

1. **BT-A1 on XS, WebKit 27.2 (Playwright's build).** The shell was on `pi-01.local` and the companion frame on `cmdb.home.example.test`. The frame's navigation and its `fetch` both carried the companion's `SameSite=Strict` cookie, and its `localStorage` was the direct visit's. The design says neither works on XS (section 4.4, T31.19 criterion 2). This is the same behaviour that M3 recorded for this build, which attaches `SameSite=Strict` cookies where Chromium and Firefox do not. **Safari on macOS does not send the cookie on XS:** not in the automated run (automation session), and not in the hand run in a normal window (both lines pass). So the cookie is a difference of Playwright's build, not of Safari. The XS `localStorage` reading is `false` in both Safari runs (read `null`), but it shows nothing on its own, because the SS frame also reads `null` (difference 3). *Shown by:* Playwright's WebKit (2026-11-30); Safari's cookie reading confirmed by both macOS runs.
2. **M8 in this bench's BT26 helper, WebKit 27.2** (stage 2 only, not version 1). An image with `referrerpolicy="unsafe-url"` in the opaque frame sent the full URL, path and query included, to another origin. The frame document's policy was `no-referrer`. Section 4.2's M8 records "the origin only" for WebKit. This helper does not reproduce the earlier harness, so it was a second reading to settle on Safari. It touches only B4's pass in the path. The contract's rule that the pass is a secret stays. Safari on macOS did the same in both runs (difference 4). *Shown by:* Playwright's WebKit (2026-11-30).
3. **BT-A1 on SS, Safari 27.2 on macOS: the same-site frame does not see the direct visit's `localStorage`.** The companion's cookie was sent in the same-site frame, as the design says, but the frame's `localStorage` was empty (`null`) after a direct visit had written it. So Safari gives the same-site frame storage of its own, apart from a direct visit. Section 4.4 says the frame "sees the same storage as a direct visit" (medium for Safari). **Confirmed in a normal window: this is real, not an automation artefact.** A companion cannot share `localStorage` between the frame and a direct visit in Safari. *Shown by:* the macOS automated run (automation session), the macOS hand run (normal window), and **the iOS simulator** (the same reading: `false`, read `null`). *Design change needed:* section 4.4's statement and the contract's advice to companions on where they keep state.
4. **M8 on Safari 27.2 on macOS** (stage 2 only). An image with `referrerpolicy="unsafe-url"` in the opaque frame sent the full URL, path and query included (`https://pi-01.home.example.test:18441/c/m/probe.html?run=…&comp=…`), to another origin. This confirms difference 2 on real Safari: section 4.2's "the origin only" for WebKit does not hold for Safari, and a pass in the path would leak through a relaxed referrer policy. It touches only B4. *Shown by:* the macOS automated run, the macOS hand run, and **the iOS simulator** (`m8.referer_never_carries_the_path` `false`, DIFFERS; the full URL with `run=rios1m`). *Design change needed:* section 4.2's M8 row for Safari, and B4's pass in the path (stage 2).
5. **BT-A3: a link or a form with `target=_top` in the companion frame navigates the shell tab, in Safari 27.2 on macOS (corrected).** The frame is sandboxed without `allow-top-navigation` and without `allow-top-navigation-by-user-activation`. On load and on a click by script (`top.location`), Safari refuses the top navigation (`SecurityError`) in both runs. On a click on a `target=_top` link or a `target=_top` form, the runs differ. The automated run (WebDriver click, activation not verified, automation session) left the shell tab in place and opened the companion's page (`/t/a3-gone.html`) in a **new tab**. **The hand run (a real click, a normal window) navigated the shell tab itself, top-level, to the companion's page** (`via=link` and `via=form`), which is the opposite of BT-A3's expected result ("the frame cannot navigate the top page"). The hand run with a real click is the one that counts, so the earlier reading of this item ("it does not break the property; the design should say a tab opens") is replaced: in Safari, a companion's link or form can take the WrenDNS tab away on a person's click. Chromium, Firefox and Playwright's WebKit do neither. On the iOS simulator a tap in BT-A3 also took the shell tab to the companion's page; which of the three controls did it was not captured, so the simulator shows that a tap can take the tab, not which ones. *Shown by:* the macOS hand run (the new-tab reading came from the automated run only), and in part the iOS simulator. *Design change needed:* section 7.5 (the frame's sandbox and what it is relied on to stop) and BT-A3's property in section 5, for Safari.
6. **M9 on plain HTTP, Safari** (corrected wording). On `http://pi-01.home.example.test:18443` (a name, through the proxy, not loopback), the page did not see a `__Host-` cookie (`host_cookie_stored_on_http` false), the cookie was not sent back, and no `Sec-Fetch-Site` was sent. Section 4.2 records that WebKit (Playwright's build) stored it on HTTP. The earlier wording here, "Safari did not store" it, says more than the page measures: the page reads `document.cookie`, and a page on plain HTTP is not given a `Secure` cookie (RFC 6265, section 5.4), so `false` is also what a browser shows when it kept the cookie without showing it. What is shown is that Safari, unlike Playwright's build, does not show the cookie to the plain-HTTP page and does not send it back there; whether it stored it is open (the M9 page now links the HTTPS echo on the same name, which shows it). No Fetch Metadata on H agrees with section 4.2. The macOS hand run read M9 on loopback only (`http://127.0.0.1:18443`: not seen, not sent back, `Sec-Fetch-Site: same-origin`), which does not count as H. *Shown by:* the macOS automated run (automation session) and **the iOS simulator** in a normal Safari (the same three values on the name: `false`, `false`, `null`; see "M9 on the iOS simulator"). *Still open:* M9 on a non-loopback H origin in a normal window on macOS; whether Safari stores the cookie (the HTTPS echo); a real iPhone and iPad. *Design change needed:* section 4.2's M9 row for Safari, saying what is measured (not visible, not sent back, no Fetch Metadata) and not that it was refused.
7. **M10, Safari 27.2 on macOS.** With six slow requests held by the opaque frame, the node page's own request took 3 ms in the automated run (BT-A4: 13 ms) and 2 ms in the hand run (an earlier run gave 3 ms; BT-A4: 6 ms). Section 4.2 records one pool per host in WebKit (about 19 s). Safari did not hold it up. The SS names went through the stubs' CONNECT proxy and the SSH tunnel in both runs, which may change pooling, so this is a reading of that path. On the iOS simulator it took 8 ms (BT-A4: 3 ms), through the same proxy and tunnel. *Shown by:* both macOS runs and the iOS simulator. *Design change needed:* section 4.2's M10 row for Safari (BT13).
8. **BT-A3: once a companion's link or form has taken the WrenDNS tab, Safari does not load the shell in that tab again** (new, 2026-12-01). After a tap took the shell tab to the companion's page (`/t/a3-gone.html`), every way back into that tab ended on Safari's error page "Navigation was blocked by Cross-Origin-Opener-Policy": the page's **Back to BT-A3** link and a reload on the iOS simulator, and a navigation back to the shell's address on the Mac (reported by the session at the Mac with the simulator run). What the stubs send: every UI document of the stub node, the shell included, sends `Cross-Origin-Opener-Policy: same-origin`, which section 7.7 makes mandatory; the companion's pages send no COOP. A move in the same tab from a companion page into the shell is not blocked as such: BT-A9's launch page moves its own tab from the companion to the shell (`location.replace`), and that passed on macOS and on the simulator. What differs is that this tab was taken by a navigation from the sandboxed frame. The HTML standard refuses a document whose COOP is not `unsafe-none` in a top-level context that carries sandbox flags (the rule meant for popups opened from sandboxed frames), and BT-A13 shows that Safari keeps the frame's sandbox on tabs opened from the frame. So the likely reading is that Safari carried the frame's sandbox into the tab it navigated, and the shell's COOP then refuses to load there. **This is not verified**: the companion's page now has an optional check (`bt-a3.gone_tab_confirm_returned`: in a sandboxed tab without `allow-modals`, `confirm()` returns `false` at once, with no dialog). The design did not expect it, because it expected no top navigation at all (BT-A3). Consequence: **a person taken away from WrenDNS by a companion's link or form cannot come back to WrenDNS in that tab**, by Back, a reload or a link; only a new tab opens WrenDNS again. It follows from difference 5 and would go with it. *Shown by:* the iOS simulator hand run, and the Mac on the same day. *Design change needed:* with difference 5, section 7.5 (the frame's sandbox, and what the person sees and can do when the tab is taken), and BT-A3's property in section 5. The bench now goes on with BT-A3 in a new tab, from state kept on the stub server.

**Notes, not differences.**

- **BT-A7's wording and the duplicate-cookie rule.** BT-A7 says a planted `wrendns_session` is "ignored". With the real `__Host-` session also present, section 7.14.6 (Q4) refuses the request with 400 and clears the cookies. The stub followed section 7.14.6. The test also runs the other reading: signed out, with the planted cookie alone, the node answers 401, because on HTTPS it accepts only `__Host-wrendns_session`. In every engine the planted cookie reached the node and never became a session. The cost in the first case is a sign-out, which is section 7.14.6's stated residual.
- **The M rows on this host** (BT26's helper, recorded and not asserted):
  - M1: Chromium and Firefox allow a path change in the opaque frame; WebKit refuses it.
  - M2: storage, cookies and IndexedDB are refused in all three, and `self.origin` is `"null"`.
  - M3: `Origin: null`; the node's cookie is attached only in WebKit.
  - M4: `connect-src 'self'` allows the fetch in Chromium and Firefox and blocks it in WebKit.
  - M5: the direct load of `/c/` is blocked, and the load through a redirect runs, in all three.
  - M6: with the sandbox header the page cannot read the API; without it, the page reads it as the user.
  - M7: an escaped popup has `opener === null` under COOP on HTTPS in all three, and the tab stayed.
  - M8: as difference 2.
  - M10: the node page's request took 2 ms (Chromium) and 3 ms (Firefox), and 4.7 s in WebKit with 5 s holds, which is one pool per host.
  - So M1 to M7 and M10 agree with section 4.2, and M8 differs as above. M9 ran on loopback, which browsers treat as potentially trustworthy, so it says nothing about H. It counts only from the hand run on a LAN address.
- **The M rows on Safari 27.2, macOS** (2026-12-01; `acceptInsecureCerts`, automation session):
  - M1: a path change in the opaque frame is refused ("Paths and fragments must match for a sandboxed document"); a query and hash change works. As WebKit.
  - M2: `localStorage`, `document.cookie` and IndexedDB are refused, and `self.origin` is `"null"`. As all three.
  - M3: `Origin: null`, no cross-origin read without CORS, and the node's cookie **is** attached to the frame's `fetch`. As WebKit, so the node's request gate is load-bearing in Safari too.
  - M4: `connect-src 'self'` blocks the frame's fetch. As WebKit.
  - M5: the direct load of `/c/` is blocked, and the load through a redirect runs. As all three.
  - M6: with the sandbox header, `self.origin` is `"null"` and the API read is refused; without it, the page reads the API as alice. As all three.
  - M7: the escaped popup opened a tab with `opener === null`, and the shell tab stayed. As all three.
  - M8: the full URL, path and query included (difference 4).
  - M9: on loopback (`http://127.0.0.1:18443`), no `__Host-` cookie seen by the page and `Sec-Fetch-Site: same-origin`; on a name over plain HTTP (the H reading), no `__Host-` cookie seen or sent back, and no `Sec-Fetch-Site` (difference 6).
  - M10: 3 ms (difference 7).
  - The hand run in a normal window with the trusted CA gave the same readings for M1 to M8 and M10 (M10: 2 ms; its values are under "The hand run on macOS"). Its M9 ran on loopback only, so the H reading above still rests on the automation session.
- **The M rows on the iOS simulator** (2026-12-01, by hand, trusted CA in the simulated device; values under "The hand run on an iOS simulator"): M1, M2, M4, M5, M6 and M7 as on macOS; M3 `Origin: null`, no read without CORS, and the node's cookie attached (`true`, recorded; the log side note there is unresolved); M8 the full URL (difference 4); M9 on a name: not seen, not sent back, no `Sec-Fetch-Site` (difference 6, and what it does not show); M10 8 ms (difference 7).
- **The first sign-in after BT-A7 alone answers `duplicate_session_cookie`** (hand run, 2026-12-01: the first click on **Sign in** after `bt-a7-alone` answered `{"error":"duplicate_session_cookie"}`, and the second signed in normally). This is the stub doing what section 7.14.6 says, not a browser difference. BT-A7 alone leaves its planted `wrendns_session` (with `Domain` set to the home domain) in place, because its 401 does not clear cookies. The sign-in sets `__Host-wrendns_session`, so the page it returns to carries two session cookie names; the node refuses it with 400 and the clearing answer, which removes both, and the next sign-in works. It is the residual that section 7.14.6 states (one sign-out), seen from the test before it. `SAFARI-CHECKLIST.md` says to expect it.
- **Harness limits.**
  1. Playwright's WebKit build stops with "Assertion error" when a page goes cross-site to a document that sends COOP. So the cross-site starts open in a new page. In BT-A9 the launch page's move to the cross-site shell is stopped, and the same shell route opens in a new page. Real Safari runs the flow as written.
  2. Firefox and WebKit reached the stubs through a proxy, which can change connection pooling (BT-A4).
  3. Playwright turns off popup blocking. So BT-A13's shell tab shows only that it is not sandboxed. Whether a real browser lets the shell open a tab after a message, with no gesture in the shell, is for the Safari run (checklist step 20).
  4. Trust came from `ignoreHTTPSErrors`, not from the browsers' own stores. The Safari run trusts the CA for real.
  5. **Playwright turns off storage and cookie partitioning** in Chromium (`ThirdPartyStoragePartitioning` is in its `--disable-features`) and in Firefox (its build sets `network.cookie.cookieBehavior` to 4). So the main run's cross-site storage row does not show the browsers as shipped. `tests/partitioned.spec.mjs` reruns BT-A1 on XS with partitioning on (Chromium without that one disabled feature, Firefox with `cookieBehavior` 5, its shipped default), and that row is the reading for criterion 2. No such switch is known for Playwright's WebKit build, so WebKit was not rerun; Safari's reading comes from the hand run.
  6. BT-A3's first check sets `top.location` on load, with no gesture. Firefox refuses that for any cross-origin frame, sandbox or not, so that check alone proves nothing in Firefox. The click checks are the reading: with the frame's `sandbox` attribute removed as a trial, they failed in Firefox (the shell went to the companion's page on the first click), and in Chromium and WebKit the shell already left on load.

## 6. Recommendation (accepted by the owner on 2026-11-29: Q1, Q2)

**Recommended, and decided by the owner on 2026-11-29: A at home, with C as its fallback, now. The pass-through (B4) for remote use as a second stage, when the owner wants remote use (not in version 1) and after real Safari has been measured.** In the terms of section 4, that is H built in stages. This moves the recommendation away from the fourth version's B4.

**Why, in plain words.**

1. **It works in every browser the family uses.** Measured in WebKit, a passed-through companion cannot change its path, cannot fetch its own data under a `'self'` policy, and can hold up the node's own page. Safari is WebKit, and the family uses Macs and phones. A companion framed from its own name is an ordinary page in its own origin, so none of those three problems applies.
2. **The companion stays itself.** Its normal sign-in cookie, storage, path routing, connections and downloads all work in the frame, because its name and the node's name are same-site at home. The XDR's two hard limits under the pass-through (100 MiB files, slow endpoints) disappear, because its traffic never crosses the node. Its deep links are the same embedded and direct.
3. **The fact that made B4 the only choice is gone.** The fourth version recommended B4 because no companion could get a trusted certificate. Since then the owner decided that companions use the node's own naming and certificate method, and the XDR already has its trusted name at home. The node can create each companion's name automatically at registration (section 7.3).
4. **It is less code and a smaller risk on the node.** About 1,700 lines of Rust against about 3,100; no proxy, no pass, no seal, no traffic through the node. A failure of a control under A leaves a separate origin between the companion and the node, the strongest boundary browsers have. A failure under B4 is a takeover of the viewer's session.
5. **It costs the node a set of controls it should have anyway.** Same-site companions make the `__Host-` session cookie, the Fetch Metadata gate, the duplicate-cookie rule and COOP mandatory (section 7.7). Each was already recommended; A makes them required.

**What it does not give, plainly.** A family install without a domain of its own, or a node opened by IP address, gets a new tab (C), not a pane, until it has a home-domain name with a trusted certificate. Away from home, version 1 shows "Available at home"; reaching a companion through the relay needs the second stage (B4) or new cloud work (section 4.6).

**For a family install today:** register the companion; the node creates `<companion>.<location>.<domain>` (Q3); give the companion a trusted certificate for that name (its own ACME client with a DNS credential limited to its challenge record, as the XDR does, or later the node's issuer, section 7.4); open WrenDNS by its own home-domain HTTPS name. The pane then shows the companion. Without a domain, the menu opens the companion in a new tab, signed in by the node's handoff.

**For remote use:** in version 1, the menu entry says "Available at home". When the owner wants remote use, build stage 2: B4 through the relay (R1 of section 4.6), with nothing from the hosted service, for companions that route by query or hash when passed through. Chromium and Firefox first; Safari once BT26 passes for the pass-through. The XDR team said it would accept a reduced remote experience at first rather than shape its whole console around the opaque frame. One name everywhere (R2) is recorded as a need for the cloud team, not designed here.

**If the owner keeps B4 instead,** it now requires (section 8 applies each): HTTPS on the shell; the popup escape flag only with COOP on HTTPS; companions routing by query or hash; no browser state; the exact origin, never `'self'`, in companion CSPs (sent in `WrenDNS-Origin`); at most 4 requests in flight from a page, with the WebKit stall as a stated residual; nothing on the node's origin redirecting to `/c/`, and same-origin script and style requests under `/c/` refused; the request gate on `/api/v1` load-bearing in WebKit; answers up to 128 MiB and an answer-header timeout per companion up to 120 s, for the XDR.

## 7. The design under A (recommended)

Under A the browser talks to the companion directly. The node keeps the registry, names the companion, frames it, hands the user over once per frame load, probes its health and protects its own origin. Several parts are the same for every option and are written once, in section 8: the record fields and the guarded step (8.2, with the changes below), the claims and the per-node keys (8.5), health (8.8), theme tokens (8.11), roles (8.13), the common part of the contract (8.15) and licences (8.18).

### 7.1 Overview

- A **companion registry** in shared configuration, `[[companion]]`, at most 16 entries, one guarded cluster-wide row (Q7).
- **A name for each companion**, created by the node at registration as a managed local record under the cluster's home domain (section 7.3, Q3), and a **browser-trusted certificate** for that name, held by the companion (section 7.4).
- **A frame from the companion's own origin**, drawn only when the shell's HTTPS origin is same-site with that name; a **new tab** otherwise (section 9).
- **A one-time handoff** per frame load: a node-signed ticket, posted by the shell to the companion's exact origin and bound to a nonce from the companion's server, from which the companion mints its own session (section 7.6, Q5).
- **The node's same-site controls**, mandatory while any same-site companion is enabled: the `__Host-` session cookie, the duplicate-cookie rule, the Fetch Metadata gate and an `Origin` check on the API, COOP and CORP (section 7.7, Q4).
- **The tenant** in every ticket and assertion when the cluster is linked, and licensed companions only on linked clusters (section 8.18, Q6).
- **Messages** for the address bar, the theme, links back into the node, sign-out and step-up.
- **Health probes** off the DNS path; a **companion token** for the companion's own calls to the node; a **public contract**.

### 7.2 Registration under A

The record fields and the guarded step are those of section 8.2, with these differences:

| Field | Under A |
|---|---|
| `upstream` | `https://` and the companion's name, with a port (443 by default). This is the origin the shell frames and the node probes. No path. An IP literal is refused under A (a frame needs a trusted name). |
| `address` | The companion's IP address (or addresses) for the managed record. Typed by the admin or taken from discovery; checked by the rules of section 8.2's `upstream` (no link-local, metadata, multicast, unspecified address, and no address of any member). |
| `record` | `managed` (the node creates the name, section 7.3) or `own` (the admin's name already resolves; the node creates nothing). Default `managed`. |
| `tls_pin` | `webpki` by default: the node checks the certificate against the system's roots **by the registered name**, so a re-issued certificate keeps working (XDR item 39). A pin on an issuing CA's key (`ca_spki:<sha256>`) is allowed for a private CA that every browser in the house trusts. A leaf pin is not offered under A. |
| `pages` | At most **16** menu entries (was 8; XDR item 4). A companion may also keep a compact section navigation and its own search inside its pane (section 7.11). |

**Same host is refused, by address.** Cookies ignore ports, so a companion on a node's host would receive the node's cookie. Registration refuses an `address` equal to any address of any member (each member's interface addresses when it listens on a wildcard), and a name that resolves to one. At run time, when the companion's host equals `location.hostname`, the shell draws neither the frame nor the link.

**The HTTPS rule.** The companion's origin is HTTPS with a certificate browsers trust. Discovery fetches the manifest over it and shows the certificate's names, issuer and expiry. A companion with only plain HTTP can still be registered for health and the token, and its menu entry opens a new tab at its own address (section 9).

**What the preview says under A:**

> XDR at https://xdr.home.example.net will be shown inside WrenDNS on every node, in a frame, when WrenDNS is opened by its home name over HTTPS. WrenDNS will create the local name xdr.home.example.net → 192.0.2.30 and keep it up to date. Everyone who opens it is identified to it once per page load: user ID, user name, role, permissions and this cluster's tenant. It can show anything in its pane. WrenDNS admins are XDR admins (its role table), and can do there what its admins can do. It is same-site with this cluster's names, so it could set cookies for home.example.net; WrenDNS's own sign-in cookie is protected against that. Its token can read nothing beyond its own entry and keys. It is not offered through WrenDNS Cloud.

### 7.3 The automatic name and record

Answers the owner's statement "integrating them should automatically create the DNS records".

- **The name.** `<id>.<location>.<domain>` when the companion's `address` is on a location's network (DSC-909's pattern), else `<id>.<device_domain>`. For the XDR at home: `xdr.home.example.net`. The admin may type another label under the same parent (for example `security.home.example.net`); the name must stay under a domain the cluster answers. With neither a location nor `device_domain`, there is no home domain, and the card says so: the admin picks `own` and names the companion himself, or gives the cluster a home domain first.
- **The clash rule.** Registration refuses a name that a configured record, a zone's record, a hosts-file name, another companion or a node already has, and says which; the admin chooses another label. A device name (DSC-909) that later composes the same label loses to the companion's record, and the Locations page lists the collision as it lists every collision.
- **The record.** An A record (and AAAA for an IPv6 `address`), with a PTR as for device names. It is **written by the guarded step itself**, as part of the same configuration write, so the companion never writes node configuration and no second confirmation is needed. It replicates with the registry and every member answers it.
- **Managed, not hand-editable.** The Names page shows it with "Managed by companion XDR" and no edit or delete control; `PUT` and `DELETE /api/v1/records/{name}` refuse it with 409 `managed_by_companion`. Changing the companion's `address` (a weakening, section 8.2) updates the record in the same write. Removing the companion removes the record in the same write. Disabling the companion keeps the record (the companion's own console still needs its name). Proposed P3 (section 7.14.12) adds two things: an ordinary record with the same name and address can be adopted instead of refused, and the removal preview warns that the companion's own clients may use the name and offers to keep it as an ordinary record.
- **Only on the home network.** The record is local. It is never published publicly by this design (that would be R2 or R4 of section 4.6).
- **Cost.** About 150 lines of Rust in the registry's validation and the records compiler; about 0.3 KiB of bundle for the Names page's managed mark.

### 7.4 The companion's certificate

**Version 1: the companion gets its own**, as the XDR does today: its own ACME client, proving the name by DNS-01 with a DNS credential limited to that name's challenge record (at a DNS host that can scope a role to one record set, that role; at an RFC 2136 server, a TSIG key granted that one name). The node does nothing for it. The Companions card shows the certificate's issuer and days left from the health probe's TLS handshake, and warns when less than one third of the certificate's lifetime is left, or at the days an admin sets per companion (`cert_warn_days`, section 7.14.12). A fixed 21 days would warn all the time on a healthy short-lived certificate.

**Later, the same guarded step can arrange it** (Q3), once the node's own certificate issuer exists (CLD-903, T36.10d). It would need:

1. **The key stays on the companion.** The companion makes its key and a certificate signing request for exactly its managed name, and sends the request to any node with its companion token: `POST /api/v1/companions/self/certificate` (a new scope `companion:certificate`, granted by the guarded step and shown in the preview).
2. **The node's issuer completes DNS-01 for that one name** through the cluster's DNS-provider table and its write engine (CLD-919), with the ACME account the cluster already holds, and returns the chain. The node checks that the request names only the managed name and nothing else. It never holds the companion's key, so no node can serve the companion's origin.
3. **Renewals** by the companion re-sending a request; the node times them by ARI as for its own names, and the card warns as above.
4. **A provider that covers the zone** of the home domain, with a credential that may write `_acme-challenge.<name>` (the card prints the exact grant).
5. Audit actions `companion.certificate_issued`, and no change to DNS answering (CLU-004).

About 200 lines of Rust on top of CLD-903. Task T31.30 is not in version 1: the owner chose the companion's own certificate for now (Q3), and T31.30 waits for T36.10d.

**Never:** the node issuing a key for the companion, or a location's wildcard certificate handed to a companion. Either would let one party serve the other's names.

### 7.5 The frame, the shell's CSP and the pane

- **When the pane frames.** The shell's origin is HTTPS, is not the companion's host, and is same-site with the companion's name (the same registrable domain under the Public Suffix List, both on HTTPS). Otherwise the pane shows "Open WrenDNS at <the node's home name> to see <label> here" and a button that opens the companion in a new tab (section 9).
- **The frame:**

```html
<iframe src="https://xdr.home.example.net/.well-known/wrendns-companion/v1/embed?route=%2Falerts%2F4711"
  sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-downloads"
  allow="clipboard-write" referrerpolicy="no-referrer" title="XDR"></iframe>
```

  `allow-same-origin` is safe because the frame's origin is never the node's (registration refuses that). There is **no `allow-popups-to-escape-sandbox`**: a popup keeps the sandbox flags, which for an outside site with `allow-same-origin` and `allow-scripts` costs little (it keeps its own origin, cookies and storage), and no measured engine let a non-escaped popup navigate the node's tab (M7). No `allow-top-navigation*` (blocks script top navigation in all measured engines including Safari, and blocks `<a target=_top>` / `<form target=_top>` in Chromium, Firefox, and Playwright WebKit), no `allow-modals` (no fake browser dialogs; `dialog` elements still work, BT29), no device permissions. **Safari residual (differences 5 and 8, measured 2026-12-01 on macOS Safari 27.2 and iOS 27.2 simulator):** while Safari blocks `top.location` script navigation (`SecurityError`), a real user click on a link or form with `target="_top"` inside the frame still navigates the WrenDNS shell tab to the companion's page, and Safari carries the frame's sandbox into that navigated tab so the shell's `Cross-Origin-Opener-Policy: same-origin` then blocks returning to WrenDNS in that tab (the user must open a new tab). The sandbox attribute is therefore not relied on to prevent user-clicked `target="_top"` tab takeover in Safari; this is an accepted residual of an admin-registered companion, and contract v1 (section 7.11) forbids companions from rendering `target="_top"` links or forms when embedded (use `open_node` / `open_tab` messages or `target="_blank"` instead).
- **The embed entry.** The frame always loads the companion's fixed path `/.well-known/wrendns-companion/v1/embed` with the route as a query parameter. That page does the handoff (section 7.6) and then moves to the route with `location.replace`, so the companion's own paths have no reserved names and the frame's first entry never holds a ticket.
- **The shell's CSP.** `frame-src` becomes the exact list of enabled companion origins (scheme, name and port), built from validated stored values; with no companion enabled, the CSP is byte-equal to today's string. Because the UI is one document with hash routing, that `frame-src` applies on every node page, sign-in and the guarded review included: a future HTML-injection bug in the node could frame a registered companion there. That companion is one an admin chose, so the risk is accepted and stated. `frame-ancestors 'none'` and `X-Frame-Options: DENY` stay on the node's own pages.
- **The pane** (`CompanionPane.svelte`, one for every companion): a strip the frame cannot cover (the label, "Companion at xdr.home.example.net", the state, Reload, Open in new tab), and the frame under it.

### 7.6 The sign-in handoff

The XDR team asked how a one-time handoff works for an isolated frame, and whether the ticket should travel in the frame's URL or be posted by the parent page.

**Section 7.14 has the exact version 1 shapes and order, and wins where this section differs.** In short, it changes three things below: the nonce comes from a same-origin `POST /.well-known/wrendns-companion/v1/pre-session`, not from the page's HTML; every later ticket (re-auth, step-up) has its own fresh nonce; and the new tab carries the ticket in a POST body, not in a URL fragment.

**The flow.**

1. The frame loads the companion's embed entry, a static page. Its script asks the companion's server for a **pre-session** with a same-origin `POST`: a random `nonce` (128 bits, 2 minutes, single use), kept server-side and tied to this browser by a short `__Host-` cookie (section 7.14.6).
2. The embed page posts `hello {contract, nonce}` to its parent. The shell accepts it only when `event.source === frame.contentWindow` **and** `event.origin` equals the registered origin exactly (under A the frame's origin is not opaque, so the check is exact).
3. The shell asks the node: `POST /api/v1/companions/{id}/ticket {"nonce"}` (same origin, session cookie, `X-CSRF-Token`, `Sec-Fetch-Site: same-origin`, HTTPS, interactive sessions only, `min_role`, a live entitlement for a licensed entry, 10 a minute per session and companion).
4. The node answers a **ticket**: a compact JWS, `typ` `wrendns-companion-ticket+jwt`, signed with the node's own key (section 8.5's keys), with the claims of section 8.5 (`iss`, `aud`, `node`, `tenant` when linked, `sub`, `name`, `role`, `perms`, `amr`, `auth_time`, `sid`) plus `nonce`, `session_exp` (when the node session ends at the latest), `iat`, `exp` (`iat` + 60) and `jti`. No `htm` or `htu`.
5. The shell posts `handoff {ticket}` to the frame with `targetOrigin` set to the companion's exact registered origin. If the frame has navigated anywhere else, the browser drops the message (BT-A6).
6. The embed page sends the ticket in the body of `POST /.well-known/wrendns-companion/v1/handoff` to its own server, with the pre-session cookie. The server checks: the signature by a `kid` of its key set that belongs to the named `node` and a current member; `iss`, `aud`, `typ`; `exp` with 10 s of leeway; `nonce` equal to the pre-session's; `jti` unused (a cache shared by every instance); `tenant` equal to its entitlement's tenant if it is licensed. Then it ends the pre-session and **mints its own session**: a host-only `__Host-` cookie, `Secure`, `HttpOnly`, `SameSite=Strict`, lasting at most `session_exp` and at most its own maximum (12 hours recommended), keyed by (`tenant`, `iss`, `sub`) and tied to `sid`.
7. The embed page moves to the route. The companion's pages then work as on a direct visit.

**Each frame load does the handoff again.** It is cheap, and it means a different user signing in to the node in the same browser never inherits the previous user's companion session: the companion replaces its session when `sub` or `sid` differs.

**Why the message, and not the frame's URL.** Both can be single-use, short-lived and bound to the audience. The message is safer:

- A ticket in a URL is written to the companion's access log, to any proxy log on the way, and to the frame's history entries; a message is written nowhere.
- A message posted with an exact `targetOrigin` reaches only a document of that origin; a URL is fetched wherever the frame is pointed.
- The nonce binds the ticket to the pre-session of this browser. A ticket stolen from anywhere cannot be used in another browser, which stops both theft and the reverse attack of signing a victim in to the attacker's account.

Where there is no parent page, in the new-tab flow (section 9), the ticket travels in the body of a form `POST` from the node's launch view to the companion's fixed `callback`, never in a URL. Only the nonce travels in a URL there (section 7.14.11).

**Ending the companion's session.** On the node's sign-out the shell posts `signed_out`, and the companion ends the session tied to that `sid`. A node session that ends with no shell open (expiry, revocation, a password change) ends the companion's session at `session_exp` at the latest, and sooner through `GET /api/v1/companions/self/ended-sessions?since=<cursor>` (its token), which lists ended `sid` values for its audience. In version 1 that poll is a duty, at least every 5 minutes and at most every minute, while the companion holds a ticket-made session (section 7.14.6).

**Step-up for destructive actions** (XDR item 25; the same under B4). The frame posts `step_up {reason}` (at most 64 characters, shown as text). The shell shows the node's own re-authentication dialog outside the frame, naming the companion: password, and the second factor if the user has one. On success the node makes a new ticket (under B4, the next assertions) with a fresh `auth_time` and `amr`, and the shell posts it as `handoff`. The companion decides what it needs (for example `otp` in `amr` and `auth_time` within 5 minutes) and asks for no code itself. At most one prompt every 30 s per companion; a cancelled prompt answers `step_up_cancelled`. Section 7.14.6 adds the step-up's own nonce, the claims that say the node has just checked the user (`step_up_at`, `step_up_amr`), an optional `action` and `require_second_factor` (proposed P2).

### 7.7 The node's protections (mandatory under A)

These hold while any companion that is same-site with a shell origin is enabled. Each also helps without companions; the `__Host-` cookie and the gate were recommended in the fourth version as optional.

- **HTTPS.** Frames and tickets only on an HTTPS shell origin (the node's TLS, or a trusted proxy that says `https`). On plain HTTP the menu entry opens a new tab.
- **The `__Host-` session cookie.** On HTTPS the cookie is `__Host-wrendns_session` (`Secure`, `Path=/`, no `Domain`). On HTTPS the node accepts only that name; the old names (`wrendns_session`, `telltale_session`) are refused there, because a sibling host can plant them. The change signs everyone out once. Plain HTTP keeps `wrendns_session` (a `__Host-` cookie cannot exist there, M9), and plain HTTP never frames a companion.
- **The duplicate-cookie rule.** A request with more than one session cookie, of any of the names, is refused with 400 `duplicate_session_cookie`, and the answer clears all of them on the node's host.
- **The Fetch Metadata gate** on `/api/v1` and `/mcp`: `Sec-Fetch-Site: same-site` or `cross-site` is refused (403 `cross_site_refused`), except a `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document` (the OIDC callback and confirm links). A `Sec-Fetch-Dest` of `iframe`, `frame`, `object` or `embed` is always refused. Agents send no Fetch Metadata and are unaffected. **An `Origin` check** beside it: a non-GET whose `Origin` is present and is not one of the node's shell origins is refused, on every scheme.
- **CORP** `same-origin` on `/api/v1` and `/mcp` answers.
- **COOP** `same-origin` on UI documents.
- **The cookie-flood page.** A request whose headers pass 16 KiB gets 431 with a small node page (no script) that says a site under the home domain set too many cookies and how to clear them.
- **What these do not cover.** A same-site companion can attack other hosts under the same domain (a router's page, a printer's). That is outside WrenDNS and the preview names it ("same-site with this cluster's names").

### 7.8 Messages under A

The protocol `wrendns.companion/1` of section 8.9, with these differences. The full version 1 table, which documents send and receive each message, and the sequences are in sections 7.14.7 to 7.14.9; they win where this list is shorter.

- The shell accepts a message only when `event.source === frame.contentWindow` and `event.origin` is the registered origin; it posts with that exact `targetOrigin`. The frame accepts messages only from `window.parent` with `event.origin` on its `frame-ancestors` list.
- Added: `hello` carries `nonce`; shell → frame `handoff {ticket}`; frame → shell `step_up {reason}`; shell → frame `step_up_cancelled`.
- `reauth` asks the shell for a new handoff (one a minute at most); the frame is not reloaded.
- `navigated {path, query, fragment, title}`: the shell sets its hash to `#/c/<id>` plus the path and query with `replaceState`. Rules of section 8.3, with the query passed through as bytes (XDR items 5 and 19).

### 7.9 Clusters

- The registry and the managed record replicate; every member frames the same name.
- **The companion's `frame-ancestors`** lists every member's HTTPS shell origins that are same-site with its name. It takes the list from `GET /api/v1/companions/self` (its token), refreshed hourly with the key set, **never from a request header**; a new member appears at the next refresh, and the card says so. The companion sends `frame-ancestors` and drops `X-Frame-Options` only while it is registered; a companion that is not registered keeps `frame-ancestors 'none'`. The answer's shape and the cases (first start, disabled, removed, unreachable, changed) are in sections 7.14.2 and 7.14.12; the node also sends the `revoke` hint when the list changes.
- Each node signs tickets with its own key (section 8.5); the companion verifies a ticket from any member. A browser moved to another node simply gets its next ticket there. No stickiness is needed, because the node keeps no per-page state.

### 7.10 Away from home, and other cases that are not same-site

- **Through the relay** the shell is on `<slug>.<suffix>`, which is not same-site with `xdr.home.example.net`, and the companion's name answers only at home. The menu entry shows "Available at home". Stage 2 (B4) or R2 of section 4.6 changes that (Q2).
- **The node opened by IP address or a `.local` name**: the menu entry opens a new tab with the handoff (section 9), and the pane offers the node's home name.
- **A companion with no trusted name**: a new tab at its own address.

### 7.11 The contract under A

The common part of section 8.15 (manifest, health, revocation hint, roles, keys, users keyed by (`tenant`, `iss`, `sub`), or by (`iss`, `sub`) with the tenant checked if the owner confirms P4 of section 7.14.6, the licensed companion's own check, not in version 1), and the items below. Section 7.14.14 lists the whole version 1 build for a companion.

1. Serve `/.well-known/wrendns-companion/v1/embed` and `/handoff` as in section 7.6, and verify the ticket with every check listed there.
2. Send `frame-ancestors` with the cluster's shell origins from `GET /api/v1/companions/self`, never from a request; drop `X-Frame-Options` only while registered.
3. Keep its own session cookie host-only and `__Host-`; end it at `session_exp`, on `signed_out` and for an ended `sid`.
4. Embedded (after `init`), drop its brand, user menu, sign-in and password pages. It may keep a compact section navigation and its own search inside the pane (XDR item 4). Never show its own password or code form inside the pane: ask the shell with `reauth` or `step_up`.
5. Send `navigated` on every route change, query-only changes included, at most 10 a second (the shell keeps the last).
6. Its own API and MCP for its own clients stay at its own address with its own tokens. Its other listeners (an XDR's endpoint agents) are outside the contract; WrenDNS never touches them. (For agents away from home, section 8.19.)
7. **Client storage (Safari difference 3):** do not rely on sharing `localStorage` between the embedded frame and a direct visit to the companion (Safari partitions frame `localStorage` from direct visits while sharing the `__Host-` session cookie); persist user state server-side behind the session cookie.
8. **No `target="_top"` when embedded (Safari differences 5 and 8):** never render `<a target="_top">` or `<form target="_top">` inside an embedded companion document; use `open_node` / `open_tab` messages or `target="_blank"`, because Safari lets a user click on `target="_top"` navigate the shell tab away and COOP then blocks navigating back to WrenDNS in that tab.

### 7.12 Cost

| Item | Estimate |
|---|---|
| **Node code** | Registry, validation and the guarded row, about 400 lines (shared with B4). API routes (list, discover, ticket, self, keys, ended sessions), about 300. Ticket signing and the key set, about 250 (shared). The managed record, about 150. The same-site controls of section 7.7, about 200. The companion thread with probes and discovery, about 250 (shared). The CSP builder, about 40. The entitlement with the tenant, about 150 (shared). **About 1,700 lines of production Rust and 1,300 of tests.** No new dependency. |
| **UI bundle** | The pane, the handoff and the messages, about 1.5 KiB; the menu merge, under 1 KiB; the Companions card, about 2 KiB; the step-up dialog and the managed-name mark, about 0.7 KiB. **About 5 KiB** (not measured). 22.4 KiB are left today; the CMDB page leaving the node frees 11.6 KiB. |
| **RSS** | Nothing with no companion. About 0.2 MiB with companions (the probe thread and one TLS client configuration). No proxy, so no load-dependent memory. |
| **DNS path** | No change; companion traffic never reaches the node. |
| **The companion** | **An estimate from the first implementation** (the first companion implementer, 2026-11-29, a read-only review of its code, nothing built): **about 1,900 to 2,200 lines of production Go plus tests, and 250 to 350 lines in its console** for embed mode and the messages (about 450 with a settings tab for the registration), written again for each console framework. The server part splits into the handoff, session and identity work, about 1,300 to 1,500 lines and 900 to 1,000 of tests (the verifier with its `jti` cache, about 250; the key set and member list with the majority rule, about 250; storing the pairing bundle, about 120; the pre-session, embed and handoff routes, about 200; the session model with its source, `sid`, expiry, external identity and guards, about 300; the ended-sessions poll, about 100; step-up, about 40; actor naming, about 80; the new tab, about 100), and the frame, manifest, health and registration work, about 600 to 700 lines and 400 of tests. The fourth version's "300 to 400 lines" counted only the ticket verifier. This version's additions (the `pre-session`, `callback` and `end` routes, the local-session choice, the launch page) came after that estimate; this design adds about 150 to 250 lines for them (not measured). |

### 7.13 API clients under A

"API clients" here are programs that call a companion's API (scripts, an MCP runner). A companion's endpoint-agent listeners are not API clients: they are never registered, probed, named in `upstream` or affected by any step of this section or of section 7.14.

- A companion's own API and MCP stay at its own address, with its own tokens (the XDR needs this for its local runner). This is outside the integration and allowed.
- The node never forwards a node token to a companion. For a companion that wants to accept node tokens from API clients, `POST /api/v1/companions/self/introspect` (its token) answers `active: true` only for a node token whose **only** scope is `companion:<id>:<max role>`; such a token is refused everywhere on the node (section 8.12), so a companion that receives one can do nothing with it at the node. This replaces ADR-1118 point 8's `GET /api/v1/auth/me` check, under which a companion received a full node token (Q8).

### 7.14 The version 1 contract (normative)

This part is the version 1 contract in one place. A companion author builds from it, with the schemas and test vectors that T31.23 publishes from it. It was completed on 2026-11-29 after the first companion implementer read the earlier text and listed 33 points where a shape or an order of steps was missing (section 14.1). A second reading of this part by the same implementer gave 28 more findings, and a third read of the changes 7 more points, all resolved the same day (sections 14.2 and 14.3).

**Precedence.** For version 1, this part wins where sections 7.1 to 7.13, 8 or 9 say something different. Section 8 stays the design of stage 2. Rules marked **(proposed P1)** to **(proposed P5)** were proposed on 2026-11-29 and confirmed by the owner the same day (ADR-1121 points P1 to P5); the marks are kept so each rule can be traced to its point.

**Words.** *MUST* and *MUST NOT* are duties; *SHOULD* is a strong default; *MAY* is a free choice. "The shell" is the WrenDNS page in the browser. "The node" is a WrenDNS member. "The frame" is the companion's document inside the pane. "The companion's server" is the program behind the companion's own HTTPS name. "A ticket-made session" is a companion session minted from a ticket; "a local session" is one the companion made from its own sign-in.

#### 7.14.1 Rules for every endpoint

- **HTTPS only.** Every node endpoint below needs HTTPS, except where a row says otherwise. Every companion endpoint below answers only over HTTPS, except `manifest`, `health` and `revoke`, which the node probes over the registered upstream (HTTPS under A). On plain HTTP, the other companion endpoints answer 404.
- **JSON.** Requests and answers are UTF-8 JSON objects with `Content-Type: application/json`, unless a row says otherwise. Unknown fields are ignored by both sides. A field marked optional may be absent; `null` means the same as absent.
- **Errors.** Every error answer is `{"error": "<text for a person>", "code": "<code>"}`. The code is from the closed list of the row. A client acts on the code, never on the text.
- **Times.** Inside a ticket, in `ended` entries, in `TicketAnswer` and in the `introspect` answer (values that come from a ticket or a token): integer seconds since 1970 (NumericDate). Everywhere else: RFC 3339 strings in UTC.
- **Identifiers.** A companion `id` matches `^[a-z][a-z0-9-]{1,31}$`. A node name matches `^[a-z0-9][a-z0-9-]{0,62}$`. A `nonce`, `jti` and `sid` are 22 characters of unpadded base64url (16 random bytes for `nonce` and `jti`). A `request_id` matches `^[A-Za-z0-9_-]{1,32}$`. An origin is `https://` plus a lower-case host plus `:port` only when the port is not 443, with no path and no trailing `/`.
- **Same-origin calls to the companion.** `pre-session`, `handoff` and `end` MUST refuse a request whose `Origin` header is absent or is not the companion's own origin (403 `origin_refused`), and SHOULD refuse one whose `Sec-Fetch-Site` is present and is not `same-origin`. `callback` has its own rule (section 7.14.11). **`GET session`** refuses (403 `origin_refused`) when `Sec-Fetch-Site` is present and is not `same-origin`, or when `Origin` is present and is not its own; an absent `Origin` is allowed, because browsers send none on a same-origin `GET`. It sends `Cache-Control: no-store` and no CORS header. The other `GET` endpoints (`manifest`, `health`, `embed`, `launch`, `frame-origins`) reveal nothing that the companion's own `frame-ancestors` header does not, so they check no `Origin`.

#### 7.14.2 Endpoints on the node

| Method and path | Caller | Request | Answer (200 unless noted) | Error codes |
|---|---|---|---|---|
| `GET /api/v1/companions` | session, viewer and up | none | `{"companions": [Entry]}` | `unauthenticated` |
| `POST /api/v1/companions/discover` | admin session, CSRF | `{"upstream": string, "address"?: [string]}` | `Discovery` | `bad_upstream`, `address_refused`, `companion_unreachable`, `bad_manifest` |
| `POST /api/v1/guarded/companions` (preview and apply) | admin session, the guarded confirm | the existing guarded shape | the existing guarded shape | the existing guarded codes, `name_taken`, `primary_unreachable` |
| `PATCH /api/v1/companions/{id}` | admin session, CSRF | any of `label`, `section`, `icon`, `pages`, `cert_warn_days`, and `enabled: false` | the entry | `bad_request`, `companion_not_found`, `weakening_needs_guarded` |
| `DELETE /api/v1/companions/{id}?keep_record=<bool>` | admin session, CSRF | none | 204 | `companion_not_found` |
| `POST /api/v1/companions/{id}/token` | admin session, CSRF | none | a new `Pairing` bundle | `companion_not_found` |
| `POST /api/v1/companions/{id}/ticket` | session, CSRF, `Sec-Fetch-Site: same-origin` | `TicketRequest` | `TicketAnswer` | see below |
| `GET /api/v1/companions/self` | companion token | none | `Self` | `token_invalid`, `token_rotated`, `companion_removed` (all 401) |
| `GET /api/v1/companions/self/keys` | companion token | none | `Keys` | as `self` |
| `GET /api/v1/companions/self/ended-sessions?since=<cursor>` | companion token | `since` optional | `Ended` | as `self`, 410 `cursor_expired` |
| `POST /api/v1/companions/self/introspect` | companion token | `{"token": string}` | `{"active": false}` or `{"active": true, "sub": "token:<id>", "owner": "user:<id>", "name": string, "role": Role, "exp"?: int}` | as `self` |
| `POST /api/v1/companions/self/token/rotated` | the old companion token, once | none | `{"token": string}` | as `self`, 409 `token_already_pulled` |
| `GET /api/v1/companions/self/entitlement` | companion token | none | `200` with the signed entitlement for a licensed companion with a current or in-grace entitlement (built with T31.21's entitlement part, section 7.14.13); `403 companion_needs_cloud_link` or `companion_not_licensed` otherwise; `404 not_in_version_1` for a companion with no `product` | as `self` |

**The companion token** is refused on every node route that is not a `self` route above or a route its scopes name (section 8.12), with 403 `companion_token_refused`.

**`Entry`** (one per enabled entry the user's role reaches): `{"id": string, "label": string, "icon": string, "section": string, "pages": [{"id": string, "label": string, "path": string}], "origin": Origin, "open": "frame" | "tab_signin" | "tab" | "home_only", "state": "available" | "degraded" | "unavailable" | "licence_ended", "reason": string?, "checkedAt": time?}`. The node computes `open` for the shell origin of this request (section 7.14.11). The shell never decides same-site itself, so it needs no Public Suffix List.

**`Discovery`:** `{"status": int, "location"?: string, "manifest"?: Manifest, "manifest_errors": [string], "tls": {"verified_by_name": bool, "names": [string], "issuer": string, "not_before": time, "not_after": time, "leaf_spki_sha256": string, "ca_spki_sha256": string?}, "resolved": [string], "proposed_name": string?, "name_holder"?: {"kind": "record" | "zone" | "hosts" | "device" | "companion" | "node", "detail": string, "adoptable": bool}}`. Discovery connects to the typed `address` when one is given, with the proposed name as TLS server name and `Host` (section 7.14.12).

**`TicketRequest`:** `{"nonce": string, "purpose": "signin" | "step_up", "reason"?: string, "action"?: string, "require_second_factor"?: bool, "reauth"?: {"password": string, "otp"?: string} | {"oidc_proof": string}}`. `reason`, `action`, `require_second_factor` and `reauth` are for `step_up` only. `reauth` carries what the node's own step-up dialog collected: the password and code of a local user, or for an OIDC user the one-time value (60 s, single use, same origin) that the node's own OIDC re-sign-in window hands back to the shell after a fresh provider sign-in with `prompt=login` and `max_age=0`.

**`TicketAnswer`:** `{"ticket": string, "sid": string, "expires_at": int, "session_exp": int}`. The shell keeps `sid` for `signed_out`; it never reads the ticket.

**Ticket refusals:**

| Status | Code | When |
|---|---|---|
| 400 | `bad_request`, `bad_nonce` | the body is wrong; the nonce is not 22 base64url characters |
| 401 | `unauthenticated` | no node session |
| 403 | the node's CSRF code, `cross_site_refused` | the existing checks |
| 403 | `companion_needs_https` | the shell origin is not HTTPS |
| 403 | `session_not_interactive` | an API token, HTTP Basic or a wall display |
| 403 | `below_min_role` | the user's role is below `min_role` |
| 403 | `companion_not_licensed`, `companion_needs_cloud_link` | section 8.18 |
| 403 | `step_up_failed` | a wrong password or code (the dialog says so; it counts toward the node's sign-in lockout) |
| 403 | `no_second_factor` | `require_second_factor` and the user has none |
| 404 | `companion_not_found` | unknown or disabled |
| 429 | `rate_limited` | more than 10 tickets a minute per session and companion; `Retry-After` set |
| 429 | `step_up_too_soon` | a step-up within 30 s of the last one for this companion |
| 503 | `secrets_locked` | the node cannot sign |

**`Self`:**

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
  "frame_origins": ["https://pi-01.home.example.net", "https://pi-02.home.example.net"],
  "launch_origins": ["https://pi-01.home.example.net", "https://pi-02.home.example.net", "https://192.0.2.11:8053", "https://pi-01.local:8053", "https://192.0.2.12:8053", "https://pi-02.local:8053"],
  "shells": [
    {"node": "pi-01", "frame": ["https://pi-01.home.example.net"], "launch": ["https://pi-01.home.example.net", "https://192.0.2.11:8053", "https://pi-01.local:8053"]},
    {"node": "pi-02", "frame": ["https://pi-02.home.example.net"], "launch": ["https://pi-02.home.example.net", "https://192.0.2.12:8053", "https://pi-02.local:8053"]}
  ],
  "time": "2026-11-29T10:00:00Z"
}
```

`frame_origins` (at most 64) are every member's HTTPS shell origins that are same-site with `upstream`; the node has done the Public Suffix List check, so the companion needs none. `launch_origins` (at most 128) are every member's HTTPS shell origins of any kind, `frame_origins` included. `shells` gives the same origins per member, so a companion can pick the origin of the member that made a session (section 7.14.11). `label` is the registry label, for the companion's own words. `linked` says whether the cluster is linked to the cloud; the tenant itself is in tickets only. `product` is `null` in version 1 (section 7.14.13). The node answers the same list from every member.

**`Ended`:** `{"node": string, "cursor": string, "more": bool, "ended": [{"sid": string, "at": int, "reason": "signed_out" | "expired" | "revoked" | "password_changed" | "role_changed" | "user_disabled" | "user_deleted"}]}`, at most 500 entries an answer, oldest first. Without `since`, it lists the last 24 hours. Each member keeps entries for 24 hours and answers for the sessions it holds. A cursor older than that gets 410 `cursor_expired`, and the companion calls again without `since`. That loses nothing, because a ticket-made session lasts at most 12 hours (a MUST, section 7.14.6).

`Keys` and `Pairing` are in section 7.14.5.

#### 7.14.3 Endpoints on the companion

All are under `/.well-known/wrendns-companion/v1/`. The paths are fixed by the contract, so the reference helper and the conformance stub can call them. The companion's server answers 404 for a contract path whose raw request path is not the literal one (an encoded `%2E` or `%2F` in it, for example).

| Method and path | Caller | Request | Answer | Error codes |
|---|---|---|---|---|
| `GET manifest` | the node's discovery | none | `Manifest` (section 7.14.12) | none: a wrong answer is the node's `bad_manifest` |
| `GET health` | the node's probe | none | section 8.8; `reason` matches `^[a-z0-9_]{1,64}$` | none |
| `POST revoke` | the node, empty body | none | 204, at once; the companion then refreshes (below) | none |
| `GET embed?route=…&theme=…` | the shell's frame | section 7.14.7 | a static HTML page | none |
| `GET launch?return=…&route=…` | the shell's new tab | section 7.14.11 | a static HTML page | none (`step_up=1` is refused: the page shows "Start this from <label>'s own page") |
| `GET frame-origins` | the companion's own pages | none | `{"frame_origins": [Origin]}`, `Cache-Control: max-age=60` | none |
| `GET session` | the companion's own pages | none | `{"companion_id": string, "label": string, "source": "none" \| "local" \| "wrendns", "name"?: string, "sid"?: string, "role"?: string}`, `Cache-Control: no-store` | `origin_refused` (section 7.14.1) |
| `POST pre-session` | the companion's own pages | `PreSessionRequest` | `PreSessionAnswer`, sets the binding cookie | 400 `bad_request`, `bad_return`, `bad_route`; 403 `origin_refused`, `not_registered`, `no_session`; 429 `rate_limited` with `Retry-After` |
| `POST handoff` | the companion's own pages | `{"ticket": string}`, or `{"confirm": "replace_local" \| "keep_local", "pending": string}` | `HandoffAnswer`, sets the session cookie; or 409 `local_session` with `LocalChoice`; `keep_local` answers 204 | section 7.14.10; 400 `bad_request`; 403 `not_registered` |
| `POST callback` | the node's launch view, form-encoded | `ticket=<jws>` | a generated HTML page holding the ticket (section 7.14.11) | 400 `bad_request`, 403 `origin_refused`, 403 `not_registered` (each a small page) |
| `POST end` | the companion's own pages | `{"sid": string}` | 204 whether or not a session ended | 400 `bad_request`, 403 `origin_refused` |

**`PreSessionRequest`:** `{"purpose": "signin" | "step_up", "mode": "frame" | "tab", "return"?: Origin, "route"?: string, "action"?: string, "reason"?: string, "require_second_factor"?: bool}`. `return` and `route` are given only with `mode: "tab"`; `action`, `reason` and `require_second_factor` only with `purpose: "step_up"`. Anything else is 400 `bad_request`. The server checks `return` against its `launch_origins` (400 `bad_return`) and `route` by the rule of section 7.14.7 (400 `bad_route`; the page then uses the companion's first page). A `step_up` pre-session needs a live `wrendns` session in this request (403 `no_session`); it is the **pending step-up record** of section 7.14.6. A companion that is not registered, or is disabled, answers 403 `not_registered`.

**`PreSessionAnswer`:** `{"nonce": string, "expires_in": int, "companion_id": string, "label": string, "session": {"source": "none" | "local" | "wrendns", "name"?: string}}`. `companion_id` and `label` come from the companion's last good `Self`, so a static page can build the shell route and its words.

**`HandoffAnswer`:** `{"source": "wrendns", "name": string, "sid": string, "role": string, "expires_at": time, "route"?: string, "return"?: Origin}`. `role` is the companion's own role name after its role table (for the XDR, `analyst` for a node `operator`). `name` is the ticket's `name`, or its `sub` when the registration does not release `name`. `route` and `return` are given for `mode: "tab"`. An error answer in `mode: "tab"` also carries `route` and `return` when the pre-session was found, so the page can start again.

**`LocalChoice`** (the body of 409 `local_session`): `{"error", "code": "local_session", "pending": string, "label": string, "local_name": string, "wrendns_name": string, "expires_in": int}`. `pending` is a random 22-character id of this pending replacement. It is sent only after every ticket check has passed (section 7.14.6, rule 4).

**`end {sid}`** ends this browser's session only, and only if it is a `wrendns` session whose `sid` matches. It then clears the session cookie.

**`revoke` means "refresh now".** The node sends it when a member is removed (section 8.5) and when anything in `Self` changes. On it, at most once a minute, the companion fetches `self` and `keys` from every member on its current list.

#### 7.14.4 The ticket

**Envelope.** A compact JWS (RFC 7515) of at most 4 KiB. The header is exactly `{"alg": "EdDSA", "typ": "wrendns-companion-ticket+jwt", "kid": "<kid>"}`. A header with any other member (`jku`, `x5u`, `jwk`, `crit` or any other) is refused.

**Claims.**

| Claim | Type | Present | Meaning | The companion checks |
|---|---|---|---|---|
| `iss` | string | always | `wrendns:reg:<registry_id>` | equals the bundle's `issuer` |
| `aud` | string, not an array | always | `wrendns-companion:<id>` | equals its own `id`. It names the companion, not its origin; the origin is bound by the message's `targetOrigin` and by the nonce |
| `node` | string | always | the signing member | the key named by `kid` belongs to this node, and the node is on its member list |
| `via` | string | always | `lan` in version 1 | is `lan` |
| `kind` | string | always | `user` | is `user` |
| `tenant` | string, 1 to 64 of `[A-Za-z0-9._-]` | only when the cluster is linked | the cloud tenant ID, compared byte for byte | section 7.14.6 |
| `sub` | string | always | `user:<user_id>`. The node never reuses a user ID, also after the user is deleted | part of the user key |
| `name` | string, 1 to 64 characters | when `claims` holds `name` (the default) | the node's user name; unique at any moment; may change while `sub` stays | shown, never keyed; `sub` is shown when it is absent |
| `email` | string | when `claims` holds `email` | as the node holds it | shown, never keyed |
| `role` | string | always | `viewer`, `operator` or `admin` | one of the three, and in its role table |
| `perms` | array of strings `"<kind>:<verb>"` | always, empty for a built-in role | ADR-1049 permissions (section 8.13) | may be ignored |
| `amr` | array of strings | always, not empty | how the node session was made: `pwd`, `otp`, `oidc`, `mfa` (RFC 8176 values) | as it needs |
| `auth_time` | int | always | when the node session was made | not after `iat` + 10 |
| `sid` | string | always | section 8.5's derivation | ties the companion session |
| `session_exp` | int | always | the latest end of the node session | later than now |
| `purpose` | string | always | `signin` or `step_up` | equals the pre-session's purpose |
| `step_up_at` | int | when `purpose` is `step_up` | when the node's dialog checked the user | the action decides (below) |
| `step_up_amr` | array of strings | when `purpose` is `step_up` | what that dialog checked: `["pwd"]`, `["pwd", "otp"]`, `["oidc"]` or `["oidc", "mfa"]` | the action decides |
| `step_up_action` | string, 1 to 64 printable ASCII | in the frame, when the `step_up` message named an `action`; never in the tab | the opaque action the companion named | when present, equals the pending step-up record's `action` (check 10) |
| `nonce` | string | always | the pre-session's nonce | check 8 |
| `iat`, `exp` | int | always | `exp` = `iat` + 60 | check 6 |
| `jti` | string | always | single use | check 7 |

`cip` is never in a ticket: under A the companion sees the browser itself. Unknown claims are ignored. `mfa` appears in `amr` and `step_up_amr` for an OIDC user only when the provider's fresh ID token reports more than one factor.

**The checks, in this order.** The first failure decides the code.

1. Size, three base64url parts, and the exact header. Else `ticket_invalid`.
2. `kid` is in the key set. If not, refresh the set once (at most once a minute; one request per member in parallel, 2 s each, 3 s in all), then check again. Else `ticket_key`.
3. The key's `node` equals the `node` claim, and that node is on the member list. Else `ticket_key`.
4. The Ed25519 signature verifies. Else `ticket_invalid`.
5. `iss`, `aud`, `via`, `kind`, `role` and the claim types. Else `ticket_invalid`.
6. Time, with **10 s of leeway on both sides**: `iat` ≤ now + 10 and `auth_time` ≤ `iat` + 10, else `ticket_time` (the clocks differ); `exp` ≥ now − 10, `exp − iat` ≤ 60 and `session_exp` > now, else `ticket_expired` (it arrived too late).
7. `jti` has not been seen. Each `jti` is kept until `exp` + 10 s, at least 80 s. Else `ticket_replayed`. So a second post of the same ticket gets `ticket_replayed`.
8. The nonce names a pre-session whose binding equals this request's binding cookie. A nonce that is unknown, used, or another browser's gives `ticket_nonce` and consumes nothing of the other browser's. A pre-session of this browser that has ended gives `presession_expired`. One that matches but has another `purpose` gives `ticket_nonce`. A matching pre-session is consumed by this step, whatever happens after.
9. The tenant rule of section 7.14.6. Else `ticket_tenant`.
10. For `step_up`: a live ticket-made session of this browser with the same user key and `sid`, and, **when the ticket carries `step_up_action`**, that value equal to the pending step-up record's `action`. The action that counts is always the record's, never the ticket's. Else `ticket_subject`.
11. **Revocation and reach.** The ticket's `sid` has no remembered `ended` entry whose `at` is at or after the ticket's `iat` (else `session_ended`), and the poll of the ticket's `node` is not failing (else `poll_failing`), both as section 7.14.6 states.

Then the outcome: a new session, an update in place (section 7.14.6, rules 2 and 3), or, when the browser holds a local session, 409 `local_session` (rule 4). A confirm of a pending replacement runs check 11 again at the click. The `jti` cache and the pre-session store MUST be shared by every instance of a companion.

**Replay.** A ticket works once (`jti`, and the consumed pre-session), for 60 s, for one companion (`aud`), in one browser (the nonce and its pre-session cookie), and only through the companion's own pages (the `Origin` rule). A ticket copied anywhere else is useless.

**Clock skew.** The leeway is 10 s. The node's card warns at more than 5 s, from the health answer's `time`.

#### 7.14.5 Keys, members, rotation, the token and the pairing bundle

**`Keys`** is a JWK Set (RFC 7517) with extra top-level members:

```json
{
  "schema": "wrendns.companion.keys/1",
  "node": "pi-01",
  "keys": [
    {"kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…", "alg": "EdDSA", "use": "sig", "node": "pi-01", "status": "current"},
    {"kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…", "alg": "EdDSA", "use": "sig", "node": "pi-01", "status": "next"},
    {"kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…", "alg": "EdDSA", "use": "sig", "node": "pi-02", "status": "current"}
  ],
  "members": [
    {"node": "pi-01", "api": ["https://pi-01.home.example.net:8443"], "tls_pins": ["webpki"]},
    {"node": "pi-02", "api": ["https://pi-02.home.example.net:8443"], "tls_pins": ["spki_sha256:…"]}
  ],
  "time": "2026-11-29T10:00:00Z"
}
```

- `node` is the answering member. For the majority rule of section 8.5, an answer counts only if its `node` is in its own `members`. Two answers name the same list when their `members` are equal after sorting by `node`.
- `kid` is the first 16 bytes, base64url, of SHA-256 of the raw public key. `status` is `current`, `next` (announced 24 hours before it signs) or `retiring` (kept 24 hours after its last use). **Any key in the set verifies a ticket**, whatever its `status`, if its `node` is a current member. `status` is for display.
- **Merging answers.** The key set is built per member: the keys of member N are those in N's own answer. When N does not answer, its keys are those of N's last answer, or of the bundle. A key that another member reports for N is not used. So one member can never add a key for another.
- Each member has at most 3 keys in the set, at most 32 members, at most 4 `api` addresses and 2 `tls_pins` each. A pin is `webpki` or `spki_sha256:` plus the base64url SHA-256 of the member's certificate key.
- **Pin rotation.** A member with an `spki_sha256` pin lists its next pin in `tls_pins` at least 24 hours before it serves the new key. A member whose key changes without that, on a cluster where no other member can be reached, needs a new pairing bundle. With `webpki`, nothing is needed.
- **Order of `api`.** The list is ordered by the member's preference. The companion tries a member's addresses in the listed order and remembers the last one that worked for that member, which it tries first only while it is still in that member's current `api` list; a remembered address that is no longer listed is forgotten, and the companion calls only listed addresses. All of a member's addresses reach the same key set (`tls_pins`): an `spki_sha256` match authenticates the member whatever the host, so an IP address is valid; with `webpki` only, the host must be in the certificate. A node lists its own `[api] companion_origins` first, then the names it derives from its certificate (a one-label wildcard `*.<rest>` gives `<node name>.<rest>`) and `device_domain`, then the rest, and last what it shares with another member, with `public_url` as the last one, which keeps a place (owner decision, 2026-12-30, ADR-1234; it replaces the order of 2026-12-08, which had `public_url` second; `docs/running.md`). The companion checks that `node` in an answer is the member it called, and tries the next address otherwise.
- **Refresh:** every hour, on an unknown `kid` (at most once a minute), and on `revoke`. One request per member in parallel, 2 s each. The companion calls only `api` addresses on its current member list, over the pins of that list. Rotation is every 90 days and on demand. A removed member's keys leave the set at once. At start, a companion that reaches no member uses its last stored set, else the bundle's.
- **Merging `Self`.** A value of `Self` (`enabled`, `frame_origins`, `launch_origins`, `shells`, `label`, `min_role`) changes only when a majority of the members on the current list answer with the same value. Otherwise the last good `Self` stays. So a member that was removed but is still listed cannot add an origin by itself. On a one-member cluster its one answer is the majority.

**The companion token.** Every call to the node sends `Authorization: Bearer <token>`. The reactions:

| Answer | What the companion does |
|---|---|
| 401 `token_rotated` | It calls `POST …/self/token/rotated` once, with the old token, on a member of its current list (after an accepted list change, of the new list), stores the new token as a secret, and retries. It does the same after accepting a member list that drops a member. |
| 409 `token_already_pulled` on that call | Someone else used the old token. It stops calling the node. |
| 401 `token_invalid` | The token was rotated by an admin (`POST /api/v1/companions/{id}/token`), never valid, or not known to this member. All members are asked, and it stops calling when at least as many refuse as accept (owner decision, 2026-12-30, ADR-1234; contract section 6.2). |
| 401 `companion_removed` | Section 7.14.12 ("Removed"). |

After it stops calling, it keeps its last good `frame-ancestors` and keys. Its ticket-made sessions then end by the poll rule of section 7.14.6, because no poll can succeed. Its settings say "needs a new pairing bundle", and its health answers `degraded` with reason `pairing_needed`. Importing a new bundle (a page of its own settings, for its own admins) replaces the token, the member list and the key set.

**The pairing bundle for version 1** (shown once after apply and offered as a file; rotating the token shows a new one):

```json
{
  "schema": "wrendns.companion.pairing/1",
  "contract": 1,
  "companion_id": "xdr",
  "label": "XDR",
  "issuer": "wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw",
  "token": "wdt_…",
  "upstream": "https://xdr.home.example.net",
  "members": [{"node": "pi-01", "api": ["https://pi-01.home.example.net:8443"], "tls_pins": ["webpki"]}],
  "jwks": {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…", "alg": "EdDSA", "use": "sig", "node": "pi-01", "status": "current"}]},
  "frame_origins": ["https://pi-01.home.example.net"],
  "launch_origins": ["https://pi-01.home.example.net", "https://192.0.2.11:8053"],
  "shells": [{"node": "pi-01", "frame": ["https://pi-01.home.example.net"], "launch": ["https://pi-01.home.example.net", "https://192.0.2.11:8053"]}],
  "created_at": "2026-11-29T10:00:00Z"
}
```

With `frame_origins` and `launch_origins` in the bundle, the frame and the new tab both work at once, before the companion's first call to a node. Stage 2 adds `prefix_shape`; a version 1 companion ignores it. The bundle holds the token, so the companion MUST store it as a secret.

#### 7.14.6 The pre-session, the session and the user

**The pre-session.** `POST pre-session` makes a nonce of 16 random bytes and keeps, server-side: the nonce, its `purpose`, its `mode`, `return` and `route` for a tab, `action`, `reason` and `require_second_factor` for a step-up, the browser binding, and an end. A nonce is live for this browser when its pre-session has not ended and its binding equals the request's binding cookie. **Every ticket, the first and every later one (re-auth, step-up, the new tab), is bound to a fresh pre-session made this way** **(proposed P2)**: the pre-session no longer exists only at the first load, so a later ticket has a value to bind to and a page that is not the companion's own cannot ask for one.

**How long a pre-session lives**, by what it must survive:

| Purpose and mode | Life | Why |
|---|---|---|
| `signin`, `frame` | 120 s | no person acts between the nonce and the ticket |
| `signin`, `tab` | 600 s | a node sign-in, with a code, comes between |
| `step_up`, either mode | 600 s | the node's dialog, or a provider sign-in, comes between |

`expires_in` in the answer gives the life. A frame document that has had neither `handoff` nor `ticket_refused` for its nonce when the life ends MAY make a new pre-session and ask again; it never waits longer. **An ended pre-session is remembered** (its nonce, binding, `mode`, `return` and `route`) for 10 minutes after its end, so a late ticket gets `presession_expired` and its `route` and `return`, not `ticket_nonce`. A pre-session pushed out by the limit of 8 per binding counts as ended. Remembered ones count toward neither the 8 nor the 10,000; they have their own cap of 10,000, the oldest going first.

The **browser binding** is a random 32-byte value in the cookie `__Host-wrendns_companion_pre` (`Secure`, `HttpOnly`, `Path=/`, `SameSite=Strict`, `Max-Age=1800`), made when absent and refreshed on each `pre-session` and `handoff` call. Thirty minutes outlive every pre-session (600 s at most), a remembered one and a pending replacement, even when no call to the companion comes between `launch` and the callback. Several pre-sessions may share one binding, so two panes or two tabs load at once without spoiling each other. Limits: at most 8 live pre-sessions per binding (the oldest goes); at most 60 calls a minute per client address, with an IPv6 address counted as its /64 (429 `rate_limited` with `Retry-After`); at most 10,000 in all. When the store is full, a new pre-session from the address (or /64) that holds the most is refused with 429, and no live pre-session is dropped. So one device cannot push out everyone else's. The nonce is not a credential by itself, but the companion's pages MUST NOT log it, show it or send it anywhere except in `hello`, `reauth`, `step_up` and the shell route of section 7.14.11.

**One session per browser** **(proposed P1).** The companion's origin has one cookie jar, so the frame, a tab at the companion's own name and the new-tab fallback share one session. The rules:

1. A companion keeps at most one session per browser. Its `source` is `local` (its own sign-in) or `wrendns` (a ticket). A `wrendns` session stores the ticket's `node`, `sid`, user key and, for a tab, `return`.
2. A valid ticket for another user key or another `sid` replaces a `wrendns` session at once, as section 7.6 already says.
3. A valid ticket for the same user key and `sid` **updates** the live session in place and keeps its cookie, so requests in flight in other tabs keep working. It takes the new `name`, `role`, `perms`, `amr`, `auth_time` and `session_exp`. For `step_up` it also records the step-up (below).
4. **A local session is never replaced silently.** When `handoff` gets a ticket that passes every check while the browser holds a local session, the server does not replace it. It keeps the verified result as a **pending replacement** for this binding, with a new `pending` id, the ticket's `sid`, `node`, `iat` and `session_exp`, and for a tab its `route` and `return` (one per binding: a newer verified ticket replaces the older one and its id; 5 minutes; single use). It answers 409 `local_session` with `LocalChoice`. The page that posted the ticket shows, inside its own document: "You are signed in to <label> as <local_name>. Continue as <wrendns_name>, signed in through WrenDNS?" with Continue and Cancel. Continue posts `handoff {confirm: "replace_local", pending}`: **the server itself** deletes the local session and mints the `wrendns` one in one step. It does so only if `pending` is the live id (else 409 `nothing_pending`), `session_exp` has not passed (else 401 `ticket_expired`), and check 11 still passes (else `session_ended` or `poll_failing`, and the pending replacement is dropped). So a click confirms exactly the person the prompt named: if another ticket arrived meanwhile, the old id no longer works. The page never calls the companion's own sign-out for Continue, so a failed or late ticket can never cost the person the local session. Cancel posts `handoff {confirm: "keep_local", pending}`, which answers 204 whether or not that id was still pending and drops it if it was, and then offers "Open <label> in a new tab" (by `open_tab` in the frame). After `nothing_pending` the embed entry reloads itself (a new `doc_id`, so S1 runs again); the callback page goes to `launch` with its `return` and `route`. **Only the embed entry (in the frame) and the callback page (in the tab) ever post a ticket that can yield `LocalChoice`.** In the tab the choice is shown on the callback page in the same way, because the ticket arrives there. The person sees the WrenDNS name only after a verified ticket, so no name leaves WrenDNS before the handoff that releases it.
5. **A local sign-in** at the companion's own name replaces any session, a `wrendns` one included. It MUST stay available whenever no node is reachable. Its sign-in, first-run, password and second-factor views never render in the pane, in two parts: (a) a document request for those views gets `frame-ancestors 'none'`; (b) an embedded document (`window.parent !== window`) MUST NOT route to those views or show any password or code field, and goes by `reauth` or `step_up` instead. Part (b) is what holds for a single-page console, where those views are client routes. The conformance tests check (a) by a request and (b) in a browser against the stub.
6. **An embedded document acts only with the `wrendns` session it was handed.** It learns its `sid` from the `handoff` answer or from `GET session`, and sends two headers on every call to the companion's own API: `WrenDNS-Embedded: 1` and `WrenDNS-Sid: <sid>`. The companion's server MUST answer such a request with 409 `local_session` when the browser's session is local, and with 409 `session_changed` when the session's `sid` is another. The headers are not a security boundary (any page of the origin could omit them); they are how the companion's own embedded pages learn at once that the session under them changed, because the server cannot tell a framed request from a direct one by itself. These headers and their 409 answers apply to the companion's application API only, never to paths under `/.well-known/wrendns-companion/`. On `local_session` an application document does not `reauth`: it replaces itself, with `location.replace`, by the embed entry with its current location as `route`, and the embed entry runs S1 and shows the choice. If an application document's own `reauth` ends in 409 `local_session` (a local sign-in raced it), it does the same; the embed entry's new ticket then replaces that pending replacement. On `session_changed` it stops and shows "<label> is now signed in as someone else in another tab. Reload to sign in again here." A document load with `Sec-Fetch-Dest: iframe` that arrives with a local session is answered 303 to the embed entry with the requested path and query as `route`. A companion MAY also tell its other open documents at once with a `BroadcastChannel` when `handoff` changes the session.
7. **A tab with a `wrendns` session** shows a mark that cannot be hidden: "Signed in through WrenDNS as <name>". Its own Sign out ends the companion session only and says "You are still signed in to WrenDNS". Routes that exist only for a local account (its own password, second-factor setup, recovery) refuse a `wrendns` session with 403 `local_account_only`.
8. Identities from WrenDNS never count toward a companion rule that keeps a local admin (for example "the last admin cannot be removed").

*Why rule 4 differs from the implementer's first proposal.* The implementer proposed that a handoff always replaces a local session. But any web page can send the browser to a shell route `#/c/<id>/…`, and the shell then hands the browser's WrenDNS user over. Under that proposal the link would silently switch a tab where the person works as a local admin to the WrenDNS user, and later actions there would be done and logged as someone else. The confirmation needs a click in the companion's own document, which no other page can make. The cost is one click, only in the rare browser that holds both kinds of session. The owner confirmed this as P1.

**What an attacker gets from these rules.** A hostile page cannot obtain a ticket (the ticket route needs the node session, the CSRF token and same-origin Fetch Metadata). It cannot deliver one either: `handoff` needs the companion's own `Origin` and the browser's pre-session cookie, and `callback` needs a launch origin. It cannot start a step-up, because a `step_up` pre-session needs a same-origin request with a live session (below). So it can at most start a handoff of the browser's own WrenDNS user, which rule 4 makes visible when a local session exists. A local sign-in in a tab gives the pane nothing the person did not already have, and rules 5 and 6 make the companion's own pane stop rather than run as that local account. A compromised node page can already act as the user at the node, so it is outside these rules.

**Session life.**

- A ticket-made session ends at the earliest of: `session_exp` from the latest ticket; the companion's own maximum, which MUST be at most 12 hours counted from the session's first ticket (8 hours for the CMDB companion); `signed_out`; an `ended` entry; the poll rule below; the companion's own sign-out.
- **The ended-sessions poll is a duty in version 1.** While a companion holds any ticket-made session, pending replacement or pending step-up record, it calls `ended-sessions` on every member on its list at least every 5 minutes and at most every minute, with a cursor per member. An answer with `more: true` is followed at once; that does not count as a new poll. An entry `{sid, at}` ends every session for that `sid` whose latest ticket has `iat` ≤ `at`. A later ticket for the same `sid` makes a new session. **The companion remembers each `ended` entry** (`sid`, `node`, `at`) for 15 minutes: longer than a ticket in flight (70 s), a pending replacement (5 minutes) or a pending step-up record (10 minutes), plus one poll interval (5 minutes). While it remembers one, it refuses to mint or update a session from a ticket or a confirm for that `sid` whose ticket `iat` is at or before `at` (check 11, `session_ended`), and it drops pending replacements and pending step-up records for that `sid`. The memory alone would be enough; dropping the pending records as well frees them at once and keeps the store small. So a sign-out, a disable, a deletion or a role change at the node, in any window, ends the user's companion access: a ticket still in flight, a pending Continue and a pending step-up all fail, and the next frame load brings a ticket with the new state. Each member answers for the sessions it holds, which are those whose tickets it signed, so a session's stored `node` says which member's answers cover it.
- **When the poll cannot run.** The 15 minutes for member M count from the later of M's last successful answer and the first live session, pending replacement or pending step-up record from M; the companion polls M at once when it makes the first of those. When M has not answered the poll successfully (any network error, timeout, 401 or 5xx) for 15 minutes, M is **failing**: the companion ends every ticket-made session whose stored `node` is M, drops the pending records from M, and its health answers `degraded` with reason `poll_failing` until M answers again. **While M is failing, `handoff` refuses every ticket signed by M** with 503 `poll_failing` (check 11), and it refuses at once in the `pairing_needed` state of section 7.14.5, where no poll can succeed. The other choice, a fresh ticket buying another 15 minutes, would let sessions live with no sign-out check for as long as the outage lasts; refusing cannot keep anyone in. Without this a user who was signed out, disabled or demoted at the node would keep the companion session for up to 12 hours whenever the path from the companion to the node is cut. The person signs in again through the pane when M is back, or locally.
- **After `cursor_expired`** the companion ends every ticket-made session from that member whose latest `iat` is older than 24 hours. With the 12-hour maximum there are none; the rule closes the case of a wrong clock.
- **The node lists a `sid`** when the node session ends (sign-out, expiry, revocation, a password change), and also when the user's role or permissions change, or the user is disabled or deleted. In the last cases the node session itself may go on; the companion's ends, and the next frame load brings a ticket with the new role.
- `expiring {seconds}` is a warning only. Nothing extends a session without a new ticket, and nothing extends the node session without a sign-in to the node.

**The user key** **(proposed P4).** A companion keys a person from WrenDNS by (`iss`, `sub`). `iss` names one cluster's registry and `sub` one user in it, and the node never reuses a user ID, so the pair is stable. `tenant` is **checked, not keyed**: it is absent on an unlinked cluster and appears when the cluster links to the cloud, and keying on it would split one person into two users at that moment. The rule:

- A companion records the tenant it last saw for each `iss`.
- A ticket with a tenant where there was none (the cluster linked) is accepted, and the tenant is recorded.
- A ticket without a tenant where one was recorded (the cluster unlinked), or with another tenant (linked to another tenant), is refused with `ticket_tenant` until an admin of the companion accepts the change in its own settings. This is because a change of tenant changes who pays for and owns the cluster.
- In version 1 no companion is licensed (section 7.14.13), so this is the whole tenant check.

This replaces "(`tenant`, `iss`, `sub`)" in sections 7.11, 8.5 and 8.15.

**Showing who did what.** A ticket's `name` may equal a local user's name in the companion. A companion MUST mark the source wherever it shows or stores an actor: for example "alice (WrenDNS)" in its pages, and in its stored records a **source field apart from the name**, with `iss`, `sub` and `node`. A text mark alone can be imitated, so a companion MUST refuse new local user names that end in its mark. It MUST NOT link a WrenDNS identity to a local account by name. A sign-in audit record SHOULD carry `node` and `amr`.

**Lasting objects.** Whether a WrenDNS `admin`, mapped to the companion's admin role, may create lasting local accounts or tokens in the companion is the companion's choice. Such objects outlive `session_exp`. The registration preview says so in every case: "WrenDNS admins are <label> admins (its role table), and can do there what its admins can do."

**Step-up** **(proposed P2).**

- **A step-up is bound to the action that asked for it.** The companion's own page, holding a live `wrendns` session, calls `pre-session {purpose: "step_up", mode, action?, reason, require_second_factor?}`. That same-origin request with a session is the only way to make a **pending step-up record**; it keeps `action`, `reason` and `require_second_factor` server-side, and lives 600 s. A step-up ticket needs its pending record (check 8 consumes it) and its `step_up_action` must equal the record's `action` (check 10). No link, other site or other companion can start a step-up, because none can make that request.
- **In the frame**, the document then posts `step_up {reason, nonce, request_id, action?, require_second_factor?}` (section 7.14.8). The shell shows the node's own dialog outside the frame, naming the companion, with the reason as quoted text: "<label> says: …". For a local user it asks for the password and, if the user has one, the code. For an OIDC user it opens the node's own OIDC re-sign-in in a window, and the pane stays.
- **In the tab**, the page calls the same `pre-session` with `mode: "tab"`, `return` and `route`, and moves to the shell route of section 7.14.11 with `step_up=1`. `launch` itself never starts a step-up. Because the shell cannot know who wrote a reason in a URL, the tab's dialog shows only "<label> asks you to confirm it is you", never a reason from the URL. The shell route carries no `action`, so the ticket has no `step_up_action`, and check 10 takes the action from the pending record. A link cannot choose the action, because the action lives only in the record that the companion's own page made; that is why the action is not put back in the URL. After the callback the page returns to `route` **as a view**; the person does the action again, which now passes. A companion never resumes an action from a URL.
- With `require_second_factor` and a user who has none, the node refuses at once with `no_second_factor`, and the dialog says where in WrenDNS to turn one on.
- On success the ticket's `purpose` is `step_up`, with `step_up_at` and `step_up_amr`, and in the frame `step_up_action` when the message named an `action`. `handoff` accepts any step-up ticket that passes the checks and records the step-up on the session (rule 3): `step_up_at`, `step_up_amr` and the pending record's `action`, used once. It never mints a session from a step-up ticket (check 10).
- **The action decides.** A step-up is not bound to one request unless the companion uses `action`. Without `action` it raises the session for the companion's own window (2 to 5 minutes recommended). With `action` the companion accepts the step-up once, for that action, within its window. A companion that needs a second factor refuses the action when `step_up_amr` has neither `otp` nor `mfa`, and says: "This needs a second factor on your WrenDNS account." The `handoff` itself does not refuse a weak or old step-up.

**Cookies on the companion.** On HTTPS the companion's session cookie MUST be `__Host-` prefixed, host-only, `Secure`, `HttpOnly`, `SameSite=Strict`. This holds for every session on HTTPS, local and ticket-made. On HTTPS the companion reads **only** its `__Host-` session cookie and **ignores** every other name, its old unprefixed name included; it MAY send a best-effort clear of the old name. It does not refuse a request because an unprefixed cookie is present: a sibling under the home domain could plant one with a `Domain` and `Path` the companion cannot know and so cannot clear, and a refusal would then lock the browser out for good. A `__Host-` cookie cannot be planted or doubled, so ignoring the rest loses nothing. A plain-HTTP listener of the companion keeps its own unprefixed name there and never runs any endpoint of this part.

**The node's own rule stays as decided (Q4):** a request with more than one session cookie of the node's names is refused with 400 `duplicate_session_cookie`. To keep a planted cookie from locking a browser out, the refusal clears each name host-only and for each parent domain of the host down to the registrable domain, for each prefix of the request path. A cookie the browser sends always has a domain and path in those sets, so after one refusal the next request carries none, and the person signs in again once. A sibling that plants a cookie again and again can sign the person out again and again; that is the same denial of service as the cookie flood of section 7.7, a stated residual, and removing the companion that does it ends it.

#### 7.14.7 The embed entry and the documents in the frame

**The frame URL.** `https://<companion>/.well-known/wrendns-companion/v1/embed?route=<route>&theme=<scheme>`.

| Parameter | Type and values | Rule |
|---|---|---|
| `route` | the companion-relative URL: path, then `?` and the query if any, then `#` and the fragment if any, encoded as one value with `encodeURIComponent` | required. Decoded, the path is at most 1,024 bytes, the query 2,048 and the fragment 256. The query's own bytes are kept, so a `%2F` inside it is sent as `%252F` |
| `theme` | `light` or `dark` | optional; absent means the browser's own preference |

There are no other parameters. Unknown ones are ignored. The whole frame URL is at most 8 KiB. Example: the shell route `#/c/xdr/search?q=a%2Fb#top` gives the companion URL `/search?q=a%2Fb#top`, and the frame loads `…/v1/embed?route=%2Fsearch%3Fq%3Da%252Fb%23top&theme=dark`.

**The companion MUST check `route` before it moves there** (and its server applies the same rule to `pre-session`'s `route`). It decodes the parameter once and parses the result with `new URL(route, location.origin)`. It accepts the result only if: the value starts with exactly one `/`; it has no `\` and no control character; the result's origin is its own; and the path, **percent-decoded once and lower-cased**, does not start with `/.well-known/wrendns-companion/`. Otherwise it opens its first page with a notice. Without this check, `route=//other.example.com` or `route=javascript:…` would make the embed path an open redirect on the companion's origin, and `/%2Ewell-known/…` would load a contract page as the route.

**The embed entry and the launch page are static files** with no inline script. Their script is a file served from the companion's own origin (the reference helper, or the companion's own), so a companion with `script-src 'self'` needs no CSP change. Values reach them by fetches, never by templating. The callback page is the one generated page (section 7.14.11).

**At top level** (`window.parent === window`), the embed entry makes no pre-session and moves to the checked route as a normal page.

**Every document in the frame posts `hello`, with its own `doc_id`.** A document makes a random `doc_id` (16 bytes, base64url) when it starts and puts it in every message it sends. There are two kinds:

- the **embed entry**, which posts `hello {contract, doc: "embed", doc_id, nonce}` once it has a `signin` pre-session;
- an **application document** (the page at the route, a reload inside the frame, any full navigation inside the frame), which posts `hello {contract, doc: "app", doc_id}`, never with a nonce.

A document repeats its `hello` every 500 ms until it receives `init`, at most 20 times. The shell answers each new `doc_id` with `init` and treats a repeated `hello` with a known `doc_id` as the same one: it posts `init` again and never makes a second ticket.

**Where the frame posts.** Until it has received `init`, a document posts `hello` once for each origin in its `frame_origins` list (from `GET frame-origins`), with that origin as `targetOrigin`, so the nonce reaches only the parent whose origin matches. `"*"` is never used. The frame cannot learn its parent's origin otherwise: the frame has `referrerpolicy="no-referrer"`, and Firefox has no `location.ancestorOrigins`. After `init`, the document posts only to the origin `init` came from.

**What the frame accepts.** A message whose `event.source` is `window.parent` and whose `event.origin` is on `frame_origins`, and after `init` equal to `init`'s origin. A document drops a message whose `doc_id` is not its own, and drops `handoff` unless it is waiting for a ticket with that `request_id` (`null` for the embed entry's first ticket).

**After `init`.** An application document never navigates because of `init.route`; that is the route the shell last knew. It posts `navigated` with its own location at once after `init`, so the shell's hash catches up. `route` messages are the only navigation the shell asks for. The embed entry's own `init` carries the `route_from` that the application document will get.

**Embed mode is decided per document.** A document is embedded when `window.parent !== window`. Only an allowed ancestor can frame it (`frame-ancestors`), so this signal cannot be forged. It MAY hide its chrome at once, before `init`, to avoid a flash. It MUST NOT decide embed mode from a URL value. Theme values from the shell are applied in memory; a companion MAY keep the scheme in `sessionStorage` for the first paint of the next document, reads it only when `window.parent !== window`, and MUST NOT write it into the user's own lasting preference.

**In embed mode** a `401` from the companion's own API leads to `reauth`, never to its own sign-in page. Several `401`s at once lead to one `reauth`.

**New tabs from the frame.** Version 1 keeps the frame's sandbox of section 7.5 (owner decision, ADR-1121 point 5): `allow-scripts allow-same-origin allow-forms allow-popups allow-downloads`, without `allow-popups-to-escape-sandbox`. The sandbox is kept although the companion is a separate same-site origin: it still stops top navigation and fake browser dialogs, and the escape flag would rest the node's tab on COOP alone, where Firefox navigated the node's tab from an escaped popup when COOP was absent (M7). The cost is that **a tab opened from inside the frame keeps the sandbox for its whole life**: no `alert`, `confirm`, `prompt` or `print`, and any tab it opens is sandboxed too. So a companion opens its own pages in a new tab only with `open_tab` (section 7.14.8), which makes the shell open the companion's own address in a normal tab, as the strip's "Open in new tab" does. Links to outside sites MAY open from the frame; they open sandboxed, and an outside site that needs dialogs then misbehaves in that tab. "Open in new tab" in the pane's strip opens the companion's own address at the last `navigated` route (`upstream` plus path, query and fragment), in the same browser and so with the same session (rule 7).

#### 7.14.8 Messages

Each message is a JSON object `{"wrendns": 1, "type": string, …}` of at most 8 KiB. Unknown types and larger messages are dropped and counted. **The shell** accepts a message only when `event.source === frame.contentWindow` and `event.origin` equals the registered origin exactly. It always posts with that exact origin as `targetOrigin`. **The document boundary is the `doc_id`**: the shell keeps state per `doc_id`, accepts no message but `hello` from a `doc_id` it has not answered with `init`, and puts the `doc_id` it is answering in every message it sends. The iframe element's `load` event only starts the 10 s timer of section 7.14.9; it never resets the state of a `doc_id`.

| Direction | Type | Sent by | Fields | Notes |
|---|---|---|---|---|
| frame → shell | `hello` | every document | `contract` int; `doc` `"embed"` or `"app"`; `doc_id`; `nonce` string, embed entry only | repeated every 500 ms until `init` |
| shell → frame | `init` | the shell, to every new `doc_id` | `doc_id`; `contract` int; `companion` string (the registry id); `label` string; `node` string; `via` `"lan"`; `route` `{path, query, fragment}`; `route_from` `"load"`, `"menu"` or `"frame"`; `theme` `{scheme, tokens}`; `locale` string | before `handoff` |
| shell → frame | `handoff` | the shell | `doc_id`; `ticket` string; `request_id` string or `null` | only after a nonce from this `doc_id` |
| shell → frame | `ticket_refused` | the shell | `doc_id`; `request_id` string or `null`; `code` from the closed list of section 7.14.10; `retry_after` int, optional | within 10 s of the request |
| frame → shell | `handoff_failed` | the document that got `handoff` | `doc_id`; `request_id` string or `null`; `code` string | the companion's server refused the ticket (section 7.14.10) |
| frame → shell | `navigated` | application document | `doc_id`; `path`, `query`, `fragment` strings; `title` string, at most 80 characters | rules of section 8.3; at most 10 a second; once at once after `init` |
| shell → frame | `route` | the shell | `doc_id`; `path`, `query`, `fragment`; `route_from` | the shell's hash changed to another route of this companion |
| shell → frame | `theme` | the shell | `doc_id`; `scheme`, `tokens` | section 8.11 |
| frame → shell | `reauth` | application document, or the embed entry | `doc_id`; `nonce` string; `request_id` string | at most one a minute per frame element |
| frame → shell | `step_up` | application document | `doc_id`; `reason` string, at most 64 characters; `nonce` string; `request_id` string; `action` string, optional; `require_second_factor` bool, optional | at most one every 30 s |
| shell → frame | `step_up_cancelled` | the shell | `doc_id`; `request_id` | the user closed the dialog |
| frame → shell | `open_tab` | any document | `doc_id`; `path`, `query`, `fragment` | the shell opens the companion's own address there in a normal new tab (section 7.14.7); same checks as `navigated` |
| frame → shell | `open_node` | application document | `doc_id`; `route` (`queries`, `clients` or `device`); `params` | section 8.9 |
| shell → frame | `expiring` | the shell | `doc_id`; `seconds` int | the node session ends soon |
| shell → frame | `signed_out` | the shell | `doc_id`; `sid` string | the frame calls `POST end {sid}` |

`route_from` is `load` for the first application document after the embed entry when the route came with the page load or a hash change the shell did not make, `menu` when the user chose it in the menu, and `frame` for every later document of the same frame. Contract item 5 (a view only, for `load`) applies to `load`.

**Contract numbers.** `hello.contract` is the highest major the document speaks; `init.contract` is the major the shell will use, the highest both speak. A document whose contract the shell does not speak gets no `init`, and the pane says "<label> needs a newer WrenDNS".

**On `rate_limited`** the document keeps its state (an open form stays as it is), waits `retry_after` seconds, makes a new pre-session and asks once more. It never reloads itself for it.

**The current menu entry.** After `navigated`, the shell marks the companion's page whose `path` is the longest one that equals the navigated path or is a prefix of it at a `/` boundary. A page whose `path` is `/` matches only `/`. If none matches, the companion is marked and no page.

#### 7.14.9 Sequences

**S1. First load in the pane.**

1. The shell sees `open: "frame"`, builds the frame URL (section 7.14.7) and draws the frame. It starts a 10 s timer.
2. The embed entry fetches `frame-origins` and calls `pre-session {purpose: "signin", mode: "frame"}`.
3. It posts `hello {doc: "embed", doc_id, nonce}` to each frame origin, repeated until `init`. The first valid `hello` stops the timer.
4. The shell posts `init`. It calls the ticket route `{nonce, purpose: "signin"}`.
5. On success it posts `handoff {doc_id, ticket, request_id: null}`. On a refusal it posts `ticket_refused` and replaces the frame with its own notice (section 7.14.10).
6. The embed entry calls `handoff {ticket}`. On success it moves to the checked route with `location.replace`. On 409 `local_session` it goes to S11. On another error it posts `handoff_failed {code}` and shows the same words inside the frame.
7. The application document posts `hello {doc: "app", doc_id}`. The shell posts `init` with `route_from: "load"` or `"menu"`. The document posts `navigated`.

**S2. Navigation inside the frame.** A route change in the same document sends `navigated`. The shell mirrors it into its hash with `replaceState`, sets its title and marks the menu entry. A full navigation or a reload inside the frame starts a new document with a new `doc_id`, which posts `hello {doc: "app"}`; the shell posts `init` with `route_from: "frame"`. No ticket is made, because the session cookie is still valid. The iframe's `load` event starts a 10 s timer, which any `hello` with a `doc_id` first seen up to 10 s before that `load` or after it cancels. If the timer runs out, the strip says "This page of <label> does not talk to WrenDNS" and keeps the frame.

**S3. A deep link.** A person opens `https://pi-01.home.example.net/#/c/xdr/alerts/4711?sev=high`. The shell checks the path and query (section 8.3) and does S1 with `route=/alerts/4711?sev=high`. The application document gets `route_from: "load"` and shows the view only.

**S4. Re-auth.** The companion's API answers `401` to the frame (its session ended).

1. The document calls `pre-session {purpose: "signin", mode: "frame"}`.
2. It posts `reauth {doc_id, nonce, request_id}`.
3. The shell calls the ticket route. If it is within a minute of the last `reauth` of this frame element, it posts `ticket_refused {code: "rate_limited", retry_after}` instead.
4. The shell posts `handoff {doc_id, ticket, request_id}`. The document calls `handoff` and retries its request. The frame is not reloaded.
5. If the node session has ended too (`unauthenticated`), the shell posts `ticket_refused {code: "signed_out"}` and shows the node's sign-in. After the sign-in it draws the frame again at the last route (S1).

**S5. Step-up.**

1. The document, with its live session, calls `pre-session {purpose: "step_up", mode: "frame", reason, action?, require_second_factor?}`. The server keeps the pending step-up record.
2. It posts `step_up {doc_id, reason, nonce, request_id, action?, require_second_factor?}`.
3. The shell shows its dialog with the reason quoted. When the user confirms, the shell calls the ticket route with `purpose: "step_up"` and `reauth`.
4. A wrong password stays in the dialog, which can be tried again. Closing the dialog posts `step_up_cancelled`. `no_second_factor`, `step_up_too_soon` and the other refusals post `ticket_refused`.
5. On success the shell posts `handoff {doc_id, ticket, request_id}`. The document calls `handoff`, which records the step-up on the session, and then does the action, which the server allows or refuses by its own rule.

**S6. Sign-out on the node.** The shell that signs out posts `signed_out {sid}` to its frame. The frame calls `POST end {sid}` and shows a signed-out notice. Other tabs and the new-tab fallback learn of it from `ended-sessions` within 5 minutes, or when their own requests get `401` and their `reauth` gets `signed_out`.

**S7. Sign-out on the companion.** The companion's own Sign out ends its session only. In the pane it is not shown (embed mode drops the user menu). In a tab it says "You are still signed in to WrenDNS".

**S8. The companion is unreachable.** No `hello` within 10 s of drawing the frame: the pane shows "<label> did not answer" with Reload and the reason from health. If the node changed `frame_origins` within the last hour and the companion has not called `self` since (the node sees its token's last use), the pane says instead: "<label> has not yet learned this address of WrenDNS. It checks every hour." The shell never retries by itself.

**S9. The handoff fails.** The frame posts `handoff_failed {code}`, and the pane shows the words of section 7.14.10 in the strip with Reload. The shell does not retry by itself, because each retry would be one more ticket. The only automatic retries are the companion's own key refresh inside check 2 and the one retry after `rate_limited`.

**S10. The new-tab fallback.** Section 7.14.11.

**S11. A local session in the browser.** The embed entry's `handoff` gets 409 `local_session` with `LocalChoice`. It shows the choice of rule 4 with both names. On Continue it calls `handoff {confirm: "replace_local", pending}`, and on success moves to the route as in S1. On Cancel it calls `handoff {confirm: "keep_local", pending}` and shows "Open <label> in a new tab", which posts `open_tab`. The pending replacement lasts 5 minutes; after that, or after a newer ticket, Continue gets `nothing_pending`, and the entry reloads itself.

**S12. The session changes under an open pane.** Another tab hands over another WrenDNS user, or a local sign-in happens in a tab. The pane's next API call gets 409 `session_changed` or `local_session` (rule 6). On `session_changed` the document stops with its notice. On `local_session` it replaces itself by the embed entry with its current route, which runs S1 and, if the person chooses, S11.

#### 7.14.10 Failure codes and what the pane shows

**From the companion's server** (`handoff` answers, the frame's `handoff_failed`, and the callback page in the tab):

| Code | Status | The words |
|---|---|---|
| `ticket_invalid` | 400 | "<label> could not read the sign-in from WrenDNS." |
| `ticket_key` | 401 | "<label> does not know this WrenDNS node's key yet. It checks every hour; an admin can give it a new pairing bundle." |
| `ticket_time` | 401 | "The clocks of WrenDNS and <label> differ by more than 10 seconds." |
| `ticket_expired` | 401 | "The sign-in arrived too late. Reload." |
| `ticket_nonce` | 401 | "This sign-in was not started in this browser, or was already used. Reload." |
| `presession_expired` | 401 | "The sign-in took longer than <N> minutes. Start again." |
| `ticket_replayed` | 401 | "This sign-in was already used. Reload." |
| `ticket_tenant` | 403 | "<label> belongs to another WrenDNS Cloud account, or its admin must accept the change." |
| `ticket_subject` | 403 | "The step-up was for another sign-in or another action. Try the action again." |
| `not_licensed` | 403 | "<label> says it has no licence." |
| `not_registered` | 403 | "<label> is not registered with WrenDNS, or is turned off." |
| `session_ended` | 401 | "Your WrenDNS sign-in ended or changed. Reload." |
| `poll_failing` | 503 | "<label> cannot reach WrenDNS to check sign-outs, so it cannot sign you in through WrenDNS now." |
| `local_session` | 409 | (not shown: the choice of rule 4 is shown) |
| `nothing_pending` | 409 | (not shown: the page reloads, or goes back to `launch`) |
| `origin_refused` | 403 | "<label> refused a request from another page." |
| `bad_request` | 400 | "<label> could not read the request." |
| `internal` | 500 | "<label> could not sign you in." |

**From the node, `ticket_refused` codes, a closed list:**

| Code | Covers | The words |
|---|---|---|
| `signed_out` | `unauthenticated` | the node's sign-in is shown |
| `rate_limited` | `rate_limited`, and the shell's own one-a-minute `reauth` limit | (the document waits and retries once) |
| `step_up_too_soon` | `step_up_too_soon` | "Wait half a minute, then try again." |
| `no_second_factor` | `no_second_factor` | "<label> needs a second factor. Turn one on in WrenDNS under your account." |
| `below_min_role` | `below_min_role` | "Your WrenDNS role does not reach <label>." |
| `not_licensed` | `companion_not_licensed`, `companion_needs_cloud_link` | section 8.18 |
| `not_found` | `companion_not_found` | the menu entry goes away at the next refresh |
| `secrets_locked` | `secrets_locked` | "WrenDNS cannot sign in to companions until its secret store is unlocked." |
| `node_unreachable` | no answer from the node within 10 s | "WrenDNS did not answer. Reload." |
| `internal` | every other refusal (`bad_request`, `bad_nonce`, `companion_needs_https`, `session_not_interactive`, `cross_site_refused`, the CSRF code) | "WrenDNS could not sign you in to <label>." |

The shell sends `ticket_refused` within 10 s of the request. On the first load the shell replaces the frame with its notice. Later, the frame stays and the strip shows the words.

#### 7.14.11 The new-tab fallback

**When it is used.** The node sets `open` per entry for the shell origin of the request:

| Shell origin | Companion | `open` | Ticket |
|---|---|---|---|
| HTTPS, same-site with the companion's name | a trusted HTTPS name | `frame` | by message (S1) |
| HTTPS, by IP address, a `.local` name or another domain (in `launch_origins`) | a trusted HTTPS name | `tab_signin` | by form post (below) |
| plain HTTP | any | `tab` | none; the companion's own sign-in |
| any | no trusted name (plain HTTP, or a certificate browsers do not trust) | `tab` | none; the companion's own sign-in |
| a relayed name | any | `home_only` | none; "Available at home" |

The node never makes a ticket for a plain-HTTP shell, because tickets need HTTPS (section 7.7). A plain-HTTP shell or companion therefore never gets the handoff.

**The steps for `tab_signin`.** The example shell is `https://192.0.2.11:8053`.

1. **The shell** opens, with `noopener` and `noreferrer`, `https://xdr.home.example.net/.well-known/wrendns-companion/v1/launch?return=https%3A%2F%2F192.0.2.11%3A8053&route=%2Falerts%2F4711`.
2. **The companion's launch page** (a static file) checks `route` as in section 7.14.7. It calls `pre-session {purpose: "signin", mode: "tab", return, route}`. The server checks `return` against `launch_origins`, so the page cannot be used to send a browser to any other site. With the answer's `companion_id` it moves, with `location.replace`, to `https://192.0.2.11:8053/#/c-launch/xdr?nonce=<nonce>`. The launch page shows no choice: a local session is handled on the callback page (rule 4).
3. **The shell** reads the nonce, removes it from the address bar at once with `replaceState`, and keeps it in memory. If there is no node session, it shows the node's sign-in; the tab's pre-session lasts 600 s for this. If that sign-in leaves the page (OIDC), the nonce is lost, and the shell offers "Open <label> again", which goes back to step 1. Signed in, it shows a node page: "Open <label> (https://xdr.home.example.net) as <name>" with one button.
4. **On the click** the shell calls the ticket route `{nonce, purpose: "signin"}`. Then it submits a form, `POST https://xdr.home.example.net/.well-known/wrendns-companion/v1/callback`, form-encoded, with one field `ticket`, in the same tab. Before it submits, the launch view sets the document's referrer policy to `strict-origin`, so the browser sends `Origin: https://192.0.2.11:8053` (BT-A10). While any companion is enabled, the shell's CSP `form-action` lists the enabled companion origins beside `'self'`. With none, the CSP is byte-equal to today's.
5. **The companion's `callback`** refuses an `Origin` that is absent, `null` or not on `launch_origins` (403 `origin_refused`), and a `ticket` that does not match `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$` or is over 4 KiB (400 `bad_request`), each with a small page. Otherwise it answers a **generated** HTML page with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'` and `script-src 'self'`. The page holds the checked ticket, HTML-escaped, in a data attribute, and loads the helper as a file. It never logs the body.
6. **The page** calls `handoff {ticket}` on its own origin. The pre-session cookie is sent, because this is a same-origin request from the companion's own document (BT-A9). On success the answer gives `route` and `return`; the session keeps `return`, and the page moves to `route` with `location.replace`. On 409 `local_session` the page shows the choice of rule 4, as in S11. On an error the page replaces itself with `launch?error=<code>&return=…&route=…` (from the error answer), which shows the words of section 7.14.10 and a "Start again" button. So no reload ever posts the dead ticket again.

**Which `return` a tab uses.** A tab session made by the launch flow keeps its own `return`. A tab with a session made in the pane (the strip's "Open in new tab", or `open_tab`) has none; it uses the first `launch` origin of the session's stored `node` in `Self.shells`. If that is empty, the tab offers only "Go back to WrenDNS" as text and the companion's own sign-in.

**Step-up in the tab.** The companion's page, with its live session, calls `pre-session {purpose: "step_up", mode: "tab", return, route, action?, reason, require_second_factor?}` (section 7.14.6), then moves to `<return>/#/c-launch/<companion_id>?nonce=…&step_up=1`, adding `&second_factor=1` when it asked for one. The shell shows its step-up dialog with the fixed words of section 7.14.6 instead of the button, and steps 4 to 6 follow. The page then shows `route` as a view, and the person does the action again. **Re-auth in the tab:** when the session ends, the page shows "Your sign-in through WrenDNS ended" with "Sign in again through WrenDNS" (step 1, with the tab's `return`) and the companion's own sign-in. **Sign-out:** no `signed_out` reaches a tab; the session ends at `session_exp`, by the `ended-sessions` poll, by the poll rule, or by the companion's own Sign out. **Embed mode:** none; the tab shows the companion's full chrome, with the mark of rule 7.

**Why a form post and not the URL fragment.** The earlier text put the ticket in the fragment of a callback URL. A fragment never reaches a server, but it does reach the tab's history and the browser's own history store until the page removes it, and a synced history copies it further. A POST body is written to no URL, no history and no access log. So the ticket in the fallback travels by POST, like the frame's message, and only the nonce travels in a URL. The nonce is useless without this browser's pre-session cookie and the node's signature, it is single use and it lasts at most 600 s. The node keeps it out of its own logs because it is in the fragment of the shell route. **(proposed P5)**

#### 7.14.12 The manifest, the name and the certificate

**The manifest** (`GET manifest`, at most 16 KiB):

| Field | Type | Required | Rule |
|---|---|---|---|
| `schema` | string | yes | `wrendns.companion.manifest/1` |
| `contract` | int | yes | the highest contract major it speaks; `1` |
| `id` | string | yes | the companion `id` pattern; the proposed registry `id`, which the admin may change |
| `name` | string | yes | 1 to 64 characters; the proposed `label` if it fits the label rule |
| `version` | string | yes | 1 to 32 printable ASCII characters |
| `publisher` | string | yes | 1 to 64 characters, shown as text |
| `pages` | array | yes | 1 to 16 of `{"id": ^[a-z][a-z0-9-]{0,31}$, "label": the label rule of section 8.2, "path": a path of at most 256 bytes with the deep-link rules of section 8.3 and no query}` |
| `section_hint` | string | no | one of the five sections |
| `icon_hint` | string | no | a name from the icon list the contract publishes |
| `roles` | object | no | `{"viewer", "operator", "admin"}` mapped to the companion's role names, shown in the preview; the node uses them for nothing else |
| `product` | string | no | for a licensed companion; not used in version 1 (section 7.14.13) |
| `request_headers`, `blocked_paths` | arrays | no | stage 2 only; a version 1 companion omits them |

Unknown fields are ignored. A field that breaks its rule is dropped and listed in discovery's `manifest_errors`.

**The order of steps for a managed name.**

1. The admin types the `upstream` name and the `address`. Discovery shows the name and whether it is free.
2. The admin gives the companion that name and its certificate (its own ACME client, section 7.4). DNS-01 does not need the local record.
3. Discovery connects to the typed `address` with the name as TLS server name and `Host`, because the name does not resolve yet. It checks the certificate by that name.
4. Apply writes the entry and the record together.

**The node never tells a companion its name in version 1,** except as `upstream` in `self`. A companion SHOULD warn when `upstream` differs from the name it serves. The change preview for a new label says what the admin must redo on the companion first: its name settings, its certificate and any of its own clients that use the old name.

**Adopting an existing record** **(proposed P3).** When the name is held by an ordinary configured record (not a zone record, a hosts-file name, a device name, another companion or a node), with only A or AAAA data equal to the companion's `address`, discovery marks it `adoptable`. The preview then offers "Use the existing record". The same guarded write turns it into the managed record, so the name never stops answering. Every other clash is refused as before.

**Removal and the name** **(proposed P3).** Removing the companion still removes the managed record by default, as the owner decided (Q3). The removal preview says, before the admin confirms: "xdr.home.example.net will stop answering. <label>'s own clients may use this name." It offers "Keep the name as an ordinary record" (off by default), which is `DELETE …?keep_record=true`. Disabling keeps the record, as before.

**`frame-ancestors` over time.** The companion sends `frame-ancestors` with `frame_origins` and drops `X-Frame-Options` while `self` says `enabled: true`. It refreshes `self` hourly and on `revoke`. The cases:

- **First start:** it uses the bundle's `frame_origins` and `launch_origins`.
- **Disabled** (`enabled: false`): `frame-ancestors 'none'`; it ends every ticket-made session, drops every pending replacement and pending step-up record, and refuses `handoff` with 403 `not_registered`.
- **Removed:** the node answers 401 `companion_removed` (it keeps a tombstone of removed companion tokens for 30 days). This differs from `token_rotated` and `token_invalid`. When a majority of the members it reaches says so, the companion sends `frame-ancestors 'none'`, ends every ticket-made session, drops every pending record, refuses `handoff` with 403 `not_registered`, stops polling and keeps its data.
- **No member answers:** it keeps the last good `self`, keys and member list with no time limit, and keeps refreshing. A node that cannot be reached cannot frame it either. Its ticket-made sessions follow the poll rule of section 7.14.6 (ended after 15 minutes without a poll).
- **The list changed:** the node sends `revoke` at once, and the companion picks up the change within a minute. If the hint is lost, the change arrives within an hour, and the pane says so (S8).

**The certificate warning.** The card warns when less than one third of the certificate's lifetime is left (`not_after` minus `not_before`). An admin may set `cert_warn_days` (1 to 60) per companion on the card instead. This is an ordinary write, not a weakening. A 90-day certificate renewed at 30 days left never warns; a 6-day certificate warns only when its renewal is late.

**Health `reason`.** It matches `^[a-z0-9_]{1,64}$`. The node shows a known code in words and an unknown one as text.

**API clients.** Section 7.13 is about a companion's API clients, not an XDR's endpoint agents. A companion's endpoint-agent listeners are never registered, probed, named in `upstream` or touched by any step of this part. The one indirect effect is the managed name, which such agents may use (P3).

#### 7.14.13 Left out of the version 1 contract

- **A licensed companion's own entitlement check.** The statement's format, the key manifest's format and the root keys for companions are needs for the cloud team (section 8.18, needs 2 and 9), and the node's own check waits for T36.18. So in version 1 a companion registers **without `product`** to be free. The node's side is built with T31.21's entitlement part (the companion's own check of its entitlement still waits for the formats, needs 2 and 9): it refuses to enable an entry with `product` on an unlinked cluster (`companion_needs_cloud_link`) or without a current entitlement (`companion_not_licensed`), and the Companions card shows a licence line for each such entry. Contract item 15 starts when the formats are published; within contract 1 the fields are only added. When it starts, a ticket without `tenant` is refused by a licensed companion with `ticket_tenant`. Whether one build of a companion is free in one place and licensed in another is the publisher's business: the node enforces per entry, and the companion's own check is the enforcement.
- The pass-through and everything in section 8 that is marked as B4's (stage 2).
- An `action` bound by the node itself: the node passes `action` through and does not know what it means.

#### 7.14.14 What the companion builds, in one list

1. `manifest`, `health` and `revoke` (section 7.14.3), before any single-page fallback and without a redirect; 404 for a contract path that is not literal.
2. `embed` and `launch` as static pages, the generated `callback` page, `frame-origins`, `session`, `pre-session`, `handoff` and `end`.
3. The ticket checks of section 7.14.4 in order, and a `jti` cache, a pre-session store (with the pending step-up records and pending replacements) shared by every instance.
4. Key and member refresh with the merging rules of section 7.14.5, `self` hourly with its majority rule, `revoke`, the token reactions and the rotated-token pull, and storing the pairing bundle as a secret.
5. Its own admin settings: importing a new pairing bundle, and accepting a tenant change (P4).
6. The session rules of section 7.14.6 (P1): the pending replacement and its confirm, the `WrenDNS-Embedded` and `WrenDNS-Sid` answers, the `__Host-` cookie read alone, the ended-sessions poll and the poll rule.
7. Embed mode per document with its `doc_id`, the messages of section 7.14.8, `401` to one `reauth`, `open_tab` for its own new tabs, and `step_up` with its pending record where it needs a fresh check.
8. `frame-ancestors` from `self` and the cases of section 7.14.12.
9. The source mark on every actor from WrenDNS, as a field apart from the name, and the user key of P4.

#### 7.14.15 Browser behaviour this part relies on

Each is a T31.19 test. If a result differs, this part changes before T31.20.

- **BT-A9:** a document reached by a cross-site POST navigation (the callback) sends its own `SameSite=Strict` cookie on a same-origin `fetch`, in every engine and in Safari.
- **BT-A10:** a page whose header policy is `no-referrer` and which sets `strict-origin` by a `<meta name="referrer">` before it submits sends a real `Origin` on a cross-site form POST, in every engine and in Safari. If an engine sends `null`, the callback cannot tell the node's form from another page's. The fallback then needs another binding (for example a user code shown on both pages) before T31.20.
- **BT-A11:** a document load inside the frame carries `Sec-Fetch-Dest: iframe`, and `postMessage` with a `targetOrigin` that does not match the parent delivers nothing, in every engine and in Safari.
- **BT-A12:** a node answer that expires a session cookie name for each parent domain and path prefix clears a cookie of that name planted by a sibling name with `Domain` set to the home domain, so the next request carries none, in every engine and in Safari.
- **BT-A13:** a tab opened by a link or `window.open` from the sandboxed frame keeps the sandbox (no `confirm`), and a tab opened by the shell after `open_tab` does not, in every engine and in Safari.

## 8. The pass-through (B4): STAGE 2, for remote use; not in version 1

**Stage 2, not version 1.** The owner decided on 2026-11-29 (Q2) that remote use is not in version 1 and that this section is built as a second stage, through the cloud relay, after tests on real Safari. Everything below stays as the design for that stage. This section is stage 2: built when the owner wants companions reachable away from home through the relay, and then used for relayed shells, while A serves the home. Its subsections 8.2 (record fields and the guarded step), 8.5 (claims and keys), 8.8 (health), 8.11 (theme), 8.13 (roles), 8.15 (the common contract) and 8.18 (licences) are shared with A and are built in stage 1. This version applies the measurements (section 4.2) and the XDR team's findings (section 14) to every B4 rule.

### 8.1 Overview

- A **companion registry** in shared configuration: `[[companion]]`, at most 16 entries, replicated to every node.
- **One guarded row**, `companions`, cluster-wide, for adding an entry and for every change that widens what a companion gets (this needs an amendment of ADR-956 point 5; Q7).
- **HTTPS first**: passes are made only for a shell origin served over HTTPS, or on loopback (section 8.10).
- **The pass**: a random value the node makes each time the pane loads a companion, bound to the session, the companion and the client addresses the session uses, at most 1 hour. It is part of every passed-through URL and is checked on every request.
- **A bounded proxy** under `/c/<id>/`, dispatched before the router and sealed in the listener's outermost function, on its own thread, with header allow-lists, fixed limits and no HTML rewriting.
- **A signed assertion** of the user on every forwarded request (`WrenDNS-Assertion`, a compact JWS signed with the node's own key).
- **A sandboxed frame** in one generic pane, under the WrenDNS header and beside the menu, with COOP on the shell.
- **A small message protocol** for the address bar, the theme and links back into the node. No secret crosses it.
- **Node API protections** that become mandatory: a Fetch Metadata gate and an `Origin: null` refusal on `/api/v1` and `/mcp`, COOP on UI documents, one session cookie per request, a `Host` check, and the shell's `script-src` and `style-src` limited to `/assets/` while a companion is enabled.
- **An optional entitlement** from WrenDNS Cloud for licensed companions, checked at registration and every day, with an offline grace period (section 8.18).
- **A companion token** for the companion's own calls to the node, and an **API-client path** through the proxy for automation with scoped node tokens. (The fourth version called it the "agent path"; for an XDR, "agent" means its endpoint sensors, which never go through this proxy, XDR item 42; section 8.19.)
- **Health probes** off the DNS path, and menu states for a companion that is down or slow.
- **A public contract**, `docs/companions/contract-v1.md`, with a reference helper that is never in the node's bundle.

The shell's `frame-src` stays `'self'`, which is exactly what B4 needs. With no companion enabled the shell's CSP is byte-equal to today's string; while one is enabled, `script-src` and `style-src` name the node's `/assets/` path (section 8.10).

### 8.2 Registration

#### Record fields (`[[companion]]`)

| Field | Rule | Default |
|---|---|---|
| `id` | `^[a-z][a-z0-9-]{1,31}$`, unique. Used in the path, the assertion's audience and the tokens. | required |
| `upstream` | `http://` or `https://` host and port the node connects to; no path, user info, query or fragment. Refused: link-local (169.254.0.0/16, fe80::/10), the cloud metadata addresses, multicast and unspecified addresses, and **any address and port a node listener of this node uses**, loopback included (so the proxy can never call the node itself). Loopback on another port is allowed, for a companion on the same machine, but only after discovery has fetched a valid manifest from it, and the preview warns: "This address is on the node's own machine. Anyone who can open this companion can send it any request." Without the manifest rule, an upstream such as `http://127.0.0.1:2375` (a container engine's API) would give every viewer a free choice of method, path and body against it. The address class is checked again on the resolved address at every connect (section 8.7). | required |
| `tls_pin` | For an `https` upstream: `webpki` (checked by the registered name against the system's roots, so a re-issued certificate keeps working; the default when the companion has a trusted certificate); `ca_spki:<sha256>`, the key of the issuing CA, for a companion with its own CA (the XDR re-keys its leaf when its names change, XDR item 39); or `leaf_spki:<sha256>`, from discovery, for a fixed key. Two pins may be listed for a rotation. Any change of a pin, from one value to another, is a weakening. | `webpki` if the chain verifies, else from discovery |
| `label` | 1 to 32 characters from ASCII letters, digits, space and `-_.&()`, shown as text. Refused if equal, ignoring case and spaces, to a node page's label or another companion's. ASCII only in v1, so look-alike letters cannot pass. | the manifest's `name`, if it fits |
| `icon` | A name from the node's icon set (`Icon.svelte`). Never an image the companion supplies. | `inventory` |
| `section` | `Monitor`, `Devices`, `Filtering & DNS`, `System` or `Companions`. | the manifest's hint if valid, else `Companions` |
| `pages` | At most 16 menu entries `{id, label, path}` (was 8: the XDR has 13 top-level areas, XDR item 4); `path` starts with `/`, at most 256 bytes, same rules as a deep link (section 8.3). | the manifest's `pages` |
| `min_role` | `viewer`, `operator` or `admin`: below it the entry is hidden and no pass is made. | `viewer` |
| `claims` | Which optional claims the assertion carries: `name`, `email`, `address` (the browser's address as the node sees it, `cip`). `via` is always sent, and `tenant` always when the cluster is linked. | `["name", "address"]` under B4, because the companion sees only the node's address otherwise (XDR item 35); `["name"]` under A, where the browser talks to the companion directly (Q10) |
| `scopes` | Node scopes for the companion token, from a closed list: `companion:self` always; for the `cmdb` entry, `cmdb:observe`, `cmdb:writeback`, `ops:cmdb_export` (ADR-1118 point 4, owner decision 11, T31.11's migration) and `cmdb:alert` (DSC-926, the alert route of `docs/design/cmdb-companion.md` §7.2.1; added 2026-11-30, and held only by the companion token; an entry made before does not gain it by an upgrade). `dns:queries:read` for any entry, so a companion such as the XDR reads the query log with its one token and the preview says so (XDR item 44); `companion:certificate` if section 7.4's step is built. Other scopes only by a later record. | `companion:self` |
| `request_headers` | Extra request header names the node passes to the companion, at most 8, each `^x-[a-z0-9-]{1,40}$`, never `x-csrf-token`, `x-confirm-token`, `x-forwarded-*`, `x-real-ip`, `x-http-method-override`, `x-http-method`, `x-method-override`, `x-original-url` or `x-rewrite-url`. | the manifest's list |
| `product` | For a licensed companion only: the product ID its entitlement names (section 8.18), `^[a-z][a-z0-9.-]{1,63}$`. Empty for free and third-party companions. | the manifest's `product`, if any |
| `allow_relay` | Whether passes are made, and the API-client path answers, on a relayed stream. | `false` (Q10) |
| `blocked_paths` | Up to 8 path prefixes the node never forwards (answered 404 by the node), for the companion's own sign-in and first-run endpoints, such as `/api/setup` and `/api/auth/` (XDR item 36). Removing one is a weakening. | the manifest's list |
| `header_timeout_s` | How long the node waits for the answer's headers: 5 to 120 s (XDR items 30 and 33). Raising it is not a weakening; it is shown on the card. | 30 |
| `enabled` | Off keeps the entry but removes it from the menu and refuses passes and API-client requests. | `true` |

Generated, never typed: the companion token (shown once), `created_by` and `created_at`. The cluster also keeps one `registry_id` (16 random bytes, made with the first entry), which names the issuer of every assertion (section 8.5).

**Upstream transport.** Rule decided by the owner (Q10): HTTPS with a pin where the companion offers it; plain HTTP accepted as a weakening, with the preview saying "Traffic between the nodes and this companion is not encrypted. Anyone on that network path can read it and act as the people using it." Since the owner's decision that companions use the node's naming and certificate method, a companion normally has a trusted certificate for its own name, and `webpki` by that name is the default; plain HTTP stays for a companion that has none yet, and a companion on the same machine reached over loopback has no network path at all.

**The companion's own console.** The owner's model keeps it outside the integration, at the companion's own address. If that address is a node's host (same IP or name, any port), every browser that visits it sends the node's session cookie to it, because cookies ignore ports. The node cannot stop a direct visit. So the preview warns when the upstream host equals a node host, and the contract says the companion's own console listens on another address or name, or on loopback only (section 8.15).

#### Where it is stored and how it replicates

`[[companion]]` is shared configuration, written through the primary like other shared settings (`spec/12` §4), so every member has the same registry and menu. Node-local overrides (CLU-006) cannot add or change entries. In a mixed cluster the first write waits until every member announces the `companions` feature in its Hello (CLU-010); an older member never receives the section.

#### The guarded step

The row is `Row { id: "companions", label: "Companion pages", paths: &["companion"], mode: Mode::Immediate, proof: None, weakens: companion_widened, test_only: false }`.

**It is cluster-wide, which ADR-956 point 5 does not allow today.** Point 5 makes every guarded setting node-local, with `cluster-git` as the one cluster-wide setting, held by the primary. A registry that differed per node would give different menus and different trust on each node, so this row is previewed and confirmed on the node the admin uses and written through the primary (409 `primary_unreachable` if the primary is out of reach, as for any shared write). The owner approved this amendment of point 5 on 2026-11-29 (Q7), with `cluster-git` as the precedent; it takes effect when ADR-1121 is accepted.

`companion_widened(old, new)` is true when an entry is added; when `upstream` changes; when `tls_pin` is removed or changed to any other value, or the scheme goes to `http`; when `blocked_paths` loses an item; when `allow_relay` turns on; when `claims`, `scopes` or `request_headers` gain an item; when `min_role` is lowered; or when `enabled` turns on. Weakening means a red mark and a sign-in within the last 10 minutes. Removing an entry, disabling it, renaming its label, moving it to another section and editing `pages` never weaken anything and are ordinary admin writes.

The preview states, in plain words, what the companion will get:

> CMDB at http://192.0.2.20:9080 will be shown inside WrenDNS on every node, passed through by each node. Everyone who opens it is identified to it on every request: user ID, user name, role, permissions, network address and this cluster's tenant. It can show anything in its pane. Traffic between the nodes and the companion is not encrypted. Its token can read device observations and the CMDB export, and write a display name hint. It is not offered through WrenDNS Cloud. Each person's page address holds a pass that the companion sees; anyone the companion gives it to can act as that person at the companion, for up to an hour, from a network address that person's browser uses (behind a proxy that this node does not trust, from anywhere behind that proxy). It opens only on this node's HTTPS address.

Registration and its changes are refused to agent tokens and MCP (as every guarded path is), and over the relay unless the node's relay opt-in for guarded settings is on (`docs/design/hosted.md`). Audit actions: `companion.registered`, `companion.changed`, `companion.removed`. Passes and proxied requests are counted per companion as metrics, not audited one by one.

#### Discovery

The admin types the upstream. `POST /api/v1/companions/discover {"upstream"}` (admin session, CSRF) makes the node fetch `GET <upstream>/.well-known/wrendns-companion/v1/manifest` once, on the companion thread (section 8.7): GET only, no redirects, no cookies, 2 s, at most 16 KiB, the address class checked on the resolved address at connect. For HTTPS it returns whether the chain verifies by name (then `webpki` is proposed), and the leaf's and the issuing CA's SPKI SHA-256 for the admin to compare and pin. A `3xx` answer is not followed: discovery shows its status and `Location`, so the admin can register the HTTPS address a redirect points to (XDR item 21). The answer also gives the resolved addresses. The manifest is untrusted input: labels are checked as above, an icon hint is mapped to a node icon name or dropped, a section hint outside the list is dropped. A companion without a manifest can still be registered by hand.

#### The pairing bundle

After apply, the card shows the bundle once, and offers it as a file. **Version 1's bundle is the one of section 7.14.5** (with `upstream`, `members` and `frame_origins`, and no `prefix_shape`). Stage 2 adds `prefix_shape`. The fourth version's form, kept for reference, was:

```json
{
  "schema": "wrendns.companion.pairing/1",
  "companion_id": "cmdb",
  "issuer": "wrendns:reg:3q2o7Yy4c2Zq0m9T1mB1Vw",
  "token": "wdt_…",
  "node_api": ["https://pi-01.example.net:8443", "https://pi-02.example.net:8443"],
  "node_tls": [{"node": "pi-01", "spki_sha256": "…"}, {"node": "pi-02", "spki_sha256": "…"}],
  "jwks": {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "…", "kid": "…", "node": "pi-01"}]},
  "prefix_shape": "/c/cmdb/p/{pass}/"
}
```

The companion calls the node's API at any `node_api` address with `Authorization: Bearer <token>`, over HTTPS checked against `node_tls` (a self-signed node) or WebPKI, or over plain HTTP if the node serves only that (the same weakening as above). The token's principal is `companion:<id>`, a built-in principal with the role Operator, so the token's permissions are its scopes, never more than Operator (ADR-1118 asked for an owner of at least Operator). It is audited as that principal.

#### The UI and API

- **Settings → Companions** card: the list with state, upstream, the reachability from each node and the last health; Add (upstream, discover, preview, apply through the existing guarded confirm); Edit for each field, with the weakening mark; Disable; Remove; the pairing bundle, Rotate token and Rotate key; per shell origin, whether companions open on it (the HTTPS rule) and the `Host` names it answers; for a licensed entry, its licence state and Check licence (licensed companions need the cloud link, owner decision 2026-11-28, so there is no licence file upload); the managed name and its address; the certificate's issuer and days left; the clock skew the health answer shows. Help topics `companions` and `companion-licences`. Playwright tests for each control.
- **Settings → Tokens**: a new scope choice "a companion" (`companion:<id>`) for API-client tokens (section 8.12), with its Playwright test.
- API: `GET /api/v1/companions` (viewer and up: the menu's view, without tokens); `POST /api/v1/companions/discover` (admin); the guarded preview and apply at `/api/v1/guarded/companions`; `PATCH /api/v1/companions/{id}` for fields that never weaken; `DELETE /api/v1/companions/{id}` (admin, audited; revokes the token and every pass); `POST /api/v1/companions/{id}/token` (admin, rotate); `POST` and `DELETE /api/v1/companions/{id}/pass` (section 8.3) and, under A, `POST /api/v1/companions/{id}/ticket` (section 7.6); `GET /api/v1/companions/self/ended-sessions` (the companion token, section 7.6); `POST /api/v1/companions/{id}/entitlement/check` (admin: check now) and `GET /api/v1/companions/self/entitlement` (the companion token), section 8.18; `POST /api/v1/companions/self/token/rotated` (the old companion token, once, after a member's removal), section 8.5. The read is also an MCP tool, `list_companions`; nothing that writes is.

### 8.3 The URL space, the pass and deep links

- **The shell route** (what a person shares): `#/c/<id>/<path>?<query>`, for example `https://pi-01.example.net:8443/#/c/xdr/alerts/4711/process/88?sev=high`. It never holds the pass.
- **The browser path** (what the frame loads): `/c/<id>/p/<pass>/<path>?<query>`. The node strips `/c/<id>/p/<pass>` and forwards `/<path>?<query>` to the upstream. The companion sees paths at its own root.
- **The API-client path:** `/c/<id>/a/<path>?<query>`, for automation with node tokens only (section 8.12).
- **Nothing else under `/c/` exists.** Any other form, and `/c` itself, is answered 404 by the node, sealed like every answer under `/c/`. The node reads the path as it arrived, before any decoding. Inside a prefix it refuses (400 `bad_path`) `%2f`, `%5c`, `%2e` in any case, `\`, `;`, an empty segment (`//`), control characters, and `.` or `..` segments, **in the path only**. The query passes byte for byte, within the 8 KiB URL limit, so a query value holding a URL, a Windows path or `//` is never refused (XDR items 5 and 19). A frame request for an absolute `/api/…` path is not under `/c/` at all: it reaches the node's own API, which refuses it (403 `cross_site_refused` or `origin_null`, JSON `{"error", "code"}`), so the mistake fails loudly (XDR item 1). The browser has already resolved literal dot segments before sending, so this rule is a second check; the first is in the shell and in the `Location` check (below and section 8.6). The companion's own path space has no reserved names.
- **The pass.** `POST /api/v1/companions/{id}/pass {"theme": "light" | "dark"}`: same origin, session cookie, `X-CSRF-Token` and `Sec-Fetch-Site: same-origin` (the last is also the check that the browser saw a trustworthy origin: browsers send Fetch Metadata only there, so a request without it is refused even when it looks like loopback or HTTPS to the node); a `Host` on the node's shell-origin list (section 8.6); **HTTPS or loopback only** (otherwise 403 `companion_needs_https`, section 8.10); interactive sessions only (API tokens, HTTP Basic and wall displays get 403); a user below `min_role` 403; a relayed stream with `allow_relay` off 403 `companion_not_relayed`; a disabled entry 404; a licensed entry without a live entitlement 403 `companion_not_licensed` (section 8.18); at most 10 a minute per session and companion (429). The answer is `{"prefix": "/c/<id>/p/<pass>/", "expires"}`. The prefix is fixed for the life of a frame document; a new pass means a new document (XDR item 1).
  - **What it is.** A node tag of 6 characters (base64url of 4 random bytes the node makes at start; not secret), a dot, and 32 random bytes in base64url (43 characters). The secret part is kept in memory only, compared in constant time and never logged. The tag lets another node say that a pass is not its own (`pass_other_node`, section 8.14).
  - **What it is bound to.** The session, the companion, this node, **the cluster's tenant** when it is linked (a pass made before a link or an unlink is refused after it), the relayed flag, the theme it was asked with (light or dark), and **the client addresses of the session**. This is the owner's "user + tenant" on the browser leg: the pass is not a free-standing secret but a handle on one node session of one user in one tenant. The address is the one `auth::routes::remote()` gives, as for lockouts and the audit: the peer, or behind a proxy in `[api] trusted_proxies` the rightmost forwarded address that is not a trusted proxy; for a relayed stream, the address the broker reports. An IPv6 address counts as its /64. The pass accepts any address that requests authenticated by the same session cookie came from in the last hour (at most 4), because a dual-stack browser may open one connection over IPv4 and the next over IPv6 (Happy Eyeballs, a name with A and AAAA records such as the node's `.local` name), and some carrier NATs pick an address per connection. A request from any other address is refused with `pass_expired`, so the shell gets a new pass. A device whose address changes (a phone moving between networks) just reauthenticates. **Behind a proxy that is not in `trusted_proxies`**, every user has the proxy's address and the binding does nothing; the Companions card says so when it sees forwarding headers from an untrusted peer.
  - **How long it lives.** The shell asks for a **new pass every time it loads the frame** (opening the pane, Reload, a `reauth`). Making one ends the previous pass of that session and companion 60 seconds later, so requests in flight finish. A pass also ends after 15 minutes without a request (every forwarded request counts, polling included, XDR item 28), after **1 hour** without a renewal: while requests flow and the session lives, the node extends the same pass in place by an hour at a time, up to **8 hours**, so a page that is being worked on is not reloaded mid-edit (XDR item 28); 5 minutes before a pass's final end the shell posts `expiring` so the companion can save a draft; when the shell leaves the route (`DELETE /api/v1/companions/{id}/pass`, sent with `keepalive`; best effort), when the session ends (sign-out, expiry or revocation), when the entry is disabled or removed, and when the node restarts.
  - **Where it works.** A pass made on a relayed stream works only on relayed streams, and one made on the LAN only on the LAN. A pass works only on the node that made it. A browser that moves to another node as a whole (a moved VIP, a new DNS answer, relay routing) gets `pass_expired` and the shell gets a new pass there. A front end that spreads one browser's connections over several nodes must keep each browser on one node (section 8.14).
  - **How it may be used.** On the browser path, a request whose `Sec-Fetch-Dest` is `document` (a pass URL opened at top level: typed, a middle click, "open frame in new tab", a `target=_blank` link to an internal page) gets a sealed 303 to the shell route `/#/c/<id>/<path>?<query>`, which holds no pass, and the pass is ended (XDR item 12; the pass stays in that tab's history entry, a residual the contract names). The node refuses (403, with the node's page) and any other `Sec-Fetch-Dest` outside this list: `iframe` (the frame and frames the companion nests from its own prefix), `empty` (fetch and `EventSource`), and the subresources `script`, `style`, `font`, `image`, `audio`, `video`, `track` and `manifest`. So `frame`, `object`, `embed`, every worker kind and `report` are refused too. A request with no `Sec-Fetch-Site` is refused on the browser path, because passes exist only on HTTPS shells, where every current engine sends it. **The browser floor** follows: Chromium 83, Firefox 90 and Safari 16.4 or later (the first versions with both COOP and Fetch Metadata). An older browser gets no pass (the pass request also needs `Sec-Fetch-Site`), and the pane says the browser is too old; the contract and the user docs state the floor. A request with `Sec-Fetch-Site: same-origin` whose `Sec-Fetch-Dest` is not `iframe` is refused. These rules make a pass harder to use in a browser outside the pane. They do not stop a client outside a browser, which can send any header: there, the address binding and the lifetime are the limits.
  - **How many.** At most 1,024 per node; beyond that the longest idle goes.
- **Deep links.** The shell builds the frame URL with `new URL(prefix + path, location.origin)` and loads it only if the result's origin is the node's and its path still starts with the prefix. Before that the path must start with `/`, must not contain `//`, `\`, control characters or a scheme, must have no `.` or `..` segment in any encoding (`%2e`, `%2E`, `.%2e` and the rest), and the path is at most 1,024 bytes and the query at most 2,048. The character rules apply to the path only; the query is kept as bytes. A path that fails opens the companion's first page with a notice; a query over the limit is dropped and the path kept, with a notice. The same check applies to `navigated` (section 8.9). A fragment travels as its own field (`fragment` in `navigated` and `route`), at most 256 bytes. **Companions route by query or hash when passed through**: WebKit refuses any path change in the opaque frame (measured, M1). A companion that routes by path at home under A uses `?route=` or `#` under B4; the shell route is the same either way, so a shared link works in both places.
- **Back, reload and sharing.** The frame's own navigations join the tab's history. In Chromium and Firefox Back walks companion pages; in WebKit a Back past the frame's entries navigates the top page (measured, M1), so the shell also mirrors each `navigated` into its own hash. An entry made under an older pass gets `pass_expired`, and the shell then gets a new pass and reloads the frame at that entry's route. Reloading the tab reloads the shell, which asks for a new pass and reopens the frame at the route. A shared link carries the shell route only; the receiver gets their own pass.
- **"Open in new tab"** in the pane's strip opens the same shell route in a new tab. There is no unframed view of a companion through the node; its own console is at its own address (section 2).

#### 8.3.1 Why the pass is a short-lived value in the path, and not a signed user token

The owner asked on 2026-11-28 whether, since licensing and billing already depend on the cloud service, a user and a token could sign each request instead of a random per-session value in the path. The answer has two legs.

**From the browser to the node, the credential has to be in the URL.** Inside the frame, images, stylesheets, scripts, fonts, downloads and navigations are made by the browser from URLs in the companion's page. None of them can carry a header the node chose. The frame runs in an opaque origin, so it cannot rely on cookies either: measured, the node's `SameSite=Strict` cookie is not sent on its requests in Chromium and Firefox (it is in this WebKit build, which is why the node must never let that cookie authorise anything from the frame), and the frame cannot set one (M2, M3). So whatever authorises those requests must be in the URL itself, where the companion's server also sees it. A long-lived user token, or a token signed by the cloud, would be worse there, not better: it would show the same exposure for days instead of an hour, and a token the cloud signed would make the cloud a party to every page load. A per-load random value is the smallest thing that works. After this review it is bound to the session, the companion, the node, the relayed flag and the addresses the session's browser uses (section 8.3); it ends after 15 minutes idle, 1 hour at most, on the next frame load and when the pane closes; and top-level and same-origin uses are refused on HTTPS.

**The owner's "user + tenant token"** is met on both legs. On the browser leg, the pass is bound to the user's node session and, when the cluster is linked, to its tenant (above); a URL value cannot be avoided, because subresources cannot carry headers. On the node-to-companion leg, every forwarded request carries `WrenDNS-Assertion`, signed by the node, naming the user, their role and permissions, the **tenant** and the request it was made for (section 8.5). The companion never needs the pass to know who the user is, and a licensed companion checks that the assertion's tenant is the tenant of its entitlement (section 8.18). Under A, the handoff ticket carries the same claims (section 7.6).

**Where the cloud does help** is the licence itself: a cloud-signed entitlement that the node checks at registration and every day, never per request (section 8.18).

### 8.4 Requests: what the node strips and adds

**The request allow-list** (browser path). The node forwards only: `Accept`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Content-Type`, `Content-Length`, `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range`, `Range`, `Pragma`, `User-Agent`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `Sec-Fetch-User`, `Last-Event-ID`, and the entry's `request_headers`. Everything else is dropped, notably `Cookie`, `Authorization`, `Proxy-Authorization`, `Origin`, `Referer`, `X-CSRF-Token`, `X-Confirm-Token`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, any incoming `WrenDNS-*`, `Upgrade` and every hop-by-hop header. `Host` is the upstream's.

**The node adds:**

| Header | Value |
|---|---|
| `WrenDNS-Assertion` | the signed assertion of section 8.5, made for this request |
| `WrenDNS-Prefix` | `/c/<id>/p/<pass>/` (API-client path: `/c/<id>/a/`), on every request, documents included |
| `WrenDNS-Embed` | `frame` on the browser path (top-level documents are redirected to the shell route there, section 8.3); `client` on the API-client path |
| `WrenDNS-Theme` | `light` or `dark`, from the pass; a later change comes by message |
| `WrenDNS-Origin` | the exact shell origin of this request (scheme, host and port), from the node's shell-origin list, so the companion can write its CSP with the origin spelled out instead of `'self'` (measured: WebKit blocks `connect-src 'self'` in the frame, M4; XDR items 3 and 37) |
| `WrenDNS-Contract` | `1` |
| `WrenDNS-Request-Id` | a random ID the node also logs, for joining the two logs |

`Content-Length` is never copied: the node streams the body it accepted and sets the length itself (or uses chunked encoding to the upstream), so a mismatch cannot split one request into two.

**Requests the node refuses before forwarding:** a method outside `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` (405); an `Upgrade` (501 `upgrade_unsupported`, section 8.7); a path that breaks the rules of section 8.3 (400); and on the browser path, the Fetch Metadata refusals of section 8.3 (no `Sec-Fetch-Site`, a top-level `document`, a `Sec-Fetch-Dest` outside the list, and a `same-origin` request that is not an `iframe` load). Those refusals are extra checks on HTTPS shells; the authorisation is the pass and its binding. A node page can also never run companion bytes as a script or style, because the shell's `script-src` and `style-src` name only `/assets/` while a companion is enabled (section 8.10). `OPTIONS` preflights are answered by the node itself and never forwarded: the methods above; the allowed headers are `Content-Type`, `Accept`, `Last-Event-ID` and the entry's `request_headers` (a companion may list its own CSRF header there; under the pass-through it may also skip its CSRF check for requests with a valid assertion, because no cookie reaches it, XDR items 6 and 27); `Access-Control-Max-Age: 600`. **Preflights do not count** against any in-flight limit or queue of section 8.7 (XDR items 13 and 27).

**On the API-client path** the request allow-list is the same without the `Sec-Fetch-*` headers; the entry's `request_headers` apply there too. MCP through the node is not in version 1 (section 8.16).

### 8.5 The assertion on every forwarded request

This is the answer to the owner's question for the node-to-companion leg (section 8.3.1): every request the node forwards already carries a statement, signed by the node, that names the user. The companion learns who the user is from it, never from the pass.

`WrenDNS-Assertion` is a compact JWS (RFC 7515), header `{"alg": "EdDSA", "typ": "wrendns-companion-assertion+jwt", "kid": "<key id>"}` (RFC 8037; explicit typing per RFC 8725). The key signs nothing else.

| Claim | Value |
|---|---|
| `iss` | `wrendns:reg:<registry_id>`. It is stable: a stand-alone node that starts a cluster keeps its shared configuration and so the same ID; a node that joins a cluster takes the cluster's registry, where its old entries do not exist. |
| `aud` | `wrendns-companion:<id>` |
| `node` | the signing node's name, such as `pi-01` |
| `via` | `lan` or `relay` |
| `kind` | `user` or `client` (the API-client path) |
| `tenant` | the cloud tenant ID, as the node's cloud certificate carries it, **whenever the cluster is linked**; absent on an unlinked cluster (free companions work without it) |
| `sub` | `user:<user_id>`, the node's stable user ID (it survives a rename); `token:<token_id>` on the API-client path |
| `name`, `email` | only as `claims` allows. `name` is the node's user name: unique within the cluster at any moment, but it can change while `sub` stays (a rename), so a companion keys on `sub` and shows `name` (XDR item 24) |
| `cip` | the browser's address as the node sees it (`remote()`; for the relay, the address the broker reports), as text in the IPv4 dotted form or the RFC 5952 IPv6 form, only if `claims` holds `address`. Under the pass-through it is the **only** client address a companion gets: `X-Forwarded-For` is never sent (XDR items 26 and 35) |
| `role` | `viewer`, `operator` or `admin` (section 8.13) |
| `perms` | the ADR-1049 custom-role permissions, empty for a built-in role |
| `amr`, `auth_time` | how and when the node session was made (`["pwd"]`, `["pwd", "otp"]`, `["oidc"]`) |
| `sid` | base64url of SHA-256(`"wrendns/companion/sid/v1"` ‖ registry ID ‖ companion ID ‖ session ID), first 22 characters: one stable value per session and companion, for the companion to key its own state |
| `htm`, `htu` | the method, and **the exact request-target bytes the node writes on the upstream request line** (origin form, after the prefix is stripped, with no re-encoding and no dot-segment removal; no `?` when the query is empty). The companion compares them byte for byte with its raw request target (XDR item 20) |
| `iat`, `exp` | `exp` is at most `iat` + 30 |
| `jti` | 128 random bits, base64url |

**What the companion checks, on every request that needs to know who it is:**

1. `alg` is `EdDSA`, `typ` is `wrendns-companion-assertion+jwt`, `kid` is in its key set, and the signature verifies.
2. `iss` is the one in its pairing bundle, and `aud` is its own ID; for a licensed companion, `tenant` equals its entitlement's tenant.
3. `htm` and `htu` equal the request it received.
4. `iat` is not in the future and `exp` has not passed, with at most 10 s of leeway; `exp − iat` ≤ 30.
5. `jti` has not been seen in the last 60 seconds. **A companion with several instances shares this cache**, or sends every request for one `sid` to one instance.
6. `role` is one of the three node roles.
7. The key named by `kid` belongs to the node named in `node`, and that node is in its current member list.

A companion keys every user by (`tenant`, `iss`, `sub`) (the tenant empty on an unlinked cluster), never by `sub` alone, so a companion paired with two clusters, or with two tenants, cannot mix their users. (Proposed P4 of section 7.14.6 changes this to (`iss`, `sub`) with the tenant checked, not keyed, so that a home that links to the cloud later does not split its users; it waits for the owner's confirmation.) Session state is keyed by `sid`; lasting preferences by that user key, because `sid` changes at each sign-in (XDR item 10). A failed time check answers with the distinct code `assertion_time`, so the pane can say "the clocks of WrenDNS and <label> differ" (XDR item 29). A failed check refuses the request and logs the reason without the assertion. A companion never logs the assertion or the pass.

**When the node signs.** Immediately before it writes the request upstream, after any queue wait, and a new assertion for any resend on another connection; the same `jti` is never sent twice (XDR item 29). **Clock skew.** The health answer carries the companion's `time`; the Companions card shows a skew over 5 s as a warning, because over 10 s every request fails.

**What the binding buys:** the assertion only travels from the node to the companion. A copy taken on that leg (possible only on a plain-HTTP upstream) is good for one request, the same method and path, within 30 seconds, once.

**Keys** (Q9). Each member makes its own Ed25519 key when the first companion is registered and keeps it in its secret store (OPS-014). `kid` is the first 16 bytes, base64url, of SHA-256 of the public key. Each member announces its current and next public key with its member record (behind the `companions` feature), so any node can serve the whole set: `GET /api/v1/companions/self/keys` (the companion token) returns a JWKS of Ed25519 OKP keys, each with its `kid` and node name. Keys rotate every 90 days and on demand from the card; a new key is announced 24 hours before it signs, and an old one stays in the set 24 hours after its last use. The companion refreshes the set every hour and on an unknown `kid` (at most once a minute), over the transport of its pairing bundle. A removed member's keys leave the set at once. A companion that cannot reach any member at start uses the key set of its pairing bundle, or its last stored set, and keeps refreshing (XDR item 23). The contract publishes test vectors for a valid assertion and for each failing check.

**When a member is removed** (review M4), a removed node may be hostile and may keep serving its own key to a companion that still asks it. So:

- the JWKS answer also carries the current member list (node names, API addresses and TLS pins), and the companion replaces its `node_api` list with it on every refresh; it fetches only from addresses on its current list, and refuses a key whose node is not on it;
- on a removal, the remaining members rotate the companion token at once (a removed node could have kept the old one, if the companion ever called it, and could replay it against the others), and send the companion a **hint**: `POST <upstream>/.well-known/wrendns-companion/v1/revoke` with an empty body, from the companion thread to the registered upstream, with the same transport rules as health. The hint carries no token, no key and no list, and has no authority of its own. An earlier version made it a JWS signed by a current member, carrying the new token. That was wrong: until the companion acts on it, the removed node's key is still in its set, so the removed node could send one naming the honest members as removed, with a token of its choice. A token in it would also cross a plain-HTTP upstream in clear;
- on the hint, at most once a minute, and at every hourly refresh, the companion fetches the JWKS and member list **from every member on its current list** over the pinned transport of its pairing bundle. It accepts a change of the list only when a majority of the members on its current list answer with the same new list, each answer naming its own node in it. A list from one node, or one that drops the node that served it, is never enough. So the removed node, which is one member, cannot remove the others, and the honest majority can remove it. **With two members** there is no majority without the removed one: the companion keeps its list, refuses nothing new, and the card tells the admin to give the companion a new pairing bundle, which replaces the list. A witness that serves no UI does not count;
- the new token is never pushed. The companion pulls it with its old token, `POST /api/v1/companions/self/token/rotated`, from a member on its new list. The old token then works for that one call only, for 24 hours. If the call fails because the old token was already used (the removed node raced it), the card says so and offers a new pairing bundle, and the old and new tokens are both revoked. If no pull comes in 24 hours, the old token gets 401 `token_rotated` and the card offers a new bundle;
- the residual: until a majority of the remaining members has been asked (the hint, or at most an hour if the hint fails), the removed node can still sign assertions the companion accepts. In a two-member cluster this lasts until the new pairing bundle is given. The Companions card says so when it removes a member.

**Why one key per node and not one shared key:** the cluster already copies one private key, the CA key, to eligible members (ADR-051). A grant key could ride the same path, but every copy of a private key widens who can sign for everyone, and a removed member would keep the key everyone else signs with. (Resolver pods never receive the CA key, and they serve no console: the chart's API Service selects only the controller's `api` port, `deploy/helm/wrendns/templates/services.yaml`. So they need no companion key either.) **The residual this leaves:** a member that holds or held the CA key can make a certificate for another member's node ID and announce a key under that member's name, until CA rotation (T5.4b) or per-node registered keys (T27.19). Removing an eligible member therefore needs a CA rotation before its power to announce keys is really gone. The Companions card says so when such a member is removed.

**A locked secret store** means the node cannot sign: the proxy answers 503 `secrets_locked`, the pane says so, and DNS is not affected.

### 8.6 Responses: what the node strips, rewrites and adds

**The response allow-list.** The node forwards only: `Content-Type`, `Content-Length`, `Content-Encoding`, `Content-Language`, `Content-Disposition`, `Content-Range`, `Accept-Ranges`, `Cache-Control`, `ETag`, `Expires`, `Last-Modified`, `Vary`, `Retry-After`, `Permissions-Policy` (it can only restrict), `Content-Security-Policy` (the companion's own policy; several policies all apply, so it can only restrict), `X-Request-Id`, and `Location` after rewriting. Everything else is dropped. The ones that matter most and why:

| Dropped | Why |
|---|---|
| `Set-Cookie` (all, with or without `Domain`) | Cookies are the node host's jar: a companion cookie would reach the node, or plant a session. Each drop is counted, so a companion author sees it. |
| `X-Frame-Options`, the companion's own `frame-ancestors` | The node sets framing itself (below). |
| `Strict-Transport-Security` | It would set or clear HSTS for the node's host. The node's own HSTS applies as on every answer. |
| `Access-Control-*` | The node answers CORS itself. |
| `Cross-Origin-Opener-Policy`, `-Embedder-Policy`, `-Resource-Policy` | They act on the node's origin; COOP is the shell's. |
| `Clear-Site-Data` | It would sign out everyone on the node. |
| `Service-Worker-Allowed`, `Link`, `Refresh`, `Speculation-Rules`, `Supports-Loading-Mode` | Workers, preloads, timed navigations and prerendering for the node's origin. |
| `Alt-Svc` | It would send the node origin's future traffic to another server. |
| `NEL`, `Report-To`, `Reporting-Endpoints`, `Content-Security-Policy-Report-Only` | They would report the node origin's errors, and URLs that hold the pass, to the companion's collector. |
| `WWW-Authenticate`, `Proxy-Authenticate` | A browser sign-in box under the node's address. |
| `Accept-CH`, `Critical-CH`, `Origin-Agent-Cluster`, `Timing-Allow-Origin`, `Server-Timing` | Settings for the node's origin. |
| `1xx` answers (103 Early Hints) and trailers | Not forwarded. |

**The companion's own `Content-Security-Policy`** passes after the node **parses each policy and removes** its `frame-ancestors`, `sandbox`, `report-uri` and `report-to` directives (framing and the sandbox are the node's; a report carries the page's URL, and so the pass, to a collector of the companion's choice). A policy the node cannot parse is dropped whole and the drop counted. `Content-Security-Policy-Report-Only` is dropped whole (above). A companion's `'self'` means nothing useful in the opaque frame and fails in WebKit for `connect-src` (M4): the contract tells companions to write the origin from `WrenDNS-Origin`, and `base-uri` with that origin allows the `<base>` they must write (XDR items 3, 17 and 37).

**Answers the node refuses:** a `Content-Type` of `multipart/x-mixed-replace` (502; it would replace a document part by part outside the node's limits). XSLT, SVG and PDF answers are passed, sealed like the rest; BT16 opens each at top level to check they stay opaque.

**`Location`.** The node resolves the value with a WHATWG URL parser against the URL of the request as the browser sent it (prefix included). The result must have the node's own origin and a path that starts with this request's prefix `/c/<id>/p/<pass>/`; otherwise, and for any value that starts with `//` or `\` or holds a backslash or control character, the node answers 502 `redirect_off_companion` with a node page that names the target as text. An absolute path (`/x`) is first taken as relative to the companion's root, so it becomes `/c/<id>/p/<pass>/x`; an absolute URL on the upstream's own origin is rewritten to the prefix the same way. The rewritten value is written in absolute-path form. The body of a redirect is dropped.

**The node adds, on every answer under `/c/`** (its own errors included):

- `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads; frame-ancestors <the exact origin of this request>; object-src 'none'`, appended as its own header line, so it applies beside any policy of the companion's and no later code can replace it. The origin is written out, not `'self'` (section 4.2). It is the scheme and the `Host` of the request only when that `Host` is one of the node's **shell origins**: the names and addresses in its UI certificate (section 8.10 makes HTTPS the rule) and the listen address, its relay names (`<slug>.<suffix>` and `<node>.<slug>.<suffix>`) when linked, and `localhost`. A request under `/c/` with any other `Host` gets 421 `misdirected_request`, sealed, with `frame-ancestors 'none'`. The list is shown on the Companions card, and an admin can add a name (a DNS name in front of a proxy), which is a weakening. This replaces the earlier statement that "the node only answers for its own names", which was false: nothing in the API checks `Host` today (section 3).
- `X-Content-Type-Options: nosniff`, and `Content-Type: application/octet-stream` when the companion sent none.
- `Referrer-Policy: no-referrer`. It is the page's starting policy only: the companion's page can relax it (BT20). It keeps a benign page from leaking the pass by accident; it does not stop a page that chooses to.
- `Access-Control-Allow-Origin: null` with `Vary: Origin` when the request's `Origin` is `null`; `Access-Control-Expose-Headers: ETag, Content-Disposition, Content-Range, Retry-After, WrenDNS-Proxy-Error`. Never `Access-Control-Allow-Credentials`: the frame's fetches use the default credentials mode, which sends no cookie cross-origin. **Only the node adds these headers**, and only on `/c/` answers. A companion never sends any `Access-Control-*` header on its own listener for the node's sake (the node drops them anyway); an `Access-Control-Allow-Origin: null` on a companion's own listener would let any opaque document on the web read it.

Bodies pass through unchanged, compressed or not. The node never parses or rewrites HTML.

**What `Access-Control-Allow-Origin: null` exposes:** any opaque document anywhere could read an answer from `/c/…`, but only with a live pass in the URL, sent from an address the pass accepts. The pass is never in the shell's address bar or in a message, and a pass URL opened at top level is refused; it is in the companion's hands and in any URL the companion's page lets out. Without a live pass the node answers 401.

**The seal: a construction, not only a test property.** Review H2 showed that a property test of one function does not prove what leaves the listener: outer layers can replace or strip a header (the COOP layer this design adds, an HSTS insert, compression, timeouts, error handlers, the router's fallback and its own rejections). So:

1. **`/c/` never enters the router.** One function wraps the router into the service that every listener is given: the HTTPS listener (`api_tls::serve`, whose `http1` is the outermost code before hyper writes an answer), the plain listener (`http::serve`) and the relay's in-process acceptor. It looks at the raw request path first. A path equal to `/c` or starting with `/c/` goes to the companion handler and nowhere else. Paths are compared as received, before any decoding, so `/%63/` or `//c/` are ordinary paths that reach the router and are never companion bytes. **The guarded confirmation window's listener** (`api_tls::serve_with`, which lives minutes) has no reason to serve companion pages: there the same function answers every `/c/` path with a sealed 404 and never calls the companion handler.
   **What the router's layers did, the dispatch does itself.** Skipping the router also skips its middleware, so the dispatch repeats, before the companion handler, the checks that apply to every request today: the `[api]` client allow-list (`only_allowed` in `crates/wrendns/src/http.rs`, `wrendns_policy::is_allowed` on the peer), answered with a sealed 403; and on a relayed stream, the relay's own refusals. The API-client path checks its token with the existing verifier of the sign-in middleware (`auth::routes`), with its lockouts and rate limits, never with a copy. The browser path's pass check is new code; its client address is `remote()` as above. A test sends a `/c/` request from an address the allow-list refuses and gets 403, sealed.
2. **One exit.** The companion handler returns a `Sealed` answer type that has no public constructor and no conversion except `seal()`, which applies the response allow-list and then appends the headers above. `seal()` is the last step before the answer goes to hyper. Its own errors (no pass, refused path, timeout, busy, an upstream error) are built inside the handler and leave through the same function.
3. **Nothing after it.** The only code between `seal()` and hyper is the HSTS line in `api_tls::http1`, which inserts a header of its own name and never touches the sealed ones; a test keeps it that way. The COOP header of section 8.10 is added only to UI documents inside the router, so it never runs on `/c/`.
4. **Only the companion handler produces companion bytes.** No other route forwards to an upstream. Errors hyper raises before the service runs (a malformed request line, a header too large) carry no companion bytes.

**What remains a test property:** that the handler has no exit around `seal()` (a test over the built listener, every method including `HEAD` and `OPTIONS`, statuses 200, 206, 304, 4xx and 5xx, timeouts and errors, `api_906_seal_end_to_end`); that the allow-lists are right (a property test over header sets and statuses, `api_906_choke_point`); the path forms of section 8.3 (a table test); the `Location` check (a table test with dot segments in every encoding, `//`, `\` and other origins); and that browsers treat the sealed answers as opaque (BT8, BT16).

### 8.7 The proxy: where it runs, limits and timeouts

**The rule: DNS never waits on a companion.** Nothing a companion does is on the DNS path, the node's readiness, or the answer of any node API call other than its own `/c/` path.

- **Where it runs.** The request handler for `/c/` runs on `wrendns-rt`, beside the rest of the API, and does only bounded work: the pass lookup (a hash map), the allow-lists, and moving body chunks between two bounded channels. Everything slow runs on a dedicated thread, `wrendns-companion`, with its own current-thread Tokio runtime and lowered priority (nice 10; not the idle class, under which a page could stall whenever anything else runs): the upstream connections, TLS, the assertion signatures, the health probes and discovery. The thread starts with the first enabled entry and stops with the last. It shares no lock with the DNS pipeline; the registry is read through an `ArcSwap`.
  The browser's side of each exchange (its TLS, which the node's UI already runs there, and the copying into the channels) does run on `wrendns-rt`, which also serves TCP, DoT and DoH DNS. So the claim "never DNS" rests on the caps below and on a benchmark of DoT and DoH p99, not only UDP.
- **Concurrency.** At most **6 requests in flight per pass** at the node, the browser's own ceiling for one HTTP/1.1 origin, so an ordinary page load is never cut by the node. Beyond 6, a request waits up to 2 s for a free place, then gets 503 `companion_busy` with `Retry-After: 1`. At most **24 per companion** (was 12; a pass can hold at most 6 of them, so four people at full speed before anyone waits, XDR items 13 and 41) and **32 per node**; beyond those a request waits in a queue of at most 64 for at most 5 s, then gets 503. Preflights are answered by the node and count against none of these. Server-sent event streams are counted apart: one per pass and 8 per node. **The browser's side is the companion's to keep:** measured, WebKit shares one pool of 6 connections per host between the node's page and the frame, so a frame with 6 slow requests makes the node's own page wait (M10). The node cannot prevent that, because the browser's connections are held while requests wait at the node. So the contract says a passed-through page keeps **at most 4 requests in flight** (SSE included), which leaves 2 for the shell; with 5 held nothing waited in any engine. A companion that ignores the rule only slows the node's pages in that tab, in WebKit; the residual goes away when the API listener speaks HTTP/2. A test loads a page of 20 module scripts, 4 styles, 2 fonts and 10 images with at most 4 in flight on all three engines and finds no failed request (BT22). Node-made errors are JSON, `{"error": "<text>", "code": "<code>"}`, with the code also in `WrenDNS-Proxy-Error`.
- **Bytes.** Each companion has a token bucket of 8 MiB/s in each direction (bursts of 16 MiB); a request over it waits, an SSE stream is slowed. A Pi-sized node is the reason for the number; Q10 lets the owner change it.
- **The relay.** At most 12 of a node's 32 relayed UI, API and MCP streams may carry `/c/` at once, and at most 6 per pass; beyond that a `/c/` request waits up to 2 s, then gets 503 `companion_busy`, and the rest of the UI keeps its share, so a companion cannot lock a remote admin out. Two remote users can load companion pages at full speed at once; a third waits.
- **Timeouts.** Connect 2 s. The answer's headers within the entry's `header_timeout_s`, **30 s by default, 5 to 120 s** (else 504 `companion_timeout`): the XDR has about eight endpoints (a model test, a backup test, a doctor report, slow searches) that answer only when their work is done (XDR items 30 and 33). The contract still says long work should be start-and-poll or SSE. At most 30 s between body chunks in either direction. No fixed cap on a whole exchange while bytes keep flowing, up to 15 minutes; an SSE stream has no cap.
- **Sizes.** Request headers at most 16 KiB and URLs at most 8 KiB (431 and 414). Request bodies at most 8 MiB (413). Answer headers at most 32 KiB (502). Answer bodies at most **128 MiB** (was 64; the XDR's collected files reach 100 MiB, XDR items 8 and 40). Bodies are streamed, never held whole, so the cap bounds traffic, not memory. **A cut is an error, never a short success:** the node closes the connection before the length it forwarded is reached (or without the final chunk), so `fetch` rejects (XDR item 31). `Range`, `If-Range`, `Content-Range` and `Accept-Ranges` pass unchanged and each `206` answer counts on its own, so a larger file is fetched in pieces.
- **Memory per exchange.** The two body channels hold at most 4 chunks of 16 KiB each, and the upstream connection's read buffer is capped at 64 KiB, so one exchange holds at most about 192 KiB. **The total cap:** 32 exchanges × 192 KiB, plus 8 SSE streams × 64 KiB, plus at most 16 pooled upstream connections (2 idle per companion, closed after 30 s) × about 48 KiB of TLS state, plus 1,024 passes × about 200 bytes: about **7.5 MiB at the most**. With companions registered and no traffic: about 0.3 MiB. With none: nothing, the thread does not run.
- **The address check at every connect.** The upstream's name is resolved on each new connection, and the address must pass the field's rules again (no link-local, metadata, multicast or own listener). A changed address is shown on the card. This stops a name from being re-pointed at an internal service the admin did not choose.
- **SSE: supported.** A `text/event-stream` answer has no length cap and must send something at least every 45 s (a comment every 15 s is the contract). Reason: SSE is plain HTTP and the node's limits hold for it. (The XDR polls and uses no SSE today, XDR item 41; its MCP answers are plain JSON, not SSE, XDR item 34.)
- **WebSocket: not in v1** (501 `upgrade_unsupported`). Reasons: the API listener is HTTP/1.1 only, so each WebSocket is a TCP connection of its own that holds one of the browser's 6 connections to the node for as long as it is open, and through the relay one of the node's 32 UI streams; an upgrade needs a second code path on both legs with its own message limits; SSE covers server push. It can be reconsidered when the API listener speaks HTTP/2.
- **Upstream protocol.** HTTP/1.1 with keep-alive, through the hyper client already in the tree. TLS checks the pin, or WebPKI for `webpki`. The pool of upstream connections is keyed by companion ID, upstream and pin, so a connection made under one entry's pin is never reused for another entry or after a pin change.
- **Benchmarks.** `make bench-smoke` with a companion stub that floods, one that stalls, and one that streams 128 MiB, with browsers driving the pane over HTTPS at the same time, shows no change in DNS p99 for UDP, TCP, DoT and DoH. A Pi-sized run measures RSS against the estimates above.

### 8.8 When the companion is down or slow

- **Probe.** While at least one companion is enabled, the `wrendns-companion` thread calls `GET <upstream>/.well-known/wrendns-companion/v1/health` every 30 s per companion, one request in flight per companion, 2 s timeout, at most 1 KiB read, no redirects, no cookies, the address checked at connect. The answer is `{"status": "ok" | "degraded" | "down", "reason"?, "version"?, "time"?}` (`time` in RFC 3339, for the clock-skew warning). **How the node reads it** (XDR item 38): only a `200` with a body that matches the schema counts; `degraded` and `down` must come with `200`; any other status, a redirect, or a body that is not the schema (such as an HTML page from a single-page app's fallback) means unavailable, with the reason `bad_health_answer`. The probe and discovery carry no assertion and no credential, so both endpoints are open to anyone on the network and must reveal nothing sensitive; on an `http` upstream they must answer without a redirect. The node keeps the status, a reason code of at most 64 characters, the time and the version; never the raw body. Under A the probe also records the certificate's issuer and expiry.
- **No effect on the node's health.** A failing companion is not a node health reason. It shows on the Companions card, in the menu and as the metric `wrendns_companion_up{companion}`.
- **Menu states:** **available** (no mark); **degraded** (a warning mark and the reason); **unavailable** (grey, "Not answering": the probe fails or says `down`); **not through WrenDNS Cloud** (the shell is on a relay name and `allow_relay` is off); **needs HTTPS** (the shell's origin is plain HTTP and not loopback; the entry opens the node's notice with the steps of section 8.10); **licence ended** (a licensed entry whose entitlement and grace have run out, section 8.18). An unavailable entry still opens, because a probe can be wrong.
- **What the node answers.** For a document request that cannot be served it returns a small node page (no script, the node's stylesheet, the sandbox header) inside the frame: "<label> is not answering (no answer within 15 s). DNS is not affected." with the reason. Other requests get a JSON problem with the header `WrenDNS-Proxy-Error` set to one of `companion_unreachable`, `companion_timeout`, `companion_busy`, `pass_expired`, `pass_other_node`, `assertion_time` (sent by the companion), `bad_path`, `body_too_large`, `upgrade_unsupported`, `redirect_off_companion`, `secrets_locked`, `companion_needs_https`, `companion_not_licensed`, `misdirected_request`.
- **The pane.** A loading strip for up to 10 s, then, if no `hello` came, "<label> did not answer" with Reload and the reason from health. The shell is never blocked; the frame keeps no shared state with it.

Per-node probes can disagree (one node reaches the companion and another does not). That is accepted and shown per node.

### 8.9 The shell: pane, menu and messages

`GET /api/v1/companions` returns, per enabled entry the user's role reaches, `{id, label, icon, section, pages[], state, reason, checkedAt}`. The shell adds one menu link per page to its section, after the built-in pages, with a small companion mark and the state. The static `pages` array stays; `current` gains one prefix match for `/c/`.

The pane (`CompanionPane.svelte`, one for all companions) has a strip the frame cannot cover: the companion's label, the words "Companion, passed through by <node>", the state, Reload and "Open in new tab". Under it the frame fills the content area and scrolls inside itself:

```html
<iframe src="/c/cmdb/p/<pass>/ci/ci_0123…"
  sandbox="allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads"
  allow="clipboard-write" referrerpolicy="no-referrer" title="CMDB"></iframe>
```

No `allow-same-origin` (the page stays opaque), no `allow-top-navigation*` (it cannot move the WrenDNS tab), no `allow-modals` (no fake browser dialogs), no device permissions. `allow-popups-to-escape-sandbox` lets a link to an outside site open normally; it is safe only because the shell sends COOP `same-origin` and the shell is a secure context, where COOP is honoured (section 8.10); measured: with it and no COOP, Firefox lets the escaped popup navigate the node's tab, and COOP on HTTPS stops that in all three (M7). So the flag is used only on HTTPS shells, which is the only place a pass exists; it is dropped if real Safari (BT26) shows COOP failing. Popups that keep the sandbox would break most outside sites the XDR links to (MITRE, NVD), so the flag stays where COOP holds (XDR item 12). The shell drops the frame, and ends the pass, when the user leaves the route.

**Messages** (`wrendns.companion/1`). Under A, the table of section 7.14.8 applies instead of this one. Each is a JSON object `{wrendns: 1, type, …}` of at most 8 KiB; unknown types and larger messages are dropped and counted. The shell accepts a message only when `event.source === frame.contentWindow`; `event.origin` is always `"null"`. The shell posts to the frame with `targetOrigin "*"`, so it never sends a secret: there are no grants and no passes in messages. The frame accepts a message only when `event.source === window.parent` and `event.origin === location.origin`.

| Direction | Type | Fields and rules |
|---|---|---|
| frame → shell | `hello` | `contract`; under A also `nonce` (section 7.6) |
| shell → frame | `init` | `contract`, `companion` (id), `node` (name), `via`, `route` (path), `route_from` (`load` when the route came with the page load or a hash change the shell did not make, else `menu`), `theme` (section 8.11), `locale` |
| frame → shell | `navigated` | `path`, `query`, `fragment`, `title`. Sent on every route change, query-only changes included, at most 10 a second (the shell keeps the last, XDR item 7). The path and query follow the deep-link rules of section 8.3 (a query over the limit is dropped and the path kept, XDR item 5). The shell sets its hash to `#/c/<id>` + path + query with `replaceState` and the title to `<label>: <title> · WrenDNS` (title at most 80 characters, as text). |
| shell → frame | `route` | `path`, `query`, `fragment`, `route_from`: the shell's hash changed to another path of the same companion; no reload. |
| shell → frame | `theme` | as in `init` |
| frame → shell | `open_node` | `route`: `queries`, `clients` or `device`; `params` checked per route (a device ID matches `^(ci|dev)_[0-9a-f]{32}$`). Never a settings, guarded, confirm, cluster, user or token page. |
| frame → shell | `reauth` | the node said `pass_expired`: the shell asks for a pass again (one a minute at most) and reloads the frame at the current route. |
| shell → frame | `signed_out` | none. The companion shows a signed-out notice and stops polling; under A it ends its session for that `sid` |
| shell → frame | `expiring` | `seconds`: the pass (B4) or the node session (A) ends soon; save drafts |
| frame → shell | `step_up` | `reason` (at most 64 characters): the node re-authenticates the user in its own dialog and later assertions (B4) or a new ticket (A) carry a fresh `auth_time` and `amr` (section 7.6; XDR item 25) |
| shell → frame | `step_up_cancelled` | none |
| shell → frame | `handoff` | under A only: `ticket` (section 7.6), posted with the companion's exact origin as `targetOrigin` |

**Deep links are views, never actions.** Any page on the web can send a person to `#/c/<id>/<path>`, and the shell will load that path as them. So the contract says a `GET` or `HEAD` never changes state, and a companion opened with `route_from: "load"` shows the view and nothing more. A change needs a request from the companion's own page, which a link cannot make, because it does not know the pass.

### 8.10 The node's own protections (mandatory under B4)

#### The HTTPS rule (review H1)

**The rule.** The node makes a pass only for a request that arrived over HTTPS (its own TLS, or a trusted proxy that says `https`, as `is_https` decides today), or over loopback. **Loopback** means: the peer is a loopback address, `remote()` is that same address (no trusted proxy in between), the request carries no `X-Forwarded-For`, `X-Forwarded-Proto` or `Forwarded` header, and the `Host` is `localhost`, `127.0.0.1` or `[::1]`. So a plain-HTTP reverse proxy on the same machine, whose peer is also 127.0.0.1 and which may rewrite `Host` to `localhost`, does not count as loopback: it sends forwarding headers. A proxy that sends none would still be caught by the pass request's `Sec-Fetch-Site` rule (section 8.3): a browser on a plain-HTTP origin that is not loopback sends no Fetch Metadata, so the request is refused. That rule is the check that the browser itself saw a trustworthy origin. Anything else gets 403 `companion_needs_https`, and the pane shows the node's notice with the steps of section 6 instead of the frame. Registration still works on plain HTTP; only the pages do not open there. The Companions card shows, per shell origin, whether companions open on it.

**Why this rule, and not the other one.** The review offered two ways out: require HTTPS, or keep plain HTTP, drop the popup escape flag and never let authorisation rest on Fetch Metadata. This design takes the first, and also keeps the second's principle: **no authorisation rests on Fetch Metadata anywhere** (the pass and its binding authorise `/c/`; the session and the CSRF token authorise `/api/v1`; Fetch Metadata only adds refusals). Plain HTTP was not kept because, on it:

- the pass, the session cookie and every companion page cross the LAN in clear between the browser and the node, so anyone on the network can take a pass;
- the refusal of top-level pass URLs and of frame loads of the API cannot be enforced (no `Sec-Fetch-*`), so a leaked pass is easier to use;
- COOP does nothing, so an escaping popup is unsafe (measured: Firefox navigates the node's tab from an escaped popup even with COOP on a plain-HTTP LAN origin, M7);
- HTTPS is already one setting on the node, with a self-signed certificate made for it.

**What browsers require for a secure context.** A top-level document is a secure context when its URL is "potentially trustworthy": the scheme is `https` or `wss`, or the host is loopback (`localhost`, a name under `.localhost`, `127.0.0.0/8` or `::1`), or (in Chromium) the origin is on an allow-list set by policy or a command-line flag. The definition looks at the URL, not at the certificate. So, by the standards (W3C Secure Contexts, the HTML standard's COOP rules, Fetch Metadata):

- **a certificate the browser trusts** (the owner's own, or the node's self-signed `cert.pem` imported into the computer's or browser's trust store) gives a secure context. **High confidence.**
- **a self-signed certificate whose warning was passed** also gives a secure context by the definition. **Measured by Playwright** (`ignoreHTTPSErrors`): `isSecureContext` is true, COOP is honoured and Fetch Metadata is sent in all three engines (M3, M7, M9). Still to do: once by hand per engine, because a person passing the warning may not leave the browser in the same state (BT19), and on real Safari (BT26). If either differs, the rule becomes "a trusted certificate", and the card tells the owner to import `cert.pem`.
- **the cluster CA is not an answer today.** It never issues the UI's certificate (section 3). Importing it into browsers would also make them trust a key that signs member identities. A separate UI CA per cluster could come later; it is not part of this design.
- **loopback over plain HTTP** (`http://localhost:8053` on the node itself) is a secure context. **High confidence.** A `.local` name or a LAN address over plain HTTP is not.

**What a family install on plain HTTP must do first** (moved here from the fourth version's section 6). Turn on HTTPS on each node: `[api] tls = { self_signed = true }` and a restart today, or the Settings control once T27.14's `api-tls` row is built. Then open the node at `https://<node>:8053` and trust the certificate (import `cert.pem`, recommended; the fingerprint is on Settings → System → Listener checks), or pass the warning once per browser. In a cluster each node has its own certificate. The companions themselves can stay on plain HTTP behind the node.

**What it requires of the other parts.** Stage 2 needs the `api-tls` guarded row and its UI control (T27.14) or ships the control on the Companions card. Through the relay the shell is always HTTPS with a WebPKI certificate, so the rule always holds there. A linked node's hosted names on the LAN have browser-trusted certificates from the certificate helper.

#### The other protections

- **COOP.** `Cross-Origin-Opener-Policy: same-origin` on UI documents, added inside the router (never on `/c/`). Without it, a popup that escaped the sandbox could navigate the WrenDNS tab (reverse tabnabbing, or a timed click on a node page). It costs nothing the node uses: the node opens nothing with `window.opener`. It works only in a secure context, hence the HTTPS rule.
- **A Fetch Metadata gate on `/api/v1` and `/mcp`.** A browser request with `Sec-Fetch-Site: cross-site` or `same-site` is refused (403 `cross_site_refused`), except a `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, which keeps the OIDC callback and confirm links working. A request whose `Sec-Fetch-Dest` is `iframe`, `frame`, `object` or `embed` is always refused, whatever its site, so a frame can never hold an API answer. Any request with `Origin: null` is refused, on every scheme. Agents send none of these headers and are unaffected. **In WebKit this gate is load-bearing:** measured, this WebKit build attaches the node's `SameSite=Strict` cookie to every request from the opaque frame (M3), and sends no `Origin` on image, script and stylesheet loads, so on HTTPS the gate (which sees `Sec-Fetch-Site: cross-site`) is what refuses those; the CSRF token and the absence of CORS still stop writes and reads.
- **`Cross-Origin-Resource-Policy: same-origin`** on `/api/v1` and `/mcp` answers.
- **One session cookie.** A request that carries more than one session cookie, counting `__Host-wrendns_session`, `wrendns_session` and the old `telltale_session` together, is refused with 400 `duplicate_session_cookie`, and the answer clears all of them. A planted cookie then can only sign the user out, never sign them in as someone else.
- **The `Host` check.** Under `/c/` only the node's shell origins are answered (section 8.6); other names get 421.
- **The shell's CSP while a companion is enabled.** `script-src` and `style-src` become a list of `<origin>/assets/` sources instead of `'self'` (a CSP source with a path ending in `/` matches only that path and below; the UI's built files are all under `/assets/`, `ui/vite.config`). So a node page can never run or style itself with bytes from `/c/`, even through an HTML injection bug and a pass the companion knows. With no companion enabled the CSP is byte-equal to today's string.
  - **Where the origins come from.** Never from the request's `Host` alone. A proxy can rewrite `Host` (nginx's default `proxy_set_header Host $proxy_host` gives `localhost:8053`), and a TLS proxy changes the scheme and the port, so a CSP written from `Host` would block the node's own scripts and break the whole UI. The list is every one of the node's shell origins, the same list `frame-ancestors` uses (section 8.6), names an admin added for a proxy included; listing an origin the browser is not on costs nothing, because the aim is only to leave `/c/` out. A request whose (scheme, `Host`) is not on the list, or that carries forwarding headers (`X-Forwarded-*`, `Forwarded`) while the admin has listed no proxy name, gets today's CSP unchanged: no companion opens there anyway (the pass request and `/c/` refuse that `Host`), so nothing is lost and the UI keeps working.
  - **No redirect to `/c/` anywhere on the node's origin.** Measured: CSP ignores a source's path after a redirect, so a redirect from an allowed path to `/c/…` loads (M5). Nothing under `/assets/` redirects, and no node redirect may target `/c/`: every redirect the node makes (the HTTP-to-HTTPS 307, the OIDC callback, the sign-in `next` value) is checked against `/c/`, and a test walks every redirect site. A nonce or hash-based `script-src` was considered and not taken: the UI's `index.html` is a static file today, and the `Sec-Fetch-Dest` refusal below already carries the weight.
  - **It is defence in depth.** On HTTPS the node already refuses a same-origin `script` or `style` request under `/c/` (section 8.3: `same-origin` is allowed only for `iframe` loads), and passes exist only on HTTPS. A test runs the UI behind a proxy that rewrites `Host`, with a companion enabled, and finds every page working. `frame-src` falls back to `'self'`, so the frame can only hold node-origin pages, and `frame-ancestors 'none'` with `X-Frame-Options: DENY` stays, so nothing can frame the node's own UI.
- **The `__Host-` prefix** (Q4): on HTTPS the session cookie becomes `__Host-wrendns_session` (measured: accepted on HTTPS in all three engines, M9), which stops a sibling host from planting it. Under B4 alone it is not strictly needed (another port of the same host can still set one, section 4.3); under A, with a same-site companion, it is mandatory (section 7.7). It signs everyone out once.

### 8.11 Chrome and theme

- **The embed signal.** Under B4, `WrenDNS-Embed: frame` on the request and the `init` message; under A, the embed entry and `init`. A companion that gets it drops its brand, user menu (with change password and sign-out), sign-in and first-run pages. It **may keep a compact section navigation and its own search bar inside its pane**, because the node menu holds at most 16 entries per companion and an XDR has 13 top-level areas plus settings tabs (XDR item 4). The pane gives it the whole content area. **The contract publishes the frozen token list with example light and dark values** with its first draft, before acceptance, so companions can map them early (XDR item 11). A server that serves a static `index.html` can paint the first page in the right scheme by writing `data-theme` from `WrenDNS-Theme` (B4) or from the `theme` query value of the embed entry (A).
- **Theme tokens.** `init` and `theme` carry `{scheme: "light" | "dark", tokens: {…}}`: the resolved values, read with `getComputedStyle` on the shell's root, of a frozen list from `ui/src/brand.css`: `--brand-surface`, `--brand-surface-raised`, `--brand-surface-sunken`, `--brand-line`, `--brand-line-strong`, `--brand-ink`, `--brand-ink-muted`, `--brand-sky`, `--brand-on-sky`, `--brand-sky-soft`, `--brand-sky-strong`, `--brand-on-sky-strong`, `--brand-ok`, `--brand-ok-soft`, `--brand-warn`, `--brand-warn-soft`, `--brand-alert`, `--brand-alert-soft`, `--brand-focus-ring`, `--brand-font-sans`, `--brand-font-mono`, `--type-body-size`, `--type-body-sm-size`, `--type-label-size`, `--type-h1-size`, `--type-h2-size`, `--type-h3-size`, `--space-1`, `--space-2`, `--space-3`, `--space-4`, `--space-6`, `--space-8`, `--space-12`, `--radius-sm`, `--radius-md`, `--radius-lg`, `--radius-full`. `WrenDNS-Theme` on the request lets the server paint the first page in the right scheme. The shell sends `theme` again when the scheme changes. The companion sets the values as custom properties on its own root, never as stylesheet text, and loads its own fonts. Within contract 1, names are only added. A companion that ignores them still works.

### 8.12 The companion token and API clients

**The companion token** (the companion calling the node) is made at registration, belongs to the principal `companion:<id>` (role Operator) and carries `companion:self` and the entry's `scopes`. The node's API refuses it (403 `companion_token_refused`) everywhere except: `GET /api/v1/companions/self` (its own entry, the issuer and the shell origins), `GET /api/v1/companions/self/keys`, `GET /api/v1/companions/self/ended-sessions`, `POST /api/v1/companions/self/introspect`, `GET /api/v1/companions/self/entitlement` (404 in version 1, section 7.14.13), `POST /api/v1/companions/self/token/rotated` (with the old token, once, after a member's removal, section 8.5), and the routes its scopes name (for the CMDB: `GET /api/v1/observations` and its siblings with `cmdb:observe`; `PUT /api/v1/clients/{id}/cmdb-hint` with `cmdb:writeback`; `GET /api/v1/cmdb/export` with `ops:cmdb_export`; and, from T31.15, `POST /api/v1/alerts/companion` with `cmdb:alert`, as ADR-1118 and T31.9, T31.10 and T31.15 have them; the hint's path and the alert route were set on 2026-11-30, `docs/design/cmdb-companion.md` sections 2.2 and 7.2.1). Adding a scope is a weakening.

**Under A there is no API-client path:** a companion's own clients use its own tokens at its own address (section 7.13). The rest of this paragraph is B4's. **API clients reach a companion through the node** (Q8, amends ADR-1118 point 8 if accepted). An API client calls `/c/<id>/a/<path>` with `Authorization: Bearer <node token>` whose scopes hold `companion:<id>:<max role>` (a new scope, in no default or wildcard grant, chosen on the Tokens page with its maximum role: `viewer` by default, `operator` or `admin`). The node checks the token with the existing verifier of the sign-in middleware (its lockouts and rate limits included; section 8.6), drops the header, and forwards with an assertion whose `kind` is `client`, `sub` is `token:<token_id>` and `role` is the lower of the token owner's role and the scope's maximum role. So a token made only to let a script read the XDR's alerts gets `viewer` there, even when its owner is an admin (review M5). Raising a token's maximum role is a change on the Tokens page that needs a recent sign-in. The companion never sees a node token, so a hostile companion cannot replay one against the node. A browser request (one with `Sec-Fetch-Site`) on the API-client path is refused, and so is a token without the scope. The API-client path follows `allow_relay` and the same limits; MCP through the node is not in version 1 (section 8.16); a companion's own MCP server stays at its own address with its own tokens (XDR items 22 and 34). This replaces ADR-1118's `GET /api/v1/auth/me` check and the first version's introspection route, which is gone.

### 8.13 Roles

The node sends node roles only. The companion maps them and owns the mapping. The contract publishes default tables:

| Node role | CMDB companion | XDR (its stated roles) |
|---|---|---|
| `viewer` | Viewer | viewer |
| `operator` | Operator | analyst |
| `admin` | Admin | admin |

A companion never maps a node role to more than its table says, and the node never learns companion roles. `min_role` hides an entry and refuses a pass below that role; the companion still enforces its own rules.

**Custom roles.** ADR-1049 point 5 defines a custom role as a set of `(kind, verb)` permissions, with `viewer`, `operator` and `admin` as built-in presets; custom roles are not built yet. When they are, `role` is the highest built-in preset whose permissions are all inside the custom role's (at least `viewer`), and `perms` lists the custom role's permissions. A companion that does not read `perms` therefore never grants more than a preset the user fully has. Until custom roles exist, every user has a built-in role. This reading is noted against ADR-1049 when T31.22 is built.

### 8.14 Clusters and the relay

- **Registry:** replicated, so every member has the same menu.
- **Each node proxies** with its own pass table, its own key and its own probes. Passes are not shared between nodes.
  - **When the whole browser moves** to another node (a moved VIP, one DNS answer per browser, relay routing), that node answers `pass_expired` and the shell gets a new pass from it (`reauth`). The cost is one extra request and a frame reload after a move.
  - **When one browser's connections are spread over several nodes**, this does not work. A reverse proxy that round-robins each connection over `pi-01` and `pi-02`, or a Kubernetes Service over several pods that serve the UI, sends the browser's up to 6 connections to different nodes, so most frame requests would fail. Such a front end **must keep each browser on one node**: sticky upstreams by client address or cookie at the proxy, or `sessionAffinity: ClientIP` on a Service. The chart needs nothing today: its API Service selects only the controller's `api` port, and resolver pods serve no console (`deploy/helm/wrendns/templates/services.yaml`); if the chart ever serves the UI from several pods, it sets `sessionAffinity: ClientIP` on that Service in the same change. The node detects the case: a pass whose node tag is another node's is answered `pass_other_node`, not `pass_expired`, and after two of those in a minute the pane stops asking for passes and says "The proxy in front of WrenDNS must keep each browser on one node", with a link to the docs. So a missing affinity gives a clear message, never a reload loop.
  - A pass verifiable on any member (a MAC under a cluster-wide key) was considered and not taken: it would need one more shared secret on every member, which section 8.5 avoids, and a removed member would keep it.
- **Grants while the primary is down:** passes and assertions need only the local node (sessions, users and roles are local or replicated; sign-in works read-only, `spec/12` §6).
- **The relay** needs nothing from the hosted service and no `spec/14` change: a relayed browser reaches the node's UI on `<slug>.<suffix>` or `<node>.<slug>.<suffix>`, port 443, and `/c/` is a path of it. `allow_relay` (off by default, a weakening) lets passes be made on relayed streams; such passes work only on relayed streams, and assertions carry `via: "relay"` so the companion can apply stricter rules. Companion traffic counts against the 32 UI, API and MCP streams of a node, with at most 12 for `/c/` and 6 per pass (section 8.7), so the rest of the UI always keeps 20.
- **Mixed versions:** the `companions` feature gate (section 8.2).

### 8.15 The public contract v1

Published as `docs/companions/contract-v1.md`, with JSON Schemas for the manifest, the health answer, the revocation hint, the messages, the assertion, the ticket and the pairing bundle, test vectors for the assertion and the ticket (a valid one and one for each failing check, XDR item 23), and a framework-neutral reference helper of about 2 KiB (`docs/companions/wrendns-companion.js`, not in the node's bundle) that does the handoff or reads the prefix, verifies messages and applies the theme. **The schemas, the token list and the helper are published as a draft with this design, before acceptance**, so the React and the Svelte consoles code against the same files (XDR item 7). Example names in the document are only `pi-01`, `pi-02`, `k8s-a`, `node-a` and `example.com` or `example.net` names; example addresses only from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. WrenDNS lists and vets nothing.

Items 1, 2, 5, 10, 12, 13, 15 and 17 to 22 are common to A and B4; items 3, 4, 6 to 9, 11, 14 and 16 are B4's (items 3 and 16 concern requests that come through the node, which do not exist under A). Item 21's clause on the HTTP-to-HTTPS redirect does not apply to an HTTPS upstream, which every upstream is under A. Item 15 is not in version 1 (section 7.14.13). A's own items are in sections 7.11 and 7.14; the manifest's version 1 table is in section 7.14.12.

**A companion serves, at its upstream root:**

1. `GET /.well-known/wrendns-companion/v1/manifest`: `{"schema": "wrendns.companion.manifest/1", "id", "name", "version", "publisher", "pages": [{"id", "label", "path"}], "section_hint", "icon_hint", "request_headers": [], "roles": {"viewer": "…", "operator": "…", "admin": "…"}, "product"?}`. `product` is present only for a licensed companion (section 8.18). `section_hint` is one of `Monitor`, `Devices`, `Filtering & DNS`, `System`, `Companions`; `icon_hint` is a name from the published icon list; other values are dropped.
2. `GET /.well-known/wrendns-companion/v1/health`, as in section 8.8, within 2 s.
3. Its pages and API at its root. The node strips the prefix.

**A companion must:**

4. Verify `WrenDNS-Assertion` on every request that needs identity, with the checks of section 8.5, and treat a request without a valid one as anonymous.
5. Never change state on `GET` or `HEAD`, and show only a view when opened with `route_from: "load"`.
6. Use URLs relative to the prefix in the browser: write `<base href="…">` from `WrenDNS-Prefix` into each HTML page (every document answer, the root and the single-page fallback included), or read the prefix with the helper. An absolute `/…` path in the browser goes to the node, which refuses it. (For the XDR: about 165 `/api/…` call sites behind one fetch wrapper, not the fourth version's ~400, XDR item 16; build with a relative base and write `<base>` per request, XDR item 17.) Route by query or hash, never by path (WebKit, M1). Write CSP sources with the origin from `WrenDNS-Origin`, never `'self'`, and send no `frame-ancestors` or `sandbox` (the node removes them). Keep at most 4 requests in flight from a page, SSE included (M10).
7. Keep no state in cookies, Web Storage, IndexedDB or service workers (all unusable, M2); key session state by `sid` and lasting preferences by (`tenant`, `iss`, `sub`) on the server (XDR item 10). The shell drops the frame when the user leaves the route, so a frame load is the unit of state. Push by SSE, at most one stream per page, a comment at least every 15 s. No WebSocket. For static assets under the prefix, send `Cache-Control` with a `max-age` no longer than the pass's life (8 hours): each new pass is a new cache key, so assets are fetched again per pass (XDR items 14 and 32; BT27 measures it). For a `401` with `WrenDNS-Proxy-Error: pass_expired`, post `reauth`; for `companion_busy`, back off by `Retry-After`; never send the user to a sign-in page of its own (XDR items 6, 28 and 41).
8. Drop its own chrome when `WrenDNS-Embed` is `frame` (section 8.11). It never sees a top-level request on the browser path: the node redirects those to the shell route (section 8.3).
9. Implement the messages of section 8.9 with their checks, and send `navigated` on every page change.
10. Keep its role table (section 8.13) and refresh keys (section 8.5).
11. Keep its own console, if it has one, off every node's host (another address or name, or loopback only), because a browser sends the node's cookie to every port of the node's host.
12. Key every user by (`tenant`, `iss`, `sub`), and check that each assertion's or ticket's `kid` belongs to its `node` (section 8.5).
13. Serve `POST /.well-known/wrendns-companion/v1/revoke` as a hint only: refresh the member list from every member, accept a change only from a majority, and pull the rotated token (section 8.5).
14. Treat the pass as a secret: never send the page's URL, `location.href` or `WrenDNS-Prefix` to analytics, error reporting or any third party; never relax the referrer policy; never put a pass in a link it shows.
15. If it is licensed, check its entitlement itself and that each assertion's or ticket's `tenant` equals the entitlement's (section 8.18); the node's check is not a licence enforcement.
16. Never treat the node's address as proof that a user is local; use `via` and `cip` (B4), or the browser's own address (A). Refuse its own first-run and sign-in endpoints on requests that come from the node, and list them in `blocked_paths` (XDR items 26 and 36).
17. Answer `GET` without changing state; writing an access log on a `GET` is allowed (XDR item 31).
18. Show its own address, not `location.origin`, wherever it tells users where to point a client (its MCP address, its CA certificate link): under B4, `location.origin` is the node's (XDR items 15, 22 and 43).
19. `alert`, `confirm`, `prompt` and `print` do nothing in the pane (no `allow-modals`); use `<dialog>` elements, which work (XDR item 9; BT29).
20. Its other listeners (an XDR's endpoint-agent listener with client certificates, long polls and large uploads) are outside the contract and never proxied; they must keep working when the node is down (XDR item 42). The contract does not use the word "agent"; the node's automation path is the "API-client path".
21. Make the health and manifest endpoints answer before any single-page fallback and without the companion's HTTP-to-HTTPS redirect (XDR items 21 and 38).
22. Fail a request whose assertion time check fails with the code `assertion_time` (XDR item 29).

**A companion must not:** rely on `Set-Cookie` (dropped), rely on any header outside the allow-lists (dropped), redirect outside its prefix (refused), log `WrenDNS-Assertion` or the pass, or ask for a WrenDNS password or code inside its pane. WrenDNS never asks for one there, and its documentation says so.

**Versioning.** `contract` is a major number. Within a major, fields, headers and message types are only added, and both sides ignore what they do not know. A new major is supported beside the previous one for at least one release. A companion that needs a newer contract than the node has gets a pane saying so.

**Browsers.** Companion pages open on Chromium 83, Firefox 90 and Safari 16.4 or later, the first versions with both COOP and Fetch Metadata (section 8.3). The contract and the user docs say so, and say which statements rest on Playwright's WebKit build until real Safari is measured.

**Conformance.** The repository ships a stub companion used by the node's tests. It doubles as the example for third parties.

### 8.16 What version 1 leaves out

- WebSocket (section 8.7).
- **MCP and other traffic of a companion's own API clients through the node.** A companion's MCP server stays at its own address with its own tokens. Reasons: its tool calls can take minutes, it uses its own tokens and headers, and nothing is gained by routing it through the node (XDR items 22 and 34).
- **Keeping a companion's frame alive** while the user is on node pages. The shell drops it; a companion keeps its state on its server (XDR item 10).
- A content-addressed path for static assets without a pass (XDR item 14): it would serve companion bytes under the node's origin to anyone who can reach the node. Reconsidered if BT27 shows the re-download is a real cost.
- An unframed view of a companion through the node.
- Write scopes beyond the CMDB's write-back hint, and any companion action that changes the node (HomeXDR's "block a domain" needs its own record, #195). *(Note 2026-11-30: the CMDB companion's alert route, `cmdb:alert`, DSC-926, is not such an action: it raises an alert the node sends through its own destinations and changes no node setting.)*
- Cards or widgets from a companion on node pages. Links into a companion from node pages only where a node feature already names a companion object (the CMDB's `ci_` link on a device panel).
- Pairwise user IDs: `sub` is the node's user ID, so two companions can tell they see the same user.
- Per-node registrations, companion-supplied icons, notifications from companions, and any listing of companions.

### 8.17 Cost

| Item | Estimate or measurement |
|---|---|
| **UI bundle** | Measured today: 489.6 of 512 KiB gzipped, 22.4 KiB left (this branch, 2026-11-28). Added: the pane with the message protocol, about 1.5 to 2 KiB (no grant handling); the menu merge and the route prefix, under 1 KiB; the Companions card, about 2 KiB; the Tokens page scope choice with its maximum role, about 0.3 KiB; the HTTPS notice and the licence lines, about 0.5 KiB. **About 4.5 to 5.5 KiB in total** (not measured; T31.23 measures it). The CMDB page leaving the node (T31.13) frees 11.6 KiB. |
| **Node code** | Registry, validation and the guarded row, about 400 lines. API routes (list, discover, pass, token, self, keys), about 450. The pass table, about 150. The proxy (allow-lists, rewriting, limits, streaming, SSE, CORS, errors), about 900. Assertion signing and the key set, about 250. The companion thread with probes and discovery, about 250. The API-client path, about 100. The node protections of section 8.10, about 150. The dispatch before the router and the seal, about 80; the `Host` list and the CSP builder, about 60; the removal hint and the rotated-token pull, about 40; the dispatch's allow-list and relay checks, about 20; the entitlement check with the timestamp proof and the cloud-state copy, about 150, reusing T36.18's envelope and key-manifest code. **About 3,000 lines of production Rust and 2,150 of tests.** |
| **Dependencies** | None new. The hyper client, rustls, `webpki-roots`, `http-body-util`, `ring`, `arc-swap` and the JOSE code are in the tree; the binary's hyper may gain its `client` feature, which other crates already enable. |
| **Binary and image** | About 150 to 250 KiB uncompressed, about 0.1 MiB compressed in the image (not measured). |
| **RSS** | Zero with no companion. About 0.3 MiB with companions and no traffic. At most about 7.5 MiB at full load (section 8.7). Against the 32 and 128 MiB gates. Not measured; T31.27 measures it on a Pi-sized container and corrects the design if it differs. |
| **CPU** | One Ed25519 signature per forwarded request on the companion thread: an estimated 50 to 100 µs on a Pi 4 (not measured), so about 4 ms for a page of 50 requests. |
| **DNS path** | No change. `make bench-smoke` with a flooding, a stalling and a streaming companion shows no p99 difference. |
| **In total** | About 3,100 lines of production Rust for B4 alone (the fourth version's 3,000, plus `WrenDNS-Origin`, `blocked_paths`, `header_timeout_s`, in-place pass renewal and the top-level redirect). Built as stage 2 after A, about 1,400 lines are new, because the registry, keys, claims, health, theme and licences already exist. |

### 8.18 Licensed companions: a cloud-signed entitlement

**What it is for.** Some companions will be sold through WrenDNS Cloud; the XDR is the first candidate. The owner wants licensing and billing to stay with the cloud service. So the cloud signs a statement, "this tenant may run this companion until this date", and the node checks it. **Owner decision 2026-11-28: free companions work on a node that is not linked to the cloud; licensed companions require the cloud link.** So a companion whose entry has no `product` (the CMDB companion, any free or third-party one) is never checked and works unlinked; a companion with a `product` opens only on a linked cluster. **The entitlement is per tenant and companion:** it names one tenant and one product. The node's assertions and tickets carry the cluster's `tenant` (section 8.5), and the licensed companion checks that the tenant on each request is the tenant of its entitlement, so a licence cannot be reused by another tenant, and a companion registered on two clusters keys its users by (`tenant`, `iss`, `sub`). Nothing in this section applies under A or B4 differently: the ticket and the assertion carry the same claims.

**The rules it keeps.**

- **The cloud is never in the per-request path.** The node asks once a day, on a new cloud link when its last answer is older than an hour, and on demand (`spec/14` §6.9). A pass request reads only the cached result in memory.
- **Pages keep working when the internet is down.** The node keeps the last good statement and honours it to its end date, and then for an offline grace period (below).
- **No companion data goes to the cloud.** The node asks for "the entitlements of my tenant" and nothing more. It never says which companions are registered, where they are, who uses them, or what they do. The cloud learns nothing it does not already know from the sale.
- **DNS never depends on it** (CLU-004): the check runs on the companion thread, off the DNS path.
- **B4 itself still needs nothing from the hosted service.** Only licensed companions need this, and it is new cloud work.

**What the statement says.** These are the fields the node needs. The frames that carry them are in `spec/14` §6.9 and its Appendix A (ADR-1249).

| Field | Meaning |
|---|---|
| scope | `entitlement`: a new scope in the platform key manifest (ADR-1062), so no other platform key can sign one |
| tenant | the tenant ID, as the node's cloud certificate carries it; never `*` |
| clusters | optional cluster IDs it is limited to; none means every cluster of the tenant. There is one live statement for each tenant and product, and it lists every cluster that it covers. A node whose cluster is not in the list keeps the statement, does not use it, and hands it to the companion with the status `other_clusters` |
| product | the companion's product ID, such as `example-xdr`; it must equal the entry's `product` |
| edition, features | strings the companion reads (its plan); the node only shows them |
| limits | optional numbers the companion enforces (users, devices); the node only shows them |
| not_after | the end of the paid period |
| grace | the billing grace and the offline grace the cloud offers, in days. The node caps each at its own bound (7 and 30 days recommended, Q6): it uses the smaller of the statement's value and its bound, so the cloud can shorten a grace and never lengthen it past the node's bound |
| sequence | per tenant and product, used once; the node refuses an older one, so an older statement never undoes a newer one. The one exception is a revoked key: when the newest is dropped, the one before it counts again, but only within the billing grace after the revocation was first seen, so it does not undo an early end for longer than that. The number of a statement whose key is revoked holds up no new statement of a good key (`spec/14` §6.9) |
| issued, expires, hash | the envelope fields ADR-1062 already defines |
| id | a random ID for support and revocation |

**How the node trusts it.** The same way it trusts every platform object (ADR-1062, T36.18): the offline root's public keys ship with each release; the root signs the yearly key manifest; the manifest names the key that may sign the scope `entitlement`; the node fetches the manifest from wrendns.com and over the tunnel, hourly, off the DNS path, so a revocation cannot be held back. This design recommends a **separate entitlement key** rather than a new scope on the content key: the content key signs only from reviewed catalog commits, and a licence signer belongs with billing; a compromise of one should not give the other. Which key it is stays the cloud team's choice. The node checks: the scope, its own tenant (and cluster, if listed), the entry's `product`, the sequence, the signature by a key the current manifest names for `entitlement`, and that the key is not revoked.

**How the node gets it.**

- **Over the tunnel**, for a linked node (`spec/14` §6.9, ADR-1249): **each full member asks for itself, on its own tunnel,** and not only the primary, as this section said before. It asks every 24 hours with jitter, on a new tunnel when its last complete answer is older than an hour, after a revocation that reaches a statement that it holds, and when an admin presses "Check licence"; at most 6 times an hour, of which one is kept for the time after a revocation. When a request brings no set, and while a newer statement waits at the cloud, it asks again after an hour and then with a growing wait. The cloud answers with all statements of the tenant and with the tenant's timestamp, and sends a new set by itself after a change. So a member works while the primary is down, a new member needs nothing from it, and the cluster channel carries nothing new.
- **Platform state, not configuration.** ADR-1062 point 1 says a platform signature never authorises a write to configuration, so the statements never enter `[[companion]]` or the configuration manifest. Each member keeps its own in `state.db`, checks each signature itself, and audits each change of a licence's state. Members can hold different sets for a while; each judges by what it holds.
- **The tenant's timestamp is kept apart from the public one.** The public timestamp from wrendns.com is for the shared platform objects, and only it can raise `platform_stale`. The tenant's one serves the licences only: it never raises `platform_stale`, and it never replaces the public one or is replaced by it. They are told apart by what is signed: the check of the public one refuses a timestamp that names a stream beginning with `entitlement:`, and the check of the tenant's refuses one that names none or any other. The answer to a companion carries the tenant's.
- **No file path.** The fourth version let an admin upload an entitlement file on a node that is not linked. That is withdrawn by the owner's decision: a licensed companion needs the cloud link. A linked cluster that loses the internet keeps its last statements and the offline grace below.

**When it is checked, and what happens.**

- **At registration.** If the manifest or the admin names a `product`, discovery shows the matching entitlement that this node holds or "No licence for this product in this tenant". Registration is still allowed (the admin may be about to buy), but tickets, passes and the API-client path answer 403 `companion_not_licensed` until a valid statement is held. On a cluster that is not linked, such an entry cannot be enabled at all: the card says "Licensed companions need WrenDNS Cloud" (`companion_needs_cloud_link`).
- **Every day**, as above. A newer statement replaces the old one. A statement that the node refuses is left out by itself: what the node holds stays, and the refusal never counts as "no renewal". A product that is missing from an answer ends nothing.
- **At `not_after`.** "The node has reached the cloud" is proven by a signed statement, not by a socket: the node holds a **timestamp** statement of its tenant (ADR-1062's form, signed by the `timestamp` key; `spec/14` §6.9) issued after `not_after`, and the entitlement stream's sequence in it is the one the node holds. Then it knows there is no renewal, and the licence has ended: after the billing grace (7 days recommended, Q6) the menu entry shows "Licence ended" and opens a node page that points to the portal, and passes and the API-client path are refused. If the node holds **no** timestamp statement issued after `not_after`, it cannot know about a renewal, so it keeps the companion open for the offline grace (30 days recommended, Q6), with a warning on the card and in the pane's strip. A timestamp that names a newer entitlement sequence than the node holds means "fetch again": it never starts the billing grace, and the licence ends with the offline grace, as for a companion, unless the key of the held statement is revoked (ADR-1249, which ends the open state that the node had here).
- **When the key manifest expires while the node is offline.** The node keeps the entitlement it already verified, under ADR-1062's freeze rule (it keeps the last good copy and says so), until `not_after` plus the offline grace; it accepts no new entitlement until it holds a current manifest. A manifest that revokes the entitlement key ends every statement that key signed before `compromised_after`, after the billing grace. A statement that it signed at or after that time is dropped at once, and the last good one counts again, for the billing grace after the revocation was first seen at most (ADR-1062 point 2, ADR-1249; contract section 14.3). After a renewal the last good one is the paid period before, so a drop can leave a paying customer without a licence until the next set. That is why the cloud sends the statements that it signed again at least 26 hours before it publishes the revocation.
- **By which time.** The node's lower bound for its clock follows only signed objects that it holds and that are still good, and a new key manifest is judged without a timestamp that it revokes (ADR-1249).
- **The residual of early cancellation.** A node owner who blocks the cloud keeps a cancelled licence open until `not_after` plus the offline grace (at most 30 days past the paid period), because the node then holds no timestamp after the cancellation. The licensed companion's own check (below) has the same bound unless it reaches the cloud itself. The cloud team decides whether that is acceptable or whether statements should be shorter (need 6). The companion's own data is untouched either way, and its companion token keeps working, so it can keep its records.
- **The pass** reads the cached state only. No request ever waits on the cloud.

**The node's check is not the licence enforcement.** The node is AGPL: anyone may build it without this check. It gives a clear state and a clear message; the enforcement that counts is in the licensed companion, which is not the node's code. So the node hands the statement to the companion as it received it: `GET /api/v1/companions/self/entitlement` (the companion token) returns the signed statement and the key manifest, and the contract says a licensed companion verifies both itself (section 8.15, item 15). It also returns the tenant's signed timestamp that the node uses for this licence, so that the companion can choose between the billing and the offline grace as the node does (ADR-1244). The node hands over the statement that it holds also when that gives no licence, because the companion would otherwise go on with an older one: with the status `other_clusters`, or one that begins with `ended_`. The answer also names the cluster's ID at the cloud, because the ticket does not carry it and the companion needs it for `clusters` (ADR-1249 point 17).

**"Check licence".** The button is on the Companions card, beside the licence line of each companion with a `product`, and in Settings → WrenDNS Cloud beside the entitlements. It is for admins, on the LAN, under the rules of the cloud card's other actions (never for an agent token, refused over the relay). It asks once, from the node that shows the page, for the whole tenant; the other members ask by their own times and get changes by themselves. While a request runs, the button waits. It is off, with the reason and the time when it works again, while the cloud is not connected, does not offer licences yet, or the hourly limit is reached (5 for everything but the requests after a revocation). It changes no setting. The answer is shown beside it: "Up to date", "Renewed until …", "The cloud asks to wait until …", "The cloud could not answer; next try at …", or the reason why this node refused a statement, with "What this node held stays in use". A timestamp or a statement that the node holds already is no refusal: the answer is then "Up to date".

**"Clear this licence".** In the menu of the same line, for admins on the LAN, under the same rules, audited. It deletes what this node holds for one product, so that the next set is taken as by a new node, and asks for a set at once. The dialog says that the companion is closed until then, that it is only for a licence that the node keeps refusing, and in a cluster that it works on this node alone. It is the way out below unlinking (`spec/14` §6.9).

**What the node shows.** The Companions card: product, edition, paid through, the tenant, the last check with its result and the next one, the name of the node that this view comes from in a cluster, and the state. The states and their words:

| State | The card says |
|---|---|
| licensed | "Licensed until …" |
| fetch again | "A newer licence is at the cloud and this node could not take it yet. It works until …", with the reason |
| billing grace | "The paid period ended on …. It works until …", with a link to the portal |
| offline grace | "This node could not ask the cloud since …. It works until …" |
| revoked key, also when an earlier statement counts again | "This licence has to be signed again. It works until …" |
| other clusters | "The licence is for other clusters of this tenant" |
| ended | "Licence ended on …", with a link to the portal |
| none | "No licence for this product in this tenant" |
 The pane's strip during a grace period. The metric `wrendns_companion_entitlement_days_left{companion}`. The audit actions `companion.entitlement_changed` and `companion.entitlement_cleared`. Help topic `companion-licences`. Each with its Playwright test.

**What the cloud team needs to define** (needs, not designed here):

1. The scope `entitlement` in the key manifest, and the key that holds it.
2. The statement's schema and encoding (an ADR-1062 envelope or its own), with the fields above.
3. (Defined, 2026-12-31: `spec/14` §6.9, ADR-1249.) How a node asks for its tenant's entitlements over the tunnel, and the answer: a request and answer pair in the style of `spec/14` §4.5. The cloud also sends a set by itself after a change.
4. Who assigns product IDs, and whether a publisher other than MySummitKeep can ever sell a companion through the cloud.
5. (Withdrawn: no entitlement files for unlinked nodes, owner decision 2026-11-28.)
6. (Defined, 2026-12-31: `spec/14` §6.9.) Ending a licence early (a refund, fraud): a newer statement with an earlier `not_after`. There is no revocation list for single statements; a revoked key ends what it signed.
7. Which limits a licence carries. (It is per tenant and companion, as the owner said; the optional `clusters` field can narrow it.)
8. How billing states (a payment being retried) map to the billing grace.
9. **The root's public keys for companions.** A licensed companion verifies the statement and the key manifest itself, so it needs the offline root's public keys (today they ship only with each node release) and the manifest's format: publish them for companion authors, with how a root rotation reaches companions.
10. **The entitlement stream in the timestamp statement**, so that a node can prove it has seen the latest entitlement sequence (above). One stream belongs to one tenant and one product, and its name does not tell who the tenant is (ADR-1244). The cloud signs one timestamp per tenant for the entitlements and sends it over that tenant's cloud link; the public one stays for the shared platform objects. The two are kept apart on the node (above). The public timestamp never names a stream that begins with `entitlement:`, and the tenant's always names at least one and no other kind. The node refuses a public timestamp that names such a stream; it does not skip the stream, because the two kinds have the same form and scope. The cloud signs the tenant's timestamp again at least every 6 hours and with every change, and it and the statements beside it come from one state (`spec/14` §6.9, ADR-1249). For each licence the node uses the latest timestamp that names its stream.

**Cost on the node.** About 120 lines of Rust, reusing T36.18's envelope and manifest code; about 0.5 KiB of bundle for the card's licence lines; no new dependency; no RSS worth counting (a few statements of under 1 KiB). Built in T31.21 (the owner decided Q6 on 2026-11-29), and only once T36.18 exists; until then licensed companions cannot be enabled, and free ones are not affected. Taking the statements and the timestamp from the cloud link is T36.35 to T36.41 and T31.42 (ADR-1249), built with test keys and off until a release has the root keys.

### 8.19 An XDR's endpoint agents away from home (owner decision, 2026-12-30; to be designed)

The rule was that an XDR's endpoint agents never go through the node (XDR item 42). The owner changed it for agents away from home, so that no port has to be opened at home:

- The connection may pass through WrenDNS Cloud and a node **without being decrypted by either**. It is the agent's own mutual TLS with the XDR's own certificate authority, and it ends at the XDR.
- The node reads nothing in it, checks no agent and gives an agent no right. The XDR alone decides who may connect.
- Everything else of the rule stays: agent traffic never goes through the proxy of section 8.7 or its API-client path, and at home agents reach the XDR directly.

This is close to option R2 above, for a listener instead of the console. Nothing is built or scheduled, and `spec/14` doesn't allow it yet: relayed names are fixed, and their TLS ends at the node. To be designed first, with the cloud side: the name and the port, an own class of streams so that agents never take the places of the UI or DNS, limits, how the XDR learns the caller's address, turning it on (off by default, a guarded change by an admin), and what somebody on the internet can reach before the XDR has checked the client certificate.

## 9. Option C, and the new tab as A's fallback

The registry, the guarded row, health and the contract stay. The menu link opens the companion at its own address in a new tab. Under the recommendation this is what the menu does wherever A cannot frame: a shell on plain HTTP, on an IP address or a `.local` name, or a companion without a trusted name.

**Signing in through the tab** (the exact steps, URLs and fields are in section 7.14.11, which replaces this paragraph's earlier form). The shell opens the companion's fixed `launch` page in a new tab, with the shell's own origin as `return` and the route. The companion's page makes a pre-session, checks `return` against the node's `launch_origins`, and sends the browser to the shell route `#/c-launch/<id>` with the nonce. The shell, with the user's session, asks for the ticket on a click and submits it in the body of a form `POST` to the companion's fixed `callback`. The companion's page posts it to its own server, which checks it as in section 7.14.4 and mints its session. The ticket is in no URL. A tab is made with a ticket only for an HTTPS shell and a companion with a trusted name; a plain-HTTP shell, or a companion without a trusted name, opens the companion's own address and its own sign-in. The companion's own address must not be a node's host (cookies, section 7.2).

## 10. Risks

**Under the recommendation (A, with C):**

1. **Phishing inside the pane.** A hostile companion can draw a fake WrenDNS sign-in or confirm. The strip outside the frame names the companion and its address; there is no `allow-modals`; WrenDNS never asks for credentials inside a pane, and step-up happens in the node's own dialog. The admin's guarded registration is the trust decision.
2. **Same-site cookie planting and flooding.** Stopped from posing as the node's session by the `__Host-` cookie and the duplicate-cookie rule (section 7.7). A cookie flood can break the node's UI in one browser until the user clears the domain's cookies; the 431 page says how.
3. **Same-site requests to the node's API.** Refused by the Fetch Metadata gate and the `Origin` check, and by the CSRF token and the absence of CORS. These are mandatory while a same-site companion is enabled. If the gate had a bug, writes would still need the CSRF token, which the companion cannot read.
4. **Identity disclosure.** Everyone who opens a companion is identified to it once per frame load. By design; the preview says so.
5. **The handoff.** A stolen ticket is useless without the pre-session of the browser it was made for (the nonce and its cookie), lasts 60 s and works once; only the companion's own pages can deliver it (section 7.14.4). A link to a shell route can start a handoff of the browser's own WrenDNS user, but it never replaces a local companion session without a click in the companion's own page (section 7.14.6, rule 4).
6. **`frame-src` on every node page.** A future HTML-injection bug in the node could frame a registered companion on any node page. It is one the admin chose.
7. **Certificates.** A companion whose certificate expires stops opening in the pane; the card warns when a third of its lifetime is left, or at the admin's `cert_warn_days`. The node never holds a companion's key.
8. **Safari.** The same-site cookie and storage behaviour is expected from the standards but unmeasured on real Safari (BT-A1, BT26). If Safari refuses the companion's cookie in a same-site frame, the companion keeps its session in memory from the handoff on each load, as the fourth version's A did.
9. **A compromised member can sign tickets** for any user to any companion. Accepted: a member is already trusted with sessions; the removal rules of section 8.5 bound a removed one.
10. **Licences.** A node built without the entitlement check opens a licensed companion; the companion's own check is the enforcement.

**Under stage 2 (B4 through the relay), in addition:** a failure of the containment is a takeover of the viewer's session (bounded by the seal, a construction); the pass is a bearer credential the companion always sees (bounded by its binding to the session, tenant and addresses, and its lifetimes); the HTTPS rule is load-bearing for COOP and the gate; in WebKit the node's cookie reaches every frame request, so the gate is load-bearing there (measured); a hostile companion can stall the node's page in WebKit (measured; until HTTP/2); plain-HTTP upstreams can be read on the path; a relayed pass makes a companion reachable from the internet by its holder.

## 11. The CMDB companion as the first user

When ADR-1121 is accepted (under A; stage 2 adds B4 where marked):

- `[cmdb_feed] companion_url` (`docs/design/cmdb-companion.md` §7.4) is replaced by a `[[companion]]` entry with `id = "cmdb"`, section `Devices`, icon `cmdb` and `scopes = ["cmdb:observe", "cmdb:writeback", "ops:cmdb_export", "cmdb:alert"]` (the fourth added 2026-11-30, DSC-926), so write-back (owner decision 11), the migration import and the companion's alerts through the node keep working. The entry has no `product`: the CMDB companion is free and works on an unlinked cluster.
- **The CMDB companion follows the same naming and certificate method** (owner decision 6): the node creates `cmdb.<location>.<domain>` at registration (Q3), and the companion gets a trusted certificate for it. Until it has one, its menu entry opens a new tab (section 9).
- The pairing that T31.9 put on a Settings → CMDB companion card (the token and the signing key) moves to the Companions registration. The CMDB card keeps the feed's own settings and the last pull. **There is no signing key made at pairing** (`cmdb-companion.md` §7.3, and the Helm Secret of its section 8): the node signs tickets with its per-node keys and the companion fetches them as a JWKS.
- **T31.11's sign-in changes.** The `/api/v1/auth/companion-grant` sign-in page becomes the handoff of section 7.6; the companion's session keeps ADR-1118's 8 hours as its own maximum and never outlasts the node session. (Under stage 2's B4 there is no companion session: the companion reads `WrenDNS-Assertion` on each request.)
- T31.13's step "Devices → CMDB as a link when `companion_url` is set" becomes "the `cmdb` registry entry".
- The device panel's link to `<companion>/ci/<uid>` becomes the shell route `#/c/cmdb/ci/<uid>`, which the pane opens as the embed route `/ci/<uid>`.
- If Q8 is accepted, ADR-1118 point 8's `/auth/me` check of agents' node tokens is replaced by the companion's own tokens and the limited introspection of section 7.13.
- T31.9 and T31.11 carry a dated note: their signing-key and companion-grant parts wait for ADR-1121 and follow it once accepted.

## 12. Decisions taken by the owner (2026-11-29)

The owner decided all ten questions on 2026-11-29. In each, the chosen option is marked **Chosen**; the others are kept and marked **Not chosen**. Every chosen option is (a). ADR-1121 stays Proposed until the browser tests on real Safari on macOS and iOS are done. Already decided before and not asked again: design first and build after acceptance; one mechanism for all companions, the CMDB companion first, ADR-1118's new-tab link replaced; an admin registers any companion in a guarded step against a public contract; free companions work without the cloud link and licensed ones need it (2026-11-28); companions use the node's naming and certificate method (2026-11-28).

**Q1. How should companion pages appear inside WrenDNS at home?**
- (a) In a frame from the companion's own trusted name under the home domain, and in a new tab where that is not possible. **Chosen (owner, 2026-11-29).**
- (b) Passed through the node in a sandboxed frame, everywhere (B4). **Not chosen.**
- (c) Both now: the frame at home and the pass-through away (H). **Not chosen.**
- (d) A new tab only. **Not chosen.**

*Why:* it works in Safari, which the family uses, and the companion keeps its normal sign-in, links, storage and downloads. It is less code on the node, and if something fails there is still a separate site between the companion and WrenDNS.

**Q2. Should companions be reachable away from home?**
- (a) Not in version 1: the menu says "Available at home". Add the pass-through through the cloud relay as a second stage when you want it, after real Safari tests. **Chosen (owner, 2026-11-29).**
- (b) Build the pass-through for remote use now, Chromium and Firefox first. **Not chosen.**
- (c) Ask the cloud team for a route that serves the companion's own name away from home too, so one name works everywhere. **Not chosen.**
- (d) Never. **Not chosen.**

*Why:* the remote pass-through costs about 1,400 more lines and makes companions route differently through it, and nothing is lost by building it second. One name everywhere needs a new relay route in the cloud protocol and puts the companion's own sign-in page on the internet.

**Q3. Should registering a companion create its DNS name automatically?**
- (a) Yes: the node creates `<companion>.<location>.<domain>` as a managed local record in the same guarded step, refuses a name that is taken, keeps it in step with the address and removes it with the companion. The companion gets its certificate itself for now; once WrenDNS's own certificate issuer exists, the node can also get the certificate for the companion's own key. **Chosen (owner, 2026-11-29).**
- (b) Yes, and build the certificate step in this milestone (it waits for the node's issuer). **Not chosen.**
- (c) No: the admin adds names by hand. **Not chosen.**

*Why:* it is what you asked for, and the companion still never writes WrenDNS settings. The companion's private key never leaves the companion, so no WrenDNS node can pose as it.

**Q4. Accept the WrenDNS changes that a companion under the home domain makes necessary?**
- (a) Yes: the sign-in cookie renamed with the `__Host-` prefix on HTTPS (everyone signs in again once), duplicate sign-in cookies refused, browser requests from other sites and sibling names refused on the API, and COOP on WrenDNS pages. **Chosen (owner, 2026-11-29).**
- (b) No. **Not chosen.**

*Why:* a companion on a sibling name can set cookies that WrenDNS receives and can send requests that carry WrenDNS's cookie. These four controls stop both; without them the frame is not safe.

**Q5. How should WrenDNS hand the signed-in user to a framed companion?**
- (a) A one-minute signed ticket, posted by the WrenDNS page only to the companion's exact address and tied to a value from the companion's own server; the companion then makes its own session, which ends no later than the WrenDNS session. **Chosen (owner, 2026-11-29).**
- (b) The same ticket in the frame's web address. **Not chosen.**

*Why:* a posted message reaches only the companion's page and is written to no log. A web address ends up in logs and in history.

**Q6. Licences and the tenant.**
- (a) Every ticket and assertion carries the cluster's cloud tenant when it is linked. The cloud signs each licence for one tenant and one companion; the node fetches licences over the tunnel once a day, never per request; it allows 7 days of billing grace and 30 days of offline grace at most; after that the menu says "Licence ended" and the companion's data is kept. **Chosen (owner, 2026-11-29).**
- (b) No check on the node; the licensed companion enforces its licence alone. **Not chosen.**

*Why:* a licence then cannot be reused by another tenant, and no page waits on the cloud. Free companions on unlinked nodes are not affected, as you decided.

**Q7. Register companions once for the whole cluster?** (amends ADR-956 point 5)
- (a) Previewed on one node and applied on every node through the primary, as `cluster-git` will be. **Chosen (owner, 2026-11-29).**
- (b) Register on each node separately. **Not chosen.**

*Why:* otherwise each node would show a different menu and trust different companions.

**Q8. May a companion ever receive a full WrenDNS token?**
- (a) No. A companion's own clients use the companion's own tokens at its address; a companion that accepts WrenDNS tokens may check only tokens limited to that one companion. **Chosen (owner, 2026-11-29).** (Replaces ADR-1118 point 8's check.)
- (b) Keep ADR-1118 as it is, where a companion receives full WrenDNS tokens from agents. **Not chosen.**

*Why:* a compromised companion could replay a full token against WrenDNS. A token limited to one companion is useless anywhere else.

**Q9. Signing keys.**
- (a) One key per node, published with the member list; after a member is removed, the companion accepts a new list only from a majority of the members it knows. **Chosen (owner, 2026-11-29).**
- (b) One key copied to every node. **Not chosen.**

*Why:* every copy of a private key widens who can sign. A removed node then cannot speak for the others.

**Q10. Accept the proposed limits and defaults?**
- (a) Accept: 16 companions with 16 menu pages each; tickets valid 60 s; companion sessions at most 12 hours and never past the WrenDNS session; companions told the user ID, name, role, permissions and tenant (email only if the admin adds it; the address only if added, except through the pass-through, where it is on by default); the menu section the companion asks for, which the admin can change; remote use off per companion until an admin turns it on; HTTPS to companions checked by their name (plain HTTP only behind the pass-through, named as a weakening). For the pass-through, if it is built: passes renewed while in use up to 8 hours, 6 requests at a time per page at the node, 24 per companion and 32 per node, answers up to 128 MiB, 30 s to wait for an answer by default and up to 120 s per companion, at most 4 requests at a time from a companion page, and no WebSocket in version 1. **Chosen (owner, 2026-11-29).**
- (b) Change some of them. **Not chosen.**

*Why:* the numbers come from the XDR's real needs and the measured browser limits. They bound what one companion can cost a Pi-sized node.

## 13. Tasks

T31.18 to T31.30 in `spec/10-roadmap-and-tasks.md`, milestone M31, ordered for the owner's decisions of 2026-11-29. **Version 1** (stage 1, T31.18 to T31.25) builds A with its new-tab fallback, registration with the managed record, the ticket handoff, the node controls, the licence check and the CMDB companion as first user. **T31.19 is the gate and comes first:** the browser tests on real Safari on macOS and iOS and the A-specific tests must pass before any node code (T31.20 onward) and before ADR-1121 is accepted. **Stage 2** (T31.26 to T31.29) builds B4 for remote use through the relay; it is not in version 1 (Q2). T31.30 is the certificate step of section 7.4; it is not in version 1 (Q3: the companion's own certificate for now) and waits for T36.10d.

## 14. The XDR team's findings, item by item

The XDR team read the fourth version with the XDR's code (44 items, each checked by a second reader). Every item ends in one of four ways: a **contract** line (the contract or a stated node behaviour), a **limit** that changed, a **test**, or **not in v1** with the reason. "Under A" says what the recommendation changes for the item.

| # | Finding | Outcome | Where; under A |
|---|---|---|---|
| 1 | Absolute URLs; the prefix is a run-time value | Contract: `WrenDNS-Prefix` on every request, fixed for a document's life; an absolute `/api/…` from the frame is refused loudly by the node's API; test BT28 for SVG `url(#id)` under `<base>` | 8.3, 8.4, 8.15 item 6; not needed under A |
| 2 | `pushState` in the opaque frame untested | Test: **measured** (M1, BT23): WebKit refuses paths; companions route by query or hash under B4 | 4.2, 8.3; under A path routing is normal (BT-A2) |
| 3 | The companion's CSP: `frame-ancestors 'none'`, `'self'` | Contract: the node parses and removes `frame-ancestors`, `sandbox`, `report-uri`, `report-to`; `'self'` measured (M4); the origin sent in `WrenDNS-Origin` | 8.4, 8.6; under A the companion sends `frame-ancestors` with the shell origins (7.9) |
| 4 | 13 areas against 8 menu pages | Limit: 16 pages; a companion may keep a compact in-pane section navigation and its own search | 7.2, 8.2, 8.11 |
| 5 | Character rules against queries holding URLs and paths | Contract: rules on the path only, the query as bytes; path 1,024 and query 2,048 bytes; a long query dropped with the path kept; a `fragment` field | 8.3, 8.9 |
| 6 | Sign-in, expiry and CSRF in embed | Contract: `401` with `pass_expired` and a JSON body, `reauth`; a companion may list or skip its CSRF header; `signed_out` stops polling | 8.4, 8.9, 8.15 item 7; under A the handoff and `signed_out` (7.6) |
| 7 | No message protocol yet | Contract: schemas and the helper published as a draft before acceptance; `navigated` on query changes, at most 10 a second | 8.9, 8.15 |
| 8 | Downloads up to 100 MiB against 64 MiB | Limit: answers up to 128 MiB, no fixed exchange cap while bytes flow; `Range` passes | 8.7; under A downloads never touch the node |
| 9 | `window.confirm` fails without `allow-modals` | Test BT29; contract item 19 (`dialog` works) | 8.15 |
| 10 | Preferences lost on each frame load | Contract: session state by `sid`, preferences by (`tenant`, `iss`, `sub`); keeping the frame alive is not in v1 | 8.5, 8.15 item 7, 8.16; under A storage works |
| 11 | Theme not consumed | Contract: the token list with example values in the first draft; `data-theme` from `WrenDNS-Theme` | 8.11 |
| 12 | Outside links need the escape flag; a new-tab open shows the pass | Contract: the escape flag kept with COOP on HTTPS (M7); a top-level pass URL gets a 303 to the shell route and the pass ends | 8.3, 8.9; under A no escape flag is needed |
| 13 | Polling load, idle timer, preflights | Limit: 24 per companion with 6 per pass; preflights not counted; polling counts as activity; the JSON error shape | 8.7, 8.3 |
| 14 | Caching under a URL that holds the pass | Test BT27; a pass-free asset path not in v1 | 5, 8.16 |
| 15 | `location.origin` is the node's | Contract item 18: show the companion's own address | 8.15 |
| 16 | ~400 calls is really ~165 behind one wrapper | Contract: corrected | 3, 8.15 item 6 |
| 17 | `<base>` per request, root and fallback; `frame-ancestors` | Contract: `<base>` on every document answer; the node removes `frame-ancestors` | 8.6, 8.15 item 6 |
| 18 | `pushState` again (paths-auth reader) | Test: measured (M1) | as item 2 |
| 19 | `%2f` in the query | Contract: the path only | 8.3 |
| 20 | `htu` form undefined | Contract: the exact request-target bytes, byte for byte, no `?` for an empty query; test vectors | 8.5 |
| 21 | The XDR's HTTP-to-HTTPS redirect | Contract: discovery shows a `3xx` and its `Location`; well-known endpoints answer without the redirect | 8.2, 8.15 item 21 |
| 22 | The MCP address from `location.origin` | Contract item 18; MCP through the node not in v1 | 8.15, 8.16 |
| 23 | The verifier; test vectors; JWKS unreachable at start | Contract: test vectors; the pairing bundle's or the last stored key set at start | 8.5, 8.15 |
| 24 | No local user record; `name` uniqueness | Contract: `name` is unique at any moment and can change while `sub` stays | 8.5 |
| 25 | Step-up for destructive actions | Contract: `step_up`, the node's own dialog, a fresh `auth_time` and `amr` | 7.6, 8.9 |
| 26 | Public sign-in and setup through the node; one address for all | Contract item 16; `via` always and `cip` | 8.5, 8.15; under A the companion sees the browser directly |
| 27 | The CSRF header and preflights | Contract: listed in `request_headers` and `Access-Control-Allow-Headers`; preflights not counted | 8.4 |
| 28 | Expiry reloads lose work | Limit: the pass renewed in place up to 8 hours, polling counts, `expiring` 5 minutes before | 8.3, 8.9 |
| 29 | When the node signs; resends; clock skew | Contract: signed just before writing, new for a resend; `time` in health and a skew warning; `assertion_time` | 8.5, 8.8 |
| 30 | Handlers slower than 15 s | Limit: `header_timeout_s`, 30 s by default, 5 to 120 s | 8.2, 8.7; under A not through the node |
| 31 | How a cut is signalled; logging on GET | Contract: a cut closes the connection short so `fetch` rejects; access logging on GET allowed | 8.7, 8.15 item 17 |
| 32 | Long-cached assets under the pass | Contract: `max-age` no longer than the pass's life (with BT27) | 8.15 item 7 |
| 33 | About eight endpoints over 15 s | Limit: as item 30 | 8.7 |
| 34 | MCP through the API-client path | Not in v1: the companion's MCP stays at its own address with its own tokens (long calls, own tokens and headers, nothing gained) | 8.16 |
| 35 | No real client address | Contract: `cip` is the only address, `X-Forwarded-For` never sent, its format; `address` on by default under B4 | 8.2, 8.5 |
| 36 | Setup and sign-in reachable through the node | Contract: `blocked_paths` and item 16 | 8.2, 8.15 |
| 37 | CSP handling and `'self'` (server-proxy reader) | Contract: as item 3 | 8.6 |
| 38 | Health and manifest shapes and reading | Contract: `200` and the schema only; `degraded` with `200`; unauthenticated; no redirect | 8.8, 8.15 item 21 |
| 39 | A leaf pin breaks on re-issue | Contract: `webpki` by name, a CA-key pin; any pin change is a weakening | 7.2, 8.2 |
| 40 | 64 MiB below 100 MiB (server-proxy reader) | Limit: as item 8 | 8.7 |
| 41 | 8 in flight shared by all users | Limit: 24 per companion, 6 per pass; the error body; browser-side at most 4 | 8.7 |
| 42 | The endpoint-agent listener; the word "agent" | Contract item 20: other listeners never proxied; "API-client path" | 8.1, 8.12, 8.15 |
| 43 | Install commands fine; CA link and MCP URL break | Contract item 18; bodies never rewritten | 8.6, 8.15 |
| 44 | A query-log read scope | Contract: `dns:queries:read` in the closed list, named in the preview | 8.2 |

**Counts:** 31 contract lines (items 1, 3, 5 to 7, 10 to 12, 15 to 17, 19 to 27, 29, 31, 32, 35 to 39 and 42 to 44), 8 changed limits (items 4, 8, 13, 28, 30, 33, 40 and 41), 4 tests (items 2, 9, 14 and 18; items 2 and 18 are already measured), and 1 not in v1 (item 34). Under the recommendation, A removes the need for 21 of them (items 1 to 3, 5, 8, 10, 12 to 14, 17 to 20, 28, 30 to 33, 37, 40 and 41), because the companion's traffic does not cross the node; they stay in the contract for stage 2.

### 14.1 The first companion implementer's findings on the version 1 contract (2026-11-29)

The first companion implementer read the version 1 contract with its own code (33 items, each checked by a second reader). Nothing was impossible; seven items blocked building because a shape or an order of steps was missing. Each item now ends as a **contract** line in section 7.14, or as **not in v1** with the reason. Where the implementer proposed a rule, the table says whether it was adopted, improved or replaced.

| # | Finding | Outcome | Where |
|---|---|---|---|
| 1 | A second ticket (re-auth, step-up) has no nonce to bind to | Contract: every ticket is bound to a fresh nonce from `POST pre-session`; `reauth` and `step_up` carry `nonce` and `request_id` (P2) | 7.14.3, 7.14.6, 7.14.8, S4, S5 |
| 2 | One cookie jar for the frame and a direct tab | Contract, the proposal improved: one session per browser; a handoff replaces a WrenDNS session at once but a local session only after a click in the companion's own page; local sign-in always available and never framed; the pane never runs as a local account; the "signed in through WrenDNS" mark (P1) | 7.14.6 rules 1 to 8 |
| 3 | The new-tab fallback has no URLs or fields | Contract: `launch`, the shell route `#/c-launch/<id>`, `callback`, every parameter, and step-up, re-auth and sign-out without a shell; the ticket by form post, not in a fragment (P5) | 7.14.11 |
| 4 | The keys answer's member list, A's bundle, the token's route list | Contract: `Keys` with `node`, `members` and `status`; any key in the set verifies; the version 1 pairing bundle; the route list with `ended-sessions` and `introspect` | 7.14.2, 7.14.5, 8.12 |
| 5 | Ticket claims: types, presence, time checks | Contract: the claim table, the checks in order, 10 s of leeway on both sides, the nonce's form, the `jti` cache's life; the audience names the companion and the origin is bound by `targetOrigin` and the nonce | 7.14.4 |
| 6 | No message for a failed handoff | Contract: `handoff_failed {code}` with a closed list, the pane's words, no automatic retry | 7.14.8, 7.14.10, S9 |
| 7 | The pre-session: nonce delivery, cookie, limits, two frames | Contract: the nonce by a same-origin `POST`, the binding cookie's attributes, 8 per browser, 60 a minute, several at once; the embed entry static, top-level behaviour, fixed bodies | 7.14.3, 7.14.6, 7.14.7 |
| 8 | Session life: same `sid`, role changes, the poll | Contract: a same-`sid` ticket updates in place; the node lists a `sid` on a role or permission change, disable or delete; the poll is a duty; the `Ended` shape, cursor and 24 hours; `expiring` only warns | 7.14.2, 7.14.6 |
| 9 | No local account for a WrenDNS user | Contract: identities from WrenDNS never count toward a last-admin rule; lasting accounts and tokens are the companion's choice and the preview says what an admin can do; the cost in 7.12 corrected | 7.14.6, 7.12 |
| 10 | Name collisions in audit and ownership | Contract: mark the source wherever an actor is shown or stored; never link by name; the node never reuses a user ID | 7.14.4, 7.14.6 |
| 11 | Step-up against a fresh second-factor rule | Contract: `step_up_at`, `step_up_amr`, the optional `action`, `require_second_factor` and `no_second_factor`, `request_id` echoed, `ticket_refused`; OIDC users re-sign in at the provider (P2) | 7.14.4, 7.14.6, S5 |
| 12 | The companion's own cookie must become `__Host-` | Contract: `__Host-` for every HTTPS session, old name refused there, two cookies refused and cleared, the endpoints HTTPS only | 7.14.1, 7.14.6 |
| 13 | The tenant appears when a home links | Contract: users keyed by (`iss`, `sub`); the tenant checked, recorded on link, a change accepted by the companion's admin; its format (P4) | 7.14.4, 7.14.6 |
| 14 | A licensed companion cannot check its licence; no tenant when unlinked | **Not in v1:** the cloud formats do not exist yet, so version 1 companions register without `product` and the node refuses to enable one with it; the rule for a ticket without `tenant` is written for when it starts | 7.14.13 |
| 15 | A `401` goes to the console's own sign-in | Contract: in embed mode a `401` leads to `reauth`; the helper is published early (T31.18) | 7.14.7 |
| 16 | Message order across three documents | Contract, the proposal adopted: every document posts `hello`; with a nonce it gets `init` then `handoff`, without one `init` only; the iframe's `load` marks a new document; the first `hello` stops the timer; `route_from` in `init` | 7.14.7, 7.14.8, S1, S2 |
| 17 | `reauth` and `step_up` without a nonce | As item 1; a rate-limited `reauth` gets `ticket_refused {rate_limited, retry_after}`; a step-up ticket updates the session and never makes one | 7.14.6, S4 |
| 18 | The embed entry's parameters and `route` | Contract: `route` (path, query and fragment as one value) and `theme`, the limits, an example with a query and a fragment, the companion's check before it moves, top-level behaviour | 7.14.7 |
| 19 | `GET self` has no shape; the bundle is B4's | Contract: `Self` with `frame_origins` and `launch_origins` filtered by the node, `upstream`, `enabled`; the version 1 bundle with `frame_origins`; the error codes a companion tells apart | 7.14.2, 7.14.5 |
| 20 | When `frame-ancestors` widens and narrows | Contract: first start, disabled, removed (`companion_removed`, a 30-day tombstone), unreachable (last good list, no limit), changed (`revoke` sent; the pane's words if it is late) | 7.14.12, S8 |
| 21 | No failure messages under A | As item 6, and `ticket_refused` for the node's refusals; on the first load the shell replaces the frame with its notice | 7.14.10 |
| 22 | The `targetOrigin` for frame-to-shell messages | Contract: before `init`, `hello` once per frame origin with that exact origin, never `"*"`; after `init`, the origin of `init`; the list from `GET frame-origins` | 7.14.7 |
| 23 | Embed mode per document; shared storage | Contract, the proposal adopted: per document from `window.parent`, chrome hidden before `init`, never from a URL value; theme in memory; "Open in new tab" opens the companion's own address | 7.14.7 |
| 24 | Where the registration is kept; fixed headers | Contract: the helper is a file served from the companion's own origin and no inline script is needed; the cost in 7.12 corrected | 7.14.7, 7.12 |
| 25 | The managed record against an existing name; removal | Contract: an identical ordinary record can be adopted; removal still removes the record by default (Q3) but the preview warns and offers to keep it (P3) | 7.14.12 |
| 26 | The order of name, certificate and discovery | Contract: the four steps; discovery connects to the typed address with the name as server name; the node never tells a companion its name; the label-change preview | 7.14.2, 7.14.12 |
| 27 | The fallback's contradictions | Contract: one table per case; no ticket for plain HTTP; `return` checked against `launch_origins`, so no open redirect; the cookie survives the round trip (BT-A9) | 7.14.11 |
| 28 | The manifest's types; the common list | Contract: the manifest table; `request_headers` and `blocked_paths` are stage 2; items 3 and 16 of 8.15 moved to B4, and item 21's redirect clause does not apply to an HTTPS upstream | 7.14.12, 8.15 |
| 29 | A second cookie name on a plain-HTTP listener | Contract: the `__Host-` rule covers every HTTPS session; a plain-HTTP listener keeps its own name and runs no endpoint of this part | 7.14.6 |
| 30 | Health `reason` characters | Contract: `^[a-z0-9_]{1,64}$`, known codes in words, others as text | 7.14.3, 7.14.12 |
| 31 | The fixed 21-day certificate warning | Contract: a third of the lifetime, or `cert_warn_days` per companion | 7.14.12, 7.4 |
| 32 | "Agents" in 7.13 | Contract: 7.13 renamed "API clients under A"; endpoint-agent listeners untouched | 7.13, 7.14.12 |
| 33 | Which menu entry is current | Contract, the proposal adopted: the longest matching page path at a `/` boundary; `/` matches only itself | 7.14.8 |

**Counts:** 32 items written into the contract and 1 not in version 1 (item 14, whose tenant rule is written for when licensing starts). Three of the implementer's proposals were adopted as they were (items 16, 23 and 33), and one was improved (item 2: a local session is replaced only after a click).

**The implementer's size estimate** is in section 7.12.

### 14.2 The second round: the first implementer's findings on section 7.14 (2026-11-29)

The first companion implementer read section 7.14 with its server and console code, with two readers (the server; the console and an attacker). It found 29 of the 33 earlier items answered and 29 new findings, one of them (its 29) refuted by its own checker, so 28 stand. Each now ends in a contract line of section 7.14. None reopens an owner decision: P1 to P5 hold as confirmed, and the node's duplicate-cookie refusal (Q4) stays.

| # | Finding | Outcome | Where |
|---|---|---|---|
| 1 | Rule 4's Continue has no defined request; a failed ticket could cost the local session; the tab flow loses the choice | Only the server ends the local session, inside a successful `handoff`, in the same step that mints the new one. A verified ticket on a local session becomes a pending replacement (5 minutes, single use); `handoff {confirm}` applies or drops it. In the tab the choice is shown on the callback page, where the ticket arrives. P1's rule (a click in the companion's own page) is kept | 7.14.3, 7.14.6 rule 4, S11 |
| 2 | The choice needs names nobody supplies; the launch page has no companion id | The 409 `LocalChoice` carries `label`, `local_name` and the verified `wrendns_name`, so no WrenDNS name is shown before a verified ticket releases it; `pre-session` answers `companion_id` and `label`; `Self` and the bundle carry `label` | 7.14.2, 7.14.3, 7.14.5 |
| 3 | A held ticket dies in 60 s; the retry is rate-limited; a late ticket shows clock words | The pending replacement removes the need to hold a ticket; `ticket_time` is split into `ticket_time` (clocks) and `ticket_expired` (late) | 7.14.4 check 6, 7.14.10 |
| 4 | 120 s must cover a node sign-in; the callback page's failures; the stored `return` | Pre-sessions last 600 s for a tab and for a step-up; the callback page replaces itself with `launch?error=…`, which shows the words and "Start again"; `handoff` returns `return`, and errors carry it | 7.14.6, 7.14.11 |
| 5 | Token rotation and the token codes have no reaction | The header; a table of reactions to `token_rotated`, `token_already_pulled`, `token_invalid` and `companion_removed`; health `pairing_needed`; bundle import and tenant acceptance listed as duties | 7.14.5, 7.14.14 |
| 6 | The poll has no rule when it cannot run; "at most" against "recommended" | A member not polled for 15 minutes ends the sessions it signed, and health says `poll_failing`; the session stores `node`; the maximum is a MUST of 12 hours; `cursor_expired` and `more: true` settled | 7.14.6 |
| 7 | Merging key sets and `Self`, pin rotation, refresh timeout | A member's keys come only from its own answer; `Self` values change only by a majority; next pins announced 24 hours ahead; 2 s per member in parallel, 3 s in all | 7.14.4 check 2, 7.14.5 |
| 8 | Rule 6 cannot be enforced by the server; the framed document load's answer | `WrenDNS-Embedded` and `WrenDNS-Sid` headers on the embedded document's calls, answered 409 `local_session` or `session_changed`; `GET session`; a framed document load with a local session gets 303 to the embed entry; stated as a signal, not a boundary | 7.14.3, 7.14.6 rule 6 |
| 9 | Code lists and fields that are not closed | `bad_request` added; `bad_route` 400 with a server rule; `not_registered` on `handoff` and `callback`; the companion's own role name; `sub` when `name` is absent; `end` ends only this browser's matching session; `Retry-After` on 429; the step-up is accepted and the action decides | 7.14.3, 7.14.6 |
| 10 | Check 9 could never fail after check 8; a wrong check number | The `jti` check comes before the nonce, so a repeated post gets `ticket_replayed`; both stores are shared; references fixed | 7.14.4 |
| 11 | The duplicate-cookie rule gives a sibling a lasting lockout at the companion | The companion reads only its `__Host-` cookie and ignores the rest | 7.14.6 |
| 12 | The callback reflects input; the IPv6 limit; no launch origins in the bundle; the actor mark | The ticket checked by pattern and size, HTML-escaped; IPv6 by /64 and no eviction when full; `launch_origins` and `shells` in the bundle; a source field apart from the name and the mark refused in local names | 7.14.5, 7.14.6, 7.14.11 |
| 13 | The launch page has no companion id | As item 2 | 7.14.3 |
| 14 | Rule 4's names and order | As items 1 and 2 | 7.14.6 rule 4 |
| 15 | A 120 s pre-session is too short for human steps | As item 4; a document waits at most the pre-session's life | 7.14.6 |
| 16 | `hello` against the `load` event; a second `hello` | A `doc_id` in every message; `hello` repeated until `init` and treated as one; `load` only starts the timer | 7.14.7, 7.14.8, S2 |
| 17 | Rule 6 without a signal or a document | As item 8; the embed entry is the only document that shows the choice in the pane | 7.14.6 rule 6 |
| 18 | A step-up in the tab can be started by any link | A step-up needs a pending step-up record made by a same-origin request with a live session; the ticket's action must match it; `launch` refuses `step_up=1`; the tab's dialog shows fixed words; the page returns to a view and the action is done again. The frame uses the same record | 7.14.6, 7.14.11, S5 |
| 19 | No `return` for a tab whose session was made in the pane | `Self.shells` per member; the tab uses the first launch origin of the session's `node` | 7.14.2, 7.14.11 |
| 20 | The duplicate-cookie rule against the plain-HTTP listener; lockout | As item 11 for the companion. The node's rule stays (Q4); its refusal clears each name for each parent domain and path prefix, so it never locks a browser out; repeated planting is the stated flood residual (BT-A12) | 7.14.6 |
| 21 | A signed-out user keeps the session through a poll outage | As item 6 | 7.14.6 |
| 22 | `ticket_refused` codes not closed; no frame timeout; `rate_limited` recovery | A closed list mapping every node refusal; sent within 10 s, `node_unreachable` otherwise; the frame waits at most the pre-session's life; on `rate_limited` the document keeps its state and retries once; one `reauth` for many 401s, per frame element; the contract number rule | 7.14.8, 7.14.10 |
| 23 | "Open in a new tab" from the frame opens a sandboxed tab | The sandbox is kept as decided, with the reason; `open_tab` makes the shell open a normal tab; tabs opened from the frame stay sandboxed, stated (BT-A13) | 7.14.7, 7.14.8 |
| 24 | `init.route` for a later document; the kept scheme at top level | A document never navigates on `init.route` and posts `navigated` after `init`; the kept scheme is read only when framed | 7.14.7 |
| 25 | Another WrenDNS user replaces the session under an open pane | `sid` in the `handoff` answer and `GET session`; `session_changed`; S12; `end` matches `sid` | 7.14.3, 7.14.6, S12 |
| 26 | Small contradictions | Check number fixed; times rule names its exceptions; the callback page called generated, its ticket validated and escaped; `bad_route` 400 | 7.14.1, 7.14.3, 7.14.11 |
| 27 | Consumption by another browser; limits by address | A nonce of another binding consumes nothing; IPv6 by /64; a full store refuses the busiest address | 7.14.4 check 8, 7.14.6 |
| 28 | An encoded dot passes the `.well-known` rule | The path is decoded once and lower-cased before the test; the server answers 404 for a non-literal contract path | 7.14.3, 7.14.7 |
| 29 | `frame-ancestors 'none'` on single-page views (refuted by its checker) | Its residual taken: rule 5 in two parts, the header on document loads and no such views in an embedded document, with what the conformance tests check | 7.14.6 rule 5 |

**Counts:** 28 standing findings, all written into the contract, none left out of version 1; the refuted 29th also led to a clearer rule 5. No new rule of consequence: the pending replacement is how P1 works, the pending step-up record refines P2 without changing what it says, and the node's cookie clearing implements Q4.

### 14.3 The third round: changes only (2026-11-29)

The first companion implementer read the second round's changes (one reader on buildability, one as an attacker). All 28 resolutions were present and nothing blocked building. Seven points remained, in 11 entries; one entry (its 6) was refuted by its own checker, and its clarifying clause was written anyway. None changes what the owner confirmed in P1 to P5.

| Point (entries) | Finding | Outcome | Where |
|---|---|---|---|
| 1 (11) | **Attack:** a pending replacement outlived a sign-out, disable or demotion; Continue then minted a session the poll would never end | The companion remembers each `ended` entry for 15 minutes and refuses to mint or update for that `sid` from a ticket with `iat` at or before `at` (check 11, `session_ended`); ended entries, a disable, a removal and a failing poll also drop pending replacements and pending step-up records; the poll runs while any pending record exists. The memory covers a ticket in flight and a role change mid-window too | 7.14.4 check 11, 7.14.6, 7.14.12 |
| 2 (2) | The pending replacement had no id; a second ticket could make Continue confirm someone else | A `pending` id in `LocalChoice`, required in the confirm; a newer ticket replaces the older pending one; a stale id gets `nothing_pending`; `keep_local` answers 204; a passed `session_exp` gets `ticket_expired` | 7.14.3, 7.14.6 rule 4, S11 |
| 3 (1, 7) | A tab step-up with an `action` could never pass check 10 | The companion takes the action from its own pending record; the claim is compared only when present; the tab's URL carries no action, so no link can choose one | 7.14.4, 7.14.6 |
| 4 (3, 9) | Rules 4 and 6 disagreed on which document shows the choice | On 409 `local_session` an application document replaces itself by the embed entry with its route; only the embed entry and the callback page post a ticket that can yield `LocalChoice`; after `nothing_pending` the entry reloads itself | 7.14.6 rules 4 and 6, S12 |
| 5 (4) | The binding cookie died with a 600 s pre-session | The binding cookie lives 30 minutes, refreshed on `pre-session` and `handoff`; an ended pre-session is remembered 10 minutes, outside the 8 and the 10,000 | 7.14.6 |
| 6 (5, 8) | `GET session` had no Origin rule | Refuse on a foreign `Sec-Fetch-Site` or `Origin`, allow an absent `Origin`, `no-store`, no CORS; `companion_id` and `label` in the answer; the other `GET`s checked; the embedded headers never apply to contract paths | 7.14.1, 7.14.3, 7.14.6 rule 6 |
| 7 (10, and refuted 6) | A ticket from a member whose poll is failing | `handoff` refuses it with 503 `poll_failing`, and at once in `pairing_needed`; the 15 minutes count from the later of the last success and the first live record from that member, which is polled at once | 7.14.4 check 11, 7.14.6, 7.14.10 |

**Counts:** 7 points, all written into the contract; no new rule of consequence for the owner.

## 15. Earlier reviews (section numbers and questions as in the fourth version)

Each finding was checked against the second version of this document and against the code on `main` of 2026-11-28. All are applied; none is rejected.

| Finding | Checked | Where it is handled |
|---|---|---|
| **H1** COOP and Fetch Metadata do nothing on a plain-HTTP UI | Right: both are tied to a secure context by their standards; the default UI is plain HTTP on 8053 (`docs/running.md`; `server.rs` serves `http::serve` without `[api] tls`) | The HTTPS rule (7.10); authorisation never rests on Fetch Metadata (7.3, 7.4, 7.10); BT7, BT15 and BT19 on H and X origins; Q2 |
| **H2** The sandbox header is a test property, not a construction; `script-src 'self'` matches `/c/` | Right: `security_headers` and HSTS use `insert` (`ui.rs`, `api_tls.rs`), the fallback serves the UI for any unknown path (`lib.rs`), and the CSP's `'self'` covers every path | `/c/` dispatched before the router, the `Sealed` type and `seal()` last (7.6); the narrowed `script-src` and `style-src` (7.10); BT16 and `api_906_seal_end_to_end` |
| **M1** The pass is a bearer credential and leaks | Right: the companion receives `WrenDNS-Prefix`; top-level visits were not refused; `<meta name="referrer">` overrides the header; CSP reports carry URLs | Top-level and unlisted `Sec-Fetch-Dest` refused, the pass bound to the client address, a new pass per frame load, 1 hour at most, revoked on leaving (7.3); `report-uri` and `report-to` removed (7.6); the residual stated (6, 7.2, 10); BT20, BT21 |
| **M2** Dot segments and `Location` leave the prefix | Right: the shell's rules did not ban dot segments, the browser resolves them before the node sees them, and "a relative reference is kept" admitted `//host` | The shell resolves with `new URL` and checks the prefix (7.3); `Location` resolved with a WHATWG parser and checked (7.6); `/api/v1` refuses frame-like `Sec-Fetch-Dest` (7.10); BT17 |
| **M3** Availability | Right: popups can outlive the pane; 6 streams per tab could fill the relay's 32; the browser leg runs on `wrendns-rt` (`main.rs`) | 3 in flight per pass with an immediate 503, bytes per companion, 12 relayed streams for `/c/` and 4 per pass, the pass ended on leaving, DoT and DoH p99 benchmarked (7.7) |
| **M4** A removed member keeps signing | Right: the companion fetched the JWKS from any address in its fixed list | The member list in the JWKS answer, fetches only from current members, the `kid`-to-`node` check, token rotation and a signed revocation push (7.5) |
| **M5** The agent path's role is the owner's, not capped by the token | Right | `companion:<id>:<max role>`, the lower role sent (7.12); Q5 |
| **M6** "The node only answers for its own names" is false | Right: nothing in `wrendns-api` checks `Host` | `frame-ancestors` from the node's shell origins, 421 for any other `Host` under `/c/` (7.6) |
| LOW: loopback upstreams | Right | A valid manifest required and a warning (7.2) |
| LOW: `/mcp` and the old cookie name | Right: `/mcp` uses the same sign-in middleware; `presented` accepts `telltale_session` (`auth/routes.rs`) | The gate and CORP cover `/mcp`; the duplicate-cookie rule counts both names (7.10) |
| LOW: proxy details | Right | `Content-Length` computed (7.4); the pool keyed by companion, upstream and pin (7.7); `%2e`, `;` and `//` refused (7.3); override headers denied (7.2); `multipart/x-mixed-replace` refused and XSLT, SVG and PDF tested (7.6, BT16) |
| LOW: "only node-origin pages in its frame" overclaims | Right: the companion's document has no `frame-src` from the node | Restated: the shell's frame holds node-origin URLs; the companion's document may nest anything (4.1) |
| LOW: companions on several clusters | Right | Users keyed by (`iss`, `sub`) (7.5, 7.15) |
| LOW: passes live on one node | Right | `pass_expired` and `reauth` on another node; nothing sticky (7.3, 7.14) |
| LOW: BT13 may be wrong in Chrome | Plausible: Chromium partitions connection pools; not known for an opaque frame | BT13 is now a measurement, low confidence (5) |
| Browser claims: wrong or unproven | Right | BT14 limited to secure contexts and BT15 added; "never in a referrer" withdrawn (4.2, 7.6); the `/api/v1` dependence on `SameSite` stated (4.2); the escaped popup's origin (BT18); cookies on `EventSource` and frame-started navigations (BT2) |
| Missing tests | Right | BT2, BT7 and BT9 on H; BT15 to BT21; `api_906_seal_end_to_end` (5; T31.19, T31.21) |

**Browser behaviours still not certain** after this version: COOP and Fetch Metadata on a page whose self-signed certificate warning was passed (BT19, medium); the origin of an escaped `about:blank` popup (BT18, medium); cookies on `EventSource` and on navigations the frame starts (BT2, medium); how Chromium pools connections for an opaque cross-site frame (BT13, low); downloads from the opaque frame in Firefox and Safari (BT4, medium); clipboard write from the opaque frame (BT11, medium-low).

### 15.1 The recheck of the third version

A verifier checked the third version against the review and the code. Each item was checked again here, against the code on `main` and `docs/design/hosted.md`.

| Item | Checked | What changed |
|---|---|---|
| LOW (still open): passes live on one node | Right for a front end that spreads one browser's connections over several nodes (a round-robin proxy). Wrong in one detail: the chart's API Service selects only the controller's `api` port, so resolver pods serve no console today (`services.yaml`, `server.rs`); this design's claim that they "also serve the UI" is withdrawn | Such a front end must keep each browser on one node; the pass carries a node tag and another node answers `pass_other_node`, so the pane shows a clear message, never a loop; `sessionAffinity: ClientIP` if the chart ever serves the UI from several pods; a round-robin proxy case in the three-node check (7.3, 7.14; T31.26). A pass verifiable on every member was not taken (7.14) |
| Owner input (d): the hybrid contradicts `hosted.md` | Right: names under `<slug>.<suffix>` resolve only to nodes, every node's certificate covers `*.<slug>.<suffix>`, and managed names on `<slug>-dev.<suffix>` already exist (paid) | Section 4.4 rewritten: the companion on a managed `-dev` name, cross-site with the UI, the same-site cost dropped, the real new cloud work listed (the helper's CSR path for a key the node does not hold, renewals, CT and the log for the name, a `spec/14` change for remote use). The recommendation against stands |
| Medium: 3 in flight per pass breaks page loads | Right: parallel module, style and font fetches are not retried | 6 per pass with a 2 s wait before 503; 12 per companion and 24 per node; SSE counted apart; 6 per pass on the relay; BT22; memory cap about 6 MiB (7.7) |
| Medium: the dispatch skips the router's middleware | Right: `only_allowed` is a router layer (`crates/wrendns/src/http.rs`) | The dispatch applies the allow-list and the relay's refusals itself, sealed; the agent path uses the existing token verifier; a test from a refused address gets 403 (7.6, 7.12) |
| Medium: the revocation push can be forged by the removed member | Right: its key was still in the set when the push arrived | The push is an empty hint; the companion takes a new member list only from a majority of the members it knows; the token is pulled, never pushed; two-member clusters need a new pairing bundle (7.5, 7.15) |
| Medium: the client-address binding fails on dual-stack and behind proxies | Right | The address is `remote()`; IPv6 by /64; the pass accepts the session's recent addresses (at most 4); the untrusted-proxy case stated and shown on the card; BT21 on a dual-stack host; the preview reworded (7.2, 7.3) |
| Low: the shell CSP from `Host` | Right: a `Host`-rewriting proxy would break the UI | The origins come from the shell-origin list; unlisted or unlisted-proxy requests keep today's CSP; nothing under `/assets/` redirects; stated as defence in depth; a test behind a `Host`-rewriting proxy (7.10) |
| Low: loopback and a same-host plain-HTTP proxy | Right | Loopback defined as a loopback peer equal to `remote()` with no forwarding header; the pass request's `Sec-Fetch-Site` named as the check that the browser saw a trustworthy origin (7.3, 7.10) |
| Low: entitlement details | Right: ADR-1062 point 1 forbids a platform signature from authorising a configuration write | Entitlements kept as replicated platform state like the cloud state, never configuration; "reached the cloud" proven by a timestamp statement; the node's bounds cap the statement's graces; manifest expiry and the early-cancellation residual stated; needs 9 and 10 added (7.18) |
| Low: the confirmation window's listener dispatches `/c/` | Right | It answers `/c/` with a sealed 404 (7.6) |
| Nit: "the scheme"; the browser floor | Right | "The theme" (the pass request's field is now `theme`); the floor Chromium 83, Firefox 90, Safari 16.4 in the design, the contract and the user docs (7.3, 7.15) |

None was rejected. B4 stays the recommendation, with the same requirement of a family install: HTTPS on the node's UI.
