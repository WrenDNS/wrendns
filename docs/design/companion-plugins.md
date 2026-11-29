# Companion pages in the WrenDNS shell — design

Status: design only, Proposed 2026-11-28 (ADR-1121). Nothing here is built, and no node code is written before the owner accepts this design. The choice of embedding (section 4) is the owner's to make; this page recommends one and marks what changes if the owner picks another. Requirement ID API-906 is reserved for the new row (free on `main` on 2026-11-28; recheck when the row is written). GitHub issues #197 (an extension model) and #195 (HomeXDR) describe the need.

## 1. The need

The owner wants one place to work from: companion products that run as separate programs, often on other machines, show their pages inside the WrenDNS interface, with the WrenDNS menu still visible. The first is the CMDB companion (ADR-1118, `docs/design/cmdb-companion.md`). The next is an XDR whose console is React today and Svelte later. Third parties come after that.

The XDR side asked for these. They are weighed here, not taken as demands:

- several companions registered at run time (name, icon, menu section, address, health), with no node release per companion;
- no companion code in the node's bundle;
- a presentation that does not care which framework the companion uses;
- one sign-in: ADR-1118's companion grant, generalised, carrying the user and the role (the XDR has viewer, analyst and admin; the node has viewer, operator and admin);
- deep links: a node URL that lands on a given companion page several levels deep;
- DNS keeps working when a companion is down or slow, and the menu shows the companion as unavailable;
- a documented public contract;
- theme tokens, so a companion can match the node.

## 2. The owner's decisions this design follows (binding)

1. Design now. Node code only after the owner accepts the design.
2. The embedding and trust choice is not made. This design compares the options with their risks and puts the choice to the owner with a recommendation (section 4).
3. One mechanism for all companions. The CMDB companion is its first user, and ADR-1118's new-tab nav link is replaced by it. This amends an accepted record; the owner approved the amendment on 2026-11-28.
4. An admin registers any companion by its address, in a guarded step. The contract is public so third parties can build to it. WrenDNS vets and lists nothing.

The project rules that bind the design: the image-size gate (25 MiB per architecture, ADR-916), the memory gates (32 and 128 MiB RSS, ADR-1031) and the UI bundle budget (512 KiB gzipped, `ui/scripts/postbuild.mjs`) are hard; every config and API item ships with its UI control; a change that weakens a security header is a weakening and goes through the guarded path (ADR-914, ADR-956); nothing a companion does may delay or break DNS (CLU-004, `spec/02` §8); the UI is served by every node of a cluster, and also through the cloud relay under another origin (ADR-1116, `spec/14`).

## 3. What exists today (checked on `main`, 2026-11-28)

- **The node's headers.** `crates/wrendns-api/src/ui.rs` has one `pub const CSP`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. There is no `frame-src`, so `default-src 'self'` governs frames and a cross-origin frame is blocked. `security_headers` also sets `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. There is no COOP, CORP or Permissions-Policy. The test is in `crates/wrendns-api/src/tests.rs`.
- **The session.** The cookie is `wrendns_session=…; Path=/; HttpOnly; SameSite=Strict; Max-Age=…`, plus `Secure` on HTTPS (`auth/routes.rs`, `session_cookie`). No `__Host-` prefix and no `Domain`. Every non-GET request on a session needs `X-CSRF-Token`, and `GET /api/v1/auth/status` hands that token back. The UI keeps it in memory (`ui/src/lib/api.ts`).
- **The sidebar.** `ui/src/App.svelte` has one hard-coded `pages` array of `{path, label, page, icon, section}`. Sections come from that array. The current page is an exact match on the path. The CMDB entry is `{ path: '/cmdb', … section: 'Devices' }`.
- **Routing.** Hash routing (`ui/src/lib/router.svelte.ts`: `#/path?query`). The server only serves `/`.
- **Icons.** `ui/src/lib/components/Icon.svelte` holds the sidebar's icon names (`cmdb`, `inventory`, `router` and others).
- **Theme.** `ui/src/brand.css` defines `--brand-*`, `--type-*`, `--space-*` and `--radius-*`; dark mode follows `prefers-color-scheme` unless `data-theme` forces a scheme.
- **The bundle.** A build of `main` on 2026-11-28 gives 489.6 KiB gzipped of 512, so 22.4 KiB are left. The in-node CMDB page is 11.7 KiB of that (its JS and CSS chunks); it leaves the node with T31.13.
- **Guarded changes.** `crates/wrendns-config/src/guarded.rs` holds the rows (`Row {id, label, paths, mode, proof, weakens, test_only}`), with the modes `window`, `immediate`, `staged` and `action`. A weakening is marked red and needs a sign-in within the last 10 minutes. Agents and MCP are refused every `/api/v1/guarded*` path. Every row today covers a node-local section (`api`, `listen`, `cluster`, `node`, `watchdog` and the rest of `NODE_LOCAL` in `crates/wrendns-config/src/shared.rs`). No row covers shared configuration yet.
- **Shared configuration.** Replicated as a change log through the primary (`spec/12` §4). In a mixed cluster the primary does not emit a feature the oldest member lacks (`spec/12` §9); new shared kinds wait until every member announces the feature in its Hello (CLU-010; API-905 is an example).
- **Secrets.** Encrypted at rest under a per-node key (OPS-014). Node-managed entries replicate references only, never secret values (`spec/12`, ADR-968). There is no mechanism that copies a private key to every member.
- **Crypto and HTTP already linked.** `ring` is a direct dependency of `wrendns-api` (Ed25519 signing is in it). The OIDC code has a JOSE reader with `EdDSA` and Ed25519 JWKs (`auth/oidc/jose.rs`). A hyper client with rustls is in the tree (`wrendns-filter` downloads lists with it). `arc-swap` is a dependency of `wrendns-api`.
- **The relay.** The relayed UI is at `https://<slug>.<suffix>` and `https://<node>.<slug>.<suffix>` by SNI passthrough, TLS ending on the node (`spec/14` §6.1). A relayed stream is never on the LAN, and guarded settings, secrets and token management are refused over it unless the node opts in (`docs/design/hosted.md`, "How the node treats a relayed stream").
- **ADR-1118 today.** People sign in to the companion through the node with a short-lived Ed25519 assertion (60 s, audience the companion's id, the user, the role and ADR-1049 permissions); agents send node API tokens to the companion, which checks them with `GET /api/v1/auth/me`; with `[cmdb_feed] companion_url` set, Devices → CMDB is a link that opens a new tab (`docs/design/cmdb-companion.md` §7.3 and §7.4). None of it is built: there is no companion-grant code in `crates/` or `ui/`.

## 4. The embedding options

Three ways to show a companion page:

- **A. An isolated frame from the companion's own origin.** The shell draws an `<iframe>` whose `src` is the companion's own HTTPS address. The node's CSP allows frames from registered companion origins only.
- **B. The node proxies the companion under a path of its own origin**, such as `/c/<id>/`. B1 shows that path in an ordinary frame. B2 shows it in a sandboxed frame without `allow-same-origin`, and every proxied response also carries `Content-Security-Policy: sandbox …`, so the page has an opaque origin even when opened directly.
- **C. A menu link that opens the companion in a new tab** (ADR-1118 today).

### 4.1 Comparison

The worst case assumes the companion is hostile: compromised, or a hostile address that an admin was talked into registering.

| | A: isolated frame | B1: proxy, plain frame | B2: proxy, sandboxed frame | C: new tab |
|---|---|---|---|---|
| **What the user sees** | The page inside the shell; the menu stays. | Inside the shell; the menu stays. | Inside the shell; the menu stays. | A separate tab; no WrenDNS menu. |
| **What a hostile companion can do** | Draw anything in its own pane, including a fake sign-in or a fake confirm. Learn who opens it (user, role, permissions) through a 60-second grant bound to it alone. Open popups, which show their own address bar. Use the node only through the scopes its token was given (none by default). | Everything the viewing user can do. Its script runs on the node's origin: it reads `csrfToken` from `GET /api/v1/auth/status`, then makes every write the user may make, guarded changes included when an admin signed in within 10 minutes. It can read `localStorage` and a guarded confirm link if one is open. Full takeover. | About what A allows, if every rule below holds: the proxy strips `Cookie`, `Authorization`, `X-CSRF-Token` and `x-confirm-token` from requests and `Set-Cookie`, `Service-Worker-Allowed`, `Clear-Site-Data` and `Refresh` from responses, and `/api/v1` refuses `Origin: null`. One missed header or path, or a response without the sandbox header, gives B1's takeover. | Draw anything in its own tab, which shows its own address. Learn who opens it through the grant. |
| **What it cannot do** | Read the node's DOM, cookies, CSRF token, confirm tokens or storage (same-origin policy). Write to the node as the user (a write needs `X-CSRF-Token`, which forces a CORS preflight the node never answers). Navigate the WrenDNS tab (no `allow-top-navigation`). Frame the node (`frame-ancestors 'none'`). Touch DNS. | Nothing is out of reach that the user can reach. | Read node cookies or storage while the sandbox holds. | Same as A. |
| **Cost to the companion** | Send `frame-ancestors` with the shell origins; answer a small message handshake; keep its embedded session without third-party cookies (Safari blocks them; Firefox partitions them). About a day's work for a React console with the reference helper. | Work under a path prefix: absolute asset and API paths break; WebSockets and uploads need proxy support. | B1's costs, and: no `localStorage`, `sessionStorage`, IndexedDB, cookies or service workers (they throw or fail in an opaque origin), and its own API must accept `Origin: null`, which every sandboxed document on the web sends. Most SPAs break. | Nothing new; it is a normal web app with a sign-in redirect. |
| **Cost to the node** | A CSP built from the registry, a grant endpoint, a health probe, a pane component. No companion traffic passes through the node. About 4 to 6 KiB of bundle (section 6.15). | A streaming HTTP and WebSocket proxy with body, time and concurrency limits, in the process that answers DNS, against the 25 MiB and 32/128 MiB gates. Companion code also falls under the node's `script-src 'self'`, so any HTML-injection bug in the node gains a script host: in effect a CSP weakening. | B1's proxy, plus the header rules, plus an `Origin: null` rule on `/api/v1`. | Almost nothing: a link. |
| **In a cluster** | Every node builds the same `frame-src` from the replicated registry. The companion must list every node origin in `frame-ancestors`. A grant from any node verifies (section 6.6). | Every node proxies; each node needs a route to the companion. | As B1. | The link is the same on every node. |
| **Through the cloud relay** | The shell origin is a relay name. A LAN-only companion is out of reach of a remote browser, so the menu shows "On your network only" with a new-tab link. A companion with its own public name can be framed if the admin allows it for the relay. | Works remotely, because the bytes come from the node. That makes the companion reachable from the internet through the node, which `docs/design/hosted.md` refuses for comparable surfaces, and it spends the relayed UI stream budget. | As B1. | The link points at a LAN address and fails remotely, as A does. |

### 4.2 Facts behind the table (confidence noted where it is not certain)

- **`allow-scripts` with `allow-same-origin` is safe in A** because the frame's origin is the companion's, never the node's. The known sandbox escape needs the frame to share the parent's origin. Registration refuses a companion origin equal to any node origin (high confidence).
- **Cookies are not isolated by port** (RFC 6265 §8.5). A companion on the same host name as a node receives the node's `wrendns_session` cookie on every request it gets from that browser. It can then read the CSRF token from `/api/v1/auth/status` with that cookie, server side, and act as the user. This is a full session takeover under A and C alike, and it is possible today with ADR-1118's link. Section 6.2 refuses it. Different host names for the same IP address are safe, because cookies key on the host name (high confidence).
- **SameSite.** The session cookie is `Strict`, so a request the companion's page starts toward the node carries it only when the two are same-site (same registrable domain, or the same IP address on another port). Even then, CORS stops the companion reading the answer and the CSRF rule stops writes. What remains is timing leaks from blind GETs, which hardening H1 and H2 close (section 6.10).
- **Third-party cookies in a frame.** Safari blocks them (ITP; high confidence). Firefox partitions them per top-level site (high confidence). Chrome still sends them by default after Google dropped the deprecation, but not in Incognito or when the user blocks them (medium-high confidence). `Partitioned` (CHIPS) cookies work in Chrome and Firefox; Safari's support is recent (medium-low confidence). Hence the contract: an embedded session lives in memory, renewed from grants, and never depends on a cookie.
- **Mixed content.** An `http://` frame inside an `https://` page is blocked in every current browser (high confidence). The relayed UI is always HTTPS.
- **Chrome's Local Network Access** may prompt or block when a public origin (the relay) frames a private address (low-medium confidence for frames; the feature is still changing).
- **`frame-ancestors` overrides `X-Frame-Options`** in current browsers when both are sent (high confidence). `postMessage`'s `event.origin` is set by the browser and cannot be forged (high confidence). A message sent with an exact `targetOrigin` is not delivered if the frame has navigated to another origin (high confidence).
- **CSP `sandbox` as a response header** sandboxes the document even when it is opened at top level (medium-high confidence). B2 relies on it.

## 5. Recommendation (the owner's to accept or overturn)

**Recommended: A, with C as the fallback inside the same entry. B is rejected.**

Reasons:

1. **A's worst case is small and can be stated exactly** (table, row "What a hostile companion can do"). It rests on the browser's same-origin policy, which WrenDNS does not have to get right itself. B's safety rests on the node's proxy stripping the right headers on every path forever; one mistake is a full takeover. Under decision 4 nothing is vetted, so the worst case is the case to design for.
2. **A costs the node least.** No companion bytes pass through the node, so a slow or busy companion costs the node nothing. B puts an HTTP proxy in the DNS process, on a Pi, against hard image and memory gates.
3. **A works with ordinary companion code.** A React or Svelte console keeps its storage, its routing and its own API. B2 breaks most of them.
4. **C alone does not meet the need** (no menu around the page), but it is the right fallback: the shell switches to it, per entry, wherever a frame cannot work (an HTTP companion on an HTTPS node, a relay origin the companion does not allow, or a frame that does not answer).

What A gives up: a LAN-only companion cannot be shown through the cloud relay. The menu says "On your network only". A companion with its own public name, allowed for the relay by a guarded step, works remotely. A relay-carried companion name (`<companion>.<slug>.<suffix>`) is a possible later item for the broker team and is outside this design.

If the owner picks **C only**: sections 6.3 to 6.5, 6.11 and the CSP change in 6.10 are dropped; registration, the grant, roles, health and the contract stay, with the tab launch of section 6.6.2 as the only sign-in. If the owner picks **B2**: section 6.16 lists what changes. Each later section marks its B and C differences with **[if B]** and **[if C]**.

## 6. The design under option A

### 6.1 Overview

- A **companion registry** in shared configuration: `[[companion]]`, at most 16 entries, replicated to every node.
- **One guarded row**, `companions`, for adding an entry and for every change that widens what a companion gets.
- A **CSP built from the registry**: `frame-src` lists the exact origins of the enabled frame-mode companions. Nothing else in the node's headers changes.
- A **shell route** `#/c/<id>/<path>` that draws one generic pane component with the companion's frame, under the WrenDNS header and beside the WrenDNS menu.
- A **message protocol** between shell and frame over a `MessageChannel`: hello, init, grant, theme, route, navigated, open-node, signed-out.
- **The companion grant v1**: a compact JWS (EdDSA) that the shell asks the node for and hands to the frame. It carries the user and the node role, lives 60 seconds and is single use.
- **Per-node grant keys**, published to companions as a JWKS.
- **A companion token** per companion, for its calls to the node, refused by every other part of the node's API.
- **Health probes** off the DNS path, and menu states for a companion that is down or out of reach.
- **A public contract**, `docs/companions/contract-v1.md`, with a small reference helper that is never in the node's bundle.

### 6.2 Registration

#### Record fields (`[[companion]]`)

| Field | Rule | Default |
|---|---|---|
| `id` | `^[a-z][a-z0-9-]{1,31}$`, unique. Used in the route, the grant's audience and the token. | required |
| `origin` | `https://host[:port]` only (see HTTPS below). No path, user info, query or fragment. The host is checked with the `[api] public_url` rules of ADR-1116 point 7. Refused: loopback, link-local, the cloud metadata addresses, and **any host name equal to a member's announced or public host, an `[api] listen` host, or a relay name** (section 4.2, cookies and ports). | required |
| `label` | 1 to 32 printable characters, shown as text. Must not equal a node page's label. | the manifest's `name` |
| `icon` | A name from the node's icon set (`Icon.svelte`). Never an image the companion supplies. | `inventory` |
| `section` | A sidebar section that exists, or `Companions`. | the manifest's hint if valid, else `Companions` |
| `pages` | At most 8 menu entries `{id, label, path}`; `path` starts with `/`, at most 256 bytes. | the manifest's `pages` |
| `presentation` | `frame` or `tab`. | `frame` |
| `min_role` | `viewer`, `operator` or `admin`: below it the entry is hidden and the grant refused. | `viewer` |
| `claims` | Which optional claims the grant carries: `name`, `email`. | `["name"]` (owner decision Q7) |
| `scopes` | Node scopes for the companion's token, from a closed list (`companion:self` always; feed scopes such as `cmdb:observe`). Never a write scope in v1. | `[]` beyond `companion:self` |
| `allow_relay` | Whether grants and frames are offered when the shell is reached through the cloud relay. | `false` |
| `callback` | The path of the companion's tab sign-in page, from the manifest. Same origin. | `/.well-known/wrendns-companion/v1/callback` |
| `enabled` | Off keeps the entry but removes it from the menu, the CSP and grants. | `true` |

Generated, never typed: the companion token (shown once), `created_by` and `created_at`.

**HTTPS.** Recommended rule (owner decision Q2): a companion origin is `https://`. An `http://` origin is accepted only when every node origin of the cluster is HTTP too, is limited to `presentation = "tab"`, and is a weakening. Reason: anyone on the path to an HTTP companion can run script in its origin and so receives every grant meant for it.

**Same host.** For the CMDB companion installed on the same machine as a node, the install guide gives it its own name, and WrenDNS can serve that name itself (Names on your network). For example the node at `https://pi-01.example.net:8443` and the companion at `https://cmdb.example.net:9443`, both on `192.0.2.10`. The shell also checks at run time that the companion's host is not `location.hostname`, and falls back to a plain warning if it is.

**[if C]** `presentation` is always `tab`; the CSP is not touched. **[if B]** `origin` becomes the upstream address the node proxies to, and the same-host rule is replaced by the proxy's header rules.

#### Where it is stored and how it replicates

`[[companion]]` is shared configuration, written through the primary like other shared settings (`spec/12` §4), so every member has the same registry, menu and `frame-src`. Node-local overrides (CLU-006) cannot add or change entries. In a mixed cluster the first write waits until every member announces the `companions` feature in its Hello (CLU-010); an older member never receives the section.

#### The guarded step

The row is `Row { id: "companions", label: "Companion pages", paths: &["companion"], mode: Immediate, proof: None, weakens: companion_widened }`. It is the **first guarded row over shared configuration**: the preview and the typed phrase happen on the node the admin uses, and the write goes through the primary like any shared write (if the primary is out of reach, 409 `primary_unreachable`, as today). The build task records this as a new row kind in its ADR note.

`companion_widened(old, new)` is true when an entry is added; when `origin` changes; when `presentation` goes from `tab` to `frame`; when `allow_relay` turns on; when `claims` or `scopes` gain an item; when `min_role` is lowered; or when `enabled` turns on. Weakening means a red mark and a sign-in within the last 10 minutes. Removing an entry, disabling it, renaming its label or moving it to another section never weakens anything and is an ordinary admin write.

The preview states, in plain words, what the companion will get:

> CMDB at https://cmdb.example.net:9443 will be shown inside WrenDNS on every node. Everyone who opens it is identified to it: user ID, user name, role and permissions. It can show anything in its pane. Its token can read: device observations. It is not offered through the cloud relay.

Registration and its changes are refused to agent tokens and MCP (as every guarded path is) and over the relay unless the node's relay opt-in for guarded settings is on (`docs/design/hosted.md`). Audit actions: `companion.registered`, `companion.changed`, `companion.removed`; grants are counted per companion as a metric, not audited one by one.

#### Discovery

The admin types the address. `POST /api/v1/companions/discover {"origin"}` (admin session, CSRF) makes the node fetch `GET <origin>/.well-known/wrendns-companion/v1/manifest` once, on the management runtime: GET only, no redirects, no cookies, 2 s timeout, at most 16 KiB, TLS checked against WebPKI or a CA the admin pins in the form. The answer returns the parsed manifest, the TLS leaf's SPKI SHA-256 and the resolved addresses, for the preview. The manifest is untrusted input: labels are text, length-capped, and an icon hint is mapped to a node icon name or dropped. A companion without a manifest can still be registered by hand.

#### The pairing bundle

After apply, the card shows once: the companion `id`, the cluster ID, the token, the node origins (shell origins), the current JWKS and, for a node with a self-signed API certificate, its CA fingerprint. The companion's admin pastes it into the companion, or the companion fetches the parts it can from `/api/v1/companions/self/*` later (section 6.7).

#### The UI and API

- **Settings → Companions** card: the list with state, origin, presentation and last health; Add (address, discover, preview, apply through the existing guarded confirm), Edit, Disable, Remove; the pairing bundle and Rotate token; the shell origins the companion must list, with a warning when the browser's current origin is not among them. Help topic `companions` and Playwright tests.
- API: `GET /api/v1/companions` (viewer and up: the menu's view, without tokens); `POST /api/v1/companions/discover` (admin); the guarded preview and apply at `/api/v1/guarded/companions`; `PATCH /api/v1/companions/{id}` for fields that never weaken; `DELETE /api/v1/companions/{id}` (admin, audited; removes the CSP origin on every node at the next config apply and revokes the token); `POST /api/v1/companions/{id}/token` (admin, rotate). The read is also an MCP tool, `list_companions`; nothing that writes is.

### 6.3 The menu and the shell

`GET /api/v1/companions` returns, per enabled entry the user's role reaches: `{id, label, icon, section, origin, presentation, pages[], state, reason, checkedAt}` and once `shellOrigins` (section 6.12). The shell adds one menu link per page to the given section, after the built-in pages, with a small companion mark and the state. The static `pages` array stays as it is; `current` gains one prefix match for `/c/`.

The pane (`CompanionPane.svelte`, one component for all companions) has a strip the frame cannot cover: the companion's label, its origin in text, the state, and an "Open in new tab" link (`rel="noopener noreferrer"`). Under the strip, the frame fills the content area and scrolls inside itself:

```html
<iframe src="https://cmdb.example.net:9443/ci/ci_0123…"
  sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads"
  allow="clipboard-write" referrerpolicy="no-referrer" title="CMDB"></iframe>
```

No `allow-top-navigation*` (the companion can never move the WrenDNS tab), no `allow-modals` (no fake browser dialogs), no device permissions. The shell drops the frame when the user leaves the route; there are no hidden frames kept alive.

**[if C]** The menu link opens the tab launch of section 6.6.2; no pane. **[if B]** The frame's `src` is `/c/<id>/…` on the node and the sandbox list loses `allow-same-origin`.

### 6.4 Deep links and history

- Route: `#/c/<id>/<path>?<query>`, for example `https://pi-01.example.net:8443/#/c/xdr/alerts/4711/process/88?sev=high`.
- The shell builds `new URL(path, origin)`, requires the result's origin to equal the registered origin, refuses `//`, `\`, control characters and a scheme, and caps the path at 1,024 bytes. A path that fails shows the companion's first page and a notice.
- When the companion navigates inside its frame it sends `navigated {path, title}`. The shell calls `history.replaceState` on its own hash (`#/c/<id>` + path) and sets the document title to `<title> · WrenDNS` (title at most 80 characters, shown as text). The address bar is then always a shareable deep link. A companion that never sends `navigated` still works; only the address bar goes stale.
- When the shell's hash changes to another path of the same companion (Back, or a link), the shell sends `route {path}` instead of reloading the frame. A different companion gets a new frame.
- The frame's own navigations join the tab's session history, so Back walks companion pages; the shell only replaces, never pushes, so nothing is counted twice.
- A companion opened directly at its own address that wants the shell around it links to the node's deep link.

**[if C]** Deep links are the companion's own URLs; the node route `#/c/<id>/<path>` only starts the tab launch.

### 6.5 Messages between shell and frame

Protocol `wrendns.companion/1`. Every message is a JSON object `{wrendns: 1, type, …}` of at most 8 KiB; unknown types and larger messages are dropped and counted.

1. The frame posts `hello {contract: 1}` to `window.parent` with `targetOrigin "*"`. It holds nothing secret; the frame cannot know which node origin it is under.
2. The shell accepts it only when `event.source === frame.contentWindow` and `event.origin` equals the registered origin. It answers with `init`, sent with the exact companion origin as `targetOrigin`, and transfers one port of a new `MessageChannel`. Every later message goes over that port, so no further origin checks are needed on either side.
3. The frame checks that `init` came from `window.parent` and that `event.origin` is in its list of shell origins.

| Direction | Type | Fields |
|---|---|---|
| frame → shell | `hello` | `contract` |
| shell → frame | `init` | `contract`, `companion` (id), `node` (name), `shellOrigin`, `via` (`lan` or `relay`), `route` (path), `theme` (section 6.11), `locale` |
| frame → shell | `request_grant` | `nonce` (16 random bytes, base64url) |
| shell → frame | `grant` | `assertion` (section 6.6), or `error` (`not_signed_in`, `forbidden`, `not_relayed`, `rate_limited`, `unavailable`) |
| frame → shell | `navigated` | `path`, `title` |
| shell → frame | `route` | `path` |
| shell → frame | `theme` | as in `init` |
| frame → shell | `open_node` | `route`: one of `queries`, `clients`, `device`; `params`: checked per route (a device ID matches `^(ci|dev)_[0-9a-f]{32}$`). Never a settings, guarded, confirm, cluster, user or token route. |
| shell → frame | `signed_out` | none |

The shell keeps one timer: if no `hello` arrives within 10 s, the pane shows "<label> did not answer" with Retry and Open in new tab. The usual cause is a `frame-ancestors` list that does not include this shell origin.

**[if C]** No messages. **[if B]** The same messages, with `event.origin` `"null"` for the opaque frame; the shell then can only check `event.source`.

### 6.6 Sign-in: the companion grant v1

This generalises ADR-1118's grant (`docs/design/cmdb-companion.md` §7.3) to every companion.

#### 6.6.1 Embedded flow

1. The frame sends `request_grant {nonce}`.
2. The shell calls `POST /api/v1/companions/{id}/grant {"nonce"}`: same origin, with the session cookie and `X-CSRF-Token`. The node refuses: API tokens, HTTP Basic and wall displays (403); a user below `min_role` (403); a request on a relayed stream when `allow_relay` is off (403 `companion_not_relayed`; the node knows a relayed stream by its context flag, not by a header); a disabled entry (404); more than 10 grants a minute per session and companion (429). A locked secret store refuses with 503 `secrets_locked`; DNS is not affected.
3. The shell sends `grant {assertion}` on the port.
4. The frame posts the assertion and its nonce to its own backend, which verifies it (below) and opens a session: a bearer token held in memory (or `sessionStorage`, which browsers partition by top-level site), lasting at most 15 minutes. Before it ends, the frame sends a new `request_grant`; while the node session lives, renewal is silent.

#### 6.6.2 Tab flow (fallback, and `presentation = "tab"`)

The companion, with no session, makes a nonce, keeps it in its own first-party storage and sends the browser to the node's shell route `#/c/<id>/launch?nonce=<n>&path=<p>`. Loading the shell needs no cookie; its API calls are same-origin, so the `Strict` cookie is sent. If the user is not signed in, the sign-in page comes first. The shell then calls the same grant endpoint and navigates to `<origin><callback>#grant=<assertion>&path=<p>`, after checking that the callback is on the registered origin. Fragments are not sent to servers or in `Referer`. The callback page checks the nonce against the one it kept, then clears the fragment with `replaceState`. The companion's session in tab mode follows ADR-1118 (up to 8 hours, first-party cookie). There is one grant endpoint for both flows, and no GET that mints a grant.

#### 6.6.3 The assertion

A JWS in compact form (RFC 7515), header `{"alg": "EdDSA", "typ": "wrendns-companion-grant+jwt", "kid": "<key id>"}` (RFC 8037; explicit typing per RFC 8725). The key signs nothing else. Claims:

| Claim | Value |
|---|---|
| `iss` | `wrendns:<cluster_id>` (a stand-alone node: `wrendns:node:<node_id>`) |
| `aud` | `wrendns-companion:<id>` |
| `cor` | the companion's registered origin |
| `shell` | the `Origin` of the grant request, which must be one of the shell origins |
| `node` | the signing node's name, such as `pi-01` |
| `via` | `lan` or `relay` |
| `sub` | `user:<user_id>`, the node's stable user ID; it survives a rename. Not pairwise in v1 (section 6.14). |
| `name` | the user name, if `claims` holds `name` |
| `email` | if `claims` holds `email` and the user has one |
| `role` | `viewer`, `operator` or `admin`: the node role, the base role for a custom role |
| `perms` | the ADR-1049 custom-role permissions, empty for a built-in role |
| `amr` | `["pwd"]`, `["pwd", "otp"]` or `["oidc"]` |
| `auth_time` | when the node session was made |
| `sid` | base64url of SHA-256(`"wrendns/companion/sid/v1"` ‖ companion id ‖ session id), first 22 characters: one value per session and companion |
| `nonce` | from the request |
| `iat`, `exp` | `exp` is at most `iat` + 60 |
| `jti` | 128 random bits, base64url |

#### 6.6.4 What the companion checks

1. `alg` is `EdDSA`, `typ` is `wrendns-companion-grant+jwt`, and `kid` is in its key set (section 6.6.5); the signature verifies.
2. `iss` is the cluster it was paired with; `aud` is its own id; `cor` is its own origin.
3. `iat` is not in the future and `exp` has not passed, with at most 10 s of leeway; `exp − iat` ≤ 60.
4. `jti` has not been seen (kept 120 s).
5. `nonce` equals the nonce the asking frame or tab made.
6. In frame mode, `shell` equals the origin of the `init` message it received.
7. `role` is one of the three node roles.

A failed check refuses the session and logs the reason without the assertion.

#### 6.6.5 Keys, discovery and rotation

- **Per-node keys** (recommended, owner decision Q4). Each member makes its own Ed25519 grant key when the first companion is registered and keeps it in its secret store (OPS-014). No private key is copied between nodes; there is no mechanism for that today, and building one only for this would be a new risk. `kid` is the first 16 bytes, base64url, of SHA-256 of the public key.
- Each member announces its current and previous grant public keys with its member record (gated by the `companions` feature). Any node can therefore serve the cluster's whole key set.
- `GET /api/v1/companions/self/keys` (the companion's token) returns a JWKS of Ed25519 OKP keys, each with its `kid` and the node name.
- **Rotation**: every 90 days, and on demand from the Companions card. A new key is announced 24 hours before it signs; the old key stays in the set for 24 hours after its last use (a grant lives 60 seconds).
- The companion refreshes the set every hour and when it sees an unknown `kid` (at most once a minute). It fetches only over HTTPS, with the TLS check from pairing.
- A removed member's keys leave the set at once, so its grants stop verifying at the companion's next refresh, within an hour at most.

**[if C]** Only section 6.6.2. **[if B]** The grant still works, but the companion sits behind the node's proxy; a companion that trusts the proxy's headers instead of the grant would be a new risk.

### 6.7 The companion token and agents

The token made at registration is a node API token bound to the companion. It carries `companion:self` and the scopes in `scopes`. The node's API refuses it everywhere except:

- `GET /api/v1/companions/self` (its own entry);
- `GET /api/v1/companions/self/keys`;
- `GET /api/v1/companions/self/shell-origins`;
- `POST /api/v1/companions/self/introspect`;
- the feeds its scopes name (for the CMDB, `GET /api/v1/observations` and its siblings with `cmdb:observe`, ADR-1118 point 4).

**Agents of a companion** (recommended, owner decision Q5, amends ADR-1118 point 8 if accepted). ADR-1118 has agents send their node API tokens to the companion, which checks them with `GET /api/v1/auth/me`. A hostile companion then holds real node tokens and can replay them against the node with their full scopes. Instead, a node user creates an agent token with audience `companion:<id>` for use against that companion. The node's own API refuses such a token everywhere. The companion checks it with `POST /api/v1/companions/self/introspect {"token"}`, using its own token, and gets back `{active, sub, name, role, scopes, exp}`; it may cache the answer for 60 seconds. If the owner keeps ADR-1118 as it is, the CMDB keeps `/auth/me`, and only the companions of this design use introspection.

### 6.8 Roles

The node sends node roles only. The companion maps them and owns the mapping. The contract publishes default tables:

| Node role | CMDB companion | XDR (its stated roles) |
|---|---|---|
| `viewer` | Viewer | viewer |
| `operator` | Operator | analyst |
| `admin` | Admin | admin |

A companion must never map a node role to more than its table says, and the node never learns companion roles. `min_role` hides an entry and refuses the grant below that role; the companion still enforces its own rules. A custom role (ADR-1049) arrives as its base role plus `perms`; a companion that does not understand `perms` uses the base role.

### 6.9 Health and the unavailable state

**The rule: DNS never waits on a companion.** Nothing a companion does is on the DNS path, the node's readiness, or the answer of any node API call.

- **Probe.** While at least one companion is enabled, each node runs one background task on the management runtime, never a DNS worker. It calls `GET <origin>/.well-known/wrendns-companion/v1/health` every 30 s per companion, one request in flight per companion, 2 s timeout, at most 1 KiB read, no redirects, no cookies. The answer is `{"status": "ok" | "degraded" | "down", "reason"?, "version"?}`. The node keeps the status, a reason code of at most 64 characters, the time and the version; never the raw body.
- **No effect on the node's health.** A companion that fails is not a node health reason. It shows on the Companions card, in the menu and as the metric `wrendns_companion_up{companion}`.
- **CSP.** The header is built once per configuration apply into a prebuilt value behind an `ArcSwap`; a response never waits on the registry or a companion.
- **Menu states:**
  - **available**: no mark;
  - **degraded**: a warning mark and the reason;
  - **unavailable**: grey, with "Not answering" (the node's probe fails or says `down`);
  - **on your network only**: the shell is on a relay origin and `allow_relay` is off, or the browser's origin is not among the companion's shell origins;
  - **new tab only**: an HTTP companion under an HTTPS shell.
  An unavailable entry still opens, because the node's view and the browser's view can differ.
- **The pane.** It shows a loading strip for up to 10 s, then "<label> did not answer" with Retry and Open in new tab. The shell is never blocked; the frame is just an element and keeps no shared state with the shell.

Per-node probes can disagree (one node reaches the companion and another does not). That is accepted and shown per node.

### 6.10 Headers

**The node sets, on UI documents:**

- **CSP.** With no enabled frame-mode companion, exactly today's string. With some, today's string plus `; frame-src https://cmdb.example.net:9443 https://xdr.example.net`: the exact origins, built only from validated, stored values. A test keeps the empty case byte-equal to today's string, and a property test shows that no input gives a wildcard, a scheme-only source or a quote.
- `frame-ancestors 'none'` and `X-Frame-Options: DENY` never change: nothing may frame the node, so a guarded confirm cannot be clickjacked.
- `Referrer-Policy: no-referrer` and `nosniff` stay as they are.

**Hardening proposed in the same milestone** (owner decision Q8, recommended yes; each is its own small change):

- **H1. A Fetch Metadata gate on `/api/v1`.** Refuse browser requests marked `Sec-Fetch-Site: cross-site` or `same-site`, except top-level GET navigations (`Sec-Fetch-Mode: navigate`), which keeps the OIDC callback and confirm links working. Agents send no such header and are unaffected.
- **H2.** `Cross-Origin-Resource-Policy: same-origin` on `/api/v1` answers.
- **H3.** `Cross-Origin-Opener-Policy: same-origin` on UI documents. The shell opens companions with `noopener`, so nothing it needs breaks.
- **H4.** The session cookie renamed `__Host-wrendns_session` on HTTPS. It stops cookie tossing from a sibling host. It signs everyone out once.

H1 and H2 close the timing leaks of section 4.2. Each is a tightening, not a weakening.

**A companion must send, on every page it serves into a frame:**

- `Content-Security-Policy: frame-ancestors <the shell origins>`: exact origins, never `*` or a scheme;
- `Referrer-Policy: no-referrer` or `strict-origin`;
- in frame mode, no reliance on cookies. If it sets one: `Secure; HttpOnly; SameSite=None; Partitioned`, with a `__Host-` name.

**A companion must not send:**

- `X-Frame-Options` (old browsers obey it over `frame-ancestors`);
- a cookie with a `Domain` attribute;
- a `frame-ancestors` list wider than its shell origins.

It must also never ask for a WrenDNS password or code inside its pane. WrenDNS never asks for one there, and the documentation says so.

### 6.11 Theme tokens

`init` and `theme` carry `{scheme: "light" | "dark", tokens: {…}}`: the resolved values, read with `getComputedStyle` on the shell's root, of a frozen list taken from `ui/src/brand.css`:

- surfaces and lines: `--brand-surface`, `--brand-surface-raised`, `--brand-surface-sunken`, `--brand-line`, `--brand-line-strong`;
- ink: `--brand-ink`, `--brand-ink-muted`;
- accent: `--brand-sky`, `--brand-on-sky`, `--brand-sky-soft`, `--brand-sky-strong`, `--brand-on-sky-strong`;
- states: `--brand-ok`, `--brand-ok-soft`, `--brand-warn`, `--brand-warn-soft`, `--brand-alert`, `--brand-alert-soft`, `--brand-focus-ring`;
- fonts: `--brand-font-sans`, `--brand-font-mono`;
- type sizes: `--type-body-size`, `--type-body-sm-size`, `--type-label-size`, `--type-h1-size`, `--type-h2-size`, `--type-h3-size`;
- spacing and radii: `--space-1`, `--space-2`, `--space-3`, `--space-4`, `--space-6`, `--space-8`, `--space-12`, `--radius-sm`, `--radius-md`, `--radius-lg`, `--radius-full`.

The shell sends `theme` again when `data-theme` or `prefers-color-scheme` changes. The companion sets the values as custom properties on its own root and loads its own fonts. Within contract 1, names are only added. A companion that ignores the tokens still works. Values come from the node, but the companion sets them only as property values, never as stylesheet text.

### 6.12 Clusters and the relay

- **Registry**: replicated, so every member has the same menu and the same `frame-src`.
- **Shell origins**: every member's announced web address (ADR-1113; `[api] public_url` when set, ADR-1116 point 9). For entries with `allow_relay`, add the relay names `https://<slug>.<suffix>` and `https://<node>.<slug>.<suffix>`. `GET /api/v1/companions/self/shell-origins` returns the list, and the companion uses it for `frame-ancestors` and its message checks. It refreshes the list hourly; the Companions card shows it.
- **A user on an origin that is not in the list**, such as an IP address when the announced address is a name, gets the "on your network only" state with a reason that names the missing origin. They do not get a frame that never loads.
- **Grants**: signed by the node the browser talks to, with its own key, and verifiable through the cluster's JWKS. They keep working while the primary is down, because users and roles replicate and sign-in works read-only (`spec/12` §6).
- **Relay**: off per companion by default. With `allow_relay` on (a weakening), grants carry `via: "relay"` so the companion can apply stricter rules, and a frame is tried. A LAN-only companion is still out of the remote browser's reach, which the pane says.
- **Mixed versions**: the `companions` feature gate (section 6.2).

**[if B]** The relay would carry companion traffic through the node's relayed UI budget, and the companion would be reachable from the internet through the node.

### 6.13 The public contract v1

Published as `docs/companions/contract-v1.md`, with JSON Schemas for the manifest, the health answer, the messages and the grant, and a framework-neutral reference helper of about 2 KiB (`docs/companions/wrendns-companion.js`, not in the node's bundle). Example names in the document are only `pi-01`, `pi-02`, `k8s-a`, `node-a` and `example.com` or `example.net` names. WrenDNS lists and vets nothing.

**A companion serves:**

1. `GET /.well-known/wrendns-companion/v1/manifest`: `{"schema": "wrendns.companion.manifest/1", "id", "name", "version", "publisher", "pages": [{"id", "label", "path"}], "section_hint", "icon_hint", "presentation": ["frame", "tab"], "callback", "roles": {"viewer": "…", "operator": "…", "admin": "…"}}`.
2. `GET /.well-known/wrendns-companion/v1/health`: as in section 6.9, within 2 s.
3. Its pages, with the headers of section 6.10.
4. The callback page of section 6.6.2.

**A companion implements:**

5. The messages of section 6.5, checking `event.source === window.parent` and the shell origin list, always posting with an exact `targetOrigin` once it knows it.
6. The grant checks of section 6.6.4, with its own `jti` cache and an embedded session of at most 15 minutes.
7. Its role table (section 6.8).
8. A key and shell-origin refresh with its token (sections 6.6.5 and 6.12).

**Versioning.** `contract` is a major number. Within a major, fields and message types are only added, and both sides ignore what they do not know. A new major is supported beside the previous one for at least one release. A companion that needs a newer contract than the shell has gets a pane saying so.

**Conformance.** The repository ships a stub companion used by the node's Playwright tests. The same stub serves as the example for third parties: wrong-origin messages, a stale grant, a reused `jti`, a missing `frame-ancestors`.

### 6.14 What version 1 leaves out

- Option B, and any companion traffic through the node.
- Companions reached through the cloud relay by their own relay-carried name (a broker item for later).
- Write scopes for companion tokens, and any companion action that changes the node (HomeXDR's "block a domain" needs its own decision record, #195).
- Cards or widgets from a companion on node pages (dashboard tiles). Links into a companion from node pages are allowed only where a node feature already names a companion object (the CMDB's `ci_` link on a device panel).
- Pairwise user IDs. `sub` is the node's user ID, so two companions can tell that they see the same user. A pairwise ID needs a secret shared by every member, which does not exist today.
- A back-channel sign-out to companions. The shell's `signed_out` and the 15-minute embedded sessions bound it.
- Height messages and resizing: the pane fills the content area.
- Toasts and notifications from companions.
- Per-node registrations (an entry on one member only).
- Companion-supplied icons or images.
- A WrenDNS listing or catalogue of companions.

### 6.15 Cost (estimates, to be measured by the tasks)

| Item | Estimate |
|---|---|
| **UI bundle** | `CompanionPane.svelte` with the message protocol, about 2 to 3 KiB gzipped. Menu merge and route prefix, under 1 KiB. Settings → Companions card, about 2 KiB. Total about 4 to 6 KiB, against 22.4 KiB left (489.6 of 512 measured on 2026-11-28). The CMDB page leaving the node (T31.13) frees 11.7 KiB. |
| **Node code** | Registry, validation and the guarded row, about 400 lines. CSP builder, about 80. API routes (list, discover, grant, token, self, keys, introspect), about 700. Grant signing and the key set (with `ring` and the existing JOSE code), about 250. Health task, about 200. About 1,600 lines of production Rust and 1,000 of tests. |
| **Dependencies** | None new: `ring`, `arc-swap`, the hyper client with rustls and the JOSE code are already in the tree. |
| **Binary and image** | About 80 to 150 KiB uncompressed, under 0.1 MiB compressed in the image. |
| **RSS** | With no companion, zero: the task is not started and the CSP is today's string. With 16 companions, under 64 KiB: entries of about 2 KiB, health records and the key set. |
| **DNS path** | No change. `make bench-smoke` with a companion stub that stalls its health answer shows no difference in p99. |

### 6.16 If the owner picks B2 instead

These parts change. The node gains a reverse proxy for `/c/<id>/` with:

- streaming bodies capped at 8 MiB and 30 s;
- WebSocket upgrade;
- at most 8 concurrent requests per companion;
- the request and response header rules of section 4.1;
- `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups` added to every proxied response;
- `/api/v1` refusing `Origin: null`.

Other changes under B2:

- The frame drops `allow-same-origin`.
- The contract requires companions to work with no storage, under a path prefix, with a token in the `Authorization` header only.
- Section 6.15's node cost grows by an estimated 1,500 to 2,500 lines and 2 to 6 MiB RSS under load. This needs its own measurement against the gates.
- The relay carries companion traffic and needs a separate decision against `docs/design/hosted.md`'s refusals.
- The grant, the roles, health and the theme stay as written.

## 7. Risks

1. **Phishing inside the pane.** A hostile companion can draw a fake WrenDNS sign-in or confirm. The origin strip outside the frame, no `allow-modals`, and the documented rule that WrenDNS never asks for credentials inside a companion pane reduce this risk; they do not remove it. The admin's guarded registration is the trust decision, and the preview says so.
2. **Identity disclosure.** Everyone who opens a companion is identified to it. This is by design, and the preview states it.
3. **The same-host cookie leak** (section 4.2). It is closed by refusing the case at registration and at run time. One case is not covered: a user who reaches the node by an alias that equals the companion's host, and then visits the companion directly in a tab.
4. **Social engineering of the registration.** A hostile address an admin registers gets `frame-src` on every node and a grant for every user who clicks the entry. It is bounded by: no default scopes; the weakening step with its review text; a label and icon it cannot choose freely (no fake "Settings"); and the audit trail.
5. **Node-side requests to an address an admin typed** (SSRF-shaped). Bounded by fixed paths, GET only, no redirects, refused address classes, size and time caps, and admin-only discovery. A blind GET to that fixed path on an internal host stays possible.
6. **A compromised member can mint grants** for any user to any companion with its own key. This is accepted, because a member is already trusted with sessions. Removing the member removes its key from the set (section 6.6.5).
7. **Browser differences.** Third-party cookies and Local Network Access keep changing. The contract avoids cookies in frames, and the pane explains a frame that does not load.
8. **The CSP becomes dynamic.** A bug in building it could widen `frame-src`. It is built only from validated stored origins, with the tests of section 6.10.
9. **Third-party mistakes in message checks or `jti` caching.** The helper and the conformance stub reduce them. The shell never sends a grant with `targetOrigin "*"`.
10. **ADR-1118's agent-token forwarding** stays a risk unless the owner accepts Q5.

## 8. The CMDB companion as the first user

When ADR-1121 is accepted:

- `[cmdb_feed] companion_url` (`docs/design/cmdb-companion.md` §7.4) is replaced by a `[[companion]]` entry with `id = "cmdb"`, section `Devices`, icon `cmdb` and `scopes = ["cmdb:observe"]`. The new-tab link becomes the pane, and "Open in new tab" stays in the strip.
- The pairing that T31.9 put on a Settings → CMDB companion card (the token and the signing key) moves to the Companions registration. The CMDB card keeps the feed's own settings and the last pull.
- The sign-in of T31.11 (`/api/v1/auth/companion-grant`) is the grant of section 6.6.
- T31.13's step "Devices → CMDB as a link when `companion_url` is set" becomes "the `cmdb` registry entry".
- The device panel's link to `<companion>/ci/<uid>` becomes the deep link `#/c/cmdb/ci/<uid>`.
- The companion's own sessions in tab mode keep ADR-1118's 8 hours.
- If Q5 is accepted, ADR-1118 point 8's `/auth/me` check of agents' node tokens is replaced by companion-audience tokens and introspection.

## 9. Questions for the owner

Q1 is the embedding choice; the rest follow from it. Each has a recommendation.

- **Q1. Embedding.** A with C as the automatic fallback (recommended); C only; or B2.
- **Q2. HTTPS.** A companion origin must be HTTPS, with HTTP allowed only as a tab when every node origin is HTTP too, as a weakening (recommended); or HTTP allowed in frames on an HTTP node.
- **Q3. The relay.** Off by default, with a per-companion guarded opt-in (recommended); or allowed by default.
- **Q4. Grant keys.** One key per node, published as a JWKS (recommended); or one key per companion copied to every member, which needs a new way to replicate a private key.
- **Q5. Agent tokens for companions.** Companion-audience tokens with introspection, amending ADR-1118 point 8 (recommended); or keep ADR-1118's `/auth/me` check of real node tokens.
- **Q6. Same host.** Refuse a companion whose host equals a node's host name (recommended); or warn only.
- **Q7. Claims released by default.** User ID, user name, role and permissions, with email opt-in (recommended: the CMDB's audit needs the user name); or the user ID and role only, with the name opt-in too.
- **Q8. Hardening H1 to H4** in the same milestone (recommended); or later, or none. H4 signs everyone out once.
- **Q9. Where entries go in the menu.** The section the manifest asks for, with the admin able to change it (recommended); or always a "Companions" section.
- **Q10. Limits.** At most 16 companions and 8 pages each (recommended); or other numbers.
- **Q11. The embedded session.** At most 15 minutes, renewed from grants (recommended); or up to ADR-1118's 8 hours.
- **Q12. Frame permissions.** `allow-popups` with `allow-popups-to-escape-sandbox`, `allow-downloads`, `clipboard-write`, and no `allow-modals` (recommended); or a narrower list.

## 10. Tasks

T31.18 to T31.25 in `spec/10-roadmap-and-tasks.md`, milestone M31. None starts before T31.18 records the owner's answers.
