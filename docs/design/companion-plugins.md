# Companion pages in the WrenDNS shell — design

Status: design only, Proposed 2026-11-28 (ADR-1121), second version. Nothing here is built, and no node code is written before the owner accepts this design. The choice of embedding (sections 4 to 6) is the owner's to make. This version recommends option B4, the node passing companion pages through under its own address in a sandboxed frame, and says plainly where option A is safer. Requirement ID API-906 is reserved for the new row (free on `main` on 2026-11-28; recheck when the row is written). GitHub issues #197 (an extension model) and #195 (HomeXDR) describe the need.

**What changed from the first version.** The first version recommended A and rejected every form of B. Since then the owner has said he leans towards the node passing companion pages through under its own address, with each companion keeping its own address or its own local management outside the integration. He told the XDR team to plan on it. That is a planning basis, not a recorded decision, so the choice is still put to the owner (section 12, Q1). Two facts from the XDR team also change the weighing: the XDR console serves plain HTTP today, and neither companion can get a browser-trusted certificate by itself. This version works B out in full (section 7), keeps A as a complete alternative (section 8), and applies both reviews of the first version (the list is in the ADR's note).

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

For the pass-through, the XDR team also asked for: the path prefix, the headers the node adds and strips, how the sign-in reaches the companion on a passed-through request, and whether the companion drops its own chrome when it is reached through the node. Sections 7.3 to 7.5 and 7.11 answer each.

## 2. The owner's decisions this design follows

**Binding (2026-11-28):**

1. Design now. Node code only after the owner accepts the design.
2. The embedding and trust choice is the owner's. This design compares the options with their risks and puts the choice to him with a recommendation.
3. One mechanism for all companions. The CMDB companion is its first user, and ADR-1118's new-tab nav link is replaced by it. This amends an accepted record; the owner approved that amendment on 2026-11-28. ADR-1118 carries only a dated note.
4. An admin registers any companion by its address, in a guarded step. The contract is public so third parties can build to it. WrenDNS vets and lists nothing.

**The owner's leaning (not a recorded decision):** "the node passes companion pages through under its own address. The actual companions would themselves have their own IP, or local management outside of the integration." Read literally: inside WrenDNS, a companion is reached only through the node; a person who wants the companion's own console goes to the companion's own address, and that use is outside this design.

**Project rules that bind the design:** the image-size gate (25 MiB per architecture, ADR-916), the memory gates (32 and 128 MiB RSS, ADR-1031) and the UI bundle budget (512 KiB gzipped, `ui/scripts/postbuild.mjs`) are hard; every config and API item ships with its UI control; a change that weakens a security setting goes through the guarded path (ADR-914, ADR-956); nothing a companion does may delay or break DNS (CLU-004, `spec/02` §8); the UI is served by every node of a cluster, and also through the cloud relay under other names (ADR-1116, `spec/14`).

## 3. What exists today (checked on `main`, 2026-11-28)

- **The node's headers.** `crates/wrendns-api/src/ui.rs` has one `pub const CSP`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. There is no `frame-src`, so `default-src 'self'` governs frames: the shell may frame only its own origin. `security_headers` also sets `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. There is no COOP, CORP or Permissions-Policy. `crates/wrendns/src/api_tls.rs` adds `Strict-Transport-Security` on TLS when HSTS is on.
- **The API listener speaks HTTP/1.1 only** (`api_tls.rs`, `http1`; the router certificate's ALPN is `http/1.1`). A browser therefore opens at most 6 connections to one node origin, shared by every request of that origin.
- **The default UI is plain HTTP** on port 8053. HTTPS is an option: a self-signed certificate in `<data_dir>/api-tls/` or the owner's own (`docs/running.md`, "HTTPS without a proxy").
- **The session.** The cookie is `wrendns_session=…; Path=/; HttpOnly; SameSite=Strict; Max-Age=…`, plus `Secure` on HTTPS (`auth/routes.rs`, `session_cookie`). No `__Host-` prefix and no `Domain`. The default session lifetime is 168 hours (`session_ttl_hours`). Every non-GET request on a session needs `X-CSRF-Token`, which `GET /api/v1/auth/status` hands back; the UI keeps it in memory (`ui/src/lib/api.ts`). Guarded confirms use the header `X-Confirm-Token` (`guarded_api.rs`).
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
- **ADR-1118 today.** People sign in to the companion through the node with a short-lived Ed25519 assertion (60 s, "a key made at pairing"); agents send node API tokens to the companion, which checks them with `GET /api/v1/auth/me`; the companion token carries `cmdb:observe` and, for write-back of the confirmed name and class (owner decision 11), `cmdb:writeback`; the migration import uses `GET /api/v1/cmdb/export` with `ops:cmdb_export`; with `[cmdb_feed] companion_url` set, Devices → CMDB is a link that opens a new tab (`cmdb-companion.md` §7.3, §7.4). None of it is built.

## 4. The options

- **A. An isolated frame from the companion's own origin.** The shell draws an `<iframe>` whose `src` is the companion's own address. The node's CSP allows frames from registered companion origins only. The browser talks to the companion directly.
- **B. The node passes the companion through under its own origin**, under a path such as `/c/<id>/`. The browser talks only to the node; the node forwards to the companion. Four variants:
  - **B1.** Same origin, path prefix, an ordinary frame, no containment.
  - **B2.** The path prefix shown in a sandboxed frame without `allow-same-origin`, so the page runs in an opaque origin; every passed-through response also carries `Content-Security-Policy: sandbox …`; the user's identity comes from the node's session cookie.
  - **B3.** The node serves companions from a second listener on another port, so they are another origin of the same host.
  - **B4 (recommended).** B2's sandbox, but every passed-through request is authorised by a node-made **pass** in the path, not by a cookie, and the node forwards only allow-listed headers and adds a signed assertion of the user. Section 7.
- **C. A menu link that opens the companion in a new tab** (ADR-1118 today).

### 4.1 Comparison

The worst case assumes the companion is hostile: compromised, or a hostile address an admin was talked into registering. Each column assumes the containment that variant would ship with: for A, the mandatory controls of section 8 (COOP, the same-host and same-site rules); for B4, the controls of section 7.

| | A: own origin | B1: same origin | B2: sandbox, cookie identity | B3: second port | B4: sandbox, pass in path | C: new tab |
|---|---|---|---|---|---|---|
| **What a hostile companion can do** | Draw anything in its pane (a fake sign-in, a fake confirm). Learn who opens it, through a grant bound to it. Open popups with their own address bar. Use the node only through its token's scopes. | Everything the viewing user can do: its script runs on the node's origin, reads the CSRF token and makes every write the user may, guarded changes included. Full takeover. | As B4 for the node. In addition: its page loads authenticate by the node's cookie, so any page that links a user to `#/c/<id>/…` makes an authenticated request to the companion; fetches from the frame carry no cookie, so the companion must run its own session and its own internet-facing sign-in check over the relay. | Its script is another origin, so it cannot read the node's DOM or storage. But cookies ignore ports: it receives the node's session cookie on every request unless the node strips it, its script can plant cookies the node then receives (lock-out, or sign-in as another account), and its requests to the node's API are same-site, so `SameSite=Strict` does not stop them. | Draw anything in its pane. Learn who opens it, from the assertion on each request. Act at itself as the user. Use its share of the proxy's limits (bounded; section 7.7). Hold some of the browser's 6 connections to the node, which slows the node's own pages in that tab. Through the relay, be reached from the internet, but only by people the node has signed in. | Draw anything in its own tab, which shows its own address. Learn who opens it through the grant. |
| **What it cannot do** | Read the node's DOM, cookies, CSRF token, confirm tokens or storage (separate origin). Write to the node as the user. Navigate the WrenDNS tab (no top navigation; COOP cuts popups off). Frame the node. Touch DNS. | Nothing the user can reach is out of its reach. | As B4, as long as the sandbox and the headers hold. | Read the node's storage or DOM. | Read the node's DOM, cookies, CSRF token or storage (opaque origin, on every response). Call the node's API as the user (no cookie from an opaque origin; `Origin: null` refused; no CORS). Set or plant a node cookie (no `document.cookie`; `Set-Cookie` dropped). Set HSTS, NEL, `Alt-Svc`, `Clear-Site-Data` or a service worker for the node's origin (allow-listed headers only). Navigate the WrenDNS tab. Show anything but node-origin pages in its frame (the shell's `frame-src` is `'self'`). Touch DNS. | Same as A. |
| **What must hold** | The browser's same-origin policy; COOP on the shell; the node's CSP builder. | Nothing would protect the node. | B4's list, plus the browser's cookie rules. | Header stripping, the duplicate-cookie rule and a Fetch Metadata gate, all in node code; and cookies still cross. | The browser's opaque-origin sandbox; COOP on the shell; the node's allow-lists and its sandbox header on every response under `/c/` (one choke point, tested). | The browser's same-origin policy. |
| **Cost to the node** | A CSP built from the registry, a grant endpoint, a health probe, a pane. About 1,600 lines of Rust. No companion traffic. | A proxy. | B4's proxy, cookie-based identity. | A second TLS listener, B4's proxy, plus the cookie defences. | A bounded proxy on its own thread, the pass, the assertion, the allow-lists, a pane. About 2,600 lines of Rust; at most about 4.5 MiB RSS at full load, about 0.3 MiB idle (section 7.17). | A link. |
| **Cost to the companion** | Send `frame-ancestors` with every shell origin; hold its embedded session without cookies (Safari blocks third-party cookies); a browser-trusted certificate if the node is HTTPS; a message handshake and a grant check. | Work under a prefix. | B4's costs, plus its own session and sign-in. | Work under a prefix; avoid cookies. | Work under a prefix (relative URLs and a `<base>`; no absolute `/api/…` in the browser); no cookies, Web Storage or service workers; push by SSE, no WebSocket; verify one header; drop its chrome on a signal. For the XDR: its ~400 `/api/…` calls go through one base URL, its session cookie is replaced by the assertion, its theme comes from the node. | Nothing new. |
| **(i) Family install, plain HTTP companions, today** | Only if the node is also plain HTTP, and then the companion traffic crosses the LAN in clear to the browser. An HTTPS node cannot frame an HTTP companion (mixed content), and a self-signed companion cannot be framed (no way to accept its warning inside a frame). | Works. | Works. | Works on HTTP; on HTTPS the second listener needs the node's certificate. | **Works**, whatever the node's own scheme: the browser talks only to the node; the node talks to the companion over HTTP (a weakening the preview states) or HTTPS with a pinned certificate. | Works, in a separate tab. |
| **(ii) A cluster** | Every node builds the same `frame-src`; the companion lists every node origin in `frame-ancestors`. | Every node proxies. | As B4. | Every node opens the second port. | Every node proxies; each needs a route to the companion, shown per node. Grants verify from any node. | The same link on every node. |
| **(iii) The cloud relay** | A LAN-only companion is out of reach of a remote browser ("on your network only"). A companion with its own public name and trusted certificate could be framed. | Works through the relay. | Works; companion exposed to its own sign-in check. | **Does not work**: the relay carries port 443 and fixed names only (`spec/14` §2.3), so another port needs a `spec/14` change. | **Works with nothing from the hosted service**: companion pages ride the node's relayed UI streams, inside the 32-stream budget. Off per companion unless an admin turns it on. | The link points at a LAN address and fails remotely. |

### 4.2 B2 in detail: what an opaque origin does

A frame with `sandbox` that lacks `allow-same-origin` runs its document in an **opaque origin**, serialised as `null`. B2 and B4 both rely on it. Confidence is marked as in section 5; the BT numbers are the real-browser tests of section 5.

- **Cookies.** `document.cookie` throws on read and write (high, BT1). Requests that start in an opaque origin are cross-site for `SameSite`, because an opaque origin is same-site only with itself (high for `fetch` and subresources; medium for the frame's own later navigations, BT2). So the node's `SameSite=Strict` cookie is not sent on the frame's fetches, and a cookie session for the companion cannot work. The first load of the frame is different: the shell starts it, from the node's origin, so the cookie is sent (high, BT2). B4 does not depend on either: the proxy drops every `Cookie` header and authorises by the pass.
- **Storage.** `localStorage`, `sessionStorage`, IndexedDB and Cache Storage throw (high, BT1).
- **Fetches to its own prefix.** The URL is on the node's origin and the page's origin is `null`, so every fetch is cross-origin, sends `Origin: null`, and is readable only if the answer carries `Access-Control-Allow-Origin: null` (high). A fetch with any non-simple header is preflighted with `OPTIONS` (high). Module scripts (`<script type="module">`, which Vite builds use) and web fonts are CORS requests too, so they need the same header (high, BT3).
- **Fetches to the node's `/api`.** Same: `Origin: null`, cross-origin, no CORS answer from the node, so the page cannot read the answer (high). No cookie goes with it (above). The node also refuses `Origin: null` and cross-site Fetch Metadata on `/api/v1` (section 7.10).
- **Service workers.** Registration is refused in an opaque origin (high, BT1).
- **Downloads.** Allowed only with `allow-downloads` (Chrome since 83; Firefox and Safari: medium). A `blob:` URL made in the frame downloads under `allow-downloads` (medium, BT4).
- **History and deep links.** Navigations inside the frame join the tab's history, so Back and Forward walk them (high). The shell cannot read the frame's URL (cross-origin), so the frame must report it (`navigated`, section 7.9) for the address bar to stay a deep link (high).
- **Messages.** Messages from the frame arrive with `event.origin` `"null"`; the shell can bind them only by `event.source === frame.contentWindow`, and must post to the frame with `targetOrigin "*"` (high). So the shell never posts a secret to the frame. In the frame, `location.origin` still returns the URL's origin while `self.origin` is `"null"`, so the frame can check `event.origin === location.origin` (medium-high, BT5).
- **Where the frame can go.** The frame can navigate itself, but the shell's own CSP `frame-src` (today `default-src 'self'`) is checked on every navigation of the frame, including the ones the frame starts and redirects, so it can only ever hold a node-origin page (medium-high, BT6). It cannot navigate the WrenDNS tab without `allow-top-navigation` (high).
- **Popups.** With `allow-popups` and without `allow-popups-to-escape-sandbox`, a popup inherits the sandbox. With the escape flag, the popup is a normal page, and a normal cross-origin page that holds a reference to the WrenDNS tab can navigate it, unless the shell sends `Cross-Origin-Opener-Policy: same-origin`, which puts a cross-origin popup in a new browsing context group with `opener` null (medium-high, BT7). That is why COOP is mandatory in B4 and in A.
- **The `sandbox` response header.** `Content-Security-Policy: sandbox …` sandboxes a document even when it is opened at top level, so a passed-through page is opaque however it is opened (high, BT8).
- **`frame-ancestors` and `'self'` on an opaque document.** Whether `'self'` in the passed-through page's CSP means the node's origin is not settled across browsers (medium-low). B4 does not rely on it: the node writes the exact origin of the request instead (section 7.6).

### 4.3 B3 in detail: what port-only separation does and does not isolate

- **Isolated:** the same-origin policy is per origin (scheme, host and port), so a page from `:8444` cannot read the DOM, storage, service workers or in-memory CSRF token of the UI on `:8443`, and `postMessage` origins differ (high).
- **Not isolated: cookies.** Cookies ignore ports (RFC 6265 §8.5): the node's `wrendns_session` is sent to `:8444`, and a cookie set by `:8444` (by `Set-Cookie` or by script) is sent to `:8443` (high). `HttpOnly` keeps script from reading the node's cookie (high). Script on `:8444` can still create a cookie with the same name and a longer path, which the browser sends to the node first (high); RFC 6265bis stops script from overwriting an `HttpOnly` cookie of the same name and path, not from adding one with another path (medium-high, BT9).
- **Not isolated: `SameSite`.** A site is the scheme and registrable domain, or the IP address; ports do not count. A request from `:8444` to `:8443` is same-site, so a `Strict` cookie goes with it (high).
- **`__Host-` does not help.** The prefix demands `Secure`, `Path=/` and no `Domain`. That stops a sibling host from planting the cookie, but any port of the same host can still set a `__Host-` cookie (high).
- **Controls that close part of the gap:** strip `Cookie` and `Authorization` before forwarding; never forward `Set-Cookie`, with or without `Domain`; refuse more than one session cookie on a request (section 7.10); a Fetch Metadata gate on `/api/v1` that refuses `same-site` browser requests; CSP `sandbox` on passed-through pages, which also stops `document.cookie`. With the sandbox, B3 becomes B2 on another port. What it then adds over B4 is that the node's own `script-src 'self'` no longer covers companion bytes. B4 closes that with the pass and a Fetch Metadata rule (section 7.6) without a second listener.
- **Why B3 is not recommended:** it does not work through the relay without a `spec/14` change (port 443 and fixed names only), it needs another port opened on every node and in every firewall, and an HTTPS node needs a second TLS listener. Its only gain over B4 is the one above.

## 5. Browser behaviours this design relies on

Each is stated with how sure the design is. The tests in the last column run in Playwright on Chromium, Firefox and WebKit (Safari's engine) in T31.19, before any node code; a result that differs from the statement changes the design before T31.20 starts.

| ID | Behaviour | Relied on by | Confidence | Test |
|---|---|---|---|---|
| BT1 | In a frame sandboxed without `allow-same-origin`: `document.cookie`, `localStorage`, `sessionStorage`, IndexedDB, Cache Storage and `navigator.serviceWorker.register` throw or refuse. | B4 containment | High | A stub page tries each and reports. |
| BT2 | The node's `SameSite=Strict` cookie is sent on the shell-started frame load, and not on fetches, subresources or self-navigations started inside the opaque frame. | B2 only (B4 drops cookies anyway) | High for the first two; medium for self-navigation | The stub node logs which requests carried the cookie. |
| BT3 | Module scripts, fonts and `fetch` from the opaque frame to its prefix succeed with `Access-Control-Allow-Origin: null` and fail without it; a non-simple request is preflighted. | B4 proxy | High | Load a Vite-built stub with and without the header. |
| BT4 | `allow-downloads` lets the opaque frame download a server file and a `blob:` URL, with the server's file name. | B4 frame | Medium | Two downloads from the stub. |
| BT5 | In the opaque frame, `location.origin` is the URL's origin and `self.origin` is `"null"`; the shell receives `event.origin === "null"`. | B4 messages | Medium-high | The stub posts both values. |
| BT6 | The shell's `frame-src 'self'` blocks the frame's own navigation, a server redirect and a client-side `location` change to another origin. | B4 confinement | Medium-high | The stub tries each. |
| BT7 | With `Cross-Origin-Opener-Policy: same-origin` on the shell, a popup opened by the frame with `allow-popups-to-escape-sandbox` to another origin has `opener === null` and cannot navigate the WrenDNS tab; without COOP it can. | A and B4 | Medium-high | The popup tries `opener.top.location = …`. |
| BT8 | A document served with `Content-Security-Policy: sandbox …` is opaque when opened at top level and in a new window. | B4 | High | Open a passed-through URL directly. |
| BT9 | Script in another port of the same host can add a `wrendns_session` cookie with a longer path, and cannot overwrite the `HttpOnly` one. | B3 analysis; the duplicate-cookie rule | Medium-high | Two pages on two ports. |
| BT10 | A `401` with `WWW-Authenticate` is never shown to the user as a browser sign-in box because the node drops the header. | B4 allow-list | High (it is node behaviour) | The stub answers 401 with the header. |
| BT11 | `allow="clipboard-write"` lets the opaque frame write to the clipboard after a click. | B4 frame | Medium-low | The stub copies text. |
| BT12 | A frame whose node-origin page carries `frame-ancestors <exact origin>` loads under the shell and is refused when framed by another site. | B4 | High | Frame the stub from a second origin. |
| BT13 | With HTTP/1.1, a browser holds at most 6 connections to one node origin, shared by the shell and the frame; an open SSE stream takes one. | B4 limits | High | Count connections at the stub node. |
| BT14 | Fetch Metadata (`Sec-Fetch-Site`, `-Mode`, `-Dest`) is sent by all three engines on requests from the opaque frame, with `Sec-Fetch-Site: cross-site`. | B4 rules on `/c/` and `/api/v1` | High for current versions (Safari since 16.4) | The stub node logs the headers. |

## 6. Recommendation (the owner's to accept or overturn)

**Recommended: B4, the sandboxed pass-through with the pass in the path.** A and C are not recommended. B1, B2 and B3 are rejected for the reasons in section 4.

**Why B4:**

1. **It is the only option that works today in all three settings:** a family install whose companions serve plain HTTP, a cluster, and the cloud relay. It needs nothing from the hosted service and no certificates for companions.
2. **Its containment is complete on paper and testable:** every passed-through response is opaque, every request is authorised by the node, every header is on an allow-list, and the shell's frame can only hold node-origin pages. The real-browser tests of section 5 run before any node code.
3. **It is simpler for companions than A** in the ways that matter: no certificate, no `frame-ancestors` list to keep in step with the cluster, no embedded session or grant handshake. One signed header on each request says who the user is.
4. **It matches the owner's model:** inside WrenDNS a companion is reached only through the node; its own console stays at its own address, outside the integration.

**How its residual risk compares with A, plainly:** A is safer. When every control holds, the two allow a hostile companion about the same: draw in its pane, learn who opens it, act at itself. The difference is what happens if a control fails. A's protection is a separate origin, the strongest boundary browsers have, and the node's part is small. B4's protection is the sandbox's opaque origin (strong and widely used, but a second-best boundary) plus node code that must put the sandbox header and the allow-lists on every response under `/c/`. If that code or the browser's sandbox fails, companion script runs with the node's origin, which is a full takeover of the viewer's session. B4 also puts companion traffic through the node, so a hostile companion can slow the node's own pages in that tab and spend the node's proxy budget, never DNS. The design reduces that risk with one choke point for every `/c/` response, property tests, the browser tests, and a pass that a planted script cannot know. It does not remove it.

**When A would be the better choice:** if companions get browser-trusted certificates (the XDR team's note says names and certificates may later come from the WrenDNS Cloud side), and remote use of LAN-only companions is not wanted. Moving to A then is a new decision.

## 7. The design under B4

### 7.1 Overview

- A **companion registry** in shared configuration: `[[companion]]`, at most 16 entries, replicated to every node.
- **One guarded row**, `companions`, cluster-wide, for adding an entry and for every change that widens what a companion gets (this needs an amendment of ADR-956 point 5; Q2).
- **The pass**: a random value the node makes per session and companion. It is part of every passed-through URL and is checked on every request.
- **A bounded proxy** under `/c/<id>/`, on its own thread, with header allow-lists, fixed limits and no HTML rewriting.
- **A signed assertion** of the user on every forwarded request (`WrenDNS-Assertion`, a compact JWS signed with the node's own key).
- **A sandboxed frame** in one generic pane, under the WrenDNS header and beside the menu, with COOP on the shell.
- **A small message protocol** for the address bar, the theme and links back into the node. No secret crosses it.
- **Node API protections** that become mandatory: a Fetch Metadata gate and an `Origin: null` refusal on `/api/v1`, COOP on UI documents, and one session cookie per request.
- **A companion token** for the companion's own calls to the node, and an **agent path** through the proxy for agents, with scoped node tokens.
- **Health probes** off the DNS path, and menu states for a companion that is down or slow.
- **A public contract**, `docs/companions/contract-v1.md`, with a reference helper that is never in the node's bundle.

The shell's CSP does not change: its `frame-src` stays `'self'`, which is exactly what B4 needs.

### 7.2 Registration

#### Record fields (`[[companion]]`)

| Field | Rule | Default |
|---|---|---|
| `id` | `^[a-z][a-z0-9-]{1,31}$`, unique. Used in the path, the assertion's audience and the tokens. | required |
| `upstream` | `http://` or `https://` host and port the node connects to; no path, user info, query or fragment. Refused: link-local (169.254.0.0/16, fe80::/10), the cloud metadata addresses, multicast and unspecified addresses, and **any address and port a node listener of this node uses**, loopback included (so the proxy can never call the node itself). Loopback on another port is allowed: a companion on the same machine. The address class is checked again on the resolved address at every connect (section 7.7). | required |
| `tls_pin` | For an `https` upstream: the SHA-256 of the companion certificate's public key (SPKI), from discovery, or `webpki` for a publicly trusted certificate. Two pins may be listed for a rotation. | from discovery |
| `label` | 1 to 32 characters from ASCII letters, digits, space and `-_.&()`, shown as text. Refused if equal, ignoring case and spaces, to a node page's label or another companion's. ASCII only in v1, so look-alike letters cannot pass. | the manifest's `name`, if it fits |
| `icon` | A name from the node's icon set (`Icon.svelte`). Never an image the companion supplies. | `inventory` |
| `section` | `Monitor`, `Devices`, `Filtering & DNS`, `System` or `Companions`. | the manifest's hint if valid, else `Companions` |
| `pages` | At most 8 menu entries `{id, label, path}`; `path` starts with `/`, at most 256 bytes, same rules as a deep link (section 7.3). | the manifest's `pages` |
| `min_role` | `viewer`, `operator` or `admin`: below it the entry is hidden and no pass is made. | `viewer` |
| `claims` | Which optional claims the assertion carries: `name`, `email`, `address` (the browser's address as the node sees it). | `["name"]` (Q6) |
| `scopes` | Node scopes for the companion token, from a closed list: `companion:self` always; for the `cmdb` entry, `cmdb:observe`, `cmdb:writeback` and `ops:cmdb_export` (ADR-1118 point 4, owner decision 11, T31.11's migration). Other feed scopes only by a later record. | `companion:self` |
| `request_headers` | Extra request header names the node passes to the companion, at most 8, each `^x-[a-z0-9-]{1,40}$`, never `x-csrf-token`, `x-confirm-token`, `x-forwarded-*` or `x-real-ip`. | the manifest's list |
| `allow_relay` | Whether passes are made, and the agent path answers, on a relayed stream. | `false` (Q4) |
| `enabled` | Off keeps the entry but removes it from the menu and refuses passes and agent requests. | `true` |

Generated, never typed: the companion token (shown once), `created_by` and `created_at`. The cluster also keeps one `registry_id` (16 random bytes, made with the first entry), which names the issuer of every assertion (section 7.5).

**Upstream transport.** Recommended rule (Q3): HTTPS with a pin where the companion offers it; plain HTTP accepted as a weakening, with the preview saying "Traffic between the nodes and this companion is not encrypted. Anyone on that network path can read it and act as the people using it." On a family install today the companion has no certificate, so HTTP is the common case; a companion on the same machine reached over loopback has no network path at all.

**The companion's own console.** The owner's model keeps it outside the integration, at the companion's own address. If that address is a node's host (same IP or name, any port), every browser that visits it sends the node's session cookie to it, because cookies ignore ports. The node cannot stop a direct visit. So the preview warns when the upstream host equals a node host, and the contract says the companion's own console listens on another address or name, or on loopback only (section 7.15).

#### Where it is stored and how it replicates

`[[companion]]` is shared configuration, written through the primary like other shared settings (`spec/12` §4), so every member has the same registry and menu. Node-local overrides (CLU-006) cannot add or change entries. In a mixed cluster the first write waits until every member announces the `companions` feature in its Hello (CLU-010); an older member never receives the section.

#### The guarded step

The row is `Row { id: "companions", label: "Companion pages", paths: &["companion"], mode: Mode::Immediate, proof: None, weakens: companion_widened, test_only: false }`.

**It is cluster-wide, which ADR-956 point 5 does not allow today.** Point 5 makes every guarded setting node-local, with `cluster-git` as the one cluster-wide setting, held by the primary. A registry that differed per node would give different menus and different trust on each node, so this row is previewed and confirmed on the node the admin uses and written through the primary (409 `primary_unreachable` if the primary is out of reach, as for any shared write). This needs the owner's amendment of point 5 (Q2), with `cluster-git` as the precedent. If the owner refuses, the registry becomes per node, and every node needs its own registration.

`companion_widened(old, new)` is true when an entry is added; when `upstream` changes; when `tls_pin` is removed, changed to `webpki` or the scheme goes to `http`; when `allow_relay` turns on; when `claims`, `scopes` or `request_headers` gain an item; when `min_role` is lowered; or when `enabled` turns on. Weakening means a red mark and a sign-in within the last 10 minutes. Removing an entry, disabling it, renaming its label, moving it to another section and editing `pages` never weaken anything and are ordinary admin writes.

The preview states, in plain words, what the companion will get:

> CMDB at http://192.0.2.20:9080 will be shown inside WrenDNS on every node, passed through by each node. Everyone who opens it is identified to it on every request: user ID, user name, role and permissions. It can show anything in its pane. Traffic between the nodes and the companion is not encrypted. Its token can read device observations and the CMDB export, and write a display name hint. It is not offered through WrenDNS Cloud.

Registration and its changes are refused to agent tokens and MCP (as every guarded path is), and over the relay unless the node's relay opt-in for guarded settings is on (`docs/design/hosted.md`). Audit actions: `companion.registered`, `companion.changed`, `companion.removed`. Passes and proxied requests are counted per companion as metrics, not audited one by one.

#### Discovery

The admin types the upstream. `POST /api/v1/companions/discover {"upstream"}` (admin session, CSRF) makes the node fetch `GET <upstream>/.well-known/wrendns-companion/v1/manifest` once, on the companion thread (section 7.7): GET only, no redirects, no cookies, 2 s, at most 16 KiB, the address class checked on the resolved address at connect. For HTTPS it returns the leaf's SPKI SHA-256 for the admin to compare and pin. The answer also gives the resolved addresses. The manifest is untrusted input: labels are checked as above, an icon hint is mapped to a node icon name or dropped, a section hint outside the list is dropped. A companion without a manifest can still be registered by hand.

#### The pairing bundle

After apply, the card shows the bundle once, and offers it as a file. It is JSON:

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

- **Settings → Companions** card: the list with state, upstream, the reachability from each node and the last health; Add (upstream, discover, preview, apply through the existing guarded confirm); Edit for each field, with the weakening mark; Disable; Remove; the pairing bundle, Rotate token and Rotate key. Help topic `companions`. Playwright tests for each control.
- **Settings → Tokens**: a new scope choice "a companion" (`companion:<id>`) for agent tokens (section 7.12), with its Playwright test.
- API: `GET /api/v1/companions` (viewer and up: the menu's view, without tokens); `POST /api/v1/companions/discover` (admin); the guarded preview and apply at `/api/v1/guarded/companions`; `PATCH /api/v1/companions/{id}` for fields that never weaken; `DELETE /api/v1/companions/{id}` (admin, audited; revokes the token and every pass); `POST /api/v1/companions/{id}/token` (admin, rotate); `POST /api/v1/companions/{id}/pass` (section 7.3). The read is also an MCP tool, `list_companions`; nothing that writes is.

### 7.3 The URL space, the pass and deep links

- **The shell route** (what a person shares): `#/c/<id>/<path>?<query>`, for example `https://pi-01.example.net:8443/#/c/xdr/alerts/4711/process/88?sev=high`. It never holds the pass.
- **The browser path** (what the frame loads): `/c/<id>/p/<pass>/<path>?<query>`. The node strips `/c/<id>/p/<pass>` and forwards `/<path>?<query>` to the upstream. The companion sees paths at its own root.
- **The agent path:** `/c/<id>/a/<path>?<query>`, for agents only (section 7.12).
- **Nothing else under `/c/` exists.** Any other form is answered 404 by the node, with the sandbox header like every answer under `/c/`. Inside a prefix, `%2f`, `%5c`, `\`, control characters and `..` segments are refused (400). The companion's own path space has no reserved names.
- **The pass.** `POST /api/v1/companions/{id}/pass {"scheme": "light" | "dark"}`: same origin, session cookie, `X-CSRF-Token` and `Sec-Fetch-Site: same-origin`; interactive sessions only (API tokens, HTTP Basic and wall displays get 403); a user below `min_role` 403; a relayed stream with `allow_relay` off 403 `companion_not_relayed`; a disabled entry 404; at most 10 a minute per session and companion (429). The answer is `{"prefix": "/c/<id>/p/<pass>/", "expires"}`. The pass is 32 random bytes in base64url (43 characters), kept in memory only, with the session, the companion, the relayed flag and the scheme; it is compared in constant time and never logged. One pass per session and companion: a second call returns the same one. It ends when the session ends (sign-out, expiry or revocation), after 30 minutes without a request, after 12 hours at most, when the entry is disabled or removed, and when the node restarts. A pass made on a relayed stream works only on relayed streams, and one made on the LAN only on the LAN. At most 1,024 passes per node; beyond that the longest idle goes.
- **Deep links.** The shell builds the frame URL from the route: the path must start with `/`, must not contain `//`, `\`, control characters or a scheme, and is at most 1,024 bytes with the query. A path that fails opens the companion's first page with a notice. A companion that routes by fragment gets it percent-encoded (`%23`) in the path and decodes it; companions should route by path.
- **Back, reload and sharing.** The frame's own navigations join the tab's history, so Back walks companion pages. Reloading the tab reloads the shell, which asks for the pass again (the same one while it lives) and reopens the frame at the route. A shared link carries the shell route only; the receiver gets their own pass.
- **"Open in new tab"** in the pane's strip opens the same shell route in a new tab. There is no unframed view of a companion through the node; its own console is at its own address (section 2).

### 7.4 Requests: what the node strips and adds

**The request allow-list** (browser path). The node forwards only: `Accept`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Content-Type`, `Content-Length`, `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range`, `Range`, `Pragma`, `User-Agent`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `Sec-Fetch-User`, `Last-Event-ID`, and the entry's `request_headers`. Everything else is dropped, notably `Cookie`, `Authorization`, `Proxy-Authorization`, `Origin`, `Referer`, `X-CSRF-Token`, `X-Confirm-Token`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, any incoming `WrenDNS-*`, `Upgrade` and every hop-by-hop header. `Host` is the upstream's.

**The node adds:**

| Header | Value |
|---|---|
| `WrenDNS-Assertion` | the signed assertion of section 7.5, made for this request |
| `WrenDNS-Prefix` | `/c/<id>/p/<pass>/` (agent path: `/c/<id>/a/`) |
| `WrenDNS-Embed` | `frame` when `Sec-Fetch-Dest` is `iframe`; `top` for any other browser document; `agent` on the agent path |
| `WrenDNS-Theme` | `light` or `dark`, from the pass; a later change comes by message |
| `WrenDNS-Contract` | `1` |
| `WrenDNS-Request-Id` | a random ID the node also logs, for joining the two logs |

**Requests the node refuses before forwarding:** a method outside `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` (405); an `Upgrade` (501 `upgrade_unsupported`, section 7.7); on the browser path, a request with no `Sec-Fetch-Site`, and a request with `Sec-Fetch-Site: same-origin` whose `Sec-Fetch-Dest` is not `iframe` or `document`. The last rule means a node page can never load companion bytes as a script, style or worker: legitimate subresources come from the opaque frame and are `cross-site`, so only a planted tag in a node page would match, and it would also need the pass. `OPTIONS` preflights are answered by the node itself and never forwarded: the methods above; the allowed headers are `Content-Type`, `Accept`, `Last-Event-ID` and the entry's `request_headers`; `Access-Control-Max-Age: 600`.

### 7.5 The assertion on every forwarded request

`WrenDNS-Assertion` is a compact JWS (RFC 7515), header `{"alg": "EdDSA", "typ": "wrendns-companion-assertion+jwt", "kid": "<key id>"}` (RFC 8037; explicit typing per RFC 8725). The key signs nothing else.

| Claim | Value |
|---|---|
| `iss` | `wrendns:reg:<registry_id>`. It is stable: a stand-alone node that starts a cluster keeps its shared configuration and so the same ID; a node that joins a cluster takes the cluster's registry, where its old entries do not exist. |
| `aud` | `wrendns-companion:<id>` |
| `node` | the signing node's name, such as `pi-01` |
| `via` | `lan` or `relay` |
| `kind` | `user` or `agent` |
| `sub` | `user:<user_id>`, the node's stable user ID (it survives a rename); `token:<token_id>` on the agent path |
| `name`, `email` | only as `claims` allows |
| `cip` | the browser's address as the node sees it (for the relay, the reported address), only if `claims` holds `address` |
| `role` | `viewer`, `operator` or `admin` (section 7.13) |
| `perms` | the ADR-1049 custom-role permissions, empty for a built-in role |
| `amr`, `auth_time` | how and when the node session was made (`["pwd"]`, `["pwd", "otp"]`, `["oidc"]`) |
| `sid` | base64url of SHA-256(`"wrendns/companion/sid/v1"` ‖ registry ID ‖ companion ID ‖ session ID), first 22 characters: one stable value per session and companion, for the companion to key its own state |
| `htm`, `htu` | the method, and the path and query as forwarded (after the prefix is stripped) |
| `iat`, `exp` | `exp` is at most `iat` + 30 |
| `jti` | 128 random bits, base64url |

**What the companion checks, on every request that needs to know who it is:**

1. `alg` is `EdDSA`, `typ` is `wrendns-companion-assertion+jwt`, `kid` is in its key set, and the signature verifies.
2. `iss` is the one in its pairing bundle, and `aud` is its own ID.
3. `htm` and `htu` equal the request it received.
4. `iat` is not in the future and `exp` has not passed, with at most 10 s of leeway; `exp − iat` ≤ 30.
5. `jti` has not been seen in the last 60 seconds. **A companion with several instances shares this cache**, or sends every request for one `sid` to one instance.
6. `role` is one of the three node roles.

A failed check refuses the request and logs the reason without the assertion. A companion never logs the assertion or the pass.

**What the binding buys:** the assertion only travels from the node to the companion. A copy taken on that leg (possible only on a plain-HTTP upstream) is good for one request, the same method and path, within 30 seconds, once.

**Keys** (Q7). Each member makes its own Ed25519 key when the first companion is registered and keeps it in its secret store (OPS-014). `kid` is the first 16 bytes, base64url, of SHA-256 of the public key. Each member announces its current and next public key with its member record (behind the `companions` feature), so any node can serve the whole set: `GET /api/v1/companions/self/keys` (the companion token) returns a JWKS of Ed25519 OKP keys, each with its `kid` and node name. Keys rotate every 90 days and on demand from the card; a new key is announced 24 hours before it signs, and an old one stays in the set 24 hours after its last use. The companion refreshes the set every hour and on an unknown `kid` (at most once a minute), over the transport of its pairing bundle. A removed member's keys leave the set at once.

**Why one key per node and not one shared key:** the cluster already copies one private key, the CA key, to eligible members (ADR-051). A grant key could ride the same path, but resolver pods never receive it and also serve the UI, so they would need their own keys anyway; and every copy of a private key widens who can sign for everyone. **The residual this leaves:** a member that holds or held the CA key can make a certificate for another member's node ID and announce a key under that member's name, until CA rotation (T5.4b) or per-node registered keys (T27.19). Removing an eligible member therefore needs a CA rotation before its power to announce keys is really gone. The Companions card says so when such a member is removed.

**A locked secret store** means the node cannot sign: the proxy answers 503 `secrets_locked`, the pane says so, and DNS is not affected.

### 7.6 Responses: what the node strips, rewrites and adds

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

**`Location`.** An absolute path (`/x`) becomes `/c/<id>/p/<pass>/x`; a relative reference is kept; an absolute URL on the upstream's own origin is rewritten to the prefix; any other URL is refused with 502 `redirect_off_companion` and a node page that names the host as text. The body of a redirect is dropped.

**The node adds, on every answer under `/c/`** (its own errors included):

- `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads; frame-ancestors <the exact origin of this request>; object-src 'none'`. The origin is the scheme and the `Host` of the request, which the node only answers for its own names. It is written out, not `'self'` (section 4.2).
- `X-Content-Type-Options: nosniff`, and `Content-Type: application/octet-stream` when the companion sent none.
- `Referrer-Policy: no-referrer`, so a link out of the companion never carries the pass.
- `Access-Control-Allow-Origin: null` with `Vary: Origin` when the request's `Origin` is `null`; `Access-Control-Expose-Headers: ETag, Content-Disposition, Retry-After, WrenDNS-Proxy-Error`. Never `Access-Control-Allow-Credentials`.

Bodies pass through unchanged, compressed or not. The node never parses or rewrites HTML.

**What `Access-Control-Allow-Origin: null` exposes:** any opaque document anywhere could read an answer from `/c/…`, but only with the pass in the URL, and the pass is never in a link, a referrer or the shell's address bar. Without it the node answers 401.

**One choke point.** Every answer under `/c/` leaves through one function that applies the allow-list and adds the headers above. A property test feeds it arbitrary header sets and status codes and checks that no answer leaves without the sandbox policy, `nosniff` and `no-referrer`, and that no dropped header survives. A table test covers the path forms of section 7.3.

### 7.7 The proxy: where it runs, limits and timeouts

**The rule: DNS never waits on a companion.** Nothing a companion does is on the DNS path, the node's readiness, or the answer of any node API call other than its own `/c/` path.

- **Where it runs.** The request handler for `/c/` runs on `wrendns-rt`, beside the rest of the API, and does only bounded work: the pass lookup (a hash map), the allow-lists, and moving body chunks between two bounded channels. Everything slow runs on a dedicated thread, `wrendns-companion`, with its own current-thread Tokio runtime and lowered priority (nice 10; not the idle class, under which a page could stall whenever anything else runs): the upstream connections, TLS, the assertion signatures, the health probes and discovery. The thread starts with the first enabled entry and stops with the last. It shares no lock with the DNS pipeline; the registry is read through an `ArcSwap`.
- **Concurrency.** At most 8 requests in flight per companion and 16 per node. Beyond that a request waits in a queue of at most 32 for at most 5 s, then gets 503 `companion_busy` with `Retry-After: 1`. Server-sent event streams have their own caps: one per pass and 8 per node.
- **Timeouts.** Connect 2 s. The answer's headers within 15 s (else 504 `companion_timeout`). At most 30 s between body chunks in either direction. At most 120 s for a whole exchange, except an SSE stream.
- **Sizes.** Request headers at most 16 KiB and URLs at most 8 KiB (431 and 414). Request bodies at most 8 MiB (413). Answer headers at most 32 KiB (502). Answer bodies at most 64 MiB (the connection is closed and the cut counted). Bodies are streamed, never held whole.
- **Memory per exchange.** The two body channels hold at most 4 chunks of 16 KiB each, and the upstream connection's read buffer is capped at 64 KiB, so one exchange holds at most about 192 KiB. **The total cap:** 16 exchanges × 192 KiB, plus 8 SSE streams × 64 KiB, plus at most 16 pooled upstream connections (2 idle per companion, closed after 30 s) × about 48 KiB of TLS state, plus 1,024 passes × about 160 bytes: about **4.5 MiB at the most**. With companions registered and no traffic: about 0.3 MiB (the thread, the registry, one TLS client configuration). With none: nothing, the thread does not run.
- **The address check at every connect.** The upstream's name is resolved on each new connection, and the address must pass the field's rules again (no link-local, metadata, multicast or own listener). A changed address is shown on the card. This stops a name from being re-pointed at an internal service the admin did not choose.
- **SSE: supported.** A `text/event-stream` answer is exempt from the 120 s cap and must send something at least every 45 s (a comment every 15 s is the contract). Reason: the XDR and MCP both push events, SSE is plain HTTP, and the node's limits hold for it.
- **WebSocket: not in v1** (501 `upgrade_unsupported`). Reasons: the API listener is HTTP/1.1 only, so each WebSocket is a TCP connection of its own that holds one of the browser's 6 connections to the node for as long as it is open, and through the relay one of the node's 32 UI streams; an upgrade needs a second code path on both legs with its own message limits; SSE covers server push. It can be reconsidered when the API listener speaks HTTP/2.
- **Upstream protocol.** HTTP/1.1 with keep-alive, through the hyper client already in the tree. TLS checks the pin, or WebPKI for `webpki`.
- **Benchmarks.** `make bench-smoke` with a companion stub that floods, one that stalls, and one that streams 64 MiB shows no change in DNS p99. A Pi-sized run measures RSS against the estimates above.

### 7.8 When the companion is down or slow

- **Probe.** While at least one companion is enabled, the `wrendns-companion` thread calls `GET <upstream>/.well-known/wrendns-companion/v1/health` every 30 s per companion, one request in flight per companion, 2 s timeout, at most 1 KiB read, no redirects, no cookies, the address checked at connect. The answer is `{"status": "ok" | "degraded" | "down", "reason"?, "version"?}`. The node keeps the status, a reason code of at most 64 characters, the time and the version; never the raw body.
- **No effect on the node's health.** A failing companion is not a node health reason. It shows on the Companions card, in the menu and as the metric `wrendns_companion_up{companion}`.
- **Menu states:** **available** (no mark); **degraded** (a warning mark and the reason); **unavailable** (grey, "Not answering": the probe fails or says `down`); **not through WrenDNS Cloud** (the shell is on a relay name and `allow_relay` is off). An unavailable entry still opens, because a probe can be wrong.
- **What the node answers.** For a document request that cannot be served it returns a small node page (no script, the node's stylesheet, the sandbox header) inside the frame: "<label> is not answering (no answer within 15 s). DNS is not affected." with the reason. Other requests get a JSON problem with the header `WrenDNS-Proxy-Error` set to one of `companion_unreachable`, `companion_timeout`, `companion_busy`, `pass_expired`, `body_too_large`, `upgrade_unsupported`, `redirect_off_companion`, `secrets_locked`.
- **The pane.** A loading strip for up to 10 s, then, if no `hello` came, "<label> did not answer" with Reload and the reason from health. The shell is never blocked; the frame keeps no shared state with it.

Per-node probes can disagree (one node reaches the companion and another does not). That is accepted and shown per node.

### 7.9 The shell: pane, menu and messages

`GET /api/v1/companions` returns, per enabled entry the user's role reaches, `{id, label, icon, section, pages[], state, reason, checkedAt}`. The shell adds one menu link per page to its section, after the built-in pages, with a small companion mark and the state. The static `pages` array stays; `current` gains one prefix match for `/c/`.

The pane (`CompanionPane.svelte`, one for all companions) has a strip the frame cannot cover: the companion's label, the words "Companion, passed through by <node>", the state, Reload and "Open in new tab". Under it the frame fills the content area and scrolls inside itself:

```html
<iframe src="/c/cmdb/p/<pass>/ci/ci_0123…"
  sandbox="allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads"
  allow="clipboard-write" referrerpolicy="no-referrer" title="CMDB"></iframe>
```

No `allow-same-origin` (the page stays opaque), no `allow-top-navigation*` (it cannot move the WrenDNS tab), no `allow-modals` (no fake browser dialogs), no device permissions. `allow-popups-to-escape-sandbox` lets a link to an outside site open normally; it is safe only because the shell sends COOP `same-origin` (section 7.10), and is dropped if Q10 says so. The shell drops the frame when the user leaves the route.

**Messages** (`wrendns.companion/1`). Each is a JSON object `{wrendns: 1, type, …}` of at most 8 KiB; unknown types and larger messages are dropped and counted. The shell accepts a message only when `event.source === frame.contentWindow`; `event.origin` is always `"null"`. The shell posts to the frame with `targetOrigin "*"`, so it never sends a secret: there are no grants and no passes in messages. The frame accepts a message only when `event.source === window.parent` and `event.origin === location.origin`.

| Direction | Type | Fields and rules |
|---|---|---|
| frame → shell | `hello` | `contract` |
| shell → frame | `init` | `contract`, `companion` (id), `node` (name), `via`, `route` (path), `route_from` (`load` when the route came with the page load or a hash change the shell did not make, else `menu`), `theme` (section 7.11), `locale` |
| frame → shell | `navigated` | `path`, `title`. The path follows the deep-link rules of section 7.3 or is dropped. The shell sets its hash to `#/c/<id>` + path with `replaceState` and the title to `<label>: <title> · WrenDNS` (title at most 80 characters, as text). |
| shell → frame | `route` | `path`, `route_from`: the shell's hash changed to another path of the same companion; no reload. |
| shell → frame | `theme` | as in `init` |
| frame → shell | `open_node` | `route`: `queries`, `clients` or `device`; `params` checked per route (a device ID matches `^(ci|dev)_[0-9a-f]{32}$`). Never a settings, guarded, confirm, cluster, user or token page. |
| frame → shell | `reauth` | the node said `pass_expired`: the shell asks for a pass again (one a minute at most) and reloads the frame at the current route. |
| shell → frame | `signed_out` | none |

**Deep links are views, never actions.** Any page on the web can send a person to `#/c/<id>/<path>`, and the shell will load that path as them. So the contract says a `GET` or `HEAD` never changes state, and a companion opened with `route_from: "load"` shows the view and nothing more. A change needs a request from the companion's own page, which a link cannot make, because it does not know the pass.

### 7.10 The node's own protections (mandatory under B4)

- **COOP.** `Cross-Origin-Opener-Policy: same-origin` on UI documents. Without it, a popup that escaped the sandbox could navigate the WrenDNS tab (reverse tabnabbing, or a timed click on a node page). It costs nothing the node uses: the node opens nothing with `window.opener`.
- **A Fetch Metadata gate on `/api/v1`.** A browser request with `Sec-Fetch-Site: cross-site` or `same-site` is refused (403 `cross_site_refused`), except a `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, which keeps the OIDC callback and confirm links working. Any request with `Origin: null` is refused. Agents send neither header and are unaffected.
- **`Cross-Origin-Resource-Policy: same-origin`** on `/api/v1` answers.
- **One session cookie.** A request that carries more than one `wrendns_session` cookie is refused with 400 `duplicate_session_cookie`, and the answer clears both. A planted cookie then can only sign the user out, never sign them in as someone else.
- **The `__Host-` prefix** (Q8, recommended): on HTTPS the session cookie becomes `__Host-wrendns_session`, which stops a sibling host from planting it. It does not help against another port of the same host (section 4.3), so it is not mandatory under B4. It signs everyone out once.

The shell's CSP stays exactly today's string: `frame-src` falls back to `'self'`, so the frame can only hold node-origin pages, and `frame-ancestors 'none'` with `X-Frame-Options: DENY` stays, so nothing can frame the node's own UI.

### 7.11 Chrome and theme

- **The embed signal.** `WrenDNS-Embed: frame` on the request, and the `init` message. A companion that gets it drops its own header, navigation and sign-in and shows only its content. The pane gives it the whole content area.
- **Theme tokens.** `init` and `theme` carry `{scheme: "light" | "dark", tokens: {…}}`: the resolved values, read with `getComputedStyle` on the shell's root, of a frozen list from `ui/src/brand.css`: `--brand-surface`, `--brand-surface-raised`, `--brand-surface-sunken`, `--brand-line`, `--brand-line-strong`, `--brand-ink`, `--brand-ink-muted`, `--brand-sky`, `--brand-on-sky`, `--brand-sky-soft`, `--brand-sky-strong`, `--brand-on-sky-strong`, `--brand-ok`, `--brand-ok-soft`, `--brand-warn`, `--brand-warn-soft`, `--brand-alert`, `--brand-alert-soft`, `--brand-focus-ring`, `--brand-font-sans`, `--brand-font-mono`, `--type-body-size`, `--type-body-sm-size`, `--type-label-size`, `--type-h1-size`, `--type-h2-size`, `--type-h3-size`, `--space-1`, `--space-2`, `--space-3`, `--space-4`, `--space-6`, `--space-8`, `--space-12`, `--radius-sm`, `--radius-md`, `--radius-lg`, `--radius-full`. `WrenDNS-Theme` on the request lets the server paint the first page in the right scheme. The shell sends `theme` again when the scheme changes. The companion sets the values as custom properties on its own root, never as stylesheet text, and loads its own fonts. Within contract 1, names are only added. A companion that ignores them still works.

### 7.12 The companion token and agents

**The companion token** (the companion calling the node) is made at registration, belongs to the principal `companion:<id>` (role Operator) and carries `companion:self` and the entry's `scopes`. The node's API refuses it everywhere except: `GET /api/v1/companions/self` (its own entry and the issuer), `GET /api/v1/companions/self/keys`, and the routes its scopes name (for the CMDB: `GET /api/v1/observations` and its siblings with `cmdb:observe`; `PUT /api/v1/devices/{id}/cmdb-hint` with `cmdb:writeback`; `GET /api/v1/cmdb/export` with `ops:cmdb_export`, as ADR-1118 and T31.10 and T31.11 have them). Adding a scope is a weakening.

**Agents reach a companion through the node** (Q5, amends ADR-1118 point 8 if accepted). An agent calls `/c/<id>/a/<path>` with `Authorization: Bearer <node token>` whose scopes hold `companion:<id>` (a new scope, in no default or wildcard grant, chosen on the Tokens page). The node checks the token, drops the header, and forwards with an assertion whose `kind` is `agent`, `sub` is `token:<token_id>` and `role` is the token owner's role. The companion never sees a node token, so a hostile companion cannot replay one against the node. A browser request (one with `Sec-Fetch-Site`) on the agent path is refused, and so is a token without the scope. The agent path follows `allow_relay` and the same limits; MCP's streaming answers are SSE. This replaces ADR-1118's `GET /api/v1/auth/me` check and the first version's introspection route, which is gone.

### 7.13 Roles

The node sends node roles only. The companion maps them and owns the mapping. The contract publishes default tables:

| Node role | CMDB companion | XDR (its stated roles) |
|---|---|---|
| `viewer` | Viewer | viewer |
| `operator` | Operator | analyst |
| `admin` | Admin | admin |

A companion never maps a node role to more than its table says, and the node never learns companion roles. `min_role` hides an entry and refuses a pass below that role; the companion still enforces its own rules.

**Custom roles.** ADR-1049 point 5 defines a custom role as a set of `(kind, verb)` permissions, with `viewer`, `operator` and `admin` as built-in presets; custom roles are not built yet. When they are, `role` is the highest built-in preset whose permissions are all inside the custom role's (at least `viewer`), and `perms` lists the custom role's permissions. A companion that does not read `perms` therefore never grants more than a preset the user fully has. Until custom roles exist, every user has a built-in role. This reading is noted against ADR-1049 when T31.22 is built.

### 7.14 Clusters and the relay

- **Registry:** replicated, so every member has the same menu.
- **Each node proxies** with its own pass table, its own key and its own probes. A browser talks to one node, so a pass made there is used there.
- **Grants while the primary is down:** passes and assertions need only the local node (sessions, users and roles are local or replicated; sign-in works read-only, `spec/12` §6).
- **The relay** needs nothing from the hosted service and no `spec/14` change: a relayed browser reaches the node's UI on `<slug>.<suffix>` or `<node>.<slug>.<suffix>`, port 443, and `/c/` is a path of it. `allow_relay` (off by default, a weakening) lets passes be made on relayed streams; such passes work only on relayed streams, and assertions carry `via: "relay"` so the companion can apply stricter rules. Companion traffic counts against the 32 UI, API and MCP streams of a node; with HTTP/1.1 one browser uses at most 6 of them, an SSE stream included.
- **Mixed versions:** the `companions` feature gate (section 7.2).

### 7.15 The public contract v1

Published as `docs/companions/contract-v1.md`, with JSON Schemas for the manifest, the health answer, the messages, the assertion and the pairing bundle, and a framework-neutral reference helper of about 2 KiB (`docs/companions/wrendns-companion.js`, not in the node's bundle) that reads the prefix, verifies messages and applies the theme. Example names in the document are only `pi-01`, `pi-02`, `k8s-a`, `node-a` and `example.com` or `example.net` names; example addresses only from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. WrenDNS lists and vets nothing.

**A companion serves, at its upstream root:**

1. `GET /.well-known/wrendns-companion/v1/manifest`: `{"schema": "wrendns.companion.manifest/1", "id", "name", "version", "publisher", "pages": [{"id", "label", "path"}], "section_hint", "icon_hint", "request_headers": [], "roles": {"viewer": "…", "operator": "…", "admin": "…"}}`. `section_hint` is one of `Monitor`, `Devices`, `Filtering & DNS`, `System`, `Companions`; `icon_hint` is a name from the published icon list; other values are dropped.
2. `GET /.well-known/wrendns-companion/v1/health`, as in section 7.8, within 2 s.
3. Its pages and API at its root. The node strips the prefix.

**A companion must:**

4. Verify `WrenDNS-Assertion` on every request that needs identity, with the checks of section 7.5, and treat a request without a valid one as anonymous.
5. Never change state on `GET` or `HEAD`, and show only a view when opened with `route_from: "load"`.
6. Use URLs relative to the prefix in the browser: write `<base href="…">` from `WrenDNS-Prefix` into each HTML page, or read the prefix with the helper. An absolute `/…` path in the browser goes to the node, which refuses it. (For the XDR: its ~400 `/api/…` calls go through one base URL.)
7. Keep no state in cookies, Web Storage, IndexedDB or service workers; key server-side state by `sid`. Push by SSE, at most one stream per page, a comment at least every 15 s. No WebSocket.
8. Drop its own chrome when `WrenDNS-Embed` is `frame`.
9. Implement the messages of section 7.9 with their checks, and send `navigated` on every page change.
10. Keep its role table (section 7.13) and refresh keys (section 7.5).
11. Keep its own console, if it has one, off every node's host (another address or name, or loopback only), because a browser sends the node's cookie to every port of the node's host.

**A companion must not:** rely on `Set-Cookie` (dropped), rely on any header outside the allow-lists (dropped), redirect outside its prefix (refused), log `WrenDNS-Assertion` or the pass, or ask for a WrenDNS password or code inside its pane. WrenDNS never asks for one there, and its documentation says so.

**Versioning.** `contract` is a major number. Within a major, fields, headers and message types are only added, and both sides ignore what they do not know. A new major is supported beside the previous one for at least one release. A companion that needs a newer contract than the node has gets a pane saying so.

**Conformance.** The repository ships a stub companion used by the node's tests. It doubles as the example for third parties.

### 7.16 What version 1 leaves out

- WebSocket (section 7.7).
- An unframed view of a companion through the node.
- Write scopes beyond the CMDB's write-back hint, and any companion action that changes the node (HomeXDR's "block a domain" needs its own record, #195).
- Cards or widgets from a companion on node pages. Links into a companion from node pages only where a node feature already names a companion object (the CMDB's `ci_` link on a device panel).
- Pairwise user IDs: `sub` is the node's user ID, so two companions can tell they see the same user.
- Per-node registrations, companion-supplied icons, notifications from companions, and any listing of companions.

### 7.17 Cost

| Item | Estimate or measurement |
|---|---|
| **UI bundle** | Measured today: 489.6 of 512 KiB gzipped, 22.4 KiB left (this branch, 2026-11-28). Added: the pane with the message protocol, about 1.5 to 2 KiB (no grant handling); the menu merge and the route prefix, under 1 KiB; the Companions card, about 2 KiB; the Tokens page scope choice, about 0.2 KiB. **About 4 to 5 KiB in total** (not measured; T31.23 measures it). The CMDB page leaving the node (T31.13) frees 11.6 KiB. |
| **Node code** | Registry, validation and the guarded row, about 400 lines. API routes (list, discover, pass, token, self, keys), about 450. The pass table, about 150. The proxy (allow-lists, rewriting, limits, streaming, SSE, CORS, errors), about 900. Assertion signing and the key set, about 250. The companion thread with probes and discovery, about 250. The agent path, about 100. The node protections of section 7.10, about 150. **About 2,650 lines of production Rust and 1,800 of tests.** |
| **Dependencies** | None new. The hyper client, rustls, `webpki-roots`, `http-body-util`, `ring`, `arc-swap` and the JOSE code are in the tree; the binary's hyper may gain its `client` feature, which other crates already enable. |
| **Binary and image** | About 150 to 250 KiB uncompressed, about 0.1 MiB compressed in the image (not measured). |
| **RSS** | Zero with no companion. About 0.3 MiB with companions and no traffic. At most about 4.5 MiB at full load (section 7.7). Against the 32 and 128 MiB gates. Not measured; T31.21 measures it on a Pi-sized container and corrects the design if it differs. |
| **CPU** | One Ed25519 signature per forwarded request on the companion thread: an estimated 50 to 100 µs on a Pi 4 (not measured), so about 4 ms for a page of 50 requests. |
| **DNS path** | No change. `make bench-smoke` with a flooding, a stalling and a streaming companion shows no p99 difference. |

## 8. Option A, if the owner chooses it

A is the first version's recommendation, corrected by its security review. If the owner picks A, this section replaces sections 7.3 to 7.10 and 7.12; the registry, the guarded row, health, the theme, the roles and the contract's structure stay. A's own questions are listed at the end.

- **The frame** is the companion's own HTTPS origin: `<iframe src="https://cmdb.example.net:9443/…" sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads" allow="clipboard-write" referrerpolicy="no-referrer">`. `allow-same-origin` is safe because the frame's origin is never the node's (registration refuses that).
- **COOP is mandatory, not optional.** With `allow-popups-to-escape-sandbox`, a popup is unsandboxed and can set `opener.top.location`, which swaps the WrenDNS tab for a fake page or times a click on a node page. `Cross-Origin-Opener-Policy: same-origin` on UI documents cuts that link (BT7). Without COOP, the escape flag must go.
- **The CSP** gains `frame-src` with the exact registered origins, built from validated stored values. Because the UI is one document with hash routing, that `frame-src` applies on every node page, sign-in and the guarded review included; a future HTML-injection bug could then frame a registered companion there. Serving the pane from its own document path (for example `/c/`) with its own CSP would limit `frame-src` to that page.
- **Same host is refused, and checked by address.** Cookies ignore ports, so a companion on a node's host receives the node's session cookie. Registration refuses an IP-literal companion host equal to any address of any member (each member's interface addresses when it listens on a wildcard), and a host name that resolves to one. At run time, when the companion's host equals `location.hostname`, the shell does not draw the frame or the link at all.
- **Same-site siblings need `__Host-` and the Fetch Metadata gate.** A companion at `cmdb.example.net` beside a node at `pi-01.example.net` is same-site: it could plant `wrendns_session` with `Domain=example.net`, and `SameSite=Strict` does not stop its requests. Under A, the `__Host-` cookie, the duplicate-cookie rule and the gate of section 7.10 are mandatory whenever a companion is same-site with a shell origin.
- **HTTPS.** The companion origin is HTTPS with a certificate the browser trusts. An HTTP companion only in a new tab, and only when every node origin is HTTP. Shell origins that are `http://` get no grants unless the companion is in that all-HTTP tab mode.
- **The grant.** `POST /api/v1/companions/{id}/grant {nonce}` from the shell, same origin; a 60-second JWS for the companion's audience, handed to the frame over a `MessageChannel` after a `hello` checked by `event.source` and the exact origin. **The nonce is issued by the companion's backend**, single use and bound to a pre-session it holds, so a stolen grant cannot be paired with a nonce of the thief's choosing; the `jti` cache is shared by every instance. The frame keeps its session in memory (Safari blocks third-party cookies; Firefox partitions them), at most 15 minutes, renewed from new grants.
- **The tab flow** (fallback) uses the shell route `#/c-launch/<id>?nonce=…&path=…`, outside the companion's path space, and returns the grant in the fragment of the registered callback.
- **Deep links** are views only, as in B4; `init` carries `route_from`.
- **`navigated`** follows the deep-link rules, and the title is `<label>: <title> · WrenDNS`.
- **Labels** are ASCII as in B4.
- **The probe and discovery** check the resolved address at every connect.
- **Agents** under A use companion-audience tokens checked at `POST /api/v1/companions/self/introspect`, which answers `{active: false}` unless the token's audience is the calling companion and never answers for any other token; the answer carries `aud`, and the companion checks it.
- **Through the relay** a LAN-only companion is out of reach ("on your network only"). A companion with its own public name and trusted certificate can be framed when allowed.
- **Cost:** about 1,600 lines of Rust; about 4 to 6 KiB of bundle; no companion traffic through the node.

A's own questions: the frame permissions (with COOP mandatory); same-host refusal by address; HTTPS only, with HTTP as a tab when the node is HTTP; the 15-minute embedded session; companion-audience agent tokens with introspection.

## 9. Option C, if the owner chooses it

The registry, the guarded row, health and the contract stay. The menu link opens the companion in a new tab, signed in through A's tab flow. There is no pane, no message protocol and no CSP change. The companion's own address must not be a node's host (cookies, as above).

## 10. Risks under B4

1. **A failure of the containment is a takeover.** If a passed-through answer ever leaves without the sandbox header, or the browser's sandbox fails, companion script runs with the node's origin. Bounded by the one choke point, its property test, the path table test, the browser tests of section 5 and the pass, which a planted tag cannot know. This is the main way B4 is riskier than A.
2. **Phishing inside the pane.** A hostile companion can draw a fake WrenDNS sign-in or confirm under the node's own address bar, which is more convincing than under A. The strip outside the frame, no `allow-modals`, no `WWW-Authenticate`, and the documented rule that WrenDNS never asks for credentials inside a companion pane reduce it; they do not remove it. The admin's guarded registration is the trust decision, and the preview says so.
3. **Identity disclosure.** Everyone who opens a companion is identified to it on every request. By design; the preview states it.
4. **Load on the node.** A hostile or broken companion can use its share of the proxy's limits and slow the node's own pages in the same tab (6 browser connections, shared). Bounded by the caps of section 7.7; DNS is not affected.
5. **Plain-HTTP upstreams.** Anyone on the path between a node and the companion can read the traffic and replay an assertion once within 30 s for the same request. A weakening the preview names.
6. **Requests from the node to an address an admin typed.** Bounded by the address rules at every connect, the refusal of the node's own listeners, fixed paths for probes and discovery, and admin-only registration.
7. **The companion's own console on a node's host** receives the node's cookie on a direct visit. Warned at registration and ruled out by the contract; the node cannot prevent it.
8. **A compromised member can sign assertions** for any user to any companion with its own key. Accepted: a member is already trusted with sessions. A member that holds or held the CA key can announce keys under another member's name until CA rotation or T27.19 (section 7.5).
9. **Through the relay** a companion is reachable from the internet, by people the node has signed in, when `allow_relay` is on. Passes are bound to relayed streams.
10. **Browsers change.** The behaviours of section 5 are tested on all three engines before node code, and again in the closing task.
11. **ADR-1118's agent-token forwarding** stays a risk unless the owner accepts Q5.

## 11. The CMDB companion as the first user

When ADR-1121 is accepted (under B4; A differs only where marked):

- `[cmdb_feed] companion_url` (`docs/design/cmdb-companion.md` §7.4) is replaced by a `[[companion]]` entry with `id = "cmdb"`, section `Devices`, icon `cmdb` and `scopes = ["cmdb:observe", "cmdb:writeback", "ops:cmdb_export"]`, so write-back (owner decision 11) and the migration import keep working. The new-tab link becomes the pane.
- The pairing that T31.9 put on a Settings → CMDB companion card (the token and the signing key) moves to the Companions registration. The CMDB card keeps the feed's own settings and the last pull. **There is no signing key made at pairing any more** (`cmdb-companion.md` §7.3, and the Helm Secret of its section 8): the node signs with its per-node keys and the companion fetches them as a JWKS.
- **T31.11's sign-in changes.** Under B4 there is no `/api/v1/auth/companion-grant` sign-in page and no companion session of 8 hours: the companion reads `WrenDNS-Assertion` on each request and keys its state by `sid`. (Under A, the sign-in is the grant of section 8, with a 15-minute embedded session and ADR-1118's 8 hours only in the tab flow.)
- T31.13's step "Devices → CMDB as a link when `companion_url` is set" becomes "the `cmdb` registry entry".
- The device panel's link to `<companion>/ci/<uid>` becomes the deep link `#/c/cmdb/ci/<uid>`.
- If Q5 is accepted, ADR-1118 point 8's `/auth/me` check of agents' node tokens is replaced by the agent path.
- T31.9 and T31.11 carry a dated note: their signing-key and companion-grant parts wait for ADR-1121 and follow it once accepted. They can start their other parts now.

## 12. Questions for the owner

Ordered by importance; two questions that were really one are merged. Each has a recommendation.

- **Q1. Embedding.** B4, the sandboxed pass-through (recommended: it is the only option that works today for plain-HTTP companions, clusters and the relay, and its containment can be stated and tested; A is safer if a control fails); A with C as the fallback; or C only. Choosing B4 makes its containment mandatory as one set: the sandbox and its header on every `/c/` answer, the allow-lists, COOP, and the `/api/v1` gate.
- **Q2. A cluster-wide guarded row.** Amend ADR-956 point 5 so the `companions` row is previewed on one node and applied on every node through the primary, with `cluster-git` as the precedent (recommended: a registry that differs per node gives different menus and trust per node); or keep point 5 and register on each node.
- **Q3. Upstream transport.** HTTPS with a pin where the companion has it, plain HTTP as a weakening named in the preview (recommended: family installs are plain HTTP today, and a same-machine companion on loopback has no network path); or HTTPS only.
- **Q4. The relay.** Off per companion by default, with a guarded opt-in (recommended: the relay opt-ins of `hosted.md` work the same way); or on by default.
- **Q5. Agents.** Agents reach a companion through the node's agent path with a `companion:<id>` node token, replacing ADR-1118 point 8's `/auth/me` check (recommended: a hostile companion then never holds a node token); or keep ADR-1118 as it is.
- **Q6. Claims released by default.** User ID, user name, role and permissions, with email and address opt-in (recommended: the CMDB's audit needs the user name); or user ID and role only.
- **Q7. Grant keys.** One key per node, published as a JWKS (recommended: resolver pods never hold the CA key and would need their own keys anyway; every copy of a private key widens who can sign); or one key copied to every eligible member over ADR-051's path.
- **Q8. The `__Host-` session cookie.** Rename it on HTTPS in the same milestone (recommended: it closes cookie planting from sibling hosts, which the duplicate-cookie rule only turns into a sign-out); it signs everyone out once.
- **Q9. Limits.** 16 companions, 8 pages each; 8 and 16 requests in flight; 8 MiB requests and 64 MiB answers; SSE yes, one per page; WebSocket not in v1 (recommended); or other numbers.
- **Q10. Frame permissions.** Popups that escape the sandbox, downloads and clipboard write, no modals (recommended: outside links work normally, and COOP is mandatory); or popups that stay sandboxed.
- **Q11. Menu placement.** The section the manifest asks for, with the admin able to change it (recommended); or always a Companions section.

## 13. Tasks

T31.18 to T31.26 in `spec/10-roadmap-and-tasks.md`, milestone M31, written for B4. None starts before T31.18 records the owner's answers; if Q1 is not B4, T31.18 rewrites T31.19 to T31.26 for the chosen option before any of them starts.
