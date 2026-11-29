# Companion pages in the WrenDNS shell — design

Status: design only, Proposed 2026-11-28 (ADR-1121), third version. Nothing here is built, and no node code is written before the owner accepts this design. The choice of embedding (sections 4 to 6) is the owner's to make. This version recommends option B4, the node passing companion pages through under its own address in a sandboxed frame, **on a node whose UI is served over HTTPS**, and says plainly where option A is safer. Requirement ID API-906 is reserved for the new row (free on `main` on 2026-11-28; recheck when the row is written). GitHub issues #197 (an extension model) and #195 (HomeXDR) describe the need.

**What changed from the first version.** The first version recommended A and rejected every form of B. Since then the owner has said he leans towards the node passing companion pages through under its own address, with each companion keeping its own address or its own local management outside the integration. He told the XDR team to plan on it. That is a planning basis, not a recorded decision, so the choice is still put to the owner (section 12, Q1). Two facts from the XDR team also change the weighing: the XDR console serves plain HTTP today, and neither companion can get a browser-trusted certificate by itself. This version works B out in full (section 7), keeps A as a complete alternative (section 8), and applies both reviews of the first version (the list is in the ADR's note).

**What changed in the third version (2026-11-28).** A second security review of B4 found 2 high, 6 medium and 7 low findings. Each was checked against this text and the code; all are applied, with the changes listed in section 14. The two high ones decide whether B4 can be recommended at all:

- **H1.** The browser honours COOP, and sends Fetch Metadata, only in a secure context. The node's UI is plain HTTP by default. So B4 now has a clear rule: **companions open only on a shell origin served over HTTPS, or on loopback** (section 7.10). A self-signed certificate is enough by the standards; whether every engine agrees on a page whose warning was clicked through is tested before node code (BT19).
- **H2.** The sandbox header on every byte under `/c/` is now a construction, not only a test property: `/c/` is taken off the router entirely and sealed in the outermost function of the listener (section 7.6). While a companion is enabled, the shell's `script-src` and `style-src` name the node's `/assets/` path, so a node page can never run bytes from `/c/`.

The owner also asked, on 2026-11-28: "since it is dependent on the cloud service for licensing and billing, could we leverage a user + token to sign the request rather than a random per-session value in the path". Section 7.3.1 answers for the browser-to-node leg, section 7.5 for the node-to-companion leg, and section 7.18 adds a cloud-signed entitlement for licensed companions. Section 4.4 adds a hybrid option (A where the cloud supplies a name and a certificate, B4 otherwise) and recommends against it.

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

## 4. The options

- **A. An isolated frame from the companion's own origin.** The shell draws an `<iframe>` whose `src` is the companion's own address. The node's CSP allows frames from registered companion origins only. The browser talks to the companion directly.
- **B. The node passes the companion through under its own origin**, under a path such as `/c/<id>/`. The browser talks only to the node; the node forwards to the companion. Four variants:
  - **B1.** Same origin, path prefix, an ordinary frame, no containment.
  - **B2.** The path prefix shown in a sandboxed frame without `allow-same-origin`, so the page runs in an opaque origin; every passed-through response also carries `Content-Security-Policy: sandbox …`; the user's identity comes from the node's session cookie.
  - **B3.** The node serves companions from a second listener on another port, so they are another origin of the same host.
  - **B4 (recommended).** B2's sandbox, but every passed-through request is authorised by a node-made **pass** in the path, not by a cookie, and the node forwards only allow-listed headers and adds a signed assertion of the user. Only on HTTPS shell origins. Section 7.
- **C. A menu link that opens the companion in a new tab** (ADR-1118 today).
- **H. A hybrid:** A where the cloud supplies a name and a browser-trusted certificate for the companion, B4 otherwise. Section 4.4.

### 4.1 Comparison

The worst case assumes the companion is hostile: compromised, or a hostile address an admin was talked into registering. Each column assumes the containment that variant would ship with: for A, the mandatory controls of section 8 (COOP, the same-host and same-site rules); for B4, the controls of section 7.

| | A: own origin | B1: same origin | B2: sandbox, cookie identity | B3: second port | B4: sandbox, pass in path | C: new tab |
|---|---|---|---|---|---|---|
| **What a hostile companion can do** | Draw anything in its pane (a fake sign-in, a fake confirm). Learn who opens it, through a grant bound to it. Open popups with their own address bar. Use the node only through its token's scopes. | Everything the viewing user can do: its script runs on the node's origin, reads the CSRF token and makes every write the user may, guarded changes included. Full takeover. | As B4 for the node. In addition: its page loads authenticate by the node's cookie, so any page that links a user to `#/c/<id>/…` makes an authenticated request to the companion; fetches from the frame carry no cookie, so the companion must run its own session and its own internet-facing sign-in check over the relay. | Its script is another origin, so it cannot read the node's DOM or storage. But cookies ignore ports: it receives the node's session cookie on every request unless the node strips it, its script can plant cookies the node then receives (lock-out, or sign-in as another account), and its requests to the node's API are same-site, so `SameSite=Strict` does not stop them. | Draw anything in its pane, and nest any other origin inside its own document. Learn who opens it, from the assertion on each request. Act at itself as the user. **Hold every pass of its users** (it receives each one in `WrenDNS-Prefix`): a pass is a bearer credential for that user at that companion, usable by anyone who holds it, outside the browser too, from an address the user's browser uses, until it ends (at most 1 hour). It gives no access to the node. Use its share of the proxy's limits (bounded; section 7.7). Hold some of the browser's 6 connections to the node, which slows the node's own pages in that tab. Through the relay, be reached from the internet by anyone holding a live relayed pass. | Draw anything in its own tab, which shows its own address. Learn who opens it through the grant. |
| **What it cannot do** | Read the node's DOM, cookies, CSRF token, confirm tokens or storage (separate origin). Write to the node as the user. Navigate the WrenDNS tab (no top navigation; COOP cuts popups off). Frame the node. Touch DNS. | Nothing the user can reach is out of its reach. | As B4, as long as the sandbox and the headers hold. | Read the node's storage or DOM. | Read the node's DOM, cookies, CSRF token or storage (opaque origin, on every response). Call the node's API as the user (no cookie from an opaque origin; `Origin: null` refused; no CORS). Set or plant a node cookie (no `document.cookie`; `Set-Cookie` dropped). Set HSTS, NEL, `Alt-Svc`, `Clear-Site-Data` or a service worker for the node's origin (allow-listed headers only). Navigate the WrenDNS tab (no top navigation; COOP, on HTTPS, cuts escaped popups off). Make the shell's frame hold a URL off the node's origin (the shell's `frame-src` is `'self'`; what the companion's own document nests is its own business). Leave its prefix (dot segments and `Location` are resolved and checked). Touch DNS. | Same as A. |
| **What must hold** | The browser's same-origin policy; COOP on the shell, which also needs an HTTPS shell (or no escaping popups); the node's CSP builder. | Nothing would protect the node. | B4's list, plus the browser's cookie rules. | Header stripping, the duplicate-cookie rule and a Fetch Metadata gate, all in node code; and cookies still cross. | The browser's opaque-origin sandbox. A secure context (HTTPS) on the shell, for COOP and Fetch Metadata. The seal on every answer under `/c/`, which is a construction (section 7.6); the allow-lists, the path and `Location` checks and the pass binding, which are code and tests. | The browser's same-origin policy. |
| **Cost to the node** | A CSP built from the registry, a grant endpoint, a health probe, a pane. About 1,600 lines of Rust. No companion traffic. | A proxy. | B4's proxy, cookie-based identity. | A second TLS listener, B4's proxy, plus the cookie defences. | A bounded proxy on its own thread, the pass, the assertion, the allow-lists, the seal, a pane. About 3,000 lines of Rust; at most about 6 MiB RSS at full load, about 0.3 MiB idle (section 7.17). | A link. |
| **Cost to the companion** | Send `frame-ancestors` with every shell origin; hold its embedded session without cookies (Safari blocks third-party cookies); a browser-trusted certificate if the node is HTTPS; a message handshake and a grant check. | Work under a prefix. | B4's costs, plus its own session and sign-in. | Work under a prefix; avoid cookies. | Work under a prefix (relative URLs and a `<base>`; no absolute `/api/…` in the browser); no cookies, Web Storage or service workers; push by SSE, no WebSocket; verify one header; drop its chrome on a signal. For the XDR: its ~400 `/api/…` calls go through one base URL, its session cookie is replaced by the assertion, its theme comes from the node. | Nothing new. |
| **(i) Family install, plain HTTP companions, today** | Only if the node is also plain HTTP, and then the companion traffic crosses the LAN in clear to the browser. An HTTPS node cannot frame an HTTP companion (mixed content), and a self-signed companion cannot be framed (no way to accept its warning inside a frame). | Works. | Works. | Works on HTTP; on HTTPS the second listener needs the node's certificate. | **Works once the node's UI is HTTPS.** The node's own self-signed certificate is enough (section 7.10). The companion stays plain HTTP: the browser talks only to the node; the node talks to the companion over HTTP (a weakening the preview states) or HTTPS with a pinned certificate. | Works, in a separate tab. |
| **(ii) A cluster** | Every node builds the same `frame-src`; the companion lists every node origin in `frame-ancestors`. | Every node proxies. | As B4. | Every node opens the second port. | Every node proxies; each needs a route to the companion, shown per node. Grants verify from any node. | The same link on every node. |
| **(iii) The cloud relay** | A LAN-only companion is out of reach of a remote browser ("on your network only"). A companion with its own public name and trusted certificate could be framed. | Works through the relay. | Works; companion exposed to its own sign-in check. | **Does not work**: the relay carries port 443 and fixed names only (`spec/14` §2.3), so another port needs a `spec/14` change. | **Works with nothing from the hosted service**: companion pages ride the node's relayed UI streams, inside the 32-stream budget. Off per companion unless an admin turns it on. | The link points at a LAN address and fails remotely. |

### 4.2 B2 in detail: what an opaque origin does

A frame with `sandbox` that lacks `allow-same-origin` runs its document in an **opaque origin**, serialised as `null`. B2 and B4 both rely on it. Confidence is marked as in section 5; the BT numbers are the real-browser tests of section 5.

- **Cookies.** `document.cookie` throws on read and write (high, BT1). Requests that start in an opaque origin are cross-site for `SameSite`, because an opaque origin is same-site only with itself (high for `fetch` and subresources; medium for the frame's own later navigations, BT2). So the node's `SameSite=Strict` cookie is not sent on the frame's fetches, and a cookie session for the companion cannot work. The first load of the frame is different: the shell starts it, from the node's origin, so the cookie is sent (high, BT2). Whether the cookie goes with `EventSource` and with navigations the frame starts itself is not proven (BT2, BT17). On `/c/` B4 does not depend on any of this: the proxy drops every `Cookie` header and authorises by the pass. On `/api/v1` it does in part: `SameSite` is one of three layers that keep the frame from acting there as the user, with the Fetch Metadata gate and the `Origin: null` refusal (HTTPS only for the gate), and the CSRF token on every write and the absence of CORS on every read (all schemes). Any one of the last two is enough on its own for writes and reads respectively.
- **Storage.** `localStorage`, `sessionStorage`, IndexedDB and Cache Storage throw (high, BT1).
- **Fetches to its own prefix.** The URL is on the node's origin and the page's origin is `null`, so every fetch is cross-origin, sends `Origin: null`, and is readable only if the answer carries `Access-Control-Allow-Origin: null` (high). A fetch with any non-simple header is preflighted with `OPTIONS` (high). Module scripts (`<script type="module">`, which Vite builds use) and web fonts are CORS requests too, so they need the same header (high, BT3).
- **Fetches to the node's `/api`.** Same: `Origin: null`, cross-origin, no CORS answer from the node, so the page cannot read the answer (high). No cookie goes with it (above). The node also refuses `Origin: null` and cross-site Fetch Metadata on `/api/v1` (section 7.10).
- **Service workers.** Registration is refused in an opaque origin (high, BT1).
- **Downloads.** Allowed only with `allow-downloads` (Chrome since 83; Firefox and Safari: medium). A `blob:` URL made in the frame downloads under `allow-downloads` (medium, BT4).
- **History and deep links.** Navigations inside the frame join the tab's history, so Back and Forward walk them (high). The shell cannot read the frame's URL (cross-origin), so the frame must report it (`navigated`, section 7.9) for the address bar to stay a deep link (high).
- **Messages.** Messages from the frame arrive with `event.origin` `"null"`; the shell can bind them only by `event.source === frame.contentWindow`, and must post to the frame with `targetOrigin "*"` (high). So the shell never posts a secret to the frame. In the frame, `location.origin` still returns the URL's origin while `self.origin` is `"null"`, so the frame can check `event.origin === location.origin` (medium-high, BT5).
- **Where the frame can go.** The frame can navigate itself, but the shell's own CSP `frame-src` (today `default-src 'self'`) is checked on every navigation of the frame, including the ones the frame starts and redirects, so it can only ever hold a node-origin page (medium-high, BT6). It cannot navigate the WrenDNS tab without `allow-top-navigation` (high).
- **Popups.** With `allow-popups` and without `allow-popups-to-escape-sandbox`, a popup inherits the sandbox. With the escape flag, the popup is a normal page, and a normal cross-origin page that holds a reference to the WrenDNS tab can navigate it, unless the shell sends `Cross-Origin-Opener-Policy: same-origin`, which puts a cross-origin popup in a new browsing context group with `opener` null (medium-high, BT7). That is why COOP is mandatory in B4 and in A. **COOP is honoured only in a secure context** (high: the HTML standard returns the default policy for a response that is not from a secure context). On `http://192.0.2.10:8053` it is ignored, so the escape flag is safe only on an HTTPS shell (section 7.10). What origin an escaped `about:blank` popup gets, and whether it can reach the node's origin through its opener's origin, is not proven (BT18).
- **The `sandbox` response header.** `Content-Security-Policy: sandbox …` sandboxes a document even when it is opened at top level, so a passed-through page is opaque however it is opened (high, BT8). It holds only if every answer carries it, which is why the seal is a construction (section 7.6).
- **Fetch Metadata.** `Sec-Fetch-Site`, `-Mode`, `-Dest` and `-User` are sent only to potentially trustworthy URLs (high: the Fetch Metadata standard). On a plain-HTTP origin that is not loopback they are absent. So no rule may authorise by them: under B4 they only add refusals, on HTTPS shells (BT14, BT15).
- **Referrers.** `Referrer-Policy: no-referrer` on the answer is only the document's starting policy. The companion's page can change it with `<meta name="referrer">` or `referrerpolicy` on a link (high, BT20). So the node cannot promise that a pass never leaves in a referrer; it can only make sure the companion, which already holds the pass, is the only party that can choose to leak it.
- **`frame-ancestors` and `'self'` on an opaque document.** Whether `'self'` in the passed-through page's CSP means the node's origin is not settled across browsers (medium-low). B4 does not rely on it: the node writes the exact origin of the request instead (section 7.6).

### 4.3 B3 in detail: what port-only separation does and does not isolate

- **Isolated:** the same-origin policy is per origin (scheme, host and port), so a page from `:8444` cannot read the DOM, storage, service workers or in-memory CSRF token of the UI on `:8443`, and `postMessage` origins differ (high).
- **Not isolated: cookies.** Cookies ignore ports (RFC 6265 §8.5): the node's `wrendns_session` is sent to `:8444`, and a cookie set by `:8444` (by `Set-Cookie` or by script) is sent to `:8443` (high). `HttpOnly` keeps script from reading the node's cookie (high). Script on `:8444` can still create a cookie with the same name and a longer path, which the browser sends to the node first (high); RFC 6265bis stops script from overwriting an `HttpOnly` cookie of the same name and path, not from adding one with another path (medium-high, BT9).
- **Not isolated: `SameSite`.** A site is the scheme and registrable domain, or the IP address; ports do not count. A request from `:8444` to `:8443` is same-site, so a `Strict` cookie goes with it (high).
- **`__Host-` does not help.** The prefix demands `Secure`, `Path=/` and no `Domain`. That stops a sibling host from planting the cookie, but any port of the same host can still set a `__Host-` cookie (high).
- **Controls that close part of the gap:** strip `Cookie` and `Authorization` before forwarding; never forward `Set-Cookie`, with or without `Domain`; refuse more than one session cookie on a request (section 7.10); a Fetch Metadata gate on `/api/v1` that refuses `same-site` browser requests; CSP `sandbox` on passed-through pages, which also stops `document.cookie`. With the sandbox, B3 becomes B2 on another port. What it then adds over B4 is that the node's own `script-src 'self'` no longer covers companion bytes. B4 closes that without a second listener: while a companion is enabled, the shell's `script-src` and `style-src` name the node's `/assets/` path, not `'self'` (section 7.10).
- **Why B3 is not recommended:** it does not work through the relay without a `spec/14` change (port 443 and fixed names only), it needs another port opened on every node and in every firewall, and an HTTPS node needs a second TLS listener. Its only gain over B4 is the one above.

### 4.4 H, the hybrid: A where the cloud supplies a name and a certificate, B4 otherwise

**What it is.** For a companion of a tenant linked to WrenDNS Cloud, the cloud gives the companion a **managed name** on the tenant's device site, `<companion>.<location>.<slug>-dev.<suffix>` (for example `xdr.home.<slug>-dev.<suffix>`), and a browser-trusted certificate for it. On the LAN the node answers that name with the companion's address, through the node-managed local records it already makes for hosted names. The shell frames the companion's own origin as under A (section 8). Every other companion, and every companion seen through the relay, uses B4.

**Why the `-dev` site, and not a name under `<slug>.<suffix>`.** The hosted design already says that every name under `<slug>.<suffix>` resolves only to a WrenDNS node, and that names for anything else live on the separate site `<slug>-dev.<suffix>` (`docs/design/hosted.md`, "Names"). Two reasons apply here. First, every node's certificate already covers `*.<slug>.<suffix>`, so any node could serve a page as `xdr.<slug>.<suffix>`; a companion there would not have an origin of its own against the nodes. Second, `<slug>-dev.<suffix>` is a different site under the Public Suffix List, so the companion's page is cross-site with the UI: it cannot set cookies for the node's names or send them same-site requests. So A's same-site rules (section 8: `__Host-` and the Fetch Metadata gate mandatory for same-site siblings) are not a cost of the hybrid. A's other rules stay: COOP, an HTTPS shell, same host refused by address.

**What already exists in the hosted design.** Managed names are a paid feature: `<device>.<location>.<slug>-dev.<suffix>`, served at home by the node and publicly by the cloud zone when the tenant chooses, "with certificates through the helper" (`docs/design/hosted.md`, "Managed names and dynamic DNS (paid)"). So the name and the local record are not new cloud work.

**What is new cloud work.** The cloud team has said B4 needs nothing from the hosted service and no `spec/14` change, so this list is the hybrid's whole cloud cost:

1. **A certificate whose key stays on the companion.** The helper completes DNS-01 for CSRs that nodes send over the tunnel, and checks that every name belongs to the tenant's slug and cluster (`docs/design/hosted.md`, "The node makes its own key and CSR"). For a companion, the key must be the companion's and never the node's, or any node could serve its origin. So the companion makes the key and the CSR, a node forwards that CSR over its tunnel, and the helper must accept a CSR for a `-dev` name whose key is not the forwarding node's and return the chain for the node to hand back. Whether managed names for devices already work that way is not written down; if they do not, this is a new request in `spec/14`.
2. **Renewals** every 60 to 90 days through the same path. A node that stays offline long enough lets the companion's certificate expire, and the frame breaks. B4 has no such dependency.
3. **The CT watch and the signed issuance log for that name.** The node's watch today covers `<slug>.<suffix>` and accepts only its own keys and the cloud resolver's (`docs/design/hosted.md`, "CT watch"). It would also need to watch `<slug>-dev.<suffix>` and accept each companion's key, which the node would learn at registration. Device names are not in CT today because a wildcard covers them; a companion's own certificate would put its name there.
4. **Remote use.** Relayed names are fixed and TLS ends on the node (`spec/14` §2.3). A remote browser cannot reach a `-dev` name through the relay without a broker route to a host that is not a node, which is a `spec/14` change. Without it, remote use stays B4.

**What it costs the node.**

- Both embedding paths, built, tested and kept safe: A's `frame-src` from the registry, the grant endpoint and handshake and the embedded session, plus all of B4. About 3,950 lines of Rust (A's 1,600 and B4's 3,000, less the shared registry, health, theme and contract).
- Two contracts for companion authors: an in-memory grant and absolute URLs under A, the assertion and prefixed URLs under B4. A companion must support both, or it falls back to B4 everywhere.
- The CT watch's new names and the companion keys it must accept, and the CSR forwarding on the node's side.
- A test matrix twice the size, on three engines, plus the switch between modes for one companion (A on the LAN, B4 through the relay).

**What it buys.** For a linked tenant that pays for managed names, on its LAN, a separate origin on a separate site instead of the opaque sandbox: the stronger boundary if a control fails. Those companions get no pass, so no bearer residual there.

**Is it worth it? Not now.** The node must make B4 safe anyway, for every companion of an unlinked install, for free and third-party companions and for the relay. The hybrid adds A's code and its tests on top of that, and its gain applies only to users on the LAN of a linked tenant with managed names. Its cloud work is smaller than the previous version of this section said (the name exists), but the certificate path for a key the node does not hold, the CT watch and the relay route are still new. If B4's browser tests fail, or every companion can get a certificate, moving to A completely is a cleaner step than keeping both. **Recommended: against.** The owner chooses (Q1).

| | B4 only | A only | H: A on a managed name, B4 otherwise |
|---|---|---|---|
| Family install, not linked | Works once the node's UI is HTTPS | Only with a trusted certificate on the companion | As B4 |
| Through the relay | Works | Not for a LAN-only companion | As B4 (A needs a `spec/14` change) |
| Boundary if a control fails | The opaque sandbox and the seal | A separate origin | A separate origin on another site, on a linked tenant's LAN; B4 elsewhere |
| Bearer pass | Yes, at most 1 hour, bound to the addresses the user's browser uses | No (a 60 s grant) | On the B4 part |
| Cloud work | None | None | The helper's CSR path for a companion's key, renewals, CT and the issuance log for the name; a `spec/14` change for remote use. The managed name itself exists (paid) |
| Node code (Rust) | About 3,000 lines | About 1,600 lines | About 3,950 lines |
| Companion work | One contract | One contract | Both contracts |
| Tests | One matrix | One matrix | Two matrices and the switch |

## 5. Browser behaviours this design relies on

Each is stated with how sure the design is. The tests run in Playwright on Chromium, Firefox and WebKit (Safari's engine) in T31.19, before any node code, and again against the built node in T31.26. A result that differs from the statement changes the design before T31.20 starts.

**Where each test runs.** Never on `localhost` or `127.0.0.1` alone: loopback is a secure context, so a test there passes where a family install would fail (review H1). The column "Origins" says which of these each test uses:

- **H**: plain HTTP on an origin that is not loopback, such as `http://192.0.2.10:8053` (a non-loopback address of the test machine, or a test name mapped to one);
- **S**: HTTPS with a certificate the browser trusts (the test's own CA installed in the test profile);
- **X**: HTTPS with a self-signed certificate that is not trusted, the warning passed. Playwright's `ignoreHTTPSErrors` may not put the browser in the same state as a person who clicks through the warning, so each X test is also run once by hand per engine and recorded;
- **R**: a second client on another source address.
- **D**: a dual-stack client and node, the node's name with both A and AAAA records.

| ID | Behaviour | Relied on by | Confidence | Origins | Test |
|---|---|---|---|---|---|
| BT1 | In a frame sandboxed without `allow-same-origin`: `document.cookie`, `localStorage`, `sessionStorage`, IndexedDB, Cache Storage and `navigator.serviceWorker.register` throw or refuse. | B4 containment | High | S | A stub page tries each and reports. |
| BT2 | The node's `SameSite=Strict` cookie is sent on the shell-started frame load, and not on fetches, subresources, `EventSource`, or navigations started inside the opaque frame (a link, a form, a script change of `location`). | The `/api/v1` layers (section 4.2) | High for the first two; medium for `EventSource` and self-navigation | H, S | The stub node logs which requests carried the cookie. |
| BT3 | Module scripts, fonts and `fetch` from the opaque frame to its prefix succeed with `Access-Control-Allow-Origin: null` and fail without it; a non-simple request is preflighted. | B4 proxy | High | S | Load a Vite-built stub with and without the header. |
| BT4 | `allow-downloads` lets the opaque frame download a server file and a `blob:` URL, with the server's file name. | B4 frame | Medium | S | Two downloads from the stub. |
| BT5 | In the opaque frame, `location.origin` is the URL's origin and `self.origin` is `"null"`; the shell receives `event.origin === "null"`. | B4 messages | Medium-high | S | The stub posts both values. |
| BT6 | The shell's `frame-src 'self'` blocks the frame's own navigation, a server redirect and a client-side `location` change to another origin. | B4 confinement | Medium-high | S | The stub tries each. |
| BT7 | With `Cross-Origin-Opener-Policy: same-origin` on the shell, a popup opened by the frame with `allow-popups-to-escape-sandbox` to another origin has `opener === null` and cannot navigate the WrenDNS tab; without COOP it can. On H, COOP is ignored and the popup can navigate the tab. | The HTTPS rule; Q2 | Medium-high on S; high that H ignores COOP | H, S, X | The popup tries `opener.top.location = …`. |
| BT8 | A document served with `Content-Security-Policy: sandbox …` is opaque when opened at top level and in a new window. | B4 | High | S | Open a passed-through URL directly. |
| BT9 | Script in another port of the same host can add a `wrendns_session` cookie with a longer path, and cannot overwrite the `HttpOnly` one. | B3 analysis; the duplicate-cookie rule | Medium-high | H, S | Two pages on two ports. |
| BT10 | A `401` with `WWW-Authenticate` is never shown to the user as a browser sign-in box because the node drops the header. | B4 allow-list | High (it is node behaviour) | S | The stub answers 401 with the header. |
| BT11 | `allow="clipboard-write"` lets the opaque frame write to the clipboard after a click. | B4 frame | Medium-low | S | The stub copies text. |
| BT12 | A frame whose node-origin page carries `frame-ancestors <exact origin>` loads under the shell and is refused when framed by another site. | B4 | High | S | Frame the stub from a second origin. |
| BT13 | How many connections the shell and the opaque frame share. HTTP/1.1 allows 6 per origin, but Chromium partitions connection pools by frame, and may not pool an opaque cross-site frame with its parent. Measured with an SSE stream open, with an escaped popup and with a second tab. | B4 limits (section 7.7) | Low: measure, do not assume | S | Count connections at the stub node. |
| BT14 | Fetch Metadata (`Sec-Fetch-Site`, `-Mode`, `-Dest`) is sent by all three engines on requests from the opaque frame, with `Sec-Fetch-Site: cross-site`. | The added refusals on `/c/` and `/api/v1` | High for current versions on S (Safari since 16.4) | S, X | The stub node logs the headers. |
| BT15 | On H, no `Sec-Fetch-*` header is sent; the node refuses a pass there (`companion_needs_https`) and the pane shows the HTTPS notice instead of the frame. | The HTTPS rule | High | H | The stub logs headers; Playwright reads the pane. |
| BT16 | Every answer under `/c/` opened at top level is opaque (`self.origin === "null"`): every method including `HEAD` and `OPTIONS`; statuses 200, 206, 304, 4xx and 5xx; a timeout; a refused path; and an error raised by hyper or the router. | The seal (section 7.6) | High, once the seal is a construction | S | In T31.19 against the stub; in T31.21 and T31.26 against the built node. |
| BT17 | Dot segments in any encoding (`..`, `%2e%2e`, `.%2E`), `//host` and `\\host` in a deep link, in `navigated`, and in a companion's `Location`, never take the frame out of its prefix; a frame load of `/api/v1/…` is refused (`Sec-Fetch-Dest: iframe`). | Section 7.3 and 7.6 | High (the browser resolves dot segments before sending) | S | The stub tries each; the stub node logs what arrived. |
| BT18 | The origin of a popup the frame opens to `about:blank` with the escape flag: never the node's origin, and it cannot read or script the WrenDNS tab. | The frame permissions; Q2 | Medium: not proven | S | The popup reports `self.origin` and tries `opener.top.document`. |
| BT19 | On X: `isSecureContext` is true, COOP is honoured (BT7 repeated) and Fetch Metadata is sent (BT14 repeated). | Whether a self-signed certificate is enough | Medium: the standards say yes; engines may limit pages with a passed certificate warning | X | By Playwright and once by hand per engine. |
| BT20 | A companion page with `<meta name="referrer" content="unsafe-url">`, or a link with `referrerpolicy="unsafe-url"`, sends the full pass URL to another origin. | The bearer residual (section 6) | High (expected to send it) | S | A link to a second origin logs `Referer`. |
| BT21 | A pass URL visited at top level (typed, middle click, "open frame in new tab", a `target=_blank` link from the frame) is refused with the node's page; the same pass sent from another source address is refused; a dual-stack browser whose shell and frame requests use IPv4 and IPv6 (a name with A and AAAA records) keeps its page. | Section 7.3 | High on S | S, R, D | Playwright, a second client, and a dual-stack test host. |
| BT22 | A companion page of 20 module scripts, 4 styles, 2 fonts and 10 images, with an SSE stream open, loads with no failed request, on the LAN and through a relay stub. | The per-pass limits (section 7.7) | High, once the limit is 6 with a wait | S | Playwright counts failed requests. |

## 6. Recommendation (the owner's to accept or overturn)

**Recommended: B4, the sandboxed pass-through with the pass in the path, on HTTPS shell origins only.** A, C and the hybrid H are not recommended. B1, B2 and B3 are rejected for the reasons in section 4.

**Why B4 is still recommended after the second review.** The two high findings were real, and both have a fix that does not weaken the rest of the design. H1 becomes a rule the node enforces: no pass, and so no companion page, on a shell origin that is not HTTPS or loopback. H2 becomes a construction: `/c/` never enters the router, and one sealing function is the only way out for its bytes. The medium findings each have a bounded fix. None of them makes A cheaper or makes B4 work where it did not.

1. **It is the only option that works today in all three settings:** a family install whose companions serve plain HTTP, a cluster, and the cloud relay. It needs nothing from the hosted service and no certificates for companions. It does need HTTPS on the node's own UI, which the node already offers as one setting with a self-signed certificate (section 7.10).
2. **Its containment can be stated and tested:** every passed-through answer is sealed opaque by construction, every request is authorised by the node, every header is on an allow-list, and the shell's frame only ever holds node-origin URLs. The browser tests of section 5 run before any node code.
3. **It is simpler for companions than A** in the ways that matter: no certificate, no `frame-ancestors` list to keep in step with the cluster, no embedded session or grant handshake. One signed header on each request says who the user is.
4. **It matches the owner's model:** inside WrenDNS a companion is reached only through the node; its own console stays at its own address, outside the integration.

**What a family install on plain HTTP must do first.** Turn on HTTPS on each node: `[api] tls = { self_signed = true }` and a restart today, or the Settings control once T27.14's `api-tls` row is built (T31.20 depends on it). Then open the node at `https://<node>:8053` and trust the certificate: import `cert.pem` into the computer's or browser's trusted certificates (recommended; the fingerprint is on Settings → System → Listener checks), or pass the warning once per browser. In a cluster, each node has its own certificate, so each is trusted once. The companions themselves can stay on plain HTTP. Until then the Companions card says why the pane does not open, and the menu entries show "Needs HTTPS".

**How its residual risk compares with A, plainly.** A is safer.

- **When every control holds**, the two allow a hostile companion about the same: draw in its pane, learn who opens it, act at itself as the user. B4 adds one thing A does not have: **the pass is a bearer credential, and the companion's server always sees it.** Whoever holds a live pass can act as that user at that companion, from a script or a command line outside the browser, until the pass ends (at most 1 hour, 15 minutes idle) and only from an address the user's browser uses. A benign companion can also leak it, through analytics that send the page's URL, or a referrer policy its own page relaxes. The pass never gives access to the node itself.
- **When a control fails**, A's protection is a separate origin, the strongest boundary browsers have, and the node's part is small. B4's protection is the sandbox's opaque origin (strong and widely used, but a second-best boundary) plus node code. If the sandbox fails, or an answer leaves `/c/` without the seal, companion script runs with the node's origin: a full takeover of the viewer's session.
- **Which controls need HTTPS.** COOP (it keeps an escaped popup from navigating the WrenDNS tab) and every Fetch Metadata rule (the `/api/v1` gate, the refusal of top-level pass URLs and of frame loads of the API) work only in a secure context. That is why B4 is offered only on HTTPS. The sandbox, the seal, the allow-lists, `SameSite`, the CSRF token, the pass and its binding work on any scheme.
- **What is now a construction, and what is still a test property.** The seal is a construction: `/c/` is dispatched before the router, in the listener's outermost function, and the companion handler returns a type that can only become an answer through the sealing function, which appends the policy as the last step (section 7.6). No layer, fallback or error path of the router can touch those answers, because they never pass through it. What remains a test property: that the companion handler has no other exit (one type, checked by a test over every path and status, BT16); that the allow-lists, the path rules and the `Location` check are right (table and property tests); that the pass binding holds; and that browsers do what section 5 says.
- **Load.** B4 puts companion traffic through the node, so a hostile companion can slow the node's own pages in that tab and spend the node's proxy budget, never DNS (section 7.7).

**When A would be the better choice:** if companions get browser-trusted certificates (the XDR team's note says names and certificates may later come from the WrenDNS Cloud side), and remote use of LAN-only companions is not wanted. Moving to A then is a new decision. Keeping both at once is the hybrid of section 4.4, which is not recommended.

## 7. The design under B4

### 7.1 Overview

- A **companion registry** in shared configuration: `[[companion]]`, at most 16 entries, replicated to every node.
- **One guarded row**, `companions`, cluster-wide, for adding an entry and for every change that widens what a companion gets (this needs an amendment of ADR-956 point 5; Q4).
- **HTTPS first**: passes are made only for a shell origin served over HTTPS, or on loopback (section 7.10).
- **The pass**: a random value the node makes each time the pane loads a companion, bound to the session, the companion and the client addresses the session uses, at most 1 hour. It is part of every passed-through URL and is checked on every request.
- **A bounded proxy** under `/c/<id>/`, dispatched before the router and sealed in the listener's outermost function, on its own thread, with header allow-lists, fixed limits and no HTML rewriting.
- **A signed assertion** of the user on every forwarded request (`WrenDNS-Assertion`, a compact JWS signed with the node's own key).
- **A sandboxed frame** in one generic pane, under the WrenDNS header and beside the menu, with COOP on the shell.
- **A small message protocol** for the address bar, the theme and links back into the node. No secret crosses it.
- **Node API protections** that become mandatory: a Fetch Metadata gate and an `Origin: null` refusal on `/api/v1` and `/mcp`, COOP on UI documents, one session cookie per request, a `Host` check, and the shell's `script-src` and `style-src` limited to `/assets/` while a companion is enabled.
- **An optional entitlement** from WrenDNS Cloud for licensed companions, checked at registration and every day, with an offline grace period (section 7.18).
- **A companion token** for the companion's own calls to the node, and an **agent path** through the proxy for agents, with scoped node tokens.
- **Health probes** off the DNS path, and menu states for a companion that is down or slow.
- **A public contract**, `docs/companions/contract-v1.md`, with a reference helper that is never in the node's bundle.

The shell's `frame-src` stays `'self'`, which is exactly what B4 needs. With no companion enabled the shell's CSP is byte-equal to today's string; while one is enabled, `script-src` and `style-src` name the node's `/assets/` path (section 7.10).

### 7.2 Registration

#### Record fields (`[[companion]]`)

| Field | Rule | Default |
|---|---|---|
| `id` | `^[a-z][a-z0-9-]{1,31}$`, unique. Used in the path, the assertion's audience and the tokens. | required |
| `upstream` | `http://` or `https://` host and port the node connects to; no path, user info, query or fragment. Refused: link-local (169.254.0.0/16, fe80::/10), the cloud metadata addresses, multicast and unspecified addresses, and **any address and port a node listener of this node uses**, loopback included (so the proxy can never call the node itself). Loopback on another port is allowed, for a companion on the same machine, but only after discovery has fetched a valid manifest from it, and the preview warns: "This address is on the node's own machine. Anyone who can open this companion can send it any request." Without the manifest rule, an upstream such as `http://127.0.0.1:2375` (a container engine's API) would give every viewer a free choice of method, path and body against it. The address class is checked again on the resolved address at every connect (section 7.7). | required |
| `tls_pin` | For an `https` upstream: the SHA-256 of the companion certificate's public key (SPKI), from discovery, or `webpki` for a publicly trusted certificate. Two pins may be listed for a rotation. | from discovery |
| `label` | 1 to 32 characters from ASCII letters, digits, space and `-_.&()`, shown as text. Refused if equal, ignoring case and spaces, to a node page's label or another companion's. ASCII only in v1, so look-alike letters cannot pass. | the manifest's `name`, if it fits |
| `icon` | A name from the node's icon set (`Icon.svelte`). Never an image the companion supplies. | `inventory` |
| `section` | `Monitor`, `Devices`, `Filtering & DNS`, `System` or `Companions`. | the manifest's hint if valid, else `Companions` |
| `pages` | At most 8 menu entries `{id, label, path}`; `path` starts with `/`, at most 256 bytes, same rules as a deep link (section 7.3). | the manifest's `pages` |
| `min_role` | `viewer`, `operator` or `admin`: below it the entry is hidden and no pass is made. | `viewer` |
| `claims` | Which optional claims the assertion carries: `name`, `email`, `address` (the browser's address as the node sees it). | `["name"]` (Q9) |
| `scopes` | Node scopes for the companion token, from a closed list: `companion:self` always; for the `cmdb` entry, `cmdb:observe`, `cmdb:writeback` and `ops:cmdb_export` (ADR-1118 point 4, owner decision 11, T31.11's migration). Other feed scopes only by a later record. | `companion:self` |
| `request_headers` | Extra request header names the node passes to the companion, at most 8, each `^x-[a-z0-9-]{1,40}$`, never `x-csrf-token`, `x-confirm-token`, `x-forwarded-*`, `x-real-ip`, `x-http-method-override`, `x-http-method`, `x-method-override`, `x-original-url` or `x-rewrite-url`. | the manifest's list |
| `product` | For a licensed companion only: the product ID its entitlement names (section 7.18), `^[a-z][a-z0-9.-]{1,63}$`. Empty for free and third-party companions. | the manifest's `product`, if any |
| `allow_relay` | Whether passes are made, and the agent path answers, on a relayed stream. | `false` (Q7) |
| `enabled` | Off keeps the entry but removes it from the menu and refuses passes and agent requests. | `true` |

Generated, never typed: the companion token (shown once), `created_by` and `created_at`. The cluster also keeps one `registry_id` (16 random bytes, made with the first entry), which names the issuer of every assertion (section 7.5).

**Upstream transport.** Recommended rule (Q6): HTTPS with a pin where the companion offers it; plain HTTP accepted as a weakening, with the preview saying "Traffic between the nodes and this companion is not encrypted. Anyone on that network path can read it and act as the people using it." On a family install today the companion has no certificate, so HTTP is the common case; a companion on the same machine reached over loopback has no network path at all.

**The companion's own console.** The owner's model keeps it outside the integration, at the companion's own address. If that address is a node's host (same IP or name, any port), every browser that visits it sends the node's session cookie to it, because cookies ignore ports. The node cannot stop a direct visit. So the preview warns when the upstream host equals a node host, and the contract says the companion's own console listens on another address or name, or on loopback only (section 7.15).

#### Where it is stored and how it replicates

`[[companion]]` is shared configuration, written through the primary like other shared settings (`spec/12` §4), so every member has the same registry and menu. Node-local overrides (CLU-006) cannot add or change entries. In a mixed cluster the first write waits until every member announces the `companions` feature in its Hello (CLU-010); an older member never receives the section.

#### The guarded step

The row is `Row { id: "companions", label: "Companion pages", paths: &["companion"], mode: Mode::Immediate, proof: None, weakens: companion_widened, test_only: false }`.

**It is cluster-wide, which ADR-956 point 5 does not allow today.** Point 5 makes every guarded setting node-local, with `cluster-git` as the one cluster-wide setting, held by the primary. A registry that differed per node would give different menus and different trust on each node, so this row is previewed and confirmed on the node the admin uses and written through the primary (409 `primary_unreachable` if the primary is out of reach, as for any shared write). This needs the owner's amendment of point 5 (Q4), with `cluster-git` as the precedent. If the owner refuses, the registry becomes per node, and every node needs its own registration.

`companion_widened(old, new)` is true when an entry is added; when `upstream` changes; when `tls_pin` is removed, changed to `webpki` or the scheme goes to `http`; when `allow_relay` turns on; when `claims`, `scopes` or `request_headers` gain an item; when `min_role` is lowered; or when `enabled` turns on. Weakening means a red mark and a sign-in within the last 10 minutes. Removing an entry, disabling it, renaming its label, moving it to another section and editing `pages` never weaken anything and are ordinary admin writes.

The preview states, in plain words, what the companion will get:

> CMDB at http://192.0.2.20:9080 will be shown inside WrenDNS on every node, passed through by each node. Everyone who opens it is identified to it on every request: user ID, user name, role and permissions. It can show anything in its pane. Traffic between the nodes and the companion is not encrypted. Its token can read device observations and the CMDB export, and write a display name hint. It is not offered through WrenDNS Cloud. Each person's page address holds a pass that the companion sees; anyone the companion gives it to can act as that person at the companion, for up to an hour, from a network address that person's browser uses (behind a proxy that this node does not trust, from anywhere behind that proxy). It opens only on this node's HTTPS address.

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

- **Settings → Companions** card: the list with state, upstream, the reachability from each node and the last health; Add (upstream, discover, preview, apply through the existing guarded confirm); Edit for each field, with the weakening mark; Disable; Remove; the pairing bundle, Rotate token and Rotate key; per shell origin, whether companions open on it (the HTTPS rule) and the `Host` names it answers; for a licensed entry, its licence state, Check licence and Upload licence file. Help topics `companions` and `companion-licences`. Playwright tests for each control.
- **Settings → Tokens**: a new scope choice "a companion" (`companion:<id>`) for agent tokens (section 7.12), with its Playwright test.
- API: `GET /api/v1/companions` (viewer and up: the menu's view, without tokens); `POST /api/v1/companions/discover` (admin); the guarded preview and apply at `/api/v1/guarded/companions`; `PATCH /api/v1/companions/{id}` for fields that never weaken; `DELETE /api/v1/companions/{id}` (admin, audited; revokes the token and every pass); `POST /api/v1/companions/{id}/token` (admin, rotate); `POST` and `DELETE /api/v1/companions/{id}/pass` (section 7.3); `POST /api/v1/companions/{id}/entitlement` (admin: upload a licence file, or check now) and `GET /api/v1/companions/self/entitlement` (the companion token), section 7.18; `POST /api/v1/companions/self/token/rotated` (the old companion token, once, after a member's removal), section 7.5. The read is also an MCP tool, `list_companions`; nothing that writes is.

### 7.3 The URL space, the pass and deep links

- **The shell route** (what a person shares): `#/c/<id>/<path>?<query>`, for example `https://pi-01.example.net:8443/#/c/xdr/alerts/4711/process/88?sev=high`. It never holds the pass.
- **The browser path** (what the frame loads): `/c/<id>/p/<pass>/<path>?<query>`. The node strips `/c/<id>/p/<pass>` and forwards `/<path>?<query>` to the upstream. The companion sees paths at its own root.
- **The agent path:** `/c/<id>/a/<path>?<query>`, for agents only (section 7.12).
- **Nothing else under `/c/` exists.** Any other form, and `/c` itself, is answered 404 by the node, sealed like every answer under `/c/`. The node reads the path as it arrived, before any decoding. Inside a prefix it refuses (400) `%2f`, `%5c`, `%2e` in any case, `\`, `;`, an empty segment (`//`), control characters, and `.` or `..` segments. The browser has already resolved literal dot segments before sending, so this rule is a second check; the first is in the shell and in the `Location` check (below and section 7.6). The companion's own path space has no reserved names.
- **The pass.** `POST /api/v1/companions/{id}/pass {"theme": "light" | "dark"}`: same origin, session cookie, `X-CSRF-Token` and `Sec-Fetch-Site: same-origin` (the last is also the check that the browser saw a trustworthy origin: browsers send Fetch Metadata only there, so a request without it is refused even when it looks like loopback or HTTPS to the node); a `Host` on the node's shell-origin list (section 7.6); **HTTPS or loopback only** (otherwise 403 `companion_needs_https`, section 7.10); interactive sessions only (API tokens, HTTP Basic and wall displays get 403); a user below `min_role` 403; a relayed stream with `allow_relay` off 403 `companion_not_relayed`; a disabled entry 404; a licensed entry without a live entitlement 403 `companion_not_licensed` (section 7.18); at most 10 a minute per session and companion (429). The answer is `{"prefix": "/c/<id>/p/<pass>/", "expires"}`.
  - **What it is.** A node tag of 6 characters (base64url of 4 random bytes the node makes at start; not secret), a dot, and 32 random bytes in base64url (43 characters). The secret part is kept in memory only, compared in constant time and never logged. The tag lets another node say that a pass is not its own (`pass_other_node`, section 7.14).
  - **What it is bound to.** The session, the companion, this node, the relayed flag, the theme it was asked with (light or dark), and **the client addresses of the session**. The address is the one `auth::routes::remote()` gives, as for lockouts and the audit: the peer, or behind a proxy in `[api] trusted_proxies` the rightmost forwarded address that is not a trusted proxy; for a relayed stream, the address the broker reports. An IPv6 address counts as its /64. The pass accepts any address that requests authenticated by the same session cookie came from in the last hour (at most 4), because a dual-stack browser may open one connection over IPv4 and the next over IPv6 (Happy Eyeballs, a name with A and AAAA records such as the node's `.local` name), and some carrier NATs pick an address per connection. A request from any other address is refused with `pass_expired`, so the shell gets a new pass. A device whose address changes (a phone moving between networks) just reauthenticates. **Behind a proxy that is not in `trusted_proxies`**, every user has the proxy's address and the binding does nothing; the Companions card says so when it sees forwarding headers from an untrusted peer.
  - **How long it lives.** The shell asks for a **new pass every time it loads the frame** (opening the pane, Reload, a `reauth`). Making one ends the previous pass of that session and companion 60 seconds later, so requests in flight finish. A pass also ends after 15 minutes without a request, after **1 hour** at most (the shell then gets a new one silently through `reauth`), when the shell leaves the route (`DELETE /api/v1/companions/{id}/pass`, sent with `keepalive`; best effort), when the session ends (sign-out, expiry or revocation), when the entry is disabled or removed, and when the node restarts.
  - **Where it works.** A pass made on a relayed stream works only on relayed streams, and one made on the LAN only on the LAN. A pass works only on the node that made it. A browser that moves to another node as a whole (a moved VIP, a new DNS answer, relay routing) gets `pass_expired` and the shell gets a new pass there. A front end that spreads one browser's connections over several nodes must keep each browser on one node (section 7.14).
  - **How it may be used.** On the browser path, the node refuses (403, with the node's page) a request whose `Sec-Fetch-Dest` is `document` (a pass URL opened at top level: typed, a middle click, "open frame in new tab", a `target=_blank` link) and any other `Sec-Fetch-Dest` outside this list: `iframe` (the frame and frames the companion nests from its own prefix), `empty` (fetch and `EventSource`), and the subresources `script`, `style`, `font`, `image`, `audio`, `video`, `track` and `manifest`. So `frame`, `object`, `embed`, every worker kind and `report` are refused too. A request with no `Sec-Fetch-Site` is refused on the browser path, because passes exist only on HTTPS shells, where every current engine sends it. **The browser floor** follows: Chromium 83, Firefox 90 and Safari 16.4 or later (the first versions with both COOP and Fetch Metadata). An older browser gets no pass (the pass request also needs `Sec-Fetch-Site`), and the pane says the browser is too old; the contract and the user docs state the floor. A request with `Sec-Fetch-Site: same-origin` whose `Sec-Fetch-Dest` is not `iframe` is refused. These rules make a pass harder to use in a browser outside the pane. They do not stop a client outside a browser, which can send any header: there, the address binding and the lifetime are the limits.
  - **How many.** At most 1,024 per node; beyond that the longest idle goes.
- **Deep links.** The shell builds the frame URL with `new URL(prefix + path, location.origin)` and loads it only if the result's origin is the node's and its path still starts with the prefix. Before that the path must start with `/`, must not contain `//`, `\`, control characters or a scheme, must have no `.` or `..` segment in any encoding (`%2e`, `%2E`, `.%2e` and the rest), and is at most 1,024 bytes with the query. A path that fails opens the companion's first page with a notice. The same check applies to `navigated` (section 7.9). A companion that routes by fragment gets it percent-encoded (`%23`) in the path and decodes it; companions should route by path.
- **Back, reload and sharing.** The frame's own navigations join the tab's history, so Back walks companion pages. An entry made under an older pass gets `pass_expired`, and the shell then gets a new pass and reloads the frame at that entry's route. Reloading the tab reloads the shell, which asks for a new pass and reopens the frame at the route. A shared link carries the shell route only; the receiver gets their own pass.
- **"Open in new tab"** in the pane's strip opens the same shell route in a new tab. There is no unframed view of a companion through the node; its own console is at its own address (section 2).

#### 7.3.1 Why the pass is a short-lived value in the path, and not a signed user token

The owner asked on 2026-11-28 whether, since licensing and billing already depend on the cloud service, a user and a token could sign each request instead of a random per-session value in the path. The answer has two legs.

**From the browser to the node, the credential has to be in the URL.** Inside the frame, images, stylesheets, scripts, fonts, downloads and navigations are made by the browser from URLs in the companion's page. None of them can carry a header the node chose. The frame runs in an opaque origin, so it cannot rely on cookies either: the node's `SameSite=Strict` cookie is not sent on its requests (BT2), and the frame cannot set one. So whatever authorises those requests must be in the URL itself, where the companion's server also sees it. A long-lived user token, or a token signed by the cloud, would be worse there, not better: it would show the same exposure for days instead of an hour, and a token the cloud signed would make the cloud a party to every page load. A per-load random value is the smallest thing that works. After this review it is bound to the session, the companion, the node, the relayed flag and the addresses the session's browser uses (section 7.3); it ends after 15 minutes idle, 1 hour at most, on the next frame load and when the pane closes; and top-level and same-origin uses are refused on HTTPS.

**From the node to the companion, a signed statement of the user already exists.** Every forwarded request carries `WrenDNS-Assertion`, signed by the node, naming the user, their role and the request it was made for (section 7.5). The companion never needs the pass to know who the user is.

**Where the cloud does help** is the licence itself: a cloud-signed entitlement that the node checks at registration and every day, never per request (section 7.18).

### 7.4 Requests: what the node strips and adds

**The request allow-list** (browser path). The node forwards only: `Accept`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Content-Type`, `Content-Length`, `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range`, `Range`, `Pragma`, `User-Agent`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `Sec-Fetch-User`, `Last-Event-ID`, and the entry's `request_headers`. Everything else is dropped, notably `Cookie`, `Authorization`, `Proxy-Authorization`, `Origin`, `Referer`, `X-CSRF-Token`, `X-Confirm-Token`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, any incoming `WrenDNS-*`, `Upgrade` and every hop-by-hop header. `Host` is the upstream's.

**The node adds:**

| Header | Value |
|---|---|
| `WrenDNS-Assertion` | the signed assertion of section 7.5, made for this request |
| `WrenDNS-Prefix` | `/c/<id>/p/<pass>/` (agent path: `/c/<id>/a/`) |
| `WrenDNS-Embed` | `frame` on the browser path (top-level documents are refused there, section 7.3); `agent` on the agent path |
| `WrenDNS-Theme` | `light` or `dark`, from the pass; a later change comes by message |
| `WrenDNS-Contract` | `1` |
| `WrenDNS-Request-Id` | a random ID the node also logs, for joining the two logs |

`Content-Length` is never copied: the node streams the body it accepted and sets the length itself (or uses chunked encoding to the upstream), so a mismatch cannot split one request into two.

**Requests the node refuses before forwarding:** a method outside `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` (405); an `Upgrade` (501 `upgrade_unsupported`, section 7.7); a path that breaks the rules of section 7.3 (400); and on the browser path, the Fetch Metadata refusals of section 7.3 (no `Sec-Fetch-Site`, a top-level `document`, a `Sec-Fetch-Dest` outside the list, and a `same-origin` request that is not an `iframe` load). Those refusals are extra checks on HTTPS shells; the authorisation is the pass and its binding. A node page can also never run companion bytes as a script or style, because the shell's `script-src` and `style-src` name only `/assets/` while a companion is enabled (section 7.10). `OPTIONS` preflights are answered by the node itself and never forwarded: the methods above; the allowed headers are `Content-Type`, `Accept`, `Last-Event-ID` and the entry's `request_headers`; `Access-Control-Max-Age: 600`.

### 7.5 The assertion on every forwarded request

This is the answer to the owner's question for the node-to-companion leg (section 7.3.1): every request the node forwards already carries a statement, signed by the node, that names the user. The companion learns who the user is from it, never from the pass.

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
7. The key named by `kid` belongs to the node named in `node`, and that node is in its current member list.

A companion keys every user by the pair (`iss`, `sub`), never by `sub` alone, so a companion paired with two clusters cannot mix their users. A failed check refuses the request and logs the reason without the assertion. A companion never logs the assertion or the pass.

**What the binding buys:** the assertion only travels from the node to the companion. A copy taken on that leg (possible only on a plain-HTTP upstream) is good for one request, the same method and path, within 30 seconds, once.

**Keys** (Q8). Each member makes its own Ed25519 key when the first companion is registered and keeps it in its secret store (OPS-014). `kid` is the first 16 bytes, base64url, of SHA-256 of the public key. Each member announces its current and next public key with its member record (behind the `companions` feature), so any node can serve the whole set: `GET /api/v1/companions/self/keys` (the companion token) returns a JWKS of Ed25519 OKP keys, each with its `kid` and node name. Keys rotate every 90 days and on demand from the card; a new key is announced 24 hours before it signs, and an old one stays in the set 24 hours after its last use. The companion refreshes the set every hour and on an unknown `kid` (at most once a minute), over the transport of its pairing bundle. A removed member's keys leave the set at once.

**When a member is removed** (review M4), a removed node may be hostile and may keep serving its own key to a companion that still asks it. So:

- the JWKS answer also carries the current member list (node names, API addresses and TLS pins), and the companion replaces its `node_api` list with it on every refresh; it fetches only from addresses on its current list, and refuses a key whose node is not on it;
- on a removal, the remaining members rotate the companion token at once (a removed node could have kept the old one, if the companion ever called it, and could replay it against the others), and send the companion a **hint**: `POST <upstream>/.well-known/wrendns-companion/v1/revoke` with an empty body, from the companion thread to the registered upstream, with the same transport rules as health. The hint carries no token, no key and no list, and has no authority of its own. An earlier version made it a JWS signed by a current member, carrying the new token. That was wrong: until the companion acts on it, the removed node's key is still in its set, so the removed node could send one naming the honest members as removed, with a token of its choice. A token in it would also cross a plain-HTTP upstream in clear;
- on the hint, at most once a minute, and at every hourly refresh, the companion fetches the JWKS and member list **from every member on its current list** over the pinned transport of its pairing bundle. It accepts a change of the list only when a majority of the members on its current list answer with the same new list, each answer naming its own node in it. A list from one node, or one that drops the node that served it, is never enough. So the removed node, which is one member, cannot remove the others, and the honest majority can remove it. **With two members** there is no majority without the removed one: the companion keeps its list, refuses nothing new, and the card tells the admin to give the companion a new pairing bundle, which replaces the list. A witness that serves no UI does not count;
- the new token is never pushed. The companion pulls it with its old token, `POST /api/v1/companions/self/token/rotated`, from a member on its new list. The old token then works for that one call only, for 24 hours. If the call fails because the old token was already used (the removed node raced it), the card says so and offers a new pairing bundle, and the old and new tokens are both revoked. If no pull comes in 24 hours, the old token gets 401 `token_rotated` and the card offers a new bundle;
- the residual: until a majority of the remaining members has been asked (the hint, or at most an hour if the hint fails), the removed node can still sign assertions the companion accepts. In a two-member cluster this lasts until the new pairing bundle is given. The Companions card says so when it removes a member.

**Why one key per node and not one shared key:** the cluster already copies one private key, the CA key, to eligible members (ADR-051). A grant key could ride the same path, but every copy of a private key widens who can sign for everyone, and a removed member would keep the key everyone else signs with. (Resolver pods never receive the CA key, and they serve no console: the chart's API Service selects only the controller's `api` port, `deploy/helm/wrendns/templates/services.yaml`. So they need no companion key either.) **The residual this leaves:** a member that holds or held the CA key can make a certificate for another member's node ID and announce a key under that member's name, until CA rotation (T5.4b) or per-node registered keys (T27.19). Removing an eligible member therefore needs a CA rotation before its power to announce keys is really gone. The Companions card says so when such a member is removed.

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

**The companion's own `Content-Security-Policy`** passes, minus its `report-uri` and `report-to` directives, which the node removes (a report carries the page's URL, and so the pass, to a collector of the companion's choice). `Content-Security-Policy-Report-Only` is dropped whole (above).

**Answers the node refuses:** a `Content-Type` of `multipart/x-mixed-replace` (502; it would replace a document part by part outside the node's limits). XSLT, SVG and PDF answers are passed, sealed like the rest; BT16 opens each at top level to check they stay opaque.

**`Location`.** The node resolves the value with a WHATWG URL parser against the URL of the request as the browser sent it (prefix included). The result must have the node's own origin and a path that starts with this request's prefix `/c/<id>/p/<pass>/`; otherwise, and for any value that starts with `//` or `\` or holds a backslash or control character, the node answers 502 `redirect_off_companion` with a node page that names the target as text. An absolute path (`/x`) is first taken as relative to the companion's root, so it becomes `/c/<id>/p/<pass>/x`; an absolute URL on the upstream's own origin is rewritten to the prefix the same way. The rewritten value is written in absolute-path form. The body of a redirect is dropped.

**The node adds, on every answer under `/c/`** (its own errors included):

- `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads; frame-ancestors <the exact origin of this request>; object-src 'none'`, appended as its own header line, so it applies beside any policy of the companion's and no later code can replace it. The origin is written out, not `'self'` (section 4.2). It is the scheme and the `Host` of the request only when that `Host` is one of the node's **shell origins**: the names and addresses in its UI certificate (section 7.10 makes HTTPS the rule) and the listen address, its relay names (`<slug>.<suffix>` and `<node>.<slug>.<suffix>`) when linked, and `localhost`. A request under `/c/` with any other `Host` gets 421 `misdirected_request`, sealed, with `frame-ancestors 'none'`. The list is shown on the Companions card, and an admin can add a name (a DNS name in front of a proxy), which is a weakening. This replaces the earlier statement that "the node only answers for its own names", which was false: nothing in the API checks `Host` today (section 3).
- `X-Content-Type-Options: nosniff`, and `Content-Type: application/octet-stream` when the companion sent none.
- `Referrer-Policy: no-referrer`. It is the page's starting policy only: the companion's page can relax it (BT20). It keeps a benign page from leaking the pass by accident; it does not stop a page that chooses to.
- `Access-Control-Allow-Origin: null` with `Vary: Origin` when the request's `Origin` is `null`; `Access-Control-Expose-Headers: ETag, Content-Disposition, Retry-After, WrenDNS-Proxy-Error`. Never `Access-Control-Allow-Credentials`.

Bodies pass through unchanged, compressed or not. The node never parses or rewrites HTML.

**What `Access-Control-Allow-Origin: null` exposes:** any opaque document anywhere could read an answer from `/c/…`, but only with a live pass in the URL, sent from an address the pass accepts. The pass is never in the shell's address bar or in a message, and a pass URL opened at top level is refused; it is in the companion's hands and in any URL the companion's page lets out. Without a live pass the node answers 401.

**The seal: a construction, not only a test property.** Review H2 showed that a property test of one function does not prove what leaves the listener: outer layers can replace or strip a header (the COOP layer this design adds, an HSTS insert, compression, timeouts, error handlers, the router's fallback and its own rejections). So:

1. **`/c/` never enters the router.** One function wraps the router into the service that every listener is given: the HTTPS listener (`api_tls::serve`, whose `http1` is the outermost code before hyper writes an answer), the plain listener (`http::serve`) and the relay's in-process acceptor. It looks at the raw request path first. A path equal to `/c` or starting with `/c/` goes to the companion handler and nowhere else. Paths are compared as received, before any decoding, so `/%63/` or `//c/` are ordinary paths that reach the router and are never companion bytes. **The guarded confirmation window's listener** (`api_tls::serve_with`, which lives minutes) has no reason to serve companion pages: there the same function answers every `/c/` path with a sealed 404 and never calls the companion handler.
   **What the router's layers did, the dispatch does itself.** Skipping the router also skips its middleware, so the dispatch repeats, before the companion handler, the checks that apply to every request today: the `[api]` client allow-list (`only_allowed` in `crates/wrendns/src/http.rs`, `wrendns_policy::is_allowed` on the peer), answered with a sealed 403; and on a relayed stream, the relay's own refusals. The agent path checks its token with the existing verifier of the sign-in middleware (`auth::routes`), with its lockouts and rate limits, never with a copy. The browser path's pass check is new code; its client address is `remote()` as above. A test sends a `/c/` request from an address the allow-list refuses and gets 403, sealed.
2. **One exit.** The companion handler returns a `Sealed` answer type that has no public constructor and no conversion except `seal()`, which applies the response allow-list and then appends the headers above. `seal()` is the last step before the answer goes to hyper. Its own errors (no pass, refused path, timeout, busy, an upstream error) are built inside the handler and leave through the same function.
3. **Nothing after it.** The only code between `seal()` and hyper is the HSTS line in `api_tls::http1`, which inserts a header of its own name and never touches the sealed ones; a test keeps it that way. The COOP header of section 7.10 is added only to UI documents inside the router, so it never runs on `/c/`.
4. **Only the companion handler produces companion bytes.** No other route forwards to an upstream. Errors hyper raises before the service runs (a malformed request line, a header too large) carry no companion bytes.

**What remains a test property:** that the handler has no exit around `seal()` (a test over the built listener, every method including `HEAD` and `OPTIONS`, statuses 200, 206, 304, 4xx and 5xx, timeouts and errors, `api_906_seal_end_to_end`); that the allow-lists are right (a property test over header sets and statuses, `api_906_choke_point`); the path forms of section 7.3 (a table test); the `Location` check (a table test with dot segments in every encoding, `//`, `\` and other origins); and that browsers treat the sealed answers as opaque (BT8, BT16).

### 7.7 The proxy: where it runs, limits and timeouts

**The rule: DNS never waits on a companion.** Nothing a companion does is on the DNS path, the node's readiness, or the answer of any node API call other than its own `/c/` path.

- **Where it runs.** The request handler for `/c/` runs on `wrendns-rt`, beside the rest of the API, and does only bounded work: the pass lookup (a hash map), the allow-lists, and moving body chunks between two bounded channels. Everything slow runs on a dedicated thread, `wrendns-companion`, with its own current-thread Tokio runtime and lowered priority (nice 10; not the idle class, under which a page could stall whenever anything else runs): the upstream connections, TLS, the assertion signatures, the health probes and discovery. The thread starts with the first enabled entry and stops with the last. It shares no lock with the DNS pipeline; the registry is read through an `ArcSwap`.
  The browser's side of each exchange (its TLS, which the node's UI already runs there, and the copying into the channels) does run on `wrendns-rt`, which also serves TCP, DoT and DoH DNS. So the claim "never DNS" rests on the caps below and on a benchmark of DoT and DoH p99, not only UDP.
- **Concurrency.** At most **6 requests in flight per pass**, the browser's own ceiling for one HTTP/1.1 origin, so an ordinary page load is never cut. An earlier version allowed 3 with an immediate 503; that broke pages, because a Vite-built page fetches its module scripts, styles, fonts and images in parallel, and browsers do not retry a failed module or style fetch. Beyond 6, a request waits up to 2 s for a free place, then gets 503 `companion_busy` with `Retry-After: 1`; popups or a page left open after the pane closed share the same 6, so they cannot pile up. At most 12 in flight per companion and 24 per node; beyond those a request waits in a queue of at most 48 for at most 5 s, then gets 503 `companion_busy`. Server-sent event streams are counted apart from all of these: one per pass and 8 per node. A Playwright test loads a page of 20 module scripts, 4 styles, 2 fonts and 10 images on all three engines and finds no failed request (BT22).
- **Bytes.** Each companion has a token bucket of 8 MiB/s in each direction (bursts of 16 MiB); a request over it waits, an SSE stream is slowed. A Pi-sized node is the reason for the number; Q10 lets the owner change it.
- **The relay.** At most 12 of a node's 32 relayed UI, API and MCP streams may carry `/c/` at once, and at most 6 per pass; beyond that a `/c/` request waits up to 2 s, then gets 503 `companion_busy`, and the rest of the UI keeps its share, so a companion cannot lock a remote admin out. Two remote users can load companion pages at full speed at once; a third waits.
- **Timeouts.** Connect 2 s. The answer's headers within 15 s (else 504 `companion_timeout`). At most 30 s between body chunks in either direction. At most 120 s for a whole exchange, except an SSE stream.
- **Sizes.** Request headers at most 16 KiB and URLs at most 8 KiB (431 and 414). Request bodies at most 8 MiB (413). Answer headers at most 32 KiB (502). Answer bodies at most 64 MiB (the connection is closed and the cut counted). Bodies are streamed, never held whole.
- **Memory per exchange.** The two body channels hold at most 4 chunks of 16 KiB each, and the upstream connection's read buffer is capped at 64 KiB, so one exchange holds at most about 192 KiB. **The total cap:** 24 exchanges × 192 KiB, plus 8 SSE streams × 64 KiB, plus at most 16 pooled upstream connections (2 idle per companion, closed after 30 s) × about 48 KiB of TLS state, plus 1,024 passes × about 200 bytes (with their address sets): about **6 MiB at the most**. With companions registered and no traffic: about 0.3 MiB (the thread, the registry, one TLS client configuration). With none: nothing, the thread does not run.
- **The address check at every connect.** The upstream's name is resolved on each new connection, and the address must pass the field's rules again (no link-local, metadata, multicast or own listener). A changed address is shown on the card. This stops a name from being re-pointed at an internal service the admin did not choose.
- **SSE: supported.** A `text/event-stream` answer is exempt from the 120 s cap and must send something at least every 45 s (a comment every 15 s is the contract). Reason: the XDR and MCP both push events, SSE is plain HTTP, and the node's limits hold for it.
- **WebSocket: not in v1** (501 `upgrade_unsupported`). Reasons: the API listener is HTTP/1.1 only, so each WebSocket is a TCP connection of its own that holds one of the browser's 6 connections to the node for as long as it is open, and through the relay one of the node's 32 UI streams; an upgrade needs a second code path on both legs with its own message limits; SSE covers server push. It can be reconsidered when the API listener speaks HTTP/2.
- **Upstream protocol.** HTTP/1.1 with keep-alive, through the hyper client already in the tree. TLS checks the pin, or WebPKI for `webpki`. The pool of upstream connections is keyed by companion ID, upstream and pin, so a connection made under one entry's pin is never reused for another entry or after a pin change.
- **Benchmarks.** `make bench-smoke` with a companion stub that floods, one that stalls, and one that streams 64 MiB, with browsers driving the pane over HTTPS at the same time, shows no change in DNS p99 for UDP, TCP, DoT and DoH. A Pi-sized run measures RSS against the estimates above.

### 7.8 When the companion is down or slow

- **Probe.** While at least one companion is enabled, the `wrendns-companion` thread calls `GET <upstream>/.well-known/wrendns-companion/v1/health` every 30 s per companion, one request in flight per companion, 2 s timeout, at most 1 KiB read, no redirects, no cookies, the address checked at connect. The answer is `{"status": "ok" | "degraded" | "down", "reason"?, "version"?}`. The node keeps the status, a reason code of at most 64 characters, the time and the version; never the raw body.
- **No effect on the node's health.** A failing companion is not a node health reason. It shows on the Companions card, in the menu and as the metric `wrendns_companion_up{companion}`.
- **Menu states:** **available** (no mark); **degraded** (a warning mark and the reason); **unavailable** (grey, "Not answering": the probe fails or says `down`); **not through WrenDNS Cloud** (the shell is on a relay name and `allow_relay` is off); **needs HTTPS** (the shell's origin is plain HTTP and not loopback; the entry opens the node's notice with the steps of section 6); **licence ended** (a licensed entry whose entitlement and grace have run out, section 7.18). An unavailable entry still opens, because a probe can be wrong.
- **What the node answers.** For a document request that cannot be served it returns a small node page (no script, the node's stylesheet, the sandbox header) inside the frame: "<label> is not answering (no answer within 15 s). DNS is not affected." with the reason. Other requests get a JSON problem with the header `WrenDNS-Proxy-Error` set to one of `companion_unreachable`, `companion_timeout`, `companion_busy`, `pass_expired`, `pass_other_node`, `body_too_large`, `upgrade_unsupported`, `redirect_off_companion`, `secrets_locked`, `companion_needs_https`, `companion_not_licensed`, `misdirected_request`.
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

No `allow-same-origin` (the page stays opaque), no `allow-top-navigation*` (it cannot move the WrenDNS tab), no `allow-modals` (no fake browser dialogs), no device permissions. `allow-popups-to-escape-sandbox` lets a link to an outside site open normally; it is safe only because the shell sends COOP `same-origin` and the shell is a secure context, where COOP is honoured (section 7.10); it is dropped if Q2 says so, or if BT7, BT18 or BT19 shows COOP failing on any engine. The shell drops the frame, and ends the pass, when the user leaves the route.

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

#### The HTTPS rule (review H1)

**The rule.** The node makes a pass only for a request that arrived over HTTPS (its own TLS, or a trusted proxy that says `https`, as `is_https` decides today), or over loopback. **Loopback** means: the peer is a loopback address, `remote()` is that same address (no trusted proxy in between), the request carries no `X-Forwarded-For`, `X-Forwarded-Proto` or `Forwarded` header, and the `Host` is `localhost`, `127.0.0.1` or `[::1]`. So a plain-HTTP reverse proxy on the same machine, whose peer is also 127.0.0.1 and which may rewrite `Host` to `localhost`, does not count as loopback: it sends forwarding headers. A proxy that sends none would still be caught by the pass request's `Sec-Fetch-Site` rule (section 7.3): a browser on a plain-HTTP origin that is not loopback sends no Fetch Metadata, so the request is refused. That rule is the check that the browser itself saw a trustworthy origin. Anything else gets 403 `companion_needs_https`, and the pane shows the node's notice with the steps of section 6 instead of the frame. Registration still works on plain HTTP; only the pages do not open there. The Companions card shows, per shell origin, whether companions open on it.

**Why this rule, and not the other one.** The review offered two ways out: require HTTPS, or keep plain HTTP, drop the popup escape flag and never let authorisation rest on Fetch Metadata. This design takes the first, and also keeps the second's principle: **no authorisation rests on Fetch Metadata anywhere** (the pass and its binding authorise `/c/`; the session and the CSRF token authorise `/api/v1`; Fetch Metadata only adds refusals). Plain HTTP was not kept because, on it:

- the pass, the session cookie and every companion page cross the LAN in clear between the browser and the node, so anyone on the network can take a pass;
- the refusal of top-level pass URLs and of frame loads of the API cannot be enforced (no `Sec-Fetch-*`), so a leaked pass is easier to use;
- COOP does nothing, so an escaping popup is unsafe;
- HTTPS is already one setting on the node, with a self-signed certificate made for it.

**What browsers require for a secure context.** A top-level document is a secure context when its URL is "potentially trustworthy": the scheme is `https` or `wss`, or the host is loopback (`localhost`, a name under `.localhost`, `127.0.0.0/8` or `::1`), or (in Chromium) the origin is on an allow-list set by policy or a command-line flag. The definition looks at the URL, not at the certificate. So, by the standards (W3C Secure Contexts, the HTML standard's COOP rules, Fetch Metadata):

- **a certificate the browser trusts** (the owner's own, or the node's self-signed `cert.pem` imported into the computer's or browser's trust store) gives a secure context. **High confidence.**
- **a self-signed certificate whose warning was passed** also gives a secure context by the definition. **Medium confidence that every engine applies COOP and sends Fetch Metadata there:** engines are known to limit some features on such pages (Chromium refuses service worker registration on a page with a certificate error, for one), and no engine documents COOP on them. BT19 tests it on all three engines, by Playwright and once by hand. If any engine fails, the rule becomes "a trusted certificate", and the card tells the owner to import `cert.pem`.
- **the cluster CA is not an answer today.** It never issues the UI's certificate (section 3). Importing it into browsers would also make them trust a key that signs member identities. A separate UI CA per cluster could come later; it is not part of this design.
- **loopback over plain HTTP** (`http://localhost:8053` on the node itself) is a secure context. **High confidence.** A `.local` name or a LAN address over plain HTTP is not.

**What it requires of the other parts.** T31.20 needs the `api-tls` guarded row and its UI control (T27.14) or ships the control on the Companions card. Through the relay the shell is always HTTPS with a WebPKI certificate, so the rule always holds there. A linked node's hosted names on the LAN have browser-trusted certificates from the certificate helper.

#### The other protections

- **COOP.** `Cross-Origin-Opener-Policy: same-origin` on UI documents, added inside the router (never on `/c/`). Without it, a popup that escaped the sandbox could navigate the WrenDNS tab (reverse tabnabbing, or a timed click on a node page). It costs nothing the node uses: the node opens nothing with `window.opener`. It works only in a secure context, hence the HTTPS rule.
- **A Fetch Metadata gate on `/api/v1` and `/mcp`.** A browser request with `Sec-Fetch-Site: cross-site` or `same-site` is refused (403 `cross_site_refused`), except a `GET` with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, which keeps the OIDC callback and confirm links working. A request whose `Sec-Fetch-Dest` is `iframe`, `frame`, `object` or `embed` is always refused, whatever its site, so a frame can never hold an API answer (review M2). Any request with `Origin: null` is refused, on every scheme. Agents send none of these headers and are unaffected. On plain HTTP the gate sees no `Sec-Fetch-*` and refuses nothing more; the CSRF token, `SameSite` and the absence of CORS hold there as they do today.
- **`Cross-Origin-Resource-Policy: same-origin`** on `/api/v1` and `/mcp` answers.
- **One session cookie.** A request that carries more than one session cookie, counting `wrendns_session` and the old `telltale_session` together, is refused with 400 `duplicate_session_cookie`, and the answer clears all of them. A planted cookie then can only sign the user out, never sign them in as someone else.
- **The `Host` check.** Under `/c/` only the node's shell origins are answered (section 7.6); other names get 421.
- **The shell's CSP while a companion is enabled.** `script-src` and `style-src` become a list of `<origin>/assets/` sources instead of `'self'` (a CSP source with a path ending in `/` matches only that path and below; the UI's built files are all under `/assets/`, `ui/vite.config`). So a node page can never run or style itself with bytes from `/c/`, even through an HTML injection bug and a pass the companion knows. With no companion enabled the CSP is byte-equal to today's string.
  - **Where the origins come from.** Never from the request's `Host` alone. A proxy can rewrite `Host` (nginx's default `proxy_set_header Host $proxy_host` gives `localhost:8053`), and a TLS proxy changes the scheme and the port, so a CSP written from `Host` would block the node's own scripts and break the whole UI. The list is every one of the node's shell origins, the same list `frame-ancestors` uses (section 7.6), names an admin added for a proxy included; listing an origin the browser is not on costs nothing, because the aim is only to leave `/c/` out. A request whose (scheme, `Host`) is not on the list, or that carries forwarding headers (`X-Forwarded-*`, `Forwarded`) while the admin has listed no proxy name, gets today's CSP unchanged: no companion opens there anyway (the pass request and `/c/` refuse that `Host`), so nothing is lost and the UI keeps working.
  - **No redirect under `/assets/`.** CSP ignores a source's path after a redirect, so a redirect from `/assets/…` to `/c/…` would pass. Nothing under `/assets/` redirects; a test keeps it so.
  - **It is defence in depth.** On HTTPS the node already refuses a same-origin `script` or `style` request under `/c/` (section 7.3: `same-origin` is allowed only for `iframe` loads), and passes exist only on HTTPS. A test runs the UI behind a proxy that rewrites `Host`, with a companion enabled, and finds every page working. `frame-src` falls back to `'self'`, so the frame can only hold node-origin pages, and `frame-ancestors 'none'` with `X-Frame-Options: DENY` stays, so nothing can frame the node's own UI.
- **The `__Host-` prefix** (Q11, recommended): on HTTPS the session cookie becomes `__Host-wrendns_session`, which stops a sibling host from planting it. It does not help against another port of the same host (section 4.3), so it is not mandatory under B4. It signs everyone out once.

### 7.11 Chrome and theme

- **The embed signal.** `WrenDNS-Embed: frame` on the request, and the `init` message. A companion that gets it drops its own header, navigation and sign-in and shows only its content. The pane gives it the whole content area.
- **Theme tokens.** `init` and `theme` carry `{scheme: "light" | "dark", tokens: {…}}`: the resolved values, read with `getComputedStyle` on the shell's root, of a frozen list from `ui/src/brand.css`: `--brand-surface`, `--brand-surface-raised`, `--brand-surface-sunken`, `--brand-line`, `--brand-line-strong`, `--brand-ink`, `--brand-ink-muted`, `--brand-sky`, `--brand-on-sky`, `--brand-sky-soft`, `--brand-sky-strong`, `--brand-on-sky-strong`, `--brand-ok`, `--brand-ok-soft`, `--brand-warn`, `--brand-warn-soft`, `--brand-alert`, `--brand-alert-soft`, `--brand-focus-ring`, `--brand-font-sans`, `--brand-font-mono`, `--type-body-size`, `--type-body-sm-size`, `--type-label-size`, `--type-h1-size`, `--type-h2-size`, `--type-h3-size`, `--space-1`, `--space-2`, `--space-3`, `--space-4`, `--space-6`, `--space-8`, `--space-12`, `--radius-sm`, `--radius-md`, `--radius-lg`, `--radius-full`. `WrenDNS-Theme` on the request lets the server paint the first page in the right scheme. The shell sends `theme` again when the scheme changes. The companion sets the values as custom properties on its own root, never as stylesheet text, and loads its own fonts. Within contract 1, names are only added. A companion that ignores them still works.

### 7.12 The companion token and agents

**The companion token** (the companion calling the node) is made at registration, belongs to the principal `companion:<id>` (role Operator) and carries `companion:self` and the entry's `scopes`. The node's API refuses it everywhere except: `GET /api/v1/companions/self` (its own entry and the issuer), `GET /api/v1/companions/self/keys`, `GET /api/v1/companions/self/entitlement`, `POST /api/v1/companions/self/token/rotated` (with the old token, once, after a member's removal, section 7.5), and the routes its scopes name (for the CMDB: `GET /api/v1/observations` and its siblings with `cmdb:observe`; `PUT /api/v1/devices/{id}/cmdb-hint` with `cmdb:writeback`; `GET /api/v1/cmdb/export` with `ops:cmdb_export`, as ADR-1118 and T31.10 and T31.11 have them). Adding a scope is a weakening.

**Agents reach a companion through the node** (Q5, amends ADR-1118 point 8 if accepted). An agent calls `/c/<id>/a/<path>` with `Authorization: Bearer <node token>` whose scopes hold `companion:<id>:<max role>` (a new scope, in no default or wildcard grant, chosen on the Tokens page with its maximum role: `viewer` by default, `operator` or `admin`). The node checks the token with the existing verifier of the sign-in middleware (its lockouts and rate limits included; section 7.6), drops the header, and forwards with an assertion whose `kind` is `agent`, `sub` is `token:<token_id>` and `role` is the lower of the token owner's role and the scope's maximum role. So a token made only to let an agent read the XDR's alerts gets `viewer` there, even when its owner is an admin (review M5). Raising a token's maximum role is a change on the Tokens page that needs a recent sign-in. The companion never sees a node token, so a hostile companion cannot replay one against the node. A browser request (one with `Sec-Fetch-Site`) on the agent path is refused, and so is a token without the scope. The agent path follows `allow_relay` and the same limits; MCP's streaming answers are SSE. This replaces ADR-1118's `GET /api/v1/auth/me` check and the first version's introspection route, which is gone.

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
- **Each node proxies** with its own pass table, its own key and its own probes. Passes are not shared between nodes.
  - **When the whole browser moves** to another node (a moved VIP, one DNS answer per browser, relay routing), that node answers `pass_expired` and the shell gets a new pass from it (`reauth`). The cost is one extra request and a frame reload after a move.
  - **When one browser's connections are spread over several nodes**, this does not work. A reverse proxy that round-robins each connection over `pi-01` and `pi-02`, or a Kubernetes Service over several pods that serve the UI, sends the browser's up to 6 connections to different nodes, so most frame requests would fail. Such a front end **must keep each browser on one node**: sticky upstreams by client address or cookie at the proxy, or `sessionAffinity: ClientIP` on a Service. The chart needs nothing today: its API Service selects only the controller's `api` port, and resolver pods serve no console (`deploy/helm/wrendns/templates/services.yaml`); if the chart ever serves the UI from several pods, it sets `sessionAffinity: ClientIP` on that Service in the same change. The node detects the case: a pass whose node tag is another node's is answered `pass_other_node`, not `pass_expired`, and after two of those in a minute the pane stops asking for passes and says "The proxy in front of WrenDNS must keep each browser on one node", with a link to the docs. So a missing affinity gives a clear message, never a reload loop.
  - A pass verifiable on any member (a MAC under a cluster-wide key) was considered and not taken: it would need one more shared secret on every member, which section 7.5 avoids, and a removed member would keep it.
- **Grants while the primary is down:** passes and assertions need only the local node (sessions, users and roles are local or replicated; sign-in works read-only, `spec/12` §6).
- **The relay** needs nothing from the hosted service and no `spec/14` change: a relayed browser reaches the node's UI on `<slug>.<suffix>` or `<node>.<slug>.<suffix>`, port 443, and `/c/` is a path of it. `allow_relay` (off by default, a weakening) lets passes be made on relayed streams; such passes work only on relayed streams, and assertions carry `via: "relay"` so the companion can apply stricter rules. Companion traffic counts against the 32 UI, API and MCP streams of a node, with at most 12 for `/c/` and 6 per pass (section 7.7), so the rest of the UI always keeps 20.
- **Mixed versions:** the `companions` feature gate (section 7.2).

### 7.15 The public contract v1

Published as `docs/companions/contract-v1.md`, with JSON Schemas for the manifest, the health answer, the messages, the assertion and the pairing bundle, and a framework-neutral reference helper of about 2 KiB (`docs/companions/wrendns-companion.js`, not in the node's bundle) that reads the prefix, verifies messages and applies the theme. Example names in the document are only `pi-01`, `pi-02`, `k8s-a`, `node-a` and `example.com` or `example.net` names; example addresses only from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. WrenDNS lists and vets nothing.

**A companion serves, at its upstream root:**

1. `GET /.well-known/wrendns-companion/v1/manifest`: `{"schema": "wrendns.companion.manifest/1", "id", "name", "version", "publisher", "pages": [{"id", "label", "path"}], "section_hint", "icon_hint", "request_headers": [], "roles": {"viewer": "…", "operator": "…", "admin": "…"}, "product"?}`. `product` is present only for a licensed companion (section 7.18). `section_hint` is one of `Monitor`, `Devices`, `Filtering & DNS`, `System`, `Companions`; `icon_hint` is a name from the published icon list; other values are dropped.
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
12. Key every user by (`iss`, `sub`), and check that each assertion's `kid` belongs to its `node` (section 7.5).
13. Serve `POST /.well-known/wrendns-companion/v1/revoke` as a hint only: refresh the member list from every member, accept a change only from a majority, and pull the rotated token (section 7.5).
14. Treat the pass as a secret: never send the page's URL, `location.href` or `WrenDNS-Prefix` to analytics, error reporting or any third party; never relax the referrer policy; never put a pass in a link it shows.
15. If it is licensed, check its entitlement itself (section 7.18); the node's check is not a licence enforcement.

**A companion must not:** rely on `Set-Cookie` (dropped), rely on any header outside the allow-lists (dropped), redirect outside its prefix (refused), log `WrenDNS-Assertion` or the pass, or ask for a WrenDNS password or code inside its pane. WrenDNS never asks for one there, and its documentation says so.

**Versioning.** `contract` is a major number. Within a major, fields, headers and message types are only added, and both sides ignore what they do not know. A new major is supported beside the previous one for at least one release. A companion that needs a newer contract than the node has gets a pane saying so.

**Browsers.** Companion pages open on Chromium 83, Firefox 90 and Safari 16.4 or later, the first versions with both COOP and Fetch Metadata (section 7.3). The contract and the user docs say so.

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
| **UI bundle** | Measured today: 489.6 of 512 KiB gzipped, 22.4 KiB left (this branch, 2026-11-28). Added: the pane with the message protocol, about 1.5 to 2 KiB (no grant handling); the menu merge and the route prefix, under 1 KiB; the Companions card, about 2 KiB; the Tokens page scope choice with its maximum role, about 0.3 KiB; the HTTPS notice and the licence lines, about 0.5 KiB. **About 4.5 to 5.5 KiB in total** (not measured; T31.23 measures it). The CMDB page leaving the node (T31.13) frees 11.6 KiB. |
| **Node code** | Registry, validation and the guarded row, about 400 lines. API routes (list, discover, pass, token, self, keys), about 450. The pass table, about 150. The proxy (allow-lists, rewriting, limits, streaming, SSE, CORS, errors), about 900. Assertion signing and the key set, about 250. The companion thread with probes and discovery, about 250. The agent path, about 100. The node protections of section 7.10, about 150. The dispatch before the router and the seal, about 80; the `Host` list and the CSP builder, about 60; the removal hint and the rotated-token pull, about 40; the dispatch's allow-list and relay checks, about 20; the entitlement check with the timestamp proof and the cloud-state copy, about 150, reusing T36.18's envelope and key-manifest code. **About 3,000 lines of production Rust and 2,150 of tests.** |
| **Dependencies** | None new. The hyper client, rustls, `webpki-roots`, `http-body-util`, `ring`, `arc-swap` and the JOSE code are in the tree; the binary's hyper may gain its `client` feature, which other crates already enable. |
| **Binary and image** | About 150 to 250 KiB uncompressed, about 0.1 MiB compressed in the image (not measured). |
| **RSS** | Zero with no companion. About 0.3 MiB with companions and no traffic. At most about 6 MiB at full load (section 7.7). Against the 32 and 128 MiB gates. Not measured; T31.21 measures it on a Pi-sized container and corrects the design if it differs. |
| **CPU** | One Ed25519 signature per forwarded request on the companion thread: an estimated 50 to 100 µs on a Pi 4 (not measured), so about 4 ms for a page of 50 requests. |
| **DNS path** | No change. `make bench-smoke` with a flooding, a stalling and a streaming companion shows no p99 difference. |

### 7.18 Licensed companions: a cloud-signed entitlement

**What it is for.** Some companions will be sold through WrenDNS Cloud; the XDR is the first candidate. The owner wants licensing and billing to stay with the cloud service. So the cloud signs a statement, "this tenant may run this companion until this date", and the node checks it. **Free and third-party companions need none**: the CMDB companion and any companion whose entry has no `product` are never checked, and nothing in this section applies to them.

**The rules it keeps.**

- **The cloud is never in the per-request path.** The node checks at registration, then once a day, and on demand. A pass request reads only the cached result in memory.
- **Pages keep working when the internet is down.** The node keeps the last good statement and honours it to its end date, and then for an offline grace period (below).
- **No companion data goes to the cloud.** The node asks for "the entitlements of my tenant" and nothing more. It never says which companions are registered, where they are, who uses them, or what they do. The cloud learns nothing it does not already know from the sale.
- **DNS never depends on it** (CLU-004): the check runs on the companion thread, off the DNS path.
- **B4 itself still needs nothing from the hosted service.** Only licensed companions need this, and it is new cloud work.

**What the statement says.** These are the fields the node needs. The wire format is the cloud team's to define (below); nothing here is a frame or schema of `spec/14`.

| Field | Meaning |
|---|---|
| scope | `entitlement`: a new scope in the platform key manifest (ADR-1062), so no other platform key can sign one |
| tenant | the tenant ID, as the node's cloud certificate carries it; never `*` |
| clusters | optional cluster IDs it is limited to; none means every cluster of the tenant |
| product | the companion's product ID, such as `example-xdr`; it must equal the entry's `product` |
| edition, features | strings the companion reads (its plan); the node only shows them |
| limits | optional numbers the companion enforces (users, devices); the node only shows them |
| not_after | the end of the paid period |
| grace | the billing grace and the offline grace the cloud offers, in days. The node caps each at its own bound (7 and 30 days recommended, Q3): it uses the smaller of the statement's value and its bound, so the cloud can shorten a grace and never lengthen it past the node's bound |
| sequence | per tenant and product; the node refuses an older one, so a cancellation cannot be undone by replaying an older statement |
| issued, expires, hash | the envelope fields ADR-1062 already defines |
| id | a random ID for support and revocation |

**How the node trusts it.** The same way it trusts every platform object (ADR-1062, T36.18): the offline root's public keys ship with each release; the root signs the yearly key manifest; the manifest names the key that may sign the scope `entitlement`; the node fetches the manifest from wrendns.com and over the tunnel, hourly, off the DNS path, so a revocation cannot be held back. This design recommends a **separate entitlement key** rather than a new scope on the content key: the content key signs only from reviewed catalog commits, and a licence signer belongs with billing; a compromise of one should not give the other. Which key it is stays the cloud team's choice. The node checks: the scope, its own tenant (and cluster, if listed), the entry's `product`, the sequence, the signature by a key the current manifest names for `entitlement`, and that the key is not revoked.

**How the node gets it.**

- **Over the tunnel**, for a linked node: the node asks for its tenant's entitlements at registration, every 24 hours with jitter, and when an admin presses "Check licence"; the cloud answers with all of them. Only the primary asks. The statements are **platform state, not configuration**: ADR-1062 point 1 says a platform signature never authorises a write to configuration, so they never enter `[[companion]]` or the configuration manifest. They are kept as the cluster's cloud state is (`spec/14` §4.4, ADR-1120 point 5): held by the primary, replicated to the full members over the cluster channel outside the configuration manifest, with no configuration `seq` or version history, every change audited. So every member can open the companion while the primary is down, and each member checks each statement's signature itself.
- **As a file**, for a node that is not linked, or a cluster that never will be: the portal offers each entitlement as a download, together with the current key manifest; an admin uploads it on the Companions card. The same checks apply. A file is not refreshed by itself; a renewal is a new file. A node that is never linked holds no timestamp statement, so after `not_after` it always uses the offline grace.

**When it is checked, and what happens.**

- **At registration.** If the manifest or the admin names a `product`, discovery shows the matching entitlement or "No licence for this product in this tenant". Registration is still allowed (the admin may be about to buy), but passes and the agent path answer 403 `companion_not_licensed` until a valid statement is held.
- **Every day**, as above. A newer statement replaces the old one.
- **At `not_after`.** "The node has reached the cloud" is proven by a signed statement, not by a socket: the node holds an ADR-1062 **timestamp** statement (the hourly freshness statement of the `timestamp` key) issued after `not_after`, and the entitlement stream's sequence in it is the one the node holds. Then it knows there is no renewal, and the licence has ended: after the billing grace (7 days recommended, Q3) the menu entry shows "Licence ended" and opens a node page that points to the portal, and passes and the agent path are refused. If the node holds **no** timestamp statement issued after `not_after`, it cannot know about a renewal, so it keeps the companion open for the offline grace (30 days recommended, Q3), with a warning on the card and in the pane's strip. A timestamp that names a newer entitlement sequence than the node holds means "fetch again" and starts no grace.
- **When the key manifest expires while the node is offline.** The node keeps the entitlement it already verified, under ADR-1062's freeze rule (it keeps the last good copy and says so), until `not_after` plus the offline grace; it accepts no new entitlement until it holds a current manifest. A manifest that revokes the entitlement key ends every statement that key signed, after the billing grace.
- **The residual of early cancellation.** A node owner who blocks the cloud keeps a cancelled licence open until `not_after` plus the offline grace (at most 30 days past the paid period), because the node then holds no timestamp after the cancellation. The licensed companion's own check (below) has the same bound unless it reaches the cloud itself. The cloud team decides whether that is acceptable or whether statements should be shorter (need 6). The companion's own data is untouched either way, and its companion token keeps working, so it can keep its records.
- **The pass** reads the cached state only. No request ever waits on the cloud.

**The node's check is not the licence enforcement.** The node is AGPL: anyone may build it without this check. It gives a clear state and a clear message; the enforcement that counts is in the licensed companion, which is not the node's code. So the node hands the statement to the companion as it received it: `GET /api/v1/companions/self/entitlement` (the companion token) returns the signed statement and the key manifest, and the contract says a licensed companion verifies both itself (section 7.15, item 15).

**What the node shows.** The Companions card: product, edition, paid through, the last check and its source (tunnel or file), and the state (licensed, grace, ended, none). The pane's strip during a grace period. The metric `wrendns_companion_entitlement_days_left{companion}`. The audit action `companion.entitlement_changed`. Help topic `companion-licences`. Each with its Playwright test.

**What the cloud team needs to define** (needs, not designed here):

1. The scope `entitlement` in the key manifest, and the key that holds it.
2. The statement's schema and encoding (an ADR-1062 envelope or its own), with the fields above.
3. How a node asks for its tenant's entitlements over the tunnel, and the answer: a request and answer pair in the style of `spec/14` §4.5, so a new `spec/14` frame. Whether the cloud also pushes a change.
4. Who assigns product IDs, and whether a publisher other than MySummitKeep can ever sell a companion through the cloud.
5. The portal download of an entitlement file with the key manifest, for nodes that are not linked.
6. Ending a licence early (a refund, fraud): a newer statement with an earlier `not_after`, or a revocation list.
7. Whether a licence is per tenant or per cluster, and which limits it carries.
8. How billing states (a payment being retried) map to the billing grace.
9. **The root's public keys for companions.** A licensed companion verifies the statement and the key manifest itself, so it needs the offline root's public keys (today they ship only with each node release) and the manifest's format: publish them for companion authors, with how a root rotation reaches companions.
10. **The entitlement stream in the timestamp statement**, so that a node can prove it has seen the latest entitlement sequence (above).

**Cost on the node.** About 120 lines of Rust, reusing T36.18's envelope and manifest code; about 0.5 KiB of bundle for the card's licence lines; no new dependency; no RSS worth counting (a few statements of under 1 KiB). Built in T31.22 if the owner accepts Q3, and only once T36.18 exists; until then licensed companions cannot be enabled, and free ones are not affected.

## 8. Option A, if the owner chooses it

A is the first version's recommendation, corrected by its security review. If the owner picks A, this section replaces sections 7.3 to 7.10 and 7.12; the registry, the guarded row, health, the theme, the roles and the contract's structure stay. A's own questions are listed at the end.

- **The frame** is the companion's own HTTPS origin: `<iframe src="https://cmdb.example.net:9443/…" sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads" allow="clipboard-write" referrerpolicy="no-referrer">`. `allow-same-origin` is safe because the frame's origin is never the node's (registration refuses that).
- **COOP is mandatory, not optional.** With `allow-popups-to-escape-sandbox`, a popup is unsandboxed and can set `opener.top.location`, which swaps the WrenDNS tab for a fake page or times a click on a node page. `Cross-Origin-Opener-Policy: same-origin` on UI documents cuts that link (BT7). Without COOP, the escape flag must go. COOP needs a secure context under A too (section 7.10), so on a plain-HTTP shell the escape flag goes as well.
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

1. **A failure of the containment is a takeover.** If a passed-through answer ever leaves without the sandbox header, or the browser's sandbox fails, companion script runs with the node's origin. Bounded by the seal, which is a construction (section 7.6): `/c/` never enters the router and has one exit. What stays a test property is listed there. This is the main way B4 is riskier than A.
2. **The pass is a bearer credential.** The companion's server sees every pass. Whoever holds a live one can act as that user at that companion, outside the browser too, from an address the user's browser uses, for at most an hour (15 minutes idle). A benign companion can leak it through analytics or a relaxed referrer policy. It never gives access to the node. Bounded by the binding, the lifetimes, the top-level refusal and the contract's rules; the preview states it.
3. **The HTTPS rule is load-bearing.** COOP and every Fetch Metadata rule work only in a secure context, so the node refuses passes elsewhere. If an engine does not honour them on a page whose certificate warning was passed (BT19), the rule narrows to trusted certificates.
4. **Phishing inside the pane.** A hostile companion can draw a fake WrenDNS sign-in or confirm under the node's own address bar, which is more convincing than under A. The strip outside the frame, no `allow-modals`, no `WWW-Authenticate`, and the documented rule that WrenDNS never asks for credentials inside a companion pane reduce it; they do not remove it. The admin's guarded registration is the trust decision, and the preview says so.
5. **Identity disclosure.** Everyone who opens a companion is identified to it on every request. By design; the preview states it.
6. **Load on the node.** A hostile or broken companion can use its share of the proxy's limits and slow the node's own pages in the same tab. Bounded by the caps of section 7.7 (6 per pass, 12 per companion, 24 per node, bytes per companion, 12 relayed streams); DoT and DoH share `wrendns-rt` with the browser leg, so their p99 is benchmarked too.
7. **Plain-HTTP upstreams.** Anyone on the path between a node and the companion can read the traffic, take passes and replay an assertion once within 30 s for the same request. A weakening the preview names.
8. **Requests from the node to an address an admin typed.** Bounded by the address rules at every connect, the refusal of the node's own listeners, the manifest rule for loopback, fixed paths for probes and discovery, and admin-only registration.
9. **The companion's own console on a node's host** receives the node's cookie on a direct visit. Warned at registration and ruled out by the contract; the node cannot prevent it.
10. **A compromised member can sign assertions** for any user to any companion with its own key. Accepted: a member is already trusted with sessions. A removed member can keep signing until a majority of the remaining members has told the companion, after the hint or at the next hourly refresh; in a two-member cluster, until the admin gives the companion a new pairing bundle (section 7.5). A member that holds or held the CA key can announce keys under another member's name until CA rotation or T27.19.
11. **Through the relay** a companion is reachable from the internet by anyone holding a live relayed pass, when `allow_relay` is on. Passes are bound to relayed streams and to the reported client addresses.
12. **Licences.** A node built without the entitlement check opens a licensed companion; enforcement is the companion's (section 7.18).
13. **Browsers change.** The behaviours of section 5 are tested on all three engines before node code, and again in the closing task.
14. **ADR-1118's agent-token forwarding** stays a risk unless the owner accepts Q5.

## 11. The CMDB companion as the first user

When ADR-1121 is accepted (under B4; A differs only where marked):

- `[cmdb_feed] companion_url` (`docs/design/cmdb-companion.md` §7.4) is replaced by a `[[companion]]` entry with `id = "cmdb"`, section `Devices`, icon `cmdb` and `scopes = ["cmdb:observe", "cmdb:writeback", "ops:cmdb_export"]`, so write-back (owner decision 11) and the migration import keep working. The new-tab link becomes the pane. The entry has no `product`: the CMDB companion is free and needs no entitlement.
- **The pane opens only on an HTTPS node** (section 7.10). A family install that runs the CMDB companion turns on the node's HTTPS first; the CMDB companion itself can stay on plain HTTP behind the node. The install guide of T31.25 says so.
- The pairing that T31.9 put on a Settings → CMDB companion card (the token and the signing key) moves to the Companions registration. The CMDB card keeps the feed's own settings and the last pull. **There is no signing key made at pairing any more** (`cmdb-companion.md` §7.3, and the Helm Secret of its section 8): the node signs with its per-node keys and the companion fetches them as a JWKS.
- **T31.11's sign-in changes.** Under B4 there is no `/api/v1/auth/companion-grant` sign-in page and no companion session of 8 hours: the companion reads `WrenDNS-Assertion` on each request and keys its state by `sid`. (Under A, the sign-in is the grant of section 8, with a 15-minute embedded session and ADR-1118's 8 hours only in the tab flow.)
- T31.13's step "Devices → CMDB as a link when `companion_url` is set" becomes "the `cmdb` registry entry".
- The device panel's link to `<companion>/ci/<uid>` becomes the deep link `#/c/cmdb/ci/<uid>`.
- If Q5 is accepted, ADR-1118 point 8's `/auth/me` check of agents' node tokens is replaced by the agent path.
- T31.9 and T31.11 carry a dated note: their signing-key and companion-grant parts wait for ADR-1121 and follow it once accepted. They can start their other parts now.

## 12. Questions for the owner

Ordered by importance. Questions that were really one are merged: the HTTPS rule and the frame permissions (the review ties the popup flag to HTTPS), and the limits with the pass's lifetimes. Each has one recommendation and its reason. The earlier owner decisions stand and are not asked again: design now and build after acceptance; one mechanism for all companions, the CMDB companion first, ADR-1118's new-tab link replaced; an admin registers any companion in a guarded step; a public contract.

- **Q1. Embedding.** B4 on HTTPS shells, the sandboxed pass-through (**recommended**: it is the only option that works today for plain-HTTP companions, clusters and the relay without new cloud work, and its seal is now a construction; A is safer if a control fails); A with C as the fallback; the hybrid H of section 4.4; or C only. Choosing B4 makes its containment mandatory as one set: the HTTPS rule, the seal, the allow-lists, the pass binding, COOP, the `/api/v1` gate and the narrowed shell CSP.
- **Q2. The HTTPS rule and the frame permissions.** Companions open only on a shell origin served over HTTPS (the node's self-signed certificate accepted) or on loopback, with popups that escape the sandbox, downloads and clipboard write, and no modals (**recommended**: COOP and Fetch Metadata work only in a secure context, and HTTPS is already one setting on the node); or companions also on plain HTTP, with popups kept inside the sandbox, Fetch Metadata unused and passes crossing the LAN in clear.
- **Q3. Licensed companions.** A cloud-signed entitlement on its own key under ADR-1062's offline root, fetched over the tunnel daily or uploaded as a file, checked at registration and daily and never per request, with 7 days of billing grace and 30 days of offline grace as the node's bounds (the statement may shorten them, never lengthen them), "offline" proven by the absence of a newer ADR-1062 timestamp statement, the statements kept as replicated platform state and never as configuration, after which the menu says "Licence ended" and passes are refused while the companion's data and token stay (**recommended**: the licence stays with the cloud, the cloud is never in the request path, and nothing about companions leaves home); or no check on the node, the licensed companion enforcing alone.
- **Q4. A cluster-wide guarded row.** Amend ADR-956 point 5 so the `companions` row is previewed on one node and applied on every node through the primary, with `cluster-git` as the precedent (**recommended**: a registry that differs per node gives different menus and trust per node); or keep point 5 and register on each node.
- **Q5. Agents.** Agents reach a companion through the node's agent path with a `companion:<id>:<max role>` node token, the role sent being the lower of the owner's and the scope's, replacing ADR-1118 point 8's `/auth/me` check (**recommended**: a hostile companion then never holds a node token, and a narrow token stays narrow); or keep ADR-1118 as it is.
- **Q6. Upstream transport.** HTTPS with a pin where the companion has it, plain HTTP as a weakening named in the preview (**recommended**: family companions are plain HTTP today, and a same-machine companion on loopback has no network path); or HTTPS only.
- **Q7. The relay.** Off per companion by default, with a guarded opt-in (**recommended**: the relay opt-ins of `hosted.md` work the same way, and a relayed pass is reachable from the internet); or on by default.
- **Q8. Signing keys.** One key per node, published as a JWKS with the member list; on a removal, an unsigned hint to the companion, which then takes the new list only from a majority of the members it knows and pulls the rotated token (**recommended**: every copy of a private key widens who can sign, and a removed member cannot speak for the others; a two-member cluster needs a new pairing bundle after a removal); or one key copied to every eligible member over ADR-051's path.
- **Q9. Claims released by default.** User ID, user name, role and permissions, with email and address opt-in (**recommended**: the CMDB's audit needs the user name); or user ID and role only.
- **Q10. The numbers.** A new pass on every frame load, 15 minutes idle and 1 hour at most, bound to the addresses the session uses (an IPv6 address as its /64, at most 4); 16 companions with 8 pages each; 6 requests in flight per pass with a 2 s wait before 503, 12 per companion and 24 per node; SSE counted apart, one per pass; 8 MiB/s per companion; 12 of the 32 relayed streams for `/c/` and 6 per pass; 8 MiB requests and 64 MiB answers; WebSocket not in v1 (**recommended**: 6 per pass is the browser's own ceiling, so a page load is never cut, and the rest bound the bearer residual and the load on a Pi-sized node, at most about 6 MiB); or other numbers.
- **Q11. The `__Host-` session cookie.** Rename it on HTTPS in the same milestone (**recommended**: companions now need HTTPS anyway, and it closes cookie planting from sibling hosts, which the duplicate-cookie rule only turns into a sign-out); it signs everyone out once.
- **Q12. Menu placement.** The section the manifest asks for, with the admin able to change it (**recommended**: the companion knows where it fits and the admin keeps the last word); or always a Companions section.

## 13. Tasks

T31.18 to T31.26 in `spec/10-roadmap-and-tasks.md`, milestone M31, written for B4. None starts before T31.18 records the owner's answers; if Q1 is not B4, T31.18 rewrites T31.19 to T31.26 for the chosen option before any of them starts.

## 14. The second security review of B4, finding by finding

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

### 14.1 The recheck of the third version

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
