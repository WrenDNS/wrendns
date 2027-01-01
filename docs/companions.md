# Companion pages

WrenDNS can host separate companion applications—such as the CMDB companion, WrenXDR, WrenHub, or third-party tools—inside the WrenDNS web interface while keeping DNS completely isolated from them (`CLU-004`, `API-906`, `ADR-1121`).

Companions run as separate services on their own HTTPS origins under your home domain. No companion code ships in the WrenDNS binary, and no companion page traffic crosses the WrenDNS node in version 1.

For companion developers implementing the protocol, see [WrenDNS Companion Contract v1](companions/contract-v1.md) and the standalone conformance suite in `tools/companion-conformance/`.

---

## 1. Prerequisites: a home-domain name and HTTPS on the node

To frame a companion inside the WrenDNS shell (with the WrenDNS sidebar visible), browsers require both the WrenDNS node and the companion to be served over **HTTPS** under the **same site** (the same registrable home domain, such as `home.example.net`):

- **WrenDNS nodes:** `https://pi-01.home.example.net` and `https://pi-02.home.example.net`
- **Companion:** `https://xdr.home.example.net` (or `https://cmdb.home.example.net`, `https://wrenhub.home.example.net`)

Enable HTTPS on each WrenDNS node under `[api] tls` (`docs/running.md`, *HTTPS without a proxy*) with a browser-trusted certificate for the node's home-domain name.

If you open WrenDNS over plain HTTP, by IP address (for example `https://192.0.2.11:8053`), or over a `.local` name, WrenDNS automatically falls back to opening companions in a new browser tab (see [New-tab fallback](#5-new-tab-fallback-and-away-from-home-use)).

---

## 2. Registering a companion and its managed DNS record

Only an administrator in an interactive session on the LAN can register a companion. Registration is a **cluster-wide guarded change** (`companions` row) that replicates to every full cluster member; API/agent tokens and MCP are refused (`403 agent_not_allowed`).

1. Open **Settings → Companions** and select **Add companion**.
2. Enter the companion's HTTPS origin (`upstream`, for example `https://xdr.home.example.net`) and its IP address(es) (`address`, for example `192.0.2.20`).
3. Select **Discover** to probe `/.well-known/wrendns-companion/v1/manifest` by connecting directly to the entered address using the hostname as SNI. WrenDNS previews the manifest (label, menu section, up to 16 pages, required scopes, optional `product` identifier) and the TLS certificate's names, issuer, and expiry.
4. Review the security summary and type the confirmation phrase to apply. Any widening change (new companion, wider claims or scopes, lower `min_role`, changed `upstream` or `tls_pin`) requires a fresh sign-in within the last 10 minutes.
5. After registration, select **Pairing bundle** on the companion's row to generate its one-time `wrendns.companion.pairing/1` bundle containing its `wdt_` token, cluster member list, and Ed25519 JWKS.

### Pairing in a cluster

You can make the pairing bundle on any node. The primary makes the token and the bundle, and another node passes the request to it. You see a bundle only when the primary has stored its token; the token then works on every node.

- **The primary can't be reached:** you see an error and no bundle, and nothing was changed. Try again when the primary is back.
- **No answer came back** (`outcome_unknown`): the primary may have made a token, which nobody has seen. The companion's earlier token may have stopped working. Make a new bundle and import it.
- **A node runs an older version:** the page names the primary. Make the bundle there, or upgrade all nodes first.
- **"Not on every node"** on the companion's row names the nodes that don't have its current token. After a new bundle this goes away within seconds. If it stays, make a new bundle and import it on the companion. A bundle that an earlier version made on a replica left such a state.
- **"Needs pairing"** goes away on every node after the companion's first call to any one of them.

A node that doesn't know a companion's token asks the primary before it refuses the token. If the primary gives no answer, the node says that it can't check the token now (`503`), and the companion keeps its pairing. When a cluster member is removed, only the primary makes the new tokens, and each companion can fetch its own once, through any node. If an emergency primary removed the member, the new tokens are made when the cluster has its primary again.

When the nodes refuse a companion's token, the CMDB companion shows that it needs a new pairing. It also tries the same token again every 5 to 15 minutes, and goes on by itself when more than half of the nodes accept it.

### Managed DNS record

By default (`record = "managed"`), registering a companion creates a local A/AAAA record for the companion's hostname pointing at `address` in the same atomic guarded write:

- The record appears on **Names on your network** marked **Managed by companion** and cannot be edited or deleted through the ordinary records API (`409 managed_by_companion`).
- Updating the companion's `address` updates the DNS record automatically.
- If an ordinary local record with the same name and A/AAAA data already exists, WrenDNS adopts it cleanly in the same write with no gap in DNS answers.
- Disabling the companion keeps the managed record answering so direct visits still resolve.
- Removing the companion deletes the managed record unless you tick **Keep the DNS record as an ordinary record** during removal.

Use `record = "own"` if another system already manages the companion's DNS name.

---

## 3. Companion certificates

Each companion holds its own browser-trusted TLS certificate for its hostname and its private key. It can get the certificate itself (for example by ACME DNS-01 with a DNS credential scoped to its single challenge record), or, when it has names of its own, [WrenDNS can get it for it](#7d-a-certificate-for-a-companion).

- **`tls_pin = "webpki"` (default):** validates the companion's certificate against standard WebPKI roots.
- **`tls_pin = "spki_sha256:<base64url>"`:** pins a specific leaf or CA SubjectPublicKeyInfo SHA-256 digest (for private PKI).
- WrenDNS polls `/.well-known/wrendns-companion/v1/health` on a dedicated low-priority background thread (`wrendns-companion`, only started while at least one companion is enabled). Certificate expiry warnings appear in Settings → Companions when remaining validity falls below one third of lifetime or `cert_warn_days`. A slow or unreachable companion marks only its own menu state as unavailable and never affects DNS resolution or node health.

---

## 4. What a companion learns and how sign-in works

When an authenticated user opens a companion inside the shell:

- The companion page requests a single-use, 60-second **Ed25519 handoff ticket** bound to a browser pre-session cookie and 22-character nonce (`POST /api/v1/companions/{id}/ticket`).
- The ticket is signed by the answering node's per-node Ed25519 key (sealed in the node's secret store, rotated automatically every 90 days or on demand via **Rotate signing key**).
- Tickets carry only the configured identity claims (`name`, optional `email`, optional `address`), the user's WrenDNS role (`viewer`, `operator`, or `admin`), session ID (`sid`), `auth_time`, `session_exp`, and—when the cluster is linked to WrenDNS Cloud—the cloud `tenant` ID.
- The companion verifies tickets offline against `GET /api/v1/companions/self/keys` (JWKS) and polls `GET /api/v1/companions/self/ended-sessions` so signing out, changing a password, changing a role, or disabling a user on WrenDNS ends the user's companion session promptly.
- For destructive actions inside a companion, the companion can request **step-up re-authentication** (`purpose: "step_up"`): WrenDNS renders its own confirmation dialog outside the frame and mints a fresh action-bound step-up ticket.
- For automation and scripts calling a companion directly, admins can create single-scope API tokens (`companion:<id>:<max_role>`) in **Settings → API tokens**. Those tokens are refused (`403`) on all WrenDNS node routes and can only be verified by the target companion via `POST /api/v1/companions/self/introspect`.

### Which addresses a companion calls a node at

The pairing bundle and `GET /api/v1/companions/self/keys` list up to four `https` origins for each member (`members[].api`), a node's own names first and shared names last. A companion tries them in that order and remembers the one that worked, for as long as it stays in the list (a companion calls only listed origins and forgets one that is removed). The list is built like this:

1. `[api] companion_origins`, the node's own list, in file order (or **Settings, System, Web UI and API, Companion API origins**).
2. Names the node works out: a certificate with a one-label wildcard name such as `*.home.example` gives `https://<node name>.home.example` (the `[node] name`, or the host name when that is empty; not the cluster's node ID, and nothing when the name is not one valid DNS label), then `<node name>.<device_domain>` with that same name.
3. The other names in the certificate, then the node's addresses, then `<member>.local`, where `<member>` is the member's ID in the bundle (the cluster node ID in a cluster, which may not resolve).
4. `[api] public_url`, when it is `https`. The nodes of a cluster usually share it. A node that is not in a cluster with others lists it second.

An origin that more than one node lists goes to the end of each list: a call to it can reach any of these nodes. An entry of `companion_origins` counts as shared only when every node has it there. With more than four, `.local` is left out first, then the last names and addresses that the node worked out. The `public_url` always keeps the last place, unless you set four `companion_origins`.

The names in step 2 are guesses from the certificate and the settings. If such a name leads to another machine, for example to a proxy with the same wildcard certificate, put the node's right address in `companion_origins`: the companion calls it first.

Set `companion_origins` when the companion cannot resolve those names: it runs in a container, on another network, or with a resolver that is not WrenDNS. An IP address is allowed (`https://192.0.2.11`): the companion accepts it because the node's certificate key is pinned (`tls_pins`), not because the certificate names the address. They are used for API calls only. They never become web UI origins, `frame-ancestors` entries or part of the link that confirms a change. The name still has to resolve from the companion: WrenDNS does not add a record for it.

The companion's own `wdt_` token is restricted strictly to `/api/v1/companions/self*` routes and the scopes explicitly granted in its registration (`403 companion_token_refused` everywhere else). Removing a cluster member automatically rotates companion tokens and sends an empty revocation hint to `/.well-known/wrendns-companion/v1/revoke`.

---

## 5. Same-site controls and the one-time sign-out

Framing same-site companions requires strict cookie and request isolation on the WrenDNS node:

- **Host-only HTTPS session cookie (`__Host-wrendns_session`):** On HTTPS, WrenDNS issues `__Host-wrendns_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`) and refuses legacy unprefixed session cookies. Upgrading to this release over HTTPS signs browser sessions out once so every browser moves to the host-only cookie.
- **Duplicate-cookie defence:** If a browser sends more than one session cookie (for example, a cookie planted on a parent domain), WrenDNS refuses the request and clears matching names across parent domain/path scopes.
- **Fetch Metadata and `Origin` gate:** Same-site and cross-site browser `fetch` requests carrying session cookies to `/api/v1` or `/mcp` are refused, and non-GET requests must carry a matching `Origin`. Non-browser API/agent clients without Fetch Metadata headers are unaffected.
- **Document isolation headers:** UI documents send `Cross-Origin-Opener-Policy: same-origin` and dynamic `Content-Security-Policy` (`frame-src` and `form-action` include only enabled HTTPS companion origins; with no enabled companions the CSP is unchanged). API answers send `Cross-Origin-Resource-Policy: same-origin`.
- **Cookie-flood recovery (`431`):** Oversized cookie headers return a recovery page explaining how to clear site cookies.

---

## 6. New-tab fallback and away-from-home use

- **Same-site HTTPS (`open: "frame"`):** Renders inside the WrenDNS shell pane (`#/c/<id>/...`) with deep-link mirroring, live theme token sync, and an uncoverable top bar showing the companion's host, health state, **Reload**, and **Open in new tab**.
- **Cross-site HTTPS (`open: "tab_signin"`):** When WrenDNS is opened on an IP address, `.local` name, or another domain, clicking the companion shows a notice naming your node's home domain and opens the companion in a new tab using a form `POST` handoff (`#/c-launch/<id>`, stripping the one-time nonce from the URL immediately and never placing tickets in any URL).
- **Plain HTTP (`open: "tab"`):** Opens the companion's own URL in a new tab with no handoff ticket; sign in directly on the companion.
- **Relayed shell away from home (`open: "home_only"` or `"pass"`):** By default (`allow_relay = false`), companions accessed through a WrenDNS Cloud relayed shell display **Available at home** with your home domain. When an administrator enables **`allow_relay = true`** in the guarded registration (a weakening change), relayed shells open the companion through the node's **Stage 2 sealed pass-through** (`/c/<id>/p/<pass>/`):
  - **Pass-through isolation:** `/c/` is intercepted before the API router and sealed on every response (`sandbox`, `frame-ancestors <exact origin>`, `object-src 'none'`, `nosniff`, `no-referrer`, `Set-Cookie` and disallowed headers stripped, off-companion `Location` refused with `502 redirect_off_companion`).
  - **Short-lived bound passes:** Passes are bound to the browser's session, companion, node, cloud tenant, relay state, and session client addresses (up to 4 addresses over the last hour, IPv6 `/64`), expire after 15 minutes idle or 1 hour rolling (extended in place up to 8 hours), and end immediately if opened at top level (`303` to `#/c/<id>/...`).
  - **Signed per-request assertions:** Every forwarded request carries a fresh Ed25519 `WrenDNS-Assertion` (`typ: "wrendns-companion-assertion+jwt"`, `exp - iat <= 30`, exact `htm`/`htu`, `via: "relay" | "lan"`, and optional `cip`).
  - **API-client path (`/c/<id>/a/<path>`):** Automation clients holding a node token scoped to `companion:<id>:<max_role>` can reach the companion through the node without ever exposing the node token to the companion (`Authorization` is stripped and `role` is capped to the lower of the owner's role and the scope cap).
  - **Browser floor:** Pass-through requires **Chromium 83+**, **Firefox 90+**, or **Safari 16.4+** (COOP and Fetch Metadata support).
  - **Multi-node proxies:** Because passes are per-node, any reverse proxy or Kubernetes Service fronting multiple WrenDNS nodes must keep each browser on one node (`sessionAffinity: ClientIP` or sticky upstreams); otherwise the pane detects `pass_other_node` and stops reloading.

---

## 6A. An app that is only a link

An app of your home that is no companion, or one that you want to keep its own sign-in, can have a menu entry too. In **Settings → Companions → Add companion**, tick **Only a link, which opens in a new tab**. Choose the menu section and the icon (`film` suits a media server). **Discover** offers this itself when the app has no companion manifest, when it lacks the pages for the sign-in through WrenDNS, or when its manifest asks for it.

In a configuration file:

```toml
[[companion]]
id = "films"
label = "Films"
icon = "film"
section = "Companions"
upstream = "https://films.home.example.net"
address = ["192.0.2.50"]
link = true
```

- **What it gets:** nothing but the link. It has no token, pairing bundle, scopes, claims, sign-in ticket, frame or pass-through. WrenDNS refuses the entry if one of these is set (also `pages`, `product`, `allow_relay`, `blocked_paths`, `request_headers` and `header_timeout_s`).
- **What stays the same:** adding it is a guarded change, the rules for its address and TLS pin apply, the managed DNS record works, and `min_role` decides who sees it.
- **Its state:** every 30 seconds each node sends `HEAD /` to the app's address, without any sign-in. The app counts as available when it answers with any status below 500, or 501: a sign-in page, a redirect and "not found" all come from a running app. WrenDNS doesn't follow a redirect. "Available" means only that something answers at the address. It doesn't say that it is your app, or that the app works. Another 5xx status shows `http_error`, no answer shows `unreachable` or `timeout`, and a certificate that doesn't match the pin shows `tls_error`.
- **Away from home:** over WrenDNS Cloud the entry says **Available at home**.
- **From a full companion to a link:** its pairing ends at once. The token stops working on every node (`401 companion_removed`), and its DNS block entries are removed.
- **From a link to a full companion:** it starts without a pairing. Make a pairing bundle and import it in the companion. A bundle from before stays refused.
- **In the configuration files** the same happens when the files are read: the token ends, and the block entries go. If you only take an entry out of the files, its token is refused (`401 companion_disabled`) and stays stored. It works again if an entry with the same ID comes back in the files, so the app with that token then has the rights of the entry. If the new entry is for another app, make a new pairing bundle for it: that ends the old token. An entry that you add in the web UI always starts without a pairing, also when an earlier entry had the same ID.
- **A link in the primary's files takes the place of a companion with the same ID** that was added in the web UI, and ends its pairing and its block entries.
- **After restoring a backup** from before the change you have the full companion again, with its token and its block entries. Make it a link again.
- **During an upgrade:** the first link waits until every node runs a version that knows links. An older node refuses the entry; it never takes it for a full companion.

---

## 7. Free vs. licensed companions (WrenHub and commercial add-ons)

- **Free companions** (no `product` field in their manifest, such as the CMDB companion) work on any cluster—linked to WrenDNS Cloud or completely offline/unlinked.
- **Licensed companions** (manifest declares a `product` identifier, such as WrenHub) require the cluster to be linked to **WrenDNS Cloud** and verified by a cloud-signed entitlement (`ADR-1121` point 17, `T36.18`).
  - WrenDNS never sends companion data to the cloud; it only checks tenant entitlements at registration, daily, and on demand.
  - Once verified, companions keep operating through internet outages under the node's bounded billing (7 days) and offline (30 days) grace periods.
  - The Companions card shows a **licence line** under each licensed companion: the cluster's state for its product (for example `licensed (12 d left)`), or that the cluster must be linked, or that it holds no entitlement for the product. Its **?** opens the `companion-licences` help topic.
  - `GET /api/v1/companions/self/entitlement` answers `200` with the signed entitlement and the cluster's cloud ID (`cluster`) whenever the node holds a statement for the companion's product, also one that gives no licence (status `other_clusters` or `ended_…`; no tickets are given then). It answers `403 companion_needs_cloud_link` or `403 companion_not_licensed` when there is no statement, and `404 not_in_version_1` for a companion with no product. An unlinked cluster cannot enable a licensed companion.
- **The CMDB preset.** Settings → Companions → **Add companion** → **Use the CMDB preset** fills the registry entry `cmdb` (section Devices, icon `cmdb`) with its four CMDB scopes (observe, write-back, export, alerts). The node refuses those scopes on any other ID. Its pairing bundle is issued from the same card (**Pairing bundle** on its row).

---

## 7A. The CMDB companion owns the CMDB

The CMDB companion is the registry entry `cmdb` (section `Devices`, icon `cmdb`; the CMDB preset on the Companions card fills it in). While it is registered and enabled, it owns the CMDB, whatever its health:

- **The menu.** Devices, CMDB opens the companion at `#/c/cmdb`, and a device's CI opens at `#/c/cmdb/ci/<uid>`. The built-in CMDB entry leaves the menu and the companion's entry takes its place.
- **Old addresses.** `#/cmdb` and `#/cmdb?ci=<id>` forward to the companion's root and to `#/c/cmdb/ci/<id>`. The node keeps each CI's uid, so an old link names the same CI.
- **The node refuses changes.** Linking, unlinking, merging and splitting a record, dry runs included, answer 409 `companion_owns_cmdb` on the node while the companion is registered and enabled. Its settings and the observation feed are unchanged.
- **A companion that is down.** It keeps the CMDB, so the node does not take it back. Its notice opens the built-in CMDB read-only (`#/cmdb?readonly=1`): the records can be read, and no link, unlink, move, merge, split or proposal merge is offered.

With no CMDB companion registered, the built-in CMDB works as before. Its address and its changes are the node's own.

## 7B. Blocks from a companion (`block:write`)

Any companion may be granted the opt-in **`block:write`** scope (never granted by default) through the guarded registration or Edit form on **Settings → Companions**. The guarded preview warns explicitly that the companion can add and remove DNS block rules taking effect immediately.

- **API endpoints:** Companions call `GET /api/v1/companions/self/blocks`, `PUT /api/v1/companions/self/blocks/{entry}`, and `DELETE /api/v1/companions/self/blocks/{entry}` using their `wdt_` token (limited to 60 writes/min per token on each receiving node). On replicas, writes forward to the primary over the cluster link and replicate as ordinary quick rules.
- **Storage & isolation:** Entries are stored as quick rules (`action = "block"`, `match = "subdomains"`, `created_by = "companion:<id>"`, ID `c-<id>-<entry>`, reason in `note`). Ownership is matched strictly on `created_by`, so hyphenated companion IDs (such as `xdr` and `xdr-lab`) cannot touch each other's entries. Non-admin callers cannot modify or remove `c-*` rules through `/api/v1/rules/{id}`.
- **Limits & refused names:** Block-only (never allow); at most **500** active entries per companion (counting toward the 1,000 quick-rule cap); reason **1–200** characters (no control, bidi, or format characters); expiry **1 minute to 30 days** (default **24 hours**, optional `expires` RFC 3339 or `forMinutes`). Requests targeting the root, single-label TLDs, reverse lookup names (under `in-addr.arpa` or `ip6.arpa`), two-label `.arpa` names such as `home.arpa`, multi-label/shared-hosting public suffixes, `localhost`/`*.localhost`, `wrendns.internal`/`*.wrendns.internal`, `device_domain`, node names, `public_url`, `companion_origins`, cluster member hostnames, the cluster's WrenDNS Cloud names, the API certificate's non-wildcard names, or any ancestor of those names are refused. One entry takes at most **32** `devices` and `groups` together. A companion cannot write blocks while the cluster is pinned, while its configuration comes from Git, or while the primary has no lease.
- **Visibility & safety:** Expired entries stop blocking immediately at lookup time and are removed by the expiry sweeper (`companion.block.expire`). **Explain** names the companion, reason, targets, and RFC 3339 expiry. Every add, removal, and expiry is recorded in the audit log (`companion.block.add`, `companion.block.remove`, `companion.block.expire`).
- **Administrator controls:** While a companion has active block entries, its row in **Settings → Companions** displays a warning banner with **View blocks** and **Remove all** (`GET` / `DELETE /api/v1/companions/{id}/blocks` and `DELETE /api/v1/companions/{id}/blocks/{entry}`). Removing a companion removes all block entries it owns in the same transaction (`companion.block.remove` with `"via": "companion.removed"`).

## What a companion can read of a node

A companion that watches the network, such as WrenXDR, sees a WrenDNS node ask public resolvers and name servers. It can't know that this is the node's normal work. A companion with the right can read this from each node:

- the node's name, its own addresses, and on which addresses and ports it answers DNS;
- the shared address, when the node knows it, and whether this node holds it now;
- each upstream: its name, protocol, host, port and the addresses in use, and whether the node resolves from the root servers itself;
- the other DNS traffic that is configured: lookups of the servers that the node calls, checks and updates at a DNS provider, checks of the network's DNS servers, extra listener probes and the copy of the root zone;
- the WrenDNS Cloud tunnel's host and port, when the cluster is linked;
- an update rollout or a certificate renewal that runs or has a set time.

A node tells only about itself. It gives no path, query or user part of a DoH address. Some services put your account ID into the host name; the node then gives only the registrable domain (`nextdns.io` for `abc123.dns.nextdns.io`) and the addresses. It tells nothing of filter lists, clients, tokens or other companions. An upstream's **name** is given as you wrote it, so do not put an account ID into it.

**Who has the right.** On the companion's entry in **Settings → Companions**, the line **Can read what this node is and which DNS servers it asks** shows the state and has the switch.

| State | Meaning |
|---|---|
| On (automatic) | The default for the companion with the id `xdr`. You do nothing for it. |
| Off (automatic) | The default for every other companion. |
| On | You turned it on. This is a guarded change, like a new scope. |
| Off | You turned `xdr` off. This is saved at once. |

**What it sees** on the same line shows the real answer of the node whose web UI you use. A link has no such line. The audit log records each change (`companion.node_facts`).

In a configuration file the setting is `node_facts = "on"` or `"off"` on a `[[companion]]` entry. Leave it out for the default. A member of an older version does not know the key. So a value other than the default waits until every node is upgraded. An older node has no such call and answers `404`; the companion then goes on without the facts.

**While the cluster has mixed versions**, the default gives nothing: a node answers `403` to `xdr` until it knows that every member is upgraded, so there is nothing to turn off in that time. The default starts when the upgrade is complete. A member that is off the whole time counts as not upgraded; remove it if it is gone for good. The default also waits on a member that has no connection to every other member (for example a replica in a cluster of three or more with manual failover). Such a replica is connected to the primary only, so the default stays off on it. A change that must first be sure of every member, such as turning the switch off there, is refused. The reason says that the node has no connection to a member: make the change on the primary, or on a node that sees all members. To give the right on every node, set it to **on**: use the switch in the web UI of that replica, or `node_facts = "on"` in the configuration file.

If a node starts while a member does not know the setting, a stored value stays as it was. You cannot change it until every member is upgraded. A reviewed change of the companion list is also refused (`409 upgrade_required`) when its value for an entry is not the stored one. In such a change, no `node_facts` for an entry means the default. So send the stored value.

The answer is the node's statement, not a proof. See [Section 18 of the contract](companions/contract-v1.md#18-node-facts-optional) for how a companion uses it.

### Which ports the gateway opens to the internet

A companion with this right reads the **port forwards** of your UniFi gateway: name, on or off, protocol, outside ports, the inside address and ports, whether they are limited to some sources, and the interface. Nothing else of the gateway goes with it: no credential and no settings backup.

On the companion's entry the line is **Can read which ports the gateway opens to the internet**. It is **on by default for the security companion** (ID `xdr`) and off for every other one. Turning it on is a reviewed change; turning it off is immediate. **What it sees** shows the answer. The same list, read only, is on the router's own page with the time of the read. The audit log records each change (`companion.edge_facts`).

In a configuration file the setting is `edge_facts = "on"` or `"off"` on a `[[companion]]` entry. While the cluster has mixed versions, the default gives nothing, and a value that is set waits until every member is upgraded.

The node reads the list only while a companion has the right or an administrator looks at it. Only UniFi is supported: OPNsense and Home Assistant show "not supported".

**This is what the gateway's settings say. It does not prove that a port can be reached.** UPnP, IPv6 and other firewall rules are not in it. See [Section 20 of the contract](companions/contract-v1.md#20-edge-facts-optional).

## 7C. A companion that sets its own DNS names

An app with an address of its own, such as a container on a macvlan network, can set its own DNS names and set them again when its address changes. You approve it once with a short code. You make no API token, type no address, and nothing waits for the router.

**What it may do.** It sets `<name>.<your domain>` and its own two service names (`_<id>._tcp` and `_<id>._udp`), and only with the address that it calls from, or with one that you confirm beside it (below). It changes nothing else, and it reads only what you allow (below). The names go directly into the domain for the home's devices (`[local] device_domain`), so that has to be set.

**Approving it.** An administrator does this at home, in **Settings → Companions**, on any node:

1. Click **Approve a companion**. For 10 minutes WrenDNS takes requests; at any other time it takes none. **Only from this device** takes them from one address, for example when the page says **Full**.
2. The companion shows a code such as `K7QD-9MXA`, with its address and MAC. **Read the code in the companion's own log** (`docker logs <name>`). Its web page is often plain HTTP, and somebody on your network could change what it shows.
3. Type the code. Small letters and spaces are fine, and the hyphen can be left out. WrenDNS shows the companion's name, address, MAC and the exact DNS names. Compare the address and the MAC with the ones beside the code: WrenDNS cannot check who the companion is. "Stated by the companion" means that your router doesn't confirm the MAC.
4. Change the name if you like, and look at the boxes: what the companion may read, whether it [can be found on the network](#7e-how-a-companion-finds-wrendns), and whether it also gets an entry in the menu. That entry is a change of its own, which you review and confirm afterwards.
5. Click **Approve**. The companion sets its names within seconds. Then click **Close**, or wait until the time is over.

On a node that isn't the primary WrenDNS asks for your password. It asks once and keeps it only while the page is open.

**What it may read.** A companion can ask for two things, and you see a box for each, ticked at first. You can change both later on the same page; the names go on without them.

- **The devices behind its own clients' addresses.** It sends an address and gets that device's name, MAC and CMDB ID. It never gets a list, and it can ask about at most 64 different addresses an hour. WrenDNS doesn't say whether it doesn't know an address or may not tell. At [privacy level](running.md) 1 the names are hashed, and at 2 and above it gets nothing.
- **Where your Home Assistant is.** Its name and address, and nothing of its password or of your other integrations.

With these a companion needs no API token any more. Revoke the old one in **Settings → API tokens**.

**What it can't take.** A name of WrenDNS or a node, of another companion, a record, a zone, a published name or a device; a name with a meaning, such as `wpad`, `mail` or `gateway`; a service name that is registered with IANA; the address of a node, the router or another device. From the approval on the names are the companion's: no device gets them, and a local record with one of them is refused (`managed_by_companion`). A record that you made before is taken over when it has just the same content.

**When something changes.**

- **A new address** is answered on every connected node within seconds. When the MAC is new too, or when only the MAC is new, WrenDNS tells you: a container that was made again looks like this, and so does a copied key. Give the container a fixed MAC (`mac_address` in Docker Compose) to avoid it. With **Ask me first** a new address waits until you accept it.
- **Silence.** After an hour an alert rule with `when = "companion_names"` says so. After 7 days the names are no longer answered, and at once when the router gives the address to another device. The next call brings them back; when the companion states no MAC and another device has the address by then, you decide. After 90 days the names are free again.
- **A new key** is told to every alert destination, without a rule (`companion_key_changed`). You can ask for one with **New key**. If nobody asked for it, remove the companion.
- **Two copies** with the same data volume: the first keeps the names, and WrenDNS shows both addresses.
- **After a restore** every companion of the backup waits for your confirmation. Its records are answered meanwhile, and it can't change them.
- **Removing it** works on any node and counts at once. The companion asks the other nodes too before it believes that it was removed, so it can go on asking for some minutes.
- **"Can't be read"** beside a companion: its stored entry is damaged. The last names are still answered. Remove it and approve it again.

**Reached at another address than it calls from.** A container behind Docker's bridge, or an app behind NAT, calls from one address (its host's main one) and can be reached at another (the one that its ports are published on). Set the address where people reach it in the companion, leave the MAC out, and turn on the companion's setting for a separate address. The approval then shows both, such as "It calls from `192.0.2.10` (Office PC) and asks to be reached at `192.0.2.41`", with a box that isn't ticked: **Yes, this app is reached at another address.** Without it nothing is approved.

- The address beside the code is the one where it is reached. **The address that it calls from isn't part of the code**, so compare it on the page.
- A copied approval key works for everything whose calls come from the first address: every program on that computer, or, when that address is a router's or a virtual machine host's (NAT), every device behind it. A call from another address waits for you, and the key can't move the name.
- No call comes from the address where it is reached. When the router or the DHCP server gives that address to another device, the names stop at once, also while the companion is heard.
- A new key by companion token is bound to the same two addresses.
- If a node of an older build becomes the primary and writes the approval again, the two addresses are lost: the companion can't change its names, and you are told to approve it again.
- The two addresses are fixed. When either changes, the new pair waits for you, also without **Ask me first**, and the old records stay.
- The second address has to pass the same checks as any other, and can't be one that another companion has.
- It works once every node of the cluster knows it.

**Good to know.**

- A container behind Docker's bridge calls with the address of its host: see above when it is reached at another one.
- A Docker host can't reach its own macvlan containers. When a WrenDNS node runs on that host, the companion has to call another node.
- Without a primary the last names stay as they are, and nothing changes until it is back.
- A paired companion doesn't need a code: give its entry the scope `names:own`.

## 7D. A certificate for a companion

A companion with names of its own can have a certificate that browsers and TV apps trust, from Let's Encrypt, for `<name>.<your domain>`. WrenDNS orders and renews it. The private key stays on the companion.

**What you need first:**

1. **A domain that you own** as the home's domain. With `lan`, `home.arpa` and the like there are no certificates.
2. A **DNS provider** in WrenDNS that may write TXT records for the name. The recommended way is a public zone of its own for the home's domain, so that the credential can't touch your mail and web: see [running, Certificates for companions](running.md#certificates-for-companions), which also has the other ways, CAA and what an outage does.
3. A companion that can use a certificate.

**Giving it.** The approval shows the box **Give it a certificate that browsers trust**, ticked: the name will be public for ever, in the certificate logs. The first time, choose the DNS provider and agree to Let's Encrypt's terms there. A companion that you approved before this needs no new code: once it asks, tick the box on its page. From then on it runs by itself.

- **Open the companion by its name.** The certificate isn't valid for its IP address.
- **Its menu entry** is then checked by name. For an entry that exists, **Check it by its name** adds that beside the old pin, so nothing breaks before the certificate is there.
- **A companion that has its own certificate** keeps it unless you choose WrenDNS in the companion's settings.
- **Ending it.** Unticking the box and confirming with **Take it away** stops the renewal; the certificate stays valid until its end unless you revoke it. **Revoke** revokes every certificate of the name.

## 7E. How a companion finds WrenDNS

A new companion can find WrenDNS with nothing typed. When the home's domain is set (`[local] device_domain`) and the node has HTTPS of its own (`[api] tls`), WrenDNS answers with its own address:

- `companion.<your domain>`, for example `companion.home.example.net`;
- the service record `_wrendns._tcp.<your domain>`, with the name and the port;
- `https://companion.<your domain>/.well-known/wrendns`, which also lists the companions that can be found.

It works through a router that forwards your domain to WrenDNS, and out of a container behind Docker's bridge. You make no record. **Settings → Companions → How companions find WrenDNS** shows the state, where companions are sent, and what is in the list.

**The shared name.** When your nodes share an address (keepalived, a load balancer), type the name of that address, such as `dns.home.example.net`, or set it in the file:

```toml
[local]
device_domain = "home.example.net"
shared_name = "dns.home.example.net"   # needs a record of its own
companion_discovery = true             # false: nothing of this is answered
```

Companions are then sent to that name. Without one they are told of each node that this node knows and that is up, and `companion.<your domain>` has all their addresses. The domain itself can answer the same addresses, and does so by default unless your upstream servers give it another address: see [the domain itself](running.md#the-domain-itself).

**Your own record wins.** A local record, a hosts-file line or a zone's record with one of these names is answered instead, and the page says so. A name that you publish with one of these names wins too. A wildcard record such as `*.home.example.net` doesn't: devices at home get WrenDNS's answer, and everybody else, or everybody while WrenDNS has none, still gets the wildcard's. The page says so. A wildcard in a zone of WrenDNS wins. No device and no companion gets the name `companion`: a device that was called so before the update is no longer answered by that name.

**Can be found on the network.** This box, ticked in the approval, puts a companion's service into the lists: its name, host and port. Untick it, or change it later under **What it may do**, and the companion keeps its DNS names but isn't listed. A companion that was approved before this existed isn't listed until you tick it, and one that came back with a backup not until you confirm it.

**Who gets an answer.** Only devices in your home's networks: private addresses, and the home's own IPv6. That includes a guest network or a children's network when its devices use WrenDNS, so they see the list too. The node itself (`127.0.0.1`) isn't let in, because a forwarder on it would hide who asks. Nobody gets one from outside, over the remote connection or through a proxy, and nothing is published in a public zone. WrenDNS goes by the address that a call comes from: if you forward a port from the internet to a node and the forwarder hides that address, callers from outside look like devices at home. Don't forward the web UI's port.

**It is a hint, not a proof.** Anybody in your network could answer such a question. The code of the approval covers the key of the node's certificate, so a false WrenDNS leads to a code that doesn't match.

**The certificate.** A wildcard certificate for your domain covers `companion.<your domain>`. For another one, **Locations → Certificates** offers to add the name. Without it a companion follows the service record to the shared name.


## 8. Disabling, removing, and troubleshooting
- **When the list has changed.** A change is made from the list that you see. If a companion was added, changed or removed in the meantime (another tab, another node or the API), WrenDNS refuses the change, reads the list again and says what differs. What you typed stays. In an open edit form, each field that you did not change takes the new value, so the next save does not set it back. WrenDNS names the fields that you and the other change both changed; there your value stays. So an old tab does not bring back a companion that you removed. Through the API, send the `version` of `GET /api/v1/companions` as `listVersion` (`PATCH`, `DELETE`) or `options.listVersion` (guarded preview and apply); the answer is `409 companion_list_changed`. Without it, a change is refused only if it registers a removed companion again and also changes something else.
- **A companion that you register again needs a new pairing.** Its old token stays refused.

- **Disable / Enable:** Toggling a companion off via **Settings → Companions** is a non-weakening change (no fresh sign-in required). It removes the companion from the sidebar and dynamic CSP immediately, refuses companion token calls with `401 companion_disabled`, and keeps its configuration, pairing token, and managed DNS record so re-enabling restores access without re-pairing.
- **Remove:** Permanently removes the companion from the cluster registry, revokes its companion token (`401 companion_removed`), removes every block entry it owns, clears any pending sessions, and removes its managed DNS record unless you choose to keep the record.
- **Companion shows "did not answer":** Confirm the companion's HTTPS certificate is trusted by your browser, that its `Content-Security-Policy: frame-ancestors` includes your node's origin from `/api/v1/companions/self`, and that it loads `wrendns-companion.js` (or posts `hello` within 10 seconds).
- **Rotate signing keys / re-pair:** Use **Rotate signing key** on Settings → Companions for immediate Ed25519 key rotation, or **Issue pairing bundle** on a companion row to rotate its `wdt_` token and generate a fresh bundle.
