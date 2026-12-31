# The device link: what the Wren desktop app reads from and reports to a WrenDNS node — design

Status: **built** (M42, tasks T42.1 to T42.9 in `spec/10`), except the device report passed to the CMDB companion, which waits for the companion's feed (T31.9). ADR-1123, accepted 2026-12-26. Requirements API-907, API-908, API-909, CLU-901 and DSC-922. This page is the contract with the client. What the text leaves open is decided in ADR-1220 to ADR-1226, and `docs/device-link.md` is the page for administrators. Where this page says "new", the node had no such thing when the page was written. This page is Part P1 of the contract between the node and the Wren desktop app: section 0 (the rules common to every contract) and contracts 1 to 3. Its text was agreed with the client's maintainers on 2026-11-29. Later parts (an allow request, a timed pause, device enrolment) will be added to this page when they are agreed; they only add to the objects defined here, and a Part P1 client ignores every addition under the add-only rule of section 0.

**What the desktop app is.** Wren is an open-source desktop app for Windows, macOS and Linux, built in its own repository, that runs unelevated in each signed-in OS profile (owner decision, 2026-11-29; GitHub issue 164). For WrenDNS it shows the person at the computer the names the node blocked recently for that computer, with their category, and tells the node what the computer's network side looks like; it talks to the node only through the node's HTTPS API, after an administrator links that OS profile to a device on the node.

**Sources in this repository.** `spec/01` (DSC-015 device-supplied strings, CLU-010 N and N-1), `spec/03` (client identification order; DoT server-name client IDs; `block_ttl`), `spec/06` (privacy levels), `spec/07` §1 (API conventions), `spec/08` §6 (users, tokens, roles), `spec/12` §4 (GitOps operational actions), §4.1 (staged rollout bake, pins, the 500 ms publisher and the configuration-write lock it queues for), §5 (orphaned changes, the emergency primary under a GitOps authority) and §6 (forwarded writes, replicated identities), ADR-045, ADR-048, ADR-054, ADR-056, ADR-067, ADR-140, ADR-1050 point 5 and ADR-1090, ADR-1118 point 2, T36.8, `docs/config-schema.json`, `docs/api/openapi.json`, and the built `crates/wrendns-api/src/problem.rs`, `crates/wrendns-api/src/lib.rs` (the `/api/*` fallback), `crates/wrendns-api/src/auth/mod.rs` and `auth/crypto.rs` (token form), `crates/wrendns/src/forward.rs` and `crates/wrendns-cluster/src/net.rs` (heartbeat 5 s, reconnect backoff at most 30 s). Statements about today's code were checked on `main` at `0c0c0e7f`.

---

## 0. Rules common to every contract

**Transport.** The node API only (`/api/v1`), HTTPS only. The client is an HTTPS client. It runs no listener and uses no loopback port.
- An API address is `https://host[:port]` with an empty path or `/`, and no userinfo, query or fragment. The client refuses a link string that holds any other form of address. It ignores such an entry in `apiAddresses`. It never sends a link token over plain HTTP.
- The client follows no HTTP redirect on any node call. A 3xx answer, or any 5xx answer, is a failure of that address, and the client tries the next one. The node answers these operations with no 3xx. Plain HTTP gets 403 `insecure_transport`, not a redirect.
- The client sends a link token only to an address in its stored list (from the link string, or from a trusted `GET /api/v1/self`). It connects directly. It uses no system proxy, no PAC file and no proxy found on the network for node calls.
- On the node this is a new use of an existing check. Today `insecure_transport` (an existing code) is checked only on some operations (backup, secrets). Every operation of these contracts gets the check. A node behind a trusted proxy that ends TLS and sends `X-Forwarded-Proto: https` counts as HTTPS, under the node's current trusted-proxy rules. The check's loopback exemption and the `[api] allow_secrets_over_http` escape do not apply.
- A link token that arrives over plain HTTP has crossed the LAN in clear. The node refuses the call, revokes that token, raises a device-page finding and audits `device.link.revoke` with reason `exposed`. On a managed link the finding reads "possible deliberate unlink from this profile". It is never treated as a removal that an administrator confirmed (`removing`, contract 3, is the only such removal). A one-time code that arrives over plain HTTP is marked used.

**Style.**
- JSON, camelCase. Times are RFC 3339 in UTC. Durations carry their unit in the field name (`expiresInMinutes`). Lists answer `items`, `nextCursor` and `missingNodes`, with `cursor` and `limit` parameters. `cursor` and `nextCursor` are opaque strings of at most 256 characters.
- A "character" in every limit of these contracts, in requests and answers, is a Unicode scalar value, counted after NFC normalisation. Fields in ASCII form (names, addresses) are counted in octets, which is the same count.
- Errors are RFC 9457 `application/problem+json` (the `Problem` schema: `type`, `title`, `status`, `code`, `detail`, `hint`). A Problem may carry two extra members (new in the schema): `reason`, a value from the fixed list of the operation's contract, and, for 400 `invalid_parameter`, `field`, the name of the parameter or JSON member (at most 128 characters). `reason` values are add-only, as `code` values are. `title` is at most 128 characters, and `detail` and `hint` at most 512.
- Node text (`title`, `detail`, `hint`, `category.title`, `group`) is not translated. The client shows its own sentences keyed by `code`, `reason` and `category.id`. For an unknown `code`, `reason` or `blockedBy` it shows a fixed fallback sentence, never the node's `title`, `detail` or `hint`. The node's own text is shown only as `category.title` when `category.id` is unknown, and in a support or details view.
- Codes and reasons marked "new" are not in `openapi.json` today.
- **Clock.** Every answer carries the node's time in the HTTP `Date` header. The client works out every age and countdown (`link.lapsesAt`, `link.endsAt`, the time of the last good contact) from the difference between its clock and that header, never from its own clock alone. `Retry-After` is always delta-seconds. Too many requests get 429 `rate_limited` with `Retry-After`.
- **Maxima.** Every string in an answer has a stated maximum, and every array a maximum count (contract tables). The node never sends an answer larger than 64 KiB. It ends a page early, with `nextCursor`, rather than go over. A client may drop an answer above its own cap, which is at least 64 KiB. Every string from the node is untrusted display text.
  - Strings that an administrator sets through these contracts and that reach the client (`link.label`, the group display name) are refused when they are set if they hold control, bidirectional or format characters.
  - `device.name` is the existing `[[client]].name`. Today it has no length bound, and its pattern refuses control characters but allows bidirectional ones. So the node cuts it to 64 characters and strips bidirectional and format characters when it builds an answer (new). The configuration check also gains the refusal of bidirectional characters for new names, with a warning for existing names (new).

**Which operations a node offers.** After linking, the client first calls `GET /api/v1/self`. Its `contracts` object has one key per contract that this node offers. Each value is the list of versions the node serves for that contract, for example `{"link":[1],"blocked":[1],"report":[1]}`. The client uses the highest version it knows. If it knows none of the listed versions, it treats the contract as not offered and shows "update Wren". A missing key means "not offered here": the node is older, or an administrator turned the feature off. The client shows only what is offered, and the node still enforces every rule.
- `GET /api/v1/self` is the discovery and link-state call of the `link` contract. Every node that serves it lists `link`, so a missing `link` key means "older node", never "turned off". It is served on v1 for as long as any v1 contract is listed, and switching `blocked` or `report` off never turns it off. When a contract version later moves to new paths, `/api/v1/self` stays on v1 under N-1. Not knowing a listed `link` version never means the link is lost (When a 401 counts).
- Within one version only additions are made: new fields, new members and new values of an enum. A client ignores fields it does not know.
- A breaking change gets a new version on new paths. The node keeps serving the old paths for as long as it lists the old version, and at least for N-1 (as CLU-010).
- The client sends `User-Agent: Wren/<appVersion>` on every call.
- **Unknown values.** An unknown `link.state` is treated as not active. An unknown `link.managedReason` is shown as managed, with no reason. An unknown `read.names` is treated as `hidden`. An unknown `reason`, on a Problem, in `usage.reason` or in a list's `reason` beside `available: false`, gets the client's fixed fallback sentence ("not available yet"). On a Problem it makes that one answer fail, and the feature is tried again on its normal schedule. A 503 with an unknown `reason` is the one exception: it is handled as Offline.
- **When a feature is off.** A feature is off only when `contracts` lacks its key, or when a list or `usage` says `available: false`. It comes back when a fresh `GET /api/v1/self`, or that answer, says otherwise. No error answer turns a feature off. An unknown `blockedBy` is shown without a kind. An unknown Problem `code` is handled by its HTTP status alone.

**An older node.** An unknown `/api/...` path answers 404 `not_found`. This is the node's current behaviour, so it is true of every released node. In the built router the `/api/*` fallback sits outside the authentication layer, and no released node has a route that matches `/api/v1/self`, `/api/v1/self/*` or `/api/v1/auth/link` (checked on `main` at `0c0c0e7f`: `crates/wrendns-api/src/lib.rs`, the `fallback` of the outer router, and the routes of `auth/routes.rs`). So a released node, a member restored from an older backup included, answers 404 on these paths whatever token is sent, never 401. Before linking the client has no token. Its only test is `POST /api/v1/auth/link`: a 404 there means the node is too old (contract 3). The client then shows "this WrenDNS node is too old for this feature", names the version needed and keeps nothing. After linking, a 404 from an address that served the client before means that the VIP has moved to an older member during an upgrade. The client keeps its last data with its time, tries the next address, and tries again later.

**How the client knows which device it is.** The client does not work it out. The node tells it. An administrator links one OS profile on one computer to one entry of the node's device registry (contract 3). The node then binds every call made with that link token to that device and that profile. No call takes a device ID, name, address or MAC as a parameter, so a client cannot ask about any device but its own.

Until the full registry is built (ADR-1118 point 2, DSC-919), "registry entry" means a configured `[[client]]` that has the new opaque `id` of ADR-1118 point 2. `[[client]]` has no such `id` today, so that one field is built first, as the first step of DSC-919 (T42.1). A link binds to the `id`, not to the name, so it survives a rename. A device that is not a configured `[[client]]` cannot be linked until the registry exists. The administrator sees that in the node UI. The client's set-up text says that the computer must first be a device on the node.

**A per-host match is required.** "This device" is whatever the device's matchers match. A per-host matcher is a client ID, a MAC, or a single-host address (`/32` or `/128`) that the administrator marks as fixed to this computer (for example a DHCP reservation). A broader matcher (`network`, `router_name`, a workload, an address range) or the default group is not per host.
- Two reasons say why the node cannot show a device's own data. `unmatched`: the device has no matcher at all, so no query is attributed to it. `shared_attribution`: the device has matchers, but none of them is per host.
- Contract 1's list is offered only when the device has a per-host matcher. Otherwise it answers `available: false` with one of these two reasons, and the device page says why. Without this rule the read would show the names of every computer behind the same subnet, NAT or router.
- The read shows only rows attributed while the current per-host matcher applied. Rows from before an address changed hands are not shown.
- **Forwarders.** Queries that reach the node through a forwarder (for example a router that forwards to the node) are attributed to the forwarder, not to the computer. The device page says so next to the read: when the computer's DNS goes through a forwarder, the per-device read and `usage.recentQuery` can stay empty while the computer is in use.
- **IPv6.** A MAC matcher covers every address that the node's neighbour table maps to that MAC, IPv4 and IPv6, temporary IPv6 addresses included (the client identification order, `spec/03`; the neighbour table is read on Linux hosts with host networking). A fixed single-host address covers only that address. The device page says when queries from the computer's other addresses are not attributed.
- **When a source attributes.** A call's source is the peer address, or the forwarded address under the node's trusted-proxy rules. The source attributes to the token's device when the node's client identification, applied to that source, gives this device under a per-host matcher. This is the test `attribution.matched` reports (contract 1). It is worked out from the device's matchers and is the same at every privacy level.
  - For a device matched only by a client ID, an API call carries no client ID. Its source attributes when, within the last 15 minutes, the node answered from that exact address a DoH query that carried the client ID in its path, and no other device's per-host matcher covers that address. A client ID seen in a DoT or DoQ server name never counts for this test, because it travels in clear (ADR-1050 point 5, ADR-1090 point 3).
  - These sightings are kept in memory and shared between members over the cluster channel. They do not depend on the query log or its privacy level (new).

**The link token.** The link token authenticates API calls. It is a row in the node's existing token store, stored hashed, with a new pseudo scope `device`, bound to one device and one link.
- Its form is the existing one: `tt_`, a 16-character ID, `_`, and a 43-character secret, all of `A-Z a-z 0-9 - _` (URL-safe base64, 63 characters today). The client treats it as opaque, of at most 128 characters of that set.
- It reuses ADR-140's pseudo-scope pattern, but not ADR-140's use. A display token is exchanged for a wall-only cookie session, and the Bearer path refuses it today (401 "a display token isn't an API token"). A link token *is* used as a Bearer token. So the Bearer path gets a new `device` branch, next to the display branch. That branch allows only the operations of these contracts and nothing else. Without that branch the token would be read as an ordinary agent token. On any other path a link token gets 403 `forbidden`.
- *Owner.* ADR-140 tokens belong to the user who made them, and the node checks that user (`active_user`) before using any token. A link token is not owned by a user. It belongs to the link. Disabling or deleting the administrator who made it does not end it. Revoking the link or deleting the device does. When an administrator is disabled or deleted, the device pages list the links that person made or confirmed, for the remaining administrators to review. They are not revoked.
- It replicates with the other tokens, so every cluster member accepts it. A member that does not know the scope reads it as an agent scope that allows nothing.

**Where the client holds its token.** In P1 the profile's own program (the tray, which runs as the signed-in user, unelevated) holds the link token. This is a stated exception to the Wren client's own design.
- Where and how the client stores it is the client's design.
- On Windows and Linux any program running as that user can read a tray-held token. On macOS any program that the item's access rule allows can read it. The node treats a tray-held token as known to the profile's user and to that user's programs. This is why a tray-held token gets only what Part P1 allows, and on a managed link it gets no self-unlink outside `removing` (contract 3). A tray-held token is never rotated. A profile that suspects a copy has its link replaced (contract 3) and the old one revoked.

**Install identity.** At the exchange the client sends a random `installId` (contract 3). It sends it with every later call, in the header `Wren-Install-Id` (new). The install ID is a claim, not a credential. A link-token call without the `Wren-Install-Id` header, or with a value not of the `installId` form, counts as a call with another install ID.
- Members pass each install ID they see for a link to the primary, which compares them (new). When one token shows two install IDs, the node raises a device-page finding. It then refuses that token's `PUT /api/v1/self/report` with 403 `forbidden` and `reason: "install_conflict"` (new), until an administrator clears the finding. `DELETE /api/v1/self` stays accepted. The client shows "Ask your household's administrator."
- This catches a token used by a second installation that made its own ID. A restored disk image or a copied profile carries the ID with it and is *not* caught. In Part P1, the only other check against such a copy is the source-attribution finding (Audit).
- Anyone who holds a copy of the token can send one call with a made-up install ID and so block the real install's report until an administrator acts. The node accepts that risk, because such a person already holds the token. The device page says so next to the finding.
- The **install fingerprint** is the first 8 characters of the RFC 4648 base32 encoding (upper case, no padding) of the SHA-256 of the `installId`'s ASCII octets, written as two groups of 4 joined by `-` (for example `K7QD-2MXA`). Each base32 character takes the next 5 bits of the digest from its high end, as RFC 4648 says (the first character is the top 5 bits of the first octet). The fingerprint is never shown in lower case. The node shows only the fingerprint, never the full ID. The client works it out the same way and shows it on its "waiting for your administrator" screen.
  - *Test vector.* `installId` `wren-test-install-id-0001` (25 characters). SHA-256 of its ASCII octets, in hex: `75220fe445c159c36f208590f1322991f619bd09695727d5c756b083761226ed`. Base32: `OURA7ZCFYFM4G3ZAQWIPCMRJSH3BTPIJNFLSPVOHK2YIG5QSE3WQ`. Fingerprint: `OURA-7ZCF`. (Computed with SHA-256 and RFC 4648 base32 from a standard library, not by hand.)

**Profiles.** One link per OS profile. A computer with a parent's profile and a child's profile has two links to one registry device. In Part P1 the node sees DNS queries per computer, not per profile (it matches them by MAC or address). So in P1 the read applies to the whole computer.
- When an administrator makes a device's first link, they answer two questions. Both are required and have no default. `sharedUse` asks "Does more than one person use this computer?". `childUse` asks "Does a child use this computer?". The answers are kept with the device's links (runtime state on the primary, like the link rows), not in the configuration, so a node whose configuration is managed in Git or by a file can still link.
- The node sets `sharedUse` to true by itself when a second link appears. An administrator can change either answer on the device page, but `sharedUse: false` is refused (400 `invalid_parameter`, `field: "sharedUse"`) while the device has two or more links. A link counts toward "a second link" from its first exchange (it is then `pending`), and stops counting when it ends; a link whose code was never exchanged does not count. `sharedUse` never returns to false by itself.
- A link is decided as managed when it was made as managed (`own`), when `childUse` is true (`child_uses_computer`), or when another link on the device is managed (`other_link_managed`) (`link.managedReason`, contract 1).
- **Stopping the app on a managed link (add-only, contract 1).** `link.userMayStopDns` is set per link by an administrator on the device page: admin only, audited, off by default. It is the node's answer for this link, whatever made the link managed (`own`, `child_uses_computer`, `other_link_managed`). It is sent only on a managed link; on an unmanaged link it is left out and the client's own rule applies. Absent or false means the user may not stop the DNS part, so a managed link on an older node, which never sends it, has no stop.
  - The client takes the value only from a `GET /api/v1/self` answer received over a trusted connection (the pin or chain check passed). It keeps the last trusted value with the token and the trust entries in the OS credential store, and never in a file a user can edit.
  - A change takes effect at the client's next read. Withdrawing the allowance does not by itself restart a stopped DNS part.
  - In Part P1, "stop" means the tray stops its node calls. It keeps every stored item (token, trust entries, install ID, state). Whether the allowance may also stop a device DNS key held by a client service is a Part P3 question and is not decided here.
  - The node does nothing new when the DNS part is stopped. The silence finding (Operations) stays the only signal, and the device page's words stay "no contact with the token".
  - A `pending` link already carries `managed` and this field. A link the client has lost on a managed profile stays managed for the client's behaviour.
- If `sharedUse` is true, every link's read gives category and count with `name` null (`read.names: "hidden"`). The administrator may switch names on for an unmanaged link (off by default). This stops each profile seeing the other's names, linked or not.
- **A hidden read gives whole hours only.** While `read.names` is `hidden`, the read covers whole hours of the node's clock and ends at the start of the current hour. `from` is rounded down to the start of its hour. `items[].lastAt` is the start of the hour of the last block, and `count` and the order are taken over those whole hours. Cursors page over the same hours. So a hidden read changes at most once an hour and shows no use inside an hour.
  - Rows that share an hour are ordered by `count` descending, then `category.id` (rows with no category last), then a row key that carries no time: a keyed hash of the name, with a new key for each hour that the primary makes and publishes with the link rows, so every member gives the same order and the key does not link one hour's rows to another's. A cursor holds only the hour and that row key. Exact times and the order in which rows were written never change the order or the page boundaries.

**Several nodes behind one address.** A cluster is often reached through a VIP that moves between members, so the client may talk to a different member on each call.
- *How a new token reaches members.* The link token replicates, so every member accepts it. Today users and tokens travel in `identities.json`, named by the signed manifest, and wait for a rollout bake to end (ADR-045, `spec/12` §4.1). So link-token rows travel on a publication path of their own, outside the rollout heads (new). Every primary publishes it, a pinned primary and an emergency primary (GitOps, `spec/12` §5) included. This path is a P1 build item that ships with the exchange: no node lists `link` without it.
- *Current identities* (new). A member is current when, within the last 15 seconds, it heard from a live primary (on the cluster stream, which carries a heartbeat every 5 seconds today) the latest version of the link rows, and it has applied that version. The primary and a single node are always current. A member that is not current answers a token it does not know, on these contracts' paths, with 503 `unavailable` and `reason: "identities_stale"` (new), never 401. Only a current member sends the 401 that counts (below). A member does not ask the primary about a token it does not know.
- *The replication bound.* The primary publishes a new link row within 1 second of the write (its publisher runs every 500 ms today). The link-row path takes no part in the configuration-write lock: today the configuration publisher queues behind an API configuration write in flight and waits up to 30 seconds (`spec/12` §4.1), and link rows never wait for it (new). With the 15-second rule above, a member that has not yet applied the row is no longer current within one heartbeat of the new version. So **a 401 caused by replication alone ends at most 30 seconds after the write that made the token** (the exchange answer). A member's reconnect time does not add to it, because a member that is not connected is not current and answers 503. The node keeps this bound below 60 seconds in every later version, and the bound is a case of the cluster test matrix (`spec/12` §10), with a configuration write in flight as one of its cases (T42.2). Inside the bound the client's schedule (When a 401 counts) already waits: its first retry is after 1 minute. A 401 right after an exchange is the same case as any 401, and the same schedule applies unchanged.
- *The primary down.* With no live primary no member is current, so a token that some member does not know gets 503, never 401, and the lost state cannot be reached. Tokens that a member knows keep working for the first 15 minutes of it (a member cut off from the primary, below). If a new primary is promoted and the write that made a token never reached it, that exchange is an orphaned change (`spec/12` §5, rule 3): every current member then answers 401, and the device page shows the change under Conflicts. Re-applying it restores the same token. The client's 7-day rule keeps the token for that time.
  - A link revoke or a completed removal written on the old primary and not published is also an orphaned change. It appears under Conflicts on the device page, and re-applying it ends the token. Until it is re-applied, the new primary may still accept that token.
- *Live primary.* A primary is live for a member only when its election epoch (ADR-056) is the highest epoch the member has seen. A deposed primary therefore cannot keep a member current.
- *A member cut off from the primary* keeps serving the tokens it knows for at most 15 minutes after it stopped being current. After that it answers every link token, known or not, on these contracts' paths with 503 `unavailable` and `reason: "identities_stale"`, until it is current again. A revoke reaches it when it reconnects. So a revoke ends a token within 30 seconds of the write on every member that can reach the primary (the replication bound), and within 16 minutes on any other member (15 minutes after it stopped being current, which is at most 15 seconds after it last heard the primary). The device page says so.
- Reads are federated over the cluster (`scope=cluster`), and a member that cannot be read is named in `missingNodes`.
- *Writes.* Link writes (making, confirming, removing and revoking a link, the exchange, unlink) and the device report (contract 2) are written on the primary. A replica forwards the changes to users and tokens that a person makes (ADR-045, amended 2026-12-19), but not these. So forwarding these token-store, link and report writes from a member to the primary is new. Today's forwarding (`spec/12` §6, ADR-054) carries a *user's* identity, and the cluster's mTLS channel proves which member sent it (ADR-054 adds no signature). A new forwarded-identity kind, `device:<deviceId>/<linkId>`, is carried in the same way (ADR-1123).
- *Under GitOps.* Today forwarded writes are refused on every node under a GitOps authority (409 `gitops_managed`, ADR-048, as ADR-054 records), except operational actions (`spec/12` §4). Link rows and reports are runtime state, not configuration, so these writes are accepted as operational actions are (new exemption).
- *Writes made with a link token.* In Part P1 these are `PUT /api/v1/self/report` (contract 2) and `DELETE /api/v1/self` (contract 3). For each of them the primary does not rely on the entry member's word. It checks the link token's state again in its own store (exists, not revoked, link state, managed flag, install-ID finding) before it applies the write. So a member that missed a revocation cannot let a revoked link go on writing. The exchange (`POST /api/v1/auth/link`) carries no link token: the primary checks the code itself.
- A one-time link code is marked used on the primary, so it cannot be redeemed twice through two members.
- With no reachable primary a write gets 503 `unavailable` (the code that forwarding sends today) with `reason: "primary_unreachable"` (new reason). The built code `primary_unreachable` is a 409 of the guarded-settings path and is not used here. The client tries the other addresses first, as for any 5xx (Transport), because another member may reach the primary. When none can, it shows "cannot do this now, try again" for an action the person took, and keeps a report as its newest unsent report (contract 2). This answer does not get the Offline sentence.
- The link string and `GET /api/v1/self` give the client a list of API addresses (the cluster's address first, then each member's), which it tries in order. Every `GET /api/v1/self` answer of an `active` link names the member that served it (`node`), for display and support. The short answer of contract 1 leaves `node` out.
- When the link carries pins, the addresses may be literal IP addresses, because a pinned key is checked without a name (TLS trust). Then an attempt from another network sends no household name in a DNS lookup or a TLS server name. With no pins the addresses are names.
- **Address forms.** There are two, and each place in these contracts says which it uses.
  - *API address* (entries of `apiAddresses` and of the link string's `api`): `https://host[:port]`, where the host is a host name in ASCII form, an IPv4 address in dotted form, or an IPv6 address in RFC 5952 form in brackets, with no zone ID. Example: `https://[2001:db8::53]:8443`.
  - *Bare address* (report `adapters[].addresses[].address`, report `resolvers[].address`, and the entries of `resolvers` in `GET /api/v1/self`): an IPv4 address in dotted form, or an IPv6 address in RFC 5952 form with no brackets and no zone ID, at most 45 characters. Example: `2001:db8::53`. The entries of `resolvers` in `GET /api/v1/self` are always literal addresses, never names.
  - On receipt the node also accepts a bare address in one pair of enclosing brackets. It strips them before parsing and stores the bare form. The client sends the bare form.

**TLS trust.**
- If the link string carries pins, the pins win over chain validation. A pin is `sha256/` followed by the standard base64 (with padding, 44 characters) of the SHA-256 of a member's own API certificate key (SPKI). The node always writes this exact form. The client compares the decoded 32 octets. Each member publishes its pin in its member information (a new field). The node keeps that key pair across certificate renewals by default (new). A node whose API certificate is publicly trusted and gets a new key at each renewal sets no pins.
- With pins, any stored pin is good for any stored address. The host name and the validity dates are not checked. The handshake signature is checked.
- If the link string carries no pins, the API certificate must chain to the platform trust store for the address used. In P1 the tray validates against the platform trust store that the signed-in user's programs use.
- There is no trust on first use and no "continue anyway". On a mismatch the client sends nothing on that connection and tries the next address.
- Every `GET /api/v1/self` answer, the short answer of contract 1 included, carries the complete current set, built from the replicated member information. `apiAddresses` holds every member's address. `apiPins` holds every member's current pin and every announced next pin. The short answer's sets are never cut and are the same as an `active` link's.
- A next pin for a key the node makes is announced at least 30 days before the node serves that key. The old key stays in use until then: the node replaces a key it made on a member only after the next pin has been in `GET /api/v1/self` for 30 days. When an administrator installs a certificate with a key that was not announced, the node warns that every pinned link loses its trusted path to that member, and offers to announce the key first.
- A `GET /api/v1/self` answer received over a trusted connection, the short answer included, replaces the stored addresses and pins, with three exceptions. An empty `apiAddresses` or an empty `apiPins` is ignored, so a pinned client never becomes unpinned from an answer, and a list that is empty after non-https entries are dropped counts as empty. A non-https address is dropped (Transport). Every pin removed by a replacement stays accepted for 7 days, counted from when the client applies the answer that removed it. A move from pins to chain validation needs a replacement link.
- A self-signed certificate whose key was replaced while the client was offline leaves no trusted path. The profile's link must then be replaced (contract 3).
- A later version may say how each address is trusted. A version 1 client treats every address the same way.

**Offline.** The client never queues a write for later, except the device report. For every transport, TLS, pin and timeout failure, and for a 503 other than `primary_unreachable` (a 503 with no `reason`, with `identities_stale` or with an unknown reason), it shows one sentence: "Cannot reach your household's WrenDNS from here". It shows the time of the last good contact and a fixed line under it: "This is normal when the computer is away from home." The client never asserts "not at home". It does no home detection and no resolver comparison to tell home from away. It offers a replacement link only after a pin failure has lasted the number of days that the client's design names. On a link with no pins, a certificate chain failure counts as a pin failure for this rule.
- It keeps the last read in memory only, with its time, and shows that time. After a restart with no contact it shows "no data yet". The blocked names in a read are browsing data. They are deleted when the link is lost or removed.
- It keeps only the newest unsent device report and sends it on the next contact. A report holds no blocked names (contract 2). Every field of the report that can change carries the time the client first saw its current value, so collapsing unsent reports loses no change times. Where the report and the `since` state are kept is the client's storage design.
- DNS answering never depends on the API (rule 5 of `AGENTS.md`).

**When a 401 counts.**
- Every 401 on `/api/v1/self`, `/api/v1/self/*` and `/api/v1/auth/link` has the same `application/problem+json` body, with `code: "unauthorized"` and no `reason`, fixed for these contracts.
- The client acts only on a 401 with that body, received over a connection that passed the pin or chain check. A 401 without that body, a TLS failure, a captive portal, a timeout, a 403, 404, 429 or any 5xx means "cannot reach" or "older member", never "link lost".
- On a 401 the client tries every address in `apiAddresses`, then again after 1, 5 and 15 minutes. Only if every answer is 401 is the link "lost". It then stops reads and reports, deletes the blocked names it holds, and shows "This computer is no longer linked to your household's WrenDNS. Ask your household's administrator." It probes hourly on the first day, then daily. A 2xx answer on any path of these contracts ends a run of 401s. `GET /api/v1/self` answers a link in every state it has.
  - "Every answer" means every answer received over a trusted connection in that round. An address that gave no such answer (no route, a timeout, a TLS, pin or chain failure) is left out, and a round with no such answer does not count.
- It never deletes the token at the first 401. It deletes it when a replacement link has been exchanged, on removal by the user on an unmanaged link, at the end of `removing` (contract 3), or after 7 days of continuous 401.
- Removal by the user on an unmanaged link does not need contact with the node: the client may forget the link locally, and the node then lists the link among the links not seen for 90 days. Without the counting 401 the client never treats a link as lost, however long it cannot reach the node.
- The same rule applies to a `pending` link.
- This schedule and the "lost" state apply only to calls made with a link token. A 401 on the exchange (`POST /api/v1/auth/link`) is final for that code: the client does not retry it and says only that the link code was not accepted (contract 3).
- The client never states a cause after a bare 401.

**Privacy, common to all.**
- A link token reads and changes only its own device's data. No answer names another device, address, MAC, user, list owner or rule note.
- A revoked, lapsed or expired link token, and any token the node does not know, get the same 401 body from a current member, so a caller cannot tell which case it hit.
- No 401 on `/api/v1/self`, `/api/v1/self/*` or `/api/v1/auth/link` counts in the sign-in lockout or in any limit shared by source address. The limits on these paths are the per-token read limit of contract 1, the report limit of contract 2, and the failed-exchange count and the 1-a-second cap on a limited source of contract 3.
- A managed link's answers never carry the fields this text withholds from it, in this and every later version. The child holds the token in P1 and can read the API directly. The tray's view is not a safeguard.
- Reports stay on the node. They are never sent to the cloud, which keeps its rule of no device data (ADR-1052 point 3).
- The client never writes blocked names, a link string, a one-time code or a link token to a log, a crash report or any file other than its credential store.
- The device page and the link page tell the administrator which texts appear on the profile's screen: the device name, the link label and the group display name.

**Privacy level.** The read (contract 1) needs query-log privacy level 0. The level is the node-wide setting `telemetry.qlog.privacy_level` (`0` full; `1` hide domains, stored as hash; `2` hide domains and clients; `3` aggregates only). At level 1 a name exists only as a hash, so the node cannot show it. At level 1 and above the read answers `available: false, reason: "privacy_level"`, and `usage.available` is false with the same reason. This matches the node's own device identification, which is off at level 1 and above.

**Agents and MCP.** Agent tokens get 403 `agent_not_allowed` (the existing code) on the device's own operations. User tokens and sessions get 403 `forbidden` there. The administrator's side (links) is offered to agents read-only as MCP tools. These tools give IDs, states, counts, times, device and link labels, and the install fingerprint of a confirmed link only. They give no claimed OS account and no source address. Strings from a computer's report come through the node's existing device-string rules (DSC-015: cut, stripped of control characters, marked as untrusted device-supplied data). Every administrator control has its node UI in the same task (on the device page).

**Audit.**
- New actor kind `device`. The actor is written as `device:<deviceId>/<linkId>`, which does not change on a rename. The device name and the link label are kept as display detail.
- Every write made with a link token records its source address and the member that served it. Every change listed below goes into the node's existing append-only, hash-chained audit log, which is replicated.
- Reads are not audited. Each link keeps `lastUsedAt`, `lastSource` and whether that source attributed to its device. The device page labels `lastUsedAt` "last contact with this link's token".
- `lastUsedAt` of a profile-held link is never proof that the Wren app is installed or running, in this or any later version: any program that holds a copy of the token sets it.
- A link used from a source that does not attribute to its device raises a device-page finding.
- A managed link not seen for 24 hours, while its device made DNS queries in that time, raises a device-page finding: "no contact with the token of <profile>'s link for 24 hours while this computer was in use". It is a hint, not proof that the app was removed or stopped. It is shown once until the link is seen again. It is not an alert. It is off when the privacy level is above 0, because the node then does not know the device's use.

**What the node relies on the client to do.** These are client rules. The client's maintainers accepted every one as a client obligation (agreed with the client's maintainers on 2026-11-29), and they are written in the Wren client's design; ADR-1123 records that acceptance. They are listed here because the node's rules assume them:
- Render every node string as plain untrusted text, cut to its maximum, never as a link.
- Read `GET /api/v1/self` at start, on a network change and at least every 6 hours, and `GET /api/v1/self/blocked` only while the panel is open. Poll a pending link every 15 seconds for 10 minutes, then every 5 minutes. Keep within the limits of contract 1, with the client's own timeouts and backoff.
- Before the exchange, show the address the link string names and ask the person to confirm. Show what the client reports, and to which node.
- Refuse a new link string while the current link works. The exact states, and the "replace link" step that shows the old and the new node addresses before anything is sent, are the client's design. Replacing a link never needs `DELETE /api/v1/self`.
- Keep the addresses and pins with the token, and use no file fallback when there is no credential store.

---

## 1. "Blocked for this device" read

**Purpose.** Shows the names the node blocked recently for this computer, with category and count, and gives what the client needs for its bypass check. In Part P1, what the tray shows comes from whatever node its link names, and on a managed profile the child controls the tray and its store. Nothing the tray shows is evidence for a parent. The node's device page is.

**Who may call.** A link token only (scope `device`). The device is the one the token is bound to. Nothing else is accepted.

**Operations.**
- `GET /api/v1/self` (contract `link`): link state, the device's identity as the node sees it, the contracts offered, and the inputs of the bypass check. It is described here because the read uses it.
- `GET /api/v1/self/blocked?from=-24h&limit=20&cursor=` (contract `blocked`): the blocked names. This is the only operation that `blocked` covers.

`GET /api/v1/self` response:

| Field | Type | Meaning |
|---|---|---|
| `device.id` | string | The device's opaque registry ID (ADR-1118 point 2; in P1 the new `id` of its `[[client]]`), at most 64 characters. The client stores it and never parses it. |
| `device.name` | string | The name the administrator gave the device, at most 64 characters, cut and cleaned by the node (section 0, Maxima). |
| `link.id` | string | This link, at most 64 characters. |
| `link.label` | string | The profile's label, set at linking, at most 64 characters. |
| `link.managed` | boolean | A managed (child's) profile, or decided as one (section 0, Profiles). |
| `link.managedReason` | string or null | `own` (the link was made as managed), `child_uses_computer` (`childUse` is true) or `other_link_managed` (another link on the device is managed). Null when `managed` is false. |
| `link.userMayStopDns` | boolean | Sent only on a managed link. True when an administrator allowed the user to stop the DNS part of the app on this link (section 0, Stopping the app). Left out on an unmanaged link. Absent or false means the user may not stop it. |
| `link.state` | string | `pending` (waiting for an administrator to confirm), `active`, or `removing` (an administrator has started the removal, contract 3). |
| `link.endsAt` | string or null | The end date an administrator set for the link (`endsAt`, contract 3). Null when none is set. |
| `link.lapsesAt` | string or null | While `pending`: when the link lapses if nobody confirms it (24 hours after the first exchange). Null in every other state. |
| `group` | string or null | The display name that the administrator sets for the device's current group, at most 64 characters, or null when none is set. Never the internal group name. |
| `attribution.matched` | boolean | Whether this call's source attributes to this device under a per-host matcher (section 0). False when nothing matched, when only a broader matcher matched, or when the device fell to the default group. When false, the read may be empty or incomplete. |
| `attribution.by` | string or null | Left out on managed links. Otherwise the key that matched, as in the order of `GET /clients/{id}/policy`: `client_id`, `mac`, `workload`, `address`, `network`, `router_name` or `default`. |
| `usage.available` | boolean | Whether the node can know this device's recent use. |
| `usage.reason` | string or null | With `available: false`: `privacy_level`, `querylog_off`, `unmatched`, `shared_attribution` (section 0) or `incomplete` (a member that answers DNS for the household could not be asked, and no reachable member saw a query). |
| `usage.recentQuery` | boolean | Present only when `usage.available` is true. Worked out in 5-minute steps of the node's clock (steps start at :00, :05 and so on): true when any cluster member that answers DNS for the household answered a DNS query from this device in the current step or the three steps before it. It changes at most once every 5 minutes. The node gives no exact time. A reader can still tell, to within a 5-minute step, when use of the computer began and when it stopped. The node accepts that, on a shared computer too, because the bypass check needs it, and the value is the computer's, not a profile's. |
| `resolvers` | array of string | At most 16 literal addresses in the bare form of section 0 (Several nodes, Address forms), never names. The addresses the household's devices should use for DNS. This is a node setting. By default it holds every member's plain DNS listener address. An administrator adds here any forwarder the household's devices are given, for example a router that forwards to the node. |
| `read.names` | string | `shown` or `hidden` (section 0, Profiles). |
| `read.namesReason` | string or null | `shared_computer` when hidden, else null. |
| `contracts` | object | Versions served per contract (section 0), for example `{"link":[1],"blocked":[1],"report":[1]}`. Always holds `link`. |
| `apiAddresses` | array of string | At most 8 API addresses (section 0, Address forms) of at most 128 characters, to try in order. |
| `apiPins` | array of string | At most 16 pins in the form of section 0, TLS trust. Empty when the certificates are publicly trusted and no pins were set. |
| `node` | string | The member that answered, at most 64 characters. |

While `link.state` is `pending` or `removing`, the answer holds only `link`, `device.name`, `contracts`, `apiAddresses` and `apiPins` (the **short answer**). Every other field, `node` included, is left out. `apiAddresses` and `apiPins` are complete, as in an `active` answer, and the client replaces its stored sets from them (section 0, TLS trust). This is stated in version 1.

**Bypass check.** It has three outcomes: `using`, `not_using` and `cannot_tell`. It uses only a fresh `GET /api/v1/self` answer and sends no test lookups.
- It is `cannot_tell` when the link is not `active`, when the node cannot be reached, when `attribution.matched` is false, or when `usage.available` is false.
- Otherwise `usage.recentQuery` is the evidence. It is `using` when `usage.recentQuery` is true. It is `not_using` when `usage.recentQuery` is false and the computer has been in use (as the client defines it) for the last 20 minutes (the four 5-minute steps).
- `usage.recentQuery: false` alone never produces `not_using`, because an idle computer makes no queries.
- The comparison of the computer's resolvers with `resolvers` never produces `not_using` alone. The client may use it to turn `not_using` into `cannot_tell` when one of the computer's resolvers is in `resolvers`, because queries that arrive through a forwarder are attributed to the forwarder and not to the computer (section 0, Forwarders).
- The result is shown to the person only. It is not reported to the node.

`GET /api/v1/self/blocked` parameters: `from` (RFC 3339 or a relative offset; default `-24h`, earliest `-7d`; rounded down to the hour on a hidden read), `limit` (1 to 50, default 20), `cursor`. One row per name, newest `lastAt` first. On a hidden read, rows that share an hour follow the order of section 0 (Profiles), and the cursor holds only the hour and the row key. A relative `from` is `-` followed by a decimal number and one of `s`, `m`, `h` or `d` (for example `-24h`, `-90m`, `-7d`). A `from` earlier than 7 days before the node's time gets 400 `invalid_parameter` with `field: "from"`; the node does not clamp it.

| Field | Type | Meaning |
|---|---|---|
| `items[]` | array | At most 50. |
| `items[].name` | string or null | The blocked name in ASCII presentation form: lower case, internationalised labels as A-labels, labels joined by `.`, no trailing dot. Within a label, any octet other than `a-z`, `0-9`, hyphen and underscore, a dot included, is written as `\DDD`. At most 1,024 characters (a valid host name is at most 253). Null when `read.names` is `hidden`. |
| `items[].count` | integer | Blocked queries for this name in the window (whole hours on a hidden read). |
| `items[].lastAt` | string | The last time it was blocked. On a hidden read, the start of that hour (section 0, Profiles). |
| `items[].category` | object or null | `{id, title}` from the category catalog, each at most 64 characters (for example `{"id":"adult","title":"Adult content"}`). Null when no category list did the blocking. `title` is the catalog's name for the category (for `adult`, "Adult content"). When the list that blocked stands for several categories, `id` is the first of them in catalog order (for the threat feed, `malware`) and `title` names all of them as the node's block reason does (for example "Malware, Phishing or Scam"). A list defined elsewhere with the address of a catalog source counts as that category's list (`blockedBy: "category"`). A bundle of services gives `category` null in version 1. An `id` keeps its meaning in every later catalog, and the `id` of a removed category is never reused. |
| `items[].blockedBy` | string | `category`, `list`, `rule`, `service` or `schedule`. No list name and no rule note is returned. |
| `available` | boolean | False when the node keeps nothing it can show. |
| `reason` | string or null | With `available: false`: `privacy_level`, `querylog_off`, `unmatched` or `shared_attribution` (section 0). |
| `nextCursor` | string or null | At most 256 characters, as elsewhere. |
| `missingNodes` | array of string | At most 16 members that could not be read, each at most 64 characters. |

**Privacy level.** Level 0 only (section 0). At level 1 and above: `available: false`, `reason: "privacy_level"`.

**Errors.** 401 `unauthorized` (the one body of section 0). 403 `forbidden` (not a link token, or a user token), 403 `agent_not_allowed` (an agent token), 403 `insecure_transport`. 400 `invalid_parameter` with `field` (bad `from` or `limit`). 429 `rate_limited`. 503 `unavailable` with `reason: "identities_stale"` (section 0). A link that is not `active` gets 403 `link_not_active` (new) with `reason` `pending` or `removing` on `/self/blocked`.

**Limits.** At most 12 calls a minute per link token across every `GET /api/v1/self` and `GET /api/v1/self/*` operation. Above it: 429 `rate_limited` with `Retry-After`. The count is kept on each member, for the link tokens it knows: every call on these paths that the member answers counts, whatever the answer, except a 401. Results are capped at 50 rows. The read is served from the query log, off the DNS path.

**Audit.** Reads are not audited (they change nothing). They update the link's `lastUsedAt` and `lastSource` (section 0). They are counted in a metric (`wrendns_device_app_requests_total{op}`, new).

**Privacy.** Only rows whose client is this device under the node's own identification (the same identification `/clients/{id}/policy` uses), and only rows attributed by the current per-host matcher. No other device's rows, names or counts. No `attribution.by` on managed links. Whole hours only on a hidden read.

**Older node.** As in section 0. With no `blocked` in `contracts`, the client hides the list. `GET /api/v1/self` stays served.

**State.** Built (T42.5, T42.6; ADR-1223 to ADR-1225). Depends on the new opaque `id` on `[[client]]`. New: `usage` with `recentQuery` in 5-minute steps over every member that answers DNS and the reason `incomplete`; the sightings of client IDs (section 0); the `resolvers` setting; the `group` display-name setting; the `read.names` switch and the hidden read in whole hours, with its order inside an hour and the hourly row-key key published with the link rows; `link.managedReason`; the `apiPins` member-information field and the kept API key pair; the forwarder line on the device page; the metric `wrendns_device_app_requests_total{op}`.

---

## 2. Device report

**Purpose.** The client tells the node what the computer's network side looks like, so that the node can recognise the device and show it to the administrator.

**Who may call.** A link token only, `pending` or `active`. A report describes the token's own device. In P1 the tray sends it. A pending link may send reports so that the administrator can compare the reported MAC with what the node observed when confirming (contract 3). Before the exchange, the client tells the person what it reports and to which node.

**Operation.** `PUT /api/v1/self/report`. It replaces this link's last report and answers `204` with no body. The report is written on the primary, which checks the link again (section 0, Several nodes, Writes made with a link token), so it can get 503 `unavailable` with `reason: "primary_unreachable"`. The client then keeps it as its newest unsent report.

Every `since` below is the client's clock at the moment it first saw the current value of that field. A `since` survives a restart of the client. A client that has lost that state sends the time it first saw the value after the loss. That time is later than the true time, never earlier. The node also stores its own receipt time. It never refuses a report for a time in the future or the past. It stores each `since` as sent, and shows it corrected by the difference between its receipt time and `reportedAt`.

**Absent and null.** Every member except `schema` may be absent or null, and the node stores it as unknown. A wrong type is a JSON type other than the table's, for a member that is present and not null. A version 1 client always sends `schema`, `reportedAt`, `appVersion` and `os.family`.

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | `1`. |
| `reportedAt` | string | The client's clock when it sends this request, set again at each send attempt. |
| `truncated` | boolean | True when the client cut the report to fit (Limits, cutting order). The device page then says "the app sent part of this computer's adapters". |
| `appVersion` | string | At most 32 printable characters. |
| `os.family` | string | `windows`, `macos` or `linux`. |
| `os.version` | string | At most 64 characters. |
| `hostName` | object | `{value, since}`. `value` at most 253 characters. |
| `serial` | object or null | `{value, since}`. Hardware serial, when the system gives one to the client without elevation (at most 64 characters). |
| `adapters[]` | array (at most 16) | One per adapter that is up and holds a non-link-local address, plus every physical adapter. No loopback adapter, and no container or virtual-switch adapter that holds no address of the host. The order is: adapters that hold a default route, then physical ones, then VPN adapters, then the rest. |
| `adapters[].name` | string or null | The OS's interface name (for example `en0`, `wlp2s0`, or the Windows interface alias), at most 64 characters. Never a Wi-Fi network name or a connection profile name. Null for `vpn` adapters. |
| `adapters[].kind` | string | `ethernet`, `wifi`, `vpn`, `cellular`, `virtual` or `other`. |
| `adapters[].since` | string | When the client first saw this adapter. |
| `adapters[].mac` | object or null | `{value, since, randomised}`. `value` lower case, no separators (the observation format, ADR-1118 point 4). `randomised` is a boolean, or null when the system does not tell the client. |
| `adapters[].up` | object | `{value, since}`: whether the adapter is up, and since when. |
| `adapters[].addresses[]` | array (at most 16) | `{address, prefixLength, since}`, the address in the bare form of section 0 (Several nodes, Address forms). Global addresses first, then unique local ones. No link-local addresses and no temporary IPv6 addresses. A change of a temporary address is not a change. Empty for `vpn` adapters: a VPN adapter is reported by `kind` and `up` only. |
| `resolvers[]` | array (at most 16) | `{address, adapter, source, since}`. `address` is in the bare form of section 0 (Several nodes, Address forms), or null. `adapter` is the index of the adapter in `adapters[]`, counted from 0 (the first adapter is 0), or null when the resolver is not tied to an adapter in the report. `source` is `dhcp`, `ra`, `static`, `vpn` or `unknown`. A resolver of a `vpn` adapter is sent with `address` null and `source: "vpn"`, so the report shows that a VPN sets DNS without naming its servers. A link-local resolver is sent with `address` null and its `source` kept. Example: `{"address":"192.0.2.1","adapter":0,"source":"dhcp","since":"2026-11-29T08:00:00Z"}`. |
| `encryptedDns.os` | object | `{state, server, since}`: `state` is `off`, `on` or `unknown`; `server` is the resolver's host name only (below), or null. |
| `encryptedDns.browsers[]` | array (at most 8) | `{browser, state, server, byPolicy, since}`. In version 1, by policy only: the client reads managed policy, not each browser profile's settings. `browser` is `chrome`, `edge`, `firefox`, `brave` or `other`; `state` is `off`, `on` or `unknown`; `server` is the resolver's host name only (below), or null; `byPolicy` is always true. |

**Encrypted-DNS servers.** A `server` is a host name in ASCII form, or an IP literal in the bare form of section 0, at most 253 characters, with no scheme, userinfo, port, path, query or fragment. It is null when the client cannot tell the host. A host name may contain an identifier label (for example a per-account first label of a DoT name); it is the resolver's host name, not proof that no identifier is in it. A DoH template may carry a key or credentials in its userinfo, path or query, so the client cuts a template to its host before it sends it. When a value still holds any of those parts, the node keeps the host only and drops the rest before it stores or logs anything. It finds the host by parsing the value as a URL authority, not by cutting at the first colon, and strips one pair of brackets from an IPv6 literal. A value that is neither a valid ASCII host name (letters, digits, hyphen and dots) nor an IP literal after the cut is stored as null and never logged as sent. The node does not refuse the report for any of these.

**How the node treats claimed values.** The node never refuses a report for the content of a claimed value.
- It cuts every string to its limit, strips control, bidirectional and format characters (DSC-015), stores an address it cannot parse as null, and stores an unknown enum value as `other` or `unknown`.
- It cuts an array that is over its maximum to its first entries, in the order sent.
- It stores as null an `adapter` index that names no adapter of the stored report, a `since` it cannot parse, and a `prefixLength` outside 0 to 32 for an IPv4 address or 0 to 128 for an IPv6 address. A `reportedAt` it cannot parse is stored as null, and the device page then uses the node's receipt time.
- The client also cuts every string it sends to its limit and strips those characters.
- The node refuses a report only for these four causes: the body is over 16 KiB (413), the JSON does not parse, `schema` is not `1`, or a member has a wrong type as defined above (400).

**What the node does with it.**
- It keeps the last report per link, and the address history with the inventory's retention.
- It shows the report on the device page as "claimed by the Wren app on <profile>". Every reported field is marked as claimed.
- It raises a finding when a reported MAC matches a matcher of another registry device, or when a reported MAC or serial appears in a stored report of another device's link. The node holds no other serials. Comparing serials with the wider inventory is the CMDB companion's work.
- A report is self-asserted. It never adds a matcher, never moves a device between groups and never changes a DNS answer. An administrator may adopt a reported MAC as a matcher by hand (contract 3, Confirmation). This rule matters because a child could otherwise report another computer's MAC to take over its policy.
- The node may pass the report to the CMDB companion as its own observation (`wrendns.observation/1`). It stays marked self-asserted and from the Wren app, ranks below the node's inventory, and never becomes a matcher. Neither the report nor the observation goes to the cloud. The client writes only to the node and never to the CMDB (owner decision, 2026-11-29).

**Errors.** 400 `invalid_parameter` with `field` (unparseable JSON, a wrong `schema`, or a wrong type). 413 `too_large` (new) above 16 KiB. 403 `link_not_active` with `reason: "removing"`. 403 `forbidden` with `reason: "install_conflict"` (section 0, Install identity). 503 `unavailable` with `reason: "primary_unreachable"` (section 0, Writes). 401, 403, 429 and 503 `identities_stale` as in contract 1.

**Limits.**
- Body at most 16 KiB (the observation raw cap). At most 1 report a minute per link.
- *Cutting order.* The client keeps the body under 16 KiB. If it is over, the client first cuts each adapter's `addresses[]` to 4 (global before unique local), then drops adapters from the end of the order above, one at a time, until it fits, and sets `truncated` to true. The `adapter` index of each resolver is then given against the adapters kept, and a resolver whose adapter was dropped is sent with `adapter` null.
- The client sends a report at start, after 60 seconds with no further change, and otherwise every 6 hours.
- Content means the report without `reportedAt`.
- After a 400 or a 413 the client does not send the same content again. It sends again when the content changes, after it has applied the cutting order, or with a newer app version. A 400 or 413 never turns the report off.

**Audit.** A report changes no configuration and is not audited. A conflict finding is written to the audit log as `device.report.conflict`, with the field, the other device's ID and the source address. This is the administrator's log. The client is never told.

**Privacy.** The report's contents are visible to operators and admins. Viewers see only that a report exists and when it last came. It is never visible to another link and never sent to the cloud. The serial, the host name and every encrypted-DNS `server` are left out of the support package at its default (`strict`) level.

**Older node.** Only a missing `report` in `contracts` of a fresh `GET /api/v1/self` answer means "not wanted". The client then stops sending until a fresh `GET /api/v1/self` lists `report` again. A 404 on `PUT /api/v1/self/report` is handled by the rule of section 0 (an older member): the client keeps the unsent report, tries the next address and retries on its normal schedule. A 404 never turns the report off. This is the rule of section 0, When a feature is off.

**State.** Built (T42.7; ADR-1226), with one route more: `GET /api/v1/clients/{id}/links/{linkId}/report`. New: the operation, its forwarding to the primary with the primary's re-check of the link, and its GitOps exemption, `truncated` and the resolver-index rule of the cutting order, the host-only rule for encrypted-DNS servers with parsing of the authority and null for an unparseable host, the absent-and-null rule, the stripping of one pair of brackets from a bare address on receipt, and the cleaning of claimed values on receipt (strings, arrays, indexes, times and prefixes).

---

## 3. Client link

**Purpose.** Binds one OS profile on one computer to one registry device, and gives the client the link token it uses for the other contracts.

**Who may call.**
- Making, confirming, changing `userMayStopDns` on, removing and revoking a link: a signed-in admin session on the device's page, as for wall displays (`POST /displays` is admin-only, ADR-140). API tokens, Basic credentials and agents get 403. Operators cannot link.
- Exchanging a code: the client, holding the one-time code.
- Unlinking itself: the client, on an unmanaged link, or on any link in `removing`.

**Operations.**
- `POST /api/v1/clients/{id}/links`: make a link and its one-time code. `{id}` is the device's registry ID, or its configured name, as other `/clients/{id}` paths take it. The link stores the ID. Answers `201`.
- `GET /api/v1/clients/{id}/links`: list a device's links (admin, operator, viewer; agents read-only with `config:read`). Everyone sees each link's label, state, `managed`, `managedReason`, `lastUsedAt` and times, the device's `sharedUse` and `childUse`, and, once the link has been confirmed, the install fingerprint (section 0), never the full ID. While a link is `pending` its fingerprint is not shown, so that the administrator types it from the computer's screen (Confirmation). Operators and admins also see the claimed OS account and `lastSource`.
- `PATCH /api/v1/clients/{id}/links/{linkId}`: change `userMayStopDns` on a link (admin, add-only). The body is `{"userMayStopDns": true|false}` and nothing else; any other member gets 400 `invalid_parameter`. Answers `200` with the link's `info`. A non-admin session, a token or an agent gets 403. The change is audited as `device.link.update` and reaches every member with the link rows (CLU-901).
- `POST /api/v1/clients/{id}/links/{linkId}/confirm`: confirm a `pending` link (admin). The body may carry `fingerprint`, the install fingerprint the administrator typed (case and the `-` ignored). The node UI always sends it. When it is present and does not match, the confirm gets 400 `invalid_parameter` with `field: "fingerprint"`.
- `POST /api/v1/clients/{id}/links/{linkId}/remove`: start the two-step removal (admin). The link goes to `removing`.
- `DELETE /api/v1/clients/{id}/links/{linkId}`: revoke a link at once (admin). Its link token ends within 30 seconds on every member that can reach the primary, and within 16 minutes on any other member (section 0, a member cut off from the primary). The device page says this is for a lost or stolen computer and that the normal way is `remove`.
- `POST /api/v1/auth/link`: the client exchanges the code for a link token. Answers `200`.
- `DELETE /api/v1/self`: the client unlinks itself (the same effect as a revoke). Answers `204`. It is accepted on an unmanaged link in any state, and on a managed link only in `removing`. It is written on the primary, which checks the link again (section 0, Writes made with a link token).

`POST /api/v1/clients/{id}/links` request:

| Field | Type | Meaning |
|---|---|---|
| `label` | string | The profile as people know it ("Sam's account"), at most 64 printable characters. |
| `managed` | boolean | Required, with no default: "Is this a child's profile?". |
| `sharedUse` | boolean | Required on a device's first link, with no default: "Does more than one person use this computer?". Refused with 400 `invalid_parameter` on later links (change it on the device page). |
| `childUse` | boolean | Required on a device's first link, with no default: "Does a child use this computer?". Refused with 400 on later links. |
| `endsAt` | string or null | When the link ends. Default null (no end). Shown to the client as `link.endsAt`. |
| `userMayStopDns` | boolean | Optional, default false. Only on a managed link (400 `invalid_parameter` with `field: "userMayStopDns"` when `managed` is false). Shown to the client as `link.userMayStopDns` (section 0, Stopping the app). The device page shows it as a switch with the help line "Lets the person using this profile stop the app's DNS part. Off by default. It does not remove the link, and you will still see the 24-hour silence finding." |
| `expiresInMinutes` | integer | How long the one-time code lives: 1 to 60, default 15. |

Response (shown only now):

| Field | Type | Meaning |
|---|---|---|
| `linkString` | string | One line for the person to copy into the client (format below). It is plain text to paste. No system may register it as a URL handler, and no web page can trigger it. |
| `code` | string | The one-time code, also inside `linkString`. |
| `info` | object | `{id, label, managed, userMayStopDns, createdAt, codeExpiresAt, endsAt, linkedAt: null}`. |

**Link string.** `wrendns-link:1:<base64url JSON>`, base64url without padding.
- The JSON members are `api` (at most 8 API addresses of at most 128 characters, `https://` only, in the form of section 0, Address forms), `pins` (at most 16 entries, in the form of section 0) and `code`.
- The whole string is at most 4,096 characters. The node never makes a longer one. With more members it lists the cluster's address and the first seven members.
- The code is `wrendns_lc_` followed by 32 characters of `a-z` and `2-7` (160 random bits). Its prefix is not `tt_`, so no other path accepts it as a token. The client treats it as an opaque string of at most 64 characters.
- A client trims white space around a pasted string, refuses a string longer than the limit before decoding it, ignores unknown JSON members, and refuses a version other than `1` with "this link needs a newer Wren app" and keeps nothing. It keeps the `api` addresses and `pins` only after a successful exchange. The raw string and the code are never written to disk.
- The node refuses to make a link when it has no `https://` API address to put in the string: 409 `conflict` with `reason: "no_https_address"` (new). The device page says why.
- A node makes a `wrendns-link:1:` string only while it serves version 1 of the `link` contract, so a 404 on the exchange of such a string always means an older node or member.
- The link page tells the administrator to send the string to the computer, not to sign in as administrator inside a child's profile. The page stays open and shows the redeemed link and its confirm step (Confirmation), so a parent at the computer can link in one visit.

**A new link string makes a new link.** Replacing a profile's link (section 0, client rules) exchanges a new code for a new link. It never changes or ends the old link on the node. An administrator removes or revokes the old one on the device page. On a managed profile the old link then raises the silence finding of section 0 (Audit) until it is removed. That finding is a hint of a replacement the parent did not want, not proof that the app is installed or running.

`POST /api/v1/auth/link` request:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `code` | string | yes | As issued. |
| `installId` | string | yes | 22 to 64 characters of `A-Z a-z 0-9 - _`, at least 128 random bits, made by the client before the exchange. |
| `appVersion` | string | yes | At most 32 printable characters. |
| `os` | object | yes | `{family, version}`, as in contract 2. |
| `hostName` | string | no | At most 253 characters. |
| `osAccount` | string | no | The OS account name as the client sees it, at most 64 printable characters. In P1 the app claims it. |

The client leaves out a field it has no value for, and never sends an empty string for it. The node cuts `hostName`, `osAccount`, `appVersion` and `os.version` to their limits and cleans them as in contract 2. It never refuses an exchange for the length or content of a claimed display field. It refuses only a missing or malformed `code` or `installId`, a missing required field, or a wrong type (a JSON type other than the table's, for a member that is present and not null) (400 `invalid_parameter` with `field`). An optional field that is null is treated as absent.

Response (`200`):

| Field | Type | Meaning |
|---|---|---|
| `token` | string | The link token (section 0, The link token; scope `device`), shown only now. In P1 the tray holds it (section 0). Where and how the client stores it is the client's design. |
| `link` | object | As `GET /api/v1/self`'s `link`, with `state: "pending"`. |
| `device` | object | `{name}` only, until the link is confirmed. |

**Repeating the exchange.**
- While the link is `pending` and within the code's lifetime, an exchange repeated with the same `code` and `installId` succeeds again on the same link. It issues a fresh token and ends the earlier one. So a lost answer costs nothing.
- The device page records the source address of each repeat and shows every source to the administrator before the confirm.
- A repeat does not restart the 24-hour lapse, which counts from the first exchange.
- Once the link is confirmed, revoked or lapsed, a repeat gets the common 401. A repeat after a confirm also raises a device-page finding: "the computer may not have received its token; revoke this link and make a new one".
- The same code with another `installId` gets 401.
- A code is not marked used when the exchange fails with a 503.

**Confirmation.** After the exchange a link is `pending`.
- The device page shows what the node saw: the redeeming source addresses and whether they attribute to the device. It also shows, marked "claimed by the app", the host name, OS and OS account, and the first report if one has come. Each claimed value is shown in a box set apart from the node's own text, cut short, with the "claimed by the app" mark outside the value.
- The confirm page says: "Confirm only if the app showing a fingerprint on the computer you made this link for (<device name>, <label>) is waiting for you, and type that fingerprint here." The confirm button stays disabled until the administrator has typed the 8 characters, and the node compares them with the fingerprint of the redeemed install (case and the `-` ignored). The page never shows a pending link's fingerprint. A code redeemed by someone else leaves the real app with a 401 on its exchange, so its screen shows no fingerprint and says the link code was not accepted.
- When a redeeming source does not attribute to the device, the confirm button carries a warning: "this link was redeemed from an address that is not this computer's". On a device with no per-host matcher yet, the warning says instead that this is expected for a new computer that is not matched yet.
- It offers the administrator a one-step matcher taken from what the node itself observed: the redeeming source address, and the MAC the node holds for it. The client's reported MAC is shown beside it as agreement or disagreement. The matcher is never offered from the reported value alone. It is not offered when the two differ, when the MAC matches another device, or when the device already has a per-host matcher and the redeeming source does not attribute to it. The page warns when the MAC is marked randomised. Before the matcher step the page says: "the computer at <address or MAC> will get <device name>'s rules. Adopt only if that is the computer you meant." It says so whenever the device has no per-host matcher yet, not only when a mismatch is known. Adopting the matcher stays the administrator's own act.
- An admin confirms or revokes the link. Until it is confirmed, the token can call only `GET /api/v1/self` (the short answer of contract 1), `PUT /api/v1/self/report` and, on an unmanaged link, `DELETE /api/v1/self`. In `removing` it can call only `GET /api/v1/self` (the short answer) and `DELETE /api/v1/self`.
- On a device the administrator has said a child uses, every link is decided as managed (section 0, Profiles). So a link redeemed in the wrong profile of that computer gains nothing beyond a managed link.
- A source that does not attribute to the device is information for the administrator, not a refusal, because a newly installed computer may not yet be matched.
- A link that is not confirmed within 24 hours of its first exchange lapses (`link.lapsesAt`). Its token ends (the common 401), and the device page shows it as lapsed.
- 401 handling is as in section 0.

**Removal.** `POST .../remove` puts the link in `removing`. The still-valid token then sees `link.state: "removing"` in `GET /api/v1/self`. In P1 the client deletes its blocked names, calls `DELETE /api/v1/self`, deletes the token and shows "removed by your household's administrator". `DELETE /api/v1/self` is accepted in `removing` on every link, managed or not. A `DELETE /api/v1/self` repeated after success, or sent after the node completed the removal, gets the common 401, and in the removal the client counts that 401 as done. If the client has not called it within 14 days, the node completes the revoke by itself. The administrator can complete it at once from the device page.

**Errors.**
- Exchange: an unknown, used, lapsed or expired code, a known code with another `installId`, or a repeat on a link that is no longer `pending`, gets the same 401 `unauthorized`. More than 10 failed exchanges from one source address within 15 minutes limit that source: while it is limited, a code that fails gets 429 `rate_limited` with `Retry-After` until the oldest failure is 15 minutes old, but a well-formed code that is valid for the given `installId` is still accepted. So a home behind one address cannot be locked out of linking by someone else's failures. These failures are counted per source address on the receiving member, and not in the user sign-in lockout, so failed exchanges cannot lock an administrator out. While a source is limited, the receiving member sends at most 1 exchange a second from it to the primary, and answers any more with 429 `rate_limited` and `Retry-After: 1`. The client retries a 429 after `Retry-After`, so a valid code still gets through. A malformed code or `installId` gets 400 `invalid_parameter` with `field` on the receiving member and is never sent to the primary. 503 `unavailable` with `reason: "primary_unreachable"`.
- Confirming: 400 `invalid_parameter` with `field: "fingerprint"` when a typed fingerprint does not match.
- Making a link: 404 `not_found` (no such device, or a device with no registry ID), 400 `invalid_parameter`, 409 `conflict` (the device already has 8 links, or `reason: "no_https_address"`), 503 `unavailable` with `reason: "primary_unreachable"` (made on a member with no reachable primary).
- `DELETE /api/v1/self` on a managed link that is not `removing`: 403 `managed_link` (new). 503 `unavailable` with `reason: "primary_unreachable"`.
- Changing `sharedUse` to false while the device has two or more links: 400 `invalid_parameter` with `field: "sharedUse"`.

**Limits.**
- A code is single use (marked used on the primary, except for the repeat above) and lives 15 minutes by default, 60 at most.
- At most 5 unused codes and 8 links per device. The device page lists links whose install has not been seen for 90 days (managed links earlier, by the finding of section 0, Audit), so that old installs can be removed.
- A link token has no expiry by default. It ends on revoke, on unlink, at the end of `removing`, at `endsAt`, on a lapse, or when the device is deleted. It does not end when the admin who made it is disabled or deleted.
- A link token is not rotated in P1.

**Audit.** `device.link.create` and `device.link.confirm` (by the admin, with label, `managed`, and `sharedUse` and `childUse` on a first link), `device.link.open` (the exchange, also a repeat), `device.link.update` (by the admin, for `userMayStopDns`, naming the link and the old and new value), `device.link.remove` (the admin starts `removing`), `device.link.revoke` (by the admin; by `device:` for an unlink; by the node with reason `exposed`, `unconfirmed` for a lapse, `removed` at the end of `removing`, or `ended` at `endsAt`). Each carries the source address and the serving member.

**Privacy.** A link reveals only its own device's name, ID and group display name. The code stays out of URLs and server logs. The link list is visible to the node's users as stated above, never to another link.

**Older node.** `POST /api/v1/auth/link` answers 404, and the client says linking needs a newer node. In a mixed-version cluster an older member does not know `/api/v1/self` either, so it also answers 404. The client treats a 404 from an address that served it before as "older member" and tries the next address (section 0).

**State.** Built (T42.2 to T42.4; ADR-1220 to ADR-1222), with three routes more: the answers, `clear-installs` and `conflict`. It reuses the token store, the replication of tokens and the pseudo-scope pattern of ADR-140. New:
- the `device` scope and its Bearer branch, and link rows with no user owner;
- the device answers `sharedUse` and `childUse`, and the confirmation step with its offered matcher and its wording, the install fingerprint typed by the administrator and the optional `fingerprint` of the confirm call, the confirm-page warning and the set-apart display of claimed values;
- the `removing` state, the exchange operation and its failure count with the rule that a valid code passes a limited source, the 1-a-second cap on a limited source and the refusal of a malformed code on the receiving member;
- the forwarded `device` identity and the `device` actor kind;
- forwarding of link, token-store and report writes from members to the primary (replicas refuse identity writes today), and the primary's re-check of the link for the report and `DELETE /api/v1/self`;
- a publication path for link rows outside the rollout heads and outside the configuration-write lock, published by every primary within 1 second of a write (tokens wait for a bake today); the 15-second currency rule, with the link-row version carried on the heartbeat and "live" tied to the highest election epoch seen; the 503 `identities_stale` answer, and the same answer for every link token after 15 minutes without being current; the 30-second replication bound as a cluster test, with a configuration write in flight among its cases; a revoke and then a failover before the publish as another case, checked to show the revoke under Conflicts on the device page; the announcement of a next pin 30 days ahead;
- the exemption of link and report writes from `gitops_managed`;
- the fixed 401 body on these paths, and the path rule that keeps them out of the sign-in lockout and of limits shared by source address;
- the `Wren-Install-Id` header, the install-ID comparison on the primary and the `install_conflict` reason;
- the in-memory, cluster-shared sightings of DoH client IDs (section 0);
- cutting and cleaning `device.name` in answers, the bidirectional-character refusal in the configuration check, and the refusal of control, bidirectional and format characters in `link.label` and the group display name;
- the `Problem` members `reason` and `field`, the codes `link_not_active`, `managed_link` and `too_large`, and the reasons `no_https_address`, `identities_stale`, `primary_unreachable` (on 503 `unavailable`) and `install_conflict`;
- the 24-hour silence finding for a managed link, the source-attribution finding and the device-page review list for a disabled or deleted administrator's links;
- the `insecure_transport` check on every operation of these contracts, and the `exposed` revoke.

---

## 4. What is new, and the task that builds it

Every item that section 0 and contracts 1 to 3 mark "new", and every item of the three State lists, is built by one task of M42 (`spec/10`). Two items the text needs but no State list names are placed too, and marked †.

| New item | Task |
|---|---|
| The opaque `id` on `[[client]]` (first step of DSC-919) | T42.1 |
| Link rows with no user owner; the device answers `sharedUse` and `childUse` as runtime state on the primary | T42.2 |
| The publication path for link rows outside the rollout heads and outside the configuration-write lock, within 1 second, from every primary (pinned and emergency included) | T42.2 |
| The link-row version on the heartbeat; the 15-second currency rule; "live" tied to the highest election epoch seen | T42.2 |
| 503 `unavailable` with `identities_stale` for an unknown token on a member that is not current, and for every link token after 15 minutes without being current | T42.2 |
| The 30-second replication bound as a cluster test, with a configuration write in flight; revoke then failover before the publish, shown under Conflicts | T42.2 |
| The hourly row-key key, made by the primary and published with the link rows | T42.2 |
| Forwarding of link, token-store and report writes to the primary; the forwarded identity `device:<deviceId>/<linkId>`; the primary's re-check of the link | T42.2 |
| The reason `primary_unreachable` on 503 `unavailable` | T42.2 |
| The exemption of link and report writes from `gitops_managed` | T42.2 |
| The `device` scope and its Bearer branch (403 `forbidden` on every other path) | T42.3 |
| The `Problem` members `reason` and `field` | T42.3 |
| The fixed 401 body; the path rule outside the sign-in lockout and limits shared by source address | T42.3 |
| The `insecure_transport` check on every operation of these contracts, without the loopback exemption or `allow_secrets_over_http`; the `exposed` revoke and finding; a code over plain HTTP marked used | T42.3 |
| The `device` actor kind in the audit log | T42.3 |
| Cutting and cleaning `device.name` in answers; the configuration check's refusal of bidirectional characters in new names, with a warning for existing names | T42.3 |
| The 64 KiB answer cap; the `Date` header on every answer | T42.3 |
| The metric `wrendns_device_app_requests_total{op}` | T42.3 |
| `POST/GET /api/v1/clients/{id}/links`, confirm, remove, revoke; `POST /api/v1/auth/link`; `DELETE /api/v1/self`; the `removing` state, the 24-hour lapse and the 14-day completion | T42.4 |
| The link string and the one-time code; the reason `no_https_address`; the limits (5 codes, 8 links, 1 to 60 minutes) | T42.4 |
| The failed-exchange count, the rule that a valid code passes a limited source, the 1-a-second cap, the refusal of a malformed code on the receiving member | T42.4 |
| The `Wren-Install-Id` header; the install-ID comparison on the primary; the reason `install_conflict`; the install fingerprint and its test vector | T42.4 |
| The confirmation step: the typed fingerprint and the optional `fingerprint` member, the confirm-page warning, the offered matcher and its wording, the set-apart claimed values | T42.4 |
| The refusal of control, bidirectional and format characters in `link.label` | T42.4 |
| The code `managed_link` | T42.4 |
| The source-attribution finding, the 24-hour silence finding, the review list for a disabled or deleted administrator's links, the 90-day list | T42.4 |
| `GET /api/v1/self` and its short answer; `contracts`; `link.managedReason`; `attribution`; the per-token read limit | T42.5 |
| The in-memory, cluster-shared sightings of DoH client IDs | T42.5 |
| `usage` with `recentQuery` in 5-minute steps over every member that answers DNS, and the reason `incomplete` | T42.5 |
| The `resolvers` setting; the `group` display-name setting with its refusal of control, bidirectional and format characters | T42.5 |
| The `apiPins` member-information field; the API key pair kept across renewals; the 30-day announcement of a next pin; the warning for a key not announced | T42.5 |
| The forwarder line, the IPv6 line and the list of texts shown on the profile's screen, on the device page | T42.5 |
| † The mark on a single-host address matcher that says it is fixed to this computer (section 0, A per-host match is required) | T42.5 |
| `GET /api/v1/self/blocked`; the code `link_not_active` | T42.6 |
| The `read.names` switch; the hidden read in whole hours with its order inside an hour and its cursor | T42.6 |
| `PUT /api/v1/self/report`; `truncated`; the resolver-index rule; the absent-and-null rule; the host-only rule for `server` with parsing of the authority; the stripping of one pair of brackets; the cleaning of claimed values; the code `too_large` | T42.7 |
| The finding and audit entry `device.report.conflict`; the report on the device page; the support-package rule | T42.7 |
| † The device report passed to the CMDB companion as the node's own observation, marked self-asserted (optional in the text; built only once the companion's feed exists) | T42.7 |
| The read-only MCP tool for links; 403 `agent_not_allowed` on the device's own operations | T42.8 |
| User documentation, the help topics and the spec text as built | T42.9 |
