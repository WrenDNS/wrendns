# The CMDB as a companion service (M31, revised) — design

Status: design only, Accepted 2026-11-28 (ADR-1118, owner decisions through the question tool); amended 2026-11-30 by three owner decisions and a list of the planner's Proposed choices (section 11). Nothing here is built. It revises M31 after the owner's decisions of 2026-11-28 and replaces the plan of `docs/design/cmdb.md` from T31.3 on. The model of `docs/design/cmdb.md` (CI types, relations, port identity, definitive sources, MACD) stays the reference where this page does not change it. Requirements DSC-901 to DSC-907 still apply, with the changes listed below; requirement IDs DSC-918 to DSC-921 are reserved for the new rows (free on 2026-11-28 on `main`; recheck when the rows are written).

## The owner's decisions this design follows (2026-11-28, binding)

1. The CMDB becomes a **companion service**: a second program with its own database and its own pages, installed beside the node only if wanted. The node sends it normalised observations and keeps only the plain device inventory that names devices in the query log, the map and the other DNS features. In the owner's words: "We may need a separate module to handle the CI/CMDB. It would probably make the wrendns app too big."
2. A record with no MAC, serial or stable key that matches no CI goes to a **review queue**: flagged, never dropped, never made into a CI by itself.
3. A name or FQDN match only **proposes** a link; it never merges by itself.
4. The current page gets a small usability fix now (another track). Nothing more is built before the owner has read this design.
5. Two contracts and a precedence order the owner shared are a way of thinking, not a product list. The scope is **one WrenDNS installation**. The boundary that plays the part of a customer boundary is the **location** (`[[location]]`). The principles taken: one normalised observation per source, per record, per observation window, with the raw record kept (Contract A); a canonical CI uid minted once and never reissued, one crosswalk table, and a location crosswalk with a match method and a confidence (Contract B); and the precedence order with its rules on serials, MAC strength, IP, class compatibility, quarantine and review.

**Decisions of 2026-11-28, made after the design was written (through the question tool):**

6. After seeing the measured cost of today's CMDB on the node (section 1), the owner confirmed: "Companion service, as designed".
7. "Accept all recommendations": each of the thirteen questions of section 11 is decided as its recommended option. The owner may overturn any of them before the first build task starts.
8. Work on the companion starts after the tunnel client (roadmap task T36.4) is in review; the first phase is the node's observation feed (T31.9) and the device registry (T31.10).

**Decisions of 2026-11-30 (through the question tool, before T31.9 started; they interpret or amend answers of section 11, see its end):**

9. **When the CMDB leaves the node** (amends question 9): one stable release after the companion has matching, quarantine, the review queue and its first pages, that is after T31.12 ships, not after T31.11. The SNMP serial and stack reads that T31.13 would have moved are built in the feed's release instead (T31.9d), so the companion has them from its start (sections 2.4, 5.3 and 9).
10. **The first observation format is specified now with what later tasks need** (section 3): a source `wren_app` for the Wren desktop app's device report (lowest rank, never an identity-bearing serial), a name kind on names, the privacy level in the feed's status route, and a window rule under which each outbound correction of a record is kept (two corrections of one record within one window do not merge). `outbound` and `echo_of` stay optional fields that T44.4 adds.
11. **The companion's alerts go through the node** (amends section 7.2 and T31.15): the companion raises its alerts (an unconfirmed change, a full review queue) through a new node route, and the node sends them through its existing alert destinations with its own payload and its privacy rule. The companion has no webhook or email destinations of its own (section 7.2, DSC-926).

A later constraint from the hosted-service design (2026-11-28) narrows the split: the node keeps a **minimal device registry** of its own that works with no companion installed, because it is on the DNS answer path. See "What stays on the node" and "What the hosted service relies on".

## 1. What the CMDB costs the node today (measured from source)

No build was run for this page. Line and byte counts are from the tree at `e076fdf1`. The bundle figure is from the last local UI build on disk, which is older than `main`, and is scaled by source size.

| Item | Measure | How |
|---|---|---|
| Rust, CMDB modules, production code | **about 8,000 lines** (`crates/wrendns/src/cmdb/` 4,905; `wrendns-store/src/cmdb.rs` 2,116; `wrendns-api/src/cmdb_api.rs` 853; `wrendns-config/src/cmdb.rs` 122) | `wc -l`, cut at the first `#[cfg(test)]` |
| Rust, CMDB tests | about 3,900 lines (`tests*.rs` 1,923; in-file test modules about 1,980) | the same files after `#[cfg(test)]`, and the test files |
| Rust, glue in other files | about 290 lines naming the CMDB in 30 files (largest: `api_backend.rs` 38, `server.rs` 33, `settings_kinds.rs` 25, `wrendns-api/src/lib.rs` 23, `federated.rs` 21, `config_api.rs` 17) | `grep -ci cmdb` |
| Share of the node's Rust | about 2.8 % of the roughly 288,000 production lines in `crates/` | the same counts |
| Binary and image | **estimate 0.2 to 0.5 MiB gzipped** of a release binary of about 17.3 MB gzipped (ADR-1114's measurement) | own-code share of lines times the binary, halved for the part that is dependencies; no dependency goes away, because SQLite, `zstd` and `serde` stay for other features |
| UI | 849 lines (`Cmdb.svelte` 673, `CmdbChange.svelte` 102, `CmdbPicker.svelte` 62, `CmdbRoute.svelte` 12), 35.8 KB of source; a Playwright file of 341 lines | `wc` |
| UI bundle | **about 10.5 KiB gzipped**, about 2 % of the 512 KiB budget (ADR-1020) and about 2.2 % of the 485 KiB `main` is at | the lazy `Cmdb` chunk measured 9.5 KiB JS and 0.25 KiB CSS gzipped in the 2026-11-19 build, when `Cmdb.svelte` was 28.4 KB; it is 30.4 KB now. The API client functions in the main chunk add under 0.5 KiB |
| Help topics | 4 topics, 4.1 KB of JSON, in the binary (not the bundle, ADR-1020 amendment) | `docs/help/topics.json` |
| Tables | 11 in `cmdb.db`: authored `ci`, `ci_key`, `ci_seen`, `pin`, `alias`, `port_alias`, `tomb`; derived `record`, `seen`, `addr`, `proposal`; plus `meta` and 13 indexes. A standby copy `cmdb-standby.db` on replicas | `crates/wrendns-store/src/cmdb.rs` |
| Store size | measured **57.7 MiB at the caps** (65,536 records, 16,384 CIs; ADR-1023). By the same rate (about 0.9 KiB a record with indexes), a home of 100 devices (about 300 records) is about 0.3 MiB and a site of 2,000 devices (about 6,000 records) about 5.3 MiB | ADR-1023, scaled |
| Memory | measured **+7.1 MiB RSS** after a bulk load at the caps, **+4.0 MiB** after a restart, the engine keeping about 2.7 MiB (ADR-1023), against the 32 MiB idle and 128 MiB loaded gates (ADR-1031) | ADR-1023 |
| Background work | its own OS thread on the designated node; a bounded sink; the `queries` adapter once a minute; the batched `last_seen` flush every 15 minutes; on standbys a `cmdb.fetch` pull task; a failover watcher (10 s); bounded eviction and retention steps | `thread.rs`, `runtime.rs`, `replication.rs` |
| Disk writes | at most 1 MiB a day per 1,000 present records (T31.2 AC 5) | T31.2 |
| Off by default | yes: `[cmdb] enabled = false` in v1.0.0 and on `main` | `wrendns-config/src/cmdb.rs` |

**What moving it out saves the node:** about 8,000 lines of production Rust and 3,900 of tests, a binary share of 0.2 to 0.5 MiB gzipped (estimate), about 10.5 KiB of the UI bundle, up to 7 MiB of RSS when the CMDB is on, a database and its standby copy, one cluster RPC, a thread and a federated read. **What the node gains back** for the feed and the registry: an estimated 1,500 to 2,000 lines (the observation producer reuses most of today's `adapters.rs`), a bounded memory ring (2 MiB by default), and nothing at all while no companion is paired.

**What shipped.** v1.0.0 (tagged 2026-11-25) contains the T31.2 CMDB, off by default, and its release notes list "an inventory and a CMDB". So installations can hold a `cmdb.db` today, and the move needs a migration (section 2.4).

## 2. The split

### 2.1 What stays on the node

| Kept on the node | What it is | Who uses it |
|---|---|---|
| **The network inventory** (M25, `inventory.json`, keyed by MAC, ADR-910) | unchanged: up to 4,096 MAC entries and 1,024 address-only entries, ranked names, bindings, findings | Clients → Discovered, network utilisation, the discovery MCP tools, identity certainty, device identification (OBS-025), the map, the Shadow AI export's presence spans |
| **The minimal device registry** (section 2.2) | one entry per configured device: a stable device ID, its device keys, its group, its name, owner and location override, its last seen | client matching and group policy (on the answer path), the query log and the map's names, roaming keys (T36.8), the cloud view (ADR-1063), the Shadow AI export (ADR-1060), the quiet-device alert |
| **The router, SNMP, Home Assistant and import reads** | unchanged; the pollers stay on the node `[discovery]` designates and stay read-only | the inventory, locations (DSC-909), dynamic DNS (ADR-1083) |
| **The observation feed** (section 3) | a producer on the CMDB's own thread (today's `wrendns-cmdb` OS thread, `cmdb/thread.rs`, which runs even when discovery is off and stays when the rest of the CMDB leaves; wording corrected 2026-11-30, it said "the inventory thread"), a bounded memory ring, a read API, and the route that relays the companion's alerts (section 7.2) | the companion, only when one is paired |

Nothing on the node's DNS path reads a CMDB value today (DSC-901; `dsc_901_no_policy_code_reads_the_cmdb`), and the location of a device already comes from configuration and router reads, not the CMDB (DSC-909, ADR-1096). So no DNS feature loses an input when the CMDB leaves.

### 2.2 The minimal device registry

The registry is the node's own record of the devices a person configured. It works with no companion installed, on every full member (it is shared configuration), and on resolver pods through the compiled snapshot, because the key-to-device-to-group binding decides which group's policy a query gets.

| Field | Where it is stored | Authoritative side | Notes |
|---|---|---|---|
| `id` (opaque device ID) | `[[client]] id`, shared configuration | **node**, minted once, never reissued | section 2.3 |
| `name` (display name) | `[[client]] name` (exists) | **node** | the name in DNS and policy, as today |
| `groups` | `[[client]] groups` (exists) | **node** | decides policy; the companion never writes it |
| `kind` (device class) | `[[client]] kind` (exists, OBS-025) | **node** | a configured kind wins over every guess |
| `location` (override) | `[[client]] location` (exists, DSC-910) | **node** | |
| `owner` | new `[[client]] owner`, a person's name set by hand | **node** | what ADR-1060 calls "the CMDB owner"; hashed at privacy level 1 like names |
| device keys: key ID, label, managed-profile flag | `[[client]] keys` (T36.8), secret parts in the stored secrets | **node** | the label stays on the node and is never synced; the key is never sent anywhere (ADR-1050 point 5) |
| last seen, per device key and per device | node-managed state on the primary, merged from members through the federated read every 5 minutes, flushed at most every 15 minutes | **node** | feeds the quiet-device alert |
| CMDB hint: `uid`, confirmed name, confirmed class, time | node-managed state, one row per registry entry at most | **companion** (written back) | display only; never a DNS name, a matcher or a group (DSC-901) |

**The quiet-device alert** (`device_quiet`): a registry device none of whose keys or matchers was seen for `quiet_after_hours` (default 24, 1 to 720) raises one event through the node's own alert destinations (ADR-984), and a resolved event when it is seen again. It runs on the primary, needs no companion, and follows ADR-102 (off at privacy level 1 and above, like the new-device alert).

**When the companion is absent, stale or disagrees.** Absent: the registry is complete without it and every DNS, policy, cloud and export feature works; the CMDB hint is empty and the UI shows the configured name. Stale (the hint is older than 7 days, or the companion has not pulled for 24 hours): the hint is shown marked stale and is never removed by time. Disagrees (the companion's confirmed name or class differs from the configured one): the configured value wins everywhere; the device panel shows the companion's value beside it with "from the CMDB" and a button that copies it into the configuration (an audited write by a person). The companion never writes configuration.

**Write-back.** `PUT /api/v1/clients/{id}/cmdb-hint` (path changed 2026-11-30 from `/api/v1/devices/{id}/cmdb-hint`, a prefix with no routes, to the `/api/v1/clients/{id}` family that exists and that T42.1 makes take the registry ID; see the Proposed note of section 11) with `{uid, name, class}` (name at most 64 bytes after DSC-015 cleaning, class from the closed list), scope `cmdb:writeback` (Operator role; in no default or wildcard grant). The node keeps at most one hint per registry entry, so the table is bounded by the registry. A hint for an ID the registry does not hold is refused with 404.

**Who uses which field.**

| Feature | Fields it reads |
|---|---|
| Client matching and group policy (answer path) | `id`, matchers, keys, `groups` |
| Query log, Clients, the map, Explain | `name`, else the CMDB hint's name, else the inventory's ranked name (today's order with one display-only step added after the configured name) |
| Roaming relay and the cloud resolver (T36.8, ADR-1064) | `id`, key IDs, DoT labels, `groups` |
| Cloud view (ADR-1063) | `id`, `name`, key IDs |
| Shadow AI export (ADR-1060) | see "What the hosted service relies on" |
| Quiet-device alert | `id`, `name`, last seen |

### 2.3 The device ID, and how it relates to the companion's uid

**Today** there is no device ID in `[[client]]`. The only opaque device identifier in the product is the CMDB CI id, `ci_<32 hex>` (a random 128-bit value, ADR-1004 §2, `cmdb/model.rs` `new_ci_id`), and the hosted records anchor to it: T36.8 anchors device keys "to the CMDB device", and the Shadow AI pseudonym is "a keyed hash of the node's stable device key, the CMDB CI id, else the MAC, else the address" (`docs/design/shadow-ai.md`). None of T36.8, T36.16 and T37.2 is built, so no device ID has yet left a node.

**The rule.** The registry `id` matches `^(ci|dev)_[0-9a-f]{32}$` and is opaque: no consumer may read meaning into it.

1. On the upgrade that adds `[[client]] id`, every configured device whose MAC matcher selects a device CI in an existing `cmdb.db` takes **that CI's id verbatim**. Every other configured device gets a new `dev_<32 hex>`. The node writes the IDs of API-managed clients into their managed rows; for a client defined in a file with no `id`, the node keeps a node-managed map from the entry's name to its minted ID (replicated), and the UI offers the line to add to the file. A renamed file entry with no `id` is a new device, and the UI says so before the rename is applied.
**The exact form.** Two prefixes only: `ci_` (3 characters) or `dev_` (4 characters), then exactly 32 lowercase hexadecimal characters (`[0-9a-f]`). The length is therefore fixed per prefix: 35 characters for `ci_`, 36 for `dev_`, so at most 36 in all. The whole string uses only the characters `[a-z0-9_]`. An ID is never reissued. Anything that carries it (the cloud view and export formats of T36.16 and T37.2) treats it as an opaque string of at most 36 characters from `[a-z0-9_]`; a receiver validates it as untrusted input and never parses it or reads meaning into the prefix.

2. An ID is minted once and never reissued, never derived from a MAC, and survives a rename, a MAC change, a group change and the move of the CMDB out of the node.
3. The node's ID and the companion's uid are **separate keys joined by one crosswalk row** in the companion: `(uid; source system wrendns_registry, instance <cluster id>, record id <device id>; authoritative for identity)`. For migrated devices the two strings start out equal, because both come from the same CI id; that is a consequence of the migration, not a shared key, and nothing may rely on it. A merge or split in the companion moves the crosswalk row and rewrites the hint's `uid`; the node's ID never changes. Neither side can reissue the other's key.
4. Two registry devices are two devices. When both crosswalk rows land on one CI, the companion does not merge them: it raises a review item "two configured devices look like one", which a person resolves on the node (by removing one of the clients), never in the companion.

### 2.4 What moves to the companion

Everything else in `crates/wrendns/src/cmdb/`, `wrendns-store/src/cmdb.rs`, `wrendns-api/src/cmdb_api.rs` and `wrendns-config/src/cmdb.rs`: reconciliation, the CI store, manual link, unlink, merge and split, proposals, the replication RPC `cmdb.fetch` and the standby copy, the `[cmdb]` settings kind, the CMDB health reasons, the federated delegations of the CMDB routes (the `cmdb_*` methods in `federated.rs`; there is no `Read::Cmdb` variant, which T31.5 had planned and never built; corrected 2026-11-30), the `/api/v1/cmdb/*` routes, the CMDB page and its four help topics, and the planned T31.3 to T31.7 work. `adapters.rs`, which turns inventory observations into records, stays as the source of the producer's reads; the producer rebuilds what it hands over into section 3.1's records (today's `Record` in `cmdb/model.rs` is a source, a key, a kind and an attribute map, so most of section 3.1's fields are new: a rework, not a rename; noted 2026-11-30). The `[cmdb]` section of the configuration keeps a stub after the move, because every configuration struct refuses unknown fields (`deny_unknown_fields`, OPS-005): `wrendns-config/src/cmdb.rs` shrinks to a stub that accepts the old table and ignores it with a warning (noted 2026-11-30).

**Migration of an installation that holds CMDB data.**

*(Owner decision 2026-11-30, decision 9 above: release N is the first stable release in which the companion has matching, quarantine, the review queue and its first pages, that is the one that ships T31.12, not the one that ships T31.11; the export and the registry IDs may ship earlier, with the feed.)*

1. Release N (the first with the companion) keeps the node's CMDB working and adds `GET /api/v1/cmdb/export` (admin only, an `ops:cmdb_export` scope for the companion's token; JSON lines of the authored tables and the present derived records, paged, with the schema version). The companion's first start against a node that answers it imports the CI ids as uids, the keys as crosswalk rows (`method = migrated`), the manual links and unlinks as decisions, the aliases as **permanent** aliases, and the port aliases. The registry IDs of section 2.3 are assigned in the same release.
2. Release N+1 removes the CMDB from the node. On start it renames `cmdb.db` to `cmdb.db.retired` (kept for one more release so a late import still works through `wrendns cmdb-export --file`), ignores a `[cmdb]` section with a warning naming the companion, and answers `/api/v1/cmdb/*` with 410 and a link to the companion for one release.
3. An installation that never turned the CMDB on (the default) has nothing to migrate; it gets registry IDs and nothing else.

**The export's format, `wrendns.cmdb-export/1`** *(written 2026-12-18 by T31.11b, which built the companion's side; Proposed, ADR-1118 note (aa); T31.9c builds the node's side to it).* `GET /api/v1/cmdb/export?after=<token>` answers `200` with `Content-Type: application/x-ndjson`, one JSON object a line. Every page starts with a **header** line, `{"type": "header", "schema": "wrendns.cmdb-export/1", "cmdb_schema": <the count of cmdb.db's migrations>, "node": "<cluster id or node name>"}`, and ends with an **end** line, `{"type": "end", "next": "<token>" | null, "lines": <data lines on the page>}`; `next` is null on the last page, whose end line also carries `"omitted": <rows left out, see below>`. A page token is opaque to the companion (ASCII, at most 2,048 bytes; the node writes `<section>` or `<section>.<hex>[.<hex>...]`: the section and, as the hex of its UTF-8, each part of the primary key of the last row read). The node pages by that key, not by an offset: a row added or removed between two pages makes no other row repeat or go missing, and a row added behind the key shows in the next export. The data lines, each with its `type`:

| `type` | Fields | From | Becomes in the companion |
|---|---|---|---|
| `ci` | `id` (`ci_<32 hex>`), `ty`, `kind`, `name`, `parent`, `first_seen` (ms) | `ci` | a CI whose uid is `id` verbatim, category `ty`, class `kind` |
| `key` | `ci`, `kind` (`mac`, `serial`, `devkey`, `recdev`, ...), `value` | `ci_key` | identity values of that CI (`ci_ident`). A `recdev` key (the CI a keyless record made for itself) has the record's identity as its value, `<source_system>␟<source_instance>␟<source_record_id>`, see the rules below |
| `record` | `ci` (the record's device CI, else its interface CI), `source_system`, `source_instance`, `source_record_id` (as the feed of section 3.1 writes them at privacy level 0), `first_seen`, `last_seen` | each present `record` with a CI | a crosswalk row, method `migrated` |
| `pin` | `kind`, `a`, `b`, `at`, `by`, `reason`, and `record` (the three fields above) for `rec_device` and `rec_never`; `a` of those two is the record's identity as for a `recdev` key; `b` is a uid, or `*` for a `rec_never` pin that names no device | `pin` | a decision: `link` (`rec_device`, and the record's crosswalk row goes to `b`), `unlink` (`rec_never`; with `b` = `*` an `unlink` with no uid: the record never joins any device), `pin` for every other kind (kept for T31.12) |
| `alias` | `old`, `new`, `until` | `alias` | a **permanent** alias `old` to `new` (`until` is kept in the decision only) |
| `port_alias` | `device`, `source`, `raw`, `port`, `learned` | `port_alias` | a decision `port_alias` (kept for T31.12) |

**What a line may hold** *(written 2026-12-18 by T31.9c; Proposed, ADR-1118 note (aa))*. A text field is non-empty (a name that is empty is left out of its line), at most 512 bytes and holds **no control character**; a `type`, `ty`, `kind` and key `kind` is `[a-z0-9_-]`, at most 64 bytes, and a `source_system` is one of the observation format's or `external_<name>`. The node keeps its lines inside those limits: a control character in a name, a note or a port text becomes U+FFFD, a text over 512 bytes is cut at 512 (on a character boundary), an upper case letter in a kind is lower case, and a source kind the observation format does not list is `external_<kind>`. A record's identity inside a key or a pin is its three fields joined by U+241F (the printable symbol of the unit separator, never U+001F), each field with `%` as `%25` and U+241F as `%E2%90%9F`; the node's stored form (`source` U+001F `key`) never reaches a line. A row whose key text is empty or longer than 255 bytes (511 for a pin's `a`) is left out of the export, and the last page's `omitted` counts those rows; such a key could not be an identity the reader takes, and it keeps every page token short. The reader's limits are the same: it refuses a control character in any of those texts, which is how a node that wrote one is found.

The companion refuses, before it writes anything: a header whose `schema` is not `wrendns.cmdb-export/1` (on any page), a line of a `type` the format does not have (so a newer node's table is never dropped without a word), a page without its end line, a uid that is not `ci_<32 hex>` (a `rec_never` pin's `b` may be `*`), a page token over 2,048 bytes, a line over 64 KiB, more than 500,000 lines or 10,000 pages. It reads every page, then applies the whole export in one transaction; every row is written once, so a second run changes nothing. A record the companion already links to another uid is left alone and counted as a conflict. Every row the import writes is also a decision with the method `migrated`, so `wrendns-cmdb rebuild` keeps it. The companion runs the import at its first start against a node that answers the route, before its pull loop mints anything, and on `wrendns-cmdb import-node` (`--file` reads a saved export: the pages one after another, as `wrendns cmdb-export --file` of step 2 writes them).

## 3. The interface: observations (Contract A, adapted)

### 3.1 The observation record, `wrendns.observation/1`

One record per source, per source record, per observation window. JSON on the wire (gzip when the client asks), field names as below.

| Field | Type | Rule |
|---|---|---|
| `schema` | string | `wrendns.observation/1` |
| `obs_id` | 32 hex | the first 128 bits of SHA-256 over `source_system`, `source_instance`, `source_record_id` and `observed_at`, NUL-separated; the same observation sent twice has the same id |
| `source_system` | `[a-z0-9_]{1,32}` | `unifi`, `opnsense`, `home_assistant`, `snmp`, `neighbor`, `lease`, `mdns`, `queries`, `import`, `config`, `cluster`, `k8s`, `wrendns_registry`, `wren_app` (the Wren desktop app's device report, DSC-922; added 2026-11-30), `manual`, or `external_<name>` for a source that is not a WrenDNS node |
| `source_instance` | string, at most 128 B | `<cluster id>/<router, agent or import id>`, so two routers of one kind never share a namespace |
| `collector` | string | the node ID that produced it (or the external collector's name); a standalone node's ID is its name, hashed at privacy level 1 (ADR-1118 note (m) item (54)) |
| `source_record_id` | string, at most 255 B | the source's own key: a UniFi infrastructure `_id`, a UniFi client's MAC, a Home Assistant device id, `<agent>|<ifIndex>`, `<import id>|<row>`, a registry device ID |
| `observed_at`, `ingested_at` | integer, Unix ms, UTC | `ingested_at` is set by the companion |
| `window` | integer, Unix s | the start of the observation window (section 6.1) |
| `kind` | `full`, `seen`, `gone` | `seen`: present and unchanged since `body_hash`; `gone`: absent after two complete batches (ADR-924) |
| `body_hash` | 16 hex | a hash of the normalised fields (not the raw record), so a `seen` refers to a body the companion already has |
| `location` | slug or null | the `[[location]]` whose networks hold the record's current class 1 to 3 address, stamped by the node; null when none or more than one |
| `ci_category`, `ci_class` | strings | category `device`, `interface`, `network`, `node`, `service`, `upstream`; class from section 5.6 |
| `name` | string, at most 255 B | DSC-015 cleaned |
| `name_kind` | string or null | what the name is (added 2026-11-30): the inventory's name kinds of ADR-910 (`client_name`, `ha_user`, `router_alias`, `ha_integration`, `mdns`, `snmp`, `import`, `history`, as `NameKind` in `discovery/inventory.rs` writes them), DSC-925's `local_record` and `dns_ptr` once T44.0 adds them, and `device_report` for a `wren_app` host name; `[a-z0-9_]{1,32}`; a reader that does not know a value reads it as unknown; null when the record has no name |
| `serials` | array, at most 64 | each `{value, rank, role}`: `value` upper case, A to Z and 0 to 9 only; `rank` `identity` or `asset`; `role` `chassis`, `stack`, `member`, `module`, `unknown` |
| `stack_id` | string or null | a stack-level identifier where the platform gives one (section 5.3) |
| `macs` | array of 12 lower hex, at most 256 | normalised, no separators |
| `addresses` | array of `{ip, class}`, at most 16 | canonical text; class 1 to 5 as ADR-910; **never an identifier** |
| `fqdn` | string or null | lower case, A-labels, no trailing dot, at most 253 B |
| `manufacturer`, `model`, `device_type`, `os_name`, `os_version`, `firmware` | strings, at most 128 B | |
| `cpu_count`, `ram_mib`, `disk_gib` | integers or null | where known |
| `status` | `OPERATIONAL`, `NON_OPERATIONAL`, `UNKNOWN` | mapped per source (a UniFi `state` of 1 is operational, a Home Assistant `unavailable` is non-operational, a lease with no reachability information is unknown) |
| `last_seen`, `disconnected_at` | integers, Unix ms, or null | as the source says them |
| `assigned_to`, `used_by` | strings, at most 128 B | the registry `owner` is `assigned_to` |
| `parent` | `{source_record_id, relation}` or null | relation `contained_in` (a module in a chassis, a member in a stack), `connected_to` (a client on a port), `runs_on` |
| `stable_keys` | array of `{kind, value}`, at most 8 | Home Assistant device id, UniFi infrastructure id, the SNMP agent key; never a UniFi client `_id` |
| `port` | string or null | the normalised port id (`docs/design/cmdb.md`, Port identity) |
| `attrs` | object, at most 24 entries | the catalog attributes (`vlan`, `network`, `ap`, LLDP neighbours); values at most 255 B |
| `raw` | JSON object | the source's record as it said it, after redaction (section 3.2) |

**Normalisation** is one library (`wrendns-observation`, section 8.3), used by the node and the companion, so a record from an external system is normalised by the same code:

- **Serial:** upper case, every character that is not A to Z or 0 to 9 removed. Refused (stored as null with `serial_refused` in `attrs`): fewer than 4 characters, one character repeated, all zeros, and a short list of known placeholders (`NONE`, `NA`, `DEFAULT`, `UNKNOWN`, `TOBEFILLEDBYOEM`, `0123456789`, `123456789`, `SYSTEMSERIALNUMBER`, `CHASSISSERIALNUMBER`; added 2026-12-01 on the owner's decision: `DEFAULTSTRING`, `NOTSPECIFIED`, `NULL`, `1234567890`). A placeholder is refused only when the whole normalised serial equals an entry; a serial that merely contains one (`NULL1234`, `12345678901`) is kept. The list is data in the library.
- **MAC:** 12 lower hex, separators removed. Refused: all zeros, all ones, the multicast bit set, and the VRRP, HSRP and GLBP virtual ranges (`00005e0001xx`, `00005e0002xx`, `00000c07acxx`; added 2026-12-01 on the owner's decision, from Cisco's documented virtual MAC formats: HSRP version 2 `00000c9ff...` (`00:00:0c:9f:f0:00` to `00:00:0c:9f:ff:ff`), HSRP for IPv6 `000573a00...` (`00:05:73:a0:00:00` to `00:05:73:a0:0f:ff`) and GLBP `0007b400xxxx` (`00:07:b4:00:00:00` to `00:07:b4:00:ff:ff`, every group, the format `0007.b400.XXYY` with `XX` the group and `YY` the forwarder)). The locally administered bit is kept and read by matching (section 5.4).
- **FQDN:** lower case, IDNA A-labels, trailing dot removed, at most 253 bytes, at least two labels; a `.local` mDNS name is a `name`, not an FQDN.
- **Times:** UTC milliseconds. **Strings:** DSC-015 (cut, control characters stripped).

**The Wren desktop app's report (`wren_app`; owner decision 2026-11-30).** A device report of DSC-922 is sent as an observation with `source_system = "wren_app"`, `source_instance = <cluster id>/<link id>` and `source_record_id` the registry device ID. It is a claimed observation: the **lowest rank** of every source for every attribute, never authoritative for identity (section 4.2), and its `serial` is always `asset` rank, never `identity` (section 5.2), whatever the app says. Its host name carries `name_kind = "device_report"`. It never adds a matcher, moves a device or changes a DNS answer (DSC-922 stands).

*(Added 2026-11-30 after review; Proposed, the planner's reading of "lowest rank", section 11.)* **It takes no part in matching.** A `wren_app` record is linked only to the CI that the `wrendns_registry` record with the same registry device ID is linked to; while that CI does not exist, it waits. It never mints a CI, never goes through steps 2 to 5 of section 5.1 and never proposes a merge. Its MACs, serials, name and addresses are never added to a CI's MAC set (`C`, section 5.4) or identity evidence, never count as a shared MAC and are never an `IdentityEvidence` input (section 5.9). A claimed MAC or serial that another CI holds raises a review item "claimed by the app", never a link or a quarantine of the other record (the node's own conflict finding of DSC-922 stays). **What it carries:** only `hostName` (as `name`, kind `device_report`), `os` (as `os_name`), `appVersion` (in `attrs`), `serial` (asset rank) and the adapters' MACs and addresses; no `fqdn` and no `stable_keys`. The report's `resolvers`, its encrypted-DNS state and every `server` never leave the node, in the record or in `raw`; its raw record is the same fields and nothing else. At privacy level 1 the host name is hashed in `name` and in `raw`, and the serial is left out. In the companion a `wren_app` record's values and raw record are shown to Operator and Admin only, and a Viewer sees only that a report exists and its time (as DSC-922 has it on the node); they are marked "claimed by the app", are left out of the companion's support output by default, and are never sent to the cloud or shown through a relayed view. The producer (T31.9b) sends it for each stored report once T42.7 has built the report.

**Fields reserved for later tasks.** `outbound` (a correction the node sent to a source) and `echo_of` (a value that repeats such a correction) are optional fields that T44.4 adds within this major version (section 3.4; ADR-1126 point 12). The window rule for records that carry `outbound` is fixed now (section 6.1).

### 3.2 The raw record

The raw record is kept so the data can be rebuilt and a person can see exactly what a source said. The node redacts it before it leaves: credentials and session tokens never (the same redaction as support packages, `redact.rs`), and at privacy level 1 names are hashed as the inventory's are (a `wren_app` raw record holds only the fields section 3.1 lists, with its host name hashed and its serial left out at level 1; added 2026-11-30). It is capped at **16 KiB** after redaction; past that the largest fields that are not identity fields are dropped first and `raw_truncated: true` is set. It is sent only with `kind = full`; a `seen` carries no raw record.

### 3.3 Delivery: the companion pulls

**Decided: pull** (section 11, question 3). The companion reads `GET /api/v1/observations?after=<epoch>.<seq>&limit=500` (at most 500 items and 1 MiB a page) and gets `{producer, epoch, floor, next, items}`. It pulls every 60 seconds and at once while `next` has more.

- **Producer.** Observations are made where the sources are read: on the node `[discovery]` designates (the named node, else the primary or the standalone node; never a resolver pod or a witness), even when discovery itself is off, as the CMDB runs today. The request may go to any node: a node that is not the producer forwards it (a federated read, N−1 safe, "unknown call" on an older node). `config` and `cluster` observations come from the producer's live configuration.
- **The ring.** The producer keeps observations in a **memory ring** of `[cmdb_feed] ring_mib` (default 2, 1 to 16). Unchanged records are `seen` entries of about 80 bytes; only changed records carry a body. The ring never blocks the producer and never grows: when it is full the oldest entries go, the floor moves and `wrendns_cmdb_feed_dropped_total` counts them. Nothing is written to disk on the node.
- **Gaps.** A cursor below the floor, or of another epoch (a restart, a failover, a new producer), is answered 410 with `snapshot_required`. The companion then pages `GET /api/v1/observations/snapshot` (the latest observation of every present source record, rebuilt from the inventory and the latest reads the node already holds in memory, so it needs no extra state) and resumes from the snapshot's cursor. The companion marks records it does not see in a complete snapshot as `gone` only after a second complete snapshot or batch, as ADR-924 does.
- **Companion down.** The node keeps answering DNS, keeps its ring at its size and loses nothing it needs; when the companion returns it resumes or takes a snapshot. The node shows "CMDB companion last pulled <time>" on its status page and raises one health reason (never a DNS one) after 24 hours without a pull from a paired companion.
- **Off.** With no companion paired (`[cmdb_feed] enabled = false`, the default) the producer does not run and the ring holds nothing.
- **Status** (owner decision 2026-11-30). `GET /api/v1/observations/status` (scope `cmdb:observe`) answers the producer, its epoch and floor, the ring's size and fill, the schema versions served, the last pull, and the node's **privacy level** (`privacy_level`, 0 to 3, from `telemetry.qlog.privacy_level`), so the companion can show what the node hashes or withholds.
- **Privacy.** ADR-1005 §12 still applies to the feed (ADR-1118 replaced only its §1, §2, §6, §7 and §11): at level 1 names in observations and raw records are hashed as the inventory's are (section 3.2) and the `queries` source is still read; at level 2 and above `[cmdb_feed] enabled = true` is a validation error, as `[cmdb] enabled = true` is today (`wrendns-config/src/cmdb.rs`), and `queries` is never read. *(The feed's reading of §12 is the planner's, 2026-11-30; see the Proposed note of section 11.)*

**Authentication.** A node API token whose owner is at least Operator, with the new scope `cmdb:observe` (read observations and snapshots) and, if write-back is wanted, `cmdb:writeback`. Neither is in `DEFAULT_SCOPES` or any wildcard, as for `cmdb:read` today (ADR-1005 §9). The companion keeps the token as its own secret. Every pull is counted per token; the node's existing per-token rate limit applies.

**Alternative: push.** The node posts batches to the companion. Rejected as the default: the node would need the companion's address, a credential for it, a retry buffer and a connection it starts, and a slow companion would push back on the node. Pull keeps every choice of pace on the companion and every limit on the node.

### 3.4 Versioning

The `schema` names a major version. Within a major version, fields are only added, and an unknown field is kept in the raw store and ignored by matching. A new major version is a new value of `schema` served on the same path when the companion asks for it (`Accept-Schema: wrendns.observation/2`); a node serves its current and its previous major version for at least one minor release. The companion lists the versions it reads in `GET /api/v1/status` of its own API, and refuses, with a visible reason, a node that speaks only a version it does not know.

### 3.5 Sources that are not WrenDNS nodes

The companion has its own ingest, `POST /api/v1/observations` (same record, `source_system = external_<name>` or `import`), and a file import (JSON lines or CSV with a column map). An external source is configured in the companion with its instance name, whether it is authoritative for identity, the location it belongs to (or "stamped per record") and its window. The same normalisation library runs on every record, so a record from an external system meets exactly the rules a node's record meets. *(Added 2026-11-30, Proposed, section 11:)* `outbound` and `echo_of` (section 3.1) are accepted only in records pulled from a paired node's feed; on `POST /api/v1/observations` and the file import a record that carries either is refused.

## 4. Identity (Contract B)

### 4.1 The canonical uid

- **Format:** `ci_<32 hex>`, 128 random bits, as today's CI id, so migrated ids keep their value.
- **Minted** only by the companion, once per resolved CI, when an observation creates a CI (section 5.1) or a person makes one. It is stored in the crosswalk at once, so re-ingesting the same records is idempotent and a rebuild never mints a second uid for a record the crosswalk holds.
- **Never reissued** and never derived from a MAC, a serial or an address.
- **Merge** (B into A): A stays (the older uid wins unless the person picks the other); B becomes a **permanent alias** of A: every read of B answers A, with the alias shown. B's crosswalk rows move to A, and the move is a decision row. Alias chains are flattened (B into A, then A into C: B points at C).
- **Split:** the uid stays with the part the person marks as the original (by default the part that holds the identity-bearing serial or the authoritative crosswalk row); each split-off part gets a new uid. A split never reuses an alias.
- **Undoing a merge** revives B as a CI with its own uid (the alias row ends, marked `reverted`); that is the same uid for the same thing, so it is not a reissue.
- **Today's change:** aliases redirect for 90 days and then expire (`alias.until`); in the companion they are permanent.

### 4.2 The crosswalk

One table, one row per source record, never a column per source:

| Column | Meaning |
|---|---|
| `uid` | the CI |
| `source_system`, `source_instance`, `source_record_id` | unique together |
| `authoritative` | whether this source is authoritative for the CI's identity |
| `method` | `minted`, `serial`, `stack`, `mac`, `manual`, `review`, `migrated` |
| `first_seen`, `last_seen` | times |
| `state` | `active`, `gone`, `unlinked` (a person's "never match", kept so the record is not linked again) |

**Authoritative for identity** is a property of a source system for a class, set in the companion's source table with defaults: `wrendns_registry` and `manual` for every class; a router's own infrastructure record (`unifi` infrastructure id, `opnsense` for its own interfaces); `home_assistant` for the devices its registry keys; `snmp` for the agent's own chassis. Not authoritative: `lease`, `neighbor`, `mdns`, `queries`, `import` (unless its import mapping says so), `k8s` for anything but workloads, and `wren_app` for every class and with no setting that raises it (owner decision 2026-11-30; it is also the lowest-ranked source for every attribute). A crosswalk hit on an authoritative row is trusted even when the record's MAC set changed; a hit on a non-authoritative row is checked again against the record's identity attributes, and a strong disagreement goes to review instead of following the row.

### 4.3 The location crosswalk

The location is the boundary that scopes matching (section 5). Locations cannot overlap inside one installation today (a `[[location]]` CIDR that overlaps another is a validation error, `docs/design/locations.md` §2.1), but an external source does not know them, and the rule must not depend on that validation forever.

| Column | Meaning |
|---|---|
| `location` | a `[[location]]` slug |
| `source_system`, `source_instance`, `source_site_id` | the source's own name for the site (a UniFi site, an import's site column); unique together |
| `method` | `stamped` (the node put the slug on the record), `crosswalk` (a person mapped the source's site to a location once), `address` (the record's class 1 to 3 address falls in exactly one location's networks), `manual` |
| `confidence` | 0 to 100: `manual` and `stamped` 100, `crosswalk` 90, `address` 70 (40 when the address came from a VLAN-resolved range that another location's CIDR overlaps) |
| `first_seen`, `last_seen` | times |

A record whose location confidence is under 50 has no location for matching, and every step that needs a location (steps 3 to 5 below) proposes instead of merging.

## 5. Matching

### 5.1 The order

Evaluated in order for each observation; the first step that decides, decides. **Class compatibility** (section 5.6) gates every step: a match across incompatible classes goes to review. **Quarantine** (section 5.7) follows every match.

| Step | Evidence | Scope | Outcome | Test that proves it |
|---|---|---|---|---|
| 1 | crosswalk hit on source system, instance and record id | global | link (the fast path); a non-authoritative hit is re-checked (section 4.2) | `dsc_920_crosswalk_hit_is_idempotent`: the same records ingested twice give no new CI and no new crosswalk row |
| 2 | an **identity-bearing** serial, or a `stack_id` | global, within the class family | link | `dsc_920_identity_serial_links_across_sources`; `dsc_920_asset_serial_never_links` |
| 3 | MAC intersection above the strength threshold (section 5.4) | the location (section 5.5 for a device that moved) | link above the threshold, review in the band below it | `dsc_920_mac_strength_table` (every worked example in 5.4) |
| 4 | FQDN equal | the location | **propose only** (owner decision 3) | `dsc_920_fqdn_only_proposes` |
| 5 | name plus address plus location | the location | **flag only, to review**; the address is evidence for the reviewer, never a key | `dsc_920_name_and_address_flag_only` |
| — | no step decides | — | a record with a MAC, a serial or a stable key **mints a CI**; a record with none goes to **review** (owner decision 2) | `dsc_921_keyless_record_goes_to_review` |

Two candidates at one step is never a guess: the record goes to review with both. A person's manual link or unlink is a decision row that the crosswalk carries, so it wins at step 1 from then on. A `wren_app` record takes no part in these steps (section 3.1; added 2026-11-30): it is linked only through its registry device ID, and the "no step decides" row never mints a CI for it.

### 5.2 Serials: a ranked set

A record carries a set of serials, each with a rank:

- **identity-bearing**: the chassis serial of a standalone device, the base serial of a stack; the only rank used for identity;
- **asset-bearing**: module, line card, power supply and stack-member serials; kept, shown, tracked for asset changes, never used for identity.

**Never key identity on an attribute that changes at failover.** In a virtual chassis an SNMP agent often reports the active member's serial as the chassis serial, so it changes when the active member changes. Therefore for a stack the identity key is the stack-level identifier where the platform exposes one (a virtual chassis id, a stack base MAC); where it exposes none, the stack is matched by **intersection on its member serial set** (the same strength formula as MACs, section 5.4, over serials), and a change of more than half of the set in one window is a review event, not a match.

### 5.3 Which of the product's sources can give an identity-bearing serial or a stack id

| Source | Today | Proposal |
|---|---|---|
| UniFi `stat/device` | reads `serial` and the infrastructure `_id` (`reads.rs`) | `serial` is identity-bearing for UniFi infrastructure; the `_id` is a stable key, authoritative for identity in that controller. UniFi client records carry no serial |
| SNMP | reads no ENTITY-MIB and no chassis id; the agent's own interfaces share one stable key per agent (ADR-1022) | add a read-only walk of `entPhysicalClass`, `entPhysicalContainedIn` and `entPhysicalSerialNum`: a `chassis(3)` entity with no `stack(11)` parent gives the identity-bearing serial; a `stack(11)` entity's serial, when not empty, is the `stack_id`; chassis inside a stack and `module(9)` entities are asset-bearing. `lldpLocChassisId` of the MAC subtype is a candidate stack base MAC (`stack_id`) when the agent reports a `stack(11)` entity. A task in M25's poller, in the sandboxed worker, no SET; built in the feed's release (T31.9d, owner decision 2026-11-30; it was T31.13's) |
| Home Assistant | device id (a stable key); no serial read | read the registry's `serial_number` where the integration gives it, as **asset-bearing** by default (an integration may report a component's serial); a per-integration switch in the companion can raise it to identity-bearing |
| Imports | no serial column | an import column map may name a serial column and its rank; default asset-bearing |
| Registry, manual | — | a person may enter an identity-bearing serial on a CI |
| Wren desktop app (`wren_app`) | the device report's `serial` (DSC-922), claimed by the app | always asset-bearing, never identity-bearing, with no switch to raise it (owner decision 2026-11-30) |

**When no source gives one** (the common home case: phones, laptops, televisions), identity rests on the crosswalk, the stable keys and MAC strength. Step 2 simply does not apply.

### 5.4 MAC strength

Let `O` be the observation's MAC set after normalisation and `C` a candidate CI's current MAC set, both without refused MACs and without **shared** MACs (a MAC the companion sees on two or more CIs in the same window, such as a switch's base MAC on every VLAN interface). Then:

- `n = |O ∩ C|`, and **strength** `s = n / |O|`;
- **link** when `s ≥ 0.5` and `n ≥ min(|O|, 2)`;
- **review** when `0.2 ≤ s < 0.5`, or when `n = 1` and `|O| ≥ 3` (a single-MAC match against a many-MAC observation never links);
- **no candidate** when `s < 0.2`;
- two candidates that both reach a link or the review band: review.

| Case | O | Best candidate | n, s | Result |
|---|---|---|---|---|
| A phone's lease | 1 MAC | the phone's CI, same MAC | 1, 1.0 | link |
| A phone with a randomised MAC that rotated | 1 new MAC (locally administered) | none | 0 | a new CI marked `randomised` (it has a MAC, so it is not a review item), raising no `add`; if a name or FQDN also matches an existing CI, a proposal |
| A 48-port switch polled by SNMP | 50 (48 ports, base, management) | the switch's CI with the same 50 | 50, 1.0 | link |
| The same switch, one port MAC also seen in a client record | 50 | a client CI holding 1 of them | 1, 0.02 | no link to the client (and the MAC is now shared, so it stops counting) |
| A four-member stack, one member replaced | 4 member base MACs and 192 port MACs; 1 member's 49 MACs are new | the stack's CI | 147, 0.75 | link; the member serial change (1 of 4) is an asset event, not a review |
| A 24-port line card moved from chassis A to chassis B | B's 48 and the card's 24 = 72 | B: n = 48, s = 0.67; A: n = 24, s = 0.33 | link to B; A is in the review band but B already links, so the card's 24 interface CIs move to B, and its asset-bearing serial records "moved from A" |
| A laptop with Wi-Fi and Ethernet, first seen on Ethernet only | 1 | the laptop's CI with 2 MACs | 1, 1.0 | link (strength is relative to the observation, so the smaller set is enough) |

The thresholds are the companion's settings (`link_strength` 0.5, 0.3 to 0.9; `review_strength` 0.2), each with a control, and the table above is the test (`dsc_920_mac_strength_table`).

**Today's change:** a MAC selects the interface CI with no threshold (R2), and an SNMP agent's interfaces join one device by the agent key. In the companion an interface CI is still found by its exact MAC, but a **device** is joined through MACs only above the threshold.

### 5.5 The location boundary, and a device that moves

MAC matching (step 3) is scoped to the record's location, so a MAC reused in two locations (a cloned virtual machine, a lab kit) does not merge two things. A device that moves keeps its CI (DSC-910). So a **globally administered** MAC (OUI-assigned) matches across locations when the candidate CI was last seen in the other location in an earlier window and not in this one (a move); when both locations report it present in the same window, it goes to review (a clone or a shared MAC). A **locally administered** (randomised) MAC never matches across locations. This adapts the owner's boundary principle to DSC-910 and is decided (section 11, question 5).

### 5.6 Class compatibility

Classes of the `device` category: `computer` (laptops and desktops), `phone`, `tablet`, `tv`, `iot`, `camera`, `printer`, `server`, `hypervisor_host`, `virtual_machine`, `workload` (a container or Kubernetes workload), `network` (router, switch, access point, firewall), `unknown`. The other categories are their own classes: `interface` (`nic`, `port`), `network`, `node` (a WrenDNS node), `service`, `upstream`.

| Candidate CI class → / record class ↓ | same class | `unknown` | `computer`, `phone`, `tablet`, `tv`, `iot`, `camera`, `printer` (another of these) | `server` | `hypervisor_host` | `virtual_machine` | `workload` | `network` |
|---|---|---|---|---|---|---|---|---|
| `unknown` | yes | yes | yes | yes | yes | yes | yes | yes |
| a personal or IoT class | yes | yes | review (a phone that reports as a tablet is plausible, never automatic) | review | no | no | no | no |
| `server` | yes | yes | review | yes | review | no | no | review |
| `hypervisor_host` | yes | yes | no | review | yes | **no** | no | no |
| `virtual_machine` | yes | yes | no | no | **no** | yes | no | no |
| `workload` | yes | yes | no | no | no | no | yes | no |
| `network` (router, switch, access point, firewall among themselves: yes) | yes | yes | no | review | no | no | no | yes |

`no` means the match routes to review as incompatible; it never links. A guest and its hypervisor host can share a serial (some platforms pass the host's serial through) and must stay two CIs: that is the `hypervisor_host` / `virtual_machine` cell. Other categories match only their own category (`interface` with `interface`, and so on); a WrenDNS `node` is never the same CI as the device it runs on: it `runs_on` it. An `unknown` CI takes the class of the first record with a known class, and a later disagreement is a review item.

### 5.7 Quarantine

After a match at any step, if the record's identity attributes conflict with the CI's (a different identity-bearing serial, a different normalised manufacturer, a different model on a `network`, `server` or `hypervisor_host` CI), the record is **quarantined**: linked to the CI as "held", its attributes do not take part in the merged values, and the CI shows a quarantine badge. No precedence table quietly picks a winner. A reviewer can: **accept as a replacement** (the device was swapped: the identity serial changes, a MACD `change` is recorded once T31.4's successor exists), **split** (it is another device: a new uid), or **reject the record** (an unlink decision; the record will not link to this CI again). Quarantine is capped at 1,000 open records; past that the oldest stay and new ones are counted and named in the status.

**Today's change:** the union-find of ADR-1022 refuses a join that would put two serials in one group and raises a merge proposal; the companion quarantines instead, and manufacturer and model are added to the conflicting attributes.

### 5.8 The review queue

| What lands | Raised by |
|---|---|
| a record with no MAC, serial or stable key that matches no CI | owner decision 2 |
| an FQDN match (step 4) and a name-plus-address-plus-location flag (step 5) | owner decision 3 |
| a MAC strength in the review band; two candidates at any step | section 5.4 |
| a class-incompatible match | section 5.6 |
| a stack whose member set changed by more than half in one window | section 5.2 |
| a globally administered MAC present in two locations in one window | section 5.5 |
| two registry devices on one CI | section 2.3 |
| a non-authoritative crosswalk hit that the record's identity contradicts | section 4.2 |

**One item per source record and reason**: a re-observation updates the item (its last seen and its candidates), never adds one. **Address-only records** (an mDNS answer, query attribution, an address-only import row) are grouped by source kind and location into one item with a count and a bulk action (decided, section 11, question 6); the members stay listed inside it.

**What a reviewer can do:** link to a CI (a candidate or one picked by search; writes a crosswalk row with `method = review`), create a CI (mints a uid), merge or split the candidates, mark the record "not a device" (a muted crosswalk row; the record is kept and stays visible on its source's list), or dismiss (closes the item; it comes back only if the record changes). Agents may read the queue and propose an action; only a person applies one (as ADR-1005 §9).

**Limits:** 2,000 open items by default (`review_cap`, 200 to 20,000). An item whose record has not been observed for 30 days closes `expired`; an item whose condition no longer holds (the candidate went away, the record gained a key that decides) closes `withdrawn`. Past the cap, new items are counted, not stored, the status says so, and one health reason is raised in the companion. Every action is a decision row, audited with who and why.

### 5.9 IP is never an identifier, enforced in the query

The matching code takes a type `IdentityEvidence { serials, stack_id, macs, stable_keys, fqdn, name, location }` with **no address field**, and the store's candidate lookups are a fixed set of prepared statements over the crosswalk, the identity-serial, stack, MAC and FQDN indexes. Addresses are stored in `obs_addr`, which no candidate statement reads; step 5 reads the address only to show the reviewer. No setting can add an address step. Tests: a source-level test that no statement in the matching module names `obs_addr`, and `dsc_920_address_never_links` (two records with the same address and nothing else in common give two items, never one CI).

### 5.10 What changes from T31.2's behaviour

| Today (T31.2, ADR-1004, ADR-1022) | In the companion |
|---|---|
| A keyless record attaches through a class 1 to 3 address binding (ADR-923) or becomes its own `unconfirmed` device CI | it goes to the review queue; an address never attaches it (the node's inventory still merges mDNS by address for its own lists, unchanged) |
| A MAC selects the interface CI and joins a device with no threshold | a device is joined only above the MAC strength threshold; exact MAC still finds the interface CI |
| One `serial` attribute; any serial joins (R3) | a ranked serial set; only identity-bearing serials and stack ids join |
| The SNMP agent's interfaces share one key per agent (R4) | kept as a stable key scoped to the agent, authoritative for the agent's own chassis only |
| Hostname plus network proposes (R5) | kept as step 5 (flag to review) and FQDN added as step 4 (propose) |
| Two serials in one group: the join is refused and a merge proposal raised | quarantine, with manufacturer and model added |
| Merge proposals are MACD `change` records (planned in T31.4) | they are review items |
| Aliases redirect for 90 days | aliases are permanent |
| No class check except serial and key scopes | the class compatibility table gates every step |
| A source record is written only when its hash changes; `last_seen` is batched | one observation per record per window, stored compactly (section 6) |
| The CMDB runs inside the node on the designated node, replicated by `cmdb.fetch` | the companion is one program with its own store and backup; the node only produces observations |
| A 16,384-CI cap that evicts unconfirmed CIs | no unconfirmed CIs; caps in section 8.4 |
| T31.7 made the CMDB name what the UI shows, on by default | the node's registry names devices; the companion's confirmed name is a display-only hint (section 2.2) |
| ADR-1083's dynamic DNS writer is "the node that runs the CMDB" | the node `[discovery]` designates (the WAN address is a router read, `docs/design/locations.md` §4.6) |

## 6. Storage in the companion

### 6.1 The observation window

The owner's contract keeps one observation per source record per window; the node's design writes only on change to spare an SD card. Both hold:

- The **window** is 1 hour by default (`window_minutes`, 15 to 1,440; decided, section 11, question 7).
- Every source record present in a window has **one window row** (`obs_window`: obs id, record ref, window, kind, body ref, observed and ingested times; about 40 bytes). A later observation in the same window replaces it, **except a record that carries `outbound`** (owner decision 2026-11-30): each outbound correction of a record is kept, so two corrections of one record within one window never merge. *(The planner's detail, Proposed 2026-11-30, section 11:)* each such record keeps a window row of its own, keyed by its `obs_id`, and so does an undo of a correction (ADR-1126); a later ordinary observation of that record in the same window replaces only the ordinary row; at most 64 outbound rows are kept per source record per window (the node's own write limits of DSC-923 stay far below it), and past that they are counted, not stored; and `outbound` and `echo_of` are accepted only in records pulled from a paired node's feed (section 3.5).
- The **body** is stored once per distinct content (`obs_body`, keyed by `body_hash`, zstd-compressed, normalised fields plus the raw record). An unchanged record's window row points at the body it already has, so a stable network writes about 40 bytes per record per hour.
- **Compaction:** after 7 days, runs of window rows with the same body are collapsed into one `obs_run` row (record, body, first window, last window, count). A run still answers "what did this source say in window W" exactly, so the one-per-window property is kept in a smaller form.
- Writes are one transaction per pull page, so the companion on a Pi writes in a few batches an hour.

### 6.2 Tables

| Table | Kind | What |
|---|---|---|
| `obs_window` | append-only, compacted after 7 days | one row per record per window |
| `obs_run` | append-only | compacted runs |
| `obs_body` | append-only, content-addressed | distinct bodies with the raw record |
| `obs_addr` | derived | addresses per body, for display and search only |
| `source_record` | latest state | one row per source record: its latest body, first and last seen, state |
| `ci` | latest state | uid, category, class, name, state (`active`, `retired`), created |
| `ci_alias` | append-only, permanent | alias uid to uid, when, by whom, the decision |
| `xwalk` | latest state; every change is also a decision row | section 4.2 |
| `site_xwalk` | latest state | section 4.3 |
| `ci_ident` | derived index | identity serials, stack ids, MACs, FQDN per CI; rebuilt from the crosswalk and bodies |
| `review`, `quarantine` | latest state | open and closed items, with their members |
| `decision` | append-only, authored | every human or rule decision: link, unlink, merge, split, review and quarantine resolutions, pins |
| later: `precedence`, `attr_pin`, `mute` (T31.14), `macd`, `macd_event`, `history` (T31.15) | authored | as `docs/design/cmdb.md` |

### 6.3 Retention and sizes

Defaults: window rows 7 days before compaction; runs 400 days; bodies kept while a window row or run refers to them, and changed bodies at least 90 days (decided, section 11, question 8); decisions, aliases and MACD kept for good (MACD as ADR-1005: 365 days, cap 10,000). A disk cap (`max_disk_mib`, default 1,024) compacts and then drops the oldest runs first, never a decision or an alias.

Estimates (3 source records a device, 1-hour window, 5 % of records changing a day, 1 KiB a compressed body, 40 B a window row, 60 B a run, indexes doubling the row cost):

| | Home, 100 devices | Site, 2,000 devices |
|---|---|---|
| Source records | 300 | 6,000 |
| Window rows a day | 7,200 (about 0.3 MiB) | 144,000 (about 5.5 MiB) |
| 7 days of window rows, with indexes | about 4 MiB | about 77 MiB |
| Bodies, 90 days of changes | 1,350 (about 1.3 MiB) | 27,000 (about 26 MiB) |
| Runs, 400 days | about 0.5 MiB | about 10 MiB |
| CIs, crosswalk, decisions, review | under 1 MiB | about 8 MiB |
| **Total** | **about 7 MiB** | **about 120 MiB** |
| Written a day | about 0.6 MiB | about 11 MiB |

These are estimates from the assumptions above; the companion's first build measures them (T31.11 AC).

### 6.4 History, backup and restore

- **History** of merged values is T31.15's (catalog rows marked History in `docs/design/cmdb.md`, which puts value history with MACD; T31.4's criterion 10, which T31.15 takes over, tests it; section 6.2's table says the same). *(Corrected 2026-11-30: this line said T31.14's, against section 6.2.)*
- **Backup:** `wrendns-cmdb backup` writes the authored tables (`decision`, `ci_alias`, `xwalk` and `site_xwalk` manual rows, MACD, precedence, manual values) and, with `--with-observations`, the bodies and runs. The data identifies people's devices (ADR-1005 §7), so a backup is always encrypted with a passphrase; there is no unencrypted form. The node's own backup no longer carries CMDB data (T31.6 step 6 is no longer needed on the node).
- **Restore** loads the authored tables and then either the observations in the backup or a fresh snapshot from the node.
- **Built (T31.11b, 2026-12-18; the details are Proposed, ADR-1118 note (ab)):** `wrendns-cmdb backup --output F [--with-observations]` and `wrendns-cmdb restore --file F [--force] [--snapshot]`. The file is the line `WRENDNS-CMDB-BACKUP`, one line of header JSON (format, version, the key derivation, the cipher, the nonce, whether observations are in it, the store's schema) and the ciphertext. The construction is the node's own backup's (`wrendns backup`, ADR-903 section 8): Argon2id v1.3 (m = 19 MiB, t = 2, p = 1, a 16-byte random salt; restore runs at most 256 MiB, 10 passes and 8 lanes), ChaCha20-Poly1305 with a 12-byte random nonce, the two header lines as associated data, so a changed header fails like a wrong passphrase. The plaintext is the tables as JSON lines, zstd-compressed. Authored rows: `decision`, `ci_alias`, the crosswalk rows not minted by the system, the location crosswalk rows `manual` and `crosswalk`, and the `meta` keys of an accepted tenant and of the import; with observations also `source_record`, `obs_body`, `obs_addr`, `obs_window`, `obs_run` and `body_alias`. The passphrase (at least 12 characters) comes from `--passphrase-file`, `--passphrase-stdin`, `WRENDNS_CMDB_BACKUP_PASSPHRASE` or the terminal (echo off), never an argument. Restore checks the whole file first, refuses a store that is not empty unless `--force`, loads the tables, rebuilds the derived ones (section 6.5) and leaves the pull cursor empty, so a backup without observations is completed by a fresh snapshot at the next pull (`--snapshot` takes it at once). *(Review fix 2026-12-18: the cursor is emptied for a backup with observations too. The backup carries no cursor, and one left in the store from before the restore is not the backup's, so continuing from it would skip or replay the node's records against the wrong state; the fresh snapshot joins the restored records by their crosswalk rows. Their miss counts start again and the snapshot number continues past theirs, so no restored record is marked gone before two snapshots after the restore have missed it.)* The file is written owner-only (0600).

### 6.5 Rebuild

`wrendns-cmdb rebuild` empties every derived and latest-state table and replays the retained observations in `(window, observed_at, obs_id)` order through matching, with the decision log applied at the times it was written. Because uids come from the crosswalk and a rebuild never mints a uid for a record the crosswalk holds, the rebuilt CIs carry the same uids. Test: `dsc_920_rebuild_gives_the_same_crosswalk` (ingest a generated history, record the crosswalk and aliases, rebuild, compare), and the property test of T31.2 kept: the same observations in any order give the same links.

## 7. The companion's pages, API, MCP tools and roles

### 7.1 Pages

Its own UI, built from the same Svelte components and brand tokens (copied at build time from `ui/src/lib`, not a runtime dependency), with its own budget (section 8.4):

- **CIs:** a list with server-side sort and filter (category, class, location, source, state, badges: quarantine, review, conflict, fallback, open MACD), search by name, uid, MAC, serial, FQDN or key (an address finds records, shown as records, never as a key), cursor pages.
- **CI page:** the header (name, class, uid, aliases); **Sources** side by side, one column per crosswalk row, with the origin of each (source system, instance, record id, authoritative or not, method, first and last seen) and differing values highlighted; the raw record of each, on request; relations; the observation timeline (windows and runs); link, unlink, merge and split with a preview; the registry device it is joined to, with a link to the node's device panel.
- **Review queue** and **Quarantine**, with the actions of 5.7 and 5.8, filters by reason and location, and bulk actions for grouped items.
- **Definitive sources and conflicts** (T31.3's model, built as T31.14) and **Changes** (T31.4's MACD lifecycle, built as T31.15).
- **Sources:** each configured source (node feeds and external ones) with its last pull, cursor, gaps and snapshots, whether it is authoritative, and its location mapping (the location crosswalk editor).
- **Settings:** thresholds, window, retention, caps, the review cap, each with a control and a help topic (the standing rule).

### 7.2 API and MCP

The API of ADR-1005 §8 moves with the path prefix `/api/v1/` on the companion's own address, with dry run, `Idempotency-Key` and a reason on every write (AGT-001 to AGT-006), plus `GET /api/v1/review`, `POST /api/v1/review/{id}/resolve`, `GET /api/v1/quarantine`, `POST /api/v1/quarantine/{id}/resolve`, `POST /api/v1/observations` (section 3.5), `GET /api/v1/status`. Its OpenAPI document is its own, in the repository beside the node's. *(Replaced 2026-11-30 by the owner's decision 11 above. This paragraph said: "Its events (an unconfirmed change, the review cap reached) go to its own event sinks, a webhook and email with the same payload and `source = "cmdb"` as the node's sinks (ADR-984)". The companion now has no webhook or email destinations of its own; its alerts go through the node, section 7.2.1.)*

#### 7.2.1 The companion's alerts go through the node (DSC-926; owner decision 2026-11-30)

The companion raises each of its alerts by calling one node route; the node sends it through its own alert destinations with its own payload and its own privacy rule. The companion holds no destination, no webhook URL, no mail server and no credential for one. The owner decided the route, a scope in no default or wildcard grant, a closed set of kinds and that the privacy rule of T31.15 criterion 7 stays; the names, numbers and rules below are the planner's specification of that decision (Proposed, section 11; tightened on 2026-11-30 after two reviews).

- **Route.** `POST /api/v1/alerts/companion`, in the node's existing `/api/v1/alerts` family. Answer `202` with `{accepted, sent, reason}`; nothing else is returned. `reason` is null or one of `privacy_level`, `no_rule`, `suppressed`, `flapping`, `duplicate`; every other outcome is an error status with its code.
- **Who may call it.** Only the CMDB companion's own token: the companion token of the principal `companion:cmdb` (ADR-1121, built by T31.21), with the scope **`cmdb:alert`** in its entry's `scopes` (T31.24). No other token can hold the scope: it is in no default grant (`DEFAULT_SCOPES`), no wildcard and no `config:write:*` grant; the token API and the MCP tools refuse to create or change a token with it (422 `scope_not_grantable`), for an admin too; `scope_role` gives it Operator. In the agent route table the route has its own arm before the `/api/v1/alerts` prefix rule (which today answers every path under it with `config:write:alerts`), so no other scope reaches it. A session, Basic credentials, a device link token, an agent or user token whatever its scopes, and the companion token without the scope get 403; a request through the cloud tunnel (a relayed stream) gets 403. *(Corrected 2026-11-30: this said "the token the pairing of Settings → CMDB companion makes (T31.9c)", but T31.9c builds no pairing; pairing waits for ADR-1121.)*
- **When it exists.** The node's side is built after T31.21. Until ADR-1121 is accepted and T31.21 has merged, the route does not exist and the companion shows its alerts on its own pages only, sending none. An entry made before the release that adds the route does not gain `cmdb:alert` by the upgrade: an administrator adds it, which is a marked weakening that needs a sign-in from the last 10 minutes (ADR-1121 point 3); until then the route answers 403 and the companion's status page says its alerts are not delivered.
- **Order of checks.** The credential and the scope first (401 or 403, with no other detail), then the tunnel, then the role (421), the privacy level (409), the size, the body and the limits. A caller without the companion's credential never gets an answer that depends on the node's role, privacy level or rules.
- **What it may carry.** A JSON body of at most 4 KiB with unknown fields refused (400):
  - `kind`, required, from a **closed set**: `unconfirmed_change` (T31.15) and `review_queue_full` (T31.12's cap, section 5.8); any other value 422 `unknown_kind` (a new kind is a spec change);
  - `state`, required, `firing` or `resolved`;
  - `subject`, required, matching `^[A-Za-z0-9_.:-]{1,128}$` (the companion's own reference, such as a MACD id);
  - `summary`, accepted only with `kind = unconfirmed_change` and `state = firing`: plain text of at most 255 bytes after DSC-015 cleaning, with bidirectional and format characters also stripped (as DSC-922 does), cut at a character boundary; refused with 422 `summary_not_accepted` when it holds `://`, `www.` or `@`; never HTML or Markdown;
  - `count`, an integer from 0 to 1,000,000, required for `review_queue_full` and refused for `unconfirmed_change`;
  - `link`, optional and accepted only with `state = firing`: a path of at most 256 bytes matching `^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`, so no empty segment (no `//`), no query and no fragment, and with no `.` or `..` segment;
  - `at`, Unix ms, informational only: the node stamps its own time on what it sends and refuses an `at` more than 10 minutes from its clock (422).
- **What the node writes.** The node, not the companion, writes the title and the sentence of every companion alert, from fixed wording per kind ("CMDB: a change is waiting for confirmation"; "CMDB: the review queue is full (<count> open)"; a resolved notice is "Cleared: " and the same wording). `subject` never appears in a title, a mail subject or a header; it is shown only on a line labelled as the companion's reference. `summary` is shown only on a line the node labels "Reported by the CMDB companion:". Every value from the body reaches each destination kind (webhook, ntfy, Gotify, Pushover, Slack-compatible, email) as inert text: Slack's `&`, `<` and `>` escaped, no header takes a caller-supplied value, and no Markdown or HTML is turned on. The webhook JSON carries the companion's values only under a `companion` object, never in the node's own `rule`, `subject` or `summary` members. The node appends `link` as text to the origin (scheme, host and port) of the companion's registered address, parses the result and drops the link, still sending the alert, unless the result's origin equals the registered origin; after T31.24 the link is the shell route `#/c/cmdb<path>` on the node's own public URL. The node never fetches the link. Companion alerts never use a destination's high priority.
- **Limits.** Kept per companion (the principal `companion:cmdb`), not per token, so a rotated token inherits them: at most 1 request a second with a burst of 10, and 120 an hour (429 with `Retry-After` past that); at most 256 open alerts, keyed by `(kind, subject)`, past which a new `firing` is refused with 429 and counted. A `firing` for an open key and a `resolved` for a key the node does not hold change nothing (`duplicate`). **Delivery** is capped apart from the requests: for the rule kind `cmdb_companion` the node sends at most 10 notifications in any hour and 40 in any day, across all the rule's destinations and counting resolved notices; past that it sends one notice "N more CMDB alerts, see the Alerts page" at most once an hour and counts the rest (`suppressed`). A key resolved less than 15 minutes ago does not fire again (`sent: false`, `reason: "flapping"`). A resolved notice is sent only for an alert whose firing notice was sent. Counted in `wrendns_cmdb_alerts_total{kind, outcome}`.
- **Open alerts.** The open set (kind, subject, state, times, and at privacy level 0 the summary) is held by the primary's alert task in memory, as the node's own alert state is (`alerts.rs`: not on disk and not replicated). After a restart or a failover the new primary holds none: the companion repeats `firing` for each alert it still holds open when it meets a new primary (a 421 with a link, or a new epoch in the feed), and at most once a day to keep an alert open; an open alert closes by itself, with no notice, 7 days after its last `firing`. Disabling or removing the companion's entry, and the revocation of its token that follows (ADR-1121), close its open alerts with no notice. An administrator can close all companion alerts from the Alerts page (audited). The hand-off queue holds 64 items. Nothing of a closed companion alert is kept but the counters and the audit rows.
- **How the node sends it.** On the primary (a replica answers 421 `not_primary` with a link to the primary, as API-911's routes do), the handler validates the body and hands it to the alert task (`alerts.rs`) through the bounded queue, which drops the oldest and counts it when full. The alert task raises it as an alert of a new rule kind **`cmdb_companion`** (`[[alerts.rule]] when = "cmdb_companion"`), sent to that rule's destinations (as `[alerts]` has them) with the node's payload and `source = "cmdb"`, and resolved when the companion says so; a failing destination is retried as the node's other alerts are. With no enabled rule of that kind the node keeps it on the Alerts page and sends nothing (`sent: false`, `reason: "no_rule"`). The Alerts page's rule editor offers the kind, with its help text and a Playwright test (API-901).
- **Privacy.** The rule of T31.15 criterion 7 stays (ADR-1004 §9, ADR-102), and covers keeping and showing as well as sending: at privacy level 1 and above the node neither sends, keeps, shows, logs nor audits the `summary`, `subject` or `link` of any companion alert. `unconfirmed_change` is answered `sent: false`, `reason: "privacy_level"`, and nothing of it is stored; `review_queue_full` is stored and sent with the node's fixed wording and `count` only, under the fixed subject `review_queue`. When the level is raised to 1 or above, the open companion alerts are closed with no notice and their stored text is dropped. The level is the one in force on the primary when the request is handled. At level 2 and above the feed is off (section 3.3) and the route answers 409 `privacy_level`.
- **Audit.** Each accepted alert and each refusal is audited as `cmdb.alert.raise`, `cmdb.alert.resolve` or `cmdb.alert.refused`, with the kind, the token id and the source address, the subject only at privacy level 0, and never the summary; refusals at most once a minute per reason, with a count of those left out.
- **Never on the DNS path.** The route runs on the API runtime, does no I/O but the queue hand-off, and never changes a DNS answer, readiness or a node health reason; a flood of calls is bounded by the limits above and cannot delay a query (CLU-004).
- **Who builds it.** T31.15 builds both sides: the companion's caller for `unconfirmed_change` and for `review_queue_full` (the cap T31.12 built), and, after T31.21, the node's route, scope, rule kind and the scope's place in the `cmdb` entry's closed list (ADR-1121's note of 2026-11-30). T31.24 gives the `cmdb` entry the scope; T31.17 documents it and checks it in the three-node test.

The MCP tools of ADR-1005 §10 move to a companion MCP endpoint with the same names (`search_cmdb_cis`, `get_cmdb_ci`, `list_cmdb_conflicts`, `list_cmdb_macd`, `get_cmdb_macd`, `get_cmdb_status`; plan-only `plan_cmdb_link`, `plan_cmdb_unlink`, `plan_cmdb_value`; capped `request_cmdb_macd`), plus `list_cmdb_review` and `plan_cmdb_review_resolution`. Applying a plan stays human-only. The node's MCP catalog (spec/13) drops the CMDB tools and gains a pointer to the companion's. Device strings stay marked as untrusted data (DSC-015).

### 7.3 Roles and sign-in

**Decided: people sign in through the node** (section 11, question 2). The companion has no user store. Its sign-in page sends the browser to the node it is paired with (`/api/v1/auth/companion-grant`), where the person is signed in as usual (local user with TOTP, or OIDC); the node answers with a short-lived signed assertion (Ed25519 with a key made at pairing, 60 seconds, audience the companion's id, the user, the role and the custom-role permissions of ADR-1049) and the companion opens its own session. **Agents** use node API tokens: the companion checks a token with the node's `GET /api/v1/auth/me` and caches the answer for 60 seconds; the scopes `cmdb:read` and `ops:cmdb` keep their meaning (ADR-1005 §9). Roles map one to one: Viewer reads, Operator resolves review items and approves as ADR-1004 §9 says, Admin changes settings, precedence and `protected`. When the node is unreachable, sessions already open stay valid until they expire (8 hours) and no new sign-in is possible; the companion says so on its sign-in page. *(Note 2026-11-30: once ADR-1121 is accepted, the key made at pairing and the `/api/v1/auth/companion-grant` page are replaced by the node's per-node keys, published as a JWKS, and the handoff of `docs/design/companion-plugins.md` §7.6; the 8-hour session stays the CMDB companion's own maximum and never outlasts the node session. See the note of ADR-1118.)* *(Built 2026-12-18, T31.11b, under ADR-1121 (Accepted 2026-12-05); details Proposed, ADR-1118 note (ac):* `wrendns-cmdb pair --bundle F` stores the node's pairing bundle (contract v1 section 7.14.5) as `signin.json`, mode 0600. The companion answers `POST /.well-known/wrendns-companion/v1/pre-session`, `POST .../handoff`, `GET .../session` and `POST .../end` (section 7.14.3, with the `Origin` and `Sec-Fetch-Site` rules of 7.14.1); `handoff` runs the eleven ticket checks of 7.14.4 in order against the node's key set (each member's keys from its own `GET /api/v1/companions/self/keys` only; refreshed hourly and once on an unknown `kid`, at most once a minute; the member list changes only by a majority) and mints the `__Host-wrendns_cmdb_session` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`), at most 8 hours from the first ticket and never past `session_exp`, keyed by (`iss`, `sub`) with the tenant checked, not keyed (P4, which replaced "(`tenant`, `iss`, `sub`)"; `wrendns-cmdb accept-tenant` is the admin's acceptance of a changed tenant). The ended-sessions poll runs every minute while a session lives; a member silent for 15 minutes is failing, its sessions end and its tickets are refused. Agents: a node token is accepted only when `POST /api/v1/companions/self/introspect` vouches for it (a token whose only scope is `companion:cmdb:<role>`), cached 60 seconds; the companion never calls `GET /api/v1/auth/me` and never receives a full node token. Reads need Viewer, writes Operator; a write by a session needs the companion's own `Origin`. The development-only sign-in stays for tests and is still refused by release builds. The health probe `GET .../health` (section 8.8 of the plug-in design) answers `ok`, or `degraded` with a reason while the first start's import of the node's CMDB holds the pull back (`node_import_refused_grant_ops_cmdb_export` when the node answers 401 or 403, `node_import_failing_pull_waits` otherwise; review fix 2026-12-18). Left for T31.24: `manifest`, `health` beyond those reasons, `revoke`, `embed`, `launch`, `callback`, `frame-origins`, the messages, the majority merge of `Self`, `frame-ancestors`, and the companion's own tokens for agents.*

**Alternatives:** the companion's own local users (a second set of passwords and TOTP to keep, and a second role model); the companion as its own OIDC client of the same identity provider (works only where OIDC is set up, and still needs a local admin). Not taken (section 11, question 2).

### 7.4 How the node's UI links to it

The node bundle carries no CMDB page. With `[cmdb_feed] companion_url` set, the navigation's **Devices → CMDB** entry is a link that opens the companion in a new tab, and a device panel with a CMDB hint links to `<companion_url>/ci/<uid>`. Without it the entry is not shown. *(Note 2026-11-28: the owner approved replacing this new-tab link with the companion mechanism of ADR-1121, Proposed, `docs/design/companion-plugins.md`; once that record is accepted, `companion_url` becomes the registry entry `cmdb` and the link becomes a pane inside the shell.)* The node's Settings → CMDB companion card pairs a companion (makes the token with its scopes, `cmdb:observe`, `cmdb:writeback` and `ops:cmdb_export`, and the signing key; the scope `cmdb:alert` is never in a token the card makes, it is held only by the companion token of ADR-1121, section 7.2.1; corrected 2026-11-30, shows the last pull and the health reason) and has its help topic and Playwright test.

## 8. Packaging and limits

### 8.1 Name

Program `wrendns-cmdb`, shown as "WrenDNS CMDB". Alternative: "WrenDNS Inventory" (but the node already has a network inventory, so the word would mean two things). Decided (section 11, question 10).

### 8.2 Where the code lives

**Decided: this repository, as separate crates and a separate binary, AGPL-3.0-or-later like the node and under the same licence terms (ADR-1033).**

- `crates/wrendns-observation`: the record types, the normalisers, the schema version, the assertion format. Used by the node and the companion.
- `crates/wrendns-cmdb`: the companion's binary, store, matching, API and MCP.
- `cmdb-ui/`: the companion's Svelte app (or a second entry under `ui/` with its own build and budget). *(Proposed 2026-11-30, the planner's choice: the second entry under `ui/`, with its own build output and its own 256 KiB gzipped budget (section 8.4) checked apart from the node's 512 KiB, so the node's bundle carries none of it.)*

Consequences: one version number for both (lockstep), one release workflow that also builds the `wrendns-cmdb` image and binaries and lists them in `SHA256SUMS`, the same `edge` and `stable` channels (`docs/releasing.md`); CI runs the companion's jobs only when its paths or the shared crates change (path filters, so the CI speed goals of M39 are kept); the interface crate is checked by both sides' tests in one run, so a change that breaks the other side fails at once.

**Alternative: its own repository.** Independent releases and CI, but the interface crate is shared across repositories (a published crate or a git dependency), a change to it needs two coordinated pull requests, and the privacy and attribution checks run twice. Not taken (section 11, question 1).

### 8.3 What it shares with the node as library crates

`wrendns-observation` (new), `wrendns-store`'s SQLite helpers (open with WAL and 0600, migrations, the compressed-column helper of ADR-1023) and `wrendns-config`'s `SafeString` and DSC-015 cleaning. This requires: `wrendns-store` split into features so the companion links the SQLite base without the query log and telemetry code (`qlog`, `state` and `cmdb` become features; the node enables all it uses); none of the shared crates depends on `wrendns-net`, `wrendns-proto`, `wrendns-filter` or the node's runtime; and each shared crate keeps a changelog of its public items, since two programs build against it.

*(Proposed 2026-11-30, the planner's choice, accepted at merge unless the owner objects; see section 11 and ADR-1118's note: `wrendns-store` has no `[features]` section today and its SQLite helpers in `cmdb.rs` are private (`tune`, `create_private`, `migrate`), so instead of splitting it into features a **new small shared crate** holds the SQLite base (open with WAL and 0600, migrations, the compressed-column helper of ADR-1023), used by `wrendns-store` and by the companion; T31.11 makes it and names it. `SafeString` and the DSC-015 cleaning move from `wrendns-config` (`types.rs`) into `wrendns-observation` (T31.9a), with `wrendns-config` re-exporting them, so the companion does not link the whole configuration crate. The rule on what shared crates may depend on is unchanged.)*

### 8.4 Image, install and budgets

- **Image:** `wrendns-cmdb`, `FROM scratch`, one static musl binary, the same multi-arch matrix as the node. **Gate: 12 MiB compressed per architecture** (estimate of need: 6 to 9 MiB, from the node's binary less the DNS, filter and telemetry crates).
- **Memory:** idle at most 24 MiB; at the site of 2,000 devices at most 96 MiB; both measured by a gate in its CI like `bench/gate.py`.
- **Disk:** section 6.3; the disk cap of 1 GiB by default.
- **UI bundle:** its own budget of 256 KiB gzipped.
- **Caps:** 65,536 CIs, 262,144 source records, review 2,000 (to 20,000), quarantine 1,000.
- **Helm:** an optional component of the existing chart, `cmdb.enabled: false`, as the `resolvers` component is: a one-replica StatefulSet with its own PVC, Service and NetworkPolicy (ingress from the ingress controller, egress only to the node API), the token and signing key in a Secret the pairing writes. *(Note 2026-11-30: once ADR-1121 is accepted the Secret holds the companion token only; there is no signing key made at pairing.)*
- **Compose:** an optional service in `deploy/compose/compose.yaml` under the profile `cmdb`.
- **Native:** `install.sh --with-cmdb` installs `wrendns-cmdb.service` running as its own user, data in `/var/lib/wrendns-cmdb`, on the same host or another.
- The companion runs as one instance. While it is down nothing on the node changes except the "last pulled" time; its data is recovered from its backup and a snapshot.
- **The node's side:** the feed's ring (2 MiB by default) is the only resident cost; the node's RSS and image gates are unchanged and its numbers fall by section 1's amounts once the node's CMDB is removed.

**Alternative rejected:** the same binary with a `wrendns cmdb serve` subcommand (as the discovery and import workers start from `/proc/self/exe`, ADR-908, ADR-988). One artifact to ship, but the node would still carry the whole CMDB, which is the size the owner asked to move out.

### 8.5 Upgrade compatibility

Lockstep versions are decided (section 11, question 12). The companion reads observations from a node of its own minor version and the one before, and refuses an older node with a visible reason. A node serves its current and previous observation schema (section 3.4). The order for an upgrade is node first, then companion; a companion newer than its node by one minor release works with the features that version of the interface has.

## 9. Phases

Each phase ships on its own. The owner's answers to section 11 are given (2026-11-28); what remains of T31.8 is the requirement rows. Phases 1 and 2 start after the tunnel client (T36.4) is in review. *(Owner decisions 2026-11-30: the SNMP serial and stack reads move from phase 3 to phase 1, and phase 3 comes one stable release after phase 2 ships, that is after T31.12, not after T31.11. Phase 1's tasks are split as T31.9a to T31.9d and T31.10a and T31.10b, with T42.1 before T31.10a.)*

| Phase | What | The node loses | The node keeps or gains | New tasks; what they replace |
|---|---|---|---|---|
| 1 | `wrendns-observation`; the node's feed (producer, ring, `GET /api/v1/observations` and `/snapshot`, `cmdb:observe`); `GET /api/v1/cmdb/export`; registry `[[client]] id` with the ID migration, `owner`, the write-back route, last seen and the quiet-device alert; SNMP ENTITY-MIB serial and stack reads (moved here 2026-11-30) | nothing | the feed, the registry, the alert; its CMDB still runs | T42.1, T31.9a to T31.9d, T31.10a, T31.10b; T31.7 in part |
| 2 | the companion: store, Contract A ingest, crosswalk and uids, matching with the precedence, quarantine and review, the import of a node's CMDB, CI list and page, review and quarantine pages, sign-in through the node, Helm, compose, install and image, its gates | nothing | the Settings → CMDB companion card | T31.11, T31.12; T31.2's engine moves (it is not rebuilt on the node) |
| 3 | one stable release after phase 2 ships (owner decision 2026-11-30): remove the CMDB from the node (code, `cmdb.db`, `cmdb.fetch`, settings, page, routes with 410 for one release); the navigation link | about 8,000 lines, 0.2 to 0.5 MiB (estimate), about 10.5 KiB of bundle, up to 7 MiB RSS | the registry and feed | T31.13; T31.7 |
| 4 | definitive sources and conflicts in the companion | — | — | T31.14; T31.3 |
| 5 | the MACD lifecycle in the companion, and its alerts through the node (2026-11-30) | — | the alert route `POST /api/v1/alerts/companion` and the rule kind `cmdb_companion` (section 7.2.1), the node's side after T31.21 | T31.15; T31.4 |
| 6 | API, MCP and the remaining pages | the node's CMDB MCP tools (already gone in phase 3) | a pointer in its MCP catalog | T31.16; T31.5 |
| 7 | closing: docs, help, site page, the three-node check of the feed and failover, README | — | — | T31.17; T31.6 |

## 10. What the hosted service relies on

| Point | Record | How it survives the split |
|---|---|---|
| A device object with several device keys (one per OS profile), each with a label kept on the node and a managed-profile flag; the key-to-device-to-group binding on the node | ADR-1050 point 5, T36.8 ("anchored to the CMDB device") | The anchor becomes the registry entry (`[[client]]` with `id` and `keys`, section 2.2), which is shared configuration on every member and in the resolver pods' snapshot. The binding never depends on the companion. ADR-1050 point 5's "anchored to the CMDB device" reads "anchored to the node's device registry entry" (ADR-1118 amends it). |
| Last seen per device key and a quiet-device alert through the node's own destinations, with no companion | the hosted design's requirement | Built on the node in phase 1 (section 2.2): last seen per key and device on the primary, `device_quiet` through ADR-984's destinations. |
| The cloud view carries bindings by opaque device ID, display name and device-key ID only (ADR-1063 point 1); that ID must stay stable | ADR-1063 | The opaque device ID is the registry `id`. For an installation with a CMDB, it is the existing CI id of the device, copied verbatim on the upgrade; otherwise a new `dev_` value. It has the exact form of section 2.3: prefix `ci_` (35 characters in all) or `dev_` (36 characters), then 32 lowercase hexadecimal characters, character set `[a-z0-9_]`, never reissued. The cloud-view and export formats (T36.16 and T37.2) carry it as an opaque string of at most 36 characters from `[a-z0-9_]`, which a receiver validates as untrusted input and never parses. It does not change when the CMDB leaves the node, when the companion merges or splits, or when no companion exists (section 2.3). No ID has been sent to the cloud yet (T36.8, T36.16 and T37.2 are not built), so no tenant sees a change. |
| The Shadow AI export's directory entry (ADR-1060 point 1): pseudonym, display name, group, device class, OS family, identity certainty, the CMDB owner, latest private LAN address | ADR-1060, `docs/design/shadow-ai.md` | The **node's primary** still produces the export batch (the telemetry thread and the federated merge, unchanged); the companion takes no part, and the batch format is unchanged. Fields: **pseudonym** — the keyed hash of the registry `id` (for a migrated device the same value as the CI id the record names, so the pseudonym is the same), else the MAC, else the address; **display name** — the registry `name`, else the CMDB hint's name, else the inventory's ranked name; **group** — the node's policy resolution; **device class** and **OS family** — the configured `kind`, else device identification (OBS-025, `docs/design/device-identification.md`); **identity certainty** — the node's inventory (address only, randomised MAC, shared address); **CMDB owner** — the registry `owner`, set by hand on the node (ADR-1060's "set by hand" holds; with a companion, its `assigned_to` is shown there and is never written back as the owner); **latest private LAN address** — the node's inventory. |

Other records that name the CMDB and how they read after the split: T36.10a AC 2 ("renamed without a new CMDB CI") is checked in the companion's three-node test; T36.10c's location badge on the CMDB page moves to the companion's list; T36.10e and ADR-1083 take the WAN address from the router read on the designated node; T38.2's topology is built from the node's inventory and integration reads, and the companion may offer its own relation view.

## 11. The owner's decisions on the thirteen questions

Decided 2026-11-28 through the question tool: the owner chose "Accept all recommendations", so each of the thirteen questions is decided as its recommended option. The owner may overturn any of them before the first build task (T31.9) starts; a change is recorded here and in ADR-1118. Each entry gives the question, the decided option, the option not taken, and the date.

1. **Where does the companion's code live?** Decided: in this repository, as its own program and crates, released together with WrenDNS (one version, one release workflow, one CI run testing both sides of the interface). Not taken: its own repository with its own releases. Owner decision 2026-11-28 (accepted the recommendation).
2. **How do people sign in to the companion?** Decided: through the WrenDNS node (same users, roles and two-factor, no second password; agents keep their node tokens). Not taken: its own users and passwords, or the same OIDC provider directly plus a local admin. Owner decision 2026-11-28 (accepted the recommendation).
3. **How do observations travel?** Decided: the companion pulls them from the node (the node never opens a connection or holds the companion's credential). Not taken: the node pushing them. Owner decision 2026-11-28 (accepted the recommendation).
4. **Where does the node hold observations not yet fetched?** Decided: in memory, 2 MiB by default, with a full resend when anything is missed. Not taken: a file on the node's disk. Owner decision 2026-11-28 (accepted the recommendation).
5. **A device with a factory MAC shows up at another location: what happens?** Decided: it is treated as the same device that moved, unless both locations see it in the same window (then a person decides); randomised MACs never match across locations. Not taken: always ask a person, or never match across locations. Owner decision 2026-11-28 (accepted the recommendation).
6. **How does the review queue show records with only an address and a name?** Decided: grouped per source and location, with one bulk decision. Not taken: one item each. Owner decision 2026-11-28 (accepted the recommendation).
7. **How long is one observation window?** Decided: 1 hour. Not taken: 15 minutes or 24 hours. Owner decision 2026-11-28 (accepted the recommendation).
8. **How long does the companion keep what sources said?** Decided: changes for 90 days and a compact per-window record for 400 days. Not taken: 30 days or 365 days of everything. Owner decision 2026-11-28 (accepted the recommendation).
9. **When does the CMDB leave the node?** Decided: the companion ships in one release with the node's CMDB still in place and an import; the next release removes it from the node. Not taken: both in the same release, or keeping the node's CMDB indefinitely. Owner decision 2026-11-28 (accepted the recommendation).
10. **What is the companion called?** Decided: WrenDNS CMDB (`wrendns-cmdb`). Not taken: WrenDNS Inventory (the node already has a "network inventory"). Owner decision 2026-11-28 (accepted the recommendation).
11. **May the companion send a confirmed device name and type back to the node?** Decided: yes, shown beside the configured name with a copy button and never used for DNS, a matcher or a group. Not taken: no write-back. Owner decision 2026-11-28 (accepted the recommendation).
12. **Do the companion and the node share version numbers?** Decided: yes, released together. Not taken: separate versions with a compatibility table. Owner decision 2026-11-28 (accepted the recommendation).
13. **How strict is MAC matching?** Decided: link when at least half of the observed MACs match (and at least two when the device reports three or more). Not taken: the stricter three quarters. Owner decision 2026-11-28 (accepted the recommendation).

**The owner's decisions of 2026-11-30** (through the question tool, before T31.9 started; they interpret or amend the answers above, as the owner may until T31.9 starts; recorded in ADR-1118's note of 2026-11-30):

14. **When the CMDB leaves the node (amends question 9).** Decided: one stable release after the companion has matching, quarantine, the review queue and its first pages, that is after T31.12 ships, not after T31.11; the SNMP serial and stack reads T31.13 would have moved are built in the feed's release (T31.9d), so the companion has them. Changes sections 2.4, 5.3 and 9, T31.9 and T31.13. Owner decision 2026-11-30.
15. **The first observation format (interprets questions 3 and 7).** Decided: `wrendns.observation/1` is specified now with what later tasks need: the source `wren_app` for the Wren desktop app's device report (lowest rank, never an identity-bearing serial), `name_kind` on names, the privacy level in the feed's status route, and a window rule under which each outbound correction of a record is kept (two corrections of one record within one window do not merge); `outbound` and `echo_of` stay optional fields that T44.4 adds. Changes sections 3.1, 3.3, 4.2, 5.3 and 6.1, T31.9 and T31.11. Owner decision 2026-11-30.
16. **The companion's alerts (amends section 7.2).** Decided: the companion raises its alerts (an unconfirmed change, a full review queue) through a new node route, and the node sends them through its existing destinations with its payload and its privacy rule; the companion has no webhook or email destinations of its own. Section 7.2.1 and DSC-926 specify the route. Changes T31.15, T31.16, T31.17 and T31.24. Owner decision 2026-11-30.

**Proposed 2026-11-30, the planner's choices, accepted at merge unless the owner objects** (kept apart from the owner's decisions; from the build plan of 2026-11-30, each checked against the code; also in ADR-1118's Proposed note of 2026-11-30):

- **A new shared crate for the SQLite base** instead of `wrendns-store` split into features (section 8.3; ADR-1118 point 9's wording): the store has no `[features]` section and its helpers are private. T31.11 makes it.
- **`SafeString` and the DSC-015 cleaning move into `wrendns-observation`** (T31.9a), re-exported by `wrendns-config`, so the companion does not link the configuration crate (section 8.3).
- **The hint route's path** is `PUT /api/v1/clients/{id}/cmdb-hint`: the `/api/v1/clients/{…}` family exists (`config_api.rs`, `identify_api.rs`) and T42.1 makes `{id}` take the registry ID, while no route uses `/api/v1/devices/` (section 2.2).
- **The feed's privacy rule** reads ADR-1005 §12, which still stands, for `[cmdb_feed]`: names hashed at level 1, the feed a validation error at level 2 and above (section 3.3).
- **The alert route's details** (section 7.2.1, DSC-926): its path, the scope name `cmdb:alert`, the closed kinds `unconfirmed_change` and `review_queue_full`, the sizes, the rate limits and the rule kind `cmdb_companion` specify the owner's decision 16 cautiously. *(Tightened 2026-11-30 after two reviews:)* the only caller is the companion token of `companion:cmdb` (ADR-1121), so the node's side is built after T31.21 and the route does not exist before ADR-1121 is accepted; the route's own arm before the `/api/v1/alerts` prefix of the agent route table, the token API's refusal of the scope and Operator in `scope_role`; no scope gained by an upgrade; the order of checks; the node's fixed wording, the subject kept out of titles and headers, the `companion` object in the webhook JSON, and the summary's refusals (`://`, `www.`, `@`) and 255-byte limit; the `link`, `count` and `at` rules; limits per companion rather than per token, the delivery cap (10 an hour, 40 a day), the 15-minute flapping rule, the 7-day expiry of an open alert, the 64-item queue; the privacy rule covering keeping, showing, logging and audit; the audit actions.
- **The `wren_app` record takes no part in matching** (section 3.1, 2026-11-30, after review): the planner's reading of "lowest rank"; it is linked only through its registry device ID, never mints a CI and never adds to a CI's MAC set; it carries only the listed fields, and `resolvers` and the encrypted-DNS `server` never leave the node.
- **The window rule's detail** (section 6.1): the owner decided that each outbound correction is kept and that two in one window do not merge; that an undo also keeps its own row, that a later ordinary observation replaces only the ordinary row, the cap of 64 outbound rows per record per window, and that only a paired node's feed may carry `outbound` or `echo_of` (section 3.5), are the planner's.
- **T42.1 and the owner's ordering rule** (`spec/10`, M31's build order): the rule of 2026-11-28 names T31.9 and T31.10, and T42.1 is not named by it; if the owner reads the rule as covering T31.10's first step, T42.1 waits for T36.4 too. This is a question for the owner, not a decision.
- **A trimmed copy of the node API's helpers** that the companion needs, in `wrendns-cmdb`, rather than linking `wrendns-api`, which carries the node's routes.
- **A second UI entry under `ui/`** with its own build output and its own 256 KiB budget (section 8.2).
- **A development-only sign-in** for the companion before the Safari gate (T31.19) and ADR-1121's acceptance: built only in development builds, refused in release builds, so T31.11 and T31.12 can be built and tested; the real sign-in follows ADR-1121.
- **History of merged values belongs to T31.15** (section 6.4 corrected to agree with section 6.2 and `docs/design/cmdb.md`).
- **T31.14's mirror of the T25.18 group link** (its step 6 and criterion 10) is conditional: T25.18 is not built, so whichever of T31.14 and T25.18 lands second builds the mirror.
- **The splits of T31.9 and T31.10** (T31.9a to T31.9d, T31.10a and T31.10b) and their merge points with T44.0 and with each other, as `spec/10` lists them.

## Packaging sizes and gates (T31.11c, built 2026-12-18)

Measured 2026-12-18 on the shipped build: the `companion` and `companion-bin` stages of the `Dockerfile` (static musl, `cargo auditable zigbuild`, release profile), amd64, built locally with `docker buildx`. arm64 and armv7 are measured by the image workflow's companion legs, which run the same gates.

| Measure | Measured (amd64) | Gate | Where checked |
|---|---|---|---|
| Image, compressed (`size.py --image companion` on the OCI layout) | 3.09 MiB | 12 MiB per architecture | `image.yml`, job `companion`, every leg; and `companion-merge` on the pushed manifest list |
| Stripped binary (`wrendns-cmdb`, pages included) | 6,358,640 bytes; gzip `-9` 3,139,549 bytes | none (the image's input) | local build |
| Idle RSS, `serve`, empty store, unpaired | 5.0 MiB | 24 MiB | `deploy/image/cmdb-rss.sh`, `image.yml` job `companion` (amd64) |
| Peak RSS, `serve` on the 2,000-device fixture, after start-up upkeep and 200 requests | 6.0 MiB | 96 MiB | the same script |
| Peak RSS of the import of the 2,000-device fixture (`wrendns-cmdb import`, CSV) | 11.8 MiB | not gated (a one-off command) | printed by the same script |
| The pages (`ui/dist-cmdb`, gzipped, fonts included) | 75.7 KiB | 256 KiB | `npm run build:cmdb` (`ui/scripts/postbuild.mjs dist-cmdb 256`), `pr.yml` and `main.yml` job `ui` |

The loaded figure covers what a release build can be asked without a sign-in (the health probe, `/healthz`, the pages) plus the hourly upkeep that runs at start over the whole store; the status and the routes that read many records need a sign-in, which a release build only takes from a paired node, so they are not in this figure. The 2,000-device fixture is written by the script (one CSV row a device: a record id, a name, a MAC address, a serial, a manufacturer and a model).

**The shape.** The companion builds in its own stages (`companion-build` from a shared `toolchain` stage, with its own dependency layer and target cache; `companion-bin`; `companion`), so a companion failure cannot break the node's image or its `bin` target; in `image.yml` it has its own legs, merge and signature, and `assets` publishes the node's binaries without it if its legs fail. The image is `FROM scratch` with the binary, the 65532 user and an empty `/var/lib/wrendns-cmdb`, no zoneinfo and no CA bundle (the compiled-in Mozilla roots, as for the node). It sets `WRENDNS_CMDB_LISTEN=0.0.0.0:8090` (the binary's own default stays `127.0.0.1:8090`, so a native install stays on loopback), `EXPOSE 8090/tcp` and a `HEALTHCHECK` that runs `wrendns-cmdb health` (a standard-library GET of `/healthz`; a scratch image has no curl). A named node token file that is missing or unreadable no longer stops the companion: it runs with the pull off and says why (log, `GET /api/v1/status` `settings.node_token`, and the health reason `node_token_missing_pull_off`), so a first start before pairing does not crash-loop. The pages are the UI's second entry (`ui/src/cmdb/`, `vite.cmdb.config.ts`) compiled into the binary, served with `frame-ancestors` limited to the pairing bundle's `frame_origins` (`'none'` while unpaired); `GET /.well-known/wrendns-companion/v1/embed` is the same page, which starts the handoff (`frame-origins`, `pre-session`, `hello`, `init`, `handoff`) and then moves to the application document. Their help topics are the `cmdb-companion-*` topics of `docs/help/topics.json`, bundled at build time.
