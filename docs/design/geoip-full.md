# Full-featured GeoIP: MMDB, large files, the answer address and located query-log rows — design

Status: design only; decided by the owner on 2026-11-29 and Accepted in ADR-1122, tasks T26.7 to T26.13 in `spec/10`. It answers issues 202 (located query-log rows), 207 (the node's own fetches caught by its own block lists) and 208 (a full-featured database that may be several GB). The owner's direction (2026-11-29): "the DB for the GeoIP database may be several GB, depending on the options selected. Let's assume we get a full featured GeoIP database", and, after a cluster refused the provider's city file in MMDB form: "we need to be able to support the mmdb and larger file sizes". The owner's decisions are at the end (section 9).

**What the owner decided (2026-11-29), in short.** Record the answer address on every answered query, under the +40 instruction gate (1). An upgraded node stores answer addresses in the query log like a new install, with a release note and a one-time notice (2; this differs from the recommendation). The node's own fetches bypass its own block lists by default, with a switch (3). One address per row in version 1 (4). Version 1 supports the provider's free City and network-owner files, any MMDB by URL or upload, and MaxMind with an account key (5). Files up to 4 GB, default limit 2 GB (6). Our own MMDB reader (7). Each UI-serving node downloads its own copy; copying from a peer comes later (8). Section 9 has the detail.

Every statement about today's code below was checked on `origin/main` at `90e42e33`. Line numbers are from that commit.

## 1. What exists today

### The GeoIP path (ADR-959, ADR-1008)

- **One source, one format.** The default URL is DB-IP's country CSV (`DEFAULT_URL`, `crates/wrendns/src/geoip/mod.rs:23`), this month, else last month (`mod.rs:557-563`). An admin may set `source_url`; it must be HTTPS (`mod.rs:567`).
- **The body is held in memory.** `Client::get` collects the whole compressed body in a `Vec<u8>` (`VecSink`, `crates/wrendns-filter/src/fetch/http.rs:95` and `:308-327`), with the cap `max_download` = 32 MiB (`crates/wrendns/src/geoip/ttgeo.rs:56`). The city MMDB (60 MB gzipped) fails here with `too_large`, and it is not a CSV either. The client already has a streaming form, `get_into` with a `BodySink` (`http.rs:331`), which the list downloader uses to spool to disk (`crates/wrendns-filter/src/fetch/spool.rs:1-10`). GeoIP does not use it.
- **One attempt has 120 s in total** (`ATTEMPT_TIMEOUT`, `mod.rs:25`). That is too short for a large file on a slow link.
- **Inflate streams, rows do not.** `read_gzip_csv` inflates in 16 KiB pieces and never holds the text (`ttgeo.rs:412-430`), with a 96 MiB cap on inflated bytes (`ttgeo.rs:57`). But each row goes into heap tables (`Collector`: `v4: Vec<(u32, u32, u16)>`, `v6: Vec<(u128, u128, u16)>`, `ttgeo.rs:167-168`), capped at 1,200,000 rows and 700,000 IPv6 rows (`ttgeo.rs:58-59`). ADR-1008 addendum (h) measured the build at +35 MiB peak for the real file, run on its own thread (`fetch_and_build_apart`, `mod.rs:512`).
- **The lookup file** is `country.ttgeo` (`ttgeo.rs:20`), refused above 16 MiB (`MAX_FILE`, `ttgeo.rs:27`, enforced at `ttgeo.rs:519`). It holds a country code only: 6 bytes per IPv4 row and 10 per IPv6 row (`ttgeo.rs:24-25`). The real file builds to about 5.9 MB.
- **Lookups read by position.** `read_at` uses `pread` on Unix and `seek_read` on Windows (`ttgeo.rs:630-645`), a binary search per address (`ttgeo.rs:710-770`). Nothing is mapped and no table is on the heap. `Geoip::locate` is called only from the API, inside `blocking()` (`mod.rs:282-296`).
- **Verification** is structural (gzip CRC, line form, no overlap, at least 100,000 rows and 150 countries, within 30 % of the old row count) plus an optional pinned SHA-256 (`mod.rs:626-631`). DB-IP publishes no digest or signature (ADR-959 section 4).
- **Who holds it.** Each full member that serves the UI fetches its own copy; resolver pods never fetch (ADR-959 section 2). The world view's countries are found on the node that answers the API call: the federated backend hands the call to its local node (`crates/wrendns/src/federated.rs:2544-2546`).

### The answer address (ADR-970)

- **It is not recorded.** `QueryEvent` (`crates/wrendns-telemetry/src/event.rs:83-114`) has `answers: u16` (a count) and no address. The node's part of the map says `answers_recorded: false` (`crates/wrendns/src/api_backend.rs:3045-3048`). So `GET /api/v1/map/world` answers `available: false, reason: address_not_recorded` on every real node (`crates/wrendns-api/src/map.rs:1716` and `:1797`), even with the database ready. The world view by country has never worked on a real node.
- **Sizes today.** `size_of::<QueryEvent>()` is 64 and `size_of::<Record>()` is 320, `Name` is 256 and `MAX_RECORD` is 316, all pinned by `obs_901_record_sizes_are_pinned` (`crates/wrendns-telemetry/src/map/tests.rs:409-419`). The ring record's fixed part is 61 bytes (`QUERY_HEADER`, `event.rs:14`); a typical record is about 85 bytes (`event.rs:4-5`).
- **Why it was left out.** ADR-970 section 1 measured a 17-byte `Option<Addr>` in every record: the fixed part from 61 to 78 bytes, about 20 % more per event, and a copy on every miss. The ADR's rule (nothing on the hot path without a benchmark) kept it out.
- **Where the address is cheap.** The cache parses each upstream answer once, at insert (`entry::prepare`, called from `Cache::insert`, `crates/wrendns-cache/src/lib.rs:476-484`). On a hit, `Cache::get` copies the stored answer into the response buffer (`entry::write`, `lib.rs:395-420`). The cache entry (`crates/wrendns-cache/src/entry.rs:22-37`) has, by my count, 35 bytes of fields (a 16-byte boxed slice, three `u16`, three `u32`, one `bool`) in an 8-aligned struct of 40 bytes. No test pins that size; T26.7 adds one.

### The query log

- The stored row (`crates/wrendns-store/src/qlog/search.rs:73-94`) and the API row (`QueryRow`, `crates/wrendns-api/src/model.rs:729-765`) carry `answers` (a count) and no address. `GET /api/v1/queries` is routed at `crates/wrendns-api/src/lib.rs:1650`.
- Segments are columnar: a name dictionary and a client dictionary section, then 19 columns, one zstd frame per section, `VERSION` 1 (`crates/wrendns-store/src/qlog/format.rs:1-32` and `:66`).
- Privacy: `[qlog] privacy_level` is 0 full, 1 hide domains, 2 hide domains and clients, 3 aggregates only (`crates/wrendns-config/src/schema.rs:3223-3224`). The world view keeps answers below level 3 (`map.rs:1717`).

### The node's own fetches (issue 207)

- GeoIP resolves through `SystemResolver` (`mod.rs:554`), which is the OS resolver (`http.rs:37-52`). On a node whose `/etc/resolv.conf` points at itself, that is the node's own listener, with its block lists.
- The list downloader uses `ListResolver` (`crates/wrendns/src/lists.rs:31-62`): the system's name servers minus our own listeners (`Bootstrap::system`, `crates/wrendns-upstream/src/bootstrap.rs:36-41`). When that leaves nothing, it falls back to the OS resolver (`lists.rs:60`), which again asks our own listeners.
- 19 files in `crates/wrendns/src` build a client on `SystemResolver`: `alerts.rs`, `auth_setup.rs`, `checks.rs`, `ctl.rs`, `discovery/reads.rs`, `dns_provider/http_json.rs`, `dns_provider/route53.rs`, `geoip/mod.rs`, `gitsource.rs`, `kubernetes.rs`, `lists.rs` (the fallback), `otlp.rs`, `probes.rs`, `routers.rs`, `selfupdate.rs`, `simulate.rs`, `sinks.rs`, `technitium.rs`, `updates.rs`. `dns_provider/rfc2136.rs:239` calls `lookup_host` directly.
- A blocked name surfaces as `tls_failed` (the block answer points at the node, which shows its own certificate) or `dns_failed`. `error_code` (`mod.rs:660-683`) has no code that names a block.

### The cluster channel

- A replica fetches blobs over `/cluster/v1/blob/<hash>` and collects each body in memory up to `MAX_BLOB` = 256 MiB (`crates/wrendns-cluster/src/net.rs:835` and `:2399-2403`). It cannot carry a several-GB file as it is.
- Ship mode already moves files over the cluster channel in pieces: `CHUNK` = 512 KiB under the 1 MiB frame limit, a whole file of at most `MAX_SEGMENT` = 256 MiB, written to a `.part` on the receiver and checked by its BLAKE3 hash before it is kept (`crates/wrendns/src/ship.rs:33-35`, `:226` and the hash check after it). A peer copy of a GeoIP file starts from this, with a larger total and resume.

## 2. Formats and sources

### MMDB read directly, against a CSV converted into our own file

| | Read MMDB directly | Convert a CSV into `.ttgeo` (today) |
|---|---|---|
| Build step on the node | none: the file is used as published | parse every row into the heap, sort, write |
| Memory to build | none beyond a 64 KiB buffer | +35 MiB peak for the country file (ADR-1008 (h)); a city CSV is about 20 times bigger |
| Fields | whatever the file has (country, region, city, coordinates, network owner) | the columns we chose to build in |
| Who publishes it | DB-IP Lite (country, city, ASN), MaxMind GeoLite2 and GeoIP2, IPinfo; IP2Location to be checked | DB-IP, IP2Location, MaxMind (CSV editions) |
| Size bound | the format's 32-bit data pointers: about 4 GiB of data section (to be checked against the specification) | our own cap |

**Recommendation:** read MMDB directly for every database beyond the default country file, and do not build CSVs larger than the country file. A city or commercial CSV would need a disk-based sort on the node to stay inside the memory gates, which is a large piece of work for a file that the same providers also publish as MMDB. The country CSV path stays as it is in version 1 (it is proven, and 5.9 MB). Retiring it in favour of DB-IP's country MMDB is a later choice, not asked now (section 9).

### The MMDB format (what must be checked)

From the MaxMind DB File Format Specification, version 2.0. I am sure of the overall shape. The points marked "check" must be confirmed against the published text before T26.10 is built.

1. **Metadata at the end.** The file ends with the marker `\xAB\xCD\xEFMaxMind.com` followed by a map in the data-section encoding. The reader searches the last 128 KiB for the last marker (check the window). The map holds `node_count` (uint32), `record_size` (uint16: 24, 28 or 32), `ip_version` (4 or 6), `database_type` (string), `languages`, `binary_format_major_version` (2), `binary_format_minor_version`, `build_epoch` (uint64) and `description`.
2. **The search tree** starts at offset 0 and is `node_count * record_size * 2 / 8` bytes. Each node has a left and a right record. Walk one bit of the address per node, most significant first. A record value below `node_count` is the next node. A value equal to `node_count` means "no data". A value above it points into the data section at `value - node_count - 16` (check the exact offset rule).
3. **IPv4 in an IPv6 tree** is found by walking 96 zero bits first. The node reached is the same for every IPv4 address, so the reader finds it once at open. Some files also alias `::ffff:0:0/96` (check).
4. **A 16-byte block of zeros** separates the tree from the data section.
5. **The data section** uses a control byte. The top 3 bits give the type: 1 pointer, 2 UTF-8 string, 3 double, 4 bytes, 5 uint16, 6 uint32, 7 map, and 0 for an extended type in the next byte (8 int32, 9 uint64, 10 uint128, 11 array, 12 data-cache container, 13 end marker, 14 boolean, 15 float). The low 5 bits give the size: below 29 it is the size, 29 means 29 plus the next byte, 30 means 285 plus the next 2 bytes, 31 means 65,821 plus the next 3 bytes. A pointer encodes its own length (1 to 4 bytes) in two of the size bits, with fixed bases per length (check the bases). The specification says a pointer never points to a pointer (check).

### Our own reader, not a crate

**Recommendation: a small reader in this repository**, about 700 to 900 lines with tests, in `crates/wrendns/src/geoip/mmdb.rs`. It reads by position through the same `read_at` helper as `.ttgeo`, so nothing is mapped and the file is never on the heap.

**Why not an existing crate.** The candidate is `maxminddb`. To my knowledge it is ISC-licensed, depends on `serde`, `ipnetwork`, `log` and a few small crates, and its `Reader` works over a contiguous byte slice (`AsRef<[u8]>`). It gets one either by reading the whole file into the heap (`Reader::open_readfile`) or through its optional `mmap` feature (`memmap2`, an `unsafe` map). The first puts the whole file on the heap, which breaks the memory gate for any file above a few MiB. The second does not use up the Pi's memory: mapped pages are page cache and the kernel can reclaim them. But they count in VmRSS, which is what the gate measures (`bench/bench.py`), so a busy database fails the gate as measured. It also needs `unsafe` outside `wrendns-net` (AGENTS rule 7, NFR-003).

**What our own reader costs.** About 800 lines of new parser for untrusted input, in place of a widely used crate. It needs its fuzz target in CI (10 minutes a run), a golden test per record size, and maintenance when the format gains a minor version. A parser bug gives a wrong or missing location, not a crash, because of the checks below; that is the risk we take on. I could not verify whether a recent release accepts a positional reader; the design does not depend on it. I could not verify its exact image cost either; with `ipnetwork` it would be a new crate plus the decoder, likely 100 to 200 KiB uncompressed. Other crates (`geoip2`, `maxmind-db-rs` style forks) were not checked and need a `cargo-deny` run if one is proposed. Our own reader adds no dependency and no decision about a licence.

**What the reader must validate**, so a hostile or corrupt file cannot crash the node, loop or read out of bounds:

1. **At open.** The marker is found within the window. The metadata map decodes inside its own bytes. `record_size` is 24, 28 or 32. `ip_version` is 4 or 6. `binary_format_major_version` is 2. The tree size computed in `u64` (`node_count * record_size / 4`) plus 16 is at most the offset of the metadata marker. The data section is then the bytes between, and is not empty. The file length is at most the `max_size` setting.
   The metadata map is decoded with the metadata's start as the base for its pointers (check). The data-section types 12 (data-cache container) and 13 (end marker) are refused there and in the data section.
2. **A full tree pass at install** (not at each open): read the tree in order in 64 KiB pieces and check every record is `< node_count`, `== node_count`, or points inside the data section. This is one sequential read of the tree. For a tree of 50 MB it takes a few seconds on a Pi (estimate; T26.10 measures it). A file that fails is refused before it replaces the database in use.
3. **At each lookup.** At most 128 steps for IPv6 and 32 after the IPv4 start node; every step reads 6, 7 or 8 bytes from a computed offset that the open checks keep inside the tree. With 28-bit records a node is 7 bytes and the middle byte is split: its high nibble is the top of the left record and its low nibble the top of the right record (check). The walk to the IPv4 start node at open may reach "no data" or a data record before 96 bits; then every IPv4 address has that answer, and the reader keeps it instead of a node.
4. **At each decode.** Every offset and length is checked against the data section's end before a read. Sizes are computed in `u64` with checked arithmetic. Nesting depth is at most 8. At most 64 pointers are followed for one record, and a pointer to a pointer is refused. A map has at most 512 entries and an array 512 elements; a string kept is at most 256 bytes and must be valid UTF-8 (a longer one is cut at a character boundary). Fixed-size types must have their exact or largest sizes: a double 8 bytes, a float 4, a uint16 at most 2, a uint32 at most 4, an int32 at most 4, a uint64 at most 8, a uint128 at most 16. A boolean has no payload; its value is the size field, which must be 0 or 1. Only the keys we use are decoded; the rest are skipped by size. Any failure gives "no location" for that address and a counter, never a panic (`unwrap` and `expect` are not used, AGENTS rule 7).
5. **A fuzz target** `fuzz/fuzz_targets/mmdb.rs` (beside `qlog_segment.rs` and the others) feeds random files and random lookups, and asserts no panic and no read past the end.

**Which fields are read.** The MaxMind-compatible keys: `country.iso_code`, `subdivisions[0].iso_code` and `subdivisions[0].names.en`, `city.names.en`, `location.latitude`, `location.longitude`, `location.accuracy_radius`, `autonomous_system_number`, `autonomous_system_organization`. DB-IP's Lite MMDB files are said to use these keys; T26.10 checks them against the real files (I could not open the files here). The language is `en` in version 1.

### What the format's text and the real files showed (T26.10 step 1, 2026-11-30)

Checked against the format's published specification (version 2.0, read 2026-11-30) and against DB-IP's real files for 2026-11, downloaded to a scratch directory and never kept in the repository. The reader (`crates/wrendns/src/geoip/mmdb.rs`) matches the text on every point below; the points where the design above was wrong or silent are marked **differs**.

- **Metadata.** The last `\xAB\xCD\xEFMaxMind.com` marks it; the specification gives no search window, only a 128 KiB limit for the metadata including the marker, so the reader searches the last 128 KiB (as designed). The metadata's own pointers are relative to its start.
- **Tree.** 24-bit records: 6 bytes a node; 28-bit: 7 bytes with the middle byte holding bits 27..24 of both records (left in the high nibble); 32-bit: 8 bytes. A record equal to `node_count` is "no data"; above it the data offset is `record - node_count - 16`, and `node_count + 1` to `node_count + 15` are invalid (the reader refuses them at install and at lookup). 16 zero bytes separate the tree from the data (not checked to be zero: not a safety property).
- **Pointers.** 11, 19, 27 and 32 bits, with the bases 0, 2048, 526336 and none. **Differs from the design's "check":** the specification says it is illegal for a pointer to point to a pointer; the reader refuses it, and none of the 644,380 distinct records of the two real files has one.
- **Extended types** are the second byte plus 7 (8 to 15); 12 (data cache container) and 13 (end marker) are refused.
- **IPv4 in an IPv6 tree** is found by 96 zero bits. **Differs:** MaxMind's own databases also alias `::ffff:0:0/96` and `2002::/16` (6to4) to the IPv4 root, and Teredo cannot be aliased. The reader looks an IPv4-mapped IPv6 address up as IPv4 and reads no alias: a 6to4 or Teredo address is looked up as the IPv6 address it is (no data in the DB-IP files, which do not alias them).
- **Size.** The data section is limited to 4 GiB by the 32-bit pointers and a field to 16,843,036 bytes. `max_size` (at most 4 GiB) therefore covers any file a tree can address; the nightly synthetic file is 4,095 MiB.
- **The real files** (DB-IP Lite, 2026-11): City Lite is `DBIP-City-Lite`, an IPv6 tree of 14,288,330 nodes with **28-bit** records, 60,125,343 bytes gzipped and 126,873,350 on disk (2.11 times); ASN Lite is `DBIP-ASN-Lite (compat=GeoLite2-ASN)`, 1,162,869 nodes with **24-bit** records, 5,237,630 gzipped and 9,648,279 on disk (1.84 times), so the estimate of 3 times is safe. Both files are `<stem>-lite-YYYY-MM.mmdb.gz` under `https://download.db-ip.com/free/` (`city`, `asn`), answered with `Content-Length`, `ETag`, `Last-Modified` and `Accept-Ranges: bytes`, so the size check and the resume work as for the country file. Their `build_epoch` is the first of the month.
- **Keys, differs from the design.** Every one of the 561,356 distinct City Lite records and 83,024 ASN Lite records decodes (0 refused). City Lite has `country.iso_code` (all), `subdivisions[0].names.en` (559,802), `city.names.en` (561,348; some names carry a district, "Berkeley (North Berkeley)"), `location.latitude` and `longitude` (all); it has **no `subdivisions[0].iso_code`** and **no `location.accuracy_radius`**, so a region code and an accuracy are absent for DB-IP (the reader leaves them out, and a later task must not promise them). ASN Lite has `autonomous_system_number` and `autonomous_system_organization` in every record and nothing else. `description.en` is "DB-IP.com - IP to City" and "DB-IP.com - IP to ASN".
- **Cost measured here** (a 24-thread x86 host, debug build, warm cache; **not a Pi**): the tree pass reads City Lite in 0.77 s and ASN Lite in 61 ms; the whole install from the gzip takes 2.7 s and 0.23 s; a lookup is under 4 ms cold and under 1 ms warm for a 2,000-address run on the synthetic file.

### Sources supported

| Source | Format | Key | Licence and what the product must show | Version |
|---|---|---|---|---|
| DB-IP IP to Country Lite (default, today) | CSV gz, 4.6 MB | none | CC BY 4.0: "IP geolocation by DB-IP.com" with the licence link (already in `docs/third-party-notices.md:63`, the GeoIP card and the world view's footer) | kept |
| DB-IP IP to City Lite | MMDB gz, 60 MB | none | CC BY 4.0, the same attribution | 1 |
| DB-IP IP to ASN Lite (network owner) | MMDB gz (size to check; its CSV is 7 MB) | none | CC BY 4.0, the same attribution | 1 |
| MaxMind GeoLite2 or GeoIP2, with an account | MMDB in `.tar.gz` | account ID and licence key | GeoLite2: MaxMind's end-user licence, attribution "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com", and the duty to replace or delete old copies within a set period (check the current terms, the product's current name, since MaxMind has renamed its free line, and the attribution text). So for a MaxMind edition the `.prev` is deleted once the new file has served for 7 days, or sooner if the terms set a shorter period, whatever `keep_previous` says. GeoIP2: the admin's own contract | 1 (question 5) |
| A file the admin uploads or places on disk | MMDB, plain or gzipped | none | the admin's own terms; the product shows the file's `database_type`, `description.en` and build date, and an attribution text the admin types. A placed file (`path`) is copied into `dir` through the same checks as a download; the node never reads the admin's path in place, so changing that file later does nothing until the admin installs it again | 1 |
| Any other HTTPS URL | MMDB or the country CSV | optional header token | the admin's terms, as above | 1 |

**Account keys** go in the encrypted secret store (OPS-014): the setting holds `license_key_ref`, the name of a stored secret, the same pattern as `webhook_secret_ref` (`crates/wrendns-config/src/schema.rs:404-406`). The key is never written to the TOML, the audit log, the support package or a status message. A locked store means no licensed download (`secrets_locked` in the status); DNS is not affected.

**MaxMind's download** is a `.tar.gz` with the `.mmdb` inside a directory. A minimal reader of `ustar` headers (512-byte blocks, take the one regular file ending in `.mmdb`, refuse links and paths with `..`) is about 120 lines. MaxMind also serves a `.sha256` file for each download (check), which T26.11 verifies.

### What MaxMind's terms and download API showed (T26.11 step 1, 2026-12-22)

- **Product name (rebranding).** MaxMind renamed its free line from *GeoLite2* to *GeoLite* (the terms note that "GeoLite" may be used with the same meaning as "GeoLite2"), while download edition IDs remain `GeoLite2-Country`, `GeoLite2-City`, and `GeoLite2-ASN` (and paid `GeoIP2-Country`, `GeoIP2-City`, `GeoIP2-ISP`). `[map.geoip] maxmind_editions` allows overriding the edition IDs for paid GeoIP2 subscriptions.
- **Attribution.** The GeoLite End User License Agreement (`https://www.maxmind.com/en/geolite/eula`) requires: *"This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com."* (GeoLite2 wording is also accepted.) This is the default attribution when `provider = "maxmind"` and `[map.geoip] attribution` is unset.
- **Retention of old copies.** The GeoLite EULA requires destroying older versions of the database within **thirty (30) days** following release of the updated database (and immediately upon licence termination). Deleting a MaxMind `.prev` copy once the replacement has served for **7 days** (regardless of `keep_previous`) stays strictly inside that 30-day limit.
- **Daily download limit.** Free GeoLite accounts are capped at **30 database downloads per day**; exceeding it returns `HTTP 429`, mapped to `rate_limited` with exponential backoff.
- **Direct download URL and checksum.** Current permalinks are `https://download.maxmind.com/geoip/databases/<edition_id>/download?suffix=tar.gz` and `?suffix=tar.gz.sha256`, authenticated with HTTP Basic Auth (`account_id:license_key`). `download.maxmind.com` responds with a `302` redirect to object storage (Cloudflare R2); the HTTP client **strips `Authorization` permanently** on any cross-origin redirect so credentials are never forwarded. The `.sha256` body is `<64 hex>  <filename>\n`.


## 3. Large files without memory

### The download

1. **Size first.** "Check" (in the card) and every scheduled update start with a `HEAD` request, or the first response's `Content-Length` when `HEAD` is refused. The card shows the size, the free space on the database's disk and the space the install will need, before anything is written. A size above `max_size` is refused (`too_large`, with both numbers). A scheduled update goes ahead on its own only when the size is within 30 % of the database in use; otherwise it waits for an admin's "Download".
2. **Free space.** `statvfs` on the GeoIP directory on Unix (through `rustix`, already in the tree via `tempfile` and used by `wrendns-cluster`, safe code; its `fs` feature is added). On Windows, which `ttgeo.rs:635` supports for lookups, the free-space check is skipped and the card says "free space not checked"; a full disk then fails the write and the old database stays. Needed space = compressed size + an inflated estimate + the database in use when `keep_previous` keeps it, plus `min_free`. The estimate before the download is 3 times the compressed size for an MMDB and 8 times for a CSV (the country CSV inflates 7 times, 4.6 MB to 32.5 MB). Once the download is complete, the gzip trailer's `ISIZE` gives the real size modulo 4 GiB: a value below the compressed size, or 0, means the file is 4 GiB or more, and the estimate stands. A shortfall is refused before the download as `no_space`, with the numbers.
3. **To disk, resumable.** The body goes through `get_into` to `<dir>/<edition>.part` in 64 KiB pieces, with a small `<edition>.part.json` (URL, ETag or Last-Modified, length, bytes received). The `.part` is `fsync`ed before `.part.json` records a new count (every 8 MiB and at the end). On resume the node takes the smaller of the file's length and the recorded count, cuts the file to it, and sends `Range: bytes=N-` with `If-Range` set to the validator. A `206` appends; a `200` starts again. A plain MMDB with no digest has no CRC, so the format checks of step 5 are its only check; that is stated in the card ("not signed by the source"). The shared client has no range request today; T26.9 adds it to `wrendns-filter`'s client (a header and a `206` case).
4. **Time limits.** The 120 s total becomes an idle limit (no bytes for 60 s) and a total limit that grows with the size (`10 min + 1 min per 100 MiB`, at most 6 h). A failure backs off as today.
5. **Verification.** A digest where the source offers one (MaxMind's `.sha256`; a pinned `sha256` for a fixed mirror), computed while the bytes stream (`ring`, in the tree). Then the gzip CRC, then the format checks: for MMDB the open checks and the tree pass of section 2; for the CSV, today's checks. A new database whose node count (MMDB) or row count (CSV) differs by more than 30 % from the one it replaces is refused, as today.
6. **Inflate as a stream to disk.** The `.part` is inflated with `miniz_oxide`'s streaming state (already used, `ttgeo.rs:415`) to `<edition>.mmdb.tmp`: a 32 KiB window, 64 KiB in and out buffers. The `.part` is deleted once the inflated file passes its checks. A tar member is streamed the same way.
7. **Atomic swap.** `fsync` the new file. When `.prev` is kept, hard-link the current file to `.prev` first (the current name still holds the old file). Then rename the new file over the current name, which replaces it in one step, and `fsync` the directory. A power loss at any point leaves either the old file or the new one under the current name, never neither. Then open the new reader and swap the `Arc` that lookups use (as `ttgeo::publish` does today). A lookup already running keeps the old open file to its end.

The heap memory of the whole download and install is a few hundred KiB, whatever the size. Today's build peaks at +35 MiB for the country file (ADR-1008 (h)). T26.9 moves the country CSV onto the same disk path (body to disk first). This is rework, not a move: `read_gzip_csv` takes the whole body as a slice (`ttgeo.rs:414`) and the pinned digest is computed over it (`mod.rs:627`); both change to read from the `.part` through `Read`. The CSV's rows still go to the heap for the build, which is unchanged and bounded.

### The page cache during an install

The heap stays small, but every byte written and the tree pass's reads go through the page cache. On a Pi with 1 GB of memory, writing 4 GB pushes out the node's own code pages and the query log's hot pages, and builds up dirty pages that the kernel then writes back in a burst. The query log's `fsync` and any DNS worker that takes a major fault would then stall behind it. In Kubernetes the cache is charged to the pod's cgroup (the chart's limit is 512Mi, `deploy/helm/wrendns/values.yaml:233`), so the pod reclaims all through the install. The install therefore:

- writes in 64 KiB pieces at a capped rate (`[map.geoip] write_rate`, default 8 MiB/s, a field in the Limits group), and after every 8 MiB calls `sync_file_range` on Linux for that range, then `posix_fadvise(DONTNEED)` on it, so dirty and clean pages of the `.part` and `.tmp` leave the cache as it goes (both through `rustix`, safe code; elsewhere only the rate cap applies);
- reads the tree pass with `posix_fadvise(SEQUENTIAL)` and drops each 8 MiB behind it with `DONTNEED`;
- runs on a blocking thread at low I/O priority where the system allows it (the idle class of `ioprio_set` on Linux, if a safe binding exists, check; otherwise the rate cap alone);
- never runs while the node is starting or while a list compile runs.

T26.9 and T26.10 measure DNS p99 latency and major faults during a 1 GiB install on a Pi 4 and in a 512Mi pod, against the same load without the install (section 8 and the tasks' ACs).

### Lookups: positional reads, not a memory map

| | Positional reads (`pread`), recommended | Memory map |
|---|---|---|
| Process resident set (VmRSS, what `bench/gate.py` reads as `rss_kib`) | unchanged: only the bytes read into a stack buffer | every touched page counts as `RssFile`: a busy city database can add tens of MiB to VmRSS, up to the file's size |
| Memory gates (ADR-1031: 32 MiB idle class, 128 MiB hard) | hold | the gate as measured would see the mapped pages |
| Page cache | the kernel keeps hot pages in its file cache; they are not in VmRSS | the same pages, now also mapped into the process |
| cgroup (Kubernetes) | file pages are charged to the pod's `memory.current`; they are reclaimable, and the kernel drops them before it kills anything; kubelet's working set is `memory.current` minus `inactive_file`, so pages read often (`active_file`) can show in the working-set metric | the same, plus they are mapped |
| Safety | safe code | `unsafe`, allowed only in `wrendns-net` (AGENTS rule 7) |
| Cost per lookup | one system call per tree step: about 1 to 2 µs each from the page cache (estimate) | a memory read |

**Recommendation:** positional reads, as today. The cost is acceptable because no lookup is on the DNS path. A world answer locates at most 256 prefixes (`MAX_PREFIXES`, `map.rs:278`). A query-log page locates its distinct addresses, at most 1,000 per request. To cut the system calls, a lookup reads 4 KiB-aligned pieces of the tree and keeps up to 64 of them (256 KiB) for the length of one request, so the top levels of the tree are read once per request. Each request has a budget of 250 ms of lookup time; addresses left over carry no location and the response says `budget` (section 6).

### On a Pi with an SD card

Estimates, to be measured in T26.10 on a Pi 4 with an A1 SD card. Assumptions: 100 Mbit/s download, 10 to 20 MB/s sequential write, about 1,500 random 4 KiB reads a second when the page cache is cold.

| | City MMDB (60 MB gz, about 130 MB inflated, estimate) | A several-GB database (say 1.5 GB gz, 4 GB inflated) |
|---|---|---|
| Download | about 5 s (25 s at 20 Mbit/s) | about 2 min (10 min at 20 Mbit/s) |
| Written to the card | 60 + 130 = 190 MB, 10 to 20 s | 1.5 + 4 = 5.5 GB, 5 to 9 min |
| Tree pass | a few seconds | 1 to 3 min, depending on the tree size |
| Free space at the peak | 60 + 130 + 130 (the `.prev`) = 320 MB | 1.5 + 4 + 4 = 9.5 GB, or 5.5 GB without `.prev` |
| Wear per monthly update | 190 MB | 5.5 GB, about 66 GB a year |
| A cold world answer (256 prefixes) | up to about 256 x 10 tree pages = 2,560 reads, about 1.7 s, then warm; the 250 ms budget returns the rest as `budget` and the next refresh fills in | the same pattern; a deeper tree adds a few reads |

66 GB a year is well inside the rated endurance of a 32 GB card of a known brand, but it is not nothing on a cheap card. So `keep_previous` is off by default above 256 MiB, and the GeoIP directory is a setting (`dir`), so a Pi can keep the database on a USB disk.

### The supported upper size

**4 GiB per file, supported and tested.** It is about the MMDB format's own limit (32-bit data pointers; check). A nightly test builds a synthetic 4 GiB MMDB on a CI disk, installs it through the whole path and checks lookups, peak RSS and the time. The Pi figures above are measured on a 130 MB file and a 1 GiB file.

### Limits become settings

Under `[map.geoip]`, admin-only like the rest of the section (ADR-959 section 2), each a field of the GeoIP card:

| Setting | Default | Range | Control |
|---|---|---|---|
| `max_size` | 2 GiB | 16 MiB to 4 GiB | a size field, with the file's size shown beside it after "Check" |
| `min_free` | empty: the larger of 64 MiB and 10 % of the space the install needs | 0 to 64 GiB, or empty | a size field, with the free space and the computed value shown |
| `keep_previous` | `auto` (on up to 256 MiB) | `auto`, `always`, `never` | a choice (a MaxMind edition's `.prev` is deleted after 7 days in every case, section 2) |
| `dir` | `<data_dir>/geoip` | an absolute path the node can write | a path field, checked when saved (exists, writable, free space shown) |
| `write_rate` | 8 MiB/s | 1 MiB/s to 1 GiB/s | a rate field (section 3, the page cache) |

**The data directory is shared.** The query log lives in the same data directory, and its `retention_bytes` defaults to 2 GiB (`crates/wrendns-config/src/schema.rs:3236`). The Helm chart's default volume is 2Gi (`deploy/helm/wrendns/values.yaml:219`). A fixed `min_free` of 1 GiB would refuse even today's 4.6 MB country update once the log passed about 1 GiB, a regression. With the scaled default, the country update needs about 64 MiB free plus 40 MB. When the log has filled the volume, the update is still refused as `no_space` and the card says the query log holds the space and links to its retention setting; the database in use stays. A city or larger edition needs the volume raised: the chart's values file and `docs/running.md` say so beside `persistence.size`, and the card shows the space the edition needs before it is turned on. A 2 GiB `max_size` cannot fit on the chart's default volume; the card says so rather than starting.

## 4. Clusters

| | Each UI-serving node downloads its own (today) | One node fetches, the others take it over the cluster channel | Only UI-serving nodes hold it |
|---|---|---|---|
| Offline after the first fetch | each node on its own | a node needs the fetching peer once | as the first column |
| Provider load and licence | N downloads a month (jitter spreads them); a licensed key may have a daily download limit (check MaxMind's) | 1 download | N for the UI nodes only |
| Disk | N copies | N copies | copies on UI nodes only |
| New code | none | a streamed blob transfer (today's blob path holds up to 256 MiB in memory, `net.rs:835`, `:2399`), with range resume and the same checks on the receiver | none |
| An uploaded file | must be uploaded to each node | uploaded once, spread by the cluster | uploaded to each UI node |

Today's design is already the third column: resolver pods never fetch, and every UI-serving full member fetches (ADR-959 section 2). The answers are located on the node that serves the request (`federated.rs:2544`), so a resolver without a database loses nothing.

**Recommendation:** keep "each UI-serving node downloads its own copy" for version 1 (T26.9 to T26.11). Add "take it from a peer" as T26.13, after version 1, for an uploaded or placed file and for sites where only one node may reach the internet. It streams from a peer that has the file, to disk, with range resume and the receiver's own checks. It starts from ship mode's chunked transfer (`ship.rs`: 512 KiB pieces under the 1 MiB frame limit, a `.part` on the receiver, a hash check before the file is kept); what is new is a total above `MAX_SEGMENT` (256 MiB), resume from an offset after a restart, and the GeoIP checks on the receiver.

**What a node without the database answers.** The world view says `geoip_missing` on that node, as today. A query-log page read on it carries the answer addresses but no `location`, with `locationUnavailable: "geoip_missing"`. Behind a load balancer two UI nodes can hold different months; every `location` names its database (`location.db`) so a reader can tell.

## 5. The answer address

This is the prerequisite that the world view lacks today. It is designed so that the world view by country works with the present country file before any MMDB work.

### What is carried

- **One address per lookup:** the first A or AAAA in the answer section, or none (blocked, NXDOMAIN, NODATA, a CNAME chain with no address, a local answer, a refused query). `answers` keeps the count. Issue 202 asks for "the answer records, or at least the resolved addresses", to match a lookup to a later connection. One address answers "where did this device's lookups point" for most names. It serves connection matching only partly: CDN and round-robin answers often carry several A or AAAA records, and the client may connect to any of them, so a match fails whenever it used another one. Up to 4 addresses costs a count byte plus up to 64 bytes in the ring record (a typical A answer with 4 addresses: about 85 to about 102 bytes), up to 4 dictionary ids per log row, and 17 bytes per distinct address in the log's dictionary as now. The number is decided: one address in version 1 (section 9, question 4).
- **Not in `QueryEvent`.** The address travels beside the event, as the name does: `encode_query(ev, name, answer, buf)`. `QueryEvent` stays 64 bytes, so the worker's stack value and every copy of it do not grow.
- **In the ring record:** one tag byte (0 none, 4, 16) and the bytes. The fixed part goes from 61 to 62 bytes. A typical record goes from about 85 to about 90 bytes for an A answer (+6 %), to about 102 for an AAAA answer, and to 86 with none. ADR-970's fixed 17 bytes were +20 % on every record. Each worker ring holds about 5 % fewer events for A-heavy traffic.
- **In `Record`** (the aggregator's decoded form only): an inline `Answer { len: u8, addr: [u8; 16] }`. `Record` goes from 320 bytes to between 336 and 344 bytes (alignment decides; the pinned test records the new value). `MAX_RECORD` goes from 316 to 333.

### Where the address is known cheaply

- **Cache insert (the miss path).** `entry::prepare` already walks the answer's records to find the TTL offsets. It also notes the offset of the first A or AAAA data in a new `answer_at: u16` field of `Entry`, which fits the padding (35 bytes of fields in 40, to be confirmed by a size assertion). The same offset is returned to the miss path, which copies 4 or 16 bytes.
- **Cache hit.** `entry::write` copies the stored answer into `out`. The hit returns `answer_at` moved by the same amount, and the worker copies 4 or 16 bytes from `out`, which is already in the CPU's cache. No parse on a hit, as T26.1 step 1 proposed.
- **Answers that are not cached** (an upstream answer the cache refuses, a stale answer): the same scan as `prepare`, over at most the first 8 records, on the async completion. That path already waits on the network.

**When the noted offset is no longer true.** The offset is valid only for the bytes `entry::write` (or the miss path) put in `out`. The pipeline can change `out` after that, and each case clears the address:

| Path after the answer is written | What changes | Address recorded |
|---|---|---|
| `entry::write` with `out` too small | a TC answer with the question only | none |
| `cname_block` (`pipeline.rs:2036`): a CNAME target blocked, or an answer address refused by the group's answer filter (FLT-015) | the block answer replaces the message; the status becomes `Blocked` | none |
| `dns64_filter` (`pipeline.rs:2043-2051`): real AAAA left after the exclusions | the message is rebuilt | none in version 1 |
| `dns64_after_cache` (`pipeline.rs:2053-2066`): AAAA synthesized from an A answer | new AAAA records | the IPv4 address the synthesis used, taken where it already reads the A record (off the hit path) |
| `finish` → `truncate_for_udp` (`crates/wrendns-proto/src/writer.rs:291-316`) | every record dropped, OPT moved to the question's end, TC set | none |

The rule, in one place before the event is sent: the address is kept only when the status is still `Cached`, `Forwarded`, `Stale` or `Refreshed`, no rewrite step ran, TC is clear in the final header, and `answer_at` plus 4 or 16 is at most the final length. That is one status compare, one flag test and one length compare, inside the counted gate. A blocked query therefore records none by the status check, not by a special case.

**The option not taken.** `cname_block` already walks every answer record on the hit path whenever a filter, a quick rule or an answer filter is loaded (`pipeline.rs:2287-2298`), so it could note the first address in that walk with no extra parse. It is not chosen: it returns early when none of those is loaded, so the address would then still need `answer_at`, and two sources of the same value are harder to keep right. T26.7 counts both and records the numbers; if the walk is cheaper on the bench corpus with lists loaded, the design switches and says so.

**Counted (T26.7 stage A, 2026-11-29): the choice stands.** With a filter loaded `measure_handle_cost` costs 6,164.2 instructions on BASE; the prototype that noted the offset in `cname_block`'s walk cost +62.0 (6,226.2) and `Entry.answer_at` costs +32.0 (6,196.2), with the same emit-side code in both; with no list loaded the walk does not run, so the prototype has no address at all. `Entry.answer_at` is the one source. The final figures (stage D's re-measure, one method, `scripts/callgrind-per-query.sh`, 7 runs, medians): the hit path without a list is +32.2 (4,336.9 to 4,369.1; a first build was +90, of which +41 was the compiler's `memset` of a record buffer made 17 bytes larger, now gone with a per-thread scratch buffer). The miss path holds the gate: the walk still runs twice on a miss (insert and render, +43 each), but the render no longer builds an entry, so the miss costs 1,539 instructions less than the base end to end (127,287.7 to 125,748.4) and 892 less in the cache (4,821.0 to 3,929.0); see the Proposed note under ADR-1122.

### Where the location is found: at read time

**Recommendation: at read time.** The worker records the address only; the aggregator, the sampler and the log writer do no GeoIP work. Reasons: (1) the hot path and the log writer stay free of file reads; (2) the log stores 16 bytes or fewer per row instead of a country, a city and an owner; (3) a newer database places old rows again, and a node without the database still records the address so it can be placed later; (4) a privacy rise that hides addresses also hides every location, because there is nothing else stored. The cost is that a row read after a database update shows where the address is now, not where it was at the time; `location.db` says which database placed it.

### The live map (world view)

- The sampler on the aggregator thread (ADR-970 section 2) adds, per 5 s slot, a flat table of answer prefixes (a /24 for IPv4, a /48 for IPv6, as `prefix_of` does, `map.rs:1613`) with weighted, sampled and slow counts: at most 256 rows per slot (the device keys allow 1,024, `KEYS_PER_SLOT`, `crates/wrendns-telemetry/src/map.rs:44`; 256 matches the world answer's `MAX_PREFIXES`). Twelve slots of 256 rows of about 40 bytes is about 120 KiB at the cap. The table counts inside the sampler's existing 1 MiB cap (`MAX_BYTES`, `map.rs:48`), not on top of it: when the cap is reached, new prefixes count under `other` as new device keys do. The prefix table's own bound of 120 KiB leaves device keys at least 904 KiB of the cap.
- The node's part sets `answers_recorded: true` and fills `answers` (`api_backend.rs:3047`). `map::world` already merges them across nodes and locates them on the answering node; the arcs, countries and table of T26.5 then work as built and tested against mocked answers.

### The query log

- The writer adds an **answer dictionary** section, like the client dictionary, and an `AnswerId` column: a varint per row, 0 for none. Addresses repeat a lot (CDNs), so most rows cost one or two bytes before zstd, and the dictionary costs 17 bytes per distinct address per block. Estimate: 2 to 6 bytes more per row after compression, to be measured on the bench corpus in T26.7. With the default `retention_bytes` of 2 GiB (`schema.rs:3236`), the log then keeps a few percent fewer rows.
- The segment `VERSION` goes to 2. A reader takes both versions; a version 1 segment has no answers. `fuzz/fuzz_targets/qlog_segment.rs` covers the new section.
- **Ship mode during a rolling upgrade.** A resolver pod in ship mode sends closed segments unchanged to a full member (`crates/wrendns/src/ship.rs:1-17`). The receiver checks only the BLAKE3 hash and stores the file, so it accepts a version 2 file; but an older reader refuses any version but its own (`crates/wrendns-store/src/qlog/format.rs:266`) and its search skips the segment (`search.rs:509-510`). The rows would be invisible on that primary until it upgrades. So the shipper writes version 1 (no answer section) until the target reports it reads version 2: a capability flag in the cluster's version exchange (CLU-010), checked before each segment is closed. Rows written in version 1 for this reason have no answer, which the UI shows as for an older row.
- The stored `Row` gains `answer: Option<IpAddr>`; the API row gains `answer` (section 6).

### Privacy: the settings that suppress it

| Setting | Effect on the answer address |
|---|---|
| `[qlog] privacy_level` 0 | recorded in the log and the map |
| `[qlog] privacy_level` 1 (domains hidden) | not stored in the log: an address often names the site. The map keeps the /24 or /48 prefix, never the full address |
| `[qlog] privacy_level` 2 (domains and clients hidden) | as level 1 |
| `[qlog] privacy_level` 3 (aggregates only) | not kept anywhere, as the world view already does (`map.rs:1717`) |
| `[qlog] record_answers` (new; default `true`, on a new install and after an upgrade: owner decision, question 2) | `false`: not stored in the log at any level; the map is unaffected |
| `[map] enabled = false` | no prefixes kept |
| Excluded clients and the probe name | not logged, as today |

**Today the level is applied only when a row is written.** The writer hashes names at level 1 and zeroes clients at level 2 (`crates/wrendns-store/src/qlog/writer.rs:189-205`); neither `search.rs` nor the query API applies the current level, so a row written at level 0 still shows its full name after a rise to level 1. A rise does not rewrite old segments. The answer column follows the same rule as names and clients, written or not by the level at write time, so a row's fields stay consistent. A read-time filter that hides old rows' names, clients and answers after a rise would be new work for all three fields together; it is not in version 1 and is listed as Open in ADR-1122.

**Today no node stores destination addresses.** Turning this on changes what an existing install keeps: where each device's lookups point, for the log's retention. The owner decided (question 2) that an upgraded node stores them like a new install: `record_answers` defaults to `true` after an upgrade and on a new install, the release notes name the change, and the Query log page shows a one-time notice to admins with a link to the switch. The privacy levels above still suppress it. The support package treats `answer` like `client` (redacted). The new toggle is a switch in the Query log settings card.

### How it is measured, and what happens if it does not fit

- **Method:** the one T36.4 used. `valgrind --tool=callgrind` on a release test binary of each tree, the ignored test `measure_handle_cost` (`crates/wrendns/src/pipeline.rs:7631`) with `COUNT_N=100000` and `COUNT_N=300000`, the difference divided by 200,000. Base today: about 4,000 instructions per query on the hit path. T26.7 adds a miss-path twin (`measure_miss_cost`, a stub upstream) so both paths are counted. Its base is much larger, because callgrind also counts the stub upstream, tokio and the sockets; T26.7 records it. Also: branches and D1 misses per query, reported for base and change, `obs_901_record_sizes_are_pinned` updated, aggregator throughput within the 5 % band of the 7-run A/B (as ADR-970), `bench/ab_hot.py`, and RSS under the Pi profile.
- **Expected:** on a hit, one `u16` returned, one compare, a 4- or 16-byte copy and one tag byte: about 10 to 25 instructions, +0.3 to +0.6 %. On a miss, the offset is noted inside a walk that already runs.
- **Gate:** at most +40 instructions per query on the hit path and on the miss path each, in absolute instructions (40 is 1.0 % of the hit path's base; a percentage of the miss path's larger base would be a far looser limit). Branch and D1 misses are reported; a rise of more than 0.5 per query on either is treated as a failure unless it is shown to be noise across the 7 runs. The +0.9 % of T36.4 was accepted as a stated exception; this gate is the owner's decision on question 1.
- **If it does not fit:** (a) record on misses only, and let the aggregator fill hit events from a bounded table of the last address per view, name and type (4,096 rows, about 200 KiB, on the aggregator thread; keyed by view because the cache key includes it, so a hit is never filled with another view's address; a group with its own upstreams counts as part of the view key where the cache key holds it). The hit path then costs nothing. The cost is coverage: with 4,096 rows against a cache of tens of thousands of entries, most long-tail hits get no address, so the world view leans toward names that were missed recently and toward popular names. T26.7 measures the fill rate on the bench corpus and the world view shows it ("addresses on N % of answers"); (b) if the miss path alone is over the gate too, the feature stays off and `/map/world` keeps `address_not_recorded`, recorded as Open with the counts.

## 6. What the product shows

### Fields

**Query-log row** (`GET /api/v1/queries`, `QueryRow`, and the stream):

| Field | Type | When absent |
|---|---|---|
| `answer` | string, one plain textual address for both families: no zone, no brackets, an IPv4-mapped IPv6 address shown as IPv4; the same form as `client` (`wrendns_telemetry::agg::client_text`, `crates/wrendns-telemetry/src/agg.rs:1366`, used for `client` in `crates/wrendns/src/api_backend.rs:692`). Exactly which address: see "What `answer` is" below | no address in the answer; a question type other than A or AAAA; privacy; `record_answers` off; a row older than the feature. `GET /api/v1/system/info` `recordAnswers` says whether answers are being recorded now |
| `location` | object, only with `?locate=true` | no `answer`; no database on the node that serves the request; the address has no entry; the request's lookup budget ran out |
| `location.country` | string, ISO 3166-1 alpha-2 | the database has no country for it |
| `location.region` | string | country-only database, or none in the file |
| `location.city` | string | country-only database, or none |
| `location.lat`, `location.lon` | number, degrees | no coordinates in the file |
| `location.accuracyKm` | integer | not in the file |
| `location.asn` | integer | no network-owner database |
| `location.networkOwner` | string | no network-owner database |
| `location.db` | string, the database and its date (`dbip-city-lite 2026-11`) | never absent when `location` is present |

**Page:** `locationUnavailable`: `geoip_off`, `geoip_missing`, `privacy` or `budget` (some rows past the 250 ms or 1,000-address budget carry no location). `locate=true` needs the same scopes as the page (`analytics:read` and `querylog:read`).

**The stream and concurrent requests.** `/api/v1/queries/stream` has no request boundary, and at a few thousand queries a second locating every row would be about 10 reads per row on a 4-core Pi, beside the DNS workers. So:

- a located stream keeps a per-stream table of the last 1,024 addresses and their locations, and looks up only addresses not in it;
- it locates at most 200 new addresses a second; rows past that carry `locationUnavailable: "budget"` on the row and the next row with that address is located;
- all locate work on a node, pages and streams together, goes through one semaphore of 2 permits (one on a node with 2 cores or fewer); a page that waits more than 250 ms for a permit answers with `budget` for every row; each permit holds one page set of at most 256 KiB, so the memory bound is 512 KiB;
- the at most 16 streams per node (`crates/wrendns-api/src/lib.rs:2437`) still apply.

T26.12 measures DNS p99 latency on a Pi 4 with a located stream open under load, against the same load with no stream.

**World view** (`GET /api/v1/map/world`): with a city database, each region gains `cities` (at most 16 per country: name, lat, lon, weighted); with a network-owner database, a top-level `owners` list (at most 16: `asn`, `name`, `weighted`, `slow`). The arcs stay by country in version 1; a city database adds dots at city coordinates.

**GeoIP status** (`GET /api/v1/map/geoip`): one entry per database (`edition`: `country`, `city`, `network_owner`) with today's fields plus `format` (`csv`, `mmdb`), `databaseType`, `buildDate`, `sizeBytes`, `freeBytes`, `downloadedBytes` (while running), `attribution`.

**What `answer` is.** The first A or AAAA record in the answer section of the message as it is sent to that client, after the node has followed the CNAME chain (CNAME records come first in the section; the address belongs to the last name of the chain). It is the address a client that takes the first record would connect to. It is filled only when the question type is A or AAAA. Every other type records none: MX, TXT, NS, SRV and the rest carry no connection address, and ANY is left out so the field never means "one of several unrelated records". HTTPS and SVCB rows carry no `answer`: their `ipv4hint` and `ipv6hint` values are hints inside the record's data, not the answer address (RFC 9460 tells a client to prefer the A and AAAA records it resolves itself), and the first-A-or-AAAA walk looks only at record types A and AAAA, so it never reads them. A client that follows the hints would be matched wrongly; leaving them out is the safe choice, and a later version could add a separate `hint` field if a consumer needs it. A NODATA, NXDOMAIN, SERVFAIL, blocked, rewritten, truncated or locally answered response records none, by the rule in section 5 ("The rule, in one place"). One exception, as designed: a DNS64-synthesized AAAA answer records the IPv4 address the synthesis used, not the synthesized AAAA. **"First".** The node does not rotate or reorder records: I found no rotation or shuffle of answer records in `crates/wrendns/src/pipeline.rs` or `crates/wrendns-cache/src`, and a hit copies the stored message (`entry::write`), so the order is the order the upstream sent, kept in the cache. `answer_at` is the offset of the first A or AAAA in the stored message and moves with it into the buffer that is sent. If a later change rotates records, T26.7's test (`obs_003_answer_is_the_first_address_sent`) fails, because it compares `answer` with the first address parsed from the bytes sent to the client, on a hit and a miss, with a CNAME chain and with several records.

**Is it being recorded now?** Several causes make a row lack `answer` and look alike to a polling reader. `GET /api/v1/system/info` returns the log state as `queryLog: bool` and the masking state as `clientIpsMasked` (`crates/wrendns-api/src/model.rs:107`, filled at `crates/wrendns/src/api_backend.rs:973`). It gains `recordAnswers: bool` in the same style: true when this node's log is on, `[qlog] record_answers` is on and the privacy level is 0, so a row written now would carry an address when the answer has one. A reader that sees `false` knows a missing `answer` is the setting or the privacy level, not the answer. It says nothing about a row older than the feature.

**A filter by answer address** (`GET /api/v1/queries?answer=<address>[,<address>...]`, beside `client` and `name`; the MCP query-log tool gains it too) answers "which rows pointed at this address in this window", so a tool can ask "who looked up something that pointed at this address" without keeping its own copy of the log. Cost with today's format, checked in `crates/wrendns-store/src/qlog/search.rs`: the client filter is resolved against the segment's dictionary and then against each block's bloom filter of content hashes, so only blocks that may hold the client are read, and then one column is filtered. The answer filter can use the same path, because the answer dictionary and the `AnswerId` column above have the same shape as the client's. That needs the writer to add each row's answer address to the block bloom, the way it adds clients; it is a small change inside the version 2 format, whose block bloom is 16,384 bits (2 KiB) against version 1's 8,192, so that the answer keys do not raise the false-positive rate of the name and client keys (maintainer decision 2026-11-29, measured in the T26.7 Built note; version 1 blocks keep 8,192 bits and are still read). So it is an indexed lookup, not a scan of the window, at the cost the client filter has. Without the bloom key it would scan the `AnswerId` column of every block in the window. A bloom can say "maybe" for a block that does not hold the address, so a block is read and filtered exactly; the result is exact. The filter takes the address in the form of the `answer` field and matches that form. It accepts a comma-separated list, as `client` does (`crates/wrendns/src/api_backend.rs`: the value is split on commas, trimmed, empty tokens dropped, at most `MAX_CLIENT_TOKENS` = 100 values, else a 400 `invalid_parameter`, and the addresses searched are capped at `MAX_CLIENT_ADDRESSES` = 256 with a truncated flag, lines 591-592 and 1855-1875); a row matches when its answer is any listed address, and a value that is not an address (or the 101st value) is a 400 `invalid_parameter` naming `answer`, as for `client` (maintainer decision 2026-11-29; the first text said 422). There is no `answerNot` in version 1. It is the same task as the field (T26.7), because the bloom key is written with the column and cannot be added to written segments afterwards. Its acceptance test measures blocks read for a rare address against a full scan.

**Issue 202's forward cursor** is not designed here. Its only contact with these fields: `answer` is stored, so it is stable under any cursor; `location` is computed at read time, so the same row read twice can differ after a database update, and `location.db` says why.

### New settings and their UI controls

| Setting | Where in the UI | Who writes |
|---|---|---|
| `[map.geoip] databases` (`country`, `city`, `network_owner`) | GeoIP card: three switches, each with its size and licence line | admin |
| `[map.geoip] provider` (`dbip_lite`, `maxmind`, `url`, `file`) | GeoIP card: a choice | admin |
| `[map.geoip] account_id`, `license_key_ref` | GeoIP card: the account field and a secret field that stores the key in the secret store | admin |
| `[map.geoip] url` (per edition, for `url`) | GeoIP card: URL fields (today's `source_url` is the country one) | admin |
| `[map.geoip] path` (per edition, for `file`) and `PUT /api/v1/map/geoip/file?edition=` (upload, streamed to disk, `max_size`) | GeoIP card: a path field and an Upload button with progress | admin |
| `[map.geoip] attribution` (for `url` and `file`) | GeoIP card: a text field, shown in the world view's footer | admin |
| `[map.geoip] max_size`, `min_free`, `keep_previous`, `dir`, `write_rate` | GeoIP card: Limits (section 3) | admin |
| `[upstream] own_fetches_bypass_lists` (owner decision, question 3: default on) | Settings → Upstreams: a switch | admin |
| "Check" (`POST /api/v1/map/geoip/check`) and "Download" | GeoIP card: buttons; the size and the space are shown before Download | admin |
| `[qlog] record_answers` | Query log settings: a switch | admin (privacy setting, as `privacy_level`) |
| `?locate=true` | Query log page: a "Where answers point" toggle, and a Destination column (address, country code, city and owner on hover) | viewer reads |
| World view city dots and owners | World view: a "Cities" layer switch and an "Owners" table tab | viewer reads |

The MCP query-log tool gains `locate`; the GeoIP status read tool shows the editions. Agents cannot write `[map.geoip]` (ADR-959 section 2); the new fields follow that rule. Every new field has a help topic line under `geoip` or `query-log` and a Playwright test (API-901).

## 7. The node's own fetches and its own block lists (issue 207)

**The fix.** One resolver for every outgoing fetch the node makes itself, `NodeResolver` in `crates/wrendns`, used in place of `SystemResolver` and `ListResolver` in the 19 files of section 1 and in `rfc2136.rs`. Its order:

1. the global `bootstrap` servers, when set (UPS-009);
2. the node's configured upstreams, whenever at least one is configured, asked directly through `wrendns-upstream` with no filter and no policy, the way a cache miss reaches them;
3. when no upstream is configured or all have failed, the system's name servers minus our own listen addresses (`Bootstrap::system`, as `ListResolver` does);
4. only then the OS resolver, as today's last resort.

Step 2 is the change, and it comes before the system's servers on purpose. On the deployments issue 207 is about, `/etc/resolv.conf` often points at a peer node, the cluster's address, a local stub (`127.0.0.53`) that forwards to the node, or CoreDNS that forwards to WrenDNS. None of these is one of our own listen addresses, so "the system's servers minus our listeners" would still reach a WrenDNS with the same block lists, and a later step would never run. Asking the upstreams first avoids that without having to recognise each case. It cannot loop: the fetch is an HTTP client, not a forwarder, as `lists.rs:31-34` already argues. A node whose upstreams are unreachable but whose system resolver works still resolves, through step 3.

**This is a policy change.** Some admins block on purpose hosts the node itself contacts: update checks (`updates.rs`, `selfupdate.rs`), OTLP or sink endpoints, provider APIs. Issue 207 offers "one or both" remedies (the bypass, and an error that names the block). The owner decided (question 3) that the bypass is on by default and follows a setting, `[upstream] own_fetches_bypass_lists`, with a UI control; the named error is built either way. If a setting is chosen, it covers every caller listed in section 1 and `rfc2136.rs` alike, so an admin who blocks a host on purpose turns the bypass off and gets `blocked_by_own_list` instead.

**The error that names the cause**, for the cases that still reach our own listener (step 4) or an upstream that blocks: after a failed fetch, the node asks its filter snapshot about the host (the `explain` match, off the DNS path). When it is blocked by our own lists, or the name resolved to one of the node's own addresses or the block answer, the status code is `blocked_by_own_list` and the message names the list. `error_code` (`mod.rs:660`) and the list downloader's status gain the code; the GeoIP card, the Lists page and the log show it with an "Allow this name" action (an allow rule through the existing path; operator role, audited). A test blocks the fake source's name with a list and checks both the fix (the fetch succeeds through step 2) and the code (with the bypass off). A second test points the resolver configuration at a peer node with the same lists, and a third at a forwarding stub on loopback; both fetches must succeed through step 2.

## 8. Cost

| | Version 1 |
|---|---|
| Image | no new crate. Our MMDB reader, tar reader, range request and disk check: about +100 to +150 KiB uncompressed, about +50 to +70 KiB compressed (estimate; the country feature added about 98 KiB compressed, ADR-1008). UI: about +8 to +12 KiB gzipped (the card, the query-log column, the world layers). Gate: 25 MiB per architecture (ADR-916). |
| Resident memory, no database | the answer address: about +120 KiB at the map's cap (the prefix table) and a few KiB of larger records on the aggregator; the rings' bytes are fixed, so they hold a few percent fewer events instead of growing |
| Resident memory, with a database | the open reader: metadata and the IPv4 start node, a few KiB per edition; a request's page set: at most 256 KiB, freed at the end; the download: a few hundred KiB. Today's build peak (+35 MiB) remains for the country CSV only |
| Page cache | as much of the file as is read often; reclaimable; not in VmRSS (section 3). During an install: bounded by the write rate and dropped behind each 8 MiB (section 3, the page cache); DNS p99 and major faults during a 1 GiB install are measured in T26.9 and T26.10 |
| Disk | country 5.9 MB (today); city about 130 MB plus `.prev` (estimate); several-GB editions as in section 3 |
| Query log | about 2 to 6 bytes per row (estimate, measured in T26.7) |
| Time on a Pi | city: under a minute to download and install at 100 Mbit/s; 4 GB: 10 to 20 min; no build step for MMDB |

**Version 1 includes:** the answer address on the hit and miss paths, behind the counted gate; the world view by country on real nodes with today's file; the answer in query-log rows and `locate=true`; `NodeResolver` and `blocked_by_own_list`; the disk path for every download (size first, free-space check, range resume, streaming inflate, atomic swap, limits as settings); our MMDB reader; DB-IP City Lite and ASN Lite; MaxMind with an account key; a URL or an uploaded or placed MMDB; city dots and owners in the world view.

**Version 1 leaves out:** converting city or commercial CSVs; more than one answer address per row; languages other than English; location filters on the query log (`country=`, `asn=`) and a per-device aggregation route; taking the database from a peer (T26.13); IP2Location's own BIN format; a memory map.

**Order.** The world view works on a real node first:

1. **T26.7** the answer address, counted on the hot path; the map's prefixes; the query-log column; the world view by country with today's country file.
2. **T26.8** `NodeResolver` and `blocked_by_own_list` (small, and it removes the failure the owner's cluster hit).
3. **T26.9** the disk path for downloads (the country CSV moves onto it), limits as settings, the size shown first.
4. **T26.10** the MMDB reader and DB-IP City Lite and ASN Lite.
5. **T26.11** MaxMind with an account key; a URL, an upload or a placed file.
6. **T26.12** the located fields in the query log, the world view's cities and owners, the API, the MCP tools and the UI.
7. **T26.13** (after version 1) taking the database from a peer.

## 9. Decisions taken by the owner (2026-11-29)

The owner decided all eight questions on 2026-11-29. Seven follow the recommendation. Question 2 does not: the owner chose option (a), so an upgraded node stores answer addresses in the query log like a new install, and the body, ADR-1122 and the tasks follow that choice. Each question keeps its text and options below; the chosen option is marked and the others say "not chosen".

1. **Record the lookup's answer address, and under what limit on the work per query?**
   - (a) on every answered query, at most +40 instructions per query on the hit and miss paths each. **Chosen.** The fallback stays as designed: if it does not fit, record on misses only (section 5).
   - (b) the same limit, but only while the map or the query log's answer column is on. Not chosen.
   - (c) on misses only, with the per-view table filling hits. Not chosen, except as the fallback above.
   - (d) no. Not chosen.

2. **What should an upgraded node do about storing answer addresses in the query log?**
   - (a) store them, like a new install. **Chosen (owner decision, 2026-11-29). This differs from the recommendation**, which was (b).
   - (b) new installs store them, upgraded nodes do not until an admin turns `record_answers` on, with a notice on the Query log page. Not chosen. This was the recommendation: today no node stores where devices' lookups point, so an upgrade should not change that without the admin.
   - (c) off everywhere until an admin turns it on. Not chosen.

   What follows from the choice: after an upgrade a node stores answer addresses as a new install does. `[qlog] record_answers` defaults to `true` on new installs and after an upgrade. The privacy rules in section 5 still suppress it (privacy level 1 or above, and `record_answers = false`). The release notes name the change. The Query log page shows a notice once, to admins, saying that answer addresses are now stored and where to turn them off. The world view's in-memory prefixes are not affected by this choice.

3. **Should the node's own fetches skip its own block lists?**
   - (a) always, for every own fetch. Not chosen.
   - (b) yes by default, with a switch (`[upstream] own_fetches_bypass_lists`) for admins who block a host the node contacts on purpose. **Chosen.** The switch has a UI control. The named error `blocked_by_own_list` is built either way.
   - (c) no, only name the block with an "Allow this name" action. Not chosen.

4. **How many answer addresses per query-log row?**
   - (a) the first address only, about 5 bytes per event. **Chosen** for version 1. Up to four may follow later.
   - (b) up to 4, a count byte plus up to 64 bytes per event. Not chosen (later).
   - (c) all of them. Not chosen.

5. **Which fuller databases does version 1 support?**
   - (a) DB-IP's free City and ASN files plus any MMDB file by URL or upload. Not chosen on its own.
   - (b) as (a) plus MaxMind with your account key. **Chosen.** The provider's free City and network-owner files, any MMDB file by URL or upload, and MaxMind with the account key in the encrypted secret store.
   - (c) only DB-IP's free files. Not chosen.

6. **What is the largest database the product supports?**
   - (a) 4 GB per file, the format's practical limit, tested nightly. **Chosen**, with a default limit of 2 GB that an admin can raise.
   - (b) 1 GB. Not chosen.
   - (c) no limit. Not chosen.

7. **Read the MMDB format with our own reader, or add a library?**
   - (a) our own reader, reading the file from disk as needed, fuzz-tested. **Chosen.** No library and no memory map.
   - (b) the `maxminddb` library. Not chosen.

8. **Where do cluster nodes get the database?**
   - (a) each node that serves the UI downloads its own copy. **Chosen** for version 1.
   - (b) one node downloads and the others copy it from that node. **Chosen for later** (T26.13, after version 1).

**Not asked now:** keeping today's country CSV as the default beside the MMDB files. The design keeps it in version 1; switching the default to DB-IP's country MMDB is a later choice, once the MMDB path has run for a release.
