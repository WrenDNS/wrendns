# Network topology and the capabilities beside it (GitHub issue 259) — design

Status: design only, for the owner's decisions. Nothing here is built and no spec file is changed by this note. It answers GitHub issue 259 ("an advanced network map with port-level topology (investigate Omini)") under the owner's direction of 2026-12-02: **WrenDNS expands its own capabilities in the node.** It does not adopt Omini's code base and does not run Omini as a companion. Omini (riccardoalv/omini, MIT, Go and Vue, first published in October 2026) is a reference for method only. Nothing beyond the map is dropped: traffic flows, alert rules, DNS and DHCP checks, changes pushed to devices, configuration backups and device health are each weighed here and given a recommendation.

This note feeds M38 (ADR-1071), which already plans a Wiring view, a Places view, `GET /api/v1/topology` (T38.2) and device pages (T38.7), and whose design task T38.1 names `docs/design/network-map.md`. This page does not replace that design; it supplies the topology method, the data the method needs, and the order and cost of the capabilities around it. Where it disagrees with M38 (the source of the graph, section 2.5), it says so and asks.

**How the facts were checked.** Statements about WrenDNS were checked in the tree at `2cc2c900` (`main`, 2026-12-02) and carry their paths. Statements about Omini come from its published documentation (`docs/map.md`, `docs/alerts.md`, `docs/architecture.md`, `docs/integrations.md`, `docs/decisions.md`), read for an earlier research pass; its source files (`internal/topology`, `internal/flows`) were only listed, not read. They are marked "(Omini docs)". Numbers marked **estimate** were not measured; section 5 says how each was made.

## 1. The gaps

### 1.1 The map and the topology

What a port-level topology needs, what WrenDNS collects today, and what it would take.

| Input | What WrenDNS has (checked) | What it lacks | What it would take |
|---|---|---|---|
| LLDP neighbours | SNMP `lldpRemTable` and `lldpLocPortTable` (`crates/wrendns/src/discovery/snmp_tables.rs`); UniFi `stat/device` `lldp_table` (`discovery/reads.rs` ~399). Both end as free-text labels in `Entry.lldp` (at most 4 per entry, `discovery/inventory.rs` ~284), and as the `lldp` attr in CMDB records and the observation feed | A structured link (local device, local port, remote chassis, remote port). A neighbour whose chassis ID is not a MAC is dropped and counted as `lldp_no_mac`. No management address, no capabilities, no CDP | Keep each neighbour as a structured row in a new bounded topology-facts store (section 2.2); keep non-MAC chassis IDs, matched by management address or system name; read `lldpRemManAddrTable` |
| MAC table per port | SNMP `dot1qTpFdbTable`, else `dot1dTpFdbTable`, with bridge port to ifIndex and FDB ID to VLAN; UniFi `port_table[].mac_table` | Only one edge place per client MAC survives (`Entry.port`, one string). The per-port list is not kept. Ports over 8 learned MACs (`UPLINK_MAC_LIMIT`, `snmp_tables.rs` line 24) or with an infrastructure LLDP neighbour are treated as uplinks and their MACs are dropped (`fdb_uplink`); UniFi does the same with `is_uplink` or more than 8 MACs (`reads.rs` ~341) | Keep per port: the MAC count and, for non-uplink ports, the MAC list (bounded); keep the uplink verdict as a fact instead of only a counter |
| ARP | SNMP `ipNetToPhysicalTable`, else `ipNetToMediaTable`, as class 3 IP-to-MAC bindings | The ARP row's ifIndex is parsed and not used, so a binding has no router or interface. IPv6 rows are counted and dropped | Keep which agent and interface an ARP binding came from (the binding's router), which places a routed network's clients under the right router |
| Leases and names | UniFi clients and reservations, OPNsense leases, Home Assistant, mDNS, configured clients; class 1 bindings and ranked names (ADR-910) | Nothing missing for placement | None |
| Wi-Fi client to access point | UniFi `ap_mac`, resolved to the access point's name (`reads.rs` ~214), kept as `Entry.ap`, a string | No link by identity, no SSID, band, radio, channel or signal | Keep the access point's MAC (an identity, not a name) beside the name; read `essid`, `radio`, `channel`, `signal` from the same `stat/sta` answer (the field names are UniFi's and must be checked on a real answer, section 7) |
| Interfaces | ifDescr, ifName, ifPhysAddress and ifOperStatus are walked per poll | `ifOperStatus` is parsed into `Row::Iface.oper` and never used; nothing about interfaces is stored or exposed; no speed, duplex, counters, ifAlias | Keep the interface list per agent (name, index, MAC, state); add `ifHighSpeed`, `ifAlias` (section 1.2, device health) |
| Uplinks and the device-to-device tree | The uplink verdict exists only to suppress client places (`snmp_tables.rs` ~1079 to 1105); UniFi's `uplink` field is read only as an index (`reads.rs` ~325) | No switch-to-switch, access-point-to-switch or gateway edge anywhere. The observation feed emits `ConnectedTo` only for a client on a switch port (`crates/wrendns/src/cmdb/feed.rs` ~1185) | The builder of section 2 |
| VLANs | One `vlan` per client, from the FDB ID map or UniFi | No VLAN membership per port (egress and untagged lists), no trunk view | `dot1qVlanStaticTable` egress and untagged port lists (read-only) |
| Inference of unmanaged switches | None. A non-uplink port with 2 to 8 MACs places all of them "on that port" as if each were cabled there | No "segment" node | Section 2.4 |
| Memory of MAC tables | None. A client whose MAC aged out of a switch's table loses its place on the next merge | No last-known place | Section 2.4 |
| API | `GET /api/v1/discovery/status` (counts only), the CMDB routes (`/api/v1/cmdb/cis`, records with raw attrs), the observation feed | No inventory API (T25.12 not built), no topology route (T38.2 not built; no `/topology` in `docs/api/openapi.json`), no MCP topology tool | Section 6 |
| UI | `ui/src/pages/Map.svelte` (743 lines) with `ui/src/lib/map.ts`: a DNS query-flow map in five fixed columns; `ui/src/lib/components/Topology.svelte` draws the cluster, not the network | No wiring view; no port, cable or Wi-Fi link drawn anywhere; no export of any map | Section 3 |

### 1.2 The capabilities beside the map

| Capability | What WrenDNS has (checked) | What it lacks | What it would take |
|---|---|---|---|
| **Traffic flows** | DNS query telemetry only: per-client top lists (`crates/wrendns-telemetry/src/agg.rs`), the query log, the map's sampled query flows (ADR-958, ADR-970), GeoIP country, and city and network-owner editions (`crates/wrendns/src/geoip/editions.rs`; ADR-1128, Proposed) | No NetFlow, IPFIX or sFlow listener; no bytes per device; no interface counters. The answer address is not recorded (ADR-970 point 1), so a flow cannot be named by the DNS lookup that led to it | A collector (four decoders), a bounded per-minute aggregation, disk storage, a GeoIP join, and, for names, a revisit of ADR-970 (section 4.3, section 5) |
| **Alert rules** | 25 kinds in `AlertWhen` (`crates/wrendns-config/src/schema.rs` ~1686), evaluated on the primary over the API read model (`crates/wrendns/src/alerts.rs`); six destinations; health reasons in `crates/wrendns/src/health.rs`; inventory findings `ip_conflict`, `new_device`, `default_community` (`inventory.rs` ~471) | No device-offline or quiet rule (DSC-919 specifies `device_quiet`; no code has it); nothing on links, ports, speeds, errors, flapping, optics, LAG, spanning tree, Wi-Fi signal, DHCP pools, WAN; only `disk_full` from host data; no rule on infrastructure CPU, memory or temperature; rules have no per-device scope | New `AlertWhen` kinds computed from the topology and the port and health facts (section 6, milestone C) |
| **DNS and DHCP checks** | Synthetic probes of WrenDNS's own listeners and extra targets (`crates/wrendns/src/probes.rs`, OBS-020); upstream second opinions (`upstream_checks.rs`, OBS-019); SLOs | No check of the other DNS servers the network hands out; no DHCP check of any kind; no rogue-DHCP detection. ADR-091: WrenDNS has no DHCP server. ADR-907 forbids built-in probing for the inventory | DNS: a timed query to each DNS server the routers' networks hand out (small). DHCP: a DHCPDISCOVER sender (an active broadcast, needs an ADR against ADR-907 and host networking) |
| **Changes pushed to devices** | None. Every router call is a read (`crates/wrendns/src/routers.rs`, `discovery/reads.rs`); no `unifi_write` module exists. The SNMP encoder has no write PDU (DSC-003). The guarded change engine (`crates/wrendns/src/guarded/`, ADR-956, ADR-977) changes only the node's own settings. ADR-999 allows one UniFi write (a group member, T25.18, not built) and ADR-1126 (Proposed) a second (a client's display name, M44, not built) | Port off, VLAN changes, fixed IP or reservation, local DNS name on the gateway, Wake-on-LAN, pausing a device. ADR-999 point 1 forbids most of these by name (reservation, fixed IP, block, firewall rule, network, WLAN, device setting) | One ADR per write, each amending ADR-999 point 1 where it applies; SNMP SET would amend DSC-003; a guard that knows the path from the node to the gateway, which needs the topology first (section 6, milestone F) |
| **Configuration backups** | WrenDNS's own backup archive (ADR-063, ADR-965) | No backup of any other device | A read of each device's configuration, stored encrypted, diffed, never restored; device configurations hold secrets (Wi-Fi passphrases, RADIUS keys), so an ADR (section 6, milestone G) |
| **Device health** | Host figures for WrenDNS's own nodes only (`crates/wrendns/src/host.rs`: memory, CPU, load, disk, temperature with `TEMP_WARN_C` 80; CLU-008, CLU-012) | Nothing for switches, access points, the gateway or servers: no SNMP HOST-RESOURCES, ENTITY-SENSOR or EtherLike reads; UniFi `stat/device` system figures, port speed, duplex, PoE and counters not read | Read-only SNMP walks of those MIBs as new opt-in tables, and more fields of the `stat/device` answer the node already fetches (no new request). T38.7's device pages need these |

## 2. The topology method for WrenDNS

### 2.1 The shape

One pure function, `build(facts, memory, now) -> (Graph, Memory)`, with no I/O, no clock read and no randomness: the same inputs give the same graph, byte for byte. It is tested with fixtures (section 2.6). It runs on the `wrendns-inventory` thread on the designated node (`crates/wrendns/src/discovery/thread.rs`, idle priority, never on the query runtime; DSC-002), once after each complete poll round, and the result replaces the previous graph whole. Data of different ages never mix inside one build: each source keeps its last complete answer, and the build reads them all at once (Omini does the same: Omini docs, "collection model").

### 2.2 Inputs: the topology facts

A new bounded store beside the inventory, filled by the poller (`snmp_tables.rs` `interpret()`) and the UniFi reads (`reads.rs`), kept in memory, with only the memory of section 2.4 written to disk in `inventory.json`. Per source (an SNMP agent or a UniFi controller):

| Fact | From | Bound (proposed) |
|---|---|---|
| Infrastructure device: key, MACs, addresses, system name, model, role (gateway, switch, access point) | SNMP own addresses and interfaces; UniFi `stat/device` | 256 devices |
| Interfaces: index, name, alias, MAC, state, speed, a WAN flag | IF-MIB; UniFi `port_table` | 128 per device |
| LLDP neighbour: local port, remote chassis (MAC, else management address, else system name), remote port | LLDP-MIB; UniFi `lldp_table` | 4 per port (today's cap) |
| Port MAC set: learned MACs (count always; list for non-uplink ports), VLAN | BRIDGE and Q-BRIDGE MIB; UniFi `mac_table` | 64 MACs listed per port, 16,384 rows in all |
| Uplink verdict per port, and its reason (LLDP infrastructure neighbour, MAC count over 8, UniFi `is_uplink`) | the existing rule, kept as a fact | — |
| Wireless client: client MAC, access point MAC, SSID, band | UniFi `stat/sta` | the inventory's 4,096 MACs |
| ARP binding with its router and interface | SNMP ARP (the ifIndex already parsed) | the inventory's bindings |
| Leases and names | the inventory as it is | — |

### 2.3 Identity, links and placement

1. **Identity.** Every node of the graph is keyed by the inventory's key: a MAC entry, else an IP-only entry, else (an infrastructure device seen by more than one source) the stable device key the CMDB uses today (`R4`, a UniFi `_id` or the SNMP agent key). Two sources that report one device join on any shared MAC, as the inventory merge already does (ADR-910). A device with no MAC takes the MAC its address has in a class 1 to 3 binding. VRRP, HSRP and GLBP virtual MACs never become a node (the same refused ranges as the observation library, `docs/design/cmdb-companion.md` §3.1).
2. **The centre.** The gateway is the infrastructure device that a router integration reads (`[[router]]`), else the device whose interface carries the default route's next hop in an ARP table. One gateway per location (`[[location]]`); with none, the graph has no centre and says so.
3. **Device links.** An LLDP neighbour matched to a known infrastructure device makes one link with both ports. Seen from both ends, it is one link. An unknown neighbour becomes an `unmanaged` node.
4. **Uplinks.** Today's rule, kept: an infrastructure neighbour, or more than 8 learned MACs, or UniFi's own flag. A port that is a member of an aggregate is an uplink when any member is (needs `IEEE8023-LAG-MIB` or `ifStackTable`; later).
5. **Infrastructure without neighbours** (a switch that does not speak LLDP) is placed like a client, by where its MAC is learned, and its link is marked `inferred`.
6. **Clients.** A Wi-Fi client hangs under its access point (by the access point's MAC, not its name). A wired client goes to the edge-most port that learned it: not an uplink, the fewest MACs; ties go to the lower device key, then the lower port index, so the result is deterministic. A client seen only in a switch table, with no current class 1 to 3 binding and no Wi-Fi record, is not drawn (a stale table entry; Omini docs, step 9). A client with no place hangs under the gateway of the network its address is in, marked `unplaced`.
7. **WAN.** An interface with the WAN flag (UniFi's port data or the router integration) becomes a `wan` node above its gateway. VPN peers are left for later; WrenDNS reads no VPN data today.

Every link carries `kind` (`lldp`, `fdb`, `wifi`, `inferred`), `confidence` (`confirmed`: LLDP, a switch table with the client alone on the port, a Wi-Fi client list; `inferred`: everything else), both ports where known, speed where known, and its sources.

### 2.4 Inference and memory

- **Segments.** A non-uplink port with 3 or more client MACs and no LLDP neighbour becomes one `segment` node (an unmanaged switch, a consumer access point, a hypervisor bridge), with the clients under it and the link marked `inferred`. Today's code already treats more than 8 as an uplink; 3 to 8 is the band that is wrong today (each client is drawn "on the port"). T38.2's acceptance criterion 2 (a port with three MACs and no LLDP neighbour yields one inferred switch) is this rule. Decision D2.
- **Memory of MAC tables.** Switches forget an idle MAC after about five minutes. The builder keeps, per MAC, the last port that learned it and when, for **6 hours** (Omini docs: 6 hours), in memory only. It is used only for a device that is present by another source (a class 1 to 3 binding or a Wi-Fi record), never to make a departed device look present.
- **Memory of placement ("stays where last seen for sure").** A client stays at the last place it was seen *for sure* (alone on a port, on an access point's list) until it is seen for sure somewhere else. A sighting that is not for sure (a shared port, a port toward other gear, ARP only) never moves it. Kept in `inventory.json` with the entry, as one more field, for **30 days** after the entry was last seen (Omini keeps it a year; the inventory itself removes an entry 7 days after its last address, `docs/design/network-inventory.md`, so the memory ends with the entry at the latest). Decision D3.

### 2.5 Where it sits beside the inventory and the CMDB

| Part | Role in topology |
|---|---|
| **Inventory** (node, `inventory.json`, keyed by MAC) | The nodes of the graph and their names, addresses and classes. Stays on the node (ADR-1118). |
| **Topology facts and the builder** (node, new) | The links, the placement and the memory. On the inventory thread of the designated node. Read by the node's own API, the map, the alerts and the device pages. |
| **CMDB** (node today, companion later) | Not an input. ADR-1118 moves the CMDB out of the node (T31.13), and T38.2 as written builds the graph "from the CMDB and the integrations". This note proposes the graph comes from the inventory and the facts, so it keeps working with no companion installed. |
| **Observation feed** | An output: the builder's confirmed links can be sent as `parent` relations (`connected_to`) for switches and access points, not only clients, so the companion gets the same tree. Optional, after the builder. |

### 2.6 Fixtures

The poller already tests against synthetic walks (`tests/fixtures/snmp/managed-switch.walk`, `unifi-gateway.walk`, made by `tests/fixtures/snmp/generate.py`; `crates/wrendns/src/discovery/snmp_fixtures.rs`). The topology fixtures follow the same pattern: synthetic, generated, one JSON file of facts and one golden graph per case. Cases: a gateway, a switch and an access point all with LLDP; a switch without LLDP; an unmanaged switch (3 MACs on one port); a client that roams between two access points; a client whose MAC ages out of the switch (memory keeps it); a stale table entry; a double-NAT gateway; two locations; a non-MAC chassis ID. Omini's fixtures (MIT) are in Omini's own schema and were not read; this note recommends writing our own (decision D12).

## 3. The UI

**Today:** Monitor → Network map (`/map`) draws DNS query flows, not cabling (`Map.svelte`, ADR-958 §8, ADR-979). ADR-1071 decided "one graph, two views" (Wiring and Places) and a lazy chunk with hand-written SVG and no graph library.

| Option | What it is | For | Against |
|---|---|---|---|
| A. One map, a level-of-detail switch | `/map` gets "Simple" (today's DNS flow map) and "Advanced" (wiring) | One place to look | The two drawings have different nodes (queries come from devices that may not be in the inventory; the wiring has switches that never query). One switch over two models confuses both |
| B. A second page | `/wiring` beside `/map` | Each page loads only its chunk | Two places; filters not shared |
| **C. One page, two tabs, and simple/advanced inside Wiring** (recommended) | `/map?view=traffic` (today's page, unchanged) and `/map?view=wiring`; each its own lazy chunk; inside Wiring, **Simple** (gateway, switches, access points, clients folded per port as "+N", segments) and **Advanced** (ports and their numbers, speeds, VLAN tags, inferred links dashed, confidence and sources on hover, uplink and stale markers) | Matches ADR-1071's "views over one graph"; filters (network, VLAN, location, health, device) and the URL stay shared; the advanced detail is a switch, not a second layout | Two chunks to keep under the per-chunk cap |

Common to both levels: deterministic layout with per-user pins (ADR-1071 point 2); the links table under the map as the text equivalent (also the export: JSON and CSV of the table first, SVG of the drawing second); a click on a link shows both ports, speed, confidence, sources and the MACs it carries (advanced); a click on a port shows what is on it and its state; a click on a device opens its detail page (T38.7). Filters by VLAN and subnet are server-side, as `GET /api/v1/map` filters are today.

## 4. Privacy at each level

The privacy level is one global setting (`telemetry.qlog.privacy_level`, ADR-102). Today the inventory hashes names at level 1, and `[discovery] enabled = true` is refused at level 2 and above (`docs/design/network-inventory.md`, Privacy). The DNS map shows devices at levels 0 and 1, hides them at 2 and shows totals at 3 (ADR-958 §7, ADR-970 point 5).

### 4.1 Topology

| Level | Infrastructure (gateway, switches, access points) | Clients | Links and ports |
|---|---|---|---|
| 0 | names and addresses | names, addresses, MACs | all |
| 1 | names hashed like the inventory's; model and role shown | names hashed; addresses shown (as the DNS map does); MACs shown only to admins | all links; port numbers and `ifName` shown |
| 2 | discovery cannot be on, so only what the router reads give: the gateway and the devices UniFi reports as its own | not drawn: one count per port or access point ("4 devices") | links between infrastructure only |
| 3 | as level 2 | counts per access point and switch only | as level 2 |

### 4.2 Port names

A port's number and its `ifName` (`ge-0/0/1`, `Port 7`) are the vendor's labels and are shown at every level where the port is shown. A port's **description** (`ifAlias`, a UniFi port name) is text a person typed and often names a person or a room ("Office desk", a child's name); this note proposes it counts as a name a person gave: hashed at level 1 like a client name, not shown at 2 and 3. Decision D5. Device-supplied strings follow DSC-015 (cut, stripped, rendered as text).

### 4.3 Flow records

A flow record says which device talked to which address, when and how much. It is more revealing than a DNS log line, because it covers traffic that never asked DNS.

| Level | Proposal |
|---|---|
| 0 | per device: bytes in and out per minute (24 hours), per hour (35 days); destinations by address, country and network owner per hour (24 hours); network-wide by country and owner per hour (35 days) |
| 1 | per device totals only, with the device key hashed as the query log hashes clients; destinations by country and network owner only, network-wide, never per device; no addresses kept |
| 2 | network-wide totals per hour, no device key; the collector drops the inside address on decode |
| 3 | the collector is refused (a validation error, as discovery is at 2 and above) |

**Joining the DNS log.** Naming a flow's destination by the lookup that led to it needs the answer address per client, which the node does not record (ADR-970 point 1: it would grow every ring record by about 20 %). Options in decision D9; the recommendation is no name join in the first build. At level 1 and above no join is made in any case (a hashed client cannot be joined honestly to a destination list).

**Retention** is bounded by time and by size, whichever comes first, and disk only; (proposed) nothing kept per device survives a raise of the level: records finer than the new level allows are deleted when it rises.

## 5. Cost against the gates

The gates: image 25 MiB compressed per architecture (ADR-916; 0.1.0 measured amd64 11.1, arm64 10.6, arm/v7 11.0 MiB, `docs/v1-gate.md`; no newer per-architecture figure is recorded there). Memory: idle 32 MiB and loaded 128 MiB, hard in `bench/gate.py` (ADR-1031; edge build 88, 2026-11-25: idle 17.6 MiB, loaded 42.0 MiB settled and 110.5 MiB at the compile peak). The gate measures the server process only (`bench/gate.py` `rss_mib`, by the server's pid) and runs with discovery off, so a separate worker process is not in the gate but is in the container's memory (Helm resolver pods request 128 MiB and are limited at 256 MiB, ADR-1031). UI: 512 KiB gzipped over all of `ui/dist`, lazy chunks included (`ui/scripts/postbuild.mjs`; ADR-1020; the map chunk at most 30 KiB); measured 499.3 KiB on 2026-11-25 (`docs/design/ui-bundle-audit.md`), so about 12.7 KiB was free then. Not re-measured for this note.

**How the estimates were made.** Code size: the CMDB's 8,000 production lines were estimated at 0.2 to 0.5 MiB gzipped of the binary (`docs/design/cmdb-companion.md` §1), so about 25 to 60 KiB per 1,000 lines. UI chunks: `Map` 7.5 KiB gzipped for 743 lines of page, `World` 11.4 KiB, `Cmdb` 9.5 KiB (the 2026-11-19 build). Memory: entry counts times a row size, plus a factor of two for allocator slack; ADR-970's lesson (a hash table cost 4.9 MiB where a flat vector cost 0.6) says these must be measured, not trusted.

| Part | Image (estimate) | Node memory (estimate) | UI (estimate) | Can it be estimated? |
|---|---|---|---|---|
| Topology facts, builder, memory, API | 3,000 to 5,000 lines: **0.1 to 0.3 MiB** | facts at the caps of 2.2 (16,384 MAC rows at about 64 B, 256 devices with 128 interfaces at about 128 B, plus neighbours) about **1.5 to 2.5 MiB**; the graph while built and served about **1 to 2 MiB** more; **0 with discovery off**; on the designated node only | — | yes, roughly; measure at the caps in the build task |
| Wiring view (simple and advanced) | in the UI bundle, embedded gzipped | — | **12 to 25 KiB** gzipped, a lazy chunk | yes; but it does **not** fit the 12.7 KiB that was free on 2026-11-25: room must be made first (decision D4) |
| Port and health reads (SNMP and UniFi) | 1,000 to 2,000 lines: **under 0.1 MiB** | in the discovery worker (capped by `worker_memory_mib`, default 64) while walking; on the node, latest values per port and an hourly history for 7 days: 256 devices × 128 ports × 168 hours × 16 B is about **88 MiB** at the caps, too much, so history is kept per uplink and infrastructure port only (a few hundred ports: **under 1 MiB**) | device pages (T38.7) | yes |
| Alert rules on the topology | under 0.05 MiB | under 0.1 MiB (the engine's sent-once set is capped at 5,000 today, `SENT_ONCE_CAP` in `alerts.rs`) | rule settings controls, under 2 KiB | yes |
| DNS checks of the network's DNS servers | negligible | negligible | a card, under 2 KiB | yes |
| DHCP check | small | negligible | a card | code yes; **whether it can run at all** depends on the install: it needs the node on the LAN segment (host networking: `deploy/helm/wrendns/values.yaml` sets `hostNetwork: false`; the compose bundle drops every capability but `NET_BIND_SERVICE`). A plain UDP socket on port 68 may be enough without raw sockets; not tested |
| **Flows** | four decoders and the store: 3,000 to 5,000 lines, **0.1 to 0.3 MiB**; no new crate expected (SQLite is already in the node) | **cannot be estimated** without an exporter's real rate: it scales with conversations per second, not devices. A per-minute aggregation capped at 65,536 conversations at about 96 B is about 6 MiB; Omini's 300 busiest conversations per minute for 24 hours is 432,000 rows a day, about 20 MiB of disk a day before compression (estimate) | an Internet page and a per-device panel, 10 to 20 KiB | memory and CPU **no**: a measured spike is needed (section 6, milestone E) |
| Changes pushed to devices | small per write | negligible | per write, small | yes; the cost is risk, not size |
| Configuration backups | small | negligible | a diff view, 5 to 10 KiB | disk: up to 50 versions per device, compressed; a UniFi site export's size is **not known** (not read) |

## 6. A recommended order

Milestone numbers after M44 are proposals; check each is free when the roadmap is written. Each milestone is read-only unless it says otherwise.

**A. Topology (inside M38; replaces T38.2's source).** After T25.12 (the inventory API) or with it.
- *A1 Topology facts.* The poller and the UniFi reads keep the facts of section 2.2. AC: (1) the managed-switch fixture gives every port's MAC count and uplink verdict; (2) a non-MAC chassis neighbour is kept, not dropped; (3) the store stays at its caps under a fixture of 20,000 MACs, and the drops are counted.
- *A2 The builder.* Section 2.3 and 2.4 as a pure function. AC: (1) each fixture of 2.6 gives its golden graph; (2) two runs on one input give identical bytes; (3) a port with three MACs and no LLDP neighbour gives one segment (T38.2 AC 2); (4) a MAC that aged out of the switch keeps its place while its lease is current and loses it 6 hours after.
- *A3 API, federation and MCP.* `GET /api/v1/topology` (nodes, links, places; filters network, VLAN, location, device), read on the designated node through the federated read, an MCP read tool, privacy as section 4.1. AC: (1) OpenAPI and MCP snapshots; (2) at level 1 no person-given name or port description appears unhashed; (3) at level 2 no client MAC or address appears.
- *A4 The Wiring view* (T38.3 with section 3's simple and advanced levels). AC: T38.3's four, and (5) the switch between simple and advanced keeps pins and filters.

**B. Port and device health reads.** IF-MIB counters and `ifHighSpeed`, `ifAlias`, EtherLike duplex, HOST-RESOURCES CPU, memory and storage, ENTITY-SENSOR temperatures, each an opt-in table in `[discovery] snmp tables`; more fields of UniFi `stat/device` (port speed, duplex, state, counters, PoE, system figures) from the answer already fetched. Feeds T38.4's per-link rates and T38.7's device pages. AC: (1) a counter that goes backwards skips one round and gives no rate; (2) a rate above twice the port's speed is dropped as a glitch; (3) no write PDU is added (DSC-003 test stays green).

**C. Alert rules on the topology** (after A and B). First set: `device_quiet` (DSC-919, already specified), `infra_offline` (an infrastructure device missing for two rounds), `link_speed_low` (a link between infrastructure under 1 Gbit/s), `half_duplex`, `interface_errors`, `link_flapping` (3 changes in an hour), `ip_conflict` (from the existing finding), `new_devices_burst` (5 in 10 minutes), `unmanaged_segment` (info), `infra_cpu`, `infra_memory`, `infra_temperature`, `dhcp_pool_full` (with #156). AC: (1) each rule is a pure function of the graph and the facts, with a table test at each threshold; (2) each opens, refreshes and resolves once per subject; (3) each follows the privacy level (no device name at level 2).

**D. DNS checks, then a DHCP decision.** D1: each DNS server the routers hand out and the gateway get a timed external query and a local-name query each round; `dns_down`, `dns_slow` (over 500 ms twice), `dns_local`. AC: a fake server that stops answering raises `dns_down` within two rounds. D2: only if the owner takes the active check (decision D8).

**E. Flows: a measured spike first, then the collector.** E0: decode a recorded NetFlow v9 and IPFIX capture (synthetic) in a worker process and measure CPU and RSS at 1,000 and 10,000 flows a second on the Pi profile. Only then E1 to E3: the collector in its own worker process (like `wrendns discovery-worker`), opt-in, listening on configured UDP ports, storing per-minute summaries in SQLite with the retention of section 4.3; the GeoIP country and network-owner join; the Internet page and the per-device panel. AC: (1) the spike's numbers are written into the ADR before E1 starts; (2) the node's own RSS gate is unchanged with flows on; (3) sampled exports are scaled by their sampling rate and marked as estimates.

**F. Changes pushed to devices** (last; each its own ADR; section 8). The precondition is A: the guard (never cut the node off; never cut the network from the gateway) is computed from the topology's path from the node to the gateway. Candidate order: Wake-on-LAN (a packet sent, no device configuration changed), a UniFi client pause, a DHCP reservation on UniFi, a switch port off, VLAN changes last.

**G. Configuration backups** (independent; after B). UniFi first (the controller's settings as sorted JSON from reads), stored with the stored-secrets key, admin-only, diff only, never restored. AC: (1) no secret field is shown in a diff; (2) an unchanged configuration stores no new version.

## 7. Decisions for the owner

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Where the graph comes from | (a) the inventory and new topology facts on the node; (b) the CMDB, as T38.2 is written; (c) the CMDB companion | **(a).** The CMDB leaves the node (ADR-1118, T31.13); the graph must work with no companion. T38.2's text changes. |
| D2 | Unmanaged-switch inference | (a) 3 or more MACs on a non-uplink port without a neighbour is a segment; (b) 2 or more; (c) none | **(a)**, as T38.2 AC 2 already says; the uplink rule (over 8) stays as it is. |
| D3 | How long the topology remembers | MAC memory: 6 h / 1 h / none. Placement memory: 30 days / 1 year / until the entry goes | **6 hours in memory, 30 days on disk**, never longer than the inventory entry. |
| D4 | The UI shape, and making room | (a) one map with a switch; (b) a second page; (c) one page with Traffic and Wiring tabs, simple and advanced inside Wiring. Room: raise the budget, or cut elsewhere first | **(c)**, and measure the bundle before A4; if room is short, cut first (the bundle audit's list), raise the budget only by an ADR. |
| D5 | Port descriptions and privacy | (a) a name a person gave: hashed at 1, hidden at 2+; (b) a vendor label, shown | **(a).** |
| D6 | New SNMP reads (B) | (a) the MIBs of milestone B as opt-in tables; (b) UniFi fields only; (c) none | **(a)**: read-only, in the sandboxed worker, opt-in per table; amends DSC-004's list by ADR. |
| D7 | Alert rules first set | (a) milestone C's list; (b) a smaller set (offline, errors, speed); (c) all of Omini's rules | **(a)**; Omini's Wi-Fi channel and flow rules wait for their data. |
| D8 | DHCP check | (a) active DHCPDISCOVER each round, no REQUEST; (b) none, pools from router reads only (#156); (c) passive listening only | **(b) now**, and (a) later only by an ADR that amends ADR-907, with host networking stated as a requirement. |
| D9 | Flows | (a) the spike, then an opt-in collector in a worker process, no DNS name join; (b) as (a) with a name join, which reopens ADR-970 with a benchmark; (c) no flows | **(a)**. The join stays a later, separate decision. |
| D10 | Changes pushed to devices | (a) none beyond M44 for now; (b) Wake-on-LAN next; (c) Omini's set over time | **(a) until A ships, then (b)**; every other write one ADR at a time. |
| D11 | Configuration backups | (a) UniFi only, encrypted, diff only, no restore; (b) none | **(a), after B**, low priority. |
| D12 | Fixtures | (a) our own synthetic fixtures; (b) Omini's, with MIT attribution | **(a)**: Omini's are in its own schema; its method is the reference. |
| D13 | Placement in the roadmap | (a) A into M38, B to G as new milestones; (b) all in one new milestone | **(a)**; A waits for M38's start (after the public flip, ADR-1071 point 5) unless the owner moves it. |

## 8. What needs an ADR

| Part | ADR | Why |
|---|---|---|
| A, the topology | one new ADR, amending ADR-1071 point 1 | the graph's source (D1), the inference and memory rules (D2, D3), privacy (D5), the new store's caps |
| B, the new reads | one ADR amending DSC-004 and ADR-907's list of reads | new MIBs on other people's devices, still read-only |
| C, alert rules | one ADR | thresholds and privacy for device-scoped alerts |
| D1, DNS checks | one ADR (or an amendment to OBS-020's probes) | queries to DNS servers that are not WrenDNS's own |
| D2, a DHCP check | one ADR amending ADR-907 | an active broadcast on the network |
| E, flows | one ADR | a new listener, storage of who-talked-to-whom, retention, privacy, the measured cost |
| F, **every write to a device** | **one ADR each**, amending ADR-999 point 1 where it applies and DSC-003 for any SNMP SET | the standing rule is that WrenDNS only reads (DSC-001; ADR-1126 is the only other write in flight) |
| Wake-on-LAN | one ADR | an active send, though no device's configuration changes |
| G, backups | one ADR | it reads and stores device secrets |

## 9. What was not verified

- Omini's source was not read; its rules are taken from its documentation.
- UniFi field names for speed, duplex, counters, PoE, SSID, band and signal in `stat/device` and `stat/sta` were not checked against a real answer for this note; a supervised check on the owner's gateway (as T44.2 does) or a recorded fixture comes first.
- The current UI bundle size and the current per-architecture image size were not measured; the figures above are dated.
- Whether a DHCP check works with a plain UDP socket inside the supported installs was not tested.
- Every memory and image figure in section 5 is an estimate; flow cost is unknown until the spike.
