# Network topology and the capabilities beside it (GitHub issue 259) — design

Status: design only, for the owner's decisions. Nothing here is built and no spec file is changed by this note. It answers GitHub issue 259 ("an advanced network map with port-level topology (investigate Omini)") under the owner's direction of 2026-12-02: **WrenDNS expands its own capabilities in the node.** It does not adopt Omini's code base and does not run Omini as a companion. Omini (riccardoalv/omini, MIT, Go and Vue, first published in October 2026) is a reference for method only. Nothing beyond the map is dropped: traffic flows, alert rules, DNS and DHCP checks, changes pushed to devices, configuration backups and device health are each weighed here and given a recommendation.

This note feeds M38 (ADR-1071), which already plans a Wiring view, a Places view, `GET /api/v1/topology` (T38.2) and device pages (T38.7), and whose design task T38.1 names `docs/design/network-map.md`. That file is not written yet (there is no such file on `main`). This page does not replace it; it supplies the topology method, the data the method needs, and the order and cost of the capabilities around it. Where it disagrees with M38 (the source of the graph, section 2.5), it says so and asks.

**How the facts were checked.** Statements about WrenDNS were checked in the tree at `2cc2c900` (the tip of `origin/main` at the last fetch on 2026-12-02; this branch is based on it, and merges made since elsewhere were not read) and carry their paths. Statements about Omini come from its published documentation (`docs/map.md`, `docs/alerts.md`, `docs/architecture.md`, `docs/integrations.md`, `docs/decisions.md`), read for an earlier research pass and not read again for this revision; its source files (`internal/topology`, `internal/flows`) were only listed, not read. They are marked "(Omini docs)". Numbers marked **estimate** were not measured; section 5 says how each was made.

## 1. The gaps

### 1.1 The map and the topology

What a port-level topology needs, what WrenDNS collects today, and what it would take.

| Input | What WrenDNS has (checked) | What it lacks | What it would take |
|---|---|---|---|
| LLDP neighbours | SNMP `lldpRemTable` and `lldpLocPortTable` (`crates/wrendns/src/discovery/snmp_tables.rs`); UniFi `stat/device` `lldp_table` (`discovery/reads.rs` ~399). Both end as free-text labels in `Entry.lldp` (at most 4 per entry, `MAX_LLDP` in `discovery/inventory.rs`), and as the `lldp` attr in CMDB records and the observation feed | A structured link (local device, local port, remote chassis, remote port). A neighbour whose chassis ID is not a MAC is dropped and counted as `lldp_no_mac`. No management address, no capabilities, no CDP | Keep each neighbour as a structured row in a new bounded topology-facts store (section 2.2); keep non-MAC chassis IDs, matched by management address or system name; read `lldpRemManAddrTable` |
| MAC table per port | SNMP `dot1qTpFdbTable`, else `dot1dTpFdbTable`, with bridge port to ifIndex and FDB ID to VLAN; UniFi `port_table[].mac_table` | Only one edge place per client MAC survives (`Entry.port`, one string). The per-port list is not kept. Ports over 8 learned MACs (`UPLINK_MAC_LIMIT`, `snmp_tables.rs` line 24) or with an infrastructure LLDP neighbour are treated as uplinks and their MACs are dropped (`fdb_uplink`); UniFi does the same with `is_uplink` or more than 8 MACs (`reads.rs` ~341) | Keep per port: the MAC count and, for non-uplink ports, the MAC list (so at most 8); keep the uplink verdict as a fact instead of only a counter |
| ARP | SNMP `ipNetToPhysicalTable`, else `ipNetToMediaTable`, as class 3 IP-to-MAC bindings | The ARP row's ifIndex is parsed and not used, so a binding has no router or interface. IPv6 rows are counted and dropped | Keep which agent and interface an ARP binding came from (the binding's router), which places a routed network's clients under the right router |
| Leases and names | UniFi clients and reservations, OPNsense leases, Home Assistant, mDNS, configured clients; class 1 bindings and ranked names (ADR-910) | Nothing missing for placement | None |
| Wi-Fi client to access point | UniFi `ap_mac`, resolved to the access point's name (`reads.rs` ~214), kept as `Entry.ap`, a string | No link by identity, no SSID, band, radio, channel or signal | Keep the access point's MAC (an identity, not a name) beside the name; read `essid`, `radio`, `channel`, `signal` from the same `stat/sta` answer (the field names are UniFi's and must be checked on a real answer, section 9) |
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
| **Traffic flows** | DNS query telemetry only: per-client top lists (`crates/wrendns-telemetry/src/agg.rs`), the query log, the map's sampled query flows (ADR-958, ADR-970), GeoIP country, and city and network-owner editions (`crates/wrendns/src/geoip/editions.rs`; ADR-1128, Proposed). Since ADR-1122 (amending ADR-970 section 1) the query log keeps the first A or AAAA answer address of each row at privacy level 0 (`[telemetry.qlog] record_answers`, default on; none at level 1 and above), and `GET /api/v1/queries` filters by `answer=` | No NetFlow, IPFIX or sFlow listener; no bytes per device; no interface counters. A flow's destination can be named by a lookup only through the query log, only at level 0, and only for the first address of each answer | A collector (four decoders), a bounded per-minute aggregation, disk storage, a GeoIP join, and, for names, a read-time join against the query log's answer column at level 0 (section 4.3, section 5) |
| **Alert rules** | 25 kinds in `AlertWhen` (`crates/wrendns-config/src/schema.rs` ~1686), evaluated on the primary over the API read model (`crates/wrendns/src/alerts.rs`); six destinations; health reasons in `crates/wrendns/src/health.rs`; inventory findings `ip_conflict`, `new_device`, `default_community` (`inventory.rs` ~471) | No device-offline or quiet rule (DSC-919 specifies `device_quiet`; no code has it); nothing on links, ports, speeds, errors, flapping, optics, LAG, spanning tree, Wi-Fi signal, DHCP pools, WAN; only `disk_full` from host data; no rule on infrastructure CPU, memory or temperature; rules have no per-device scope | New `AlertWhen` kinds computed from the topology and the port and health facts (section 6, milestone C) |
| **DNS and DHCP checks** | Synthetic probes of WrenDNS's own listeners and extra targets (`crates/wrendns/src/probes.rs`, OBS-020); upstream second opinions (`upstream_checks.rs`, OBS-019); SLOs | No check of the other DNS servers the network hands out; no DHCP check of any kind; no rogue-DHCP detection. ADR-091: WrenDNS has no DHCP server. ADR-907 forbids built-in probing for the inventory | DNS: a timed query to each DNS server the routers' networks hand out (small). DHCP: a DHCPDISCOVER sender, an active broadcast with costs on the network it probes (section 5, the DHCP row); it needs an ADR against ADR-907 and host networking |
| **Changes pushed to devices** | None. Every router call is a read (`crates/wrendns/src/routers.rs`, `discovery/reads.rs`); no `unifi_write` module exists. The SNMP encoder has no write PDU (DSC-003). The guarded change engine (`crates/wrendns/src/guarded/`, ADR-956, ADR-977) changes only the node's own settings. ADR-999 allows one UniFi write (a group member, T25.18, not built) and ADR-1126 (Proposed) a second (a client's display name, M44, not built) | Port off, VLAN changes, fixed IP or reservation, local DNS name on the gateway, Wake-on-LAN, pausing a device. ADR-999 point 1 forbids most of these by name (reservation, fixed IP, block, firewall rule, network, WLAN, device setting) | One ADR per write, each amending ADR-999 point 1 where it applies; SNMP SET would amend DSC-003; a guard that knows the path from the node to the gateway, which needs the topology first (section 6, milestone F) |
| **Configuration backups** | WrenDNS's own backup archive (ADR-063, ADR-965) | No backup of any other device | A read of each device's configuration, stored encrypted, diffed, never restored; device configurations hold secrets (Wi-Fi passphrases, RADIUS keys), so an ADR (section 6, milestone G) |
| **Device health** | Host figures for WrenDNS's own nodes only (`crates/wrendns/src/host.rs`: memory, CPU, load, disk, temperature with `TEMP_WARN_C` 80; CLU-008, CLU-012) | Nothing for switches, access points, the gateway or servers: no SNMP HOST-RESOURCES, ENTITY-SENSOR or EtherLike reads; UniFi `stat/device` system figures, port speed, duplex, PoE and counters not read | Read-only SNMP walks of those MIBs as new opt-in tables, and more fields of the `stat/device` answer the node already fetches (no new request). T38.7's device pages need these |

## 2. The topology method for WrenDNS

### 2.1 The shape

One pure function, `build(facts, memory, now) -> (Graph, Memory)`, with no I/O, no clock read and no randomness: the same inputs give the same graph, byte for byte. It is tested with fixtures (section 2.6). It runs on the `wrendns-inventory` thread on the designated node (`crates/wrendns/src/discovery/thread.rs`, idle priority, never on the query runtime; DSC-002), once after each complete poll round, and the result replaces the previous graph whole. Data of different ages never mix inside one build: each source keeps its last complete answer, and the build reads them all at once (Omini does the same: Omini docs, "collection model"). It runs only while discovery is on, so it never runs at privacy level 2 or 3 (section 4).

### 2.2 Inputs: the topology facts

A new bounded store beside the inventory, filled by the poller (`snmp_tables.rs` `interpret()`) and the UniFi reads (`reads.rs`), kept in memory, with only the placement memory of section 2.4 written to disk in `inventory.json`. Per source (an SNMP agent or a UniFi controller):

| Fact | From | Bound (proposed) |
|---|---|---|
| Infrastructure device: key, MACs, addresses, system name, model, role (gateway, switch, access point) | SNMP own addresses and interfaces; UniFi `stat/device` | 256 devices |
| Interfaces: index, name, alias, MAC, state, speed, a WAN flag | IF-MIB; UniFi `port_table` | 128 per device, 16,384 in all |
| LLDP neighbour: local port, remote chassis (MAC, else management address, else system name), remote port | LLDP-MIB; UniFi `lldp_table` | 4 per port (today's cap), 4,096 in all |
| Port MAC set: learned MACs (count always; the list for ports with 8 or fewer), VLAN, and per MAC the locally administered flag (the inventory's `randomized`, ADR-910). A port over 8 keeps its count and, of its MACs, only those that are an infrastructure device's own MAC or have a Wi-Fi record (section 2.4 needs both) | BRIDGE and Q-BRIDGE MIB; UniFi `mac_table` | at most 8 listed per port, plus at most 16 matched infrastructure MACs and the Wi-Fi-record MACs of a port over 8; 8,192 rows in all |
| Uplink verdict per port, and its reason (LLDP infrastructure neighbour, MAC count over 8, UniFi `is_uplink`) | the existing rule, kept as a fact | — |
| Wireless client: client MAC, access point MAC, SSID, band | UniFi `stat/sta` | the inventory's 4,096 MACs |
| ARP binding with its router and interface | SNMP ARP (the ifIndex already parsed) | the inventory's bindings |
| Leases and names | the inventory as it is | — |

**Why the two MAC bounds differ from the inventory's.** The list per port is 8 because a port over 8 keeps only its count and its matched MACs; a larger per-port bound could never be reached. The 8,192 rows in all are twice the inventory's 4,096 MAC entries (`MAX_MAC_ENTRIES`, `inventory.rs`) because the facts are taken before the inventory merge: a MAC can sit on a non-uplink port of two sources at once (a client that moved between two switches inside a switch's ageing time, a UniFi and an SNMP read of the same switch), and switch tables hold MACs the inventory drops (infrastructure MACs, stale entries, refused virtual MACs). Rows over the bound are dropped and counted, as `fdb_uplink` is counted today.

### 2.3 Identity, links and placement

**The property.** Every device the inventory holds, and every infrastructure device the facts hold, is drawn exactly once: as one node with one parent link, or as one node in a named group `unplaced` (under the gateway of the network its address is in; at the root when there is no gateway). A node is never drawn twice and never left out. A2 tests it on every fixture. The rules below and in 2.4 are made to meet it; where two rules would give a device two parents, the tie-break picks one, or the device goes to `unplaced`, and the dropped link is counted (`parent_conflict`).

1. **Identity.** Every node of the graph is keyed by the inventory's key: a MAC entry, else an IP-only entry, else (an infrastructure device seen by more than one source) the stable device key the CMDB uses today (`R4`, a UniFi `_id` or the SNMP agent key). Two sources that report one device join on any shared MAC, as the inventory merge already does (ADR-910). A device with no MAC takes the MAC its address has in a class 1 to 3 binding. VRRP, HSRP and GLBP virtual MACs never become a node (the same refused ranges as the observation library, `docs/design/cmdb-companion.md` §3.1). An infrastructure device's own MACs are its interface MACs and, for an access point, its BSSIDs.
2. **The centre.** The gateway is the infrastructure device that a router integration reads (`[[router]]`), else the device whose interface carries the default route's next hop in an ARP table. One gateway per location (`[[location]]`); with none, the graph has no centre and says so. The graph is built outward from the centre. For each device, the port that learns the gateway's own MAC (or the parent's, once placed) faces the centre; rules 3 and 5 and section 2.4 apply to the other ports only, so a leaf switch's uplink never makes a segment.
3. **Device links, LLDP.** A neighbour is matched to a known infrastructure device by, in order: chassis ID as a MAC against its own MACs; chassis ID as a management address against its addresses; chassis ID or system name against its system name (exact, ignoring case). A match makes one link with both ports; seen from both ends, it is one link. With no match the neighbour becomes an `unmanaged` node keyed by its chassis ID, marked `unmatched neighbour`, and the drawing and the API say so; the override of item 7 can merge it into a known device.
4. **Uplinks.** Today's rule, kept: an infrastructure neighbour, or more than 8 learned MACs, or UniFi's own flag. A port that is a member of an aggregate is an uplink when any member is (needs `IEEE8023-LAG-MIB` or `ifStackTable`; later).
5. **Infrastructure without neighbours** (a managed switch or a UniFi access point that does not speak LLDP, or whose neighbour row was not read) is placed by section 2.4 rule 1, and its link is marked `inferred`.
6. **Clients.** A Wi-Fi client hangs under its access point, by the access point's MAC (not its name). **A MAC with a Wi-Fi record is a Wi-Fi client and is drawn only there**: the same MAC in a switch table, on the port toward its access point or on any other, is ignored for placement and does not count toward a segment (2.4). If the record is gone (the access point's last complete list no longer holds the MAC), the MAC is a wired candidate again. A wired client goes to the edge-most port that learned it: not an uplink, the fewest MACs; ties go to the lower device key, then the lower port index, so the result is deterministic. A client seen only in a switch table, with no current class 1 to 3 binding and no Wi-Fi record, is not drawn (a stale table entry; Omini docs, step 9); it is not a device the inventory holds. A client with no place is drawn in `unplaced`.
7. **Several MACs, one device.** The graph keys by MAC, as the inventory does, so a device with several MACs is several nodes unless something joins them: a laptop with a wired and a Wi-Fi MAC, a host whose containers or `macvlan` interfaces have their own MACs, a hypervisor and its guests. The builder joins MACs only where the inventory or an infrastructure source already does (an infrastructure device's own MACs; UniFi's device record). It does not guess a join from a shared name or a shared address. This is a known limit, shown as such: each node carries its MAC, and the manual override that T38.2 already plans (a device's kind) is how the owner says "these are one host", "this is a hypervisor" or "this unmatched neighbour is that switch".
8. **WAN.** An interface with the WAN flag (UniFi's port data or the router integration) becomes a `wan` node above its gateway. VPN peers are left for later; WrenDNS reads no VPN data today.

Every link carries `kind` (`lldp`, `fdb`, `wifi`, `inferred`), `confidence` (`confirmed`: LLDP, a switch table with the client alone on the port, a Wi-Fi client list; `inferred`: everything else), both ports where known, speed where known, and its sources.

### 2.4 Inference and memory

**Segments, and the order of the rules.** For each port that faces away from the centre and has no LLDP neighbour, including a port over 8 MACs, the builder applies these in order and stops at the first that matches. Let the port's *infrastructure set* be the known infrastructure devices with an own MAC among its learned MACs, and its *wired count* the learned MACs that are present and have no Wi-Fi record. "Present" means a current class 1 to 3 binding. Locally administered MACs count: they are real devices on the port now. Refused virtual MACs (VRRP, HSRP, GLBP) and MACs with a Wi-Fi record do not.

1. **Infrastructure on the port.** If the infrastructure set is not empty, the port links to one device of it, chosen by a stated rule: the member X that has tables and learns every other member on a port of X that does not face the centre (so, in a chain core, middle, leaf, the core's port picks the middle switch, because the middle switch learns the leaf on a downward port and the leaf learns the middle switch on its own uplink). The link is `inferred`. The other members are placed through X by the same rules at X's ports. If no member qualifies or more than one does, the whole set goes to `unplaced` and the port gets no link: never two links. The port's other MACs hang under the chosen device. No segment is made, so a switch that does not speak LLDP is never drawn twice.
2. **An unmanaged device behind the port.** If the wired count is 3 or more (decision D2), or the port has more than 8 MACs and an empty infrastructure set: one `segment` node, labelled "several devices behind port N", `inferred`. Up to 8 MACs the wired clients hang under it. Above 8 the facts hold no list (section 2.2), so the node shows its count and the clients stay in `unplaced` unless another port places them. The segment is not called a switch, because the builder cannot tell an unmanaged switch from a consumer access point in bridge mode, a hypervisor's bridge or one host with several container or `macvlan` MACs. The override of 2.3 item 7 names it.
3. Otherwise each wired client is drawn on the port.

Today's code treats more than 8 as an uplink; 3 to 8 is the band where each client is drawn "on the port" today. T38.2 asks for "inferred switches for ports holding several MACs", and its acceptance criterion 2 gives three MACs as the example ("a port with three MACs and no LLDP neighbour yields one inferred switch"); it does not set a threshold, so the threshold is a new decision (D2).

**Memory of MAC tables.** Switches forget an idle MAC after about five minutes. The builder keeps, per MAC, the last port that learned it and when, for **6 hours** (Omini docs: 6 hours), in memory only (lost on restart, never written to disk). It is used only for a device that is present by another source (a class 1 to 3 binding or a Wi-Fi record), never to make a departed device look present. Its bound is the inventory's 4,096 MACs.

**A remembered place is shown as remembered.** A place that comes from either memory is marked `remembered` in the API and drawn dashed, with its age ("last sure sighting 3 h ago"); it is never shown as the current place. Only a current sighting is shown as current.

**Memory of placement ("stays where last seen for sure").** A client stays at the last place it was seen *for sure* (alone on a port, on an access point's list) until it is seen for sure somewhere else. A sighting that is not for sure (a shared port, a port toward other gear, ARP only) never moves it. It is one place per MAC (the last sure one), not a history of places, kept in `inventory.json` as one more field of the entry, so it lasts as long as the entry and no longer. **The entry is the bound:** the inventory removes an entry with no address or import that has not been seen for 7 days (`RETENTION_SECS` in `discovery/thread.rs`, not configurable; `docs/design/network-inventory.md`, Retention); an entry held by an imported scan lasts as long as the import, at most 30 days (`IMPORT_RETENTION_SECS`). Any longer period (Omini keeps a year) is moot unless inventory retention itself grows, which is a separate decision. Rules for MACs that would make the memory wrong or revealing:

- A **locally administered** (randomised) MAC gets no placement memory on disk: it rotates, so a remembered place becomes a ghost node, and if it does not rotate it is still a person's phone. It keeps the 6-hour in-memory MAC memory like any MAC.
- The memory is a location trace of a person's device (which room's port, which access point). Section 4.4 sets what each privacy level keeps and shows. Decision D3.

### 2.5 Where it sits beside the inventory and the CMDB

| Part | Role in topology |
|---|---|
| **Inventory** (node, `inventory.json`, keyed by MAC) | The nodes of the graph and their names, addresses and classes. Stays on the node (ADR-1118). |
| **Topology facts and the builder** (node, new) | The links, the placement and the memory. On the inventory thread of the designated node. Read by the node's own API, the map, the alerts and the device pages. |
| **CMDB** (node today, companion later) | Not an input. ADR-1118 moves the CMDB out of the node (T31.13), and T38.2 as written builds the graph "from the CMDB and the integrations". This note proposes the graph comes from the inventory and the facts, so it keeps working with no companion installed. |
| **Observation feed** | An output: the builder's confirmed links can be sent as `parent` relations (`connected_to`) for switches and access points, not only clients, so the companion gets the same tree. Optional, after the builder. The feed's privacy rule (`crates/wrendns/src/cmdb/feed.rs` module notes; ADR-1005 section 12, ADR-1118 note (c); T31.9b): at level 1 names are hashed as the inventory's are, an FQDN is left out, a configured source's name is one hashed label, and a change of level starts a new epoch; the feed is refused at level 2 and above. The new relations follow it unchanged: a relation names records by their source record ids (`owner|port`), and the port is a vendor label (section 4.2). Not checked for this note: whether a port description (`ifAlias`) reaches the feed's raw attrs today; if it does, D5 applies to the feed too. The feed's privacy tests would gain an infrastructure-relation case. |

### 2.6 Fixtures

The poller already tests against synthetic walks (`crates/wrendns/tests/fixtures/snmp/managed-switch.walk` and `unifi-gateway.walk`, made by `crates/wrendns/tests/fixtures/snmp/generate.py`; read by `crates/wrendns/src/discovery/snmp_fixtures.rs`). The topology fixtures follow the same pattern: synthetic, generated, one JSON file of facts and one golden graph per case. Cases:

- a gateway, a switch and an access point all with LLDP;
- a managed switch without LLDP whose port also carries 3 clients (one switch node, the clients under it, no segment);
- an unmanaged switch (3 present MACs on one port, none of them infrastructure; one segment);
- 2 present MACs on one port (no segment under D2's recommendation);
- a consumer access point in bridge mode (its own MAC and 4 Wi-Fi client MACs on one switch port, not known to UniFi; one segment);
- one host with 3 container or `macvlan` MACs on one port (one segment, three nodes; the known limit of section 2.3 item 7);
- a laptop with a wired and a Wi-Fi MAC (two nodes, no guessed join);
- a randomised MAC that rotates between two rounds (the old MAC gets no placement memory and is not drawn once its binding goes; the new MAC is placed fresh);
- a client that roams between two access points;
- a client whose MAC ages out of the switch (the 6-hour memory keeps it while its lease is current);
- a stale table entry;
- a double-NAT gateway;
- two locations;
- a non-MAC chassis ID of a known device (a management address, then a system name; one node), and one that matches nothing (one `unmanaged` node marked unmatched);
- an unmanaged switch behind a port with more than 8 MACs and no LLDP (one segment with a count, its clients in `unplaced`);
- a managed switch without LLDP behind a busy port (more than 8 MACs, its own MAC among them; one switch node, no segment);
- a chain core, middle switch, leaf switch, the middle and leaf without LLDP (the leaf has one parent, the middle switch);
- two infrastructure MACs on one port where no member qualifies (both in `unplaced`, no link);
- Wi-Fi clients whose MACs are also in the switch table of the port toward a silent access point (drawn once, under the access point, no segment), and the same with the access point's BSSID as the only MAC learned there;
- a Wi-Fi record that has gone while the MAC stays in the switch table (a wired candidate again);
- every fixture is checked against the property of 2.3.

Omini's fixtures (MIT) are in Omini's own schema and were not read; this note recommends writing our own (decision D12).

## 3. The UI

**Today:** Monitor → Network map (`/map`) draws DNS query flows, not cabling (`Map.svelte`, ADR-958 §8, ADR-979). ADR-1071 decided "one graph, two views" (Wiring and Places) and a lazy chunk with hand-written SVG and no graph library.

| Option | What it is | For | Against |
|---|---|---|---|
| A. One map, a level-of-detail switch | `/map` gets "Simple" (today's DNS flow map) and "Advanced" (wiring) | One place to look | The two drawings have different nodes (queries come from devices that may not be in the inventory; the wiring has switches that never query). One switch over two models confuses both |
| B. A second page | `/wiring` beside `/map` | Each page loads only its chunk | Two places; filters not shared |
| **C. One page, two tabs, and simple/advanced inside Wiring** (recommended) | `/map?view=traffic` (today's page, unchanged) and `/map?view=wiring`; each its own lazy chunk; inside Wiring, **Simple** (gateway, switches, access points, clients folded per port as "+N", segments) and **Advanced** (ports and their numbers, speeds, VLAN tags, inferred links dashed, confidence and sources on hover, uplink and stale markers) | Matches ADR-1071's "views over one graph"; filters (network, VLAN, location, health, device) and the URL stay shared; the advanced detail is a switch, not a second layout | Two chunks to keep under the per-chunk cap |

Common to both levels: deterministic layout with per-user pins (ADR-1071 point 2); the links table under the map as the text equivalent (also the export: JSON and CSV of the table first, SVG of the drawing second); a click on a link shows both ports, speed, confidence, sources and the MACs it carries (advanced); a click on a port shows what is on it and its state; a click on a device opens its detail page (T38.7). Filters by VLAN and subnet are server-side, as `GET /api/v1/map` filters are today. At privacy level 2 and 3 the Wiring tab shows why it is empty (section 4.1), as the world view says why it is off.

## 4. Privacy at each level

The privacy level is one global setting (`telemetry.qlog.privacy_level`). The rule that the levels govern everything kept or shown is ADR-102, which is still **Proposed** in `spec/11-decisions.md`, though the code applies it (`Hub::set_privacy`) and later Accepted records (ADR-958, ADR-1122) build on it; this note follows it as the working rule.

Three existing rules bear on the topology, and they do not say the same thing about level 1:

- **The inventory** (`docs/design/network-inventory.md`, Privacy): at level 1 and above names are hashed like client names; at level 2 and above `[discovery] enabled = true` is refused (T25.2; `dsc_001_privacy_level_2_refuses_enable` in `crates/wrendns-config/src/discovery.rs`), "because nothing that identifies a client may be kept". The observation feed follows the same level-1 rule (section 2.5).
- **ADR-907** keeps the inventory to read-only sources and the configured infrastructure; it says nothing per level, and the refusal above is the inventory's own rule.
- **ADR-958 section 7** (the DNS map): at levels 0 and 1 devices are shown "by address and inventory name (clients are not hidden at 1)"; at level 2 devices are not shown and each network has one node "devices hidden by privacy"; at level 3 only network and resolver totals from the counters.

Read together, ADR-958 and the inventory agree only if "inventory name" at level 1 means the inventory's hashed name. Whether the DNS map's code shows a hashed or a clear name at level 1 was not checked for this note. The topology follows the inventory and the feed (hashed at 1), since its nodes are inventory entries; if the owner reads ADR-958 section 7 as clear names at level 1, the two maps would differ, which decision D14 settles.

### 4.1 Topology

| Level | Infrastructure (gateway, switches, access points) | Clients | Links and ports |
|---|---|---|---|
| 0 | names and addresses | names, addresses, MACs | all |
| 1 | every typed string as section 4.2 lists; role shown | names hashed; addresses shown (as ADR-958 §7 shows them); MACs as D14 settles | all links; port numbers and `ifName` shown; port descriptions hashed (4.2) |
| 2 | not drawn: discovery is refused, so the facts store and the builder do not run and hold nothing. The Wiring tab says "off at this privacy level" | not drawn, and **no counts**: a count per port or per access point is derived from switch tables and Wi-Fi client lists, which only discovery reads, and nothing that identifies a client may be kept at this level | none |
| 3 | as level 2 | as level 2 | as level 2 |

No source is allowed to supply client counts per port or access point at levels 2 and 3. The router integration (`crates/wrendns/src/routers.rs`) does read UniFi's `stat/sta` at every level, but for naming clients by MAC, and its client data is subject to the level (addresses dropped at 2 and above, ADR-102); using it for per-access-point counts would be a new use of client data at a level that keeps none. An infrastructure-only graph at level 2 (the gateway, switches and access points and the links between them, from `stat/device` and LLDP between infrastructure, no client MAC kept) is possible in principle but would need the discovery refusal at level 2 to be narrowed by an ADR; it is decision D15, recommended against for now.

### 4.2 Strings a person can type

The topology adds these strings to the inventory's. DSC-918 hides at level 1 every name the inventory view hides, nested attributes included, so each is listed with its rule. "Hashed" means `hashed_label(field, value)` (`crates/wrendns/src/api_backend.rs`), keyed by field so one value cannot be used to test a guess at another; none is shown at level 2 and above, where nothing is drawn. Every device-supplied string follows DSC-015 (cut, stripped, rendered as text).

| String | Level 1 |
|---|---|
| SNMP `sysName`; LLDP remote system name | hashed |
| SNMP `sysDescr` | dropped (free text, often a host name or a location) |
| Model | shown when it is a vendor model code (UniFi `model`, entity MIB); dropped when it would come only from `sysDescr` |
| Port description: `ifAlias`, UniFi port name, LLDP remote port description | hashed (D5) |
| Port number, `ifName`, LLDP remote port ID that is an interface name | shown (vendor labels) |
| SSID | hashed; band and channel shown |
| VLAN name | hashed; VLAN ID shown |
| `[[location]]` name | hashed, as the observation feed hashes a network's name part |
| Unmatched LLDP neighbour's chassis ID that is a name | hashed; a MAC or an address is shown as MACs and addresses are |

The topology API and the feed's `connected_to` use the same hashing as the inventory view. A3 tests it as the feed's tests do: at level 1 no clear value of any listed field appears anywhere in the response.

### 4.3 Flow records

A flow record says which device talked to which address, when and how much. It is more revealing than a DNS log line, because it covers traffic that never asked DNS.

| Level | Proposal |
|---|---|
| 0 | per device: bytes in and out per minute (24 hours), per hour (35 days); destinations by address, country and network owner per hour (24 hours); network-wide by country and owner per hour (35 days) |
| 1 | per device totals only, with the device key hashed as the query log hashes clients; destinations by country and network owner only, network-wide, never per device; no addresses kept |
| 2 | network-wide totals per hour, no device key; the collector drops the inside address on decode |
| 3 | the collector is refused (a validation error, as discovery is at 2 and above) |

**Against the query log's retention.** The query log keeps rows for `retention_days` 30 and at most `retention_bytes` 2 GiB by default (`QlogConfig` in `crates/wrendns-config/src/schema.rs`); at level 0 each row holds the client, the name and, since ADR-1122, the first answer address. The proposal keeps per-device destination addresses for **24 hours**, a thirtieth of the log's default, because a flow record covers traffic the log never sees (direct connections, connections by address, other resolvers) and names no domain to explain it. Per-device byte totals with no destination are kept 35 days, close to the log's 30. At level 1 both keep no answer or destination address. Whether flow retention should simply follow the log's settings instead of its own fixed periods is part of decision D9.

**Joining the DNS log.** Naming a flow's destination by the lookup that led to it needs the answer address per client. Since ADR-1122 the query log records the first A or AAAA address of each answer at level 0 (`record_answers`, default on) and `GET /api/v1/queries` filters by `answer=`, so a join at read time is possible without changing the ring (ADR-970 point 1 is amended). Its limits: level 0 only; the first address only (a flow to a second A record of the same answer is not matched); a cached answer older than the log's window is not matched; and with `record_answers` off there is no join. Options in decision D9; the recommendation is no name join in the first build. At level 1 and above no join is made in any case (the log keeps no answer address there, and a hashed client cannot be joined honestly to a destination list).

**Retention** is bounded by time and by size, whichever comes first, and disk only; (proposed) nothing kept per device survives a raise of the level: records finer than the new level allows are deleted when it rises.

### 4.4 Remembered places

The placement memory and the MAC memory of section 2.4 record where a device was: a port in a room, an access point on a floor. For a phone or a laptop that is a person's location.

| Level | Placement memory (disk, in the entry) | MAC memory (in memory, 6 hours) |
|---|---|---|
| 0 | kept: one last sure place per MAC, never for a randomised MAC, gone with the entry (7 days unseen, or the import's 30 days) | kept |
| 1 | as decision D3 sets (recommended: kept as at 0, keyed by the MAC and shown as MACs are shown at level 1, D14) | kept |
| 2, 3 | none: discovery is refused, and both memories are deleted when the level rises to 2 or when discovery is turned off | none |

Either memory is shown as remembered, with its age, never as current (section 2.4).

The deletion on a raise is new code: today `inventory.json` is not described as wiped when the level rises, only discovery's start is refused. The build task adds it for the topology fields at least (section 6, A2's criteria), and reports whether the inventory's other fields need the same.

## 5. Cost against the gates

The gates: image 25 MiB compressed per architecture (ADR-916; 0.1.0 measured amd64 11.1, arm64 10.6, arm/v7 11.0 MiB, `docs/v1-gate.md`; no newer per-architecture figure is recorded there). Memory: idle 32 MiB and loaded 128 MiB, hard in `bench/gate.py` (ADR-1031; edge build 88, 2026-11-25: idle 17.6 MiB, loaded 42.0 MiB settled and 110.5 MiB at the compile peak). The gate measures the server process only (`bench/gate.py` `rss_mib`, by the server's pid) and runs with discovery off, so neither the inventory nor the topology of this note is under any gate today, and a separate worker process is not in the gate but is in the container's memory (Helm resolver pods request 128 MiB and are limited at 256 MiB, ADR-1031). Milestone A adds gated runs with discovery on (A5). At the loaded gate the margin is 128 - 110.5 = 17.5 MiB at the compile peak with discovery off; the note's 4 to 8 MiB plus the inventory's own share (4,096 entries, **estimate** 2 to 4 MiB, never measured) leaves about 5.5 to 11.5 MiB, thin enough that A5 measures the loaded profile too. UI: 512 KiB gzipped over all of `ui/dist`, lazy chunks included (`ui/scripts/postbuild.mjs`; ADR-1020; the map chunk at most 30 KiB gzipped, T26.3); measured 499.3 KiB on 2026-11-25 (`docs/design/ui-bundle-audit.md`), so about 12.7 KiB was free then. Not re-measured for this note.

**How the estimates were made.** Code size: the CMDB's 8,000 production lines were estimated at 0.2 to 0.5 MiB gzipped of the binary (`docs/design/cmdb-companion.md` §1), so about 25 to 60 KiB per 1,000 lines. UI chunks, from the bundle audit's build of **2026-11-25** (`docs/design/ui-bundle-audit.md`): the `Map` page chunk 7.3 KiB gzipped (7,459 B) for 743 lines, and **11.4 KiB with its layout helper `map-*.js` (3.1 KiB) and its stylesheet (1.2 KiB)**, which is the fair comparison for a new map view; `World` 11.1 KiB; `Cmdb` 9.3 KiB (the CMDB design's 9.5 KiB is the earlier 2026-11-19 build). Memory: entry counts times a row size, plus a factor of two for allocator slack; ADR-970's lesson (a hash table cost 4.9 MiB where a flat vector cost 0.6) says these must be measured, not trusted.

**Where UI room comes from.** The Wiring view does not fit the 12.7 KiB that was free on 2026-11-25. The room to use first is T31.13 (the CMDB leaves the node), which frees about **10.5 KiB** (the lazy `Cmdb` chunk, its stylesheet and its API client functions; `docs/design/cmdb-companion.md` §1). T31.13 lands one stable release after T31.12 ships; whether that is before A4 depends on the order of M31 and M38, which is not fixed (M38 waits for the public flip). Other room is on the bundle audit's list (brotli, the help glossary on demand, zopfli), each its own owner decision. Other features will also spend the headroom before A4, so the bundle is measured again when A4 is scheduled.

| Part | Image (estimate) | Node memory (estimate) | UI (estimate) | Can it be estimated? |
|---|---|---|---|---|
| Topology facts, builder, memory, API | 3,000 to 5,000 lines: **0.1 to 0.3 MiB** | facts at the caps of 2.2: 16,384 interfaces at about 128 B (2 MiB), 8,192 MAC rows at about 64 B (0.5 MiB), 4,096 neighbours at about 96 B (0.4 MiB), 256 devices (0.1 MiB): about 3 MiB, **up to 6 MiB** with allocator slack; the 6-hour MAC memory and the placement field (4,096 MACs each at about 48 B) **under 0.5 MiB**; the graph while built and served about **1 to 2 MiB** more. In all **about 4 to 8 MiB at the caps**, on the designated node only, **0 with discovery off**. The 8,192 listed MAC rows are separate from the inventory's 4,096 MAC entries and both can be full, so the inventory's share (above) comes on top. Today's idle 17.6 MiB plus 8 MiB plus the inventory is inside the 32 MiB idle gate, but neither has been gated with discovery on, so A5 measures both, idle and loaded | — | yes, roughly; measured at the caps and gated in A5 |
| Wiring view (simple and advanced) | in the UI bundle, embedded gzipped | — | **14 to 23 KiB** gzipped, a lazy chunk: 1.2 to 2 times today's map with its helper and styles (11.4 KiB), for two levels, ports, pins, zoom and pan, and the links table | yes; it does **not** fit the 12.7 KiB that was free on 2026-11-25; T31.13's 10.5 KiB is the first room (decision D4) |
| Port and health reads (SNMP and UniFi) | 1,000 to 2,000 lines: **under 0.1 MiB** | in the discovery worker (capped by `worker_memory_mib`, default 64) while walking; on the node, latest values per port and an hourly history for 7 days: 256 devices × 128 ports × 168 hours × 16 B is about **88 MiB** at the caps, too much, so history is kept per uplink and infrastructure port only (a few hundred ports: **under 1 MiB**) | device pages (T38.7) | yes |
| Alert rules on the topology | under 0.05 MiB | under 0.1 MiB (the engine's sent-once set is capped at 5,000 today, `SENT_ONCE_CAP` in `alerts.rs`) | rule settings controls, under 2 KiB | yes |
| DNS checks of the network's DNS servers | negligible | negligible | a card, under 2 KiB | yes |
| DHCP check | small | negligible | a card | code yes. **Costs on the network**, each a required part of the ADR if (a) of D8 is ever taken: (1) **the probe's MAC**: a DISCOVER needs a client hardware address; it must be one fixed, documented, locally administered MAC per node, which the inventory and every lease reader ignore, or each probe shows up in UniFi's and OPNsense's lease lists as a class 1 binding, raises a `new_device` finding, and, when the server later offers that address to a real client, an `ip_conflict`; (2) **the offer hold**: a DISCOVER with no REQUEST can make a server reserve the offered address for a while (how long is the server's own setting, not checked for any server here); with one fixed MAC a server normally offers the same address each round, so the cost is one address per probed network, which matters on a small pool; (3) **reach**: a broadcast sees only the node's own broadcast domain, so one DISCOVER checks the network the node sits on, not the others behind relays, and a node with no interface on a VLAN cannot check it; (4) **the socket**: UDP port 68 may already be bound by the host's own DHCP client (on a host-networked node), and a container on a bridge network or a pod without host networking never sees the LAN's broadcasts at all (`deploy/helm/wrendns/values.yaml` sets `hostNetwork: false`; the compose bundle drops every capability but `NET_BIND_SERVICE`). Whether a plain UDP socket is enough on a host-networked install was not tested |
| **Flows** | four decoders and the store: 3,000 to 5,000 lines, **0.1 to 0.3 MiB**; no new crate expected (SQLite is already in the node) | **cannot be estimated** without an exporter's real rate: it scales with conversations per second, not devices. A per-minute aggregation capped at 65,536 conversations at about 96 B is about 6 MiB; Omini's 300 busiest conversations per minute for 24 hours is 432,000 rows a day, about 20 MiB of disk a day before compression (estimate) | an Internet page and a per-device panel, 10 to 20 KiB | memory and CPU **no**: a measured spike is needed (section 6, milestone E) |
| Changes pushed to devices | small per write | negligible | per write, small | yes; the cost is risk, not size |
| Configuration backups | small | negligible | a diff view, 5 to 10 KiB | disk: up to 50 versions per device, compressed; a UniFi site export's size is **not known** (not read) |

## 6. A recommended order

Milestone numbers after M44 are proposals; check each is free when the roadmap is written. Each milestone is read-only unless it says otherwise.

**A. Topology (inside M38; replaces T38.2's source).** After T25.12 (the inventory API) or with it.
- *A1 Topology facts.* The poller and the UniFi reads keep the facts of section 2.2. AC: (1) the managed-switch fixture gives every port's MAC count and uplink verdict; (2) a non-MAC chassis neighbour is kept, not dropped, and a port over 8 keeps its count and its matched infrastructure and Wi-Fi-record MACs; (3) the store stays at its caps (8 listed MACs per port, 8,192 rows, 16,384 interfaces, 4,096 neighbours) under a fixture of 20,000 MACs, and the drops are counted.
- *A2 The builder.* Section 2.3 and 2.4 as a pure function. AC: (1) each fixture of 2.6 gives its golden graph; (2) two runs on one input give identical bytes; (3) a port with D2's number of present MACs, none of them infrastructure, and no LLDP neighbour gives one segment (T38.2 AC 2); (4) a managed switch without LLDP behind a port with 3 clients is one switch node and no segment; (5) a MAC that aged out of the switch keeps its place while its lease is current and loses it 6 hours after; (6) a randomised MAC writes no placement memory; (7) raising the level to 2, or turning discovery off, deletes the placement memory from `inventory.json` and the facts from memory; (8) on every fixture each device the inventory holds is drawn exactly once, and no device has two parent links; (9) a Wi-Fi record wins over a switch-table entry, and a MAC with a Wi-Fi record never counts toward a segment; (10) a remembered place is marked remembered with its age.
- *A3 API, federation and MCP.* `GET /api/v1/topology` (nodes, links, places; filters network, VLAN, location, device), read on the designated node through the federated read, an MCP read tool, privacy as section 4. AC: (1) OpenAPI and MCP snapshots; (2) at level 1 no clear value of any string of section 4.2 appears anywhere in the response (the feed's pattern), and the feed's `connected_to` relations are covered the same way; (3) at level 2 the route answers that discovery is off at this level and returns no node, link or count.
- *A4 The Wiring view* (T38.3 with section 3's simple and advanced levels). AC: T38.3's four, and (5) the switch between simple and advanced keeps pins and filters; (6) the bundle is measured before the task starts and the room it uses is named (T31.13's or a decided cut); (7) a remembered place is drawn dashed with its age.
- *A5 Memory with discovery on, measured and gated.* New profiles in `bench/gate.py` that start the server with discovery on, the inventory full (4,096 entries) and the topology fed synthetic facts at the caps of section 2.2 (a fake SNMP agent or recorded fixtures, no real device), and read the server's RSS as the idle and loaded gates do. AC: (1) the idle and the loaded peak RSS with discovery on at the caps are recorded beside the discovery-off figures, with the inventory's and the topology's shares and the margin to 128 MiB; (2) both are gated hard at the existing 32 and 128 MiB unless the measured figure says otherwise, in which case the limit is an owner decision by ADR (amending ADR-1031), not raised by the task; (3) the discovery worker's peak RSS is reported beside it (it is outside the server's pid).

**B. Port and device health reads.** IF-MIB counters and `ifHighSpeed`, `ifAlias`, EtherLike duplex, HOST-RESOURCES CPU, memory and storage, ENTITY-SENSOR temperatures, each an opt-in table in `[discovery] snmp tables`; more fields of UniFi `stat/device` (port speed, duplex, state, counters, PoE, system figures) from the answer already fetched. Feeds T38.4's per-link rates and T38.7's device pages. AC: (1) a counter that goes backwards skips one round and gives no rate; (2) a rate above twice the port's speed is dropped as a glitch; (3) no write PDU is added (DSC-003 test stays green).

**C. Alert rules on the topology** (after A and B). First set: `device_quiet` (DSC-919, already specified), `infra_offline` (an infrastructure device missing for two rounds), `link_speed_low` (a link between infrastructure under 1 Gbit/s), `half_duplex`, `interface_errors`, `link_flapping` (3 changes in an hour), `ip_conflict` (from the existing finding), `new_devices_burst` (5 in 10 minutes), `unmanaged_segment` (info), `infra_cpu`, `infra_memory`, `infra_temperature`, `dhcp_pool_full` (with #156). AC: (1) each rule is a pure function of the graph and the facts, with a table test at each threshold; (2) each opens, refreshes and resolves once per subject; (3) each follows the privacy level (no device name at level 2).

**D. DNS checks, then a DHCP decision.** D1: each DNS server the routers hand out and the gateway get a timed external query and a local-name query each round; `dns_down`, `dns_slow` (over 500 ms twice), `dns_local`. AC: a fake server that stops answering raises `dns_down` within two rounds. D2: only if the owner takes the active check (decision D8), and then with the four costs of section 5's DHCP row written into its ADR.

**E. Flows: a measured spike first, then the collector.** E0: decode a recorded NetFlow v9 and IPFIX capture (synthetic) in a worker process and measure CPU and RSS at 1,000 and 10,000 flows a second on the Pi profile. Only then E1 to E3: the collector in its own worker process (like `wrendns discovery-worker`), opt-in, listening on configured UDP ports, storing per-minute summaries in SQLite with the retention of section 4.3; the GeoIP country and network-owner join; the Internet page and the per-device panel. AC: (1) the spike's numbers are written into the ADR before E1 starts; (2) the node's own RSS gate is unchanged with flows on; (3) sampled exports are scaled by their sampling rate and marked as estimates.

**F. Changes pushed to devices** (last; each its own ADR; section 8). The precondition is A: the guard (never cut the node off; never cut the network from the gateway) is computed from the topology's path from the node to the gateway. Candidate order: Wake-on-LAN (a packet sent, no device configuration changed), a UniFi client pause, a DHCP reservation on UniFi, a switch port off, VLAN changes last.

**G. Configuration backups** (independent; after B). UniFi first (the controller's settings as sorted JSON from reads), stored with the stored-secrets key, admin-only, diff only, never restored. AC: (1) no secret field is shown in a diff; (2) an unchanged configuration stores no new version.

## 7. Decisions for the owner

**Accept all recommendations:** the owner may answer "accept all recommendations", which takes the bold recommendation of every row below (D1 to D15) as decided.

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Where the graph comes from | (a) the inventory and new topology facts on the node; (b) the CMDB, as T38.2 is written; (c) the CMDB companion | **(a).** The CMDB leaves the node (ADR-1118, T31.13); the graph must work with no companion. T38.2's text changes. |
| D2 | Unmanaged-segment threshold (new: T38.2 gives three MACs only as an example) | (a) 3 or more present wired client MACs (no Wi-Fi record) on a port without a neighbour, and no infrastructure MAC among them, is a segment; (b) 2 or more; (c) no inference | **(a).** Two MACs on a port are often one device (a laptop's dock and its Wi-Fi, a host and one container), so (b) draws many false segments; the uplink rule (over 8) stays as it is, and the infrastructure check comes first so no switch is drawn twice. |
| D3 | How long and where the topology remembers places | MAC memory: (a) 6 hours in memory / (b) 1 hour / (c) none. Placement memory: (a) one last sure place per MAC, kept with the entry (7 days unseen, 30 with an import) at levels 0 and 1, never for randomised MACs, deleted at level 2 or with discovery off; (b) as (a) at level 0 only, in memory only at level 1; (c) none on disk (lost at each restart); (d) longer than the entry, which needs inventory retention lengthened, a separate decision | **MAC memory (a), placement memory (a)**, shown at level 1 as MACs are (D14), and marked remembered with its age. One place per device, bounded by the inventory's own 7 days, is no more than the inventory's current `port` field already holds; (b) is the choice if the owner wants level 1 to keep no location on disk. |
| D4 | The UI shape, and making room | (a) one map with a switch; (b) a second page; (c) one page with Traffic and Wiring tabs, simple and advanced inside Wiring. Room: T31.13's 10.5 KiB, a cut from the bundle audit's list, or a budget raise | **(c)**, measured before A4; use T31.13's room first, then the audit's list; raise the budget only by an ADR. |
| D5 | Port descriptions and the strings of 4.2 | (a) a name a person gave: hashed at 1, hidden at 2+; (b) a vendor label, shown | **(a)**, with every string of 4.2 by its rule. |
| D6 | New SNMP reads (B) | (a) the MIBs of milestone B as opt-in tables; (b) UniFi fields only; (c) none | **(a)**: read-only, in the sandboxed worker, opt-in per table; amends DSC-004's list by ADR. |
| D7 | Alert rules first set | (a) milestone C's list; (b) a smaller set (offline, errors, speed); (c) all of Omini's rules | **(a)**; Omini's Wi-Fi channel and flow rules wait for their data. |
| D8 | DHCP check | (a) active DHCPDISCOVER each round, no REQUEST, with a fixed ignored MAC, on the node's own segment only; (b) none, pools from router reads only (#156); (c) passive listening only | **(b) now.** (a) later only by an ADR that amends ADR-907 and states its four costs (the probe MAC, the offer hold, the reach of one broadcast domain, host networking and port 68). |
| D9 | Flows | (a) the spike, then an opt-in collector in a worker process, its own fixed retention (section 4.3), no DNS name join; (b) as (a) with a read-time name join against the query log's answer column at level 0 (possible since ADR-1122); (c) as (a) with retention following the query log's settings; (d) no flows | **(a)**. The join is cheaper than this note first said, but it covers only level 0 and the first answer address; it stays a later, separate step once flows exist. |
| D10 | Changes pushed to devices | (a) none beyond M44 for now; (b) Wake-on-LAN next; (c) Omini's set over time | **(a) until A ships, then (b)**; every other write one ADR at a time. |
| D11 | Configuration backups | (a) UniFi only, encrypted, diff only, no restore; (b) none | **(a), after B**, low priority. |
| D12 | Fixtures | (a) our own synthetic fixtures; (b) Omini's, with MIT attribution | **(a)**: Omini's are in its own schema; its method is the reference. |
| D13 | Placement in the roadmap | (a) A into M38, B to G as new milestones; (b) all in one new milestone | **(a)**; A waits for M38's start (after the public flip, ADR-1071 point 5) unless the owner moves it. |
| D14 | Names and MACs at level 1 on the Wiring view | Names: (a) hashed, as the inventory and the observation feed hash them; (b) clear, reading ADR-958 §7 ("clients are not hidden at 1") as clear names. MACs, the node key: shown as the inventory view shows them (not traced to code for this note), or hashed | **(a)**: the topology's nodes are inventory entries and should not show more than the inventory keeps; MACs follow whatever the inventory view and the feed do, checked when A3 is built; the DNS map's own behaviour at level 1 is checked then too, and if it shows clear names, which rule wins is put to the owner then. |
| D15 | The topology at level 2 | (a) off, with the reason shown, no counts; (b) an infrastructure-only graph (gateway, switches, access points, their links; no client MAC kept, no counts), which narrows the discovery refusal at level 2 by an ADR | **(a)**: level 2 promises that nothing identifying a client is kept, and the facts come from the same reads that see clients; (b) can be revisited if an owner at level 2 asks for it. |

## 8. What needs an ADR

| Part | ADR | Why |
|---|---|---|
| A, the topology | one new ADR, amending ADR-1071 point 1 | the graph's source (D1), the inference and memory rules (D2, D3), privacy (D5, D14, D15), the new store's caps, the discovery-on memory gate (A5, amending ADR-1031 only if its limit changes) |
| B, the new reads | one ADR amending DSC-004 and ADR-907's list of reads | new MIBs on other people's devices, still read-only |
| C, alert rules | one ADR | thresholds and privacy for device-scoped alerts |
| D1, DNS checks | one ADR (or an amendment to OBS-020's probes) | queries to DNS servers that are not WrenDNS's own |
| D2, a DHCP check | one ADR amending ADR-907 | an active broadcast on the network, with the four costs of section 5 as required content |
| E, flows | one ADR | a new listener, storage of who-talked-to-whom, retention against the query log's, privacy, the measured cost |
| F, **every write to a device** | **one ADR each**, amending ADR-999 point 1 where it applies and DSC-003 for any SNMP SET | the standing rule is that WrenDNS only reads (DSC-001; ADR-1126 is the only other write in flight) |
| Wake-on-LAN | one ADR | an active send, though no device's configuration changes |
| G, backups | one ADR | it reads and stores device secrets |

## 9. What was not verified

- Omini's source was not read; its rules are taken from its documentation, read in an earlier pass and not again for this revision. Its details (licence, first publication, the 6-hour memory, the year of placement memory, 300 conversations a minute, step 9) should be checked by the owner before they feed a decision.
- UniFi field names for speed, duplex, counters, PoE, SSID, band and signal in `stat/device` and `stat/sta` were not checked against a real answer for this note; a supervised check on the owner's gateway (as T44.2 does) or a recorded fixture comes first.
- The current UI bundle size and the current per-architecture image size were not measured; the figures above are dated.
- Whether the DNS map shows a hashed or a clear inventory name at level 1, and whether the inventory view and the feed show MACs clear at level 1 (D14), were not checked in their code.
- Whether a port description reaches the observation feed's raw attrs today was not checked.
- How long common DHCP servers hold an address offered to a DISCOVER with no REQUEST was not checked for any server.
- Whether a DHCP check works with a plain UDP socket inside the supported installs was not tested.
- Every memory and image figure in section 5 is an estimate; flow cost is unknown until the spike; the inventory's own memory with discovery on has not been measured (A5).
