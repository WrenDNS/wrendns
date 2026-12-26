# DHCP: boot options, vendor options and DHCPv6: design notes (GitHub issue 316, T52.1)

**Requirements:** OPS-906 to OPS-909. **ADR:** ADR-1210. **Milestone:** M52 in `spec/10`.
**Builds on:** `docs/design/dhcp.md` (the DHCPv4 server and its failover rules), ADR-1132, ADR-1138
point 5. Nothing here changes a rule of `docs/design/dhcp.md` section 4.5.

**Status: decided.** The owner took the choices of section 8 on 2026-12-25, each as recommended;
ADR-1210 records them.

## 1. What is on main today (checked in the code)

- The parser (`crates/wrendns-dhcp/src/wire/parse.rs`) reads options 12, 50, 53, 54, 55, 57 and 61
  and skips every other one, so the server does not know that a client is a boot ROM or a phone.
- The builder (`wire/build.rs`) writes options 1, 3, 6, 15, 28, 42, 51, 53, 54, 58, 59 and 119. The
  header fields `siaddr`, `sname` and `file` stay zero.
- There is no DHCPv6 code.
- A pool is shared configuration (`[[dhcp.pool]]`), admin only, never open to agents, with a dry run
  and an audit entry. `DhcpPoolConfig` refuses unknown fields, so a new field needs a cluster version
  gate, as `relay_agents` has (`Feature::DhcpRelay`).

## 2. Rules for both option features

1. **No entry, no change.** A client that matches no entry gets the same bytes as before. This is a
   test, not only an intention: replies are compared with a pool that has no entries.
2. **Matched by what the client says it is.** An entry names a client type or a vendor class. There
   is no "send to everybody" entry.
3. **Typed, never raw.** No field takes hex or an option number outside the fixed list. So no entry
   can replace the mask, router, DNS servers, lease times or server identifier.
4. **Options never touch the lease rules.** They are added when the reply is built, after the
   decision. The rule functions in `crates/wrendns-dhcp/src/rules` do not see them.
5. **Same guard as a pool.** Admin only, no agent route, dry run, audit, configuration files win. The
   preview says in words what a matching device will do.
6. **What a client sends stays in memory.** Vendor class, user class, architecture and machine
   identifier are used for the one reply. They are not stored, logged or shown.

## 3. Boot options (OPS-906)

```toml
[[dhcp.pool]]
name = "lab"
# ...
boot = [
  { client = "bios",     server = "192.0.2.20", file = "undionly.kpxe" },
  { client = "uefi-x64", server = "192.0.2.20", file = "ipxe.efi" },
  { client = "http-x64", url = "http://192.0.2.20/ipxe.efi" },
  { client = "ipxe",     url = "http://192.0.2.20/menu.ipxe" },
]
```

**Client types.** Each may appear once in a pool, so the order of the list has no meaning.

| Type | Recognised by |
|---|---|
| `ipxe` | user class (option 77) is `iPXE`, plain or length-prefixed; tested first, because iPXE also says `PXEClient` |
| `http-x64`, `http-arm64` | vendor class (60) starts with `HTTPClient`; architecture (93) 16 or 19 |
| `bios`, `uefi-x86`, `uefi-x64`, `uefi-arm64` | vendor class starts with `PXEClient`; architecture 0; 6; 7 or 9; 11 |

7 and 9 are both taken as x64, because RFC 4578 and the IANA registry swap them. A client of another
architecture matches nothing and gets no boot options. T52.2 checked the numbers against EDK2
(`MdePkg/Include/IndustryStandard/Dhcp.h`, which has all seven) and iPXE (`src/include/ipxe/dhcp.h`, the
PXE ones). iPXE sends its user class as the plain bytes `iPXE` (`src/net/udp/dhcp.c`).

**Checks on an entry.** `server` and `file` together, or `url` alone. `server` is a unicast IPv4
literal. `file` is 1 to 127 printable ASCII characters. `url` is at most 255, with scheme `http`,
`https` or `tftp`, and no user name or password in it. An HTTP type takes only an `http` or `https`
`url`; `bios` and the `uefi` types take only `server` and `file`; `ipxe` takes either.

**What is sent,** in the OFFER and the ACK of DISCOVER and REQUEST, never in a NAK or an INFORM:
- `server` and `file`: `siaddr`, the header's `file`, and options 66 and 67.
- `url`: option 67. For an HTTP type also option 60 with `HTTPClient`, which that firmware needs to
  accept the offer. Option 60 is never sent to a `PXEClient`, because it makes the ROM look for a
  PXE boot server.
- Option 97 is returned as received, when it has its defined length of 17.

**Size.** Boot options come after the lease, mask, router and first DNS server, and before the search
list, NTP servers and domain. If they still do not fit the client's size (option 57, or 548 bytes),
all of them are left out together and a counter goes up: half a boot answer is worse than none.

**Left out on purpose.**
- *A TFTP or HTTP file server.* It adds a file store and an unauthenticated service to the DNS host.
- *ProxyDHCP* (boot answers beside another DHCP server). It answers on a LAN where another server is
  active, which is the state that OPS-905 refuses.

**Risk.** A boot entry decides what a network-booting device runs. PXE has no proof of who answers.
The preview and the help text say so, and recommend `https` or Secure Boot where the firmware has it.

## 4. Vendor and client-class options (OPS-907)

```toml
vendor = [
  { class = "ubnt", controller = "192.0.2.30" },
  { class = "examplephone", tftp_name = "provision.example.com" },
  { class = "exampleap", sub_options = [ { code = 1, ipv4 = ["192.0.2.31"] } ] },
]
```

- `class` is 1 to 64 printable ASCII characters and matches when the client's option 60 starts with
  it (case matters). The longest match wins; two entries with one `class` are an error. `PXEClient`
  and `HTTPClient` are refused here: boot options have their own list.
- One entry gives one or more of:

| Field | Option | Value |
|---|---|---|
| `controller` | 43, sub-option 1 | one IPv4 address (the UniFi form: `01 04` and the address) |
| `sub_options` | 43 | up to 16 of `{ code = 1..254, <type> = value }`; types `ipv4` (1 to 8), `text` (1 to 64 ASCII), `u8`, `u16`, `u32`; each code once; 255 bytes in all |
| `tftp_name` | 66 | a host name or an IPv4 address |
| `tftp_servers` | 150 | 1 to 4 IPv4 addresses |

`controller` and `sub_options` exclude each other. A client gets boot options or vendor options,
never both. Size rule: as in section 3, left out together and counted.

At most 16 vendor entries in a pool. The class that UniFi devices send (`ubnt`) is from memory and
needs a check on a real device; until then the UI's preset says so.

## 5. DHCPv6: which parts

IPv6 devices get addresses from the router's advertisements (SLAAC). Router advertisements stay with
the router (`docs/design/dhcp.md` section 5). That leaves three jobs:

| Part | Gives | Duplicate risk | Recommendation |
|---|---|---|---|
| **Stateless** (Information-request) | DNS servers, search list | none: no address is given | build in M52 (OPS-908) |
| **Stateful** (IA_NA) | addresses | the same question as DHCPv4 | designed below, not built without its own decision (OPS-909) |
| **Prefix delegation** (IA_PD) | a prefix per device or router | the same, and the router needs a route to each prefix | no: WrenDNS does not route |

The cost of "no" for prefix delegation: Android asks for a prefix per device since 2025, and such a
network must get it from its router.

The standard is RFC 9915 (January 2026), which replaces RFC 8415 and drops temporary addresses and
server unicast. WrenDNS builds neither.

### 5.1 Stateless (OPS-908)

**Configuration.** A `[dhcp.v6]` table, off by default: `enabled` (T52.4; set in the configuration file,
as `[dhcp] enabled` is) and, with T52.5, `dns` (up to 4 IPv6 addresses),
`search` (up to 8 domains), `refresh_secs` (600 to 604800, default 86400). `dns` empty means the
serving node's own addresses that are stable: unique-local first, then global ones that are neither
temporary nor deprecated. With none, the switch-on is refused with that reason.

**On the wire.** UDP 547, multicast group `ff02::1:2`, joined on the LAN interfaces that the node
serves. The reply leaves from the link-local address of the interface the request came in on. The
server identifier is one DUID per node, a UUID made once and kept in the node's data directory (in a
cluster it is computed from the cluster's and the node's IDs, ADR-1211). It
is not shared, because one identifier per node is what DHCPv4 has too (option 54).

**What is answered.** Only an Information-request that arrived by multicast, has a client identifier
or none, names no other server and has no identity association. The reply carries the server
identifier, the client's identifier, options 23 and 24 when asked for, and the refresh time.
Everything else (Solicit, Request, Renew, relayed messages, unicast) is not answered and is counted.
A Solicit that gets no answer leaves the client on SLAAC, as today.

**Who answers.** Only the active node, as rule 1 says, and only where DHCPv4 could serve: one node,
three voters, or a pair and a witness. While nobody answers, devices keep the settings they have.

**Switch-on.** Its own guarded, node-scoped action, separate from DHCPv4: preview, typed phrase,
reason, audit, alert; at least 10 minutes of listen-only; refused while another DHCPv6 server was
seen. Every start begins with listen-only.
- *Seen passively:* clients multicast their Request, Renew and Release with the chosen server's
  identifier, so a foreign server shows itself without a packet from us. A stateless-only server does
  not: its clients name nobody.
- *"Check now"* therefore sends one Information-request per press by an administrator. ADR-907's
  exception covered only the DHCPv4 DISCOVER; ADR-1210 extends it to this one packet.
- *The router's flag.* Devices ask only when the router's advertisement sets "other configuration".
  Linux keeps the last flags per interface and gives them over netlink. The preview shows
  "set", "not set" or "unknown", and never refuses for it.

**Why a guard for something so small.** An answer to DHCPv6 changes the DNS server of every device
that listens; the same step is a known attack on Windows networks. It must be deliberate.

**The parser** follows DHCPv4's rules: a total function in `crates/wrendns-dhcp`, no index, no
unchecked arithmetic, at most 1,500 bytes and 64 options, a cargo-fuzz target, and denied lints.

### 5.2 Stateful, if the owner asks for it (OPS-909)

Left out of M52 (owner decision 2026-12-25) and kept in GitHub issue 516.

Two ways keep "no address is held by two clients":

- **(a) The rules of M51 on IPv6 addresses.** No new argument. The lease row, the store, the
  replication frames and the simulator bridge get a second address type, and new devices wait after a
  failover as in DHCPv4. The largest job of this milestone.
- **(b) Computed addresses (RFC 7943).** The address is a keyed hash of the prefix, the client's DUID,
  its IAID and a counter, with a secret that the cluster shares. Every node computes the same address
  for a client, so a lost store or a failover needs no wait. Three things need care:
  - *Two clients with one hash.* With 62 usable bits and 16,384 clients the chance is about 2⁻³⁵.
    The client's own duplicate check then sends a Decline and the counter goes up. This is
    "practically never", where section 4.5 of `dhcp.md` says "never".
  - *Reservations* are not computed. They need addresses that the hash cannot give, and an address
    moved to another client must wait for the old lease.
  - *The prefix.* Only unique-local or fixed prefixes: one that the provider changes strands leases.

(b) is preferred if this is built. It departs from "the failover rules of M51 apply unchanged", so
it needs the owner's decision, its own record and a simulator run first.

## 6. Cluster, API and UI

- **Version gates** (CLU-010): `boot`, `vendor` and `[dhcp.v6]` each have their own feature, because a
  build can know one and not the next (changed in T52.2; the first text gave `boot` and `vendor` one). A write
  that uses them waits until every member announces the feature; removing them is never held.
- **API:** the pool body of `/api/v1/dhcp/pools/{name}` gains `boot` and `vendor`. DHCPv6 gets its
  settings, state and switch-on under `/api/v1/dhcp/v6`. The MCP tool `get_dhcp_status` reports the
  DHCPv6 state. No agent route writes any of it.
- **UI** on the DHCP page: "Network boot" and "Vendor options" in the pool editor, a DHCPv6 card, and
  help topics. The aim is at most 8 KiB gzipped for the milestone.
- **Metrics:** options left out for size, by kind; DHCPv6 messages by type and result. An alert for a
  foreign DHCPv6 server, with a promtool test.

## 7. Budgets, and what is not proven

No figure here is measured. Each task reports its image delta (ADR-916) and memory delta (ADR-1031).
No new crate is planned. With `[dhcp.v6]` off no socket opens and no task starts.

Not checked:
- real PXE, UEFI HTTP boot or UniFi hardware;
- the text of RFC 4578, RFC 7943 and RFC 9915 and the IANA architecture table, beyond search results:
  T52.2 and T52.4 begin by checking the clauses this note uses;
- DHCPv6 on a physical network with a real router.

Checked since, in a virtual machine with IPv6 and a real client (dhcpcd): the router's flag as the kernel
reports it, and listening and answering under the shipped systemd unit and with the Compose bundle's
capabilities (`NET_BIND_SERVICE` only).

**Found on the way.** A pool's `t1_secs` and `t2_secs` never reach clients: `ReplyConfig` has no field
for them, and the builder always sends one half and seven eighths of the lease. The stored potential
end does use the configured T1. This is a fault of T51.3, handled apart from this milestone's tasks.

## 8. The owner's choices (2026-12-25, each as recommended)

| | Choice | Decided |
|---|---|---|
| 1 | Boot options: entries per client type only, or also a TFTP server or proxyDHCP | entries only |
| 2 | Vendor options: the fixed typed list of section 4, or raw bytes too | typed only |
| 3 | A change of boot or vendor options: as a pool today, or with a typed phrase | as a pool, with a warning in the preview |
| 4 | DHCPv6: stateless only, or stateful too, by (a) or (b) | stateless only; stateful deferred, method to be decided then ((b) is the design's recommendation) |
| 5 | Prefix delegation | no |
| 6 | Who answers stateless DHCPv6: the active node, or every serving node | the active node |
| 7 | Its own guarded switch-on, and one Information-request for "Check now" | yes to both |
| 8 | The T1 and T2 fault of section 7 | a separate fix with a release note |
