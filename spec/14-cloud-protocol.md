# 14 — The Cloud Tunnel Protocol (node to WrenDNS Cloud)

> **Accepted 2026-11-26; nothing in it is built.** This is the first half of T36.4 (`spec/10`). It writes down the protocol that ADR-1047, ADR-1048 and the hosted design (`docs/design/hosted.md`) decided, and the owner's answers to the 22 questions an earlier draft of this document left open (Owner decision, 2026-11-26: every recommended answer of `docs/design/cloud-protocol-answers.md` accepted; recorded as ADR-1099, whose point *n* answers question Q*n*). **Still a draft in exactly two places:** (a) the field numbers inside each message and the byte vectors of hello, heartbeat, lease and the other control frames (§2.4, §14) are written with the tunnel client in T36.4, under the rules of §2.4; (b) the facts listed in §15, "To verify when building", are implementation checks, not statements of fact, until T36.4 checks them. T36.4 stays unticked until the tunnel client is built and tested against the fake broker; its requirement row is CLD-901 (`spec/01`).
>
> **Amended 2026-11-28 by ADR-1117 (Proposed):** the broker's scoping against this document found 18 points (ADR-1117 p1 to p18). Each rule added for them carries the source [ADR-1117 p*n*]. Where the point needs an owner decision, the rule written here is the recommended one and its sentence is flagged "(ADR-1117 p*n*, owner decision pending)"; search for that phrase. ADR-1117 also fixes the field numbers of T36.4's frames in Appendix A (p19), so place (a) above is now only the byte vectors. Of §15's checks, two of the original four (C1, C3) and the new C5 to C7 are done; C2, C4, C8 and C9 remain. A review of the first draft of these amendments added points 20 and 21 (the register of node IDs and bounded epoch rises) and changed the recommended answers of points 6, 7 and 8; the flags work the same way.

## 0. Scope, sources and conventions

**Scope.** The protocol between one full member of a linked WrenDNS cluster (the *node*) and the WrenDNS Cloud *broker* over the outbound tunnel: transport, framing, hello, version negotiation, heartbeats, stream types, limits, reconnect, errors and the security rules both sides follow. It also lists every control frame that later tasks (T36.5 to T37.3) put on the tunnel, with the task that defines its fields. It does not cover the portal's own web pages, the OIDC issuer (the node already speaks OIDC to it, ADR-1049, ADR-1065), the SCIM server, or what happens inside a relayed TLS session (that is the node's ordinary DoT, DoH, UI, API and MCP).

**Sources, in order of authority.** ADR-1047 (the tunnel, SNI passthrough, relayed streams, heartbeats, budgets, untrusted input), ADR-1048 (node cloud identity, enrolment, the tunnel CA, leases, removal), ADR-1099 (the protocol decisions of 2026-11-26), ADR-1049 (authorization on the node), ADR-1050 (names and the roaming path), ADR-1051 (certificates), ADR-1052 (the open-core boundary: this document is the protocol the separate service implements), ADR-1065 (the portal's issuer stays the one identity nodes trust); then `docs/design/hosted.md`, sections "The tunnel", "How the node treats a relayed stream", "Enrolment", "Cluster-aware routing", "Failure modes"; then ADR-039 (PROXY v2 and client IDs), ADR-044 (the cluster channel's framing, which the control stream reuses), ADR-057 (renewal with the same key) and `spec/12` §9 (CLU-010, protocol versioning). `docs/design/cloud-protocol-answers.md` holds the reasoning behind ADR-1099 and is not itself normative. Where this document and an ADR disagree, the ADR wins and this document is wrong.

**Notation.** A bracket after a statement names its source, for example [ADR-1047 p2] for ADR-1047 point 2, [ADR-1099 p5] for the owner's answer to Q5, or [hosted: Enrolment] for a section of the design. A statement with no source is a restatement of one nearby, never a new rule. "To verify (Cn)" points to check *n* of §15.

**Names.** `<suffix>` is the tenant-name domain (the owner chose `wrendns.net`, hosted.md "Owner decisions"); `<slug>` a tenant's cluster slug; `<node>` a node name. Addresses in examples are documentation ranges (RFC 5737, RFC 3849).

**Identifiers** [ADR-1117 p3]. Every identifier the protocol carries is a protobuf `bytes` field of a fixed length, compared byte for byte, and shown as lowercase hexadecimal with no separators:

| Identifier | Length | Minted by | Value |
|---|---|---|---|
| `tenant_id` | 16 bytes | the portal, once, when the tenant is created | random |
| `cluster_id` | 8 bytes | the cluster, at `cluster init` | the cluster's existing ID (`cluster_id` in the cluster's own state, 16 hex characters), decoded from hex |
| `node_id` | 8 bytes | the cluster, when the member joins | the member's existing cluster node ID (as the cluster derives it: the first 8 bytes of the SHA-256 of the member's cluster public key; the ID of the registry, ADR-143), decoded from hex |
| `instance` | 8 bytes | the node, at each process start | random, as the cluster `Hello`'s (ADR-1018) |

The cloud never mints a cluster or node ID: it learns them at linking (the confirmation page names them, §4) and from the primary's countersigned requests, and the cloud CA puts them in the certificate. The cloud cannot check that a node ID was derived from a cluster key, because it never sees that key, so it keeps a **register** of each cluster's node IDs and their cloud keys and decides by it, not by the ID's form (§4 "The register") [ADR-1117 p20]. A cluster or node ID is unique only within its tenant, so the cloud keys every lookup by the tenant ID first; the portal never binds one `cluster_id` to two slugs of a tenant. An identifier of the wrong length, or one whose bytes are all zero, is malformed: as a field of a hello or a heartbeat itself it closes the tunnel with `Close{protocol_error}`, not `identity_mismatch`, which is kept for well-formed IDs that differ from the certificate's (§3). Inside a signed object (`LeaseSigned`, `CountersignSigned`, `CaRolloverSigned`) a malformed ID is judged by that object's own verdict instead and leaves the tunnel up (§2.4 "Field rules"). The vectors of §14.6 fix the encoding.

## 1. Parties and terms

| Term | Meaning |
|---|---|
| Node | A **full member** of a linked cluster. Only full members dial; resolver pods and witnesses never do [ADR-1047 p1; ADR-1027]. |
| Broker | The cloud program that terminates tunnels and routes public TCP connections into them by TLS SNI, without decrypting them [ADR-1047 p2]. |
| Edge | The one stable dual-stack public address pair for every tenant name and for `tunnel.<suffix>` [ADR-1050 p6; ADR-1052 p4]. |
| Tunnel | One mutually authenticated HTTP/2-over-TLS connection from a node to `tunnel.<suffix>:443` [ADR-1047 p1]. One per full member. The node is the TCP and TLS client and the HTTP/2 **server** (§2.2). |
| Control stream | The one HTTP/2 stream of a tunnel that carries length-prefixed control frames [ADR-1047 p2]. |
| Relayed stream | One HTTP/2 stream carrying the bytes of one public TCP connection the broker accepted, preceded by a PROXY v2 header the broker writes [ADR-1047 p2]. |
| Blob stream | One HTTP/2 stream carrying one large object by its hash, offered on the control stream (§2.5) [ADR-1099 p8]. |
| Helper | The certificate helper that completes DNS-01 for CSRs nodes send over the tunnel [ADR-1051 p1]. |
| Cloud resolver | The multi-tenant DoH and DoT resolver that answers roaming devices while home is unreachable [ADR-1064]. |
| Policy service | The mirror, editor, signing page, queue and parked conflicts of cloud writes [ADR-1061, ADR-1063]. |
| Up / down | Up is node to cloud; down is cloud to node. |

## 2. Transport and framing

### 2.1 TLS and mutual authentication
- The node opens TCP to `tunnel.<suffix>`, port 443, at the edge address, and speaks TLS [ADR-1047 p1].
- **TLS 1.3 only** (RFC 8446). The node's client config allows TLS 1.3 alone (in `rustls`, `with_protocol_versions(&[&rustls::version::TLS13])`, as the DoQ and DoH3 tests already do), and the broker refuses TLS 1.2 [ADR-1099 p3].
- **Cipher suites.** Raspberry Pi 4 lacks the ARMv8 crypto extensions, so ChaCha20-Poly1305 is preferred there; both suites are benchmarked [hosted: The tunnel]. When the CPU has no AES instructions (`std::arch::is_aarch64_feature_detected!("aes")` on arm64, `is_x86_feature_detected!("aes")` on x86-64), the node's client `CryptoProvider` lists `TLS13_CHACHA20_POLY1305_SHA256` first; otherwise it keeps the provider's default order. There is no setting. `cloud_status` shows the negotiated suite [ADR-1099 p3].
- **The broker follows the client's suite order.** This is a rule of the protocol, whatever the broker's TLS library does by default (C1) [ADR-1099 p3].
- **The broker's certificate** for `tunnel.<suffix>` is issued by the cloud's **private tunnel CA**, never a WebPKI CA, and the broker sends the CA certificate in its chain. The node pins that CA's key and one backup key, both delivered at enrolment (§4), as described in §2.1.1 [ADR-1048 p2; ADR-1099 p4].
- **The node's certificate** is its cloud client certificate (about 30 days, carrying tenant, cluster and node IDs) for its own Ed25519 cloud key in `<data_dir>/cloud/` [ADR-1048 p1]. The broker checks it on every connection and refuses a denied certificate with a TLS alert (§8.2, §9) [ADR-1048 p6; ADR-1099 p18].
- **What the node relies on in that certificate** [ADR-1117 p3]. The X.509 profile (where the IDs sit, the extended key usage, the serial's form) is the service's to define. The protocol requires only that (1) the certificate binds exactly one `tenant_id`, one `cluster_id` and one `node_id` (§0 "Identifiers"), so that the broker can take a tunnel's identity from the verified certificate alone (§12.1), and (2) its SubjectPublicKeyInfo is the node's cloud key. The node reads nothing else from it but the validity dates, which time its renewal (§4); before it stores a new certificate it checks that the SubjectPublicKeyInfo is its own key's and that `notAfter` is in the future, and otherwise discards it.
- **No session resumption, no early data** [ADR-1117 p17]. Every tunnel is a full TLS 1.3 handshake, so the broker runs its client verifier, and with it the denial check of §9, on every connection, and the node runs its pinned verifier (§2.1.1) on every connection. The node's client config disables resumption (in `rustls`, `ClientConfig::resumption = Resumption::disabled()`), so it offers no pre-shared key. The broker sends no session tickets (`send_tls13_tickets = 0`), keeps no session store (`NoServerSessionStorage`), and answers a client that offers a pre-shared key with a full handshake. Neither side sends or accepts 0-RTT data. The fake broker is configured the same way and its tests show it. (In `rustls` 0.23.46, the version in `Cargo.lock`, a server keeps 256 sessions and sends 2 TLS 1.3 tickets by default, and on a resumed handshake it sends no CertificateRequest and restores the earlier client chain, so a denial made after the first handshake would not be seen; C6.)
- No new runtime crate: `h2`, `hyper` and `rustls` are already linked [ADR-1047 p1; AGENTS rule 8].

#### 2.1.1 The tunnel CA pins and their rollover [ADR-1048 p2; ADR-1099 p4]
- **What is pinned:** the tunnel CA's **public key**, not its certificate. The node stores the DER `SubjectPublicKeyInfo` (SPKI) of the current key and of the backup key, and compares SHA-256 hashes of SPKI DER (the `pin-sha256` form of RFC 7469 §2.4). It keeps the keys themselves, not only their hashes, because it needs the current key to verify a rollover announcement.
- **Where:** `<data_dir>/cloud/tunnel-ca.json`, `{current_spki, backup_spki, pending: [{spki, not_before}]}`, written atomically, mode 0600 like the rest of `<data_dir>/cloud/`. The file holds no secret, but it decides whom the node trusts.
- **Verification:** a custom `ServerCertVerifier`, like `PinnedCa` in the cluster channel. It finds the certificate in the broker's chain whose SPKI matches a pin, builds a one-root store from that certificate, and runs WebPKI path validation of the leaf for `tunnel.<suffix>`, including the leaf's dates.
- **Rollover announcement:** the field `ca_rollover` of `BrokerHello` (§3), `CaRollover { signed: bytes, sig: bytes }`. `signed` is a prost-encoded `{seq, new_spki, new_backup_spki, not_before, issued}`; `sig` is Ed25519 by the **current** CA key over `"wrendns-tunnel-ca-rollover-v1" || 0x00 || signed`. The node parses `signed` only after the signature verifies. It accepts an announcement only when `not_before` is at least 30 days after `issued` and `seq` is above any announcement it has already accepted, and then stores the new key as pending. From `not_before`, the node accepts both the old and the new key. After its first successful connection under the new key, the new key becomes current, the old key is dropped, and the announced backup becomes the backup.
- **Backup:** the cloud keeps the backup key offline. A broker certificate chained to the backup key is accepted at once, with no announcement; that is the recovery path when the current key is lost or compromised. The cloud then announces a new backup, signed with the key now in use.
- **No match:** the node refuses the connection, raises the health reason **`cloud_tunnel_untrusted`** (degraded; DNS unaffected) and writes the event to the audit log. It keeps retrying with backoff (§8), because a new pin can reach it only on a connection it already trusts. The fix is to link again.

### 2.2 The HTTP/2 connection [ADR-1047 p2; ADR-1099 p1, p2]
- One HTTP/2 connection per tunnel. **After TLS the HTTP/2 roles are reversed: the node is the HTTP/2 server on the connection it dialled, and the broker is the HTTP/2 client.** The broker opens the control stream first, then one stream for each public connection it accepts for that node, and the blob streams of §2.5. The node never opens a stream. (In HTTP/2 only the client opens streams and sends the connection preface, RFC 9113 §3.4 and §5.1.1; the reversal lets the broker open a stream the moment a caller connects, with no extra round trip.) On the node, `hyper`'s HTTP/2 server serves the connection over its TLS client stream; the fake broker runs `hyper`'s HTTP/2 client over its TLS server stream. TLS identity is unaffected: the node verifies the pinned tunnel CA and the broker verifies the node's client certificate.
- **ALPN:** `wrendns-tunnel/1` alone, never `h2` (a peer that negotiated `h2` would expect to be the HTTP/2 client). A misdirected client, such as a browser that reached `tunnel.<suffix>` at the shared edge address, fails at the handshake with `no_application_protocol` (RFC 7301 §3.2) when it offers ALPN values of its own.
- **Both sides check the negotiated protocol** [ADR-1117 p16]. A client that offers no ALPN extension at all completes the TLS handshake with no protocol negotiated (RFC 7301 §3.2 does not require an alert then, and `rustls` 0.23.46 sends none; C5). So after the handshake the broker checks that the negotiated protocol is exactly `wrendns-tunnel/1` and otherwise closes the TLS connection with `close_notify` before it sends or reads any HTTP/2 byte, and routes nothing. The node offers exactly `wrendns-tunnel/1`, checks the negotiated value the same way, and otherwise closes, counts a failed attempt and backs off (§8.1). The fake broker checks it too. The ALPN value does not change with the protocol version of §3, which is negotiated in the hellos [ADR-1117 p1].
- **Request lines** (all with `:scheme https` and `:authority tunnel.<suffix>`):

| Stream | Method and `:path` | Bodies |
|---|---|---|
| Control | `POST /tunnel/v1/control`, the broker's first stream | both bodies stream control frames (§2.4) for the life of the connection, as the cluster channel's `POST /cluster/v1/stream` |
| Relayed | `POST /tunnel/v1/relay` | the request body starts with the PROXY v2 header (§2.3) and then carries the caller's bytes; the response body carries the node's bytes. The node answers `200` once the header has passed its checks (§12.2), or a refusal (§7.1) |
| Blob, node to cloud | `GET /tunnel/v1/blob/<sha256>` | the node's response body is the object |
| Blob, cloud to node | `PUT /tunnel/v1/blob/<sha256>` | the broker's request body is the object |

- No stream carries request headers beyond the pseudo-headers; per-stream facts travel in the PROXY header (§2.3). A fixed `:path` per stream type lets the node route a request without reading its body.
- **Opening and abandoning relayed streams** [ADR-1117 p18]. An HTTP/2 server closes the whole connection when its peer resets too many streams that it has not yet accepted (`h2` 0.4.20, the version in `Cargo.lock`, sends `GOAWAY ENHANCE_YOUR_CALM` past 20 by default; C7), so callers that connect and drop must not be able to end a tenant's tunnel:
  - **The broker** opens a relayed stream only once it holds the caller's complete ClientHello and has routed it by its SNI (§6.2). A caller that leaves **before** the node's response headers arrive is ended by closing the request body (an empty `DATA` frame with `END_STREAM`), never by `RST_STREAM`; the node then sees the end of the caller's bytes and closes the stream itself. Only after the node's response headers does the broker abandon a stream with `RST_STREAM(CANCEL)` (§11).
  - **The node** accepts every stream as soon as HTTP/2 delivers it, before it reads the PROXY header (the header is read by the stream's own task, never by the connection's accept loop), and sets the limit explicitly: `max_pending_accept_reset_streams` = 165, the stream ceiling of §7.1, and `max_local_error_reset_streams` = 1,024, `hyper`'s default, named so that a library change cannot move it.
  - **The fake broker** has a test in which 200 callers connect and drop, before and after the node's response, and the tunnel stays up.

### 2.3 Relayed streams: the stream preface [ADR-1047 p2, p4; ADR-1099 p5, p6]
- Each relayed stream **starts with a PROXY protocol v2 header** written by the broker, carrying the caller's address and port and the per-stream facts below, then carries the raw bytes of the public connection in both directions [ADR-1047 p2]. The bytes are the caller's TLS session with the node: TLS ends on the node, so the broker sees ciphertext, the SNI, timing and volume [hosted: Trust boundaries].
- The node hands the stream to its own TLS acceptors **in-process**, as an in-memory stream with a "relayed" context flag and the header's fields. It is never a real socket, and no listener needs `proxy_protocol = true`; ADR-039's PROXY rule for sockets is unchanged [ADR-1047 p4].
- Only PROXY v2 is defined (v1 text headers are not part of this protocol; ADR-039 already refuses them on sockets). The header is at most 1,024 bytes, the cap the node's PROXY reader already applies.
- **Per-stream facts, in TLVs of the stream's own header** (TLV types of the PROXY protocol specification, version 2; C2):

| Fact | TLV | Value |
|---|---|---|
| The caller's TLS SNI | `PP2_TYPE_AUTHORITY` (`0x02`) | the exact `server_name` from the caller's ClientHello, ASCII, 1 to 253 bytes. **Required.** |
| The relay correlation ID [hosted: How the node treats a relayed stream] | `PP2_TYPE_UNIQUE_ID` (`0x05`) | 16 random bytes from the broker |
| The broker's marks | one custom TLV, `0xE0` (`PP2_TYPE_MIN_CUSTOM`) | 1 byte of flags: bit 0 means "the source equals the tenant's own tunnel address" (T36.7 AC 8; the comparison rule is below); the other bits are sent as 0 and ignored on receipt |

- Each of these TLVs appears at most once. A header without AUTHORITY, or with a known TLV repeated, is refused as `relay_header_refused`. TLV types not in the table are skipped, as the node's PROXY reader skips them today (C2). `PP2_TYPE_CRC32C` is not used: the tunnel's TLS already protects the bytes.
- **The SNI is checked against the ClientHello.** After the inner TLS handshake, the node compares the server name it saw in the caller's ClientHello with the AUTHORITY TLV and closes the stream on a mismatch, counted as `relay_header_refused` (reason `sni_mismatch`). Once the handshake completes, the broker cannot have altered the ClientHello undetected, because the handshake transcript covers it. The TLV is used only to classify the stream before TLS (§6.1).
- **`LOCAL` is refused.** A `LOCAL` command, or a `PROXY` command with family `AF_UNSPEC` or `AF_UNIX`, ends the stream as `relay_header_refused` (reason `local_command`). A relayed stream has no socket address to fall back to, and the broker checks liveness on the control stream (§5), so it never needs `LOCAL`.
- **The addresses of the header** [ADR-1117 p13]. The source address and port are the caller's, as the broker's socket sees them. The destination address and port are **the edge address and port the caller reached** (in the caller's address family: for example `198.51.100.10` port 853). The node records the destination with the stream and uses its port to choose the inner acceptor: **853** goes to the DoT acceptor and is valid only for a DNS-site name (§6.1); **443** goes to the HTTPS acceptor (DoH on the DNS site, the UI on UI names). Any other port, or port 853 with a UI name, is refused as `relay_header_refused` (reason `malformed`). Neither address authorizes anything (§12.2).
- **Bit 0 of the marks** [ADR-1117 p13]. The broker sets bit 0 when the caller's source address is **equal** to the source address, as the broker sees it, of any connected, hello-complete tunnel of the **same tenant** (any of its clusters; renew-only tunnels included, since they are the tenant's own uplink too). The comparison is exact and within one family: an IPv4 caller is compared with the IPv4 sources of those tunnels, an IPv6 caller with their IPv6 sources, and an IPv4-mapped IPv6 address (`::ffff:0:0/96`) on either side is compared as the IPv4 address it carries. A tenant whose tunnels all run over IPv6 therefore never has bit 0 set for an IPv4 caller; an IPv6 home device is refused as `lan` by the node's own check (§12.2) whatever the mark says. The node only reports the mark (the notice "a device at home is using the cloud path"); it never authorizes or refuses on it.
- The header is untrusted input to the node; §12.2 lists what the node checks.

### 2.4 The control stream: framing and schema [ADR-1047 p2; ADR-044; ADR-1099 p7]
- Control frames use the cluster channel's framing: a **4-byte big-endian length, then one prost-encoded frame** [ADR-1047 p2; ADR-044 "Wire"]. A frame longer than **1 MiB** is refused without reading its payload [ADR-044; hosted: The tunnel].
- **The tunnel has its own message type,** `TunnelFrame { oneof body }`, in its own module, apart from the cluster `Frame`. The two share only the framing code (the length prefix, the 1 MiB cap and the decode loop, made generic over the message type). No cluster-channel frame can be decoded on the tunnel at all [ADR-1048 p7].
- **Tag blocks.** `oneof` tags are assigned in blocks by task, so later tasks never collide; tags 1 to 15 encode in one byte and go to the frequent frames:

| Tags | Task | Frames |
|---|---|---|
| 1 to 15 | T36.4 | `NodeHello` 1, `BrokerHello` 2, `Heartbeat` 3, `HeartbeatAck` 4, `Close` 5, `BlobOffer` 6, `BlobDone` 7; 8 to 15 reserved |
| 16 to 31 | T36.5 | certificates, members, disconnect |
| 32 to 47 | T36.7, T36.8 | certificates for hosted names, device keys |
| 48 to 63 | T36.11, T36.12 | dynamic DNS, list blobs, roaming events |
| 64 to 95 | T36.15, T36.16, T36.18 | changes, cloud view, platform content |
| 96 to 127 | T36.24, T37.2, T37.3 | memberships, notices, class map, export |

```proto
// spec/14 §2.4, the tunnel's top-level message (proto3). Tags decided by ADR-1099 point 7.
// The messages' own fields are numbered in Appendix A (ADR-1117 point 19), under the evolution rule below.
message TunnelFrame {
  oneof body {
    NodeHello    node_hello    = 1;
    BrokerHello  broker_hello  = 2;
    Heartbeat    heartbeat     = 3;
    HeartbeatAck heartbeat_ack = 4;
    Close        close         = 5;
    BlobOffer    blob_offer    = 6;
    BlobDone     blob_done     = 7;
    // 8 to 15 reserved for T36.4; 16 and up assigned by block (table above).
  }
}
```

- **Evolution:** fields are only ever added, never renumbered; a removed field's number is reserved; the protocol version (§3) is raised only when a message changes meaning.
- **A zero-length frame is invalid:** the receiver closes with `Close{protocol_error}` (§9). A frame with a nonzero length whose `body` decodes as unset (a frame type from a newer peer, skipped by prost as an unknown field) is **ignored and counted**, so N and N-1 still interoperate.
- **The normative schema is the proto3 text in this section and the field tables of Appendix A** [ADR-1117 p19]. The node writes its prost structs by hand, as ADR-044 does (no code generation step). The service writes its own schema file from this document and its test vectors, never from the node's code [ADR-1052 p2]; the vectors of §14, run by both sides, check that the two agree. §6.3 lists every frame.
- **Field rules** [ADR-1117 p3, p19]. A field whose length or value range is fixed in Appendix A and that arrives outside it is malformed: the receiver closes with `Close{protocol_error}`. A string field longer than its stated limit is malformed the same way, never truncated. A field from a newer peer (an unknown field number) is skipped, as prost skips it. **Signed objects are the exception** [ADR-1117 p5, p7]: the fields inside the `signed` bytes of `LeaseSigned`, `CountersignSigned` and `CaRolloverSigned` are judged only by that object's own verdict, after its signature verifies: a lease by `lease_status` (`lease_malformed`, §5), a countersignature by `countersign_refused` (§4), a rollover announcement by being ignored and counted (§2.1.1). They never close the tunnel. A `sig` of other than 64 bytes in `Lease` or `CaRollover` is a signature that fails (`lease_bad_signature`; an announcement ignored).

### 2.5 Large objects travel by reference [ADR-1099 p8]
- The 1 MiB cap holds for every control frame. Large objects travel **by reference, on a blob stream of their own**, as the cluster channel moves blobs (`GET /cluster/v1/blob/<hash>`).
- The sender puts `BlobOffer { kind, sha256, size }` on the control stream. Because only the broker opens streams (§2.2), the broker opens the blob stream in both directions: `GET /tunnel/v1/blob/<sha256>` to fetch from the node, `PUT /tunnel/v1/blob/<sha256>` to deliver to it.
- The receiver checks `size` against that kind's own cap before it reads anything, hashes as it reads, and refuses a mismatch. It acknowledges with `BlobDone { sha256, ok, reason }`.
- **Offers and their errors** [ADR-1117 p10]. "Offerer" is the side that sent the `BlobOffer` and "receiver" the other side, whichever of them is the HTTP/2 client.
  - **One offer per hash.** `kind` is a snake_case string of at most 64 bytes, `sha256` 32 bytes, `size` at least 1. At most **16** offers are outstanding in each direction; a further offer is answered at once with `BlobDone{ok: false, reason: blob_limit}`. A second offer of a hash that is still outstanding in the same direction is ignored.
  - **Validity.** An offer stands for **5 minutes** from the moment the receiver reads it. The offerer keeps the object available for that long; when it ends without a `BlobDone`, both sides treat the offer as failed (`blob_expired`).
  - **Refused before any stream.** The receiver answers `BlobDone{ok: false}` without opening or accepting a stream when the kind is unknown to it or belongs to a feature group the node did not list (`blob_kind_unknown`), or when `size` exceeds the kind's cap (`blob_too_large`).
  - **The node as HTTP/2 server.** A `GET` for a hash the node has not offered, or whose offer has ended, gets `404` with `wrendns-reason: blob_unknown`. A `PUT` for a hash the broker has not offered, or whose offer has ended, gets `404` (`blob_unknown`) and the node reads none of its body. Neither is an answer to an offer, so neither sends a `BlobDone` [ADR-1117 p10]. A blob stream past the limit of 2 each way gets `503` (budget `blob`, §7.1), and so does a fourth stream for the same offer (below); both are counted. These refusals are HTTP responses with the reason header, as every refusal (§7.1).
  - **Exactly `size` bytes.** The receiver reads exactly `size` bytes: a body that ends earlier (`END_STREAM` before `size` bytes), or carries more (the receiver stops reading at `size` + 1 and resets the stream with `RST_STREAM(CANCEL)`), fails as `blob_size_mismatch`; a body whose SHA-256 differs fails as `blob_hash_mismatch`; an object that matches but fails its kind's own checks fails as `blob_invalid`. These end the offer. When the node is the receiver of a `PUT` it answers such a body with `400` and the reason header, and `200` once the object is stored.
  - **Transport failures do not end the offer** [ADR-1117 p10]. A stream reset by either side (other than for one of the failures just listed), a stream on which no byte arrives for **30 s** (the receiver resets it with `RST_STREAM(CANCEL)`), and a `503` refusal of the stream are transport failures: no `BlobDone` is sent for them, and the offer stands. Every stream opened for an offer counts towards its limit of **3**, refused ones included. When the third stream of an offer fails for a transport reason, the receiver ends the offer with `BlobDone{ok: false, reason: blob_stalled}` ("the transfer did not complete in three streams").
  - **One `BlobDone` per offer.** The receiver sends exactly one `BlobDone` for each offer, on the control stream: `ok: true` with an empty `reason` once the object is stored, or `ok: false` with one of the reasons of this section. When the node refuses a `PUT` body with `400` it also sends the `BlobDone`, so the broker learns the outcome on one path.
  - **Who retries** [ADR-1117 p10]. Only the broker opens streams (§2.2), so **the broker opens and re-opens every blob stream, in both directions**: for a node-to-cloud object (`GET`) it is the receiver, and for a cloud-to-node object (`PUT`) it is the offerer. While an offer stands, after a transport failure, the broker may open a new stream for it, up to the limit of 3 streams per offer. Both sides count the streams of each offer; the receiver (the broker for a `GET`, the node for a `PUT`) ends the offer after the third failure, and the node, as the side that accepts every stream, refuses a fourth stream for an offer with `503` in either direction, which is what bounds a broker that keeps re-opening. After a `BlobDone{ok: false}`, or the offer's 5 minutes, the offer is over; only a new `BlobOffer` from the offerer starts again, and whether and when to re-offer is the rule of the task that defines the kind. An offer outstanding when a tunnel closes is failed; the offerer re-offers on its next tunnel.
  - **Reasons:** `blob_limit`, `blob_expired`, `blob_kind_unknown`, `blob_too_large`, `blob_unknown`, `blob_size_mismatch`, `blob_hash_mismatch`, `blob_invalid`, `blob_stalled` (§11).
- **The same kinds always go by reference, whatever their size:** `CloudChange` and `ProposedChange` (up to 1 MiB of patch plus the envelope and assertion, ADR-1061), `CloudView` deltas and digests, `ListBlob`, `PlatformContent` (which carries the class map), `RoamingEvents` batches and `ExportBatch`. Every other frame stays inline, with its own cap well below 1 MiB. Each kind's cap is fixed by the task that defines the kind.
- Blob streams count against neither the DNS nor the UI budget: at most 2 concurrent blob streams in each direction. Their flow control is that of every stream (§7.1): the node's receive window is 16 KiB, and its send buffer for a blob stream is 64 KiB [ADR-1117 p10; ADR-1099 p16]. (An earlier wording here called the 64 KiB a window, against §7.1.)

### 2.6 QUIC later
QUIC (`quinn` is linked) is added later as the preferred transport with HTTP/2 as the fallback [ADR-1047 p1]. This document defines the HTTP/2 transport only. Over QUIC both endpoints can open bidirectional streams (RFC 9000 §2.1), so the role reversal of §2.2 is needed only for HTTP/2; `Close` (§9) is a control frame so that it carries over. How a node chooses between the transports, and whether the framing above carries over unchanged, are left to that later change.

## 3. Hello and version negotiation [ADR-1048 p2; ADR-1099 p9, p10]

- **Both sides send a hello** at the start of the control stream. ADR-1048 point 2's "a rollover ... is announced in the hello message" is the broker's hello.
- **`NodeHello { tenant_id, cluster_id, node_id, instance, protocol, min_protocol, features }`.** `tenant_id`, `cluster_id` and `node_id` must all equal the client certificate's values. On a mismatch the broker sends `Close{identity_mismatch}`, writes the event to the tenant's event log, routes nothing to the tunnel and closes it. The broker never uses these fields for anything else: identity comes from the certificate (§12.1). `instance` is new at each process start, as the cluster `Hello`'s (ADR-1018), and serves §6.2's overlap rule.
- **`BrokerHello { protocol, tenant_id, slug, ca_rollover, renew_only }`** carries the version the broker chose, the tenant ID and slug the broker holds for this certificate, any rollover announcement (§2.1.1), and whether the tunnel is renew-only (§4.1) [ADR-1117 p7]. The node checks `tenant_id` and `slug` against its own binding and, on a mismatch, closes the tunnel and raises `cloud_tunnel_untrusted`.
- **Versions: N and N-1.** The tunnel protocol is versioned, and each side accepts its own version N and the previous one, N-1 [T36.4; CLU-010 in `spec/12` §9]. `NodeHello.protocol` is the node's N and `min_protocol` its N-1. **The broker picks** the highest version both support and sends it in `BrokerHello.protocol`; it is the side that serves every node version at once during a rollout.
- **Version numbers** [ADR-1117 p1]. A version is a positive integer. **The first version is 1**, the one this document defines. 0 is never a version: it appears only as `BrokerHello{protocol: 0}`, "unsupported" (below). While version 1 is the only one, a node sends `protocol: 1, min_protocol: 1`: `min_protocol` is N-1 only when N-1 exists, and never below 1. A `NodeHello` with `min_protocol` 0, or with `min_protocol` above `protocol`, is malformed (`Close{protocol_error}`).
- **Features** are named, versioned frame groups the node implements, for example `certs-v1`, `changes-v1`, `export-v1`. The broker sends a group's frames only to a node that lists it. Adding a feature never raises the protocol version. Each task that adds a group names it. **T36.4's own frames (tags 1 to 7) belong to no feature group:** they are version 1 itself, and every node sends and accepts them [ADR-1117 p1]. A feature name is a lowercase string of at most 32 bytes matching `[a-z0-9-]+-v[0-9]+`; at most 64 are listed; an unknown name is ignored.
- **Unsupported version:** the broker sends `BrokerHello { protocol: 0 }`, then `Close { reason: version_unsupported, supported_min, supported_max }`, and closes. The node raises **`cloud_version_unsupported`** (degraded; the panel says to update the node) and retries at the backoff cap (§8).
- Because every frame from a node is untrusted input (§12.1), the broker never relies on a node's stated version or features to decide what it may do; they decide only which encoding to use and which frames to send.

### 3.1 The start-up sequence [ADR-1117 p4]
1. **TLS** completes (§2.1) and both sides check the ALPN (§2.2).
2. **The broker opens the control stream** (`POST /tunnel/v1/control`) as its first stream, within **10 s** of the handshake. A node that sees no control stream within 10 s closes the connection and counts a failed attempt (§8.1).
3. **The node sends `NodeHello`** as the first frame of its response body, as soon as the control stream opens. The broker waits at most **10 s** for it, then closes with `Close{protocol_error}`.
4. **The broker checks `NodeHello`:** malformed fields (§0 "Identifiers", §2.4 "Field rules") get `Close{protocol_error}`; well-formed IDs that differ from the certificate's get `Close{identity_mismatch}`. In both cases the broker sends no `BrokerHello`, because it has nothing to tell an identity it cannot place. A version it cannot serve gets `BrokerHello{protocol: 0}` and then `Close{version_unsupported}` (above). Otherwise it sends `BrokerHello` as the first frame of its request body.
5. **The node checks `BrokerHello`** (tenant ID and slug, §3; a rollover, §2.1.1) and waits at most **10 s** for it after sending its own hello, then closes and counts a failed attempt. A `Close` received before `BrokerHello` is acted on as usual (its reason is shown and its `retry_after_s` honoured).
6. **The hellos are complete** when the node has accepted `BrokerHello`. The node then sends its first `Heartbeat` at once, not after 20 s, and every 20 s after that (§5). On a renew-only tunnel (§4.1) the node sends no heartbeat.
7. **The tunnel becomes routable** for `<slug>.<suffix>` and the DNS site only once the broker has received a heartbeat with `ready: true` and `maintenance: false`, and for `<node>.<slug>.<suffix>` as §6.2 says.

- **No other stream before the hellos.** The broker opens no relayed or blob stream on a tunnel before it has sent `BrokerHello`, and never a second control stream. The node answers any such stream with `Close{protocol_error}` and closes.
- **No frame before the hello.** On the control stream the first frame each side sends is its hello (or, on the broker's side, a `Close` of step 4). Any other first frame is `Close{protocol_error}`.
- **The control stream ends the tunnel.** When either side sees the control stream end (`END_STREAM` from the peer or `RST_STREAM`) while the connection is still up, it treats the tunnel as closed: the broker stops routing to it at once and closes the connection; the node closes the connection (`GOAWAY`, `close_notify`) and reconnects with backoff (§8.1).
- **The 10 s waits** are fixed constants of the kind of §7.1, measured in T36.4.

## 4. Node identity and enrolment (references to ADR-1048)

This protocol relies on, and does not change, these points of ADR-1048. Their frames are T36.5's.

| Step | What happens | Source |
|---|---|---|
| Link | An admin on the primary starts linking from Settings → WrenDNS Cloud or `wrendns cloud link`. The node calls the portal outbound for an RFC 8628 device code (10 minutes, single use, rate limited); a tenant admin enters it at `dns.wrendns.com/link` on a confirmation page that names the requesting cluster, its nodes, its source address and rough region and its version. Headless and Kubernetes installs use a `wren_enrol_...` token from a secret file instead. | ADR-1048 p3 |
| Binding | The polling node receives the tenant ID, the slug, the hosted issuer's URL and the tunnel CA's public key and backup key (§2.1.1). Each slug is bound to one cluster. | ADR-1048 p2, p4; hosted: Enrolment |
| Keys | Each full member makes its own Ed25519 cloud key, mode 0600, node-local, never replicated, never a stored secret. | ADR-1048 p1 |
| Certificate | The cloud CA issues a client certificate of about 30 days carrying tenant, cluster and node IDs. | ADR-1048 p1 |
| Members | The primary countersigns each member's first certificate request over the cluster channel, so joining the cluster is enough to bring a member online. | ADR-1048 p3 |
| Renewal | Over the tunnel at two thirds of the certificate's life, with the same key (as ADR-057). | ADR-1048 p1 |
| Long offline | A node offline past expiry renews with its cloud key plus a fresh countersignature from the current primary, within 180 days of expiry, unless removed; after that it links again. | ADR-1048 p1 |
| Linking is guarded | Linking and unlinking are admin-only guarded settings, never for agents, audited on both sides. | ADR-1048 p5 |

**A new member's first certificate goes through the primary's tunnel, countersigned** [ADR-1099 p11]. The member makes its cloud key and sends a request signed with that key to the primary over the cluster channel. The primary countersigns it and sends `MemberCertRequest` up its own tunnel; the cloud CA issues the certificate, `CloudCert` comes back down to the primary, and the primary passes it to the member over the cluster channel. The countersignature is Ed25519 with the primary's cloud key over `"wrendns-tunnel-countersign-v1" || 0x00 || signed`, where `signed` is `{tenant_id, cluster_id, node_id, member_spki, issued, expires, countersigner_node_id, purpose}` (Appendix A; the last two since ADR-1117 p7) and `expires` is at most 10 minutes after `issued`. The cloud checks it against the primary's current certificate and its majority-confirmed lease (§5). No endpoint on the broker accepts a client without a certificate.

**Validating a countersignature** [ADR-1117 p7; ADR-1048 p1, p3; ADR-1099 p11]. The same rule holds for a first certificate (`MemberCertRequest`) and for a renewal after expiry (`CloudCertRenew`), whichever tunnel carries it: the member's own renew-only tunnel or the primary's tunnel. The verifying key follows from the cluster's state, never from the request, and `signed` names the countersigner (`countersigner_node_id`) and the purpose (`first`, `renew` or `self_bootstrap`), checked after the signature verifies, so a signature made for one purpose or by one node is never accepted for another. The cloud accepts a countersignature only when all of these hold:
1. `sig` verifies, under the countersignature domain, before `signed` is parsed, with the public key of the current certificate of **the cluster's current confirmed lease holder** (rule 3), whichever tunnel carries the request; or, when the bootstrap rule below applies (no node of the cluster holds a current certificate), with the key of the expired certificate the renew-only tunnel presented. After it verifies, `countersigner_node_id` must be the node whose key verified it, and `purpose` must match the request: `first` in a `MemberCertRequest`, `renew` in a `CloudCertRenew` countersigned by the lease holder, `self_bootstrap` under the bootstrap rule;
2. the countersigner's certificate was issued by the cloud CA to a node of the same `tenant_id` and `cluster_id` as `signed`, is not expired and is not denied (§9);
3. the countersigner **holds the cluster's confirmed lease** (§5) at the moment the cloud checks: its lease is valid, confirmed by a majority, and at the cluster's highest confirmed epoch. A primary routed only by stickiness (§6.2) does not qualify;
4. `signed.tenant_id` and `signed.cluster_id` are the countersigner's, and `signed.node_id` and `signed.member_spki` are the requesting node's: for `first`, the key of the request; for `renew`, by either path, the node ID and the SubjectPublicKeyInfo that the register holds for that node, which is also the key of the expired certificate a renew-only tunnel presents, since the key does not change (ADR-057); and every ID is well formed (§0);
5. `issued` is at most 5 minutes from the broker's clock either way, `expires` is after `issued` and at most 10 minutes after it, and `expires` is not past;
6. neither the requesting node's key nor its node ID is denied (§9), the register allows the request (below), and the cluster is linked and not unlinked.
A countersignature that fails any of these is refused with the reason `countersign_refused` (in `CloudCert`'s refusal for T36.5, and on a renew-only tunnel as `Close{renew_refused}`, §4.1) and written to the tenant's event log.

**The register** [ADR-1117 p20]. The cloud keeps, per cluster, the node IDs it has issued certificates for, each with its cloud key (SubjectPublicKeyInfo) and state: **confirmed** (named on the confirmation page at linking, or confirmed by a tenant admin since) or **pending**. A node ID's key is replaced only when the old key is denied (§9) and the node ID itself is not (or no longer) denied, so:
- a `first` request for a node ID the register holds under another key that is not denied is refused (`countersign_refused`), whoever countersigns it: a primary, or a thief holding the primary's key, cannot take over an existing member's identity with a key of its choosing. Linking again, or a tenant admin's "replace key" in the portal, is the only way to change the key of a node ID (it denies the old key first);
- a `first` request for a node ID the cloud has **never seen** is issued as the countersignature allows (ADR-1048 point 3: joining the cluster is enough to bring a member online), but the node ID enters the register as **pending**: it may dial, serve the DNS site and be reached at `<node>.<slug>.<suffix>`, but it is in no electorate, cannot hold the confirmed lease and is never the fallback of §6.2 until a tenant admin confirms it in the portal. The portal notifies the tenant's admins of every pending member, and the event log records it. At most **8** pending node IDs per cluster; a further `first` request for a new node ID is refused (`countersign_refused`) until one is confirmed or removed. (ADR-1117 p20, owner decision pending; the alternatives are a portal confirmation before any certificate, or no pending state, as ADR-1048 point 3 read alone.)
- The electorate, the lease holder and the fallback of §5 and §6.2 count **confirmed** node IDs only.

**Bootstrap: no current certificate in the cluster** [ADR-1117 p7]. Rule 3 needs a node with a current certificate and a confirmed lease. When **no node of the cluster holds an unexpired, undenied certificate**, which is the case for a one-node cluster offline past expiry and for a cluster whose members all expired, the cloud accepts instead a **self-countersignature** (`purpose: self_bootstrap`, `countersigner_node_id` equal to `node_id`): the renewing node's own countersignature over its own request, made with the cloud key of the expired certificate it presented, within the 180-day grace, with rules 1, 2 (expired allowed), 4, 5 and 6, from a confirmed node ID only.
- **A cluster whose register holds one confirmed node** renews this way unattended, as ADR-1048 point 1 and ADR-1099 point 11 already allow.
- **A cluster of more than one confirmed node** renews this way only after a tenant admin approves the bootstrap in the portal: the first such request is refused with `Close{renew_pending}`, the portal shows the request (node, source address, rough region) and notifies the tenant's admins, and for 24 h after the approval the cloud accepts one self-countersigned renewal from that node ID and key. The node retries with its normal backoff, so it renews within 5 minutes of the approval. (ADR-1117 p7, owner decision pending; the alternatives are that such a cluster links again, or the unattended rule of the one-node case.)
- **Atomic.** The check that no node of the cluster holds a current certificate and the issuance are one atomic step per cluster: of two concurrent self-countersigned renewals at most one is issued, and the other is refused (`countersign_refused`); that node then renews under the normal rule, countersigned by the first once it holds the confirmed lease. While any node of the cluster holds a current certificate, a self-countersignature is refused.
- **Recorded.** Every bootstrap renewal is written to the tenant's event log, with the node ID, and the tenant's admins are notified.
- The self-renewed node gets a certificate and nothing else: `<slug>.<suffix>` still needs its lease and a majority (§5), and once it holds the confirmed lease it countersigns its members' renewals under the normal rule.

### 4.1 The renew-only tunnel [ADR-1099 p11; ADR-1117 p7]
**Renewal after expiry uses a renew-only tunnel** [ADR-1099 p11]. Within the 180-day grace, the broker's client verifier accepts an **expired** certificate that is not denied and marks the connection renew-only; TLS still proves possession of the key through CertificateVerify. On a renew-only connection the broker accepts only `NodeHello`, then one `CloudCertRenew` that carries a fresh countersignature; it routes nothing and closes once it has answered. A one-node cluster countersigns its own request, as its own primary. For a member of a larger cluster, the primary's countersignature can also arrive through the primary's tunnel, as for a first certificate.
- **The node dials one only when it has a countersignature to send:** one from the primary, fetched over the cluster channel before dialling, or its own under the bootstrap rule above. Without one it keeps the normal backoff and `cloud_certificate_expired` (§8.2).
- **The hellos run as on every tunnel** (§3.1), and `BrokerHello.renew_only` is `true`. On such a tunnel the node sends `CloudCertRenew` as its next frame and no heartbeat; the broker ignores any frame other than `CloudCertRenew` and `Close`, and opens no stream other than the control stream.
- **Limits:** the broker waits at most **30 s** after `BrokerHello` for `CloudCertRenew`, then closes with `Close{protocol_error}`. It answers one `CloudCertRenew` only. After a `CloudCert` it closes with `Close{renewed}`; after a refused countersignature with `Close{renew_refused}`; for a bootstrap that waits for a tenant admin's approval (§4) with `Close{renew_pending}`.
- **The node, after `Close{renewed}`,** stores the certificate (after the check of §2.1) and dials a normal tunnel at once, without a backoff draw, and with the attempt count unchanged. That immediate dial happens **once per stored certificate** [ADR-1117 p7]: if the tunnel it opens is again renew-only, or fails before its hellos complete, it counts as a failed attempt and the normal backoff applies, so a broker that keeps answering `renewed` cannot cause a tight loop (§8.1). After `Close{renew_refused}` or `Close{renew_pending}` it keeps the normal backoff and `cloud_certificate_expired`, and shows the reason (for `renew_pending`: "waiting for a tenant admin to approve the renewal in the portal").
- **The node and the broker disagree about expiry** [ADR-1117 p7] (a clock skew, or a certificate expiring during the dial). When the node dialled a full tunnel and `BrokerHello.renew_only` is `true`, it sends `Close{shutdown}`, closes, counts a failed attempt and from then on treats its certificate as expired: it dials renew-only once it holds a countersignature, as above. When it dialled renew-only and `renew_only` is `false`, the tunnel is a full tunnel and the node proceeds as on any full tunnel (heartbeats, and its renewal as a normal `CloudCertRenew` of §4 "Renewal"); it does not send the countersigned renewal on it.
- **A renew-only tunnel never supersedes a live tunnel** (§6.2) and is never in the electorate (§5). It does not touch a live tunnel of the same node, which keeps routing.

## 5. Heartbeats [ADR-1047 p5; ADR-1048 p6; ADR-1099 p12, p13]

- **Cadence:** every **20 s**, below the 4-minute idle timeout of Azure's and most middleboxes' defaults [ADR-1047 p5; hosted: The tunnel].
- **Fields of every node heartbeat** [ADR-1047 p5]:

| Field | Meaning | Notes |
|---|---|---|
| `seq` | the heartbeat's sequence number | echoed by the acknowledgement [ADR-1099 p13] |
| `node_id` | the sending node | must match the client certificate; the broker believes the certificate, not the field (§12.1) |
| `cluster_id` | its cluster | as above |
| `role` | the node's cluster role as it claims it | never believed alone (below) |
| `epoch` | the fencing epoch the node holds (`spec/12` §5) | never believed alone |
| `ready` | whether the node is ready to serve | an unready node is not routed to [ADR-1047 p7] |
| `version` | the WrenDNS version | a string from the node: length-limited and escaped wherever shown [ADR-1047 p10] |
| `maintenance` | whether the node is in maintenance (ADR-118) | a node in maintenance is not routed to [ADR-1047 p7] |
| `primary_node_id` | the node ID of the primary this member follows (for the primary, its own), empty when it knows none | the member's vote for the majority rule below [ADR-1117 p2; ADR-1048 p6] |

`role` is a lowercase string, one of spec/12 §5's roles (`primary`, `replica`, `emergency`); any other value is read as `replica`. `version` is at most 64 bytes. `primary_node_id` is either empty or 8 bytes (§0); `node_id` and `cluster_id` are 8 bytes. **What `primary_node_id` reveals:** nothing the cloud did not hold already. Every full member dials its own tunnel and already reports its role and epoch, the primary already identifies itself by its lease, and the confirmation page names the cluster's nodes at linking; the field only lets the broker count agreement, which ADR-1048 point 6 already requires ("report the same primary"). It carries no address and names only a full member, never a resolver pod or a witness, which do not dial and cannot be primary (§10) [ADR-1117 p2].

- **The primary's lease** [ADR-1048 p6; ADR-1099 p12]. The primary's heartbeat also carries `Lease { signed: bytes, sig: bytes }`. `signed` is a prost-encoded `{tenant_id, cluster_id, node_id, epoch, issued, expires}`, times in Unix seconds (ADR-1048 point 6's `{cluster_id, node_id, epoch, expires}` with the tenant, against replay across tenants, and the issue time). `sig` is Ed25519 by the primary's cloud key over `"wrendns-tunnel-lease-v1" || 0x00 || signed`. The broker verifies `sig` with the public key in the tunnel's own client certificate before it parses `signed`, and refuses a lease whose `node_id` is not the certificate's.
  - **Lifetime:** 60 s (three heartbeats), re-signed in every heartbeat of the primary. The broker treats a lease as valid until `min(expires, received + 60 s)`. It refuses a lease whose `expires` is already past, or more than 5 minutes ahead of the broker's clock, so a node with a bad clock cannot hold the name indefinitely. It keeps the highest confirmed epoch for each cluster and never routes to a lease with a lower epoch.
  - **The rest of the lease checks** [ADR-1117 p5]. The node sets `issued` to its own clock and `expires` to `issued` + 60 s. The broker also refuses a lease whose `expires` is not after `issued` or more than 60 s after it, whose `issued` is more than 5 minutes ahead of the broker's clock, whose `tenant_id`, `cluster_id` or `node_id` is not the certificate's (all three, not only the node ID), or that is carried by a heartbeat whose `role` is neither `primary` nor `emergency` or whose `epoch` differs from the lease's. **An emergency primary holds the lease** [ADR-1117 p5]: in `spec/12` §5 an elected node that is not Git-managed is an emergency primary, which coordinates the cluster and holds its fencing lease, so its replicas report it as their `primary_node_id`; it is routed and counted as any lease holder. Its role is what makes it refuse cloud edits (hosted.md, "When home is offline"), not the cloud's routing.
  - **The node learns the outcome** [ADR-1117 p5]. `HeartbeatAck.lease_status` answers every heartbeat that carried a lease: `ok` (valid and confirmed), `unconfirmed` (valid, not confirmed: no majority yet, an epoch rise still waiting for its second member, §5 "Epoch rises", or a primary kept only by stickiness, §6.2), or the refusal. The broker runs the checks in this order and reports the first that fails:

| Check | Code |
|---|---|
| `sig` verifies with the certificate's key (a `sig` of other than 64 bytes fails) | `lease_bad_signature` |
| `signed` decodes and every field is within Appendix A (IDs of the right length, not all zero) | `lease_malformed` |
| `tenant_id`, `cluster_id` and `node_id` are the certificate's | `lease_wrong_identity` |
| `expires` is after `issued` and at most 60 s after it | `lease_malformed` |
| `expires` is not past | `lease_expired` (which a node clock behind the broker's by more than about 60 s causes) |
| neither `issued` nor `expires` is more than 5 minutes ahead of the broker's clock | `lease_ahead` |
| the heartbeat's `role` is `primary` or `emergency`, and its `epoch` is the lease's | `lease_inconsistent` |
| the epoch is not below the cluster's highest confirmed epoch | `lease_stale_epoch` |
| the node ID is confirmed in the register (§4) | `lease_unregistered` |

  It is empty when the heartbeat carried no lease. A lease refused with any code is never routed to and never counts. A node that sends a lease and gets anything but `ok` or `unconfirmed` in three acknowledgements in a row raises the health reason **`cloud_lease_refused`** (degraded; DNS unaffected) with the code, and `cloud_status` shows the code with the clock offset from `broker_time`. The node keeps signing with its own clock: it never corrects its lease times by the broker's, so the broker cannot steer what the node signs.
  - The broker routes `<slug>.<suffix>` to the lease holder when a majority of the tenant's connected tunnels report the same primary and epoch (for a one-node cluster, the node itself) [ADR-1048 p6; hosted: Cluster-aware routing], and, once it has, keeps it there under §6.2's stickiness while the majority is lost (ADR-1117 p6, owner decision pending). A primary kept only by stickiness gets `lease_status: unconfirmed` and cannot countersign (§4 rule 3).
  - **The electorate and the majority** [ADR-1117 p2]. "The tenant's connected tunnels" are read per cluster: the **electorate** of a cluster is the set of its connected tunnels (same `tenant_id` and `cluster_id`, from their certificates) whose hellos are complete and whose node ID is **confirmed in the register** (§4; ADR-1117 p20, owner decision pending), **one per node ID**: a superseded tunnel that is draining is out of it as soon as its successor's hello is verified (§6.2), and a renew-only tunnel is never in it (§4.1). A tunnel **joins** the electorate at its first heartbeat and **leaves** it 60 s after its latest one (§5 liveness), so a tunnel that completes its hellos and never sends a heartbeat never counts. Unready members and members in maintenance **are** in it: they are connected members whose view of the primary counts, even though they are not routed to. A member **agrees** with a lease when its latest heartbeat has `primary_node_id` equal to the lease's `node_id` and `epoch` equal to the lease's epoch; the lease holder agrees with itself. The lease is **confirmed** when the members that agree are strictly more than half of the electorate, subject to the rule for epoch rises below. So a one-member electorate confirms its own valid lease at the current epoch; a two-member electorate needs both; three need two. The electorate counts connected tunnels, not the cluster's registered size, as ADR-1048 point 6 says, so a primary whose members are all disconnected confirms alone at the current epoch; §12.4 states what that leaves.
  - **Epoch rises** [ADR-1117 p21]. The cluster's own epoch rises by one at each promotion (`spec/12` §5, `max_seen + 1`), but a lease is signed by one member's cloud key, which the cluster's fencing does not constrain, and the heartbeat's `epoch` is an unsigned claim. So a lease whose epoch is **above** the cluster's highest confirmed epoch (or the first lease confirmed after linking) is confirmed only when, besides the majority, **at least two members agree** with it: the holder and at least one other confirmed member. The exception is a cluster whose register holds **one confirmed node**, which raises its own epoch alone. Until then the lease is `unconfirmed`, and `<slug>.<suffix>` follows §6.2's fallback, which still reaches a lone primary when it is the only ready member connected. A lease at the highest confirmed epoch needs only the majority, as above. A member alone on the cloud therefore cannot raise the highest confirmed epoch, whatever epoch it signs. (ADR-1117 p21, owner decision pending.)
  - **The high-water mark is rolled back** [ADR-1117 p21]. For each confirmed epoch the broker records the node ID whose lease set it. When a node's key or node ID is denied (§9), every confirmed epoch that node set is dropped, and the cluster's highest confirmed epoch becomes the highest epoch confirmed by a lease of a node that is not denied (none, after linking, if there is none). The broker writes each rise and each roll-back to the tenant's event log, with the node ID and both epochs. (ADR-1117 p21, owner decision pending; the alternatives are a bound of +1 on each rise with no second member, or the majority alone as before.)
- **Added by later tasks:** the group IDs that the node's signed group rules name, so the cloud sends membership updates only for those groups (T36.24).
- **Every heartbeat is acknowledged** (down): `HeartbeatAck { seq, broker_time, platform_hints, class_map_version, lease_status }`, where `seq` echoes the heartbeat, `broker_time` is the broker's clock in Unix milliseconds, `platform_hints` are the version hints of the platform channel [hosted: The platform channel], `class_map_version` is the current class map's (T37.3) and `lease_status` is above [ADR-1117 p5]. The node uses it for the round trip and the clock offset shown in `cloud_status`.
- **Liveness: gone after three missed intervals (60 s)** on each side, as ADR-044 uses three intervals for the cluster. The node closes the tunnel, reconnects with backoff (§8), and raises the health reason `cloud_unreachable`, degraded and never severe, once 60 s have passed since its last acknowledgement [T36.4; ADR-1047 p9]. The broker stops routing to a node 60 s after its last heartbeat, and at once on a connection error or when the node turns unready or enters maintenance (for `<node>.<slug>.<suffix>`, see §6.2). After those 60 s the broker also **closes** the tunnel, without a `Close` frame, since the node is presumed gone; a node that is in fact alive has closed it from its side by then too [ADR-1117 p4].
- **HTTP/2 PING** keep-alive on the node's server connection, every 20 s with a 20 s timeout, as the cluster channel sets its keep-alive. It catches a dead TCP path even while the control stream's writer is backed up.

## 6. Stream types and multiplexing

### 6.1 Data streams
| Type | What it carries | Where it is routed from | Budget class |
|---|---|---|---|
| Relayed DNS | DoT (853) and DoH (443) for the DNS site `<slug>-dns.<suffix>` and its DoT labels `<dot-label>.<slug>-dns.<suffix>` | broker, by SNI; unknown DoT labels and unknown slugs are refused at the broker before any byte reaches a node | DNS |
| Relayed UI | the node's UI, API and MCP at `<slug>.<suffix>` (primary first, sticky) and `<node>.<slug>.<suffix>` (that node); verified custom names later (phase 2) | broker, by SNI | UI |
| Blob | one large object (§2.5) | the broker, after a `BlobOffer` | its own limit |

Sources: ADR-1047 p2, p6, p7; ADR-1050 p1 and its ADR-1064 amendment; hosted: Device keys and the open-resolver gate. Routing is by SNI only, to a tunnel whose client certificate's tenant and cluster IDs are bound to that slug (the certificate carries IDs, not the slug; ADR-1048 point 4 binds each slug to one cluster), never by a header [hosted: threat model, "Cross-tenant routing"; ADR-1117 p3].

**The node classifies each relayed stream** from the AUTHORITY TLV (§2.3) before it reads further [ADR-1099 p14]:
- `<slug>-dns.<suffix>` and any one label under it: the **DNS** budget;
- `<slug>.<suffix>` and `<node>.<slug>.<suffix>` (and verified custom names in phase 2): the **UI** budget;
- any other name: refused as `relay_header_refused` (reason `unknown_name`).

On a relayed UI-name stream the node does not serve `/dns-query`; roaming DNS uses the DNS site only (ADR-1064). The budget lives only on the node, which enforces it; a broker that lies in the TLV is caught by the ClientHello check (§2.3) and can only deny service, which it could do anyway.

### 6.2 Routing rules the broker applies (summary)
- `<slug>.<suffix>`: the connected member holding a valid primary lease confirmed by a majority, else a ready replica in a stable order (lowest node ID); re-routed only when the target disconnects, turns unready, enters maintenance, or a new lease is seen [ADR-1047 p7].
  - **Stickiness under a lost majority** [ADR-1117 p6]. Losing the majority is not one of the re-routing events: a member routed as the confirmed primary stays routed while it is connected, ready, not in maintenance and still presents a valid lease at the cluster's highest confirmed epoch, even when agreement drops below a majority. Stickiness ends, and the name is re-routed, when **a majority of the electorate reports a different `primary_node_id`**, when another lease is confirmed, or when **a new lease is seen** (ADR-1047 point 7's own event): a confirmed member of the electorate presents a lease that passes every check of §5 but the majority, at an epoch above the sticky primary's. A member that only withholds its vote (reports no primary, or itself without a lease) therefore cannot move the name away from a confirmed primary; a cluster that promoted another member (`spec/12` §5) moves it at once, even in a two-member electorate whose old primary still reports itself. The name then goes to the fallback until a lease is confirmed. While the primary is routed only by stickiness, its `lease_status` is `unconfirmed` (§5). (ADR-1117 p6, owner decision pending.)
  - **The fallback** [ADR-1117 p6]. When no member is routed as a primary, confirmed or sticky, `<slug>.<suffix>` goes to the ready, non-maintenance member of the electorate (so a confirmed node ID, §4 "The register") with the lowest node ID. There is no epoch floor: a reported `epoch` is an unsigned claim, which a modified member can set to anything, so a floor would shut out only honest members that are behind. When no member qualifies, `<slug>.<suffix>` is routed nowhere and the broker answers its callers as for a cluster with no connected member. The fallback is chosen on claims a modified member can make (readiness, and by signing a lease, ending stickiness), so it is the residual risk of §12.4. (ADR-1117 p6, owner decision pending.)
- `<node>.<slug>.<suffix>`: always that node [ADR-1047 p7]. "Always" means: while that node has a connected tunnel whose hellos are complete and that is not renew-only, **whether or not it is ready or in maintenance**, because this name exists to reach one node for comparison, drills and support (hosted: Cluster-aware routing), which is when a node is often unready or in maintenance. §5's "not routed to" for an unready node or one in maintenance applies to `<slug>.<suffix>` and the DNS site. (ADR-1117 p12, owner decision pending.)
- The DNS site: the home node while a ready member is connected, else the cloud resolver; when home returns, idle connections to the cloud resolver are closed within 5 minutes [ADR-1064; T36.8].
- **Overlapping tunnels: the newest wins** [ADR-1099 p15]. When a second tunnel authenticates with the same tenant, cluster and node, the broker routes new streams only to the new tunnel, sends the old one `Close{superseded}` and lets its relayed streams finish for at most 30 s before closing it. When two different `instance` IDs (§3) keep replacing each other (more than 3 times in 10 minutes), the broker records `duplicate_node` in the tenant's event log, and the portal shows that two processes are using one cloud key.
  - **"Authenticates" means a verified `NodeHello`** [ADR-1117 p9]: the TLS handshake and the hello checks of §3.1 step 4 have both passed. A connection that completes TLS and then fails or never sends its hello supersedes nothing, so it cannot evict a healthy tunnel. A renew-only tunnel never supersedes (§4.1).
  - **The old tunnel while it drains** [ADR-1117 p9]: it leaves the electorate at once (§5); the broker opens no new stream of any kind on it; its relayed **and blob** streams may finish within the 30 s; its outstanding blob offers then fail (§2.5). An answer to a request frame the node sent on the old control stream is delivered only on that stream while it is open, and dropped after; so the node **re-sends on its new tunnel every request frame still unanswered when a tunnel closes**, and each task that defines a request frame makes it safe to receive twice (by an ID the answer echoes). The broker does the same for its own down request frames (for example `ListBlobRequest`): one still unanswered when the old tunnel stops carrying answers is re-sent on the new tunnel [ADR-1117 p9]. A process that receives `Close{superseded}` on its only tunnel (the newer one belongs to another process with the same key) reconnects with the normal backoff (§8.1), which is what makes `duplicate_node` visible.

### 6.3 Control frames
"Defined by" is the task that fixes the frame's fields and tests; T36.4 defines only the first group. Tags follow the blocks of §2.4. "By ref." marks the kinds that always travel as blobs (§2.5): their frame on the control stream is a `BlobOffer` of that kind.

| Frame | Dir | What it carries | Defined by | Source |
|---|---|---|---|---|
| `NodeHello` | up | tenant, cluster and node IDs, instance, protocol and min_protocol, features (§3) | T36.4 | ADR-1047 p2, ADR-1099 p9, p10 |
| `BrokerHello` | down | the chosen protocol, tenant ID and slug, any signed tunnel CA rollover (§2.1.1), renew-only (§4.1) | T36.4 | ADR-1048 p2, ADR-1099 p4, p9, p10, ADR-1117 p7 |
| `Heartbeat` | up | §5 fields including `primary_node_id`, the primary's lease | T36.4, T36.5 | ADR-1047 p5, ADR-1048 p6, ADR-1099 p12, ADR-1117 p2 |
| `HeartbeatAck` | down | seq, broker time, platform hints, class-map version, lease status | T36.4, T36.18, T37.3 | hosted: The platform channel, ADR-1099 p13, ADR-1117 p5 |
| `Close` | both | reason, retry_after_s, message; for `version_unsupported` also supported_min and supported_max (§9) | T36.4 | ADR-1099 p10, p17, p19 |
| `BlobOffer` / `BlobDone` | both | a large object's kind, hash and size; its acknowledgement (§2.5) | T36.4 | ADR-1099 p8 |
| `CloudCertRenew` / `CloudCert` | up / down | renewal of the node's cloud certificate with the same key; long-offline renewal with the primary's countersignature on a renew-only tunnel (§4) | T36.5 | ADR-1048 p1, ADR-1099 p11 |
| `MemberCertRequest` | up (primary) | a new member's countersigned first certificate request; answered by `CloudCert` (§4) | T36.5 | ADR-1048 p3, ADR-1099 p11 |
| `MemberRemoved` | up (primary) | a member removed from the registry, sent at once | T36.5 | ADR-1048 p6 |
| `Disconnect` | up | the node has deleted its cloud key | T36.5 | ADR-1048 p6 |
| `CertRequest` / `CertChain` | up / down | the node's TLS CSR for its hosted names; the chain from the helper | T36.7 | ADR-1051 p1 |
| `IssuanceLog` | down (on request) | the helper's signed issuance log, for the CT watch | T36.7 | ADR-1051 p6 |
| `DeviceKeyRegistered` / `DeviceKeyRevoked` | up | device-key ID, DoT label, and for the cloud resolver the SHA-256 of the DoH key; never the key | T36.8 | ADR-1050 p5 |
| `DynamicDnsUpdate` | up (primary) | a location's IPv6 address (IPv4 is the tunnel source the broker sees; when the primary's tunnel runs over IPv6 the broker sees no IPv4, and T36.11 must say where the IPv4 comes from then, ADR-1117 p13; listed as open in ADR-1117 so that it is not lost) | T36.11 | hosted: Managed names and dynamic DNS |
| `ProposedChange` (by ref.) | down | an unsigned patch the node only displays on its signing page; changes nothing | T36.15 | ADR-1061 p1, ADR-1047 p3 |
| `CloudChange` (by ref.) | down | a signed change (envelope and assertion) | T36.15 | ADR-1061 |
| `SignerRequest` | down | a pending portal signing passkey; pending until confirmed on the LAN | T36.15 | hosted: The user channel |
| `SignerSuspended` | down | a signer suspended by a tenant admin (removes power only) | T36.15 | hosted: The user channel |
| `ChangeResult` | up | Applied, Conflict (with home's version) or Rejected (with the reason), then Accepted | T36.15, T36.16 | ADR-1063 |
| `CloudView` (by ref.) / `CloudViewDigest` (by ref.) / `AcceptedStatement` | up (primary) | the signed cloud-view delta after each stable version, the hourly full digest, the signed Accepted statement | T36.16 | ADR-1063 |
| `PlatformContent` (by ref.) / `KeyManifest` / `Timestamp` | down | signed content, the key manifest (also fetched from wrendns.com), the hourly freshness statement | T36.18 | ADR-1062 |
| `ListBlobRequest` / `ListBlob` (by ref.) | down / up | the cloud resolver fetching a compiled list blob from home | T36.12 | ADR-1064 |
| `RoamingEvents` (by ref.) | down | query events the cloud resolver answered, shipped home through a bounded buffer after the privacy level | T36.12 | ADR-1052 p3 |
| `MembershipUpdate` | down | organization, group, subject, add or remove, SCIM event ID, sequence | T36.24 | ADR-1069 |
| `SubjectDisabled` / `SubjectRelinked` | down | deprovisioning and re-link notices (remove power only) | T36.24 | ADR-1069 |
| `ClassMapRequest` | up | the node asking for the class map | T37.2 | ADR-1060 |
| `ExportBatch` (by ref.) / `ExportReply` | up / down | one counters batch per cluster every 5 minutes; the reply's acknowledgement and groups to omit | T37.2 | ADR-1060 |

Every down frame that changes anything on the node is signed by a key the node trusts, except the power-reducing notices (`SignerSuspended`, `SubjectDisabled`, `SubjectRelinked`, a membership remove) and a membership add, which counts only under a group rule a node admin signed [ADR-1047 p3; hosted: Cloud writes]. `ProposedChange` changes nothing by itself.

**Signing domains.** Every signature this protocol defines is Ed25519 over `domain || 0x00 || signed`, where `signed` is the exact bytes sent and is parsed only after the signature verifies, in the `wrendns-<object>-v1` family of ADR-1061, ADR-1062 and ADR-1063: `wrendns-tunnel-ca-rollover-v1` (§2.1.1), `wrendns-tunnel-countersign-v1` (§4) and `wrendns-tunnel-lease-v1` (§5) [ADR-1099 p4, p11, p12]. The domains keep a signature by one key valid for one kind of object only; within the countersignature domain, the signed `purpose` and `countersigner_node_id` keep it valid for one use by one node (§4) [ADR-1117 p7].

## 7. Flow control and limits

### 7.1 On the node [ADR-1047 p6; hosted: The tunnel; ADR-1099 p16]
- **DNS budget:** at most **128** concurrent relayed DNS streams.
- **UI budget:** at most **32** concurrent relayed UI, API and MCP streams.
- **Blob limit:** at most **2** concurrent blob streams in each direction (§2.5).
- A stream past its budget is **refused with a counted reason, never queued** (`wrendns_cloud_tunnel_streams_refused_total{budget}`, §13). T36.4 AC 11: DNS stream 129 is refused while UI streams still open.
- **Frame limit:** 1 MiB (§2.4).
- **Memory targets:** at most +2 MiB RSS idle and +12 MiB with both budgets full, measured against ADR-1031's 32 and 128 MiB gates [ADR-1047 p6].
- **Isolation from DNS:** the tunnel runs as its own task with bounded queues and no lock shared with the DNS pipeline; a UI burst must not show in DNS p99 [ADR-1047 p9; `spec/02` §3, §8].
- **ADR-1047 point 6's window ranges** (4 to 16 KiB for DNS, 64 to 256 KiB for UI) are read as **bounds on memory per stream**: 16 KiB inbound for every stream, and an outbound queue sized by class (C3). 128 × 16 KiB + 32 × 256 KiB is 10 MiB, within the +12 MiB target.
- **HTTP/2 settings and constants.** Fixed constants, measured in T36.4 against the RSS targets above and changed only after a measurement; there is no setting:

| Item | Value |
|---|---|
| Node's receive window per stream (`SETTINGS_INITIAL_WINDOW_SIZE`) | 16 KiB for every stream |
| Node's connection receive window | 1 MiB (a hard bound on inbound bytes buffered across all streams) |
| Node's send buffer per stream (its own bounded queue between the inner TLS session and the stream) | DNS 16 KiB, UI 256 KiB, blob 64 KiB |
| Broker's receive window per stream (for the node's sends) | **256 KiB for every stream**, one `SETTINGS_INITIAL_WINDOW_SIZE` for the connection; the broker's connection window is its own choice (ADR-1117 p15, owner decision pending; replaces "DNS 16 KiB, UI 256 KiB, raised per stream", which `h2` cannot do, C3) |
| `SETTINGS_MAX_CONCURRENT_STREAMS` from the node | 165 = 128 DNS + 32 UI + 1 control + 4 blob (a hard ceiling; the per-class budgets are enforced above it) |
| `SETTINGS_MAX_FRAME_SIZE`, both sides | 16,384, the default (RFC 9113 §6.5.2) |
| `SETTINGS_MAX_HEADER_LIST_SIZE` | 8 KiB |
| `SETTINGS_ENABLE_PUSH` from the broker | 0 |
| Node's limit on reset streams not yet accepted (`max_pending_accept_reset_streams`) | 165, set explicitly (§2.2) [ADR-1117 p18] |
| Node's limit on streams it resets for errors (`max_local_error_reset_streams`) | 1,024, set explicitly (§2.2) [ADR-1117 p18] |
| Waits of the start-up sequence | 10 s each (§3.1); renew-only: 30 s for `CloudCertRenew` (§4.1) [ADR-1117 p4, p7] |
| Blob offers | at most 16 outstanding each way, 5 minutes each, a stream stalled for 30 s reset, at most 3 streams per offer (§2.5) [ADR-1117 p10] |
| Idle timeout of relayed streams | none at tunnel level: the inner DoT, DoH and UI servers' own idle and handshake timeouts apply, because the stream is handed to the same acceptors |
| Control stream queue | 16 frames each way, as the cluster channel. When it is full, heartbeats are dropped and counted, never queued: the next heartbeat replaces a dropped one |
| A refused stream | an HTTP response, not `RST_STREAM`: `503` for a budget refusal, `400` for a header refusal, each with a `wrendns-reason` header (§11); the broker then closes the caller's connection |

`REFUSED_STREAM` (RFC 9113 §8.7) is not used for a refusal: it means "not processed, safe to retry", which is wrong for a header refusal. (Its one use is a stream opened after a `Close`, which is exactly "not processed", §9.)

**The broker's window** [ADR-1117 p15]. In `h2` 0.4.20 (`Cargo.lock`) and the `hyper` 1.12 builders over it, the initial stream window is one value for every stream of a connection, and a receiver can release only capacity it has received, so one stream cannot be given a larger window than another (C3, checked). The class-sized figures of ADR-1047 point 6 therefore stay where ADR-1099 point 16 put them on the node, as the node's own send buffers (DNS 16 KiB, UI 256 KiB, blob 64 KiB), which bound what the node holds per stream whatever the broker's window. The broker uses one window of 256 KiB for every stream, so UI pages are not slowed to 16 KiB per round trip; that changes no node memory figure of this section, and the broker's own memory per tunnel is bounded by its connection window and its per-node bandwidth cap (§7.2). (ADR-1117 p15, owner decision pending.)

### 7.2 At the broker
- A per-node bandwidth cap, configurable from 2 to 5 Mbit/s, to protect home uplinks and the broker [hosted: The remote UI].
- Per-tenant caps on streams, bandwidth and connections [hosted: threat model, "Reconnect storms, floods"].
- Unknown slugs and unknown DoT labels are refused before any byte reaches a node [hosted: Device keys and the open-resolver gate].
- Dynamic DNS updates are rate limited (one a minute, TTL 60 s), and private or reserved addresses are refused [hosted: Managed names and dynamic DNS].

## 8. Reconnect and backoff

### 8.1 Backoff [ADR-1047 p5; ADR-1099 p17]
- The node reconnects with **full-jitter backoff from 1 s to a 5-minute cap**, longer than ADR-044's 30 s, so a broker restart does not cause a thundering herd [ADR-1047 p5].
- The cap for attempt *n* (counting from 0) is `min(300 s, 1 s × 2^n)`; the wait is drawn uniformly from 0 to that cap, with a floor of 200 ms, as the cluster channel's backoff.
- **Reset:** the attempt count resets only after a full (not renew-only) tunnel has stayed up, with the hellos exchanged, for at least 60 s, the cluster channel's rule. A completed hello alone does not reset it, so a broker that accepts and then drops the connection cannot cause a tight loop.
- **The broker may ask for a longer wait** with `Close { retry_after_s }`, for a drain before a planned restart (the broker spreads the values) and for overload. The node waits `max(its own backoff draw, retry_after_s)`, with `retry_after_s` clamped to 300 s. A broker can deny service anyway, so honouring the field gives it no new power, and the clamp keeps ADR-1047's 5-minute cap.
- Reconnecting never touches DNS answering; nothing on the answer path waits on the tunnel [ADR-1047 p9; CLU-004].

### 8.2 A refused certificate [hosted: Failure modes; ADR-1099 p18]
- The broker refuses at the TLS layer with the standard alerts (RFC 8446 §6.2): `certificate_revoked` for a denied serial (since ADR-1117 p8: any certificate of a denied cloud key, §9; a denied node ID refuses new issuance, not a connection), `certificate_expired` for a certificate past the 180-day grace. Within the grace, an expired certificate gets a renew-only tunnel (§4). The node can trust the alert, because in TLS 1.3 it has already verified the pinned broker before it sends its own certificate.
- **Denied serial:** the node stops automatic dialling and raises **`cloud_node_removed`** (degraded; DNS unaffected). The panel says the node was removed from the cloud and offers "Link again" and "Retry now". The node then tries once a day, in case the removal was a mistake that was undone in the portal.
- **Past the grace:** `cloud_certificate_expired` (degraded), the same stop and daily retry, and the panel says to link again.
- **Expired within the grace, and no countersignature available** (the primary is unreachable): normal backoff, and `cloud_certificate_expired` stays raised.

## 9. Removal, revocation and closing

- **Remove node** in the portal closes that node's tunnel and denies its certificate serial at once [ADR-1048 p6] (since ADR-1117 p8, its cloud key and its node ID, below). The denial is **committed before** the tunnel is closed, so a reconnect in between meets it [ADR-1117 p8]; the same order holds for a registry removal and a `Disconnect`.
- **Disconnect** on the node deletes the cloud key and tells the cloud (`Disconnect`) [ADR-1048 p6].
- **Registry removal:** when a member is removed from the cluster registry (ADR-143), the primary tells the cloud at once (`MemberRemoved`); the cloud denies that node's serial (since ADR-1117 p8, its key and node ID), closes its tunnel, and the helper revokes its TLS certificates for the tenant's names. T36.5 AC 4: within 5 s [ADR-1048 p6].
- **Suspension** of a tenant refuses its relay at the broker; certificate renewal through the helper continues (the home keep-alive) [ADR-1051 p2].
- **What a denial covers** [ADR-1117 p8; ADR-1048 p6]. A node renews at two thirds of its certificate's life, so its previous certificate stays valid for about 10 more days, and every certificate it ever held opens a renew-only tunnel for 180 days after its expiry (§4.1). Denying one serial would leave those usable. So Remove node, a registry removal (`MemberRemoved`) and a `Disconnect` deny two things:
  - the node's **cloud key**: every certificate the cloud CA ever issued for that SubjectPublicKeyInfo is refused with `certificate_revoked`, whatever its serial, and a countersignature by that key is refused (§4). Renewal keeps the key (ADR-057), so all of a node's certificates share it;
  - the node's **node ID, for new issuance**: no certificate is issued for that node ID under any key (§4 rule 6). Without this, a member removed only in the portal, still in the cluster registry, could make a new key and have the primary countersign it automatically, which would undo Remove node with no admin action.
  A node that links again after a removal or a `Disconnect` always makes a **new** cloud key, and a node whose key has been denied never reuses it.
  - **Lifting.** A tenant admin lifts a denial in the portal, at any time: "Undo removal" lifts both the key and the node-ID denial (the undo that §8.2's daily retry exists for); the portal's re-link action for that node, which the confirmation page of a new linking also offers for each node it names, lifts only the node-ID denial, so the node returns with a new key and the old key stays denied. A denial ends **only** through a lift. The broker may delete the record of a key denial that was never lifted only once no certificate of that key can authenticate at all, that is, no earlier than 180 days after the expiry of the last certificate issued for it; a node-ID denial is kept until it is lifted. The tenant's event log records each denial and each lift. (ADR-1117 p8, owner decision pending; the alternatives are denial by key alone, which leaves the new-key path open, or by node ID alone, which leaves the previous certificate and the renew-only path usable.)
- **Close reasons** [ADR-1099 p19]. Before closing, the side that closes sends `Close { reason, retry_after_s, message }` on the control stream, then HTTP/2 `GOAWAY` with `NO_ERROR`, lets in-flight streams finish for up to 30 s, and closes TLS with `close_notify`. `message` is at most 256 bytes, for display only, and is shown escaped. The broker's reasons are `removed`, `suspended`, `superseded`, `identity_mismatch`, `version_unsupported`, `draining`, `overloaded` and `protocol_error`, and on a renew-only tunnel `renewed`, `renew_refused` and `renew_pending` (§4.1) [ADR-1117 p7]; revocation and expiry are TLS alerts (§8.2). The node closes with `Close{shutdown}`, with `Close{protocol_error}` when the broker breaks a rule of this document (§2.4, §3.1), or with `Disconnect` (T36.5). The reason travels in the protocol's own frame because GOAWAY's debug data carries no semantic value (RFC 9113 §6.8), and the frame carries over to QUIC.
- **No new streams after `Close`, in both directions** [ADR-1117 p11]. Only the broker opens streams (§2.2), and as the HTTP/2 client its own `GOAWAY` does not stop it opening them, so the rule is the protocol's: **once the broker has sent or received a `Close`, it opens no new stream of any kind on that tunnel.** **The node's boundary.** At the moment the node sends or receives a `Close`, it records the highest stream ID it has received so far, the *boundary*. It serves every stream at or below the boundary as usual within the 30 s, and answers every stream above it with `RST_STREAM(REFUSED_STREAM)` without reading it, and counts it, whether the broker opened that stream before or after it saw the node's `Close`. Such a stream was not processed (RFC 9113 §8.7), so the broker may route its caller to another member or close the caller. The rule does not depend on the `GOAWAY` frames: `hyper`'s graceful shutdown sends a first `GOAWAY` with the last stream ID 2^31-1, then a PING, then a final `GOAWAY`, and the boundary is never above the final one's last stream ID, so the two agree. In `hyper`, the node's service refuses a stream this way by returning an error that carries `h2::Reason::REFUSED_STREAM`; that `hyper` then sends that reset code is to verify (C9).
- **The control stream during the drain** [ADR-1117 p11]. It stays open for the 30 s. After its `Close` a side sends no further frame on it; frames it receives after a `Close` are read and ignored, except a `Close` from the peer, which is acted on. No heartbeat is needed during the drain: the broker stopped routing new streams when the `Close` was sent or received. Each side ends its half of the control stream when the drain ends, before `close_notify`. Blob offers not acknowledged by then are failed (§2.5).

## 10. What the node never sends

Over the tunnel, in any frame or blob, a node never sends [sources in brackets]:
- **Any private key:** its cloud key, its TLS keys for hosted names (T36.7 AC 2 tests this on the fake broker's capture), its cluster keys [ADR-1048 p1; ADR-1051 p1].
- **Any stored secret or credential:** passwords and their hashes, TOTP secrets, API tokens, OIDC client secrets, DNS-provider credentials, alert destinations' secrets, list sources' credentials [ADR-1052 p3; ADR-1063 point 1; hosted: Two-way sync].
- **A device key.** Only its ID, its DoT label and, for tenants whose roaming devices the cloud resolver may answer, its SHA-256 [ADR-1050 p5; ADR-1064 p5].
- **The query log, the live tail, the CMDB or discovery data as such, the audit log's contents** [ADR-1047 p8; ADR-1049 p7]. The cloud keeps no query log at rest [ADR-1052 p3]. The one exception is T37.2's name-class counters export, off by default, admin-only and guarded: its batches carry (a) per (device pseudonym, class, UTC day) counters, in which a queried name never appears, only the number of its class in the tenant's class map; and (b) a **device directory entry** for each device with a class-map match in the last 7 days, and no other: a pseudonym keyed on the node, display name, group, device class, OS family, identity certainty, the CMDB owner and the latest private LAN address, nothing more; plus quiet-while-present spans, the `[special]` switch states and the privacy level. So device names, those CMDB fields and a private LAN address do cross the tunnel when the export is on; with it off, none do [ADR-1060 point 1; T37.2].
- **MAC, IP or hostname matchers** in the cloud view. Device bindings there are by opaque device ID, display name and device-key ID only [ADR-1063 point 1; hosted: Two-way sync]. (This is about the synced cloud view; the export's directory entry above does carry a display name and the latest private LAN address, never a MAC or a matcher.)
- **Local records, unless the tenant opted them in separately;** guarded settings; users, tokens, roles and signers' private parts; upstreams and forwards; node-managed and `node_only` entries [ADR-1063 point 1].
- **Anything that would let the cloud act as a cluster member:** no cluster-channel frame (the tunnel's own message type cannot carry one, §2.4), no forwarded write, no role vouching [ADR-1048 p7].

The relayed streams carry the node's own TLS sessions with users and devices; the node sends those bytes, but the cloud cannot read them, because the TLS keys never leave the node [ADR-1047; hosted: Trust boundaries]. Up frames and blobs that do carry tenant data (the cloud view, export batches) are defined by their tasks, redacted as API-014 requires.

## 11. Error codes and counted reasons [ADR-1099 p20]

**Encoding.** Every reason code is a lowercase snake_case string of at most 64 bytes, in `Close.reason`, `BlobDone.reason`, `ChangeResult` and the `wrendns-reason` response header, matching the node's existing codes (`gitops_managed`, `version_conflict`, health reasons). An unknown code is shown as "unknown (<code>)" and is never acted on. Stream refusals are HTTP statuses with the reason header (§7.1). `RST_STREAM` with `CANCEL` is used when either side abandons a relayed connection mid-stream; the broker uses it only after the node's response headers, and before them ends the request body instead (§2.2) [ADR-1117 p18]. `RST_STREAM` with `REFUSED_STREAM` is used only for a stream opened after a `Close` (§9) [ADR-1117 p11]. HTTP/2 error codes (`PROTOCOL_ERROR`, `FLOW_CONTROL_ERROR`, `ENHANCE_YOUR_CALM` and the rest) are left to the HTTP/2 layer for HTTP/2 faults. A deliberate close is `Close` plus `GOAWAY NO_ERROR` (§9).

| Code | Where | Meaning | Source |
|---|---|---|---|
| `relay_header_refused{reason}` | node, per stream (`400`) | a PROXY header failed §2.3's or §12.2's checks; counted in `wrendns_cloud_tunnel_relay_header_refused_total{reason}`. `reason` is one of `private`, `loopback`, `link_local`, `shared`, `lan`, `special`, `local_command`, `sni_mismatch`, `unknown_name`, `malformed` | hosted: How the node treats a relayed stream; T36.4; ADR-1099 p20 |
| budget refusal `{budget}` = `dns`, `ui` or `blob` | node, per stream (`503`) | a stream past its budget or limit; counted in `wrendns_cloud_tunnel_streams_refused_total{budget}` | ADR-1047 p6; ADR-1099 p20 |
| `cloud_unreachable` | node health | the cloud is gone for more than 60 s; degraded, never severe | ADR-1047 p9 |
| `cloud_certificate_expired` | node health | the node's cloud certificate has expired; degraded | hosted: Failure modes |
| `cloud_tunnel_untrusted` | node health | no pinned or announced key matches the broker, or the broker's hello names another tenant or slug; degraded | ADR-1099 p4, p9 |
| `cloud_version_unsupported` | node health | the broker supports neither of the node's versions; degraded | ADR-1099 p10 |
| `cloud_node_removed` | node health | the broker refused the node's serial as denied; degraded | ADR-1099 p18 |
| `cloud_lease_refused` | node health | three acknowledgements in a row refused the primary's lease; degraded, with the `lease_status` code | ADR-1117 p5 |
| `removed`, `suspended`, `superseded`, `identity_mismatch`, `version_unsupported`, `draining`, `overloaded`, `protocol_error`, `shutdown`, `renewed`, `renew_refused`, `renew_pending` | `Close.reason` | why a side closed the tunnel (§9; the last three only on a renew-only tunnel, §4.1) | ADR-1099 p19; ADR-1117 p7 |
| `ok`, `unconfirmed`, `lease_expired`, `lease_ahead`, `lease_bad_signature`, `lease_wrong_identity`, `lease_inconsistent`, `lease_stale_epoch`, `lease_unregistered`, `lease_malformed` | `HeartbeatAck.lease_status` | the broker's verdict on the heartbeat's lease, the first failing check of §5's table | ADR-1117 p5, p20 |
| `blob_limit`, `blob_expired`, `blob_kind_unknown`, `blob_too_large`, `blob_unknown`, `blob_size_mismatch`, `blob_hash_mismatch`, `blob_invalid`, `blob_stalled` | `BlobDone.reason`; `blob_unknown` also as a `404` with `wrendns-reason` | why a blob failed (§2.5) | ADR-1117 p10 |
| `countersign_refused` | the tenant's event log; T36.5's refusal of `CloudCert` | a countersignature failed §4's rules, or the register refused the request | ADR-1117 p7, p20 |
| `duplicate_node` | the tenant's event log | two instances keep replacing each other's tunnel (§6.2) | ADR-1099 p15 |
| `gitops_managed` | `ChangeResult` | a Git-managed cluster rejects cloud edits | hosted: Two-way sync |
| change refusal reasons | `ChangeResult` | every refusal of a signed change has a reason code, audited | T36.15 |
| DoH 404 / DoT REFUSED with an extended DNS error | inside a relayed DNS stream | unknown, revoked or missing device ID, identical within a transport | ADR-1050 p5 |

## 12. Security considerations

### 12.1 Every frame from a node is untrusted input to the cloud
The node is AGPL, so a tenant may run a modified one [ADR-1047 p10]. The service therefore:
- escapes and length-limits every string from a node wherever the portal shows it (T36.9: a heartbeat string with markup is shown escaped);
- checks every CSR name by name against the tenant's slug and its bound cluster [ADR-1051 p1];
- checks dynamic DNS updates against the tenant's records and ranges [hosted: Every frame from a node];
- never believes a `role` or `epoch` claim alone: routing to the primary needs the signed lease and a majority (§5) [ADR-1048 p6];
- takes the node's identity from its client certificate, never from a field; a hello whose IDs differ is closed (§3), and a malformed ID closes the tunnel as a protocol error (§0);
- counts each node once in the electorate, from its certificate, and counts only hello-complete, non-renew-only tunnels that have sent a heartbeat and whose node ID is confirmed in the register (§4, §5);
- keeps a register of each cluster's node IDs and keys, and never issues a certificate for a node ID under a second key, or for a denied node ID (§4, §9) [ADR-1117 p20];
- never grants anything for a stated version or feature (§3);
- checks every blob's size against its kind's cap before reading and its hash while reading (§2.5);
- validates and caps every compiled list blob and cloud view before the cloud resolver uses them, with per-tenant memory and CPU limits [ADR-1064; hosted: The roaming resolver].

### 12.2 Every byte the broker writes is untrusted input to the node
The PROXY header is the cloud's claim, not a fact, so the node uses its address only to describe and limit, never to authorize [ADR-1047 p4; hosted: How the node treats a relayed stream]:
- A relayed stream is **always remote:** never loopback, never inside `allowed_admin_networks`, never break-glass (ADR-944), whatever its socket address.
- **Identity by key or label only:** it never matches an IP or MAC client rule (ADR-976), never satisfies a wall display's network binding, is never inside `[access] allowed_networks`. A relayed stream with neither a DoH key nor a DoT label is a browser or an agent and must sign in.
- **Header sanity** [ADR-1047 p4; ADR-1099 p21, p22]. The node refuses a relayed stream whose PROXY address is any of the following, and counts it as `relay_header_refused` with the reason in brackets:
  - private, RFC 1918 and RFC 4193 (`private`); loopback (`loopback`); link-local (`link_local`); shared address space, RFC 6598 (`shared`);
  - **inside the tenant's own LAN ranges** (`lan`): the union of (1) every prefix on this node's own interfaces, read as the node already reads them, automatic and kept up to date, and (2) **`[cloud] lan_networks`**, a replicated, admin-only list for sites whose prefixes are not on this node's interfaces (another site of a multi-site cluster, a routed VLAN), empty by default, with its UI control in Settings → WrenDNS Cloud, a help entry and a test. Loopback and link-local prefixes are ignored here, because other rules already refuse them. A configured entry shorter than /8 for IPv4 or /32 for IPv6 is refused when the config is validated, so a mistyped `0.0.0.0/0` cannot refuse every stream. The panel shows the effective list. `[access] allowed_networks`, `allowed_admin_networks`, group networks and the CMDB's networks are not used: they describe who may use the node or are edited for other reasons, and can be broader than the LAN;
  - **any other special-purpose address** (`special`): every address that the IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890 and its updates) mark as not globally reachable, plus multicast. That includes, on top of the ranges above, `0.0.0.0/8`, `192.0.0.0/24` (except the registry's globally reachable entries), `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255`, `::/128`, `64:ff9b:1::/48`, `100::/64`, `2001:db8::/32` and `ff00::/8`. The table is data, copied from the two registries with their access date in a comment and checked by a unit test per row; the implementer takes each row's flag from the registries, not from this list (C4);
  - **embedded IPv4 forms** are checked against the IPv4 rules, with the IPv4 rule's reason: `::ffff:0:0/96` (IPv4-mapped) and `64:ff9b::/96` (RFC 6052 NAT64) are unwrapped and the embedded address is checked.
- **What the address is for:** rate limits, lockout, the audit log and the query log, marked as reported by the relay, with the relay correlation ID (§2.3). Step-up lockout is also kept **per account** (10 failed second-factor attempts in 15 minutes lock that account's relayed sign-in for 15 minutes), because the broker could rotate addresses.
- **Refused over the relay unless an admin opts in** (guarded settings): local password sign-in, HTTP Basic, the setup token, sessions created on the LAN, secret writes, guarded settings, backups, user and token management and the `[cloud]` settings (`lan_networks` included). Remote MCP is off by default. Admin and guarded work over hosted names has ADR-1049 point 3's further conditions.
- **Down frames** are untrusted input too: a node accepts membership updates and notices only for its own tenant and a rule's organization and ignores a sequence number it has already seen (T36.24); signed changes and platform content pass their own verification (ADR-1061, ADR-1062) whatever the tunnel says; a blob is checked by size and hash (§2.5). The node also checks the T36.4 frames themselves [ADR-1117 p3, p5, p10]: a `BrokerHello` with a malformed field closes the tunnel as a protocol error (§3.1); `lease_status` and `BlobDone.reason` only report (an unknown code is shown as "unknown (<code>)", §11) and never make the node stop signing, delete anything or re-send without bound; `broker_time` only feeds the displayed offset and is never used to sign; a `PUT` is read only up to the offered size (§2.5); a stream after a `Close` is refused unread (§9).

### 12.3 The cloud commands nothing
No unsigned command exists, except the power-reducing notices and membership adds bounded by a node-signed group rule (§6.3). Policy changes need an editor's signature and pass the node's own checks; platform content needs the content or release key and runs only actions the owner turned on at home; guarded settings are never reachable from the cloud [ADR-1047 p3; hosted: threat model, "The cloud commands the node"]. `Close.retry_after_s` only lengthens a wait, clamped to the 5-minute cap (§8.1).

### 12.4 What a stolen key or a compromised broker gets
- **A stolen cloud key** lets an attacker pose as the node and receive relayed streams, but they are TLS to the node's own certificate, so without the node's TLS key the attacker gets ciphertext only. Cloud certificates are short-lived and revocable from both sides [hosted: threat model]. A copied key that runs beside the real node shows as `duplicate_node` (§6.2).
- **A removed or stolen member** loses its tunnel within seconds (§9) and cannot capture the cluster name with an unsigned primary claim (§5). Removal denies its key and its node ID (§9), so neither a new key countersigned by the primary nor an older certificate brings it back without a tenant admin.
- **A modified primary, or a thief holding the primary's key** [ADR-1117 p20]. Whoever holds the confirmed lease countersigns. The register (§4) stops it from taking over an existing member's node ID with a key of its choosing, and a node ID the cloud has never seen stays pending, outside every electorate and never the fallback, until a tenant admin confirms it, at most 8 at a time, so it cannot stuff the electorate. What it can still do is what a primary can: hold the name while it holds the lease, and countersign the renewals of real members.
- **A modified member that holds a valid certificate** [ADR-1117 p2, p6, p21]. It can claim `role = replica` and withhold its vote. In a two-member electorate that alone prevents a confirmation, and if it has the lowest node ID, the fallback of §6.2 routes `<slug>.<suffix>` to it, where it collects sign-ins it cannot complete without each user's node-held factor (ADR-1049 point 2) but can show a false page. Stickiness (§6.2) keeps a primary that was already confirmed against a withheld vote, but not against a new lease: the member can sign a lease of its own at a higher epoch, which ends stickiness (ADR-1047 point 7's "a new lease is seen") without being confirmed, since a rise needs a second member (§5 "Epoch rises"), and the name then goes to the fallback, which it gets only when it has the lowest node ID among the ready members. What is left is that case, and a fresh start (a broker failover, the primary's reconnect), in a cluster whose honest members cannot form a majority without it.
- **A modified member alone on the cloud** [ADR-1117 p2, p6, p21]. The electorate counts connected tunnels (ADR-1048 point 6). So a modified member whose peers' tunnels are all down (an uplink outage at the other site, or the peers powered off) can sign a lease **at the current highest confirmed epoch**, confirm it alone, and hold `<slug>.<suffix>` until the peers return; they then outvote it, because a majority positively reports the real primary (§6.2), and the real primary's lease, at the same epoch, is confirmed again. It **cannot raise** the highest confirmed epoch alone (§5 "Epoch rises"), so it cannot keep the real primary off the name afterwards, and any epoch it did set with an accomplice is rolled back when it is denied. This needs a member that holds a valid certificate, shows in the tenant's event log (each rise and roll-back of a cluster's highest confirmed epoch, with the node ID), and ends with Remove node (§9). Counting the cluster's certified, undenied members instead of its connected tunnels would close the window at the cost of a primary not being confirmed while half its members are offline; that is offered to the owner with ADR-1117 p6. `<node>.<slug>.<suffix>` of every member shows which node answers.
- **A compromised broker** sees SNI, timing, volume and roaming devices' addresses, can deny service, and can write false PROXY headers, which §12.2 contains; a false AUTHORITY TLV is caught by the ClientHello check (§2.3). A broker that also mints certificates for hosted names is the whole-cloud compromise of hosted.md's blast radius, which the CT watch reports and which then blocks remote access [ADR-1051 p6].
- **A home device on the cloud path** (a second resolver, IPv6 router advertisements, a guest VLAN) is detected from the broker's mark on relayed streams whose source equals the tenant's own tunnel address (T36.7 AC 8; bit 0 of TLV `0xE0`, §2.3), and over IPv6 is refused as `lan` by the header check (§12.2).

### 12.5 DNS never depends on the tunnel
Nothing on the answer path reads cloud state or waits on the tunnel. Losing the cloud is degraded health only [ADR-1047 p9; CLU-004; AGENTS rule 5].

## 13. Observability on the node
From T36.4, with the full names of ADR-1099 point 20: the health reasons `cloud_unreachable` (degraded after 60 s), `cloud_tunnel_untrusted`, `cloud_version_unsupported`, `cloud_node_removed` and `cloud_certificate_expired` (all degraded), and from ADR-1117 p5 `cloud_lease_refused` (degraded, primary only, with T36.5's lease); event markers; the metrics `wrendns_cloud_tunnel_up`, `wrendns_cloud_tunnel_reconnects_total`, `wrendns_cloud_tunnel_streams{budget}` (a gauge), `wrendns_cloud_tunnel_streams_refused_total{budget}` (`dns`, `ui`, `blob`) and `wrendns_cloud_tunnel_relay_header_refused_total{reason}` (the fixed set of §11); and the MCP read tool `cloud_status` (including the negotiated suite, §2.1, and the round trip and clock offset, §5). Later cloud metrics use `wrendns_cloud_<area>_`, for example `wrendns_cloud_cert_`. Dropped heartbeats (§7.1) and ignored unknown frames (§2.4) are counted; their metric names are given with the client in T36.4, in the `wrendns_cloud_tunnel_` family, as are the counters of streams refused after a `Close` (§9) and of failed blobs by reason (§2.5) [ADR-1117 p10, p11]. `cloud_status` also shows the latest `lease_status` (§5) and whether the tunnel is renew-only (§4.1).

## 14. Test vectors

This section fixes vectors where the encoding is defined by an external standard or by an accepted record, and, since ADR-1117, two frames encoded from the field tables of Appendix A (§14.6). The other vectors for hello, heartbeat, lease and every control frame are written with the tunnel client in T36.4, from Appendix A's field numbers (§2.4); each gives the frame's fields, its exact bytes with the 4-byte length prefix, and, for signed objects, the key, the signed bytes and the signature. Every vector lives as a file under the fake broker's test tree in T36.4, and both the node and the service run it.

**The address table under test** [ADR-1099 p22]. The header check is a pure function over a table. Production uses the full table of §12.2, which refuses the documentation ranges. The fake broker's tests build the check with the documentation ranges removed, so V1 to V5 can keep using RFC 5737 and RFC 3849 addresses as §0 requires; a separate unit test shows that the production table refuses `203.0.113.7` and `2001:db8::7` (reason `special`).

### 14.1 PROXY v2 headers (format: the PROXY protocol specification, version 2)
Addresses are documentation ranges. The 12-byte signature is `0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a`.

**V1. IPv4, TCP, no TLVs.** Caller 203.0.113.7 port 51514, edge 198.51.100.10 port 853.
```
0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a  21 11 00 0c
cb 00 71 07  c6 33 64 0a  c9 3a  03 55
```
`21` = version 2, PROXY; `11` = TCP over IPv4; `00 0c` = 12 bytes of addresses and ports. Expected: refused, `relay_header_refused` (`malformed`), because the AUTHORITY TLV is required (§2.3).

**V2. IPv6, TCP, no TLVs.** Caller 2001:db8::7 port 51514, edge 2001:db8:100::a port 853.
```
0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a  21 21 00 24
20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 07
20 01 0d b8 01 00 00 00 00 00 00 00 00 00 00 0a
c9 3a  03 55
```
Expected: refused (`malformed`), as V1. The address block alone is the IPv6 layout the reader must parse.

**V3. IPv4 with the SNI in a `PP2_TYPE_AUTHORITY` TLV.** Same caller, edge port 443, SNI `example.wrendns.net` (19 bytes).
```
0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a  21 11 00 22
cb 00 71 07  c6 33 64 0a  c9 3a  01 bb
02 00 13  65 78 61 6d 70 6c 65 2e 77 72 65 6e 64 6e 73 2e 6e 65 74
```
`00 22` = 34 = 12 + 3 (TLV type and length) + 19. Expected, under the test table: accepted, the **UI** budget (`<slug>.<suffix>` with slug `example`, §6.1); under the production table: refused (`special`).

**V4. A `LOCAL` command.** `0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 20 00 00 00`. Expected: refused, `relay_header_refused` (`local_command`) (§2.3).

**V5. IPv4 with all three TLVs of §2.3.** Caller 203.0.113.7 port 51514, edge 198.51.100.10 port 853, SNI `example-dns.wrendns.net` (23 bytes), correlation ID `00 01 ... 0f`, the broker's mark with bit 0 set.
```
0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a  21 11 00 3d
cb 00 71 07  c6 33 64 0a  c9 3a  03 55
02 00 17  65 78 61 6d 70 6c 65 2d 64 6e 73 2e 77 72 65 6e 64 6e 73 2e 6e 65 74
05 00 10  00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
e0 00 01  01
```
`00 3d` = 61 = 12 + (3 + 23) + (3 + 16) + (3 + 1). Expected, under the test table: accepted, the **DNS** budget (`<slug>-dns.<suffix>`, §6.1), with the correlation ID recorded and the "source equals the tenant's tunnel address" mark set, handed to the DoT acceptor (destination port 853, §2.3); under the production table: refused (`special`). The same header with any of the three TLVs repeated is refused (`malformed`).

**V6. The destination port** [ADR-1117 p13]. V5 with the destination port `03 55` (853) replaced by `1f 90` (8080): refused, `relay_header_refused` (`malformed`), under either table. V3 with its destination port `01 bb` (443) replaced by `03 55` (853): refused (`malformed`), because port 853 is valid only for a DNS-site name. V3 as given goes to the HTTPS acceptor.

### 14.2 Header sanity (§12.2)
| Reported caller address | Expected | Rule |
|---|---|---|
| 10.1.2.3, 172.16.0.1, 192.168.1.20 | refused (`private`) | RFC 1918 (T36.4 AC 7) |
| fd12:3456:789a::1 | refused (`private`) | RFC 4193 |
| 127.0.0.1, ::1 | refused (`loopback`) | loopback |
| 169.254.10.1, fe80::1 | refused (`link_local`) | link-local |
| 100.64.0.1 | refused (`shared`) | RFC 6598 |
| an address inside a prefix on one of the node's interfaces, or inside `[cloud] lan_networks` | refused (`lan`) | the tenant's LAN ranges |
| 0.0.0.1, 198.18.0.1, 224.0.0.251, 240.0.0.1, 255.255.255.255, ff02::1 | refused (`special`) | special-purpose registries, multicast |
| 203.0.113.7, 2001:db8::7 | refused (`special`) in production; accepted under the test table | documentation ranges |
| ::ffff:192.168.1.20, 64:ff9b::c0a8:114 | refused (`private`) | IPv4-mapped and NAT64 forms, unwrapped |
| a public address equal to a LAN client rule's address | accepted, but no client-rule match | T36.4 AC 7 |

### 14.3 Control-stream framing (ADR-044)
An opaque 2-byte payload `08 01` is framed as `00 00 00 02 08 01`. A length field above 1 MiB (`00 10 00 01` = 1,048,577) is refused without reading the payload. A length of 0 (`00 00 00 00`) is invalid and the receiver closes with `Close{protocol_error}` (§2.4).

### 14.4 Backoff (§8.1)
| Attempt *n* | Cap `min(300 s, 2^n s)` | Wait drawn from |
|---|---|---|
| 0 | 1 s | 0 to 1 s, at least 200 ms |
| 1 | 2 s | 0 to 2 s, at least 200 ms |
| 4 | 16 s | 0 to 16 s, at least 200 ms |
| 8 | 256 s | 0 to 256 s, at least 200 ms |
| 9 and later | 300 s | 0 to 300 s, at least 200 ms |

With `Close { retry_after_s: 600 }` the node waits `max(draw, 300 s)`. The count resets only after 60 s up with the hellos exchanged.

### 14.5 Behaviour tests the fake broker must run (from T36.4, T36.5 and ADR-1099)
These are not byte vectors but are fixed by accepted acceptance criteria and records: a browser connection by SNI reaches the node's UI and the node logs the real client address; break-glass over the relay is refused even when the socket address is loopback; killing the broker changes no DNS answer and no p99, and health goes degraded after 60 s, never severe; DNS stream 129 is refused with a counted reason while UI streams still open; a removed or modified node claiming `role = primary` with a higher epoch and no majority does not get the cluster name; the TLS private key never appears in any tunnel frame or blob. From ADR-1099: a broker chain under neither pin is refused with `cloud_tunnel_untrusted`; a rollover announced less than 30 days ahead, or with a lower `seq`, is ignored; a chain under the backup key is accepted at once; a hello whose IDs differ from the certificate's gets `Close{identity_mismatch}`; an unsupported version gets `BrokerHello{protocol: 0}` and `Close{version_unsupported}`; an AUTHORITY TLV that differs from the ClientHello's server name closes the stream (`sni_mismatch`); a second tunnel from the same node supersedes the first; an expired certificate within the grace gets a renew-only tunnel that routes nothing, which the fake broker shows by moving its clock forward; a denied serial stops dialling with `cloud_node_removed`; a blob whose size exceeds its kind's cap is refused before any byte is read.

From ADR-1117 (each names its point; the fake broker implements the broker's side of the rule under test):
- **TLS (p16, p17):** a client offering no ALPN completes the handshake and is closed before any HTTP/2 byte, at the fake broker and, with the roles swapped, at the node; the node's ClientHello carries no `pre_shared_key` extension; the fake broker sends no `NewSessionTicket`; a second connection with a certificate denied after the first runs the client verifier again and is refused with `certificate_revoked`.
- **Start-up (p1, p4):** F1 and F2 (§14.6) and the identifier table; no control stream within 10 s, or no `BrokerHello` within 10 s, closes and backs off; a relayed stream opened before `BrokerHello` gets `Close{protocol_error}`; a tunnel is not routed before its first heartbeat with `ready: true`, which the node sends at once after `BrokerHello`; the control stream ended while the connection is up closes the tunnel and the node reconnects; `identity_mismatch` comes with no `BrokerHello`.
- **Electorate and lease (p2, p5, p6, p21):** three members: two agreeing confirm the lease, one does not; two members: one withholding its vote prevents a first confirmation, but does not move the name from a primary already confirmed (owner decision pending); in a two-member electorate whose old primary still reports itself, the other member's valid lease at the next epoch ends stickiness and the name goes to the fallback (owner decision pending); a tunnel that completes its hellos and sends no heartbeat is not in the electorate; a renew-only tunnel and a superseded tunnel do not count; a heartbeat with `role: emergency` and a valid lease is confirmed and routed like `primary`; each lease check of §5's table gets its own code, the first failing one; a node clock 90 s behind the fake broker's gets `lease_status: lease_expired` and, after three, `cloud_lease_refused`, while DNS answers are unchanged.
- **Epoch rises (p21; owner decision pending):** members A (primary, epoch 5), B and M; with A's and B's tunnels down, M signs a lease at epoch 9 and gets `unconfirmed`; the highest confirmed epoch stays 5; when A and B return, A's lease at epoch 5 is confirmed and routed, and M is never the fallback unless it has the lowest ID among ready members; with B and M agreeing on epoch 9 the rise is confirmed, and after Remove node of M the highest confirmed epoch rolls back to 5 and A's lease is routed again; a one-member register raises its own epoch alone; with no ready member in the electorate, `<slug>.<suffix>` is routed nowhere.
- **Register (p20; owner decision pending):** a `first` countersignature for an existing member's node ID with another key is refused (`countersign_refused`); a new node ID is issued but pending: it reaches the DNS site and `<node>.<slug>.<suffix>`, its lease gets `lease_unregistered`, it is in no electorate and never the fallback, until confirmed; a ninth pending node ID is refused; a countersignature whose `purpose` or `countersigner_node_id` does not match the request is refused.
- **Renew-only (p7, p8):** `BrokerHello.renew_only` is set; no `CloudCertRenew` within 30 s closes with `protocol_error`; a valid renewal closes with `renewed` and the node dials a full tunnel at once, and a second renew-only answer to that dial is counted as a failed attempt; a full dial answered with `renew_only: true` is closed and counted, and a renew-only dial answered with `renew_only: false` proceeds as a full tunnel; a self-countersigned renewal is accepted only while no node of the cluster holds a current certificate, and refused (`renew_refused`) otherwise; in a one-node register it is accepted unattended, and in a larger one it gets `renew_pending` until the fake portal approves it (owner decision pending); of two concurrent self-countersigned renewals only one is issued; a renew-only tunnel leaves a live tunnel of the same node routed; an older certificate of a removed node's key, still within its dates, is refused with `certificate_revoked`, and a new key for the removed node ID is refused until the node-ID denial is lifted (owner decision pending).
- **Superseding (p9):** a second connection that completes TLS but sends a hello with the wrong node ID leaves the first tunnel routed; after a verified hello the old tunnel's blob streams may finish and it leaves the electorate at once; an unanswered request is re-sent on the new tunnel, by the node for its up requests and by the fake broker for its down requests.
- **Signed objects (p5, p7):** a lease whose `signed` carries a 4-byte `node_id` gets `lease_malformed` and the tunnel stays up; a malformed `CountersignSigned` is refused as `countersign_refused` with the tunnel up; a malformed `CaRolloverSigned` is ignored and counted.
- **Denial (p8):** Remove node commits the denial before closing the tunnel, so an immediate reconnect is refused.
- **Blobs (p10):** a `GET` or `PUT` of an unoffered hash gets `404` `blob_unknown` and no `BlobDone`; a `PUT` body one byte short, or one byte long, fails as `blob_size_mismatch` (`400`); a wrong hash as `blob_hash_mismatch`; a 17th outstanding offer as `blob_limit`; a third concurrent blob stream gets `503` and the offer stands; a stream stalled for 30 s is reset and the fake broker re-opens it, for a `PUT` and for a `GET`; after a third failed stream the receiver sends `blob_stalled`; a fourth stream for one offer gets `503`; exactly one `BlobDone` per offer in every case.
- **Close (p11):** a stream the fake broker opens after it sent `Close` is refused with `REFUSED_STREAM` and counted; with streams in flight, the node's `Close` records the boundary: a relayed stream at or below it is served to the end, and one the fake broker opened after the boundary but before it read the node's `Close` is refused with `REFUSED_STREAM` (C9).
- **Routing (p12, p13):** `<node>.<slug>.<suffix>` reaches a node in maintenance and an unready node, while `<slug>.<suffix>` does not (owner decision pending); V6; the fake broker sets bit 0 only for an exact same-family match with a tunnel's source, IPv4-mapped compared as IPv4.
- **Rapid reset (p18):** 200 callers that connect and drop, before and after the node's response, leave the tunnel up; the node's settings show the limits of §7.1.

### 14.6 Identifiers and two encoded frames [ADR-1117 p1, p3, p19]
Example identifiers (not real ones): tenant `101112131415161718191a1b1c1d1e1f` (16 bytes), cluster `0123456789abcdef` (8 bytes), node `fedcba9876543210` (8 bytes), instance `0102030405060708` (8 bytes). Encoded by hand from Appendix A; T36.4 checks both with its prost structs (C8).

**F1. `NodeHello`, version 1, no features,** framed (§14.3):
```
00 00 00 36  0a 34
0a 10  10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
12 08  01 23 45 67 89 ab cd ef
1a 08  fe dc ba 98 76 54 32 10
22 08  01 02 03 04 05 06 07 08
28 01  30 01
```
`00 00 00 36` = 54 bytes of `TunnelFrame`; `0a 34` = field 1 (`node_hello`), 52 bytes; then `tenant_id` (field 1), `cluster_id` (2), `node_id` (3), `instance` (4), `protocol` = 1 (field 5) and `min_protocol` = 1 (field 6). Expected: accepted by a broker at version 1 whose certificate under test carries these IDs; `BrokerHello{protocol: 1}` follows.

**F2. `Close{protocol_error}`,** framed: `00 00 00 12  2a 10  0a 0e  70 72 6f 74 6f 63 6f 6c 5f 65 72 72 6f 72` (`2a` = field 5 of `TunnelFrame`, `close`; `0a 0e` = field 1 `reason`, 14 bytes).

**Identifier checks:**
| Input | Expected |
|---|---|
| F1 | accepted |
| F1 with `min_protocol` 0 (`30 00`, or the field left out, which proto3 reads as 0) | `Close{protocol_error}` (§3) |
| F1 with `tenant_id` of 15 bytes (`0a 0f` and one byte fewer, lengths adjusted) | `Close{protocol_error}`, not `identity_mismatch` (§0) |
| F1 with `node_id` all zero (`1a 08 00 00 00 00 00 00 00 00`) | `Close{protocol_error}` (§0) |
| F1 with `node_id` `fedcba9876543211`, a well-formed ID that is not the certificate's | `Close{identity_mismatch}`, and no `BrokerHello` (§3.1) |
| a `Heartbeat` with `primary_node_id` of 4 bytes | `Close{protocol_error}` (§5) |

## 15. To verify when building

The owner's answers rest on these facts about standards and libraries, which the answers document did not confirm. Each is an implementation check for T36.4: confirm it and record the result in T36.4's note, or, if it is false, stop and bring the affected point back to the owner as a change to ADR-1099. None of them is stated as fact elsewhere in this document, except the results of the checks marked "Checked" below (C1, C3, C5 to C7, done on 2026-11-28 by reading the source of the versions in `Cargo.lock`), which are stated where they are used; C2, C4, C8 and C9 remain open.

1. **C1. The broker's suite order.** Whether `rustls` servers follow the client's suite order by default (`ServerConfig::ignore_client_order` defaulting to `false`) in the current release. The protocol rule (§2.1) holds either way; the check decides whether the broker must set the option explicitly. The fake broker sets it explicitly. **Checked 2026-11-28** [ADR-1117 p14]: in `rustls` 0.23.46 (the version in `Cargo.lock`) the server builder sets `ignore_client_order: false`, so the default follows the client's order; the broker's scoping found the same in 0.23.36. The fake broker still sets it explicitly.
2. **C2. PROXY v2 TLVs.** The TLV type numbers used in §2.3 (`PP2_TYPE_AUTHORITY` `0x02`, `PP2_TYPE_UNIQUE_ID` `0x05` with its 128-byte maximum, `PP2_TYPE_MIN_CUSTOM` `0xE0`) and how the PROXY protocol specification says unknown TLVs must be handled. §2.3 skips them, as the node's reader does today; if the specification requires anything else, §2.3 follows the specification.
3. **C3. Per-stream receive windows.** Whether `hyper` or `h2` lets the receiving side give one stream a larger receive window than another (they are believed to expose `initial_stream_window_size` per connection only). §7.1's reading of ADR-1047 point 6 rests on "no"; if the libraries can, the decided constants still hold until a measurement in T36.4 says otherwise, and any change is a new decision. **Checked 2026-11-28** [ADR-1117 p15]: "no". In `h2` 0.4.20 (`Cargo.lock`) the initial stream window is a connection setting, and `release_capacity` refuses to release more than the stream has received; `hyper` 1.12's HTTP/2 builders expose `initial_stream_window_size` and `initial_connection_window_size` per connection only. The node's side of §7.1 is unchanged; the broker's row changes (§7.1, owner decision pending). The broker's scoping found the same in `h2` 0.4.21.
4. **C4. The special-purpose registries.** Each row's "globally reachable" flag in the IANA IPv4 and IPv6 Special-Purpose Address Registries, copied with the access date; the list in §12.2 is a summary, not the source.
5. **C5. ALPN with no offer.** **Checked 2026-11-28** [ADR-1117 p16]: in `rustls` 0.23.46 a TLS server that has ALPN values configured sends `no_application_protocol` only when the client offered ALPN and nothing overlaps; a client that offers none completes the handshake with no protocol (only QUIC is strict there). Hence the post-handshake check of §2.2.
6. **C6. Resumption defaults.** **Checked 2026-11-28** [ADR-1117 p17]: in `rustls` 0.23.46 a server keeps a 256-entry session cache and sends 2 TLS 1.3 tickets by default; on a resumed handshake it sends no CertificateRequest and restores the earlier client certificate chain; a client resumes by default. Hence §2.1's rule. T36.4 re-checks it if `rustls` is upgraded.
7. **C7. The reset limit.** **Checked 2026-11-28** [ADR-1117 p18]: in `h2` 0.4.20 the server's limit on remotely reset streams still pending accept defaults to 20 (`DEFAULT_REMOTE_RESET_STREAM_MAX`), past which it sends `GOAWAY ENHANCE_YOUR_CALM` ("too_many_resets"); `hyper` 1.12 passes `h2`'s default unless `max_pending_accept_reset_streams` is set, and sets `max_local_error_reset_streams` to 1,024. Hence the explicit values of §2.2 and §7.1.
8. **C8. The hand-encoded frames.** F1 and F2 of §14.6 were encoded by hand from Appendix A. T36.4 confirms them with its prost structs; if they differ, Appendix A and the structs are compared field by field and the error is fixed where it is, never by renumbering a field.
9. **C9. Refusing a stream with `REFUSED_STREAM` from `hyper`.** That `hyper` 1.12's HTTP/2 server, when its service returns an error whose source chain holds an `h2::Error` built from `h2::Reason::REFUSED_STREAM`, resets the stream with that code rather than `INTERNAL_ERROR` [ADR-1117 p11]. If it does not, T36.4 refuses such a stream with the lowest-level means `hyper` offers that sends `REFUSED_STREAM`, and §9's rule is unchanged; if no means exists, the point goes back to the owner.

Also left to T36.4, under rules already decided, with no owner decision needed: the frame vectors beyond §14.6 (§14), the metric names for dropped heartbeats, ignored frames, streams refused after a `Close` and failed blobs (§13), and the measurement of §7.1's constants (the waits of §3.1 and §4.1 and the blob figures of §2.5 included) against the RSS targets. The field numbers are now in Appendix A (ADR-1117 p19); T36.4 may add fields under §2.4's rule but does not renumber them.

## 16. References
ADR-039, ADR-044, ADR-057, ADR-118, ADR-143, ADR-944, ADR-976, ADR-1018, ADR-1027, ADR-1031, ADR-1047 to ADR-1052, ADR-1060 to ADR-1065, ADR-1069, ADR-1099, ADR-1117 (`spec/11`); `spec/02` §3 and §8; `spec/12` §5 and §9; `spec/13` §3.2; `docs/design/hosted.md`; `docs/design/cloud-protocol-answers.md` (the reasoning behind ADR-1099); T36.4 to T36.24 and T37.2, T37.3 (`spec/10`); CLD-901 (`spec/01`); RFC 1918, RFC 3849, RFC 4193, RFC 5737, RFC 6052, RFC 6598, RFC 6890, RFC 7301, RFC 7469, RFC 8215, RFC 8446, RFC 8628, RFC 9000, RFC 9113 (HTTP/2); the IANA IPv4 and IPv6 Special-Purpose Address Registries; the PROXY protocol specification, version 2 (HAProxy).

## Appendix A. Field tables [ADR-1117 p19]

The fields of T36.4's frames and of the signed objects this document defines, in proto3. The service writes its own schema file from these tables, never from the node's code [ADR-1052 p2]. Numbers are permanent under §2.4's evolution rule: later tasks only add fields, with the next free number, and a removed field's number is reserved. "Bytes (*n*)" is a `bytes` field of exactly *n* bytes; "ID" means the identifier rules of §0 (fixed length, not all zero). A string is UTF-8, and a field marked "code" is a reason code of §11 (lowercase snake_case, at most 64 bytes). Times are Unix seconds unless marked. A proto3 scalar left at its default is not sent, so "0", "false" and "empty" read the same as an absent field.

**`TunnelFrame`** is the `oneof` of §2.4 (tags 1 to 7 for these frames).

**`NodeHello`** (tag 1, up)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `tenant_id` | bytes (16), ID | must equal the certificate's (§3) |
| 2 | `cluster_id` | bytes (8), ID | must equal the certificate's |
| 3 | `node_id` | bytes (8), ID | must equal the certificate's |
| 4 | `instance` | bytes (8), not all zero | new at each process start (§3, §6.2) |
| 5 | `protocol` | uint32, at least 1 | the node's version N (§3) |
| 6 | `min_protocol` | uint32, 1 to `protocol` | the node's N-1, or N while no N-1 exists |
| 7 | `features` | repeated string, at most 64 entries of at most 32 bytes | feature groups (§3) |

**`BrokerHello`** (tag 2, down)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `protocol` | uint32 | the chosen version; 0 means unsupported (§3) |
| 2 | `tenant_id` | bytes (16), ID | the tenant the broker holds for this certificate; empty only with `protocol` 0 |
| 3 | `slug` | string, 6 to 32 bytes (ADR-1050 point 3) | the slug bound to the certificate's cluster; empty only with `protocol` 0 |
| 4 | `ca_rollover` | `CaRollover`, optional | a signed rollover announcement (§2.1.1) |
| 5 | `renew_only` | bool | this tunnel is renew-only (§4.1) |

**`CaRollover`**: 1 `signed` (bytes, the exact prost bytes of `CaRolloverSigned`), 2 `sig` (bytes (64), Ed25519 by the current CA key over `wrendns-tunnel-ca-rollover-v1 || 0x00 || signed`).

**`CaRolloverSigned`**
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `seq` | uint64, at least 1 | increases with each announcement |
| 2 | `new_spki` | bytes, DER SubjectPublicKeyInfo | the new CA key |
| 3 | `new_backup_spki` | bytes, DER SubjectPublicKeyInfo | the new backup key |
| 4 | `not_before` | uint64 | from when the new key is accepted; at least 30 days after `issued` |
| 5 | `issued` | uint64 | when the announcement was signed |

**`Heartbeat`** (tag 3, up)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `seq` | uint64 | increases by 1 per heartbeat of the tunnel, from 1 |
| 2 | `node_id` | bytes (8), ID | the certificate's (§5) |
| 3 | `cluster_id` | bytes (8), ID | the certificate's |
| 4 | `role` | string, at most 16 bytes | `primary`, `replica` or `emergency` (§5); a lease is accepted with `primary` or `emergency` |
| 5 | `epoch` | uint64 | the fencing epoch the node holds |
| 6 | `ready` | bool | ready to serve |
| 7 | `version` | string, at most 64 bytes | the WrenDNS version, shown escaped |
| 8 | `maintenance` | bool | in maintenance (ADR-118) |
| 9 | `lease` | `Lease`, optional | the primary's lease (§5) |
| 10 | `primary_node_id` | bytes (8), ID, or empty | the primary this member follows (§5) |

Field 11 and up are T36.24's and later tasks' (the group IDs of §5).

**`Lease`**: 1 `signed` (bytes, the exact prost bytes of `LeaseSigned`), 2 `sig` (bytes (64), Ed25519 by the primary's cloud key over `wrendns-tunnel-lease-v1 || 0x00 || signed`).

**`LeaseSigned`**
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `tenant_id` | bytes (16), ID | the certificate's |
| 2 | `cluster_id` | bytes (8), ID | the certificate's |
| 3 | `node_id` | bytes (8), ID | the certificate's |
| 4 | `epoch` | uint64 | the epoch the lease is for |
| 5 | `issued` | uint64 | the node's clock when signed |
| 6 | `expires` | uint64 | `issued` + 60 s (§5) |

**`HeartbeatAck`** (tag 4, down)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `seq` | uint64 | the heartbeat's `seq` |
| 2 | `broker_time` | uint64, Unix milliseconds | the broker's clock when it sent the acknowledgement |
| 3 | `platform_hints` | reserved for T36.18, which fixes its type | the platform channel's version hints |
| 4 | `class_map_version` | reserved for T37.3, which fixes its type | the class map's version |
| 5 | `lease_status` | string, code, or empty | the verdict on the heartbeat's lease (§5, §11) |

**`Close`** (tag 5, both)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `reason` | string, code | why (§9, §11) |
| 2 | `retry_after_s` | uint32 | the shortest wait before the next attempt; the node clamps it to 300 (§8.1) |
| 3 | `message` | string, at most 256 bytes | for display only, shown escaped |
| 4 | `supported_min` | uint32 | with `version_unsupported`: the broker's lowest version |
| 5 | `supported_max` | uint32 | with `version_unsupported`: the broker's highest version |

**`BlobOffer`** (tag 6, both)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `kind` | string, code | the object's kind, named by its task (§2.5) |
| 2 | `sha256` | bytes (32) | the object's SHA-256, also its path |
| 3 | `size` | uint64, at least 1 | the exact size in bytes |

**`BlobDone`** (tag 7, both)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `sha256` | bytes (32) | the offer it answers |
| 2 | `ok` | bool | stored |
| 3 | `reason` | string, code, empty when `ok` | why it failed (§2.5) |

**`CountersignSigned`** (the signed bytes of §4; the frames that carry it, `MemberCertRequest` and `CloudCertRenew`, are T36.5's and carry it as `signed` bytes beside a 64-byte `sig` over `wrendns-tunnel-countersign-v1 || 0x00 || signed`)
| No. | Name | Type | Meaning |
|---|---|---|---|
| 1 | `tenant_id` | bytes (16), ID | the cluster's tenant |
| 2 | `cluster_id` | bytes (8), ID | the cluster |
| 3 | `node_id` | bytes (8), ID | the node the request is for |
| 4 | `member_spki` | bytes, DER SubjectPublicKeyInfo | that node's cloud key |
| 5 | `issued` | uint64 | when the countersigner signed |
| 6 | `expires` | uint64 | at most 10 minutes after `issued` (§4) |
| 7 | `countersigner_node_id` | bytes (8), ID | the node whose key made `sig`: the confirmed lease holder, or for `self_bootstrap` the requesting node itself (§4 rule 1) [ADR-1117 p7] |
| 8 | `purpose` | enum `CountersignPurpose`: 0 unspecified (refused), 1 `first`, 2 `renew`, 3 `self_bootstrap` | what the countersignature is for; must match the request (§4 rule 1) [ADR-1117 p7] |
