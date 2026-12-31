# Cloud tunnel test vectors

Shared test vectors for the WrenDNS cloud tunnel protocol, so that the node and the separate service that terminates the tunnel (the broker) can run the same bytes and check that they agree.

## What these files are, and their licence

These are **test data**. They are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) in this directory), so that the separate service repository may copy them. Only the test data in this directory is covered: the rest of WrenDNS, including the code that generates and checks these files (`crates/wrendns-tunnel`), stays **AGPL-3.0-or-later**. JSON has no comment syntax, so each file says so in its `spdx_license_identifier` key (`Apache-2.0`) and this directory-level rule applies to every file in it. The same pattern covers the Home Assistant integration (`integrations/home-assistant/`); see [`LICENSING.md`](../../../LICENSING.md).

**The binding form is [`spec/14-cloud-protocol.md`](../../14-cloud-protocol.md).** If a vector and the specification disagree, the specification wins and the vector is wrong. Where a vector's bytes also stand in the specification (V1 to V8, F1, F2, the framing table of section 14.3, R1 to R3), a test checks that they are identical.

**Every key is a fixed test-only key and a secret of nothing.** An Ed25519 key is the 32-byte seed with every byte equal to one value: `01`, `02`, `03` and `04` are the CA keys of the rollover vectors (R1 to R3), `0a` is the node's cloud key that signs leases, and `0b` and `0c` are cluster signing keys, before and after a rotation. The P-256 keys of R2 are the scalars `11` and `12` of section 14.7. The P-384 key in the key-type vectors was made once and its private half discarded; the RSA key there is a hand-made SubjectPublicKeyInfo.

## The files

One file per frame type (or per kind of input), each holding an array of vectors. One file per frame type keeps related vectors together (the accepted ones next to the faults of the same frame), keeps the count of files small, and lets a test runner load one file as one table; a single vector is still found by its `id`.

| File | Contents |
|---|---|
| `node_hello.json` | `NodeHello`, F1 of section 14.6 and the identifier checks |
| `broker_hello.json` | `BrokerHello`, without a rollover |
| `ca_rollover.json` | `BrokerHello` carrying a tunnel CA rollover announcement: R1, R2, R3 (the recovery announcement) and their faults |
| `heartbeat.json` | `Heartbeat`, without a lease |
| `lease.json` | `Heartbeat` carrying the primary's lease: `LeaseSigned`, its signature and one vector per verdict of section 5 |
| `heartbeat_ack.json` | `HeartbeatAck`, with each `lease_status` code |
| `close.json` | `Close`, every reason the node can receive or send |
| `blob.json` | `BlobOffer` and `BlobDone` |
| `cloud_cert.json` | T36.5's certificate frames (tags 16 to 18): `MemberCertRequest`, `CloudCertRenew`, `CloudCert` |
| `member_removed.json` | T36.5's `MemberRemoved`, `MemberRemovedResult` and `Disconnect` (tags 19 to 21) |
| `move_slug.json` | T36.5's Move slug frames (tags 22 to 24): `MoveSlugRequest`, `MoveSlugConfirm`, `MoveSlugResult` |
| `node_names.json` | T36.5's `NodeNames` and `NodeNamesResult` (tags 25 and 26) |
| `hosted_cert.json` | `CertRequest` and `CertChain` (tags 32 and 33, section 4.7), and PKCS#10 requests judged alone |
| `hosted_ui.json` | A node's neutral label, and PKCS#10 requests for the web UI's names judged alone (section 4.8). The frames are those of `hosted_cert.json` |
| `device_keys.json` | `DeviceKeyRegistered`, `DeviceKeyRevoked`, `DeviceKeyResult` (tags 36 to 38, section 6.6). Their bound has no vector, because the file would be large: 1,024 different key IDs in `entries`, `key_ids` or `revoked_key_ids` are taken, and 1,025 are `close:protocol_error`; a runner makes both itself |
| `list_source.json` | `ListBlobRequest` and `ListBlobResult` (tags 52 and 53, section 6.5), and one `list_source` blob in the key `blob` |
| `cluster_key.json` | the statements of the cluster signing key, `ClusterKey` and `ClusterKeyResult` (tags 72 and 73, section 4.6) |
| `cloud_view.json` | the signed cloud view and `CloudViewStatus` (tag 74, section 6.4) |
| `accepted.json` | the Accepted statement (tag 75, section 6.4) |
| `cloud_sync_off.json` | switching off: `CloudSyncOff` and `CloudSyncOffResult` (tags 76 and 77, section 6.4) |
| `roaming_events.json` | the blob `roaming_events` (section 6.7): batches sealed to a fixed key, judged as objects |
| `verdict.json` | policies as cloud views, queries, and the verdict of the cloud resolver for each (sections 6.4 and 14.10) |
| `entitlement_request.json` | `EntitlementRequest` (tag 80, section 6.9) |
| `entitlement_set.json` | `EntitlementSet` (tag 81, sections 6.9 and 14.12): the frame checks, and what each set gives a node ("The entitlement vectors" below) |
| `framing.json` | the control-stream framing and its faults (section 14.3), F1, F2 |
| `proxy_v2.json` | PROXY v2 headers V1 to V8 and their variants (section 14.1) |
| `proxy_sanity.json` | the caller-address table of section 14.2 |

Every frame type of the tunnel's first task (tags 1 to 7) and of T36.5's feature group `identity-v1` (tags 16 to 26, the four files above; 116 vectors) has, besides its ordinary vectors, one with an **unknown field number appended** (it must be skipped: `expect` is `accept`) and at least one with **a field out of its range** (refused as the specification says).

The same holds for the frames of `hosted-certs-v1`, `device-keys-v1` and `cloud-view-v1` (tags 32, 33, 36 to 38, 52, 53 and 72 to 77).

**Signed objects of the cluster signing key.** In `cluster_key.json`, `cloud_view.json`, `accepted.json` and `cloud_sync_off.json`, a vector whose `frame` is `(object)` is judged as an object, not as a frame. It has `object` (`ClusterKeySigned`, `CloudViewSigned`, `AcceptedSigned` or `CloudSyncSigned`), `domain`, `key_spki_der_hex` (the pin), `signed_hex` and `sig_hex`; a rotation has `old_key_spki_der_hex` (the pin, which `old_sig_hex` must verify under) as well. For a `ClusterKeySigned`, `sig_hex` verifies under the key that the statement names, and `key_spki_der_hex` is only the key of seed `0b`. The expected owner is the tenant and cluster of the other files. `expect` is `accept`, `bad_signature` (nothing inside is trusted), `wrong_identity`, `unsupported` (another `format`) or `malformed`; these are outcomes for the test, not codes of the protocol. None of them closes the tunnel.

**Certificate requests.** In `hosted_cert.json`, a vector whose `frame` is `(object)` and whose `object` is `CertRequestCsr` is a PKCS#10 request, `csr_hex`, judged alone by section 4.7's checks 1 and 2 for the DNS site in `site`. `expect` is `accept`, `csr_refused` or `cert_names_refused`, which are statuses of `CertChain`. An ECDSA signature is random, so these requests were made once; their P-256 key is the scalar of 32 bytes `21`, and the private half of the RSA key was discarded. In `hosted_ui.json` the key `names` has the two names in place of `site`, and the check is that of section 4.8; the P-256 key is the same.

**Node labels.** In `hosted_ui.json`, a vector whose `object` is `NodeLabel` has a `cluster_id` and a `node_id` (8 bytes each, hexadecimal), and `expect` is the label that section 4.8 works out from them.

**Sealed events.** In `roaming_events.json`, a vector whose `object` is `RoamingEvents` is one blob, `blob_hex`, opened by the node for the tenant and cluster of the other files.
- The key `keys` at the top of the file has the suite, the recipient's key pair, its `key_id` and the ephemeral key pair. The private keys are 32 bytes `51` and 32 bytes `52`. They are not the events key of `cloud_view.json`, which has no private half.
- `fields` are the blob's fields, and `body` is the batch inside as JSON (`null` where it is no message).
- `sealing` has every value on the way, so that a difference can be found: `info_hex`, `aad_hex`, `enc_hex`, `shared_secret_hex`, `key_hex`, `base_nonce_hex`, `plaintext_hex` and `ciphertext_hex`, named as in RFC 9180. Where a blob was changed after it was sealed, `sealing` has the values from before the change.
- `expect` is `accept` or `blob_invalid`, the reason in `BlobDone`. `step` says where it is refused: `blob` (a field of the blob), `key` (an unknown `key_id`), `open` (HPKE fails) or `body` (what is inside). It is for the test, not a code of the protocol.
- **Two bounds have no vector,** because the file would be large. A batch of 5,000 events is taken and one of 5,001 is refused in the step `body`; a blob of 1 MiB is taken and one byte more is refused in the step `blob`. A runner makes them itself. Count the events before you decode them: an empty one is two bytes, so a small blob can hold very many.

**Verdicts.** `verdict.json` has two arrays.
- `policies`: each is a cloud view. `view_hex` is its `CloudViewSigned`, without a signature; `entries`, `lists`, `devices`, `omitted` and `safe_search` are the same as JSON, and each list has its `text` as well. The node's own builder made the view of `home`.
- `vectors`: each is one query of a device to the cloud resolver. `at` is the time in Unix seconds, `credential` is what the device sends over `transport` (the DoH key or the DoT label), `key_id` and `device_id` are what it is recognised as, and `answers` is what that credential may be answered with (`public_only` or `sent_in_clear`, section 6.4). `upstream`, where it is there, is the answer of an upstream to the query: the targets of a CNAME chain in their order, then the addresses that the last name has.
- `expect.action` is `resolve` (nothing decides: ask an upstream, or give `upstream` as it is), `block`, `list_rewrite`, `address`, `alias` (answer a CNAME to `target` and resolve that) or `no_data`. A block has the group that answers, `rcode`, `addresses`, `ttl`, and the extended error's code and text. A `list_rewrite` has `addresses`, a `target` or an `rcode`. `rule_kind` and `rule_ref` say what decided, spelled as the query log and `RoamingEvent` spell them; an allow has them with `resolve`.
- `at_home` is there where the home gives another verdict for the same query, with the reason. In every other vector home gives the same one.
- A rule's `expires` is compared with the runner's own clock, not with `at`: the two in the file end in 2020 and in 2999.

**The step that refuses.** A `CloudViewSigned` vector can have `step: "policy"`. Its signature, its owner and its fields are good, and `expect` is the answer to what is inside: a body with a field missing, with an unknown field or value, or not in the form of RFC 8785, a group that uses a list or an engine that the view does not hold, a category list that does not say its category (`null` for none), or a schedule that turns nothing on. This crate's `open_view` accepts such a view, because it checks a body only against its hash; the test's own policy check refuses it. A receiver that checks both in one step gives the same `expect`. Without `step`, the object itself is refused or accepted.

The bodies in the accepted vectors hold every field of view revision 1 for each of the five kinds, made from the configuration's own types.

## The format

Each file is a JSON object `{"format": 1, "spdx_license_identifier": "Apache-2.0", "note": ..., "frame": ..., "description": ..., "vectors": [...]}`. Bytes are lowercase hexadecimal strings with no spaces. Each vector has:

| Key | Meaning |
|---|---|
| `id` | unique, `<file>/<name>` |
| `spec` | the section of `spec/14` that fixes the rule (`A` is Appendix A, the field tables) |
| `adr` | the ADR point that fixed it (`ADR-1117 p58` is point 58 of ADR-1117), or `null` |
| `direction` | `up`: node to cloud, read by the broker; `down`: cloud to node, read by the node |
| `frame` | the message name (`NodeHello`, `BrokerHello`, `Heartbeat`, `HeartbeatAck`, `Close`, `BlobOffer`, `BlobDone`, and for T36.5 `MemberCertRequest`, `CloudCertRenew`, `CloudCert`, `MemberRemoved`, `MemberRemovedResult`, `Disconnect`, `MoveSlugRequest`, `MoveSlugConfirm`, `MoveSlugResult`, `NodeNames`, `NodeNamesResult`, and the frames of the files above), `(object)` for a signed object judged alone, `TunnelFrame` for raw bytes, `(opaque)` for a payload that is only framed, `PROXY v2 header`, `PROXY v2 source address` |
| `description` | what the vector shows |
| `fields` | the frame's fields as a JSON object, named as in Appendix A, bytes as hex; a number of 2^53 or more is a string of its decimal digits; a key left out is the proto3 default; `null` for raw bytes |
| `unknown_field_appended_hex` | present when bytes were appended to the end of the message: a field no version-1 frame defines, which must be skipped |
| `context` | present when the receiver's state differs from the defaults below |
| `payload_hex` | the prost bytes of the `TunnelFrame` alone (what follows the length prefix) |
| `framed_hex` | the 4-byte big-endian length, then the payload |
| `declared_length` | present when the length field differs from the payload length (the oversize and empty frames of section 14.3) |
| `key_spki_der_hex`, `domain`, `signed_hex`, `sig_hex` | for a signed object (a lease, a rollover announcement): the DER SubjectPublicKeyInfo of the key that verifies it, the domain-separation string, the exact signed bytes and the signature, which is over `domain \|\| 0x00 \|\| signed` |
| `signed_object`, `signed_fields`, `sig_verifies` | which message `signed_hex` is (`LeaseSigned` or `CaRolloverSigned`), its decoded fields, and whether `sig_hex` verifies (it does not in the vectors that mutate the signature) |
| `expect` | the outcome, below |

The `fields` of a vector rebuild its `payload_hex` with any prost encoder; a decoder fed `framed_hex` must reach `expect`.

### `expect`

| Value | Meaning |
|---|---|
| `accept` | well formed and accepted (an unknown field is skipped; a frame that is only a valid length still waiting for its payload is accepted) |
| `close:<reason>` | the receiver closes the tunnel with `Close{<reason>}`: `close:protocol_error`, `close:identity_mismatch` |
| `ignored_counted` | ignored and counted, and the tunnel stays up (an unknown frame type, a bad rollover announcement) |
| `noop` | ignored as a repeat: nothing changes, nothing is counted, nothing is logged at warning level (a rollover announcement whose `seq` equals the last accepted one) |
| `lease_status:<code>` | the broker's verdict on the heartbeat's lease, a code of section 11 |
| `health:<reason>` | the node raises that health reason (`cloud_tunnel_untrusted`, `cloud_node_removed`, `cloud_version_unsupported`) |
| `relay_header_refused:<reason>` | the node refuses the relayed stream with that sub-reason of section 11 |

A frame of the feature group `identity-v1` is judged on its own fields (Appendix A) with no regard to the `features` the node listed; the rule that a node which did not list the group ignores and counts such a frame is session behaviour, not a vector. Inside `countersign`, the content of `signed_hex` and the length of `sig_hex` are opaque to these vectors (`countersign_refused` judges them, section 4); the length of `signed_hex` is not: 1 KiB is accepted and one byte more is `close:protocol_error` (Appendix A). A `Close` vector may also carry `shown_reason`: how the node shows the reason (an unknown code is shown as `unknown (<code>)` and never acted on).

### The receiver's state (`context`)

When a vector has no `context`, the receiver is in this state; a `context` object overrides the keys it names.

| Key | Default |
|---|---|
| `certificate` | tenant `101112131415161718191a1b1c1d1e1f`, cluster `0123456789abcdef`, node `fedcba9876543210` (section 14.6), and the Ed25519 key of seed `0a` as `key_spki_der_hex` |
| `slug` | `example` (the node's binding, with the tenant above) |
| `after_hellos` | `false`; `true` means the hellos are complete, so a second hello is a fault |
| `pins` | none; the rollover vectors give `{"current_spki_der_hex", "backup_spki_der_hex", "last_seq"}`, the node's tunnel CA pin state before the frame |
| `broker_time_s` | `1800000100`, the broker's clock for lease checks |
| `highest_confirmed_epoch` | `7` |
| `register_state` | `confirmed` (the node ID's state in the register) |

A lease that passes every check is `ok` in the vectors: they assume the lease would be confirmed, as in a one-member electorate. The PROXY vectors use the slug `example` and the suffix `wrendns.net`; `proxy_v2.json` gives `expect` under the test address table (which allows the documentation ranges, so V1 to V8 keep their RFC 5737 and RFC 3849 addresses) and `expect_production` under the production table, which refuses them as `special`. `proxy_sanity.json` rows have `address`, `table` (`production` or `test`) and `lan_networks` (the tenant's `[cloud] lan_networks`).

## Regenerating and checking

The files are generated from the crate's own encoder, and committed. From the repository root:

```
# regenerate (rewrites the files in this directory)
cargo test -p wrendns-tunnel --features fake-broker -- --ignored write_tunnel_vectors

# check: the files are what the generator builds, every vector reads back with the real decoder,
# every signature verifies, and the bytes that also stand in spec/14 are identical
cargo test -p wrendns-tunnel --features fake-broker vector_files

# the same for verdict.json, which needs the node's policy code
cargo test -p wrendns --bin wrendns -- --ignored write_verdict_vectors
cargo test -p wrendns --bin wrendns verdict_vectors
```

The generator (`crates/wrendns-tunnel/src/vector_files.rs`) states each vector's expected outcome by hand and fails if the crate's decoder disagrees, so a wrong expectation cannot be written to a file. `verdict.json` is made the same way in `crates/wrendns/src/cloud/verdict_vectors.rs`: each verdict is written by hand, and must be what a policy made from the view alone gives.

`roaming_events.json` is sealed by the generator's own RFC 9180 code and opened by the node's, which is another implementation.

## The entitlement vectors

`entitlement_request.json` and `entitlement_set.json` have the members above, with `spec` naming the section of `spec/14` and `adr` `ADR-1249`. A vector's `expect` is what the **frame** does: `accept` or `close:protocol_error`. A frame that is accepted can still hold objects that the node refuses; that stands in `results`.

**Test keys.** Every signing key is fixed and its private half is public, so a product must refuse them. The P-256 private scalar of a key is 32 bytes of one value: `test-entitlement` `31`, `test-timestamp` `32`, `test-entitlement-old` `33`, `test-timestamp-old` `34`, `test-entitlement-later` `36`. Each `signature` is r and s, 64 bytes, over the domain, one zero byte and the signed text, with the nonce of RFC 6979, so that a second run gives the same bytes. A verifier takes any valid signature. The key manifests are signed by a test root, which is Ed25519 as the platform's roots are: its seed is 32 bytes of `35`.

**The top of `entitlement_set.json`** has, besides the members of every file:

| Key | Meaning |
|---|---|
| `root_public_hex` | the raw public key of the test root |
| `manifests` | the signed key manifests by name: `first`; `revoked`, which revokes `test-entitlement-old` and `test-timestamp-old` as compromised from 10 days before the vectors' time; and `later`, which alone names `test-entitlement-later`. The signature is over `wrendns-manifest-v1`, a zero byte and the canonical form (JCS) of `manifest` |

**`fields`** of a set: `request_id` as hex (empty in an unasked set), `status`, `retry_after_s`, `statements` and `timestamp` (or `null`). `envelope`, `payload` and `statement` are the signed **texts**: the frame carries their UTF-8 bytes. `key_id` is a string and `signature` hex.

**`node`** is what the node has when the set arrives. It is absent in the vectors that are about the frame alone.

| Key | Meaning |
|---|---|
| `manifest` | the name of the node's manifest in `manifests` |
| `tenant`, `cluster` | the linked tenant, and this cluster's ID at the cloud |
| `now` | the node's time, Unix seconds |
| `revocation_first_seen` | when the node first saw the revocation of `revoked`, or `null` |
| `held` | `statements`, objects as in a set, the newest and earlier ones of each product, as they were before any revocation is applied; and `timestamps` |
| `check` | `public_timestamp`: the set's timestamp is given to the check of the public timestamp, not of the tenant's one |

**`results`** is what the node's rules give. A node judges it; the frame code does not.

| Key | Meaning |
|---|---|
| `statements` | one result for each statement of the set, in order: `taken`; `kept_other_clusters` (check 5); `unchanged` (the very same envelope); or `refused:size` (check 1), `refused:form` (2), `refused:scope` (3, also a stream that does not begin with `entitlement:`), `refused:tenant` (4), `refused:sequence` (6, also another stream), `refused:signature`, `refused:expired`, `refused:unknown_key` (7). Empty when the status is not `ok` |
| `timestamp` | `taken`, `unchanged`, `absent`, or `refused:size`, `refused:form`, `refused:stream`, `refused:signature`, `refused:expired` (its dates), `refused:rollback` (it goes back) |
| `manifest_needed` | the node fetches the manifest and checks the set again (section 6.9, "When the node does not know a key") |
| `licences` | for each product after the set: `has_licence`; `ends_at`, the time at which the licence ends if nothing more arrives, or `null` when there never was one to end; and `state`: `licensed`, `fetch_needed` ("fetch again"), `billing_grace`, `offline_grace`, `revoked_billing_grace`, `other_clusters`, `ended` or `not_licensed`. A vector has no `state` where the specification names none: a statement that counts again after a drop, with no timestamp. At or before `not_after` a licence is `licensed`, also when the timestamp names a newer statement (contract section 14.3): `fetch_needed` comes after it. A statement that counts again with a timestamp from before the revocation is also `licensed` until `not_after`, and the node asks for a set (`spec/14` section 14.12) |

The words of `results` are those of these files: the specification fixes the checks and the outcomes, not these strings.

**Frames near 256 KiB** are not written out. They have `payload_prefix_hex` and `payload_zero_fill`: the payload is the prefix followed by that many zero bytes, and the frame is its length in 4 bytes and the payload. The zeros are the value of an unknown field, so the length is the only thing that can be wrong.
