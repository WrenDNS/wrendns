# A certificate for an approved companion — design

- **Status:** Proposed (2026-12-30). The owner decided both open points on 2026-12-30 (section 14). Recorded as ADR-1241. Issue #577. Replaces the text of task T31.30.
- **Requirements:** API-918 (new), API-906, API-917, CLD-903, CLD-919, CLU-003, CLU-010.
- **Base:** ADR-1237 (`companion-own-names.md`, "the names design" here), ADR-1232 (the certificate client), ADR-1112 (the DNS write engine), ADR-1236 (links), ADR-1121 (companion pages).

## The need, and what exists

A companion that an admin approved has a name such as `films.home.example.net`. Its web page has a self-signed certificate, so browsers warn, and an app on a TV that trusts only the system's authorities can't connect at all. WrenDNS can already order certificates from Let's Encrypt, but only for itself.

**The proposal in one paragraph.** The companion makes a key and a certificate request (CSR) and sends the request in a signed call. WrenDNS proves the name with a DNS record, gets the certificate and keeps the chain. The companion fetches the chain. WrenDNS renews it with the same request, and the companion learns of the new one from the answer to the call that it makes every 10 minutes anyway. The private key never leaves the companion.

Settled before this design:

- An approval should give the companion a certificate.
- A companion also works without WrenDNS. The certificate is optional, and one that the companion's admin installed is never replaced unless that admin chose WrenDNS.
- Two paths lead to the same state: adoption (approval by code) and deployment by WrenDNS.
- Names are directly in the home's domain. The key is P-256. The companion pulls the chain.
- What an admin allowed once runs by itself: requests, renewals and new chains need no further step. WrenDNS asks only when something doesn't fit (section 5), and what ends a right or revokes a certificate has a confirmation.
- A companion that is already paired needs no code. An admin gives it the right in WrenDNS with the same box.

Read in the code on 2026-12-30:

| Today | Where | What follows |
|---|---|---|
| An order makes its own key and request; judging and storing need that key | `acme/order.rs`, `acme/store.rs` | Both must also take a request from outside |
| Only the issuer role is checked before the request is sent | `acme/order.rs` | A companion's order needs a check of its grant there too |
| The worker, health and "Renew now" know only `[[certificate]]` entries | `acme/mod.rs`, `acme/ops.rs` | A second source of work: the grants |
| A moved address raises a finding only when the stated MAC changes, too | `name_grants/calls.rs` | A move alone warns nobody. The rule for a new key can't rely on a finding (section 5) |
| The write engine has no lock for a record | `dns_provider/engine.rs` | Only the certificate worker writes challenge records |
| "Test" of a DNS provider writes nothing, and Azure doesn't list rights on single records | `engine.rs`, `azure.rs` | A missing right shows only when something is written |
| A backup holds no account key, and a restored grant goes on hold | `acme/restored.rs`, `name_grants/store.rs` | After a restore the right has to be given again (section 3) |

## 1. The right

**One box of its own.** The companion says in its request that it can use a certificate. Then the approval shows, ticked:

> ☑ **Give it a certificate that browsers trust.** WrenDNS orders it from Let's Encrypt for `films.home.example.net` and renews it. The companion keeps its private key. This name will be public for ever, in the certificate logs.

A companion that doesn't ask gets no box. **The API gives the right only when the call says `"certificate": {"allowed": true}`.** A call without the field gives none, whatever the page ticks at first. The sentence about the logs stands wherever a name can be ordered for the first time: at this box, at the question after a change of the domain, and in the deployment's confirmation.

**The cluster's consent** is one `[[certificate]]` entry with the reserved name `_companions`. It holds the DNS provider, the agreement to Let's Encrypt's terms and `enabled`. The name can't be a location's slug (a slug has no `_`), and no listener can use it. So the admin-only rule, the file and API forms, the history and the backup exist already. Without the entry nothing is ordered for a companion. Its rules:

- `names` must be empty. A `delegated` provider is refused.
- `staging = false` must stand in it, because the table's default is `true`. An entry without it is refused and the message says what to write. There are no test certificates for companions: the trial write (section 4) finds the usual mistakes, and the owner's own entries have the staging service.

If there is no such entry, the box opens a small form under it: the DNS provider (chosen already when only one covers the domain) and the terms. *Approve* saves the entry first, through the existing `PUT /api/v1/certificates/_companions`, and then approves. When no provider covers the domain, the box is off and says why:

| The home's domain | Text |
|---|---|
| can't be public: a single label, `home.arpa`, or below `local`, `lan`, `home`, `internal`, `localhost`, `test`, `invalid`, `example` | "Certificates that browsers trust need a domain that you own. Your home's domain is `lan`." |
| any other | "Add a DNS provider for `example.net` first", with a link |

**Later.** The grant's page has the same box. Turning it on needs what a change of the reads needs: an admin at home, a sign-in in the last 10 minutes, and the password on a node that isn't the primary. It is refused (409) while the grant has an unseen finding, unless the same call says `seen: true`; the page shows the findings beside the box. Turning it off ends it as section 6 says.

**Grants from before this feature** have no right. When such a companion is updated, it sends its request, gets 403 `name_certificate_not_granted`, and the grant's page then says "This companion can use a certificate" with the box. No new approval by code is needed.

**A replaced grant** passes nothing on: the new approval decides again. A paired companion that sends another key with its token loses the right, as it loses its reads. A key change signed by the old key keeps it.

**What is kept where:**

| Where | What |
|---|---|
| The grant's row, one optional object `certificate` | `asked` (the port), `allowed`; `name`, the full name that the admin allowed; `confirmed`, the addresses and the lease MAC of section 5; `csr` with its time, the request in use; `waiting`, a request that waits for the admin, with its address and time; `refused`, the hash of the last key that the admin refused, and `refused_from`, where it came from; `before`, the request whose certificate stays in use while a newer key has to wait; `chain`, `fetched` (from any registered address), `fetched_confirmed` (from a confirmed one); `ended`, set by a revocation until the next request |
| A row by **host name**, new node-managed kind `companion_cert` | `orders`, the times of the last 7 days; `sent`, the address of an order whose request went out, kept until its certificate is dealt with or 7 days have passed, so that a certificate signed in a cut-off order is found later; `issued`, every certificate that was signed and hasn't ended (the certificate itself, because a revocation needs all of it, and which account ordered it), each with the companion's ID, `kept` (its chain was stored), `order` (the order's address), `unsure` (it comes out of a backup or an old copy, so its key is judged as a new one) and a mark when it is to be revoked; `revokedKeys`, the hashes of the last 8 |
| `acme_orders`, row `_companions` | the times of all companions' orders |
| The primary's `meta`, one note for each companion | failures, next try, last error, renewal time, as `Track` for an entry. A new primary starts without waits, as today |
| A node's own `meta`, `acme.issued` | the node's copy of the rows by host name. It doesn't replicate, a restore removes it, and a node that is promoted merges it back, so an older primary that dropped the rows loses nothing that this node saw. A node that never saw them finds only the certificate in use, by its chain |
| Memory | what runs, and *Order now* |

The row by host name outlives the grant, so a new approval doesn't reset a count, and a certificate can be revoked after its companion was removed. It goes when no order in it counts, no certificate in it is valid and no key in it was revoked. Rows of both kinds replicate and are in a backup.

All words in the object are texts, so an unknown one never makes the row unreadable. A build that doesn't know the object drops it when it writes the row. That means **no right**, never more.

**Older members.** The feature `companion_certificates` has a gate of its own:

- It is judged whenever `_companions` appears or changes, whatever other entries there are. The present gate looks only at the first `[[certificate]]` entry.
- The hold at the start takes away **only** `_companions`. The cluster's own entries stay and are renewed.
- A member asks whether the primary knows the feature before it passes one of the three new calls on. If not: 503, and the companion keeps what it has.
- The box says which member is too old.

## 2. The signed calls

All three have the header, the counter and the errors of the names design. They are answered only by the primary, and only to a call from an address that the grant's records have (422 `address_refused`, reason `not_registered`), as the reads are. A companion with a pair of addresses (#595) that states another pair than the grant's gets 422 `address_refused`, reason `not_the_pair`, on all three: the new pair waits for an admin after a records call.

| Call | What it does |
|---|---|
| `PUT /api/v1/name-grants/{id}/certificate` | Sends the request |
| `GET /api/v1/name-grants/{id}/certificate` | State and chain in one answer |
| `DELETE /api/v1/name-grants/{id}/certificate` | The companion doesn't want it any more: request and chain go, renewal stops, the right stays. Only from a confirmed address (section 5), otherwise 422 `address_refused`, reason `not_confirmed` |

**In the request for an approval** the companion adds `"certificate": {"port": 443}`, the port where it serves HTTPS. A node that doesn't know the field ignores it. The code doesn't cover it, as it doesn't cover the reads: only the companion's key can use the right, and the admin sees the box.

**`PUT`:** `{ "csr": "MIHxMIGYAgEAMAAw…", "port": 443 }`. `csr` is the DER form in base64url without padding, at most 1024 bytes of DER.

**The same request** means the same public key and the same name. ECDSA signatures are random, so the bytes differ each time. The same request again changes nothing, counts nothing and orders nothing.

**The answer to all three:**

```json
{
  "state": "ready",
  "name": "films.home.example.net",
  "requestKey": "spki_sha256:…",
  "chain": "-----BEGIN CERTIFICATE-----\n…",
  "chainKey": "spki_sha256:…",
  "leaf": "sha256:…",
  "notBefore": "2027-03-01T10:00:00Z",
  "notAfter": "2027-05-04T09:59:59Z"
}
```

| `state` | Meaning | What the companion does |
|---|---|---|
| `request_needed` | there is no request for `name` | makes a **new** key and sends a request |
| `revoked` | the certificate was revoked | stops using that key **at once**, serves its self-signed pair, then as `request_needed` |
| `waiting` | a request is there, or the admin refused the key that came last; `reason` says why nothing is ordered | asks again after `askAgain` seconds |
| `ordering` | it is being ordered | the same |
| `ready` | the chain fits the request in use | fetches it when `leaf` is new |

- `name` is the name that the admin allowed. The companion puts this one into its request, not one from `names`.
- `waitingKey` is there when a request waits for the admin. The certificate in use goes on meanwhile.
- `askAgain` is 30 when something is under way, and 3600 in `waiting` for another reason. In `ready` it isn't there.
- `reason`, the first that applies: `not_set_up` (no `_companions` entry, or it is off), `outside_zone` (no DNS provider covers the name), `restored`, `name_changed`, `admin` (section 5), `limit`, `dns` (section 4), `failed` (with `nextTry`), `queued`.
- `detail` is a sentence for people. It never has the provider's words, a credential or a command. Those are for the admin only.

**The records answer** (every 10 minutes) gets `"certificate": {"state", "name", "requestKey"?, "waitingKey"?, "leaf"?}` when the right is there. So every change reaches the companion without a poll: it sends a request in `request_needed` and `revoked`, and also when neither `requestKey` nor `waitingKey` is its own key. It fetches when `leaf` differs. When the object is gone, it asks once with `GET` for the reason.

**Errors.**

| Answer | When |
|---|---|
| 403 `name_certificate_not_granted` (new) | the right isn't there. The names go on, and so does the certificate that the companion has. With the `reason` `revoked`: the certificate was revoked, stop using its key |
| 400 `invalid_parameter`, `field` `csr`, with a `reason` | the request breaks a rule below |
| 409 `name_grant_on_hold`, 409 `name_grant_in_use`, 401 `name_grant_removed` | as for the names |
| 429 with `Retry-After` | the limit for changes that the records have, 6 a minute and 60 an hour |
| 503 | no primary, or one that doesn't know the calls. The companion keeps what it has |

A `PUT` isn't refused because something isn't set up. The request is kept, and the order follows when the admin has done it.

**Rules for the CSR.** WrenDNS passes the request on unchanged, so it takes only one form. It builds the signed part itself, from the allowed name and the 65 octets of the public key, and compares **byte for byte**:

- version 0, an empty subject, an EC P-256 key as an uncompressed point;
- one attribute, the extension request, with one extension, `subjectAltName`, not marked critical, with exactly one DNS name in lowercase;
- the signature algorithm ECDSA with SHA-256 without parameters, a signature that is right, and nothing after it.

No parser of ours can then see something else than the authority's. The contract has the template and test vectors, and says how to make it with common libraries.

| `reason` | When |
|---|---|
| `csr_form` | the bytes differ from the template. The text names the expected name |
| `csr_signature` | the signature is wrong, or the key isn't a point of the curve |
| `csr_key_revoked` | a certificate with this key was revoked for this name. The companion makes a new key |
| `csr_key_refused` | the admin refused this key. The companion doesn't send another one by itself, only when its admin asks for it |

Two proofs come together: the approval key signs the call, and the certificate's key signs the CSR.

## 3. Issuing

**The same engine.** `Order` gets a choice: make a key and a request (as now), or use this request. `judge` compares the chain with the public key in place of a key pair. The account, the directory, the proofs, the wait for the name servers and the clean-up stay. The names of an order are always the row's `name`, never read from the request.

**The check of the grant.** One function, used at every step below that names it:

- the node is the issuer, the entry is on, the right is there, the grant is answered (not on hold, not stopped);
- the grant's key, the request and the name are those of the start, and the stored request still fits `name` and the rules of section 2;
- while no certificate was issued for the request's key, also: no unseen finding, and the address that sent it is still confirmed (section 5). If this fails, the request becomes `waiting` for the admin.

**The order of one certificate:**

1. The check of the grant, the counts below, and fewer than 8 certificates in `issued`.
2. The trial write (section 4).
3. The order is counted, then made. The proofs are written, and the check of the grant is made again before the authority is told to look.
4. **The check of the grant again, immediately before the request is sent.** After this step the authority signs.
5. The certificate is noted in `issued`, whatever comes next.
6. The chain is judged: the request's key, exactly the name, valid now, a public root.
7. Under the grants' lock the check is made once more. The chain is stored, or the certificate is marked to be revoked.

**What can't be reached:** when the primary dies between steps 4 and 5, the authority may have signed a certificate that WrenDNS doesn't know. It is for the companion's own accepted key.

**A renewal names the certificate that it replaces** only when the account that ordered that one is the present account. Let's Encrypt refuses the order otherwise.

**Queue.** There is one order at a time, as now. The cluster's own entries come first at every look. After them **one** companion gets its turn, and then the cluster's are looked at again. Among the companions, renewals come first, the earliest end first, then new requests, the oldest first. One that has to wait isn't in the queue, so it blocks nobody.

**Limits.** They are WrenDNS's own guard. Let's Encrypt gives 5 for the same name and 50 for a registered domain in 7 days, and doesn't count renewals that name the old certificate.

| Limit | Value | Why |
|---|---|---|
| Orders for one name | 3 in 7 days | Counted by the **name**, so a new approval doesn't start it again |
| Orders for all companions | 20 in 7 days | The rest is for the cluster and for other programs |

They are counted before the order. An order that can't be counted isn't made. The cluster's own entries keep their own count of 5 and never wait for the companions' budget.

**After a failure:** 1 day, doubling to 7, as now. After a failed trial write nothing was ordered, and section 4 says when to try again. *Order now* skips the wait, not the limits. A new request doesn't skip the wait.

**Failover.** The rows replicate and the account key is a stored secret, so a new primary goes on. An order that was running is lost and counted. The next one takes the same request.

**Restore.** `mark_restored` drops everything in the object but `asked`. So the right is off, also when it was on in the backup: a right that the admin took away, or a request whose key was revoked, can't come back. After the confirmation the grant's page offers the box, not ticked, and the confirmation says so. The companion gets 403, keeps its certificate, and makes a new key when the right is given again. The rows by host name come back as the backup had them. The note of ADR-1232 point 13 also holds: `_companions` counts as an entry for it, and *Order now* removes it, as "Renew now" does.

## 4. The right at the DNS provider

**The trial write.** Before an order the worker writes the challenge record with the value `wrendns-check-<time>`, through the write engine. This is the only check that works for every provider. The real proof then replaces the value. If the order goes no further, the record is taken away. It costs one more write, and no order at Let's Encrypt.

**Only the worker does it**, in the order's own turn. An admin's *Order now* sets a flag and wakes the worker, as "Renew now" does, so a trial never overwrites a proof that is in use. While the name is being ordered, *Order now* answers "being ordered".

| The engine says | What the admin reads | Next try | Health |
|---|---|---|---|
| `Forbidden` | the text below, with the commands | 1 day | `companion_certificate_dns` |
| `NotOwned` | "The record exists and isn't WrenDNS's. Adopt it", with a link | 1 day | the same |
| Dry run | "Test the DNS provider first", with a link | 1 hour | the same |
| `Unauthorized` | "The credential isn't accepted", with a link to the provider | 1 hour | the provider's own reason |
| `Limited`, `Backoff` | nothing: it is `queued` | when the engine says | none |
| `Unavailable`, `Timeout` | "The DNS provider doesn't answer" | 15 minutes, doubling to 1 day | the provider's own reason |
| anything else | the engine's words | 1 day | `companion_certificate_dns` |

A `Forbidden` of a trial doesn't set the provider's own health reason, because the provider works and only one record is missing. After *Order now* the next try is at once.

**What the admin reads when Azure refuses** (health, the grant's page and the certificates card):

> **WrenDNS may not write the DNS record for this certificate.** Nothing was ordered.
> Record: `_acme-challenge.films.home.example.net` (TXT), DNS provider `main` (Azure DNS, zone `example.net`).
> The application `<application ID>` needs the role **DNS Zone Contributor** on this record, and the record has to exist first. Run these two commands, wait up to 10 minutes, and choose *Order now*:
>
> ```
> az network dns record-set txt create --subscription <subscription> --resource-group <group> \
>   --zone-name example.net --name _acme-challenge.films.home --ttl 60
> az role assignment create --assignee <application ID> --role "DNS Zone Contributor" \
>   --scope /subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.Network/dnszones/example.net/TXT/_acme-challenge.films.home
> ```
>
> To allow it once for all companions, see *One permission for all companions*.

The page fills in the real values. Azure's 403 doesn't say which of the two is missing, so both commands are shown. They come from a new method of the provider, not from the error text. Other providers name the record and the right in one sentence:

| Provider | Text |
|---|---|
| Cloudflare | "The API token needs *Zone, DNS, Edit* for `example.net`." |
| Route 53 | "The policy needs `route53:ChangeResourceRecordSets` for TXT at `_acme-challenge.films.home.example.net`." |
| RFC 2136 | "The key's grant has to cover TXT at `_acme-challenge.films.home.example.net`." |

**What the user has to do at Azure, compared:**

| Way | Once | For each new companion | What a stolen credential can do |
|---|---|---|---|
| A. A role on each record (what the setup guide says today) | nothing | **create the record and give the role: 2 commands** | get certificates for these names only |
| B. **An own role for TXT records on the whole zone** | make the role and assign it: 2 commands | **nothing** | change every TXT record, so also SPF, DKIM and other proofs; get certificates for any name in the zone. Not A, MX, CNAME or CAA |
| C. A public zone of its own for the home's domain (`home.example.net`), with the role on that zone | make the zone, 4 NS records in the parent, 1 role; **move every record that the parent has below that name** | nothing | change the home's zone only. The parent with mail and web is safe |

*DNS Zone Contributor* on the whole zone also works and is never recommended: it opens mail and web as well. In C a mistake while moving the present challenge records stops the renewal of certificates that work today.

**The guide leads with C** (owner decision, section 14). It keeps mail and web out of reach, it needs nothing for a new companion, and it fits a home whose names have another answer outside: at home WrenDNS answers with the companion's own address, and a public record in the home's zone may later lead to a system in the cloud. The guide also has B, for a user who doesn't want a second zone, and A. All ways work with the same build. WrenDNS never writes an address into the public zone for this feature: the zone holds the proofs only.

**The zone for C, made once.** The order matters, so that nothing stops:

1. Make the zone `home.example.net`. It isn't used yet.
2. Give the application *Reader* on it and the role below. Do the same for each other program that gets certificates below the home's domain.
3. Add the zone to WrenDNS as a DNS provider of its own, choose it in the certificate entries, and change the zone in the other programs.
4. Copy every other record that the parent has below `home`.
5. Add the 4 NS records `home` to the parent. From now on the new zone answers.
6. Test each program, then remove the old records and rights from the parent.

Certificates in use go on during all of this. A renewal between the steps fails once and is tried again.

The role for TXT records, for B and for C, given once. The application keeps *Reader* on the zone:

```json
{
  "Name": "WrenDNS TXT records",
  "Description": "Write TXT records for certificate proofs",
  "Actions": ["Microsoft.Network/dnsZones/TXT/read", "Microsoft.Network/dnsZones/TXT/write"],
  "AssignableScopes": ["/subscriptions/<subscription>/resourceGroups/<group>"]
}
```

```
az role definition create --role-definition wrendns-txt.json
az role assignment create --assignee <application ID> --role "WrenDNS TXT records" \
  --scope /subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.Network/dnszones/home.example.net
```

For B the scope ends in `example.net`. No right to delete is needed, because WrenDNS empties a record in Azure and doesn't delete it. *Test* of an Azure provider says today that any zone-wide right is "more than the node needs". It will tell a right for TXT only from a wider one, and say with a `_companions` entry that this is the right one for companions.

**CAA, a further lock that the admin may add.** A stolen credential can prove any name of its zone to any authority. A CAA record that names WrenDNS's account stops that, and the role for TXT records can't change it. In C it stands in the home's zone and leaves the parent alone:

```
home.example.net. CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=<the account's address>"
```

The certificates card shows the account's address, and the guide has the record with two warnings. **Every other program** that gets certificates in the zone, from Let's Encrypt or another authority, needs a line of its own first. And a node that was rebuilt from a backup has a **new account**, so the line has to be changed. That is why WrenDNS recommends it but neither requires nor writes it. When a CAA record stops an order, the authority's words say so, and the page shows them.

## 5. A new key, and renewal

**Which request is ordered without a question.** A thief who copied the approval key can call from its own address, move the records there and send a request, before the real companion calls again. So **every** request whose key has no certificate yet has to pass, the first one too, and one after `DELETE`. It is ordered at once only when all of these are true:

- The call comes from a **confirmed address**. That is the address of the request that the admin approved by code. When an admin later gives the right, accepts an address or allows a key, it is the addresses that the grant has at that moment. An address that WrenDNS itself chose for the companion (#576) is confirmed, too, from the moment it is chosen. This build makes the one function that adds a confirmed address and tests it; the choice comes with #576.
- The router or the DHCP server gives that address to the same MAC as at the confirmation, as far as both are known.
- The grant has no unseen finding (`new_machine`, `key_changed`, `in_use`, `address_lost`, `name_taken`).

Otherwise it waits: "A new key for the certificate waits for you", with the address, the time and *Allow* or *Refuse*. The call names the key that the admin saw, so another one that came meanwhile is never allowed by mistake. The request in use is renewed meanwhile. A companion sends its requests from the address family that it used for the approval; from another one it only waits.

A companion that moved together with its data volume keeps its key. It is renewed and never asked.

**Renewal.** WrenDNS starts it with the stored request, so with the same key. The time is the one of ADR-1232: a moment in the window that the authority suggests (ARI, asked every 6 hours), without one when a third of the life is left, and at the latest with a sixth left. The companion needn't be awake.

**The life of a certificate** is 90 days today, 64 from 2027-02-10 and 45 from 2028-02-16. Nothing here depends on the number. A renewal starts with about 21 days left at 64, and 15 at 45. So WrenDNS may be away for about three weeks, later two, before a companion's certificate ends.

**A companion's new key.** It may send one at any time, and should when it thinks that somebody has the old one. The old chain stays available until the new one is there. One day after the companion fetched the chain for the new key from a confirmed address, WrenDNS revokes the certificates of its earlier keys (`superseded`), without a question.

**The pull.** After a `PUT` as `askAgain` says, later by `leaf` in the records answer. A new chain is in use within about 10 minutes. The companion installs a chain only when `chainKey` is a key that it has.

**A silent companion.** While its records are answered (up to 7 days of silence) it is renewed. When they stopped, for whatever reason, nothing is ordered. When it comes back, its first call puts it in the queue if a renewal is due.

**Not fetched.** If the companion hasn't fetched a renewed chain 3 days after it was made, the grant's page and health say so.

## 6. The end

| What happens | In WrenDNS | The certificate itself |
|---|---|---|
| The admin removes the grant, or the companion gives it up | the object goes with the row; no renewal | valid until its end, or revoked with *Also revoke* |
| The admin turns the box off | the object goes but `asked`; the names stay; the calls get 403 | the same |
| The companion sends `DELETE` | request and chain go, the right stays | valid until its end |
| The home's domain changes | nothing is ordered for the old or the new name. The page asks "Order it for `films.new.example.net`?", with the sentence about the logs and the box *Revoke the certificate for the old name* | valid for the old name, or revoked |
| The label changes | only by a new approval, which decides again | as for a removal |
| 7 days of silence | no renewal; request and chain stay | valid until its end |
| 90 days of silence | the grant ends, and the object with it | valid until its end |
| The approval key was stolen | the admin removes the grant with *Also revoke* | revoked |
| The certificate's key was stolen | the admin chooses *Revoke* | revoked; the companion makes a new key by itself |

**The name isn't taken over silently.** `device_domain` can be changed by people who may not order certificates, and a name in the public logs stays there. So the row has the name that an admin allowed, and another one needs an admin (as ADR-1232 point 2). The admin's yes sets the new `name` and drops request and chain. The companion reads `request_needed` with the new name.

**Revoking.** Let's Encrypt lets the account that ordered a certificate revoke it, without the private key.

- **It is by name:** *Revoke* marks **every** certificate in `issued` for the name (`keyCompromise`), drops request and chain, and remembers the keys. The right stays, and the companion reads `revoked`. The certificates card has it too, also for a name whose companion was removed.
- **The worker does it**, at once and then every hour until the authority has accepted it or the certificate has ended. The page shows "being revoked", "revoked", or why not yet. So a removal never waits for the authority, and nothing has to be repeated by hand.
- **Without a question** are revoked: a certificate that was signed while the grant was removed, the right taken or the request changed (`cessationOfOperation`), and those of an earlier key (section 5).
- **With another account** (the node was rebuilt from a backup) the authority answers `unauthorized`. Then the worker proves the name once more, in an order that is counted and never finished, and asks again. Let's Encrypt allows that and notes `cessationOfOperation` as the reason. When the name can't be proved any more, the page says that only the holder of the certificate's key can revoke it.
- **On a restored node** *Revoke* is the same yes as *Order now*, because it uses the account. The question says so.
- *Also revoke* in the *Remove* question is **not ticked**: after a normal removal the companion may go on with its certificate until it has another.
- The text says what it is worth: "Many phones and TVs don't check for revoked certificates. A removed companion goes on showing it until its own admin changes it."

## 7. A companion without WrenDNS

The contract says this, and each companion does it in its own settings:

1. **One source at a time, chosen in the companion:** its own self-signed certificate (the start), files that its admin installed, its own ACME client, or WrenDNS.
2. **WrenDNS is chosen by the companion's admin.** A new companion that has only its self-signed certificate may choose it by itself when it is approved with the right. One with installed files or its own ACME client MUST NOT change by itself. It may offer it.
3. **The companion always has something to serve.** It keeps its self-signed pair as the fallback.
4. **It checks a chain before it uses it:** it fits its key, has its name, is valid now, and came over a call to a trusted member. It writes the pair to a new file, tries to load it, and only then changes over, without a restart.
5. **It never drops a working certificate because WrenDNS said something,** with one exception: `revoked`. After any other 403, 401, 503 or silence it goes on with what it has.
6. **It makes a new key for every `request_needed` and `revoked`.** It never sends an old request again after the right was away.
7. **It MUST NOT send `Strict-Transport-Security`** while WrenDNS is its source. With it, browsers refuse the self-signed fallback and offer no way to go on. Its settings stay reachable by its IP address.

**From its own source to WrenDNS:** choose WrenDNS, send the request, and serve the old certificate until the new chain is checked. No gap.

**From WrenDNS to its own source:** set up the other source, check it, change over, then send `DELETE`. No gap.

**WrenDNS goes away** (removed, right taken away, or not reachable): the companion serves the certificate until its end. From a third of its life left it warns its admin and names the other sources. When it has ended, it serves the self-signed one, and browsers warn again.

## 8. The menu entry

An entry checks its app with `webpki` (the name against the public roots) or with a pin on an authority's key. `webpki` is what is wanted, and it is the default. The entry doesn't check the key of the request: a companion may change to another source at any time, and the entry must not break then.

- **A new entry from the approval** has `https://<name>:<port>` with the port from the companion's request, and `webpki`. Until the certificate is in use, the entry says "waits for its certificate" in place of a TLS error.
- **An entry that exists** gets *Check it by its name* on the grant's page: the prepared change of the entry through the existing call, with the normal preview and confirmation. It adds `webpki` **beside** the pin. "One of them fits", so nothing breaks before the certificate is there. When the approval says *This is the same app* and gives the certificate, the page makes this change after the approval. If it is refused (a configuration file, a pin of the version, Git), **the approval stands**, and the page shows the offer or the line for the file.
- It is offered only when the entry's host is the approved name; otherwise the page says that the entry has another address. An entry can have 2 pins. If both places are used, the page says so.
- The old pin stays until the admin removes it. The entry's *Edit* form offers that when the chain was fetched, the entry is available and it has `webpki` beside another pin. The API doesn't say which of the two matched.

## 9. The two paths

| | Adoption | Deployment by WrenDNS (later, M60) |
|---|---|---|
| The right | the box in the approval | a line in the deployment's one confirmation, ticked, with the same sentence about the logs |
| The grant | made by the code | made by the deployment, with the same object in the same row |
| The confirmed address | the address of the approved request | the address that the deployment gives the companion |
| The source in the companion | chosen by its admin, or by itself when it has only the self-signed one | set to WrenDNS by the deployment |
| Consent and DNS provider | the `_companions` entry | the same entry; the deployment asks for it when it is missing |
| The key | made in the companion | made in the companion. The deployment never has it |
| Request, order, pull, renewal | sections 2 to 5 | the same calls |
| The menu entry | offered | part of the confirmation, with `webpki` |

The deployment needs nothing of its own in the certificate code, only the function that writes a grant with the right and the confirmed address. This build makes that function and tests it.

## 10. What the admin sees

- **The approval** (`NameApproval.svelte`): the box of section 1 with the form for the provider and the terms.
- **The grant's page** (`CompanionNames.svelte`): one line *Certificate* with a word ("valid until 4 May", "being ordered", "waits: permission missing", "waits for you", "not fetched yet", "being revoked", "off"), the box, and what can be done now: *Order now*, *Allow* or *Refuse* the new key, *Order for the new name*, *Check it by its name*, *Revoke*. Problems stand above the facts, as today.
- **The certificates card** (Locations page): the entry *Companions* with the provider, on or off, the account's address, and the orders of the last 7 days ("4 of 20"). Under it every name that has a certificate that hasn't ended or a request: its end, its state (`valid`, `waiting`, `ordering`, `failed`, `being_revoked`, `revoked`), a link to its grant or "removed", and *Revoke*; one that waits, is being ordered or failed has the reason.
- **Admin calls,** all with the rules of a change of a grant: never a token, an agent, MCP or a remote connection.
  - `certificate` in the approval, the preview, the patch and the grant's data.
  - `POST /api/v1/name-grants/{id}/certificate` with `{"action": "order"}`, `{"action": "allow_key" | "refuse_key", "key": "spki_sha256:…"}` or `{"action": "confirm_name", "name": "…"}`. A key or a name that isn't the present one is refused (409).
  - `POST /api/v1/certificates/_companions/revoke` with `{"name": "films.home.example.net"}`. *Also revoke* is this call, made before the removal.
- **Health** (DNS is unaffected by each):

| Reason | Level | When |
|---|---|---|
| `companion_certificate_dns` | warning | the trial write was refused, with the text of section 4 |
| `companion_certificate_waiting` | warning | a new key or a new name waits for the admin |
| `companion_certificate_overdue` | warning | a renewal is more than a day late, or a revocation isn't done after a day, with why |
| `companion_certificate_not_fetched` | warning | 3 days after a new certificate, the first one too, that the companion hasn't fetched |
| `companion_certificate_expiring` | severe | less than 7 days left, for a companion that isn't silent |

- **Alerts:** the condition `companion_names` also sends these. No new condition.
- **Audit:** `name_grant.certificate` (given, taken), `.certificate_request` (key hash, address), `.certificate_issued`, `.certificate_failed`, `.certificate_key` (allowed, refused), `.certificate_name`, `.certificate_revoked` (with the cause), `.certificate_dropped`. The writes to the zone are in the DNS provider's entries, as today. Fetching isn't audited.
- **MCP:** `get_certificate_status` also shows the companions' states. No write.
- **"Renew now" on `_companions`** is refused with a hint to *Order now* of a companion. Its state is "on" or "off", and the preview of the entry says that it orders for approved companions only.

## 11. Threats

| # | Threat | Answer |
|---|---|---|
| 1 | **A stolen approval key** gets a trusted certificate for the name | Every key without a certificate needs a confirmed address, the same MAC and no unseen finding, or it waits for the admin (section 5). Checked again before the authority signs. **Left:** a thief who takes over the confirmed address itself while the companion is off, where WrenDNS doesn't know the MACs. A copied data volume also has the certificate's key: then only *Revoke* helps |
| 2 | **A request for another name** | The request must be the template with the allowed name, and the order's name comes from the row. The authority gets a proof only for that name |
| 3 | **A request with tricks** | Byte for byte the template. Nothing else is passed on |
| 4 | **Somebody else's public key in the request** | The request's own signature proves the private key |
| 5 | **A looping or hostile companion uses up the limits** | 3 for a name and 20 for all, counted by name and before the order; 8 valid certificates for a name. The same key again orders nothing. The cluster's own have their own count and come first |
| 6 | **A certificate that WrenDNS threw away stays valid** | It is noted before it is judged, and revoked |
| 7 | **A hostile member** | It can drop calls and hold back a chain, not change a request (signed) or see a key. A false chain doesn't fit the companion's key. A member that was taken over has the account key and the DNS credential, as today |
| 8 | **The stolen DNS credential** | Depends on the way of section 4. With C: the TXT records of the home's zone only. With B: all TXT records of the parent, too. In both, certificates for the zone's names unless a CAA record names the account. The guide says so |
| 9 | **The name in public logs** | It says that the home has such an app, not where. No address is published. Every place that orders a name for the first time says it before |
| 10 | **An operator or agent changes the domain** to get another name certified | The row has the allowed name; another needs an admin |
| 11 | **An old backup** brings back a right that was taken or a revoked key | A restore drops the right and the request. The companion makes a new key |
| 12 | **The primary changes during an order** | Checked before each write, before the proof is announced, before the request is sent, and before the chain is stored |
| 13 | **The companion's admin loses a certificate that they installed** | Contract rules 2 and 5 of section 7. WrenDNS can't push anything into a companion |

## 12. Tests

- **The fake authority** (`acme/fake_ca.rs`) already reads a request and compares its names with the order. New: it signs a request with a foreign key; a knob that signs for another key; `revoke-cert`, which refuses another account until that one has proved the name; `replaces` refused for another account; the list of what was revoked; certificates of 45 days.
- **The request** (`acme/csr.rs`): the template with a request of three common libraries as vectors; one bad example each for two names, an IP address, a wildcard, a common name, a CA flag, a second attribute, SAN twice, P-384, RSA, a wrong signature, a point that isn't on the curve, bytes after the end. A fuzz target.
- **The same request:** two requests from one key order once.
- **The order:** no key is made or stored for a companion; the grant removed, the right taken, a finding raised or the request changed **before** the request is sent means that nothing is signed; **after** it, the certificate is noted and revoked; a chain for another key, for another name, or one that ended isn't stored; the proof is gone on every path.
- **A new key:** the first request from the approved address at once; the first request after the records were moved with the same MAC claim, or with none, waits; `DELETE` from a moved address is refused; `DELETE` and `PUT` from the approved one works; another MAC at the approved address, or an unseen finding, waits; *Allow* for a key that was replaced meanwhile is refused; the old one is renewed meanwhile.
- **The trial write:** each line of the table in section 4; with a refusal nothing reaches the authority and nothing is counted; the Azure text has the record, the application and both commands; the trial value never stays; *Order now* during an order changes no record.
- **Queue and limits:** the cluster's entry goes before a waiting companion; the 4th order for a name waits, also after a removal and a new approval with another ID; the 21st of all waits, while the cluster's own is still ordered; with 8 valid certificates nothing is ordered.
- **Failover and restore:** a promoted node renews with the stored request and counts on; a restored one has no right, no request and no chain; the right given again leads to a new key; a renewal under a new account names no old certificate; a revocation under a new account works after the proof; a row written again by a build without the feature gives no right.
- **Older members:** with a `cluster` entry present, `_companions` waits for an older member; the hold keeps the cluster's entries; a call to an older primary gives 503.
- **The end:** each line of section 6. All certificates of a name are revoked, also after the removal. A revoked key is refused. The records answer says `revoked` and `request_needed`.
- **The menu entry:** `webpki` beside the pin works before and after the change of the certificate; a refused change leaves the approval.
- **API and contract:** vectors for the three calls and the template; an approval without the field gives no right; the OpenAPI file; each error; the conformance stub.
- **Playwright** (`26-companion-names.spec.ts`, `24-certificates.spec.ts`): the box, the form for the provider, a domain that can't be public, each state, the commands, *Revoke* also for a removed companion, a narrow screen, and an approval without the box.
- **Not testable in CI:** Azure's rights and Let's Encrypt itself. Track 7 has them.

## 13. The build

| Track | What | Files | Done when | Needs |
|---|---|---|---|---|
| 1. Order with a foreign request | `Order` takes a request and a check that is asked before the proof is announced and before the request is sent; it can stop after the proof; `judge` takes a public key; the template check of a CSR; revoke; `replaces` only for the own account | `acme/order.rs`, `acme/store.rs`, new `acme/csr.rs`, `acme/fake_ca.rs`, `acme/mod.rs` (the call only), `acme/tests.rs`, a fuzz target | the tests of the request and the order pass; the cluster's own certificates work as before; no new crate | nothing |
| 2. Trial write and texts | `probe` in the engine; the result as in the table of section 4; a method for the steps of each provider; *Test* tells a TXT-only right from a wider one | `dns_provider/{mod,engine,azure,cloudflare,route53,rfc2136,fake}.rs` | the tests of the trial write in the engine pass; no credential in a text | nothing |
| 3. Entry, gate and API types | `_companions` in the table with its rules and texts; the feature, its gate and its hold; the check in the relay; all types, the three signed routes, the two admin routes, the error code, the vectors | `wrendns-config/src/certificate.rs`, `acme/{settings,ops}.rs` (the entry's impact, state and "Renew now"), `wrendns-cluster/src/gate.rs`, `upgrade_gate.rs`, `name_grants/cluster.rs`, `wrendns-api/src/name_grants/{model,routes,proof_tests}.rs`, `wrendns-api/src/{lib,problem,certificates_api,config_api,mcp,model}.rs`, `docs/api/openapi.json`, `docs/config-schema.json`, `ui/src/lib/api-types.ts`, the vectors | the tests of older members pass; the committed files match; a location named `companions` still works; the new calls answer 503 until track 4 | nothing |
| 4. Grants and worker | the object in the row and the row by name; the rule of section 5; the three calls and the records answer; approval, patch and actions; queue, counts, revocations, restore, health, audit | `name_grants/{store,calls,admin,upkeep,desk,mod}.rs`, new `name_grants/certificate.rs`, new `acme/companions.rs`, `acme/{mod,orders,ops,restored}.rs`, `node_managed.rs` (the new kind) | all tests of section 12 but the UI's; a security review | 1, 2, 3 |
| 5. UI | the box and form, the grant's line and actions, the card, the entry's change and text | `NameApproval.svelte`, `CompanionNames.svelte`, `Certificates.svelte`, `CompanionsCard.svelte`, `companion-names.ts`, `api.ts`, `ui-data.json`, `docs/help/topics.json`, both Playwright files | the Playwright tests pass; the size is reported and within the budget | 3 (works against the stand-in until 4 is there) |
| 6. Documents | ADR-1241, which amends ADR-1232 points 2 and 3 (and the comment "A device's name is never ordered" in `certificate.rs`, with track 3); API-918; T31.30; contract section 17.8 (17.7 is that of #595) and the text of 11.2; the guide with the domain as the first condition, the Azure role, CAA and an outage; the conformance stub | `spec/{01,10,11}*.md`, `docs/companions/contract-v1.md`, `docs/companions.md`, `docs/running.md`, `docs/configuration.md` | the site, trace and privacy checks pass; examples use `example.net` only | 3; the end after 4 |
| 7. One real try | the Azure role with a real zone, one trusted certificate, *Order now* once more, then *Revoke* and the new key | none | a browser and a TV open the companion without a warning | 4, 5, the companion's side, and the home's zone at Azure |

Tracks 1, 2 and 3 can run at the same time and share no file. Then 4 and 5 run at the same time, and 6 beside them. The CSR check of track 1 gets a security review too.

**The companion's side** (WrenCinema first) can begin when track 3 is merged, with the vectors: the choice of the source, the key and the request, the pull, the check and the change without a restart. The certificate warnings end only when both sides are done.

| WrenCinema now | Then |
|---|---|
| a self-signed certificate; the browser warns, and the TV app can't connect over HTTPS | the chain from WrenDNS for its name |
| its own store with self-signed, files and ACME, and an empty place for WrenDNS | that place gets the three calls |
| the menu entry shows a TLS error | it is checked by name and shows "available" |

The certificate is for the name, not for an address. It stays valid when the companion gets another address, and when a public record leads the same name to a system outside while WrenDNS answers with the private address at home.

People have to open it by its **name**. The certificate isn't valid for the IP address, and a page that is opened by the address goes on warning. The companion should lead a browser from there to the name.

**Not in this build:** test certificates for companions, `delegated` providers for companions, a look at CAA records before an order, and a name below the home's domain for each companion.

## 14. Decisions of the owner

Both on 2026-12-30.

1. **Which right does WrenDNS get at the DNS provider?** (a) A role for TXT records on the whole zone. (b) A role on each challenge record. (c) A public zone of its own for the home's domain. **Decided: (c).** The home's names have their own zone: at home they lead to the private companion, and where a system also exists in the cloud, the public record can lead there. The guide leads with it. (a) and (b) keep working.
2. **Is the box ticked at first, although the name becomes public?** **Decided: ticked,** and the box says that the name becomes public.
