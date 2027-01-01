# What a companion knows about a device or a domain (issue #614)

Status: **the owner decided on 2026-12-31 to build it, and that a viewer may see all of the answer.** Everything else here is Proposed (ADR-1255, API-922). Nothing is built. The call is section 21 of [contract v1](../companions/contract-v1.md#21-what-a-companion-knows-about-a-device-or-a-domain-optional), and it is optional. WrenXDR is the first companion that answers it.

## 1. What the person sees

### 1.1 On the device page

The device page is the panel that opens from *Clients* (`#/clients?device=…`). Between the lines about the device (DHCP, *Compare*, *Ask the assistant*) and its view (Rhythm, Timeline, Policy, Keys, Links) comes one small card for each companion that may be asked:

```
WrenXDR                                              as of 14:32  (?)
Agent online · last seen 14:31 · not isolated
Open alerts: 1 high, 3 low · newest 13:58
  High   Unusual outbound connection                          13:58
  Low    New listening port                                   11:20
Vulnerabilities: 2 confirmed, 5 possible
Open in WrenXDR
```

The card is asked for once, when the panel opens, and not again when the person changes the view. The rest of the panel never waits for it. It has no button that changes anything.

| State | What the card says |
|---|---|
| Asking | "Asking WrenXDR…", only after 300 ms, so that a quick answer doesn't flicker |
| Known | the lines above. A line without a value is left out. "No open alerts" is said, because it is an answer |
| Nothing known | "WrenXDR knows nothing about this device." (or "this domain") |
| Not available | "WrenXDR is not available now." with *Try again*. The reason is a second, short line for administrators only |
| Old | the lines in grey, under "From 14:05, 27 minutes ago. This may no longer be true." |
| No right | nothing: no card is drawn. If the right was taken away while the page was open: "WrenDNS may not ask WrenXDR about this any more." |
| Away from home | "Available at home.", when the companion isn't open to the remote connection (section 6) |
| Too many questions | "Too many questions just now. Try again in a minute." |
| The companion doesn't offer it | nothing: no card is drawn |

States are told by words, never by colour alone. The word of an alert class stands beside its mark. All text from the companion is shown as text.

### 1.2 In the details of a query-log row

The details (*Why*) get the same card for the **domain** of the row, under the explanation. It is asked for when the details open, never for the rows of the list.

```
WrenXDR                                              as of 14:32  (?)
2 devices have an open alert that names this domain
  High   Connection to a domain on a watch list               13:58
Open in WrenXDR
```

The device of the row isn't asked for there. Its name leads to the device page, which has its own card. So opening a row is one question, not two.

### 1.3 A domain's details

WrenDNS has no page for a domain. The nearest is *Explain* (`#/explain?name=…`), which shows what would happen to a name. The card stands under its result and is asked for when a result is shown. If a page for a domain comes later, the card moves there.

### 1.4 On the companion's entry

*Settings → Companions* gets one line with a switch, as node facts have: **"WrenDNS may ask it about a device or a domain that somebody looks at"**, the state ("On (automatic)"), and the help.

## 2. The call in short

```
browser ── GET /api/v1/companions/{id}/insight?client=… ──> node
node    ── POST /.well-known/wrendns-companion/v1/insight ──> companion   {"request": "<signed>"}
browser <── state and a fixed set of fields ── node <── JSON, at most 8 KiB ── companion
```

- **The node asks, when a person opens the page.** The companion never sends all devices, and WrenDNS never asks for a list.
- **Who signs it.** The node that serves the page, with the Ed25519 key that it signs tickets and assertions with (contract 6.1). The companion has the public keys of every member already. There is no new secret, and the companion's token isn't used.
- **The form.** A compact JWS with a `typ` of its own, `wrendns-companion-insight+jwt`, so that it never passes for a ticket or an assertion, nor they for it. The subject is inside the signed part, in the body of a `POST`, and so never in a URL or an access log.
- **The connection.** HTTPS to the entry's address, with the entry's `tls_pin`, the check of the target address and the rule "no redirect", as the health check has them. An entry with a plain HTTP address, a link, or an entry that is switched off is never asked.

### 2.1 What the question holds

The subject (an address, with the MAC when the node knows it; or a domain), the viewer's role, the issuer, the companion's id, the node, the time, the expiry (30 seconds) and a single-use number. **Not** in it: the user's name or id, the session, the browser's address, the device's name in WrenDNS, or anything of its queries.

- **The address.** The page gives the device as the other device calls take it: an address, or a name on the *Clients* page, of which the node takes the address seen last. The node asks only for addresses of the home (the rule of `name_grants/rules.rs`, `at_home`). For any other one the answer is "nothing known", without a question.
- **The MAC.** The node adds it from the router and DHCP tables that it has already. The browser can't state one.
- **The domain.** Lower case, in its ASCII form, without the last dot. Names that aren't public are not asked about: under the home's domain, `.local`, reverse names, and names of one label.

### 2.2 What the answer holds

`found`, `as_of`, and for a device: the companion's own device ID, last seen, the agent's state (`none`, `online`, `offline`), isolated, open alerts for each class with the time of the newest, at most 3 of the newest (title, class, time), and the numbers of confirmed and possible vulnerabilities. For a domain: how many devices have an open alert that names it, and at most 3 alerts. For both a link, as a path.

**The classes** are `critical`, `high`, `medium`, `low` and `info`. A class that the node doesn't know is counted and shown as "other", so that a later version can add one and nothing is hidden. *(The issue leaves the names open. WrenXDR has to say whether these five fit.)*

**Left out:** the "risk" that the issue names at first. WrenXDR's proposal doesn't have it, and a number without its reasons helps nobody.

### 2.3 What the node refuses

The whole answer counts as "not available" when: the status isn't `200`, it is a redirect, it is longer than 8 KiB, it isn't the JSON of the schema, its `jti` isn't the one of the question, a number or a list is out of its bounds, `as_of` is missing, is more than 10 seconds in the future, or is older than 1 hour.

Two things don't spoil the rest:

- **A link that isn't a plain path** is dropped, and the card has no link. Rules: it starts with one `/`; no scheme, no host, no `//` and no backslash anywhere; no control characters; not under `/.well-known/`; at most 1,024 bytes of printable ASCII. The page opens it as the companion's menu entry does (`#/c/<id>/…`), under the known origin and with the sign-in through WrenDNS. The node never fetches it.
- **A title** loses control, bidirectional and invisible characters and is cut at 120 characters.

## 3. Who may see it

- **A viewer, an operator and an administrator see the same** (owner, 2026-12-31): a viewer can read all of it in WrenXDR already. The role is in the question all the same. The companion decides with its own role table, and another companion may answer a viewer with less.
- The entry's `min_role` counts: who doesn't see the companion in the menu gets no card. A custom role counts as the highest preset that it contains. With none, there is no card.
- **Only an interactive session.** API tokens, agent tokens, Basic credentials, display links, companions and MCP get `403`: the right is about what a *person* looks at. So there is no MCP tool, and the built-in assistant doesn't read it. Both are open for later, with a decision of their own (ADR-1149: data, never an instruction).

## 4. The right

The node tells the companion which device or domain somebody looks at. So it is a setting of its own on the entry, `insight`, with the three states of `node_facts` (ADR-1248): not set (automatic), `on`, `off`.

**Question for the owner: what does "not set" mean?**

| Choice | What it means |
|---|---|
| **A. On for `xdr`, off for every other one (proposed)** | WrenXDR's card appears after the update with no step, as with node facts. WrenXDR learns from then on what somebody looks at. |
| B. Off for every one | Nothing is asked until an administrator turns it on. The card stays unknown to who doesn't read the release notes. |
| C. On for every paired companion | The card appears for the CMDB and others too. They learn what somebody looks at without anybody having decided it. |

Proposed is A, for the reason of ADR-1248: this companion is paired on purpose, it watches the same devices, and the switch stands at its entry.

- Giving the right is a guarded change. Taking it away is a plain `PATCH`, at once. Both are audited (`companion.insight`).
- A link never has it. An entry that becomes a link loses it.
- **Older members:** the field is left out while it isn't set. A set value waits for the feature `companion_insight` on every member, and the default gives nothing until then, exactly as with `node_facts`.

## 5. Limits

- **DNS never waits.** The call runs on the thread `wrendns-companion`, which has a low priority. It takes no lock of the query path and looks nothing up there. Without an entry that has the right there is no task and no memory.
- **Time:** 2 seconds for everything from the start of the connection to the last byte. The companion is asked to answer within 1 second from what it has. The question must not wait behind a round of health checks: today the thread's queue stands still during one, so the task starts the call on the thread's runtime directly.
- **One question for a subject at a time.** A second person who opens the same page with the same role waits for the same answer.
- **Cache:** in memory only, for each companion, role and subject. An answer counts for 30 seconds, a failure for 10 seconds, and "doesn't offer it" (`404`) for 10 minutes for the whole companion. At most 256 entries, about 0.5 MiB at the most; the oldest goes first. It is emptied when the entry, its right, its pairing or the privacy level changes. The right, the role and the privacy level are checked before the cache is read.
- **For each person** 30 in a minute, **for the node** 120 questions in a minute for each companion, and at most 4 at a time for each companion and 8 in all. Over that the card says "Too many questions just now".
- **Companion known to be away:** when the last health check failed, the node doesn't ask and says "not available" at once. `degraded` is asked.

### 5.1 Old answers

`as_of` is the companion's word for when its facts were true. Up to 5 minutes: shown as now. From 5 minutes to 1 hour: shown as old. Beyond: not available. A panel that stays open turns its card old after 5 minutes by itself, with *Try again*. It doesn't ask in the background.

## 6. Cluster and remote connection

- **The node that serves the page asks**, with its own key and cache. Nothing is passed on or replicated, and it works without a primary. The companion has to be reachable from that node, as for the health check.
- A member that joined a moment ago can be refused with `insight_key` until the companion has read the keys again. The card says "not available", and it mends itself.
- **Remote connection:** the node asks at home, and the answer travels with the page. This is so only for an entry with `allow_relay = true`. Otherwise the card says "Available at home.", as the menu does: an administrator who keeps the companion at home doesn't get its findings outside through this page.

## 7. Privacy

| Query-log privacy level | Device | Domain |
|---|---|---|
| 0 (full) | asked | asked |
| 1 (domains hidden) | asked | not asked: a row has only the hash, and *Explain* follows the same rule |
| 2 (domains and devices hidden) | not asked | not asked |
| 3 (no query log) | not asked | not asked |

At a level that forbids it there is no card, and the API answers `403 privacy_level`.

- No log line, metric label, audit entry or support package holds a subject. The metric is `wrendns_companion_insight_total{companion,result}`.
- The companion MUST NOT keep or log which subject was asked for, and MUST NOT use it for anything but the answer. The node can't check this, so the help says it in plain words: "WrenXDR learns which device or domain is being looked at, and not by whom."

## 8. Failure

| What happens | Card | Reason for administrators |
|---|---|---|
| No connection, or no answer in time | not available | `unreachable`, `timeout` |
| The certificate doesn't match the pin | not available | `tls_error` |
| An answer that section 2.3 refuses | not available | `bad_answer` |
| `as_of` in the future, `insight_time`, `insight_expired` | not available | `clock`: "The clocks differ by more than 10 seconds" |
| `insight_invalid`, `insight_key`, `insight_replayed`, `not_registered`, `poll_failing` | not available | `refused`, with the companion's code |
| The companion answers `429` | too many questions | `rate_limited` |
| The node's secret store is locked | not available | `secrets_locked` |
| `404`: an older companion, or one that has nothing to say | no card | |

None of these changes the companion's health or the node's, and none raises an alert.

## 9. What stays out

- **Actions.** Isolating, closing an alert and the like stay in the companion. The card has a link.
- **Lists.** No call for all devices, no column in *Clients*, no sorting by alerts.
- **Frames.** The card is WrenDNS's own text, not a page of the companion.
- Never sent, to any role: command lines, user names, file paths, raw events, notes, AI reports, settings of the companion. The schema has no field for them, and a title must not hold them.
- Other companions. The CMDB may answer the same call later; the fields are then added to section 21.

## 10. The size of the web UI

The budget is 620 KiB gzipped (ADR-1238), and a branch that isn't merged yet stands at about 615. **The budget counts every file, also one that is loaded later.** Loading the card when it is needed keeps the first page small, but it saves nothing here. So the card itself has to be small:

- **One component**, `CompanionInsight.svelte`, for all three places, loaded with `import()` when a panel opens and an entry may be asked. It takes `{client}` or `{domain}` and nothing else.
- No chart, no new icon, no library. The classes use the badges that exist, times the helpers of `format.ts`, and the styles are the global ones.
- The node does the work: it answers a state and checked fields, so the page has no rules for links, titles or ages except the 5 minutes.
- The switch on the entry is **one shared component** for the rights that a companion can have (node facts, port forwards on the other branch, and this one), in place of a third copy.

| Part | Estimate, gzipped |
|---|---:|
| The card with its chunk's overhead | 1.6 to 2.2 KiB |
| Use in three places, the API call, the loader | 0.3 to 0.5 KiB |
| The line on the entry, with the shared switch | 0.1 to 0.4 KiB |
| Help texts (2 topics) | 0.5 to 0.7 KiB |
| **Together** | **2.5 to 3.8 KiB** |

These are estimates, not measured: `CompanionNodeFacts.svelte`, which has more text and logic, is 2.6 KiB gzipped as source. At 615 this ends at about 618 to 619 KiB. It fits, but leaves next to nothing. Each UI task reports the size before and after. If the total goes over 620, the task stops and asks: a raise needs an ADR of its own.

## 11. Tests

- **Contract:** the samples against the schema, and the signed vectors through the stub: wrong `typ`, unknown key, a node that isn't a member, a changed subject, too old, from the future, used twice, another companion's `aud`.
- **Node:** every refusal of section 2.3, each row of section 8, the cache for each role, one question for two people, the limits, the right taken away while an answer is cached, each privacy level, the remote connection with and without `allow_relay`, every kind of token, a custom role, a mixed-version cluster, a slow companion during a flood of DNS queries, and no subject in the log.
- **Page:** each state of section 1.1, markup in a title shown as text, a bad link, a keyboard and a screen reader, a narrow window, and that the list of the query log asks nothing.

## 12. Steps

T31.45 (contract) and T31.46 (the right) beside each other; T31.47 (the node's call) after both; T31.48 (device page) after T31.47; T31.49 (row and *Explain*) after T31.48; T31.50 (help, documents, one run from end to end) last.
