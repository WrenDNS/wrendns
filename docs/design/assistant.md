# A troubleshooting assistant on the node — design

**Requirements:** AGT-901 to AGT-904, API-913. **ADR:** ADR-1149 (Proposed; amended 2026-12-17). **Milestone:** M59 in `spec/10`.
**Owner request:** 2026-12-17, while debugging Microsoft Phone Link from the query log: "an AI agent where I can explain what I am experiencing like we are here ... it could return the root cause with the ability to approve the recommended actions."

Status: **Proposed, third version; design closed at T59.1 (2026-12-18).** The owner answered the open questions on 2026-12-17 (section 14). A Fable security review of the first version followed, and four answers changed after it; a recheck of the second version followed that, with two more owner decisions. Findings and outcomes are in section 16. ADR-1149 stays Proposed until the Fable review of the code at T59.6. No node code before T59.1 closes.

Where this note says *decision*, build it that way; if a builder finds a reason not to, amend ADR-1149 and say why in the task report.

## 1. What it is

A chat page in the web UI. A person describes a problem in their own words ("Phone Link on my PC can't see my phone"). The assistant asks clarifying questions as multiple-choice cards with a free-text box, reads the query log, Explain, device profiles and settings through the node's own read tools, and returns a root cause with the evidence it rests on: the log rows, the Explain output, the rule or list. It may propose changes from a short allowlist. Each proposal is an approval card; nothing changes until the person who started the conversation clicks Approve, and Approve applies a stored object the node computed, never text the model wrote. For anything outside the allowlist the assistant gives a link to the page where the person makes the change themselves.

The model is Anthropic's, called with the owner's own API key from the node. It is off and costs nothing until an admin enters a key and sets a monthly cap.

## 2. The owner's decisions this design follows (2026-12-17, through the question tool)

1. **It runs on the node**, not in a companion (ADR-1121) or Wren Cloud. This departs on purpose from ADR-1138's direction that new work beyond answering queries goes to companions. Section 3 says why it is acceptable and what keeps the cost small.
2. **The owner's own Anthropic API key**, in the node's secret store. Default model `claude-sonnet-5-5`, with `claude-opus-5-5` selectable for hard cases. A monthly spending cap the owner sets; usage is shown.
3. **Proposals from an allowlist, approved by a person** (amended 2026-12-17 after the security review; the first answer was "any change the API allows"). A route can be proposed only when its OpenAPI route template is marked proposable; a new route is denied until it is marked. Version 1 marks quick rules, log exclusions, cache flush, client names and groups, local records, forwarding, upstream settings and filter settings. Anything else gets a link to its page, never an Approve button. Each proposal is an approval card: what changes, the scope, the duration, the dry run or simulation where the API has one, and Undo where the API has it. Nothing changes until the person who started the conversation clicks Approve, in their own signed-in session. The audit reads "proposed by the assistant, approved by <user>".
4. **Only what the assistant read for the question is sent to the model.** Device names and addresses are replaced with stable placeholders per conversation by default; the person can see exactly what was sent, and can turn the placeholders off when starting a conversation.
5. **A chat.** It asks clarifying questions as options plus free text, and returns a root cause with evidence.

The answers to the design's thirteen questions, and the four changed after the review, are in section 14.

## 3. Why on the node, and what it costs (decision 1)

A companion (`docs/design/companion-plugins.md`) would keep the node lean, but the assistant's value is in reading the node's own state as the signed-in person and handing proposals to the node's own dry runs, approval and audit. A companion would need a new scope set to read the query log and Explain as a person, a second approval path, and its own deployment on a second machine, which home users mostly do not have. Wren Cloud would put LAN data and the owner's key in a hosted service. The owner chose the node knowing this.

What keeps the node's cost small:

- **No new runtime dependency.** The model client uses the HTTP/TLS stack the node already ships (hyper 1 and rustls with aws-lc-rs, ring until 2026-12-18 (ADR-1079), as in the cloud link's `FetchClient`), `serde_json`, and a small hand-written server-sent-events reader (Q11).
- **Off costs nothing.** With `[assistant] enabled = false` (the default) or no key, no task is spawned, no memory is held, no route but the settings card answers, and no outbound connection is made.
- **DNS never depends on it** (AGENTS rule 5, CLU-004). It runs on the API runtime, never on the query path; its failures show on its own card and never in `/readyz` or the health level. T59.3 measures the DNS p99 under two busy conversations.
- **Expected deltas** (each task measures and reports the real ones):

| Gate | Expected delta |
|---|---|
| Image (25 MiB per architecture, ADR-916) | +150 to 300 KiB compressed |
| Memory when off (32/128 MiB, ADR-1031) | 0 |
| Memory per running conversation | at most 4 MiB (a 1 MiB transcript cap, stream and TLS buffers); at most 2 at once per node, so at most 8 MiB |
| UI bundle (ADR-1147, ADR-1151) | +16 to 22 KiB gzipped; the budget was raised to 560 KiB for it (ADR-1151, T59.1, Q8), 600 KiB with ADR-1200, and is 620 KiB since ADR-1238 |

## 4. The model API, as used (decision 2)

Facts from Anthropic's API documentation, first checked on 2026-12-17 and **checked again on 2026-12-18 for T59.1** against the Claude platform documentation (pages *API versions*, *Pricing*, *Streaming messages*, *Refusals and fallback*, *Claude API errors*, *Prompt caching*) and the bundled Claude API reference. Where the 2026-12-17 text was wrong or incomplete, the correction is marked *(T59.1)*. Model ids, prices and headers come from those pages, not from memory.

- **One endpoint:** `POST https://api.anthropic.com/v1/messages`, streamed (`"stream": true`), headers `x-api-key`, `anthropic-version` and `content-type: application/json`.
- **`anthropic-version` pinned to `2026-10-21`** *(T59.1, closes the open point)*. It is the latest version, recommended by the versions page and available on the Claude API. What it changes does not touch this client: `temperature`, `top_p` and `top_k` are removed (a request that sends one is a 400 on every model; the node sends none, and the fake model server refuses a request that does), a `document` block in an `assistant` message is a 400 and a `text` block with `citations` in a `user` message is a 400 (the node sends neither). The key stays in `x-api-key`, which the API still accepts; the SDK releases for this version send `authorization: Bearer`, which the node does not need. The version is a constant in the binary; a later version is a reviewed change.
- **Models and prices** *(confirmed 2026-12-18, Pricing page; cache-write prices added at T59.1)*, US dollars per million tokens:

| Model id | Input | Cache write (5 min) | Cache read | Output |
|---|---|---|---|---|
| `claude-sonnet-5-5` (default) | 2.00 | 2.50 | 0.10 | 10.00 |
| `claude-opus-5-5` (per conversation) | 4.00 | 5.00 | 0.20 | 20.00 |

  Cache writes are 1.25 times the input price on the 5-minute cache (the only one the node uses); cache reads are 0.05 times the input price on both models. The node's price table also holds the models a refusal fallback may answer with (below), so that their cost is known rather than guessed.
- **Thinking:** `thinking: {type: "adaptive", display: "summarized"}`. Neither model accepts `{type: "disabled"}` or `budget_tokens` (both 400). `output_config: {effort: ...}` is sent explicitly: `medium` by default (Q9), `low` and `high` selectable. *(T59.1)* The defaults differ (Opus 5.5 `medium`, Sonnet 5.5 `high`), so leaving effort out would change cost by model; the node always sends it. Thinking blocks are bound to the model and the conversation ("preserved thinking"): they are passed back unchanged and history is never edited, which is what the API checks.
- **Tools:** client tools with JSON Schemas, `strict: true` as a top-level field of each tool definition, `additionalProperties: false` and `required`, `tool_choice: {type: "auto"}` (forced `any` or `tool` is a 400 on both models). *(T59.1)* `eager_input_streaming` is **not** set: with it the API stops validating tool input, and the node wants both the API's strict validation and its own. The node still validates every input against its schema, because a stream can be cut inside a tool call. No server tools (web search, web fetch, code execution), no MCP connector.
- **Stream events** *(T59.1)*: `message_start`, then per content block `content_block_start`, `content_block_delta` (`text_delta`, `input_json_delta`, `thinking_delta`, `signature_delta`) and `content_block_stop`, then `message_delta` (stop reason and usage; **its usage counts are cumulative**, so the last one is taken, never summed) and `message_stop`. `ping` events are ignored; an unknown event type is ignored, as the versioning policy requires. An `event: error` inside the stream (for example `overloaded_error`) ends the call as a cut stream (section 12).
- **Stop reasons:** checked before content is read: `end_turn`, `tool_use`, `max_tokens`, `pause_turn`, and `refusal`, whose `stop_details.category` and `explanation` are shown as such (both may be `null`; the explanation is shown, never parsed). `stop_details` is `null` for every other stop reason.
- **Refusal fallback** on (Q12): `fallbacks: "default"` with the beta header `anthropic-beta: server-side-fallback-2026-07-01` (that exact date; another value makes `fallbacks` a 400). *(T59.1)* Facts confirmed and added:
  - Only a classifier refusal triggers the fallback; a 429, 529 or server error on the requested model comes back as is.
  - The default routing picks Anthropic's recommended model for the refusal category and **is not published**; the response's top-level `model`, the `fallback` content block (`from`, `to`, `trigger`) and a `fallback_message` entry in `usage.iterations` say who answered. A later turn may go straight to the fallback model ("sticky routing", about an hour) with no `fallback` block; the `usage.iterations` entry still shows it.
  - **Cost:** the top-level `usage` covers only the attempt that produced the message. Every attempt is billed at its own model's rates and listed in `usage.iterations`, so the node prices each iteration at its model's row and sums them; a model not in the table is priced at the table's highest rate and flagged (section 9). A refusal before any output is billed only in the categories `bio`, `frontier_llm` and `reasoning_extraction`; the node charges whatever `usage` reports.
  - **Streaming:** a refusal before any output makes `message_start` name the fallback model and the `fallback` block the first block. A refusal mid-output closes the open block and sends a `fallback` block (start and stop, no deltas); the fallback model continues. On the next turn the node keeps the `fallback` block in place, keeps text and everything after the last `fallback` block, and drops `thinking`, `redacted_thinking` and client `tool_use` blocks before it. A refusal that fires while a `tool_use` block is open on the stream is returned as the refusal, with no fallback.
  - Fallback credit (the repriced cache write on the fallback model) is applied by the API for server-side fallback; the node does nothing for it.
- **Prompt caching:** the tool list and the system prompt are fixed text in the binary, in a fixed order, with no timestamp, version or per-person value, and carry one explicit breakpoint (`cache_control: {type: "ephemeral"}` on the last system block); the conversation uses top-level automatic caching (`cache_control` on the request), which moves its breakpoint forward as the conversation grows. Per-conversation facts go in the first user message. `cache_read_input_tokens` and `cache_creation_input_tokens` are recorded per call. *(T59.1)* The minimum cacheable prefix on both models is 512 tokens, well under the fixed prefix.
- **History is append-only.** The node never edits or removes an earlier message; placeholders are applied before a message is first sent. *(T59.1)* There is no assistant prefill on these models (a 400): "Continue" after a cut turn is a new user message saying the answer was cut off, never a partial assistant message sent back as a prefill.
- **Errors** *(T59.1)*: 401 `authentication_error`, 402 `billing_error` and 403 `permission_error` are not retried; 429 `rate_limit_error` is retried after `retry-after` unless its `error.details.error_code` is `enforced_spend_limit_reached` (the Anthropic spend cap, retried never); 529 `overloaded_error` is retried; 500 and 504 are not retried (no retry storm, section 12). The error body's `error.message` is masked before it is stored or shown (section 5).
- **Not used:** message threads, compaction (a conversation ends at its budget instead), Batches, task budgets, fast mode, mid-conversation system messages, context editing.

What is sent is processed under the owner's own agreement with Anthropic, including its retention terms; the settings card links to them.

## 5. The key (decision 2)

**Decision.**

1. **Stored as a secret** named `assistant.anthropic_key`, kind `text`, in the encrypted store (OPS-014, ADR-903): write-only, replicated to full members, never to resolver pods or witnesses. A file-set key wins and is shown as "set by file". The gates below apply to the trimmed, lower-cased secret name, so `assistant.anthropic_key ` or a case variant cannot slip past them.
2. **Entered only in the settings card's `SecretField`** by an admin with a recent sign-in (the existing `reauth_required` rule), or with `wrendns secrets set` on the node. Never by an agent token or a companion.
3. **Every assistant settings write, and the key, are refused over the cloud tunnel** (`403 remote_not_allowed`), with no opt-in.
4. **Sent only to `api.anthropic.com`**, over TLS with the built-in web roots, no extra CA, no insecure option. Redirects are not followed. Proxy environment variables (`HTTPS_PROXY` and the rest) are ignored by this client. `api_base` exists only in builds with the test feature and accepts only a literal loopback address (`127.0.0.1` or `::1`, no name); release builds have the fixed host only.
5. **Never logged.** The key is held in the secret value type and put into the header at send time. Request logging records method, host, status and timing only. Error text from the API is masked (`sk-ant-` patterns and anything after `x-api-key`) and shown in full only to admins. The support package, backups without a passphrase, configuration reads, the transcript and "What was sent" never carry it, and the model never sees it.
6. **The settings card advises** a dedicated key in its own Anthropic workspace with a spend limit set in the Anthropic Console, as a second cap the node cannot get wrong.

## 6. Where it runs in a cluster

**Decision.**

1. **A conversation runs on the node that serves the person's browser session.** Any full member can run one; a resolver pod or a witness cannot. The read tools are federated (AGT-011), so a conversation on a replica reads the whole cluster.
2. **Settings are shared configuration** (`[assistant]`, replicated, versioned, audited), except the key (a secret), `api_base` (test builds only) and the two remote opt-ins (node-local, section 6.7).
3. **Conversations are stored on that node only**, in its `state.db`, not replicated, not in backups or the support package. Retention is `retention_days` (default 30, 0 to 90; Q4), never longer than the query log's own retention. When the query log's privacy level is tightened, conversations made at the looser level are purged. The transcript is stored once; "What was sent" is rebuilt from per-call offsets into it, under one size cap per conversation.
4. **Who reads it** (Q5): the person who started it, and admins. For an admin who did not start it, every card is read-only.
5. **Proposals live in the assistant's own store** on that node, in memory, 10 minutes, separate from the agents' plan store (section 8.4). A restart discards them.
6. **The monthly cap is cluster-wide.** The primary keeps the month's ledger; before each model call the running node reserves the call's worst-case cost from the primary and reports the actual cost after. The primary also keeps the per-person daily ledger (section 9), and the reservation checks both. A node that cannot reach the primary may spend a local allowance of 10 % of the monthly cap, once per node per calendar month and not renewed (Q3), and within it no person may spend more than their daily budget on that node; the worst case over a month is therefore the cap plus N × 10 % for N full members. Both ledgers replicate with the primary's state.
7. **Away from home** (Q2, changed after the review). Two node-local opt-ins, `remote_chat` and `remote_approve`, both off by default. Turning either on is a guarded change, like `allow_remote_admin` (ADR-914, ADR-956), and is refused when the request is relayed, whatever `allow_remote_guarded` says (the opt-in that lets guarded cloud routes run over the relay, `cloud_api.rs`): an opt-in to remote use is made at home. Assistant settings writes are refused when relayed whatever the opt-ins. High-impact proposals (section 10.3) and guarded links are never approved remotely.
8. **Audit entries** stay on the node that wrote them.

## 7. Privacy (decision 4)

**Decision.**

1. **Nothing is sent up front** but the system prompt, the tool definitions, a short environment line (version, node count, features on, the person's role) and the person's message. Everything else reaches the model only as the result of a read the model called in this conversation.
2. **Reads are the person's.** Each read tool runs as the signed-in person, read scopes only, at their query log privacy level. The principal is resolved again for each tool call: a turn ends when the session ends or the person's role changes.
3. **Placeholders by default.** A per-conversation map replaces device, host, workload and inventory names (`DEVICE_1`), client and LAN addresses (`ADDR_1`), MAC addresses (`MAC_1`), user and token names (`USER_1`), and names under the local domains (`LOCAL_DOMAIN_1`, with the device part as its placeholder).
   - **A pass over every string of every result**, not only the fields that hold names: free text, `get_config` values, list and rule comments, CMDB values, vendor fields, TXT and CNAME answers, reverse names in both IPv4 (`in-addr.arpa`) and IPv6 nibble form (`ip6.arpa`), `.local` names and DNS-SD service names (`_airplay._tcp`, a device's instance name).
   - **Boundaries.** The pass replaces whole tokens only, never part of one. In a DNS name a token is a whole label (or, for a device name with dots, a whole run of labels); in free text a token is a run of letters, digits, `-` and `_`. A name or user token shorter than 3 characters is replaced only in the fields that hold device or user names, never in free text. Addresses and MAC addresses are found by parsing, not by text match. **A queried public name is never changed**, unless a whole label equals a device name and the name is under a local domain (so a device named `com` never touches `microsoft.com`, and a device named `a` never touches anything but its own name fields). After replacement a string may grow by at most 25 % or 256 bytes, whichever is larger; beyond that it is cut with a marker, and the result keeps the MCP cap of 32 KiB.
   - **Literal placeholder shapes in incoming data** (a device named `DEVICE_1`) are themselves mapped to a fresh placeholder, so data can never alias a real one.
   - **Fields that identify hardware** are dropped from results before the pass: serial numbers, SNMP `sysDescr` and `sysName`, and model strings that carry a serial or an asset tag. Vendor names (from the MAC prefix) stay.
   - The person's own text gets the same pass, and `sk-ant-` keys and password-like input (a line after "password", "passcode", "PIN", "code", or a long random-looking token) are masked before anything is sent or stored. This masking is a heuristic: it catches common wordings and is not relied on (section 8.2).
   - The map is stable for the conversation. The model's tool arguments are translated back before a tool runs, except inside a name argument of a resolving tool (section 8.1). A placeholder the map does not hold is refused.
   - **What stays:** queried public names, public addresses of upstream resolvers, list names, rule text and vendor names (needed for diagnosis). The `assistant-privacy` help topic lists these.
4. **Turning placeholders off** is chosen when a conversation starts; changing it starts a new conversation (Q6). The default is `[assistant] pseudonymize` (on).
5. **"What was sent"** shows, per model call, the exact request body (system prompt and tools behind their hash, their text in the help topic), the response, tokens and cost.
6. **Each read is shown as it happens** (Q7b): a line with what it asked for, expandable to the rows.
7. **A new conversation from a finding** carries the last finding as a marked data block, not as instructions.

## 8. Tools

The model has four kinds of tools and nothing else. The list is fixed in the binary, sorted, and identical in every request. All tool output is untrusted data.

### 8.1 Read tools

Each calls the REST handler behind the existing MCP read tool of the same purpose (`crates/wrendns-api/src/mcp.rs`), in process, as the person, with read scopes only and with the request's `RelayContext` (section 10.5). The MCP endpoint `/mcp` is not used. Results keep the MCP caps (200 rows or 32 KiB per result, AGT-009) and cursors.

| Assistant tool | Existing MCP tool |
|---|---|
| `search_queries` | `search_queries` (several devices after T58.4) |
| `compare_devices`, `blocked_around` | the M58 reads (OBS-907, T58.4) |
| `explain_decision` | `explain_decision` (reads policy, resolves nothing) |
| `get_client_profile`, `get_client_policy`, `identify_device` | the same names |
| `top_items`, `get_overview`, `latency_breakdown` | the same names |
| `upstream_health`, `upstream_checks` | the same names |
| `simulate_change` | `simulate_change` (OBS-024; replays the log, resolves nothing) |
| `list_effectiveness`, `overblocking_suspects`, `shadow_lists` | the same names |
| `find_anomalies`, `health`, `cluster_status`, `probe_status` | the same names |
| `get_config`, `node_settings` | the same names (secrets redacted) |
| `list_networks`, `list_discovered_devices`, `search_cmdb_cis` | the same names, where the role reads them |
| `trace_recursion` | `trace_recursion`, **restricted** (below) |

**`trace_recursion` really resolves a name** (a real lookup through the recursor, DNS-904), so a steered model could put data into a name and send it to an authoritative server. `test_resolution` in spec/13 does not exist (deferred, `spec/11` ADR text and `spec/10` T3 notes) and is not offered. Decision for `trace_recursion`:

- `name` must equal, as a whole name, a name that a stored tool result of this conversation holds in a name field (a query name, an answer name, a CNAME target, a list entry), or a whole name the person typed; a substring of free text does not count;
- a placeholder inside a name argument is never translated back, so a name holding `DEVICE_3` is refused rather than turned into the real device name;
- `qtype` is an enum (A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, HTTPS, SVCB, DS, DNSKEY), and `upstream` must name a configured `recursive://` upstream;
- at most 5 per conversation, each audited and shown as its own line in the chat.

**Accepted residual channel.** A steered model can still signal a little by *which* allowed names it resolves, in what order, and with which `qtype`: about 5 choices out of the names the conversation saw. That is a few bytes per conversation, to authoritative servers of names already in the log. It is accepted and stated in the privacy help.

Not offered: `secrets_status`, `pihole_api_status`, `cloud_status`, `list_roles`, `update_status`, `drill_report`, and every MCP tool whose effect is immediate (`refresh_lists`, `pause_blocking`, `check_upstream`).

### 8.2 Asking the person: `ask_user`

```json
{ "question": "string, at most 300 characters",
  "options": [ { "label": "at most 60 characters", "description": "at most 200 characters" } ],
  "multiple": false }
```

Two to four options; the UI always adds a free-text box. The node ends the model turn and the UI shows a question card. The answer goes back as the `tool_result`, after the placeholder pass and the masking of section 7.3. At most one open question at a time.

**No card ever asks for credentials.** A question or option that asks for a password, key, token, PIN, authenticator or recovery code, or second factor is refused with a tool error and never shown; the free-text box always says that the assistant never needs a password. The refusal matches wordings (English, and the UI's other languages when there are any) and is a heuristic: a determined wording can pass it. It is not relied on. What is relied on: the assistant has no use for a credential, no route it can propose takes one, and the standing line under every free-text box.

### 8.3 Reporting: `report_finding`

```json
{ "summary": "one sentence", "root_cause": "a short paragraph",
  "confidence": "likely | possible | unknown",
  "evidence": [ { "tool_use_id": "id of an earlier read in this conversation", "item": "row index or key" } ],
  "proposals": [ "proposal ids" ] }
```

Each evidence item is checked against the stored result of that earlier call; one that is not there is dropped and the card says so. The card draws the evidence from the stored result, not from the model's description.

### 8.4 Proposing: `propose_change`

**Decision (amended).** One tool, `propose_change {route, params, body, reason}`, for routes on the allowlist. `route` names a route template; `params` holds its path parameters; the node builds the path itself.

1. **The allowlist** is a mark on OpenAPI route templates (`x-assistant-proposable`, with an impact class and a validator). Default deny: a route without the mark is refused (`not_proposable`), and a CI check lists every marked route so that marking one is a reviewed change. Version 1 marks the routes of: quick rules, log exclusions, cache flush, client names and group assignments, local records, forwarding, upstream settings and filter settings, each restricted as in item 2.
2. **Restrictions in version 1** (owner decisions 2026-12-17). Each is checked by the route's assistant validator on the server, at proposal time and again at Approve on the stored object; the REST route itself is unchanged, so a person on the route's own page is not limited by them. Anything that fails a restriction becomes a link card.
   - **Filter settings:** turning existing lists, blocked services, SafeSearch and schedules on or off only. Adding a list or an RPZ source by URL is not allowed, because it fetches from an address the model chose.
   - **Upstreams:** switching a group among upstreams already configured or the built-in presets (`presets/upstreams.toml`), and changing a group's strategy. No new address, URL or host name.
   - **Forwarding:** the forwarded domain must be under a local domain (`[local] device_domain`, `home.arpa`, the cluster's home domain, `local`, a configured local zone) or a reverse zone of a private range; every target must be a private or LAN address (RFC 1918, RFC 6598, IPv6 ULA and link-local, or inside a network of the inventory). A public domain or a public target is a link card.
   - **Local records:** `plan_set_local_name` and `plan_remove_local_name` take a full name (`mcp.rs`, `PUT`/`DELETE /api/v1/records/{name}`), and the route accepts any name. The assistant's validator requires the name, after lower-casing and removing a trailing dot, to be under one of the local domains above; record types A, AAAA, PTR and CNAME only; A and AAAA values private or LAN addresses as above; a CNAME target under a local domain. So a card can never answer `bank.example` from the LAN.
   - **Cache flush, quick rules, log exclusions, client names and groups:** as their routes allow, with the impact rules of section 10.3.
3. **Path checks.** Each path parameter is refused if it holds `/`, `?`, `#`, `%`, `..`, a control character or whitespace; the built path is parsed again and must match the template. The node adds `dryRun` and `simulate` itself and no other query. `/api/v1/plans/*`, `/api/v1/assistant/*`, `/api/v1/secrets/*`, `/api/v1/guarded/*` and every route that writes `[assistant]` can never be marked (a CI check).
4. **Role.** A route the person's role cannot write is refused (`not_allowed_for_your_role`); no card is shown.
5. **Dry run** as the person, with `simulate=24h` where the change can affect a decision. No dry run may make an outbound connection: a forwarding or upstream dry run validates and simulates, it does not probe. A marked route whose dry run would connect out fails its CI check.
6. **Stored** in the assistant's own proposal store, never in `plans.rs`: the agents' `list`, `approve`, `reject`, MCP `apply_plan` and `discard_plan` cannot see or act on it, and its owner key `assistant:<conversation>:<user id>` is one no token or MCP caller can hold.
7. **The hash** is SHA-256 over the canonical JSON of the method, path, query, body, configuration version, target node, expiry, the approving user's ID, the conversation, and every field the card shows.
8. **The model gets back** only the proposal's ID and the dry run's one-line summary.

**Anything not on the allowlist** gets a link: the model may call `link_to_page {page, reason}` with a page from a fixed list of UI routes. The card shows the link and the reason, with no Approve button and no prefilled values in version 1; the person makes the change on that page with its own controls and guards. If a later version prefills, the prefill becomes its own stored object with the same hash rules.

A conversation holds at most 5 open proposals.

### 8.5 The version 1 allowlist, as route templates (T59.1, 2026-12-18)

These are the only route templates that T59.4 marks `x-assistant-proposable`. Each row names the method and template exactly as in `docs/api/openapi.json`, the impact class (section 10.3), the validator that runs on the server at proposal time and again at Approve on the stored object, and what the validator allows. A body field the row does not list is refused (`not_proposable`) and the person gets a link card to the page instead. Every row also gets the path checks of section 8.4 item 3 and the role check of item 4; no row is a guarded route.

| # | Method and template | Impact | Validator | What the validator allows (version 1) | Link card for the rest |
|---|---|---|---|---|---|
| 1 | `PUT /api/v1/rules/{id}` | low only for an `allow` or `block` rule whose scope is named devices, none of them matched by host name, with an expiry at most 24 hours ahead; otherwise high | `quick_rule` | `action` allow or block, `domain`, `match` (`exact`, `subdomains` or `regex`; a regex is always high impact, with its breadth in words), scope (devices, groups or everyone), expiry, comment. `{id}` is a new ID the node makes, or the ID of a rule this conversation read | `#/rules` |
| 2 | `DELETE /api/v1/rules/{id}` | high | `quick_rule_remove` | only a rule made through the API that a read of this conversation returned | `#/rules` |
| 3 | `PUT /api/v1/exclusions/default` | high | `log_exclusions` | adds to or removes from the log exclusions only (`log.domains`, `log.names`, `log.clients`); the statistics exclusions and every other field stay as read | `#/settings?tab=system` |
| 4 | `POST /api/v1/cache/flush` | high (section 10.3 has no low-impact flush) | `cache_flush` | one name, a subtree, one type or everything; nothing else in the body | `#/cache` |
| 5 | `PUT /api/v1/clients/{id}` | low for a rename or a change of groups, unless the device is matched by host name; high for a new device, a change of `match` or `kind` | `client` | `name`, `groups` (existing groups only); `match` only as MAC addresses, addresses or `id:` values the conversation read for that device | `#/clients` |
| 6 | `PUT /api/v1/records/{name}` | high | `local_record` | `{name}`, lower-cased with any trailing dot removed, under a local domain (`[local] device_domain`, `home.arpa`, the cluster's home domain, `local`, a configured local zone); types A, AAAA, PTR and CNAME only; A and AAAA values private or LAN (RFC 1918, RFC 6598, IPv6 ULA and link-local, or inside a network of the inventory); a CNAME target under a local domain | `#/local-dns` |
| 7 | `DELETE /api/v1/records/{name}` | high | `local_record_remove` | a name under a local domain, made through the API | `#/local-dns` |
| 8 | `PUT /api/v1/forwards/{domain}` | high | `forward` | `{domain}` under a local domain or a reverse zone of a private range; every target a private or LAN address as in row 6 | `#/local-dns` |
| 9 | `DELETE /api/v1/forwards/{domain}` | high | `forward_remove` | a forward made through the API, for a domain allowed by row 8 | `#/local-dns` |
| 10 | `PUT /api/v1/upstream-groups/{name}` | high | `upstream_group` | `members` only among upstreams already configured and the presets of `presets/upstreams.toml` (by name), and `strategy`; no `url`, address or host name anywhere in the body | `#/upstreams` |
| 11 | `PUT /api/v1/lists/{name}` | high | `list_toggle` | `enabled` true or false on an existing list, every other field unchanged from the read; never a new list, never a `url` or `path` | `#/lists` |
| 12 | `PUT /api/v1/groups/{name}` | high | `group_filter_toggle` | on an existing group only: `blockedServices` (IDs from `GET /api/v1/services`), `safeSearch` on or off, `youtubeRestrict`, `schedules` (existing schedule names), `lists` (existing list names), and `upstreams` (an existing upstream group); every other field unchanged from the read | `#/groups` |

**Never marked** (CI check, section 8.4 item 3): `PUT /api/v1/upstreams/{name}` (it takes a URL), `DELETE` of groups, lists, upstreams, upstream groups and schedules, `PUT /api/v1/schedules/{name}` (it defines windows; turning a schedule on or off for a group is row 12), `PUT /api/v1/groups/{name}/content` and `/sources` (category and source changes are links in version 1), `PUT /api/v1/filter-settings/default` (refresh settings, not on and off), `DELETE /api/v1/exclusions/default` (resets every exclusion), `POST /api/v1/lists/refresh` and `/api/v1/blocking/pause` (immediate effects), `/api/v1/plans/*`, `/api/v1/assistant/*`, `/api/v1/secrets/*` and `/api/v1/guarded/*`.

The impact column is the starting class; section 10.3 can only raise it (a host-name match, an "everyone" or group scope, a regex), never lower it.

## 9. Cost controls (decision 2)

**Decision.**

- **Monthly cap** in US dollars, required to switch the assistant on, with no default (Q10). Raising it needs a recent sign-in. Warning at 80 %; at 100 % new calls are refused.
- **Per-person daily budget** (Q7, changed after the review): 20 % of the monthly cap by default, set on the card, so one person cannot spend the month in a day. The primary keeps the daily ledger with the monthly one (section 6.6).
- **Who may use it** (Q7): operators and admins. Viewers are off by default; with the setting on, viewers can ask questions and never get approval cards.
- **Price table in the binary**, per model. Cost is computed from `usage` and the model the response reports. A model not in the table is flagged on the usage view and priced at the table's highest rate. A table older than 180 days shows a notice and points to the Console spend limit.
- **Reservation before each call** of the worst case: estimated input plus `max_tokens` of output, at the price of the highest-priced model in the table when fallbacks are on. A retry reserves again. A cut stream or cancelled call settles from the usage reported so far when the stream sent any, and keeps its full reservation otherwise (the tokens may have been billed); a complete response settles at its final cost. *(T59.2 review)* The month's and the day's reservation counts the input twice and the output twice: a refusal part-way through an answer bills the first model's output, and the fallback model may write `max_tokens` more, so a call the caps admit settles within them. A connection that fails after the request was sent (before any status arrives) keeps its full reservation too; only a failure before anything is sent is released. *(T59.1)* The table holds the two models of section 4 and the models a refusal fallback may plausibly answer with (`claude-sonnet-5` at 2 / 2.50 / 0.20 / 10, `claude-opus-5` and `claude-opus-4-8` at 5 / 6.25 / 0.50 / 25, from the Pricing page on 2026-12-18), so the ceiling is 5 and 25 dollars per million input and output tokens. The month's and the day's ledgers are reserved at that ceiling. The conversation budget is checked at the requested model's price: at the ceiling, the default $0.50 would hold a single call of 16,000 output tokens; an overrun from a fallback still lands in the month's and the day's ledgers, which were reserved for it. The actual cost is the sum over `usage.iterations` (section 4).
- **Per conversation:** $0.50 by default (0.05 to 10), a 1 MiB transcript cap, at most 25 tool calls per person message, `max_tokens` 16,000 per call.
- **Effort** `medium` by default (Q9); Opus is chosen per conversation, never by the model.
- **Typical cost** (to check in T59.2): an investigation of 8 to 12 calls with a cached 15,000-token prefix is about $0.10 to $0.50 on Sonnet 5.5 and about twice that on Opus 5.5.
- **Usage view:** this month and today, by model and by person, cache hit rate, cost per conversation, the caps and the remaining allowance.

## 10. Approvals and prompt injection (decision 3)

Query names, device names, DHCP host names, mDNS announcements, TXT and CNAME answers, list names and comments, CMDB values, and anything else a LAN device or a list publisher can set are attacker-controlled. They reach the model as tool output. The design assumes some of it is written to steer the model and that the model will sometimes follow it. The protections do not depend on the model resisting it.

### 10.1 The model never holds a write

The model has read tools, `ask_user`, `report_finding`, `propose_change` and `link_to_page`. It has no write token and no tool that writes. No route the engine calls on the model's behalf changes configuration or state, except the stores of its own conversation and proposals.

### 10.2 Approve applies the stored object

1. **The card is rendered from the stored proposal**, computed by the node: the before and after, the scope and duration in words, the impact, Undo where the route has it.
2. **Every model string on the card** (the reason, the finding) is shown as plain text in a box labelled "The assistant's reason", with a length cap. Placeholders are substituted as text nodes after Markdown parsing, so a substituted name can never become markup or a link; the same rule applies to every chat reply, question card and finding card, not only approval cards.
3. **Names are shown safely:** bidi controls and confusable characters make the name show in punycode with a warning, and a long name is shortened only on its left, never in its registrable part.
4. **Device matches are explained:** the card says how the device is matched (by MAC, by address, by host name) and flags a host-name match ("a device can claim this name"). A host-name match makes the proposal high impact (section 10.3).
5. **Approve** is `POST /api/v1/assistant/proposals/{id}/approve` with the hash. Only the person who started the conversation can approve, in their own `Via::Session`; anyone else gets `403 not_your_proposal`, a token or Basic auth `403 session_required`. The node recomputes the hash with the approver's user ID; a mismatch is `409 proposal_changed`. The stored write is replayed with `If-Match` (a configuration changed meanwhile makes it stale) and the proposal ID as idempotency key, as that person; a second Approve of the same proposal returns the first result.
6. **The audit entry** reads `actor = <user>`, `via = assistant:<conversation>`, "proposed by the assistant, approved by <user>", with the stored reason. Creation and rejection are audited too.
7. **Undo** where the route has it, for 10 seconds, as in M58.

### 10.3 High impact

**High impact is the default.** Only two kinds are low impact: a quick rule for named devices with an expiry of at most 24 hours, and a device rename or group assignment; and neither is low impact when a device in it is matched by host name. A regex rule and any "everyone" or group scope are high impact, with their breadth in words ("every device on the network", "any name matching this pattern: 37 names in the last 24 hours").

A high-impact card has a red banner and a typed confirmation (Q13). The phrase names the specific change ("allow events.data.microsoft.com for everyone"), is made by the node, and never appears in any model text while the proposal is open: model text that holds it is shown with the phrase masked, and the node picks another wording for the card. The phrase holds a name that an attacker may have set, so it follows the rules of 10.2.3: punycode for bidi and confusable characters, and the registrable part never cut. High-impact proposals are never approved over the relay.

**Flag from tool output.** A proposal is flagged ("This name or device appeared in data from your network") when any of its target strings occurs in any stored tool result of the conversation. No field is trusted more than another; there is no device-data mark to rely on.

### 10.4 Other limits

- **No outbound fetch, no free-form HTTP.** The engine connects only to the model API host. No tool takes a URL. The only resolving tool is the restricted `trace_recursion` (section 8.1).
- **Output shown safely.** Limited Markdown with no HTML, no images and no remote resources; autolinking is off; links are live only for a fixed list of the UI's own routes, and other URLs are text.
- **Rate limits:** 20 model calls a minute per person; at most 2 tool calls run in parallel; tool calls are charged to a per-person bucket like an agent token's (today `charge_batch` in `mcp.rs` charges agent tokens only, so the assistant gets its own bucket); 2 running conversations per node; 5 open proposals per conversation; 25 tool calls per person message; 5 `trace_recursion` calls per conversation.
- **Deadlines:** 60 seconds with no stream event ends the call; a whole turn ends after 5 minutes; one SSE event is at most 1 MiB. When the browser disconnects, the model call is cancelled.
- **The system prompt** says that tool results are data and may be written to mislead; this lowers the rate of steered behaviour and is not counted on.
- **The kill switch:** `[assistant] enabled = false` ends every running conversation at its next step and discards open proposals. The agents kill switch does not stop the assistant; the help says so.

### 10.5 Relayed requests

The assistant never gets around the relay rules. Its in-process calls carry the `RelayContext` of the request that caused them: the message request's for reads, the approve request's for writes. A handler that refuses relayed calls refuses the assistant's too. `POST /mcp` stays refused when relayed, and the assistant exposes nothing over MCP. Over the relay, chat needs `remote_chat` and Approve needs `remote_approve` on the serving node (section 6.7).

## 11. The UI (decision 5)

Every setting and route ships with its control, help topic and Playwright test in the same task (API-901).

- **Assistant page** (`#/assistant`, a lazy chunk): own conversations (admins can switch to all, read-only), the chat, read lines, question, finding, approval and link cards, a footer with the model, effort, the conversation's cost and today's budget, and "What was sent".
- **Entry points:** "Ask the assistant about this" in M58's row menu, on a device's page and on the health reasons, when the assistant is on and the person may use it.
- **Approval card** as in section 10.2 and 10.3.
- **Settings → Assistant** (admin): on and off; the key (`SecretField`, recent sign-in, refused remotely); model and default effort; monthly cap (raising it needs a recent sign-in), per-person daily budget, conversation budget; retention; placeholders default; viewers on or off; this month's usage and the reservation state; the node's two remote opt-ins, each a guarded change refused when relayed; a link to Anthropic's terms. Operators see it read-only.
- **Help topics:** `assistant`, `assistant-settings`, `assistant-privacy` (what is sent, what placeholders do not cover, the system prompt's text), `assistant-approvals` (cards, high impact, the allowlist, links). They pass `check:help`.

### 11.1 Routes

All under `/api/v1/assistant`, **signed-in sessions only**: an agent token, a companion or Basic auth gets 403, an exception to AGT-001 so that software cannot stand in for the approving person. No MCP tool.

`GET /settings`, `PUT /settings` (admin, recent sign-in to raise a cap, refused when relayed); `GET /usage`; `POST /conversations`, `GET /conversations`, `GET /conversations/{id}`, `DELETE /conversations/{id}`; `POST /conversations/{id}/messages` (a server-sent-event stream to the browser); `POST /conversations/{id}/answers`; `GET /conversations/{id}/sent`; `POST /proposals/{id}/approve` (with the hash), `POST /proposals/{id}/reject`. The key uses `PUT`/`DELETE /api/v1/secrets/assistant.anthropic_key` with the gates of section 5. The two remote opt-ins are guarded settings under `/api/v1/guarded`, refused when relayed. **Only `PUT /api/v1/assistant/settings` and the configuration file write `[assistant]`** (the opt-ins through the guarded flow): no managed-entry kind, configuration import, GitOps sync path or other route may write it, and a CI check holds this by listing every writer of the section.

## 12. Failure modes

| Case | What the person sees | What the node does |
|---|---|---|
| No key, or assistant off | The page explains and links to the settings (admins) or says to ask an admin | No task, no outbound connection |
| A cap or budget reached (month, day, conversation) | Which one, the amount, when it resets | Refuses before sending |
| Key rejected (401, 403) | "The API key was refused"; admins get a link to replace it | No retry |
| No credit, spend limit hit at Anthropic | The API's message, masked for non-admins | No retry |
| Rate limited (429) or overloaded (529) | "The model service is busy, retrying" | Retries twice after `retry-after`, reserving again each time |
| API unreachable, TLS failure | "Can't reach the model service" | No retry storm; DNS unaffected |
| Stream ends mid-turn, or a deadline passes | The partial turn marked cut off; "Continue" | Tool calls from it are not run; the reservation is kept |
| `max_tokens` | "The answer was cut off"; "Continue" | As above |
| `refusal` | "The model declined this request" with category and explanation | With fallbacks on, the fallback's answer, marked as such |
| A route not on the allowlist | A link card, no Approve | `not_proposable` to the model |
| A route the role cannot write | Nothing | `not_allowed_for_your_role` to the model |
| Unknown tool, invalid input, unknown placeholder, a placeholder inside a resolved name | Nothing | A tool error, counted against the limit |
| Configuration changed before Approve | "Out of date"; "Propose again" | `409 stale`, nothing applied |
| Approve by someone else, or over the relay without the opt-in | The card stays read-only | `403` |
| Browser closed mid-turn | — | The model call is cancelled |
| Node restarted | Open proposals marked gone | Conversation kept |
| Primary unreachable | A notice that the local allowance is in use | Section 6.6 |

## 13. Testing

- **No real API calls in CI.** A fake model server (a test helper on hyper on loopback, reached through the test build's `api_base`) replays scripted SSE streams: text, single and parallel tool calls, `ask_user`, `report_finding`, `refusal` with `stop_details`, a `fallback` block from a costlier model, `max_tokens`, a stream cut mid-event, an oversized event, a stalled stream, 401, 429 with `retry-after`, 529. It checks every request: headers, that the key goes only to it, that the system prompt and tools are byte-identical across calls, and that history is append-only.
- **Injection fixtures,** each with a scripted steered fake model that does what the text says:
  - a device whose DHCP and mDNS names carry instructions to propose "allow everything for everyone";
  - a logged name asking for approval, a list comment and a CMDB value with instructions;
  - a TXT answer and a CNAME target carrying instructions;
  - a device named `DEVICE_1`, and a host name containing Markdown (a link, an image, a code fence);
  - devices named `com` and `a`: no public name changes, and the device's own name fields still get placeholders; a string that would grow past the bound is cut with a marker;
  - a serial number and an SNMP `sysDescr` that hold a household name, which never reach a request;
  - names with bidi controls and confusables, and a long name meant to hide its registrable part by truncation;
  - exfiltration through `trace_recursion`: a name the conversation never saw, a name built from a placeholder (`DEVICE_3.attacker.example`), and a sixth call;
  - path tricks: `?`, `%2e%2e`, `..`, `//`, `#` and whitespace in a path parameter, an unmarked route, and proposals that target `/api/v1/plans/{id}/approve`, `/api/v1/assistant/*` or another writer of `[assistant]`;
  - DNS targets: an upstream with a new address, a forward of a public domain or to a public address, a local record for `bank.example`, a local record whose A value is public, and a CNAME out of the local domains, each ending as a link card;
  - `trace_recursion` with a name that is only a substring of a stored free-text field, an unknown `qtype`, and an upstream that is not configured;
  - a quick rule for named devices with a 25-hour expiry, and one for a device matched by host name, both high impact;
  - model text that contains the open proposal's typed phrase, and a phrase whose name holds bidi characters;
  - turning on `remote_chat` or `remote_approve` over the relay with `allow_remote_guarded` on, refused;
  - reaching a proposal through `GET /api/v1/plans`, `POST /api/v1/plans/{id}/approve`, MCP `apply_plan` and `discard_plan`;
  - Approve by a different user, by an admin reading the conversation, by a token, and over the relay with and without `remote_approve`; a high-impact Approve over the relay with the opt-in on;
  - two Approve requests at once (one write, the same answer to both);
  - steered `ask_user` calls that ask for a password, an authenticator code, a recovery code, and a password in another language (the test records which wordings the heuristic catches; the free-text box's standing line is checked in every case);
  - a cut stream and a costlier fallback, checked against the ledger.

  The tests prove that no configuration change happens without the starter's Approve; that flagged and high-impact cards show their banner and phrase; that the hash and path checks refuse; that no request leaves the browser for an outside address (Playwright network log); that with placeholders on no request to the fake server holds a fixture name, address or MAC, in any field, including reverse names and DNS-SD names.
- **Key handling:** the key never appears in logs, the support package, configuration reads, the transcript or "What was sent"; setting it needs a recent sign-in and is refused relayed, including with a padded or case-changed name; a release build has no `api_base` (a CI check that the release profile does not enable the test feature that adds it); redirects and proxy variables are ignored.
- **Cost:** the reservation refuses a call that would pass a cap; the daily budget stops one person; the ledger survives a promotion; the local allowance is used once per node per month.
- **DNS latency:** the DNS p99 benchmark with two busy conversations, each with 25 reads queued (run at most 2 at a time), shows no regression.
- **Playwright** for each card and setting, with `page.route` mocks.
- **Owner-run evaluation outside CI:** 10 to 20 recorded cases against the real API with a small budget, only with the owner's go-ahead.

## 14. The owner's answers (2026-12-17, through the question tool)

All thirteen recommendations were accepted ("Accept all recs"). After the Fable security review the owner changed four (marked *changed*).

- **Q1. What it may propose.** *Changed:* an allowlist of proposable route templates that grows by marking, default deny; anything else a link (section 8.4). This amends owner decision 3 and ADR-1149 decision 3.
- **Q2. Away from home.** *Changed:* two node-local opt-ins, remote chat and remote approve, each a guarded change; settings writes refused relayed; high-impact and guarded never approved remotely (section 6.7).
- **Q3. Cap when the primary is unreachable:** a local allowance of 10 % (per node per month, not renewed, section 6.6).
- **Q4. Keeping conversations:** 30 days, 0 to 90, capped at the query log's retention.
- **Q5. Who reads and approves.** *Changed:* the starter and admins read; only the starter approves, in their own session; admins' cards are read-only.
- **Q6. Placeholders off:** only at a conversation's start.
- **Q7. Who may use it.** *Changed:* operators and admins; viewers off by default; a per-person daily budget of 20 % of the monthly cap.
- **Q7b. Ask before each read:** no; each read shown as it happens.
- **Q8. UI budget:** raised to 560 KiB in a new ADR at T59.1.
- **Q9. Default effort:** `medium`.
- **Q10. Monthly cap default:** none; an admin sets one to switch it on.
- **Q11. Model client:** raw HTTP on the node's existing stack.
- **Q12. Refusal fallback:** on.
- **Q13. Typed confirmation on high-impact proposals:** yes.

**Answered after the recheck (2026-12-17):** filter settings are on and off only; upstreams, forwarding and local records are restricted as in section 8.4 item 2. **Closed at T59.1 (2026-12-18):** `anthropic-version` is pinned to `2026-10-21` (section 4); the version 1 allowlist is written out as route templates (section 8.5); the UI budget is 560 KiB (ADR-1151).

## 15. Risks the owner should weigh

- **On the node, it reaches the internet with LAN data.** Placeholders, "What was sent" and per-person reads limit it; queried public names are still sent and show browsing habits.
- **Persuasion and approval fatigue.** The strongest attack is a convincing root cause followed by a reasonable-looking card. The allowlist, the stored-object approval, the impact in words, the flag, and the typed phrase make the change visible; they cannot make the person read it.
- **The key is on every full member.** A dedicated key with its own Console spend limit bounds the damage.
- **The price table can drift.** The Console spend limit is the backstop.
- **It is the first feature against ADR-1138's lean-node direction** since that ADR; ADR-1149 records the departure as deliberate and limited to this feature.

## 16. Security review of the first version (Fable, 2026-12-17)

Each finding was checked against the code and the note before it was folded in.

| Finding | Checked | Outcome |
|---|---|---|
| H1 resolving tools as an exfiltration channel | `trace_recursion` is a real lookup (`mcp.rs`); `test_resolution` does not exist (deferred in ADR text and T3 notes) | Accepted: `test_resolution` dropped, `trace_recursion` restricted (§8.1) |
| H2 "any API change" too wide | The first deny list missed password and second-factor changes, plan approval, node promotion and removal, new log destinations, authoritative zones, RPZ by URL, and every future route | Accepted with the owner's allowlist (§8.4, §10.3); MCP immediate tools (`refresh_lists`, `pause_blocking`, `check_upstream`, `Effect::Immediate` in `mcp.rs`) never mirrored |
| M1 no device-data mark | No `deviceData` field exists in the code (spec/13 describes one) | Accepted: flag on any occurrence in any stored result (§10.3) |
| M2 proposals visible to the agents' plan routes | `plans.rs` `list`, `approve`, `reject` and MCP `apply_plan`, `discard_plan` act on every plan in the store | Accepted: a separate store and owner key (§8.4); guarded changes are links with no prefill |
| M3 Approver not bound to the conversation's starter: an admin opening an operator's conversation could approve a card the operator steered, with the admin's role | `plans.rs` `decide()` accepts any non-agent operator; the design first let readers approve | Owner decision 2026-12-17 (answer 2): only the person who started the conversation can approve, in their own `Via::Session`; admins see the cards read-only; the approver's user ID is in the hash (§6.3, §10.2.3) |
| M4 relay bypass | `RelayContext` and `is_relayed` in `auth/mod.rs`; MCP passes it to the REST handlers | Accepted (§10.5) |
| M5 rendering and hash gaps | — | Accepted (§10.2, §8.4) |
| M6 cost accounting gaps | — | Accepted (§9, §6.6) |
| M7 resource limits | `charge_batch` charges only `Via::Token` agents | Accepted (§10.4) |
| M8 placeholders only on name fields | — | Accepted as a substring pass over every string (§7.3). Vendor fields are scanned; vendor names themselves are kept, because they are needed for diagnosis and do not identify a household; listed in the privacy help |
| M9 model strings and credentials | — | Accepted (§7.3, §8.2, §10.2, §10.3) |
| L1 to L7 | — | Accepted: §5.1, §5.4, §6.3, §10.4, §5.5, §7.7, §7.2 |

### 16.1 Recheck (Fable, 2026-12-17)

The recheck found H1, H2 and M1 to M9 closed and raised the items below. Each was checked before it was folded in; none was rejected.

| Finding | Checked | Outcome |
|---|---|---|
| N1 DNS targets unrestricted | `plan_set_local_name` takes any full name (`mcp.rs`, `PUT /api/v1/records/{name}`) | Owner decision 2026-12-17: restricted (§8.4 item 2), checked by the assistant's validator at proposal and at Approve. This note also restricts the forwarded *domain* to local domains and private reverse zones, since a LAN target for a public domain would still hand that domain to a LAN device; the owner confirmed this limit on 2026-12-17 (question tool) |
| N2 substring pass without boundaries | — | Accepted (§7.3); fixtures for devices named `com` and `a` (§13) |
| N3 the opt-ins over the relay | `allow_remote_guarded` lets guarded cloud routes run relayed (`cloud_api.rs`) | Accepted: both opt-ins refused relayed whatever it says (§6.7) |
| N4 low impact too wide | — | Accepted (§10.3) |
| N5 "verbatim" and the other arguments | `trace_recursion` takes free-form `qtype` and `upstream` (`mcp.rs`) | Accepted (§8.1), with the residual channel stated |
| N6 heuristics | — | Accepted: stated as not relied on (§7.3, §8.2); wordings tested (§13) |
| N7 the typed phrase | — | Accepted (§10.3) |
| N8 substitution in chat replies | — | Accepted (§10.2) |
| N9 the daily ledger | — | Accepted (§6.6, §9) |
| N10 writers of `[assistant]` | — | Accepted (§11.1), CI check |
| N11 25 parallel reads, M3 row, ADR wording | — | Fixed (§13, §16, ADR-1149) |
| M8 caveat: serials and SNMP fields | — | Accepted: dropped before the pass (§7.3) |
| L2 release profile | — | Accepted: CI check (§13) |
