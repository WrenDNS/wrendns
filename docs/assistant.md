# Built-in troubleshooting assistant

WrenDNS includes an optional, session-only **Assistant** (`#/assistant`) that investigates DNS, filtering, upstream, latency, cluster, and device problems using your own Anthropic API key (`AGT-901`..`AGT-904`, `API-913`, `ADR-1149`).

It is separate from the external MCP server (`POST /mcp`) and agent tokens:

| | Built-in assistant (`#/assistant`) | External AI agents (`/mcp`) |
|---|---|---|
| **Who can call it** | Signed-in web UI sessions only (`403 session_required` for tokens, companions, Basic auth) | Scoped agent tokens or OIDC MCP OAuth |
| **How it runs** | Inside the node, calling read-only REST handlers as you | External client connecting to `/mcp` |
| **Changes** | Approval cards for 12 allowlisted routes, approved by the starter | Agent plans in **Agent changes** |
| **Kill switch** | `[assistant] enabled = false` | `[agents] enabled = false` |

Nothing runs and no outbound connection is opened while the assistant is off or has no API key.

---

## 1. Set up in Settings → Assistant

Open **Settings → Assistant** (administrators edit; operators view read-only) or configure `[assistant]` in the configuration file (file values win field by field). `PUT /api/v1/assistant/settings` is the only API route that writes `[assistant]`.

1. **Store an API key:** Enter a dedicated Anthropic API key under `assistant.anthropic_key` (or run `wrendns secrets set assistant.anthropic_key` on a node). Give it its own Anthropic workspace with a spend limit in the Anthropic Console as a second backstop. Setting, replacing, or clearing any `assistant.*` secret requires a fresh sign-in from the last 10 minutes (`403 reauth_required`). No `*_ref` field anywhere else in the configuration may reference an `assistant.*` secret.
2. **Turn it on with a monthly cap:** Set **Monthly cap (US dollars)** and tick **On (needs a monthly cap)**. Raising the cap also requires a sign-in from the last 10 minutes.
3. **Review defaults:**
   - **Default model:** `claude-sonnet-5-5` (default) or `claude-opus-5-5`.
   - **Default effort:** `low`, `medium` (default), or `high`.
   - **Each person's daily budget:** UTC day limit (defaults to 20 % of the monthly cap when unset).
   - **One conversation's budget:** `0.05`–`10` USD (default `$0.50`).
   - **Keep conversations (days):** `0`–`90` (default `30`), capped at `[telemetry.qlog] retention_days`.
   - **Placeholders:** On by default; turning them off can only be chosen when a conversation starts.
   - **Viewers may ask questions:** Off by default.

### Spending caps, reservations, and cluster ledger

Before each model call, the node reserves the worst case: input tokens counted twice at the cache-write rate (in case a refusal triggers a fallback pass) plus 16,000 output tokens (counted twice for the month and day ledgers). While the assistant is on:

- Monthly cap and per-person daily budget must be at least **$0.825** (one full worst-case reservation).
- Conversation budget must be at least **$0.34** (one call on `claude-opus-5-5`).

A completed call charges actual cost and releases the remainder. Cut streams, stopped turns, closed browsers, and failures after the request was sent keep their reservation; refusals before sending (`401`, `402`, `403`, rate-limit refusals before dispatch) release it. `429` and `529` are retried twice after `retry-after`.

The monthly cap and per-person daily budgets live on the primary in `state.db` and replicate to full members as `assistant_ledger`. Replicas reserve and settle over the cluster channel (`assistant.ledger` / `assistant.usage`). If the primary cannot be reached, each full member may spend its persisted **10 % local allowance** once per calendar month (bounded by each person's daily budget) and reports spend idempotently when the primary returns.

The API key is never returned, never logged, never placed in backups or support packages, and sent only to `api.anthropic.com` over TLS with built-in roots (no proxy variables, no redirects).

### Remote access (WrenDNS Cloud)

Settings and the API key cannot be changed through the WrenDNS Cloud relay (`403 remote_not_allowed`). Using the assistant through the relay is off on every node and controlled by two node-local guarded switches under **Settings → Assistant → Through the remote connection**:

- `[api] assistant_remote_chat` — allow chatting through the relay.
- `[api] assistant_remote_approve` — allow approving low-impact proposals through the relay (requires `assistant_remote_chat`).

Both require a local network session and a fresh sign-in to enable, and are refused over the relay even when `allow_remote_guarded` is on. High-impact proposals are never approved remotely.

---

## 2. Starting a conversation and entry points

You can start a blank conversation from **Assistant** (`#/assistant`) or jump straight in from the item you are investigating whenever the assistant is on, has a key, and your role may use it (**Ask the assistant about this** is hidden when the assistant is off or unavailable to you, including for viewers while **Viewers** is off):

- **Query log (`#/queries`):** Open a row's `⋯` menu and select **Ask the assistant about this**. The new conversation (`#/assistant?id=<id>`) opens with that logged row attached as its first read (`search_queries`, `toolUseId: initial_read_1`).
- **Device drawer (`#/clients`):** Open a device's drawer (**Rhythm**, **Timeline**, or **Policy**) and select **Ask the assistant about this**. The conversation opens with the device profile (`get_client_profile`) as its first read.
- **Health reasons (sidebar health icon):** Open the health dialog and select **Ask the assistant about this** next to any reason. The conversation opens with `health` (`GET /api/v1/system/health`) as its first read.

Creating a conversation from an entry point runs only the local read-only handler as you and makes **no model call** until you send a message.

Admins can toggle **All conversations** on `#/assistant` to inspect other people's conversations read-only.

---

## 3. Privacy, placeholders, and "What was sent"

Nothing leaves the node until you send a message. Each model call sends only the fixed system prompt, the fixed sorted tool list, a short environment line, your messages, and tool results from this conversation.

With **placeholders** on (the default):

- Device, host, workload, and user names (including multi-word names and `hostname:<label>`), client/LAN IPs, MAC addresses, local domains, reverse DNS (`in-addr.arpa`, `ip6.arpa`), `.local`, and DNS-SD names are replaced with stable tokens (`DEVICE_1`, `ADDR_1`, `MAC_1`, `USER_1`, `LOCAL_DOMAIN_1`).
- Literal placeholder shapes in data (such as a device named `DEVICE_1`) get their own token so nothing collides.
- Hardware identifiers (`serial`, `sysDescr`, `sysName`, and serial/asset-tag-bearing `model` strings) are stripped before sending.
- Your own messages pass through a heuristic masker for keys and password-like lines.
- **Not replaced:** queried public domain names (which can reveal browsing habits), public upstream resolver addresses, blocklist names, rule text, and MAC OUI vendor names, because diagnosis depends on them.

Select **What was sent** in the footer of any conversation to inspect the exact messages sent on every call, the prefix hash, model response, tokens, and cost.

Conversations are stored only on the serving node's `state.db` (never replicated, never included in backups or support packages). Tightening `[telemetry.qlog] privacy_level` purges conversations recorded at looser levels.

---

## 4. Reads, questions, findings, and safe rendering

- **Read tools:** Executed in-process against the read-only REST handlers with your session re-resolved before each call and the request's `RelayContext` forwarded. Limits: 2 reads in parallel, 25 tool calls per message, 120 tool calls/min, 20 model calls/min, and 2 active conversations per node.
- **`trace_recursion`:** Runs a real recursive lookup only for exact whole names already seen in name fields or typed by you (never placeholders or free-text substrings), with an enum `qtype` and a configured upstream. Audited as `assistant.trace_recursion`, capped at 5 calls per conversation.
- **`ask_user`:** Renders 2–4 options plus a free-text box carrying a standing reminder never to enter passwords, API keys, authenticator codes, or recovery codes. Heuristic guards refuse steered requests asking for credentials.
- **`report_finding`:** Verifies every cited evidence item against stored reads on the node (including `initial_read_1`). Fabricated items are dropped and counted on the card.
- **Safe rendering:** Replies render limited Markdown with zero raw HTML, zero images, autolinking off, and links active only on a fixed allowlist of in-app `#/...` routes. Placeholders are substituted strictly as text nodes after parsing.

---

## 5. Proposals, approval cards, and links

The assistant never writes configuration directly. When a fix fits the reviewed version 1 allowlist of 12 `x-assistant-proposable` route templates, `propose_change` validates inputs locally, runs an outbound-free dry run (`dryRun=true`, plus `simulate=24h` where applicable), and stores an in-memory proposal for you to review:

- `PUT /api/v1/rules/{id}` and `DELETE /api/v1/rules/{id}`
- `PUT /api/v1/exclusions/default` (`log.*` only)
- `POST /api/v1/cache/flush`
- `PUT /api/v1/clients/{id}`
- `PUT /api/v1/records/{name}` and `DELETE /api/v1/records/{name}` (`A`, `AAAA`, `PTR`, `CNAME` under local domains with private/LAN targets)
- `PUT /api/v1/forwards/{domain}` and `DELETE /api/v1/forwards/{domain}` (local domains or private reverse zones with private/LAN targets)
- `PUT /api/v1/upstream-groups/{name}` (configured upstreams or built-in presets only)
- `PUT /api/v1/lists/{name}` (`enabled` only)
- `PUT /api/v1/groups/{name}` (filter toggles only)

Anything outside the allowlist, guarded settings, `/api/v1/plans*`, `/api/v1/assistant*`, `/api/v1/secrets*`, or restricted DNS targets (such as a public forward domain or a public local-record target) is refused or rendered as a **link-only card** with no Approve button.

### High-impact default and safeguards

- **High impact is the default:** Shows a red banner and a node-written confirmation phrase that must be typed verbatim before Approve unlocks. Only two cases are low impact: a quick rule for named devices expiring within 24 hours, and renaming or reassigning an existing device — and never when a device is matched by host name.
- **Starter-only and session-only:** Only the person who started the conversation can approve or reject (`403 not_your_proposal` for anyone else, including admins viewing read-only).
- **Tamper and staleness protection:** Approve checks the card's canonical SHA-256 `hash` (`409 proposal_changed`), sends `If-Match` (`409 stale` if configuration changed), and deduplicates concurrent double-Approves to one write with identical responses. Proposals expire after 10 minutes (max 5 open per conversation), vanish on restart (`gone`), and never enter `/api/v1/plans` or MCP tools.
- **Masking, punycode, and flags:** Open confirmation phrases are masked (`[redacted confirmation phrase]`) and rotated if model text mentions them. Bidi, hidden, control, and non-ASCII names show in punycode (`xn--...`) with left-only truncation and a warning. Targets seen in tool output display a warning banner.
- **Undo and audit:** Routes supporting undo show a **10-second Undo toast** after Approve (for example, deleting a newly added quick rule). Creation, rejection, and applied writes are audited (`assistant.proposal.create`, `assistant.proposal.reject`, and the target write with `via = assistant:<conversation>` and reason `"proposed by the assistant, approved by <user>"`).

---

## 6. Kill switch and troubleshooting

- **Stop a turn:** Click **Stop** or close the browser tab to cancel the running model call immediately (its reservation is kept).
- **Turn everything off:** Set `[assistant] enabled = false` in **Settings → Assistant** or the configuration file. Active turns stop at their next step and open proposals are discarded. Note that `[agents] enabled = false` stops external MCP/agent tokens only, not the built-in assistant.
- **Common messages:**
  - *Assistant unavailable* — off, missing monthly cap or API key, witness/ephemeral/resolver-only node, viewer role while `viewers = false`, or remote chat off over WrenDNS Cloud.
  - *API key was refused (`401`/`403`)* — replace `assistant.anthropic_key` in **Settings → Assistant**; not retried.
  - *Out of date (`409 stale`)* — configuration changed after the card was created; select **Propose again**.
  - *Answer cut off (`max_tokens` or mid-stream)* — tool calls from the incomplete turn are not run; select **Continue**.
  - *Local allowance in use* — primary is unreachable; the node is spending its 10 % monthly fallback allowance.

See also [running.md](running.md#the-assistants-settings-and-key) and the configuration reference for `[assistant]` and `[api] assistant_remote_*`.
