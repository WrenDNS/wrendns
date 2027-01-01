<!-- SPDX-License-Identifier: Apache-2.0 -->
# WrenDNS Companion Contract v1 — Conformance Stub & Test Suite

Zero-dependency Node.js conformance stub and test suite for **WrenDNS Companion Contract v1** (`REQ: API-906`, `ADR-1121`, `docs/companions/contract-v1.md`).

Licensed under the [Apache License, Version 2.0](LICENSE), like the contract. You may copy it into your own companion's tests.

## Running the Conformance Suite

```bash
node tools/companion-conformance/test.mjs
```

This runs:
- **AC 1 — JSON Schema validation:** validates all 12 schemas in `docs/companions/schemas/` against valid examples, invalid edge cases, and live JSON responses from the conformance stub.
- **AC 2 — Ticket & Assertion test vectors:** verifies all 45 deterministic ticket vectors in `docs/companions/vectors/ticket-vectors.json` (checks 1–11 in normative order) through live HTTPS `POST /.well-known/wrendns-companion/v1/handoff` calls, plus the 8 Stage 2 assertion vectors in `docs/companions/vectors/assertion-vectors.json`.
- **AC 2a — Companion endpoints & P1/P2/P4/P5/poll rules:** tests every endpoint of §7.14.3, non-literal encoded path refusal (`404`), plain-HTTP rejection (`404`), P1 `LocalChoice` pending replacement (`replace_local`, `keep_local`, `nothing_pending`, local session preservation on failed/late tickets), `ended` / disable / removal / 15-minute `poll_failing` invalidating confirms, tickets in flight, and pending step-ups, tab step-up action binding from the pending record, 30-minute `__Host-wrendns_companion_pre` cookie & late tab `presession_expired` with `route`/`return`, `GET session` Origin/Sec-Fetch-Site rules, `GET launch?step_up=1` refusal, `WrenDNS-Embedded` / `WrenDNS-Sid` `409 local_session` & `session_changed`, ignoring unprefixed cookies on HTTPS, `Sec-Fetch-Dest: iframe` `303` redirect to `embed` with local session, ended-sessions polling (`more: true`, `cursor_expired`), P4 tenant rules, per-member key merging, strict-majority `Self`/member updates, token rotation, pre-session rate/binding limits, and `POST callback` validation & headers.
- **Sections 17 and 17.8:** the code, the signed calls and the new key of `docs/companions/vectors/name-grant-vectors.json`, and the one form of the certificate request.
- **Section 18:** the node facts schema against the samples in `docs/companions/vectors/node-facts-samples.json` and invalid answers, the call on the stub node (`node-stub.mjs`) with its answers `200`, `403` and `404`, and what a companion may treat as expected (`expected` in `verifier.mjs`).
- **Section 20:** the edge facts schema against the samples in `docs/companions/vectors/edge-facts-samples.json` and invalid answers, and the call on the stub node.
- **Sections 6.1 and 6.2:** the check that `node` in an answer is the member called, with the next origin tried otherwise (`callMember`), and a refused token judged by all members: the tie, unreachable members, no new sign-ins from the refusing member, the 15-minute rule for its sessions, the 10 minutes of patience after a pulled token, what counts as accepting, the last word that outlives one missed round, and the later try with the same token (`judgeToken`, `recheckToken`).
- **AC 3 — Reference helper end-to-end:** executes `docs/companions/wrendns-companion.js` (`startEmbed`, `connectApp`, `startCallback`, `applyTheme`, `checkRoute`, `isEmbedded`) against the live HTTPS conformance stub server.

## Files

| File | Purpose |
|---|---|
| `stub.mjs` | Reusable HTTPS companion server (`createCompanionStub`) for unit and Playwright tests |
| `node-stub.mjs` | A small node that answers `self/node-facts` as section 18 says, or not at all like an older one |
| `verifier.mjs` | Normative 11-step ticket verifier, pre-session/P1/P2/P4/poll state machine, and key/Self merger |
| `validate.mjs` | Zero-dependency JSON Schema Draft 2020-12 validator |
| `certs.mjs` | Runtime P-256 test CA and leaf certificate generator |
| `gen-vectors.mjs` | Deterministic Ed25519 generator for `docs/companions/vectors/*.json` |
| `test.mjs` | Full conformance test runner |
