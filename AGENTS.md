# AGENTS.md — Instructions for the implementing agent

You are building **WrenDNS**, a filtering, encrypted, observable, clustered DNS resolver, from the specification in this repository. The spec is the source of truth. Read in this order before writing code:
1. `EXECUTIVE-SUMMARY.md` (why), `docs/analysis.md` (what we learned from Pi-hole/Technitium)
2. `spec/00-overview.md` → `spec/01-requirements.md` (the contract) → `spec/11-decisions.md` (ADRs)
3. The section spec for your current task, then `spec/10-roadmap-and-tasks.md`.

## Ground rules
1. **Spec-driven.** Work task by task in the order in `spec/10`. Before starting a task, restate its requirement IDs and acceptance criteria. When done, tick its box and note anything deferred.
2. **Traceability.** Reference requirement IDs in code comments at the implementation site (`// REQ: FLT-003`), in test names (`flt_003_...`), and in commit messages (`feat(filter): FST snapshot compiler [FLT-003]`).
3. **Spec gaps or conflicts:** do not silently invent behavior. Choose the most conservative option consistent with the ADRs, record it as a new ADR in `spec/11-decisions.md` with status `Proposed`, and list it in your end-of-task report for the owner.
4. **Performance is a feature.** Never add allocation, locking, or I/O to the hot path (`02 §3`) without a benchmark proving it's within budget. Run `make bench-smoke` before finishing any task that touches `wrendns-proto`, `wrendns-net`, `wrendns-cache`, `wrendns-filter`, `wrendns-policy`, or `wrendns-telemetry`.
5. **DNS never depends on anything else.** Telemetry, storage, API, and cluster failures must not affect query answering (`02 §8`, CLU-004).
6. **Clean room.** Do not copy code from Pi-hole (EUPL-1.2), Technitium (GPL-3.0), AdGuard Home (GPL-3.0), or any copyleft source. Using their *public docs/RFCs/data formats* (e.g., reading Pi-hole's `gravity.db` schema for the importer) is fine. Permissively licensed crates are fine after a `cargo-deny` check. GPL code would be licence-compatible with the AGPL but would break the commercial licence, so it stays out too (ADR-1033). New source files carry `SPDX-License-Identifier: AGPL-3.0-or-later` (`scripts/check-spdx.py`).
7. **Safety.** `unsafe` is only allowed in `wrendns-net`, and each use needs a `// SAFETY:` justification. No `unwrap()`/`expect()` on runtime paths.
8. **Dependencies.** Prefer the crates listed in `02 §7`. Adding a new runtime dependency requires a one-line justification in the PR and must not push the image past 27 MiB (this fork's gate, ADR-1233; upstream's is 15 MiB). Report every task's image delta.
9. **Releases** follow `docs/releasing.md`: run the **release** workflow (it checks, tags, publishes and verifies; `main` then moves to the next version through `deploy/release/bump.sh` and a pull request). Don't tag or bump versions by hand unless that page says to.
10. **Done means:** the acceptance criteria pass in CI; clippy is clean; docs updated (`docs/` user docs for any user-visible behavior, and the matching `site/` page once the site exists, DOC-006); OpenAPI regenerated if the API changed; the roadmap checkbox is ticked.

## Repository layout (target)
```
crates/wrendns-*/        # see spec/02 §2
crates/wrendns/          # binary
ui/                    # Svelte app
deploy/helm/wrendns/     # Helm chart
deploy/compose/        # Pi / Docker Compose bundles
deploy/systemd/        # native unit + install.sh
deploy/grafana/        # dashboards
presets/               # upstreams.toml, safesearch.toml, services/*.toml, oui.txt, bigrams.bin
bench/                 # harness, corpora, compare/
docs/                  # user docs + analysis
site/                  # the project site on wrendns.com (ADR-012, ADR-1030)
spec/                  # this specification
```

## Owner priorities (for tie-breaking)
Performance > lightweight footprint > observability > Kubernetes + Pi deployability > clustering/HA with a single management plane > protocol breadth > UI polish. Auth = local users (basic) + OIDC; **no LDAP**. Every new API operation must be agent-ready (AGT-001..005) and, where it fits the catalog, exposed as an MCP tool (`spec/13`).

## graphify (optional, local)

A knowledge graph of this repository can be built locally with graphify (`/graphify`). It is written to `graphify-out/`, which is ignored and never committed, so it exists only where someone has built it.

When `graphify-out/graph.json` exists:
- The reading order at the top of this file still comes first. After it, for a question about the code, run `graphify query "<question>"` before the first grep, search or source-file read, and put this rule in the prompt of every subagent that explores code. Read raw files only for lines the graph or an earlier read already located.
- Use `graphify path "<A>" "<B>"` for relationships, `graphify explain "<concept>"` for one concept, and `graphify section "<heading>"` to print the text under a Markdown heading.
- Read `graphify-out/GRAPH_REPORT.md` only for a broad architecture review, or when query, path and explain do not surface enough.
- Skip graphify only when the task is about stale or wrong graph output, or the owner says not to use it. The graph is a map, not a source of truth: the spec and the code win.
- After changing code, run `graphify update .` in the main checkout (AST only, no API cost). Worktrees under `.wt/` have no graph of their own.
