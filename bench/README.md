# bench/ — performance harness (NFR-001, `spec/09` §2)

```sh
make bench-smoke                 # cache-hot + miss-heavy, one run each (~40 s)
make bench-full                  # every available corpus, 3 runs, 25/50/75% load points
make bench-transports            # cache-hot over UDP, TCP, DoT, and DoH (T9.13)
bench/run.sh smoke --baseline bench/results/<main>.json   # fail on > 5% regression
python3 bench/bench.py compare base.json new.json         # compare two result files
bench/run.sh smoke --target 192.0.2.53:53                 # bench any running DNS server
```

Requires `dnsperf` (DNS-OARC, `apt install dnsperf`) and Python 3.10+ (standard library only). The DoH runs need `h2load` (`apt install nghttp2-client`, or `H2LOAD=/path/to/h2load`) and `openssl` for the throwaway certificate; without h2load they're skipped.

## What a run does
1. Generates the corpora with `corpus.py` from fixed seeds into `bench/corpora/` (git-ignored;
   the same seed always yields the same file, and its SHA-256 is recorded in the results).
2. Starts `stub_upstream.py` on `127.0.0.1:5301`: a fake authoritative server that answers
   A/AAAA with deterministic addresses from the RFC 2544/5180 benchmarking ranges (TTL 3600)
   and everything else with NODATA + SOA. `--upstream-delay-ms 20` stands in for netem.
3. Starts `wrendns run` (the `bench-fast` profile, thin LTO) on `127.0.0.1:5300` with 4
   workers and waits for `/readyz`.
4. For each corpus: a warmup run, a saturating dnsperf run (throughput), then fixed-rate runs at
   a share of that maximum (latency; `00 §5` gates p99 at 50% load). Saturated latency is
   mostly queueing inside dnsperf and the socket buffers, so don't read it as server latency.
5. Writes `bench/results/<UTC timestamp>-<mode>.json` and fails on > 1% loss or, with
   `--baseline`, on a qps drop or p99@50% rise beyond `--tolerance` (default 5%).

## Corpora
| Corpus | Status | Shape |
|---|---|---|
| `cache-hot` | ready | 10k names, Zipf s=1.0, 62% A / 30% AAAA / 8% HTTPS |
| `miss-heavy` | ready | unique names, each sent once at a fixed 2000 qps (upstream path latency) |
| `blocked` | needs lists | names sampled from `bench/lists/*.txt` (plain or hosts format) |
| `realistic-home` | needs lists | home mix: Zipf cache-hot names, blocked names, and unique misses |
| `device-names` | ready | Zipf s=1.0 over `dev-0.home.arpa` … `dev-{N-1}.home.arpa`: 90% A, 10% their PTRs under `77.10.in-addr.arpa`; N from `--devices` (default 1000) |

`bench/lists/` holds the fixed blocklist snapshot (HaGeZi Pro + OISD big + StevenBlack). It's a
downloaded artifact, not in git.

## Feature off vs on: device names in DNS (DNS-023)
`--devices N` turns on device names in DNS (`spec/03`, T22.1) for the run: the generated server config gets `[local] device_domain = "home.arpa"` and N named devices with one address each (`dev-{i}` at `10.77.{i // 250}.{i % 250 + 1}`, at most 64,000), so the device-name table holds N A records and N PTRs. The table is built off the query path (at start, then every 10 s), so before measuring the harness waits until the last device's A and PTR answer (60 s at most) and records `devices_ready_s` in `server`. `params.devices` records N (0 = off).

`--no-device-domain` writes the same N named devices but leaves `device_domain` unset, so the feature is off and nothing else changes: a home that uses device names has its devices named either way, so that is the fair "before" (a plain run would also leave out the bigger client table).

```sh
# What the table costs everything else: the same smoke corpora, off then on, same clients.
bench/run.sh smoke --devices 1000 --no-device-domain --out bench/results/devices-off
bench/run.sh smoke --devices 1000 --out bench/results/devices-on
python3 bench/bench.py compare bench/results/devices-off/*-smoke.json bench/results/devices-on/*-smoke.json

# Answering the device names themselves: the device-names corpus, off (they go upstream) then on.
bench/run.sh smoke --corpus device-names --devices 1000 --no-device-domain --out bench/results/names-off
bench/run.sh smoke --corpus device-names --devices 1000 --out bench/results/names-on
```

The `device-names` corpus uses the same N as `--devices` (without it, its default 1000, so the off and on runs send the same file; the SHA-256 in the results shows it). Off, the A queries go to the stub upstream once and then come from the cache, and the PTRs get the private-reverse NXDOMAIN (RFC 6303, `[special]`); on, both are authoritative answers from the table. The wait checks the answers themselves (the last device's address, and its name back from the PTR), not only NOERROR, so it can't pass on upstream answers. Compare runs with the same N only: `compare` matches by corpus name, warns when a corpus's SHA-256 differs between the two files, and notes when `devices`, `device_domain` or `extra` differ. One pair on a shared machine is noise; alternate off and on for a few rounds, as T21.1 did. With `--target`, `--devices` only sizes the corpus (the external server's configuration is its own).

`--extra` appends any TOML to the generated config (`\n` between lines), as in `memprobe.py`, for other features: `--extra '[telemetry.qlog]\nenabled = false'`. It goes last, after the generated `[[client]]` and `[[rule]]` tables, so start it with a table header: bare keys would land in the last of those. With `--devices`, a `[local]` table in it is refused (TOML allows one); use `--no-device-domain` and put `device_domain = "home.arpa"` in your own `[local]` (the harness still waits for the table then).

## Swap under load (T2.7)
`bench.py swap` checks that a filter recompile doesn't disturb queries. It starts the server with the lists in `bench/lists/*.txt` plus a small `swap.txt`, then runs the `realistic-home` corpus at a fixed rate (`--rate`, default 20k qps) in pairs of windows: a quiet one, and one where a recompile is triggered `--at` seconds in. The order alternates each round to cancel drift. `--trigger list` (default) rewrites `swap.txt` and sends `SIGUSR1`; `--trigger reload` adds an inline list and sends `SIGHUP`. It fails if the median p99 over rounds rises more than `--max-regression` (10%), or on any lost query, SERVFAIL, or server exit. The server log is saved as `swap-server.log` in `--out`. `--compile-threads` overrides `[filter] compile_threads`.

```sh
python3 bench/bench.py swap --rounds 10 --rate 20000
```
Run it on a machine with spare cores (the homelab, not the Pi). Quiet-window p99 varies a lot between rounds on a shared host, so use at least 8 rounds.

## Transports (T9.13)
`bench/run.sh transports` runs the cache-hot corpus over each transport against one node that also listens for DoT (5853) and DoH (5443) with a throwaway self-signed certificate. Results are labeled `cache-hot`, `cache-hot/tcp`, `cache-hot/dot`, `cache-hot/doh`; `--transport` picks some (`--transport dot --transport doh`), and works with any mode.

- UDP, TCP, and DoT come from dnsperf (`-m tcp|dot`). Its second histogram for stream transports (connection setup) is left out of the percentiles.
- DoH comes from h2load, with the corpus as RFC 8484 GET URLs (`?dns=`, ID 0), `outstanding / clients` streams per connection, and percentiles from its per-request log. dnsperf's own DoH client managed only a few dozen queries a second here (about 40 ms each even one at a time, while curl got 175 µs from the same listener), so it measured the client, not the server. h2load reports HTTP statuses, not DNS rcodes.
- A run on one machine (WSL, 8 threads, loopback, 2026-10-06): UDP 199k qps, TCP 229k, DoT 92k, DoH 148k, all without loss; p99 at 50% load 0.9, 2.7, 3.0, and 2.6 ms. The load generators share the CPU with the server, so compare transports within a run, not with other machines. A home network's few hundred queries a second are far below any of these.

## The v1.0 gate (T10.1)
`bench/gate.py` measures the `spec/00` §5 gates one machine can: idle RSS, cache-hit throughput and p99 at 50 %, telemetry loss at 75 %, blocked-answer p99 and RSS with 1,000,000 blocked names and 100,000 cache entries, cold start with the snapshot on disk, 2,000,000-name compile and recompile, and the published image's size. The server runs on `--server-cpus` (default 0-3) and dnsperf on `--client-cpus` (4-7) so they don't share a core. It writes `bench/results/<UTC>-gate.json` and prints a Markdown table; `docs/v1-gate.md` keeps the latest results with the gates measured elsewhere.

```sh
python3 bench/gate.py --duration 20
python3 bench/gate.py --dhcp-only   # DHCP-on idle + 16,384-lease (/18) RSS, fsync & rewrite gate (AC8)
```
Same-host tail latency isn't trustworthy (the client's scheduling shows up in its p99); the latency gates need the load generator on separate hardware.

## DHCP flood vs DNS latency (T51.3 AC7)
`bench/dhcp_flood.py` (`make bench-dhcp-flood`) drives line-rate DHCPv4 `DISCOVER`, `REQUEST` (rotating MACs) and malformed packets against the DHCP UDP port while running alternating quiet and flood `cache-hot` DNS windows via `dnsperf`. It verifies zero DNS loss, zero `SERVFAIL`, and unchanged DNS p50/p99 latency under the flood (CLU-004).

dnsperf runs here on one core, so it sleeps between queries (`-O qps-threshold-wait=1`). By default its sending thread spins, which keeps its receiving thread off that core: the latency it then reports is its own waiting. Compared with packet timestamps on the same run, the spinning client reported a p99 of 1.9 to 2.6 ms where the node's was about 0.1 ms: more than the effect this check looks for, so a good node could fail. With the sleeping client a good node passes every time, and one whose DHCP thread runs at normal priority fails every time (flood p99 about 0.7 ms against 0.15). Results from before this change are not comparable.

**The verdict** (`bench/flood_verdict.py`; the v4 and DHCPv6 floods and `--check-10k-names`). For p50 and p99, the number is the median over the rounds of the difference inside one round (flood minus quiet, or 10,000 names minus none). It is slow when it is above both `--max-regression` (25 % in CI, of the median quiet value) and `--min-abs-us` (25 µs). A slow comparison runs once more, and the rounds of both are judged together. A lost answer or a `SERVFAIL` fails at once. The control windows are printed beside the numbers and do not decide. CI shares its machines, so a slowdown near the limit is not always caught: in a replay of recorded CI rounds with a delay added to the flood windows, +30 µs failed in about 87 % of trials, +40 µs in 94 % and +60 µs in 97 %.

```sh
make bench-dhcp-flood
```

## Traffic flows spike (M48 E0, T48.1, ADR-1169)
`bench/flow_spike.py` generates synthetic NetFlow v9 and IPFIX captures, runs the standalone `wrendns-flows` worker pinned to CPU 0 (replayer on CPU 1 when `taskset` is available), and reports steady `VmRSS`, peak `VmHWM`, single-core CPU%, UDP loss, SQLite flush latency, and DB size at 1,000 and 10,000 flows/s, the 65,536-conversation cap, privacy levels 0–2, 1:100 sampling, and an unpaced ceiling burst.

```sh
cargo build --profile bench-fast -p wrendns-flows
python3 bench/flow_spike.py --bin target/bench-fast/wrendns-flows
```

## Where memory goes (T10.2)
`bench/memprobe.py` starts the server like `gate.py` and prints RSS split by mapping (heap, the binary's own pages, mapped files, stacks) next to the server's counters (cache bytes and entries, lookup index bytes), idle and with `--names` blocked names and `--fill` cache entries. `--extra` appends config (`'[telemetry.qlog]\nenabled = false'`) to see what a feature costs; `--bin` measures another build, such as a release binary. `cargo test --release -p wrendns-cache --test footprint -- --nocapture` reports the cache's own heap per entry.

`bench/heapprof.py` finds which code holds the heap: build with the development-only `dhat-heap` feature (and symbols), and it sends `--fill` unique names, stops the server cleanly, and prints the allocation sites holding the most at the heap's peak, by their first WrenDNS frames.

```sh
CARGO_PROFILE_BENCH_FAST_STRIP=false CARGO_PROFILE_BENCH_FAST_DEBUG=1 CARGO_TARGET_DIR=target/heapprof \
  cargo build --profile bench-fast -p wrendns --features dhat-heap
python3 bench/heapprof.py --bin "$PWD/target/heapprof/bench-fast/wrendns" --fill 100000
```

## Sustained load with telemetry (T3.1)
`bench.py sustain` runs one corpus at a fixed rate (`--rate`, default 100k qps) for `--duration` seconds (default 60). It passes only if `wrendns_telemetry_dropped_total` doesn't move, no query is lost, and the event count covers every answered query. It prints a JSON summary (qps, latency, queries, events, drops, RSS) on stdout.

```sh
python3 bench/bench.py sustain --rate 100000 --duration 60
```
The load generator needs spare cores beyond the server's workers; run it on the homelab, not the Pi.

## Results JSON (schema 1)
Top level: `mode`, `started`, `git` (rev, dirty), `host` (cpu, cores, arch, kernel, `bind_ms`), `tools`,
`params` (including `devices`, `device_domain` and `extra`), `server` (version, workers, `ready_ms`, `idle_rss_kib`,
`peak_rss_kib`, `devices_ready_s`), `runs[]`, and
`summary` (per-corpus medians). Each run has `qps`, `sent/completed/lost`, `loss_pct`, `rcodes`,
`latency_us` (avg/min/max/stddev/p50/p90/p99/p999, from dnsperf's latency histogram, upper bucket
edge), server `rss_kib`/`peak_rss_kib`/`cpu_pct`, and `at_load.{25,50,75}`.

## Regex quick rules (T58.3)
`--regex-rules N` loads N regex quick rules (`match = "regex"`, alternating device, group and everyone scopes) that match no name of the corpora, so every query pays the set scan and none short-circuits on a match; `--quick-rules N` is the same for name rules. The A/B is the same server off and on, alternated for a few rounds:
```sh
bench/run.sh smoke --corpus cache-hot --out bench/results/regex-off
bench/run.sh smoke --corpus cache-hot --regex-rules 200 --out bench/results/regex-on
python3 bench/bench.py compare bench/results/regex-off/*-smoke.json bench/results/regex-on/*-smoke.json
```
`--warmup SECONDS` overrides the mode's warmup (where every cache miss costs a 10 ms bind, fill the cache first, slowly: see below). The per-decision cost is also measured without the network: `cargo test --release -p wrendns-policy regex_cost -- --ignored --nocapture`.

## Reading the numbers
Running dnsperf on the same machine as the server shares CPUs and caches. Those numbers are fine
for comparing commits on one machine. Release gates (`00 §5`) need the load generator on separate
hardware, as in the `09` hardware matrix. Only numbers from this harness may be quoted in the
README or the site (`09` §3).

Don't bench inside Docker Desktop (or a container on its VM). There every `bind()` takes about
10 ms, one at a time (measured on its WSL 2 kernel; probably its port forwarding, which watches
binds), and the server binds a fresh socket
for each UDP upstream query (a random source port, RFC 5452). Cache misses then top out near 100
a second: `miss-heavy` loses queries, warmup can't fill the cache, and cold names come back
late or SERVFAIL, whatever the server does. Cache hits and locally answered names (blocked, device names)
are unaffected. The harness measures one bind at start (`host.bind_ms`) and warns above 1 ms.

Not yet: `resperf` ramp for max qps at < 1% loss, cgroup `memory.peak`, `flamethrower` for DoT/DoH,
the `compare/` stack (Pi-hole, Technitium), and the Pi 4 runner.
