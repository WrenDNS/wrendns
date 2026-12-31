"""REQ: NFR-001, OBS-002 (`spec/00` §5) — the v1.0 release gates this machine can measure.

  python3 bench/gate.py                      # server on CPUs 0-3, dnsperf on 4-7
  python3 bench/gate.py --server-cpus 0-3 --client-cpus 4-7 --duration 20

Starts the stub upstream and a wrendns server (`bench-fast` build) pinned to `--server-cpus`,
drives it with dnsperf pinned to `--client-cpus`, and measures:

  1. idle RSS without lists, and start-to-ready;
  2. cache-hit throughput (median of 3 saturating runs) and p99 at 50 % of it;
  3. telemetry loss: drops and missing events over a fixed-rate run at 75 %;
  4. with 1,000,000 blocked names: blocked-answer p99 at 50 % of the blocked maximum, RSS with
     100,000 cache entries and telemetry on, and cold start with the snapshot on disk;
  5. with 2,000,000 names: first compile and a recompile (the default thread counts);
  6. the published image's compressed size per platform.

Writes `bench/results/<UTC>-gate.json` and prints a Markdown table (target, measured, status).
Gates that need other hardware (a Pi 4, the 4-core reference machine, a cluster) are listed
as not measured here; `docs/v1-gate.md` tracks them. Pinning the server and the load generator
to separate cores keeps them from sharing a core, but they still share the machine's caches
and memory bandwidth: these are dev-host numbers, not reference-hardware numbers (`09` §3).
"""

import argparse
import datetime
import json
import os
import pathlib
import random
import signal
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time

import bench
import corpus

HERE = bench.HERE
ROOT = bench.ROOT
URL = f"http://127.0.0.1:{bench.METRICS_PORT}"
TARGET = ("127.0.0.1", bench.DNS_PORT)
MIB = 1024


def pinned_dnsperf(cpus, tmp):
    """dnsperf on its own cores: a wrapper first on PATH (bench.dnsperf runs `dnsperf`)."""
    real = subprocess.run(["sh", "-c", "command -v dnsperf"], capture_output=True, text=True).stdout.strip()
    shim = pathlib.Path(tmp) / "bin"
    shim.mkdir()
    (shim / "dnsperf").write_text(f'#!/bin/sh\nexec taskset -c {cpus} {real} "$@"\n')
    (shim / "dnsperf").chmod(0o755)
    os.environ["PATH"] = f"{shim}:{os.environ['PATH']}"


def wait_blocked(names, proc, timeout=30.0):
    """REQ: NFR-001 (T10.4) — polls the DNS port every 5 ms, a different name of `names` each
    time (so an answer cached before the filter loaded can't hide it), until one is answered
    as blocked: NXDOMAIN, or an address outside the stub upstream's 198.18.0.0/15. Returns
    when, on the monotonic clock."""
    import socket
    import struct
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.2)
        for i, name in enumerate(names):
            if time.monotonic() > deadline:
                break
            if proc.poll() is not None:
                raise RuntimeError(f"server exited with {proc.returncode} before blocking")
            qid = i & 0xFFFF
            q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
            q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
            q += struct.pack(">HH", 1, 1)
            try:
                sock.sendto(q, TARGET)
                while True:
                    resp, _ = sock.recvfrom(4096)
                    if resp[:2] == q[:2]:
                        break
            except OSError:
                time.sleep(0.005)
                continue
            rcode = resp[3] & 0x0F
            ancount = struct.unpack(">H", resp[6:8])[0]
            if rcode == 3 or (rcode == 0 and ancount and resp[-4:-2] not in (b"\xc6\x12", b"\xc6\x13")):
                return time.monotonic()
            time.sleep(0.005)
    raise RuntimeError(f"no blocked answer after {timeout}s")


def blocked_names(n):
    """The first `n` unique names of the bench lists (deterministic: sorted files, file order)."""
    seen, out = set(), []
    for name in corpus.blocked_names(HERE / "lists"):
        if name not in seen:
            seen.add(name)
            out.append(name)
            if len(out) == n:
                break
    if len(out) < n:
        sys.exit(f"bench/lists/ has only {len(out)} unique names; {n} needed")
    return out


class Stack:
    """The stub upstream and a pinned server with one optional plain-names list."""

    def __init__(self, args, data_dir, names_file=None, extra_toml=""):
        self.args, self.data_dir = args, pathlib.Path(data_dir)
        self.cfg = self.data_dir / "wrendns.toml"
        lists = [names_file] if names_file else []
        text = bench.server_config(args.workers, data_dir, f"udp://127.0.0.1:{bench.STUB_PORT}", lists)
        if extra_toml:
            text = text + "\n" + extra_toml.strip() + "\n"
        self.cfg.write_text(text)
        self.stub = subprocess.Popen([sys.executable, str(HERE / "stub_upstream.py"), "--port", str(bench.STUB_PORT)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        bench.wait_port(bench.STUB_PORT)
        self.server = None

    def start(self):
        log = open(self.data_dir / "server.log", "a")
        t0 = time.monotonic()
        self.server = subprocess.Popen(["taskset", "-c", self.args.server_cpus, str(self.args.bin), "run", "-c",
                                        str(self.cfg)], stdout=log, stderr=subprocess.STDOUT,
                                       env=dict(os.environ, RUST_LOG="warn"))
        ready = bench.wait_ready(f"{URL}/readyz", self.server)
        return t0, ready

    def stop_server(self):
        bench.stop(self.server, "wrendns")

    def close(self):
        self.stop_server()
        bench.stop(self.stub, "stub upstream")

    def rss_mib(self):
        s = bench.proc_stats(self.server.pid) or {}
        return round((s.get("rss_kib") or 0) / MIB, 1), round((s.get("hwm_kib") or 0) / MIB, 1)


def own_mib(pid):
    """REQ: NFR-001 (ADR-1247) - the process's own data (anonymous memory), without the pages of its program that
    the kernel can drop. A missing figure is an error, so that the gate never passes on nothing."""
    for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("RssAnon:"):
            return round(int(line.split()[1]) / MIB, 1)
    raise RuntimeError(f"/proc/{pid}/status has no RssAnon")


def perf(datafile, seconds, args, **kw):
    return bench.measure(TARGET, datafile, seconds, threads=args.threads, clients=args.clients,
                         outstanding=args.outstanding, **kw)


def max_and_p99(datafile, args, label):
    """Median of 3 saturating runs, then p99 at 50 % of that rate."""
    perf(datafile, 5, args)  # warm the cache
    runs = [perf(datafile, args.duration, args) for _ in range(3)]
    qps = statistics.median(r["qps"] for r in runs)
    loss = max(r["loss_pct"] for r in runs)
    half = perf(datafile, args.duration, args, max_qps=int(qps / 2))
    print(f"{label}: {qps:,.0f} qps (max loss {loss}%), p99 at 50% {half['latency_us']['p99']} µs", file=sys.stderr)
    return {"qps": round(qps), "loss_pct": loss, "runs_qps": [round(r["qps"]) for r in runs],
            "p99_at_50_us": half["latency_us"]["p99"], "p50_at_50_us": half["latency_us"]["p50"],
            "loss_at_50_pct": half["loss_pct"]}


def telemetry_loss(datafile, rate, args):
    """OBS-002: counters and events under fixed-rate load; drops must stay 0."""
    names = ("wrendns_telemetry_events_total", "wrendns_telemetry_dropped_total", "wrendns_queries_total")
    before = [bench.metric_sum(f"{URL}/metrics", n) or 0 for n in names]
    run = perf(datafile, args.duration, args, max_qps=rate)
    time.sleep(0.5)
    after = [bench.metric_sum(f"{URL}/metrics", n) or 0 for n in names]
    events, dropped, queries = (a - b for a, b in zip(after, before))
    return {"rate": rate, "qps": round(run["qps"]), "loss_pct": run["loss_pct"], "queries": queries,
            "events": events, "dropped": dropped}


def write_lines(path, lines):
    path.write_text("\n".join(lines) + "\n")
    return path


def gate_size(tag):
    proc = subprocess.run([sys.executable, str(ROOT / "deploy/image/size.py"), "--remote", tag],
                          capture_output=True, text=True, timeout=120)
    return (proc.stdout + proc.stderr).strip()


# REQ: OPS-008, DNS-023, CLU-903 (T51.3 AC8, T51.5 AC6) — /18-equivalent (16,384 active named
# leases with `[local] device_domain`) DHCP gate case.
DHCP_18_EXTRA_TOML = """
[local]
device_domain = "home.arpa"

[dhcp]
enabled = true

[[dhcp.pool]]
name = "bench18"
network = "198.18.0.0/17"
range_start = "198.18.0.1"
range_end = "198.18.64.0"
router = "198.18.0.1"
lease_time_secs = 86400
mclt_secs = 900
listen_only_min_secs = 600
"""


def seed_dhcp_18_store(data_dir, count=16_384, owner_id=0):
    """Creates `data_dir/dhcp.db` with `count` active rows matching `wrendns-store/src/dhcp.rs`
    MIGRATION_1 (WAL, synchronous=FULL, secure_delete=ON), measures single-tx fsync latency and
    single-tx 16,384-row boot-clock rewrite latency."""
    db_path = pathlib.Path(data_dir) / "dhcp.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA secure_delete = ON")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE leases (
                addr INTEGER PRIMARY KEY, client_kind INTEGER, client BLOB, state INTEGER NOT NULL,
                e INTEGER NOT NULL, p INTEGER NOT NULL, mclt INTEGER NOT NULL, lease INTEGER NOT NULL,
                conflict_kind INTEGER, conflict BLOB, h INTEGER NOT NULL,
                g_owner INTEGER NOT NULL, g_id INTEGER NOT NULL, n INTEGER NOT NULL,
                o_epoch INTEGER NOT NULL, o_owner INTEGER NOT NULL, o_seq INTEGER NOT NULL, o_n INTEGER NOT NULL
            );
            CREATE TABLE hostnames (addr INTEGER PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE last_clients (
                addr INTEGER PRIMARY KEY, kind INTEGER NOT NULL, client BLOB NOT NULL, freed_at INTEGER NOT NULL
            );
            CREATE TABLE reuse (addr INTEGER PRIMARY KEY, until INTEGER NOT NULL);
            CREATE TABLE waits (
                tag TEXT NOT NULL, a INTEGER NOT NULL, b INTEGER NOT NULL, until INTEGER NOT NULL,
                PRIMARY KEY (tag, a, b)
            );
            CREATE TABLE chain (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL, id INTEGER NOT NULL,
                end_n INTEGER NOT NULL, superseded INTEGER NOT NULL, placeholder INTEGER NOT NULL,
                UNIQUE (owner, id)
            );
            CREATE TABLE observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, kind TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """
        )
        base_ip = (198 << 24) | (18 << 16)
        boot_ms = (
            max(1_000, int(time.clock_gettime(time.CLOCK_BOOTTIME) * 1000) - 10_000)
            if hasattr(time, "CLOCK_BOOTTIME")
            else 1_000
        )
        leases = []
        hosts = []
        for i in range(1, count + 1):
            addr = base_ip + i
            mac = bytes([0x02, 0x18, 0x00, (i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF])
            leases.append(
                (addr, 1, mac, 1, boot_ms + 86_400_000, boot_ms + 900_000, 900_000, 86_400_000,
                 None, None, 0, owner_id, 1, i, 1, owner_id, 1, i)
            )
            hosts.append((addr, f"host-{i:05d}"))
        with conn:
            conn.executemany(
                "INSERT INTO leases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", leases
            )
            conn.executemany("INSERT INTO hostnames VALUES (?,?)", hosts)
            conn.execute(
                "INSERT INTO chain (owner, id, end_n, superseded, placeholder) VALUES (?, 1, ?, 0, 0)",
                (owner_id, count),
            )
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('schema', '1')")
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('mark', ?)", (str(boot_ms),))

        # Measure single-transaction synchronous=FULL commit latency (50 updates).
        fsync_ms = []
        for k in range(50):
            next_n = count + 1 + k
            t0 = time.monotonic()
            with conn:
                conn.execute(
                    "UPDATE leases SET e = e + 1000, n = ?, o_n = ? WHERE addr = ?",
                    (next_n, next_n, base_ip + 1 + k),
                )
            fsync_ms.append((time.monotonic() - t0) * 1000.0)
        with conn:
            conn.execute(
                "UPDATE chain SET end_n = ? WHERE owner = ? AND id = 1",
                (count + 50, owner_id),
            )
        fsync_ms.sort()

        # Measure single-transaction boot-clock rewrite of all 16,384 rows.
        t0 = time.monotonic()
        with conn:
            conn.execute("UPDATE leases SET e = e + 5000, p = p + 5000")
            conn.execute("UPDATE reuse SET until = until + 5000")
            conn.execute("UPDATE waits SET until = until + 5000")
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('mark', ?)", (str(boot_ms + 5000),))
        rewrite_ms = (time.monotonic() - t0) * 1000.0
    finally:
        conn.close()
    os.chmod(db_path, 0o600)
    return {
        "rows": count,
        "db_kib": round(db_path.stat().st_size / 1024, 1),
        "fsync_p50_ms": round(statistics.median(fsync_ms), 2),
        "fsync_p99_ms": round(fsync_ms[min(len(fsync_ms) - 1, int(0.99 * len(fsync_ms)))], 2),
        "rewrite_16384_ms": round(rewrite_ms, 1),
    }


def _cluster_dhcp_toml(name, data_dir, dns_port, api_port, metrics_port, cluster_port, workers):
    return (
        f'config_version = 1\n'
        f'[node]\nname = "{name}"\ndata_dir = "{data_dir}"\nworkers = {workers}\n'
        f'[access]\nallowed_networks = ["127.0.0.0/8", "::1/128"]\n'
        f'[[listen]]\naddr = "127.0.0.1:{dns_port}"\nproto = "udp"\n'
        f'[api]\nlisten = "127.0.0.1:{api_port}"\n'
        f'[telemetry.metrics]\nlisten = "127.0.0.1:{metrics_port}"\n'
        f'[cluster]\nlisten = "127.0.0.1:{cluster_port}"\n'
        f'[[upstream]]\nname = "stub"\nurl = "udp://127.0.0.1:25429"\n'
        f'[[upstream_group]]\nname = "default"\nmembers = ["stub"]\n'
        + DHCP_18_EXTRA_TOML
    )


def _sqlite_lease_count(db_path):
    if not db_path.exists():
        return 0
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        try:
            row = conn.execute("SELECT COUNT(*) FROM leases").fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()
    except sqlite3.Error:
        return 0


def run_dhcp_18_replication_case(args, tmp_root, settle_secs=20):
    """REQ: CLU-903 (T51.6 AC8) — 2-node clustered full /18 (16,384 active leases) live pull
    replication over mTLS, measuring catch-up duration and settled RSS on both primary and standby
    against ADR-1031's <= 128 MiB budget."""
    root = pathlib.Path(tmp_root) / "dhcp_18_replicated"
    d_p = root / "primary"
    d_s = root / "standby"
    d_p.mkdir(parents=True)
    d_s.mkdir(parents=True)
    p_cfg = root / "primary.toml"
    s_cfg = root / "standby.toml"
    p_cfg.write_text(_cluster_dhcp_toml("primary", d_p, 25421, 28121, 29121, 28561, args.workers))
    s_cfg.write_text(_cluster_dhcp_toml("standby", d_s, 25422, 28122, 29122, 28562, args.workers))

    subprocess.run(
        [args.bin, "cluster", "init", "--name", "repl18", "--advertise", "https://127.0.0.1:28561", "-c", str(p_cfg)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    tok = subprocess.run(
        [args.bin, "cluster", "token", "create", "--ttl", "10m", "--eligible", "-c", str(p_cfg)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ).stdout.strip().splitlines()[-1].strip()

    # Seed primary with 16,384 leases (generation owner 9999 so standby pulls all 16,384 rows).
    seed_dhcp_18_store(d_p, 16_384, owner_id=9999)

    p_proc = s_proc = None
    p_log = open(root / "primary.log", "w")
    s_log = open(root / "standby.log", "w")
    try:
        p_proc = subprocess.Popen(
            [args.bin, "run", "-c", str(p_cfg)],
            stdout=p_log, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG="warn"),
        )
        bench.wait_ready("http://127.0.0.1:29121/readyz", p_proc)

        joined = False
        for _ in range(40):
            r = subprocess.run(
                [args.bin, "cluster", "join", tok, "--site", "standby", "--eligible",
                 "--advertise", "https://127.0.0.1:28562", "-c", str(s_cfg)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            if r.returncode == 0:
                joined = True
                break
            time.sleep(0.25)
        if not joined:
            raise RuntimeError("standby failed to join /18 replication cluster")

        # Mark standby as a clean first start so both primary and standby settle and latch `checked`.
        (d_s / "dhcp-first-start").write_text("first-start\n")
        t0 = time.monotonic()
        s_proc = subprocess.Popen(
            [args.bin, "run", "-c", str(s_cfg)],
            stdout=s_log, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG="warn"),
        )
        bench.wait_ready("http://127.0.0.1:29122/readyz", s_proc)

        s_db = d_s / "dhcp.db"
        deadline = time.monotonic() + 90.0
        replicated = 0
        while time.monotonic() < deadline:
            if s_proc.poll() is not None:
                raise RuntimeError(f"standby exited early ({s_proc.returncode})")
            replicated = _sqlite_lease_count(s_db)
            if replicated >= 16_384:
                break
            time.sleep(0.25)
        if replicated < 16_384:
            p_log.flush()
            s_log.flush()
            p_tail = (root / "primary.log").read_text(errors="replace")[-1500:]
            s_tail = (root / "standby.log").read_text(errors="replace")[-1500:]
            raise RuntimeError(
                f"standby replicated only {replicated}/16384 leases in 90s\n"
                f"--- primary.log ---\n{p_tail}\n--- standby.log ---\n{s_tail}"
            )
        catchup_ms = round((time.monotonic() - t0) * 1000.0, 1)

        # Confirm standby's DHCP store latched checked (wrendns_dhcp_store_unchecked == 0).
        checked_deadline = time.monotonic() + 20.0
        unchecked = 1.0
        while time.monotonic() < checked_deadline:
            v = bench.metric("http://127.0.0.1:29122/metrics", "wrendns_dhcp_store_unchecked")
            if v is not None and v == 0.0:
                unchecked = v
                break
            time.sleep(0.25)

        time.sleep(settle_secs)
        p_st = bench.proc_stats(p_proc.pid) or {}
        s_st = bench.proc_stats(s_proc.pid) or {}
        return {
            "repl_leases": replicated,
            "repl_catchup_ms": catchup_ms,
            "repl_standby_checked": unchecked == 0.0,
            "repl_primary_rss_mib": round((p_st.get("rss_kib") or 0) / MIB, 1),
            "repl_primary_peak_mib": round((p_st.get("hwm_kib") or 0) / MIB, 1),
            "repl_standby_rss_mib": round((s_st.get("rss_kib") or 0) / MIB, 1),
            "repl_standby_peak_mib": round((s_st.get("hwm_kib") or 0) / MIB, 1),
        }
    finally:
        bench.stop(s_proc, "standby")
        bench.stop(p_proc, "primary")
        p_log.close()
        s_log.close()


# REQ: NFR-001 (ADR-1247) - the idle gates, and how long a node runs before they are read: its own data, and all
# that is resident in the build that CI tests. That build is larger than the published one, whose goal is 40 MiB.
IDLE_OWN_MIB = 16
IDLE_RSS_MIB = 48
IDLE_SETTLE_SECS = 180


def run_dhcp_18_case(args, tmp_root):
    """REQ: OPS-008, CLU-903 (T51.3 AC8, T51.6 AC8) — measures DHCP-off baseline idle RSS, DHCP-on
    idle RSS (<= 48 MiB, of it own data <= 16 MiB, ADR-1247), standalone full /18 leased (16,384 active rows) RSS (<= 128 MiB),
    and 2-node clustered /18 replication RSS (<= 128 MiB), plus fsync and rewrite."""
    settle_secs = 20
    # Idle is what a node settles at: background jobs bring code back in for a few minutes (ADR-1247).
    idle_settle_secs = IDLE_SETTLE_SECS

    d_off = pathlib.Path(tmp_root) / "dhcp_off_idle"
    d_off.mkdir()
    st_off = Stack(args, d_off)
    try:
        st_off.start()
        time.sleep(idle_settle_secs)
        baseline_idle_rss, baseline_idle_hwm = st_off.rss_mib()
    finally:
        st_off.close()

    d_idle = pathlib.Path(tmp_root) / "dhcp_idle"
    d_idle.mkdir()
    st_idle = Stack(args, d_idle, extra_toml=DHCP_18_EXTRA_TOML)
    try:
        t0, ready = st_idle.start()
        idle_ready_ms = round((ready - t0) * 1000, 1)
        time.sleep(idle_settle_secs)
        idle_rss, idle_hwm = st_idle.rss_mib()
        idle_own = own_mib(st_idle.server.pid)
    finally:
        st_idle.close()

    d_18 = pathlib.Path(tmp_root) / "dhcp_18_leased"
    d_18.mkdir()
    store_stats = seed_dhcp_18_store(d_18, 16_384)
    st_18 = Stack(args, d_18, extra_toml=DHCP_18_EXTRA_TOML)
    try:
        t0, ready = st_18.start()
        loaded_ready_ms = round((ready - t0) * 1000, 1)
        time.sleep(settle_secs)
        loaded_rss, loaded_hwm = st_18.rss_mib()
    finally:
        st_18.close()

    repl_stats = run_dhcp_18_replication_case(args, tmp_root, settle_secs=settle_secs)

    res = {
        "baseline_idle_rss_mib": baseline_idle_rss,
        "baseline_idle_peak_mib": baseline_idle_hwm,
        "idle_rss_mib": idle_rss,
        "idle_own_mib": idle_own,
        "idle_peak_mib": idle_hwm,
        "dhcp_idle_delta_mib": round(idle_rss - baseline_idle_rss, 1),
        "idle_ready_ms": idle_ready_ms,
        "loaded_rss_mib": loaded_rss,
        "loaded_peak_mib": loaded_hwm,
        "dhcp_16k_delta_mib": round(loaded_rss - idle_rss, 1),
        "loaded_ready_ms": loaded_ready_ms,
        **store_stats,
        **repl_stats,
    }
    print(
        f"dhcp_18_leased (idle after {idle_settle_secs}s, loaded after {settle_secs}s): baseline off idle {baseline_idle_rss} MiB, "
        f"DHCP-on idle {idle_rss} MiB (delta {res['dhcp_idle_delta_mib']:+.1f} MiB, gate <= {IDLE_RSS_MIB}; own data {idle_own} MiB, gate <= {IDLE_OWN_MIB}), "
        f"16,384-row RSS {loaded_rss} MiB (delta {res['dhcp_16k_delta_mib']:+.1f} MiB, peak {loaded_hwm}, "
        f"gate <= 128), cluster /18 repl primary={repl_stats['repl_primary_rss_mib']} MiB "
        f"standby={repl_stats['repl_standby_rss_mib']} MiB (catchup={repl_stats['repl_catchup_ms']} ms, "
        f"checked={repl_stats['repl_standby_checked']}, gate <= 128), "
        f"fsync p50={store_stats['fsync_p50_ms']} ms p99={store_stats['fsync_p99_ms']} ms, "
        f"16k rewrite={store_stats['rewrite_16384_ms']} ms",
        file=sys.stderr,
    )
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", default=str(ROOT / "target/bench-fast/wrendns"))
    ap.add_argument("--server-cpus", default="0-3")
    ap.add_argument("--client-cpus", default="4-7")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--clients", type=int, default=8)
    ap.add_argument("--outstanding", type=int, default=200)
    ap.add_argument("--duration", type=int, default=20, help="seconds per measured run")
    ap.add_argument("--image", default="ghcr.io/wrendns/wrendns:latest")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--dhcp-only", action="store_true", help="run only the dhcp_18_leased RSS/fsync/rewrite gate")
    args = ap.parse_args()

    tmp = tempfile.TemporaryDirectory(prefix="wrendns-gate-")
    if args.dhcp_only:
        try:
            d18 = run_dhcp_18_case(args, tmp.name)
        finally:
            tmp.cleanup()
        print(json.dumps({"dhcp_18_leased": d18}, indent=2))
        if (
            d18["idle_rss_mib"] > IDLE_RSS_MIB
            or d18["idle_own_mib"] > IDLE_OWN_MIB
            or d18["loaded_rss_mib"] > 128
            or d18["repl_primary_rss_mib"] > 128
            or d18["repl_standby_rss_mib"] > 128
            or not d18["repl_standby_checked"]
        ):
            sys.exit(
                f"DHCP memory/replication gate exceeded (idle={d18['idle_rss_mib']} MiB <= {IDLE_RSS_MIB}, "
                f"idle own data={d18['idle_own_mib']} MiB <= {IDLE_OWN_MIB}, "
                f"loaded={d18['loaded_rss_mib']} MiB <= 128, "
                f"repl_primary={d18['repl_primary_rss_mib']} MiB <= 128, "
                f"repl_standby={d18['repl_standby_rss_mib']} MiB <= 128, "
                f"checked={d18['repl_standby_checked']})"
            )
        return
    pinned_dnsperf(args.client_cpus, tmp.name)
    corpora = HERE / "corpora"
    hot, _ = corpus.generate("cache-hot", corpora)
    miss, _ = corpus.generate("miss-heavy", corpora)
    r = {"schema": 1, "mode": "gate", "started": datetime.datetime.now(datetime.timezone.utc).isoformat(),
         "git": bench.git_info(), "host": bench.host_info(), "bin": bench.tool_version([args.bin, "--version"]),
         "params": {k: getattr(args, k) for k in ("server_cpus", "client_cpus", "workers", "threads", "clients",
                                                    "outstanding", "duration")}}

    # 1-3: no lists.
    d = pathlib.Path(tmp.name) / "plain"
    d.mkdir()
    st = Stack(args, d)
    try:
        t0, ready = st.start()
        r["ready_ms_no_lists"] = round((ready - t0) * 1000, 1)
        time.sleep(IDLE_SETTLE_SECS)
        r["idle_rss_mib"] = st.rss_mib()[0]
        r["idle_own_mib"] = own_mib(st.server.pid)
        print(f"idle RSS {r['idle_rss_mib']} MiB, ready in {r['ready_ms_no_lists']} ms", file=sys.stderr)
        r["cache_hit"] = max_and_p99(hot, args, "cache-hit")
        r["telemetry"] = telemetry_loss(hot, int(r["cache_hit"]["qps"] * 0.75), args)
        print(f"telemetry: {r['telemetry']}", file=sys.stderr)
    finally:
        st.close()

    # 4: 1M blocked names.
    d = pathlib.Path(tmp.name) / "1m"
    d.mkdir()
    names = blocked_names(1_000_000)
    lst = write_lines(d / "million.txt", names)
    rng = random.Random(0x7E1A)
    blocked = write_lines(d / "blocked.corpus", [f"{rng.choice(names)} A" for _ in range(200_000)])
    fill = write_lines(d / "fill.corpus", miss.read_text().splitlines()[:100_000])
    st = Stack(args, d, lst)
    try:
        t0, ready = st.start()
        filt = bench.wait_filter(f"{URL}/metrics", st.server)
        r["compile_1m_s"] = bench.metric(f"{URL}/metrics", "wrendns_filter_compile_seconds")
        r["blocked"] = max_and_p99(blocked, args, "blocked")
        perf(fill, 30, args, max_qps=20_000, once=True)
        entries = bench.metric_sum(f"{URL}/metrics", "wrendns_cache_entries")
        time.sleep(3)
        rss, hwm = st.rss_mib()
        r["rss_1m_100k"] = {"rss_mib": rss, "peak_mib": hwm, "cache_entries": entries}
        print(f"1M names + {entries} cache entries: RSS {rss} MiB (peak {hwm})", file=sys.stderr)
        # Cold start with the compiled snapshot on disk: until blocked names are answered
        # (T10.4: by DNS, every 5 ms; the lookup index, built after, is reported apart).
        st.stop_server()
        t0, ready = st.start()
        blk = wait_blocked(names[::997], st.server)
        filt = bench.wait_filter(f"{URL}/metrics", st.server)
        r["cold_start_snapshot_ms"] = {"ready_ms": round((ready - t0) * 1000, 1),
                                       "filter_ms": round((blk - t0) * 1000, 1),
                                       "index_ms": round((filt - t0) * 1000, 1),
                                       "compile_s": bench.metric(f"{URL}/metrics", "wrendns_filter_compile_seconds")}
        print(f"cold start with snapshot: {r['cold_start_snapshot_ms']}", file=sys.stderr)
    finally:
        st.close()

    # 5: 2M names, first compile and a recompile (default threads).
    d = pathlib.Path(tmp.name) / "2m"
    d.mkdir()
    lst = write_lines(d / "two-million.txt", blocked_names(2_000_000))
    st = Stack(args, d, lst)
    try:
        st.start()
        bench.wait_filter(f"{URL}/metrics", st.server)
        first = bench.metric(f"{URL}/metrics", "wrendns_filter_compile_seconds")
        v0 = bench.metric(f"{URL}/metrics", "wrendns_filter_snapshot_version") or 0
        with open(lst, "a") as f:
            f.write("gate-recompile.example\n")
        st.server.send_signal(signal.SIGUSR1)
        deadline = time.monotonic() + 300
        while (bench.metric(f"{URL}/metrics", "wrendns_filter_snapshot_version") or 0) <= v0:
            if time.monotonic() > deadline:
                raise RuntimeError("recompile didn't finish in 300 s")
            time.sleep(0.5)
        r["compile_2m_s"] = {"first": first,
                             "recompile": bench.metric(f"{URL}/metrics", "wrendns_filter_compile_seconds")}
        print(f"2M names: {r['compile_2m_s']}", file=sys.stderr)
    finally:
        st.close()

    # 6: DHCP on, idle and full /18 leased (16,384 active rows) — AC8 unchanged RSS gates.
    try:
        r["dhcp_18_leased"] = run_dhcp_18_case(args, tmp.name)
    finally:
        tmp.cleanup()

    r["image_size"] = gate_size(args.image)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%SZ}-gate.json"
    path.write_text(json.dumps(r, indent=2) + "\n")
    print(report(r))
    print(f"\nwrote {path}", file=sys.stderr)


def report(r):
    ch, bl, tel = r["cache_hit"], r["blocked"], r["telemetry"]
    rss = r["rss_1m_100k"]
    cold = r["cold_start_snapshot_ms"]
    rows = [
        ("Cache-hit throughput, 4-core x86-64", "≥ 150k qps at < 1 % loss",
         f"{ch['qps']:,} qps, loss ≤ {ch['loss_pct']} %", ch["qps"] >= 150_000 and ch["loss_pct"] < 1),
        ("Added latency, cache hit (p99 at 50 % load)", "≤ 250 µs", f"{ch['p99_at_50_us']} µs", ch["p99_at_50_us"] <= 250),
        ("Added latency, blocked answer (p99 at 50 % load)", "≤ 250 µs", f"{bl['p99_at_50_us']} µs",
         bl["p99_at_50_us"] <= 250),
        ("Idle RSS, no lists", f"≤ {IDLE_RSS_MIB} MiB", f"{r['idle_rss_mib']} MiB", r["idle_rss_mib"] <= IDLE_RSS_MIB),
        ("Idle, own data", f"≤ {IDLE_OWN_MIB} MiB", f"{r['idle_own_mib']} MiB", r["idle_own_mib"] <= IDLE_OWN_MIB),
        ("RSS, 1M blocked names + 100k cache entries + telemetry", "≤ 128 MiB",  # ADR-1031
         f"{rss['rss_mib']} MiB ({rss['cache_entries'] or 0:.0f} entries; compile peak {rss['peak_mib']} MiB)",
         rss["rss_mib"] <= 128),
        ("Cold start to serving, snapshot on disk", "≤ 500 ms",
         f"{cold['filter_ms']} ms to blocking ({cold['ready_ms']} ms to ready)", cold["filter_ms"] <= 500),
        ("Telemetry loss at 75 % of max", "0 %",
         f"{tel['dropped']:.0f} dropped, {tel['events']:.0f} events for {tel['queries']:.0f} queries",
         tel["dropped"] == 0 and tel["events"] >= tel["queries"]),
        ("List compile, 2M names (this host, not a Pi 4)", "≤ 8 s on a Pi 4",
         f"first {r['compile_2m_s']['first']} s, recompile {r['compile_2m_s']['recompile']} s", None),
    ]
    if "dhcp_18_leased" in r:
        d18 = r["dhcp_18_leased"]
        rows.append((
            "DHCP on idle RSS", f"≤ {IDLE_RSS_MIB} MiB", f"{d18['idle_rss_mib']} MiB", d18["idle_rss_mib"] <= IDLE_RSS_MIB
        ))
        rows.append((
            "DHCP on idle, own data", f"≤ {IDLE_OWN_MIB} MiB", f"{d18['idle_own_mib']} MiB", d18["idle_own_mib"] <= IDLE_OWN_MIB
        ))
        rows.append((
            "DHCP on, 16,384 active leases (/18) RSS", "≤ 128 MiB",
            f"{d18['loaded_rss_mib']} MiB (peak {d18['loaded_peak_mib']} MiB; "
            f"fsync p50 {d18['fsync_p50_ms']} ms, 16k rewrite {d18['rewrite_16384_ms']} ms)",
            d18["loaded_rss_mib"] <= 128,
        ))
        if "repl_standby_rss_mib" in d18:
            rows.append((
                "DHCP on, 16,384 leases (/18) cluster replication RSS", "≤ 128 MiB",
                f"primary {d18['repl_primary_rss_mib']} MiB, standby {d18['repl_standby_rss_mib']} MiB "
                f"(catch-up {d18['repl_catchup_ms']} ms, checked={d18['repl_standby_checked']})",
                d18["repl_primary_rss_mib"] <= 128
                and d18["repl_standby_rss_mib"] <= 128
                and d18["repl_standby_checked"],
            ))
    lines = ["| Gate | Target | Measured | Status |", "|---|---|---|---|"]
    for name, target, got, ok in rows:
        status = "info" if ok is None else ("pass" if ok else "**fail**")
        lines.append(f"| {name} | {target} | {got} | {status} |")
    lines.append(f"\nImage size ({'see output'}):\n```\n{r['image_size']}\n```")
    return "\n".join(lines)


if __name__ == "__main__":
    main()
