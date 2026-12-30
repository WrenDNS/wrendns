#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""REQ: OPS-008, CLU-004, NFR-001 (T51.3 AC7) — DHCP packet flood vs DNS latency benchmark.

Drives line-rate DHCPv4 traffic (DISCOVER, REQUEST from rotating MACs, plus malformed/truncated
packets) against a running WrenDNS node with `[dhcp] enabled = true`, while measuring DNS
`cache-hot` throughput and p50/p99 latency with `dnsperf` in alternating quiet and flood windows.

Verifies that DNS never depends on DHCP (CLU-004): zero DNS packet loss, zero SERVFAIL, and DNS
p50/p99 stay within tolerance under the DHCP flood. flood_verdict.py states the rule.

Usage:
  python3 bench/dhcp_flood.py --bin target/bench-fast/wrendns --rounds 4 --duration 10
  python3 bench/dhcp_flood.py --v6 --rounds 4 --duration 10   (DHCPv6, needs --v6-iface, OPS-908)
  python3 bench/dhcp_flood.py --target 127.0.0.1:5300 --dhcp-target 127.0.0.1:67 --rounds 4
"""

from __future__ import annotations

import argparse
import atexit
import datetime
import json
import os
import pathlib
import random
import re
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bench  # noqa: E402
import corpus  # noqa: E402
import flood_verdict  # noqa: E402

DHCP_MAGIC = bytes([99, 130, 83, 99])


def build_dhcp_packet(kind: str, seq: int) -> bytes:
    """Builds a valid DISCOVER/REQUEST or intentionally malformed UDP frame."""
    if kind == "malformed_short":
        return os.urandom(seq % 60 + 1)
    if kind == "malformed_magic":
        buf = bytearray(300)
        buf[0], buf[1], buf[2] = 1, 1, 6
        buf[236:240] = b"\xde\xad\xbe\xef"
        return bytes(buf)
    if kind == "malformed_opts":
        buf = bytearray(260)
        buf[0], buf[1], buf[2] = 1, 1, 6
        buf[236:240] = DHCP_MAGIC
        # Option length overflows frame end.
        buf[240:245] = bytes([53, 1, 1, 55, 250])
        return bytes(buf)

    buf = bytearray(240)
    buf[0], buf[1], buf[2] = 1, 1, 6  # BOOTREQUEST, Ethernet, hlen=6
    struct.pack_into("!I", buf, 4, (0x5100_0000 + seq) & 0xFFFF_FFFF)
    # Locally administered rotating MAC across 65,536 clients.
    buf[28:34] = bytes([0x02, 0xF0, (seq >> 16) & 0xFF, (seq >> 8) & 0xFF, seq & 0xFF, 0x01])
    buf[236:240] = DHCP_MAGIC
    if kind == "discover":
        buf.extend([53, 1, 1, 55, 4, 1, 3, 6, 15, 255])
    else:  # request
        ip_tail = (seq % 16380) + 1
        req_ip = bytes([198, 18, (ip_tail >> 8) & 0xFF, ip_tail & 0xFF])
        buf.extend([53, 1, 3, 50, 4])
        buf.extend(req_ip)
        buf.extend([54, 4, 198, 18, 0, 1, 255])
    if len(buf) < 300:
        buf.extend(b"\0" * (300 - len(buf)))
    return bytes(buf)


def prebuild_frames(count: int = 4096) -> list[bytes]:
    """Prebuilds a mixed corpus of DISCOVER, REQUEST, and malformed DHCP frames."""
    kinds = (
        "discover",
        "discover",
        "request",
        "request",
        "malformed_short",
        "malformed_magic",
        "malformed_opts",
    )
    return [build_dhcp_packet(kinds[i % len(kinds)], i) for i in range(count)]


def prebuild_frames_v6(count: int = 4096) -> list[bytes]:
    """REQ: OPS-908 (T52.5 AC6) - Information-requests, Solicits, messages that name one of many servers
    (each is a foreign server to record), and malformed frames."""

    def option(code: int, value: bytes) -> bytes:
        return struct.pack("!HH", code, len(value)) + value

    out = []
    for i in range(count):
        xid = i.to_bytes(3, "big")
        client = option(1, bytes([0, 3, 0, 1, 0x02, 0xF0]) + i.to_bytes(4, "big"))
        out.append(
            (
                bytes([11]) + xid + client + option(6, bytes([0, 23, 0, 24])),
                bytes([1]) + xid + client + option(3, bytes(12)),
                bytes([3]) + xid + client + option(2, bytes([0, 4]) + i.to_bytes(16, "big")),
                bytes([11]) + xid + bytes([0, 1, 0xFF, 0xFF]),
                os.urandom(i % 60 + 1),
            )[i % 5]
        )
    return out


def parse_cpu_list(spec: str) -> set[int]:
    """Parses a Linux CPU list like `0-1,3` into a set of integer CPU IDs."""
    cpus: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.update(range(int(lo), int(hi) + 1))
        else:
            cpus.add(int(part))
    return cpus


def pin_cmd(cmd: list[str], cpus: str | None) -> list[str]:
    if cpus and shutil.which("taskset"):
        return ["taskset", "-c", cpus, *cmd]
    return cmd


def pinned_dnsperf(cpus: str, tmp: pathlib.Path) -> None:
    """Pins `dnsperf` to `cpus` via a PATH shim (matching `bench/gate.py`)."""
    real = shutil.which("dnsperf")
    if not real or not shutil.which("taskset"):
        return
    shim = tmp / "bin"
    shim.mkdir(exist_ok=True)
    wrapper = shim / "dnsperf"
    wrapper.write_text(f'#!/bin/sh\nexec taskset -c {cpus} {real} "$@"\n')
    wrapper.chmod(0o755)
    os.environ["PATH"] = f"{shim}:{os.environ['PATH']}"


class Flooder:
    """Drives line-rate UDP packets to `dhcp_target` across `threads` sockets."""

    def __init__(
        self,
        target: tuple[str, int],
        threads: int,
        frames: list[bytes],
        cpus: str | None = None,
    ):
        self.target = target
        self.threads = threads
        self.frames = frames
        self.cpu_set = parse_cpu_list(cpus) if cpus else None
        self._stop = threading.Event()
        self._counts = [0] * threads
        self._workers: list[threading.Thread] = []

    def _run(self, idx: int) -> None:
        if self.cpu_set and hasattr(os, "sched_setaffinity"):
            try:
                os.sched_setaffinity(0, self.cpu_set)
            except OSError:
                pass
        family = socket.AF_INET6 if ":" in self.target[0] else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            # The node is on this host: its own multicast must come back to it.
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 1)
        frames = self.frames
        n = len(frames)
        target = self.target
        sent = 0
        i = idx * 97
        try:
            while not self._stop.is_set():
                try:
                    sock.sendto(frames[i % n], target)
                    sent += 1
                except OSError:
                    # Drop transient ENOBUFS/EPERM and keep driving.
                    pass
                i += 1
        finally:
            self._counts[idx] = sent
            sock.close()

    def start(self) -> None:
        self._stop.clear()
        self._counts = [0] * self.threads
        self._workers = [
            threading.Thread(target=self._run, args=(i,), daemon=True)
            for i in range(self.threads)
        ]
        for w in self._workers:
            w.start()

    def stop(self) -> int:
        self._stop.set()
        for w in self._workers:
            w.join(timeout=5.0)
        return sum(self._counts)


def v6_config(text: str) -> str:
    """The node answers DHCPv6 too, so the flood takes the longest path."""
    head, sep, rest = text.partition("[node]\n")
    if not sep:
        raise SystemExit("the bench configuration has no [node] section")
    v6 = '\n[dhcp.v6]\nenabled = true\ndns = ["fd00::53"]\n'
    return head + sep + "dhcp_v6_serve = true\n" + rest + v6


def v6_metrics() -> dict[str, float]:
    """The node's DHCPv6 metrics: `name{labels}` to value."""
    url = f"http://127.0.0.1:{bench.METRICS_PORT}/metrics"
    with urllib.request.urlopen(url, timeout=5) as r:
        lines = r.read().decode().splitlines()
    pairs = (ln.rsplit(" ", 1) for ln in lines if ln.startswith("wrendns_dhcp6_"))
    return {name: float(value) for name, value in pairs}


def wait_v6_answers() -> None:
    """Until the node listens for DHCPv6 and its checks passed."""
    for _ in range(100):
        m = v6_metrics()
        if m.get("wrendns_dhcp6_listening") == 1 and m.get("wrendns_dhcp6_held_back") == 0:
            return
        time.sleep(0.5)
    raise SystemExit(
        "FAIL: the node does not answer DHCPv6: the interface has no link-local address, port 547 "
        "is not allowed, or the binary has no `e2e` feature"
    )


def check_v6_heard() -> None:
    """The flood counts only when the node read messages and answered some."""
    m = v6_metrics()
    read = sum(
        v
        for k, v in m.items()
        if k.startswith("wrendns_dhcp6_messages_total{") and "not_local" not in k
    )
    answered = m.get("wrendns_dhcp6_answers_total", 0)
    print(f"DHCPv6 messages read by the node: {read:,.0f}, answered: {answered:,.0f}", file=sys.stderr)
    if read == 0 or answered == 0:
        raise SystemExit("FAIL: the node read or answered no DHCPv6 message, so the flood proves nothing")


def dhcp_server_config(
    workers: int, data_dir: pathlib.Path, upstream_url: str, device_domain: str | None = None
) -> str:
    base = bench.server_config(workers, str(data_dir), upstream_url, [])
    local = f'\n[local]\ndevice_domain = "{device_domain}"\n' if device_domain else ""
    return (
        base
        + local
        + "\n[dhcp]\nenabled = true\n\n"
        + "[[dhcp.pool]]\n"
        + 'name = "bench"\n'
        + 'network = "198.18.0.0/17"\n'
        + 'range_start = "198.18.0.1"\n'
        + 'range_end = "198.18.64.0"\n'
        + 'router = "198.18.0.1"\n'
        + "lease_time_secs = 86400\n"
        + "mclt_secs = 900\n"
        + "listen_only_min_secs = 600\n"
    )


def verify_lease_dns(dns_target: tuple[str, int], host: str, want_ip: str, timeout_s: float = 5.0) -> None:
    """REQ: OPS-008, DNS-023 (T51.5 AC5) — confirms a seeded named DHCP lease answers A and PTR."""
    def encode(name: str) -> bytes:
        return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"

    def ask(name: str, qtype: int) -> bytes:
        pkt = struct.pack("!HHHHHH", 0x5155, 0x0100, 1, 0, 0, 0) + encode(name) + struct.pack("!HH", qtype, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        try:
            s.sendto(pkt, dns_target)
            return s.recvfrom(512)[0]
        except OSError:
            return b""
        finally:
            s.close()

    want_a = socket.inet_aton(want_ip)
    want_ptr = encode(host)
    rev = ".".join(reversed(want_ip.split("."))) + ".in-addr.arpa"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ra = ask(host, 1)
        rp = ask(rev, 12)
        a_ok = len(ra) >= 12 and (ra[3] & 0x0F) == 0 and struct.unpack("!H", ra[6:8])[0] >= 1 and want_a in ra
        p_ok = len(rp) >= 12 and (rp[3] & 0x0F) == 0 and struct.unpack("!H", rp[6:8])[0] >= 1 and want_ptr in rp
        if a_ok and p_ok:
            return
        time.sleep(0.05)
    raise RuntimeError(f"seeded DHCP lease {host} ({want_ip}) did not answer A+PTR within {timeout_s}s")


def run_10k_names_ab(args: argparse.Namespace, hot: pathlib.Path) -> int:
    """REQ: OPS-008, DNS-023 (T51.5 AC5) — compares DNS cache-hot p50/p99 latency with 0 vs 10,000
    active named DHCP leases loaded under `[local] device_domain = "home.arpa"`."""
    import gate  # noqa: E402

    shim_tmp = tempfile.TemporaryDirectory(prefix="wrendns-dhcp-shim-")
    if args.dns_cpus:
        pinned_dnsperf(args.dns_cpus, pathlib.Path(shim_tmp.name))

    def measure_case(label: str, leases: int) -> dict:
        tmp = tempfile.TemporaryDirectory(prefix=f"wrendns-dhcp-{label}-")
        d = pathlib.Path(tmp.name)
        if leases > 0:
            gate.seed_dhcp_18_store(d, count=leases)
        cfg = d / "wrendns.toml"
        cfg.write_text(
            dhcp_server_config(args.workers, d, f"udp://127.0.0.1:{bench.STUB_PORT}", device_domain="home.arpa")
        )
        stub = subprocess.Popen(
            pin_cmd([sys.executable, str(HERE / "stub_upstream.py"), "--port", str(bench.STUB_PORT)], args.dns_cpus),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        server = None
        try:
            bench.wait_port(bench.STUB_PORT)
            log = open(d / "server.log", "w")
            server = subprocess.Popen(
                pin_cmd([args.bin, "run", "-c", str(cfg)], args.server_cpus),
                stdout=log,
                stderr=subprocess.STDOUT,
                env=dict(os.environ, RUST_LOG="warn"),
            )
            bench.wait_ready(f"http://127.0.0.1:{bench.METRICS_PORT}/readyz", server)
            dns_target = ("127.0.0.1", bench.DNS_PORT)
            if leases >= 5000:
                # 5000th seeded row: 198.18.0.0 + 5000 = 198.18.19.136 -> host-05000.home.arpa
                verify_lease_dns(dns_target, "host-05000.home.arpa", "198.18.19.136")
            if args.settle > 0:
                time.sleep(args.settle)
            bench.measure(dns_target, str(hot), 3, threads=args.dns_threads, clients=args.clients, outstanding=args.outstanding)
            runs = []
            for _ in range(args.rounds):
                runs.append(
                    bench.measure(
                        dns_target,
                        str(hot),
                        args.duration,
                        threads=args.dns_threads,
                        clients=args.clients,
                        outstanding=args.outstanding,
                        max_qps=args.rate or None,
                        sleep_between=True,
                    )
                )
            rss = bench.proc_stats(server.pid)
            return {
                "runs": runs,
                "leases": leases,
                "p50_us": statistics.median(r["latency_us"]["p50"] for r in runs),
                "p99_us": statistics.median(r["latency_us"]["p99"] for r in runs),
                "max_loss_pct": max(r["loss_pct"] for r in runs),
                "servfails": sum(r.get("rcodes", {}).get("SERVFAIL", 0) for r in runs),
                "rss": rss,
            }
        finally:
            bench.stop(server, "wrendns")
            bench.stop(stub, "stub upstream")
            tmp.cleanup()

    def measure(n: int) -> dict:
        # The repeat takes the cases in the other order, so a drift of the machine does not add up.
        cases = [("0leases", 0), ("10kleases", 10_000)]
        got = {leases: measure_case(label, leases) for label, leases in (cases if n == 1 else cases[::-1])}
        base, tenk = got[0], got[10_000]
        attempt = {"ref": base.pop("runs"), "subject": tenk.pop("runs")}
        summary = {"mode": "dhcp-10k-names", "comparison": n, "zero_leases": base, "tenk_leases": tenk}
        print(json.dumps(summary, indent=2))
        for r, (q, t) in enumerate(zip(attempt["ref"], attempt["subject"]), 1):
            print(
                f"comparison {n} round {r}: 0 leases p50={q['latency_us']['p50']}us p99={q['latency_us']['p99']}us, "
                f"10k leases p50={t['latency_us']['p50']}us p99={t['latency_us']['p99']}us",
                file=sys.stderr,
            )
        return attempt

    try:
        verdict = flood_verdict.judge(
            measure,
            {"ref": "0 leases"},
            args.max_regression,
            args.min_abs_us,
            lambda line: print(line, file=sys.stderr, flush=True),
        )
    finally:
        shim_tmp.cleanup()
    return 0 if verdict["ok"] else 1


def run_cluster_flood(args: argparse.Namespace) -> int:
    """REQ: CLU-903, CLU-005 (T51.6 AC5) — 3-node automatic-failover cluster (primary + standby +
    witness) under DHCP replication catch-up + line-rate UDP flood. Verifies zero election lease
    lapses (`leaseLapses == 0`) and reports measured `elect.ask` round-trip latency."""
    import secrets
    import urllib.request
    import gate  # noqa: E402

    tmp = tempfile.TemporaryDirectory(prefix="wrendns-dhcp-cluster-flood-")
    root = pathlib.Path(tmp.name)
    d_p, d_r, d_w = root / "p", root / "r", root / "w"
    for d in (d_p, d_r, d_w):
        d.mkdir()
    p_cfg, r_cfg, w_cfg = root / "p.toml", root / "r.toml", root / "w.toml"
    p_cfg.write_text(gate._cluster_dhcp_toml("primary", d_p, 25431, 28131, 29131, 28571, args.workers))
    r_cfg.write_text(gate._cluster_dhcp_toml("standby", d_r, 25432, 28132, 29132, 28572, args.workers))
    w_cfg.write_text(
        f'config_version = 1\n[node]\nname = "witness"\ndata_dir = "{d_w}"\n'
        f'[cluster]\nlisten = "127.0.0.1:28573"\n'
    )

    subprocess.run(
        [args.bin, "cluster", "init", "--name", "dhcpflood", "--advertise", "https://127.0.0.1:28571", "-c", str(p_cfg)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [args.bin, "cluster", "set-failover", "auto", "-c", str(p_cfg)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    tok = subprocess.run(
        [args.bin, "cluster", "token", "create", "--ttl", "10m", "--eligible", "--witness", "-c", str(p_cfg)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ).stdout.strip().splitlines()[-1].strip()

    # Seed 4,096 leases on primary so replication catch-up runs live across the cluster channel.
    gate.seed_dhcp_18_store(d_p, 4_096, owner_id=9999)

    p_proc = r_proc = w_proc = None
    p_log = open(root / "p.log", "w")
    r_log = open(root / "r.log", "w")
    w_log = open(root / "w.log", "w")
    try:
        p_proc = subprocess.Popen(
            pin_cmd([args.bin, "run", "-c", str(p_cfg)], args.server_cpus),
            stdout=p_log, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG="warn"),
        )
        bench.wait_ready("http://127.0.0.1:29131/readyz", p_proc)

        for extra in (
            ["--site", "standby", "--eligible", "--advertise", "https://127.0.0.1:28572", "-c", str(r_cfg)],
            ["--site", "witness", "--witness", "--advertise", "https://127.0.0.1:28573", "-c", str(w_cfg)],
        ):
            ok_join = False
            for _ in range(40):
                res = subprocess.run(
                    [args.bin, "cluster", "join", tok, *extra],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )
                if res.returncode == 0:
                    ok_join = True
                    break
                time.sleep(0.25)
            if not ok_join:
                raise RuntimeError(f"cluster join failed: {extra}")

        (d_r / "dhcp-first-start").write_text("first-start\n")
        r_proc = subprocess.Popen(
            pin_cmd([args.bin, "run", "-c", str(r_cfg)], args.server_cpus),
            stdout=r_log, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG="warn"),
        )
        w_proc = subprocess.Popen(
            [args.bin, "cluster", "witness", "-c", str(w_cfg)],
            stdout=w_log, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG="warn"),
        )
        bench.wait_ready("http://127.0.0.1:29132/readyz", r_proc)

        # Wait for automatic failover primary lease AND 4,096-lease replication catch-up.
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            auto = bench.metric("http://127.0.0.1:29131/metrics", "wrendns_cluster_failover_auto")
            held = bench.metric("http://127.0.0.1:29131/metrics", "wrendns_cluster_lease_held")
            replicated = gate._sqlite_lease_count(d_r / "dhcp.db")
            if auto == 1.0 and held == 1.0 and replicated >= 4_096:
                break
            time.sleep(0.25)
        else:
            p_log.flush()
            r_log.flush()
            w_log.flush()
            raise RuntimeError(
                f"cluster failed to reach auto lease + 4096 replicated leases "
                f"(replicated={gate._sqlite_lease_count(d_r / 'dhcp.db')})\n"
                f"--- p.log ---\n{(root / 'p.log').read_text(errors='replace')[-1000:]}\n"
                f"--- r.log ---\n{(root / 'r.log').read_text(errors='replace')[-1000:]}"
            )

        # Sign into primary's API to read `GET /api/v1/dhcp/cluster` (`electAskRtt`).
        # Send cookies manually as name=value pairs so the Secure attribute on plain HTTP
        # localhost is never dropped by http.cookiejar (same pattern as deploy/cluster3/probe.py).
        setup_tok = (d_p / "setup-token").read_text().strip()
        admin_pw = "Flood-" + secrets.token_urlsafe(12)
        cookies: dict[str, str] = {}

        def api_json(method: str, path: str, body: dict | None = None) -> dict:
            data = json.dumps(body).encode() if body is not None else None
            headers: dict[str, str] = {}
            if cookies:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(
                f"http://127.0.0.1:28131{path}",
                data=data,
                method=method,
                headers=headers,
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                for sc in resp.headers.get_all("Set-Cookie") or []:
                    pair = sc.split(";", 1)[0]
                    if "=" in pair:
                        ck, cv = pair.split("=", 1)
                        cookies[ck] = cv
                return json.loads(resp.read().decode())

        api_json("POST", "/api/v1/auth/setup", {"setupToken": setup_tok, "username": "admin", "password": admin_pw})

        before = api_json("GET", "/api/v1/dhcp/cluster").get("electAskRtt") or {}
        dh_host, dh_port_s = args.dhcp_target.rsplit(":", 1)
        flood_secs = max(int(args.duration), 16)
        flooder = Flooder((dh_host, int(dh_port_s)), args.flood_threads, prebuild_frames(), cpus=args.flood_cpus)
        t0 = time.monotonic()
        flooder.start()
        min_lease_held = 1.0
        try:
            while time.monotonic() - t0 < flood_secs:
                h = bench.metric("http://127.0.0.1:29131/metrics", "wrendns_cluster_lease_held")
                if h is not None:
                    min_lease_held = min(min_lease_held, h)
                time.sleep(0.5)
        finally:
            sent = flooder.stop()
        elapsed = max(0.001, time.monotonic() - t0)
        after = api_json("GET", "/api/v1/dhcp/cluster").get("electAskRtt") or {}

        delta_count = int(after.get("count", 0)) - int(before.get("count", 0))
        lapses = int(after.get("leaseLapses", 0))
        summary = {
            "mode": "dhcp-cluster-flood",
            "duration_s": round(elapsed, 2),
            "dhcp_packets_sent": sent,
            "dhcp_pps": round(sent / elapsed, 1),
            "replicated_leases": gate._sqlite_lease_count(d_r / "dhcp.db"),
            "min_lease_held": min_lease_held,
            "elect_ask_before": before,
            "elect_ask_after": after,
            "elect_ask_delta_count": delta_count,
            "lease_lapses": lapses,
            "elect_ask_avg_ms": after.get("avgMs"),
            "elect_ask_max_ms": after.get("maxMs"),
        }
        print(json.dumps(summary, indent=2))
        if lapses != 0 or min_lease_held < 1.0 or delta_count < 1:
            print(
                f"FAIL: cluster flood violated AC5 (lease_lapses={lapses}, "
                f"min_lease_held={min_lease_held}, elect_ask_delta={delta_count})",
                file=sys.stderr,
            )
            return 1
        return 0
    finally:
        bench.stop(w_proc, "witness")
        bench.stop(r_proc, "standby")
        bench.stop(p_proc, "primary")
        p_log.close()
        r_log.close()
        w_log.close()
        tmp.cleanup()


def cpu_model() -> str:
    """CI's runners are not all the same, and the slowest kind reacts to a flood on its own."""
    try:
        text = pathlib.Path("/proc/cpuinfo").read_text()
    except OSError:
        return "unknown"
    m = re.search(r"^model name\s*:\s*(.+)$", text, re.M)
    return m[1] if m else "unknown"


def dhcp_policies(pid: int) -> str:
    """The scheduling policy in force for each DHCP thread; `idle` is what the node asks for."""
    names = {0: "other", 1: "fifo", 2: "rr", 3: "batch", 5: "idle", 6: "deadline"}
    out = []
    for task in pathlib.Path(f"/proc/{pid}/task").glob("*"):
        try:
            name = (task / "comm").read_text().strip()
            if name.startswith("wrendns-dhcp"):
                policy = os.sched_getscheduler(int(task.name))
                out.append(f"{name}={names.get(policy, policy)}")
        except OSError:
            continue
    return ", ".join(sorted(out)) or "none"


def sched_snapshot(pid: int | None, cpus: str | None) -> dict[str, float]:
    """Milliseconds since boot, to explain a slow window: how long the node's DNS workers waited for a
    core although they could run, how long and how often its DHCP threads ran, how long the kernel
    handled packets (softirq) and anything waited on the benchmark's cores, and what the hypervisor
    took."""
    out = {"dns_wait_ms": 0.0, "dhcp_run_ms": 0.0, "dhcp_runs": 0.0, "softirq_ms": 0.0, "steal_ms": 0.0}
    if pid is not None:
        for task in pathlib.Path(f"/proc/{pid}/task").glob("*"):
            try:
                name = (task / "comm").read_text().strip()
                run_ns, wait_ns, runs = (int(v) for v in (task / "schedstat").read_text().split())
            except (OSError, ValueError):
                continue  # the thread ended, or the kernel keeps no such figures
            if name.startswith("udp-"):
                out["dns_wait_ms"] += wait_ns / 1e6
            elif name.startswith("wrendns-dhcp"):
                out["dhcp_run_ms"] += run_ns / 1e6
                out["dhcp_runs"] += runs
    wanted = {f"cpu{c}" for c in parse_cpu_list(cpus)} if cpus else None
    try:
        for line in pathlib.Path("/proc/schedstat").read_text().splitlines():
            f = line.split()
            if f and re.fullmatch(r"cpu\d+", f[0]) and (wanted is None or f[0] in wanted):
                out["cores_wait_ms"] = out.get("cores_wait_ms", 0.0) + int(f[8]) / 1e6
    except (OSError, ValueError, IndexError):
        pass  # not in every kernel: the figure is then left out
    tick_ms = 1000 / os.sysconf("SC_CLK_TCK")
    for line in pathlib.Path("/proc/stat").read_text().splitlines():
        f = line.split()
        if f and re.fullmatch(r"cpu\d+", f[0]) and (wanted is None or f[0] in wanted):
            out["softirq_ms"] += int(f[7]) * tick_ms
            out["steal_ms"] += int(f[8]) * tick_ms
    return out


def run_window(
    dns_target: tuple[str, int],
    datafile: pathlib.Path,
    seconds: int,
    args: argparse.Namespace,
    flooder: Flooder | None,
    pid: int | None = None,
) -> dict:
    sent_dhcp = 0
    cpus = ",".join(c for c in (args.server_cpus, args.dns_cpus) if c) or None
    before = sched_snapshot(pid, cpus)
    t0 = time.monotonic()
    if flooder is not None:
        flooder.start()
    try:
        res = bench.measure(
            dns_target,
            str(datafile),
            seconds,
            threads=args.dns_threads,
            clients=args.clients,
            outstanding=args.outstanding,
            max_qps=args.rate or None,
            sleep_between=True,
        )
    finally:
        if flooder is not None:
            sent_dhcp = flooder.stop()
    elapsed = max(0.001, time.monotonic() - t0)
    res["dhcp_packets_sent"] = sent_dhcp
    res["dhcp_pps"] = round(sent_dhcp / elapsed, 1)
    after = sched_snapshot(pid, cpus)
    res["sched"] = {k: round(after[k] - before[k], 1) for k in after}
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", default=str(bench.ROOT / "target/bench-fast/wrendns"))
    ap.add_argument("--target", help="external DNS host:port (skips launching local wrendns)")
    ap.add_argument("--dhcp-target", default="127.0.0.1:67", help="DHCP UDP host:port to flood")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--server-cpus", help="CPU list for wrendns (e.g. 0-1); DNS + DHCP share these")
    ap.add_argument("--dns-cpus", help="CPU list for dnsperf + stub upstream (e.g. 2)")
    ap.add_argument("--flood-cpus", help="CPU list for the UDP flood sender threads (e.g. 3)")
    ap.add_argument("--rounds", type=int, default=4, help="alternating quiet/flood round pairs")
    ap.add_argument("--duration", type=int, default=10, help="seconds per window")
    ap.add_argument("--rate", type=int, default=20_000, help="fixed DNS QPS (0 = saturating)")
    ap.add_argument("--dns-threads", type=int, default=2)
    ap.add_argument("--clients", type=int, default=8)
    ap.add_argument("--outstanding", type=int, default=200)
    ap.add_argument("--flood-threads", type=int, default=2, help="UDP flood sender threads")
    ap.add_argument(
        "--max-regression",
        type=float,
        default=15.0,
        help="p50/p99 percentage rise above which a comparison is slow (default 15%%); see flood_verdict.py",
    )
    ap.add_argument(
        "--min-abs-us",
        type=float,
        default=25.0,
        help="minimum absolute latency rise in us before a percentage delta fails (default 25 us)",
    )
    ap.add_argument(
        "--settle",
        type=float,
        default=16.0,
        help="seconds to let a locally launched server finish its 15s start-up trim before measuring (default 16)",
    )
    ap.add_argument(
        "--check-10k-names",
        action="store_true",
        help="compare DNS p50/p99 latency with 0 vs 10,000 active named DHCP leases (T51.5 AC5)",
    )
    ap.add_argument(
        "--cluster-flood",
        action="store_true",
        help="3-node auto-failover DHCP flood bench verifying 0 election lease lapses and elect.ask RTT (T51.6 AC5)",
    )
    ap.add_argument("--v6", action="store_true", help="flood DHCPv6 instead (T52.5 AC6)")
    ap.add_argument(
        "--v6-iface",
        default="v6flood",
        help="interface with a link-local address for --v6; a dummy one keeps the flood on this host",
    )
    ap.add_argument("--out", default=str(HERE / "results"))
    args = ap.parse_args()

    corpora = HERE / "corpora"
    hot, _ = corpus.generate("cache-hot", corpora)
    if args.check_10k_names:
        return run_10k_names_ab(args, hot)
    if args.cluster_flood:
        return run_cluster_flood(args)

    dh_host, dh_port_s = args.dhcp_target.rsplit(":", 1)
    dhcp_target = (dh_host, int(dh_port_s))
    frames = prebuild_frames()
    if args.v6:
        # As a device on the LAN does: from a link-local address to the servers' multicast group. The
        # node drops anything else before it reads it, so a flood from [::1] would prove little.
        dhcp_target = ("ff02::1:2", 547, 0, socket.if_nametoindex(args.v6_iface))
        args.dhcp_target = f"[ff02::1:2%{args.v6_iface}]:547"
        frames = prebuild_frames_v6()

    stub = None
    server = None
    tmp = tempfile.TemporaryDirectory(prefix="wrendns-dhcp-flood-")
    d = pathlib.Path(tmp.name)
    if args.dns_cpus:
        pinned_dnsperf(args.dns_cpus, d)
    if args.target:
        h, p = args.target.rsplit(":", 1)
        dns_target = (h, int(p))
    else:
        cfg = d / "wrendns.toml"
        text = dhcp_server_config(args.workers, d, f"udp://127.0.0.1:{bench.STUB_PORT}")
        cfg.write_text(v6_config(text) if args.v6 else text)
        stub = subprocess.Popen(
            pin_cmd(
                [sys.executable, str(HERE / "stub_upstream.py"), "--port", str(bench.STUB_PORT)],
                args.dns_cpus,
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bench.wait_port(bench.STUB_PORT)
        log = open(d / "server.log", "w")
        server = subprocess.Popen(
            pin_cmd([args.bin, "run", "-c", str(cfg)], args.server_cpus),
            stdout=log,
            stderr=subprocess.STDOUT,
            env=dict(
                os.environ,
                RUST_LOG="warn",
                # An `e2e` build then answers after two seconds of listening, not ten minutes.
                **({"WRENDNS_E2E_DHCP_LISTEN_MIN_SECS": "2"} if args.v6 else {}),
            ),
        )
        # A start that fails below must not leave this node behind: it keeps the ports, and the next
        # run would measure it instead of its own.
        atexit.register(bench.stop, stub, "stub upstream")
        atexit.register(bench.stop, server, "wrendns")
        bench.wait_ready(f"http://127.0.0.1:{bench.METRICS_PORT}/readyz", server)
        if args.v6:
            wait_v6_answers()
        if args.settle > 0:
            time.sleep(args.settle)
        dns_target = ("127.0.0.1", bench.DNS_PORT)

    attempts: list[dict] = []
    sink = socket.socket(socket.AF_INET6 if args.v6 else socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("::1" if args.v6 else "127.0.0.1", 0))
    print(f"processor: {cpu_model()}, kernel {os.uname().release}", file=sys.stderr)
    if server:
        print(f"DHCP threads: {dhcp_policies(server.pid)}", file=sys.stderr)

    def measure(n: int) -> dict:
        quiet_runs: list[dict] = []
        flood_runs: list[dict] = []
        control_runs: list[dict] = []
        for rnd in range(args.rounds):
            # `control` sends the same packets to a socket that nobody reads. What it does to DNS is
            # the machine's doing; only what `flood` does beyond that is the node's.
            order = ("quiet", "flood", "control") if rnd % 2 == 0 else ("control", "flood", "quiet")
            for mode in order:
                target = {"flood": dhcp_target, "control": sink.getsockname()}.get(mode)
                fl = (
                    Flooder(target, args.flood_threads, frames, cpus=args.flood_cpus)
                    if target
                    else None
                )
                res = run_window(
                    dns_target, hot, args.duration, args, fl, server.pid if server else None
                )
                res["round"] = rnd + 1
                res["mode"] = mode
                if mode == "quiet":
                    quiet_runs.append(res)
                elif mode == "flood":
                    flood_runs.append(res)
                else:
                    control_runs.append(res)
                print(
                    f"comparison {n} round {rnd + 1} {mode:7s}: qps={res['qps']:,.0f} loss={res['loss_pct']}% "
                    f"p50={res['latency_us']['p50']}us p99={res['latency_us']['p99']}us "
                    f"dhcp_pps={res['dhcp_pps']:,.0f} "
                    + " ".join(f"{k}={v:,.0f}" for k, v in res["sched"].items()),
                    file=sys.stderr,
                )
        attempts.append({"ref": quiet_runs, "subject": flood_runs, "control": control_runs})
        return attempts[-1]

    try:
        # Warm DNS cache.
        bench.measure(
            dns_target,
            str(hot),
            3,
            threads=args.dns_threads,
            clients=args.clients,
            outstanding=args.outstanding,
        )
        verdict = flood_verdict.judge(
            measure,
            {"ref": "quiet"},
            args.max_regression,
            args.min_abs_us,
            lambda line: print(line, file=sys.stderr, flush=True),
        )
        rss = bench.proc_stats(server.pid) if server else None
        if server and args.v6:
            check_v6_heard()
    finally:
        bench.stop(server, "wrendns")
        bench.stop(stub, "stub upstream")
        if tmp is not None:
            tmp.cleanup()

    # The summary numbers are those of the first comparison, which every run makes.
    quiet_runs, flood_runs, control_runs = (attempts[0][k] for k in ("ref", "subject", "control"))
    q_p50 = statistics.median(r["latency_us"]["p50"] for r in quiet_runs)
    f_p50 = statistics.median(r["latency_us"]["p50"] for r in flood_runs)
    q_p99 = statistics.median(r["latency_us"]["p99"] for r in quiet_runs)
    f_p99 = statistics.median(r["latency_us"]["p99"] for r in flood_runs)
    max_loss = max(r["loss_pct"] for r in quiet_runs + flood_runs)
    servfails = sum(r.get("rcodes", {}).get("SERVFAIL", 0) for r in quiet_runs + flood_runs)
    c_p99 = statistics.median(r["latency_us"]["p99"] for r in control_runs)
    med_pps = statistics.median(r["dhcp_pps"] for r in flood_runs)

    p50_delta_us = round(f_p50 - q_p50, 1)
    p99_delta_us = round(f_p99 - q_p99, 1)
    p50_delta = ((f_p50 - q_p50) / q_p50 * 100.0) if q_p50 > 0 else 0.0
    p99_delta = ((f_p99 - q_p99) / q_p99 * 100.0) if q_p99 > 0 else 0.0

    summary = {
        "schema": 1,
        "mode": "dhcp6-flood" if args.v6 else "dhcp-flood",
        "started": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "git": bench.git_info(),
        "host": bench.host_info(),
        "params": {
            "workers": args.workers,
            "server_cpus": args.server_cpus,
            "dns_cpus": args.dns_cpus,
            "flood_cpus": args.flood_cpus,
            "rounds": args.rounds,
            "duration": args.duration,
            "rate": args.rate,
            "dns_threads": args.dns_threads,
            "flood_threads": args.flood_threads,
            "dhcp_target": args.dhcp_target,
            "max_regression_pct": args.max_regression,
            "min_abs_us": args.min_abs_us,
        },
        "summary": {
            "quiet_p50_us": q_p50,
            "flood_p50_us": f_p50,
            "p50_delta_us": p50_delta_us,
            "p50_delta_pct": round(p50_delta, 2),
            "quiet_p99_us": q_p99,
            "flood_p99_us": f_p99,
            "p99_delta_us": p99_delta_us,
            "p99_delta_pct": round(p99_delta, 2),
            "control_p50_us": statistics.median(r["latency_us"]["p50"] for r in control_runs),
            "control_p99_us": c_p99,
            "cpu": cpu_model(),
            "max_dns_loss_pct": max_loss,
            "dns_servfails": servfails,
            "median_dhcp_pps": round(med_pps, 1),
            "server_rss": rss,
        },
        "quiet_runs": quiet_runs,
        "flood_runs": flood_runs,
        "control_runs": control_runs,
        "verdict": {"ok": verdict["ok"], "rule": verdict["rule"]},
        "repeat": attempts[1] if len(attempts) > 1 else None,
    }

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%SZ}-dhcp-flood.json"
    path.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["summary"], indent=2))
    print(f"wrote {path}", file=sys.stderr)

    if not verdict["ok"]:
        print(
            f"FAIL: DNS regressed under DHCP flood ({verdict['rule']}). The control is the same packets "
            "to a socket that nobody reads: if it is slow too, suspect the machine. dns_wait_ms above "
            "is how long the DNS workers waited for a core.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
