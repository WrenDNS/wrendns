#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""REQ: AGT-901, NFR-001, CLU-004 (T59.3 AC9; ADR-1149; design §13) — DNS p99 & peak RSS benchmark
with two busy assistant conversations, each queueing 25 read-only tool calls (at most 2 running in
parallel per conversation) with placeholder scrubbing enabled.

Requires a `bench-fast` binary built with the test-only `assistant-test` feature (never enabled in
release builds):
  CARGO_INCREMENTAL=0 cargo build --profile bench-fast -p wrendns --features assistant-test
  python3 bench/assistant_load.py --bin target/bench-fast/wrendns --rounds 4 --duration 8 --rate 20000
"""

from __future__ import annotations

import argparse
import datetime
import http.client
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bench  # noqa: E402
import corpus  # noqa: E402

API_PORT = 18053
TEST_KEY = "sk-ant-bench-fixture-key-0001"
PASS = "correct horse battery"

# Cycle of 7 schema-valid read-only tools exercising query log, stats, explain, and config paths.
TOOL_CYCLE: list[tuple[str, dict]] = [
    ("get_overview", {"window": "-1h", "scope": None}),
    (
        "search_queries",
        {
            "name": None,
            "client": None,
            "group": None,
            "status": None,
            "qtype": None,
            "rcode": None,
            "from": "-1h",
            "to": None,
            "minLatencyMs": None,
            "limit": 100,
            "cursor": None,
            "order": None,
            "after": None,
            "trace": None,
            "scope": None,
        },
    ),
    (
        "top_items",
        {
            "kind": "domains",
            "hour": "current",
            "client": None,
            "group": None,
            "from": None,
            "to": None,
            "limit": 50,
            "scope": None,
        },
    ),
    ("upstream_health", {}),
    ("explain_decision", {"name": "example.com", "client": None, "qtype": "A"}),
    ("get_config", {"section": "groups"}),
    ("latency_breakdown", {"by": "stage", "hour": "current", "histogram": None, "scope": None}),
]


def sse_frame(event: str, data: dict) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode("utf-8")


class FakeState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.busy = False
        self.calls = 0
        self.tool_batches = 0
        self.seq = 0
        self.pre_delay_s = 0.0

    def next_id(self) -> int:
        with self.lock:
            self.seq += 1
            return self.seq


def make_handler(state: FakeState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            if self.path != "/v1/messages":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            msgs = body.get("messages") or []
            last_content = msgs[-1].get("content") if msgs else None
            has_tool_result = isinstance(last_content, list) and any(
                isinstance(b, dict) and b.get("type") == "tool_result" for b in last_content
            )

            with state.lock:
                state.calls += 1
                busy = state.busy
                delay = state.pre_delay_s
                call_num = state.calls

            emit_tools = busy and not has_tool_result
            if emit_tools:
                with state.lock:
                    state.tool_batches += 1

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()

            try:
                self.wfile.write(
                    sse_frame(
                        "message_start",
                        {
                            "type": "message_start",
                            "message": {
                                "id": f"msg_bench_{call_num}",
                                "model": "claude-sonnet-5-5",
                                "usage": {"input_tokens": 100, "output_tokens": 0},
                            },
                        },
                    )
                )
                self.wfile.flush()
                if emit_tools:
                    if delay > 0:
                        time.sleep(delay)
                    # Queue exactly 25 valid read tool calls per turn (MAX_TOOL_CALLS_PER_TURN).
                    for idx in range(25):
                        name, args = TOOL_CYCLE[(call_num + idx) % len(TOOL_CYCLE)]
                        tuid = f"tu_{state.next_id()}"
                        self.wfile.write(
                            sse_frame(
                                "content_block_start",
                                {
                                    "type": "content_block_start",
                                    "index": idx,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": tuid,
                                        "name": name,
                                        "input": {},
                                    },
                                },
                            )
                        )
                        self.wfile.write(
                            sse_frame(
                                "content_block_delta",
                                {
                                    "type": "content_block_delta",
                                    "index": idx,
                                    "delta": {
                                        "type": "input_json_delta",
                                        "partial_json": json.dumps(args),
                                    },
                                },
                            )
                        )
                        self.wfile.write(
                            sse_frame(
                                "content_block_stop",
                                {"type": "content_block_stop", "index": idx},
                            )
                        )
                    stop_reason = "tool_use"
                    out_tokens = 250
                else:
                    self.wfile.write(
                        sse_frame(
                            "content_block_start",
                            {
                                "type": "content_block_start",
                                "index": 0,
                                "content_block": {"type": "text", "text": ""},
                            },
                        )
                    )
                    self.wfile.write(
                        sse_frame(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": "Batch complete."},
                            },
                        )
                    )
                    self.wfile.write(
                        sse_frame("content_block_stop", {"type": "content_block_stop", "index": 0})
                    )
                    stop_reason = "end_turn"
                    out_tokens = 10

                self.wfile.write(
                    sse_frame(
                        "message_delta",
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": stop_reason, "stop_details": None},
                            "usage": {"input_tokens": 100, "output_tokens": out_tokens},
                        },
                    )
                )
                self.wfile.write(sse_frame("message_stop", {"type": "message_stop"}))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    return Handler


def pin_cmd(cmd: list[str], cpus: str | None) -> list[str]:
    if cpus and shutil.which("taskset"):
        return ["taskset", "-c", cpus, *cmd]
    return cmd


def pinned_dnsperf(cpus: str, tmp: pathlib.Path) -> None:
    real = shutil.which("dnsperf")
    if not real or not shutil.which("taskset"):
        return
    shim = tmp / "bin"
    shim.mkdir(exist_ok=True)
    wrapper = shim / "dnsperf"
    wrapper.write_text(f"#!/bin/sh\nexec taskset -c {cpus} {real} \"$@\"\n")
    wrapper.chmod(0o755)
    os.environ["PATH"] = f"{shim}:{os.environ.get('PATH', '')}"


def api_json(
    method: str,
    path: str,
    body: dict | None = None,
    cookie: str | None = None,
    csrf: str | None = None,
) -> tuple[int, dict, dict[str, str]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(
        f"http://127.0.0.1:{API_PORT}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, (json.loads(raw) if raw else {}), hdrs
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {raw}") from e


def login_session(username: str, password: str) -> tuple[str, str]:
    st, body, hdrs = api_json(
        "POST", "/api/v1/auth/login", {"username": username, "password": password}
    )
    if st != 200:
        raise RuntimeError(f"login {username} failed: {st} {body}")
    cookie_hdr = hdrs.get("set-cookie", "").split(";", 1)[0]
    csrf = body.get("csrfToken", "")
    return cookie_hdr, csrf


def stream_turn(
    conv_id: str,
    cookie: str,
    csrf: str,
    prompt: str,
    counters: dict[str, int],
    lock: threading.Lock,
) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", API_PORT, timeout=60)
    payload = json.dumps({"text": prompt}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
        "Cookie": cookie,
        "X-CSRF-Token": csrf,
        "Content-Length": str(len(payload)),
    }
    try:
        conn.request("POST", f"/api/v1/assistant/conversations/{conv_id}/messages", payload, headers)
        resp = conn.getresponse()
        if resp.status != 200:
            body = resp.read().decode("utf-8", errors="replace")
            with lock:
                counters["errors"] += 1
            print(f"warn: conv {conv_id} turn HTTP {resp.status}: {body[:200]}", file=sys.stderr)
            return
        while True:
            line = resp.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").strip()
            if text.startswith("event: read_start"):
                with lock:
                    counters["read_start"] += 1
            elif text.startswith("event: read_done"):
                with lock:
                    counters["read_done"] += 1
            elif text.startswith("event: error"):
                with lock:
                    counters["errors"] += 1
    except Exception as exc:
        with lock:
            counters["errors"] += 1
        print(f"warn: conv {conv_id} stream error: {exc}", file=sys.stderr)
    finally:
        conn.close()


def server_config(workers: int, data_dir: pathlib.Path, upstream: str, fake_port: int) -> str:
    return f"""# Generated by bench/assistant_load.py — loopback-only AC9 benchmark.
config_version = 1

[node]
workers = {workers}
data_dir = "{data_dir}"
name = "bench-node"

[[listen]]
proto = "udp"
addr = "127.0.0.1:{bench.DNS_PORT}"

[[listen]]
proto = "tcp"
addr = "127.0.0.1:{bench.DNS_PORT}"

[[upstream]]
name = "stub"
url = "{upstream}"

[[upstream_group]]
name = "default"
members = ["stub"]

[[client]]
name = "Living Room TV"
match = ["192.168.50.10", "aa:bb:cc:11:22:33"]

[local]
device_domain = "home.arpa"

[api]
listen = "127.0.0.1:{API_PORT}"

[access]
allowed_networks = ["127.0.0.0/8"]

[telemetry.metrics]
listen = "127.0.0.1:{bench.METRICS_PORT}"

[telemetry.qlog]
enabled = true
privacy_level = 0
retention_days = 7

[assistant]
enabled = true
model = "claude-sonnet-5-5"
effort = "medium"
monthly_cap_usd = 500.0
daily_budget_usd = 500.0
conversation_budget_usd = 10.0
pseudonymize = true
api_base = "http://127.0.0.1:{fake_port}"
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", default="target/bench-fast/wrendns")
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--duration", type=int, default=8)
    ap.add_argument("--rate", type=int, default=20000)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--server-cpus", default="0,1")
    ap.add_argument("--dns-cpus", default="2,3")
    ap.add_argument("--dns-threads", type=int, default=2)
    ap.add_argument("--clients", type=int, default=16)
    ap.add_argument("--outstanding", type=int, default=64)
    ap.add_argument("--settle", type=float, default=4.0)
    ap.add_argument("--max-regression", type=float, default=15.0)
    ap.add_argument("--min-abs-us", type=float, default=50.0)
    args = ap.parse_args()

    bin_path = pathlib.Path(args.bin)
    if not bin_path.exists():
        print(f"error: binary not found: {bin_path}", file=sys.stderr)
        return 2

    corpora = HERE / "corpora"
    hot, _ = corpus.generate("cache-hot", corpora)

    fake_state = FakeState()
    fake_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fake_state))
    fake_port = fake_srv.server_address[1]
    fake_thread = threading.Thread(target=fake_srv.serve_forever, daemon=True)
    fake_thread.start()

    stub = None
    server = None
    tmp = tempfile.TemporaryDirectory(prefix="wrendns-assistant-load-")
    d = pathlib.Path(tmp.name)
    data_dir = d / "data"
    data_dir.mkdir()
    try:
        if args.dns_cpus:
            pinned_dnsperf(args.dns_cpus, d)
        cfg = d / "wrendns.toml"
        cfg.write_text(
            server_config(args.workers, data_dir, f"udp://127.0.0.1:{bench.STUB_PORT}", fake_port)
        )
        stub = subprocess.Popen(
            pin_cmd(
                [sys.executable, str(HERE / "stub_upstream.py"), "--port", str(bench.STUB_PORT)],
                args.dns_cpus,
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bench.wait_port(bench.STUB_PORT)
        log_file = open(d / "server.log", "w")
        server = subprocess.Popen(
            pin_cmd([str(bin_path), "run", "-c", str(cfg)], args.server_cpus),
            stdout=log_file,
            stderr=subprocess.STDOUT,
            env=dict(os.environ, RUST_LOG="warn"),
        )
        bench.wait_ready(f"http://127.0.0.1:{bench.METRICS_PORT}/readyz", server)
        bench.wait_port(API_PORT)
        token_path = data_dir / "setup-token"
        deadline = time.time() + 10.0
        while not token_path.exists() and time.time() < deadline:
            time.sleep(0.05)
        setup_token = token_path.read_text().strip()

        st, setup_body, setup_hdrs = api_json(
            "POST",
            "/api/v1/auth/setup",
            {"setupToken": setup_token, "username": "admin", "password": PASS},
        )
        if st not in (200, 201):
            raise RuntimeError(f"auth setup failed: {st} {setup_body}")
        admin_cookie = setup_hdrs.get("set-cookie", "").split(";", 1)[0]
        admin_csrf = setup_body.get("csrfToken", "")

        api_json(
            "PUT",
            "/api/v1/secrets/assistant.anthropic_key",
            {"value": TEST_KEY, "kind": "text"},
            cookie=admin_cookie,
            csrf=admin_csrf,
        )

        # Two separate operator sessions so each conversation has its own 120/min tool bucket.
        sessions: list[tuple[str, str, str]] = []
        for idx in (1, 2):
            uname = f"bench{idx}"
            api_json(
                "POST",
                "/api/v1/users",
                {"username": uname, "password": PASS, "role": "operator"},
                cookie=admin_cookie,
                csrf=admin_csrf,
            )
            cookie, csrf = login_session(uname, PASS)
            _, conv, _ = api_json(
                "POST",
                "/api/v1/assistant/conversations",
                {"model": "claude-sonnet-5-5", "effort": "medium", "pseudonymize": True},
                cookie=cookie,
                csrf=csrf,
            )
            sessions.append((conv["id"], cookie, csrf))

        dns_target = ("127.0.0.1", bench.DNS_PORT)
        # Warm DNS cache and populate qlog before measuring idle RSS.
        bench.measure(
            dns_target,
            str(hot),
            3,
            threads=args.dns_threads,
            clients=args.clients,
            outstanding=args.outstanding,
        )
        if args.settle > 0:
            time.sleep(args.settle)

        idle = bench.proc_stats(server.pid)
        peak_rss = idle.get("rss_kib") or 0
        peak_hwm = idle.get("hwm_kib") or 0

        quiet_runs: list[dict] = []
        busy_runs: list[dict] = []
        counters = {"read_start": 0, "read_done": 0, "errors": 0}
        c_lock = threading.Lock()

        for rnd in range(args.rounds):
            order = ("quiet", "busy") if rnd % 2 == 0 else ("busy", "quiet")
            for mode in order:
                if mode == "busy":
                    with fake_state.lock:
                        fake_state.busy = True
                        fake_state.pre_delay_s = 1.0
                    before_start = counters["read_start"]
                    stop_evt = threading.Event()
                    workers: list[threading.Thread] = []

                    def drive(cid: str, cookie: str, csrf: str, rnum: int) -> None:
                        # One 25-read batch per busy window keeps each user strictly inside 120/min.
                        stream_turn(
                            cid,
                            cookie,
                            csrf,
                            f"Round {rnum}: inspect Living Room TV DNS traffic and configuration.",
                            counters,
                            c_lock,
                        )
                        stop_evt.wait(0.01)

                    for cid, cookie, csrf in sessions:
                        t = threading.Thread(target=drive, args=(cid, cookie, csrf, rnd + 1), daemon=True)
                        t.start()
                        workers.append(t)

                    # Wait briefly until both conversations are in-flight before launching dnsperf.
                    wait_deadline = time.time() + 0.5
                    while time.time() < wait_deadline and counters["read_start"] <= before_start:
                        time.sleep(0.02)

                    sampling = threading.Event()

                    def sample_mem() -> None:
                        nonlocal peak_rss, peak_hwm
                        while not sampling.is_set():
                            st_mem = bench.proc_stats(server.pid)
                            if st_mem.get("rss_kib") and st_mem["rss_kib"] > peak_rss:
                                peak_rss = st_mem["rss_kib"]
                            if st_mem.get("hwm_kib") and st_mem["hwm_kib"] > peak_hwm:
                                peak_hwm = st_mem["hwm_kib"]
                            sampling.wait(0.5)

                    mem_thread = threading.Thread(target=sample_mem, daemon=True)
                    mem_thread.start()
                    res = bench.measure(
                        dns_target,
                        str(hot),
                        args.duration,
                        max_qps=args.rate,
                        threads=args.dns_threads,
                        clients=args.clients,
                        outstanding=args.outstanding,
                    )
                    sampling.set()
                    mem_thread.join(timeout=2.0)
                    with fake_state.lock:
                        fake_state.busy = False
                    stop_evt.set()
                    for t in workers:
                        t.join(timeout=15.0)
                    st_mem = bench.proc_stats(server.pid)
                    if st_mem.get("rss_kib") and st_mem["rss_kib"] > peak_rss:
                        peak_rss = st_mem["rss_kib"]
                    if st_mem.get("hwm_kib") and st_mem["hwm_kib"] > peak_hwm:
                        peak_hwm = st_mem["hwm_kib"]
                    res["round"] = rnd + 1
                    res["mode"] = mode
                    busy_runs.append(res)
                else:
                    res = bench.measure(
                        dns_target,
                        str(hot),
                        args.duration,
                        max_qps=args.rate,
                        threads=args.dns_threads,
                        clients=args.clients,
                        outstanding=args.outstanding,
                    )
                    res["round"] = rnd + 1
                    res["mode"] = mode
                    quiet_runs.append(res)
                print(
                    f"round {rnd + 1} {mode:5s}: qps={res['qps']:,.0f} loss={res['loss_pct']}% "
                    f"p50={res['latency_us']['p50']}us p99={res['latency_us']['p99']}us",
                    file=sys.stderr,
                )
        final_mem = bench.proc_stats(server.pid)
        if final_mem.get("hwm_kib") and final_mem["hwm_kib"] > peak_hwm:
            peak_hwm = final_mem["hwm_kib"]
    finally:
        with fake_state.lock:
            fake_state.busy = False
        bench.stop(server, "wrendns")
        bench.stop(stub, "stub upstream")
        fake_srv.shutdown()
        tmp.cleanup()

    q_p50 = statistics.median(r["latency_us"]["p50"] for r in quiet_runs)
    b_p50 = statistics.median(r["latency_us"]["p50"] for r in busy_runs)
    q_p99 = statistics.median(r["latency_us"]["p99"] for r in quiet_runs)
    b_p99 = statistics.median(r["latency_us"]["p99"] for r in busy_runs)
    q_qps = statistics.median(r["qps"] for r in quiet_runs)
    b_qps = statistics.median(r["qps"] for r in busy_runs)
    max_loss = max(r["loss_pct"] for r in quiet_runs + busy_runs)
    servfails = sum(r.get("rcodes", {}).get("SERVFAIL", 0) for r in quiet_runs + busy_runs)
    p99_delta_us = round(b_p99 - q_p99, 1)
    p99_delta_pct = round(((b_p99 - q_p99) / q_p99 * 100.0) if q_p99 > 0 else 0.0, 2)
    idle_rss_kib = idle.get("rss_kib") or 0
    rss_delta_kib = peak_rss - idle_rss_kib

    summary = {
        "schema": 1,
        "mode": "assistant-load",
        "started": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "git": bench.git_info(),
        "host": bench.host_info(),
        "params": vars(args),
        "quiet": {"median_qps": q_qps, "median_p50_us": q_p50, "median_p99_us": q_p99, "runs": quiet_runs},
        "busy": {"median_qps": b_qps, "median_p50_us": b_p50, "median_p99_us": b_p99, "runs": busy_runs},
        "p99_delta_us": p99_delta_us,
        "p99_delta_pct": p99_delta_pct,
        "max_loss_pct": max_loss,
        "servfails": servfails,
        "tool_batches_sent": fake_state.tool_batches,
        "reads_started": counters["read_start"],
        "reads_completed": counters["read_done"],
        "stream_errors": counters["errors"],
        "memory": {
            "idle_rss_kib": idle_rss_kib,
            "idle_rss_mib": round(idle_rss_kib / 1024.0, 2),
            "peak_rss_kib": peak_rss,
            "peak_rss_mib": round(peak_rss / 1024.0, 2),
            "peak_hwm_kib": peak_hwm,
            "peak_hwm_mib": round(peak_hwm / 1024.0, 2),
            "rss_delta_kib": rss_delta_kib,
            "rss_delta_mib": round(rss_delta_kib / 1024.0, 2),
        },
    }
    print(json.dumps(summary, indent=2))

    failed = []
    if max_loss > 0.1:
        failed.append(f"loss {max_loss}% > 0.1%")
    if servfails > 0:
        failed.append(f"SERVFAIL count {servfails} > 0")
    if counters["read_done"] < 50:
        failed.append(f"reads_completed {counters['read_done']} < 50")
    if p99_delta_us > args.min_abs_us and p99_delta_pct > args.max_regression:
        failed.append(f"p99 regression +{p99_delta_us}us (+{p99_delta_pct}%)")
    if failed:
        print("FAIL: " + "; ".join(failed), file=sys.stderr)
        return 1
    print(
        f"PASS: quiet p99={q_p99}us, busy p99={b_p99}us (delta {p99_delta_us:+}us / {p99_delta_pct:+}%), "
        f"reads={counters['read_done']}, idle={idle_rss_kib/1024:.1f} MiB, "
        f"peak RSS={peak_rss/1024:.1f} MiB (VmHWM={peak_hwm/1024:.1f} MiB, delta={rss_delta_kib/1024:+.1f} MiB)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
