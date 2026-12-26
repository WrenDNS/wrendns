#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""REQ: DSC-001, NFR-001 (T48.1, ADR-1169) — M48 E0 traffic-flows spike harness.

Generates synthetic NetFlow v9 and IPFIX captures, runs the standalone `wrendns-flows`
worker process pinned to CPU 0 (replayer on CPU 1 when `taskset` is available), and
measures steady VmRSS, peak VmHWM, single-core CPU%, UDP drop rate, SQLite flush time,
and on-disk DB size across 1k flows/s, 10k flows/s, the 65,536-conversation cap,
privacy levels 0–2, 1:100 sampling, and an unpaced saturating burst.

Usage:
  cargo build --profile bench-fast -p wrendns-flows
  python3 bench/flow_spike.py --bin target/bench-fast/wrendns-flows
"""

from __future__ import annotations

import argparse
import gzip
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

SCENARIOS = [
    {"name": "v9_1k", "protocol": "v9", "rate": 1000, "duration": 10.0, "cap_flows": 20000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "ipfix_1k", "protocol": "ipfix", "rate": 1000, "duration": 10.0, "cap_flows": 20000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "mixed_1k", "protocol": "mixed", "rate": 1000, "duration": 10.0, "cap_flows": 20000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "v9_10k", "protocol": "v9", "rate": 10000, "duration": 10.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "ipfix_10k", "protocol": "ipfix", "rate": 10000, "duration": 10.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "mixed_10k", "protocol": "mixed", "rate": 10000, "duration": 10.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    # Saturate full 65,536-conversation cap within one flush window.
    {"name": "mixed_10k_cap65k", "protocol": "mixed", "rate": 10000, "duration": 10.0, "cap_flows": 100000, "devices": 256, "remotes": 1024, "privacy": 0, "sampling": 1, "flush_secs": 20, "top_dest": 300},
    {"name": "mixed_10k_p1", "protocol": "mixed", "rate": 10000, "duration": 10.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 1, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "mixed_10k_p2", "protocol": "mixed", "rate": 10000, "duration": 10.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 2, "sampling": 1, "flush_secs": 5, "top_dest": 300},
    {"name": "sampled_10k", "protocol": "mixed", "rate": 10000, "duration": 10.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 100, "flush_secs": 5, "top_dest": 300},
    {"name": "max_rate", "protocol": "mixed", "rate": 0, "duration": 3.0, "cap_flows": 40000, "devices": 128, "remotes": 2000, "privacy": 0, "sampling": 1, "flush_secs": 5, "top_dest": 300},
]


def pin_cmd(cpus: str, cmd: list[str], use_taskset: bool) -> list[str]:
    if use_taskset:
        return ["taskset", "-c", cpus, *cmd]
    return cmd


def sample_proc(pid: int, stop_event: threading.Event, out: dict[str, int]) -> None:
    rss_max = 0
    hwm_max = 0
    status_path = pathlib.Path(f"/proc/{pid}/status")
    while not stop_event.is_set():
        try:
            text = status_path.read_text(encoding="ascii", errors="ignore")
        except OSError:
            break
        for line in text.splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_max = max(rss_max, int(parts[1]))
            elif line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    hwm_max = max(hwm_max, int(parts[1]))
        time.sleep(0.1)
    out["rss_kib"] = rss_max
    out["hwm_kib"] = hwm_max


def binary_sizes(bin_path: pathlib.Path) -> dict[str, int]:
    raw = bin_path.read_bytes()
    gz = gzip.compress(raw, compresslevel=9)
    return {"raw_bytes": len(raw), "gzip9_bytes": len(gz)}


def ensure_capture(
    bin_path: pathlib.Path,
    cache_dir: pathlib.Path,
    spec: dict,
    captures: dict[tuple, pathlib.Path],
) -> pathlib.Path:
    key = (spec["protocol"], spec["cap_flows"], spec["devices"], spec["remotes"], spec["sampling"])
    if key in captures:
        return captures[key]
    path = cache_dir / f"{spec['protocol']}_{spec['cap_flows']}_{spec['devices']}_{spec['remotes']}_s{spec['sampling']}.wrfl"
    cmd = [
        str(bin_path),
        "generate",
        "--out",
        str(path),
        "--protocol",
        spec["protocol"],
        "--flows",
        str(spec["cap_flows"]),
        "--devices",
        str(spec["devices"]),
        "--remote-hosts",
        str(spec["remotes"]),
        "--sampling",
        str(spec["sampling"]),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    captures[key] = path
    return path


def run_scenario(
    bin_path: pathlib.Path,
    tmp_dir: pathlib.Path,
    spec: dict,
    capture_path: pathlib.Path,
    duration_override: float | None,
    use_taskset: bool,
) -> dict:
    name = spec["name"]
    duration = duration_override if duration_override is not None else spec["duration"]
    db_path = tmp_dir / f"{name}.db"
    stats_path = tmp_dir / f"{name}.stats.json"

    worker_cmd = pin_cmd(
        "0",
        [
            str(bin_path),
            "worker",
            "--listen",
            "127.0.0.1:0",
            "--db",
            str(db_path),
            "--privacy",
            str(spec["privacy"]),
            "--max-conversations",
            "65536",
            "--top-dest",
            str(spec["top_dest"]),
            "--flush-secs",
            str(spec["flush_secs"]),
            "--idle-exit-ms",
            "1000",
            "--stats-out",
            str(stats_path),
        ],
        use_taskset,
    )
    worker = subprocess.Popen(
        worker_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert worker.stdout is not None
    ready_line = worker.stdout.readline().strip()
    if not ready_line:
        stderr = worker.stderr.read() if worker.stderr else ""
        raise RuntimeError(f"{name}: worker exited before ready: {stderr}")
    ready = json.loads(ready_line)
    addr = ready["addr"]
    pid = int(ready["pid"])

    # Let idle RSS settle briefly before sending traffic.
    time.sleep(0.5)

    sampled: dict[str, int] = {}
    stop_event = threading.Event()
    sampler = threading.Thread(target=sample_proc, args=(pid, stop_event, sampled), daemon=True)
    sampler.start()

    replay_cmd = pin_cmd(
        "1",
        [
            str(bin_path),
            "replay",
            "--capture",
            str(capture_path),
            "--target",
            addr,
            "--rate",
            str(spec["rate"]),
            "--duration-secs",
            str(duration),
        ],
        use_taskset,
    )
    replay_res = subprocess.run(replay_cmd, check=True, capture_output=True, text=True)
    replay = json.loads(replay_res.stdout.strip())

    rc = worker.wait(timeout=30)
    stop_event.set()
    sampler.join(timeout=2)
    if rc != 0:
        stderr = worker.stderr.read() if worker.stderr else ""
        raise RuntimeError(f"{name}: worker exited with {rc}: {stderr}")

    stats = json.loads(stats_path.read_text(encoding="utf-8"))
    sent = int(replay["flows_sent"])
    decoded = int(stats["decode"]["flow_records"])
    dropped = max(0, sent - decoded)
    loss_pct = (dropped / sent * 100.0) if sent > 0 else 0.0
    wall_s = float(stats["active_wall_s"])
    decoded_fps = (decoded / wall_s) if wall_s > 0 else 0.0
    peak_rss_kib = max(int(stats["peak_rss_kib"]), sampled.get("rss_kib", 0))
    peak_hwm_kib = max(int(stats["peak_hwm_kib"]), sampled.get("hwm_kib", 0))

    # Clean up per-scenario DB promptly.
    for ext in ("", "-wal", "-shm"):
        p = pathlib.Path(f"{db_path}{ext}")
        if p.exists():
            p.unlink()

    return {
        "name": name,
        "protocol": spec["protocol"],
        "privacy": spec["privacy"],
        "sampling": spec["sampling"],
        "target_fps": spec["rate"],
        "sent_flows": sent,
        "decoded_flows": decoded,
        "loss_pct": round(loss_pct, 3),
        "decoded_fps": round(decoded_fps, 1),
        "active_wall_s": round(wall_s, 3),
        "active_cpu_s": round(float(stats["active_cpu_s"]), 3),
        "active_cpu_pct": round(float(stats["active_cpu_pct"]), 2),
        "idle_rss_mib": round(int(stats["idle_rss_kib"]) / 1024.0, 2),
        "peak_rss_mib": round(peak_rss_kib / 1024.0, 2),
        "peak_hwm_mib": round(peak_hwm_kib / 1024.0, 2),
        "conv_hwm": int(stats["aggregate"]["high_water_conversations"]),
        "overflow_flows": int(stats["aggregate"]["overflow_flows"]),
        "flush_count": int(stats["flush_count"]),
        "flush_max_ms": round(int(stats["flush_max_us"]) / 1000.0, 2),
        "db_kib": round(int(stats["db_bytes"]) / 1024.0, 1),
        "sampled_decoded": int(stats["decode"]["sampled_flow_records"]),
    }


def print_markdown(rows: list[dict], sizes: dict[str, int]) -> None:
    print()
    print(f"Binary size: {sizes['raw_bytes']:,} B ({sizes['raw_bytes']/1024/1024:.2f} MiB), gzip -9: {sizes['gzip9_bytes']:,} B ({sizes['gzip9_bytes']/1024/1024:.2f} MiB)")
    print()
    print("| Scenario | Priv | Samp | Sent | Decoded | Loss % | Rate (f/s) | CPU % (1 core) | Idle RSS | Peak RSS | Peak HWM | Conv HWM | Overflow | Flush max (ms) | DB (KiB) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(
            f"| `{r['name']}` | {r['privacy']} | 1:{r['sampling']} | {r['sent_flows']:,} | "
            f"{r['decoded_flows']:,} | {r['loss_pct']:.2f}% | {r['decoded_fps']:,.0f} | "
            f"{r['active_cpu_pct']:.2f}% | {r['idle_rss_mib']:.2f} MiB | {r['peak_rss_mib']:.2f} MiB | "
            f"{r['peak_hwm_mib']:.2f} MiB | {r['conv_hwm']:,} | {r['overflow_flows']:,} | "
            f"{r['flush_max_ms']:.2f} | {r['db_kib']:.1f} |"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="M48 E0 traffic-flows spike harness")
    parser.add_argument("--bin", default="target/bench-fast/wrendns-flows", help="Path to wrendns-flows binary")
    parser.add_argument("--duration", type=float, default=None, help="Override scenario duration (seconds)")
    parser.add_argument("--json-out", default=None, help="Optional path to write full JSON results")
    args = parser.parse_args()

    bin_path = pathlib.Path(args.bin).resolve()
    if not bin_path.is_file():
        print(f"error: binary not found at {bin_path}", file=sys.stderr)
        return 1

    use_taskset = shutil.which("taskset") is not None
    sizes = binary_sizes(bin_path)
    rows: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="wrendns-flow-spike-") as td:
        tmp_dir = pathlib.Path(td)
        captures: dict[tuple, pathlib.Path] = {}
        for spec in SCENARIOS:
            cap_path = ensure_capture(bin_path, tmp_dir, spec, captures)
            print(f"running {spec['name']}...", file=sys.stderr, flush=True)
            row = run_scenario(bin_path, tmp_dir, spec, cap_path, args.duration, use_taskset)
            rows.append(row)

    payload = {
        "binary": str(bin_path),
        "taskset": use_taskset,
        "sizes": sizes,
        "scenarios": rows,
    }
    print_markdown(rows, sizes)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    else:
        print()
        print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
