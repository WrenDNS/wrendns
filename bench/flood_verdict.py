#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""REQ: OPS-008, CLU-004, NFR-001 — the verdict of the latency checks in dhcp_flood.py.

A comparison is one set of rounds. Each round has a `ref` window (quiet, or no leases), a `subject`
window (flood, or 10,000 leases) and, for the flood checks, a `control` window (the same packets to
a socket that nobody reads). For p50 and for p99:

  delta = median over the rounds of (subject - ref in the same round)
  slow  = delta > min_abs_us and delta / median(ref) > max_pct

If p50 or p99 of the first comparison is slow, the whole comparison is run once more and the same
test is made on the rounds of both together; the check fails when that is slow. A lost answer or a
SERVFAIL fails at once. The control is printed beside the verdict and does not decide it: on the
recorded runs, excusing a slow flood by a slow control missed more real slowdowns than the repeat.

No I/O here, so scripts/test_dhcp_flood.py runs it on recorded rounds.
"""

from __future__ import annotations

import statistics
from collections.abc import Callable

PERCENTILES = ("p50", "p99")


def hard_failure(attempt: dict) -> str | None:
    """A lost answer or a SERVFAIL in a ref or subject window."""
    runs = attempt["ref"] + attempt["subject"]
    loss = max(r["loss_pct"] for r in runs)
    servfails = sum(r.get("rcodes", {}).get("SERVFAIL", 0) for r in runs)
    if loss == 0.0 and servfails == 0:
        return None
    return f"loss={loss}%, servfails={servfails}"


def _against(runs: list[dict], subject: list[float], pct: str) -> tuple[float, float, float]:
    """(median per-round difference, its share of the median, that median)."""
    base = [r["latency_us"][pct] for r in runs]
    delta = statistics.median(s - b for s, b in zip(subject, base, strict=True))
    level = statistics.median(base)
    return delta, delta / level * 100.0 if level > 0 else 0.0, level


def compare(attempt: dict, names: dict, max_pct: float, min_abs_us: float) -> tuple[bool, list[str]]:
    """Returns (slow, one line per percentile with the numbers and what they mean)."""
    slow_any = False
    lines = []
    for pct in PERCENTILES:
        subject = [r["latency_us"][pct] for r in attempt["subject"]]

        delta, rise, level = _against(attempt["ref"], subject, pct)
        slow = delta > min_abs_us and rise > max_pct
        slow_any |= slow
        line = (
            f"{pct} over {len(subject)} rounds: vs {names['ref']} {delta:+.1f}us/{rise:+.1f}% "
            f"(median {level:.1f}us) -> {'SLOW' if slow else 'ok'}"
        )
        if attempt.get("control"):
            delta, rise, level = _against(attempt["control"], subject, pct)
            line += f"; for information, vs control {delta:+.1f}us/{rise:+.1f}% (median {level:.1f}us)"
        lines.append(line)
    return slow_any, lines


def judge(
    measure: Callable[[int], dict],
    names: dict,
    max_pct: float,
    min_abs_us: float,
    log: Callable[[str], None],
) -> dict:
    """Calls `measure(1)`, and `measure(2)` if the first comparison is slow. Returns
    {"ok", "rule"}; `log` gets every number and the deciding rule."""
    log(
        f"verdict limit: more than {max_pct:g}% and more than {min_abs_us:g}us, "
        "median of the per-round differences"
    )
    rounds: dict[str, list] = {}
    ok, rule = True, "within the limit"
    for n in (1, 2):
        attempt = measure(n)
        for key, runs in attempt.items():
            rounds[key] = rounds.get(key, []) + runs
        hard = hard_failure(attempt)
        if hard:
            ok, rule = False, f"lost answer or SERVFAIL in comparison {n} ({hard}); not repeated"
            break
        slow, lines = compare(rounds, names, max_pct, min_abs_us)
        for line in lines:
            log(f"comparison {n} {line}")
        if not slow:
            if n == 2:
                rule = "slow once, within the limit over the rounds of both comparisons"
            break
        if n == 1:
            log("comparison 1 is slow: repeating it once, then judging the rounds of both together")
        else:
            ok, rule = False, "slow over the rounds of both comparisons"
    log(f"{'PASS' if ok else 'FAIL'}: {rule}")
    return {"ok": ok, "rule": rule}
