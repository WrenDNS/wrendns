#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for bench/flood_verdict.py (OPS-008, CLU-004, NFR-001), on rounds recorded in CI and on
synthetic ones, with no root and no network. Run: python3 scripts/test_flood_verdict.py"""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("flood_verdict", HERE.parent / "bench" / "flood_verdict.py")
assert SPEC and SPEC.loader
verdict = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verdict)

RUNS = json.loads((HERE / "testdata" / "dhcp_flood_rounds.json").read_text(encoding="utf-8"))["runs"]


def window(p50: float, p99: float, loss: float = 0.0, servfail: int = 0) -> dict:
    return {"loss_pct": loss, "latency_us": {"p50": p50, "p99": p99}, "rcodes": {"SERVFAIL": servfail}}


def recorded(job: int, check: str, add: float = 0.0) -> dict:
    """The rounds of one CI run; `add` slows the flood windows' p99, and not the control's."""
    run = next(r for r in RUNS if r["job"] == job and r["check"] == check)
    return {
        key: [window(p50, p99 + (add if mode == "flood" else 0.0)) for p50, p99 in run[mode]]
        for key, mode in (("ref", "quiet"), ("subject", "flood"), ("control", "control"))
    }


def judge(*comparisons: dict) -> tuple[dict, int, str]:
    """(verdict, comparisons measured, what was printed)."""
    asked: list[int] = []
    out: list[str] = []

    def measure(n: int) -> dict:
        asked.append(n)
        return comparisons[n - 1]

    result = verdict.judge(measure, {"ref": "quiet"}, 25.0, 25.0, out.append)
    return result, len(asked), "\n".join(out)


def synthetic(flood_p99: list[float], quiet_p99: float = 50.0) -> dict:
    return {
        "ref": [window(40.0, quiet_p99) for _ in flood_p99],
        "subject": [window(40.0, p99) for p99 in flood_p99],
        "control": [window(40.0, quiet_p99) for _ in flood_p99],
    }


class Recorded(unittest.TestCase):
    def test_ops_008_a_failure_that_passed_on_the_next_try_passes(self) -> None:
        # The same commit failed the old rule and passed when the job ran again.
        for first, again, check in ((163200709645, 163219903835, "v6"), (163021813399, 163042194703, "v4")):
            result, asked, out = judge(recorded(first, check), recorded(again, check))
            self.assertTrue(result["ok"], out)
            self.assertEqual(asked, 2)
            self.assertIn("slow once", result["rule"])

    def test_ops_008_a_quiet_run_is_measured_once_and_prints_its_numbers(self) -> None:
        result, asked, out = judge(recorded(163079187094, "v4"))
        self.assertEqual((result["ok"], asked), (True, 1))
        self.assertIn("p99 over 7 rounds: vs quiet +10.0us", out)
        self.assertIn("vs control +4.0us", out)
        self.assertIn("PASS: within the limit", out)


class RealSlowdown(unittest.TestCase):
    def test_nfr_001_a_slow_node_with_a_quiet_control_fails(self) -> None:
        for job in (163079187094, 163163128477, 162911683175):
            for check in ("v4", "v6"):
                slow = recorded(job, check, add=60.0)
                result, asked, out = judge(slow, slow)
                self.assertFalse(result["ok"], out)
                self.assertEqual(asked, 2)

    def test_nfr_001_twice_as_slow_in_most_rounds_fails(self) -> None:
        slow = synthetic([120, 120, 50, 120, 120, 50, 120])
        result, _, out = judge(slow, slow)
        self.assertFalse(result["ok"], out)
        self.assertIn("FAIL: slow over the rounds of both", out)

    def test_nfr_001_a_slow_control_does_not_excuse_the_flood(self) -> None:
        slow = synthetic([120] * 7)
        slow["control"] = [window(40.0, 120.0) for _ in range(7)]
        self.assertFalse(judge(slow, slow)[0]["ok"])

    def test_nfr_001_the_limit_needs_both_the_share_and_the_time(self) -> None:
        self.assertTrue(judge(synthetic([75] * 7))[0]["ok"])  # +25 us is not above 25
        self.assertFalse(judge(*[synthetic([76] * 7)] * 2)[0]["ok"])
        self.assertTrue(judge(synthetic([230] * 7, quiet_p99=200.0))[0]["ok"])  # +30 us, 15 %

    def test_nfr_001_p50_alone_fails(self) -> None:
        slow = synthetic([50] * 7)
        slow["subject"] = [window(90.0, 50.0) for _ in range(7)]
        self.assertFalse(judge(slow, slow)[0]["ok"])


class Hard(unittest.TestCase):
    def test_clu_004_a_lost_answer_or_a_servfail_fails_at_once(self) -> None:
        for bad in (window(40, 50, loss=0.01), window(40, 50, servfail=1)):
            for key in ("ref", "subject"):
                attempt = synthetic([50] * 7)
                attempt[key][3] = bad
                result, asked, out = judge(attempt)
                self.assertEqual((result["ok"], asked), (False, 1), out)

    def test_clu_004_a_lost_answer_in_the_repeat_fails(self) -> None:
        second = synthetic([50] * 7)
        second["subject"][0] = window(40, 50, loss=1.0)
        result, _, out = judge(synthetic([120] * 7), second)
        self.assertFalse(result["ok"], out)
        self.assertIn("comparison 2", result["rule"])


if __name__ == "__main__":
    unittest.main()
