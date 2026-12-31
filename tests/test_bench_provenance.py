"""The throughput figure must say which code and which runs produced it.

The bench used to publish a single pass with no commit recorded, and its number had
been quoted on the README, the facts page and the header drawing for weeks while the
engine moved under it. Re-measuring found a 14 percent swing between runs minutes
apart, so a single pass was never a measurement either.

This fails if results/bench.json loses the commit, the date, the runs or the spread.
"""

from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BENCH = ROOT / "results" / "bench.json"
LIVE = ROOT / "results" / "live.json"
EXTERNAL = ROOT / "results" / "external.json"
FP_RATE = ROOT / "results" / "fp_rate.json"


class BenchProvenance(unittest.TestCase):
    def setUp(self):
        self.bench = json.loads(BENCH.read_text())

    def test_the_bench_names_the_commit_and_the_day(self):
        self.assertIn("commit", self.bench, "bench.json carries no commit")
        self.assertTrue(self.bench["commit"], "bench.json carries an empty commit")
        self.assertIn("measured_at", self.bench, "bench.json carries no measured_at")
        self.assertRegex(self.bench["measured_at"], r"^\d{4}-\d{2}-\d{2}$")

    def test_the_published_figure_is_a_median_of_measurements(self):
        # A measurement is a run inside an invocation or an invocation on its own, and the figure
        # has to be the median of at least three of them: one reading of a host-dependent
        # quantity is the shape this file exists to retire.
        runs = self.bench.get("runs") or []
        invocations = self.bench.get("invocations") or []
        self.assertGreaterEqual(max(len(runs), len(invocations)), 3,
                                "a published throughput needs at least three measurements, got "
                                "%d runs and %d invocations" % (len(runs), len(invocations)))
        self.assertIn("spread_pct", self.bench, "bench.json carries no spread")
        sample = invocations if len(invocations) >= len(runs) else runs
        median = sorted(sample)[len(sample) // 2]
        self.assertAlmostEqual(self.bench["totals"]["seconds"], median, delta=0.05,
                               msg="published seconds are not the median measurement")

    def test_the_host_can_be_placed_against_another(self):
        # A throughput on a host whose speed is not recorded is a number with no scale: the same
        # code measured 17.4 s and 32.4 s on two hosts whose other fields were identical.
        hosts = self.bench.get("hosts")
        self.assertIsInstance(hosts, list, "bench.json carries no host records")
        self.assertTrue(hosts, "bench.json records no hosts")
        for entry in hosts:
            self.assertTrue(entry.get("calibration_seconds") or entry.get("calibration_note"),
                            "%s carries no calibration and no note saying why" % entry.get("host"))


class LivePathProvenance(unittest.TestCase):
    """The live-path latency is quoted on the page; it must name its engine too."""

    def test_the_live_replay_names_the_commit(self):
        live = json.loads(LIVE.read_text())
        self.assertIn("commit", live, "results/live.json carries no commit")
        self.assertTrue(live["commit"], "results/live.json carries an empty commit")

    def test_every_latency_is_a_positive_offset_or_absent(self):
        live = json.loads(LIVE.read_text())
        examined = 0
        for row in live["captures"]:
            value = row.get("first_finding_at_capture_s")
            if value is None:
                continue
            examined += 1
            self.assertGreater(value, 0, "%s reports a first finding at %s s" % (row["id"], value))
        self.assertGreater(examined, 0, "no latency examined")


class OtherPublishedNumbers(unittest.TestCase):
    """The external-capture result and the false-positive rate are quoted too."""

    def test_external_rows_name_the_commit(self):
        rows = json.loads(EXTERNAL.read_text())
        self.assertTrue(rows, "results/external.json is empty")
        missing = [r["id"] for r in rows if not r.get("commit")]
        self.assertEqual([], missing, "these rows carry no commit: %s" % missing)

    def test_fp_rate_names_the_commit_and_the_day(self):
        rate = json.loads(FP_RATE.read_text())
        self.assertTrue(rate.get("commit"), "results/fp_rate.json carries no commit")
        self.assertRegex(rate.get("generated", ""), r"^\d{4}-\d{2}-\d{2}$")
        self.assertIsNotNone(rate["benign"]["false_positives_per_gb"],
                             "the false-positive rate is not stated")


if __name__ == "__main__":
    unittest.main()
