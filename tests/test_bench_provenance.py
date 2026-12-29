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


class BenchProvenance(unittest.TestCase):
    def setUp(self):
        self.bench = json.loads(BENCH.read_text())

    def test_the_bench_names_the_commit_and_the_day(self):
        self.assertIn("commit", self.bench, "bench.json carries no commit")
        self.assertTrue(self.bench["commit"], "bench.json carries an empty commit")
        self.assertIn("measured_at", self.bench, "bench.json carries no measured_at")
        self.assertRegex(self.bench["measured_at"], r"^\d{4}-\d{2}-\d{2}$")

    def test_the_published_figure_is_a_median_of_runs(self):
        runs = self.bench.get("runs")
        self.assertIsInstance(runs, list, "bench.json carries no list of runs")
        self.assertGreaterEqual(len(runs), 3,
                                "a published throughput needs at least three runs, got %d" % len(runs or []))
        self.assertIn("spread_pct", self.bench, "bench.json carries no spread")
        median = sorted(runs)[len(runs) // 2]
        self.assertAlmostEqual(self.bench["totals"]["seconds"], median, delta=0.05,
                               msg="published seconds are not the median run")


if __name__ == "__main__":
    unittest.main()
