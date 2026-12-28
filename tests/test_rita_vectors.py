"""The two RITA subscores, against every one of RITA's own test vectors.

COMPARISON.md used to say the histogram and duration subscores were a line-by-line
port that had never been checked against RITA's fixtures, because the fixtures were
"large and were not transcribed". They are about 450 lines of Go, and they are
transcribed now: comparison/rita_vectors.json holds all 13 cases from
TestGetDurationScore and all 11 from TestGetHistogramScore at the commit the
comparison names, inputs and expected outputs only, no RITA code.

Checking them found two things the port did not have:

- it hardcoded RITA's settings, so 13 of the 24 vectors could not be reproduced at
  all - a beacon_time_span of 5, 8 or 10 hours, a bimodal threshold of 1 or 6, a
  duration threshold below one. Both functions take those settings as parameters now,
  defaulting to RITA's own values;
- RITA refuses bimodal analysis below three hours of data, and the port did not. On
  RITA's own vector for that case it scored 1.0 where RITA scores 0.

With both fixed the port reproduces all 24 vectors exactly, and this test runs every
one of them on each run rather than a sample.
"""

from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from comparison import rita_port  # noqa: E402

VECTORS = os.path.join(ROOT, "comparison", "rita_vectors.json")
TOLERANCE = 1e-3


def load():
    with open(VECTORS) as fh:
        return json.load(fh)


def duration_case(case):
    """(matched, reason) for one RITA duration vector."""
    try:
        score, extra = rita_port.duration_score(
            case["dataset_min"], case["dataset_max"], case["hist_min"], case["hist_max"],
            case["total_bars"], case["longest_consecutive_run"],
            case["min_hours_threshold"], case["ideal_consistency_hours"])
        errored = extra.get("reason") == "invalid range"
    except (ValueError, ZeroDivisionError) as exc:
        errored, score, extra = True, 0.0, {"error": str(exc)}
    if case["expected_error"]:
        return errored, "expected an error, got a score" if not errored else ""
    if errored:
        return False, "raised where RITA returns a score"
    matched = (abs((extra.get("coverage") or 0.0) - case["expected_coverage"]) < TOLERANCE
               and abs((extra.get("consistency") or 0.0) - case["expected_consistency"]) < TOLERANCE
               and abs((score or 0.0) - case["expected_score"]) < TOLERANCE)
    return matched, "coverage %s vs %s, consistency %s vs %s, score %s vs %s" % (
        extra.get("coverage"), case["expected_coverage"],
        extra.get("consistency"), case["expected_consistency"],
        score, case["expected_score"])


def histogram_case(case):
    """(matched, reason) for one RITA histogram vector."""
    try:
        score, extra = rita_port.histogram_score(
            case["ts_list"] or [], case["dataset_min"], case["dataset_max"],
            case["beacon_time_span"], case["modal_sensitivity"],
            case["bimodal_outlier_removal"], case["min_hours_for_bimodal_analysis"])
        errored = False
    except (ValueError, ZeroDivisionError) as exc:
        errored, score, extra = True, 0.0, {"error": str(exc)}
    if case["expected_error"]:
        return errored, "expected an error, got a score" if not errored else ""
    if errored:
        return False, "raised where RITA returns a score"
    matched = (abs((score or 0.0) - case["expected_score"]) < TOLERANCE
               and extra.get("bars") == case["expected_total_bars"]
               and extra.get("longest_run") == case["expected_longest_run"])
    return matched, "score %s vs %s, bars %s vs %s, run %s vs %s" % (
        score, case["expected_score"], extra.get("bars"), case["expected_total_bars"],
        extra.get("longest_run"), case["expected_longest_run"])


class RitaVectors(unittest.TestCase):
    def check(self, key, runner, expected):
        cases = load()[key]
        self.assertEqual(len(cases), expected,
                         "the number of transcribed %s vectors changed; re-read the source" % key)
        failures = ["%s (%s)" % (case["name"], why)
                    for case in cases for ok, why in [runner(case)] if not ok]
        self.assertEqual(failures, [], "%s no longer matches RITA on: %s" % (key, "; ".join(failures)))

    def test_duration_matches_every_vector(self):
        self.check("duration_score", duration_case, 13)

    def test_histogram_matches_every_vector(self):
        self.check("histogram_score", histogram_case, 11)

    def test_the_vectors_carry_their_provenance(self):
        data = load()
        self.assertIn("activecm/rita", data["source"])
        self.assertIn(data["commit"], data["source"])


if __name__ == "__main__":
    unittest.main()
