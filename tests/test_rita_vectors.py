"""The two RITA subscores, against RITA's own test vectors.

COMPARISON.md used to say the histogram and duration subscores were a line-by-line
port that had never been checked against RITA's fixtures, because the fixtures were
"large and were not transcribed". They were four hundred lines of Go and they are
transcribed now: comparison/rita_vectors.json holds every case from
TestGetDurationScore and TestGetHistogramScore at the commit the comparison names,
inputs and expected outputs only.

What the vectors show, and what this test pins:

- every case that uses the settings this port ships with matches exactly. That is 9
  of 9 duration cases and 2 of 2 histogram cases;
- the other 13 cases vary a setting the port hardcodes - beacon_time_span of 5, 8 or
  10 hours instead of 24, min_hours_for_bimodal_analysis of 1 or 6 instead of 11,
  min_hours_threshold and ideal_consistency_hours below 1. The port cannot match
  those, because it has no way to be told about them. That is a real limit of the
  port and it is now written down rather than implied.

So the test asserts two things: the comparable cases all match, and the split stays
what it was measured at. Parameterising the port would move the second number and
should move it deliberately, not by accident.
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
    """(matched, comparable) for one RITA duration vector."""
    comparable = (case["min_hours_threshold"] == rita_port.DURATION_MIN_HOURS_SEEN
                  and case["ideal_consistency_hours"] == rita_port.DURATION_IDEAL_HOURS_SEEN)
    try:
        score, extra = rita_port.duration_score(
            case["dataset_min"], case["dataset_max"], case["hist_min"], case["hist_max"],
            case["total_bars"], case["longest_consecutive_run"])
        errored = extra.get("reason") == "invalid range"
    except (ValueError, ZeroDivisionError):
        errored, score, extra = True, 0.0, {}
    if case["expected_error"]:
        return errored, comparable
    if errored:
        return False, comparable
    return (abs((extra.get("coverage") or 0.0) - case["expected_coverage"]) < TOLERANCE
            and abs((extra.get("consistency") or 0.0) - case["expected_consistency"]) < TOLERANCE
            and abs((score or 0.0) - case["expected_score"]) < TOLERANCE), comparable


def histogram_case(case):
    """(matched, comparable) for one RITA histogram vector."""
    comparable = (case["beacon_time_span"] == rita_port.BEACON_TIME_SPAN
                  and case["min_hours_for_bimodal_analysis"] == rita_port.BIMODAL_MIN_HOURS_SEEN)
    try:
        score, extra = rita_port.histogram_score(case["ts_list"] or [],
                                                 case["dataset_min"], case["dataset_max"])
        errored = False
    except (ValueError, ZeroDivisionError):
        errored, score, extra = True, 0.0, {}
    if case["expected_error"]:
        return errored, comparable
    if errored:
        return False, comparable
    return (abs((score or 0.0) - case["expected_score"]) < TOLERANCE
            and extra.get("bars") == case["expected_total_bars"]
            and extra.get("longest_run") == case["expected_longest_run"]), comparable


class RitaVectors(unittest.TestCase):
    def test_duration_matches_every_case_that_uses_the_shipped_settings(self):
        cases = load()["duration_score"]
        results = [duration_case(case) for case in cases]
        comparable = [case for case, (_, same) in zip(cases, results) if same]
        matched = sum(1 for ok, same in results if same and ok)
        self.assertEqual(len(comparable), 9,
                         "the number of comparable duration vectors changed; re-measure and say so")
        self.assertEqual(matched, 9,
                         "duration subscore no longer matches RITA on the settings it ships with: "
                         + ", ".join(case["name"] for case, (ok, same) in zip(cases, results)
                                     if same and not ok))

    def test_histogram_matches_every_case_that_uses_the_shipped_settings(self):
        cases = load()["histogram_score"]
        results = [histogram_case(case) for case in cases]
        comparable = [case for case, (_, same) in zip(cases, results) if same]
        matched = sum(1 for ok, same in results if same and ok)
        self.assertEqual(len(comparable), 2,
                         "the number of comparable histogram vectors changed; re-measure and say so")
        self.assertEqual(matched, 2,
                         "histogram subscore no longer matches RITA on the settings it ships with: "
                         + ", ".join(case["name"] for case, (ok, same) in zip(cases, results)
                                     if same and not ok))

    def test_the_vectors_carry_their_provenance(self):
        data = load()
        self.assertIn("activecm/rita", data["source"])
        self.assertIn(data["commit"], data["source"])
        self.assertEqual(len(data["duration_score"]), 13)
        self.assertEqual(len(data["histogram_score"]), 11)


if __name__ == "__main__":
    unittest.main()
