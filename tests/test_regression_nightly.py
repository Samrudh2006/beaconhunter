"""The nightly comparison: a drop fails, a rise does not, a subset says so."""

from __future__ import annotations

import sys
import unittest
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import regression_nightly as nightly  # noqa: E402


def evaluation(beacon_precision=0.900, beacon_recall=0.444,
               session_precision=0.889, session_recall=0.889,
               combined_precision=0.857, combined_recall=1.000):
    return {
        "thresholds": [{"threshold": 55, "tp": 9, "fp": 1,
                        "precision": beacon_precision, "recall": beacon_recall}],
        "sessions": {"tp": 16, "fp": 2, "precision": session_precision,
                     "recall": session_recall},
        "combined": {"tp": 18, "fp": 3, "precision": combined_precision,
                     "recall": combined_recall},
    }


class CompareTests(unittest.TestCase):
    def test_an_identical_run_is_clean(self):
        result = nightly.compare(evaluation(), evaluation())
        self.assertTrue(result["ok"])

    def test_a_precision_drop_fails(self):
        result = nightly.compare(evaluation(beacon_precision=0.800), evaluation())
        self.assertFalse(result["ok"])
        self.assertEqual(result["regressions"][0]["detector"], "beacons")
        self.assertIn("precision fell", result["regressions"][0]["regression"])

    def test_a_recall_drop_fails(self):
        result = nightly.compare(evaluation(combined_recall=0.900), evaluation())
        self.assertFalse(result["ok"])
        self.assertIn("recall fell", result["regressions"][0]["regression"])

    def test_an_improvement_does_not_fail(self):
        result = nightly.compare(evaluation(beacon_precision=0.950,
                                           beacon_recall=0.500), evaluation())
        self.assertTrue(result["ok"])

    def test_every_detector_is_reported_even_when_clean(self):
        result = nightly.compare(evaluation(), evaluation())
        self.assertEqual([row["detector"] for row in result["movements"]],
                         ["beacons", "sessions", "combined"])
