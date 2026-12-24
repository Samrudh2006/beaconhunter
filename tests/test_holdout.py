"""The held-out folds, and what each miss is worth.

scripts/holdout.py is a script rather than a package module, so it is loaded by
path. These tests cover the part that turns a number into something an analyst
can act on: which misses are a detector that never saw the traffic, which are a
threshold artefact, and which are a candidate the engine ranked as something else.
"""

import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("holdout", os.path.join(ROOT, "scripts", "holdout.py"))
holdout = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(holdout)

class MissClassificationTests(unittest.TestCase):
    """A miss has to say what kind of miss it is, or the number cannot be acted on."""

    def capture(self, candidates):
        return {"id": "cap", "beacons": candidates, "sessions": []}

    def test_an_endpoint_the_capture_never_named_is_no_candidate(self):
        rows = holdout.misses(self.capture([]), [("10.0.0.1", 443)], "beacons", 45)
        self.assertEqual([r["kind"] for r in rows], ["no_candidate"])
        self.assertIsNone(rows[0]["best_score"])

    def test_a_candidate_just_below_the_threshold_is_a_near_miss(self):
        cap = self.capture([{"server": "10.0.0.1", "port": 443, "score": 45.7}])
        rows = holdout.misses(cap, [("10.0.0.1", 443)], "beacons", 55)
        self.assertEqual(rows[0]["kind"], "near_miss")
        self.assertAlmostEqual(rows[0]["margin"], 9.3)

    def test_a_candidate_scored_well_below_is_a_far_miss(self):
        cap = self.capture([{"server": "10.0.0.1", "port": 443, "score": 16.6}])
        rows = holdout.misses(cap, [("10.0.0.1", 443)], "beacons", 45)
        self.assertEqual(rows[0]["kind"], "far_miss")

    def test_a_found_endpoint_is_not_a_miss(self):
        cap = self.capture([{"server": "10.0.0.1", "port": 443, "score": 70}])
        self.assertEqual(holdout.misses(cap, [("10.0.0.1", 443)], "beacons", 45), [])


if __name__ == "__main__":
    unittest.main()
