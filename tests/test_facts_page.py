"""The facts page has to agree with the results it cites.

check_readme.py guards the README against drift; this does the same job for
docs/facts.html, which is hand-maintained apart from its stamp line. The row it
checks is the leave-one-capture-out one, because that is the row that drifted:
the page still said 1 false positive for the beacon detector when the committed
hold-out result said 3.
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FactsPageTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "docs", "facts.html"), encoding="utf-8") as fh:
            self.page = fh.read()
        with open(os.path.join(ROOT, "results", "holdout.json"), encoding="utf-8") as fh:
            self.holdout = json.load(fh)["held_out"]

    def test_the_leave_one_out_row_matches_the_committed_result(self):
        beacons = self.holdout["beacons"]
        sessions = self.holdout["sessions"]
        expected = ("beacon %d TP, %d FP, %d FN (%.3f / %.3f)"
                    % (beacons["tp"], beacons["fp"], beacons["fn"],
                       beacons["precision"], beacons["recall"]))
        self.assertIn(expected, self.page)
        expected_session = ("session %d TP, %d FP, %d FN (%.3f / %.3f)"
                            % (sessions["tp"], sessions["fp"], sessions["fn"],
                               sessions["precision"], sessions["recall"]))
        self.assertIn(expected_session, self.page)

    def test_the_fold_cutoffs_are_the_ones_the_result_records(self):
        counts = self.holdout["beacons"]["threshold_counts"]
        top = max(counts, key=lambda key: counts[key])
        self.assertIn("%s in %d folds" % (top, counts[top]), self.page)

    def test_every_miss_in_the_result_is_classified(self):
        for detector in ("beacons", "sessions"):
            for fold in self.holdout[detector]["per_fold"]:
                for miss in fold["misses"]:
                    self.assertIn(miss["kind"], ("no_candidate", "near_miss", "far_miss"))


if __name__ == "__main__":
    unittest.main()
