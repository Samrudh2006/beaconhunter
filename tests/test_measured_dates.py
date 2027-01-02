"""A date on a page is a claim, and it goes stale without anyone editing the number beside it.

The console figure's caption said "measured 2026-12-27" for two days after results/live.json was
regenerated on 2026-12-29. The numbers in the same sentence were right, which is what makes it
worse: a reader who checks one thing finds it correct and stops.
"""

import json
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_measured_dates  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class MeasuredDatesTest(unittest.TestCase):
    def test_the_repository_passes(self):
        self.assertEqual(check_measured_dates.problems(), [])

    def test_a_caption_that_disagrees_with_the_live_run_is_refused(self):
        folder = self.make({"2026-01-01": "results/live.json"},
                           "measured 2026-01-02")
        found = check_measured_dates.problems(folder)
        self.assertTrue(any("caption says 'measured 2026-01-02'" in line for line in found),
                        found)

    def test_a_date_no_result_file_states_is_refused(self):
        folder = self.make({"2026-01-01": "results/live.json"}, "measured 2026-03-03")
        found = check_measured_dates.problems(folder)
        self.assertTrue(any("no committed result file states that date" in line
                            for line in found), found)

    def test_a_caption_that_agrees_passes(self):
        folder = self.make({"2026-01-01": "results/live.json"}, "measured 2026-01-01")
        self.assertEqual(check_measured_dates.problems(folder), [])

    def make(self, files, caption_date):
        folder = mkcase()
        self.addCleanup(shutil.rmtree, folder, True)
        os.makedirs(os.path.join(folder, "results"))
        os.makedirs(os.path.join(folder, "docs"))
        for date, name in files.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                json.dump({"generated": date}, handle)
        with open(os.path.join(folder, "docs", "index.html"), "w", encoding="utf-8") as handle:
            handle.write("<figure><figcaption>24 captures &middot; %s</figcaption></figure>"
                         % caption_date)
        return folder


if __name__ == "__main__":
    unittest.main()
