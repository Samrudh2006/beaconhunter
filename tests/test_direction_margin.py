"""The README's limit: the direction test is what keeps two download hosts out.

"Two bare-IP download hosts in the corpus reach 45 against the session cutoff of 50; the
direction test is what keeps them out, and a download host that also uploaded half the session
would look like a check-in."

That names a counterfactual, so it needs a measurement rather than a sentence, and
`results/session_features.json` was not it: that file varies the shape term, and removing it
moves no row's score. `results/direction_margin.json` is the measurement, and this holds it:
the rows are re-derived from the committed captures, the two point values are reconciled with
the detector, and the page is required to still say what the measurement says.
"""

import glob
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import measure_direction_margin as margin  # noqa: E402


def measured():
    with open(os.path.join(ROOT, "results", "direction_margin.json"), encoding="utf-8") as fh:
        return json.load(fh)


class TheMeasurement(unittest.TestCase):
    def test_it_is_two_hosts_and_three_rows(self):
        data = measured()
        self.assertEqual(len(data["hosts"]), 2, "the page says two hosts")
        self.assertEqual(len(data["rows"]), 3, "one of the two hosts appears in two captures")
        self.assertEqual(sorted({r["server"] for r in data["rows"]}), sorted(data["hosts"]))

    def test_every_row_sits_five_points_under_the_cutoff(self):
        data = measured()
        for row in data["rows"]:
            self.assertEqual(row["score"], 45.0, "%s does not sit at 45" % row["server"])
            self.assertEqual(data["flag_threshold"] - row["score"], 5.0)

    def test_every_row_would_cross_the_cutoff_if_it_earned_the_term(self):
        data = measured()
        for row in data["rows"]:
            self.assertGreaterEqual(row["score_if_direction_earned"], data["flag_threshold"],
                                    "%s would stay out without the direction test" % row["server"])

    def test_the_two_point_values_reconcile(self):
        data = measured()
        self.assertEqual(data["gross_direction_points"], 20.0,
                         "the direction term's own value moved; the page's story changed with it")
        self.assertEqual(data["net_points_if_direction_earned"], 15.0,
                         "earning the term also loses the 5-point download term, so the net is 15")
        self.assertEqual(data["gross_direction_points"] - data["net_points_if_direction_earned"], 5.0)

    def test_the_term_weight_is_what_the_detector_charges(self):
        # Measured, not read off a constant: score the same session twice with and without the
        # bytes the term depends on, and require the net to be what the file records.
        self.assertEqual(margin.term_weight(), measured()["net_points_if_direction_earned"])

    def test_the_rows_are_still_what_the_captures_say(self):
        data = measured()
        for row in data["rows"]:
            path = os.path.join(ROOT, "results", "captures", row["capture"] + ".json")
            with open(path, encoding="utf-8") as fh:
                capture = json.load(fh)
            match = [s for s in capture.get("sessions") or [] if s["server"] == row["server"]]
            self.assertEqual(len(match), 1, "%s is not in %s" % (row["server"], row["capture"]))
            live = match[0]
            self.assertEqual(live["score"], row["score"])
            self.assertEqual(live["client_bytes"], row["client_bytes"])
            self.assertEqual(live["server_bytes"], row["server_bytes"])
            self.assertIsNone(live.get("sni"), "a named destination is not addressed by IP")
            self.assertNotIn(margin.TERM, live.get("components") or {},
                             "%s earns the direction term, so it is not evidence for this limit" % row["server"])

    def test_nothing_else_in_the_corpus_matches_the_shape(self):
        # If a new capture produced another such host, the page's "two" would be stale.
        fresh = margin.rows()
        recorded = {(r["capture"], r["server"]) for r in measured()["rows"]}
        self.assertEqual({(r["capture"], r["server"]) for r in fresh}, recorded,
                         "re-run scripts/measure_direction_margin.py --write")


class ThePage(unittest.TestCase):
    def test_the_page_states_what_was_measured(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("Two bare-IP download hosts in the corpus reach 45", page)
        self.assertIn("the direction test is what keeps them out", page)


if __name__ == "__main__":
    unittest.main()
