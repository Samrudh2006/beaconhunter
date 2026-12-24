"""The telemetry-gate measurement has to stay tied to the committed data."""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TelemetryGateTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "results", "telemetry_gate.json"), encoding="utf-8") as fh:
            self.measured = json.load(fh)

    def test_every_dropped_finding_is_on_a_telemetry_asn(self):
        for dropped in self.measured["dropped"]:
            self.assertIn(dropped["asn"], self.measured["telemetry_asns"])

    def test_no_dropped_finding_was_a_labelled_endpoint(self):
        # This is the whole claim: the gate costs nothing on this corpus.
        self.assertEqual([d for d in self.measured["dropped"] if d["was_a_labelled_endpoint"]], [])

    def test_no_labelled_endpoint_is_on_a_telemetry_asn(self):
        for ip, row in self.measured["labelled_endpoint_asns"].items():
            self.assertNotIn(row["asn"], self.measured["telemetry_asns"], ip)

    def test_the_gate_keeps_the_recall_it_measured(self):
        gated = self.measured["gated"]
        self.assertEqual(gated["recall"], 1.0)
        self.assertEqual(gated["fn"], 0)

    def test_the_discount_analysis_says_why_each_one_crossed(self):
        analysis = self.measured["discount_analysis"]
        rows = analysis["rows"]
        self.assertEqual(len(rows), 3, "all three original false positives are accounted for")
        crossing = [r for r in rows if r["crosses_cutoff"]]
        cleared = [r for r in rows if not r["crosses_cutoff"]]
        self.assertEqual(len(crossing), analysis["findings_that_still_cross"])
        # With BENIGN_DISCOUNT at 0.55 none of the three crosses: the two
        # Windows telemetry endpoints clear their cutoffs and the reconnect
        # finding was already clear. The analysis has to say so, because it used
        # to describe them as crossing.
        self.assertEqual(len(crossing), 0)
        self.assertEqual(len(cleared), 3)
        for row in crossing:
            self.assertGreater(row["discount_needed"],
                               analysis["benign_discount_shipped"])
        for row in cleared:
            self.assertLess(row["score"], row["cutoff"])
            self.assertIn("no longer a false positive", row["note"])

    def test_the_file_says_it_is_not_shipped(self):
        self.assertIn("not a detector change", self.measured["not_shipped"])
        self.assertIn("hyperscaler", self.measured["the_risk"])


if __name__ == "__main__":
    unittest.main()
