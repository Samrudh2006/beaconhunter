"""The telemetry-gate measurement has to stay tied to the committed data."""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))



def _measure():
    """Run the same measurement the check script runs, in this process."""
    import importlib.util

    path = os.path.join(ROOT, "scripts", "measure_telemetry_gate.py")
    spec = importlib.util.spec_from_file_location("measure_telemetry_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    measured = module.measure()
    measured["discount_analysis"] = module.discount_analysis()
    return measured


class TelemetryGateTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "results", "telemetry_gate.json"), encoding="utf-8") as fh:
            self.measured = json.load(fh)

    def test_every_dropped_finding_is_on_a_telemetry_asn(self):
        for dropped in self.measured["dropped"]:
            self.assertIn(dropped["asn"], self.measured["telemetry_asns"])

    def test_the_dropped_labelled_endpoints_are_the_ones_the_risk_sentence_names(self):
        # This used to assert the gate cost nothing on this corpus, because no labelled endpoint
        # sat on a telemetry ASN. The slow-beat rule made one reachable, so the claim is now the
        # narrower one that still means something: every labelled endpoint the gate would drop is
        # named in the risk sentence, and the sentence says so rather than calling the cost a
        # hypothetical.
        named = sorted(d["server"] for d in self.measured["dropped"] if d["was_a_labelled_endpoint"])
        for server in named:
            self.assertIn(server, self.measured["the_risk"],
                          "the risk sentence has to name every labelled endpoint the rule drops")
        if not named:
            self.assertIn("cannot price that risk", self.measured["the_risk"])

    def test_the_one_labelled_endpoint_on_a_telemetry_asn_is_known(self):
        # Until 24 December 2026 no labelled endpoint in the corpus was on a
        # telemetry ASN, which is why the gate looked free. The 2024-06-17
        # capture added that day has one, and it is the case the gate would
        # drop: a Google Cloud C2 the shipped discount already scores under the
        # cutoff. If another appears, this test is where it shows up.
        on_telemetry = {ip: row for ip, row in self.measured["labelled_endpoint_asns"].items()
                        if row["asn"] in self.measured["telemetry_asns"]}
        self.assertEqual(sorted(on_telemetry), ["34.130.217.52"], on_telemetry)

    def test_the_gate_keeps_the_recall_it_measured(self):
        gated = self.measured["gated"]
        # The gate can no longer be free: one labelled endpoint is on a
        # telemetry ASN, and with benign captures in the corpus the fold
        # thresholds rise, so dropping telemetry findings costs recall.
        self.assertGreaterEqual(gated["fn"], 1)
        # Re-measured on 2026-12-25 over the 22 captures the repository carries
        # now (the three CIC-IDS2017 working-hours captures and the plain
        # download joined after this file was first written). The gate drops
        # five findings, all of them telemetry hosts in the CIC captures and
        # none of them a labelled endpoint, so recall rose to 17 of 19.
        #
        # Recompute rather than pin. This calls the measurement script own
        # measure(), the function --check runs, and compares what it returns
        # with the committed file. A number typed here stays right while the
        # engine moves under it, which is how the three-false-positive
        # reading outlived a change that had already made it false.
        measured = _measure()
        self.assertEqual(measured["gated"], gated)
        self.assertEqual(measured["dropped"], self.measured["dropped"])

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
