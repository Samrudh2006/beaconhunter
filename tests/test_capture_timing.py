"""A capture reports where its own time went.

The corpus profile in results/profile.json says the detectors are the cheapest
part of a run and turning bytes into packets and packets into flows is the rest.
That is a fact about the corpus. This is the same split measured on the file in
front of the analyst, which is the number they can act on.

ingest is reading, decoding and the flow table; scoring is everything after it.
The two have to add up to the total, or the split is telling a story about the
code rather than about the run.
"""

import os
import unittest

from beaconhunter import analyze

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


class CaptureTimingTests(unittest.TestCase):
    def test_a_capture_reports_ingest_and_scoring(self):
        result = analyze.analyze_capture(os.path.join(FIXTURES, "beacon-with-handshake.pcap"))
        timing = result["timing"]
        self.assertIn("ingest_s", timing)
        self.assertIn("scoring_s", timing)
        self.assertIn("total_s", timing)
        self.assertGreater(timing["total_s"], 0.0)
        self.assertLessEqual(abs(timing["ingest_s"] + timing["scoring_s"] - timing["total_s"]), 0.01)

    def test_the_committed_corpus_results_carry_the_split(self):
        # The console reads this field off the pre-analysed captures too, so a
        # result file without it would show a visitor nothing for those.
        import json
        path = os.path.join(ROOT, "results", "captures", "elastic-dns-tunnel-iodine.json")
        with open(path, encoding="utf-8") as fh:
            committed = json.load(fh)
        self.assertIn("timing", committed)
        self.assertGreater(committed["timing"]["total_s"], 0.0)


if __name__ == "__main__":
    unittest.main()
