"""The rarity list is load-bearing, and these two captures prove it.

They are identical apart from the Host header: 65 check-ins to
185.14.92.102:80, 60 seconds apart, one connection each. The named-popular one
carries `Host: google.com`, rank 1 in Tranco; the unlisted one carries a name no
list holds.

With the shipped list the popular one scores 31.3 and is not flagged, and the
unlisted one scores 69.5 and is. With an empty list both score 69.5. That is the
difference the browser engine was silently getting wrong: it loaded a path its
own bundle did not contain, so every in-browser run scored with an empty list.
These two files are small enough to upload through the console, which is what
makes the browser-and-CLI agreement testable from outside the repository.

Numbers are the measurement in results/rarity_parity.json.
"""

import json
import os
import unittest

from beaconhunter import analyze

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def score(name, table):
    result = analyze.analyze_capture(os.path.join(FIXTURES, name), popular_domains=table,
                                     min_score=45.0)
    return max(result["beacons"], key=lambda b: b["score"]), result["flagged_beacons"]


class RarityParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = analyze.load_popular_domains(
            os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))

    def test_the_list_is_not_empty(self):
        # A path that does not exist returns {}, which looks exactly like a
        # loaded table. This is the assertion that would have caught it.
        self.assertGreater(len(self.table), 100000)

    def test_a_popular_name_discounts_the_same_beacon_an_unlisted_name_does_not(self):
        popular, popular_flagged = score("beacon-named-popular.pcap", self.table)
        unlisted, unlisted_flagged = score("beacon-named-unlisted.pcap", self.table)
        self.assertEqual(popular["server"], unlisted["server"])
        self.assertEqual(popular["events"], unlisted["events"])
        self.assertLess(popular["score"], 55.0)
        self.assertEqual(popular_flagged, 0)
        self.assertGreaterEqual(unlisted["score"], 55.0)
        self.assertEqual(unlisted_flagged, 1)

    def test_without_the_list_both_captures_score_the_same(self):
        popular, _ = score("beacon-named-popular.pcap", {})
        unlisted, _ = score("beacon-named-unlisted.pcap", {})
        self.assertEqual(popular["score"], unlisted["score"])

    def test_the_committed_measurement_matches_the_engine(self):
        with open(os.path.join(ROOT, "results", "rarity_parity.json"), encoding="utf-8") as fh:
            committed = {row["capture"]: row for row in json.load(fh)["captures"]}
        for name in ("beacon-named-popular.pcap", "beacon-named-unlisted.pcap"):
            with_list, _ = score(name, self.table)
            without, _ = score(name, {})
            self.assertEqual(committed[name]["with_list"]["score"], with_list["score"], name)
            self.assertEqual(committed[name]["no_list"]["score"], without["score"], name)


if __name__ == "__main__":
    unittest.main()
