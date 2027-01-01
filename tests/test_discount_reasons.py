"""A discounted finding says why it was discounted.

A beacon that scores 31.3 when the same traffic to an unnamed address scores 85
is not a mystery the analyst should have to solve from the documentation: the
engine already computes the reason - the destination named itself as popular web
infrastructure - and now carries it on the finding.

This is the product side of the rarity work: the two captures in
tests/fixtures are identical apart from the Host header, one scores below the
cutoff and one above, and the low one has to be able to say why.
"""

import os
import unittest

from beaconhunter import analyze

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def top(name):
    table = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    result = analyze.analyze_capture(os.path.join(FIXTURES, name), popular_domains=table)
    return max(result["beacons"], key=lambda b: b["score"])


class DiscountReasonTests(unittest.TestCase):
    def test_a_popular_destination_records_why_it_was_discounted(self):
        beacon = top("beacon-named-popular.pcap")
        self.assertGreater(beacon["benign_evidence"], 0.0)
        self.assertTrue(beacon["benign_reasons"])
        self.assertTrue(any("google.com" in r for r in beacon["benign_reasons"]))
        self.assertTrue(any("Tranco rank" in r for r in beacon["benign_reasons"]))

    def test_an_unlisted_destination_records_no_discount(self):
        beacon = top("beacon-named-unlisted.pcap")
        self.assertEqual(beacon["benign_evidence"], 0.0)
        self.assertEqual(beacon["benign_reasons"], [])

    def test_a_single_http_fetch_is_discounted_and_says_why(self):
        # The shape of every false positive this tool made on real benign traffic: one TCP
        # connection that carried a well-formed HTTP request to an ordinary site served from a
        # CDN edge. The regularity a beacon score reads out of it is the page's own refresh
        # cadence, not a check-in schedule.
        value, reasons = analyze.benign_evidence_for(
            "www.iloveoldschoolmusic.com", "52.84.26.228", {}, None, None, http_fetch=True)
        self.assertEqual(value, 1.0)
        self.assertTrue(any("HTTP request" in r for r in reasons), reasons)

    def test_the_same_destination_without_an_http_request_earns_nothing(self):
        # The discount is the exchange, not the address: an unlisted name on a CDN edge with no
        # HTTP request parsed is still scored, which is what keeps the discount from becoming
        # the destination-class suppression the false-positive document refuses.
        value, reasons = analyze.benign_evidence_for(
            "www.iloveoldschoolmusic.com", "52.84.26.228", {}, None, None, http_fetch=False)
        self.assertEqual(value, 0.0)
        self.assertEqual(reasons, [])

    def test_the_discount_reason_travels_with_the_result(self):
        # The console renders it and the CLI's --json carries it, so it has to be
        # in the finding itself rather than reconstructed by a consumer.
        beacon = top("beacon-named-popular.pcap")
        self.assertIn("benign_reasons", beacon)


if __name__ == "__main__":
    unittest.main()
