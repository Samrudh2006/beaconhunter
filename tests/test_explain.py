"""The explanation is built from the finding, not from a template."""
import unittest

from beaconhunter import analyze, beacon, explain


def row(**overrides):
    data = dict(
        client="10.0.0.5", server="203.0.113.9", server_port=443, events=24,
        span_seconds=1380.0, interval_median=60.0, jitter_pct=0.0, score=70.1,
        tier="medium", reasons=["24 events over 23 min, median gap 60.0s"],
        components={"regularity": 1.0, "volume": 1.0, "payload": 1.0, "rarity": 0.239, "anomaly": 0.0},
        benign_evidence=0.0,
    )
    data.update(overrides)
    return data


class ExplainTests(unittest.TestCase):
    def test_the_contributions_are_the_engine_weights(self):
        text = explain.explain_row(row(), "beacons")
        self.assertIn("regularity 1.00 x %.2f = %.1f" % (beacon.SCORE_WEIGHTS["regularity"],
                                                         100 * beacon.SCORE_WEIGHTS["regularity"]), text)
        self.assertIn("anomaly 0.00 x %.2f = 0.0" % beacon.SCORE_WEIGHTS["anomaly"], text)

    def test_it_says_where_the_score_sits_against_the_line(self):
        above = explain.explain_row(row(), "beacons")
        self.assertIn("%.1f above the %.1f line" % (70.1 - analyze.FLAG_THRESHOLD, analyze.FLAG_THRESHOLD), above)
        below = explain.explain_row(row(score=45.0), "beacons")
        self.assertIn("below the %.1f line" % analyze.FLAG_THRESHOLD, below)
        self.assertIn("candidate and not a finding", below)

    def test_the_sentence_changes_when_the_score_does(self):
        # The test the module exists for: a paragraph that could survive a score
        # change would be a template lying about the finding.
        high = explain.explain_row(row(score=70.1), "beacons")
        low = explain.explain_row(row(score=20.0, components={"regularity": 0.2, "volume": 0.1,
                                                              "payload": 0.0, "rarity": 0.0,
                                                              "anomaly": 0.0}), "beacons")
        self.assertNotEqual(high, low)
        self.assertNotIn("70.1", low)
        self.assertIn("regularity 0.20", low)

    def test_a_benign_discount_is_reported_when_it_applied(self):
        text = explain.explain_row(row(benign_evidence=0.8), "beacons")
        self.assertIn("benign-evidence discount of 0.80", text)
        self.assertIn("removed %.1f%%" % (100 * beacon.BENIGN_DISCOUNT * 0.8), text)

    def test_the_kind_decides_the_next_step(self):
        self.assertIn("process table", explain.explain_row(row(), "beacons"))
        self.assertIn("queried names", explain.explain_row(row(), "dns_tunnels"))

    def test_an_analysis_with_nothing_over_the_line_says_so(self):
        payload = {"beacons": [row(score=12.0)], "sessions": [], "dns_tunnels": []}
        self.assertIn("Nothing in this analysis crossed a published line",
                      explain.explain_analysis(payload))

    def test_every_finding_over_the_line_is_explained_strongest_first(self):
        payload = {"beacons": [row(score=60.0), row(score=90.0, server="198.51.100.7")],
                   "sessions": [], "dns_tunnels": []}
        text = explain.explain_analysis(payload)
        self.assertLess(text.index("90.0"), text.index("60.0"))


if __name__ == "__main__":
    unittest.main()
