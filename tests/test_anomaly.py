"""The anomaly family: per-host deviations over evidence that is not timing."""

from __future__ import annotations

import unittest

from beaconhunter import anomaly


def feed(model, host="10.0.0.5", count=30, upload=0.1, fingerprint=0.2, asn=0.1,
         server="198.51.100.9", port=443, ja4="t13d1516h2_8daaf6152771_d8a2da3f94cd",
         asn_num=64500):
    out = None
    for i in range(count):
        out = model.score(host=host, server=server, port=port, ja4=ja4, asn=asn_num,
                          upload_ratio=upload, fingerprint_rarity=fingerprint,
                          asn_rarity=asn)
    return out


class AnomalyModelTests(unittest.TestCase):
    def test_a_host_with_no_history_uses_the_default_line_and_is_not_warm(self):
        model = anomaly.AnomalyModel()
        out = feed(model, count=1)
        self.assertEqual(out.threshold, anomaly.DEFAULT_THRESHOLD)
        self.assertFalse(out.warm)

    def test_a_host_earns_its_own_line_once_it_has_history(self):
        model = anomaly.AnomalyModel()
        out = feed(model, count=anomaly.WARMUP_CONNECTIONS + anomaly.MIN_SCORED)
        self.assertTrue(out.warm)

    def test_a_connection_that_looks_like_the_host_s_own_history_scores_low(self):
        model = anomaly.AnomalyModel()
        out = feed(model, count=30, upload=0.1, fingerprint=0.2, asn=0.1)
        self.assertLess(out.score, 40)

    def test_a_new_destination_port_and_direction_raise_the_score(self):
        model = anomaly.AnomalyModel()
        feed(model, count=30, upload=0.1, fingerprint=0.2, asn=0.1)
        out = model.score(host="10.0.0.5", server="203.0.113.77", port=8443,
                          ja4="t13d9911h2_zzzz", asn=64999, upload_ratio=0.95,
                          fingerprint_rarity=0.99, asn_rarity=0.99)
        self.assertGreater(out.score, 40)
        joined = " ".join(out.reasons)
        self.assertIn("port", joined)
        self.assertIn("new for this host", joined)

    def test_the_score_stays_inside_its_band(self):
        model = anomaly.AnomalyModel()
        for upload in (0.0, 0.5, 1.0):
            out = feed(model, count=5, upload=upload, fingerprint=0.0, asn=0.0)
            self.assertGreaterEqual(out.score, 0.0)
            self.assertLessEqual(out.score, 100.0)

    def test_stats_count_warm_hosts(self):
        model = anomaly.AnomalyModel()
        feed(model, count=anomaly.WARMUP_CONNECTIONS + anomaly.MIN_SCORED)
        stats = model.stats()
        self.assertEqual(stats["hosts"], 1)
        self.assertEqual(stats["warm_hosts"], 1)

    def test_a_cold_host_cannot_be_surprising(self):
        model = anomaly.AnomalyModel()
        out = model.score(host="10.0.0.9", server="203.0.113.9", port=22, ja4=None,
                          asn=None, upload_ratio=1.0, fingerprint_rarity=1.0,
                          asn_rarity=1.0)
        self.assertLess(out.score, anomaly.DEFAULT_THRESHOLD)
        self.assertFalse(out.warm)
