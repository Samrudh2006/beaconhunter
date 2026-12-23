"""The three detectors, on shapes the corpus does not contain.

Each detector answers one question and has to answer it the same way whatever
the traffic around it: a beacon is regular check-ins, a session is one long
conversation, a tunnel is many high-entropy names under one domain. These tests
build the extremes by hand, because a detector that only works on the captures
it was tuned on is a detector that memorised them.
"""
from __future__ import annotations

import unittest

from beaconhunter import beacon, dnsq, dnstunnel, session


class BeaconScoreTests(unittest.TestCase):
    def _regular(self, count=20, interval=60.0, jitter=0.0, sizes=None):
        times = [1000.0 + i * (interval + (jitter if i % 2 else -jitter)) for i in range(count)]
        return beacon.score_events(times, sizes or [200] * count)

    def test_a_perfectly_regular_series_scores_high(self):
        self.assertGreaterEqual(self._regular().score, 55)

    def test_jitter_lowers_the_score(self):
        self.assertLess(self._regular(jitter=12.0).score, self._regular().score)

    def test_the_score_stays_inside_its_band(self):
        for jitter in (0.0, 1.0, 5.0, 30.0):
            score = self._regular(jitter=jitter).score
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 100.0)

    def test_three_events_are_not_enough_to_call_a_beacon(self):
        times = [1000.0, 1060.0, 1120.0]
        self.assertEqual(beacon.score_events(times).score, 0.0)

    def test_identical_payload_sizes_do_not_hurt_a_regular_series(self):
        sizes = [200] * 20
        self.assertGreaterEqual(beacon.score_events([1000.0 + i * 60 for i in range(20)], sizes).score, 55)

    def test_varying_payload_sizes_lower_the_score(self):
        regular = [1000.0 + i * 60 for i in range(20)]
        steady = beacon.score_events(regular, [200] * 20).score
        varying = beacon.score_events(regular, [100 + (i * 37) % 900 for i in range(20)]).score
        self.assertLessEqual(varying, steady)

    def test_a_shared_destination_lowers_the_score(self):
        regular = [1000.0 + i * 60 for i in range(20)]
        alone = beacon.score_events(regular, destination_flow_count=1).score
        busy = beacon.score_events(regular, destination_flow_count=40).score
        self.assertLessEqual(busy, alone)

    def test_benign_evidence_lowers_the_score(self):
        regular = [1000.0 + i * 60 for i in range(20)]
        plain = beacon.score_events(regular).score
        explained = beacon.score_events(regular, benign_evidence=0.9).score
        self.assertLessEqual(explained, plain)

    def test_the_reasons_name_what_moved_the_score(self):
        result = self._regular()
        self.assertTrue(result.reasons or result.reason)


class SessionScoreTests(unittest.TestCase):
    def _score(self, **overrides):
        base = dict(port=443, proto=6, payload=b"", server_payload=b"", tls_hello_seen=True,
                    sni="example.test", ja3_blocklisted=False, duration=30.0, packets=40,
                    client_bytes=800, server_bytes=1200, client_sizes=[200] * 4,
                    destination_flow_count=1, destination_ports=1, common_ports={443})
        base.update(overrides)
        return session.score_session(**base).score

    def test_a_short_tls_session_scores_low(self):
        self.assertLess(self._score(duration=2.0, packets=4), 50)

    def test_a_long_unknown_protocol_session_scores_higher(self):
        long_unknown = self._score(port=4444, tls_hello_seen=False, sni=None, duration=3600,
                                   packets=400, client_bytes=40000, server_bytes=90000,
                                   common_ports={443})
        self.assertGreater(long_unknown, self._score())

    def test_the_score_stays_inside_its_band(self):
        for duration in (0.0, 5.0, 600.0, 86400.0):
            score = self._score(duration=duration)
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 100.0)

    def test_a_blocklisted_fingerprint_raises_the_score(self):
        self.assertGreater(self._score(ja3_blocklisted=True), self._score())


class DnsTunnelTests(unittest.TestCase):
    def _queries(self, names, start=1000.0, step=1.0):
        return [{"ts": start + i * step, "client": "10.0.0.5", "qname": name, "qtype": 16}
                for i, name in enumerate(names)]

    def test_a_few_queries_are_not_a_tunnel(self):
        names = ["%d.example.test" % i for i in range(5)]
        self.assertEqual(dnstunnel.analyse(self._queries(names), []), [])

    def test_many_high_entropy_names_under_one_domain_are_a_tunnel(self):
        import uuid

        names = [uuid.uuid4().hex + ".example.test" for _ in range(40)]
        stats = dnstunnel.analyse(self._queries(names), [])
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0].domain, "example.test")
        self.assertGreater(stats[0].mean_entropy, 3.0)

    def test_many_repeated_names_are_not_a_tunnel(self):
        names = ["same.example.test"] * 40
        stats = dnstunnel.analyse(self._queries(names), [])
        self.assertTrue(all(s.unique_names <= 2 for s in stats))

    def test_two_clients_are_two_groups(self):
        import uuid

        names = [uuid.uuid4().hex + ".example.test" for _ in range(20)]
        queries = self._queries(names) + [dict(q, client="10.0.0.6") for q in self._queries(names)]
        self.assertEqual(len(dnstunnel.analyse(queries, [])), 2)

    def test_a_bare_single_label_name_is_grouped_under_itself(self):
        # registered_domain("localhost") is "localhost", so the group exists but
        # carries no subdomain to score: no entropy, no tunnel.
        stats = dnstunnel.analyse(self._queries(["localhost"] * 20), [])
        self.assertTrue(all(s.mean_entropy == 0.0 for s in stats))


class DnsNameTests(unittest.TestCase):
    def test_entropy_separates_random_from_repeated(self):
        self.assertGreater(dnsq.entropy("a9f3c2e1b7d4"), dnsq.entropy("aaaaaaaaaaaa"))

    def test_digit_ratio_counts_digits(self):
        self.assertEqual(dnsq.digit_ratio("abc123"), 0.5)
        self.assertEqual(dnsq.digit_ratio("abcdef"), 0.0)

    def test_the_subdomain_of_a_tunnel_name_is_the_random_part(self):
        self.assertEqual(dnsq.subdomain("a9f3c2e1.example.test"), "a9f3c2e1")

    def test_a_two_label_name_has_no_subdomain(self):
        self.assertEqual(dnsq.subdomain("example.test"), "")
