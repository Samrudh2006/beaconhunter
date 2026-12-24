"""Reverse DNS and mDNS are lookups, not tunnels.

A real benign capture (CIC-IDS2017 Monday, a 200 MB prefix) produced 40 DNS
findings, and the second and third of them were reverse lookups: 30 queries for
30 fresh names under `ip6.arpa`, which is a PTR sweep, and 353 for 353 under
`in-addr.arpa`. The labels in a reverse zone are fixed by the address, so a
tunnel cannot hide there. They are skipped before scoring now.
"""

import unittest

from beaconhunter import dnstunnel


class InfrastructureZoneTests(unittest.TestCase):
    def test_reverse_zones_are_skipped(self):
        for domain in ("ip6.arpa", "in-addr.arpa", "arpa"):
            self.assertTrue(dnstunnel._infrastructure_zone(domain), domain)

    def test_local_names_are_skipped(self):
        for domain in ("local", "printer.local", "localhost"):
            self.assertTrue(dnstunnel._infrastructure_zone(domain), domain)

    def test_a_real_domain_is_still_scored(self):
        for domain in ("example.com", "amazonaws.com", "exfiltrated.net"):
            self.assertFalse(dnstunnel._infrastructure_zone(domain), domain)

    def test_a_reverse_lookup_does_not_become_a_finding(self):
        queries = [{"ts": float(i), "client": "10.0.0.5",
                    "qname": "%d.1.0.0.10.in-addr.arpa" % i, "qtype": 12}
                   for i in range(40)]
        self.assertEqual(dnstunnel.analyse(queries, []), [])

    def test_a_tunnel_shaped_domain_still_scores(self):
        names = ["%s.exfiltrated.net" % ("a1b2c3d4e5f6" * 3 + str(i)) for i in range(40)]
        queries = [{"ts": float(i), "client": "10.0.0.5", "qname": n, "qtype": 16}
                   for i, n in enumerate(names)]
        found = dnstunnel.analyse(queries, [])
        self.assertEqual(len(found), 1)
        self.assertGreaterEqual(found[0].score, 45)


if __name__ == "__main__":
    unittest.main()
