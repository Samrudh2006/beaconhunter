"""Every explanation's arithmetic must reconcile with the score it explains.

The bug this file exists for: `explain` read `row["components"]` under the beacon
detector's key names, so a DNS-tunnel finding printed "Why it scored 76.7" above
five zeros - the numbers contradicted the score three lines above them. A teaching
tool that does that teaches the wrong thing, so each detector is now checked
against its own arithmetic, on real captures.
"""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, explain, session  # noqa: E402

DEMO = os.path.join(ROOT, "docs", "demo", "captures")


def sums_in(text):
    return [float(value) for value in re.findall(r"that sums to (-?\d+(?:\.\d+)?)", text)]


class ExplanationReconciles(unittest.TestCase):
    def test_the_dns_tunnel_capture_explains_its_own_score(self):
        path = os.path.join(DEMO, "dns-tunnel-iodine.pcap")
        payload = analyze.analyze_capture(path)
        text = explain.explain_analysis(payload)
        self.assertIn("tunnelled name", text)
        totals = sums_in(text)
        self.assertTrue(totals, "the explanation printed no component total:\n" + text)
        for row in payload["dns_tunnels"]:
            self.assertAlmostEqual(explain.contribution_total(row, "dns_tunnels"),
                                   float(row["score"]), places=1)
        self.assertAlmostEqual(totals[0], float(payload["dns_tunnels"][0]["score"]), places=1)
        # The specific regression: the strongest component was printed as zero.
        self.assertNotIn("unique_ratio 0.00", text)

    def test_the_beacon_capture_explains_its_own_score(self):
        path = os.path.join(ROOT, "examples", "sample-beacon.pcap")
        payload = analyze.analyze_capture(path)
        row = payload["beacons"][0]
        self.assertAlmostEqual(explain.contribution_total(row, "beacons"),
                               float(row["score"]), places=1)
        self.assertIn("that sums to", explain.explain_analysis(payload))

    def test_a_session_explains_its_own_score(self):
        scored = session.score_session(
            port=443, proto=6, payload=b"not tls at all", server_payload=b"x",
            tls_hello_seen=False, sni=None, ja3_blocklisted=False, duration=200.0,
            packets=400, client_bytes=9000, server_bytes=1000, client_sizes=[80] * 30,
            destination_flow_count=1, destination_ports=1, common_ports={443, 80})
        row = scored.to_dict()
        self.assertAlmostEqual(explain.contribution_total(row, "sessions"),
                               float(row["score"]), places=1)
        text = explain.explain_row(row, "sessions")
        self.assertIn("the session scorer adds points", text)
        self.assertIn("+30.0", text)

    def test_every_detector_states_its_own_arithmetic(self):
        # A shape that printed the beacon weights for all three detectors is what
        # produced the zeros; the three branches must stay distinct.
        self.assertIn("100 x weight x value", explain.explain_row(
            {"score": 60.0, "client": "a", "server": "b", "server_port": 443,
             "components": {"regularity": 1.0}}, "beacons"))
        self.assertIn("weights 6 components", explain.explain_row(
            {"score": 60.0, "client": "a", "domain": "d.example",
             "components": {"unique_ratio": 1.0}}, "dns_tunnels"))


if __name__ == "__main__":
    unittest.main()


class StaleAnalysisTests(unittest.TestCase):
    def test_an_analysis_without_components_says_so_instead_of_printing_zeros(self):
        # The committed per-capture JSONs predate the components field. Reading one
        # must not produce "Why it scored 76.7" over six zeros.
        stale = {"dns_tunnels": [{"client": "10.0.2.30", "domain": "pirate.sea",
                                  "queries": 222, "unique_names": 222, "score": 76.7,
                                  "reasons": ["222 queries for 222 unique names in 24s"]}]}
        text = explain.explain_analysis(stale)
        self.assertNotIn("0.00 x", text)
        self.assertIn("carries no component values", text)
