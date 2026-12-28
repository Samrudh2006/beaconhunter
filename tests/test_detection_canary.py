"""The canary file's expectations have to be the committed results, not memories.

bench/positive-detection.json is the record a failing canary points at, so if it
drifts from results/ the guard starts asserting yesterday's answer and the failure
message sends the reader to the wrong place. These tests derive each expectation
from the file that owns it: the DNS tunnel score from results/eval.json, the tunnel
domain from data/manifest.json, and the njRAT alerts from the capture's own
committed result.
"""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


class CanaryExpectationTest(unittest.TestCase):
    def setUp(self):
        self.spec = {c["id"]: c for c in load("bench/positive-detection.json")["canaries"]}

    def test_the_dns_canary_is_the_score_the_eval_published(self):
        dns = load("results/eval.json")["dns"]
        entry = self.spec["dns-tunnel-iodine"]["expect"][0]
        self.assertAlmostEqual(entry["score"], dns["top_score"], places=1)

    def test_the_dns_canary_names_the_labelled_tunnel_domain(self):
        manifest = {c["id"]: c for c in load("data/manifest.json")["captures"]}
        entry = self.spec["dns-tunnel-iodine"]["expect"][0]
        self.assertEqual(entry["target"], manifest["elastic-dns-tunnel-iodine"]["tunnel_domain"])

    def test_the_corpus_canary_is_what_that_capture_flagged(self):
        entry = self.spec["mta-2026-01-29-njrat"]
        record = load("results/captures/%s.json" % entry["corpus_id"])
        expected = {(row["detector"], row["target"]) for row in entry["expect"]}
        flagged = {("beacon", "%s:%s" % (r["server"], r["server_port"]))
                   for r in record["beacons"] if r["score"] >= 55.0}
        flagged |= {("session", "%s:%s" % (r["server"], r["server_port"]))
                    for r in record["sessions"] if r["score"] >= 50.0}
        self.assertEqual(expected, flagged)
        for row in entry["expect"]:
            if row["detector"] == "beacon":
                source = [r for r in record["beacons"]
                          if "%s:%s" % (r["server"], r["server_port"]) == row["target"]]
            else:
                source = [r for r in record["sessions"]
                          if "%s:%s" % (r["server"], r["server_port"]) == row["target"]]
            self.assertTrue(source, row["target"])
            self.assertAlmostEqual(row["score"], round(source[0]["score"], 1), places=1)

    def test_every_canary_names_its_mechanism(self):
        for canary in self.spec.values():
            self.assertTrue(canary.get("mechanism"), canary["id"])
            self.assertTrue(canary["expect"], canary["id"])


if __name__ == "__main__":
    unittest.main()
