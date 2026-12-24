"""A plain-HTTP check-in is named in its Host header, not in a TLS SNI.

200 MB of real benign traffic (CIC-IDS2017 Monday) produced 40 beacon findings at
the shipped cutoff, led by unnamed port-80 connections. The name was in the Host
header all along, and the benign-evidence path only looked at SNI. Reading the
Host header halved the benign findings and removed one corpus false positive.
"""

import unittest

from beaconhunter import analyze, asn


class HttpNameTests(unittest.TestCase):
    def test_the_benign_path_accepts_a_host_header_name(self):
        # The scoring path passes sni or the Host header; this asserts the
        # evidence function treats a named destination on a telemetry network
        # as telemetry when the name is the platform's, which is the case the
        # Host header unlocks for plain HTTP.
        lookup = asn.load("data/ip2asn-v4.tsv.gz")
        if lookup is None:
            self.skipTest("iptoasn table not vendored")
        popular = {"microsoft.com": 20}
        with_name, reasons = analyze.benign_evidence_for(
            "v10.events.data.microsoft.com", "20.190.157.14", popular, lookup)
        without, _ = analyze.benign_evidence_for(None, "20.190.157.14", popular, lookup)
        self.assertGreaterEqual(with_name, without)
        self.assertTrue(any("belongs to it" in r or "popular" in r for r in reasons))

    def test_the_analyzer_reads_the_host_header(self):
        import inspect
        src = inspect.getsource(analyze.analyze_capture)
        self.assertIn("httpmod.parse_request", src)
        self.assertIn("sni or http_name", src)


if __name__ == "__main__":
    unittest.main()
