"""The telemetry-ASN discount must not fire on a shared CDN address alone.

A Cloudflare, Amazon or Akamai address carries thousands of names, so the
address is only evidence of telemetry when the name the client asked for
belongs to the platform too.  The 2026-11-13 ClearFake capture is the case
that made this matter: every C2 sits behind Cloudflare, and the discount was
suppressing exactly the traffic that is not telemetry.
"""

import unittest

from beaconhunter import analyze

POPULAR = {"microsoft.com": 20, "cloudflare.com": 2, "example.org": 900}


class TelemetryDiscountTests(unittest.TestCase):
    def test_popular_name_keeps_the_discount(self):
        self.assertTrue(analyze.telemetry_discount_applies("v20.events.data.microsoft.com", POPULAR))

    def test_unknown_name_loses_the_discount(self):
        self.assertFalse(analyze.telemetry_discount_applies("edge.wickenfell.cc", POPULAR))

    def test_no_name_keeps_the_discount(self):
        self.assertTrue(analyze.telemetry_discount_applies(None, POPULAR))
        self.assertTrue(analyze.telemetry_discount_applies("", POPULAR))

    def test_no_popularity_list_keeps_the_discount(self):
        self.assertTrue(analyze.telemetry_discount_applies("edge.wickenfell.cc", {}))


if __name__ == "__main__":
    unittest.main()
