"""The telemetry-ASN discount must not fire on a shared CDN address alone.

A Cloudflare, Amazon or Akamai address carries thousands of names, so the
address is only evidence of telemetry when the name the client asked for
belongs to the platform too.  The 2026-11-13 ClearFake capture is the case
that made this matter: every C2 sits behind Cloudflare, and the discount was
suppressing exactly the traffic that is not telemetry.
"""

import unittest

from beaconhunter import analyze


class TelemetryDiscountTests(unittest.TestCase):
    def test_provider_name_keeps_the_discount(self):
        self.assertTrue(analyze.telemetry_discount_applies(
            "v20.events.data.microsoft.com", "Microsoft"))
        self.assertTrue(analyze.telemetry_discount_applies("ecs.office.com", "Microsoft"))
        self.assertTrue(analyze.telemetry_discount_applies(
            "6eca35741fe2ecd778c4f56091ff83e4.azr.footprintdns.com", "Microsoft"))

    def test_someone_elses_name_on_the_platform_loses_the_discount(self):
        self.assertFalse(analyze.telemetry_discount_applies("edge.wickenfell.cc", "Cloudflare"))
        self.assertFalse(analyze.telemetry_discount_applies("v20.events.data.microsoft.com",
                                                            "Cloudflare"))

    def test_a_cdn_name_that_belongs_to_someone_else_is_refused(self):
        # The ClearFake case: the C2 names itself and sits on a shared CDN
        # address.  The name is what decides, so this must never be discounted
        # as telemetry.  Keep this test: a later loosening that goes back to
        # "any popular name" or "the address alone" would undo it.
        self.assertFalse(analyze.telemetry_discount_applies("edge.wickenfell.cc", "Cloudflare"))
        self.assertFalse(analyze.telemetry_discount_applies("cdn.evil.example", "Fastly"))

    def test_unknown_platform_has_no_domains(self):
        self.assertFalse(analyze.telemetry_discount_applies("example.org", "Nowhere Ltd"))


class BenignEvidenceTests(unittest.TestCase):
    """Every detector path judges a destination on the same evidence."""

    def setUp(self):
        from beaconhunter import asn
        self.popular = {"office.com": 41, "microsoft.com": 20}
        self.asn_lookup = asn.load("data/ip2asn-v4.tsv.gz")
        if self.asn_lookup is None:
            self.skipTest("iptoasn table not vendored")

    def test_named_telemetry_endpoint_earns_the_discount(self):
        value, reasons = analyze.benign_evidence_for(
            "ecs.office.com", "52.123.128.14", self.popular, self.asn_lookup)
        self.assertEqual(value, 1.0)  # a top-100k name outranks the ASN floor
        self.assertTrue(any("popular web infrastructure" in r for r in reasons))

    def test_unnamed_shared_address_is_judged_on_the_address_alone(self):
        # Measured: refusing this discount turns three Windows telemetry
        # endpoints into 70-83 point false positives.  The evidence is the
        # absence of a name, and it is reported as such.
        value, reasons = analyze.benign_evidence_for(
            None, "151.101.182.172", self.popular, self.asn_lookup)
        self.assertEqual(value, 0.85)
        self.assertTrue(any("no name for it was captured" in r for r in reasons))

    def test_a_name_from_the_captures_dns_answers_counts(self):
        # The ClientHello was not in the capture, but the capture's own DNS
        # answer named the address, and that name is the platform's.
        value, reasons = analyze.benign_evidence_for(
            None, "52.123.128.14", self.popular, self.asn_lookup,
            names=["ecs.office.com"])
        self.assertGreaterEqual(value, 0.85)
        self.assertTrue(any("ecs.office.com" in r for r in reasons))

    def test_someone_elses_dns_name_does_not_count(self):
        value, reasons = analyze.benign_evidence_for(
            None, "104.16.132.229", self.popular, self.asn_lookup,
            names=["edge.wickenfell.cc"])
        self.assertEqual(value, 0.0)
        self.assertTrue(any("does not belong to the platform" in r for r in reasons))

    def test_c2_name_behind_a_cdn_earns_nothing(self):
        value, _reasons = analyze.benign_evidence_for(
            "edge.wickenfell.cc", "104.16.132.229", self.popular, self.asn_lookup)
        self.assertEqual(value, 0.0)

    def test_reconnect_scoring_uses_the_same_evidence(self):
        """A reconnect row is scored with benign evidence, not without it.

        The reconnect path used to call the scorer with no benign evidence at
        all, so a periodic check-in to a named telemetry endpoint was judged
        as if the address were unidentified - the one class where a beacon and
        a telemetry client look alike.
        """
        from beaconhunter import beacon
        value, reasons = analyze.benign_evidence_for(
            "ecs.office.com", "52.123.128.14", self.popular, self.asn_lookup)
        starts = [0.0 + i * 60.0 for i in range(12)]
        sizes = [120] * 12
        plain = beacon.score_events(starts, sizes, destination_flow_count=1)
        discounted = beacon.score_events(starts, sizes, destination_flow_count=1,
                                         benign_evidence=value, benign_reasons=reasons)
        self.assertLess(discounted.score, plain.score)
        self.assertTrue(any("telemetry" in r for r in reasons))


if __name__ == "__main__":
    unittest.main()
