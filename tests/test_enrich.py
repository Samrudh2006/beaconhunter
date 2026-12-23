"""Enrichment: what can be filled from free sources, and what is said to be missing."""

from __future__ import annotations

import os
import tempfile
import unittest

from beaconhunter import enrich


def fake_asn(ip):
    return (64500, "EXAMPLE-NET") if ip.startswith("203.0.113.") else (None, None)


class AddressContextTests(unittest.TestCase):
    def test_an_asn_comes_from_the_table_and_says_so(self):
        context = enrich.address_context("203.0.113.9", asn_lookup=fake_asn)
        self.assertEqual(context["asn"], 64500)
        self.assertEqual(context["org"], "EXAMPLE-NET")
        self.assertEqual(context["sources"]["asn"], "iptoasn table")

    def test_an_unknown_address_gets_no_asn_rather_than_a_guess(self):
        context = enrich.address_context("198.51.100.4", asn_lookup=fake_asn)
        self.assertIsNone(context["asn"])

    def test_observed_names_are_carried_with_their_source(self):
        context = enrich.address_context("203.0.113.9",
                                         names={"203.0.113.9": ["c2.example", "alt.example"]})
        self.assertEqual(context["names"], ["c2.example", "alt.example"])
        self.assertIn("SNI and DNS", context["sources"]["names"])

    def test_no_snapshot_means_no_reputation_and_the_gap_is_named(self):
        context = enrich.address_context("203.0.113.9")
        self.assertIsNone(context["reputation"])
        self.assertIn("no reputation is claimed", context["sources"]["reputation"])

    def test_a_snapshot_hit_carries_its_source_and_date(self):
        blocklist = {"available": True, "source": "test-list", "date": "2026-12-23",
                     "entries": {"203.0.113.9": {"threat": "c2", "first_seen": "2026-01-01"}}}
        context = enrich.address_context("203.0.113.9", blocklist=blocklist)
        self.assertEqual(context["reputation"]["threat"], "c2")
        self.assertEqual(context["reputation"]["date"], "2026-12-23")

    def test_a_miss_against_a_snapshot_is_not_a_clean_verdict(self):
        blocklist = {"available": True, "source": "test-list", "date": "2026-12-23", "entries": {}}
        context = enrich.address_context("203.0.113.9", blocklist=blocklist)
        self.assertIsNone(context["reputation"])
        self.assertIn("not on the", context["sources"]["reputation"])


class BlocklistTests(unittest.TestCase):
    def _write(self, body: str) -> str:
        fh = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False)
        fh.write(body)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_the_header_carries_provenance(self):
        path = self._write("# source: abuse.ch test\n# date: 2026-12-23\n203.0.113.9,c2,2026-01-01\n")
        loaded = enrich.load_blocklist(path)
        self.assertTrue(loaded["available"])
        self.assertEqual(loaded["source"], "abuse.ch test")
        self.assertEqual(loaded["date"], "2026-12-23")
        self.assertIn("203.0.113.9", loaded["entries"])

    def test_a_missing_file_is_reported_as_unavailable(self):
        loaded = enrich.load_blocklist("/nonexistent/list.csv")
        self.assertFalse(loaded["available"])


class EnrichFindingsTests(unittest.TestCase):
    def test_counts_what_could_be_filled(self):
        findings = [{"server": "203.0.113.9", "server_port": 443, "score": 90},
                    {"server": "198.51.100.7", "server_port": 80, "score": 70}]
        out = enrich.enrich_findings(findings, asn_lookup=fake_asn,
                                     names={"203.0.113.9": ["c2.example"]},
                                     first_seen={"203.0.113.9": 1000.0,
                                                 "198.51.100.7": 1001.0})
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["filled"]["asn"], 1)
        self.assertEqual(out["filled"]["names"], 1)
        self.assertEqual(out["filled"]["first_seen"], 2)
        self.assertEqual(out["filled"]["reputation"], 0)
        self.assertEqual(out["findings"][0]["context"]["names"], ["c2.example"])
