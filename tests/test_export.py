"""Sigma and STIX export: the output has to be read back, not just written."""

from __future__ import annotations

import json
import unittest

from beaconhunter import export

FINDING = {
    "id": "cap1|10.1.22.101|109.172.91.23|443",
    "sensor": "cap1", "client": "10.1.22.101", "server": "109.172.91.23",
    "server_port": 443, "score": 55.0, "method": "beacon",
    "reasons": ["TLS ClientHello without SNI", "non-standard destination port 443"],
}


class SigmaTests(unittest.TestCase):
    def test_the_rule_carries_the_fields_sigma_requires(self):
        text = export.sigma_rule(FINDING)
        for key in ("title:", "id:", "logsource:", "detection:", "level:", "date:"):
            self.assertIn(key, text)

    def test_the_rule_matches_the_finding_it_came_from_and_not_a_decoy(self):
        text = export.sigma_rule(FINDING)
        self.assertEqual(export.validate_sigma(text, FINDING), [])

    def test_a_rule_for_another_destination_is_caught(self):
        text = export.sigma_rule(FINDING)
        other = {**FINDING, "server": "192.0.2.55"}
        self.assertTrue(export.validate_sigma(text, other))

    def test_the_emitted_yaml_parses_when_a_parser_is_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("no YAML parser here; CI installs pytest only")
        parsed = yaml.safe_load(export.sigma_rule(FINDING))
        self.assertEqual(parsed["detection"]["selection_destination"]["dst_ip"],
                         FINDING["server"])
        self.assertEqual(parsed["detection"]["selection_destination"]["dst_port"], 443)
        self.assertIsInstance(parsed["tags"], list)
        self.assertRegex(parsed["date"], r"^\d{4}/\d{2}/\d{2}$")

    def test_every_tag_is_a_tag_sigma_accepts(self):
        # The official sigma-cli check reported `attack.command_and_control` as
        # an invalid ATT&CK tag: under `attack.` Sigma has technique, group and
        # software identifiers, and a tactic name is not one of them. The
        # validator looked at the selection block and never at the tags, so a
        # rule no analyst's tooling would accept passed it.
        text = export.sigma_rule(FINDING)
        self.assertEqual([p for p in export.validate_sigma(text, FINDING)
                          if "tag" in p], [])
        self.assertTrue(export._tags(text))
        for tag in export._tags(text):
            self.assertRegex(tag, export.SIGMA_ATTACK_TAG.pattern)
        broken = text.replace("  - attack.t1071.001",
                              "  - attack.command_and_control")
        self.assertIn("tag attack.command_and_control is not a Sigma ATT&CK tag",
                      export.validate_sigma(broken, FINDING))

    def test_the_date_is_a_date(self):
        text = export.sigma_rule(FINDING)
        line = next(l for l in text.splitlines() if l.startswith("date:"))
        self.assertRegex(line.split(":", 1)[1].strip(), r"^\d{4}/\d{2}/\d{2}$")


class StixTests(unittest.TestCase):
    def test_the_bundle_is_a_valid_indicator(self):
        bundle = export.stix_bundle(FINDING)
        self.assertEqual(export.validate_stix(bundle, FINDING), [])

    def test_the_pattern_names_the_finding(self):
        indicator = export.stix_bundle(FINDING)["objects"][0]
        self.assertIn(FINDING["server"], indicator["pattern"])
        self.assertIn(str(FINDING["server_port"]), indicator["pattern"])

    def test_a_tampered_pattern_is_caught(self):
        bundle = export.stix_bundle(FINDING)
        bundle["objects"][0]["pattern"] = "[ipv4-addr:value = '198.51.100.7' AND network-traffic:dst_port = 443]"
        self.assertTrue(export.validate_stix(bundle, FINDING))

    def test_the_same_finding_yields_the_same_id(self):
        first = export.stix_bundle(FINDING)["objects"][0]["id"]
        second = export.stix_bundle(dict(FINDING))["objects"][0]["id"]
        self.assertEqual(first, second)

    def test_a_different_finding_yields_a_different_id(self):
        other = export.stix_bundle({**FINDING, "server": "192.0.2.9"})["objects"][0]["id"]
        self.assertNotEqual(export.stix_bundle(FINDING)["objects"][0]["id"], other)

    def test_the_bundle_round_trips_through_json(self):
        bundle = export.stix_bundle(FINDING)
        again = json.loads(json.dumps(bundle))
        self.assertEqual(export.validate_stix(again, FINDING), [])


class ExportTests(unittest.TestCase):
    def test_export_returns_both_formats_and_no_problems(self):
        row = export.export(FINDING)
        self.assertEqual(row["sigma_problems"], [])
        self.assertEqual(row["stix_problems"], [])
        self.assertIn("title:", row["sigma"])
        self.assertEqual(row["stix"]["type"], "bundle")

class DnsTunnelExportTest(unittest.TestCase):
    """A tunnel finding is a name, not an address and a port.

    The exporter wrote a firewall rule for every finding, so a DNS tunnel came out
    with an empty dst_ip and a port of 0 and its own validator rejected it - while
    the committed measurement said every exported finding validated, because the
    measurement never exported a tunnel.
    """

    FINDING = {
        "client": "10.0.2.30",
        "domain": "pirate.sea",
        "queries": 222,
        "sample_names": ["vaaaakardli.pirate.sea", "yrbi02.pirate.sea"],
        "score": 76.7,
        "tier": "high",
        "reasons": ["222 queries for 222 unique names in 24s", "100% of queries use a fresh subdomain"],
    }

    def test_the_rule_validates_against_its_own_finding(self):
        out = export.export(self.FINDING)
        self.assertEqual(out["sigma_problems"], [])
        self.assertEqual(out["stix_problems"], [])

    def test_the_rule_is_a_dns_rule_on_the_tunnelled_name(self):
        text = export.export(self.FINDING)["sigma"]
        self.assertIn("category: dns", text)
        self.assertIn("query|endswith: '.pirate.sea'", text)
        self.assertIn("attack.t1071.004", text)
        self.assertNotIn("dst_ip", text)

    def test_the_indicator_is_the_name(self):
        bundle = export.export(self.FINDING)["stix"]
        self.assertEqual(bundle["objects"][0]["pattern"], "[domain-name:value = 'pirate.sea']")

    def test_a_different_domain_does_not_match(self):
        text = export.export(self.FINDING)["sigma"]
        other = dict(self.FINDING, domain="example.invalid", sample_names=["a.example.invalid"])
        self.assertEqual(export.validate_sigma(text, other), ["the rule does not match the finding it was generated from"])

