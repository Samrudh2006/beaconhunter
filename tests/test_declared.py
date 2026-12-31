"""Declared infrastructure annotates findings and changes no published number.

The property that makes this feature safe is not that it works, it is that declaring
a host cannot move a rate: the tool's whole argument is that a quiet number is a
measured one, and a list nobody can audit from the page would break that. These tests
hold the line - the same capture analysed with and without declarations must produce
the same scores, the same flagged counts and the same ordering.
"""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from beaconhunter import analyze, cli, declared, export

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "examples" / "sample-beacon.pcap"


def declarations(entries):
    return declared.Declarations(entries, source="test.json")


class Matching(unittest.TestCase):
    def test_a_host_alone_matches_any_destination(self):
        d = declarations([{"host": "10.0.0.5", "note": "workstation"}])
        self.assertIsNotNone(d.match("10.0.0.5", "203.0.113.9"))
        self.assertIsNone(d.match("10.0.0.6", "203.0.113.9"))

    def test_a_destination_alone_matches_any_host(self):
        d = declarations([{"destination": "203.0.113.9"}])
        self.assertIsNotNone(d.match("10.9.9.9", "203.0.113.9"))
        self.assertIsNone(d.match("10.9.9.9", "203.0.113.10"))

    def test_a_pair_matches_only_together(self):
        d = declarations([{"host": "10.0.0.5", "destination": "203.0.113.9"}])
        self.assertIsNotNone(d.match("10.0.0.5", "203.0.113.9"))
        self.assertIsNone(d.match("10.0.0.5", "203.0.113.10"))
        self.assertIsNone(d.match("10.0.0.6", "203.0.113.9"))

    def test_an_empty_entry_is_refused(self):
        with self.assertRaises(ValueError):
            declarations([{"note": "nothing to match"}])


class AnnotationChangesNothing(unittest.TestCase):
    def setUp(self):
        self.plain = analyze.analyze_capture(str(FIXTURE), min_score=50.0)
        self.decl = declarations([{"host": self.plain["monitored_hosts"][0],
                                   "note": "the analyst's own workstation",
                                   "declared_on": "2026-12-29"}])
        self.annotated = analyze.analyze_capture(str(FIXTURE), min_score=50.0, declared=self.decl)

    def test_scores_are_identical(self):
        self.assertEqual([b["score"] for b in self.plain["beacons"]],
                         [b["score"] for b in self.annotated["beacons"]])

    def test_flagged_counts_are_identical(self):
        self.assertEqual(self.plain["flagged_beacons"], self.annotated["flagged_beacons"])
        self.assertEqual(self.plain["flagged_sessions"], self.annotated["flagged_sessions"])
        self.assertEqual(self.plain["flagged_dns"], self.annotated["flagged_dns"])

    def test_every_finding_is_still_there(self):
        self.assertEqual(len(self.plain["beacons"]), len(self.annotated["beacons"]))
        self.assertEqual([b["server"] for b in self.plain["beacons"]],
                         [b["server"] for b in self.annotated["beacons"]])

    def test_the_matching_finding_is_annotated_with_who_and_when(self):
        hit = [b for b in self.annotated["beacons"] if b.get("declared")]
        self.assertTrue(hit, "nothing was annotated")
        note = hit[0]["declared"]
        self.assertEqual("2026-12-29", note["declared_on"])
        self.assertEqual("the analyst's own workstation", note["note"])
        self.assertEqual("test.json", note["source"])

    def test_the_artifact_carries_the_declared_list(self):
        summary = self.annotated["declared"]
        self.assertEqual(1, len(summary["entries"]))
        self.assertIn("not suppressed", summary["note"])

    def test_a_declaration_matching_nothing_changes_nothing(self):
        d = declarations([{"destination": "198.51.100.7"}])
        result = analyze.analyze_capture(str(FIXTURE), min_score=50.0, declared=d)
        self.assertEqual(0, result["declared"]["findings_annotated"])
        self.assertEqual([b["score"] for b in self.plain["beacons"]],
                         [b["score"] for b in result["beacons"]])


class TheExportCarriesIt(unittest.TestCase):
    """The export is the artefact that travels, so the note has to travel with it."""

    def setUp(self):
        self.plain = analyze.analyze_capture(str(FIXTURE), min_score=50.0)
        self.decl = declarations([{"host": self.plain["monitored_hosts"][0],
                                   "note": "the analyst's own workstation",
                                   "declared_on": "2026-12-29"}])
        self.annotated = analyze.analyze_capture(str(FIXTURE), min_score=50.0, declared=self.decl)

    def test_the_sigma_description_names_the_declaration(self):
        rule = export.sigma_rule(self.annotated["beacons"][0])
        self.assertIn("Declared infrastructure: the analyst", rule)
        self.assertIn("declared 2026-12-29", rule)
        self.assertIn("annotated, not suppressed", rule)
        self.assertNotIn("median Declared", rule, "the note is glued onto the sentence before it")

    def test_an_undeclared_rule_carries_no_note(self):
        self.assertNotIn("Declared infrastructure", export.sigma_rule(self.plain["beacons"][0]))

    def test_the_detection_block_is_unchanged(self):
        a = export.sigma_rule(self.plain["beacons"][0])
        b = export.sigma_rule(self.annotated["beacons"][0])
        block = lambda text: text[text.index("detection:"):text.index("falsepositives:")]
        self.assertEqual(block(a), block(b), "the annotation changed what the rule matches")

    def test_the_export_dict_carries_the_declaration_and_still_validates(self):
        bundle = export.export(self.annotated["beacons"][0])
        self.assertEqual("the analyst's own workstation", bundle["declared"]["note"])
        self.assertEqual([], bundle["sigma_problems"])


class TheStixBundleCarriesItToo(unittest.TestCase):
    """The bundle is the machine-readable half of the export, so it carries the note."""

    def setUp(self):
        self.plain = analyze.analyze_capture(str(FIXTURE), min_score=50.0)
        self.decl = declarations([{"host": self.plain["monitored_hosts"][0],
                                   "note": "the analyst's own workstation",
                                   "declared_on": "2026-12-29"}])
        self.annotated = analyze.analyze_capture(str(FIXTURE), min_score=50.0, declared=self.decl)

    def test_the_indicator_carries_the_declaration_as_a_custom_property(self):
        indicator = export.stix_bundle(self.annotated["beacons"][0])["objects"][0]
        note = indicator.get("x_beaconhunter_declared")
        self.assertIsNotNone(note, "the indicator carries no declaration")
        self.assertEqual("the analyst's own workstation", note["note"])
        self.assertEqual("annotated, not suppressed", note["treatment"])

    def test_an_undeclared_indicator_carries_nothing(self):
        indicator = export.stix_bundle(self.plain["beacons"][0])["objects"][0]
        self.assertNotIn("x_beaconhunter_declared", indicator)
        self.assertNotIn("Declared infrastructure", indicator["description"])

    def test_what_the_indicator_says_about_the_network_is_unchanged(self):
        a = export.stix_bundle(self.plain["beacons"][0])["objects"][0]
        b = export.stix_bundle(self.annotated["beacons"][0])["objects"][0]
        self.assertEqual(a["pattern"], b["pattern"])
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(a["confidence"], b["confidence"])
        self.assertEqual(a["labels"], b["labels"])

    def test_a_tunnel_indicator_carries_it_as_well(self):
        finding = {"client": "10.0.0.5", "domain": "pirate.sea", "score": 76.7, "method": "dns",
                   "declared": {"host": "10.0.0.5", "destination": None, "note": "our resolver",
                                "declared_on": "2026-12-29", "source": "mine.json"}}
        indicator = export.stix_bundle(finding)["objects"][0]
        self.assertEqual("our resolver", indicator["x_beaconhunter_declared"]["note"])
        self.assertIn("Declared infrastructure", indicator["description"])

    def test_the_bundle_still_validates(self):
        bundle = export.stix_bundle(self.annotated["beacons"][0])
        self.assertEqual([], export.validate_stix(bundle, self.annotated["beacons"][0]))


class Loading(unittest.TestCase):
    def test_a_file_loads_and_keeps_its_source_name(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([{"host": "10.0.0.5", "note": "mine"}], fh)
            path = fh.name
        d = declared.Declarations.load(path)
        self.assertEqual(1, len(d.entries))
        self.assertTrue(d.source.endswith(".json"))
        self.assertIsNone(declared.load(None))


    def test_the_terminal_names_each_declared_finding_beside_the_ranking(self):
        """The count says how many; these lines say which ones, so a reader can check it."""
        import contextlib
        import io

        rows = [{"client": "192.168.10.16", "server": "64.34.226.94", "score": 62.0,
                 "tier": "medium",
                 "declared": {"declared_on": "2026-12-29", "source": "operator.json"}},
                {"client": "192.168.10.14", "server": "52.84.26.228", "score": 67.3,
                 "tier": "medium"}]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._declared_notes(rows, "beacon")
        text = out.getvalue()
        self.assertIn("192.168.10.16 -> 64.34.226.94", text)
        self.assertIn("declared by the operator on 2026-12-29, from operator.json "
                      "- annotated, not suppressed", text)
        self.assertNotIn("52.84.26.228", text,
                         "a finding that was not declared was named as declared")
        # No score, no verdict word: the note sits beside the ranking, it does not restate it.
        self.assertNotIn("62.0", text)

    def test_an_undeclared_ranking_prints_no_declaration_lines(self):
        import contextlib
        import io

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._declared_notes([{"client": "a", "server": "b", "score": 60.0}], "beacon")
        self.assertEqual("", out.getvalue())


if __name__ == "__main__":
    unittest.main()


class PublishedDigest(unittest.TestCase):
    """The digest on the page is over what was measured, not over the day it was measured.

    It used to be over both, so the published evidence of determinism changed at midnight with
    nothing measured changing: a determinism claim whose evidence expires every night is not
    evidence, and nothing ran the measurement to notice.
    """

    def setUp(self):
        import sys
        sys.path.insert(0, str(ROOT / "scripts"))
        import measure_declared
        self.digest_of = measure_declared.digest_of

    def measured(self, **overrides):
        base = {"captures": 24, "findings_annotated": 177, "measured_at": "2026-12-30",
                "runs": 2, "identical_across_runs": True, "sha256": "0" * 64}
        base.update(overrides)
        return base

    def test_the_date_it_was_measured_on_does_not_move_the_digest(self):
        self.assertEqual(self.digest_of(self.measured()),
                         self.digest_of(self.measured(measured_at="2026-12-31")))

    def test_the_run_bookkeeping_does_not_move_the_digest(self):
        self.assertEqual(self.digest_of(self.measured()),
                         self.digest_of(self.measured(runs=3, sha256="1" * 64)))

    def test_a_measured_number_does_move_the_digest(self):
        self.assertNotEqual(self.digest_of(self.measured()),
                            self.digest_of(self.measured(findings_annotated=176)))
