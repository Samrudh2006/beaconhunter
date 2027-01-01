"""The declared-infrastructure numbers on the page come from a measurement that holds.

results/declared.json is what the page's DECLARED section cites. It is produced by
scripts/measure_declared.py from the committed capture results plus one real CLI run, and
these tests check the claims in it are the claims the feature promises - identical counts,
identical order, identical detection - so the page cannot cite a file that says otherwise.
"""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULT = os.path.join(ROOT, "results", "declared.json")
PAGE = os.path.join(ROOT, "docs", "index.html")


class DeclaredMeasurement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(RESULT, encoding="utf-8") as fh:
            cls.data = json.load(fh)

    def test_every_capture_kept_its_flagged_counts(self):
        self.assertEqual(self.data["captures_with_identical_counts"], self.data["captures"],
                         "declaring infrastructure changed a flagged count")
        self.assertEqual(self.data["flagged_before"], self.data["flagged_after"])

    def test_no_ranking_moved(self):
        self.assertEqual(0, self.data["ranking_changes"])

    def test_the_exports_are_annotated_not_changed(self):
        export = self.data["export"]
        self.assertTrue(export["sigma_rule_unchanged_apart_from_the_note"])
        self.assertTrue(export["stix_pattern_unchanged"])
        self.assertTrue(export["sigma_carries_declaration"])
        self.assertTrue(export["stix_carries_declaration"])

    def test_the_terminal_block_is_a_real_run(self):
        cli = self.data["cli"]
        self.assertTrue(cli["lines"], "no terminal lines were captured")
        self.assertTrue(any("finding(s) flagged," in line and "of them on infrastructure you declared"
                            in line for line in cli["lines"]),
                        "the two-count line is not in the block")
        # Re-baselined on 1 January: the declared run has no finding on declared infrastructure
        # left to annotate, because the precision fix removed the false positives it was
        # demonstrating. The block is a captured real run, so the line is genuinely absent rather
        # than stale. What still has to hold is that the page states the rule - a page that only
        # states it when it has an example stops stating it the moment the tool improves.
        with open(PAGE, encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("annotated", page,
                      "the page no longer states what a declared finding is")
        self.assertTrue(cli["declarations_file"].endswith(".json"))

    def test_the_page_cites_the_measurement_and_the_generator(self):
        with open(PAGE, encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn('id="declared"', page, "the page has no declared section")
        self.assertIn("results/declared.json", page, "the section does not cite its result file")
        self.assertIn("scripts/measure_declared.py", page,
                      "the section does not say what produced its numbers")
        self.assertIn(str(self.data["findings_annotated"]) + "</b> findings annotated", page,
                      "the page does not quote the measured annotated count")

    def test_the_section_does_not_read_as_a_suppression(self):
        with open(PAGE, encoding="utf-8") as fh:
            page = fh.read()
        block = page.split("<!-- declared:start -->", 1)[1].split("<!-- declared:end -->", 1)[0]
        for word in ("suppress", "hidden", "removed", "dismissed"):
            # The one place the word is allowed: saying it is not one.
            if word in block:
                self.assertIn("not suppressed", block)
                self.assertNotIn("findings " + word, block)


    def test_the_claim_is_proven_deterministic_rather_than_asserted(self):
        self.assertEqual(2, self.data["runs"], "the measurement was not repeated")
        self.assertTrue(self.data["identical_across_runs"],
                        "two runs of the same measurement disagreed")
        self.assertEqual(64, len(self.data["sha256"]), "no digest of the measured file")

    def test_the_page_states_that_this_number_is_a_determinism_claim(self):
        with open(PAGE, encoding="utf-8") as fh:
            page = fh.read()
        block = page.split("<!-- declared:start -->", 1)[1].split("<!-- declared:end -->", 1)[0]
        self.assertIn("determinism claim", block,
                      "the section does not say why this figure has no spread")
        self.assertIn(self.data["sha256"][:16], block,
                      "the section does not carry the digest the two runs agreed on")


if __name__ == "__main__":
    unittest.main()
