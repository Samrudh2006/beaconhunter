"""The external-capture result file has to mean what the pages read out of it.

`results/external.json` is the record behind a published number, so its shape is a
claim: `found` is how many published names a capture's findings matched, `labelled`
is how many the publisher named, and `labels` is the per-name detail. build_static
once read `found` as a flag and published "3 of 15" for a file that says 4 - the
count of captures with a hit, not the count of names. These keep the two honest.
"""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ExternalResultTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "results", "external.json"), encoding="utf-8") as fh:
            self.rows = json.load(fh)

    def test_found_is_the_number_of_names_found(self):
        for row in self.rows:
            self.assertEqual(row["found"], sum(1 for label in row["labels"] if label["found"]),
                             row["id"])

    def test_labelled_is_the_number_of_names(self):
        for row in self.rows:
            self.assertEqual(row["labelled"], len(row["labels"]), row["id"])

    def test_every_row_says_when_it_was_measured(self):
        for row in self.rows:
            self.assertRegex(row.get("measured", ""), r"^\d{4}-\d{2}-\d{2}$", row["id"])

    def test_a_found_label_carries_the_score_it_was_found_at(self):
        for row in self.rows:
            for label in row["labels"]:
                if label["found"]:
                    self.assertIsNotNone(label["score"], "%s %s" % (row["id"], label["label"]))
                    self.assertIn(label["detector"], ("beacon", "session"))


if __name__ == "__main__":
    unittest.main()
