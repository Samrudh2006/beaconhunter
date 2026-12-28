"""The DNS benign-flag count has to be traceable to the captures it came from.

`results/eval.json` used to carry one number - 3 benign false positives - with
nothing saying where they were. Two published pages read that number as a clean
sheet on the three publisher control captures, which is true and misleading at the
same time: the flags are on the CIC-IDS2017 prefixes. The eval names them per
capture now, and this keeps the two in step.
"""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class DnsFlagTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
            self.dns = json.load(fh)["dns"]
        with open(os.path.join(ROOT, "data", "manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.kinds = {c["id"]: c.get("kind") for c in manifest["captures"]}

    def test_the_named_flags_are_the_count(self):
        named = sum(len(rows) for rows in self.dns["benign_flags"].values())
        self.assertEqual(named, self.dns["benign_false_positives"])

    def test_every_named_flag_is_on_a_benign_capture(self):
        for capture in self.dns["benign_flags"]:
            self.assertEqual(self.kinds.get(capture), "benign",
                             "%s carries a benign DNS flag but is not a benign capture" % capture)

    def test_a_flag_carries_its_domain_and_score(self):
        for capture, rows in self.dns["benign_flags"].items():
            for row in rows:
                self.assertTrue(row.get("domain"), capture)
                self.assertGreaterEqual(row.get("score", 0), 50)


if __name__ == "__main__":
    unittest.main()
