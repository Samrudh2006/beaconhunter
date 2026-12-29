"""The charts must state the corpus they were drawn from, and it must be this one.

The precision/recall chart carried "on the 18-capture corpus" through two corpus
changes - 18 captures became 24 - because the number was typed into the title
instead of read from the results. This test fails the moment a published drawing
states a corpus size that results/eval.json disagrees with.
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHARTS = ROOT / "docs" / "demo" / "charts"
TITLED = ("precision-recall.svg", "mobile/precision-recall.svg")


class ChartTitles(unittest.TestCase):
    def setUp(self):
        self.captures = len(json.loads((ROOT / "results" / "eval.json").read_text())["captures"])

    def test_every_titled_chart_states_the_committed_corpus_size(self):
        examined = 0
        for name in TITLED:
            path = CHARTS / name
            self.assertTrue(path.exists(), "%s is missing" % name)
            svg = path.read_text()
            found = re.findall(r"(\d+)-capture corpus", svg)
            self.assertTrue(found, "%s states no corpus size" % name)
            for number in found:
                examined += 1
                self.assertEqual(int(number), self.captures,
                                 "%s says %s captures, results/eval.json has %d"
                                 % (name, number, self.captures))
        self.assertGreater(examined, 0, "no corpus size examined")


if __name__ == "__main__":
    unittest.main()
