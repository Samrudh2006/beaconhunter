"""results/figures.json is the citation surface, so its own shape is a claim.

A citation reads this file at HEAD and resolves `keys` in `file`; if an entry names
a key that does not exist, or publishes a value its file does not hold, the reader
gets a number with a citation that looks checked and is not. These hold the file to
what scripts/check_figures.py promises about it.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import render_figures


class FiguresTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "results", "figures.json"), encoding="utf-8") as fh:
            self.body = json.load(fh)

    def test_every_figure_names_a_file_that_exists(self):
        for figure in self.body["figures"]:
            self.assertTrue(os.path.exists(os.path.join(ROOT, figure["file"])), figure["name"])

    def test_every_derivable_figure_resolves(self):
        for figure in self.body["figures"]:
            if not figure["derivable"]:
                continue
            document = render_figures.load(figure["file"])
            for key in figure["keys"]:
                render_figures.resolve(document, key)  # raises if the key is gone

    def test_names_are_unique(self):
        names = [f["name"] for f in self.body["figures"]]
        self.assertEqual(len(names), len(set(names)))

    def test_a_figure_that_cannot_be_resolved_says_why(self):
        for figure in self.body["figures"]:
            if not figure["derivable"]:
                self.assertTrue(figure["note"], figure["name"])
                self.assertTrue(figure["file"], figure["name"])

    def test_the_file_is_what_the_generator_writes(self):
        with open(os.path.join(ROOT, "results", "figures.json"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), render_figures.render())


if __name__ == "__main__":
    unittest.main()
