"""Every published drawing that states a corpus size must state this corpus.

The precision/recall chart carried "on the 18-capture corpus" through two corpus
changes, because the number was typed into the title instead of read from the
results. This walks every SVG the site publishes, not just the one that was wrong,
so the same claim cannot come back through a new drawing.

Prose is deliberately out of scope: a document may describe what an older corpus
gave ("at the time of that measurement", "the 18-capture corpus gave zero") and
that is a record, not a claim about today. A drawing has no such history - it is
shown as current.
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


class DrawingCorpusClaims(unittest.TestCase):
    def setUp(self):
        self.captures = len(json.loads((ROOT / "results" / "eval.json").read_text())["captures"])

    def test_every_published_drawing_states_the_committed_corpus_size(self):
        examined = 0
        wrong = []
        for path in sorted(DOCS.rglob("*.svg")):
            text = path.read_text(errors="ignore")
            for number in re.findall(r"(\d+)-capture corpus", text):
                examined += 1
                if int(number) != self.captures:
                    wrong.append("%s says %s captures, results/eval.json has %d"
                                 % (path.relative_to(ROOT), number, self.captures))
        self.assertEqual([], wrong, "\n".join(wrong))
        self.assertGreater(examined, 0, "no drawing states a corpus size, so nothing was checked")


if __name__ == "__main__":
    unittest.main()
