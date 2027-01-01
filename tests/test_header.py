"""The header image is generated, and the guard that proves it can fail.

The image carried a stale precision for as long as the eval disagreed with it, so
the property worth testing is not that the file exists: it is that a wrong figure
in the image or in its alt text is rejected, and that the drawing is a function of
the result files rather than of anything typed by hand.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_header
import header


class HeaderTest(unittest.TestCase):
    def test_the_drawing_is_a_function_of_the_figures(self):
        base = header.figures()
        self.assertIn("%s / %s" % (base["precision"], base["recall"]), header.render(base))
        changed = dict(base, precision="0.700", detected=base["malware"] - 1)
        drawn = header.render(changed)
        self.assertIn("0.700 / %s" % base["recall"], drawn)
        self.assertIn("%d of %d" % (changed["detected"], base["malware"]), drawn)
        self.assertNotIn("0.700 / %s" % base["recall"], header.render(base))

    def test_the_figures_are_the_committed_ones(self):
        with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
            combined = json.load(fh)["combined"]
        values = header.figures()
        # The stored figure, not arithmetic on the counts: tp/(tp+fp) is the benign-asserted
        # denominator now that ambiguous flows are held separately, and the header draws the
        # published strict precision. This assertion used to demand the recomputation, which is
        # how the test kept the defect alive after the header was fixed.
        self.assertEqual(values["precision"], "%.3f" % combined["precision"])
        self.assertEqual(values["recall"],
                         "%.3f" % (combined["tp"] / (combined["tp"] + combined["fn"])))
        self.assertEqual(values["detected"], combined["captures_detected"])

    def _copy(self, tmp):
        for name in ("README.md",):
            shutil.copy(os.path.join(ROOT, name), os.path.join(tmp, name))
        os.makedirs(os.path.join(tmp, "docs", "img"))
        shutil.copy(os.path.join(ROOT, "docs", "img", "beaconhunter-header.svg"),
                    os.path.join(tmp, "docs", "img", "beaconhunter-header.svg"))
        return tmp

    def test_the_committed_banner_passes(self):
        self.assertEqual(check_header.problems(), [])

    def test_a_stale_image_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp)
            path = os.path.join(tmp, "docs", "img", "beaconhunter-header.svg")
            with open(path, encoding="utf-8") as fh:
                svg = fh.read()
            values = header.figures()
            # A value that is certainly different: replacing a digit that may not be there
            # is how this test stopped mutating anything when precision moved to 0.913.
            stale = "0.914" if values["precision"] != "0.914" else "0.915"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(svg.replace("%s / %s" % (values["precision"], values["recall"]),
                                     "%s / %s" % (stale, values["recall"]), 1))
            found = check_header.problems(tmp)
            self.assertTrue(found, "a hand-edited figure in the image must be rejected")
            self.assertIn("the image says", found[0])

    def test_alt_text_that_disagrees_with_the_image_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp)
            path = os.path.join(tmp, "README.md")
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            values = header.figures()
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text.replace("precision %s and recall" % values["precision"],
                                      "precision 0.618 and recall", 1))
            found = check_header.problems(tmp)
            self.assertTrue(any("alt text says precision 0.618" in line for line in found),
                            found)


if __name__ == "__main__":
    unittest.main()
