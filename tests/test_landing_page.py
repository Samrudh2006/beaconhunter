"""The landing page's numbers must be re-derivable from the committed results.

A hand-written page is where a number goes stale first. check_page.py compares
every figure the page states with results/eval.json, results/holdout.json and
results/bench.json, and this test runs it in the suite so the page cannot drift
without a red test.
"""

import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _result(name):
    with open(os.path.join(ROOT, "results", name), encoding="utf-8") as fh:
        return json.load(fh)


class LandingPageTests(unittest.TestCase):
    def test_the_page_numbers_match_the_committed_results(self):
        spec = importlib.util.spec_from_file_location(
            "check_page", os.path.join(ROOT, "scripts", "check_page.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.main(), 0)

    def test_the_page_carries_the_numbers_it_is_built_on(self):
        with open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8") as fh:
            page = fh.read()
        ev = _result("eval.json")
        ho = _result("holdout.json")
        be = _result("bench.json")
        c = ev["combined"]
        hc = ho["held_out_combined"]
        for fragment in ("%.3f" % c["precision"], "%.3f" % c["recall"], "%.3f" % hc["precision"], "%.3f" % hc["recall"], "%.3f" % hc["f1"], "%d captures" % len(ev["captures"]), "{:,}".format(be["totals"]["flows"])):
            self.assertIn(fragment, page)


if __name__ == "__main__":
    unittest.main()
