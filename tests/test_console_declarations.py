"""The console's declarations control: same file shape, same words, same numbers.

The console can now load a declarations file, or press a button for an example one. Three
things have to hold for that to be the same feature the CLI has rather than a lookalike:

* the example file is the shape the CLI reads - the CLI's own loader parses it in this test;
* the console says the same sentence the terminal prints, in the same words;
* nothing persists unless the remember box is ticked, and the panel says which state it is in.

What the page renders is checked in the browser, not here; this holds the contract.
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import declared as declaredmod  # noqa: E402

APP = os.path.join(ROOT, "beaconhunter", "web", "app.js")
HTML = os.path.join(ROOT, "beaconhunter", "web", "index.html")
EXAMPLE = os.path.join(ROOT, "beaconhunter", "web", "operator-infrastructure.json")
BUILT_EXAMPLE = os.path.join(ROOT, "docs", "demo", "operator-infrastructure.json")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class ExampleFile(unittest.TestCase):
    def test_the_cli_reads_the_console_example_unchanged(self):
        """One file shape, one loader: if the CLI cannot read it, the console's example is a
        different format wearing the same name."""
        declarations = declaredmod.Declarations.load(EXAMPLE)
        self.assertGreaterEqual(len(declarations.entries), 2, "an example needs more than one host")
        self.assertLessEqual(len(declarations.entries), 3, "three hosts is enough to show the shape")
        for entry in declarations.entries:
            self.assertTrue(entry["host"] or entry["destination"])
            self.assertTrue(entry["declared_on"], "a declaration without a date cannot be annotated")
        self.assertEqual("operator-infrastructure.json", declarations.source)

    def test_the_example_is_built_with_the_console(self):
        self.assertTrue(os.path.exists(BUILT_EXAMPLE),
                        "the example is not in the built demo, so the button would 404")


class ConsoleWiring(unittest.TestCase):
    def test_both_inputs_exist(self):
        html = read(HTML)
        self.assertIn('id="decl-input"', html, "no file input for a declarations file")
        self.assertIn('id="decl-example"', html, "no example control")
        self.assertIn('id="decl-remember"', html, "no remember control")
        self.assertIn('id="decl-state"', html, "nothing says which persistence state it is in")

    def test_the_console_says_what_the_cli_says(self):
        app = read(APP)
        # The sentence the terminal prints, assembled from the same three facts.
        self.assertRegex(app, r"finding\(s\) flagged, \$\{named\} of them on infrastructure you declared")
        self.assertIn("declared, annotated and not suppressed", app)
        self.assertIn("declared by the operator on", app)
        self.assertIn("- annotated, not suppressed", app)

    def test_nothing_persists_unless_the_box_is_ticked(self):
        app = read(APP)
        self.assertIn("sessionStorage.setItem(DECL_REMEMBER_KEY", app)
        self.assertIn("sessionStorage.removeItem(DECL_REMEMBER_KEY)", app)
        # The remembered state is session-scoped, not a permanent one.
        self.assertNotIn("localStorage.setItem(DECL_REMEMBER_KEY", app)
        self.assertIn("remembered in this tab", app)
        self.assertIn("in memory for this page only", app)

    def test_an_empty_declarations_file_is_a_state_the_page_describes(self):
        html = read(HTML)
        self.assertIn("No declarations file", html,
                      "a visitor who presses nothing is never told the feature exists")
        self.assertIn("nothing is annotated", html)

    def test_annotating_does_not_mutate_the_loaded_capture(self):
        app = read(APP)
        # annotate() must return a copy: the loaded result is what the export and the
        # counts read, and a declaration may not change it.
        self.assertIn("Object.assign({}, row, { declared:", app)
        self.assertNotIn("row.declared = ", app)

    def test_the_parser_refuses_an_entry_that_names_nothing(self):
        app = read(APP)
        self.assertIn("needs a host, a destination, or both", app)
        self.assertIn("expected a list, or an object with a declared list", app)


if __name__ == "__main__":
    unittest.main()
