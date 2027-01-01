"""The README row check must see the file you are about to commit, and must not excuse a fault.

Two defects were found by the harness in one afternoon, both of the kind that makes a guard
report a clean run while checking nothing:

* it read README.md at HEAD and never the working tree, so a fault planted in the file about to
  be committed was invisible - its own case passed with the fault in place;
* its unit-conversion tolerance was max(0.1%, 0.05), and 0.05 is ten percent of a number below
  one, so a planted precision of 0.481 matched a byte count of 444,131 in the same result file
  and was reported as a unit note rather than a stale number.

These hold both fixes, because each one alone still lets the fault through.
"""

import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def guard():
    spec = importlib.util.spec_from_file_location(
        "readme_rows", os.path.join(ROOT, "scripts", "check_readme_row_numbers.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RowCheck(unittest.TestCase):
    def test_a_small_number_is_not_a_byte_count_in_megabytes(self):
        module = guard()
        # The planted precision against a real byte count from results/eval.json.
        self.assertIsNone(module.scaled("0.481", {"444131", "0.476"}))
        # A real conversion still matches: 444.131 MB against 444,131,000 bytes.
        self.assertIsNotNone(module.scaled("444.131", {"444131000"}))

    def test_the_working_tree_wins_over_the_commit(self):
        module = guard()
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "README.md"), "w", encoding="utf-8") as handle:
                handle.write("a row that only exists in the working tree\n")
            text = module.tree_or_ref(directory, "HEAD", "README.md")
        self.assertIn("only exists in the working tree", text,
                      "the guard read a commit and not the file about to be committed")


if __name__ == "__main__":
    unittest.main()
