"""The fail harness plants a real fault, and refuses to plant one anywhere else.

The first version of this harness mutated the repository it was checking, because it used a
relative path and the shell's working directory resolved it: the copy got the restore and the
original kept the fault. That is the failure these tests are about - the harness has to be as
careful with the tree as the guards it is testing.
"""

import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_guards_fail as harness  # noqa: E402


class GuardsFailHarnessTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.page = os.path.join(self.folder, "page.html")
        with open(self.page, "w", encoding="utf-8") as handle:
            handle.write("<html><body>a number: 1</body></html>")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_a_replace_changes_the_bytes_in_the_copy(self):
        before = harness.digest(self.page)
        harness.apply(self.folder, ("replace", "page.html", "1", "2"))
        self.assertNotEqual(harness.digest(self.page), before)
        with open(self.page, encoding="utf-8") as handle:
            self.assertIn("2", handle.read())

    def test_a_fault_that_is_not_there_is_an_error_not_a_pass(self):
        with self.assertRaises(SystemExit):
            harness.apply(self.folder, ("replace", "page.html", "not in the file", "x"))

    def test_a_mutation_that_changes_nothing_is_an_error(self):
        with self.assertRaises(SystemExit):
            harness.apply(self.folder, ("replace", "page.html", "1", "1"))

    def test_a_path_outside_the_copy_is_refused(self):
        outside = os.path.join(os.path.dirname(self.folder), "outside-%d.html" % os.getpid())
        with open(outside, "w", encoding="utf-8") as handle:
            handle.write("1")
        try:
            with self.assertRaises(SystemExit):
                harness.apply(self.folder, ("replace", "../" + os.path.basename(outside), "1", "2"))
        finally:
            os.unlink(outside)

    def test_every_case_names_a_guard_that_exists(self):
        guards = harness.guard_list()
        missing = [guard for guard, _m in harness.CASES if guard not in guards]
        self.assertEqual(missing, [])

    def test_the_ceiling_is_not_looser_than_the_gaps(self):
        import json
        with open(os.path.join(ROOT, "results", "guards_fail.json"), encoding="utf-8") as handle:
            ceiling = json.load(handle)["ceiling"]
        guards = harness.guard_list()
        covered = {guard for guard, _m in harness.CASES + harness.HISTORY_CASES}
        without = [g for g in guards if g not in covered and g not in harness.NO_CASE]
        self.assertLessEqual(len(without), ceiling,
                             "the ceiling in results/guards_fail.json is looser than the gaps")


if __name__ == "__main__":
    unittest.main()
