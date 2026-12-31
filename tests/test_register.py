"""A guard in no list is checked by nothing, and an exclusion can outlive its guard.

The sweep globs check_*.py, so a guard on disk is usually run - but the exclusions and the
never-run entries are written by hand, and nothing compared them to the directory. A guard that
was filtered out of the run, or an exclusion naming a guard that had been deleted, would both
read as covered: the file exists, the register says something, and no path runs it.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402


class RegisterTest(unittest.TestCase):
    def test_a_complete_register_has_nothing_to_say(self):
        self.assertEqual(check_all.register_problems({"a.py", "b.py"}, {"a.py"}, {}, {"b.py"}), [])

    def test_a_guard_in_no_list_is_named(self):
        found = check_all.register_problems({"a.py", "orphan.py"}, {"a.py"}, {}, {})
        self.assertTrue(any("orphan.py" in line and "no list" in line for line in found), found)

    def test_an_exclusion_for_a_guard_that_is_gone_is_named(self):
        found = check_all.register_problems({"a.py"}, {"a.py"}, {"gone.py"}, {})
        self.assertTrue(any("gone.py" in line for line in found), found)

    def test_a_never_run_entry_for_a_guard_that_is_gone_is_named(self):
        found = check_all.register_problems({"a.py"}, {"a.py"}, {}, {"deleted.py": "reason"})
        self.assertTrue(any("deleted.py" in line for line in found), found)

    def test_this_repository_registers_every_guard(self):
        every = check_all.guards()
        on_disk = {os.path.relpath(os.path.join(ROOT, "scripts", name), ROOT)
                   for name in os.listdir(os.path.join(ROOT, "scripts"))
                   if name.startswith("check_") and name.endswith(".py")}
        self.assertEqual(check_all.register_problems(
            on_disk, {os.path.relpath(p, ROOT) for p, _ in every}, {}, check_all.NEVER_RUN), [])
        self.assertGreater(len(on_disk), 30, "this test would pass on a directory with no guards")


if __name__ == "__main__":
    unittest.main()
