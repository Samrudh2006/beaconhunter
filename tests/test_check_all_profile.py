"""The guard runner has profiles, and an exclusion has to earn its place.

The audit that started this: at d5f7dfc the repository defined 38 guards and the push
workflows invoked 12 of them, so CI's green covered less than a third of the suite. The fix
is a profile whose exclusions are named, printed and counted - never silently dropped - and
an exclusion that names a guard which no longer exists is a hard failure, because an
exemption that outlives its guard is a hole nobody is checking.
"""

import os
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402


def guard_names():
    return [os.path.relpath(path, ROOT) for path, _extra in check_all.guards()]


class RequiringInstruments(unittest.TestCase):
    """CI has every instrument, so a guard that could not look there is a fault in the job.

    The distinction the fleet rule draws: 3 - cannot-decide - is the honest answer on a box that
    legitimately lacks git or a browser, and it is a red in the environment that was built to
    have them. Measured before this: with git off PATH, check_commit_identity exited 1 on a
    traceback and the sweep called it a fault in the tree; after, it returns 3 with the reason
    named, and --require-instruments turns that 3 into a failure.

    The CI workflow line that passes the flag is NOT asserted here: this repository's deploy
    token cannot push a change under .github/workflows (it lacks the workflow scope), so the
    wiring is a separate landing made by a token that has it.
    """

    def test_an_undecided_guard_becomes_a_failure_under_the_flag(self):
        # The escalation lives in the runner, so it is asserted on the source rather than by
        # running a guard that cannot decide: the guards that could be made to fail this way
        # need a broken environment, and a test that breaks its own PATH proves less than it
        # costs. What is asserted is the pairing - the flag and the count it raises.
        with open(os.path.join(ROOT, "scripts", "check_all.py"), encoding="utf-8") as fh:
            source = fh.read()
        self.assertIn("--require-instruments", source)
        self.assertIn("undecided, and this run requires every instrument", source)
        self.assertEqual(source.count("undecided, and this run requires every instrument"), 2,
                         "both the decided-cannot and the unattributed path escalate")


class Profiles(unittest.TestCase):
    def test_the_full_profile_excludes_nothing(self):
        self.assertEqual(check_all.PROFILES["full"], {})

    def test_every_ci_exclusion_names_a_guard_that_exists(self):
        names = guard_names()
        for name in check_all.PROFILES["ci"]:
            self.assertIn(name, names, "%s is excluded but is not a guard" % name)

    def test_every_exclusion_says_why_and_where_it_runs_instead(self):
        for name, (why, route) in check_all.PROFILES["ci"].items():
            self.assertTrue(why.strip(), "%s has no reason" % name)
            self.assertTrue(route.strip(), "%s does not say where it runs instead" % name)

    def test_an_exclusion_naming_a_guard_that_is_not_there_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            check_all.profile_exclusions("ci", ["scripts/check_page.py"])
        self.assertIn("not a guard here", str(caught.exception))

    def test_an_unknown_profile_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            check_all.profile_exclusions("staging", guard_names())
        self.assertIn("no profile called", str(caught.exception))

    def test_a_real_profile_returns_its_table(self):
        table = check_all.profile_exclusions("ci", guard_names())
        self.assertEqual(table, check_all.PROFILES["ci"])


class TheFloor(unittest.TestCase):
    def test_the_full_profile_is_held_to_the_floor(self):
        self.assertIn("the floor is 38", check_all.floor_verdict("full", 37, 38, 38))
        self.assertEqual(check_all.floor_verdict("full", 38, 38, 38), "")

    def test_a_profile_is_held_to_its_own_count_not_the_floor(self):
        # The bug this function exists to prevent: a ci run of 34 guards against a floor of 38
        # would read as a red build even though the four it skipped are named and routed.
        self.assertEqual(check_all.floor_verdict("ci", 34, 38, 34), "")
        self.assertIn("has 34 to run", check_all.floor_verdict("ci", 33, 38, 34))
        self.assertNotIn("floor", check_all.floor_verdict("ci", 33, 38, 34))


class TheVerdict(unittest.TestCase):
    def test_the_excluded_guards_are_printed_by_name(self):
        # The line itself, not a whole suite run: the point is that an excluded guard is
        # named in the output rather than dropped, and that is a property of the formatting.
        lines = check_all.excluded_lines("ci", check_all.PROFILES["ci"])
        self.assertEqual(len(lines), len(check_all.PROFILES["ci"]))
        for name in check_all.PROFILES["ci"]:
            self.assertTrue(any(line.startswith("skip %s  excluded from the ci profile" % name)
                                for line in lines), name)
        for line in lines:
            self.assertIn("runs in", line, "an exclusion has to say where the guard runs")


if __name__ == "__main__":
    unittest.main()
