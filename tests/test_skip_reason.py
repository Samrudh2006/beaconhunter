"""A guard that could not look must not be counted as one that did.

The sweep recognised exactly one phrase, "cannot decide:", on stdout. A guard saying "skipped: no
browser" to stderr and returning 0 was counted as a guard that ran - the sweep's own version of a
literal list being a list of the cases its author thought of. These tests hold the widened rule:
the first printed word decides, on either stream, and a real pass or a real failure is never
mistaken for a skip.
"""

import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402


def result(rc=0, out="", err=""):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class SkipReasonTest(unittest.TestCase):
    def test_the_sentence_this_started_with(self):
        self.assertTrue(check_all.skip_reason(result(out="cannot decide: no browser\n")))

    def test_a_different_word_for_the_same_branch(self):
        self.assertTrue(check_all.skip_reason(result(out="skipped: no browser\n")))

    def test_a_skip_written_to_stderr(self):
        self.assertTrue(check_all.skip_reason(result(err="skip  no browser to open it in")))

    def test_nothing_to_check_is_a_skip(self):
        self.assertTrue(check_all.skip_reason(result(out="nothing to check here")))

    def test_a_real_pass_is_not_a_skip(self):
        self.assertEqual(check_all.skip_reason(result(out="ok   3 page(s) examined")), "")

    def test_a_failure_is_never_a_skip(self):
        self.assertEqual(check_all.skip_reason(result(rc=1, out="cannot decide: no browser")), "")

    def test_exit_three_is_cannot_decide_by_the_fleet_standard(self):
        # 0 verified, 1 wrong, 2 usage error, 3 cannot decide. A guard that exits 3 did not
        # answer the question, so it is a skip whatever words it used.
        self.assertTrue(check_all.skip_reason(result(rc=3, out="REFUSED: this clone is shallow")))
        self.assertTrue(check_all.skip_reason(result(rc=3)))

    def test_a_usage_error_is_never_a_skip(self):
        # 2 belongs to argparse and to nothing else: reading it as a skip would hide a caller
        # invoking the guard wrongly behind a line that looks like an environment problem.
        self.assertEqual(check_all.skip_reason(result(rc=2, out="error: unrecognized arguments")), "")

    def test_a_guard_that_printed_nothing_and_passed_is_not_a_skip(self):
        self.assertEqual(check_all.skip_reason(result()), "")

    def test_every_guard_that_cannot_decide_is_recognised(self):
        # The vocabulary is the guard's own words, so this walks the real scripts: each one that
        # says it cannot decide must be a skip by this rule, or the sweep will count it as a pass.
        found = 0
        for name in os.listdir(os.path.join(ROOT, "scripts")):
            if not name.startswith(("check_", "stamp_", "measure_")):
                continue
            text = open(os.path.join(ROOT, "scripts", name), encoding="utf-8").read()
            for line in text.splitlines():
                if "cannot decide" in line and "print(" in line:
                    found += 1
                    self.assertTrue(check_all.skip_reason(result(out="cannot decide: x")),
                                    name)
        self.assertGreater(found, 0, "no guard says it cannot decide: this test proves nothing")


if __name__ == "__main__":
    unittest.main()
