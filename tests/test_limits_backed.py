"""The limits guard: a sentence with nothing behind it has to be refused.

`scripts/check_limits_backed.py` holds the README's limits section to its evidence. These
tests drive the part that decides, with text, so every branch is proven without depending on
today's table: a missing section, a bullet with no row, a named test that does not exist, a
named script that does not exist, an untested cell that does not say what a test would have to
do, and the ratchet.

The shape is chainfish's proposal of 2026-12-30; the adaptation is that this suite is many
files, so a test name is looked for anywhere under tests/.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_limits_backed  # noqa: E402

GOOD = """## Limits

- **One.** A sentence.
- **Two.** Another sentence.

**How each of these is checked.** Every limit names its evidence.

| Limit | Held by |
|---|---|
| One | `test_a_limit_that_exists` - the narrow test |
| Two | `scripts/check_route.py` - the guard |

## Layout
"""

SUITE = "def test_a_limit_that_exists():\n    pass\n"


def problems(text, suite=SUITE):
    return " | ".join(check_limits_backed.problems(text, suite))


class Passes(unittest.TestCase):
    def test_a_mapped_section_passes(self):
        self.assertEqual(check_limits_backed.problems(GOOD, SUITE), [])

    def test_the_counts_are_printed(self):
        claims, rows, untested = check_limits_backed.counts(GOOD)
        self.assertEqual((claims, rows, untested), (2, 2, 0))


class Refuses(unittest.TestCase):
    def test_a_readme_with_no_limits_section(self):
        self.assertIn("has no 'Limits' section", problems("# Nothing here\n\n## Layout\n"))

    def test_a_section_that_does_not_say_how_it_is_checked(self):
        self.assertIn("does not say how each of these is checked",
                      problems("## Limits\n\n- **One.** A sentence.\n\n## Layout\n"))

    def test_a_bullet_with_no_row(self):
        text = GOOD.replace("| Two | `scripts/check_route.py` - the guard |\n", "")
        self.assertIn("2 limit(s) but 1 row(s)", problems(text))

    def test_a_row_naming_a_test_that_does_not_exist(self):
        self.assertIn("test_a_test_that_does_not_exist, which is not in the test suite",
                      problems(GOOD.replace("test_a_limit_that_exists", "test_a_test_that_does_not_exist")))

    def test_a_row_naming_a_script_that_does_not_exist(self):
        self.assertIn("scripts/check_nothing.py, which does not exist",
                      problems(GOOD.replace("scripts/check_route.py", "scripts/check_nothing.py")))

    def test_a_row_naming_nothing_at_all(self):
        self.assertIn("names no test or script",
                      problems(GOOD.replace("`scripts/check_route.py` - the guard", "it is obviously fine")))

    def test_a_row_naming_something_that_is_not_evidence(self):
        self.assertIn("is not a test name, a script or a result file",
                      problems(GOOD.replace("`scripts/check_route.py`", "`the README`")))

    def test_an_untested_cell_that_does_not_say_what_a_test_would_have_to_do(self):
        text = GOOD.replace("`test_a_limit_that_exists` - the narrow test", "untested")
        self.assertIn("without saying what a test would have to do", problems(text))

    def test_more_untested_than_the_ratchet_allows(self):
        rows = "\n".join("| Limit %d | untested - a test for it |" % i
                         for i in range(check_limits_backed.MAX_UNTESTED + 1))
        bullets = "\n".join("- **Limit %d.** A sentence." % i
                            for i in range(check_limits_backed.MAX_UNTESTED + 1))
        text = ("## Limits\n\n%s\n\n**How each of these is checked.**\n\n| Limit | Held by |\n|---|---|\n%s\n\n## Layout\n"
                % (bullets, rows))
        self.assertIn("over the ratchet of %d" % check_limits_backed.MAX_UNTESTED, problems(text))

    def test_untested_cells_up_to_the_ratchet_are_allowed(self):
        # At a ratchet of zero the allowance is empty, and the assertion that means something
        # is that a single untested cell is over it - a test that built zero rows would pass
        # by asking nothing.
        allowed = check_limits_backed.MAX_UNTESTED
        if allowed == 0:
            text = ("## Limits\n\n- **One.** A sentence.\n\n**How each of these is checked.**\n\n"
                    "| Limit | Held by |\n|---|---|\n| One | untested - a test for it |\n\n## Layout\n")
            self.assertIn("over the ratchet of 0", problems(text))
            return
        rows = "\n".join("| Limit %d | untested - a test for it |" % i for i in range(allowed))
        bullets = "\n".join("- **Limit %d.** A sentence." % i for i in range(allowed))
        text = ("## Limits\n\n%s\n\n**How each of these is checked.**\n\n| Limit | Held by |\n|---|---|\n%s\n\n## Layout\n"
                % (bullets, rows))
        self.assertEqual(check_limits_backed.problems(text, SUITE), [])


class TheCommittedPage(unittest.TestCase):
    def test_the_readme_passes_its_own_mapping(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertEqual(check_limits_backed.problems(readme, check_limits_backed.suite_text()), [])

    def test_the_self_test_rejects_both_mutations(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        suite = check_limits_backed.suite_text()
        for anchor, replacement in (
                ("`test_an_unlisted_destination_records_no_discount`", "`test_a_test_that_does_not_exist`"),
                ("`scripts/check_route.py`", "`scripts/check_nothing.py`")):
            mutated = readme.replace(anchor, replacement)
            self.assertNotEqual(mutated, readme, "the self-test anchor %s is gone" % anchor)
            self.assertTrue(check_limits_backed.problems(mutated, suite),
                            "%s was replaced and the guard accepted it" % anchor)


if __name__ == "__main__":
    unittest.main()
