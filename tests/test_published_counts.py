"""The guards on the two numbers the README states about the project itself.

`scripts/check_test_count.py` reads every place the README states a test count, because it
used to read only the first: the page carried `**371 tests**` in a second block and a
`tests: 371` badge beside a guarded line that said 533, and the guard called it consistent.
`scripts/check_python_floor.py` compares the floor `pyproject.toml` declares with what the
source actually parses at and what the README promises, because two badges named two
different floors and nothing looked.

Both are tested here on text and on files this test writes, so the rules are provable
without depending on today's numbers.
"""

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_python_floor  # noqa: E402
import check_test_count  # noqa: E402


class EveryStatedCount(unittest.TestCase):
    def test_every_shape_the_readme_uses_is_found(self):
        text = ('<img alt="tests: 12" src="https://img.shields.io/badge/tests-12-0f5c4a">\n'
                "**12 tests**, CI green\n")
        # An <img> states the number twice - once in its alt text, once in its own url - and
        # both are read, because a page can carry a corrected alt and a stale badge image.
        self.assertEqual(sorted(check_test_count.claims(text)),
                         [("the badge's alt text", 12), ("the badge's url", 12),
                          ("the bold count line", 12)])
        with_url_only = "![tests](https://img.shields.io/badge/tests-12-0f5c4a)"
        self.assertEqual(check_test_count.claims(with_url_only), [("the badge's url", 12)])

    def test_a_second_bold_line_that_disagrees_is_not_missed(self):
        # The regression this guard was rewritten for: two bold lines, one stale, and the
        # old guard read only the first.
        text = "**533 tests**, CI green\n...\n**371 tests**, CI green\n"
        stated = check_test_count.claims(text)
        self.assertEqual([value for _where, value in stated], [533, 371])
        self.assertNotEqual(stated[0][1], stated[1][1])

    def test_rewrite_updates_every_shape_at_once(self):
        text = ('<img alt="tests: 371" src="https://img.shields.io/badge/tests-371-0f5c4a">\n'
                "**371 tests**, CI green\n")
        out = check_test_count.rewrite(text, 561)
        self.assertEqual(sorted(check_test_count.claims(out)),
                         [("the badge's alt text", 561), ("the badge's url", 561),
                          ("the bold count line", 561)])
        self.assertNotIn("371", out)

    def test_rewrite_leaves_other_numbers_alone(self):
        text = "**371 tests**, CI green - 1,477.1 MB in 15.61 s over 24 captures\n"
        out = check_test_count.rewrite(text, 561)
        self.assertIn("1,477.1 MB in 15.61 s over 24 captures", out)


class PythonFloor(unittest.TestCase):
    def write(self, source):
        handle, path = tempfile.mkstemp(suffix=".py")
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            fh.write(source)
        self.addCleanup(os.remove, path)
        return path

    def test_a_structure_the_floor_cannot_read_is_reported(self):
        path = self.write("def f(x):\n    match x:\n        case 1:\n            return 2\n")
        bad = check_python_floor.unparsable([path], (3, 9))
        self.assertEqual(len(bad), 1, "a match statement parses at 3.9 and should not")
        self.assertEqual(bad[0][0], path)

    def test_the_same_file_parses_at_a_floor_that_has_it(self):
        path = self.write("def f(x):\n    match x:\n        case 1:\n            return 2\n")
        self.assertEqual(check_python_floor.unparsable([path], (3, 10)), [])

    def test_plain_code_parses_at_the_floor(self):
        path = self.write("def f(x: int) -> int:\n    return x + 1\n")
        self.assertEqual(check_python_floor.unparsable([path], (3, 9)), [])

    def test_both_badge_shapes_are_read(self):
        text = ('<img alt="python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-0f5c4a">\n'
                '[![python](https://img.shields.io/badge/python-3.9%2B-2dd4bf)](x)\n')
        self.assertEqual(check_python_floor.claims(text),
                         [("the badge's alt text", "3.10"), ("the badge's url", "3.10"),
                          ("the badge's url", "3.9")])

    def test_the_declared_floor_is_read_from_pyproject(self):
        self.assertEqual(check_python_floor.declared_floor(), (3, 9))

    def test_every_tracked_file_parses_at_the_declared_floor(self):
        floor = check_python_floor.declared_floor()
        files = check_python_floor.tracked_python()
        self.assertGreater(len(files), 100, "the file list came back short; nothing was checked")
        self.assertEqual(check_python_floor.unparsable(files, floor), [])


if __name__ == "__main__":
    unittest.main()
