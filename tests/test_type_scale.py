"""The page's sizes come from a ladder that is on a sheet the page actually loads.

The fault: the console had a type scale and the landing page did not, because the ladder
lived in docs/demo/style.css and the landing page never linked it. A guard that only looked
for --fs-* tokens anywhere in the repository would have passed on that tree.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_type_scale  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class TypeScaleTest(unittest.TestCase):
    def test_the_repository_passes(self):
        found, ladder, used, sheets = check_type_scale.problems()
        self.assertEqual(found, [])
        self.assertGreaterEqual(len(ladder), 7)
        self.assertGreaterEqual(len(sheets), 2, "the page's own sheets were not read")

    def test_the_ladder_is_defined_in_a_sheet_the_page_links(self):
        with open(os.path.join(ROOT, "docs", "theme.css"), encoding="utf-8") as handle:
            self.assertIn("--fs-11:11px", handle.read())
        found, ladder, _used, _sheets = check_type_scale.problems()
        self.assertIn("--fs-11", ladder)

    def test_a_literal_size_is_refused(self):
        # The shape of the fault: one size written where it is needed instead of named.
        found = self._with_page("font-size:var(--fs-13)", "font-size:13px")
        self.assertTrue(any("literal px font size" in line for line in found), found)

    def test_a_step_nothing_uses_is_refused(self):
        found = self._with_page("--fs-46:46px;", "--fs-46:46px; --fs-47:47px;")
        self.assertTrue(any("--fs-47 is defined and never used" in line for line in found),
                        found)

    def test_a_step_whose_name_and_value_disagree_is_refused(self):
        found = self._with_page("--fs-11:11px;", "--fs-11:11.5px;")
        self.assertTrue(any("is named 11 and carries 11.5" in line for line in found), found)

    def test_a_ladder_written_out_of_order_is_refused(self):
        found = self._with_page("--fs-10:10px; --fs-11:11px;", "--fs-11:11px; --fs-10:10px;")
        self.assertTrue(any("out of order" in line for line in found), found)

    def _with_page(self, old, new):
        import shutil
        folder = mkcase()
        try:
            shutil.copytree(os.path.join(ROOT, "docs"), os.path.join(folder, "docs"),
                            ignore=shutil.ignore_patterns("demo", "fonts"))
            path = os.path.join(folder, "docs", "theme.css")
            with open(path, encoding="utf-8") as handle:
                css = handle.read()
            self.assertIn(old, css)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(css.replace(old, new, 1))
            found, _ladder, _used, _sheets = check_type_scale.problems(folder)
            return found
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
