"""The phone layout keeps the headline first and every nav link reachable.

Both faults were real and both were invisible at desktop width: the headline rendered after
three paragraphs at 390, because the mobile order rules targeted `.hero > p` while the copy
lives in `.hero-copy`, and the navigation collapsed to its single boxed link.
"""

import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_mobile_layout  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class MobileLayoutTest(unittest.TestCase):
    def test_the_repository_passes(self):
        self.assertEqual(check_mobile_layout.problems(), [])

    def test_a_hidden_nav_link_is_refused(self):
        found = self._with_theme("  nav{flex-wrap:wrap;", "  nav a:not(.src){display:none}\n  nav{flex-wrap:wrap;")
        self.assertTrue(any("hides a nav link" in line for line in found), found)

    def test_an_order_rule_inside_the_hero_is_refused(self):
        found = self._with_page(".hero-copy > p.cta{", ".hero h1{order:1}.hero-copy > p.cta{")
        self.assertTrue(any("orders an element inside the hero" in line for line in found), found)

    def test_the_hero_section_itself_may_be_ordered(self):
        # The page column orders its sections; that is not the fault.
        found = self._with_page(".hero-copy > p.cta{", "section.hero{order:1}.hero-copy > p.cta{")
        self.assertEqual([line for line in found if "inside the hero" in line], [])

    def _copy(self):
        folder = mkcase()
        shutil.copytree(os.path.join(ROOT, "docs"), os.path.join(folder, "docs"),
                        ignore=shutil.ignore_patterns("demo", "fonts", "charts", "captures"))
        return folder

    def _with_theme(self, old, new):
        folder = self._copy()
        try:
            path = os.path.join(folder, "docs", "theme.css")
            with open(path, encoding="utf-8") as handle:
                css = handle.read()
            self.assertIn(old, css)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(css.replace(old, new, 1))
            return check_mobile_layout.problems(folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def _with_page(self, old, new):
        folder = self._copy()
        try:
            path = os.path.join(folder, "docs", "index.html")
            with open(path, encoding="utf-8") as handle:
                html = handle.read()
            self.assertIn(old, html)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(html.replace(old, new, 1))
            return check_mobile_layout.problems(folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
