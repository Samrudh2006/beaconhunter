"""The console's phone layout: the panes are content-height, and nothing is cut.

A grid with a min-height stretches its rows past their content when it drops to one column.
At 390px that left a 141px hole between the capture strip and the panel under it, which a
reader sees as a broken page. These tests hold the rule that fixed it and the reasoning, so
a later layout change does not quietly put the hole back.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STYLE = os.path.join(ROOT, "beaconhunter", "web", "style.css")


def css():
    with open(STYLE, encoding="utf-8") as fh:
        return fh.read()


class PhoneLayout(unittest.TestCase):
    def test_the_single_column_layout_has_no_min_height(self):
        text = css()
        block = re.search(r"@media \(max-width:980px\)\{(.*?)\n\}", text, re.S)
        self.assertTrue(block, "the single-column breakpoint is gone")
        body = block.group(1)
        self.assertIn("grid-template-columns:1fr", body)
        self.assertIn("min-height:0", body,
                      "a min-height on the one-column grid stretches both rows past their content")

    def test_the_capture_strip_is_a_horizontal_scroller_on_a_phone(self):
        text = css()
        block = re.search(r"@media \(max-width:760px\)\{(.*?)\n\}", text, re.S)
        self.assertTrue(block, "the phone breakpoint is gone")
        self.assertIn(".captures{display:flex", block.group(1))
        self.assertIn("overflow-x:auto", block.group(1))

    def test_the_terminal_blocks_wrap_rather_than_cut_on_a_phone(self):
        page = os.path.join(ROOT, "docs", "index.html")
        with open(page, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("@media (max-width:700px){.term{white-space:pre-wrap", text,
                      "a terminal block scrolls sideways and cuts its output on a phone")


if __name__ == "__main__":
    unittest.main()
