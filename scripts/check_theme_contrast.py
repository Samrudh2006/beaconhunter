#!/usr/bin/env python3
"""Contrast in both themes, on the built page.

The landing page ships dark when the visitor asks for dark, and a token that reads
well on the light ground can land near-invisible on the dark one - the "Use now"
label was white on the pale dark-theme accent at 2.06:1, on the one control a
visitor is meant to press. A light-only contrast scan cannot see that, so this runs
the same measurement twice, once with data-theme forced to light and once to dark,
and fails on any text element under the WCAG floor in either.

    python3 scripts/check_theme_contrast.py

Prints how many text elements were examined in each theme; a run that examined none
fails, because a pass from a page that did not render is not a pass.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"


def load():
    spec = importlib.util.spec_from_file_location("measure_page", ROOT / "scripts" / "measure_page.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    mod = load()
    problems = []
    examined_total = 0
    for theme in ("light", "dark"):
        result = mod.measure(PAGE, 1440, 900, theme)
        examined = result.get("examined", {}).get("text", 0)
        examined_total += examined
        bad = result.get("contrast", [])
        for b in bad:
            problems.append("%s theme: %.2f:1 (needs %.1f) %s on %s :: %s"
                            % (theme, b["ratio"], b["need"], b["fg"], b["bg"], b["text"][:40]))
        print("%-5s theme: %d text element(s) examined, %d under the floor" % (theme, examined, len(bad)))
    for p in problems:
        print("FAIL " + p)
    print("%d text element(s) examined across both themes, %d problem(s)" % (examined_total, len(problems)))
    return 1 if problems or examined_total == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
