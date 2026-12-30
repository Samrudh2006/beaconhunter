#!/usr/bin/env python3
"""The landing page's sizes come from one ladder, and the ladder is in a sheet it loads.

The fault this is written against: the console at docs/demo/style.css has had a type scale
since it was built, and the landing page - the page a visitor actually reads - linked only
fonts.css and theme.css, so the ladder was not on it. The page rendered seven sizes at
1440, every one of them a literal written where it was needed, and nothing on the page said
what the sizes were or how they related.

So the rule is checked, not described:

  - the ladder is defined in a stylesheet docs/index.html loads (a <link>, not a file that
    happens to be in the repository), as --fs-* steps with px values
  - the steps ascend, and each value appears once
  - no literal px font size is left in any style the page loads: every one is a var()
    reference to a step
  - every step is used at least once, because a step nothing uses is a size the page claims
    to have and does not

    python3 scripts/check_type_scale.py

What this does not cover: whether the resulting page looks right, and whether the ladder is
a good scale. The first is scripts/measure_type_scale.py, which compares every element's
computed size before and after a change; the second is a design decision, not a check.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")

LINK = re.compile(r'<link[^>]+rel="stylesheet"[^>]+href="([^"]+)"')
INLINE = re.compile(r"<style>(.*?)</style>", re.S)
STEP = re.compile(r"(--fs-[0-9-]+)\s*:\s*([0-9.]+)px")
SIZE = re.compile(r"font-size:\s*[0-9.]+px|font:[^;}]*?[0-9.]+px/")
USE = re.compile(r"var\((--fs-[0-9-]+)\)")


def served(root: str = ROOT) -> dict:
    """The styles the page loads: its linked sheets by path, and its inline blocks."""
    page = os.path.join(root, "docs", "index.html")
    with open(page, encoding="utf-8") as handle:
        html = handle.read()
    sheets = {}
    for href in LINK.findall(html):
        path = os.path.join(root, "docs", href.split("?")[0])
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                sheets[os.path.relpath(path, root)] = handle.read()
    for index, block in enumerate(INLINE.findall(html)):
        sheets["docs/index.html <style> #%d" % (index + 1)] = block
    return sheets


def problems(root: str = ROOT):
    """(everything wrong, the ladder, the steps used, the sheets examined)."""
    found = []
    sheets = served(root)
    ladder = {}
    for name, css in sheets.items():
        for token, value in STEP.findall(css):
            if token in ladder:
                found.append("%s defines %s a second time" % (name, token))
            ladder[token] = float(value)
    if not ladder:
        found.append("no stylesheet docs/index.html loads defines a --fs-* ladder")
        return found, ladder, set(), sheets

    # A step's name is its value: --fs-12-5 is 12.5px. A name and a value that disagree is
    # how a ladder drifts into being a set of aliases.
    for token, value in sorted(ladder.items()):
        named = float(token[len("--fs-"):].replace("-", "."))
        if abs(named - value) > 1e-9:
            found.append("%s is named %g and carries %g" % (token, named, value))
    if len(set(ladder.values())) != len(ladder):
        found.append("two steps carry the same value: %s" % sorted(ladder.values()))
    # And the ladder is written in order, so reading it top to bottom is reading it.
    for name, css in sheets.items():
        written = [float(v) for _t, v in STEP.findall(css)]
        if len(written) > 1 and written != sorted(written):
            found.append("%s writes the ladder out of order: %s" % (name, written))

    used = set()
    for name, css in sheets.items():
        for match in SIZE.findall(css):
            found.append("%s still states a literal px font size (%s)" % (name, match.strip()))
        used |= set(USE.findall(css))
    for token in sorted(used - set(ladder)):
        found.append("%s is used and never defined" % token)
    for token in sorted(set(ladder) - used):
        found.append("%s is defined and never used" % token)
    return found, ladder, used, sheets


def main() -> int:
    found, ladder, used, sheets = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   %d step(s) from %s used %d time(s) across %d style block(s) the page loads"
          % (len(ladder), min(ladder, key=lambda t: ladder[t]), len(used), len(sheets)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
