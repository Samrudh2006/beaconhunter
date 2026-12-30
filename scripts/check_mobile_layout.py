#!/usr/bin/env python3
"""The phone layout keeps the headline first and the navigation reachable.

Two faults were visible in a 390px capture of the landing page and in nothing else:

  - the h1 rendered after three paragraphs and the button. The hero's copy sits in
    .hero-copy, but the mobile media query gave `.hero h1{order:1}` and `.hero > p{order:4}`.
    The paragraph rules matched nothing, because a direct child of .hero is .hero-copy, and
    the one rule that did match pushed the headline to the end of the flex column. A visitor
    on a phone read the third paragraph before meeting the headline.
  - the navigation collapsed to a single boxed "Source" link: `nav a:not(.src)
    {display:none}` below 900px. Six of the seven links simply were not there, with no menu
    button to reach them.

Neither is visible in a desktop capture, and neither is a size, so the type measurement did
not see it. So both are checked here, from the source:

  - the h1 is the first thing with text inside the hero, in document order
  - no stylesheet the page loads hides a nav link
  - no media query gives an element inside the hero an `order`, because the hero's reading
    order is its document order and an order rule is how it stopped being that

    python3 scripts/check_mobile_layout.py

What this does not cover: whether the result looks right. That is the capture at 390, which
a person has to look at.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")

HIDES_NAV = re.compile(r"[^{}]*\bnav\b[^{}]*\{[^}]*display\s*:\s*none")
# An order on the hero *as a section* is the page column doing its job. An order on
# something *inside* the hero is how the headline stopped being first, so the selector has
# to reach past .hero or .hero-copy before this fires.
BLOCK = re.compile(r"([^{}]+)\{([^}]*)\}")
HERO_INNER = re.compile(r"\.hero(-copy)?\s*[> ]")
MEDIA = re.compile(r"@media[^{]*\{([^{}]*\{[^}]*\})*[^{}]*\}", re.S)


def sheets(root: str = ROOT) -> dict:
    with open(os.path.join(root, "docs", "index.html"), encoding="utf-8") as handle:
        html = handle.read()
    found = {"docs/index.html": html}
    for href in re.findall(r'<link[^>]+rel="stylesheet"[^>]+href="([^"]+)"', html):
        path = os.path.join(root, "docs", href.split("?")[0])
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                found[os.path.relpath(path, root)] = handle.read()
    return found


def problems(root: str = ROOT) -> list:
    found = []
    page = os.path.join(root, "docs", "index.html")
    with open(page, encoding="utf-8") as handle:
        html = handle.read()

    hero = html.find('<div class="hero-copy">')
    if hero < 0:
        found.append("docs/index.html has no .hero-copy block to check")
    else:
        first_h1 = html.find("<h1", hero)
        first_p = html.find("<p", hero)
        if first_h1 < 0:
            found.append("the hero has no h1")
        elif 0 <= first_p < first_h1:
            found.append("a paragraph comes before the h1 inside the hero in document order: "
                         "the headline is not the first thing read")

    for name, css in sheets(root).items():
        for match in HIDES_NAV.finditer(css):
            found.append("%s hides a nav link (%s)" % (name, match.group(0).strip()[:60]))
        for match in BLOCK.finditer(css):
            selector, body = match.group(1).strip(), match.group(2)
            if "order:" in body and HERO_INNER.search(selector):
                found.append("%s orders an element inside the hero (%s); the hero's reading "
                             "order is its document order" % (name, selector[:60]))
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   hero headline first in document order, no nav link hidden, no hero order "
          "rule in %d sheet(s)" % len(sheets()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
