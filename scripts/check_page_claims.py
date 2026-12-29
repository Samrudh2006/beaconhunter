#!/usr/bin/env python3
"""Check that each section of the landing page shows something, and that its
description matches the result files.

Two failures this catches, both of which shipped before they were caught by hand:

* a section that argues in prose and shows nothing - a reader scrolls past it,
  and the page reads as a description of software rather than software;
* a description, or a named tool, that has drifted from what the page and the
  result files actually say.

Every section in <main> must carry a visual: an image, the terminal block of real
CLI output, or the measured table. The stats band is exempt because its four
figures are the content.

    python3 scripts/check_page_claims.py

Prints how many sections it examined; a run that examined none fails.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
VISUAL = ("<img", 'class="term"', 'class="cut"')
EXEMPT = {"stats"}
NAMED_TOOLS = {"RITA": "https://github.com/activecm/rita", "Sigma": "https://sigmahq.io/"}


def main() -> int:
    html = PAGE.read_text()
    problems = []
    examined = 0

    for m in re.finditer(r'<section id="([^"]+)"(.*?)</section>', html, re.S):
        sid, body = m.group(1), m.group(2)
        if sid in EXEMPT:
            continue
        examined += 1
        if not any(v in body for v in VISUAL):
            problems.append("section #%s shows no visual" % sid)

    evaluated = json.loads((ROOT / "results" / "eval.json").read_text())
    caps = evaluated["captures"]
    benign = sum(1 for c in caps if c.get("kind") == "benign")
    desc = re.search(r'name="description" content="([^"]*)"', html)
    if not desc:
        problems.append("no meta description")
    else:
        want = "%d public captures, %d of them benign" % (len(caps), benign)
        if want not in desc.group(1):
            problems.append("description does not say %r" % want)

    for name, url in NAMED_TOOLS.items():
        if name in html and 'href="%s"' % url not in html:
            problems.append("%s is named and not linked to %s" % (name, url))

    if 'loading="lazy"' in html:
        problems.append("an image is lazy-loaded, so a check that does not scroll cannot see it")

    for p in problems:
        print("FAIL " + p)
    print("%d section(s) examined, %d named tool(s), %d capture(s) in results/eval.json, %d problem(s)"
          % (examined, len(NAMED_TOOLS), len(caps), len(problems)))
    return 1 if problems or examined == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
