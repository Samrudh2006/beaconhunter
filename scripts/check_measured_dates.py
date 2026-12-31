#!/usr/bin/env python3
"""Every "measured <date>" on a page is a date a committed result file states.

A date on a page is a claim like any other, and it goes stale silently: the console figure on the
landing page said "measured 2026-12-27" for two days after results/live.json was regenerated on
2026-12-29, and nothing compared the two. The numbers beside it were right, which is what makes
it worse - a reader who checks one thing finds it correct and stops.

    python3 scripts/check_measured_dates.py

The rule is deliberately weak, because a page states dates for different measurements: any
"measured YYYY-MM-DD" is accepted if some committed result file states that date under
generated, measured_at or date. That catches a stale date without this script having to know
which file backs which sentence - the figures guard already ties the numbers to their files.

What this cannot see: a date written in another form ("29 Dec 2026"), and a sentence whose date
is current but whose file is the wrong one. Both are prose problems, not date problems.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATE = re.compile(r"measured\s+(\d{4}-\d{2}-\d{2})")
KEYS = ("generated", "measured_at", "date")
PAGES = ["docs/index.html", "docs/facts.html", "docs/demo/index.html", "docs/llms.txt",
         "README.md"]


def stated_dates(root: str = ROOT) -> dict:
    """date -> the result files that state it."""
    found = {}
    for path in glob.glob(os.path.join(root, "results", "*.json")):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (ValueError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        for key in KEYS:
            value = data.get(key)
            if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                found.setdefault(value, []).append(os.path.basename(path))
    return found


def problems(root: str = ROOT) -> list:
    known = stated_dates(root)
    found = []
    # The one date on the page tied to a named measurement: the console figure's caption states
    # when the live-path run was made, and that is results/live.json's date. A weak "some file
    # states this date" rule passes a stale caption whenever any other result file happens to
    # share the old date - which is exactly what happened, 2026-12-27 being the baseline and
    # detectors date at the time.
    live = os.path.join(root, "results", "live.json")
    page = os.path.join(root, "docs", "index.html")
    if os.path.exists(live) and os.path.exists(page):
        with open(live, encoding="utf-8") as handle:
            when = json.load(handle).get("generated")
        with open(page, encoding="utf-8") as handle:
            body = handle.read()
        caption = re.search(r"<figcaption>(.*?)</figcaption>", body, re.S)
        if caption and when:
            stated = DATE.search(caption.group(1))
            if stated and stated.group(1) != when:
                found.append("the console figure's caption says 'measured %s', and "
                             "results/live.json was generated %s" % (stated.group(1), when))
    for name in PAGES:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        for match in DATE.finditer(body):
            if match.group(1) not in known:
                found.append("%s says 'measured %s', and no committed result file states that "
                             "date (they state %s)" % (name, match.group(1),
                                                       ", ".join(sorted(known)) or "none"))
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   every measured date on %d page(s) is one the result files state (%d date(s))"
          % (len(PAGES), len(stated_dates())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
