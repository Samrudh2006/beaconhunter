#!/usr/bin/env python3
"""Every number on the landing page must come from the committed results.

The page is written by hand, which is how a number drifts from the result it
claims to report. This check reads the page, pulls the figures it states, and
compares each one with the value in results/eval.json, results/holdout.json and
results/bench.json. It also checks that every asset the page references exists
next to it, so a page cannot ship with a stylesheet it forgot to copy.

Usage:
    python scripts/check_page.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    with open(os.path.join(ROOT, "results", "eval.json")) as fh:
        ev = json.load(fh)
    with open(os.path.join(ROOT, "results", "holdout.json")) as fh:
        hold = json.load(fh)
    with open(os.path.join(ROOT, "results", "bench.json")) as fh:
        bench = json.load(fh)

    comb = ev["combined"]
    held = hold["held_out_combined"]
    b55 = [t for t in ev["thresholds"] if t["threshold"] == 55][0]
    sess = ev["sessions"]
    hb = hold["held_out"]["beacons"]
    totals = bench["totals"]

    wanted = [
        ("combined precision", "%.3f" % comb["precision"], "0.656"),
        ("combined recall", "%.3f" % comb["recall"], "0.955"),
        ("combined counts", "%d TP / %d FP / %d FN" % (comb["tp"], comb["fp"], comb["fn"]),
         "%d true positives, %d false positives, %d false negative" % (comb["tp"], comb["fp"], comb["fn"])),
        ("held-out precision", "%.3f" % held["precision"], "0.656"),
        ("held-out recall", "%.3f" % held["recall"], "0.955"),
        ("held-out F1", "%.3f" % held["f1"], "0.778"),
        ("beacon precision", "%.3f" % b55["precision"], "0.476"),
        ("beacon recall", "%.3f" % b55["recall"], "0.409"),
        ("session precision", "%.3f" % sess["precision"], "1.000"),
        ("session recall", "%.3f" % sess["recall"], "0.818"),
        ("held-out beacon precision", "%.3f" % hb["precision"], "0.450"),
        ("captures", str(len(ev["captures"])), "24"),
        ("flows", "{:,}".format(totals["flows"]), "504,864"),
    ]
    problems = []
    for name, derived, rendered in wanted:
        if name == "combined counts":
            pass  # rendered in prose, checked below
        elif derived != rendered:
            problems.append("%s: results say %s, this check expects %s" % (name, derived, rendered))
        if rendered not in page:
            problems.append("%s (%s) does not appear on the page" % (name, rendered))

    counts = "%d true positives, %d false positives, %d false negative" % (comb["tp"], comb["fp"], comb["fn"])
    if counts not in page:
        problems.append("the combined counts are not stated in prose on the page (%s)" % counts)

    # Assets the page references must exist beside it.
    # One click has to land on a result, not on an idle console. The primary call to
    # action opens the demo with ?sample, which makes the console load the bundled
    # capture and run the engine; a plain /demo/ is the empty state. This is one
    # hand-edit away from regressing, which is why it is checked here.
    cta = re.search(r'<a href="([^"]*)"[^>]*>\s*Use now\s*</a>', page)
    if cta and "demo" in cta.group(1) and "sample" not in cta.group(1):
        problems.append("the Use now link opens %s, which lands on an idle console; it "
                        "needs ?sample so the click runs the engine" % cta.group(1))

    for match in re.finditer(r'(?:href|src)="([^"#][^"]*)"', page):
        ref = match.group(1)
        if ref.startswith(("http://", "https://", "mailto:", "data:")):
            continue
        # A stamped asset carries ?c=<hash> so a deploy is a new URL; the file on disk
        # is still the file, so the query and fragment are not part of the path.
        target = os.path.join(os.path.dirname(PAGE), ref.split("#")[0].split("?")[0])
        if not os.path.exists(target):
            problems.append("page references %s, which does not exist" % ref)

    if problems:
        for problem in problems:
            print("page check: " + problem, file=sys.stderr)
        return 1
    print("page numbers match the committed results (%d checks)" % len(wanted))
    return 0


if __name__ == "__main__":
    sys.exit(main())
