#!/usr/bin/env python3
"""One throughput, one value, on every surface that publishes it.

This repository stated the same measurement three ways: 17.9 s and 82.5 MB/s in the
committed bench and in the README prose, 19.37 s and 76.2 MB/s in the facts table and
the README's header alt text, and 19.15 s and 77.1 MB/s inside the header image itself.
The last two were earlier runs of the same benchmark that nobody updated when the engine
got faster, and a reader had no way to know which half of the page to believe.

The rule here: on the surfaces that state the *current* measurement - the README, the
landing page, the facts page and the images they load - every throughput figure must
match results/bench.json, and there may be only one value. docs/DEVELOPMENT.md is not
checked: it is the dated log, and the numbers in it are what was measured on the day,
including the slower ones.

    python3 scripts/check_throughput.py
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SURFACES = ["README.md", "docs/facts.html", "docs/index.html", "docs/llms.txt"]
IMAGE_DIRS = ["docs/img", "docs/logos"]

RATE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*MB/s")
TOTAL = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*s total|THROUGH THE ENGINE IN ([0-9]+(?:\.[0-9]+)?)\s*s"
                   r"|through the engine in ([0-9]+(?:\.[0-9]+)?)\s*s")
MEDIAN = re.compile(r"median capture ([0-9]+(?:\.[0-9]+)?)\s*s")
PEAK = re.compile(r"peak memory ([0-9]+(?:\.[0-9]+)?)\s*MB")


def surfaces():
    for name in SURFACES:
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            yield path
    for folder in IMAGE_DIRS:
        base = os.path.join(ROOT, folder)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            if name.endswith(".svg"):
                yield os.path.join(base, name)


def main() -> int:
    with open(os.path.join(ROOT, "results", "bench.json")) as fh:
        bench = json.load(fh)
    totals = bench.get("totals")
    if not isinstance(totals, dict):
        # A guard that cannot read what it checks has not checked anything, and a KeyError is
        # not a verdict: it says the file changed shape, not that a surface disagrees with it.
        print("FAIL results/bench.json has no totals object, so no throughput can be checked")
        return 1
    want_rate = "%.1f" % totals["megabytes_per_second"]
    want_total = ("%g" % totals["seconds"])
    want_median = "%.2f" % totals["median_capture_seconds"]
    want_peak = ("%g" % totals["peak_memory_mb"])

    problems, rates, checked = [], {}, 0

    # The bench is tied to the commit it measured, and the number means "this code, on this
    # machine". Fifteen commits touched the engine after the bench that produced the previous
    # figure, and nothing noticed: a throughput tied to code that no longer exists looks exactly
    # like a fresh one. So the bench has to name a commit at least as new as the newest change to
    # the code it times, or be re-run.
    measured = bench.get("commit", "")
    inside = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-inside-work-tree"],
                            capture_output=True, text=True)
    newest = ""
    if inside.returncode == 0 and inside.stdout.strip() == "true":
        newest = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H", "--", "beaconhunter"],
                                capture_output=True, text=True).stdout.strip()
    else:
        # A copy of the tracked tree has no history, and the harness runs its cases in one. The
        # guard says what it could not check rather than calling the copy a fault.
        print("note: no git history here, so the bench's commit was not compared to the engine's")
        newest = ""
    if not newest:
        pass
    elif not measured:
        problems.append("results/bench.json does not say which commit it measured, or git could "
                        "not say which commit last changed beaconhunter/")
    elif subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", newest, measured],
                        capture_output=True).returncode != 0:
        problems.append("results/bench.json was measured at %s, but beaconhunter/ has changed since "
                        "(%s): re-run scripts/bench.py --runs 3 and republish the figure"
                        % (measured[:12], newest[:12]))
    for path in surfaces():
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        where = os.path.relpath(path, ROOT)
        for match in RATE.finditer(text):
            checked += 1
            rates.setdefault(match.group(1), []).append(where)
            if match.group(1) != want_rate:
                problems.append("%s states %s MB/s; the committed bench says %s"
                                % (where, match.group(1), want_rate))
        for match in TOTAL.finditer(text):
            checked += 1
            found = next(g for g in match.groups() if g)
            if found != want_total:
                problems.append("%s states %s s total; the committed bench says %s s"
                                % (where, found, want_total))
        for match in MEDIAN.finditer(text):
            checked += 1
            if match.group(1) != want_median:
                problems.append("%s states a median capture of %s s; the bench says %s s"
                                % (where, match.group(1), want_median))
        for match in PEAK.finditer(text):
            checked += 1
            if match.group(1) != want_peak:
                problems.append("%s states peak memory %s MB; the bench says %s MB"
                                % (where, match.group(1), want_peak))

    if len(rates) > 1:
        problems.append("the same measurement is stated with %d different values: %s"
                        % (len(rates), ", ".join("%s MB/s in %s" % (v, ", ".join(sorted(set(w))))
                                                 for v, w in sorted(rates.items()))))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("one throughput on %d surface(s): %s s, %s MB/s, median %s s, peak %s MB (%d figures)"
          % (len(list(surfaces())), want_total, want_rate, want_median, want_peak, checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
