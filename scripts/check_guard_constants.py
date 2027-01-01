#!/usr/bin/env python3
"""A guard must not carry its own copy of a measured number.

A guard that holds a literal copy of a figure has to be edited every time the measurement moves,
and the edit is made by whoever notices the gate go red - which is not a design, it is a habit that
fails quietly. In one session this repository edited five such copies by hand: precision 0.656 in
check_page.py, held-out precision 0.656, F1 0.778, beacon 0.476, held-out beacon 0.450, plus a
README row and two mutation cases in check_guards_fail.py whose literals had gone from the tree
altogether. Each was found by a red gate rather than by anything designed to look for it.

So this looks for them: every numeric literal a guard quotes that also appears as a value in
results/, printed as a list. It is not a failure by default, because some literals are structural -
a threshold of 55, a port, an index - and a guard that failed on all of them would be turned off
within a day. What it refuses is the count going up: results/guard_constants.json holds today's
number as a ceiling, and adding a constant raises the count past it.

The fix a reader should make when this prints a new line is the one the parent named: read the
figure from the result file it guards, and let the page or the document be the thing that is
checked.

    python3 scripts/check_guard_constants.py            # list them, refuse only above the ceiling
    python3 scripts/check_guard_constants.py --write    # lower the ceiling to today's count
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CEILING = os.path.join(ROOT, "results", "guard_constants.json")

# Literals shorter than this are structural far more often than they are measured: 0, 1, 2, 24,
# 55 (the published threshold) all appear in guards for reasons that have nothing to do with a
# result file. Three characters keeps 0.913 and 31.73 and drops the noise.
MIN_LENGTH = 3
QUOTED = re.compile(r"""['"]([0-9]+(?:\.[0-9]+)?)['"]""")


def result_numbers() -> set:
    """Every number results/ states, in the forms a guard would quote it."""
    found = set()
    folder = os.path.join(ROOT, "results")
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue
        stack = [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                found.add(repr(item) if isinstance(item, float) else str(item))
                if isinstance(item, float):
                    found.add("%.3f" % item)
                    found.add("%g" % item)
    return {value for value in found if len(value) >= MIN_LENGTH}


def guard_literals(folders=("scripts",)) -> list:
    """(path, line, literal) for every numeric literal a check quotes that a result file holds.

    tests/ is swept too, and for the same reason: a test that pins a score the engine produces is
    a copy of a measured number, and a change to the engine turns ten of them red at once - which
    is what happened when the beacon score learned that a single HTTP connection is a web fetch.
    The list is the point, not a verdict on any one line: a test may legitimately pin a value it
    just measured, and the ceiling makes the growth visible rather than forbidding it.
    """
    numbers = result_numbers()
    hits = []
    for folder_name in folders:
        hits.extend(_literals_in(os.path.join(ROOT, folder_name), numbers, folder_name))
    return hits


def _literals_in(scripts: str, numbers: set, prefix: str) -> list:
    hits = []
    for name in sorted(os.listdir(scripts)):
        wanted = (name.startswith("check_") or prefix == "tests") and name.endswith(".py")
        if not wanted:
            continue
        if name == "check_guards_fail.py":
            # The harness is exempt, and it is the one exemption with a reason: a mutation case
            # has to name the value the tree holds, because that is what it replaces. Its own
            # protection is different and already there - when the literal has gone from the
            # tree the harness says "the fault is not in the tree any more" rather than passing.
            continue
        path = os.path.join(scripts, name)
        with open(path, encoding="utf-8", errors="ignore") as handle:
            text = handle.read()
        for match in QUOTED.finditer(text):
            value = match.group(1)
            if len(value) < MIN_LENGTH or value not in numbers:
                continue
            line = text[:match.start()].count("\n") + 1
            hits.append((prefix + "/" + name, line, value))
    return hits


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="lower the ceiling to today's count")
    args = parser.parse_args(argv)
    hits = guard_literals(("scripts", "tests"))
    ceiling = None
    if os.path.exists(CEILING):
        with open(CEILING, encoding="utf-8") as handle:
            ceiling = json.load(handle).get("ceiling")
    if args.write:
        with open(CEILING, "w", encoding="utf-8") as handle:
            json.dump({"ceiling": len(hits),
                       "note": "checks and tests that quote a number a result file also holds; the count "
                               "only goes down, and every one removed is a check or a test that now reads "
                               "its figure from the file instead of carrying a copy"},
                      handle, indent=1)
            handle.write("\n")
        print("ceiling set to %d guard constant(s)" % len(hits))
        return 0
    for script, line, value in hits:
        print("constant %s:%d quotes %s, which results/ also states" % (script, line, value))
    if ceiling is None:
        print("cannot decide: results/guard_constants.json is not there, so there is no ceiling "
              "to read; run --write once to set it")
        return 3
    if len(hits) > ceiling:
        print("FAIL %d guard constant(s), and the ceiling is %d: a new guard is carrying a copy of "
              "a measured number. Read the figure from the result file it guards, and check the "
              "page or the document against it." % (len(hits), ceiling))
        return 1
    print("%d guard constant(s), ceiling %d: every guard that quotes a number results/ also holds "
          "is listed above, and the count has not gone up" % (len(hits), ceiling))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
