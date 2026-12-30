#!/usr/bin/env python3
"""Every limit the README states must name the test or guard that makes it true.

The limits section used to be sixteen sentences with nothing behind them, and prose drifts
away from the code without anyone deciding to lie. Each sentence now names its evidence, and
this fails when a named test or script stops existing - which is how a limit quietly becomes
an assertion again.

    python3 scripts/check_limits_backed.py
    python3 scripts/check_limits_backed.py --self-test

Shape taken from chainfish's proposal of 2026-12-30, read in full first. Adapted where this
repository differs: the suite is many files rather than one, so a test name is looked for in
every tests/*.py, and the section is `## Limits` rather than `## Honest limits`.

The ratchet is deliberate. On adoption day some limits have no test, and failing on all of
them would get this script deleted. Those cells read `untested - <what a test would have to
do>`, the count is capped by MAX_UNTESTED, and both numbers print on every run. The constant
is lowered by a commit, so the direction is recorded; a count that is printed and never
enforced is the decoration this script exists to remove.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
HEADING = "## Limits"
END = "## Layout"
ANCHOR = "**How each of these is checked.**"

# Adoption 2026-12-30: ten limits stated their gap rather than a test; all sixteen are held now.
# The scope boundary that no capture here can measure - a human-driven shell - is stated in the
# limit itself rather than carried as an untested row, because it is a statement about the corpus
# and not a claim about behaviour. Raising this number is a decision that has to be argued in the
# commit.
MAX_UNTESTED = 0


def suite_text() -> str:
    """Every test file, concatenated: a test name may live in any of them."""
    parts = []
    for path in sorted(glob.glob(os.path.join(ROOT, "tests", "*.py"))):
        with open(path, encoding="utf-8") as fh:
            parts.append(fh.read())
    return "\n".join(parts)


def section(readme: str) -> str:
    start = readme.find(HEADING)
    end = readme.find(END, start)
    return readme[start:end] if start >= 0 and end > start else ""


def problems(readme: str, suite: str) -> list:
    out = []
    body = section(readme)
    if not body:
        return ["the README has no %r section, so no limit is mapped" % HEADING.strip("# ")]
    table_at = body.find(ANCHOR)
    if table_at < 0:
        return ["the limits section does not say how each of these is checked"]
    bullets = re.findall(r"^- ", body[:table_at], re.M)
    table = body[table_at:]
    rows = [r for r in re.findall(r"^\| ([^|]+) \| ([^|]+) \|$", table, re.M)
            if r[0].strip().lower() != "limit"]
    if not bullets:
        out.append("the limits section states no limits, so the table maps nothing")
    if len(rows) != len(bullets):
        out.append("%d limit(s) but %d row(s) in the evidence table - one row each, in order"
                   % (len(bullets), len(rows)))
    untested = 0
    for limit, evidence in rows:
        if evidence.strip().lower().startswith("untested"):
            untested += 1
            if "-" not in evidence:
                out.append("%r is marked untested without saying what a test would have to do"
                           % limit.strip()[:60])
            continue
        names = re.findall(r"`([^`]+)`", evidence)
        if not names:
            out.append("%r names no test or script, so nothing holds it" % limit.strip()[:60])
        for name in names:
            if name.startswith("test_"):
                if ("def %s(" % name) not in suite:
                    out.append("the table names %s, which is not in the test suite" % name)
            elif name.endswith(".py") or name.endswith(".json"):
                # A result file is evidence too: a world claim names the measurement and the
                # artefact it wrote, and both have to still be there.
                if not os.path.exists(os.path.join(ROOT, name)):
                    out.append("the table names %s, which does not exist" % name)
            else:
                out.append("%r holds a row but is not a test name, a script or a result file"
                           % name)
    if untested > MAX_UNTESTED:
        out.append("%d limit(s) untested, over the ratchet of %d - either write the test or "
                   "argue the raise in the commit" % (untested, MAX_UNTESTED))
    return out


def counts(readme: str):
    body = section(readme)
    table_at = body.find(ANCHOR)
    bullets = re.findall(r"^- ", body[:table_at], re.M)
    rows = [r for r in re.findall(r"^\| ([^|]+) \| ([^|]+) \|$", body[table_at:], re.M)
            if r[0].strip().lower() != "limit"]
    untested = len([r for r in rows if r[1].strip().lower().startswith("untested")])
    return len(bullets), len(rows), untested


def self_test(readme: str, suite: str) -> int:
    if problems(readme, suite):
        print("self-test: the committed README does not pass its own check: %s"
              % "; ".join(problems(readme, suite)))
        return 1
    # Two mutations, because they take two branches: a test name that is gone, and a script
    # path that is gone. A branch nobody has made fail is a branch that has not been written.
    bad_test = readme.replace("`test_an_unlisted_destination_records_no_discount`",
                              "`test_a_test_that_does_not_exist`")
    if bad_test == readme:
        print("self-test: could not build the missing-test mutation; the anchor is gone")
        return 1
    found = problems(bad_test, suite)
    if not found:
        print("self-test: a named test that does not exist was accepted")
        return 1
    print("self-test: a missing test is rejected - %s" % found[0])
    bad_script = readme.replace("`scripts/check_route.py`", "`scripts/check_nothing.py`")
    if bad_script == readme:
        print("self-test: could not build the missing-script mutation; the anchor is gone")
        return 1
    found = problems(bad_script, suite)
    if not found:
        print("self-test: a named script that does not exist was accepted")
        return 1
    print("self-test: a missing script is rejected - %s" % found[0])
    print("self-test: the mapping passes, and a missing test or script fails")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    with open(README, encoding="utf-8") as fh:
        readme = fh.read()
    suite = suite_text()
    if args.self_test:
        return self_test(readme, suite)
    found = problems(readme, suite)
    claims, rows, untested = counts(readme)
    if found:
        print("\n".join(found))
        return 1
    print("limits: %d claims, %d rows, %d held, %d untested (max %d)"
          % (claims, rows, rows - untested, untested, MAX_UNTESTED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
