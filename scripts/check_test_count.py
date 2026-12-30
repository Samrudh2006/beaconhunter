#!/usr/bin/env python3
"""Keep the test count in the README true - in every place the README states it.

The README states how many tests this repository has, and the resume quotes the
total across the three repositories, so the number has to be something a reader
can confirm rather than take on trust. This collects the tests the same way CI
runs them and fails when the README and the suite disagree.

    python3 scripts/check_test_count.py           # check
    python3 scripts/check_test_count.py --write   # update every place it is stated

It used to read the first `**N tests**` line and nothing else, which is a guard with a
blind spot exactly where a stale number hides: the README carried `**371 tests**` in a
second block and a `tests: 371` badge beside a guarded line that said 533, and this script
reported the page consistent. So it now reads every place the count is stated - the bold
lines, the badge's alt text and the badge's own URL - and fails if any of them disagrees
with the suite. It prints how many it examined, because a run that examined none is not a
pass.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import atomic_io
import stage  # noqa: E402  (sibling module: points the index at what was written)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
COLLECTED = re.compile(r"(\d+) tests? collected")

# Every shape the count takes in the README, each named so a failure says which one drifted.
CLAIMS = (
    ("the bold count line", re.compile(r"\*\*(\d+) tests\*\*")),
    ("the badge's alt text", re.compile(r'alt="tests: (\d+)"')),
    ("the badge's url", re.compile(r"badge/tests-(\d+)-")),
)


def collected() -> int:
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True)
    match = COLLECTED.search(run.stdout)
    if not match:
        sys.stderr.write(run.stdout[-2000:] + run.stderr[-2000:])
        raise SystemExit("could not read a test count from pytest --collect-only")
    return int(match.group(1))


def claims(text: str) -> list:
    """Every place the README states a test count, as (where, stated number)."""
    found = []
    for where, pattern in CLAIMS:
        for match in pattern.finditer(text):
            found.append((where, int(match.group(1))))
    return found


def rewrite(text: str, count: int) -> str:
    for _where, pattern in CLAIMS:
        text = pattern.sub(lambda m, n=count: m.group(0).replace(m.group(1), str(n)), text)
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    count = collected()
    with open(README, encoding="utf-8") as fh:
        text = fh.read()
    stated = claims(text)
    if not stated:
        raise SystemExit("README states no test count anywhere; this guard has nothing to check")

    wrong = [(where, value) for where, value in stated if value != count]
    if not wrong:
        print("README says %d tests in all %d place(s) it states one, and the suite collects %d"
              % (count, len(stated), count))
        return 0
    if args.write:
        atomic_io.write_text(README, rewrite(text, count))
        stage.refresh(README)
        print("README updated: %s -> %d tests"
              % (", ".join("%s %d" % (where, value) for where, value in wrong), count))
        return 0
    for where, value in wrong:
        print("README says %d tests in %s; the suite collects %d" % (value, where, count))
    print("run scripts/check_test_count.py --write")
    return 1


if __name__ == "__main__":
    sys.exit(main())
