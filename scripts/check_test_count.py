"""Keep the test count in the README true.

The README states how many tests this repository has, and the resume quotes the
total across the three repositories, so the number has to be something a reader
can confirm rather than take on trust. This collects the tests the same way CI
runs them and fails when the README and the suite disagree.

    python3 scripts/check_test_count.py           # check
    python3 scripts/check_test_count.py --write   # update the README line
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
LINE = re.compile(r"\*\*(\d+) tests\*\*, CI green")
COLLECTED = re.compile(r"(\d+) tests? collected")


def collected() -> int:
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True)
    match = COLLECTED.search(run.stdout)
    if not match:
        sys.stderr.write(run.stdout[-2000:] + run.stderr[-2000:])
        raise SystemExit("could not read a test count from pytest --collect-only")
    return int(match.group(1))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    count = collected()
    with open(README, encoding="utf-8") as fh:
        text = fh.read()
    match = LINE.search(text)
    if not match:
        raise SystemExit("README has no '**N tests**, CI green' line to check")
    stated = int(match.group(1))
    if stated == count:
        print("README says %d tests, the suite collects %d" % (stated, count))
        return 0
    if args.write:
        with open(README, "w", encoding="utf-8") as fh:
            fh.write(LINE.sub("**%d tests**, CI green" % count, text, count=1))
        print("README updated: %d -> %d tests" % (stated, count))
        return 0
    print("README says %d tests, the suite collects %d; run scripts/check_test_count.py --write"
          % (stated, count))
    return 1


if __name__ == "__main__":
    sys.exit(main())
