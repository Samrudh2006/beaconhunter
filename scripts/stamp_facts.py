"""Keep the facts page's provenance line honest.

The page states which commit its numbers came from, and that line used to be
typed by hand. It drifted: the page cited a commit several pushes old while the
numbers on it were current, so a reader who checks the citation finds the page
wrong even when every figure is right.

The line is derived from git now - the newest commit that touched the result
files this page quotes - so it cannot go stale, and ``--check`` fails in CI
when it does.

    python3 scripts/stamp_facts.py --write
    python3 scripts/stamp_facts.py --check
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs/facts.html")
RESULTS = ["results"]

SENTENCE = re.compile(
    r"(?:Facts last checked [^.<]*against commit <code>[0-9a-f]+</code>"
    r"|Numbers come from the result files committed at <code>[0-9a-f]+</code> on \d{4}-\d{2}-\d{2}"
    r")\.", re.S)


def results_commit() -> tuple[str, str]:
    shallow = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True).stdout.strip()
    if shallow == "true":
        raise SystemExit("this clone has no history; the check needs a full checkout "
                         "(actions/checkout with fetch-depth: 0)")
    out = subprocess.run(
        ["git", "-C", ROOT, "log", "-1", "--format=%h %ad", "--date=short", "--", *RESULTS],
        capture_output=True, text=True, check=True).stdout.split()
    if len(out) != 2:
        raise SystemExit("cannot resolve the commit that last touched %s" % ", ".join(RESULTS))
    return out[0], out[1]


def stamp(text: str, sha: str, day: str) -> str:
    replacement = ("Numbers come from the result files committed at <code>%s</code> on %s." % (sha, day))
    new, count = SENTENCE.subn(replacement, text)
    if count != 1:
        raise SystemExit("expected exactly one provenance sentence in the page, found %d" % count)
    return new


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not (args.write or args.check):
        parser.error("pass --write or --check")

    sha, day = results_commit()
    with open(PAGE, encoding="utf-8") as fh:
        text = fh.read()
    expected = stamp(text, sha, day)
    if args.write:
        if expected != text:
            with open(PAGE, "w", encoding="utf-8") as fh:
                fh.write(expected)
        print("facts page stamped from results at %s (%s)" % (sha, day))
        return 0
    if expected != text:
        print("facts page cites a stale commit; run scripts/stamp_facts.py --write")
        return 1
    print("facts page cites the commit its numbers came from (%s)" % sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
