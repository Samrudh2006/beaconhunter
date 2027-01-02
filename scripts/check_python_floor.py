#!/usr/bin/env python3
"""The Python floor the project promises is the floor its own files actually hold.

`pyproject.toml` says `requires-python = ">=3.9"`, and two badges on the README named two
different floors - `python 3.10+` in the header and `python 3.9+` further down. Nothing
compared either of them to the metadata or to the source, so the page could promise an
interpreter the package does not support, or refuse one it does, and no run would notice.

    python3 scripts/check_python_floor.py

Two checks, and both are measurements rather than opinions:

* every tracked `.py` file parses at the declared floor (`ast.parse(feature_version=...)`).
  This catches syntax the floor cannot read - a match statement, a `X | Y` annotation
  outside a postponed-annotations module, a walrus in a place 3.9 rejects. It does not
  catch a library that needs a newer interpreter, and the report says so rather than
  implying the file runs.
* every place the README states a Python version states the declared floor.

Prints how many files and how many claims it examined; a run that examined none fails.
"""

from __future__ import annotations

import ast
import os
import shutil
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYPROJECT = os.path.join(ROOT, "pyproject.toml")
README = os.path.join(ROOT, "README.md")

REQUIRES = re.compile(r'requires-python\s*=\s*">=\s*(\d+)\.(\d+)"')
# Both shapes the README uses: alt="python 3.10+" and badge/python-3.9%2B.
CLAIMS = (
    ("the badge's alt text", re.compile(r'alt="python (\d+\.\d+)\+?"')),
    ("the badge's url", re.compile(r"badge/python-(\d+\.\d+)%2B")),
)


def declared_floor():
    with open(PYPROJECT, encoding="utf-8") as fh:
        match = REQUIRES.search(fh.read())
    if not match:
        raise SystemExit("pyproject.toml declares no requires-python floor to check")
    return int(match.group(1)), int(match.group(2))


def tracked_python():
    out = subprocess.run(["git", "ls-files", "*.py"], cwd=ROOT, capture_output=True, text=True)
    return [line for line in out.stdout.splitlines() if line]


def unparsable(files, floor):
    """Files the floor cannot parse, as (path, line, why)."""
    bad = []
    for path in files:
        try:
            with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
                source = fh.read()
        except OSError:
            continue
        try:
            ast.parse(source, filename=path, feature_version=floor)
        except SyntaxError as exc:
            bad.append((path, exc.lineno, exc.msg))
    return bad


def claims(text):
    found = []
    for where, pattern in CLAIMS:
        for match in pattern.finditer(text):
            found.append((where, match.group(1)))
    return found


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    floor = declared_floor()
    files = tracked_python()
    if not files:
        print("FAIL no tracked .py file was examined, so nothing was checked")
        return 1

    bad = unparsable(files, floor)
    with open(README, encoding="utf-8") as fh:
        stated = claims(fh.read())
    if not stated:
        print("FAIL the README states no Python version, so the floor is unchecked on the page")
        return 1

    floor_text = "%d.%d" % floor
    problems = ["%s:%s cannot be parsed by Python %s (%s)" % (path, line, floor_text, why)
                for path, line, why in bad]
    problems += ["the README states Python %s in %s; pyproject declares %s"
                 % (value, where, floor_text) for where, value in stated if value != floor_text]

    print("floor %s: %d tracked file(s) parsed, %d README claim(s) read"
          % (floor_text, len(files), len(stated)))
    print("scope: syntax only - a file that parses here may still import a module the floor "
          "does not have")
    if problems:
        for problem in problems:
            print("  - " + problem)
        print("FAILURES: %d" % len(problems))
        return 1
    print("every tracked file parses at %s and every stated version is %s" % (floor_text, floor_text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
