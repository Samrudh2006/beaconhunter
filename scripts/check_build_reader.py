#!/usr/bin/env python3
"""Does the built page actually meet the build record?

scripts/stamp_build.py --check proves the files on disk match the commit docs/build.json names,
and it cannot see the page: on ganana the writer and the reader disagreed on key names, the check
passed, and the page rendered "build generated undefined, undefined files hashed". A reader
meeting that has no way to tell it from a working build line.

So this runs tools/build_reader_check.js against both places a reader lands - the landing page and
the demo console - and requires what the tool requires: nothing renders undefined, NaN or
[object Object], the sha the record names appears in what the page renders, and the page's own
scripts did not throw.

Two things had to change for this repository, and they are the tool's generalisation rather than a
fork of it: the page and the record are parameters (here docs/index.html and docs/build.json,
there docs/demo/app.js and docs/build.json), and a page's fetches resolve against the page's own
directory, the way a browser resolves them. Before that, the console "threw" on a fetch based at
the repository root, which is the wall ioctrace hit from the other side.

    python3 scripts/check_build_reader.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "build_reader_check.js")

# (what a reader lands on, the page, the record)
SURFACES = (
    ("the landing page", os.path.join("docs", "index.html")),
    ("the demo console", os.path.join("docs", "demo", "app.js")),
)


def main() -> int:
    node = shutil.which("node") or shutil.which("nodejs")
    if not node:
        print("cannot decide: no node on PATH, so no page was rendered and nothing was read")
        return 3
    record = os.path.join("docs", "build.json")
    if not os.path.exists(os.path.join(ROOT, record)):
        print("FAIL docs/build.json is not there, so there is no record to meet")
        return 1
    problems, checked = [], 0
    for what, page in SURFACES:
        if not os.path.exists(os.path.join(ROOT, page)):
            problems.append("%s is not there (%s), so nothing was read for it" % (what, page))
            continue
        done = subprocess.run([node, TOOL, "--page", page, "--record", record],
                              cwd=ROOT, capture_output=True, text=True)
        checked += 1
        if done.returncode == 3:
            print("cannot decide: the reader check found nothing to read for %s" % what)
            return 3
        if done.returncode != 0:
            problems.append("%s: %s" % (what, (done.stderr or done.stdout).strip().splitlines()[-1]))
        elif done.returncode == 0 and not (done.stdout or "").strip():
            problems.append("%s: the reader check said nothing, so it proved nothing" % what)
    if problems:
        print("FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("%d page(s) read: each shows the build its record names, and none renders undefined, "
          "NaN or [object Object]" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
