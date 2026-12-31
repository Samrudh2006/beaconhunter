#!/usr/bin/env python3
"""A shell status taken after a pipe is the last command's status, not the one you meant.

    python3 scripts/check_all.py --resume 2>&1 | tail -3; echo "exit=$?"

`$?` there is tail's, which is almost always 0, so a failing guard reports as passing. The
reading is false in the one direction that hides a fault, and it has been taken by hand in
several lanes on the same day. The fix is either `cmd > file 2>&1; rc=$?` or `set -o pipefail`
before the pipeline, which makes the left side's failure survive.

So this reads every shell file in the tree - the scripts, the git hooks - and reports a `$?`
that is read after a pipe in a file that does not set pipefail. It prints how many files and
how many status captures it examined, because a run that examined nothing is not a pass.

    python3 scripts/check_shell_status.py

Exit 0 when no status is taken after an unguarded pipe, 1 when one is, 3 when there is no shell
file to examine.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

PIPE = re.compile(r"(?<!\|)\|(?!\|)")
# The commands a status is most often lost behind. Any pipeline loses it, but naming these
# keeps the failure message close to what a reader wrote.
TAILERS = ("tail", "head", "grep", "wc", "sed", "sort", "awk", "cut", "uniq")
STATUS = re.compile(r"\$\?")
PIPEFAIL = re.compile(r"set\s+-[a-z]*o\s+pipefail|set\s+-o\s+pipefail|set\s+-[a-z]*[a-z]*\s*\|"
                      r"|shopt\s+-s\s+pipefail")
SHELL_FILE = re.compile(r"\.sh$")
HOOK = re.compile(r"(^|/)\.githooks/")


def shell_files(root: str) -> list:
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
        for name in names:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            if SHELL_FILE.search(name) or HOOK.search(rel + "/"):
                found.append(rel)
    return sorted(found)


def lines_of(path: str) -> list:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()


def problems_in(path: str, lines: list) -> list:
    """Every status read after a pipe in this file.

    A file that sets pipefail makes the reading correct, and this still reports it: the
    correctness then rests on a setting some lines away, and on nobody ever removing it. The
    form that does not depend on either is `cmd > file 2>&1; rc=$?`, and the message says which
    of the two it found.
    """
    body = "\n".join(lines)
    guarded = bool(PIPEFAIL.search(body))
    found = []
    for number, line in enumerate(lines, start=1):
        if line.lstrip().startswith("#"):
            continue
        if not PIPE.search(line):
            continue
        # The status can be read on the same line, after a `;`, or on the next one.
        after = line.split(";", 1)[1] if ";" in line else ""
        next_line = lines[number] if number < len(lines) else ""
        reads = STATUS.search(after) or STATUS.search(next_line)
        if not reads:
            continue
        tail = next((word for word in TAILERS if re.search(r"\b%s\b" % word, line)), "")
        found.append("%s:%d reads $? after a pipe%s; %s: %s"
                     % (path, number, " through %s" % tail if tail else "",
                        "the file sets pipefail, so this is correct only while that line stands"
                        if guarded else "the file does not set pipefail, so this reads the "
                        "last command's status", line.strip()[:90]))
    return found


def main(argv: list) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args = parser.parse_args(argv)
    root = os.path.abspath(args.repo)

    files = shell_files(root)
    if not files:
        print("cannot decide: no shell file in %s, so nothing was examined" % root,
              file=sys.stderr)
        return 3
    examined = 0
    problems = []
    for rel in files:
        lines = lines_of(os.path.join(root, rel))
        examined += sum(1 for line in lines if STATUS.search(line))
        problems.extend(problems_in(rel, lines))

    for line in problems:
        print("FAIL %s" % line, file=sys.stderr)
    if problems:
        return 1
    print("ok   %d shell file(s) examined, %d status read(s), none taken after an unguarded pipe"
          % (len(files), examined))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
