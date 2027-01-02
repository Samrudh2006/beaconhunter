#!/usr/bin/env python3
"""Every checkout is byte-exact, so every byte comparison means the same thing everywhere.

A comparison between a working file and a blob is a content comparison only if the checkout did
not rewrite the bytes. On Windows, core.autocrlf=true writes CRLF where the blob holds LF, so
every text file "differs" - a red that says nothing about the repository - and any guard that
normalises line endings to compensate can turn a real difference into a false pass if it
normalises a binary.

The cheaper fix is to pin the bytes: `.gitattributes` with `* -text` stops git converting anything
on any platform, so a comparison of bytes is a comparison of content and no guard needs a
normalising helper. This guard keeps that decision true in both directions - the attribute must be
there, and no tracked text file may carry a CRLF - because the attribute is one line that the next
person can delete, and the consequence is silent.

    python3 scripts/check_checkout_bytes.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WANT = "* -text"


def is_text(data: bytes) -> bool:
    if b"\0" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def tracked() -> list:
    """Tracked paths, or the tree itself when there is no repository to ask."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True)
    if out.returncode == 0 and out.stdout.strip():
        return [p for p in out.stdout.decode().split("\0") if p]
    names = []
    for base, folders, files in os.walk(ROOT):
        folders[:] = [f for f in folders if f != ".git"]
        for name in files:
            names.append(os.path.relpath(os.path.join(base, name), ROOT))
    return names


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    attributes = os.path.join(ROOT, ".gitattributes")
    problems = []
    if not os.path.exists(attributes):
        problems.append("there is no .gitattributes, so nothing pins the checkout bytes")
    else:
        lines = [line.strip() for line in open(attributes, encoding="utf-8").read().splitlines()]
        if WANT not in lines:
            problems.append(".gitattributes does not carry %r, so git may convert line endings "
                            "on checkout and every byte comparison becomes platform-dependent"
                            % WANT)
    checked = 0
    for path in tracked():
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        if not is_text(data):
            continue
        checked += 1
        if b"\r\n" in data:
            problems.append("%s is text and carries a CRLF, so its bytes depend on the platform"
                            % path)
    for problem in problems[:10]:
        print("FAIL " + problem, file=sys.stderr)
    if len(problems) > 10:
        print("FAIL and %d more" % (len(problems) - 10), file=sys.stderr)
    print("%d tracked text file(s) examined, %d problem(s); the checkout is pinned by %r"
          % (checked, len(problems), WANT))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
