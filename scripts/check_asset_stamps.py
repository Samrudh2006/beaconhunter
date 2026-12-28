#!/usr/bin/env python3
"""Every local asset a built page loads carries the hash of the file it points at.

The failure this exists for: a page loads its stylesheet by bare URL, the visitor's
browser keeps yesterday's copy, and a palette change ships and is invisible. That
happened here - the console was stamped and the landing page was not - and the fix is
one hand-edit away from being undone, which is why it is a guard and not a habit.

A stamp that no longer matches the file is the same failure one step later: the URL is
new to nobody, because it is the URL they already have cached.

    python3 scripts/check_asset_stamps.py
"""

from __future__ import annotations

import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
ASSET = re.compile(r'(?:href|src)="([^"#?:]+\.(?:css|js|svg|png|ico|woff2?))(\?c=([0-9a-f]+))?"')


def pages():
    for dirpath, _dirnames, filenames in os.walk(DOCS):
        for name in sorted(filenames):
            if name.endswith(".html"):
                yield os.path.join(dirpath, name)


def main() -> int:
    problems = []
    checked = 0
    for page in pages():
        base = os.path.dirname(page)
        with open(page, encoding="utf-8") as fh:
            text = fh.read()
        for match in ASSET.finditer(text):
            ref, _whole, stamp = match.group(1), match.group(0), match.group(3)
            target = os.path.join(base, ref)
            if not os.path.exists(target) or os.path.isdir(target):
                continue  # a link to a document or a directory, not an asset
            with open(target, "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()[:12]
            checked += 1
            where = os.path.relpath(page, ROOT)
            if not stamp:
                problems.append("%s loads %s by bare URL; it needs ?c=%s" % (where, ref, digest))
            elif stamp != digest:
                problems.append("%s stamps %s as ?c=%s but the file hashes to %s"
                                % (where, ref, stamp, digest))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        print("%d asset reference(s) checked: a page must load the file it describes"
              % checked)
        return 1
    print("every local asset on %d built page(s) is stamped with its own hash (%d references)"
          % (len(list(pages())), checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
