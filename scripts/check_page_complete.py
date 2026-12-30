#!/usr/bin/env python3
"""Every generated page on disk is a whole page, not a prefix of one.

A gate run here was interrupted while a page was being written and the page came back as
0 bytes. Nothing noticed the truncation: the next run went red on check_figures.py with
"figure 'First finding latency on malware captures' is not derivable and its value ...
appears on none of the surfaces that explain it", which reads as a wrong figure. The
figure was right; the page that states it was empty. Diagnosing that took a diff against
HEAD to see, and the same shape of failure can hide in any page.

So the pages are checked for being pages:

  - an HTML page ends with </html> and is at least MIN_BYTES long
  - README.md and docs/llms.txt are at least MIN_BYTES long and end with a newline
  - results/figures.json parses as JSON and still holds figures

and every script that writes one of those pages goes through scripts/atomic_io.py, so a
kill mid-write leaves the previous page intact instead of an empty one.

    python3 scripts/check_page_complete.py

What this does not cover, said rather than assumed: a page that is truncated in the middle
but still ends with </html> passes; the size floor is a floor, not a shape. And the writer
list below is written out by hand - a new writer that nobody adds to it is not checked,
which is why the list is short and printed on every run.
"""

from __future__ import annotations

import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MIN_BYTES = 512

# Every script the gate runs that writes a tracked page. Each one has to go through
# atomic_io.write_text: open(path, "w") truncates first and fills after, and the gap
# between the two is where a killed run leaves nothing.
WRITERS = [
    "scripts/build_static.py",
    "scripts/check_test_count.py",
    "scripts/render_declared_section.py",
    "scripts/render_eval_table.py",
    "scripts/render_figures.py",
    "scripts/render_llms.py",
    "scripts/stamp_data_commit.py",
    "scripts/stamp_facts.py",
]


def pages(root: str = ROOT) -> list:
    found = sorted(glob.glob(os.path.join(root, "docs", "**", "*.html"), recursive=True))
    for name in ("README.md", "docs/llms.txt", "results/figures.json"):
        path = os.path.join(root, name)
        if os.path.exists(path):
            found.append(path)
    return found


def problems(root: str = ROOT) -> list:
    """Everything wrong with the pages and the writers under `root`."""
    found = []
    for path in pages(root):
        rel = os.path.relpath(path, root)
        size = os.path.getsize(path)
        if size < MIN_BYTES:
            found.append("%s is %d bytes: a page that small is a truncated write, not a page. "
                         "Regenerate it rather than editing it." % (rel, size))
            continue
        if path.endswith(".html"):
            with open(path, encoding="utf-8", errors="replace") as handle:
                tail = handle.read()[-200:].rstrip()
            if not tail.endswith("</html>"):
                found.append("%s does not end with </html>: it was written as a prefix. "
                             "Regenerate it rather than editing it." % rel)
        elif path.endswith(".json"):
            try:
                with open(path, encoding="utf-8") as handle:
                    data = json.load(handle)
            except ValueError as exc:
                found.append("%s does not parse: %s" % (rel, exc))
                continue
            if not data.get("figures"):
                found.append("%s holds no figures" % rel)
        else:
            with open(path, "rb") as handle:
                if not handle.read().endswith(b"\n"):
                    found.append("%s does not end with a newline: the tail of it is missing" % rel)
    for name in WRITERS:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            found.append("%s is named as a page writer and is not there" % name)
            continue
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if "atomic_io.write_text" not in source:
            found.append("%s writes a tracked page without atomic_io.write_text, so a kill "
                         "mid-write leaves an empty page" % name)
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   %d page(s) complete, %d writer(s) go through atomic_io"
          % (len(pages()), len(WRITERS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
