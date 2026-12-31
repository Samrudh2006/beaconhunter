"""Stamp the built pages with the results content their numbers came from.

GitHub Pages here publishes docs/ straight from main, so there is no deploy step to write a
deployed SHA into the page. What a reader needs to know is which results the numbers came
from.

That used to be a commit: `git log -1 --format=%h -- results/`. It was a proxy that chased
its own tail - a commit cannot name itself, because the commit hash depends on the stamped
page and the stamp depends on the commit - so every change to results/ cost two commits, one
to change the data and one to re-stamp. The facts page already names its source the honest
way, with a content hash of results/, and this now does the same.

    python3 scripts/stamp_data_commit.py           # write the stamp
    python3 scripts/stamp_data_commit.py --check   # fail if the stamp is stale

The stamp is a meta tag the page carries:

    <meta name="beaconhunter-data" content="res-<12 hex>">

The hash is over the tracked files under results/, sorted "path:blob-sha" lines, hashed -
the same digest scripts/stamp_facts.py prints on the facts page, so one reader can check both
pages the same way: `python3 scripts/stamp_facts.py --check` prints it. It changes when the
bytes of results/ change and not when history is rewritten around them, which is what the
stamp is a claim about.

A page stamped before this change carries a short commit hash instead. --check treats that as
stale once, which is correct: the page is claiming a source it can no longer name precisely.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
import atomic_io
import stage  # noqa: E402  (sibling module: points the index at what was written)
import stamp_facts  # noqa: E402  (sibling module: the second stamp over the same content)

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = ("docs/index.html", "docs/facts.html", "docs/demo/index.html")
TAG = re.compile(r'<meta name="beaconhunter-data" content="([0-9a-f]+|res-[0-9a-f]+)">')


def results_content() -> str:
    """The results content the pages are stamped with, as `res-<12 hex>`.

    It is the digest the facts page prints, taken from stamp_facts rather than written a second
    time here: two implementations of "the content of results/" is two answers, and a reader
    checking one page against the other would find them disagreeing. One digest, one meaning.

    It needs git for the tracked file list. A tree with no repository cannot decide, and says
    so rather than inventing a stamp - the callers that run this in a copy without .git are
    guards, and a guard that cannot decide must not fail.
    """
    import stamp_facts

    try:
        digest, _count = stamp_facts.results_digest()
    except (SystemExit, OSError):
        return ""
    return "res-" + digest


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify instead of writing")
    args = ap.parse_args(argv)
    want = results_content()
    examined = 0
    problems = []
    if not want:
        print("cannot decide: no git, or nothing tracked under results/; the stamp is not "
              "checked here.")
        return 3
    for name in PAGES:
        path = ROOT / name
        if not path.exists():
            continue
        text = path.read_text()
        found = TAG.search(text)
        examined += 1
        if args.check:
            if not found:
                problems.append("%s carries no data-commit stamp" % name)
            elif found.group(1) != want:
                problems.append("%s says %s, results/ content is %s" % (name, found.group(1), want))
            continue
        tag = '<meta name="beaconhunter-data" content="%s">' % want
        if found:
            text = TAG.sub(tag, text, count=1)
        else:
            text = text.replace("</head>", tag + "\n</head>", 1)
        atomic_io.write_text(path, text)
        stage.refresh(str(path))
    if args.check:
        for p in problems:
            print("STALE: " + p)
        print("%d page(s) examined, %d problem(s); results/ is at %s" % (examined, len(problems), want))
        return 1 if problems or examined == 0 else 0
    print("%d page(s) stamped with the results content %s" % (examined, want))
    if not examined:
        return 1
    # One writer for one change. The facts page carries a second stamp over the same content,
    # and leaving it to a separate command meant a results/ change landed in two commits
    # because the gate caught the second stamp afterwards. Regenerating both here is what
    # makes "a patch and regenerating are one operation" true by construction rather than by
    # remembering. The two guards still check the two stamps independently.
    return stamp_facts.write()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
