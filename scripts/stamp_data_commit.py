"""Stamp the built pages with the commit their numbers came from.

GitHub Pages here publishes the docs/ directory straight from main, so there is
no deploy step to write the deployed SHA into the page. What a reader of the page
actually needs to know is which commit the numbers on it came from, and that is
stable: it changes when results/ changes, not on every commit, so stamping it
does not dirty the working tree on every build.

    python3 scripts/stamp_data_commit.py           # write the stamp
    python3 scripts/stamp_data_commit.py --check   # fail if the stamp is stale

The stamp is a meta tag the page carries:

    <meta name="beaconhunter-data" content="<short sha>">

--check compares it with `git log -1 --format=%h -- results/`, so a page whose
numbers predate the newest results commit fails rather than being argued about.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
import atomic_io
import stage  # noqa: E402  (sibling module: points the index at what was written)

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = ("docs/index.html", "docs/facts.html", "docs/demo/index.html")
TAG = re.compile(r'<meta name="beaconhunter-data" content="([0-9a-f]+)">')


def is_shallow() -> bool:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--is-shallow-repository"],
        capture_output=True, text=True,
    ).stdout.strip()
    return out == "true"


def data_commit() -> str | None:
    """The commit that last touched results/, or None when this clone cannot say.

    A shallow clone has no history for results/, so `git log -- results/` returns the
    clone's boundary commit whatever it touched - which made a `--depth 1` clone fail
    this check against a stamp that was correct. A guard that cannot decide says so
    rather than inventing a failure; CI fetches full history, so it decides there.
    """
    found = subprocess.run(
        ["git", "-C", str(ROOT), "log", "-1", "--format=%H", "--", "results/"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not found:
        raise SystemExit("no commit touches results/; nothing to stamp")
    # A shallow clone's oldest commit is a boundary: git reports it for any path, so
    # an answer that lands on it is not an answer. Deeper shallow history is fine -
    # this repository's own clone is shallow and still names the right commit.
    if is_shallow():
        shallow_file = ROOT / ".git" / "shallow"
        boundary = set(shallow_file.read_text().split()) if shallow_file.exists() else set()
        if found in boundary:
            return None
    return found[:7]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify instead of writing")
    args = ap.parse_args(argv)
    want = data_commit()
    examined = 0
    problems = []
    if want is None:
        print("cannot decide: this is a shallow clone, so results/ has no history here; "
              "the stamp is not checked. Fetch full history (git fetch --unshallow) to check it.")
        return 0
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
                problems.append("%s says %s, results/ is at %s" % (name, found.group(1), want))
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
    print("%d page(s) stamped with the results commit %s" % (examined, want))
    return 0 if examined else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
