"""Keep the facts page's provenance line honest.

The page states what its numbers were derived from, and that line used to be
typed by hand. It drifted: the page cited a commit several pushes old while the
numbers on it were current, so a reader who checks the citation finds the page
wrong even when every figure is right.

It is derived from the content of the result files now, not from a commit. A
commit sha names history, and history moves under the page: a squash-merge
rewrites the results in a new commit, which makes any commit citation one
behind the moment it lands. A digest of the files under results/ changes
exactly when those bytes change and for no other reason, so the citation stays
true through merges, rebases and history rewrites, and ``--check`` fails in CI
when the page and the files disagree.

What the digest covers, and what it cannot. It is taken over tracked content
only, from git ls-files results, so an untracked file left in the working
tree does not move it, and a commit that changes no bytes under results/ does
not either. --check is a recompute rather than a comparison against a recorded
sha: it re-reads the files, rebuilds the digest and re-renders the sentence the
page should carry, so it fails on a wrong number as well as on a stale one. A
commit sha cannot do this job at all. A squash-merge rewrites the tree the sha
names, so a citation to the pre-merge commit goes stale on every PR while not
one byte of the results has changed, and a citation to the post-merge commit
can only be written after the merge, which would put a bot commit in the
history on every merge.

    python3 scripts/stamp_facts.py --write
    python3 scripts/stamp_facts.py --check
"""

from __future__ import annotations

import argparse
import os
import shutil
import re
import subprocess
import sys
import atomic_io
import stage  # noqa: E402  (sibling module: points the index at what was written)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs/facts.html")
RESULTS = ["results"]

SENTENCE = re.compile(
    r"(?:Facts last checked [^.<]*against commit <code>[0-9a-f]+</code>"
    r"|Numbers come from the result files committed at <code>[0-9a-f]+</code> on \d{4}-\d{2}-\d{2}"
    r"|Numbers come from the result files under <code>results/</code> at content <code>res-[0-9a-f]+</code>"
    r" \(\d+ files\); <code>scripts/stamp_facts\.py --check</code> recomputes it"
    r")\.")


def results_digest() -> tuple[str, int]:
    """A digest of the bytes under results/, independent of history.

    Sorted "path:blob-sha" lines, hashed. Content-only, so a squash-merge that
    rewrites the same bytes in a new commit leaves it unchanged.
    """
    files = subprocess.run(["git", "-C", ROOT, "ls-files", "results"],
                           capture_output=True, text=True, check=True).stdout.split()
    if not files:
        raise SystemExit("no tracked files under results/ to digest")
    import hashlib

    lines = []
    for rel in sorted(files):
        with open(os.path.join(ROOT, rel), "rb") as fh:
            lines.append("%s:%s" % (rel, hashlib.sha1(fh.read()).hexdigest()))
    digest = hashlib.sha1("\n".join(lines).encode("utf-8")).hexdigest()[:12]
    return digest, len(files)


def stamp(text: str, digest: str, count: int) -> str:
    replacement = ("Numbers come from the result files under <code>results/</code> at content "
                   "<code>res-%s</code> (%d files); <code>scripts/stamp_facts.py --check</code> recomputes it." % (digest, count))
    new, count = SENTENCE.subn(replacement, text)
    if count != 1:
        raise SystemExit("expected exactly one provenance sentence in the page, found %d" % count)
    return new


def write() -> int:
    """Rewrite the provenance sentence. Called by stamp_data_commit as well as here."""
    digest, count = results_digest()
    with open(PAGE, encoding="utf-8") as fh:
        text = fh.read()
    expected = stamp(text, digest, count)
    if expected != text:
        atomic_io.write_text(PAGE, expected)
        stage.refresh(PAGE)
    print("facts page stamped from %d result files at content %s" % (count, digest))
    return 0


def check() -> int:
    digest, count = results_digest()
    with open(PAGE, encoding="utf-8") as fh:
        text = fh.read()
    if stamp(text, digest, count) != text:
        print("facts page cites stale result content; run scripts/stamp_facts.py --write")
        return 1
    print("facts page cites the result content it was derived from (%s)" % digest)
    return 0


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not (args.write or args.check):
        parser.error("pass --write or --check")
    return write() if args.write else check()


if __name__ == "__main__":
    sys.exit(main())
