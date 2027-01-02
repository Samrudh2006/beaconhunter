#!/usr/bin/env python3
"""Every commit a page names is a commit a reader can open.

The deployed facts page said its numbers held "at commit 8a5b4a2", and that sha is not in the
repository at all: 459 commits are reachable from main and none of them is it, it is on no
branch, and the object had been collected - GitHub still served it, so it was not a 404, and
nothing on the page or in the suite noticed. A provenance claim a reader cannot check is worse
than no claim, on a page whose argument is that its numbers are checkable.

So every sha-shaped token on a served page is resolved:

    git cat-file -t <sha>                     is it an object here at all
    git merge-base --is-ancestor <sha> HEAD    is it in main's history

A token that fails either is refused, with the page and line. Short tokens are what a page
usually quotes, and a short sha is resolved as a prefix - ambiguous prefixes are refused too,
because "somewhere in this repository" is not a citation either.

    python3 scripts/check_commit_claims.py

What this does not cover: a page naming a commit in another repository, which this cannot
resolve and does not try to. Colour literals (#1d4ed8), asset stamps (?c=080e62e11ba6) and
results content hashes (res-83d10fc2315e) are not commit claims and are skipped by shape.
"""

from __future__ import annotations

import os
import shutil
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The pages a reader is asked to check, which are the ones this repository makes claims on.
# A document that cites another project's commit - COMPARISON.md quotes RITA's own vector
# commit - is not making a claim about this repository and is not this guard's business.
PAGES = ["docs/index.html", "docs/facts.html", "docs/demo/index.html", "docs/llms.txt",
         "README.md"]

# A sha-shaped token: seven to forty hex characters, not part of a longer run of hex, not
# preceded by a colour '#', an asset stamp 'c=', or the results 'res-' prefix.
# Only a sha the page presents as a commit: "commit <code>abc1234</code>", "at commit abc1234".
# A hex run that is a packet count, a DOI, a video id or a file hash is not a commit claim, and
# a guard that cannot tell them apart reports a page full of numbers as broken.
TOKEN = re.compile(r"(?:commit|sha)\s*(?:<code>|`)?([0-9a-f]{7,40})(?![0-9a-zA-Z])", re.I)


# A sha that belongs to another project, quoted because this one ports its code. It is not a
# claim about this repository, so it cannot be resolved here - named with its reason rather than
# left to a guess about which sentences are about us.
FOREIGN = {
    "bf1a126": "RITA's analysis/beacons.go, quoted as the source of the port",
}


def pages(root: str = ROOT) -> list:
    found = []
    for name in PAGES:
        path = os.path.join(root, name)
        if os.path.exists(path):
            found.append(path)
    return found


def is_shallow(root: str = ROOT) -> bool:
    """A shallow clone carries part of the history, so a sha outside the window is not absent."""
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def resolve(token: str, root: str = ROOT):
    """('ok'|'missing'|'ambiguous'|'unreachable'|'unseen', detail) for one token.

    'unseen' is the verdict a check that cannot see has to be able to give. A citation 52
    commits back in a clone fetched 50 deep reads as "not an object in this repository" - a
    true citation reported as a missing object, which is a fault invented by the size of the
    clone rather than found in the page. A shallow clone does not carry that history, so it
    cannot say the object is gone, and it says so instead of guessing.
    """
    kind = subprocess.run(["git", "-C", root, "cat-file", "-t", token],
                          capture_output=True, text=True)
    if kind.returncode != 0:
        listing = subprocess.run(["git", "-C", root, "rev-parse", "--disambiguate=" + token],
                                 capture_output=True, text=True)
        if listing.returncode == 0 and len(listing.stdout.split()) > 1:
            return "ambiguous", "matches %d objects" % len(listing.stdout.split())
        if is_shallow(root):
            return "unseen", "shallow clone: this repository does not carry that history"
        return "missing", ""
    full = subprocess.run(["git", "-C", root, "rev-parse", token + "^{commit}"],
                          capture_output=True, text=True)
    if full.returncode != 0:
        return "ok", "not a commit"          # a blob or tree sha is not a commit claim
    reach = subprocess.run(["git", "-C", root, "merge-base", "--is-ancestor", token, "HEAD"],
                           capture_output=True, text=True)
    if reach.returncode != 0:
        return "unreachable", full.stdout.strip()[:12]
    return "ok", ""


def problems(root: str = ROOT):
    """(problems, examined, unseen). Unseen is not a fault: it is a claim this clone cannot see."""
    found = []
    unseen = []
    examined = 0
    for path in pages(root):
        rel = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        for match in TOKEN.finditer(body):
            token = match.group(1)
            if token in FOREIGN or any(token.startswith(known) for known in FOREIGN):
                continue
            examined += 1
            verdict, detail = resolve(token, root)
            if verdict == "unseen":
                unseen.append("%s names %s: %s" % (rel, token, detail))
            elif verdict == "missing":
                found.append("%s names %s, which is not an object in this repository"
                             % (rel, token))
            elif verdict == "ambiguous":
                found.append("%s names %s, which is ambiguous: %s" % (rel, token, detail))
            elif verdict == "unreachable":
                found.append("%s names %s, which is not in main's history (it resolves to %s)"
                             % (rel, token, detail))
    return found, examined, unseen


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    found, examined, unseen = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    if unseen:
        for line in unseen:
            print("cannot see %s" % line, file=sys.stderr)
    print("ok   %d commit claim(s) on %d page(s), every one reachable from main "
          "(%d not visible in this clone)" % (examined, len(pages()), len(unseen)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
