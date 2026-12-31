"""What produced a published result file: the engine's bytes and the commit.

A results file that says nothing about the code that produced it is a number with no
address. The headline precision and recall were republished on trust for weeks: the file
carried the corpus manifest and nothing else, so a change to a detector would have left the
published figure describing code that no longer existed, and the page would have gone on
quoting it. This is the address.

The digest is over the engine modules' bytes, sorted by path, so it needs no git and works
in a copy of the tree: two trees with the same digest score captures with the same code.
"""

from __future__ import annotations

import hashlib
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(ROOT, "beaconhunter")


def engine_digest(root: str = ROOT) -> str:
    """A digest of every Python module in the engine, by path and by bytes."""
    folder = os.path.join(root, "beaconhunter")
    entries = []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(folder, name), "rb") as handle:
            entries.append("%s %s" % (name, hashlib.sha256(handle.read()).hexdigest()))
    return hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()


def describe(root: str = ROOT) -> dict:
    """The provenance block a result file carries."""
    import subprocess
    import time

    commit = ""
    try:
        commit = subprocess.run(["git", "-C", root, "rev-parse", "--short", "HEAD"],
                                capture_output=True, text=True).stdout.strip()
    except OSError:
        commit = ""
    return {"engine_digest": engine_digest(root),
            "commit": commit,
            "measured_at": time.strftime("%Y-%m-%d")}
