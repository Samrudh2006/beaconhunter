#!/usr/bin/env python3
"""Point the index at a file the caller has just rewritten, without trusting the stat cache.

The trap this exists for, hit twice in one night: a page's data-commit stamp is a seven
character hash, and the content hash on the facts page is twelve characters. Re-stamping
changes neither the length of the file nor, within the same second, its mtime - so `git add`
consults its stat cache, decides the file is unchanged, and stages nothing. The commit then
carries the old page, and `check_worktree_matches_index.py` reports the drift on the next run
with "git calls it clean", which reads as a filesystem fault rather than a staging one.

Touching the file first makes git look again, and that is what was done by hand: it depends on
the touch landing in a later second than the write, which is a race under load.

`refresh` does not race. It writes the blob for the file as it is on disk and points the index
entry at it, so the index holds exactly what the caller wrote.

    import stage
    stage.refresh("docs/index.html")   # after a write, before the commit

What this does not do: add a file the index has never seen (there is no entry to point at), or
touch the worktree. It refuses when git is not there, because a script that writes pages is
also run from places with no repository, and a quiet no-op there would hide the reason.
"""

from __future__ import annotations

import os
import subprocess
import sys

def refresh(path: str) -> bool:
    """Make the index hold the file as it is on disk. True when it was refreshed.

    git runs in the file's own directory, so this works in any checkout - a caller in a test's
    temporary repository gets its own repository's index, not this one's.
    """
    path = os.path.abspath(path)
    folder, name = os.path.split(path)
    listed = subprocess.run(["git", "-C", folder, "ls-files", "--error-unmatch", name],
                            capture_output=True, text=True)
    if listed.returncode != 0:
        return False                      # not tracked: nothing for the index to hold
    blob = subprocess.run(["git", "-C", folder, "hash-object", "-w", "--", name],
                          capture_output=True, text=True)
    if blob.returncode != 0:
        print("stage.refresh: git could not write a blob for %s: %s"
              % (name, blob.stderr.strip()[:200]), file=sys.stderr)
        return False
    # The index names a path from the repository root, not from the directory git ran in, so
    # a page under docs/ is "docs/index.html" and not "index.html".
    prefix = subprocess.run(["git", "-C", folder, "rev-parse", "--show-prefix"],
                            capture_output=True, text=True).stdout.strip()
    mode = "100755" if os.access(path, os.X_OK) else "100644"
    done = subprocess.run(["git", "-C", folder, "update-index", "--cacheinfo",
                           "%s,%s,%s" % (mode, blob.stdout.strip(), prefix + name)],
                          capture_output=True, text=True)
    if done.returncode != 0:
        print("stage.refresh: git could not update the index for %s: %s"
              % (name, done.stderr.strip()[:200]), file=sys.stderr)
        return False
    return True
