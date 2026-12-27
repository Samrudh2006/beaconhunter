"""No file git calls clean may differ from the blob git holds.

The failure this exists for: a file is edited on disk and committed with
`git add -A`, and git answers "unmodified" because its stat cache already holds
that path with the same size, ctime and mtime. Git never hashes the file, the
commit goes out without the edit, and the commit message describes a change the
repository does not contain. Nothing in the working tree shows it - the file on
disk is correct, which is exactly the place a person looks.

So this hashes every tracked file and compares it with the blob in the index. A
file git considers clean whose content differs is a FAIL, and the fix is
`git add <path>` again (or `git update-index --really-refresh`).

One more thing the same stat cache does: `git checkout -- <path>` does not
restore a file git believes is up to date, so a corrupted file that git calls
clean survives the obvious repair. Delete it first (`rm <path> && git checkout --
<path>`), which is how this guard's own test restored the file it broke.

    python3 scripts/check_worktree_matches_index.py
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def tracked() -> list[str]:
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, check=True)
    return [name for name in out.stdout.decode().split("\0") if name]


def index_blobs() -> dict:
    """path -> blob sha, for everything the index holds."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "-z"], capture_output=True, check=True)
    blobs = {}
    for entry in out.stdout.decode().split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        blobs[path] = meta.split()[1]
    return blobs


def blob_sha(path: str) -> str:
    """The sha git would compute for this content, without writing an object."""
    with open(os.path.join(ROOT, path), "rb") as fh:
        data = fh.read()
    header = b"blob %d\0" % len(data)
    return hashlib.sha1(header + data).hexdigest()


def dirty() -> set:
    """Paths git already reports as modified or staged - those are visible.

    The silent case is a file git calls clean whose content differs from the blob,
    so a file git is already reporting is not this guard's business.
    """
    out = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "-z"],
                         capture_output=True, check=True)
    names = set()
    for entry in out.stdout.decode().split("\0"):
        if len(entry) > 3:
            names.add(entry[3:])
    return names


def main() -> int:
    blobs = index_blobs()
    visible = dirty()
    problems = []
    checked = 0
    for path in tracked():
        if path in visible:
            continue
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            continue  # a deletion is a different question, and git reports it
        want = blobs.get(path)
        if not want:
            continue
        checked += 1
        if blob_sha(path) != want:
            problems.append(path)
    if problems:
        for path in problems[:10]:
            print("drift: %s differs from the blob in the index, and git calls it clean" % path)
        if len(problems) > 10:
            print("drift: and %d more" % (len(problems) - 10))
        print("re-add them: git add <path>  (a stat cache that matches size and mtime hides the edit)")
        return 1
    print("worktree matches the index: %d tracked files hashed and compared" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
