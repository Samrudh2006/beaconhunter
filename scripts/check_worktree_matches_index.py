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

Line endings are the one exception, and it is a real one: a checkout with
`core.autocrlf=true` (the default on Windows) writes CRLF into the working tree for
blobs that hold LF, so a raw byte comparison calls every text file in the repository
an edit that git is right to call clean. Both sides are normalised to LF before the
comparison, which means this guard does not catch a change to line endings alone -
`git diff` shows those, and `check_doc_results.py` and the test suite catch the
figures. A change to content is still caught, and the tests below re-prove that on
a CRLF checkout, because a guard that has been made quiet is worse than no guard.

    python3 scripts/check_worktree_matches_index.py
"""

from __future__ import annotations

import hashlib
import os
import shutil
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


def blob_bytes(sha: str) -> bytes:
    """The content git actually holds for that blob."""
    return subprocess.run(["git", "-C", ROOT, "cat-file", "blob", sha],
                          capture_output=True, check=True).stdout


def normalise(data: bytes) -> bytes:
    """CRLF to LF, so a Windows checkout is not called an edit."""
    return data.replace(b"\r\n", b"\n")


def is_text(data: bytes) -> bool:
    """Whether line-ending normalisation is meaningful for this content.

    A binary is compared as it is: normalising one would call a file equal to a blob it does not
    match, which is a false pass - worse than the false red that normalisation exists to remove,
    because a reader downloads the bytes and never sees the difference.
    """
    if b"\0" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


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
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    blobs = index_blobs()
    visible = dirty()
    problems = []
    checked = 0
    line_endings_only = 0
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
            # Two ways for the bytes to differ: a real edit, or a checkout that
            # wrote CRLF where the blob holds LF. The second is git being right,
            # so compare again with line endings normalised before calling it drift.
            with open(full, "rb") as fh:
                here = fh.read()
            theirs = blob_bytes(want)
            if is_text(here) and is_text(theirs) and normalise(here) == normalise(theirs):
                line_endings_only += 1
                continue
            problems.append(path)
    if problems:
        for path in problems[:10]:
            print("drift: %s differs from the blob in the index, and git calls it clean" % path)
        if len(problems) > 10:
            print("drift: and %d more" % (len(problems) - 10))
        print("re-add them: git add <path>  (a stat cache that matches size and mtime hides the edit)")
        return 1
    tail = (" (%d matched after normalising CRLF to LF)" % line_endings_only
            if line_endings_only else "")
    print("worktree matches the index: %d tracked files hashed and compared%s" % (checked, tail))
    return 0


if __name__ == "__main__":
    sys.exit(main())
