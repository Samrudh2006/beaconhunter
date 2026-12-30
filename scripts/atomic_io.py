#!/usr/bin/env python3
"""Write a tracked file so that a killed run cannot leave it empty or half-written.

Measured, not assumed: a gate run on this box was interrupted while a page was being
written, and the page it was writing came back as 0 bytes. The next run then went red
with "figure ... appears on none of the surfaces that explain it" - a content diagnosis
for what was a truncation, which sent the reader looking at a figure that was correct.

`open(path, "w")` truncates the file first and fills it after, so everything between the
two is a window where the file on disk is a prefix of what it should be, or nothing at
all. This module closes that window: the text goes to a temporary file beside the target,
is flushed to the disk, and is moved onto the target with os.replace, which is atomic
within one filesystem. A reader - the next guard, git, a browser - sees either the old
file or the new one.

The mode, which is the half of this that a security toolkit cannot get wrong in the
widening direction: the mode is set on the temporary file BEFORE the move, because
os.replace keeps the temporary file's mode - mkstemp makes it 0600 - and without that
step every file this module touched would narrow to owner-only. Two cases:

  - the target exists: it keeps its own mode, so a file chmod'd to 0640 comes back 0640
  - the target is new: the mode is 0666 & ~umask, the same file a plain open() would have
    made. A literal 0644 here would ignore a restrictive umask and hand back a file the
    process asked to keep private as world-readable.

Measured across umask 022, 077 and 002, in tests/test_atomic_write.py:
  umask 022  new 0644, rewrite of 0640 stays 0640
  umask 077  new 0600, rewrite of 0640 stays 0640
  umask 002  new 0664, rewrite of 0640 stays 0640

What this does not promise: that the write is durable against a power cut on a filesystem
that ignores fsync. It promises the target is never observed as a partial write.
"""

from __future__ import annotations

import os
import tempfile


def write_text(path: str, text: str, encoding: str = "utf-8") -> None:
    """Replace `path` with `text`, atomically, keeping the file's mode."""
    path = os.path.abspath(str(path))
    directory = os.path.dirname(path) or "."
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        # What a plain open() would have made: the umask is read by setting it and
        # putting it straight back, because there is no getter for it.
        umask = os.umask(0)
        os.umask(umask)
        mode = 0o666 & ~umask
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".atomic-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
