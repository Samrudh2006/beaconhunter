"""The worktree guard has to stay quiet on a Windows checkout and loud on a lie.

chainfish copied this guard and both windows-latest jobs went red: a checkout with
`core.autocrlf=true` writes CRLF into the working tree for blobs that hold LF, so a
raw byte comparison called two CSVs edits that git was right to call clean. The
normalisation that fixes it could also turn the guard into a no-op, which is why
both halves are tested here on a real CRLF checkout rather than argued about.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

GUARD = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "scripts", "check_worktree_matches_index.py")


def git(cwd, *args):
    return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True)


class CrlfCheckout(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "scripts"))
        shutil.copy(GUARD, os.path.join(self.repo, "scripts", "guard.py"))
        git(self.tmp, "init", "-q", self.repo)
        git(self.repo, "config", "user.email", "samrudhdwivedula12@gmail.com")
        git(self.repo, "config", "user.name", "Venkata Satya Samrudh Dwivedula")
        git(self.repo, "config", "core.autocrlf", "true")
        # ctime is not settable from a test, so turn git's ctime comparison off:
        # size and mtime alone then reproduce the stat cache hit exactly.
        git(self.repo, "config", "core.trustctime", "false")
        os.makedirs(os.path.join(self.repo, "data"))
        self.csv = os.path.join(self.repo, "data", "sample.csv")
        with open(self.csv, "wb") as fh:
            fh.write(b"host,port\r\n10.0.0.5,443\r\n")
        git(self.repo, "add", "data/sample.csv", "scripts/guard.py")
        git(self.repo, "commit", "-q", "-m", "a csv stored with LF")
        # Rewrite the working tree the way a Windows checkout does.
        os.remove(self.csv)
        git(self.repo, "checkout", "--", "data/sample.csv")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_guard(self):
        return subprocess.run([sys.executable, os.path.join(self.repo, "scripts", "guard.py")],
                              capture_output=True, text=True)

    def test_a_crlf_checkout_is_not_drift(self):
        with open(self.csv, "rb") as fh:
            self.assertIn(b"\r\n", fh.read(), "the checkout did not convert line endings")
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        result = self.run_guard()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("matched after normalising CRLF to LF", result.stdout)

    def test_a_content_change_on_a_crlf_file_is_still_drift(self):
        # Age the file past the "racily clean" window, then let git record its
        # stat, so the index holds the mtime the mutation below restores: that is
        # the stat cache hit, on purpose.
        aged = time.time() - 60
        os.utime(self.csv, (aged, aged))
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        stat = os.stat(self.csv)
        with open(self.csv, "rb") as fh:
            data = fh.read()
        with open(self.csv, "wb") as fh:
            fh.write(data.replace(b"10.0.0.5,443", b"10.0.0.6,443"))
        os.utime(self.csv, (stat.st_atime, stat.st_mtime))
        # The whole point: git calls this file clean, and the bytes say otherwise.
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        result = self.run_guard()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("data/sample.csv differs from the blob in the index", result.stdout)


if __name__ == "__main__":
    unittest.main()
