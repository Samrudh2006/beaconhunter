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
import time
import unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

GUARD = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "scripts", "check_worktree_matches_index.py")


def git(cwd, *args):
    return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True)


class CrlfBlob(unittest.TestCase):
    """A blob that itself holds CRLF, which is the case a hash comparison gets wrong.

    Normalising the working tree alone is not enough: the blob id is the id of the
    stored bytes, so a repository that committed CRLF - core.autocrlf=false, which is
    what a Linux machine writing files with a Windows editor produces - would fail on
    every file forever. The guard compares content against content, reading the blob
    with `git cat-file blob`, so the id is never the thing being trusted.
    """

    def setUp(self):
        self.tmp = mkcase()
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "scripts"))
        shutil.copy(GUARD, os.path.join(self.repo, "scripts", "guard.py"))
        git(self.tmp, "init", "-q", self.repo)
        git(self.repo, "config", "user.email", "samrudhdwivedula12@gmail.com")
        git(self.repo, "config", "user.name", "Venkata Satya Samrudh Dwivedula")
        git(self.repo, "config", "core.autocrlf", "false")
        os.makedirs(os.path.join(self.repo, "data"))
        self.csv = os.path.join(self.repo, "data", "crlf.csv")
        with open(self.csv, "wb") as fh:
            fh.write(b"host,port\r\n10.0.0.5,443\r\n")
        git(self.repo, "add", "data/crlf.csv", "scripts/guard.py")
        git(self.repo, "commit", "-q", "-m", "a csv stored with CRLF")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_guard(self):
        return subprocess.run([sys.executable, os.path.join(self.repo, "scripts", "guard.py")],
                              capture_output=True, text=True)

    def test_a_blob_that_holds_crlf_is_not_drift(self):
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        result = self.run_guard()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_staged_clean_tree_passes(self):
        with open(self.csv, "ab") as fh:
            fh.write(b"10.0.0.6,443\r\n")
        git(self.repo, "add", "data/crlf.csv")
        git(self.repo, "commit", "-q", "-m", "one more host")
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        self.assertEqual(self.run_guard().returncode, 0)


class AssumeUnchanged(unittest.TestCase):
    """The reliable reproduction of the fault, as vajra pointed out.

    On Linux a same-length edit with its mtime restored is usually still reported by
    git status, because the ctime changes and cannot be put back without root. The
    trustctime test below gets there by turning the ctime comparison off; this one
    gets there the way git itself provides: `update-index --assume-unchanged` makes
    git stop looking at the path at all, which is exactly the state the guard exists
    to catch, and it is reproducible on any machine without touching the clock.
    """

    def setUp(self):
        self.tmp = mkcase()
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "scripts"))
        shutil.copy(GUARD, os.path.join(self.repo, "scripts", "guard.py"))
        git(self.tmp, "init", "-q", self.repo)
        git(self.repo, "config", "user.email", "samrudhdwivedula12@gmail.com")
        git(self.repo, "config", "user.name", "Venkata Satya Samrudh Dwivedula")
        os.makedirs(os.path.join(self.repo, "docs"))
        self.doc = os.path.join(self.repo, "docs", "COMPARISON.md")
        with open(self.doc, "wb") as fh:
            fh.write(b"the same 24 captures\n")
        git(self.repo, "add", "docs/COMPARISON.md", "scripts/guard.py")
        git(self.repo, "commit", "-q", "-m", "a doc")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_guard(self):
        return subprocess.run([sys.executable, os.path.join(self.repo, "scripts", "guard.py")],
                              capture_output=True, text=True)

    def test_an_assumed_unchanged_file_that_changed_is_caught(self):
        git(self.repo, "update-index", "--assume-unchanged", "docs/COMPARISON.md")
        with open(self.doc, "wb") as fh:
            fh.write(b"ahe same 24 captures\n")   # same length, one byte different
        # git has been told not to look, and it does not:
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        result = self.run_guard()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("docs/COMPARISON.md differs from the blob in the index", result.stdout)


class CrlfCheckout(unittest.TestCase):
    def setUp(self):
        self.tmp = mkcase()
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

    def test_a_binary_is_compared_as_it_is_not_normalised(self):
        # A binary whose bytes differ from the blob only by a CRLF must still be drift.
        # Normalising it would call the file equal to a blob it does not match - a false pass,
        # and worse than the false red that normalisation exists to remove, because a reader
        # downloads the bytes and never sees the difference. Driven through main() with the git
        # lookups stubbed, because the fault is in the comparison, not in git.
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("guard_under_test", GUARD)
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        folder = mkcase()
        try:
            os.makedirs(os.path.join(folder, "data"))
            binary = os.path.join(folder, "data", "capture.bin")
            with open(binary, "wb") as fh:
                fh.write(b"\x00\x01\r\n\x02\x03")     # worktree: a CRLF inside a binary
            with mock.patch.object(guard, "ROOT", folder), \
                    mock.patch.object(guard, "tracked", lambda: ["data/capture.bin"]), \
                    mock.patch.object(guard, "index_blobs", lambda: {"data/capture.bin": "deadbeef"}), \
                    mock.patch.object(guard, "dirty", lambda: set()), \
                    mock.patch.object(guard, "blob_bytes", lambda _sha: b"\x00\x01\n\n\x02\x03"):
                code = guard.main()
            self.assertEqual(code, 1, "a binary that differs only by CRLF must be drift")
            self.assertFalse(guard.is_text(b"\x00\x01\r\n"))
            self.assertTrue(guard.is_text(b"host,port\r\n"))
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_a_text_file_is_still_normalised(self):
        # The mirror of the test above: for text, a CRLF checkout against an LF blob is not drift.
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("guard_under_test_text", GUARD)
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        folder = mkcase()
        try:
            os.makedirs(os.path.join(folder, "data"))
            with open(os.path.join(folder, "data", "sample.csv"), "wb") as fh:
                fh.write(b"host,port\r\n10.0.0.5,443\r\n")
            with mock.patch.object(guard, "ROOT", folder), \
                    mock.patch.object(guard, "tracked", lambda: ["data/sample.csv"]), \
                    mock.patch.object(guard, "index_blobs", lambda: {"data/sample.csv": "deadbeef"}), \
                    mock.patch.object(guard, "dirty", lambda: set()), \
                    mock.patch.object(guard, "blob_bytes",
                                      lambda _sha: b"host,port\n10.0.0.5,443\n"):
                code = guard.main()
            self.assertEqual(code, 0, "a CRLF checkout of text is not drift")
        finally:
            shutil.rmtree(folder, ignore_errors=True)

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

        # Restore it and the guard has to go quiet again: a guard that fails on a
        # repaired tree is a guard people learn to ignore.
        with open(self.csv, "wb") as fh:
            fh.write(data)
        os.utime(self.csv, (stat.st_atime, stat.st_mtime))
        self.assertEqual(git(self.repo, "status", "--porcelain").stdout.strip(), "")
        restored = self.run_guard()
        self.assertEqual(restored.returncode, 0, restored.stdout + restored.stderr)


if __name__ == "__main__":
    unittest.main()
