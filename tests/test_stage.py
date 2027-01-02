"""A script that rewrites a tracked file leaves the index holding it.

The trap: a data-commit stamp is a seven character hash and the facts page's content hash is
twelve, so re-stamping changes neither the file's length nor, within the same second, its
mtime. `git add` then trusts its stat cache, stages nothing, and the commit carries the old
page - twice in one night. Touching the file first works only when the touch lands in a later
second, which is a race; refresh writes the blob and points the index at it instead.
"""

import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import stage  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


def git(*args, cwd):
    return subprocess.run(["git"] + list(args), cwd=cwd, capture_output=True, text=True)


class StageRefreshTest(unittest.TestCase):
    def setUp(self):
        self.folder = mkcase()
        git("init", "-q", cwd=self.folder)
        git("config", "user.email", "a@b.c", cwd=self.folder)
        git("config", "user.name", "T", cwd=self.folder)
        self.path = os.path.join(self.folder, "page.html")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("<p>stamp aaa1111</p>\n")
        git("add", "page.html", cwd=self.folder)
        git("commit", "-qm", "one", cwd=self.folder)

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_a_same_length_rewrite_is_staged_by_refresh(self):
        # Same length, same second: exactly the case git's stat cache misses.
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("<p>stamp bbb2222</p>\n")
        staged_before = git("ls-files", "-s", "page.html", cwd=self.folder).stdout.split()[1]
        on_disk = git("hash-object", self.path, cwd=self.folder).stdout.strip()
        self.assertNotEqual(staged_before, on_disk)
        self.assertTrue(stage.refresh(self.path))
        staged_after = git("ls-files", "-s", "page.html", cwd=self.folder).stdout.split()[1]
        self.assertEqual(staged_after, on_disk)

    def test_a_file_in_a_subdirectory_is_staged_under_its_full_path(self):
        folder = os.path.join(self.folder, "docs")
        os.makedirs(folder)
        path = os.path.join(folder, "page.html")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("<p>stamp ddd4444</p>\n")
        git("add", "docs/page.html", cwd=self.folder)
        git("commit", "-qm", "two", cwd=self.folder)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("<p>stamp eee5555</p>\n")
        self.assertTrue(stage.refresh(path))
        staged = git("ls-files", "-s", "docs/page.html", cwd=self.folder).stdout.split()[1]
        self.assertEqual(staged, git("hash-object", path, cwd=self.folder).stdout.strip())

    def test_an_untracked_file_is_left_alone(self):
        other = os.path.join(self.folder, "notes.txt")
        with open(other, "w", encoding="utf-8") as handle:
            handle.write("not tracked\n")
        self.assertFalse(stage.refresh(other))

    def test_the_worktree_is_not_touched(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("<p>stamp ccc3333</p>\n")
        before = open(self.path, "rb").read()
        stage.refresh(self.path)
        self.assertEqual(open(self.path, "rb").read(), before)


if __name__ == "__main__":
    unittest.main()
