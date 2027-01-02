"""A check that lists what differs from HEAD cannot see a file HEAD never had.

check_staged's --intends-all built its list from `git diff HEAD --name-only`. A brand-new file
is not in that diff, so it was invisible: the guard printed "the tree matches HEAD, so there is
nothing to check and nothing to commit" while the file sat untracked - the strongest sentence in
the file, printed over a gap. A staging routine that shares that assumption ships a commit whose
message describes a file that is not in it.

These tests build their own repository, because the fault is about what git reports for a tree,
not about this repository's contents.
"""

import os
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_staged  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class UntrackedTest(unittest.TestCase):
    def setUp(self):
        self.repo = mkcase()
        self.git("init", "-q")
        self.write("README.md", "hello\n")
        self.git("add", "README.md")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid",
                 "commit", "-q", "-m", "first")

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo] + list(args), check=True,
                              capture_output=True, text=True).stdout

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def run_check(self):
        buffer = StringIO()
        with redirect_stderr(buffer), redirect_stdout(buffer):
            code = check_staged.main(["--intends-all", "--root", self.repo])
        return code, buffer.getvalue()

    def test_an_untracked_file_is_named_and_refused(self):
        self.write("new_module.py", "x = 1\n")
        code, said = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("new_module.py is new and not staged", said)

    def test_an_untracked_file_staged_passes(self):
        self.write("new_module.py", "x = 1\n")
        self.git("add", "new_module.py")
        code, said = self.run_check()
        self.assertEqual(code, 0, said)

    def test_a_clean_tree_is_not_a_fault(self):
        # Nothing changed and nothing untracked: the sentence is true and the exit says so. A
        # guard that is red on a clean tree is a guard people learn to ignore, which is how a
        # real red gets waved through.
        code, said = self.run_check()
        self.assertEqual(code, 0)
        self.assertIn("nothing staged, nothing to check", said)

    def test_the_strong_sentence_is_not_printed_when_it_is_false(self):
        self.write("new_module.py", "x = 1\n")
        _, said = self.run_check()
        self.assertNotIn("the tree matches HEAD", said)
        self.assertNotIn("nothing is untracked", said)

class CrlfCheckoutTest(unittest.TestCase):
    """A Windows checkout must not read as an unstaged edit.

    With core.autocrlf=true the working file holds CRLF and the blob holds LF, so the two blob ids
    differ while the content does not. The worktree guard handles this; the pre-commit guard did
    not, and would have told a Windows user that every file they touched was unstaged.
    """

    def setUp(self):
        self.repo = mkcase()
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "true")
        self.write("notes.txt", "alpha\nbeta\n")
        self.git("add", "notes.txt")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid",
                 "commit", "-q", "-m", "first")
        os.remove(os.path.join(self.repo, "notes.txt"))
        self.git("checkout", "--", "notes.txt")          # a Windows-style CRLF checkout

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo] + list(args), check=True,
                              capture_output=True, text=True).stdout

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8", newline="") as handle:
            handle.write(text)

    def run_check(self):
        buffer = StringIO()
        with redirect_stderr(buffer), redirect_stdout(buffer):
            code = check_staged.main(["--intends-all", "--root", self.repo])
        return code, buffer.getvalue()

    def test_a_crlf_checkout_is_not_an_unstaged_edit(self):
        with open(os.path.join(self.repo, "notes.txt"), "rb") as handle:
            self.assertIn(b"\r\n", handle.read(), "the checkout did not convert line endings")
        code, said = self.run_check()
        self.assertEqual(code, 0, said)
        self.assertNotIn("is not staged", said)
        self.assertIn("nothing staged, nothing to check", said)

    def test_a_real_edit_on_a_crlf_file_is_still_caught(self):
        self.write("notes.txt", "alpha\r\ngamma\r\n")
        code, said = self.run_check()
        self.assertEqual(code, 1, said)
        self.assertIn("notes.txt", said)


if __name__ == "__main__":
    unittest.main()
