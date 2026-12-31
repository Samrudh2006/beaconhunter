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
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_staged  # noqa: E402


class UntrackedTest(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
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

if __name__ == "__main__":
    unittest.main()
