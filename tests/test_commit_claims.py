"""A commit a page names is one a reader can open.

The deployed facts page said its numbers held "at commit 8a5b4a2", and that sha is in no branch
of this repository - the object had been collected, GitHub still served the page, and nothing
noticed. A provenance claim a reader cannot check is worse than no claim.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_commit_claims  # noqa: E402


class CommitClaimsTest(unittest.TestCase):
    def test_the_repository_passes(self):
        found, examined = check_commit_claims.problems()
        self.assertEqual(found, [])
        self.assertGreaterEqual(examined, 1, "no commit claim was found to check")

    def test_the_sha_that_started_this_is_missing(self):
        verdict, _detail = check_commit_claims.resolve("8a5b4a2")
        self.assertEqual(verdict, "missing")

    def test_the_head_is_reachable(self):
        head = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short=7", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        verdict, _detail = check_commit_claims.resolve(head)
        self.assertEqual(verdict, "ok")

    def test_a_page_naming_a_dead_commit_is_refused(self):
        folder = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(folder, "docs"))
            with open(os.path.join(folder, "docs", "facts.html"), "w", encoding="utf-8") as fh:
                fh.write("<p>the numbers hold at commit <code>8a5b4a2</code>.</p>")
            subprocess.run(["git", "init", "-q"], cwd=folder, check=True)
            found, _examined = check_commit_claims.problems(folder)
            self.assertTrue(any("8a5b4a2" in line for line in found), found)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_a_foreign_commit_is_not_a_claim_about_this_repository(self):
        for sha, reason in check_commit_claims.FOREIGN.items():
            self.assertTrue(reason)
            self.assertEqual(check_commit_claims.resolve(sha)[0], "missing")


if __name__ == "__main__":
    unittest.main()
