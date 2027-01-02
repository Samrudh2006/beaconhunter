"""A commit a page names is one a reader can open.

The deployed facts page said its numbers held "at commit 8a5b4a2", and that sha is in no branch
of this repository - the object had been collected, GitHub still served the page, and nothing
noticed. A provenance claim a reader cannot check is worse than no claim.
"""

import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_commit_claims  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


def full_repo(folder):
    """A complete, non-shallow repository: the only place "missing" can be decided."""
    path = os.path.join(folder, "full")
    os.makedirs(path)
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "commit", "-q", "--allow-empty", "-m", "first"], cwd=path, check=True)
    return path


class CommitClaimsTest(unittest.TestCase):
    def test_the_repository_passes(self):
        found, examined, _unseen = check_commit_claims.problems()
        self.assertEqual(found, [])
        self.assertGreaterEqual(examined, 1, "no commit claim was found to check")

    def test_a_sha_that_is_not_an_object_is_missing(self):
        # Not 8a5b4a2. That sha is real, and whether it is absent depends on which refs happen
        # to be alive: the object still exists in a full clone and is merely unreachable, so a
        # test asserting it is "missing" was asserting a property of the refs, not of the
        # guard. This one is not an object at all, which is the fault the verdict is about.
        # Decided in a full repository, because a shallow clone can only say "unseen".
        folder = mkcase()
        try:
            repo = full_repo(folder)
            candidate = None
            for n in range(4096):
                sha = "%040x" % (n * 0x9E3779B97F4A7C15 & ((1 << 160) - 1))
                probe = subprocess.run(["git", "-C", repo, "cat-file", "-t", sha],
                                       capture_output=True, text=True)
                if probe.returncode != 0:
                    candidate = sha
                    break
            self.assertIsNotNone(candidate, "every candidate sha exists: this test cannot run")
            self.assertEqual(check_commit_claims.resolve(candidate, repo)[0], "missing")
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_a_shallow_clone_says_it_cannot_see(self):
        # A citation 52 commits back in a clone fetched 50 deep is a true citation, not a
        # missing object. Proved against a real shallow clone rather than a mock: two commits,
        # cloned one deep, and the parent commit is outside what the clone carries.
        folder = mkcase()
        try:
            origin = os.path.join(folder, "origin")
            os.makedirs(origin)
            subprocess.run(["git", "init", "-q"], cwd=origin, check=True)
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "commit", "-q", "--allow-empty", "-m", "first"], cwd=origin, check=True)
            first = subprocess.run(["git", "-C", origin, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                            "commit", "-q", "--allow-empty", "-m", "second"], cwd=origin, check=True)
            shallow = os.path.join(folder, "shallow")
            subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + origin, shallow],
                           check=True)
            self.assertTrue(check_commit_claims.is_shallow(shallow))
            verdict, detail = check_commit_claims.resolve(first, shallow)
            self.assertEqual(verdict, "unseen", detail)
            # And in a clone that carries the history, the same sha is a claim that holds.
            self.assertEqual(check_commit_claims.resolve(first, origin)[0], "ok")
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_the_head_is_reachable(self):
        head = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short=7", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        verdict, _detail = check_commit_claims.resolve(head)
        self.assertEqual(verdict, "ok")

    def test_a_page_naming_a_dead_commit_is_refused(self):
        folder = mkcase()
        try:
            os.makedirs(os.path.join(folder, "docs"))
            with open(os.path.join(folder, "docs", "facts.html"), "w", encoding="utf-8") as fh:
                fh.write("<p>the numbers hold at commit <code>8a5b4a2</code>.</p>")
            subprocess.run(["git", "init", "-q"], cwd=folder, check=True)
            found, _examined, _unseen = check_commit_claims.problems(folder)
            self.assertTrue(any("8a5b4a2" in line for line in found), found)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_a_foreign_commit_is_not_a_claim_about_this_repository(self):
        for sha, reason in check_commit_claims.FOREIGN.items():
            self.assertTrue(reason)
            folder = mkcase()
            try:
                repo = full_repo(folder)
                self.assertEqual(check_commit_claims.resolve(sha, repo)[0], "missing")
            finally:
                shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
