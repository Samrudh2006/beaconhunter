"""The deployed site is compared with the repository, and a stale copy is refused.

Nothing checked this until now: the page's data stamp and the stylesheets' content hashes are
only evidence if something compares them with the tree, and a Pages deploy that lagged or
failed would keep serving yesterday's numbers while every local guard stayed green. The test
serves a copy of docs/ from disk and doctors it, which is the same comparison the guard makes
against the live site.
"""

import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from unittest import mock  # noqa: E402

import verify_deployed  # noqa: E402
import stamp_data_commit  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class DeployedTest(unittest.TestCase):
    def setUp(self):
        self.folder = mkcase()
        self.site = os.path.join(self.folder, "site")
        shutil.copytree(os.path.join(ROOT, "docs"), self.site)
        self.base = "file://" + os.path.join(self.site, "index.html")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_a_copy_of_the_repository_passes(self):
        self.assertEqual(verify_deployed.problems(self.base), [])

    def test_an_older_stamp_is_refused(self):
        path = os.path.join(self.site, "index.html")
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        want = stamp_data_commit.results_content()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body.replace(want, "res-000000000000", 1))
        found = verify_deployed.problems(self.base)
        self.assertTrue(any("is built from res-000000000000" in line for line in found), found)

    def test_a_stale_stylesheet_is_refused(self):
        path = os.path.join(self.site, "theme.css")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n/* a sheet the repository does not have */\n")
        found = verify_deployed.problems(self.base)
        self.assertTrue(any("theme.css is not the file in the repository" in line
                            for line in found), found)

    def test_a_deploy_older_than_the_commit_is_unverified_not_red(self):
        # A push and its deploy are minutes apart. Without this third answer the guard goes red
        # for two minutes after every push, and a guard people learn to ignore catches nothing.
        path = os.path.join(self.site, "index.html")
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        want = stamp_data_commit.results_content()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body.replace(want, "res-000000000000", 1))
        with mock.patch.object(verify_deployed, "served_at", return_value=1000.0), \
                mock.patch.object(verify_deployed, "head_commit_time", return_value=2000.0):
            code = verify_deployed.main(["--base", self.base])
        self.assertEqual(code, 3)

    def test_a_deploy_newer_than_the_commit_that_disagrees_is_red(self):
        path = os.path.join(self.site, "index.html")
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        want = stamp_data_commit.results_content()
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body.replace(want, "res-000000000000", 1))
        with mock.patch.object(verify_deployed, "served_at", return_value=3000.0), \
                mock.patch.object(verify_deployed, "head_commit_time", return_value=2000.0):
            code = verify_deployed.main(["--base", self.base])
        self.assertEqual(code, 1)

    def test_a_missing_facts_citation_is_refused(self):
        path = os.path.join(self.site, "facts.html")
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        digest = stamp_data_commit.results_content().lstrip("res-")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body.replace(digest, "0" * len(digest)))
        found = verify_deployed.problems(self.base)
        self.assertTrue(any("does not cite the results content" in line for line in found), found)


if __name__ == "__main__":
    unittest.main()
