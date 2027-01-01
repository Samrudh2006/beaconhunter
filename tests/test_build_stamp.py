"""The served page names a commit a reader can check, and hashes the bytes they are served.

A reader has no clone. Two facts they can check with curl and a hash: which commit these bytes
came from, and what those bytes hash to. The rules that make those facts true are the ones
tested here - the stamp's own files are not "published", the hash is over the served bytes, and
an epoch earlier than the first commit is refused rather than stamped.
"""

import hashlib
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import stamp_build  # noqa: E402


class BuildStampTest(unittest.TestCase):
    def test_the_stamp_names_a_commit_and_its_short_form(self):
        want = stamp_build.expected()
        self.assertEqual(len(want["commit"]), 40)
        self.assertEqual(want["short"], want["commit"][:7])

    def test_the_stamp_files_are_not_published(self):
        # The exclusion is the whole point: without it the stamp commit is always the newest
        # published commit and the stamp can only name itself.
        for path in stamp_build.PAGES + [stamp_build.BUILD_JSON]:
            self.assertIn(path, stamp_build.STAMP_FILES)
        paths = stamp_build.published_paths()
        for path in stamp_build.STAMP_FILES:
            self.assertNotIn(path, paths)

    def test_the_hash_is_of_the_bytes_as_served(self):
        want = stamp_build.expected()
        with open(os.path.join(ROOT, stamp_build.PAGES[0]), "rb") as handle:
            raw = handle.read()
        self.assertEqual(want["html_sha256"], hashlib.sha256(raw).hexdigest())
        # And it is not the hash of a normalised copy: CRLF translation would change it.
        self.assertNotEqual(want["html_sha256"],
                            hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
                            if b"\r\n" in raw else "same-bytes")

    def test_a_shallow_clone_checks_the_hashes_and_names_the_commit_unchecked(self):
        # A depth-1 clone's boundary commit carries every file as newly added, so "newest
        # published commit" always answers HEAD there and a correct stamp reads as stale. The
        # hashes need no history, so they are still checked, and the commit is named unchecked
        # rather than passed or failed on an answer the clone cannot give.
        import io
        from contextlib import redirect_stdout
        buffer = io.StringIO()
        with mock.patch.object(stamp_build, "is_shallow", return_value=True):
            with redirect_stdout(buffer):
                code = stamp_build.main(["--check"])
        self.assertEqual(code, 0, buffer.getvalue())
        self.assertIn("cannot be checked in a shallow clone", buffer.getvalue())

    def test_a_digest_is_resolved_to_a_blob_in_the_history(self):
        # A record can describe bytes no commit contains: a stamp written over an edit that is
        # still in the working tree matches that tree and passes every comparison with it. The
        # digest therefore has to be a blob at the named commit, or at a later commit whose only
        # change to the page since then is the stamp - which is the stamp commit, because a page
        # that bakes its label in cannot contain the label of the commit that contains it.
        named = stamp_build.published_commit()[0]
        page = stamp_build.PAGES[0]
        absent, examined = stamp_build.digest_commit(page, "0" * 64, named)
        self.assertEqual(absent, "", "a digest no blob carries resolved to a commit")
        self.assertGreater(examined, 0, "the resolution examined no commit")
        commit, _ = stamp_build.digest_commit(page, stamp_build.sha256_of(page), named)
        self.assertTrue(commit, "the page's own digest resolves to no commit")
        self.assertEqual(stamp_build.blob_sha256(page, commit), stamp_build.sha256_of(page))

    def test_an_epoch_earlier_than_the_first_commit_is_refused(self):
        first = stamp_build.first_commit_time()
        self.assertGreater(first, 0, "this clone has no first commit to compare against")
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": str(first - 86400)}):
            date, source = stamp_build.built_date(stamp_build.published_commit()[0])
        self.assertEqual(source, "the published commit", date)
        self.assertGreaterEqual(len(date), 10)

    def test_a_valid_epoch_is_used_and_named(self):
        first = stamp_build.first_commit_time()
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": str(first + 3600)}):
            date, source = stamp_build.built_date(stamp_build.published_commit()[0])
        self.assertEqual(source, "SOURCE_DATE_EPOCH")
        self.assertTrue(date.endswith("Z"))


if __name__ == "__main__":
    unittest.main()
