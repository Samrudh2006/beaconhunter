"""The pages name the results content they were built from, not a commit.

The commit stamp chased its own tail: a commit cannot name itself, because its hash depends on
the stamped page and the stamp depends on the commit, so every change under results/ cost two
commits. The content digest is the claim the page actually makes - "these are the results these
numbers came from" - and it does not move when history is rewritten around the same bytes.
"""

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import stamp_data_commit  # noqa: E402
import stamp_facts  # noqa: E402


class DataStampTest(unittest.TestCase):
    def test_the_stamp_is_the_facts_digest(self):
        # One digest, one meaning: a reader checking the page against the facts page must not
        # find two answers to "which results are these".
        digest, _count = stamp_facts.results_digest()
        self.assertEqual(stamp_data_commit.results_content(), "res-" + digest)

    def test_every_page_carries_it_and_check_passes(self):
        self.assertEqual(stamp_data_commit.main(["--check"]), 0)
        want = stamp_data_commit.results_content()
        for name in stamp_data_commit.PAGES:
            with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
                body = handle.read()
            self.assertIn('content="%s"' % want, body, name)

    def test_a_stale_stamp_is_refused(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest import mock

        buffer = StringIO()
        with mock.patch.object(stamp_data_commit, "results_content",
                               return_value="res-000000000000"):
            with redirect_stdout(buffer):
                code = stamp_data_commit.main(["--check"])
        self.assertEqual(code, 1)
        self.assertIn("STALE", buffer.getvalue())

    def test_the_writer_regenerates_both_stamps(self):
        # One writer for one change. A results/ change used to need two commands, and the
        # gate is what taught me the second one: the facts page kept citing the old content
        # while the three pages were stamped. So the page writer must write the facts stamp
        # too, and pass its status back - a writer that swallows the second stamp's failure
        # leaves the same hole with a shorter path to it.
        from unittest import mock
        calls = []

        def fake_write():
            calls.append(True)
            return 0

        with mock.patch.object(stamp_facts, "write", fake_write):
            self.assertEqual(stamp_data_commit.main([]), 0)
        self.assertEqual(calls, [True])

    def test_the_writer_reports_a_failed_second_stamp(self):
        from unittest import mock
        with mock.patch.object(stamp_facts, "write", lambda: 1):
            self.assertEqual(stamp_data_commit.main([]), 1)

    def test_the_writer_leaves_the_pages_byte_identical(self):
        # These tests run the writer against the repository itself, so the pages are written. If
        # the write is not byte-exact the tree comes back different from how the test found it,
        # and the next guard checks a tree this suite wrote - on Windows, open(..., "w") turns
        # every LF into a CRLF, which is why atomic_io writes with newline="". This asserts the
        # outcome rather than the mechanism: the bytes are the same after the write as before.
        import hashlib
        from unittest import mock

        def digest(path):
            with open(path, "rb") as handle:
                return hashlib.sha256(handle.read()).hexdigest()

        before = {name: digest(os.path.join(ROOT, name)) for name in stamp_data_commit.PAGES}
        with mock.patch.object(stamp_facts, "write", lambda: 0):
            self.assertEqual(stamp_data_commit.main([]), 0)
        after = {name: digest(os.path.join(ROOT, name)) for name in stamp_data_commit.PAGES}
        self.assertEqual(before, after, "the writer changed bytes in a tree it did not own")

    def test_a_tree_without_a_repository_cannot_decide(self):
        # results_content returns "" rather than inventing a stamp, and --check then says so and
        # exits 3 - cannot decide - rather than 0, which would claim the question was answered.
        source = open(os.path.join(ROOT, "scripts", "stamp_data_commit.py"),
                      encoding="utf-8").read()
        self.assertIn('print("cannot decide:', source)


if __name__ == "__main__":
    unittest.main()
