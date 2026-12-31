"""A guard that cannot see has to say so, and saying so has to work.

The identity guard refuses a shallow clone. Its first version formatted --limit into the
refusal with %d, and --limit is None by default, so the refusal raised TypeError and the
process died with a traceback: exit 1, no verdict, and a crash where the guard meant to say
"I cannot see". A crash is not a refusal. This test holds the refusal as a refusal.
"""

import io
import os
import sys
import unittest
from contextlib import redirect_stderr
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_commit_identity  # noqa: E402


class RefusalTest(unittest.TestCase):
    def refuse(self, argv):
        buffer = io.StringIO()
        with mock.patch.object(check_commit_identity, "shallow_clone", return_value=True):
            with redirect_stderr(buffer):
                code = check_commit_identity.main(argv)
        return code, buffer.getvalue()

    def test_a_shallow_clone_refuses_without_a_limit(self):
        code, said = self.refuse([])
        self.assertEqual(code, 3)
        self.assertIn("REFUSED", said)
        self.assertIn("shallow", said)

    def test_a_shallow_clone_refuses_with_a_limit(self):
        code, said = self.refuse(["--limit", "50"])
        self.assertEqual(code, 3)
        self.assertIn("REFUSED", said)

    def test_the_staged_check_still_runs_in_a_shallow_clone(self):
        # A staged identity needs no history, so the refusal must not swallow it: refusing to
        # read history is not refusing to read the commit about to be made.
        with mock.patch.object(check_commit_identity, "shallow_clone", return_value=True), \
                mock.patch.object(check_commit_identity, "staged_identity", return_value=[]):
            self.assertEqual(check_commit_identity.main(["--staged-identity"]), 0)


if __name__ == "__main__":
    unittest.main()
