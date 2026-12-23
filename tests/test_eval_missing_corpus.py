"""`eval` on a clone with no captures must say so, not crash."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from beaconhunter import cli, evaluate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "data", "manifest.json")


class MissingCorpusTests(unittest.TestCase):
    def test_the_cli_fails_without_a_traceback(self):
        # A fresh clone has no captures. Before this check, `eval` reached the recall
        # line and died with KeyError: 'endpoints_total' - a traceback where a reader
        # needed one sentence about fetch-captures.
        with tempfile.TemporaryDirectory() as tmp:
            code = 0
            message = ""
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    code = cli.main(["eval", "--no-intel", "--captures", tmp,
                                     "--out", os.path.join(tmp, "out")])
            except SystemExit as exc:
                # SystemExit's argument is the message the reader would see.
                message = str(exc)
                code = exc.code if isinstance(exc.code, int) else 1
            self.assertNotEqual(code, 0, "eval must fail when there is no corpus")
            self.assertIn("no captures found", message)
            self.assertIn("fetch-captures", message)
            self.assertNotIn("KeyError", message)
            self.assertNotIn("Traceback", message)

    def test_a_manifest_with_no_captures_on_disk_says_the_same_thing(self):
        if not os.path.exists(MANIFEST):
            self.skipTest("no manifest in this checkout")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as caught:
                evaluate.run(MANIFEST, tmp, os.path.join(tmp, "out"), require_intel=False)
            message = str(caught.exception)
            self.assertIn("no captures found", message)
            self.assertIn("fetch-captures", message)
            self.assertNotIn("KeyError", message)

    def test_nothing_is_written_when_the_corpus_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    cli.main(["eval", "--no-intel", "--captures", tmp, "--out", out])
            except SystemExit:
                pass
            self.assertFalse(os.path.exists(os.path.join(out, "eval.json")),
                             "a run with no corpus must not leave an eval.json behind")


if __name__ == "__main__":
    unittest.main()
