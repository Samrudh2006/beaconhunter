"""`beaconhunter demo` must work with nothing supplied, from an installed wheel."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from beaconhunter import cli


class DemoTests(unittest.TestCase):
    def test_the_capture_ships_inside_the_package(self):
        path = cli.demo_sample()
        self.assertTrue(os.path.exists(path), path)
        # Inside the package, not beside it: a wheel install has no repository.
        self.assertIn(os.sep + "beaconhunter" + os.sep, path)

    def test_demo_scores_the_capture_and_explains_it(self):
        buffer, errors = io.StringIO(), io.StringIO()
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                with redirect_stdout(buffer), redirect_stderr(errors):
                    code = cli.main(["demo", "--json", "finding.json"])
            finally:
                os.chdir(cwd)
            self.assertEqual(code, 0, errors.getvalue())
            text = buffer.getvalue()
            self.assertIn("70.1", text)
            self.assertIn("Why it scored", text)
            self.assertIn("that sums to", text)
            payload = json.load(open(os.path.join(tmp, "finding.json"), encoding="utf-8"))
            self.assertEqual(payload["packets_parsed"], 144)
            self.assertEqual(payload["flows"], 24)

    def test_demo_needs_no_network_or_intel_tables(self):
        # The popularity table is what an installed wheel does not have, and the
        # demo has to be honest about the score it prints either way.
        errors = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(errors):
            with tempfile.TemporaryDirectory() as tmp:
                cwd = os.getcwd()
                os.chdir(tmp)
                try:
                    code = cli.main(["demo"])
                finally:
                    os.chdir(cwd)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
