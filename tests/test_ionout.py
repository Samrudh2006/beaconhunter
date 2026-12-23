"""Ion output: optional, round-trip equal after normalizing Ion's own types, smaller."""
import json
import os
import tempfile
import unittest

from beaconhunter import cli, ionout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "docs", "demo", "captures", "dns-tunnel-iodine.pcap")


class IonOutputTests(unittest.TestCase):
    def payload(self):
        from beaconhunter import analyze
        return analyze.analyze_capture(DEMO)

    def test_the_module_imports_without_the_optional_dependency(self):
        self.assertTrue(hasattr(ionout, "write"))

    @unittest.skipUnless(ionout.available(), "beaconhunter[ion] is not installed here")
    def test_ion_round_trips_the_analysis(self):
        payload = self.payload()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.ion")
            ionout.write(payload, path)
            # Ion gives back its own typed containers and nulls; load() normalizes them,
            # because "equal" has to mean the same information, not the same classes.
            self.assertEqual(ionout.load(path), json.loads(json.dumps(payload, default=str)))

    @unittest.skipUnless(ionout.available(), "beaconhunter[ion] is not installed here")
    def test_ion_is_smaller_than_the_json_for_the_same_analysis(self):
        payload = self.payload()
        with tempfile.TemporaryDirectory() as tmp:
            ion_bytes = ionout.write(payload, os.path.join(tmp, "a.ion"))
            json_bytes = len(json.dumps(payload, indent=1).encode())
        self.assertLess(ion_bytes, json_bytes,
                        "Ion %d bytes, JSON %d bytes" % (ion_bytes, json_bytes))

    @unittest.skipUnless(ionout.available(), "beaconhunter[ion] is not installed here")
    def test_the_cli_writes_both_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = cli.main(["analyze", DEMO, "--json", os.path.join(tmp, "a.json"),
                             "--ion", os.path.join(tmp, "a.ion")])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(os.path.join(tmp, "a.ion")))

    def test_asking_for_ion_without_the_extra_is_not_a_traceback(self):
        # Whatever this environment has, the failure has to be a message and a code.
        import io
        from contextlib import redirect_stderr
        if ionout.available():
            self.skipTest("the extra is installed here")
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stderr(errors):
                code = cli.main(["analyze", DEMO, "--json", os.path.join(tmp, "a.json"),
                                 "--ion", os.path.join(tmp, "a.ion")])
        self.assertEqual(code, 2)
        self.assertIn("beaconhunter[ion]", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
