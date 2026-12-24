"""The browser-stack exclusion must be named in the output, not silent.

A client that offers `h2` in its ALPN is running a modern browser stack, and a
browser polling an ad or analytics endpoint on a fixed interval was the largest
single class of false positive on the real benign captures (12 of 25 at the
measurement that added this, and none of the 9 true positives). Dropping those
findings is a policy decision with a cost, so it is a counted block in every
capture result rather than a filter inside the scoring.
"""

import importlib.util
import os
import tempfile
import unittest

from beaconhunter import analyze

HERE = os.path.dirname(os.path.abspath(__file__))


def _helper():
    spec = importlib.util.spec_from_file_location("tr", os.path.join(HERE, "test_robustness.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tiny_capture(directory):
    helper = _helper()
    frames = [helper.ipv4_udp_frame(payload=b"x" * 20, ts_ip_id=i) for i in range(6)]
    path = os.path.join(directory, "tiny.pcap")
    with open(path, "wb") as handle:
        handle.write(helper.write_pcap(frames))
    return path


class BrowserStackExclusionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.result = analyze.analyze_capture(_tiny_capture(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_every_result_carries_the_named_exclusion(self):
        block = self.result.get("exclusions")
        self.assertIsNotNone(block, "the beacon exclusion block is missing from the result")
        self.assertIn("browser_stack", block)
        self.assertEqual(block["browser_stack"]["rule"], "client offered h2 in ALPN")
        self.assertIn("dropped", block["browser_stack"])

    def test_the_dropped_count_is_a_number(self):
        dropped = self.result["exclusions"]["browser_stack"]["dropped"]
        self.assertIsInstance(dropped, int)
        self.assertGreaterEqual(dropped, 0)

    def test_the_rule_is_named_in_the_source_it_runs_in(self):
        # If the rule is ever removed or loosened, this fails and the README
        # number has to move with it.
        source = open(os.path.join(os.path.dirname(HERE), "beaconhunter", "analyze.py")).read()
        self.assertIn('if "h2" in (row.get("alpn") or [])', source)


if __name__ == "__main__":
    unittest.main()
