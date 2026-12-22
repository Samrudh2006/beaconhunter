"""A capture result must name the engine and the cut-offs that produced it.

A flagged count means nothing without the threshold behind it, and a threshold
change is indistinguishable from an engine change once the number is in a
file. These tests pin the block that says which is which.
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


class EngineIdentityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.result = analyze.analyze_capture(_tiny_capture(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_result_names_the_engine_and_the_thresholds(self):
        engine = self.result["engine"]
        self.assertTrue(engine["version"])
        self.assertEqual(
            engine["thresholds"],
            {
                "beacon": analyze.FLAG_THRESHOLD,
                "session": analyze.SESSION_FLAG_THRESHOLD,
                "dns": analyze.DNS_FLAG_THRESHOLD,
            },
        )
        self.assertTrue(engine["commit"])
        if engine["commit"] == "unknown":
            self.assertTrue(engine.get("commit_note"), "an unknown commit must carry its reason")

    def test_flagged_counts_follow_the_published_thresholds(self):
        thresholds = self.result["engine"]["thresholds"]
        self.assertEqual(
            self.result["flagged_beacons"],
            sum(1 for b in self.result["beacons"] if b["score"] >= thresholds["beacon"]),
        )
        self.assertEqual(
            self.result["flagged_sessions"],
            sum(1 for s in self.result["sessions"] if s["score"] >= thresholds["session"]),
        )


if __name__ == "__main__":
    unittest.main()
