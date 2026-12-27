"""What the engine sees, and does not, in a capture with no handshakes.

The three fixtures are the same sixty-five check-ins to 185.14.92.102:443, sixty
seconds apart, 240-byte payloads, in three shapes. Two of them have no TCP
handshake at all: that is what a capture started mid-stream, trimmed, or
reassembled into flows looks like, and it is the case where an empty ranking
must not be read as a clean capture.

The numbers here are the measurement in results/no_handshake.json. If the engine
starts building sessions without handshake evidence, the first case will score
and this test will say so; if it stops scoring the third, the second half fails.
"""

import json
import os
import unittest

from beaconhunter import analyze

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def score(name):
    return analyze.analyze_capture(os.path.join(FIXTURES, name), min_score=45.0)


class NoHandshakeTests(unittest.TestCase):
    def test_a_capture_without_handshakes_yields_no_finding_and_no_session(self):
        result = score("beacon-no-handshake.pcap")
        self.assertEqual(result["packets_parsed"], 130)
        self.assertEqual(result["flows"], 65)
        self.assertEqual(result["flagged_beacons"], 0)
        # Every check-in is its own one-packet flow: the pattern never exists.
        self.assertEqual(result["beacons"], [])

    def test_the_same_bytes_in_one_flow_do_score(self):
        result = score("beacon-fixed-port.pcap")
        self.assertEqual(result["flows"], 1)
        top = result["beacons"][0]
        self.assertEqual(top["method"], "single-flow")
        self.assertGreaterEqual(top["score"], 55.0)

    def test_with_a_handshake_per_check_in_the_reconnect_path_finds_it(self):
        result = score("beacon-with-handshake.pcap")
        self.assertEqual(result["flows"], 65)
        top = result["beacons"][0]
        self.assertEqual(top["method"], "reconnect")
        self.assertEqual(top["events"], 65)
        self.assertGreaterEqual(top["score"], 55.0)

    def test_the_capture_without_handshakes_says_so_in_its_warnings(self):
        """The empty ranking has to be explained by the result itself.

        A consumer that only sees the JSON - the CLI's --json, the browser
        console, anything downstream - must be able to tell that the sessions
        were never visible, so the warning is produced where the answer is
        produced and not only written on the page.
        """
        for name in ("beacon-no-handshake.pcap", "beacon-fixed-port.pcap"):
            result = score(name)
            self.assertEqual(result["tcp_flows_with_handshake"], 0, name)
            self.assertTrue(any("no TCP handshake" in w for w in result["capture_warnings"]), name)

    def test_a_capture_with_handshakes_carries_no_such_warning(self):
        result = score("beacon-with-handshake.pcap")
        self.assertEqual(result["tcp_flows_with_handshake"], result["tcp_flows"])
        self.assertFalse(any("no TCP handshake" in w for w in result["capture_warnings"]))

    def test_a_capture_with_no_tcp_at_all_is_not_warned_about_handshakes(self):
        """A DNS-only capture has nothing to handshake with, so the warning would be noise."""
        path = os.path.join(ROOT, "results", "captures", "elastic-dns-tunnel-iodine.json")
        if not os.path.exists(path):
            self.skipTest("no committed per-capture result")
        with open(path, encoding="utf-8") as fh:
            committed = json.load(fh)
        self.assertEqual(committed["tcp_flows"], 0)
        self.assertFalse(any("no TCP handshake" in w for w in committed["capture_warnings"]))

    def test_the_committed_measurement_matches_what_the_engine_does(self):
        with open(os.path.join(ROOT, "results", "no_handshake.json"), encoding="utf-8") as fh:
            committed = json.load(fh)
        by_name = {row["capture"]: row for row in committed["captures"]}
        for name in ("beacon-no-handshake.pcap", "beacon-fixed-port.pcap", "beacon-with-handshake.pcap"):
            result = score(name)
            row = by_name[name]
            self.assertEqual(row["packets"], result["packets_parsed"], name)
            self.assertEqual(row["flows"], result["flows"], name)
            self.assertEqual(row["flagged_beacons"], result["flagged_beacons"], name)


if __name__ == "__main__":
    unittest.main()
