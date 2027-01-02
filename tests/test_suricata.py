"""Reading a sensor's own alerts, and noticing which ones it saw alone."""

import json
import os
import unittest

from beaconhunter import suricata
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

EVE = "\n".join(json.dumps(event) for event in [
    # an alert on SMB: the packet path has no SMB parser, so it could never
    # produce this detection from the capture
    {"timestamp": "2018-03-23T13:58:55.797812-0600", "event_type": "alert",
     "src_ip": "10.128.0.210", "src_port": 33025, "dest_ip": "10.47.3.218",
     "dest_port": 445, "proto": "TCP", "app_proto": "smb", "flow_id": 1,
     "pcap_cnt": 72681,
     "alert": {"signature": "ET EXPLOIT ETERNALBLUE Exploit M2 MS17-010",
               "signature_id": 2024297, "category": "Attempted Administrator Privilege Gain",
               "severity": 1, "action": "allowed"}},
    # an alert that carries an HTTP object: this one the packet path can see too
    {"timestamp": "2018-03-23T14:00:00.000000-0600", "event_type": "alert",
     "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "proto": "TCP",
     "app_proto": "http", "http": {"hostname": "example.test", "url": "/a"},
     "alert": {"signature": "ET SCAN Possible Nmap User-Agent Observed",
               "signature_id": 2009358, "category": "Web Application Attack",
               "severity": 2, "action": "allowed"}},
    # not an alert at all
    {"timestamp": "2018-03-23T14:00:01.000000-0600", "event_type": "flow",
     "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "proto": "TCP"},
]) + "\n"


def write(tmp_path):
    path = os.path.join(str(tmp_path), "eve.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(EVE)
        fh.write("{not json}\n")
    return path


class SuricataAlertTests(unittest.TestCase):
    """These live in a TestCase because unittest is the runner CI uses.

    They were module-level pytest functions, and unittest never collects those:
    four tests were invisible to the suite .github/workflows/tests.yml runs while
    pytest reported them as passing.
    """

    def setUp(self):
        self.tmp = mkcase()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def test_alerts_skips_non_alert_events(self):
        records = list(suricata.alerts(write(self.tmp)))
        self.assertEqual([r["signature"] for r in records], [
            "ET EXPLOIT ETERNALBLUE Exploit M2 MS17-010",
            "ET SCAN Possible Nmap User-Agent Observed",
        ])

    def test_a_broken_line_is_counted_not_guessed(self):
        skipped = []
        list(suricata.alerts(write(self.tmp), skipped=skipped))
        self.assertEqual(len(skipped), 1)

    def test_an_alert_with_no_app_layer_object_is_marked(self):
        records = list(suricata.alerts(write(self.tmp)))
        self.assertIs(records[0]["has_app_layer"], False)
        self.assertIs(records[1]["has_app_layer"], True)

    def test_the_summary_counts_what_the_packet_path_cannot_reach(self):
        summary = suricata.summarise(write(self.tmp), example_signature="ETERNALBLUE")
        self.assertEqual(summary["alerts"], 2)
        self.assertEqual(summary["alerts_without_app_layer"], 1)
        self.assertEqual(summary["skipped_lines"], 1)
        self.assertEqual(summary["example"]["signature_id"], 2024297)
        self.assertEqual(summary["example"]["dest_port"], 445)


if __name__ == "__main__":
    unittest.main()
