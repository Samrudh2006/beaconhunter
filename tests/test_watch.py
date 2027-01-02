"""The directory follower: what it picks up, what it leaves alone, what holds.

The watcher is the only part of this project that runs unattended, so the tests
are about the ways an unattended loop goes wrong rather than about the happy
path: a capture still being written, a restart that would re-queue everything,
a decision that has to hold across captures, and a file that can never be read.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
import unittest

from beaconhunter import analyze, triage, watch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import make_sample  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.dir = mkcase(prefix="bh-watch-")
        self.store = os.path.join(self.dir, "cases.json")
        self.pcap = os.path.join(self.dir, "capture-1.pcap")
        with open(self.pcap, "wb") as fh:
            fh.write(make_sample.build())
        # the file has to look settled: the watcher will not read a file that
        # was written a moment ago
        old = time.time() - 60
        os.utime(self.pcap, (old, old))

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def watcher(self, **kwargs):
        kwargs.setdefault("settle", 0.0)
        return watch.Watcher(self.dir, store_path=self.store, **kwargs)

    def test_a_new_capture_is_analysed_and_its_finding_is_queued(self):
        watcher = self.watcher()
        reports = [watcher.process(path, stat) for path, stat in watcher.candidates()]
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["opened"], 1)
        store = triage.Store(self.store)
        self.assertEqual(len(store.cases), 1)
        case = list(store.cases.values())[0]
        self.assertEqual(case.server, "203.0.113.9")
        self.assertEqual(case.state, "new")

    def test_an_unchanged_capture_is_not_analysed_twice(self):
        watcher = self.watcher()
        for path, stat in watcher.candidates():
            watcher.process(path, stat)
        # a restart reads the state file, not the directory listing alone
        again = self.watcher()
        self.assertEqual(again.candidates(), [])

    def test_a_capture_still_being_written_is_left_alone(self):
        fresh = os.path.join(self.dir, "capture-2.pcap")
        with open(fresh, "wb") as fh:
            fh.write(b"\xd4\xc3\xb2\xa1")
        watcher = self.watcher(settle=30.0)
        names = [path for path, _ in watcher.candidates()]
        self.assertNotIn(fresh, names)
        self.assertIn(self.pcap, names)

    def test_a_changed_capture_is_analysed_again(self):
        watcher = self.watcher()
        for path, stat in watcher.candidates():
            watcher.process(path, stat)
        time.sleep(0.01)
        with open(self.pcap, "ab") as fh:
            fh.write(b"")
        os.utime(self.pcap, None)
        self.assertEqual(len(self.watcher().candidates()), 1)

    def test_a_decision_holds_for_the_next_capture(self):
        watcher = self.watcher()
        for path, stat in watcher.candidates():
            watcher.process(path, stat)
        store = triage.Store(self.store)
        case = list(store.cases.values())[0]
        store.set_state(case.id, "benign", by="sam", reason="checked with the owner")
        # the next capture is a new file with the same endpoint in it
        second = os.path.join(self.dir, "capture-2.pcap")
        shutil.copy(self.pcap, second)
        old = time.time() - 60
        os.utime(second, (old, old))
        watcher = self.watcher()
        report = [r for r in (watcher.process(p, s) for p, s in watcher.candidates())][-1]
        self.assertEqual(report["opened"], 0)
        self.assertEqual(report["held_back"], 1)

    def test_an_unreadable_capture_is_reported_once_and_not_retried(self):
        broken = os.path.join(self.dir, "broken.pcap")
        with open(broken, "wb") as fh:
            fh.write(b"not a capture at all")
        old = time.time() - 60
        os.utime(broken, (old, old))
        watcher = self.watcher()
        reports = {path: watcher.process(path, stat) for path, stat in watcher.candidates()}
        self.assertIn("error", reports[broken])
        self.assertTrue(reports[broken]["error"])
        # the state file remembers it failed, so the next pass does not repeat it
        self.assertEqual(self.watcher().candidates(), [])

    def test_the_sensor_label_is_the_directory_so_decisions_carry(self):
        watcher = self.watcher()
        self.assertEqual(watcher.sensor, os.path.basename(os.path.abspath(self.dir)))
        for path, stat in watcher.candidates():
            watcher.process(path, stat)
        state = json.load(open(self.store + ".watch.json"))
        self.assertEqual(len(state), 1)
        record = list(state.values())[0]
        self.assertEqual(record[2], 1)   # cases opened
        self.assertEqual(record[3], 0)   # held back


class FlaggedRowsTests(unittest.TestCase):
    """One selection for the queue, the exporter and the count."""

    def payload(self):
        return {
            "file": "x.pcap",
            "beacons": [{"client": "10.0.0.5", "server": "203.0.113.9", "server_port": 443,
                         "score": 70.1}],
            "sessions": [{"client": "10.0.0.5", "server": "198.51.100.7", "server_port": 443,
                          "score": 55.0},
                         {"client": "10.0.0.5", "server": "198.51.100.8", "server_port": 80,
                          "score": 20.0}],
            "dns_tunnels": [],
        }

    def test_only_findings_at_or_above_each_family_line_are_taken(self):
        rows = analyze.flagged_rows(self.payload())
        self.assertEqual([row["server"] for row in rows], ["203.0.113.9", "198.51.100.7"])
        self.assertEqual([row["detector"] for row in rows], ["beacon", "session"])
        self.assertEqual([row["threshold"] for row in rows], [55.0, 50.0])

    def test_the_candidate_count_includes_the_ones_below_the_line(self):
        self.assertEqual(analyze.candidate_rows(self.payload()), 3)

    def test_a_session_can_be_the_only_finding(self):
        payload = self.payload()
        payload["beacons"] = []
        rows = analyze.flagged_rows(payload)
        self.assertEqual([row["server"] for row in rows], ["198.51.100.7"])
