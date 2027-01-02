"""Cases and suppressions: a decision that survives the process that made it."""

from __future__ import annotations

import os
import unittest

from beaconhunter import triage
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

FINDING = {"id": "cap1|10.0.0.5|1.2.3.4|443", "sensor": "cap1", "client": "10.0.0.5",
           "server": "1.2.3.4", "server_port": 443, "score": 88.0}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(mkcase(prefix="bh-triage-"), "cases.json")
        self.store = triage.Store(self.path)

    def test_a_case_is_opened_and_persisted(self):
        case = self.store.open_case(FINDING, by="sam", reason="looked odd")
        self.assertEqual(case.state, "new")
        self.assertTrue(os.path.exists(self.path))
        again = triage.Store(self.path)
        self.assertIn(case.id, again.cases)

    def test_marking_benign_remembers_the_decision_across_a_reload(self):
        case = self.store.open_case(FINDING)
        self.store.set_state(case.id, "benign", by="sam", reason="vendor endpoint")
        fresh = triage.Store(self.path)
        record = fresh.is_suppressed("cap1", "10.0.0.5", "1.2.3.4", 443)
        self.assertIsNotNone(record)
        self.assertEqual(record["reason"], "vendor endpoint")
        self.assertEqual(record["by"], "sam")

    def test_the_suppression_is_per_host_not_global(self):
        case = self.store.open_case(FINDING)
        self.store.set_state(case.id, "benign", by="sam", reason="vendor endpoint")
        fresh = triage.Store(self.path)
        self.assertIsNotNone(fresh.is_suppressed("cap1", "10.0.0.5", "1.2.3.4", 443))
        self.assertIsNone(fresh.is_suppressed("cap1", "10.0.0.9", "1.2.3.4", 443),
                          "the same destination from another host is a different decision")
        self.assertIsNone(fresh.is_suppressed("cap2", "10.0.0.5", "1.2.3.4", 443),
                          "another sensor is a different decision")

    def test_a_host_scoped_suppression_covers_any_destination(self):
        case = self.store.open_case(FINDING)
        self.store.set_state(case.id, "benign", by="sam", reason="known-good host", scope="host")
        fresh = triage.Store(self.path)
        self.assertIsNotNone(fresh.is_suppressed("cap1", "10.0.0.5", "9.9.9.9", 8443))

    def test_filter_splits_without_mutating(self):
        self.store.suppress("cap1", "10.0.0.5", "1.2.3.4", 443, reason="x", by="sam")
        rows = [dict(FINDING), {**FINDING, "id": "other", "server": "5.6.7.8"}]
        kept, dropped = self.store.filter(rows, sensor="cap1")
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["finding"]["server"], "1.2.3.4")
        self.assertEqual(len(rows), 2)

    def test_an_unknown_state_is_refused_rather_than_stored(self):
        case = self.store.open_case(FINDING)
        with self.assertRaises(ValueError):
            self.store.set_state(case.id, "probably-fine")

    def test_stats_count_states_and_scopes(self):
        case = self.store.open_case(FINDING)
        self.store.set_state(case.id, "benign", by="sam", reason="x", scope="host")
        stats = self.store.stats()
        self.assertEqual(stats["cases"], 1)
        self.assertEqual(stats["by_state"], {"benign": 1})
        self.assertEqual(stats["host_scoped"], 1)
