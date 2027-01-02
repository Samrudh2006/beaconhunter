"""A regeneration may not overwrite more than it regenerates.

On 2027-01-02 a bench run wrote results/bench.json without the "hosts" array the previous record
carried, and the throughput range the page publishes - two hosts, one of them never calibrated -
silently became a single host wearing a range's name. The record's own fields are the floor: a
field this run cannot measure is carried forward with a note that says so, never dropped.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, ROOT)

import bench  # noqa: E402


class LostFields(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "bench.json")

    def test_a_field_the_previous_record_had_is_reported(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump({"totals": {}, "hosts": [{"median_seconds": 17.37}]}, handle)
        self.assertEqual(bench.lost_fields(self.path, {"totals": {}}), ["hosts"])

    def test_a_run_that_produces_every_field_is_allowed(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump({"totals": {}, "hosts": []}, handle)
        self.assertEqual(bench.lost_fields(self.path, {"totals": {}, "hosts": []}), [])

    def test_a_new_record_writes_into_an_empty_slot(self):
        self.assertEqual(bench.lost_fields(self.path, {"totals": {}}), [])


if __name__ == "__main__":
    unittest.main()
