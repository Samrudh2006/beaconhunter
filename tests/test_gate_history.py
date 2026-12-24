"""The precision gate may only move when someone records why.

tests/regression/gate.json holds the minimum published metrics, and a change that
lowers one is exactly what the gate exists to catch. Growing the corpus can lower
them honestly - a new capture brings findings the corpus did not contain - so the
floor has to be able to move. What must not happen is the floor drifting to
whatever the code now produces.

So the gate is an equality here: the measured value must equal the recorded
minimum, and a movement means the file was edited on purpose. gate.json carries a
`history` list, and this test fails if the newest entry does not describe the
values the file now holds.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests.regression import gate as gatemod  # noqa: E402


class GateHistoryTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "tests", "regression", "gate.json"), encoding="utf-8") as fh:
            self.gate = json.load(fh)
        self.current = gatemod.compute(os.path.join(ROOT, "results", "captures"),
                                       os.path.join(ROOT, "data", "manifest.json"))

    def test_the_recorded_minimum_is_the_measured_value(self):
        for key, minimum in self.gate["minimum"].items():
            self.assertAlmostEqual(self.current[key], minimum, places=3,
                                   msg="%s is %.3f measured but %.3f recorded in gate.json; "
                                       "if the movement is intended, update the file and its history"
                                       % (key, self.current[key], minimum))

    def test_the_newest_history_entry_matches_the_file(self):
        self.assertTrue(self.gate.get("history"), "gate.json must record why its floor is where it is")
        newest = self.gate["history"][-1]
        for key, value in newest["after"].items():
            self.assertAlmostEqual(self.gate["minimum"][key], value, places=3,
                                   msg="the newest history entry says %s is %.3f, gate.json says %.3f"
                                       % (key, value, self.gate["minimum"][key]))
        self.assertIn("published", newest, "a moved floor has to say where the number was published")


if __name__ == "__main__":
    unittest.main()
