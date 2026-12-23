"""The scale paragraph has to agree with the file it describes.

The README states a worst-case bound next to a measured peak, and the two are
far apart. The gap is only honest if the paragraph says why, in numbers a reader
can check against results/scale.json. This recomputes them from that file, so a
re-run that changes the fill also changes the sentence or fails the build.
"""
import json
import os
import unittest

from beaconhunter.baseline import state_held_bytes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCALE = os.path.join(ROOT, "results", "scale.json")
README = os.path.join(ROOT, "README.md")


class ScaleParagraph(unittest.TestCase):
    def setUp(self):
        with open(SCALE, "r", encoding="utf-8") as handle:
            self.scale = json.load(handle)
        with open(README, "r", encoding="utf-8") as handle:
            self.readme = handle.read()

    def fullest(self):
        """The scenario whose state came closest to the ceiling."""
        return max(self.scale["files"],
                   key=lambda f: state_held_bytes(f["state"]["hosts"], f["state"]["destinations"],
                                                  self.scale["state_bound"]["history_per_destination"]))

    def test_the_tracker_reports_what_it_holds_next_to_the_bound(self):
        from beaconhunter.baseline import HostTracker

        tracker = HostTracker(max_hosts=8, max_destinations=4, history=16)
        tracker.observe(host="10.0.0.1", server="1.1.1.1", port=443, proto=6,
                        start=1.0, timestamps=[1.0], sizes=[100])
        stats = tracker.stats()
        self.assertIn("held_bytes", stats)
        self.assertLess(stats["held_bytes"], stats["bound_bytes"])

    def test_the_held_figure_is_far_below_the_ceiling_and_the_paragraph_says_so(self):
        entry = self.fullest()
        bound = self.scale["state_bound"]["bound_bytes"]
        held = state_held_bytes(entry["state"]["hosts"], entry["state"]["destinations"],
                                self.scale["state_bound"]["history_per_destination"])
        self.assertLess(held * 10, bound, "the paragraph's premise no longer holds")
        self.assertIn("%.1f MB of state" % (held / 1e6), self.readme)
        self.assertIn("%.1f%% of the ceiling" % (100.0 * held / bound), self.readme)

    def test_the_paragraph_states_the_occupancy_that_explains_the_gap(self):
        entry = self.fullest()
        per_host = entry["state"]["destinations"] / entry["state"]["hosts"]
        self.assertIn("%.1f destinations per host" % per_host, self.readme)
        evicted = "{:,}".format(entry["state"]["evicted_hosts"]).replace(",", " ")
        self.assertIn(evicted + " hosts", self.readme)


if __name__ == "__main__":
    unittest.main()
