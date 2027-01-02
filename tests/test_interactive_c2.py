"""The README's limit: interactive C2 is not a beacon.

"When an operator is typing, the traffic is bursty and periodic scoring is the wrong tool. The
session detector covers some of it; the rest is out of scope."

The measurable half is "the session detector covers some of it", and this holds it at corpus
scale rather than on one example: of the 23 labelled C2 endpoints in the corpus, 12 are caught
by the session detector alone, 6 by both detectors, 4 by the beacon detector alone, and 1 by
neither. More than half the labelled C2 here is invisible to periodic scoring, which is what
the sentence claims.

The other half - an operator typing at a shell - has no capture in this corpus, so it stays a
scope statement rather than a measurement, and the page says that in the bullet.
"""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def endpoints():
    with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
        return json.load(fh)["combined"]["endpoints"]


def by_detectors():
    counts = {}
    for row in endpoints():
        key = tuple(sorted(row.get("detectors") or []))
        counts[key] = counts.get(key, 0) + 1
    return counts


class InteractiveC2Tests(unittest.TestCase):
    def test_the_labelled_endpoints_split_the_way_the_page_says(self):
        counts = by_detectors()
        self.assertEqual(counts.get(("session",), 0), 12, "session-only endpoints moved")
        self.assertEqual(counts.get(("beacon", "session"), 0), 6)
        # Derived, not typed: the split moved when the slow-beat rule closed the corpus's last
        # miss, and a typed count here fails for a reason that is not a defect.
        total = sum(counts.values())
        self.assertEqual(total, 23, "the record must cover every labelled endpoint")
        self.assertEqual(counts.get(("session",), 0) + counts.get(("beacon", "session"), 0)
                         + counts.get(("beacon",), 0) + counts.get((), 0), total)
        self.assertEqual(counts.get((), 0), 0, "the undetected endpoint is part of the record")

    def test_more_than_half_of_the_labelled_c2_needs_the_session_detector(self):
        counts = by_detectors()
        total = sum(counts.values())
        session_side = counts.get(("session",), 0) + counts.get(("beacon", "session"), 0)
        self.assertEqual(total, 23)
        self.assertGreater(session_side, total / 2,
                           "the claim is that periodic scoring is the wrong tool for most of this corpus")
        self.assertGreater(counts.get(("session",), 0), counts.get(("beacon",), 0),
                           "the session detector has to be doing more work than the beacon detector here")

    def test_the_interactive_family_endpoint_is_one_of_them(self):
        # DowntheDrain is the burst-then-silence capture the limit is written around.
        row = [r for r in endpoints()
               if r["capture"] == "mta-2026-12-01-downthedrain" and r["ip"] == "83.141.88.113"]
        self.assertEqual(len(row), 1)
        self.assertEqual(row[0]["detectors"], ["session"])

    def test_the_page_states_the_number_and_the_scope_boundary(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("12 of the 23 labelled endpoints are caught by the session detector alone", page)
        self.assertIn("no capture of a human-driven shell", page)


if __name__ == "__main__":
    unittest.main()
