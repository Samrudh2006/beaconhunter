"""The README's two fingerprint limits, recomputed from the committed results.

* "JA3 is fragile on its own": 20 distinct JA3s from 161 ClientHellos in the 5.3-hour
  NetSupport capture, against 9 JA4s for the same traffic.
* "One JA3 can hide several JA4s": DowntheDRAIN has 3 distinct JA4s behind 2 JA3s, and the
  2026-01-22 Remcos capture has 8 behind 40.

Those are counts on a page, which is exactly the kind of sentence that survives the data
moving underneath it. So they are recomputed here from `results/quic.json` and from the
per-capture results it summarises, and the two have to agree: the summary is derived, and a
summary that was typed rather than computed is the failure this catches.
"""

import glob
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def summary():
    with open(os.path.join(ROOT, "results", "quic.json"), encoding="utf-8") as fh:
        return json.load(fh)


def capture_result(capture_id):
    with open(os.path.join(ROOT, "results", "captures", capture_id + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


def row(data, capture_id):
    for entry in data["captures"]:
        if entry["id"] == capture_id:
            return entry
    raise AssertionError("results/quic.json has no row for %s" % capture_id)


class TheSummaryIsDerivedTests(unittest.TestCase):
    def test_every_row_matches_the_capture_it_summarises(self):
        data = summary()
        self.assertGreaterEqual(len(data["captures"]), 24)
        checked = 0
        for entry in data["captures"]:
            result = capture_result(entry["id"])
            self.assertEqual(entry["ja3_distinct"], len(result.get("ja3") or []),
                             "%s: ja3_distinct is not what the capture counted" % entry["id"])
            self.assertEqual(entry["ja4_distinct"], len(result.get("ja4") or []),
                             "%s: ja4_distinct is not what the capture counted" % entry["id"])
            self.assertEqual(entry["client_hellos"], sum(x.get("count", 0) for x in result.get("ja3") or []),
                             "%s: client_hellos is not the sum of the JA3 counts" % entry["id"])
            checked += 1
        self.assertEqual(checked, len(data["captures"]))

    def test_the_totals_are_the_sum_of_the_rows(self):
        data = summary()
        self.assertEqual(data["totals"]["ja4_distinct_summed"],
                         sum(r["ja4_distinct"] for r in data["captures"]))
        self.assertEqual(data["totals"]["ja3s_distinct_summed"],
                         sum(r["ja3s_distinct"] for r in data["captures"]))


class Ja3IsFragileOnItsOwnTests(unittest.TestCase):
    def test_the_five_hour_netsupport_capture_has_the_numbers_the_page_states(self):
        data = summary()
        long_ones = [r for r in data["captures"]
                     if "netsupport" in r["id"] and capture_result(r["id"]).get("duration_s", 0) >= 5 * 3600]
        self.assertEqual(len(long_ones), 1, "the 5.3-hour NetSupport capture is not identifiable")
        entry = long_ones[0]
        self.assertEqual(entry["client_hellos"], 161)
        self.assertEqual(entry["ja3_distinct"], 20)
        self.assertEqual(entry["ja4_distinct"], 9)
        self.assertGreater(entry["ja3_distinct"], entry["ja4_distinct"],
                           "the limit is that one browser yields many JA3s and few JA4s")

    def test_the_page_states_those_numbers(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            page = fh.read()
        for claim in ("20 distinct values in the 5.3-hour NetSupport capture",
                      "from 161 ClientHellos", "JA4, which sorts the lists before hashing, gives 9"):
            self.assertIn(claim, page, "the page no longer states: %s" % claim)


class OneJa3HidesSeveralJa4sTests(unittest.TestCase):
    def test_downthedrain_has_three_ja4s_behind_two_ja3s(self):
        data = summary()
        hits = [r for r in data["captures"] if r["ja4_distinct"] == 3 and r["ja3_distinct"] == 2]
        self.assertEqual(len(hits), 1, "the capture the page describes is not the only one of its shape")
        self.assertIn("downthedrain", hits[0]["id"])

    def test_the_remcos_capture_has_eight_ja4s_behind_forty_ja3s(self):
        entry = row(summary(), "mta-2026-01-22-remcos")
        self.assertEqual((entry["ja4_distinct"], entry["ja3_distinct"]), (8, 40))

    def test_the_ja4_table_is_its_own_table_and_not_a_column_of_ja3(self):
        # The failure the limit is about: counting JA4s per JA3 drops the ones that share a
        # JA3. A capture whose JA4 count exceeds its JA3 count cannot be produced by that
        # mistake, so at least one such capture has to exist in the committed results.
        data = summary()
        self.assertTrue([r for r in data["captures"] if r["ja4_distinct"] > r["ja3_distinct"]],
                        "no capture has more JA4s than JA3s, so nothing proves the counting changed")

    def test_every_ja4_row_carries_the_ja3_it_came_from(self):
        checked = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
            with open(path, encoding="utf-8") as fh:
                result = json.load(fh) or {}
            for entry in result.get("ja4") or []:
                checked += 1
                self.assertIn("ja3", entry, "%s has a JA4 with no JA3 beside it" % os.path.basename(path))
        self.assertGreater(checked, 100, "no JA4 row was examined")


if __name__ == "__main__":
    unittest.main()
