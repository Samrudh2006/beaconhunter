"""The destination-class audit's published numbers must be re-derivable.

The README and docs/FALSE-POSITIVES.md say a public classification covers 1 of
13 false positives and 0 of 9 true positives. That claim is only worth something
if the committed audit output is what the committed results produce, so this
test re-runs it and compares.
"""

import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _audit_module():
    spec = importlib.util.spec_from_file_location(
        "destination_class_audit", os.path.join(ROOT, "scripts", "destination_class_audit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DestinationClassAuditTests(unittest.TestCase):
    def setUp(self):
        self.module = _audit_module()
        self.report = self.module.audit()

    def test_the_committed_output_is_what_the_audit_produces(self):
        with open(os.path.join(ROOT, "results", "destination_class_audit.json")) as fh:
            committed = json.load(fh)
        self.assertEqual(committed["cdn_range"], self.report["cdn_range"])
        self.assertEqual(committed["peeringdb"], self.report["peeringdb"])

    def test_the_published_counts_are_the_measured_ones(self):
        # Re-baselined on 1 January after the precision fix: the audit counts 10 true and 2
        # false positives, and the two remaining false positives are both inside malware captures.
        # Derived from the published evaluation rather than typed: the audit counts the flags the
        # corpus carries, so a detector change that moves them must not fail this test for a
        # reason that is not a defect.
        with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
            thresholds = json.load(fh)["thresholds"]
        published = next(t for t in thresholds if t["threshold"] == 55)
        self.assertEqual(self.report["counts"].get("tp"), published["tp"])
        self.assertEqual(self.report["counts"].get("fp"), published["fp"])
        # No false positive sits in a published CDN range any more, which is the result the
        # argument in docs/FALSE-POSITIVES.md now records rather than a breakage.
        self.assertEqual(self.report["cdn_range"]["fp_in_cdn_range"], 0)
        self.assertEqual(self.report["cdn_range"]["tp_in_cdn_range"], 0)

    def test_peeringdb_content_class_now_separates_cleanly(self):
        # This test used to assert that the Content class held both sides, and its comment said
        # that if it ever separated cleanly the exclusion decision would change and the page would
        # have to be re-read. It has separated: after the precision fix the class holds true
        # positives and no false positive at all, and docs/FALSE-POSITIVES.md now says so. The
        # assertion is kept in the direction that still means something - the class is populated,
        # and it holds no false positive - so a change back is still a signal.
        content = self.report["peeringdb"]["classes"]["Content"]
        self.assertGreater(content["tp"], 0)
        self.assertEqual(content["fp"], 0)

    def test_every_range_file_names_its_source_and_date(self):
        with open(os.path.join(ROOT, "data", "cdn-ranges.json")) as fh:
            blob = json.load(fh)
        self.assertTrue(blob["sources"])
        for source in blob["sources"]:
            self.assertIn("url", source)
            self.assertIn("fetched", source)


if __name__ == "__main__":
    unittest.main()
