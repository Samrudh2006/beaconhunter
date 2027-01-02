"""The destination-class audit's published numbers must be re-derivable.

The README and docs/FALSE-POSITIVES.md say a public classification covers 1 of
5 false positives and 0 of 12 true positives on the 27-capture corpus. That claim
is only worth something if the committed audit output is what the committed
results produce, so this test re-runs it and compares.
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
        # One false positive sits inside a published CDN range on the wider corpus, and this
        # asserts the measured fact rather than the older claim of zero: 151.101.1.181:80 on the
        # Thursday CIC prefix is Fastly's anycast address, flagged on 32 plain-HTTP check-ins at
        # 1.4 KB each, where the browser-stack exclusion cannot fire because there is no ALPN.
        # The range list stays unapplied anyway, and docs/FALSE-POSITIVES.md states the price:
        # precision 0.706 as shipped against 0.750 if the list suppressed that finding.
        self.assertEqual(self.report["cdn_range"]["fp_in_cdn_range"], 1)
        self.assertEqual(self.report["cdn_range"]["tp_in_cdn_range"], 0)
        self.assertEqual(self.report["cdn_range"]["sources"], ["Fastly"])

    def test_peeringdb_content_class_separates_but_not_cleanly(self):
        # This test used to assert that the Content class held both sides; on the 25-capture
        # corpus it separated and the assertion became "no false positive". The wider corpus does
        # not support that: the class holds 5 of the 12 true positives and 1 of the 5 false
        # positives, the false one being 23.15.4.8:80 on the Thursday CIC prefix (Akamai, 17
        # check-ins at 159 bytes). So the class is asserted to separate in ratio, not perfectly,
        # and docs/FALSE-POSITIVES.md records the ratio instead of the clean claim.
        content = self.report["peeringdb"]["classes"]["Content"]
        self.assertGreater(content["tp"], 0)
        self.assertEqual(content["fp"], 1)
        self.assertGreater(content["tp"], content["fp"])

    def test_every_range_file_names_its_source_and_date(self):
        with open(os.path.join(ROOT, "data", "cdn-ranges.json")) as fh:
            blob = json.load(fh)
        self.assertTrue(blob["sources"])
        for source in blob["sources"]:
            self.assertIn("url", source)
            self.assertIn("fetched", source)


if __name__ == "__main__":
    unittest.main()
