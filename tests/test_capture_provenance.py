"""A committed capture result has to say what produced it.

Found by comparing a fresh `analyze_capture` run against
results/captures/cic-ids2017-monday-prefix.json and getting flagged_beacons 40 against the
committed 7. Nothing was wrong with the code: the committed file was produced with the
popular-domain and ASN tables loaded, which discount scores, and a bare call loads neither.
The two runs were never comparable, and the file could not say so.

So the writer records the conditions: which tables were loaded, with their own digests, the
call shape, and the capture's sha256. This holds the writer to that. The committed corpus
files carry the block after the next `beaconhunter eval`; until then they are legacy and this
test only requires that any block present is correct.
"""

import glob
import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import evaluate  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
FIXTURE = "beacon-with-handshake.pcap"


def run_eval(tmp, require_intel=False):
    manifest = {"captures": [{"id": "fixture", "file": FIXTURE, "kind": "malware"}]}
    path = os.path.join(tmp, "manifest.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    evaluate.run(path, FIXTURES, tmp,
                 popular_path=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"),
                 asn_path=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"),
                 require_intel=require_intel)
    with open(os.path.join(tmp, "captures", "fixture.json"), encoding="utf-8") as fh:
        return json.load(fh)


class TheWriterRecordsTheConditions(unittest.TestCase):
    def setUp(self):
        self.tmp = mkcase(prefix="prov-")
        self.addCleanup(lambda: [os.remove(os.path.join(dp, f)) for dp, _d, fs in os.walk(self.tmp) for f in fs])
        self.result = run_eval(self.tmp)

    def test_the_block_names_the_call_the_tables_and_the_capture(self):
        prov = self.result["provenance"]
        self.assertEqual(prov["produced_by"], "python -m beaconhunter eval")
        self.assertEqual(sorted(prov["intel"]), ["asn", "ja3", "popular"])
        self.assertIn("popular_domains_loaded", prov["call"])
        self.assertIn("asn_lookup_loaded", prov["call"])

    def test_the_capture_digest_is_the_capture_on_disk(self):
        with open(os.path.join(FIXTURES, FIXTURE), "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(self.result["provenance"]["capture_sha256"], digest)

    def test_the_call_block_says_whether_the_tables_were_loaded(self):
        call = self.result["provenance"]["call"]
        self.assertGreater(call["popular_domains_loaded"], 1000,
                           "the run loaded a table but does not say how big it was")
        self.assertTrue(call["asn_lookup_loaded"])


class TheCommittedCorpus(unittest.TestCase):
    def test_every_committed_result_carries_its_provenance(self):
        # The tolerance for files written before the block existed is gone: the corpus has
        # been re-scored, so a file without provenance is now a file that was written by
        # something other than `beaconhunter eval`, which is the thing worth failing on.
        paths = sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json")))
        # Derived, not typed: the corpus size is a measured value, and a test that carries its
        # own copy of it fails on the next capture for a reason that is not a defect.
        with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
            expected = len(json.load(fh)["captures"])
        self.assertEqual(len(paths), expected,
                         "the committed corpus is %d captures" % expected)
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh) or {}
            prov = data.get("provenance")
            self.assertTrue(prov, "%s carries no provenance" % os.path.basename(path))
            self.assertEqual(prov["produced_by"], "python -m beaconhunter eval")
            self.assertIn("capture_sha256", prov)
            self.assertIn("call", prov)
            self.assertIn("intel", prov)


if __name__ == "__main__":
    unittest.main()
