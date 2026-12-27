"""The result must be a function of the bytes the visitor supplied.

A detector whose console shows a stored answer for a known file looks identical
to one that computes, until you hand it a file it has never seen.  These tests
hold the property the console rests on, at the layer the console uses:

* two different captures score differently, so the numbers are read from the
  packets rather than from a table of published results;
* the same bytes under a different name score identically, so nothing in the
  path selects a result by file name;
* the browser worker calls the analyser on the uploaded bytes instead of
  fetching a stored result for the file it was given.
"""

import json
import os
import shutil
import tempfile
import unittest

from beaconhunter import analyze, cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "beaconhunter", "web")
BEACON = os.path.join(ROOT, "examples", "sample-beacon.pcap")
TUNNEL = os.path.join(ROOT, "docs", "demo", "captures", "dns-tunnel-iodine.pcap")


def score(path):
    return analyze.analyze_capture(path, min_score=45.0)


def shape(result):
    """What a visitor reads: the counts, the hosts, and the findings ranked."""
    findings = []
    for kind, key in (("beacon", "beacons"), ("session", "sessions"), ("dns", "dns_tunnels")):
        for row in result.get(key, []):
            findings.append((kind, row.get("server"), row.get("server_port"), row.get("score")))
    return {
        "packets": result["packets_parsed"],
        "flows": result["flows"],
        "hosts": tuple(sorted(result["monitored_hosts"])),
        "findings": sorted(findings, key=lambda row: (-(row[3] or 0), row[0])),
    }


class OwnInputTests(unittest.TestCase):
    def test_two_different_captures_do_not_score_the_same(self):
        first, second = shape(score(BEACON)), shape(score(TUNNEL))
        self.assertNotEqual(first["packets"], second["packets"])
        self.assertNotEqual(first["flows"], second["flows"])
        self.assertNotEqual(first["findings"], second["findings"])
        # The two captures are also different kinds of finding, not one score
        # with a different number beside it.
        self.assertEqual(first["findings"][0][0], "beacon")
        self.assertEqual(second["findings"][0][0], "dns")

    def test_the_same_bytes_under_another_name_score_the_same(self):
        with tempfile.TemporaryDirectory() as tmp:
            renamed = os.path.join(tmp, "capture-from-the-visitor.pcap")
            shutil.copyfile(BEACON, renamed)
            self.assertEqual(shape(score(BEACON)), shape(score(renamed)))

    def test_an_unreadable_file_ends_in_an_error_rather_than_a_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = os.path.join(tmp, "not-a-capture.pcap")
            with open(junk, "wb") as fh:
                fh.write(b"this is not a packet capture" * 40)
            with self.assertRaises(Exception):
                score(junk)

    def test_the_worker_scores_the_uploaded_bytes(self):
        # The worker has to hand the file it was given to the analyser.  A
        # lookup keyed on the file name would need the corpus beside it, and
        # the bundle the page ships carries no captures.
        worker = open(os.path.join(WEB, "engine.worker.js"), encoding="utf-8").read()
        self.assertIn("analyze_capture", worker)
        self.assertIn("writeFile", worker)
        for stored in ("index.json", "captures/", "/api/"):
            self.assertNotIn(stored, worker,
                             "the worker must not fetch a stored result (%s)" % stored)

    def test_the_page_keeps_its_pre_analysed_corpus_label(self):
        page = open(os.path.join(WEB, "index.html"), encoding="utf-8").read()
        self.assertIn("pre-analysed", page)
        self.assertIn("stored-badge", page)


if __name__ == "__main__":
    unittest.main()
