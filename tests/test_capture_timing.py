"""A capture reports where its own time went.

The corpus profile in results/profile.json says the detectors are the cheapest
part of a run and turning bytes into packets and packets into flows is the rest.
That is a fact about the corpus. This is the same split measured on the file in
front of the analyst, which is the number they can act on.

ingest is reading, decoding and the flow table; scoring is everything after it.
The two have to add up to the total, or the split is telling a story about the
code rather than about the run.
"""

import os
import unittest

from beaconhunter import analyze

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


class CaptureTimingTests(unittest.TestCase):
    def test_a_capture_reports_ingest_and_scoring(self):
        result = analyze.analyze_capture(os.path.join(FIXTURES, "beacon-with-handshake.pcap"))
        timing = result["timing"]
        self.assertIn("ingest_s", timing)
        self.assertIn("scoring_s", timing)
        self.assertIn("total_s", timing)
        self.assertGreater(timing["total_s"], 0.0)
        self.assertLessEqual(abs(timing["ingest_s"] + timing["scoring_s"] - timing["total_s"]), 0.01)

    def test_the_committed_corpus_results_carry_the_split(self):
        # The console reads this field off the pre-analysed captures too, so a
        # result file without it would show a visitor nothing for those.
        import json
        path = os.path.join(ROOT, "results", "captures", "elastic-dns-tunnel-iodine.json")
        with open(path, encoding="utf-8") as fh:
            committed = json.load(fh)
        self.assertIn("timing", committed)
        self.assertGreater(committed["timing"]["total_s"], 0.0)


if __name__ == "__main__":
    unittest.main()


class CoverageTests(unittest.TestCase):
    """The coverage block is what makes an empty ranking an answer.

    It has to be on every result, count destinations rather than scoring rows,
    and say what the tool could not see - the no-handshake capture has 65 flows
    and nothing scored, and both numbers belong in the answer.
    """

    def test_a_capture_reports_what_was_and_was_not_scored(self):
        from beaconhunter import analyze
        fixtures = os.path.join(ROOT, "tests", "fixtures")
        table = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
        result = analyze.analyze_capture(os.path.join(fixtures, "beacon-named-popular.pcap"),
                                        popular_domains=table)
        coverage = result["coverage"]
        self.assertEqual(coverage["flows"], 65)
        self.assertEqual(coverage["candidates_scored"], 1)
        self.assertEqual(coverage["candidates_discounted"], 1)
        self.assertEqual(coverage["tcp_flows_with_handshake"], 65)

    def test_a_capture_with_no_handshake_says_it_could_not_build_sessions(self):
        from beaconhunter import analyze
        fixtures = os.path.join(ROOT, "tests", "fixtures")
        result = analyze.analyze_capture(os.path.join(fixtures, "beacon-no-handshake.pcap"))
        coverage = result["coverage"]
        self.assertEqual(coverage["flows"], 65)
        self.assertEqual(coverage["tcp_flows_with_handshake"], 0)
        self.assertEqual(coverage["candidates_scored"], 0)
        self.assertEqual(coverage["sessions_built"], 0)


class FrameAccountingTests(unittest.TestCase):
    """Frames the engine could not read are counted, not dropped quietly.

    A capture where a fifth of the frames were unreadable has to be
    distinguishable from one where they were all read; these are the invariants
    the count has to keep.
    """

    def test_the_frame_counts_add_up_on_a_committed_capture(self):
        import json
        path = os.path.join(ROOT, "results", "captures", "mta-2026-12-10-downthedrain.json")
        with open(path, encoding="utf-8") as fh:
            coverage = json.load(fh)["coverage"]
        self.assertEqual(coverage["frames"], coverage["frames_parsed"] + coverage["frames_skipped"])
        self.assertEqual(coverage["frames_skipped"], sum(coverage["skipped_by_reason"].values()))

    def test_a_capture_with_unreadable_frames_names_why(self):
        import json
        path = os.path.join(ROOT, "results", "captures", "mta-2026-12-10-downthedrain.json")
        with open(path, encoding="utf-8") as fh:
            coverage = json.load(fh)["coverage"]
        self.assertGreater(coverage["frames_skipped"], 0)
        # The reason has to be one of the names the engine can actually give, and the
        # count has to add up. Asserting one particular word made this test break the
        # day the labels got more specific - which is the direction they should move.
        known = {"arp", "icmp", "llc_snap", "not_ip", "not_ipv4", "not_ipv6", "fragment",
                 "not_tcp_or_udp", "truncated_header", "malformed_header", "unreadable_link"}
        reasons = set(coverage["skipped_by_reason"])
        self.assertTrue(reasons, "a capture with skipped frames must name why")
        self.assertLessEqual(reasons, known, "unknown skip reason: %s" % (reasons - known))


class UnanalysableFileTests(unittest.TestCase):
    """A file that is not a capture has to fail as a file, not as a capture.

    The console used to report an engine load failure for this case and fall back
    to the empty state, which reads as "nothing to see". The engine's message is
    what the page shows, so it has to be a sentence about the file.
    """

    def test_a_file_that_is_not_a_capture_says_so(self):
        import os
        import tempfile
        from beaconhunter import analyze
        from beaconhunter.pcap import PcapError
        handle, path = tempfile.mkstemp(suffix=".pcap")
        os.close(handle)
        with open(path, "wb") as fh:
            fh.write(b"this is not a capture\n")
        try:
            with self.assertRaises(PcapError) as caught:
                analyze.analyze_capture(path)
            self.assertIn("not a pcap", str(caught.exception))
        finally:
            os.unlink(path)
