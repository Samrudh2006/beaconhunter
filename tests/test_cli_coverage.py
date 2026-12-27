"""The terminal has to show the net, not only the ranking.

The console has printed a coverage block since the empty-ranking work; the CLI did
not, so a capture with 72,710 frames the engine never scored printed one line
reading "628761 packets" and nothing else. These tests pin the CLI to the same
facts, and to the sentence that keeps a quiet capture from reading as a clean one.
"""

from __future__ import annotations

import contextlib
import io
import unittest

from beaconhunter import cli


def capture(**coverage):
    base = {
        "file": "example.pcap",
        "sha256": "0" * 64,
        "duration_s": 600.0,
        "size_bytes": 1e6,
        "packets_total": 1000,
        "packets_parsed": 900,
        "flows": 20,
        "monitored_hosts": ["10.0.0.5"],
        "beacons": [],
        "sessions": [],
        "dns_tunnels": [],
        "coverage": {
            "flows": 20,
            "tcp_flows": 18,
            "udp_flows": 2,
            "tcp_flows_with_handshake": 18,
            "candidates_scored": 0,
            "candidates_discounted": 0,
            "sessions_built": 0,
            "dns_queries": 0,
            "quic_unparsed": 0,
            "frames": 1000,
            "frames_parsed": 900,
            "frames_skipped": 100,
            "skipped_by_reason": {"not_tcp_or_udp": 98, "fragment": 2},
        },
    }
    base["coverage"].update(coverage)
    return base


def printed(result, min_score=55.0):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli._print_capture(result, min_score)
    return out.getvalue()


class CoverageInTheTerminal(unittest.TestCase):
    def test_frames_not_scored_are_named_with_their_reasons(self):
        text = printed(capture())
        self.assertIn("100 of 1,000 frames not scored", text)
        self.assertIn("98 not TCP or UDP", text)
        self.assertIn("2 fragment", text)
        # The number is read from the coverage block, never recomputed from the
        # packet totals: a second arithmetic path is a second answer.
        self.assertIn("100 of 2,000 frames not scored",
                      printed(capture(frames_skipped=100, frames=2000,
                                      skipped_by_reason={"not_tcp_or_udp": 100})))

    def test_a_quiet_capture_does_not_read_as_a_clean_one(self):
        text = printed(capture())
        self.assertIn("no finding above the threshold", text)
        self.assertIn("nothing here says this capture is clean", text)

    def test_the_sentence_is_absent_when_there_is_a_finding(self):
        result = capture(candidates_scored=52, candidates_discounted=47)
        result["beacons"] = [{"score": 78.1, "client": "10.0.0.5", "server": "194.67.193.206",
                              "server_port": 59619, "method": "reconnect", "events": 15,
                              "interval_median": 130.7, "jitter_pct": 0.0, "tier": "high"}]
        text = printed(result)
        self.assertIn("beacons (1 of 52 candidate destinations at or above 55.0)", text)
        self.assertNotIn("nothing here says this capture is clean", text)

    def test_zero_candidates_is_stated_rather_than_omitted(self):
        text = printed(capture(candidates_scored=0, frames_skipped=0, skipped_by_reason={}))
        self.assertIn("0 destinations scored as check-in candidates", text)
        self.assertNotIn("frames not scored", text)

    def test_no_handshake_is_named_as_the_reason_no_session_exists(self):
        text = printed(capture(tcp_flows_with_handshake=0, tcp_flows=18))
        self.assertIn("no TCP handshake, so no session could be built", text)

    def test_a_result_without_a_coverage_block_does_not_crash_or_lie(self):
        result = capture()
        del result["coverage"]
        text = printed(result)
        self.assertIn("no finding above the threshold", text)

    def test_markdown_report_carries_the_same_fact(self):
        text = cli.render_markdown([capture()])
        self.assertIn("100 of 1,000 frames not scored", text)
        self.assertIn("nothing here says this capture is clean", text)


if __name__ == "__main__":
    unittest.main()
