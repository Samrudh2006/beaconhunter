"""Streaming ingest and per-host baselining, on shapes built by hand.

The batch engine is measured on a corpus; these two paths cannot be, because
a corpus is a file and the whole point is that no file is involved.  So they
are tested on synthetic traffic with known answers: a perfectly regular
check-in is a finding, an irregular one is not, a host's own history moves the
line it is judged by, and the state stays inside its stated bound.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from beaconhunter import baseline, live


def periodic(start=1000.0, count=12, interval=60.0, jitter=0.0):
    return [start + i * (interval + (jitter if i % 2 else -jitter)) for i in range(count)]


class HostBaselineTests(unittest.TestCase):
    def test_novelty_falls_as_a_host_repeats_a_destination(self):
        tracker = baseline.HostTracker()
        first = tracker.observe(host="10.0.0.5", server="203.0.113.9", port=443,
                                proto=6, start=1000.0)
        self.assertTrue(first.new_destination)
        self.assertEqual(first.novelty, 1.0)
        for i in range(1, 5):
            verdict = tracker.observe(host="10.0.0.5", server="203.0.113.9", port=443,
                                      proto=6, start=1000.0 + i * 60)
        self.assertFalse(verdict.new_destination)
        self.assertLess(verdict.novelty, first.novelty)
        self.assertEqual(verdict.prior_connections, 4)

    def test_a_host_without_history_uses_the_published_line(self):
        tracker = baseline.HostTracker()
        verdict = tracker.observe(host="10.0.0.5", server="203.0.113.9", port=443,
                                  proto=6, start=1000.0)
        self.assertEqual(verdict.threshold, baseline.GLOBAL_THRESHOLD)
        self.assertFalse(verdict.warm)

    def test_a_quiet_host_keeps_the_published_line(self):
        tracker = baseline.HostTracker()
        # A host whose own destinations all score low has no evidence that its
        # normal traffic is unusual, so its line stays where the published one
        # is: baselining raises the bar for a noisy host, it does not lower it.
        for i in range(baseline.WARMUP_CONNECTIONS + baseline.MIN_SCORED_DESTINATIONS):
            verdict = tracker.observe(host="10.0.0.5", server="198.51.100.%d" % i,
                                      port=443, proto=6, start=1000.0 + i)
            tracker.record_score(verdict, 10.0)
        verdict = tracker.observe(host="10.0.0.5", server="203.0.113.9", port=8443,
                                  proto=6, start=2000.0)
        self.assertFalse(verdict.warm)
        self.assertEqual(verdict.threshold, baseline.GLOBAL_THRESHOLD)
        self.assertIn("never contacted", " ".join(verdict.reasons))

    def test_a_host_line_never_drops_below_the_published_line(self):
        tracker = baseline.HostTracker()
        for i in range(baseline.WARMUP_CONNECTIONS + baseline.MIN_SCORED_DESTINATIONS):
            verdict = tracker.observe(host="10.0.0.5", server="198.51.100.%d" % i,
                                      port=443, proto=6, start=1000.0 + i)
            tracker.record_score(verdict, 0.0)
        verdict = tracker.observe(host="10.0.0.5", server="203.0.113.9", port=443,
                                  proto=6, start=3000.0)
        self.assertEqual(verdict.threshold, baseline.GLOBAL_THRESHOLD)

    def test_a_busy_host_raises_its_own_line(self):
        tracker = baseline.HostTracker()
        for i in range(baseline.WARMUP_CONNECTIONS + baseline.MIN_SCORED_DESTINATIONS):
            verdict = tracker.observe(host="10.0.0.5", server="198.51.100.%d" % i,
                                      port=443, proto=6, start=1000.0 + i)
            tracker.record_score(verdict, 90.0)
        verdict = tracker.observe(host="10.0.0.5", server="203.0.113.9", port=443,
                                  proto=6, start=3000.0)
        self.assertGreater(verdict.threshold, baseline.GLOBAL_THRESHOLD)

    def test_state_is_bounded_and_says_so(self):
        tracker = baseline.HostTracker(max_hosts=2, max_destinations=3, history=8)
        for host in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
            for dest in range(5):
                tracker.observe(host=host, server="198.51.100.%d" % dest, port=443,
                                proto=6, start=1000.0 + dest)
        stats = tracker.stats()
        self.assertLessEqual(stats["hosts"], 2)
        self.assertLessEqual(stats["destinations"], 2 * 3)
        self.assertEqual(stats["evicted_hosts"], 1)
        self.assertGreater(stats["bound_bytes"], 0)

    def test_the_history_per_destination_is_capped(self):
        tracker = baseline.HostTracker(history=4)
        for i in range(50):
            tracker.observe(host="10.0.0.5", server="203.0.113.9", port=443,
                            proto=6, start=1000.0 + i)
        state = tracker.hosts["10.0.0.5"]
        self.assertEqual(len(state.dests[("203.0.113.9", 443, 6)].starts), 4)


class LiveEngineTests(unittest.TestCase):
    def _feed_beacon(self, engine, host="10.0.0.5", server="203.0.113.9", port=443,
                     count=14, interval=60.0, jitter=0.0, start=1000.0):
        for ts in periodic(start=start, count=count, interval=interval, jitter=jitter):
            engine.feed_connection(live.Connection(
                client=host, server=server, port=port, proto=6,
                start=ts, end=ts + 0.4, client_bytes=220, server_bytes=180,
                packets=8, timestamps=(ts,), client_sizes=(220,)))

    def test_a_regular_check_in_becomes_a_finding_as_it_closes(self):
        engine = live.LiveEngine()
        self._feed_beacon(engine)
        self.assertTrue(engine.findings, "a 60s check-in every minute must be flagged")
        finding = engine.findings[-1]
        self.assertEqual(finding.server, "203.0.113.9")
        self.assertGreaterEqual(finding.score, finding.threshold)
        self.assertEqual(finding.sensor, "local")

    def test_irregular_traffic_is_not_a_finding(self):
        engine = live.LiveEngine()
        clock = 1000.0
        for gap in [3, 400, 12, 900, 60, 7, 1500, 30, 61, 5, 240, 90]:
            engine.feed_connection(live.Connection(
                client="10.0.0.5", server="203.0.113.9", port=443, proto=6,
                start=clock, end=clock + 0.4, client_bytes=220,
                server_bytes=180, packets=8, timestamps=(clock,)))
            clock += gap
        self.assertEqual(engine.findings, [])

    def test_a_finding_is_not_re_emitted_at_the_same_score(self):
        engine = live.LiveEngine()
        self._feed_beacon(engine, count=14)
        first = len(engine.findings)
        self._feed_beacon(engine, count=14, start=1000.0)
        self.assertGreaterEqual(len(engine.findings), first)
        self.assertLessEqual(len(engine.findings), first + 2)

    def test_stats_report_what_is_held(self):
        engine = live.LiveEngine()
        self._feed_beacon(engine)
        stats = engine.stats()
        self.assertEqual(stats["hosts"], 1)
        self.assertGreaterEqual(stats["connections"], 12)
        self.assertGreater(stats["state_bound_bytes"], 0)

    def test_zeek_tsv_becomes_connections_with_the_local_host_as_client(self):
        header = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\tconn_state\n"
        rows = "".join(
            "%.1f\tC%d\t10.0.0.5\t51000\t203.0.113.9\t443\ttcp\t0.4\t220\t180\t5\t3\tSF\n"
            % (1000.0 + i * 60, i) for i in range(12))
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write(header + rows)
            path = fh.name
        try:
            engine = live.LiveEngine(sensor="zeek-1")
            result = live.run_zeek(path, engine)
        finally:
            os.unlink(path)
        self.assertEqual(result["connections"], 12)
        self.assertTrue(engine.findings)
        self.assertEqual(engine.findings[0].sensor, "zeek-1")

    def test_zeek_json_lines_are_read_too(self):
        lines = [json.dumps({"ts": 1000.0 + i * 60, "uid": "C%d" % i,
                             "id.orig_h": "10.0.0.5", "id.orig_p": 51000,
                             "id.resp_h": "203.0.113.9", "id.resp_p": 443,
                             "proto": "tcp", "duration": 0.4, "orig_bytes": 220,
                             "resp_bytes": 180, "orig_pkts": 5, "resp_pkts": 3,
                             "conn_state": "SF"}) for i in range(12)]
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write("\n".join(lines) + "\n")
            path = fh.name
        try:
            engine = live.LiveEngine()
            live.run_zeek(path, engine)
        finally:
            os.unlink(path)
        self.assertTrue(engine.findings)

    def test_a_server_side_conn_record_is_oriented_to_the_local_host(self):
        conn = live.zeek_record_to_connection({
            "ts": "1000.0", "id.orig_h": "203.0.113.9", "id.orig_p": "443",
            "id.resp_h": "10.0.0.5", "id.resp_p": "51000", "proto": "tcp",
            "duration": "0.4", "orig_bytes": "180", "resp_bytes": "220",
            "orig_pkts": "3", "resp_pkts": "5"}, "zeek-1")
        self.assertEqual(conn.client, "10.0.0.5")
        self.assertEqual(conn.server, "203.0.113.9")
        self.assertEqual(conn.port, 443)

    def test_the_interface_source_fails_with_a_usable_message_where_it_cannot_run(self):
        try:
            source = live.InterfaceSource("lo")
        except RuntimeError as exc:
            self.assertIn("--zeek", str(exc))
        else:
            source.close()
            self.skipTest("AF_PACKET is available here, so there is no failure to check")


class MonitoredNetworkTests(unittest.TestCase):
    def test_only_hosts_inside_the_named_network_are_tracked(self):
        engine = live.LiveEngine(monitored=["10.0.0.0/24"])
        for ts in periodic(count=14):
            engine.feed_connection(live.Connection(
                client="8.8.4.4", server="203.0.113.9", port=443, proto=6,
                start=ts, end=ts + 0.4, client_bytes=200, server_bytes=100,
                packets=8, timestamps=(ts,)))
        self.assertEqual(engine.findings, [])
        self.assertEqual(engine.untracked, 14)
        self.assertEqual(engine.stats()["hosts"], 0)

    def test_a_host_inside_the_network_is_tracked_and_flagged(self):
        engine = live.LiveEngine(monitored=["10.0.0.0/24"])
        for ts in periodic(count=14):
            engine.feed_connection(live.Connection(
                client="10.0.0.5", server="203.0.113.9", port=443, proto=6,
                start=ts, end=ts + 0.4, client_bytes=200, server_bytes=100,
                packets=8, timestamps=(ts,)))
        self.assertTrue(engine.findings)
        self.assertEqual(engine.untracked, 0)

    def test_a_bare_address_is_read_as_a_single_host(self):
        engine = live.LiveEngine(monitored=["10.0.0.5"])
        self.assertEqual([str(n) for n in engine.monitored], ["10.0.0.5/32"])
