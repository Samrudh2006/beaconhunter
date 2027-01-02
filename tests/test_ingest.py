"""Posting a finished capture to a case queue, and what the command does when refused.

Each test runs the real command against a real local HTTP server, so what is asserted is the
process's exit code and its output. The token is set in the environment, as a user would,
and the tests check it appears in neither stream.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from beaconhunter.cli import main
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

TOKEN = "soc_ing_test-token-not-a-real-one"
REVISION = "b" * 40
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PCAP = os.path.join(ROOT, "examples", "sample-beacon.pcap")


class Recorder:
    def __init__(self, status=201, body=None):
        self.status = status
        self.body = body if body is not None else {"case_id": "case-1", "duplicate": False}
        self.requests = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                recorder.requests.append({
                    "authorization": self.headers.get("authorization"),
                    "body": json.loads(self.rfile.read(length) or b"{}"),
                })
                payload = json.dumps(recorder.body).encode()
                self.send_response(recorder.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d/api/ingest" % self.server.server_address[1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class PostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = mkcase()
        self.out = os.path.join(self.tmp, "capture.json")
        self.saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def analyze(self, url, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["analyze", PCAP, "--json", self.out, "--post", url,
                         "--post-revision", REVISION, *extra])
        return code, out.getvalue(), err.getvalue()

    def test_a_capture_the_queue_accepts_is_reported_and_exits_zero(self):
        with Recorder(201, {"case_id": "case-1", "duplicate": False}) as queue:
            os.environ["BEACONHUNTER_INGEST_TOKEN"] = TOKEN
            code, out, err = self.analyze(queue.url)
        self.assertEqual(code, 0, err)
        self.assertIn("posted to the queue: case case-1", out)
        sent = queue.requests[0]
        self.assertEqual(sent["authorization"], "Bearer " + TOKEN)
        body = sent["body"]
        self.assertEqual(body["engine"], "beaconhunter")
        self.assertEqual(body["revision"], REVISION)
        self.assertTrue(body["alert_id"].startswith("beaconhunter-"))
        self.assertEqual(body["title"], "BeaconHunter: sample-beacon.pcap")
        report = body["report"]
        # The report is the analysis itself: the counts the case list reads, and the
        # candidate the engine flagged.
        for key in ("packets_parsed", "flagged_beacons", "flagged_sessions", "flagged_dns"):
            self.assertIn(key, report)
        self.assertTrue(report["beacons"], "this capture carries a beacon")
        self.assertNotIn(TOKEN, out + err)

    def test_a_duplicate_post_says_so_and_does_not_claim_a_new_case(self):
        with Recorder(200, {"case_id": "case-1", "duplicate": True}) as queue:
            os.environ["BEACONHUNTER_INGEST_TOKEN"] = TOKEN
            code, out, err = self.analyze(queue.url)
        self.assertEqual(code, 0, err)
        self.assertIn("already in the queue: case case-1", out)
        self.assertNotIn("posted to the queue", out)

    def test_a_refused_post_fails_the_run_and_prints_the_queues_reason(self):
        detail = "A BeaconHunter alert needs beacons, sessions or dns_tunnels."
        with Recorder(422, {"detail": detail}) as queue:
            os.environ["BEACONHUNTER_INGEST_TOKEN"] = TOKEN
            code, out, err = self.analyze(queue.url)
        self.assertEqual(code, 3, "a refused post has to be visible in the exit code")
        self.assertIn(detail, err)
        self.assertNotIn("posted to the queue", out)
        self.assertNotIn(TOKEN, out + err)

    def test_no_token_means_no_post_and_a_clear_refusal(self):
        os.environ.pop("BEACONHUNTER_INGEST_TOKEN", None)
        with Recorder() as queue:
            code, out, err = self.analyze(queue.url)
        self.assertEqual(code, 2)
        self.assertIn("BEACONHUNTER_INGEST_TOKEN", err)
        self.assertEqual(queue.requests, [])

    def test_the_same_capture_twice_is_the_same_alert_id(self):
        from beaconhunter.ingest import capture_alert_id
        self.assertEqual(capture_alert_id(PCAP), capture_alert_id(PCAP))


if __name__ == "__main__":
    unittest.main()
