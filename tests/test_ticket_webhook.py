"""The ticket webhook: the queue receives exactly what the file holds, or the run fails.

The README's roadmap said a ticket export to a case system was missing. A Markdown file is for
a chat window; a queue needs the structured object, POSTed, with the run failing when it does
not land - a ticket that reached the disk and not the case system is a case nobody works.

Four rules, each tested against a real HTTP server on a loopback port:

* the body the receiver gets is byte-identical to the JSON written to --out, so the two cannot
  drift and a receiver can be read against the file;
* a 500 is a failed run, with the status printed;
* a connection that cannot be made is a failed run, not a silent success;
* nothing is posted when there is no finding to ticket.
"""

import http.server
import json
import os
import socket
import sys
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import cli, ticket as ticketmod  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class Receiver:
    """A loopback HTTP server that records what it was sent and answers with a chosen status."""

    def __init__(self, status=200):
        self.requests = []
        self.status = status
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                outer.requests.append({"path": self.path, "body": self.rfile.read(length),
                                       "content_type": self.headers.get("Content-Type")})
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d/cases" % self.port

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def dead_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def analysis_file(path, findings):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"file": "unit.pcap", "findings": findings}, fh)
    return path


def finding(score=88.0):
    return {"server": "203.0.113.9", "server_port": 443, "client": "10.0.0.5",
            "score": score, "threshold": 55.0, "detector": "beacon", "reasons": ["periodic"]}


def run(args):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


class TheQueueGetsWhatTheFileHolds(unittest.TestCase):
    def setUp(self):
        self.tmp = mkcase(prefix="ticket-")
        self.addCleanup(lambda: [os.remove(os.path.join(self.tmp, n)) for n in os.listdir(self.tmp)])
        self.json_path = analysis_file(os.path.join(self.tmp, "analysis.json"), [finding()])
        self.out = os.path.join(self.tmp, "ticket")

    def test_the_body_is_the_file_byte_for_byte(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        code, out, err = run(["ticket", "--json-path", self.json_path, "--format", "json",
                              "--out", self.out, "--webhook", receiver.url])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(receiver.requests), 1, "the ticket was not posted exactly once")
        sent = receiver.requests[0]
        self.assertEqual(sent["content_type"], "application/json")
        with open(self.out + ".json", "rb") as fh:
            on_disk = fh.read()
        self.assertEqual(sent["body"], on_disk,
                         "the queue received something other than the ticket on disk")
        self.assertIn("HTTP 200", out)

    def test_a_refused_post_is_a_failed_run(self):
        receiver = Receiver(status=500)
        self.addCleanup(receiver.close)
        code, out, err = run(["ticket", "--json-path", self.json_path, "--format", "json",
                              "--out", self.out, "--webhook", receiver.url])
        self.assertEqual(code, 1, "a refused webhook must not read as success")
        self.assertIn("HTTP 500", out)
        self.assertIn("the webhook refused it", err)

    def test_a_server_that_is_not_there_is_a_failed_run(self):
        url = "http://127.0.0.1:%d/cases" % dead_port()
        code, out, err = run(["ticket", "--json-path", self.json_path, "--format", "json",
                              "--out", self.out, "--webhook", url])
        self.assertEqual(code, 1)
        self.assertIn("the webhook refused it", err)
        self.assertIn("HTTP None", out)

    def test_nothing_is_posted_when_there_is_nothing_to_ticket(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        empty = analysis_file(os.path.join(self.tmp, "empty.json"), [])
        code, out, err = run(["ticket", "--json-path", empty, "--format", "json",
                              "--out", self.out, "--webhook", receiver.url])
        self.assertEqual(code, 2)
        self.assertEqual(receiver.requests, [], "a ticket was posted for an empty analysis")

    def test_the_local_files_are_still_written(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        code, _out, err = run(["ticket", "--json-path", self.json_path, "--format", "json",
                               "--out", self.out, "--webhook", receiver.url])
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(self.out + ".json"))


class TheBodyCanBeDeduped(unittest.TestCase):
    """A failed post is re-run by hand, so the body has to carry something stable."""

    def setUp(self):
        self.tmp = mkcase(prefix="ticket-id-")
        self.addCleanup(lambda: [os.remove(os.path.join(self.tmp, n)) for n in os.listdir(self.tmp)])
        self.json_path = analysis_file(os.path.join(self.tmp, "analysis.json"), [finding()])

    def posted_id(self, score=None):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        if score is not None:
            self.json_path = analysis_file(os.path.join(self.tmp, "analysis.json"), [finding(score)])
        code, _out, err = run(["ticket", "--json-path", self.json_path, "--format", "json",
                               "--out", os.path.join(self.tmp, "t"), "--webhook", receiver.url])
        self.assertEqual(code, 0, err)
        return json.loads(receiver.requests[0]["body"])["case_id"]

    def test_the_same_finding_carries_the_same_case_id_twice(self):
        self.assertEqual(self.posted_id(), self.posted_id())

    def test_the_case_id_survives_a_rescore(self):
        # The receiver dedupes on this. A score that moved would make the same case look new.
        self.assertEqual(self.posted_id(88.0), self.posted_id(91.5))

    def test_the_case_id_is_in_the_body_and_on_the_file(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        out = os.path.join(self.tmp, "t")
        run(["ticket", "--json-path", self.json_path, "--format", "json",
             "--out", out, "--webhook", receiver.url])
        with open(out + ".json", encoding="utf-8") as fh:
            on_disk = json.load(fh)
        self.assertEqual(json.loads(receiver.requests[0]["body"])["case_id"], on_disk["case_id"])


class ThePosterItself(unittest.TestCase):
    def test_a_connection_failure_returns_a_result_rather_than_raising(self):
        posted = ticketmod.post_webhook(b'{"id": "x"}', "http://127.0.0.1:%d/none" % dead_port(), timeout=2)
        self.assertFalse(posted["ok"])
        self.assertIsNone(posted["status"])
        self.assertTrue(posted["error"])

    def test_the_reported_size_is_the_body_size(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        posted = ticketmod.post_webhook(b'{"id": "x"}', receiver.url)
        self.assertTrue(posted["ok"])
        self.assertEqual(posted["bytes"], len(receiver.requests[0]["body"]))


if __name__ == "__main__":
    unittest.main()
