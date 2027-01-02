"""The console's case API: the same store the CLI reads, over HTTP."""

from __future__ import annotations

import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from beaconhunter import triage
from beaconhunter.web import server
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class CaseApiTests(unittest.TestCase):
    def setUp(self):
        self.directory = mkcase(prefix="bh-api-")
        self.path = os.path.join(self.directory, "cases.json")
        self.store = triage.Store(self.path)
        handler = server.make_handler("results", ({}, {}, None), cases_path=self.path)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.shutdown)

    def _url(self, path: str) -> str:
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def _post(self, path: str, payload: dict):
        request = urllib.request.Request(self._url(path), data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
        return json.load(urllib.request.urlopen(request))

    def test_listing_is_empty_before_any_decision(self):
        body = json.load(urllib.request.urlopen(self._url("/api/cases")))
        self.assertEqual(body["cases"], [])
        self.assertEqual(body["stats"]["cases"], 0)

    def test_opening_a_case_writes_it_to_the_store(self):
        body = self._post("/api/cases/open", {
            "id": "cap1|10.0.0.5|1.2.3.4|443", "sensor": "cap1", "client": "10.0.0.5",
            "server": "1.2.3.4", "server_port": 443, "score": 80.0, "by": "console"})
        self.assertEqual(body["case"]["state"], "new")
        self.assertEqual(len(triage.Store(self.path).cases), 1)

    def test_marking_benign_suppresses_through_the_api_and_persists(self):
        opened = self._post("/api/cases/open", {
            "id": "cap1|10.0.0.5|1.2.3.4|443", "sensor": "cap1", "client": "10.0.0.5",
            "server": "1.2.3.4", "server_port": 443, "score": 80.0})
        marked = self._post("/api/cases/mark", {
            "id": opened["case"]["id"], "state": "benign", "reason": "vendor endpoint",
            "by": "sam"})
        self.assertEqual(marked["case"]["state"], "benign")
        fresh = triage.Store(self.path)
        record = fresh.is_suppressed("cap1", "10.0.0.5", "1.2.3.4", 443)
        self.assertIsNotNone(record)
        self.assertEqual(record["reason"], "vendor endpoint")

    def test_an_unknown_case_is_refused(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self._post("/api/cases/mark", {"id": "nope", "state": "benign"})
        self.assertEqual(caught.exception.code, 404)

    def test_an_unknown_state_is_refused(self):
        opened = self._post("/api/cases/open", {
            "id": "cap1|10.0.0.5|1.2.3.4|443", "sensor": "cap1", "client": "10.0.0.5",
            "server": "1.2.3.4", "server_port": 443, "score": 80.0})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self._post("/api/cases/mark", {"id": opened["case"]["id"], "state": "probably"})
        self.assertEqual(caught.exception.code, 400)

    def test_the_store_path_is_reported_so_an_analyst_knows_what_is_written(self):
        body = json.load(urllib.request.urlopen(self._url("/api/cases")))
        self.assertEqual(os.path.abspath(body["store"]), os.path.abspath(self.path))
