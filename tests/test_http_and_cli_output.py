"""HTTP request parsing and what the command line writes.

A C2 check-in hides in HTTP, so the parser has to read a request without a Host
header, one with a port, one with a very long header block, and one that is not
HTTP at all. The CLI has to write a JSON report and a Markdown report that both
describe the same run.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

from beaconhunter import http


class HttpParseTests(unittest.TestCase):
    def test_a_plain_request_is_parsed(self):
        request = http.parse_request(b"GET /a HTTP/1.1\r\nHost: example.test\r\n\r\n")
        self.assertIsNotNone(request)
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.target, "/a")
        self.assertEqual(request.host, "example.test")

    def test_a_request_without_a_host_header_is_still_parsed(self):
        request = http.parse_request(b"GET /a HTTP/1.0\r\n\r\n")
        self.assertIsNotNone(request)
        self.assertIsNone(request.host)

    def test_a_post_with_a_body_is_parsed(self):
        request = http.parse_request(b"POST /gate.php HTTP/1.1\r\nHost: c2.test\r\n"
                                     b"Content-Length: 5\r\n\r\nhello")
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.target, "/gate.php")

    def test_a_host_with_a_port_is_kept_as_sent(self):
        request = http.parse_request(b"GET / HTTP/1.1\r\nHost: c2.test:8443\r\n\r\n")
        self.assertEqual(request.host, "c2.test:8443")

    def test_an_ip_host_with_a_port_is_still_an_ip_literal(self):
        # C2 check-ins to a bare address on a high port are the common case, so
        # the literal test has to see through the port.
        request = http.parse_request(b"GET / HTTP/1.1\r\nHost: 203.0.113.9:8443\r\n\r\n")
        self.assertTrue(request.host_is_ip)

    def test_an_ip_literal_host_is_recognised(self):
        request = http.parse_request(b"GET / HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\n")
        self.assertTrue(http.is_ip_literal(request.host))

    def test_a_domain_host_is_not_an_ip_literal(self):
        self.assertFalse(http.is_ip_literal("example.test"))

    def test_a_tls_record_is_not_an_http_request(self):
        self.assertIsNone(http.parse_request(b"\x16\x03\x01\x02\x00" + b"\x00" * 40))

    def test_random_bytes_are_not_an_http_request(self):
        self.assertIsNone(http.parse_request(os.urandom(200)))

    def test_a_header_block_past_the_prefix_limit_does_not_hang_or_raise(self):
        huge = b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Pad: " + b"a" * (http.MAX_PREFIX * 2) + b"\r\n\r\n"
        request = http.parse_request(huge)
        self.assertTrue(request is None or request.method == "GET")

    def test_a_request_with_no_path_is_not_a_request(self):
        self.assertIsNone(http.parse_request(b"GET HTTP/1.1\r\nHost: a.test\r\n\r\n"))


def _capture(path: str) -> None:
    frame = (struct.pack("!HHIIBBHHH", 51000, 443, 1, 0, 0x50, 0x02, 8192, 0, 0))
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(frame), 0, 0, 64, 6, 0) + bytes([10, 0, 0, 5]) + bytes([93, 184, 216, 34])
    payload = ip + frame
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        handle.write(struct.pack("<IIII", 1700000000, 0, len(payload), len(payload)))
        handle.write(payload)


class CommandLineOutputTests(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run([sys.executable, "-m", "beaconhunter", *args],
                              capture_output=True, text=True)

    def test_the_json_report_is_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = os.path.join(tmp, "c.pcap")
            _capture(capture)
            out = os.path.join(tmp, "report.json")
            result = self._run("analyze", capture, "--json", out)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(out) as handle:
                payload = json.load(handle)
            self.assertIn("flows", payload)

    def test_the_markdown_report_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = os.path.join(tmp, "c.pcap")
            _capture(capture)
            out = os.path.join(tmp, "report.md")
            result = self._run("analyze", capture, "--markdown", out)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = open(out).read()
            self.assertIn("#", text)

    def test_a_capture_that_does_not_exist_is_a_clean_error(self):
        result = self._run("analyze", "/nope/missing.pcap")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)

    def test_no_arguments_prints_usage_rather_than_traceback(self):
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)
