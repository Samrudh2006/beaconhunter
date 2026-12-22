"""Unit tests for the length-prefixed HTTP reader.

The cases come from the two captures that needed it: GhostWeaver's requests
behind six NUL bytes, and the 2.2 MB JSON upload to a bare address.  A reader
that only accepts a payload starting with the method misses both.
"""

import unittest

from beaconhunter import http


def request(method="GET", target="/", version="1.1", host="example.com", extra=""):
    return ("%s %s HTTP/%s\r\nHost: %s\r\n%s\r\n" % (method, target, version, host, extra)).encode()


class ParseRequestTests(unittest.TestCase):
    def test_plain_request(self):
        parsed = http.parse_request(request())
        self.assertEqual(parsed.method, "GET")
        self.assertEqual(parsed.target, "/")
        self.assertEqual(parsed.version, "HTTP/1.1")
        self.assertEqual(parsed.host, "example.com")
        self.assertEqual(parsed.nul_prefix, 0)
        self.assertFalse(parsed.host_is_ip)

    def test_six_nul_prefix_is_skipped_and_counted(self):
        parsed = http.parse_request(b"\x00" * 6 + request("POST", "/m", host="85.137.253.64:3456"))
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.method, "POST")
        self.assertEqual(parsed.target, "/m")
        self.assertEqual(parsed.nul_prefix, 6)
        self.assertEqual(parsed.host, "85.137.253.64:3456")
        self.assertTrue(parsed.host_is_ip)

    def test_eight_nul_prefix_is_the_limit(self):
        self.assertIsNotNone(http.parse_request(b"\x00" * 8 + request()))
        self.assertIsNone(http.parse_request(b"\x00" * 9 + request()))

    def test_headers_and_body_fields(self):
        payload = request("POST", "/api/t", extra="Content-Type: application/json\r\n"
                                                  "Content-Length: 132\r\n"
                                                  "User-Agent: curl/8.7.1\r\n") + b'{"a":1}'
        parsed = http.parse_request(payload)
        self.assertEqual(parsed.content_type, "application/json")
        self.assertEqual(parsed.content_length, 132)
        self.assertEqual(parsed.user_agent, "curl/8.7.1")

    def test_http_10_without_host_is_a_request(self):
        parsed = http.parse_request(b"GET /x HTTP/1.0\r\n\r\n")
        self.assertIsNotNone(parsed)
        self.assertIsNone(parsed.host)
        self.assertFalse(parsed.host_is_ip)

    def test_non_http_payloads(self):
        for payload in (b"", b"\x16\x03\x01\x00\xa1\x01\x00", b"HELLO", b"GET /only-a-line",
                        b"\x00" * 6, b"POST / HTTP/1.1\r\nHost: x\r\n"):
            self.assertIsNone(http.parse_request(payload), payload)

    def test_tls_hello_is_not_http(self):
        self.assertIsNone(http.parse_request(b"\x16\x03\x03\x00\xa1\x01\x00\x00\x9d\x03\x03"))


class IpLiteralTests(unittest.TestCase):
    def test_addresses(self):
        for host in ("5.252.177.69", "5.252.177.69:80", "83.141.88.113:8133",
                     "[2001:db8::1]:443", "2001:db8::1"):
            self.assertTrue(http.is_ip_literal(host), host)

    def test_names(self):
        for host in ("example.com", "example.com:80", "www.google.com", "", None, "1.2.3"):
            self.assertFalse(http.is_ip_literal(host), host)


if __name__ == "__main__":
    unittest.main()
