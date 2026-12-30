"""The README's limit: "Encrypted DNS defeats the tunnel heuristics."

The DNS module reads UDP on port 53 and nothing else. DoT runs on 853 and DoH on 443, so a
tunnel over either one is invisible here - true today, and true because of a port test rather
than because of anything the tool decides about encrypted DNS. That is the same shape as the
DTLS limit: an absence held by an accident of plumbing, which stops being true the moment the
ingestion predicate widens, and nothing on the page would change.

So the claim is held the way the others were: a positive control that the very same queries
DO produce a tunnel finding on port 53, so the absence below means something, and then the
same queries on 853 and 443 that must produce no finding and not even a parsed query.
"""

import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from beaconhunter import analyze  # noqa: E402
from test_robustness import ipv4_udp_frame, write_pcap  # noqa: E402

CLIENT = "10.0.0.5"
RESOLVER = "203.0.113.9"
TUNNEL_DOMAIN = "exfil.example.com"
QUERIES = 30


def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + struct.pack("!H", ethertype) + payload


def ipv4_tcp(src, dst, sport, dport, payload) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 8192, 0, 0) + payload
    ip = (struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0)
          + bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))))
    return ethernet(ip + tcp)


def dns_query(name: str, qtype: int = 16) -> bytes:
    """A recursive query for one name, as a resolver would receive it."""
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def tunnel_payloads():
    """Thirty unique long-subdomain TXT queries - the shape a tunnel detector looks for."""
    return [dns_query("%s.%s" % (("%040x" % (i * 2654435761))[:40], TUNNEL_DOMAIN)) for i in range(QUERIES)]


def capture(frames) -> str:
    handle, path = tempfile.mkstemp(suffix=".pcap")
    with os.fdopen(handle, "wb") as fh:
        fh.write(write_pcap(frames))
    return path


class EncryptedDnsIsInvisibleTests(unittest.TestCase):
    def analyse(self, frames):
        path = capture(frames)
        self.addCleanup(os.remove, path)
        return analyze.analyze_capture(path)

    def test_the_same_queries_on_port_53_are_a_tunnel(self):
        # The control. Without it, "no tunnel on 853" would pass on a fixture that could
        # never have produced one on any port.
        frames = [ipv4_udp_frame(src=CLIENT, dst=RESOLVER, sport=40000 + i, dport=53, payload=payload, ts_ip_id=i)
                  for i, payload in enumerate(tunnel_payloads())]
        result = self.analyse(frames)
        self.assertGreater(result["dns_queries"], 0, "the control parsed no query at all")
        self.assertTrue(result["dns_tunnels"], "the control produced no tunnel finding on port 53")
        self.assertGreaterEqual(result["dns_tunnels"][0]["score"], 45)

    def test_the_same_queries_on_853_are_not_seen(self):
        frames = [ipv4_udp_frame(src=CLIENT, dst=RESOLVER, sport=40000 + i, dport=853, payload=payload, ts_ip_id=i)
                  for i, payload in enumerate(tunnel_payloads())]
        result = self.analyse(frames)
        self.assertEqual(result["dns_queries"], 0, "a DoT flow on 853 was parsed as a DNS query")
        self.assertEqual(result["dns_tunnels"], [], "a DoT flow on 853 produced a tunnel finding")

    def test_the_same_queries_on_443_are_not_seen(self):
        frames = [ipv4_tcp(CLIENT, RESOLVER, 40000 + i, 443, payload)
                  for i, payload in enumerate(tunnel_payloads())]
        result = self.analyse(frames)
        self.assertEqual(result["dns_queries"], 0, "a DoH flow on 443 was parsed as a DNS query")
        self.assertEqual(result["dns_tunnels"], [], "a DoH flow on 443 produced a tunnel finding")

    def test_dns_over_tcp_on_53_is_not_seen_either(self):
        # The same limit from the other side: the ingestion predicate is UDP only, so a DNS
        # message carried over TCP on the classic port is invisible too. Said out loud here
        # because the page's sentence names encrypted DNS, and this is the unencrypted case
        # it does not cover either.
        frames = [ipv4_tcp(CLIENT, RESOLVER, 40000 + i, 53, struct.pack("!H", 2 + len(payload)) + payload)
                  for i, payload in enumerate(tunnel_payloads())]
        result = self.analyse(frames)
        self.assertEqual(result["dns_queries"], 0, "DNS over TCP on 53 was parsed as a query")
        self.assertEqual(result["dns_tunnels"], [])


if __name__ == "__main__":
    unittest.main()
