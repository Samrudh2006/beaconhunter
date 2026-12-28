"""IPv6 is parsed, so no frame may be skipped with the reason "IPv6 not parsed".

The coverage block used to label every IPv6 frame the parser refused as
"ipv6_unparsed", which reads as "this tool cannot read IPv6". It can: packet.parse
walks the IPv6 base header, hop-by-hop, routing, destination-options and fragment
headers before it looks for TCP or UDP. On the CIC Monday capture that label covered
754 frames, and the honest reasons were mostly not-TCP-or-UDP (ICMPv6) and a few
fragments.

A wrong reason is worse than no reason: it tells an analyst the tool has a hole it does
not have, and hides the one it does - anything that is not TCP or UDP is not scored.
"""

from __future__ import annotations

import os
import struct
import unittest

from beaconhunter import packet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ethernet(payload: bytes, ethertype: int = 0x86DD) -> bytes:
    return b"\x00" * 12 + struct.pack("!H", ethertype) + payload


def ipv6(payload: bytes, next_header: int, src: bytes = None, dst: bytes = None) -> bytes:
    src = src or bytes(range(1, 17))
    dst = dst or bytes(range(101, 117))
    return struct.pack("!IHBB", 0x60000000, len(payload), next_header, 64) + src + dst + payload


def tcp(sport=40000, dport=443, doff=5) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, doff << 4, 0x18, 1024, 0, 0)


class Ipv6Coverage(unittest.TestCase):
    def test_an_ipv6_tcp_frame_parses(self):
        parsed = packet.parse(1.0, 1, ethernet(ipv6(tcp(), 6)))
        self.assertIsNotNone(parsed, "an IPv6 TCP frame must parse")
        self.assertEqual(parsed.dport, 443)

    def test_icmpv6_is_named_icmp_rather_than_unparsed_ipv6(self):
        frame = ethernet(ipv6(b"\x80\x00\x00\x00", 58))
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "icmp")

    def test_icmpv4_is_named_icmp_too(self):
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 0, 0, 64, 1, 0,
                             bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
        frame = ethernet(header + b"\x08\x00\x00\x00", ethertype=0x0800)
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "icmp")

    def test_a_protocol_with_no_parser_is_not_called_icmp(self):
        frame = ethernet(ipv6(b"\x00" * 8, 50))   # ESP
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "not_tcp_or_udp")

    def test_a_short_ipv6_frame_is_a_truncated_header(self):
        frame = ethernet(b"\x60" + b"\x00" * 20)
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "truncated_header")

    def test_an_ipv6_fragment_is_named_a_fragment(self):
        frag = struct.pack("!BBHI", 6, 0, 0x0008, 1)   # next header TCP, non-zero offset
        frame = ethernet(ipv6(frag + tcp(), 44))
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "fragment")

    def test_hop_by_hop_headers_are_walked_before_the_verdict(self):
        hbh = struct.pack("!BB", 6, 0) + b"\x00" * 6
        frame = ethernet(ipv6(hbh + tcp(), 0))
        self.assertIsNotNone(packet.parse(1.0, 1, frame), "a hop-by-hop IPv6 frame must parse")
        self.assertEqual(packet.skip_reason(1, frame), "malformed_header")

    def test_the_old_label_is_gone_from_the_source(self):
        for name in ("beaconhunter/packet.py", "beaconhunter/cli.py", "beaconhunter/web/app.js"):
            with open(os.path.join(ROOT, name)) as fh:
                self.assertNotIn("ipv6_unparsed", fh.read(),
                                 "%s still carries the false reason" % name)


if __name__ == "__main__":
    unittest.main()
