"""The link layer reads fine; "unreadable link layer" said otherwise.

On the CIC Monday capture 2,133 frames were labelled unreadable link layer, and every
one of them was a frame whose Ethernet header parsed perfectly well: 1,677 ARP, 448
Cisco discovery inside 802.3 LLC/SNAP, 8 LLDP. The coverage block was telling an
analyst the tool could not read the link layer, when what it could not read was an IP
header that was not there.
"""

from __future__ import annotations

import struct
import unittest

from beaconhunter import packet


def ethernet(payload: bytes, ethertype: int) -> bytes:
    return b"\x00" * 12 + struct.pack("!H", ethertype) + payload


class LinkReasons(unittest.TestCase):
    def test_arp_is_named_arp(self):
        frame = ethernet(b"\x00" * 28, 0x0806)
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "arp")

    def test_802_3_llc_snap_is_named_as_such(self):
        # a length field rather than an ethertype, then LLC/SNAP (Cisco discovery)
        frame = ethernet(b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + b"\x00" * 20, 0x00b4)
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "llc_snap")

    def test_a_non_ip_ethertype_is_not_ip(self):
        frame = ethernet(b"\x00" * 20, 0x88CC)   # LLDP
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "not_ip")

    def test_a_short_frame_is_still_unreadable(self):
        frame = b"\x00" * 10
        self.assertIsNone(packet.parse(1.0, 1, frame))
        self.assertEqual(packet.skip_reason(1, frame), "unreadable_link")

    def test_an_unknown_linktype_is_still_unreadable(self):
        frame = b"\x00" * 64
        self.assertIsNone(packet.parse(1.0, 999, frame))
        self.assertEqual(packet.skip_reason(999, frame), "unreadable_link")


if __name__ == "__main__":
    unittest.main()
