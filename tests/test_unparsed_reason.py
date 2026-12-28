"""Why a capture produced nothing has to be the real reason.

The warning that a capture yielded no frames used to say "unsupported link type
%s" for any capture that produced nothing. On a file of Ethernet frames carrying
ARP or a non-IP ethertype that is false: the link layer was read perfectly well and
the frames held nothing this engine scores. A wrong reason claims a hole the decoder
does not have, which is worse than saying less, so the message now separates the two
cases and these tests hold it there.
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest

from beaconhunter import analyze


def write_pcap(path: str, linktype: int, frames: list[bytes]) -> None:
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for index, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", index, 0, len(frame), len(frame)))
            fh.write(frame)


class UnparsedReasonTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def analyse(self, name: str, linktype: int, frames: list[bytes]) -> list[str]:
        path = os.path.join(self.dir.name, name)
        write_pcap(path, linktype, frames)
        result = analyze.analyze_capture(path)
        return result.get("capture_warnings") or []

    def test_ethernet_frames_that_are_not_ip_do_not_blame_the_link_type(self):
        arp = b"\xff" * 6 + b"\x00" * 6 + struct.pack("!H", 0x0806) + b"\x00" * 28
        warnings = self.analyse("arp.pcap", 1, [arp, arp])
        text = " ".join(warnings)
        self.assertNotIn("unsupported link type", text)
        self.assertIn("link type 1 is read", text)
        self.assertIn("none of the 2 frame(s) carried IPv4 or IPv6 TCP/UDP", text)

    def test_an_unread_link_type_is_still_named(self):
        warnings = self.analyse("usb.pcap", 189, [b"\x00" * 40])  # LINKTYPE_USB_LINUX
        text = " ".join(warnings)
        self.assertIn("unsupported link type 189", text)


if __name__ == "__main__":
    unittest.main()
