"""A payload already read must not change when more packets arrive.

This is the test that has to pass before any payload buffer is shared or reused.
The engine keeps payloads as immutable slices today, so the property is free -
but the temptation is to hand out a view into a buffer that the next packet
writes over, and that failure does not show up as a wrong number: it shows up as
a capture that analysed fine and was wrong.

The buffered version was measured and not shipped: joining payload slices at the
end instead of appending to a bytes object came out at 18.45 s against 18.21 s
for the shipped code on the same corpus (17.9 s and 18.21 s across two runs of
the shipped code, so the change is inside the run-to-run spread) and cost 34 MB
of peak memory, 376 MB against 342 MB. The copy is not the flow table's cost.
"""

import os
import struct
import tempfile
import unittest

from beaconhunter import flows, pcap, packet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _frame(payload: bytes, sport: int = 41000) -> bytes:
    """One IPv4/TCP frame carrying `payload` from 10.0.0.5 to 198.51.100.7."""
    src, dst = bytes([10, 0, 0, 5]), bytes([198, 51, 100, 7])
    tcp = struct.pack("!HHIIBBHHH", sport, 80, 1, 1, 5 << 4, 0x18, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0, src, dst)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    return eth + ip + tcp


class PayloadStabilityTests(unittest.TestCase):
    def test_a_payload_does_not_change_when_the_next_packet_arrives(self):
        table = flows.FlowTable()
        first = packet.parse(1.0, pcap.LINKTYPE_ETHERNET, _frame(b"GET /one HTTP/1.1\r\n"))
        second = packet.parse(2.0, pcap.LINKTYPE_ETHERNET, _frame(b"GET /two HTTP/1.1\r\n"))
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        flow = table.add(first)
        before = flow.client_payload
        self.assertEqual(before, b"GET /one HTTP/1.1\r\n")
        table.add(second)
        after = flow.client_payload
        # The bytes read before the second packet are still those bytes: a shared
        # buffer would have made `before` and `after` the same object and changed
        # both.
        self.assertEqual(before, b"GET /one HTTP/1.1\r\n")
        self.assertEqual(after, b"GET /one HTTP/1.1\r\nGET /two HTTP/1.1\r\n")

    def test_the_cap_holds_and_the_bytes_read_are_stable(self):
        table = flows.FlowTable()
        chunk = b"A" * 1000
        snapshots = []
        for index in range(12):
            p = packet.parse(float(index), pcap.LINKTYPE_ETHERNET, _frame(chunk))
            flow = table.add(p)
            snapshots.append(flow.client_payload)
        # 8 kB is the cap for a client payload; past it nothing more is added and
        # nothing already read moves.
        self.assertEqual(len(flow.client_payload), 8192)
        self.assertEqual(len(snapshots[0]), 1000)
        self.assertTrue(all(s.startswith(b"A" * 1000) for s in snapshots))


if __name__ == "__main__":
    unittest.main()
