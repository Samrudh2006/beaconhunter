"""The README's limit: server-side captures need care.

Beaconing is outbound behaviour, so the tool scores only flows that leave a monitored host.
Which host that is comes from the capture: private-space clients if there are any, otherwise
the host that receives the most connections. The limit claims that a capture taken at the
server therefore does not score an inbound scan as a beacon.

That is a positive claim about behaviour, so it needs a control in the other direction: the
same periodic connections must be scored when the client is the monitored host. Without the
control, "no beacons" would pass on a fixture the detector could never have fired on.
"""

import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from beaconhunter import analyze  # noqa: E402

PRIVATE_CLIENT = "10.0.0.5"
PUBLIC_CLIENT = "203.0.113.50"
SERVER = "198.51.100.7"
CHECKINS = 20
INTERVAL = 60.0


def ethernet(payload: bytes) -> bytes:
    return (b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
            + struct.pack("!H", 0x0800) + payload)


def tcp_frame(src, dst, sport, dport, flags, seq=1, payload=b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 8192, 0, 0) + payload
    ip = (struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0)
          + bytes(map(int, src.split("."))) + bytes(map(int, dst.split("."))))
    return ethernet(ip + tcp)


def pcap(frames) -> bytes:
    """frames as (timestamp, bytes). Written here because the interval matters."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, frame in frames:
        seconds = int(ts)
        micros = int(round((ts - seconds) * 1_000_000))
        out += struct.pack("<IIII", seconds, micros, len(frame), len(frame)) + frame
    return out


def periodic_capture(client, server) -> bytes:
    """Twenty check-ins from client to server, one every INTERVAL seconds, each a new flow."""
    frames = []
    start = 1700000000.0
    for i in range(CHECKINS):
        ts = start + i * INTERVAL
        sport = 40000 + i
        frames.append((ts, tcp_frame(client, server, sport, 443, 0x02)))            # SYN out
        frames.append((ts + 0.05, tcp_frame(server, client, 443, sport, 0x12)))     # SYN-ACK back
        frames.append((ts + 0.10, tcp_frame(client, server, sport, 443, 0x18, seq=2, payload=b"Q" * 32)))
        frames.append((ts + 0.15, tcp_frame(server, client, 443, sport, 0x18, seq=2, payload=b"R" * 64)))
        # Six packets, because an answered session is what the beacon detector accepts: a
        # flow under six packets is a probe, not a check-in.
        frames.append((ts + 0.20, tcp_frame(client, server, sport, 443, 0x11, seq=34)))
        frames.append((ts + 0.25, tcp_frame(server, client, 443, sport, 0x11, seq=66)))
    return pcap(frames)


def analyse(test, data: bytes):
    handle, path = tempfile.mkstemp(suffix=".pcap")
    with os.fdopen(handle, "wb") as fh:
        fh.write(data)
    test.addCleanup(os.remove, path)
    return analyze.analyze_capture(path)


class ServerSideCaptureTests(unittest.TestCase):
    def test_a_private_client_beaconing_is_scored(self):
        # The control: the same shape, with the monitored host on the client side.
        result = analyse(self, periodic_capture(PRIVATE_CLIENT, SERVER))
        self.assertEqual(result["monitored_hosts"], [PRIVATE_CLIENT])
        self.assertTrue(result["beacons"], "the control scored no beacon at all")
        self.assertGreaterEqual(max(b["score"] for b in result["beacons"]), 45)

    def test_the_same_traffic_seen_from_the_server_is_not_scored(self):
        result = analyse(self, periodic_capture(PUBLIC_CLIENT, SERVER))
        self.assertEqual(result["monitored_hosts"], [SERVER],
                         "the most-contacted host was not taken as the monitored endpoint")
        self.assertEqual(result["beacons"], [],
                         "an inbound scan was scored as a beacon leaving the server")
        self.assertEqual(result["flagged_beacons"], 0)

    def test_the_flows_are_still_read_in_the_server_side_capture(self):
        # Not scored is not the same as not seen: the capture has to be parsed for the
        # absence above to mean anything.
        result = analyse(self, periodic_capture(PUBLIC_CLIENT, SERVER))
        self.assertGreaterEqual(result["flows"], CHECKINS)
        self.assertEqual(result["packets_total"], CHECKINS * 6)


if __name__ == "__main__":
    unittest.main()
