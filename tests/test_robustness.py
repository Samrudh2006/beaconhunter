"""Hostile and damaged input.

An analyst points this at whatever came off a sensor, so a capture that is
truncated, written by a different tool, or simply not a capture at all has to
end in a clear message, never a traceback and never a confident "no beacons"
on a file nothing was read from.  These tests build those files by hand.
"""

from __future__ import annotations

import os
import random
import struct
import tempfile
import unittest

from beaconhunter import analyze, pcap
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

LINKTYPE_ETHERNET = 1


def ipv4_udp_frame(src="10.0.0.5", dst="203.0.113.9", sport=40000, dport=443,
                   payload=b"hello", ts_ip_id=1) -> bytes:
    payload = payload
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ts_ip_id, 0, 64, 17, 0,
                     bytes(int(o) for o in src.split(".")), bytes(int(o) for o in dst.split(".")))
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    return eth + ip + udp


def write_pcap(frames, linktype=LINKTYPE_ETHERNET, nano=False) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)
    for i, frame in enumerate(frames):
        frac = i * 1000 if not nano else i * 1000000
        out += struct.pack("<IIII", 1700000000 + i, frac, len(frame), len(frame)) + frame
    return out


def ng_block(block_type: int, body: bytes, declared: int | None = None) -> bytes:
    """One pcapng block: type, total length, body, padding, total length."""
    pad = (4 - (12 + len(body)) % 4) % 4
    total = declared if declared is not None else 12 + len(body) + pad
    return (struct.pack("<II", block_type, total) + body + b"\x00" * pad
            + struct.pack("<I", total))


def write_pcapng(packets, linktype=LINKTYPE_ETHERNET, extra_blocks=()) -> bytes:
    block = ng_block

    shb_body = b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1)
    out = block(0x0A0D0D0A, shb_body)
    out += block(0x00000001, struct.pack("<HHI", linktype, 0, 65535))  # IDB
    for b in extra_blocks:
        out += b
    for i, frame in enumerate(packets):
        ts = (1700000000 + i) * 1_000_000
        body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(frame), len(frame)) + frame
        out += block(0x00000006, body)
    return out


class RobustnessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = mkcase(prefix="bh-robust-")

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def assert_pcap_error(self, path: str):
        with self.assertRaises(pcap.PcapError):
            list(pcap.iter_records(path))

    def test_empty_and_short_files_are_rejected(self):
        self.assert_pcap_error(self.write("empty.pcap", b""))
        self.assert_pcap_error(self.write("two.pcap", b"\xd4\xc3"))
        self.assert_pcap_error(self.write("three.pcap", b"\xd4\xc3\xb2"))

    def test_not_a_capture_is_rejected(self):
        self.assert_pcap_error(self.write("text.pcap", b"this is a text file, not a capture\n" * 8))

    def test_header_without_packets_is_empty_not_an_error(self):
        path = self.write("header.pcap", write_pcap([]))
        self.assertEqual(list(pcap.iter_records(path)), [])
        result = analyze.analyze_capture(path)
        self.assertEqual(result["packets_total"], 0)
        self.assertTrue(any("no packet records" in w for w in result["capture_warnings"]))

    def test_truncated_last_record_is_reported(self):
        whole = write_pcap([ipv4_udp_frame()])
        path = self.write("cut.pcap", whole[:-10])
        result = analyze.analyze_capture(path)
        self.assertEqual(result["packets_total"], 0)
        self.assertTrue(any("ends inside a packet record" in w for w in result["capture_warnings"]))

    def test_partial_record_header_is_ignored(self):
        whole = write_pcap([ipv4_udp_frame()])
        path = self.write("half-header.pcap", whole + b"\x00\x00")
        self.assertEqual(len(list(pcap.iter_records(path))), 1)

    def test_implausible_capture_length_is_rejected(self):
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        record = struct.pack("<IIII", 1, 0, 0x7FFFFFFF, 0x7FFFFFFF)
        self.assert_pcap_error(self.write("huge-caplen.pcap", header + record))

    def test_unsupported_link_type_is_loud(self):
        path = self.write("linktype-147.pcap", write_pcap([b"\x00" * 40], linktype=147))
        result = analyze.analyze_capture(path)
        self.assertEqual(result["packets_total"], 1)
        self.assertEqual(result["packets_parsed"], 0)
        self.assertEqual(result["linktypes"], [147])
        self.assertTrue(any("unsupported link type 147" in w for w in result["capture_warnings"]))

    def test_nanosecond_pcap_is_read(self):
        path = self.write("nano.pcap", write_pcap([ipv4_udp_frame()], nano=True))
        records = list(pcap.iter_records(path))
        self.assertEqual(len(records), 1)
        self.assertAlmostEqual(records[0].ts, 1700000000.0, places=3)

    def test_pcapng_round_trip(self):
        frames = [ipv4_udp_frame() for _ in range(3)]
        path = self.write("ok.pcapng", write_pcapng(frames))
        records = list(pcap.iter_records(path))
        self.assertEqual(len(records), 3)
        self.assertEqual({r.linktype for r in records}, {LINKTYPE_ETHERNET})
        self.assertAlmostEqual(records[1].ts, 1700000001.0, places=3)
        result = analyze.analyze_capture(path)
        self.assertEqual(result["packets_parsed"], 3)
        self.assertEqual(result["flows"], 1)

    def test_pcapng_zero_length_block_is_rejected(self):
        path = self.write("zero.pcapng", b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 0) + b"\x00" * 16)
        self.assert_pcap_error(path)

    def test_pcapng_implausible_block_length_is_rejected(self):
        path = self.write("huge.pcapng",
                          b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 0xFFFFFFF0) + b"\x00" * 16)
        self.assert_pcap_error(path)

    def test_pcapng_unaligned_block_length_is_rejected(self):
        path = self.write("odd.pcapng", b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 27) + b"\x00" * 24)
        self.assert_pcap_error(path)

    def test_pcapng_bad_byte_order_magic_is_rejected(self):
        body = b"\xde\xad\xbe\xef" + struct.pack("<HHq", 1, 0, -1)
        path = self.write("bom.pcapng", struct.pack("<II", 0x0A0D0D0A, 28) + body + b"\x00" * 4)
        self.assert_pcap_error(path)

    def test_pcapng_packet_for_unknown_interface_is_skipped(self):
        frame = ipv4_udp_frame()
        shb = ng_block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
        epb = ng_block(0x00000006, struct.pack("<IIIII", 3, 0, 0, len(frame), len(frame)) + frame)
        path = self.write("no-iface.pcapng", shb + epb)
        self.assertEqual(list(pcap.iter_records(path)), [])

    def test_pcapng_block_claiming_more_bytes_than_it_has(self):
        frame = ipv4_udp_frame()
        shb = ng_block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
        idb = ng_block(0x00000001, struct.pack("<HHI", LINKTYPE_ETHERNET, 0, 65535))
        lying = struct.pack("<IIIII", 0, 0, 0, 900, 900) + frame
        path = self.write("liar.pcapng", shb + idb + ng_block(0x00000006, lying))
        result = analyze.analyze_capture(path)
        self.assertEqual(result["packets_total"], 1)
        self.assertTrue(any("declared more bytes" in w for w in result["capture_warnings"]))

    def test_random_corruption_never_raises_anything_but_pcap_error(self):
        base = bytearray(write_pcapng([ipv4_udp_frame() for _ in range(4)]))
        rng = random.Random(20261222)
        for i in range(80):
            blob = bytearray(base)
            for _ in range(rng.randint(1, 10)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            path = self.write("mut-%02d.pcapng" % i, bytes(blob))
            try:
                analyze.analyze_capture(path)
            except pcap.PcapError:
                pass

    def test_random_corruption_of_a_classic_pcap(self):
        base = bytearray(write_pcap([ipv4_udp_frame() for _ in range(4)]))
        rng = random.Random(1234)
        for i in range(80):
            blob = bytearray(base)
            for _ in range(rng.randint(1, 10)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            path = self.write("mut-classic-%02d.pcap" % i, bytes(blob))
            try:
                analyze.analyze_capture(path)
            except pcap.PcapError:
                pass


if __name__ == "__main__":
    unittest.main()


class CommandLineInputTests(unittest.TestCase):
    """An argument that cannot be honoured stops the run instead of vanishing.

    A mistyped --host used to become the label of a host that is not in the
    capture, so the run scored nothing against it and looked clean; a mistyped
    --popular, --ja3 or --asn path used to load an empty table, and the scoring
    silently ran without the popularity discount that the published numbers
    depend on.
    """

    def _run(self, *args):
        import io
        import contextlib
        from beaconhunter import cli

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["analyze", *args])
        return code, out.getvalue(), err.getvalue()

    def _empty_capture(self):
        handle = tempfile.NamedTemporaryFile("wb", suffix=".pcap", delete=False)
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_a_host_that_is_not_an_ip_stops_the_run(self):
        code, _, err = self._run(self._empty_capture(), "--host", "notanip")
        self.assertEqual(code, 2)
        self.assertIn("notanip", err)
        self.assertIn("not an IP address", err)

    def test_an_ipv6_host_is_accepted(self):
        code, _, err = self._run(self._empty_capture(), "--host", "2001:db8::1")
        self.assertNotIn("not an IP address", err)

    def test_a_missing_popular_table_stops_the_run(self):
        code, _, err = self._run(self._empty_capture(), "--popular", "/nope/popular.csv")
        self.assertEqual(code, 2)
        self.assertIn("--popular", err)
        self.assertIn("no such file", err)

    def test_a_missing_asn_table_stops_the_run(self):
        code, _, err = self._run(self._empty_capture(), "--asn", "/nope/asn.tsv.gz")
        self.assertEqual(code, 2)
        self.assertIn("--asn", err)

    def test_a_missing_ja3_blocklist_stops_the_run(self):
        code, _, err = self._run(self._empty_capture(), "--ja3", "/nope/ja3.csv")
        self.assertEqual(code, 2)
        self.assertIn("--ja3", err)
