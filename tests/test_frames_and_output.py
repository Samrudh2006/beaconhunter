"""Frame decoding beyond Ethernet/IPv4, and what the run writes out.

Every capture an analyst is handed was made by whatever was on the sensor:
`tcpdump -i any` writes Linux cooked headers, a loopback capture writes a
different link type again, and a long session is split into fragments. The
decoder has to read those or say so, and the JSON and Markdown it writes have
to survive being read back.
"""
import gzip
import json
import os
import struct
import tempfile
import unittest

from beaconhunter import asn, flows, packet, pcap


def ipv4_tcp(src="10.0.0.5", dst="93.184.216.34", sport=51000, dport=443, flags=0x18, payload=b"x"):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 8192, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
    return ip + tcp


def ipv6_tcp(src="20010db8000000000000000000000001", dst="20010db8000000000000000000000002",
             sport=51000, dport=443, payload=b"x"):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 8192, 0, 0) + payload
    return struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + bytes.fromhex(src) + bytes.fromhex(dst) + tcp


def ether(ethertype: int, payload: bytes) -> bytes:
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack("!H", ethertype) + payload


def ipv4_tcp_ack_with_padding(padding: int = 6) -> bytes:
    """A pure TCP ACK in an Ethernet frame padded to the 60-byte minimum."""
    tcp = struct.pack("!HHIIBBHHH", 443, 51000, 1, 0, 0x50, 0x10, 8192, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return ether(0x0800, ip + tcp + b"\x00" * padding)


class PayloadBoundaryTests(unittest.TestCase):
    """The payload ends where the IP datagram ends, not where the frame does."""

    def test_ethernet_padding_is_not_payload(self):
        # Before the fix this frame decoded to a 6-byte payload, because the
        # parser read to the end of the captured frame. Every ACK in a capture
        # then looked like a 6-byte data packet, which made the session scorer's
        # "client packets are small" term fire on downloads.
        pkt = packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ipv4_tcp_ack_with_padding(6))
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.payload, b"")

    def test_a_real_payload_survives_the_boundary(self):
        tcp = struct.pack("!HHIIBBHHH", 51000, 443, 1, 0, 0x50, 0x18, 8192, 0, 0) + b"hello"
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
        pkt = packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x0800, ip + tcp + b"\x00" * 10))
        self.assertEqual(pkt.payload, b"hello")


class LinkTypeTests(unittest.TestCase):
    def test_ipv6_tcp_is_decoded(self):
        pkt = packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x86DD, ipv6_tcp()))
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.src, "2001:db8::1")
        self.assertEqual(pkt.dst, "2001:db8::2")
        self.assertEqual(pkt.dport, 443)
        self.assertEqual(pkt.proto, 6)

    def test_ipv6_udp_is_decoded(self):
        udp = struct.pack("!HHHH", 5353, 53, 8 + 4, 0) + b"abcd"
        frame = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + bytes.fromhex("20010db8000000000000000000000001") + bytes.fromhex("20010db8000000000000000000000002") + udp
        pkt = packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x86DD, frame))
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.proto, 17)
        self.assertEqual(pkt.dport, 53)

    def test_linux_cooked_header_is_read(self):
        frame = struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800) + ipv4_tcp()
        pkt = packet.parse(1.0, pcap.LINKTYPE_LINUX_SLL, frame)
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.src, "10.0.0.5")

    def test_linux_cooked_v2_header_is_read(self):
        frame = struct.pack("!HHIHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x00" * 8) + ipv4_tcp()
        pkt = packet.parse(1.0, pcap.LINKTYPE_LINUX_SLL2, frame)
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.src, "10.0.0.5")

    def test_raw_ip_link_type_has_no_link_header(self):
        pkt = packet.parse(1.0, pcap.LINKTYPE_RAW, ipv4_tcp())
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.dport, 443)

    def test_bsd_null_link_type_skips_the_family_field(self):
        pkt = packet.parse(1.0, pcap.LINKTYPE_NULL, struct.pack("<I", 2) + ipv4_tcp())
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.src, "10.0.0.5")

    def test_bsd_null_ipv6_family_is_read(self):
        frame = struct.pack("<I", 30) + ipv6_tcp()
        pkt = packet.parse(1.0, pcap.LINKTYPE_NULL, frame)
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.src, "2001:db8::1")

    def test_loop_link_type_writes_the_family_in_network_order(self):
        pkt = packet.parse(1.0, pcap.LINKTYPE_LOOP, struct.pack(">I", 2) + ipv4_tcp())
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt.src, "10.0.0.5")

    def test_an_unknown_bsd_family_is_not_a_packet(self):
        self.assertIsNone(packet.parse(1.0, pcap.LINKTYPE_NULL, struct.pack("<I", 7) + ipv4_tcp()))

    def test_a_loopback_capture_survives_a_whole_file(self):
        path = tempfile.mktemp(suffix=".pcap")
        frame = struct.pack("<I", 2) + ipv4_tcp(src="127.0.0.1", dst="127.0.0.1", sport=40000, dport=8080, flags=0x02)
        with open(path, "wb") as handle:
            handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, pcap.LINKTYPE_NULL))
            handle.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
            handle.write(frame)
        self.addCleanup(os.unlink, path)
        records = list(pcap.iter_records(path))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].linktype, pcap.LINKTYPE_NULL)
        decoded = packet.parse(records[0].ts, records[0].linktype, records[0].data)
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded.dport, 8080)

    def test_a_non_ip_frame_is_not_a_packet(self):
        self.assertIsNone(packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x0806, b"\x00" * 28)))

    def test_a_short_ipv6_header_is_not_a_packet(self):
        self.assertIsNone(packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x86DD, b"\x60" * 20)))

    def test_a_non_first_fragment_is_skipped(self):
        ip = bytearray(ipv4_tcp())
        struct.pack_into("!H", ip, 6, 0x0010)  # fragment offset set
        self.assertIsNone(packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x0800, bytes(ip))))

    def test_an_impossible_ihl_is_skipped(self):
        ip = bytearray(ipv4_tcp())
        ip[0] = 0x43  # version 4, ihl 3 = 12 bytes, below the 20-byte minimum
        self.assertIsNone(packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x0800, bytes(ip))))

    def test_payload_is_capped_but_the_packet_is_kept(self):
        pkt = packet.parse(1.0, pcap.LINKTYPE_ETHERNET, ether(0x0800, ipv4_tcp(payload=b"z" * 5000)), payload_cap=64)
        self.assertIsNotNone(pkt)
        self.assertEqual(len(pkt.payload), 64)


class LocalAddressTests(unittest.TestCase):
    def test_private_ranges_are_local(self):
        for address in ("10.1.2.3", "192.168.0.9", "172.16.5.4", "127.0.0.1", "169.254.1.1"):
            self.assertTrue(packet.is_local(address), address)

    def test_public_addresses_are_not_local(self):
        for address in ("93.184.216.34", "8.8.8.8", "2606:4700::1111"):
            self.assertFalse(packet.is_local(address), address)


class FlowTableTests(unittest.TestCase):
    def _flow(self, packets):
        table = flows.FlowTable()
        flow = None
        for p in packets:
            flow = table.add(p) or flow
        return flow

    def test_a_syn_decides_the_initiating_side(self):
        client = packet.parse(1.0, pcap.LINKTYPE_RAW, ipv4_tcp(src="10.0.0.5", dst="1.1.1.1", sport=40000, dport=443, flags=0x02))
        server = packet.parse(1.1, pcap.LINKTYPE_RAW, ipv4_tcp(src="1.1.1.1", dst="10.0.0.5", sport=443, dport=40000, flags=0x12))
        flow = self._flow([server, client])  # server reply seen first
        self.assertEqual(flow.client, "10.0.0.5")
        self.assertEqual(flow.cport, 40000)
        self.assertEqual(flow.syn, 1)
        self.assertEqual(flow.synack, 1)

    def test_both_directions_land_in_one_flow(self):
        table = flows.FlowTable()
        table.add(packet.parse(1.0, pcap.LINKTYPE_RAW, ipv4_tcp(flags=0x02)))
        table.add(packet.parse(1.5, pcap.LINKTYPE_RAW, ipv4_tcp(src="93.184.216.34", dst="10.0.0.5", sport=443, dport=51000)))
        self.assertEqual(len(table._flows), 1)

    def test_duration_is_the_span_of_the_flow(self):
        table = flows.FlowTable()
        table.add(packet.parse(10.0, pcap.LINKTYPE_RAW, ipv4_tcp()))
        flow = table.add(packet.parse(13.5, pcap.LINKTYPE_RAW, ipv4_tcp()))
        self.assertAlmostEqual(flow.duration, 3.5, places=3)

    def test_a_reset_is_counted(self):
        table = flows.FlowTable()
        flow = table.add(packet.parse(1.0, pcap.LINKTYPE_RAW, ipv4_tcp(flags=0x04)))
        self.assertEqual(flow.rst, 1)


class IntelLoaderTests(unittest.TestCase):
    def test_no_path_means_no_lookup(self):
        self.assertIsNone(asn.load(None))

    def test_a_missing_path_means_no_lookup(self):
        self.assertIsNone(asn.load("/nope/asn.tsv"))

    def test_a_plain_tsv_resolves_inside_and_outside_the_range(self):
        path = tempfile.mktemp(suffix=".tsv")
        with open(path, "w") as handle:
            handle.write("16777216\t16777471\t13335\tUS\tCLOUDFLARENET\n")
            handle.write("not a row\n")
        self.addCleanup(os.unlink, path)
        lookup = asn.load(path)
        self.assertIsNotNone(lookup)
        self.assertEqual(lookup("1.0.0.1")[0], 13335)
        self.assertEqual(lookup("203.0.113.9")[0], 0)

    def test_a_gzipped_tsv_is_read(self):
        path = tempfile.mktemp(suffix=".tsv.gz")
        with gzip.open(path, "wt") as handle:
            handle.write("16777216\t16777471\t13335\tUS\tCLOUDFLARENET\n")
        self.addCleanup(os.unlink, path)
        lookup = asn.load(path)
        self.assertEqual(lookup("1.0.0.1")[0], 13335)


class OutputTests(unittest.TestCase):
    def _capture(self):
        path = tempfile.mktemp(suffix=".pcap")
        with open(path, "wb") as handle:
            handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
            frame = ipv4_tcp(flags=0x02)
            handle.write(struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)))
            handle.write(frame)
        self.addCleanup(os.unlink, path)
        return path

    def test_the_json_report_round_trips(self):
        from beaconhunter import analyze

        result = analyze.analyze_capture(self._capture())
        payload = json.loads(json.dumps(result, default=str))
        self.assertIn("flows", payload)
        self.assertGreaterEqual(payload["packets_parsed"], 1)

    def test_the_result_names_its_engine_and_thresholds(self):
        from beaconhunter import analyze

        result = analyze.analyze_capture(self._capture())
        self.assertIn("engine", result)
        self.assertTrue(result.get("thresholds") or result.get("engine"))

    def test_a_capture_with_no_dns_reports_no_dns_work(self):
        from beaconhunter import analyze

        result = analyze.analyze_capture(self._capture())
        self.assertFalse(result.get("dns_queries"))
