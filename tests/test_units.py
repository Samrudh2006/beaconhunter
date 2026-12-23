"""Unit tests: parsers and scoring maths, no capture files needed."""

import struct
import unittest

from beaconhunter import beacon, dnsq, packet, pcap, session, tls


def eth_ipv4_tcp(payload=b"", sport=51000, dport=443, flags=0x18, seq=1):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 8192, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0,
                     bytes([10, 0, 0, 5]), bytes([93, 184, 216, 34]))
    eth = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00"
    return eth + ip + tcp


class PacketTests(unittest.TestCase):
    def test_ipv4_tcp_parse(self):
        frame = eth_ipv4_tcp(b"hello", sport=51000, dport=8080)
        p = packet.parse(1000.0, pcap.LINKTYPE_ETHERNET, frame)
        self.assertIsNotNone(p)
        self.assertEqual((p.src, p.dst, p.sport, p.dport, p.proto), ("10.0.0.5", "93.184.216.34", 51000, 8080, 6))
        self.assertEqual(p.payload, b"hello")
        self.assertTrue(p.tcp_flags & packet.TCP_ACK)

    def test_private_space(self):
        self.assertTrue(packet.is_local("10.1.2.3"))
        self.assertTrue(packet.is_local("192.168.0.9"))
        self.assertFalse(packet.is_local("8.8.8.8"))


class PcapTests(unittest.TestCase):
    def test_write_and_read_pcap(self):
        frame = eth_ipv4_tcp(b"x")
        with open("/tmp/bh-test.pcap", "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            fh.write(struct.pack("<IIII", 1700000000, 500000, len(frame), len(frame)))
            fh.write(frame)
        recs = list(pcap.iter_records("/tmp/bh-test.pcap"))
        self.assertEqual(len(recs), 1)
        self.assertAlmostEqual(recs[0].ts, 1700000000.5, places=3)
        self.assertEqual(recs[0].linktype, 1)
        self.assertEqual(pcap.sniff_linktype("/tmp/bh-test.pcap"), 1)


class TlsTests(unittest.TestCase):
    def _client_hello(self):
        ciphers = [0x1301, 0x1302, 0xC02B]
        ext = b""
        # server_name extension
        name = b"example.org"
        sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
        ext += struct.pack("!HH", 0, len(sni)) + sni
        # supported_groups
        groups = struct.pack("!HH", 4, 0x001D) + struct.pack("!H", 0x0017)
        ext += struct.pack("!HH", 10, len(groups)) + groups
        # ec_point_formats
        pf = b"\x01\x00"
        ext += struct.pack("!HH", 11, len(pf)) + pf
        body = struct.pack("!H", 0x0303) + b"\x00" * 32 + b"\x00"
        body += struct.pack("!H", len(ciphers) * 2) + b"".join(struct.pack("!H", c) for c in ciphers)
        body += b"\x01\x00" + struct.pack("!H", len(ext)) + ext
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    def test_client_hello_fields(self):
        hello = tls.parse_client_hello(self._client_hello())
        self.assertIsNotNone(hello)
        self.assertEqual(hello.sni, "example.org")
        self.assertEqual(hello.tls_version, 0x0303)
        self.assertEqual(hello.cipher_count, 3)
        self.assertEqual(len(hello.ja3), 32)

    def test_rejects_non_tls(self):
        self.assertIsNone(tls.parse_client_hello(b"GET / HTTP/1.1\r\n\r\n"))


class DnsTests(unittest.TestCase):
    def test_query_parse(self):
        qname = b"".join(bytes([len(p)]) + p.encode() for p in "aGVsbG8.tunnel.example.com".split(".")) + b"\x00"
        msg = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 16, 1)
        m = dnsq.parse(msg)
        self.assertIsNotNone(m)
        self.assertEqual(m.qname, "agvsbg8.tunnel.example.com")
        self.assertEqual(m.qtype, 16)
        self.assertFalse(m.is_response)

    def test_registered_domain(self):
        self.assertEqual(dnsq.registered_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(dnsq.registered_domain("x.example.com"), "example.com")

    def test_entropy(self):
        self.assertGreater(dnsq.entropy("a8f3k2m9x1"), dnsq.entropy("aaaaaaaaaa"))


class BeaconTests(unittest.TestCase):
    def test_perfect_periodic_scores_high(self):
        ts = [1000 + 60 * i for i in range(20)]
        s = beacon.score_events(ts, [120] * 20, destination_flow_count=1, anomaly=0.6)
        self.assertGreater(s.score, 70)
        self.assertAlmostEqual(s.interval_median, 60.0, places=2)
        self.assertLess(s.jitter_pct, 1)

    def test_jitter_reduces_score(self):
        import random
        random.seed(7)
        ts, t = [], 1000.0
        for _ in range(20):
            ts.append(t)
            t += 60 * random.uniform(0.3, 1.7)
        s = beacon.score_events(ts, [120] * 20, destination_flow_count=1, anomaly=0.6)
        perfect = beacon.score_events([1000 + 60 * i for i in range(20)], [120] * 20,
                                      destination_flow_count=1, anomaly=0.6)
        self.assertLess(s.score, perfect.score - 10)
        self.assertGreater(s.jitter_pct, 5)

    def test_bursty_traffic_scores_low(self):
        ts = [1000, 1000.05, 1000.1, 1000.2, 1005, 1005.1, 1005.2, 1400, 1400.1, 1400.2]
        s = beacon.score_events(ts, [900] * 10, destination_flow_count=5, anomaly=0.0)
        self.assertLess(s.score, 45)

    def test_too_few_events_penalised(self):
        s = beacon.score_events([1000, 1060, 1120, 1180], [100] * 4, anomaly=1.0)
        self.assertLess(s.score, 45)


class SessionTests(unittest.TestCase):
    def test_non_tls_443_rare_long_session(self):
        s = session.score_session(port=443, proto=6, payload=b"\x24\x04\xff\x00", server_payload=b"",
                                  tls_hello_seen=False, sni=None, ja3_blocklisted=False,
                                  duration=600, packets=5000, client_bytes=40000, server_bytes=400000,
                                  client_sizes=[40] * 100, destination_flow_count=1, destination_ports=1,
                                  common_ports={80, 443})
        self.assertGreaterEqual(s.score, 75)

    def test_a_download_scores_lower_than_a_conversation(self):
        # Same flow either way: the only difference is whether the client kept
        # sending after the first second. A benign 54 MB download and a labelled
        # C2 in the 2026-12-09 capture otherwise scored the same 50.0.
        base = dict(port=443, proto=6, payload=b"\x17\x03\x03", server_payload=b"\x17\x03\x03",
                    tls_hello_seen=False, sni=None, ja3_blocklisted=False,
                    duration=120, packets=1900, client_bytes=28000, server_bytes=1800000,
                    client_sizes=[6] * 100, destination_flow_count=1, destination_ports=1,
                    common_ports={80, 443})
        download = session.score_session(**base, client_payload_bytes_after_1s=624)
        conversation = session.score_session(**base, client_payload_bytes_after_1s=196177)
        self.assertEqual(conversation.score - download.score, 10.0)
        self.assertIn("client keeps sending data after the first second", conversation.components)
        self.assertNotIn("client keeps sending data after the first second", download.components)

    def test_normal_tls_scores_zero(self):
        s = session.score_session(port=443, proto=6, payload=b"\x16\x03\x01\x02\x00", server_payload=b"\x16\x03\x03",
                                  tls_hello_seen=True, sni="example.com", ja3_blocklisted=False,
                                  duration=30, packets=60, client_bytes=9000, server_bytes=90000,
                                  client_sizes=[400] * 20, destination_flow_count=20, destination_ports=1,
                                  common_ports={80, 443}, benign_evidence=1.0)
        self.assertLess(s.score, 10)


if __name__ == "__main__":
    unittest.main()
