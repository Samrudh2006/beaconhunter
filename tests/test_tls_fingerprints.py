"""JA3S and the QUIC header reader, on hand-built bytes.

Both are checked against the published definitions rather than against their
own output: the JA3S string is recomputed from the fields the test wrote, and
the QUIC offsets are asserted field by field.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import struct
import unittest

from beaconhunter import quic, tls

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def server_hello(version=0x0303, cipher=0x1301, extensions=(0x002B, 0x0033, 0x0000, 0x0A0A),
                 session_id=b"\x11" * 32) -> bytes:
    body = struct.pack("!H", version) + b"\x22" * 32
    body += bytes([len(session_id)]) + session_id
    body += struct.pack("!H", cipher)
    body += b"\x00"  # compression method
    ext = b""
    for ext_type in extensions:
        payload = b"\x00\x00" if ext_type in (0x002B, 0x0000) else b"\x00"
        ext += struct.pack("!HH", ext_type, len(payload)) + payload
    body += struct.pack("!H", len(ext)) + ext
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


class Ja3sTest(unittest.TestCase):
    def test_fingerprint_is_the_md5_of_version_cipher_extensions(self):
        payload = server_hello(version=0x0303, cipher=0x1301,
                               extensions=(0x002B, 0x0033, 0x0000, 0x0A0A))
        hello = tls.parse_server_hello(payload)
        self.assertIsNotNone(hello)
        expected_raw = "771,4865,43-51-0"
        self.assertEqual(hello.ja3s_raw, expected_raw)
        self.assertEqual(hello.ja3s, hashlib.md5(expected_raw.encode()).hexdigest())
        self.assertEqual(hello.tls_version, 0x0303)
        self.assertEqual(hello.cipher, 0x1301)

    def test_grease_extension_is_dropped(self):
        payload = server_hello(extensions=(0x1A1A, 0x002B, 0x0033))
        hello = tls.parse_server_hello(payload)
        self.assertEqual(hello.ja3s_raw, "771,4865,43-51")

    def test_client_hello_is_not_mistaken_for_a_server_hello(self):
        client = b"\x16\x03\x01\x00\x30" + b"\x01" + (0x2C).to_bytes(3, "big") + b"\x00" * 44
        self.assertIsNone(tls.parse_server_hello(client))

    def test_truncated_server_hello_is_rejected(self):
        payload = server_hello()
        self.assertIsNone(tls.parse_server_hello(payload[:20]))
        self.assertIsNone(tls.parse_server_hello(b""))


def quic_initial(version=1, dcid=b"\x01\x02\x03\x04\x05\x06\x07\x08", scid=b"\xaa\xbb",
                 token=b"", payload_len=1162, first_byte=0xC3) -> bytes:
    out = bytes([first_byte]) + version.to_bytes(4, "big")
    out += bytes([len(dcid)]) + dcid
    out += bytes([len(scid)]) + scid
    if (first_byte & 0x30) >> 4 == 0:  # Initial in version 1 carries a token length
        out += b"\x00" + token
    out += (0x4000 | payload_len).to_bytes(2, "big")  # QUIC varint, 2-byte form
    return out + b"\x00" * payload_len


class QuicTest(unittest.TestCase):
    def test_initial_header_fields(self):
        header = quic.parse_header(quic_initial())
        self.assertIsNotNone(header)
        self.assertEqual(header.version, 1)
        self.assertEqual(header.version_name, "v1")
        self.assertEqual(header.packet_type, "initial")
        self.assertEqual(header.dcid, "0102030405060708")
        self.assertEqual(header.scid, "aabb")
        self.assertTrue(header.is_initial)
        self.assertEqual(header.payload_offset, 1 + 4 + 1 + 8 + 1 + 2 + 1 + 2)

    def test_handshake_packet_type(self):
        header = quic.parse_header(quic_initial(first_byte=0xE3))
        self.assertEqual(header.packet_type, "handshake")

    def test_version_two_swaps_the_type_bits(self):
        header = quic.parse_header(quic_initial(version=quic.VERSION_2, first_byte=0xD3))
        self.assertEqual(header.version_name, "v2")
        self.assertEqual(header.packet_type, "initial")

    def test_version_negotiation(self):
        packet = bytes([0xC0]) + b"\x00\x00\x00\x00" + b"\x08" + b"\x00" * 8 + b"\x00" + b"\x00" * 16
        header = quic.parse_header(packet)
        self.assertIsNotNone(header)
        self.assertEqual(header.version, 0)

    def test_tls_record_is_not_quic(self):
        self.assertFalse(quic.looks_like_quic(b"\x16\x03\x01\x02\x00" + b"\x00" * 40))
        self.assertIsNone(quic.parse_header(b"\x16\x03\x01\x02\x00" + b"\x00" * 40))

    def test_short_header_is_not_called_quic_without_a_long_header(self):
        self.assertIsNone(quic.parse_header(bytes([0x41]) + b"\x00" * 40))

    def test_ntp_packet_is_not_called_quic(self):
        # A stray byte can look like a long header; an unknown version must
        # not be reported as QUIC.
        ntp = bytes([0xE3, 0x00, 0x11, 0xe9, 0x00, 0x04, 0x02]) + b"\x00" * 40
        self.assertFalse(quic.looks_like_quic(ntp))
        self.assertIsNone(quic.parse_header(ntp))

    def test_absurd_connection_id_length_is_rejected(self):
        packet = bytes([0xC3]) + b"\x00\x00\x00\x01" + bytes([200]) + b"\x00" * 40
        self.assertFalse(quic.looks_like_quic(packet))

    def test_short_buffer_is_rejected(self):
        self.assertIsNone(quic.parse_header(b"\xc3\x00"))
        self.assertFalse(quic.looks_like_quic(b""))



class QuicHasNoFingerprintTests(unittest.TestCase):
    """The README's limit: "QUIC has no fingerprint here."

    The handshake inside a QUIC Initial is encrypted with keys derived from the connection
    ID, so there is nothing to fingerprint without decrypting it. The claim is an absence,
    which is the kind that quietly stops being true: someone adds a JA4 to the QUIC path and
    the sentence on the page is wrong with nothing to notice. Three assertions hold it - the
    header reader returns no fingerprint field, the quic block in a result carries none, and
    every committed capture that has QUIC traffic says in its own block that the flow is
    scored on timing rather than a fingerprint.
    """

    def test_the_header_reader_returns_no_fingerprint(self):
        fields = quic.QuicHeader._fields
        self.assertNotIn("ja4", fields)
        self.assertNotIn("fingerprint", fields)
        self.assertEqual(fields, ("version", "version_name", "packet_type", "dcid", "scid",
                                  "payload_offset"))

    def test_the_quic_block_in_a_result_carries_no_fingerprint(self):
        paths = sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json")))
        self.assertGreater(len(paths), 20, "the committed capture results are missing")
        seen = 0
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                block = (json.load(fh) or {}).get("quic")
            if not block:
                continue
            seen += 1
            self.assertNotIn("ja4", block, "%s carries a QUIC fingerprint" % os.path.basename(path))
            self.assertNotIn("fingerprint", block, os.path.basename(path))
            self.assertIn("not on a TLS fingerprint", block.get("note", ""),
                          "%s does not say what it scores QUIC on" % os.path.basename(path))
        self.assertGreater(seen, 0, "no committed result carries a QUIC block, so nothing was checked")

    def test_no_quic_flow_row_is_fingerprinted(self):
        checked = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
            with open(path, encoding="utf-8") as fh:
                rows = ((json.load(fh) or {}).get("quic") or {}).get("by_server") or []
            for row in rows:
                checked += 1
                self.assertNotIn("ja4", row)
                self.assertNotIn("ja3", row)
        self.assertGreater(checked, 0, "no QUIC flow row was examined")


def client_hello_body(version=0x0303, name=b"example.org") -> bytes:
    """A minimal ClientHello handshake message, without a record header."""
    ciphers = [0x1301, 0x1302]
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sni)) + sni
    body = struct.pack("!H", version) + b"\x00" * 32 + b"\x00"
    body += struct.pack("!H", len(ciphers) * 2) + b"".join(struct.pack("!H", c) for c in ciphers)
    body += b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    return b"\x01" + len(body).to_bytes(3, "big") + body


class DtlsIsNotParsedTests(unittest.TestCase):
    """The README's limit: "DTLS is not parsed."

    A DTLS ClientHello is the same handshake message inside a different record: 13 header
    bytes - type, version, epoch, a six-byte sequence number, length - and a twelve-byte
    handshake header. This parser reads TLS records, where bytes three and four are the
    record length, and in a DTLS record those bytes are the epoch, which is zero. So the
    record reads as empty and nothing is fingerprinted. That is true today and it is true by
    the shape of the two headers, not by an explicit DTLS branch, which is why it needs a
    test: the moment someone teaches the record reader to reassemble more generously, a DTLS
    hello could be hashed as a TLS one and the page would still say it is not.
    """

    def dtls_record(self, message: bytes) -> bytes:
        handshake = (message[:1] + message[1:4] + b"\x00\x00" + b"\x00" * 6 + len(message).to_bytes(3, "big")
                     + message[4:])
        return b"\x16\xfe\xfd" + b"\x00\x00" + b"\x00" * 6 + len(handshake).to_bytes(2, "big") + handshake

    def test_a_dtls_client_hello_produces_no_fingerprint(self):
        self.assertIsNone(tls.parse_client_hello(self.dtls_record(client_hello_body())))

    def test_the_same_message_in_a_tls_record_does_parse(self):
        # The control: without it, a builder that produced nonsense would pass the test above
        # and prove nothing about DTLS.
        message = client_hello_body()
        record = b"\x16\x03\x01" + struct.pack("!H", len(message)) + message
        hello = tls.parse_client_hello(record)
        self.assertIsNotNone(hello, "the positive control does not parse, so the DTLS result means nothing")
        self.assertEqual(hello.sni, "example.org")

    def test_no_committed_result_carries_a_dtls_block(self):
        import glob
        checked = 0
        for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
            with open(path, encoding="utf-8") as fh:
                result = json.load(fh) or {}
            checked += 1
            self.assertNotIn("dtls", result, "%s claims a DTLS parse" % os.path.basename(path))
        self.assertGreater(checked, 20, "the committed capture results are missing")

if __name__ == "__main__":
    unittest.main()
