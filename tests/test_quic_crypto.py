"""QUIC Initial decryption, against the standard's published test vectors.

Decryption fails silently - wrong keys give bytes that look like frames and parse to nothing - so
these tests compare against RFC 9001 Appendix A's own packets, headers and plaintext rather than
against values this code produced. The server vector carries a two-byte packet number, which is
the case an implementation that assumes four bytes gets wrong.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import quic_crypto  # noqa: E402

VECTORS = os.path.join(ROOT, "tests", "fixtures", "rfc9001-initials.json")


def vectors() -> dict:
    with open(VECTORS, encoding="utf-8") as handle:
        return json.load(handle)


class QuicCryptoTest(unittest.TestCase):
    def test_aes_matches_the_fips_197_vector(self):
        got = quic_crypto.AES128(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).encrypt_block(
            bytes.fromhex("00112233445566778899aabbccddeeff")).hex()
        self.assertEqual(got, "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_the_client_initial_decrypts_to_the_rfc_payload(self):
        spec = vectors()
        client, _server = quic_crypto.initial_keys(bytes.fromhex(spec["dcid"]), 1)
        packet = bytes.fromhex(spec["a2"]["packet"])
        header, number, _offset = quic_crypto.unprotect(packet, client)
        self.assertEqual(header.hex(), spec["a2"]["header"])
        self.assertEqual(number, spec["a2"]["packet_number"])
        frames, _number = quic_crypto.decrypt_initial(packet, client)
        self.assertEqual(len(frames), spec["a2"]["payload_len"])
        self.assertTrue(frames.startswith(bytes.fromhex(spec["a2"]["payload_prefix"])))

    def test_the_server_initial_decrypts_with_a_two_byte_packet_number(self):
        spec = vectors()
        _client, server = quic_crypto.initial_keys(bytes.fromhex(spec["dcid"]), 1)
        packet = bytes.fromhex(spec["a3"]["packet"])
        header, number, offset = quic_crypto.unprotect(packet, server)
        self.assertEqual(header.hex(), spec["a3"]["header"])
        self.assertEqual(number, 1)
        # A two-byte packet number: the header ends at the payload offset plus two.
        self.assertEqual(len(header), offset + 2)
        frames, _number = quic_crypto.decrypt_initial(packet, server)
        self.assertEqual(frames.hex(), spec["a3"]["payload"])

    def test_the_v2_salt_derives_a_different_key_from_the_same_connection_id(self):
        dcid = bytes.fromhex(vectors()["dcid"])
        v1, _ = quic_crypto.initial_keys(dcid, 1)
        v2, _ = quic_crypto.initial_keys(dcid, 0x6B3343CF)
        self.assertNotEqual(v1.key, v2.key)
        self.assertNotEqual(v1.iv, v2.iv)
        with self.assertRaises(ValueError):
            quic_crypto.initial_keys(dcid, 0x12345678)

    def test_crypto_frames_are_reassembled_in_offset_order(self):
        # Two CRYPTO frames arriving out of order: the stream is the offsets in order, not the
        # frames in the order they arrived. This is the shape a fragmented handshake takes.
        def frame(offset: int, payload: bytes) -> bytes:
            return bytes([0x06]) + _varint(offset) + _varint(len(payload)) + payload

        second = frame(4, b"defg")
        first = frame(0, b"abcd")
        # Offset 0 carries "abcd" and offset 4 continues with "defg": the stream is the offsets
        # in order, whatever order the frames arrived in.
        self.assertEqual(quic_crypto.crypto_stream(second + first), b"abcddefg")
        self.assertEqual(quic_crypto.crypto_stream(b"\x00" * 5 + first), b"abcd")


def _varint(value: int) -> bytes:
    """A two-byte QUIC varint, enough for the small offsets these tests use."""
    return bytes([0x40 | (value >> 8), value & 0xFF])


if __name__ == "__main__":
    unittest.main()
