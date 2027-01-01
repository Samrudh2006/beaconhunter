"""JA4 against the worked examples in the specification.

The lists and expected hashes here are copied from FoxIO's JA4 document, so
the implementation is checked against an outside source rather than against
itself.  The ALPN cases are that document's table, including the awkward ones
where the first or last byte is not alphanumeric.
"""

from __future__ import annotations

import unittest

from beaconhunter import ja4

# The example hello: TLS 1.3, SNI present, 15 ciphers, 16 extensions, ALPN h2.
EXAMPLE_CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9,
                   0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
EXAMPLE_EXTENSIONS = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D,
                      0x0005, 0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
EXAMPLE_SIGALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]


class SpecExamples(unittest.TestCase):
    def test_cipher_hash_matches_the_document(self):
        self.assertEqual(ja4.cipher_hash(EXAMPLE_CIPHERS), "8daaf6152771")

    def test_extension_hash_matches_the_document(self):
        self.assertEqual(ja4.extension_hash(EXAMPLE_EXTENSIONS, EXAMPLE_SIGALGS), "e5627efa2ab1")

    def test_extension_hash_without_signature_algorithms(self):
        self.assertEqual(ja4.extension_hash(EXAMPLE_EXTENSIONS), "6d807ffa2a79")

    def test_full_fingerprint_matches_the_document(self):
        fingerprint, raw = ja4.build(
            transport=ja4.TRANSPORT_TCP,
            protocol_version=0x0301,
            supported_versions=[0x0304],
            has_sni=True,
            ciphers=EXAMPLE_CIPHERS,
            extensions=EXAMPLE_EXTENSIONS,
            alpn_first=b"h2",
            signature_algorithms=EXAMPLE_SIGALGS,
        )
        self.assertEqual(fingerprint, "t13d1516h2_8daaf6152771_e5627efa2ab1")
        self.assertTrue(raw.startswith("t13d1516h2_002f,0035,009c,009d,1301"))
        self.assertTrue(raw.endswith("_0403,0804,0401,0503,0805,0501,0806,0601"))

    def test_alpn_table(self):
        cases = {
            b"h2": "h2",
            b"http/1.1": "h1",
            b"x": "xx",
            b"\xab": "ab",
            b"\xab\xcd": "ad",
            b"\x20\x61": "21",
            b"\x30\xab": "3b",
            b"\x61\x20": "60",
            b"\x30\x31\xab\xcd": "3d",
            b"\x30\xab\xcd\x31": "01",
            b"": "00",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(ja4.alpn_code(value), expected)

    def test_grease_is_ignored_everywhere(self):
        fingerprint, raw = ja4.build(
            transport=ja4.TRANSPORT_TCP,
            protocol_version=0x0303,
            has_sni=True,
            ciphers=[0x0A0A] + EXAMPLE_CIPHERS + [0xFAFA],
            extensions=[0x1A1A] + EXAMPLE_EXTENSIONS,
            alpn_first=b"h2",
            signature_algorithms=EXAMPLE_SIGALGS,
            supported_versions=[0x2A2A, 0x0304],
        )
        self.assertEqual(fingerprint, "t13d1516h2_8daaf6152771_e5627efa2ab1")
        self.assertNotIn("0a0a", raw)
        self.assertNotIn("1a1a", raw)

    def test_no_sni_no_alpn_and_no_ciphers(self):
        fingerprint, _raw = ja4.build(
            transport=ja4.TRANSPORT_TCP,
            protocol_version=0x0303,
            has_sni=False,
            ciphers=[],
            extensions=[],
        )
        self.assertEqual(fingerprint, "t12i000000_000000000000_000000000000")

    def test_version_codes(self):
        self.assertEqual(ja4.version_code(0x0301), "10")
        self.assertEqual(ja4.version_code(0x0301, [0x0304]), "13")
        self.assertEqual(ja4.version_code(0x0303), "12")
        self.assertEqual(ja4.version_code(0x0300), "s3")
        self.assertEqual(ja4.version_code(0xFEFF), "d1")
        self.assertEqual(ja4.version_code(0x1234), "00")
        self.assertEqual(ja4.version_code(0x0301, [0x0A0A]), "10")


if __name__ == "__main__":
    unittest.main()


class ServerFingerprintTests(unittest.TestCase):
    """JA4S: the server side, which is shorter than the client's and easier to get wrong.

    The published vector lives in scripts/check_ja4s_vector.py, where it runs in the sweep and
    in CI. These hold the edges the vector cannot reach: the sentinel, the ALPN characters and
    the one-cipher rule.
    """

    def test_an_empty_extension_list_writes_the_sentinel_and_no_hash(self):
        fingerprint, raw = ja4.build_server(transport="t", protocol_version=0x0303,
                                            cipher=0xC02F, extensions=[])
        self.assertEqual(fingerprint, "t120000_c02f_000000000000")
        self.assertEqual(raw, "t120000_c02f_")

    def test_the_cipher_is_written_out_rather_than_hashed(self):
        fingerprint, _ = ja4.build_server(transport="t", protocol_version=0x0304,
                                          cipher=0x1301, extensions=[0x002B])
        self.assertIn("_1301_", fingerprint)
        self.assertTrue(fingerprint.startswith("t13"))

    def test_the_extension_list_keeps_the_servers_order(self):
        # Sorted would be 002b,0033; the server sent 0033 first, and that difference is the
        # reason the fingerprint can tell one server build from another.
        in_order, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                       extensions=[0x0033, 0x002B])
        sorted_order, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                           extensions=[0x002B, 0x0033])
        self.assertNotEqual(in_order, sorted_order)

    def test_the_alpn_characters_come_from_the_selected_protocol(self):
        fingerprint, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                          extensions=[0x0010], alpn_first=b"h2")
        self.assertEqual(fingerprint.split("_")[0], "t1201h2")
        none, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                   extensions=[0x0010])
        self.assertEqual(none.split("_")[0], "t120100")

    def test_grease_values_are_dropped_before_the_count(self):
        grease, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                     extensions=[0x0A0A, 0x002B])
        plain, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                    extensions=[0x002B])
        self.assertEqual(grease, plain)


class HttpFingerprintTests(unittest.TestCase):
    """JA4H: the client's request, which is mostly about what the hash leaves out.

    The published vector runs in scripts/check_ja4h_vector.py, in the sweep and in CI. These
    hold the rules the vector cannot reach: what is excluded from the header list, how cookies
    are ordered, and the sentinel for a request that carries none.
    """

    def test_cookie_and_referer_are_excluded_from_the_header_hash_and_counted(self):
        with_both, _, _ = ja4.build_http(method="GET", version="HTTP/1.1",
                                         header_names=["Host", "Cookie", "Referer"],
                                         cookie="a=1", referer="http://x/")
        without, _, _ = ja4.build_http(method="GET", version="HTTP/1.1", header_names=["Host"])
        self.assertTrue(with_both.startswith("ge11cr01"), with_both)
        self.assertTrue(without.startswith("ge11nn01"), without)
        # The header hash sees the same list the count does.
        self.assertEqual(with_both.split("_")[1], without.split("_")[1])

    def test_cookie_pairs_are_sorted_so_one_client_keeps_one_fingerprint(self):
        first, _, _ = ja4.build_http(method="GET", version="HTTP/1.1", header_names=["Host"],
                                     cookie="b=2; a=1")
        second, _, _ = ja4.build_http(method="GET", version="HTTP/1.1", header_names=["Host"],
                                      cookie="a=1; b=2")
        self.assertEqual(first, second)

    def test_a_request_with_no_cookie_writes_the_sentinel_in_both_cookie_parts(self):
        fingerprint, _, _ = ja4.build_http(method="GET", version="HTTP/1.0",
                                           header_names=["User-Agent"])
        self.assertEqual(fingerprint, "co10nn010000_b8bcd45ac095_000000000000_000000000000"
                         .replace("co10", "ge10"))
        self.assertEqual(fingerprint.split("_")[2], ja4.EMPTY_HASH)
        self.assertEqual(fingerprint.split("_")[3], ja4.EMPTY_HASH)

    def test_the_version_is_two_digits(self):
        for version, code in (("HTTP/1.1", "11"), ("HTTP/1.0", "10")):
            fingerprint, _, _ = ja4.build_http(method="GET", version=version, header_names=[])
            self.assertTrue(fingerprint.startswith("ge" + code), fingerprint)
