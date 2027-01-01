#!/usr/bin/env python3
"""QUIC Initial decryption against the standard's own test vectors.

A fingerprint computed from a decrypted handshake is only worth what the decryption is worth, and
decryption fails silently: a wrong salt, a sample taken two bytes off, or a packet number length
assumed rather than read all produce bytes that look like a frame stream and parse to nothing. So
the pin is RFC 9001 Appendix A, which publishes the protected packets, the unprotected headers and
the plaintext they decrypt to. Anyone can check these bytes against the document; that is stronger
than any capture.

    A.2 client Initial   header c300000001088394c8f03e5157080000449e00000002, PN 2, 1162 bytes
    A.3 server Initial   header c1000000010008f067a5502a4262b50040750001, PN 1, 99 bytes

A.3 matters twice: it is the server direction, whose keys come from the "server in" label, and it
uses a two-byte packet number. The sample position does not depend on the packet number length, so
an implementation that assumes four bytes decrypts A.2 and fails A.3 - which is the fault this
guard exists to catch rather than a detail it happens to cover.

What this does not claim, said here rather than left to be found:

* QUIC v2 and draft-29 salts are in the table and are checked against RFC 9369 section 3.3.1, but
  no published v2 packet is decrypted here. v2 is exercised by the salt and the header parse, not
  by a captured packet, and the page says so.
* Nothing beyond Initial packets. Handshake and 1-RTT packets use secrets this box does not have,
  and no key log is read.
* The composition - a real ServerHello from a real capture through the JA4S builder - is not
  pinned to a published value here, because no public capture both decrypts from its own Initial
  keys and carries a published QUIC JA4S. The parts are pinned; the join is not yet.

    python3 scripts/check_quic_crypto.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import quic_crypto  # noqa: E402

VECTORS = os.path.join(ROOT, "tests", "fixtures", "rfc9001-initials.json")

# FIPS-197 Appendix C.1, and the GCM tag for an empty message with a zero key and IV (NIST
# SP 800-38D test case 1). Two primitives, two published values, no dependence on QUIC.
AES_KEY = "000102030405060708090a0b0c0d0e0f"
AES_PLAIN = "00112233445566778899aabbccddeeff"
AES_WANT = "69c4e0d86a7b0430d8cdb78070b4c55a"
GCM_TAG_WANT = "58e2fccefa7e3061367f1d57a4e7455a"

# RFC 9369 section 3.3.1 for v2, RFC 9001 section 5.2 for v1.
SALT_WANT = {
    0x00000001: "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
    0x6B3343CF: "0dede3def700a6db819381be6e269dcbf9bd2ed9",
}


def main() -> int:
    problems, checked = [], 0

    got = quic_crypto.AES128(bytes.fromhex(AES_KEY)).encrypt_block(
        bytes.fromhex(AES_PLAIN)).hex()
    checked += 1
    if got != AES_WANT:
        problems.append("AES-128: FIPS-197 C.1 gives %s, this gives %s" % (AES_WANT, got))

    tag = quic_crypto._gcm_tag(b"\0" * 16, b"\0" * 12, b"").hex()
    checked += 1
    if tag != GCM_TAG_WANT:
        problems.append("AES-128-GCM: the empty-message tag is %s, NIST gives %s"
                        % (tag, GCM_TAG_WANT))

    for version, want in SALT_WANT.items():
        have = quic_crypto.SALTS.get(version, b"").hex()
        checked += 1
        if have != want:
            problems.append("the salt for version 0x%08x is %r, the RFC gives %r"
                            % (version, have, want))

    if not os.path.exists(VECTORS):
        print("FAIL tests/fixtures/rfc9001-initials.json is missing, so no packet was decrypted")
        return 1
    spec = json.load(open(VECTORS, encoding="utf-8"))
    client, server = quic_crypto.initial_keys(bytes.fromhex(spec["dcid"]), 1)
    for name, keys, direction in (("a2", client, "client"), ("a3", server, "server")):
        vector = spec[name]
        packet = bytes.fromhex(vector["packet"])
        header, number, _offset = quic_crypto.unprotect(packet, keys)
        checked += 1
        if header.hex() != vector["header"]:
            problems.append("RFC 9001 %s: the unprotected header is %s, the RFC publishes %s"
                            % (name.upper(), header.hex(), vector["header"]))
            continue
        checked += 1
        if number != vector["packet_number"]:
            problems.append("RFC 9001 %s: the packet number reads %d, the RFC says %d"
                            % (name.upper(), number, vector["packet_number"]))
        frames, _number = quic_crypto.decrypt_initial(packet, keys)
        want = bytes.fromhex(vector.get("payload_prefix") or vector["payload"])
        checked += 1
        if frames[:len(want)] != want:
            problems.append("RFC 9001 %s: the decrypted %s payload does not match the RFC's "
                            "bytes" % (name.upper(), direction))
        if "payload_len" in vector:
            checked += 1
            if len(frames) != vector["payload_len"]:
                problems.append("RFC 9001 %s: the payload is %d bytes, the RFC says %d"
                                % (name.upper(), len(frames), vector["payload_len"]))
        if "payload" in vector:
            checked += 1
            if frames != want:
                problems.append("RFC 9001 %s: the decrypted payload is %d bytes, the RFC "
                                "publishes %d" % (name.upper(), len(frames), len(want)))

    # A v2 Initial derives different keys from the same connection ID: that is the whole reason
    # the salt is versioned. No published v2 packet is decrypted here, so this is the salt path
    # exercised, not a v2 capture, and the page says exactly that.
    v1_client, _v1_server = quic_crypto.initial_keys(bytes.fromhex(spec["dcid"]), 1)
    v2_client, _v2_server = quic_crypto.initial_keys(bytes.fromhex(spec["dcid"]), 0x6B3343CF)
    checked += 1
    if v1_client.key == v2_client.key:
        problems.append("the v2 salt derives the same key as v1, so the version is not in the "
                        "key schedule at all")

    if problems:
        print("FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("%d check(s) against published vectors: FIPS-197 AES, the NIST GCM tag, RFC 9369's "
          "salts, and RFC 9001 A.2 (client, PN 2, 1162 bytes) and A.3 (server, PN 1, 99 bytes) "
          "both decrypting to the RFC's own bytes" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
