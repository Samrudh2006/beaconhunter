#!/usr/bin/env python3
"""JA4S against the published vector, and against the branch a real capture rarely takes.

JA4S is the server-side JA4: one ServerHello in, one fingerprint out. A wrong extension hash,
a sorted list where the server's own order belongs, or an ALPN read one byte off all produce a
fingerprint that looks exactly like a right one, so the only useful test is a value somebody
else published.

Both captures here are FoxIO's, taken from the ja4plus project's test vectors and committed
byte-for-byte so this guard runs with no network:

    https-connect.pcap   t120200_c030_5fbb12310400  (the value in the JA4S method page)
    ja4s-alpn.pcap       t120000_002f_000000000000  (a ServerHello with no extensions at all)

The second is the sentinel branch: an empty extension list writes 000000000000 and no hash. It
is the branch a real capture almost never exercises, which is why it is a committed vector
rather than a line in a test nobody reruns.

What this does not cover, stated rather than left to be discovered:

* A ServerHello whose ALPN extension is not shaped as RFC 7301 says - a two-byte list length,
  then a two-byte name length, then the name - gets the "00" ALPN code. ja4s-alpn.pcap carries
  such hellos (one has the bytes 01 20 with no list length); the reference tooling may read
  those differently, and this guard does not claim otherwise.
* JA4S over QUIC and DTLS is not computed: transport is always "t" here, because the engine
  reads TLS over TCP only.

    python3 scripts/check_ja4s_vector.py
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import ja4, packet, pcap, tls  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")

# (capture, the fingerprint FoxIO publishes for its ServerHello, what it exercises)
VECTORS = [
    ("foxio-https-connect.pcap", "t120200_c030_5fbb12310400",
     "the method page's worked example: TLS 1.2, cipher c030, two extensions, no ALPN"),
    ("foxio-ja4s-alpn.pcap", "t120000_002f_000000000000",
     "a ServerHello with no extensions: the empty-list sentinel"),
]


def hellos(path):
    found = []
    for record in pcap.iter_records(path):
        parsed = packet.parse(record.ts, record.linktype, record.data)
        if parsed is None:
            continue
        hello = tls.parse_server_hello(parsed.payload)
        if hello is not None:
            found.append(hello)
    return found


def main() -> int:
    problems, checked = [], 0
    for name, want, what in VECTORS:
        path = os.path.join(FIXTURES, name)
        if not os.path.exists(path):
            print("FAIL tests/fixtures/%s is missing, so the published vector was not checked"
                  % name)
            return 1
        found = hellos(path)
        if not found:
            print("FAIL %s carries no ServerHello, so nothing was compared" % name)
            return 1
        checked += 1
        got = found[0].ja4s
        if got != want:
            problems.append("%s: the server hello fingerprints as %r; FoxIO publishes %r (%s)"
                            % (name, got, want, what))
    # The sentinel and the ALPN branch, on the rule itself: a hello with no extensions must
    # write the sentinel and no hash, and an ALPN value must land in the two ALPN characters.
    sentinel, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                   extensions=[])
    checked += 1
    if sentinel != "t120000_c02f_000000000000":
        problems.append("an empty extension list fingerprints as %r, not the sentinel form "
                        "t120000_c02f_000000000000" % sentinel)
    with_alpn, _ = ja4.build_server(transport="t", protocol_version=0x0303, cipher=0xC02F,
                                    extensions=[0x0010], alpn_first=b"h2")
    checked += 1
    if with_alpn != "t1201h2_c02f_0b08e3dcc50f":
        problems.append("an ALPN of h2 fingerprints as %r, not t1201h2_c02f_0b08e3dcc50f"
                        % with_alpn)

    if problems:
        print("FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("JA4S matches the published vector on %d capture(s) and the sentinel and ALPN branches "
          "on the rule itself" % len(VECTORS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
