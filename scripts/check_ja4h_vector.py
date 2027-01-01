#!/usr/bin/env python3
"""JA4H against the published vector, and against the branches a capture rarely takes.

JA4H fingerprints one HTTP request: method, version, whether a Cookie and a Referer came with
it, the header count, the Accept-Language, then three hashes - the header names in wire order,
the sorted cookie names and the sorted cookie name/value pairs. Every one of those is easy to
get subtly wrong and the result still looks like a fingerprint, so the test is a value somebody
else published.

The vector is FoxIO's, taken from the ja4plus project's test vectors and committed byte-for-byte
so this guard runs with no network:

    https-connect.pcap   co10nn010000_b8bcd45ac095_000000000000_000000000000

That reads a CONNECT over HTTP/1.0 carrying one header, User-Agent, and no cookie: the header
hash is that string's own hash, b8bcd45ac095, which is also how this guard knows the names are
hashed as the client wrote them rather than lower-cased - the lower-case form hashes to
a510e5066512.

What this does not cover, stated rather than left to be discovered:

* The raw form. FoxIO's specification says a request with no cookie ends after the header names
  and two underscores; the vector file that publishes this fingerprint writes one. The guard
  checks the fingerprint, which both agree on, and the empty-header hash, which the
  specification states; it does not take a side on the raw string.
* Requests the parser cannot read: a header block longer than the cap, or one still arriving in
  the payload, produce no fingerprint at all rather than a partial one.

    python3 scripts/check_ja4h_vector.py
"""

from __future__ import annotations

import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import http, ja4, packet, pcap  # noqa: E402

VECTOR = os.path.join(ROOT, "tests", "fixtures", "foxio-https-connect.pcap")
PUBLISHED = "co10nn010000_b8bcd45ac095_000000000000_000000000000"


def requests(path):
    found = []
    for record in pcap.iter_records(path):
        parsed = packet.parse(record.ts, record.linktype, record.data)
        if parsed is None:
            continue
        request = http.parse_request(parsed.payload)
        if request is not None:
            found.append(request)
    return found


def main() -> int:
    problems, checked = [], 0
    if not os.path.exists(VECTOR):
        print("FAIL tests/fixtures/foxio-https-connect.pcap is missing, so the published vector "
              "was not checked")
        return 1
    found = requests(VECTOR)
    if not found:
        print("FAIL the vector capture carries no HTTP request, so nothing was compared")
        return 1
    checked += 1
    if found[0].ja4h != PUBLISHED:
        problems.append("the request in the vector capture fingerprints as %r; FoxIO publishes "
                        "%r" % (found[0].ja4h, PUBLISHED))

    # The header hash reads the names as written, and an empty list hashes the empty string
    # rather than writing the sentinel - the specification states that, and it is the branch a
    # request with every header excluded would take.
    checked += 1
    empty, _, _ = ja4.build_http(method="GET", version="HTTP/1.1", header_names=[])
    if not empty.endswith(hashlib.sha256(b"").hexdigest()[:12] + "_" + ja4.EMPTY_HASH + "_" +
                          ja4.EMPTY_HASH):
        problems.append("a request with no headers fingerprints as %r; the header part must be "
                        "the empty-string hash and the cookie parts the sentinel" % empty)

    # A method outside the table writes 00 rather than an invented code, and a method in it
    # writes its code whatever the case.
    checked += 1
    unknown, _, _ = ja4.build_http(method="FROBNICATE", version="HTTP/1.1", header_names=[])
    known, _, _ = ja4.build_http(method="post", version="HTTP/1.1", header_names=[])
    if not unknown.startswith("00") or not known.startswith("po"):
        problems.append("method codes are wrong: FROBNICATE -> %r, post -> %r"
                        % (unknown.split("_")[0], known.split("_")[0]))

    # The language code is the specification's, including the two-hex form for a character that
    # is neither a letter nor the hyphen it skips.
    checked += 1
    languages = {value: ja4.build_http(method="GET", version="HTTP/1.1", header_names=[],
                                       accept_language=value)[0].split("_")[0][-4:]
                 for value in ("en-US", "*", None)}
    if languages != {"en-US": "enus", "*": "2a00", None: "0000"}:
        problems.append("Accept-Language codes are wrong: %r" % (languages,))

    if problems:
        print("FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("JA4H matches the published vector, and %d rule branch(es) hold: empty header list, "
          "unknown method, language code" % (checked - 1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
