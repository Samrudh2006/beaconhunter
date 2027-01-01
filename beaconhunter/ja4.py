"""JA4 client fingerprints.

JA3 hashes the order of the client's cipher and extension lists, so a browser
that permutes that order per connection produces a different fingerprint every
time.  JA4 (the FoxIO specification) sorts the lists before hashing and keeps
the shape of the hello in a readable prefix, so the same browser keeps one
fingerprint across connections.

Layout::

    t 13 d 15 16 h2 _ 8daaf6152771 _ e5627efa2ab1
    |  | |  |  |  |    |              |
    |  | |  |  |  |    |              extension hash
    |  | |  |  |  |    cipher hash
    |  | |  |  |  first and last character of the first ALPN value
    |  | |  |  extension count
    |  | |  cipher count
    |  | SNI present ("d") or absent ("i")
    |  highest supported TLS version
    transport: t for TLS over TCP, q for QUIC, d for DTLS

The examples in ``tests/test_ja4.py`` are the worked examples from the
specification, so a change that breaks the definition fails the suite.
"""

from __future__ import annotations

import hashlib
from typing import Iterable, Optional

TRANSPORT_TCP = "t"
TRANSPORT_QUIC = "q"
TRANSPORT_DTLS = "d"

VERSION_NAMES = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
    0xFEFF: "d1",
    0xFEFD: "d2",
    0xFEFC: "d3",
}

SNI_EXTENSION = 0x0000
ALPN_EXTENSION = 0x0010
SIGNATURE_ALGORITHMS_EXTENSION = 0x000D
SUPPORTED_VERSIONS_EXTENSION = 0x002B

EMPTY_HASH = "000000000000"


def is_grease(value: int) -> bool:
    """GREASE values are 0x0a0a, 0x1a1a ... 0xfafa."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def _hex(value: int) -> str:
    return "%04x" % value


def _alnum(byte: int) -> Optional[str]:
    if 0x30 <= byte <= 0x39 or 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A:
        return chr(byte)
    return None


def alpn_code(first: bytes) -> str:
    """First and last character of the first ALPN value, "00" when absent.

    A non-alphanumeric byte is represented by the matching character of the
    value's hex form, exactly as the specification's examples require.
    """
    if not first:
        return "00"
    head, tail = _alnum(first[0]), _alnum(first[-1])
    if head is not None and tail is not None:
        return head + tail
    hexed = first.hex()
    return hexed[0] + hexed[-1]


def version_code(protocol_version: int, supported_versions: Iterable[int] = ()) -> str:
    """Highest version offered in supported_versions, else the record version."""
    candidates = [v for v in supported_versions if not is_grease(v)]
    chosen = max(candidates) if candidates else protocol_version
    return VERSION_NAMES.get(chosen, "00")


def cipher_hash(ciphers: Iterable[int]) -> str:
    values = sorted(_hex(c) for c in ciphers)
    if not values:
        return EMPTY_HASH
    return hashlib.sha256(",".join(values).encode()).hexdigest()[:12]


def extension_hash(extensions: Iterable[int], signature_algorithms: Iterable[int] = ()) -> str:
    values = sorted(_hex(e) for e in extensions if e not in (SNI_EXTENSION, ALPN_EXTENSION))
    if not values:
        return EMPTY_HASH
    joined = ",".join(values)
    sigalgs = ",".join(_hex(s) for s in signature_algorithms)
    if sigalgs:
        joined += "_" + sigalgs
    return hashlib.sha256(joined.encode()).hexdigest()[:12]


# The method codes are the Wireshark dissector's table, which the JA4H specification adopts: the
# first two letters of the method, with PRI and PURGE sharing "pr" because the table does. A
# method outside it writes "00" rather than an invented code.
METHOD_CODES = {
    "ACL": "ac", "BASELINE-CONTROL": "ba", "BIND": "bi", "CHECKIN": "cn", "CHECKOUT": "ct",
    "CONNECT": "co", "COPY": "cy", "DELETE": "de", "GET": "ge", "HEAD": "he", "LABEL": "la",
    "LINK": "li", "LOCK": "lo", "MERGE": "me", "MKACTIVITY": "ma", "MKCALENDAR": "mc",
    "MKCOL": "ml", "MKREDIRECTREF": "mr", "MKWORKSPACE": "mw", "MOVE": "mo", "M-SEARCH": "ms",
    "NOTIFY": "no", "OPTIONS": "op", "PATCH": "pa", "POST": "po", "PRI": "pr", "PROPFIND": "pf",
    "PROPPATCH": "pp", "PURGE": "pr", "PUT": "pu", "REBIND": "rb", "REPORT": "rp", "SEARCH": "se",
    "SUBSCRIBE": "su", "TRACE": "tr", "UNBIND": "ub", "UNCHECKOUT": "uc", "UNLINK": "ui",
    "UNLOCK": "uo", "UNSUBSCRIBE": "un", "UPDATE": "up", "UPDATEREDIRECTREF": "ur",
    "VERSION-CONTROL": "ve",
}

# Cookie and Referer are excluded from the header hash and counted by their own two characters,
# so the header list the count and the hash read is the same list.
_JA4H_EXCLUDED = {"cookie", "referer"}


def _http_version_code(version: str) -> str:
    """Two characters for the HTTP version: "HTTP/1.1" is 11, "HTTP/1.0" is 10."""
    text = version.split("/", 1)[-1].replace(".", "")
    digits = "".join(c for c in text if c.isdigit())
    return (digits + "00")[:2] if digits else "00"


def _language_code(first: Optional[str]) -> str:
    """The first Accept-Language value in four characters, "0000" when absent.

    A letter is written in lower case, a hyphen and whitespace are skipped, and every other
    character is written as two hex digits - so "en-US" is enus and "*" is 2a00.
    """
    if not first:
        return "0000"
    text = first.split(",")[0].strip()
    out = ""
    for char in text:
        if char in " \t-":
            continue
        if char.isalpha() and char.isascii():
            out += char.lower()
        else:
            out += "%02x" % ord(char)
        if len(out) >= 4:
            break
    return (out + "0000")[:4]


def build_http(*, method: str, version: str, header_names: Iterable[str],
               cookie: Optional[str] = None, referer: Optional[str] = None,
               accept_language: Optional[str] = None) -> tuple[str, str, str]:
    """Return (ja4h, ja4h_raw, ja4h_raw_original_order) for one HTTP request.

    Layout::

        ge 11 c r 06 enus _ 8c2f9ef95269 _ 2a79f5d9f8b3 _ 7b4d78c057bc
        |  |  | |  |  |      |              |              |
        |  |  | |  |  |      |              |              hash of the sorted cookie pairs
        |  |  | |  |  |      |              hash of the sorted cookie names
        |  |  | |  |  |      hash of the header names, in wire order
        |  |  | |  |  the first Accept-Language value
        |  |  | |  header count, Cookie and Referer excluded
        |  |  | Referer present (r) or absent (n)
        |  |  Cookie present (c) or absent (n)
        |  the HTTP version
        method code

    Header names are hashed as the client wrote them, in the order it wrote them: the published
    vector for a single "User-Agent" header is b8bcd45ac095, which is that string's hash, not
    its lower-case form's. Cookie names and pairs are sorted, because a browser's cookie order
    follows the path and would otherwise make one client look like several.
    """
    names = [name for name in header_names if name.strip().lower() not in _JA4H_EXCLUDED]
    has_cookie = bool(cookie)
    pairs = []
    if has_cookie:
        for item in (cookie or "").split(";"):
            name, _, value = item.partition("=")
            name = name.strip()
            if name:
                pairs.append((name, value.strip()))
    prefix = "%s%s%s%s%02d%s" % (
        METHOD_CODES.get(method.upper(), "00"),
        _http_version_code(version),
        "c" if has_cookie else "n",
        "r" if referer else "n",
        min(len(names), 99),
        _language_code(accept_language),
    )
    header_hash = (hashlib.sha256(",".join(names).encode()).hexdigest()[:12]
                   if names else hashlib.sha256(b"").hexdigest()[:12])
    if pairs:
        cookie_names = hashlib.sha256(
            ",".join(sorted(name for name, _ in pairs)).encode()).hexdigest()[:12]
        cookie_values = hashlib.sha256(
            ",".join(sorted("%s=%s" % (name, value) for name, value in pairs)).encode()
        ).hexdigest()[:12]
    else:
        cookie_names = cookie_values = EMPTY_HASH
    fingerprint = "%s_%s_%s_%s" % (prefix, header_hash, cookie_names, cookie_values)
    sorted_names = ",".join(sorted(name for name, _ in pairs))
    sorted_pairs = ",".join(sorted("%s=%s" % (name, value) for name, value in pairs))
    raw = "%s_%s_%s_%s" % (prefix, ",".join(names), sorted_names, sorted_pairs)
    raw_original = "%s_%s_%s_%s" % (
        prefix, ",".join(names),
        ",".join(name for name, _ in pairs),
        ",".join("%s=%s" % (name, value) for name, value in pairs))
    return fingerprint, raw, raw_original


def build_server(*, transport: str, protocol_version: int, cipher: int,
                 extensions: Iterable[int], alpn_first: bytes = b"") -> tuple[str, str]:
    """Return (ja4s, ja4s_raw) for one server hello.

    The server side of JA4, and shorter than the client's because a server chooses one
    cipher instead of offering a list. Layout::

        t 12 02 00 _ c030 _ 5fbb12310400
        | |  |  |    |      |
        | |  |  |    |      extension hash: SHA-256 of the wire-order list, first 12 hex
        | |  |  |    the one cipher suite the server selected, four lowercase hex digits
        | |  |  the ALPN the server selected, first and last character, "00" when none
        | |  extension count
        | the version the server selected
        transport: t for TLS over TCP, q for QUIC

    Two things differ from the client fingerprint on purpose. The extension list is hashed in
    the order the server sent it, not sorted: a server's order is its own, and sorting it would
    throw away the part that distinguishes one server build from another. And the cipher is
    written out rather than hashed, because there is only one.
    """
    version = VERSION_NAMES.get(protocol_version, "00")
    ext_list = [e for e in extensions if not is_grease(e)]
    prefix = "%s%s%02d%s" % (transport, version, min(len(ext_list), 99),
                             alpn_code(alpn_first))
    values = [_hex(e) for e in ext_list]
    ext_hash = (hashlib.sha256(",".join(values).encode()).hexdigest()[:12]
                if values else EMPTY_HASH)
    fingerprint = "%s_%s_%s" % (prefix, _hex(cipher), ext_hash)
    raw = "%s_%s_%s" % (prefix, _hex(cipher), ",".join(values))
    return fingerprint, raw


def build(*, transport: str, protocol_version: int, has_sni: bool,
          ciphers: Iterable[int], extensions: Iterable[int],
          alpn_first: bytes = b"", signature_algorithms: Iterable[int] = (),
          supported_versions: Iterable[int] = ()) -> tuple[str, str]:
    """Return (ja4, ja4_raw) for one client hello."""
    cipher_list = [c for c in ciphers if not is_grease(c)]
    extension_list = [e for e in extensions if not is_grease(e)]
    sigalg_list = [s for s in signature_algorithms if not is_grease(s)]

    prefix = "%s%s%s%02d%02d%s" % (
        transport,
        version_code(protocol_version, supported_versions),
        "d" if has_sni else "i",
        min(len(cipher_list), 99),
        min(len(extension_list), 99),
        alpn_code(alpn_first),
    )
    fingerprint = "%s_%s_%s" % (prefix, cipher_hash(cipher_list),
                                extension_hash(extension_list, sigalg_list))
    raw = "%s_%s_%s_%s" % (
        prefix,
        ",".join(_hex(c) for c in sorted(cipher_list)),
        ",".join(_hex(e) for e in sorted(extension_list) if e not in (SNI_EXTENSION, ALPN_EXTENSION)),
        ",".join(_hex(s) for s in sigalg_list),
    )
    return fingerprint, raw
