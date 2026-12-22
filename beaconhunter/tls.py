"""TLS ClientHello parsing and JA3 fingerprinting.

JA3 is the MD5 of the decimal values of: TLS version, accepted cipher
suites, extension types, supported elliptic curves and EC point formats,
with GREASE values removed.  The same definition as the original
salesforce/ja3 tool is used here so fingerprints are comparable with
public intel feeds.
"""

from __future__ import annotations

import hashlib
from typing import NamedTuple, Optional

from . import ja4 as ja4mod


class ClientHello(NamedTuple):
    tls_version: int
    sni: Optional[str]
    alpn: list[str]
    ja3: str
    ja3_raw: str
    cipher_count: int
    extension_count: int
    ja4: str = ""
    ja4_raw: str = ""


def _is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _u16(buf: bytes, off: int) -> int:
    return (buf[off] << 8) | buf[off + 1]


def parse_client_hello(data: bytes) -> Optional[ClientHello]:
    """Parse the first ClientHello in a TCP payload, or return None."""
    if len(data) < 6 or data[0] != 0x16:
        return None
    # Reassemble the handshake bytes across consecutive TLS records.
    handshake = bytearray()
    pos = 0
    while pos + 5 <= len(data) and data[pos] == 0x16:
        rec_len = _u16(data, pos + 3)
        chunk = data[pos + 5:pos + 5 + rec_len]
        handshake += chunk
        pos += 5 + rec_len
        if len(handshake) >= 4:
            need = 4 + int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= need:
                break
    if len(handshake) < 4 or handshake[0] != 0x01:
        return None
    body = bytes(handshake[4:])
    if len(body) < 35:
        return None
    try:
        version = _u16(body, 0)
        off = 2 + 32  # client_version + random
        sid_len = body[off]
        off += 1 + sid_len
        cs_len = _u16(body, off)
        off += 2
        ciphers = [_u16(body, off + i) for i in range(0, cs_len - 1, 2)]
        off += cs_len
        comp_len = body[off]
        off += 1 + comp_len
        extensions = []
        curves: list[int] = []
        point_formats: list[int] = []
        sigalgs: list[int] = []
        supported_versions: list[int] = []
        alpn_first = b""
        sni = None
        alpn: list[str] = []
        if off + 2 <= len(body):
            ext_total = _u16(body, off)
            off += 2
            end = min(len(body), off + ext_total)
            while off + 4 <= end:
                ext_type = _u16(body, off)
                ext_len = _u16(body, off + 2)
                ext_data = body[off + 4:off + 4 + ext_len]
                extensions.append(ext_type)
                if ext_type == 0 and len(ext_data) >= 5:  # server_name
                    name_len = _u16(ext_data, 3)
                    raw_name = ext_data[5:5 + name_len]
                    sni = raw_name.decode("ascii", "ignore").lower().rstrip(".") or None
                elif ext_type == 10 and len(ext_data) >= 2:  # supported_groups
                    glen = _u16(ext_data, 0)
                    curves = [_u16(ext_data, 2 + i) for i in range(0, glen - 1, 2)]
                elif ext_type == 11 and len(ext_data) >= 1:  # ec_point_formats
                    flen = ext_data[0]
                    point_formats = list(ext_data[1:1 + flen])
                elif ext_type == 16 and len(ext_data) >= 2:  # ALPN
                    p = 2
                    while p + 1 <= len(ext_data):
                        l = ext_data[p]
                        value = ext_data[p + 1:p + 1 + l]
                        if not alpn_first:
                            alpn_first = bytes(value)
                        alpn.append(value.decode("ascii", "ignore"))
                        p += 1 + l
                elif ext_type == 13 and len(ext_data) >= 2:  # signature_algorithms
                    slen = _u16(ext_data, 0)
                    sigalgs = [_u16(ext_data, 2 + i) for i in range(0, slen - 1, 2)]
                elif ext_type == 43 and len(ext_data) >= 1:  # supported_versions
                    vlen = ext_data[0]
                    supported_versions = [_u16(ext_data, 1 + i) for i in range(0, vlen - 1, 2)]
                off += 4 + ext_len
    except (IndexError, ValueError):
        return None

    ciphers = [c for c in ciphers if not _is_grease(c)]
    extensions = [e for e in extensions if not _is_grease(e)]
    curves = [c for c in curves if not _is_grease(c)]
    raw = ",".join([
        str(version),
        "-".join(str(c) for c in ciphers),
        "-".join(str(e) for e in extensions),
        "-".join(str(c) for c in curves),
        "-".join(str(f) for f in point_formats),
    ])
    ja3 = hashlib.md5(raw.encode()).hexdigest()
    ja4, ja4_raw = ja4mod.build(
        transport=ja4mod.TRANSPORT_TCP,
        protocol_version=version,
        has_sni=sni is not None,
        ciphers=ciphers,
        extensions=extensions,
        alpn_first=alpn_first,
        signature_algorithms=sigalgs,
        supported_versions=supported_versions,
    )
    return ClientHello(version, sni, alpn, ja3, raw, len(ciphers), len(extensions),
                       ja4, ja4_raw)
