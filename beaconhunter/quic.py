"""QUIC header parsing.

QUIC is TLS over UDP, and the handshake lives in the payload of Initial
packets, which QUIC encrypts with keys derived from the connection ID and a
version-specific salt.  This module reads what is not encrypted: the version,
the packet type, the connection IDs and the length fields.  That is enough to
say a flow is QUIC, to score it for periodicity like any other flow, and to
say plainly that its handshake is encrypted rather than to treat it as an
unreadable blob.

Long header, version 1 (RFC 9000) and version 2 (RFC 9369)::

    byte 0      header form (0x80), fixed bit (0x40), type (0x30), ...
    bytes 1-4   version, 0x00000000 means version negotiation
    byte 5      destination connection ID length, then that many bytes
    next        source connection ID length, then that many bytes
    Initial     token length (varint), token, length (varint), payload

Short header packets carry no version, so a flow is only called QUIC after a
long header has been seen on it.
"""

from __future__ import annotations

from typing import NamedTuple, Optional

VERSION_1 = 0x00000001
VERSION_2 = 0x6B3343CF
VERSION_NEGOTIATION = 0x00000000

VERSION_NAMES = {
    VERSION_1: "v1",
    VERSION_2: "v2",
    0xFF00001D: "draft-29",
    0xFF00001C: "draft-28",
}

PACKET_TYPES_V1 = {0: "initial", 1: "0-rtt", 2: "handshake", 3: "retry"}
PACKET_TYPES_V2 = {0: "retry", 1: "initial", 2: "0-rtt", 3: "handshake"}

MAX_CONNECTION_ID = 20


class QuicHeader(NamedTuple):
    version: int
    version_name: str
    packet_type: str
    dcid: str
    scid: str
    payload_offset: int

    @property
    def is_initial(self) -> bool:
        return self.packet_type == "initial"


def _varint(buf: bytes, offset: int) -> Optional[tuple[int, int]]:
    """QUIC variable-length integer: two prefix bits choose the width."""
    if offset >= len(buf):
        return None
    first = buf[offset]
    width = 1 << (first >> 6)
    if offset + width > len(buf):
        return None
    value = first & 0x3F
    for i in range(1, width):
        value = (value << 8) | buf[offset + i]
    return value, offset + width


def looks_like_quic(data: bytes) -> bool:
    """Cheap test: a long header with the fixed bit set and sane lengths.

    A TLS record starts with 0x16, so its high bit is clear and this returns
    false for it.  The connection ID lengths are checked for every version,
    known or not, because a random UDP payload can easily start with a byte
    that looks like a long header.
    """
    if len(data) < 7:
        return False
    if not data[0] & 0x80 or not data[0] & 0x40:
        return False
    version = int.from_bytes(data[1:5], "big")
    if not is_known_version(version):
        return False
    dcid_len = data[5]
    if dcid_len > MAX_CONNECTION_ID or len(data) < 7 + dcid_len:
        return False
    scid_len = data[6 + dcid_len]
    return scid_len <= MAX_CONNECTION_ID


def is_known_version(version: int) -> bool:
    """Version negotiation, v1, v2, or one of the 0xff0000xx drafts.

    Anything else is not called QUIC.  A random UDP payload can start with a
    byte that looks like a long header, and calling NTP traffic QUIC is worse
    than saying nothing: it would put a confident label on a guess.
    """
    if version in VERSION_NAMES or version == VERSION_NEGOTIATION:
        return True
    return 0xFF000000 <= version <= 0xFF0000FF


def parse_header(data: bytes) -> Optional[QuicHeader]:
    """Parse a QUIC long header, or return None if this is not one."""
    if not looks_like_quic(data):
        return None
    version = int.from_bytes(data[1:5], "big")
    offset = 5
    dcid_len = data[offset]
    offset += 1
    if offset + dcid_len > len(data):
        return None
    dcid = data[offset:offset + dcid_len].hex()
    offset += dcid_len
    if offset >= len(data):
        return None
    scid_len = data[offset]
    offset += 1
    if offset + scid_len > len(data):
        return None
    scid = data[offset:offset + scid_len].hex()
    offset += scid_len

    type_bits = (data[0] & 0x30) >> 4
    if version == VERSION_2:
        packet_type = PACKET_TYPES_V2.get(type_bits, "unknown")
    elif version == VERSION_1:
        packet_type = PACKET_TYPES_V1.get(type_bits, "unknown")
    else:
        packet_type = "unknown"

    if packet_type == "initial":
        token = _varint(data, offset)
        if token is not None:
            token_len, after_token = token
            offset = after_token + token_len
            length = _varint(data, offset)
            if length is not None:
                offset = length[1]
    elif packet_type == "retry":
        # Retry carries a token and an integrity tag, no length field.
        offset = min(offset, len(data))

    return QuicHeader(version, VERSION_NAMES.get(version, "0x%08x" % version),
                      packet_type, dcid, scid, min(offset, len(data)))
