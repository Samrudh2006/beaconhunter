"""QUIC Initial packet decryption, so a handshake over UDP can be read like one over TCP.

A QUIC Initial packet is encrypted, but not with a secret only the two endpoints have. RFC 9001
section 5.2 derives both directions' Initial keys from the Destination Connection ID of the
client's first Initial packet and a salt that depends on the version, so a capture on its own is
enough: no key log, no session secrets, nothing the analyst has to be given. That is what makes
a QUIC fingerprint honest to compute from a pcap, and it is the only part of QUIC this module
touches - Handshake and 1-RTT packets use real secrets and are out of reach here, which is said
plainly rather than left to be discovered.

What it implements, and nothing more:

    HKDF-Extract / HKDF-Expand-Label      RFC 5869 and RFC 8446 section 7.1
    AES-128 block encryption              FIPS-197, forward direction only
    AES-128-GCM                           NIST SP 800-38D, for the Initial payload
    header protection                     RFC 9001 section 5.4, AES-ECB over the sample
    CRYPTO frame reassembly               RFC 9000 section 19.6, in offset order

Pure Python on purpose: the engine installs nothing, and a fingerprint tool that needs a
cryptography package to read a handshake is a fingerprint tool that is not installed on the box
that has the capture. The cost is real and measured rather than hidden - see the note in
DEVELOPMENT.md for the per-packet time on the fixture this was built against.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

# Version-specific salts, RFC 9001 section 5.2 and the v2 draft that became RFC 9369.
SALTS = {
    0x00000001: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),  # v1
    0x6B3343CF: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),  # v2
    0xFF00001D: bytes.fromhex("afbfec289993d24c9e9786f19c6111e04390a899"),  # draft-29
}

SAMPLE_SIZE = 16
INITIAL_KEY_LEN = 16
INITIAL_IV_LEN = 12
INITIAL_HP_LEN = 16


# --- AES-128, forward direction -------------------------------------------------------------

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(value: int) -> int:
    value <<= 1
    return (value ^ 0x1B) & 0xFF if value & 0x100 else value


def _expand_key(key: bytes) -> list:
    """The eleven 16-byte round keys, FIPS-197 section 5.2 for a 128-bit key."""
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[b] for b in temp]
            temp[0] ^= _RCON[i // 4 - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    return [sum(words[r * 4:r * 4 + 4], []) for r in range(11)]


def _add_round_key(state: list, key: list) -> list:
    return [a ^ b for a, b in zip(state, key)]


def _sub_bytes(state: list) -> list:
    return [_SBOX[b] for b in state]


def _shift_rows(state: list) -> list:
    # Column-major, as FIPS-197 writes the state: index = column * 4 + row.
    out = list(state)
    for row in range(4):
        column = [state[c * 4 + row] for c in range(4)]
        column = column[row:] + column[:row]
        for c in range(4):
            out[c * 4 + row] = column[c]
    return out


def _mix_columns(state: list) -> list:
    out = list(state)
    for c in range(4):
        a = state[c * 4:c * 4 + 4]
        total = a[0] ^ a[1] ^ a[2] ^ a[3]
        out[c * 4 + 0] = a[0] ^ total ^ _xtime(a[0] ^ a[1])
        out[c * 4 + 1] = a[1] ^ total ^ _xtime(a[1] ^ a[2])
        out[c * 4 + 2] = a[2] ^ total ^ _xtime(a[2] ^ a[3])
        out[c * 4 + 3] = a[3] ^ total ^ _xtime(a[3] ^ a[0])
    return out


class AES128:
    """One AES-128 block encryption. Decryption is not implemented: QUIC needs encryption."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("AES-128 takes a 16-byte key, got %d" % len(key))
        self._keys = _expand_key(key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("a block is 16 bytes, got %d" % len(block))
        state = _add_round_key(list(block), self._keys[0])
        for round_key in self._keys[1:-1]:
            state = _mix_columns(_shift_rows(_sub_bytes(state)))
            state = _add_round_key(state, round_key)
        state = _shift_rows(_sub_bytes(state))
        return bytes(_add_round_key(state, self._keys[-1]))


# --- GHASH and GCM --------------------------------------------------------------------------

def _gf_multiply(x: int, y: int) -> int:
    """Multiplication in GF(2^128) with the GCM polynomial, SP 800-38D section 6.3."""
    result = 0
    for bit in range(127, -1, -1):
        if (y >> bit) & 1:
            result ^= x
        if x & 1:
            x = (x >> 1) ^ 0xE1000000000000000000000000000000
        else:
            x >>= 1
    return result


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for offset in range(0, len(data), 16):
        block = data[offset:offset + 16]
        y = _gf_multiply(y ^ int.from_bytes(block.ljust(16, b"\0"), "big"), h)
    return y


def _gcm_tag(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    h = int.from_bytes(AES128(key).encrypt_block(b"\0" * 16), "big")
    padded_aad = aad + b"\0" * (-len(aad) % 16)
    padded_ct = ciphertext + b"\0" * (-len(ciphertext) % 16)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)
    y = _ghash(h, padded_aad + padded_ct + lengths)
    mask = AES128(key).encrypt_block(nonce + b"\0\0\0\1")
    return (y ^ int.from_bytes(mask, "big")).to_bytes(16, "big")


def _ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """The keystream GCM uses: AES over nonce||counter, starting at counter 2."""
    aes = AES128(key)
    out = bytearray()
    for index in range(0, len(data), 16):
        counter = index // 16 + 2
        block = aes.encrypt_block(nonce + struct.pack(">I", counter))
        out += bytes(a ^ b for a, b in zip(data[index:index + 16], block))
    return bytes(out)


def gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
                aad: bytes = b"") -> bytes:
    """Plaintext, or ValueError when the tag does not authenticate."""
    expected = _gcm_tag(key, nonce, ciphertext, aad)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("the GCM tag does not authenticate this packet")
    return _ctr(key, nonce, ciphertext)


# --- HKDF, and the Initial keys -------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    """RFC 8446 section 7.1: the HkdfLabel structure, with an empty context."""
    full = b"tls13 " + label.encode()
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


class InitialKeys:
    """One direction's Initial keys: the packet key, the IV and the header-protection key."""

    def __init__(self, secret: bytes) -> None:
        self.key = hkdf_expand_label(secret, "quic key", INITIAL_KEY_LEN)
        self.iv = hkdf_expand_label(secret, "quic iv", INITIAL_IV_LEN)
        self.hp = hkdf_expand_label(secret, "quic hp", INITIAL_HP_LEN)


def initial_keys(client_dcid: bytes, version: int) -> tuple:
    """(client, server) InitialKeys for this version, from the client's first Initial DCID."""
    salt = SALTS.get(version)
    if salt is None:
        raise ValueError("no Initial salt for QUIC version 0x%08x" % version)
    initial_secret = hkdf_extract(salt, client_dcid)
    client = hkdf_expand_label(initial_secret, "client in", 32)
    server = hkdf_expand_label(initial_secret, "server in", 32)
    return InitialKeys(client), InitialKeys(server)


# --- packets --------------------------------------------------------------------------------

def unprotect(packet: bytes, keys: InitialKeys) -> tuple:
    """(header, packet_number, offset) after unmasking, RFC 9001 section 5.4.1.

    The sample is taken four bytes past the packet number offset, which is why the packet number
    length is read from the *unmasked* first byte after the fact rather than before: the sample
    position does not depend on it, and assuming a four-byte number here is the mistake this
    function exists to avoid. A sender that writes a one-, two- or three-byte number is handled
    by reading the length out of the unmasked low bits, which is what the RFC says to do.
    """
    if len(packet) < 5 + 4 + SAMPLE_SIZE:
        raise ValueError("too short to carry a sample")
    # The packet number offset for a long header: 1 + 4 version + 1 dcil + dcil + 1 scil
    # + scil, then the token length and token for an Initial.
    dcil = packet[5]
    offset = 6 + dcil
    scil = packet[offset]
    offset += 1 + scil
    token_length, width = _varint(packet, offset)
    if token_length is None:
        raise ValueError("no token length")
    offset += width + token_length
    # An Initial header carries the token, then a Length varint covering the packet number and
    # the payload. Both come before the packet number, and the sample position depends on the
    # offset they leave, so missing one of them shifts every sample by a byte or two and the
    # packet decrypts to nothing rather than to a wrong answer.
    length, width = _varint(packet, offset)
    if length is None:
        raise ValueError("no length")
    offset += width
    if offset + 4 + SAMPLE_SIZE > len(packet):
        raise ValueError("the sample runs past the packet")
    mask = AES128(keys.hp).encrypt_block(packet[offset + 4:offset + 4 + SAMPLE_SIZE])
    first = packet[0] ^ (mask[0] & 0x0F)
    pn_length = (first & 0x03) + 1
    number = 0
    for index in range(pn_length):
        number = (number << 8) | (packet[offset + index] ^ mask[1 + index])
    header = bytes([first]) + packet[1:offset] + bytes(
        packet[offset + index] ^ mask[1 + index] for index in range(pn_length))
    return header, number, offset


def remove_header_protection(packet: bytes, keys: InitialKeys) -> tuple:
    """(first_byte, packet_number, pn_offset) - the older shape, kept for callers that want it."""
    header, number, offset = unprotect(packet, keys)
    return header[0], number, offset


def _varint(buf: bytes, offset: int):
    """QUIC variable-length integer: two prefix bits choose the width."""
    if offset >= len(buf):
        return None, 0
    length = 1 << (buf[offset] >> 6)
    if offset + length > len(buf):
        return None, 0
    value = buf[offset] & 0x3F
    for index in range(1, length):
        value = (value << 8) | buf[offset + index]
    return value, length


def decrypt_initial(packet: bytes, keys: InitialKeys) -> tuple:
    """(frames, packet_number) - the decrypted frame bytes after the packet number.

    The associated data is the whole long header up to and including the packet number, with
    the header protection removed, which is what RFC 9001 section 5.3 says to pass to AEAD.
    """
    header, number, offset = unprotect(packet, keys)
    # unprotect returns the header through the end of the packet number, so its length is where
    # the encrypted payload starts.
    body = packet[len(header):]
    if len(body) < 16:
        raise ValueError("no room for a tag")
    nonce = bytes(a ^ b for a, b in zip(keys.iv, number.to_bytes(12, "big")))
    plain = gcm_decrypt(keys.key, nonce, body[:-16], body[-16:], aad=header)
    return plain, number


def crypto_stream(frames: bytes) -> bytes:
    """The CRYPTO frames' payload, reassembled in offset order (RFC 9000 section 19.6)."""
    pieces, offset = {}, 0
    while offset < len(frames):
        kind = frames[offset]
        offset += 1
        if kind == 0x00:          # PADDING
            continue
        if kind == 0x01:          # PING
            continue
        if kind == 0x02 or kind == 0x03:   # ACK, with and without the ECN counts
            _, width = _varint(frames, offset)
            offset += width
            _, width = _varint(frames, offset)
            offset += width
            count, width = _varint(frames, offset)
            offset += width
            first_range, width = _varint(frames, offset)
            offset += width
            if kind == 0x03:
                for _ in range(3):
                    _, width = _varint(frames, offset)
                    offset += width
            offset += 2 * count if count is not None else 0
            continue
        if kind == 0x06:          # CRYPTO
            start, width = _varint(frames, offset)
            offset += width
            length, width = _varint(frames, offset)
            offset += width
            if start is None or length is None:
                break
            pieces[start] = frames[offset:offset + length]
            offset += length
            continue
        # Any other frame type in an Initial packet is either padding we already passed or a
        # frame this module does not need; stop rather than guess at its length.
        break
    return b"".join(pieces[key] for key in sorted(pieces))
