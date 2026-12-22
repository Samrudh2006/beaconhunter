"""Minimal, dependency-free readers for classic pcap and pcapng files.

Only the parts needed by BeaconHunter are implemented: packet timestamps,
link-layer type and the raw frame bytes.  Both byte orders and both
microsecond/nanosecond timestamp resolutions are supported.
"""

from __future__ import annotations

import struct
from typing import BinaryIO, Iterator, NamedTuple


class PcapError(Exception):
    """Raised when a capture file cannot be parsed."""


class Record(NamedTuple):
    ts: float          # absolute epoch seconds
    linktype: int      # LINKTYPE_* value
    data: bytes        # raw frame, starting at the link layer


PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_MAGIC_NS_LE = 0xA1B23C4D
PCAP_MAGIC_NS_BE = 0x4D3CB2A1
PCAPNG_SHB = 0x0A0D0D0A

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276


def _iter_pcap(fh: BinaryIO, magic: int) -> Iterator[Record]:
    if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
        endian = "<"
    else:
        endian = ">"
    nano = magic in (PCAP_MAGIC_NS_LE, PCAP_MAGIC_NS_BE)
    header = fh.read(20)  # global header minus the 4-byte magic
    if len(header) < 20:
        raise PcapError("truncated pcap global header")
    _, _, _, _, snaplen, network = struct.unpack(endian + "HHiIII", header)
    if network & 0xFFFF0000:
        # Newer files pack additional information into the upper bits.
        network &= 0x0000FFFF
    scale = 1e-9 if nano else 1e-6
    rec_fmt = endian + "IIII"
    rec_size = struct.calcsize(rec_fmt)
    while True:
        buf = fh.read(rec_size)
        if len(buf) < rec_size:
            return
        sec, frac, caplen, _origlen = struct.unpack(rec_fmt, buf)
        if caplen > 0x4000000:  # 64 MiB safety valve against corrupt files
            raise PcapError("implausible capture length %d" % caplen)
        data = fh.read(caplen)
        if len(data) < caplen:
            return
        yield Record(sec + frac * scale, network, data)


def _iter_pcapng(fh: BinaryIO) -> Iterator[Record]:
    interfaces: list[tuple[int, int, bool]] = []  # (linktype, snaplen, if_tsresol_nano)
    tsresol: list[int] = []
    endian = "<"
    while True:
        head = fh.read(8)
        if len(head) < 8:
            return
        block_type, block_len = struct.unpack(endian + "II", head)
        if block_type == PCAPNG_SHB:
            # Re-read the byte-order magic to work out the endianness.
            bom = fh.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("bad pcapng byte-order magic")
            rest = fh.read(block_len - 12)
            if len(rest) < block_len - 12:
                return
            continue
        body = fh.read(block_len - 8)
        if len(body) < block_len - 8:
            return
        if block_type == 0x00000001:  # Interface Description Block
            linktype, _res, snaplen = struct.unpack(endian + "HHI", body[:8])
            interfaces.append((linktype, snaplen, False))
            tsresol.append(6)
            # Walk options looking for if_tsresol (code 9).
            pos = 8
            while pos + 4 <= len(body) - 4:
                code, length = struct.unpack(endian + "HH", body[pos:pos + 4])
                if code == 0:
                    break
                val = body[pos + 4:pos + 4 + length]
                if code == 9 and val:
                    v = val[0]
                    tsresol[-1] = v & 0x7F if not (v & 0x80) else 6
                    interfaces[-1] = (linktype, snaplen, not (v & 0x80))
                pos += 4 + length + ((4 - length % 4) % 4)
            continue
        if block_type == 0x00000006:  # Enhanced Packet Block
            iface, ts_hi, ts_lo, caplen, _origlen = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(interfaces):
                continue
            linktype, _snaplen, nano = interfaces[iface]
            scale = 1e-9 if nano else 1e-6
            if not nano and tsresol[iface] != 6:
                scale = 10.0 ** (-tsresol[iface])
            ts = ((ts_hi << 32) | ts_lo) * scale
            data = body[20:20 + caplen]
            yield Record(ts, linktype, data)
            continue
        if block_type == 0x00000003:  # Simple Packet Block
            if not interfaces:
                continue
            _origlen = struct.unpack(endian + "I", body[:4])[0]
            linktype = interfaces[0][0]
            yield Record(0.0, linktype, body[4:])
            continue
        # Other block types (NRB, ISB, custom) are skipped by length.


def iter_records(path: str) -> Iterator[Record]:
    """Yield every packet record in *path* (pcap or pcapng)."""
    with open(path, "rb") as fh:
        magic_bytes = fh.read(4)
        if len(magic_bytes) < 4:
            raise PcapError("empty capture file")
        magic = struct.unpack("<I", magic_bytes)[0]
        if magic == PCAPNG_SHB:
            yield from _iter_pcapng(fh)
            return
        if magic not in (PCAP_MAGIC_LE, PCAP_MAGIC_BE, PCAP_MAGIC_NS_LE, PCAP_MAGIC_NS_BE):
            raise PcapError("not a pcap or pcapng file")
        yield from _iter_pcap(fh, magic)


def sniff_linktype(path: str) -> int:
    with open(path, "rb") as fh:
        magic_bytes = fh.read(4)
        magic = struct.unpack("<I", magic_bytes)[0]
        if magic == PCAPNG_SHB:
            fh.seek(0)
            for rec in _iter_pcapng(fh):
                return rec.linktype
            raise PcapError("pcapng file with no packets")
        if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
            endian = "<"
        elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE):
            endian = ">"
        else:
            raise PcapError("not a pcap or pcapng file")
        header = fh.read(20)
        network = struct.unpack(endian + "HHiIII", header)[5]
        return network & 0x0000FFFF
