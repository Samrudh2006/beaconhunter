"""Link-layer, IP, TCP and UDP decoding for the fields BeaconHunter scores.

Deliberately small: we need five-tuples, flags, payload sizes, the first
bytes of the payload (for TLS/DNS) and nothing else.
"""

from __future__ import annotations

import struct
from typing import NamedTuple, Optional

from . import pcap


class Packet(NamedTuple):
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: int          # 6 = TCP, 17 = UDP
    tcp_flags: int      # 0 for UDP
    payload: bytes      # transport payload, truncated by the caller
    ip_len: int         # total IP length as seen on the wire


# A capture is a conversation between a handful of addresses, so the same four
# bytes are formatted millions of times. The cache is bounded so a spoofed scan
# cannot grow it without limit, and it is keyed by the raw bytes so it costs one
# hash per packet instead of four indexing operations and a string format.
_IPV4_CACHE: dict = {}
_IPV4_CACHE_MAX = 65536


def _ipv4(raw: bytes) -> str:
    text = _IPV4_CACHE.get(raw)
    if text is not None:
        return text
    text = "%d.%d.%d.%d" % (raw[0], raw[1], raw[2], raw[3])
    if len(_IPV4_CACHE) < _IPV4_CACHE_MAX:
        _IPV4_CACHE[raw] = text
    return text


_IPV6_CACHE: dict = {}


def _ipv6(raw: bytes) -> str:
    """RFC 5952 text form, pure Python so it also runs under Pyodide."""
    cached = _IPV6_CACHE.get(raw)
    if cached is not None:
        return cached
    text = _format_ipv6(raw)
    if len(_IPV6_CACHE) < _IPV4_CACHE_MAX:
        _IPV6_CACHE[raw] = text
    return text


def _format_ipv6(raw: bytes) -> str:
    groups = ["%x" % ((raw[i] << 8) | raw[i + 1]) for i in range(0, 16, 2)]
    best_start, best_len, i = -1, 0, 0
    while i < 8:
        if groups[i] == "0":
            j = i
            while j < 8 and groups[j] == "0":
                j += 1
            if j - i > best_len:
                best_start, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_len >= 2:
        left = ":".join(groups[:best_start])
        right = ":".join(groups[best_start + best_len:])
        return left + "::" + right
    return ":".join(groups)


TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def _mac_and_offset(linktype: int, data: bytes) -> Optional[tuple[int, int]]:
    if linktype == pcap.LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        # 802.1Q / QinQ VLAN tags
        while ethertype in (0x8100, 0x88A8) and len(data) >= offset + 4:
            ethertype = struct.unpack("!H", data[offset + 2:offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            return 0x0800, offset
        if ethertype == 0x86DD:
            return 0x86DD, offset
        return None
    if linktype == pcap.LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None
        proto = struct.unpack("!H", data[14:16])[0]
        if proto in (0x0800, 0x86DD):
            return proto, 16
        return None
    if linktype == pcap.LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return None
        proto = struct.unpack("!H", data[0:2])[0]
        if proto in (0x0800, 0x86DD):
            return proto, 20
        return None
    if linktype in (pcap.LINKTYPE_NULL, pcap.LINKTYPE_LOOP):
        # BSD loopback headers start with a four-byte address family, so the IP
        # header is at offset 4. Reading them as raw IP made every frame from
        # `tcpdump -i lo0` look like nothing at all: the family bytes were read
        # as an IP version and the frame was dropped.
        if len(data) < 4:
            return None
        # NULL writes the family in host byte order, LOOP in network order.
        order = ">" if linktype == pcap.LINKTYPE_LOOP else "<"
        family = struct.unpack(order + "I", data[:4])[0]
        if family == 2:  # AF_INET
            return 0x0800, 4
        if family in (24, 28, 30):  # AF_INET6 as the BSDs and Linux spell it
            return 0x86DD, 4
        return None
    if linktype == pcap.LINKTYPE_RAW:
        if not data:
            return None
        version = data[0] >> 4
        if version == 4:
            return 0x0800, 0
        if version == 6:
            return 0x86DD, 0
        return None
    return None


SUPPORTED_LINKTYPES = (pcap.LINKTYPE_ETHERNET, pcap.LINKTYPE_LINUX_SLL,
                       pcap.LINKTYPE_LINUX_SLL2, pcap.LINKTYPE_NULL,
                       pcap.LINKTYPE_LOOP, pcap.LINKTYPE_RAW)


def supported_linktype(linktype: int) -> bool:
    """Whether the link layer is one this decoder reads at all.

    The warning that no frame could be parsed used to blame the link type for any
    capture that produced nothing, which said "unsupported link type 1" about
    Ethernet frames carrying ARP: a hole the tool does not have, reported as one.
    """
    return linktype in SUPPORTED_LINKTYPES


def skip_reason(linktype: int, data: bytes) -> str:
    """Why parse() would refuse this frame, in one word, for the coverage count.

    A capture where the engine skipped a fifth of the frames currently reads
    exactly like one where it saw everything, so the skips are counted and named.
    This re-reads only the few bytes the decision depends on and is called only
    for frames parse() already refused.
    """
    layer = _mac_and_offset(linktype, data)
    if layer is None:
        # "unreadable link layer" was the label for every Ethernet frame that did not
        # carry IP, and on real corporate traffic that is mostly ARP, Cisco discovery
        # and 802.3 LLC/SNAP - frames whose link layer read perfectly well. Reading the
        # ethertype here costs two bytes and names the real reason.
        if linktype == pcap.LINKTYPE_ETHERNET and len(data) >= 14:
            ethertype = struct.unpack("!H", data[12:14])[0]
            if ethertype <= 1500:
                return "llc_snap"      # 802.3 length field: LLC/SNAP, not decoded
            if ethertype == 0x0806:
                return "arp"
            return "not_ip"
        return "unreadable_link"
    ethertype, offset = layer
    if ethertype == 0x0800:
        if len(data) < offset + 20:
            return "truncated_header"
        if data[offset] >> 4 != 4:
            return "not_ipv4"
        ihl = (data[offset] & 0x0F) * 4
        if ihl < 20:
            return "truncated_header"
        frag = struct.unpack("!H", data[offset + 6:offset + 8])[0]
        if frag & 0x1FFF:
            return "fragment"
        proto = data[offset + 9]
        if proto not in (6, 17):
            return "icmp" if proto in (1, 58) else "not_tcp_or_udp"
        return "truncated_header"
    if ethertype == 0x86DD:
        # IPv6 is parsed, so "IPv6 not parsed" was never a true reason: it was the
        # label for every IPv6 frame that failed, and it told a reader the tool
        # cannot read IPv6 at all. The reasons below mirror what parse() decides, so
        # the coverage block names the real one.
        if len(data) < offset + 40:
            return "truncated_header"
        if data[offset] >> 4 != 6:
            return "not_ipv6"
        nxt = data[offset + 6]
        l4 = offset + 40
        hops = 0
        while nxt in (0, 43, 60) and hops < 4 and len(data) >= l4 + 8:
            nxt_len = (data[l4 + 1] + 1) * 8
            nxt = data[l4]
            l4 += nxt_len
            hops += 1
        if nxt == 44:
            if len(data) < l4 + 8:
                return "truncated_header"
            if struct.unpack("!H", data[l4 + 2:l4 + 4])[0] & 0xFFF8:
                return "fragment"
            nxt = data[l4]
            l4 += 8
        if nxt not in (6, 17):
            # ICMP is the bulk of this bucket on real traffic, and it is a different
            # statement from "a protocol with no parser": nobody expects a beacon
            # detector to score ICMPv6 neighbour discovery. An analyst reading one
            # number could not tell the two apart.
            return "icmp" if nxt in (1, 58) else "not_tcp_or_udp"
        if nxt == 6 and len(data) < l4 + 20:
            return "truncated_header"
        if nxt == 17 and len(data) < l4 + 8:
            return "truncated_header"
        return "malformed_header"
    return "not_ip"


def parse(ts: float, linktype: int, data: bytes, payload_cap: int = 1600) -> Optional[Packet]:
    """Decode one frame.  Returns None for anything that is not IPv4/IPv6 TCP/UDP."""
    layer = _mac_and_offset(linktype, data)
    if layer is None:
        return None
    ethertype, offset = layer
    if ethertype == 0x0800:
        if len(data) < offset + 20:
            return None
        ver_ihl = data[offset]
        if ver_ihl >> 4 != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20:
            return None
        total_len = struct.unpack("!H", data[offset + 2:offset + 4])[0]
        proto = data[offset + 9]
        src = _ipv4(data[offset + 12:offset + 16])
        dst = _ipv4(data[offset + 16:offset + 20])
        l4 = offset + ihl
        # Fragments other than the first carry no transport header.
        frag = struct.unpack("!H", data[offset + 6:offset + 8])[0]
        if frag & 0x1FFF:
            return None
    elif ethertype == 0x86DD:
        if len(data) < offset + 40:
            return None
        if data[offset] >> 4 != 6:
            return None
        payload_len = struct.unpack("!H", data[offset + 4:offset + 6])[0]
        total_len = payload_len + 40
        nxt = data[offset + 6]
        src = _ipv6(data[offset + 8:offset + 24])
        dst = _ipv6(data[offset + 24:offset + 40])
        l4 = offset + 40
        # Walk a couple of extension headers; anything else is skipped.
        hops = 0
        while nxt in (0, 43, 60) and hops < 4 and len(data) >= l4 + 8:
            nxt_len = (data[l4 + 1] + 1) * 8
            nxt = data[l4]
            l4 += nxt_len
            hops += 1
        proto = nxt
        if proto == 44:  # fragment header: skip non-first fragments
            if len(data) < l4 + 8:
                return None
            frag_off = struct.unpack("!H", data[l4 + 2:l4 + 4])[0] & 0xFFF8
            if frag_off:
                return None
            proto = data[l4]
            l4 += 8
    else:
        return None

    if proto == 6:
        if len(data) < l4 + 20:
            return None
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        doff = (data[l4 + 12] >> 4) * 4
        flags = data[l4 + 13]
        if doff < 20:
            return None
        # The frame can be longer than the IP datagram: Ethernet pads a short
        # frame to 60 bytes, so a pure ACK arrives carrying a few bytes of
        # padding after the TCP header. Reading to the end of the captured frame
        # therefore turns every ACK into a 6-byte "payload", which is not data
        # and made the session scorer's "client packets are small" term fire on
        # downloads whose client only ever acknowledged. Clip to what the IP
        # header says the datagram holds.
        end = (min(len(data), offset + total_len)
               if total_len >= (l4 - offset) + doff else len(data))
        payload = data[l4 + doff:end]
        # TLS handshakes (ClientHello with post-quantum key shares) routinely
        # exceed 1.5 kB, so keep more of them; everything else stays small.
        cap = 8192 if payload[:1] == b"\x16" else payload_cap
        return Packet(ts, src, dst, sport, dport, 6, flags, payload[:cap], total_len)
    if proto == 17:
        if len(data) < l4 + 8:
            return None
        sport, dport, ulen = struct.unpack("!HHH", data[l4:l4 + 6])
        payload = data[l4 + 8:l4 + 8 + payload_cap]
        return Packet(ts, src, dst, sport, dport, 17, 0, payload, ulen)
    return None


def is_local(ip: str) -> bool:
    """True for RFC1918 / loopback / link-local / CGNAT addresses."""
    if ip.startswith(("10.", "127.", "192.168.", "169.254.")):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            return 16 <= second <= 31
        except (IndexError, ValueError):
            return False
    if ip.startswith("100."):
        try:
            second = int(ip.split(".")[1])
            return 64 <= second <= 127
        except (IndexError, ValueError):
            return False
    if ip.startswith("fe80") or ip == "::1" or ip.startswith("fd"):
        return True
    return False
