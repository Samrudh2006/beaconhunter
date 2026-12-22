"""DNS message decoding and the tunnel-oriented name statistics."""

from __future__ import annotations

import math
import struct
from typing import NamedTuple, Optional

QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG",
    47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY",
    10: "NULL",
}

# Common multi-label public suffixes.  A full PSL is overkill here: the
# grouping only needs to avoid splitting "example.co.uk" in two.
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "co.in", "org.in", "net.in", "ac.in", "gov.in", "res.in", "firm.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "net.br", "org.br", "gov.br",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
    "com.tr", "net.tr", "org.tr", "gov.tr",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "co.za", "org.za", "net.za", "gov.za",
    "com.mx", "com.ar", "com.co", "com.pe", "com.ve",
    "co.kr", "or.kr", "ne.kr", "go.kr",
    "com.hk", "com.tw", "com.my", "com.pk", "com.bd", "com.np", "com.lk",
    "co.il", "org.il", "ac.il", "gov.il",
    "com.ua", "com.pl", "com.ru", "com.es", "com.pt", "com.gr",
    "co.th", "in.th", "ac.th", "go.th",
    "co.id", "or.id", "ac.id", "go.id", "web.id",
    "com.ph", "com.vn", "com.eg", "com.sa", "com.qa", "com.kw",
    "co.ke", "co.tz", "co.ug", "com.ng", "com.gh",
}


class DnsMessage(NamedTuple):
    qname: str
    qtype: int
    rcode: int
    answers: list[str]
    is_response: bool
    txid: int


def _read_name(data: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = off
    while depth < 20:
        if off >= len(data):
            break
        length = data[off]
        if length == 0:
            if not jumped:
                end = off + 1
            break
        if length & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = pointer
            depth += 1
            continue
        labels.append(data[off + 1:off + 1 + length].decode("latin-1"))
        off += 1 + length
        if not jumped:
            end = off
    return ".".join(labels), end


def parse(payload: bytes) -> Optional[DnsMessage]:
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    if qdcount < 1:
        return None
    try:
        qname, off = _read_name(payload, 12)
        qtype = struct.unpack("!H", payload[off:off + 2])[0]
        off += 4
    except (IndexError, struct.error):
        return None
    answers: list[str] = []
    if is_response:
        for _ in range(min(ancount, 16)):
            try:
                _name, off = _read_name(payload, off)
                rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
                off += 10
                rdata = payload[off:off + rdlen]
                off += rdlen
                if rtype == 1 and rdlen == 4:
                    answers.append(".".join(str(b) for b in rdata))
                elif rtype == 28 and rdlen == 16:
                    answers.append(":".join("%02x%02x" % (rdata[i], rdata[i + 1]) for i in range(0, 16, 2)))
                elif rtype == 5:
                    cname, _ = _read_name(payload, off - rdlen)
                    answers.append(cname)
            except (IndexError, struct.error):
                break
    return DnsMessage(qname.lower().rstrip("."), qtype, rcode, answers, is_response, txid)


def registered_domain(name: str) -> str:
    labels = [l for l in name.split(".") if l]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def subdomain(name: str) -> str:
    """Everything left of the registered domain."""
    rd = registered_domain(name)
    if name == rd:
        return ""
    return name[: -len(rd)].rstrip(".")


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def digit_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(ch.isdigit() for ch in text) / len(text)
