"""HTTP request recognition through a length prefix.

Plenty of RAT check-ins are plain HTTP wrapped in a small binary header: the
implant writes a fixed-size prefix, then the request, so a reader that only
accepts a payload starting with ``b"GET "`` sees nothing at all.  Two of the
captures in this corpus do exactly that: GhostWeaver prefixes every request
with six NUL bytes, and one of the two RATs in the 2026-08-12 capture pushes
2.2 MB of JSON up the same way.

This module skips a short run of leading NUL bytes, parses the request line
and the headers that follow it, and reports what the session detector needs:
the method, the target, and whether the client addressed the server by IP
literal in the Host header rather than by name.  It reads the first request
in a payload only; requests pipelined behind it are not walked, because the
detector asks one question per flow.

Same shape as :mod:`beaconhunter.tls` and :mod:`beaconhunter.quic`: a parser
that returns a NamedTuple, or None when the payload is not a request.
"""

from __future__ import annotations

import ipaddress
from typing import NamedTuple, Optional

from . import ja4 as ja4mod

MAX_PREFIX = 8  # NUL bytes tolerated in front of the request line
MAX_HEAD = 8192  # header block cap; a longer one is not a request we can read

METHODS = frozenset({
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH",
    b"CONNECT", b"TRACE",
})


class HttpRequest(NamedTuple):
    method: str
    target: str
    version: str
    host: Optional[str]
    user_agent: Optional[str]
    content_type: Optional[str]
    content_length: Optional[int]
    nul_prefix: int
    # The header names in the order the client wrote them, and the three headers JA4H reads
    # beyond the request line. All of them are already in the head this parser walked, so
    # keeping them costs nothing.
    header_names: tuple = ()
    cookie: Optional[str] = None
    referer: Optional[str] = None
    accept_language: Optional[str] = None
    ja4h: str = ""
    ja4h_raw: str = ""

    @property
    def host_is_ip(self) -> bool:
        """True when the Host header is an IP literal instead of a name."""
        return is_ip_literal(self.host)


def is_ip_literal(host: Optional[str]) -> bool:
    if not host:
        return False
    name = host.strip()
    if name.startswith("["):  # [2001:db8::1]:8133
        name = name[1:].split("]", 1)[0]
    elif name.count(":") == 1:  # 5.252.177.69:80
        name = name.split(":", 1)[0]
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def _header_value(head: bytes, name: bytes) -> Optional[str]:
    for line in head.split(b"\r\n")[1:]:
        if not line:
            continue
        key, _, value = line.partition(b":")
        if key.strip().lower() == name:
            return value.strip().decode("latin-1")
    return None


def parse_request(data: bytes, *, max_prefix: int = MAX_PREFIX) -> Optional[HttpRequest]:
    """Parse the first HTTP request in a client payload, or return None.

    ``data`` is the start of the client's byte stream for one flow.  Up to
    ``max_prefix`` leading NUL bytes are skipped and counted, so a
    length-prefixed request is still recognised.
    """
    if not data:
        return None
    prefix = 0
    limit = min(max_prefix, len(data) - 1)
    while prefix < limit and data[prefix] == 0:
        prefix += 1
    body = data[prefix:]
    line_end = body.find(b"\r\n")
    if line_end < 0:
        return None
    parts = body[:line_end].split(b" ")
    if len(parts) != 3:
        return None
    method, target, version = parts
    if method not in METHODS:
        return None
    if not version.startswith(b"HTTP/"):
        return None
    if not target:
        return None
    head_end = body.find(b"\r\n\r\n")
    head = body[:head_end if head_end >= 0 else min(len(body), MAX_HEAD)]
    if head_end < 0 and len(body) < MAX_HEAD:
        return None  # headers are still arriving; not a request we can read
    content_length = None
    raw_length = _header_value(head, b"content-length")
    if raw_length is not None:
        try:
            content_length = int(raw_length)
        except ValueError:
            content_length = None
    names = []
    for line in head.split(b"\r\n")[1:]:
        if not line or line[:1] in (b" ", b"\t"):
            continue  # blank, or a continuation of the line above
        key = line.split(b":", 1)[0].strip()
        if key:
            names.append(key.decode("latin-1"))
    cookie = _header_value(head, b"cookie")
    referer = _header_value(head, b"referer")
    language = _header_value(head, b"accept-language")
    text_version = version.decode("latin-1")
    text_method = method.decode("latin-1")
    ja4h, ja4h_raw, _original = ja4mod.build_http(
        method=text_method, version=text_version, header_names=names,
        cookie=cookie, referer=referer, accept_language=language)
    return HttpRequest(
        method=text_method,
        target=target.decode("latin-1"),
        version=text_version,
        host=_header_value(head, b"host"),
        user_agent=_header_value(head, b"user-agent"),
        content_type=_header_value(head, b"content-type"),
        content_length=content_length,
        nul_prefix=prefix,
        header_names=tuple(names),
        cookie=cookie,
        referer=referer,
        accept_language=language,
        ja4h=ja4h,
        ja4h_raw=ja4h_raw,
    )
