"""Sustained C2 session scoring.

Beacon scoring only covers check-in traffic.  A lot of real RAT traffic is a
long-lived interactive session instead: one connection, thousands of small
packets, no TLS on port 443, no SNI, a destination this host never talks to
otherwise.  Those flows are scored separately so they cannot dilute the
beacon ranking, and so the README can report the two detectors apart.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, asdict, field
from typing import Optional

from . import http as httpmod


@dataclass
class SessionScore:
    score: float = 0.0
    tier: str = "none"
    reasons: list = field(default_factory=list)
    # Every additive term that produced the score, in order, with its points.
    # The session scorer adds points rather than multiplying weights, so an
    # explanation has to read these; recomputing them from a weight table would be
    # describing a different scorer.
    components: dict = field(default_factory=dict)
    # The benign-evidence multiplier applied at the end, kept so the terms above
    # can be reconciled with the final score.
    benign_factor: float = 1.0

    def to_dict(self) -> dict:
        return asdict(self)


def score_session(
    *,
    port: int,
    proto: int,
    payload: bytes,
    server_payload: bytes,
    tls_hello_seen: bool,
    sni: str | None,
    ja3_blocklisted: bool,
    duration: float,
    packets: int,
    client_bytes: int,
    server_bytes: int,
    client_sizes: list[int],
    destination_flow_count: int,
    destination_ports: int,
    common_ports: set[int],
    benign_evidence: float = 0.0,
    http: Optional[httpmod.HttpRequest] = None,
    client_payload_bytes_after_1s: int = 0,
) -> SessionScore:
    score = 0.0
    reasons: list[str] = []
    terms: dict[str, float] = {}
    # A TLS record from either side proves the flow is TLS, even when the
    # capture started mid-session and the ClientHello was never seen.
    tls_record_seen = payload[:1] in (b"\x16", b"\x17") or server_payload[:1] in (b"\x16", b"\x17")
    if port == 443 and payload and not tls_record_seen:
        score += 30
        terms["port 443 carries a non-TLS protocol"] = 30
        reasons.append("port 443 carries a non-TLS protocol")
    if port == 443 and tls_hello_seen and not sni:
        score += 20
        terms["TLS ClientHello without SNI"] = 20
        reasons.append("TLS ClientHello without SNI")
    if ja3_blocklisted:
        score += 25
        terms["JA3 matches the abuse.ch blocklist"] = 25
        reasons.append("JA3 matches the abuse.ch blocklist")
    # The client addressed the server by IP literal rather than by name:
    # an HTTP request whose Host header is an address, or a TLS ClientHello
    # that carries no SNI.  Ordinary web traffic names its destination, so a
    # check-in to a bare address is one more sign the peer is not a CDN.
    if http is not None and http.host_is_ip:
        score += 15
        terms["HTTP request addressed to an IP literal"] = 15
        reasons.append("HTTP request addressed to an IP literal (%s), not a host name" % http.host)
    addressed_by_ip = bool(http is not None and http.host_is_ip) or (tls_hello_seen and not sni)
    # Direction is what separates an implant from a download host: a host
    # that fetches a file by address sends a handful of request bytes and
    # receives megabytes, while a check-in or an upload session sends at
    # least as much as it gets back.
    if addressed_by_ip and packets >= 20 and client_bytes >= 0.5 * server_bytes:
        score += 20
        terms["addressed by IP and sent at least half the bytes"] = 20
        reasons.append("client addressed this server by IP literal and sent at least half of the session's bytes")
    if port not in common_ports:
        score += 15
        terms["non-standard destination port %d" % port] = 15
        reasons.append("non-standard destination port %d" % port)
    if destination_flow_count <= 2:
        score += 15
        terms["host almost never talks to this destination"] = 15
        reasons.append("host almost never talks to this destination")
    if duration >= 120 and packets >= 200:
        score += 15
        terms["session held open for %s with %d packets" % (_span(duration), packets)] = 15
        reasons.append("session held open for %s with %d packets" % (_span(duration), packets))
    if packets >= 500:
        score += 10
        terms["%d packets" % packets] = 10
    if server_bytes > 0 and client_bytes < 0.5 * server_bytes:
        score += 5
        terms["server pushes much more data than the client sends"] = 5
        reasons.append("server pushes much more data than the client sends")
    # A session is a conversation, and a download is not: after the first
    # second, an interactive implant keeps sending, while a host fetching a file
    # has sent its request and only acknowledges. Measured on the corpus this
    # detector was written against, a client that sends 32 kB or more after the
    # first second is the shape both true positives and the largest benign
    # interactive flows have; a download sends a few hundred bytes. The two
    # terms below ("server pushes much more", "client packets are small") are
    # download-shaped evidence and stay, but they no longer decide the score on
    # their own.
    if client_payload_bytes_after_1s >= 32768:
        score += 10
        terms["client keeps sending data after the first second"] = 10
        reasons.append("client sent %d bytes after the first second, so this is a "
                       "conversation and not a download" % client_payload_bytes_after_1s)
    sizes = [s for s in client_sizes if s > 0]
    if len(sizes) >= 20 and statistics.median(sizes) <= 300:
        score += 5
        terms["client packets are small (median %d bytes)" % statistics.median(sizes)] = 5
        reasons.append("client packets are small (median %d bytes)" % statistics.median(sizes))
    if destination_ports >= 5:
        score -= 25
        terms["destination contacted on %d ports (scanner-like)" % destination_ports] = -25
        reasons.append("destination contacted on %d ports (scanner-like)" % destination_ports)
    factor = 1.0 - 0.45 * min(1.0, benign_evidence)
    score *= factor
    score = max(0.0, min(100.0, score))
    tier = "high" if score >= 75 else "medium" if score >= 60 else "low" if score >= 50 else "none"
    return SessionScore(round(score, 1), tier, reasons, terms, factor)


def _span(seconds: float) -> str:
    if seconds < 120:
        return "%.0fs" % seconds
    if seconds < 7200:
        return "%.0f min" % (seconds / 60)
    return "%.1f h" % (seconds / 3600)
