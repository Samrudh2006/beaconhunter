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


@dataclass
class SessionScore:
    score: float = 0.0
    tier: str = "none"
    reasons: list = field(default_factory=list)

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
) -> SessionScore:
    score = 0.0
    reasons: list[str] = []
    # A TLS record from either side proves the flow is TLS, even when the
    # capture started mid-session and the ClientHello was never seen.
    tls_record_seen = payload[:1] in (b"\x16", b"\x17") or server_payload[:1] in (b"\x16", b"\x17")
    if port == 443 and payload and not tls_record_seen:
        score += 30
        reasons.append("port 443 carries a non-TLS protocol")
    if port == 443 and tls_hello_seen and not sni:
        score += 20
        reasons.append("TLS ClientHello without SNI")
    if ja3_blocklisted:
        score += 25
        reasons.append("JA3 matches the abuse.ch blocklist")
    if port not in common_ports:
        score += 15
        reasons.append("non-standard destination port %d" % port)
    if destination_flow_count <= 2:
        score += 15
        reasons.append("host almost never talks to this destination")
    if duration >= 120 and packets >= 200:
        score += 15
        reasons.append("session held open for %s with %d packets" % (_span(duration), packets))
    if packets >= 500:
        score += 10
    if server_bytes > 0 and client_bytes < 0.5 * server_bytes:
        score += 5
        reasons.append("server pushes much more data than the client sends")
    sizes = [s for s in client_sizes if s > 0]
    if len(sizes) >= 20 and statistics.median(sizes) <= 300:
        score += 5
        reasons.append("client packets are small (median %d bytes)" % statistics.median(sizes))
    if destination_ports >= 5:
        score -= 25
        reasons.append("destination contacted on %d ports (scanner-like)" % destination_ports)
    score *= (1.0 - 0.45 * min(1.0, benign_evidence))
    score = max(0.0, min(100.0, score))
    tier = "high" if score >= 75 else "medium" if score >= 60 else "low" if score >= 50 else "none"
    return SessionScore(round(score, 1), tier, reasons)


def _span(seconds: float) -> str:
    if seconds < 120:
        return "%.0fs" % seconds
    if seconds < 7200:
        return "%.0f min" % (seconds / 60)
    return "%.1f h" % (seconds / 3600)
