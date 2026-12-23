"""A second detection family: per-host anomaly, not periodicity.

The beacon and session detectors both ask "does this look like a check-in?".
That question has no answer for traffic that is not a check-in: a first
contact, a one-shot upload, a fingerprint nobody else in the network uses. The
CTU-13 scale run is the same lesson from the other end - IRC C2 is a long typed
conversation, and timing alone says nothing about it.

This module scores a connection on evidence that is not timing, and judges it
against the host's own history:

  fingerprint   a JA4 the host has not used before, weighted by how rare that
                fingerprint is across everything the sensor has seen
  direction     how much of the session the client pushed, against how this
                host's sessions normally split
  asn           an autonomous system this host has not talked to
  port          a destination port this host has not used
  destination   a destination this host has not contacted

There is no fitted model here and none is claimed: each feature is a robust
deviation from the host's own median and spread, and the score is a fixed
weighted sum of those deviations. What makes it a per-host model rather than a
threshold is that every comparison is against that host, and the line it has to
cross is the host's own quantile once the host has a history - the same
machinery baseline.py uses for timing, applied to different evidence.

It is measured as its own row against the same 18 captures, alone and as a
union with the other two detectors, so "is there more in it" is answered with a
number rather than an adjective.
"""

from __future__ import annotations

import math
import statistics
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

WEIGHTS = {
    "fingerprint": 0.30,
    "direction": 0.25,
    "asn": 0.20,
    "port": 0.15,
    "destination": 0.10,
}

# A host's own line is its quantile once it has this much history, floored at
# the published line for this detector and capped so a pathological host
# cannot make itself undetectable.
WARMUP_CONNECTIONS = 20
MIN_SCORED = 8
QUANTILE = 0.99
THRESHOLD_FLOOR = 60.0
THRESHOLD_CEILING = 95.0
DEFAULT_THRESHOLD = 60.0
STATS_REFRESH = 64
HISTORY = 256


def _median(values) -> float:
    return statistics.median(values) if values else 0.0


def _mad(values, med: float) -> float:
    if not values:
        return 0.0
    return statistics.median(abs(v - med) for v in values)


def _ramp(z: float, full: float = 3.0) -> float:
    if z <= 0:
        return 0.0
    return min(1.0, z / full)


@dataclass
class HostAnomaly:
    host: str
    conns: int = 0
    fingerprint: deque = field(default_factory=lambda: deque(maxlen=HISTORY))
    direction: deque = field(default_factory=lambda: deque(maxlen=HISTORY))
    asn: deque = field(default_factory=lambda: deque(maxlen=HISTORY))
    scores: deque = field(default_factory=lambda: deque(maxlen=HISTORY))
    ports: set = field(default_factory=set)
    destinations: set = field(default_factory=set)
    ja4s: set = field(default_factory=set)
    asns: set = field(default_factory=set)
    med_fingerprint: float = 0.0
    mad_fingerprint: float = 0.0
    med_direction: float = 0.5
    mad_direction: float = 0.1
    med_asn: float = 0.0
    mad_asn: float = 0.0
    since_refresh: int = 0
    threshold: float = DEFAULT_THRESHOLD
    warm: bool = False

    def refresh(self) -> None:
        self.med_fingerprint = _median(self.fingerprint)
        self.mad_fingerprint = _mad(self.fingerprint, self.med_fingerprint)
        self.med_direction = _median(self.direction)
        self.mad_direction = _mad(self.direction, self.med_direction)
        self.med_asn = _median(self.asn)
        self.mad_asn = _mad(self.asn, self.med_asn)
        self.since_refresh = 0

    def line(self) -> float:
        if self.conns < WARMUP_CONNECTIONS or len(self.scores) < MIN_SCORED:
            self.warm = False
            return DEFAULT_THRESHOLD
        self.warm = True
        ordered = sorted(self.scores)
        idx = min(len(ordered) - 1, max(0, int(round(QUANTILE * (len(ordered) - 1)))))
        return max(THRESHOLD_FLOOR, min(THRESHOLD_CEILING, round(ordered[idx], 1)))


@dataclass
class AnomalyScore:
    score: float = 0.0
    tier: str = "none"
    features: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    threshold: float = DEFAULT_THRESHOLD
    warm: bool = False

    def to_dict(self) -> dict:
        return {"score": self.score, "tier": self.tier,
                "features": self.features, "reasons": self.reasons,
                "threshold": self.threshold}


class AnomalyModel:
    """Per-host anomaly scoring over non-timing evidence."""

    def __init__(self) -> None:
        self.hosts: dict[str, HostAnomaly] = {}

    def _host(self, host: str) -> HostAnomaly:
        state = self.hosts.get(host)
        if state is None:
            state = HostAnomaly(host=host)
            self.hosts[host] = state
        return state

    def score(self, *, host: str, server: str, port: int, ja4: Optional[str],
              asn: Optional[int], upload_ratio: float,
              fingerprint_rarity: float, asn_rarity: float) -> AnomalyScore:
        """Score one connection against the host's history, then fold it in."""
        state = self._host(host)
        warm = state.conns >= WARMUP_CONNECTIONS
        out = AnomalyScore(threshold=state.line(), warm=state.warm)

        fingerprint_z = _ramp(abs(fingerprint_rarity - state.med_fingerprint)
                              / max(1e-6, 1.4826 * (state.mad_fingerprint or 0.15)))
        direction_z = _ramp(abs(upload_ratio - state.med_direction)
                            / max(1e-6, 1.4826 * (state.mad_direction or 0.05)))
        asn_z = _ramp(abs(asn_rarity - state.med_asn)
                      / max(1e-6, 1.4826 * (state.mad_asn or 0.1)))
        port_novelty = 0.0 if port in state.ports else 1.0
        destination_novelty = 0.0 if server in state.destinations else 1.0

        score = 100.0 * (
            WEIGHTS["fingerprint"] * fingerprint_z
            + WEIGHTS["direction"] * direction_z
            + WEIGHTS["asn"] * asn_z
            + WEIGHTS["port"] * port_novelty
            + WEIGHTS["destination"] * destination_novelty
        )
        # A first contact is not a finding on its own: a host that meets a new
        # destination every minute is normal.  Only a host with a history can
        # be surprising, which is why the score is scaled down before warm-up
        # rather than being reported as an anomaly.
        if not warm:
            score *= 0.5
        out.score = round(min(100.0, score), 1)
        out.tier = ("high" if out.score >= 80 else "medium" if out.score >= 70
                    else "low" if out.score >= 60 else "none")
        out.features = {
            "fingerprint_rarity": round(fingerprint_rarity, 3),
            "fingerprint_z": round(fingerprint_z, 3),
            "upload_ratio": round(upload_ratio, 3),
            "direction_z": round(direction_z, 3),
            "asn_rarity": round(asn_rarity, 3),
            "asn_z": round(asn_z, 3),
            "port_novelty": port_novelty,
            "destination_novelty": destination_novelty,
        }
        reasons = []
        if ja4 and ja4 not in state.ja4s and warm:
            reasons.append("JA4 %s is not one this host has used" % ja4)
        if fingerprint_rarity >= 0.9 and warm:
            reasons.append("fingerprint is rare across the capture")
        if upload_ratio >= 0.5 and warm:
            reasons.append("client pushed %.0f%% of the session's bytes" % (100 * upload_ratio))
        if port_novelty and warm:
            reasons.append("destination port %d is new for this host" % port)
        if asn is not None and asn not in state.asns and warm:
            reasons.append("autonomous system AS%d is new for this host" % asn)
        if destination_novelty and warm:
            reasons.append("destination %s is new for this host" % server)
        out.reasons = reasons

        state.conns += 1
        state.fingerprint.append(fingerprint_rarity)
        state.direction.append(upload_ratio)
        state.asn.append(asn_rarity)
        state.scores.append(out.score)
        state.ports.add(port)
        state.destinations.add(server)
        if ja4:
            state.ja4s.add(ja4)
        if asn is not None:
            state.asns.add(asn)
        state.since_refresh += 1
        if state.since_refresh >= STATS_REFRESH or not state.since_refresh % 8:
            state.refresh()
        state.threshold = state.line()
        return out

    def stats(self) -> dict:
        return {
            "hosts": len(self.hosts),
            "connections": sum(h.conns for h in self.hosts.values()),
            "warm_hosts": sum(1 for h in self.hosts.values() if h.warm),
        }
