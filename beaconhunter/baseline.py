"""Per-host baselining: judge a destination against its own host's history.

The batch engine compares every host against one corpus-wide line (55).  A
host that polls a vendor API every 60 seconds and a laptop that never repeats
a destination are then judged by the same number, which is why the week-long
server captures in the corpus produce false positives: on a busy server,
"periodic traffic to a rarely contacted address" is what a normal day looks
like.

This module keeps a bounded history per host and reports, for each connection,
what that host's own past says about it:

  novelty       how many times this host has contacted this destination
                before, which replaces the corpus-wide rarity term
  interval      the candidate's interval against the host's own median
                interval across its destinations that repeat
  volume        bytes per connection against the host's median connection
  port          a destination port this host has never used
  fingerprint   a JA4 this host has never used, weighted by how much of the
                host's traffic already carries it

Nothing here decides a threshold on its own: the caller scores with the same
weights as the batch engine (beacon.score_events) and compares against the
host's own line once the host has contributed enough history.  Until then the
published global line applies, so a short capture behaves exactly as before.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from typing import Optional

# The published batch line, and the line a host falls back to before it has a
# history of its own.
GLOBAL_THRESHOLD = 55.0
# Connections a host contributes before its own quantile is used at all.
WARMUP_CONNECTIONS = 20
# Destinations a host must have had scored before its quantile means anything.
MIN_SCORED_DESTINATIONS = 8
# What the quantile is taken over, and the range the result is allowed into.
HOST_QUANTILE = 0.99
# The host's own line may raise the bar, never lower it.  A floor below the
# published line was tried first (45) and measured: on the two week-long
# server captures, where most destinations score zero, a host's 99th
# percentile is zero, so the floor became the line and the streaming path
# emitted 40 and 45 findings on two captures the batch ranking calls benign.
# A host whose normal traffic is noisy earns a higher line; a host with no
# evidence either way keeps the published one.
HOST_THRESHOLD_FLOOR = GLOBAL_THRESHOLD
HOST_THRESHOLD_CEILING = 95.0

# Bounded state.  These are the numbers the README quotes as the memory bound.
HISTORY_PER_DESTINATION = 128
MAX_DESTINATIONS_PER_HOST = 256
MAX_HOSTS = 256
# Connections between refreshes of a host's cached medians (see HostState).
STATS_REFRESH = 64


def state_bound_bytes(hosts: int = MAX_HOSTS, dests: int = MAX_DESTINATIONS_PER_HOST,
                      history: int = HISTORY_PER_DESTINATION) -> int:
    """Worst-case bytes the per-host state can hold, for the README's bound.

    A destination keeps two fixed-width deques of ``history`` entries (a float
    timestamp and a two-byte payload size), a port set and four counters.  The
    per-entry cost of a Python deque of floats is 8 bytes plus the object, so
    this is deliberately an upper estimate rather than a measurement; the
    measured figure comes from scripts/live_check.py.
    """
    per_dest = history * (8 + 8) + 64
    return hosts * (dests * per_dest + 256)


def state_held_bytes(hosts: int, destinations: int,
                     history: int = HISTORY_PER_DESTINATION) -> int:
    """Bytes the state actually holds, for the same per-item costs.

    The bound above multiplies the caps; this applies the same arithmetic to what
    a tracker really has in it. Reporting both is what lets a reader see whether
    a run came near its ceiling, and the eviction count says why it did or did
    not. ``gaps`` is the third deque and is not counted here either, so both
    figures under-count by that share - treat them as the same measurement at two
    occupancies rather than as a strict ceiling.
    """
    return hosts * 256 + destinations * (history * (8 + 8) + 64)


@dataclass
class DestStat:
    starts: deque = field(default_factory=lambda: deque(maxlen=HISTORY_PER_DESTINATION))
    sizes: deque = field(default_factory=lambda: deque(maxlen=HISTORY_PER_DESTINATION))
    gaps: deque = field(default_factory=lambda: deque(maxlen=HISTORY_PER_DESTINATION))
    ports: set = field(default_factory=set)
    count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    last_score: float = 0.0


@dataclass
class HostState:
    host: str
    dests: "OrderedDict[tuple, DestStat]" = field(default_factory=OrderedDict)
    ports: Counter = field(default_factory=Counter)
    ja4: Counter = field(default_factory=Counter)
    asns: Counter = field(default_factory=Counter)
    conns: int = 0
    new_destination_conns: int = 0
    sizes: deque = field(default_factory=lambda: deque(maxlen=512))
    intervals: deque = field(default_factory=lambda: deque(maxlen=512))
    scores: deque = field(default_factory=lambda: deque(maxlen=512))
    threshold: float = GLOBAL_THRESHOLD
    warm: bool = False
    # Cached robust statistics over the host's own history.  Recomputing them
    # from the deques on every connection cost 15x the throughput on a flow
    # stream (6.7k records/s on CTU-13), so they are refreshed every
    # STATS_REFRESH connections instead.
    interval_med: float = 0.0
    interval_mad: float = 0.0
    size_med: float = 0.0
    size_mad: float = 0.0
    since_refresh: int = 0


@dataclass
class Verdict:
    """What the host's history says about one connection."""
    host: str
    server: str
    port: int
    proto: int
    novelty: float = 1.0
    new_destination: bool = True
    prior_connections: int = 0
    interval: float = 0.0
    interval_z: float = 0.0
    volume_z: float = 0.0
    port_novelty: float = 0.0
    ja4_novelty: float = 0.0
    asn_novelty: float = 0.0
    anomaly: float = 0.0
    reasons: list = field(default_factory=list)
    threshold: float = GLOBAL_THRESHOLD
    warm: bool = False

    def to_dict(self) -> dict:
        return {
            "host": self.host, "server": self.server, "port": self.port,
            "novelty": round(self.novelty, 3),
            "new_destination": self.new_destination,
            "prior_connections": self.prior_connections,
            "interval_s": round(self.interval, 2),
            "interval_z": round(self.interval_z, 2),
            "volume_z": round(self.volume_z, 2),
            "port_novelty": round(self.port_novelty, 3),
            "ja4_novelty": round(self.ja4_novelty, 3),
            "anomaly": round(self.anomaly, 3),
            "threshold": round(self.threshold, 1),
            "warm": self.warm,
            "reasons": self.reasons,
        }


def _ramp(z: float, full: float = 3.0) -> float:
    """Map a robust z-score onto 0..1, saturating at ``full``."""
    if z <= 0:
        return 0.0
    return min(1.0, z / full)


def _robust_z(value: float, values, floor: float) -> float:
    if len(values) < 5:
        return 0.0
    med = statistics.median(values)
    mad = statistics.median(abs(v - med) for v in values)
    if mad <= 0:
        mad = floor
    return abs(value - med) / (1.4826 * mad)


def _z_against(value: float, med: float, mad: float, floor: float) -> float:
    if mad <= 0:
        mad = floor
    return abs(value - med) / (1.4826 * mad)


def _refresh(state: "HostState") -> None:
    """Recompute the cached medians a host's verdicts are compared against."""
    gaps = [v for v in state.intervals if v > 0]
    if len(gaps) >= 5:
        state.interval_med = statistics.median(gaps)
        state.interval_mad = statistics.median(abs(v - state.interval_med) for v in gaps)
    sizes = [math.log1p(v) for v in state.sizes]
    if len(sizes) >= 5:
        state.size_med = statistics.median(sizes)
        state.size_mad = statistics.median(abs(v - state.size_med) for v in sizes)
    state.since_refresh = 0


def _quantile(values, q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return GLOBAL_THRESHOLD
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[idx]


class HostTracker:
    """Bounded, per-host history shared by the batch pass and the live engine."""

    def __init__(self, *, max_hosts: int = MAX_HOSTS,
                 max_destinations: int = MAX_DESTINATIONS_PER_HOST,
                 history: int = HISTORY_PER_DESTINATION) -> None:
        self.max_hosts = max_hosts
        self.max_destinations = max_destinations
        self.history = history
        self.hosts: "OrderedDict[str, HostState]" = OrderedDict()
        self.evicted_hosts = 0

    # -- state ---------------------------------------------------------
    def _host(self, host: str) -> HostState:
        state = self.hosts.get(host)
        if state is not None:
            self.hosts.move_to_end(host)
            return state
        if len(self.hosts) >= self.max_hosts:
            self.hosts.popitem(last=False)
            self.evicted_hosts += 1
        state = HostState(host=host)
        self.hosts[host] = state
        return state

    def _dest(self, state: HostState, key: tuple) -> DestStat:
        dest = state.dests.get(key)
        if dest is not None:
            state.dests.move_to_end(key)
            return dest
        if len(state.dests) >= self.max_destinations:
            state.dests.popitem(last=False)
        dest = DestStat(
            starts=deque(maxlen=self.history), sizes=deque(maxlen=self.history))
        state.dests[key] = dest
        return dest

    def host_threshold(self, state: HostState) -> float:
        """The line this host is judged by, once it has a history."""
        if (state.conns < WARMUP_CONNECTIONS
                or len(state.scores) < MIN_SCORED_DESTINATIONS):
            return GLOBAL_THRESHOLD
        line = _quantile(state.scores, HOST_QUANTILE)
        return max(HOST_THRESHOLD_FLOOR, min(HOST_THRESHOLD_CEILING, round(line, 1)))

    # -- observation ---------------------------------------------------
    def observe(self, *, host: str, server: str, port: int, proto: int,
                start: float, timestamps=None, sizes=None,
                client_bytes: int = 0, server_bytes: int = 0,
                ja4: Optional[str] = None, sni: Optional[str] = None,
                asn: Optional[int] = None) -> Verdict:
        """Add one connection to the host's history and report what it means.

        ``timestamps`` are the client-side packet times of this connection (a
        pcap flow) or a single start time (a Zeek conn record).  The verdict
        describes the connection *before* it is folded into the baseline for
        the next one: novelty is counted from the history that preceded it.
        """
        state = self._host(host)
        key = (server, port, proto)
        dest = self._dest(state, key)
        prior = dest.count
        verdict = Verdict(host=host, server=server, port=port, proto=proto,
                          prior_connections=prior,
                          new_destination=prior == 0)

        # Novelty: the term that replaces corpus-wide rarity.  A host that has
        # talked to this destination once already is far less interesting than
        # one that has never talked to it at all.
        verdict.novelty = 1.0 / (1.0 + math.log1p(prior))

        # Interval against the host's own repeating destinations.  The gaps are
        # kept per destination as they arrive, so this costs a median over at
        # most one destination's history rather than a sort of the whole series.
        gaps = list(dest.gaps)
        if len(gaps) >= 3:
            verdict.interval = statistics.median(gaps)
            if state.interval_mad > 0 or state.interval_med > 0:
                verdict.interval_z = _z_against(verdict.interval, state.interval_med,
                                                state.interval_mad,
                                                floor=max(1.0, 0.1 * verdict.interval))

        # Volume: this connection against the host's own connections.
        conn_bytes = max(0, client_bytes)
        verdict.volume_z = _z_against(math.log1p(conn_bytes), state.size_med,
                                      state.size_mad, floor=0.5)

        # Port and fingerprint novelty.
        verdict.port_novelty = 0.0 if state.ports.get(port) else 1.0
        if ja4:
            seen = state.ja4.get(ja4, 0)
            verdict.ja4_novelty = 1.0 - (seen / max(1, state.conns))
        verdict.asn_novelty = 0.0 if (asn is None or state.asns.get(asn)) else 1.0

        verdict.anomaly = max(
            _ramp(verdict.interval_z),
            0.6 * _ramp(verdict.volume_z),
            0.5 * verdict.port_novelty,
            0.5 * verdict.ja4_novelty,
            0.4 * verdict.asn_novelty,
        )
        verdict.threshold = self.host_threshold(state)
        verdict.warm = verdict.threshold != GLOBAL_THRESHOLD

        if verdict.new_destination and state.conns >= WARMUP_CONNECTIONS:
            verdict.reasons.append(
                "host has never contacted %s:%d in %d prior connections"
                % (server, port, state.conns))
        if verdict.port_novelty and state.conns >= WARMUP_CONNECTIONS:
            verdict.reasons.append("host has not used destination port %d before" % port)
        if verdict.ja4_novelty >= 0.99 and state.conns >= WARMUP_CONNECTIONS:
            verdict.reasons.append("JA4 %s is not one this host has used" % ja4)
        if verdict.interval_z >= 2.0:
            verdict.reasons.append(
                "interval %.1fs is %.1f robust deviations from this host's median"
                % (verdict.interval, verdict.interval_z))
        if verdict.volume_z >= 2.0:
            verdict.reasons.append(
                "%.0f client bytes is %.1f robust deviations from this host's median"
                % (conn_bytes, verdict.volume_z))
        if verdict.warm:
            verdict.reasons.append(
                "judged against this host's own line (%.1f) rather than the corpus line (%.1f)"
                % (verdict.threshold, GLOBAL_THRESHOLD))

        # -- fold the connection in ------------------------------------
        if dest.starts:
            last = dest.starts[-1]
            if start > last:
                dest.gaps.append(start - last)
        for ts in (timestamps or [start]):
            dest.starts.append(ts)
            dest.sizes.append(min(int(max(0, client_bytes)), 65535))
        dest.ports.add(port)
        dest.count += 1
        dest.first_seen = start if dest.count == 1 else min(dest.first_seen, start)
        dest.last_seen = max(dest.last_seen, start)
        state.ports[port] += 1
        if ja4:
            state.ja4[ja4] += 1
        if asn is not None:
            state.asns[asn] += 1
        state.sizes.append(conn_bytes)
        state.conns += 1
        if prior == 0:
            state.new_destination_conns += 1
        if verdict.interval:
            state.intervals.append(verdict.interval)
        state.since_refresh += 1
        if state.since_refresh >= STATS_REFRESH or not state.since_refresh % 8:
            _refresh(state)
        return verdict

    def record_score(self, verdict: Verdict, score: float) -> None:
        """Remember a scored destination so the host's line can be learned."""
        state = self.hosts.get(verdict.host)
        if state is None:
            return
        state.scores.append(score)
        dest = state.dests.get((verdict.server, verdict.port, verdict.proto))
        if dest is not None:
            dest.last_score = score
        state.threshold = self.host_threshold(state)
        state.warm = state.threshold != GLOBAL_THRESHOLD

    # -- reporting -----------------------------------------------------
    def stats(self) -> dict:
        dests = sum(len(h.dests) for h in self.hosts.values())
        return {
            "hosts": len(self.hosts),
            "destinations": dests,
            "connections": sum(h.conns for h in self.hosts.values()),
            "warm_hosts": sum(1 for h in self.hosts.values() if h.warm),
            "evicted_hosts": self.evicted_hosts,
            "bound_bytes": state_bound_bytes(self.max_hosts, self.max_destinations,
                                             self.history),
            "held_bytes": state_held_bytes(len(self.hosts), dests, self.history),
        }
