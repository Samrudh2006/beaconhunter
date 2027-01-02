"""Periodic-connection ("beacon") scoring.

The score is a weighted blend of five measured properties, each of which is
reported separately so an analyst can see why a flow ranked where it did:

  regularity    how well the observed timestamps fit one fixed interval
                (beat coverage + robust jitter + robust coefficient of variation)
  volume        enough events, over enough time, to trust the pattern
  payload       size consistency of the client payloads
  rarity        how rarely this host talks to this destination
  anomaly       TLS/JA3 intel, unusual port, missing SNI

Nothing here assumes a particular malware family or a particular port.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field, asdict
from typing import Optional


# How the five components combine into the 0-100 score. They live here, not in
# the explainer, so the sentence an analyst reads cannot drift from the
# arithmetic that produced the number.
SCORE_WEIGHTS = {
    "regularity": 0.38,
    "volume": 0.17,
    "payload": 0.12,
    "rarity": 0.13,
    "anomaly": 0.20,
}
BENIGN_DISCOUNT = 0.55

# The burst shape.  A follow-up implant can check in a handful of times inside
# a minute - the 2026-12-09 corpus capture carries one that posts six times in
# fifty seconds - and the beat model cannot score it, because six beats cannot
# carry the volume weight.  That candidate scored 11.7 against a cutoff of 55
# before this rule and 58.0 with it.  Measured over the whole corpus the rule
# fires on that one candidate and on nothing else: results/burst_rule.json is the
# sweep, and the only other candidates with this timing and volume shape sit on
# Cloudflare, Akamai and Amazon edges, are scored by the session detector rather
# than this path, and stay below their cutoff.  The ordinary-infrastructure
# clause is what would refuse them here if they ever arrived on this path.
# The slow beat. A beacon that checks in every few minutes for a quarter of an hour carries
# 6 to 20 events: too few for the volume term to reach, and out of the burst rule's reach
# because its intervals are minutes rather than seconds. On the 25-capture corpus this is the
# shape of the one endpoint the combined row published as its only miss - nine check-ins at a
# median gap of 184 s, 0.1% jitter, 1.2 MB per check-in - and of two unnamed Azure check-ins
# in other malware captures.
#
# What separates them from ordinary traffic with the same timing is substance and anonymity.
# Every benign candidate with this timing is a single-packet UDP probe carrying a dozen bytes,
# and a check-in that carries a session moves at least twenty bytes per event. A destination
# the telemetry discount called ordinary by name - an SNI on a popular service - is refused
# here; a partial discount, which is the address alone, is not enough to explain a perfectly
# regular beat to a destination nobody named.
# Six, not eight: scripts/measure_slow_beat.py sweeps this floor against the committed corpus and
# records the result in results/slow_beat_rule.json. Floors of four and five add no candidate over
# six; seven and above lose the 2026-05-27 NetSupport check-in, which is six check-ins at a 780 s
# median. The evidence is 25 labelled captures, so this is a corpus result and not a real-traffic
# false-positive rate at that bar, and the page says so.
SLOW_BEAT_MIN_EVENTS = 6
SLOW_BEAT_MAX_EVENTS = 20
SLOW_BEAT_MIN_INTERVAL = 60.0
SLOW_BEAT_MAX_JITTER = 0.05
SLOW_BEAT_MIN_BYTES_PER_EVENT = 20.0
# The beat has to actually be on the beat. Jitter is computed over the gaps that land near the
# median, so two near-median gaps in a series that is otherwise scattered give a jitter of 0.0:
# the live engine's own irregular fixture - gaps of 3, 400, 12, 900, 60, 7, 1500, 30, 61, 5, 240,
# 90 seconds - scored 58 under the rule without this clause. A check-in series lands most of its
# gaps on a multiple of the median; a scan or a retry loop does not. The cost of the clause is
# stated where the rule is: two unnamed Azure check-ins in the corpus land only half their gaps on
# the median and are refused, which is a limitation this tool states rather than a flag it cannot
# justify.
SLOW_BEAT_MIN_BEAT_COVERAGE = 0.7
SLOW_BEAT_SCORE = 58.0

BURST_MIN_EVENTS = 4
BURST_MAX_INTERVAL = 5.0
BURST_MIN_SPAN = 20.0
BURST_MAX_SPAN = 120.0
BURST_MIN_BYTES = 5000
BURST_SCORE = 58.0


@dataclass
class BeaconScore:
    score: float = 0.0
    tier: str = "none"
    interval_median: float = 0.0
    jitter_pct: float = 0.0
    events: int = 0
    span_seconds: float = 0.0
    beat_coverage: float = 0.0
    payload_consistency: float = 0.0
    components: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    histogram: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _robust_cv(values: list[float], median: float) -> float:
    if not values or median <= 0:
        return 1.0
    mad = statistics.median(abs(v - median) for v in values)
    return min(2.0, 1.4826 * mad / median)


def _payload_consistency(sizes: list[int]) -> float:
    non_zero = [s for s in sizes if s > 0]
    if len(non_zero) < 4:
        return 0.0
    med = statistics.median(non_zero)
    if med <= 0:
        return 0.0
    close = sum(1 for s in non_zero if abs(s - med) <= 0.25 * med)
    return close / len(non_zero)


def _histogram(deltas: list[float], median: float) -> list[dict]:
    if not deltas or median <= 0:
        return []
    buckets: dict[int, int] = {}
    for d in deltas:
        beat = int(round(d / median))
        beat = max(1, min(beat, 6))
        buckets[beat] = buckets.get(beat, 0) + 1
    return [{"beats": k, "count": buckets[k]} for k in sorted(buckets)]


def score_events(
    timestamps: list[float],
    sizes: Optional[list[int]] = None,
    *,
    destination_flow_count: int = 1,
    anomaly: float = 0.0,
    anomaly_reasons: Optional[list[str]] = None,
    benign_evidence: float = 0.0,
    benign_reasons: Optional[list[str]] = None,
    min_interval: float = 1.0,
    rarity: Optional[float] = None,
    rarity_reason: Optional[str] = None,
) -> BeaconScore:
    """Score one direction's event times (client -> server).

    ``rarity`` overrides the corpus-wide rarity term with a caller-supplied
    one, which is how per-host baselining judges a destination against the
    host's own history instead of against every host in the capture.  When it
    is None the batch behaviour is unchanged, so the published numbers keep
    the meaning they were measured with.
    """
    result = BeaconScore()
    anomaly_reasons = anomaly_reasons or []
    if len(timestamps) < 4:
        result.reasons = ["insufficient samples (%d events)" % len(timestamps)]
        return result
    ts = sorted(timestamps)
    deltas = [b - a for a, b in zip(ts, ts[1:]) if b - a >= 0.02]
    if not deltas:
        result.reasons = ["no measurable inter-arrival gaps"]
        return result
    median = statistics.median(deltas)
    if median < min_interval:
        result.interval_median = round(median, 3)
        result.reasons = ["traffic is faster than the minimum beacon interval"]
        return result

    # Beat analysis: every gap should sit near an integer multiple of the
    # base interval.  This tolerates a missed check-in without calling the
    # pattern irregular.
    on_beat = 0
    normalised: list[float] = []
    for d in deltas:
        beats = round(d / median)
        if beats < 1:
            continue
        if abs(d - beats * median) <= 0.2 * beats * median:
            on_beat += 1
            if beats == 1:
                normalised.append(d)
    beat_fraction = on_beat / len(deltas) if deltas else 0.0
    jitter = 0.0
    if len(normalised) >= 2:
        jitter = statistics.median(abs(d - median) for d in normalised) / median
    cv = _robust_cv(normalised or deltas, median)

    regularity = (
        0.40 * beat_fraction
        + 0.35 * max(0.0, 1.0 - min(1.0, jitter / 0.35))
        + 0.25 * max(0.0, 1.0 - min(1.0, cv))
    )
    span = ts[-1] - ts[0]
    expected = max(1.0, span / median + 1.0)
    coverage = min(1.0, len(ts) / expected)
    volume = min(1.0, len(ts) / 10.0) * min(1.0, span / max(60.0, 8 * median))
    payload = _payload_consistency(sizes or [])
    if rarity is None:
        rarity = 1.0 / (1.0 + math.log1p(max(0, destination_flow_count - 1)))
    else:
        rarity = max(0.0, min(1.0, rarity))

    score = 100.0 * (
        SCORE_WEIGHTS["regularity"] * regularity
        + SCORE_WEIGHTS["volume"] * volume
        + SCORE_WEIGHTS["payload"] * payload
        + SCORE_WEIGHTS["rarity"] * rarity
        + SCORE_WEIGHTS["anomaly"] * min(1.0, anomaly)
    )
    # A periodic flow to a widely used web service is ordinary telemetry or
    # polling.  The discount is reported so the ranking stays explainable.
    benign_reasons = benign_reasons or []
    if benign_evidence > 0:
        score *= (1.0 - BENIGN_DISCOUNT * min(1.0, benign_evidence))
    # A pattern that only fires a handful of times is not a beacon we can
    # defend, whatever its regularity.
    # A burst is a different shape, not a weak beacon: fast, few, short-lived,
    # and only when nothing says the destination is ordinary infrastructure.
    burst = (
        BURST_MIN_EVENTS <= len(ts) < 8
        and 0 < median <= BURST_MAX_INTERVAL
        and BURST_MIN_SPAN <= span <= BURST_MAX_SPAN
        and sum(sizes or []) >= BURST_MIN_BYTES
        and benign_evidence <= 0
    )
    if not burst and len(ts) < 8:
        score *= 0.35
    # The third shape, scored on a floor rather than the weights: the volume term is built
    # for a long run of beats and will never reward six to twenty of them.
    slow_beat = (
        SLOW_BEAT_MIN_EVENTS <= len(ts) <= SLOW_BEAT_MAX_EVENTS
        and median >= SLOW_BEAT_MIN_INTERVAL
        and jitter <= SLOW_BEAT_MAX_JITTER
        and benign_evidence < 1.0
        and beat_fraction >= SLOW_BEAT_MIN_BEAT_COVERAGE
        and sum(sizes or []) >= SLOW_BEAT_MIN_BYTES_PER_EVENT * len(ts)
    )
    if coverage < 0.3:
        score *= 0.75

    # The burst floor is applied last, after the coverage penalty that exists
    # for the beat shape: a burst has few beats by definition, so coverage
    # cannot be the thing that decides it.
    if burst:
        score = max(score, BURST_SCORE)
    if slow_beat:
        score = max(score, SLOW_BEAT_SCORE)
    result.score = round(min(100.0, score), 1)
    result.interval_median = round(median, 2)
    result.jitter_pct = round(100.0 * jitter, 1)
    result.events = len(ts)
    result.span_seconds = round(span, 1)
    result.beat_coverage = round(beat_fraction, 3)
    result.payload_consistency = round(payload, 3)
    result.components = {
        "regularity": round(regularity, 3),
        "volume": round(volume, 3),
        "payload": round(payload, 3),
        "rarity": round(rarity, 3),
        "anomaly": round(min(1.0, anomaly), 3),
        "burst": 1.0 if burst else 0.0,
        # Which shape rule set the score, so a reader of the JSON can see that the number is a
        # floor rather than the weighted sum the other components add up to. Without this the
        # Matanbuchus finding read 58.0 against components that summed to something else, and
        # nothing in the record said why.
        "slow_beat": 1.0 if slow_beat else 0.0,
    }
    result.histogram = _histogram(deltas, median)
    result.tier = "high" if result.score >= 75 else "medium" if result.score >= 60 else "low" if result.score >= 45 else "none"

    reasons = []
    reasons.append("%d events over %s, median gap %.1fs" % (len(ts), _human_span(span), median))
    if beat_fraction >= 0.8:
        reasons.append("%.0f%% of gaps land on a multiple of the median" % (100 * beat_fraction))
    if jitter <= 0.1:
        reasons.append("jitter %.1f%% of the interval" % (100 * jitter))
    if payload >= 0.8:
        reasons.append("client payload sizes are near-constant")
    if rarity >= 0.9:
        reasons.append(rarity_reason or "destination is rarely contacted by this host")
    elif rarity_reason:
        reasons.append(rarity_reason)
    if slow_beat and score <= SLOW_BEAT_SCORE + 0.05:
        reasons.append(
            "slow beat: %d check-ins at a %.0fs median, %.1f%% jitter, %s bytes of client payload "
            "each, so the score is the %.0f-point floor for this shape"
            % (len(ts), median, 100 * jitter,
               "{:,.0f}".format(sum(sizes or []) / max(1, len(ts))), SLOW_BEAT_SCORE))
    reasons.extend(anomaly_reasons)
    reasons.extend(benign_reasons)
    result.reasons = reasons
    return result


def _human_span(seconds: float) -> str:
    if seconds < 90:
        return "%.0fs" % seconds
    if seconds < 5400:
        return "%.0f min" % (seconds / 60)
    return "%.1f h" % (seconds / 3600)


def merge_series(series: list[list[float]]) -> list[float]:
    merged: list[float] = []
    for s in series:
        merged.extend(s)
    return sorted(merged)
