"""A faithful Python port of RITA v5's beacon scoring.

Source: activecm/rita, `analysis/beacons.go` (branch `main`, fetched
2026-12-22) and the defaults in `default_config.hjson`. RITA itself is a Go
program that imports captures into MongoDB, so it could not be run in this
environment; this port is what the comparison in docs/COMPARISON.md uses and
it is labelled as a port everywhere it appears.

Ported as-is: Bowley skewness, median absolute deviation, distinct counts,
24-bin connection histogram, frequency-count binning, coefficient of
variation score, bimodal fit score, duration score, and the weighted sum
(0.25 each). Differences from the Go code are noted inline: gonum's quartile
convention is approximated with Tukey's method, and timestamps are floats
here because our flows carry sub-second precision.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

BEACON_TIME_SPAN = 24            # histogram bins over the dataset span
MODE_SENSITIVITY = 0.05
BIMODAL_OUTLIER_REMOVAL = 1
BIMODAL_MIN_HOURS_SEEN = 11
DURATION_MIN_HOURS_SEEN = 6
DURATION_IDEAL_HOURS_SEEN = 12
TS_WEIGHT = DS_WEIGHT = DUR_WEIGHT = HIST_WEIGHT = 0.25


@dataclass
class RitaScore:
    score: float = 0.0
    timestamp: float = 0.0
    datasize: float = 0.0
    duration: float = 0.0
    histogram: float = 0.0
    error: Optional[str] = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "score": self.score, "timestamp": self.timestamp, "datasize": self.datasize,
            "duration": self.duration, "histogram": self.histogram, "error": self.error,
            **self.extra,
        }


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    n = len(s)
    mid = n // 2
    return s[mid] if n % 2 else (s[mid - 1] + s[mid]) / 2.0


def _quartiles(values: list[float]) -> tuple[float, float, float]:
    """Tukey quartiles: medians of the lower and upper halves."""
    s = sorted(values)
    n = len(s)
    q2 = _median(s)
    if n < 4:
        return s[0], q2, s[-1]
    lower = s[: n // 2]
    upper = s[(n + 1) // 2:]
    return _median(lower), q2, _median(upper)


def bowley_skewness(data: list[float]) -> tuple[float, float]:
    if len(data) < 3:
        raise ValueError("input slice must not contain fewer than 3 elements")
    q1, q2, q3 = _quartiles(data)
    num = q1 + q3 - 2 * q2
    den = q3 - q1
    skewness = 0.0
    if den >= 10 and q2 != q1 and q2 != q3:
        skewness = num / den
    return skewness, 1.0 - abs(skewness)


def median_absolute_deviation(data: list[float], default_score: float) -> tuple[float, float]:
    if not data:
        raise ValueError("input slice empty")
    median = _median(data)
    mad = _median([abs(v - median) for v in data])
    score = default_score
    if median >= 1:
        score = (median - mad) / median
    if score < 0 or math.isnan(score):
        score = 0.0
    return mad, score


def statistical_score(values: list[float], default_mad_score: float) -> tuple[float, float, float]:
    _, skew_score = bowley_skewness(values)
    mad, mad_score = median_absolute_deviation(values, default_mad_score)
    return round((skew_score + mad_score) / 2.0, 3), skew_score, mad


def timestamp_score(ts_list: list[float]) -> tuple[float, dict]:
    if len(ts_list) < 4:
        raise ValueError("timestamp slice must contain at least 4 elements")
    deltas = [ts_list[i + 1] - ts_list[i] for i in range(len(ts_list) - 1)]
    if sum(1 for d in deltas if d > 0) < 3:
        raise ValueError("timestamp slice must contain at least 3 non-zero intervals")
    nonzero = sorted(d for d in deltas if d > 0)
    score, _, mad = statistical_score(nonzero, 1.0)
    return score, {"intervals": len(nonzero), "mad": mad}


def data_size_score(bytes_list: list[float]) -> tuple[float, dict]:
    if len(bytes_list) < 3:
        raise ValueError("bytes slice must contain at least 3 elements")
    values = sorted(bytes_list)
    score, _, mad = statistical_score(values, 0.0)
    return score, {"mad": mad}


def _histogram_bins(start: float, end: float, num_bins: int = BEACON_TIME_SPAN) -> list[float]:
    if num_bins <= 0 or end <= start:
        raise ValueError("invalid histogram range")
    step = (end - start) / num_bins
    edges = [start + i * step for i in range(num_bins)]
    edges.append(end)
    return edges


def _frequency_counts(hist: list[int], mode_sensitivity: float) -> tuple[dict[int, int], int, int]:
    total_bars = sum(1 for v in hist if v > 0)
    largest = max(hist) if hist else 0
    bin_size = math.ceil(largest * mode_sensitivity) if largest else 1
    freq: dict[int, int] = {}
    longest = current = 0
    for i in range(len(hist) * 2):
        freq_val = hist[i % len(hist)]
        if freq_val > 0:
            current += 1
        else:
            longest = max(longest, current)
            current = 0
        if i < len(hist) and freq_val > 0:
            bucket = int(math.floor(freq_val / bin_size) * bin_size) if bin_size else 0
            freq[bucket] = freq.get(bucket, 0) + 1
    longest = min(max(longest, current), len(hist))
    return freq, total_bars, longest


def _cv_score(freq_list: list[int]) -> float:
    total = sum(freq_list)
    if total <= 0:
        return 0.0
    mean = total / len(freq_list)
    sd = math.sqrt(sum((v - mean) ** 2 for v in freq_list) / len(freq_list))
    cv = sd / abs(mean)
    return 0.0 if cv > 1.0 else min(1.0, round(1.0 - cv, 3))


def _bimodal_score(freq: dict[int, int], total_bars: int,
                   outlier_removal: int = BIMODAL_OUTLIER_REMOVAL,
                   min_hours: int = BIMODAL_MIN_HOURS_SEEN) -> float:
    if not freq or total_bars <= 0:
        return 0.0
    if min_hours < 3:
        # RITA refuses bimodal analysis below three hours of data: with fewer bars
        # any two bins can look like two modes. Its own vector for this case expects
        # a score of 0, and this port scored 1.0 until it was checked against them.
        return 0.0
    if total_bars < min_hours:
        return 0.0
    largest = second = 0
    for v in freq.values():
        if v > largest:
            second, largest = largest, v
        elif v > second:
            second = v
    adjusted = max(total_bars - outlier_removal, 1)
    return min(1.0, round((largest + second) / adjusted, 3))


def histogram_score(ts_list: list[float], dataset_min: float, dataset_max: float,
                    beacon_time_span: int = BEACON_TIME_SPAN,
                    modal_sensitivity: float = MODE_SENSITIVITY,
                    bimodal_outlier_removal: int = BIMODAL_OUTLIER_REMOVAL,
                    min_hours_for_bimodal: int = BIMODAL_MIN_HOURS_SEEN) -> tuple[float, dict]:
    """RITA's getHistogramScore.

    The four settings are parameters because RITA's own test vectors change them, and
    a port that hardcodes them can only ever be checked against the vectors that
    happen to use its constants. Defaults are RITA's defaults, so a caller that says
    nothing gets the published behaviour.
    """
    if not ts_list:
        raise ValueError("empty timestamp list")
    if dataset_max <= dataset_min:
        raise ValueError("invalid dataset time range")
    edges = _histogram_bins(dataset_min, dataset_max, beacon_time_span)
    hist = [0] * (len(edges) - 1)
    for ts in sorted(ts_list):
        idx = 0
        for j in range(len(edges) - 1):
            if ts < edges[j + 1]:
                idx = j
                break
            idx = j
        hist[idx] += 1
    freq, total_bars, longest = _frequency_counts(hist, modal_sensitivity)
    score = max(_cv_score(hist),
                _bimodal_score(freq, total_bars, bimodal_outlier_removal, min_hours_for_bimodal))
    return score, {"bars": total_bars, "longest_run": longest, "hist": hist}


def duration_score(dataset_min: float, dataset_max: float, hist_min: float, hist_max: float,
                   total_bars: int, longest_run: int,
                   min_hours_threshold: int = DURATION_MIN_HOURS_SEEN,
                   ideal_consistency_hours: int = DURATION_IDEAL_HOURS_SEEN) -> tuple[float, dict]:
    """RITA's getDurationScore.

    Both thresholds are parameters for the same reason as above: RITA's vectors set
    them to values below one to check that it refuses them, and a port that hardcodes
    them cannot reproduce that refusal.
    """
    if min_hours_threshold < 1 or ideal_consistency_hours < 1:
        raise ValueError("invalid thresholds: %r, %r" % (min_hours_threshold, ideal_consistency_hours))
    if dataset_max <= dataset_min or hist_max <= hist_min:
        return 0.0, {"reason": "invalid range"}
    if total_bars < min_hours_threshold:
        return 0.0, {"reason": "fewer than %d hours of data" % min_hours_threshold}
    coverage = min(1.0, math.ceil((hist_max - hist_min) / (dataset_max - dataset_min) * 1000) / 1000)
    consistency = min(1.0, math.ceil(longest_run / ideal_consistency_hours * 1000) / 1000)
    return max(coverage, consistency), {"coverage": coverage, "consistency": consistency}


def score_beacon(timestamps: list[float], sizes: list[float],
                 dataset_min: float, dataset_max: float) -> RitaScore:
    """RITA's four subscores and weighted total for one host pair."""
    ts_list = sorted(timestamps)
    result = RitaScore()
    try:
        ts, ts_extra = timestamp_score(ts_list)
    except ValueError as exc:
        result.error = str(exc)
        return result
    ds = 0.0
    if len(sizes) >= 3:
        try:
            ds, _ = data_size_score(sizes)
        except ValueError:
            ds = 0.0
    try:
        hist, hist_extra = histogram_score(ts_list, dataset_min, dataset_max)
    except ValueError as exc:
        result.error = str(exc)
        return result
    dur, dur_extra = duration_score(dataset_min, dataset_max, ts_list[0], ts_list[-1],
                                    hist_extra["bars"], hist_extra["longest_run"])
    total = round((ts * TS_WEIGHT) + (ds * DS_WEIGHT) + (dur * DUR_WEIGHT) + (hist * HIST_WEIGHT), 3)
    # RITA stores the weighted score as a percentage (its documented
    # thresholds are 50 / 70 / 90); the arithmetic above is 0-1.
    result.score = round(total * 100, 1)
    result.timestamp = ts
    result.datasize = ds
    result.duration = dur
    result.histogram = hist
    result.extra = {"bars": hist_extra["bars"], "hours_seen": dur_extra}
    return result


def severity(score: float) -> str:
    """RITA's own severity bands: base 50, low 70, medium 90."""
    if score >= 90:
        return "medium"
    if score >= 70:
        return "low"
    if score >= 50:
        return "base"
    return "none"
