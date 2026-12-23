"""Plain language for a finding, built from the numbers that produced it.

The console and the JSON both say `70.1, beacons, 203.0.113.9:443`. Someone on
their first shift needs the paragraph after it: what was seen, why the score came
out where it did, what would make it benign, and what to do next.

Nothing here is a template with numbers dropped in. The weights are the engine's
own (`beacon.SCORE_WEIGHTS`), the threshold is the one the finding crossed
(`analyze.FLAG_THRESHOLD` and friends), and the reasons and the benign discount
are read off the finding itself - so if the score changes, the paragraph changes.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from . import analyze, beacon, dnstunnel

THRESHOLDS = {
    "beacons": analyze.FLAG_THRESHOLD,
    "sessions": analyze.SESSION_FLAG_THRESHOLD,
    "dns_tunnels": analyze.DNS_FLAG_THRESHOLD,
}

NEXT_STEPS = {
    "beacons": ("Pull the process table from the host and find what owns these connections. "
                "Block the destination at the edge if nothing on the host explains it, and look "
                "for the same interval to any other address - a beacon that lost one server "
                "usually tries another."),
    "sessions": ("Check what the session carried: a long-lived connection to one address is "
                 "either an approved tunnel or an interactive foothold. Compare its byte counts "
                 "with the host's own history before calling it either."),
    "dns_tunnels": ("Look at the queried names: length, entropy and query type are the tell. "
                    "Ask the resolver for the host's recent queries and compare the volume with "
                    "the same host last week."),
}

FALSE_POSITIVE_HINTS = {
    "beacons": ("a benign service the host legitimately polls on a fixed interval - a monitoring "
                "agent, a licence check, a package mirror. The popularity discount in the score "
                "is what would move it below the line."),
    "sessions": ("an approved remote-access tool, a backup stream, or a long download. Those "
                 "usually have a matching allow-list entry; without one, treat it as unknown."),
    "dns_tunnels": ("a security agent's own DNS telemetry or a content filter that queries "
                    "many names. Both usually come from a known resolver address."),
}


def _weighted(row: dict, weights: dict) -> List[str]:
    """Components scored as 100 x weight x value, the way the beacon and DNS do."""
    parts = []
    components = row.get("components") or {}
    for name, weight in weights.items():
        value = float(components.get(name, 0.0) or 0.0)
        if name == "anomaly":
            value = min(1.0, value)
        parts.append("%s %.2f x %.2f = %.1f" % (name, value, weight, 100.0 * weight * value))
    return parts


def _additive(row: dict) -> List[str]:
    """Components scored as points added, the way the session scorer does."""
    parts = []
    for label, points in (row.get("components") or {}).items():
        parts.append("%s %+.1f" % (label, float(points)))
    return parts


def contributions(row: dict, kind: str) -> List[str]:
    """The terms behind this finding, in the arithmetic its own scorer uses.

    Each detector scores differently - beacons and DNS tunnels multiply weights,
    sessions add points - and an explanation that used one shape for all three
    printed five zeros beside a real score. The weights come from the module that
    scores, so a weight change moves both the score and this paragraph.
    """
    if kind == "dns_tunnels":
        return _weighted(row, dnstunnel.DNS_WEIGHTS)
    if kind == "sessions":
        return _additive(row)
    return _weighted(row, beacon.SCORE_WEIGHTS)


def contribution_total(row: dict, kind: str) -> float:
    """What the terms above sum to, before any damping or discount.

    Used by the tests to prove the paragraph reconciles with the score instead of
    just looking plausible.
    """
    components = row.get("components") or {}
    if kind == "dns_tunnels":
        return 100.0 * sum(weight * float(components.get(name, 0.0) or 0.0)
                           for name, weight in dnstunnel.DNS_WEIGHTS.items())
    if kind == "sessions":
        return sum(float(points) for points in components.values())
    return 100.0 * sum(weight * min(1.0, float(components.get(name, 0.0) or 0.0))
                       if name == "anomaly" else weight * float(components.get(name, 0.0) or 0.0)
                       for name, weight in beacon.SCORE_WEIGHTS.items())


def explain_row(row: dict, kind: str) -> str:
    """One finding, in a paragraph an analyst can act on."""
    threshold = THRESHOLDS.get(kind, analyze.FLAG_THRESHOLD)
    score = float(row.get("score", 0.0))
    lines: List[str] = []
    if kind == "dns_tunnels":
        # A DNS finding has no server address: the destination is the name being
        # tunnelled through. Printing "unknown destination" here was the console's
        # empty SERVER column in a different place.
        lines.append("%s %.1f: %s -> %s (tunnelled name)" % (
            kind.rstrip("s"), score, row.get("client") or "unknown host",
            row.get("domain") or "unknown domain"))
    else:
        lines.append("%s %.1f: %s -> %s:%s" % (
            kind.rstrip("s"), score, row.get("client") or "unknown host",
            row.get("server") or "unknown destination", row.get("server_port") or "?"))
    events = row.get("events")
    span = row.get("span_seconds")
    median = row.get("interval_median")
    jitter = row.get("jitter_pct")
    if events:
        seen = "%d event(s)" % events
        if span:
            seen += " over %.0f s" % span
        if median:
            seen += ", median gap %.1fs" % median
        if jitter is not None:
            seen += ", jitter %.1f%% of the interval" % jitter
        lines.append("What was seen: " + seen + ".")
    for reason in row.get("reasons") or []:
        lines.append("  - " + reason)
    terms = contributions(row, kind) if (row.get("components") or kind == "sessions") else []
    if not row.get("components") and kind != "sessions":
        # An analysis written before the components were recorded, or by an older
        # version. Printing zeros here is what produced the contradiction this
        # branch replaces: the score would be real and every term would be 0.0.
        terms = []
        lines.append("This analysis carries no component values, so the arithmetic behind the "
                     "score cannot be shown; re-run `beaconhunter analyze` on the capture to "
                     "get an analysis that explains itself.")
    if terms:
        if kind == "sessions":
            lines.append("Why it scored %.1f: the session scorer adds points, and this is what "
                         "each term gave:" % score)
            lines.append("  " + "; ".join(terms))
            total = contribution_total(row, kind)
            lines.append("  that sums to %.1f before any discount." % total)
        elif kind == "dns_tunnels":
            lines.append("Why it scored %.1f: the engine weights %d components, and this is what "
                         "each one gave (100 x weight x value):" % (score, len(dnstunnel.DNS_WEIGHTS)))
            lines.append("  " + "; ".join(terms))
            lines.append("  that sums to %.1f." % contribution_total(row, kind))
        else:
            lines.append("Why it scored %.1f: the engine weights %d components, and this is what "
                         "each one gave (100 x weight x value):"
                         % (score, len(beacon.SCORE_WEIGHTS)))
            lines.append("  " + "; ".join(terms))
            lines.append("  that sums to %.1f." % contribution_total(row, kind))
    damping = float(row.get("damping", 1.0) or 1.0)
    if damping != 1.0:
        lines.append("The score is then damped by x%.2f, because %d queries is too few to call "
                     "a tunnel on ratios alone: %.1f x %.2f = %.1f."
                     % (damping, int(row.get("queries") or 0),
                        contribution_total(row, kind), damping, score))
    benign = float(row.get("benign_evidence", 0.0) or 0.0)
    if benign > 0:
        lines.append("A benign-evidence discount of %.2f then removed %.1f%% of that, because "
                     "the destination looks like a widely used service."
                     % (benign, 100.0 * beacon.BENIGN_DISCOUNT * min(1.0, benign)))
    factor = float(row.get("benign_factor", 1.0) or 1.0)
    if kind == "sessions" and factor != 1.0:
        lines.append("A benign-evidence discount of x%.2f then took it to %.1f."
                     % (factor, score))
    gap = score - threshold
    if gap >= 0:
        lines.append("%.1f is %.1f above the %.1f line, so it is reported as a finding."
                     % (score, gap, threshold))
    else:
        lines.append("%.1f is %.1f below the %.1f line, so it is a candidate and not a finding."
                     % (score, -gap, threshold))
    lines.append("What would make this benign: " + FALSE_POSITIVE_HINTS.get(kind, "a known, "
                 "approved service at that address."))
    lines.append("What to do next: " + NEXT_STEPS.get(kind, "correlate it with the host's own "
                 "history before acting."))
    return "\n".join(lines)


def explain_analysis(payload: dict, *, limit: Optional[int] = None) -> str:
    """Every finding in an analysis file, strongest first."""
    blocks: List[str] = []
    for kind in ("beacons", "sessions", "dns_tunnels"):
        rows = [row for row in (payload.get(kind) or [])
                if float(row.get("score", 0.0)) >= THRESHOLDS[kind]]
        rows.sort(key=lambda r: -float(r.get("score", 0.0)))
        for row in rows[:limit] if limit else rows:
            blocks.append(explain_row(row, kind))
    if not blocks:
        return ("Nothing in this analysis crossed a published line, so there is no finding to "
                "explain. The candidates below the line are in the JSON if you want to see how "
                "close they came.")
    return "\n\n".join(blocks)
