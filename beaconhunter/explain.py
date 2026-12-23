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

from . import analyze, beacon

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


def _contributions(row: dict) -> List[str]:
    parts = []
    components = row.get("components") or {}
    for name, weight in beacon.SCORE_WEIGHTS.items():
        value = float(components.get(name, 0.0) or 0.0)
        if name == "anomaly":
            value = min(1.0, value)
        parts.append("%s %.2f x %.2f = %.1f" % (name, value, weight, 100.0 * weight * value))
    return parts


def explain_row(row: dict, kind: str) -> str:
    """One finding, in a paragraph an analyst can act on."""
    threshold = THRESHOLDS.get(kind, analyze.FLAG_THRESHOLD)
    score = float(row.get("score", 0.0))
    lines: List[str] = []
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
    contributions = _contributions(row)
    if contributions:
        lines.append("Why it scored %.1f: the engine weights five components, and this is what "
                     "each one gave (100 x weight x value):" % score)
        lines.append("  " + "; ".join(contributions))
    benign = float(row.get("benign_evidence", 0.0) or 0.0)
    if benign > 0:
        lines.append("A benign-evidence discount of %.2f then removed %.1f%% of that, because "
                     "the destination looks like a widely used service."
                     % (benign, 100.0 * beacon.BENIGN_DISCOUNT * min(1.0, benign)))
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
