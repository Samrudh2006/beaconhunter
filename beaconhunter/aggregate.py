"""One console, several sensors.

A single sensor sees one span port. A network has several, and the same
destination is often contacted from hosts on different segments, so the finding
that matters is usually the one more than one sensor saw. This merges results
from several sensors into one view without losing which sensor said what:

  dedupe       one row per (sensor, host, destination, port); a sensor that
               reports the same endpoint twice keeps its strongest score
  corroboration how many distinct sensors flagged the same (host, destination,
               port), carried on the row and used for ordering
  provenance   every row keeps the sensors that produced it, so a merged alert
               can still be traced back to the machine that saw it

Nothing is averaged and nothing is invented: a row is a row from one sensor,
with a count of how many sensors agree. A destination flagged by three sensors
is not three times as malicious, it is corroborated, and the ordering says so
without pretending to a combined score.
"""

from __future__ import annotations

from typing import Iterable


def _key(finding: dict) -> tuple:
    return (finding.get("sensor", "local"), finding.get("client", ""),
            finding.get("server", ""), int(finding.get("server_port", finding.get("port", 0)) or 0))


def _endpoint(finding: dict) -> tuple:
    return (finding.get("client", ""), finding.get("server", ""),
            int(finding.get("server_port", finding.get("port", 0)) or 0))


def merge(sensors: Iterable[dict]) -> dict:
    """Merge per-sensor findings into one ranked view.

    ``sensors`` is an iterable of dicts, each with a ``sensor`` name and a
    ``findings`` list (the shape `analyze --json` produces when a sensor writes
    one file per capture).
    """
    rows: dict[tuple, dict] = {}
    per_sensor: dict[str, int] = {}
    for block in sensors:
        name = block.get("sensor", "local")
        findings = block.get("findings") or []
        per_sensor[name] = per_sensor.get(name, 0) + len(findings)
        for finding in findings:
            row_key = _key({**finding, "sensor": name})
            existing = rows.get(row_key)
            if existing is None or float(finding.get("score", 0.0)) > float(existing.get("score", 0.0)):
                rows[row_key] = {**finding, "sensor": name}
    by_endpoint: dict[tuple, list] = {}
    for row in rows.values():
        by_endpoint.setdefault(_endpoint(row), []).append(row)
    merged = []
    for endpoint, members in by_endpoint.items():
        sensors_for = sorted({m["sensor"] for m in members})
        strongest = max(members, key=lambda m: float(m.get("score", 0.0)))
        merged.append({
            **strongest,
            "sensors": sensors_for,
            "sensor_count": len(sensors_for),
        })
    merged.sort(key=lambda r: (r["sensor_count"], float(r.get("score", 0.0))), reverse=True)
    return {
        "sensors": per_sensor,
        "sensor_count": len(per_sensor),
        "findings_in": sum(per_sensor.values()),
        "endpoints_out": len(merged),
        "corroborated": sum(1 for row in merged if row["sensor_count"] > 1),
        "findings": merged,
    }
