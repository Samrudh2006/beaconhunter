"""Measure the burst shape against the corpus before it is allowed to score.

The beat model needs eight events: below that the volume weight cannot carry a
finding, and the score is multiplied down on purpose.  A follow-up implant that
checks in six times in fifty seconds is therefore invisible - the 2026-12-09
corpus capture carries one, and it was the only labelled endpoint the corpus
missed.

This script answers two questions from the committed per-capture results, with
no detector change:

  which candidates have the burst shape at all, and which of them are labelled
  endpoints rather than ordinary infrastructure

  what firing on them would cost, in true and false positives, before and after

The shape is deliberately narrow: four to seven events, a median gap of five
seconds or less, a span of twenty to a hundred and twenty seconds, at least five
kilobytes, and no benign evidence - the last clause is what keeps CDN and
telemetry edges out, and it is measured here rather than assumed.

    python3 scripts/measure_burst_rule.py
    python3 scripts/measure_burst_rule.py --out results/burst_rule.json
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import asn as asnmod  # noqa: E402
from beaconhunter import beacon  # noqa: E402


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def raw_shape(row: dict) -> bool:
    """The timing-and-volume shape, before the ordinary-infrastructure clause."""
    return (
        beacon.BURST_MIN_EVENTS <= (row.get("events") or 0) < 8
        and 0 < (row.get("interval_median") or 0) <= beacon.BURST_MAX_INTERVAL
        and beacon.BURST_MIN_SPAN <= (row.get("span_seconds") or 0) <= beacon.BURST_MAX_SPAN
        and (row.get("bytes") or 0) >= beacon.BURST_MIN_BYTES
    )


def shape(row: dict) -> bool:
    """The burst rule, written once so the measurement and the engine agree."""
    return raw_shape(row) and (row.get("benign_evidence") or 0) <= 0


def measure(captures_dir: str, manifest_path: str) -> dict:
    manifest = {c["id"]: c for c in load(manifest_path)["captures"]}
    telemetry = set(getattr(asnmod, "TELEMETRY_ASNS", []) or [])
    hits, blocked = [], []
    for path in sorted(glob.glob(os.path.join(captures_dir, "*.json"))):
        capture = os.path.basename(path)[:-5]
        entry = manifest.get(capture, {})
        labelled = {(c["ip"], c["port"]) for c in entry.get("c2", [])}
        result = load(path)
        for row in result.get("beacons", []):
            key = (row.get("server"), row.get("server_port"))
            item = {
                "capture": capture,
                "kind": entry.get("kind"),
                "server": key[0],
                "port": key[1],
                "labelled": key in labelled,
                "events": row.get("events"),
                "interval_median": row.get("interval_median"),
                "span_seconds": row.get("span_seconds"),
                "bytes": row.get("bytes"),
                "asn": (row.get("asn") or {}).get("asn"),
                "org": (row.get("asn") or {}).get("org"),
                "telemetry_asn": (row.get("asn") or {}).get("asn") in telemetry,
                "score_in_committed_result": row.get("score"),
            }
            if not raw_shape(item):
                continue
            item["benign_evidence"] = row.get("benign_evidence")
            # The engine also refuses a burst whose destination carries benign
            # evidence; that refusal is what the second list measures, and it is
            # where the CDN and telemetry edges land.
            if shape(item):
                hits.append(item)
            else:
                blocked.append(item)
    return {
        "rule": {
            "min_events": beacon.BURST_MIN_EVENTS,
            "max_interval_seconds": beacon.BURST_MAX_INTERVAL,
            "min_span_seconds": beacon.BURST_MIN_SPAN,
            "max_span_seconds": beacon.BURST_MAX_SPAN,
            "min_bytes": beacon.BURST_MIN_BYTES,
            "score_floor": beacon.BURST_SCORE,
            "requires_no_benign_evidence": True,
        },
        "measured_on": "%d committed captures" % len(manifest),
        "fires": hits,
        "refused_by_the_telemetry_discount": blocked,
        "counts": {
            "fired": len(hits),
            "labelled_fired": sum(1 for h in hits if h["labelled"]),
            "unlabelled_fired": sum(1 for h in hits if not h["labelled"]),
            "refused": len(blocked),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default=os.path.join(ROOT, "results", "captures"))
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "burst_rule.json"))
    args = ap.parse_args()
    report = measure(args.captures, args.manifest)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    c = report["counts"]
    print("burst shape fires on %d candidate(s): %d labelled, %d not; %d refused by the discount"
          % (c["fired"], c["labelled_fired"], c["unlabelled_fired"], c["refused"]))
    for h in report["fires"]:
        print("  %-32s %-16s:%-5s labelled=%s score=%s" % (h["capture"][:32], h["server"], h["port"], h["labelled"], h["score_in_committed_result"]))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
