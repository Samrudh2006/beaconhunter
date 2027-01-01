#!/usr/bin/env python3
"""What a slow-beat rule would find, and what it would cost.

The beacon detector scores a rhythm of check-ins. Two shapes already get a floor
instead of the weighted score: the long beat, and the burst (four to seven check-ins
inside two minutes). Between them sits a third shape the corpus does carry - eight to
twenty check-ins, minutes apart, with a jitter under a percent - and the volume term
cannot reward it, because it is built for a long run of beats. The corpus's only
false negative is one of these: the Matanbuchus endpoint at 36.2 against a cutoff of
55, nine check-ins at a median gap of 184 s and 0.1% jitter, on a Google Cloud
address that carries no name.

This measures what a floor would do to every capture before anything is changed, and
publishes the cost with the gain. It does not change the detector: the trade it
describes is the owner's to accept, because it moves the headline precision.

    python3 scripts/measure_slow_beat.py --write
    python3 scripts/measure_slow_beat.py --check

The candidates are read from the committed per-capture results, so this reads the
same archive the held-out replay reads, and it needs no capture files.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The shape, stated once. A rule that shipped would read these same numbers.
MIN_EVENTS = 8
MAX_EVENTS = 20
MIN_INTERVAL = 60.0
MAX_JITTER_PCT = 1.0
MIN_BYTES_PER_EVENT = 20.0
FLOOR = 58.0
CUTOFF = 55.0

OUT = os.path.join(ROOT, "results", "slow_beat_rule.json")


def labelled(manifest: dict, capture_id: str) -> set[tuple[str, int | None]]:
    for entry in manifest["captures"]:
        if entry["id"] == capture_id:
            return {(row["ip"], row.get("port")) for row in entry.get("c2") or []}
    return set()


def sweep() -> dict:
    with open(os.path.join(ROOT, "data", "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    fires = []
    for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            capture = json.load(fh)
        marks = labelled(manifest, capture["id"])
        for row in capture.get("beacons") or []:
            events = row.get("events") or 0
            jitter = row.get("jitter_pct")
            median = row.get("interval_median") or 0.0
            if not (MIN_EVENTS <= events <= MAX_EVENTS):
                continue
            if median < MIN_INTERVAL or jitter is None or jitter > MAX_JITTER_PCT:
                continue
            per_event = (row.get("bytes") or 0) / max(1, events)
            if per_event < MIN_BYTES_PER_EVENT:
                continue
            is_c2 = any(row["server"] == ip and (port is None or port == row.get("server_port"))
                        for ip, port in marks)
            fires.append({
                "capture": capture["id"],
                "kind": capture.get("kind"),
                "server": row["server"],
                "port": row.get("server_port"),
                "score_now": row.get("score"),
                "events": events,
                "interval_median": median,
                "jitter_pct": jitter,
                "bytes_per_event": round(per_event, 1),
                "benign_evidence": row.get("benign_evidence"),
                "labelled_c2": is_c2,
                "would_be_flagged": (row.get("score") or 0) < CUTOFF,
            })
    would = [f for f in fires if f["would_be_flagged"]]
    return {
        "measured_on": "%d committed captures" % len(
            glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))),
        "rule": {
            "min_events": MIN_EVENTS, "max_events": MAX_EVENTS,
            "min_interval_s": MIN_INTERVAL, "max_jitter_pct": MAX_JITTER_PCT,
            "min_bytes_per_event": MIN_BYTES_PER_EVENT, "floor": FLOOR,
            "cutoff": CUTOFF,
        },
        "candidates_matching_the_shape": len(fires),
        "would_be_flagged": len(would),
        "labelled_c2_lifted": sum(1 for f in would if f["labelled_c2"]),
        "unlabelled_in_malware_captures": sum(
            1 for f in would if not f["labelled_c2"] and f["kind"] == "malware"),
        "in_benign_captures": sum(1 for f in would if f["kind"] == "benign"),
        "fires": fires,
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if not (args.write or args.check):
        ap.error("pass --write or --check")
    measured = sweep()
    if args.write:
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(measured, fh, indent=1)
            fh.write("\n")
        print("wrote results/slow_beat_rule.json: %d candidate(s) match the shape, %d would be "
              "flagged - %d labelled C2, %d unlabelled in malware captures, %d in benign captures"
              % (measured["candidates_matching_the_shape"], measured["would_be_flagged"],
                 measured["labelled_c2_lifted"], measured["unlabelled_in_malware_captures"],
                 measured["in_benign_captures"]))
        return 0
    with open(OUT, encoding="utf-8") as fh:
        stored = json.load(fh)
    if stored != measured:
        print("results/slow_beat_rule.json is stale; run scripts/measure_slow_beat.py --write")
        return 1
    print("ok   results/slow_beat_rule.json matches a fresh sweep of %s"
          % stored["measured_on"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
