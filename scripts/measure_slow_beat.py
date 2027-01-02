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

The shape is not stated here. It is imported from beaconhunter.beacon and the cutoff
from beaconhunter.analyze, because this script used to carry its own copy - jitter at or
under 1% and no beat-coverage clause - and that copy described a rule the engine never ran:
the shipped floor is 5% jitter and a coverage floor of 0.7. The record it wrote therefore
reported a trade for a rule that did not exist, and nothing compared the two. Deriving the
shape means the record cannot describe a different rule than the one the engine applies, and
`--check` compares the stored record against this same derivation.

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
sys.path.insert(0, ROOT)

from beaconhunter.analyze import FLAG_THRESHOLD as CUTOFF  # noqa: E402
from beaconhunter.beacon import (  # noqa: E402
    SLOW_BEAT_MAX_EVENTS as MAX_EVENTS,
    SLOW_BEAT_MAX_JITTER,
    SLOW_BEAT_MIN_BEAT_COVERAGE as MIN_BEAT_COVERAGE,
    SLOW_BEAT_MIN_BYTES_PER_EVENT as MIN_BYTES_PER_EVENT,
    SLOW_BEAT_MIN_EVENTS as MIN_EVENTS,
    SLOW_BEAT_MIN_INTERVAL as MIN_INTERVAL,
    SLOW_BEAT_SCORE as FLOOR,
)

# The engine states jitter as a fraction of the interval; a per-capture record states it as a
# percentage, which is the form an analyst reads. One conversion, here, so the comparison is
# between the same two numbers.
MAX_JITTER_PCT = 100.0 * SLOW_BEAT_MAX_JITTER

OUT = os.path.join(ROOT, "results", "slow_beat_rule.json")


def labelled(manifest: dict, capture_id: str) -> set[tuple[str, int | None]]:
    for entry in manifest["captures"]:
        if entry["id"] == capture_id:
            return {(row["ip"], row.get("port")) for row in entry.get("c2") or []}
    return set()


def matches(row: dict, min_events: int = MIN_EVENTS) -> bool:
    """Does this candidate have the shape, at the given floor on the number of check-ins?

    One predicate for the shipped floor and for the sweep below it, so a sweep of the floor is a
    sweep of the same rule rather than of a second copy of it.
    """
    events = row.get("events") or 0
    jitter = row.get("jitter_pct")
    coverage = row.get("beat_coverage")
    median = row.get("interval_median") or 0.0
    if not (min_events <= events <= MAX_EVENTS):
        return False
    if median < MIN_INTERVAL or jitter is None or jitter > MAX_JITTER_PCT:
        return False
    # The coverage clause is the one the old copy did not have: a series that lands most of its
    # gaps on a multiple of the median is on the beat, and one that lands half of them is a scan
    # or a retry loop whatever its jitter says.
    if coverage is None or coverage < MIN_BEAT_COVERAGE:
        return False
    if (row.get("benign_evidence") or 0.0) >= 1.0:
        return False
    return (row.get("bytes") or 0) / max(1, events) >= MIN_BYTES_PER_EVENT


def sweep() -> dict:
    with open(os.path.join(ROOT, "data", "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    fires = []
    for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            capture = json.load(fh)
        marks = labelled(manifest, capture["id"])
        for row in capture.get("beacons") or []:
            if not matches(row):
                continue
            events = row.get("events") or 0
            jitter = row.get("jitter_pct")
            coverage = row.get("beat_coverage")
            median = row.get("interval_median") or 0.0
            per_event = (row.get("bytes") or 0) / max(1, events)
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
                "beat_coverage": coverage,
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
            # Imported from the engine, so a reader comparing this block with
            # beaconhunter/beacon.py is comparing the record with the code that scored the corpus.
            "derived_from": ["beaconhunter.beacon", "beaconhunter.analyze.FLAG_THRESHOLD"],
            "min_events": MIN_EVENTS, "max_events": MAX_EVENTS,
            "min_interval_s": MIN_INTERVAL, "max_jitter_pct": MAX_JITTER_PCT,
            "min_beat_coverage": MIN_BEAT_COVERAGE,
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
        "floor_sweep": floor_sweep(manifest),
    }


def floor_sweep(manifest: dict) -> list:
    """What a different floor on the number of check-ins would find, and what it would cost.

    The floor is 8 because the corpus's first example of the shape had nine check-ins; nothing
    about the shape depends on 8 rather than 6. This sweeps it so the trade is measured rather
    than argued: each row is the same rule with only that floor moved.
    """
    rows = []
    for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            capture = json.load(fh)
        marks = labelled(manifest, capture["id"])
        for row in capture.get("beacons") or []:
            rows.append((capture, marks, row))
    out = []
    for floor in (4, 5, 6, 7, 8, 10, 12):
        fired = []
        for capture, marks, row in rows:
            if not matches(row, min_events=floor):
                continue
            is_c2 = any(row["server"] == ip and (port is None or port == row.get("server_port"))
                        for ip, port in marks)
            fired.append({"capture": capture["id"], "kind": capture.get("kind"),
                          "server": row["server"], "port": row.get("server_port"),
                          "events": row.get("events"), "labelled_c2": is_c2,
                          "score_now": row.get("score"),
                          "would_be_flagged": (row.get("score") or 0) < CUTOFF})
        would = [f for f in fired if f["would_be_flagged"]]
        out.append({
            "min_events": floor,
            "candidates_matching_the_shape": len(fired),
            "would_be_flagged": len(would),
            "labelled_c2_lifted": sum(1 for f in would if f["labelled_c2"]),
            "unlabelled_in_malware_captures": sum(
                1 for f in would if not f["labelled_c2"] and f["kind"] == "malware"),
            "in_benign_captures": sum(1 for f in would if f["kind"] == "benign"),
            "labelled_c2_in_shape": sum(1 for f in fired if f["labelled_c2"]),
        })
    return out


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
