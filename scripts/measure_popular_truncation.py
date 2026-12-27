#!/usr/bin/env python3
"""What a shorter popularity list costs, measured rather than assumed.

The page ships the whole 1,000,000-row Tranco list inside the engine bundle: 9.7
MB of the packet tab's transfer, which is most of it. The engine uses the list as
three bands - rank 10,000 or better is 1.0 of benign evidence, 100,000 or better
is 0.7, anything else in the list is 0.35 - so a shorter list can only matter for
a destination whose name sits in the rows that were cut.

This re-analyses the whole corpus at each truncation and compares every finding's
score with the full-list run. A truncation ships only if nothing moves: the
counts, the scores and the flagged sets have to be identical, not close.

    python3 scripts/measure_popular_truncation.py                 # write results/popular_truncation.json
    python3 scripts/measure_popular_truncation.py --check         # fail when the committed numbers moved
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from beaconhunter import analyze  # noqa: E402

POPULAR = os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz")
OUT = os.path.join(ROOT, "results", "popular_truncation.json")
TRUNCATIONS = (100000, 200000, 400000)


def truncate(rows: int, dest: str) -> str:
    """Write the first `rows` rows of the shipped list, gzipped, byte-identically."""
    with gzip.open(POPULAR, "rt", errors="ignore") as src, gzip.open(dest, "wt") as out:
        for index, line in enumerate(src):
            if index >= rows:
                break
            out.write(line)
    return dest


def capture_paths(captures: str) -> list[str]:
    with open(os.path.join(ROOT, "data", "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    found = []
    for entry in manifest["captures"]:
        for dirpath, _dirs, files in os.walk(captures):
            if entry["file"] in files:
                found.append(os.path.join(dirpath, entry["file"]))
                break
    return found


def signature(table: dict) -> dict:
    """Every scored row, so a difference anywhere is visible."""
    out = {}
    for path in capture_paths(os.environ.get("BH_CAPTURES", "/tmp/corpus")):
        result = analyze.analyze_capture(path, popular_domains=table, min_score=45.0)
        name = os.path.basename(path)
        out[name] = {
            "flagged_beacons": result["flagged_beacons"],
            "flagged_sessions": result["flagged_sessions"],
            "beacons": sorted((b["server"], b["server_port"], b["score"]) for b in result["beacons"]),
            "sessions": sorted((s["server"], s["server_port"], s["score"]) for s in result["sessions"]),
        }
    return out


def run() -> dict:
    full = analyze.load_popular_domains(POPULAR)
    baseline = signature(full)
    rows = []
    for count in TRUNCATIONS:
        dest = "/tmp/popular-%d.csv.gz" % count
        table = analyze.load_popular_domains(truncate(count, dest))
        got = signature(table)
        moved = []
        for name, row in baseline.items():
            mine = got.get(name, {})
            if row != mine:
                moved.append({
                    "capture": name,
                    "flagged_beacons": [row["flagged_beacons"], mine.get("flagged_beacons")],
                    "flagged_sessions": [row["flagged_sessions"], mine.get("flagged_sessions")],
                    "beacon_rows_differ": [len(row["beacons"]), len(mine.get("beacons", []))],
                })
        rows.append({
            "rows": count,
            "names_loaded": len(table),
            "gz_bytes": os.path.getsize(dest),
            "captures_with_any_change": len(moved),
            "changes": moved[:5],
            "identical": not moved,
        })
        print("%7d rows  %6.2f MB gz  %d capture(s) changed  %s"
              % (count, os.path.getsize(dest) / 1e6, len(moved),
                 "identical" if not moved else "MOVED"))
    return {
        "what": "the whole corpus re-analysed at each truncation of the shipped Tranco list",
        "shipped": {"rows": 1000000, "gz_bytes": os.path.getsize(POPULAR)},
        "engine_bands": {"popular_10000_or_better": 1.0, "popular_100000_or_better": 0.7,
                         "in_the_list": 0.35, "not_in_the_list": 0.0},
        "captures": len(baseline),
        "truncations": rows,
        "ships_only_if": "every capture's flagged counts and every scored row are identical to the full list",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    fresh = run()
    if args.check:
        with open(OUT, encoding="utf-8") as fh:
            committed = json.load(fh)
        if committed != fresh:
            print("drift: results/popular_truncation.json no longer matches the engine")
            return 1
        print("popularity truncation matches the engine (%d captures)" % fresh["captures"])
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(fresh, fh, indent=1)
        fh.write("\n")
    print("wrote results/popular_truncation.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
