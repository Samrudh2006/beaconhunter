#!/usr/bin/env python3
"""Measure what the popularity list is worth on two captures that differ only by name.

The browser engine and the CLI have to agree on the same bytes. They can only
agree if they read the same rarity table, and that was not true: the bundle
named a path it did not carry, so the browser scored with an empty list and
nobody could see it. These two fixtures make the difference visible and small
enough to upload through the console (under 40 kB each).

    python scripts/measure_rarity_parity.py            # write results/rarity_parity.json
    python scripts/measure_rarity_parity.py --check    # fail when the committed numbers moved
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from beaconhunter import analyze  # noqa: E402

FIXTURES = ("beacon-named-popular.pcap", "beacon-named-unlisted.pcap")
OUT = os.path.join(ROOT, "results", "rarity_parity.json")
POPULAR = os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz")


def run() -> dict:
    table = analyze.load_popular_domains(POPULAR)
    rows = []
    for name in FIXTURES:
        path = os.path.join(ROOT, "tests", "fixtures", name)
        with_list = analyze.analyze_capture(path, popular_domains=table, min_score=45.0)
        without = analyze.analyze_capture(path, popular_domains={}, min_score=45.0)

        def top(result):
            if not result["beacons"]:
                return None
            best = max(result["beacons"], key=lambda b: b["score"])
            return {"score": best["score"], "server": best["server"],
                    "events": best["events"], "flagged": result["flagged_beacons"]}

        rows.append({
            "capture": name,
            "host": "google.com" if "popular" in name else "quiet-node-71.example",
            "with_list": top(with_list),
            "no_list": top(without),
            "scores_differ": (top(with_list) or {}).get("score") != (top(without) or {}).get("score"),
        })
    return {
        "what": "the same 65 check-ins to 185.14.92.102:80, one Host header apart",
        "why": "the rarity term is the only difference, so a browser engine that reads a "
               "different list (or none) scores these differently from the CLI",
        "list": {"path": "data/popular-domains-top1m.csv.gz", "names": len(table)},
        "threshold": 55,
        "captures": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="compare with the committed result")
    args = ap.parse_args()
    fresh = run()
    if args.check:
        with open(OUT, encoding="utf-8") as fh:
            committed = json.load(fh)
        if committed != fresh:
            print("drift: results/rarity_parity.json no longer matches the engine")
            print("re-run: python3 scripts/measure_rarity_parity.py")
            return 1
        print("rarity parity matches the engine (%d captures)" % len(fresh["captures"]))
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(fresh, fh, indent=1)
        fh.write("\n")
    for row in fresh["captures"]:
        print("%-30s with list %-18s no list %s"
              % (row["capture"], row["with_list"], row["no_list"]))
    print("wrote results/rarity_parity.json (%d names in the list)" % fresh["list"]["names"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
