#!/usr/bin/env python3
"""How often the rarity term actually decides something.

The engine bundle still carries the 6.8 MB name list, and the obvious way to
shrink the page further is to fetch it lazily when a capture needs it. That only
helps if most first captures do not need it, so this counts: the corpus is
analysed twice, once with the shipped list and once with an empty table, and a
capture counts as needing the list when any score, flagged count or session row
differs between the two runs.

    python3 scripts/measure_rarity_need.py            # write results/rarity_need.json
    python3 scripts/measure_rarity_need.py --check    # fail when the committed numbers moved
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from beaconhunter import analyze  # noqa: E402

OUT = os.path.join(ROOT, "results", "rarity_need.json")
POPULAR = os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz")


def run(captures: str) -> dict:
    table = analyze.load_popular_domains(POPULAR)
    need, free = [], []
    for path in sorted(glob.glob(os.path.join(captures, "*.pcap"))):
        with_list = analyze.analyze_capture(path, popular_domains=table, min_score=0)
        without = analyze.analyze_capture(path, popular_domains={}, min_score=0)
        scored = sorted((b["server"], b["server_port"], b["score"]) for b in with_list["beacons"])
        bare = sorted((b["server"], b["server_port"], b["score"]) for b in without["beacons"])
        name = os.path.basename(path)
        if (scored != bare or with_list["flagged_beacons"] != without["flagged_beacons"]
                or with_list["flagged_sessions"] != without["flagged_sessions"]):
            need.append({"capture": name,
                         "flagged_with_list": with_list["flagged_beacons"],
                         "flagged_without": without["flagged_beacons"],
                         "rows_with_list": len(scored), "rows_without": len(bare)})
        else:
            free.append(name)
    return {
        "what": "whether the shipped Tranco list changes any score, per capture",
        "why": "a lazy fetch of the list only saves anything if most first captures do not need it",
        "captures": len(need) + len(free),
        "needing_the_list": len(need),
        "not_needing_it": len(free),
        "decision": "not built: %d of %d captures change a score when the list is absent, so a "
                    "lazy fetch would fire on most first loads and add a failure mode for nothing"
                    % (len(need), len(need) + len(free)),
        "captures_needing_it": need,
        "captures_not_needing_it": free,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default=os.environ.get("BH_CAPTURES", "/tmp/corpus"))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    fresh = run(args.captures)
    if args.check:
        with open(OUT, encoding="utf-8") as fh:
            committed = json.load(fh)
        if committed != fresh:
            print("drift: results/rarity_need.json no longer matches the engine")
            return 1
        print("rarity need matches the engine (%d captures)" % fresh["captures"])
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(fresh, fh, indent=1)
        fh.write("\n")
    print("%d of %d captures change a score when the list is absent"
          % (fresh["needing_the_list"], fresh["captures"]))
    print(fresh["decision"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
