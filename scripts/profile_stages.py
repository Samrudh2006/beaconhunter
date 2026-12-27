#!/usr/bin/env python3
"""Where the time goes, measured per stage rather than guessed.

The throughput number in results/bench.json says how fast the corpus is analysed
and nothing about which part costs it. This profiles every capture and attributes
the cumulative time to four stages - reading records, decoding packets, building
the flow table, and the detectors that score what the table holds - so the next
performance change starts from a measurement instead of a hunch.

    python3 scripts/profile_stages.py                  # write results/profile.json
    python3 scripts/profile_stages.py --check          # fail when the committed numbers moved

The stage boundaries are the functions the engine actually calls, not timers
inserted for the occasion: pcap.iter_records reads, packet.parse decodes,
flows.FlowTable.add keeps the table, and everything inside analyze_capture that
is none of those is scoring.
"""

from __future__ import annotations

import argparse
import cProfile
import glob
import io
import json
import os
import pstats
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from beaconhunter import analyze  # noqa: E402

OUT = os.path.join(ROOT, "results", "profile.json")
STAGES = (
    ("read", ("pcap.py", "iter_records")),
    ("decode", ("packet.py", "parse")),
    ("flows", ("flows.py", "add")),
)


def attribute(stats: pstats.Stats) -> dict:
    """Cumulative seconds for each stage, from the functions the engine calls."""
    found = {name: 0.0 for name, _ in STAGES}
    total = 0.0
    for (filename, _line, func), (_cc, _nc, _tt, cumtime, _callers) in stats.stats.items():
        base = os.path.basename(filename)
        if func == "analyze_capture" and cumtime > total:
            total = cumtime
        for name, (want_file, want_func) in STAGES:
            if base == want_file and func == want_func:
                found[name] = max(found[name], cumtime)
    scoring = max(0.0, total - sum(found.values()))
    return {"total_s": round(total, 3),
            **{k: round(v, 3) for k, v in found.items()},
            "scoring": round(scoring, 3)}


def run(captures: str) -> dict:
    rows = []
    for path in sorted(glob.glob(os.path.join(captures, "*.pcap"))):
        profiler = cProfile.Profile()
        profiler.enable()
        result = analyze.analyze_capture(path)
        profiler.disable()
        stats = pstats.Stats(profiler)
        stats.stream = io.StringIO()
        row = {"capture": os.path.basename(path), "packets": result["packets_total"],
               "flows": result["flows"], **attribute(stats)}
        rows.append(row)
        print("%-58s %8.2fs  read %5.2f  decode %5.2f  flows %5.2f  scoring %5.2f"
              % (row["capture"][:58], row["total_s"], row["read"], row["decode"],
                 row["flows"], row["scoring"]))
    total = sum(r["total_s"] for r in rows)
    packets = sum(r["packets"] for r in rows)
    stage_totals = {k: round(sum(r[k] for r in rows), 3)
                    for k in ("read", "decode", "flows", "scoring")}
    return {
        "what": "cumulative time per stage, profiled, over every capture in the corpus",
        "method": "cProfile around analyze.analyze_capture; read = pcap.iter_records, "
                  "decode = packet.parse, flows = flows.FlowTable.add, scoring = the rest "
                  "of analyze_capture",
        "caveat": "profiling costs roughly a factor of two, so these are shares of the "
                  "profiled run, not the throughput in results/bench.json",
        "captures": len(rows),
        "packets": packets,
        "total_s": round(total, 3),
        "stages_s": stage_totals,
        "share": {k: round(v / total, 3) if total else 0.0 for k, v in stage_totals.items()},
        "per_capture": rows,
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
            print("drift: results/profile.json no longer matches the engine")
            return 1
        print("profile matches the engine (%d captures)" % fresh["captures"])
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(fresh, fh, indent=1)
        fh.write("\n")
    print("\ntotal %.1fs over %d captures, %d packets" % (fresh["total_s"], fresh["captures"], fresh["packets"]))
    print("shares:", fresh["share"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
