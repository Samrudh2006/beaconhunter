#!/usr/bin/env python3
"""Time the analyser on the real corpus.

The README quotes how long the corpus takes to analyse, so the number is
measured here rather than estimated.  Every capture is parsed, reassembled
and scored with the same call the CLI makes, one after another, single
threaded.  Peak memory is sampled from the kernel's high-water mark.

Usage:
    python scripts/bench.py --captures /tmp/cap/out --out results/bench.json
"""

from __future__ import annotations

import os as _os
import sys as _sys

# Run as `python scripts/bench.py`, Python puts scripts/ on the path and not the
# repository root, so `import beaconhunter` fails in a clone that has not been
# installed - which is how CI runs it.
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

import argparse
import json
import os
import platform
import resource
import statistics
import sys
import time

from beaconhunter import analyze


def find_capture(root: str, filename: str) -> str | None:
    for dirpath, _dirnames, filenames in os.walk(root):
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/manifest.json")
    ap.add_argument("--captures", default="/tmp/cap/out")
    ap.add_argument("--out", default="results/bench.json")
    ap.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)

    rows = []
    for entry in manifest["captures"]:
        path = find_capture(args.captures, entry["file"])
        if not path:
            print(f"missing {entry['file']}", file=sys.stderr)
            continue
        best = None
        for _ in range(args.repeat):
            started = time.perf_counter()
            result = analyze.analyze_capture(path)
            elapsed = time.perf_counter() - started
            best = elapsed if best is None else min(best, elapsed)
        size = os.path.getsize(path)
        rows.append({
            "id": entry["id"],
            "bytes": size,
            "packets": result["packets_total"],
            "flows": result["flows"],
            "seconds": round(best, 3),
            "packets_per_second": round(result["packets_total"] / best) if best else 0,
            "megabytes_per_second": round(size / 1e6 / best, 1) if best else 0,
        })
        print(f"{entry['id']:<34} {best:7.2f}s  {rows[-1]['megabytes_per_second']:6.1f} MB/s  "
              f"{result['packets_total']:>9,} packets", flush=True)

    total_seconds = sum(r["seconds"] for r in rows)
    total_bytes = sum(r["bytes"] for r in rows)
    total_packets = sum(r["packets"] for r in rows)
    total_flows = sum(r["flows"] for r in rows)
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

    report = {
        "machine": {"python": platform.python_version(), "platform": platform.platform(),
                    "cpu_count": os.cpu_count()},
        "threads": 1,
        "captures": rows,
        "totals": {
            "captures": len(rows),
            "bytes": total_bytes,
            "megabytes": round(total_bytes / 1e6, 1),
            "packets": total_packets,
            "flows": total_flows,
            "seconds": round(total_seconds, 2),
            "megabytes_per_second": round(total_bytes / 1e6 / total_seconds, 1),
            "packets_per_second": round(total_packets / total_seconds),
            "flows_per_second": round(total_flows / total_seconds),
            "median_capture_seconds": round(statistics.median(r["seconds"] for r in rows), 3),
            "peak_memory_mb": round(peak_mb, 1),
        },
    }

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    t = report["totals"]
    print(f"\n{report['threads']} thread: {t['captures']} captures, {t['megabytes']} MB, "
          f"{t['packets']:,} packets, {t['flows']:,} flows in {t['seconds']}s "
          f"= {t['megabytes_per_second']} MB/s, {t['packets_per_second']:,} packets/s, "
          f"{t['flows_per_second']:,} flows/s; peak RSS {t['peak_memory_mb']} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
