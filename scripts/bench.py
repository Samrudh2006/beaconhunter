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
import subprocess
import sys
import time

from beaconhunter import analyze


def find_capture(root: str, filename: str) -> str | None:
    for dirpath, _dirnames, filenames in os.walk(root):
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def _git_commit() -> str:
    """The commit this benchmark ran on, or "unknown" outside a git clone."""
    try:
        return subprocess.run(["git", "-C", _ROOT, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def run_once(manifest: dict, captures: str, repeat: int, quiet: bool = False) -> list[dict]:
    rows = []
    for entry in manifest["captures"]:
        path = find_capture(captures, entry["file"])
        if not path:
            print(f"missing {entry['file']}", file=sys.stderr)
            continue
        best = None
        result = None
        for _ in range(repeat):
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
        if not quiet:
            print(f"{entry['id']:<34} {best:7.2f}s  {rows[-1]['megabytes_per_second']:6.1f} MB/s  "
                  f"{result['packets_total']:>9,} packets", flush=True)
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/manifest.json")
    ap.add_argument("--captures", default="/tmp/cap/out")
    ap.add_argument("--out", default="results/bench.json")
    ap.add_argument("--repeat", type=int, default=1,
                    help="time each capture this many times and keep the best")
    ap.add_argument("--runs", type=int, default=1,
                    help="run the whole corpus this many times and publish the median run")
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)

    # A single pass is not a measurement. The same corpus on this box moved from
    # 17.6 s to 15.1 s between two runs minutes apart, so the published figure is the
    # median run and the spread travels with it.
    runs = []
    for i in range(max(1, args.runs)):
        print(f"run {i + 1} of {max(1, args.runs)}", flush=True)
        rows = run_once(manifest, args.captures, args.repeat, quiet=args.runs > 1)
        runs.append({"rows": rows, "seconds": round(sum(r["seconds"] for r in rows), 2)})
        print(f"  {runs[-1]['seconds']}s", flush=True)

    runs.sort(key=lambda r: r["seconds"])
    chosen = runs[len(runs) // 2]
    rows = chosen["rows"]
    totals_seconds = [r["seconds"] for r in runs]
    spread = 0.0
    if len(totals_seconds) > 1:
        median = statistics.median(totals_seconds)
        spread = round((max(totals_seconds) - min(totals_seconds)) / median * 100, 1)

    total_seconds = sum(r["seconds"] for r in rows)
    total_bytes = sum(r["bytes"] for r in rows)
    total_packets = sum(r["packets"] for r in rows)
    total_flows = sum(r["flows"] for r in rows)
    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

    report = {
        # Which code and which day produced these numbers. Without this a published
        # throughput figure cannot be tied to the engine that produced it, and a stale
        # one looks exactly like a fresh one.
        "commit": _git_commit(),
        "measured_at": time.strftime("%Y-%m-%d"),
        "machine": {"python": platform.python_version(), "platform": platform.platform(),
                    "cpu_count": os.cpu_count()},
        "threads": 1,
        "runs": totals_seconds,
        "spread_pct": spread,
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
          f"{t['flows_per_second']:,} flows/s; peak RSS {t['peak_memory_mb']} MB"
          + (f"; {len(runs)} runs, spread {spread}% across {totals_seconds}" if len(runs) > 1 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
