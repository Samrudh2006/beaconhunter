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
            cpu_started = time.process_time()
            result = analyze.analyze_capture(path)
            elapsed = time.perf_counter() - started
            cpu_elapsed = time.process_time() - cpu_started
            best = elapsed if best is None else min(best, elapsed)
            best_cpu = cpu_elapsed if best is None or best == elapsed else best_cpu
        size = os.path.getsize(path)
        rows.append({
            "id": entry["id"],
            # Wall time and CPU time both: on 2027-01-01 the same code on the same corpus took
            # 17.4 s on one sandbox instance and 30.5 s on another, with the same CPU model,
            # count, clock and memory in /proc - the host was simply giving this one less. CPU
            # time is the part of the run the tool controls; wall time is what a reader waits.
            "cpu_seconds": round(best_cpu, 3),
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


def _cpu_mhz() -> float:
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.lower().startswith("cpu mhz"):
                    return float(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return 0.0


def _memory_mb() -> int:
    try:
        with open("/proc/meminfo", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError):
        pass
    return 0


def _cpu_model() -> str:
    """The CPU's model name, or "" where the kernel does not publish one."""
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return ""


def calibrate() -> dict:
    """Time a fixed piece of arithmetic, so the box's speed is a number and not a name.

    On 2027-01-01 the same code and corpus took 17.4 s on one sandbox instance and 30.5 s on
    another. Both reported the same CPU model, the same clock, the same core count and the same
    memory, and on both the process used about 98% of a CPU - so it was not contention in this
    process, the host was simply slower per instruction. A throughput figure whose host cannot be
    measured cannot be compared with anything, so this records the host: a fixed loop, timed, in
    the same units as the benchmark. Two boxes whose calibration differs by 75% will report
    throughputs that differ by 75%, and a reader can see that instead of guessing.
    """
    started = time.perf_counter()
    total = 0
    for i in range(3_000_000):
        total += (i * 7919) % 1000003
    return {"arithmetic_seconds": round(time.perf_counter() - started, 3),
            "checksum": total % 997}


def warm_cache(manifest: dict, captures: str) -> int:
    """Read every capture once before anything is timed, and report how many bytes that was.

    Measured on 2026-12-31, same box, same corpus, same commit: the first run after a sandbox
    restart took 29.15 s and the next took 19.34 s, because the first was reading 1.4 GB from
    disk and the second from the page cache. A published throughput that depends on whether
    the reader has read the corpus yet is not a measurement of the tool, so the warm-up is part
    of the measurement and the bytes it read are recorded with the result.
    """
    total = 0
    for entry in manifest["captures"]:
        path = find_capture(captures, entry["file"])
        if not path:
            continue
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(8 << 20)
                if not chunk:
                    break
                total += len(chunk)
    print("warmed the page cache: read %d capture(s), %.1f MB" % (len(manifest["captures"]),
                                                                  total / 1e6), flush=True)
    return total


def lost_fields(path: str, report: dict) -> list:
    """Fields the record at ``path`` carries and this run does not produce.

    A regeneration that overwrites more than it regenerates is the fault this exists for: on
    2027-01-02 a bench run wrote a report with no "hosts" array over one that carried two hosts,
    and the throughput range the page publishes became a single host wearing a range's name.
    """
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            previous = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(previous, dict):
        return []
    return sorted(set(previous) - set(report))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/manifest.json")
    ap.add_argument("--captures", default="/tmp/cap/out")
    ap.add_argument("--out", default="results/bench.json")
    ap.add_argument("--repeat", type=int, default=1,
                    help="time each capture this many times and keep the best")
    ap.add_argument("--runs", type=int, default=1,
                    help="run the whole corpus this many times and publish the median run")
    ap.add_argument("--invocations", type=int, default=1,
                    help="repeat the whole measurement this many times and publish the median "
                         "invocation with the range it moved over")
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)

    warmed = warm_cache(manifest, args.captures)

    # A single pass is not a measurement. The same corpus on this box moved from
    # 17.6 s to 15.1 s between two runs minutes apart, so the published figure is the
    # median run and the spread travels with it.
    # One invocation is not a measurement either. On 2026-12-31 four invocations of the same
    # corpus on the same box moved 17.30-17.77 s, and the invocation taken straight after a gate
    # sweep took 19.87 s - 13% off, larger than anything inside a run. So the published figure is
    # a median across invocations with the range it moved over, and each invocation records the
    # load the box was under when it started: a range measured on a box doing something else is
    # a range of the box, not of the tool.
    invocations = max(1, args.invocations)
    measured = []
    for k in range(invocations):
        if invocations > 1:
            print("invocation %d of %d" % (k + 1, invocations), flush=True)
        load = list(os.getloadavg())
        runs = []
        for i in range(max(1, args.runs)):
            print(f"run {i + 1} of {max(1, args.runs)}", flush=True)
            rows = run_once(manifest, args.captures, args.repeat, quiet=args.runs > 1)
            runs.append({"rows": rows, "seconds": round(sum(r["seconds"] for r in rows), 2)})
            print(f"  {runs[-1]['seconds']}s", flush=True)
        runs.sort(key=lambda r: r["seconds"])
        picked = runs[len(runs) // 2]
        measured.append({"rows": picked["rows"], "seconds": picked["seconds"],
                         "load_before": [round(x, 2) for x in load],
                         "runs": [r["seconds"] for r in runs]})
        print(f"  invocation {k + 1}: {picked['seconds']}s, load before {measured[-1]['load_before']}",
              flush=True)

    measured.sort(key=lambda m: m["seconds"])
    chosen = measured[len(measured) // 2]
    rows = chosen["rows"]
    totals_seconds = chosen["runs"]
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
        # The CPU model, not only the count: on 2026-12-31 the committed bench said 15.61 s and
        # this box measured 19.0-19.4 s for the same commit and the same protocol, and every
        # field here was identical between them. A machine field that cannot tell two boxes
        # apart cannot say whether a difference is the code or the box.
        "machine": {"python": platform.python_version(), "platform": platform.platform(),
                    "cpu_count": os.cpu_count(), "cpu": _cpu_model(),
                    "cpu_mhz": _cpu_mhz(), "memory_mb": _memory_mb(),
                    "calibration": calibrate()},
        # The protocol, because "the median of three runs" says nothing about the per-capture
        # repeat: best-of-three per capture and a single pass per capture are different
        # measurements of the same corpus.
        "protocol": {"runs": max(1, args.runs), "repeat": max(1, args.repeat)},
        "threads": 1,
        # Across invocations: the median is the published figure, the range is what it moved over,
        # and the load before each one is the condition that has to hold for the range to mean
        # anything about the tool.
        "invocations": [m["seconds"] for m in measured],
        "invocation_median_seconds": chosen["seconds"],
        "invocation_range_seconds": [min(m["seconds"] for m in measured),
                                     max(m["seconds"] for m in measured)],
        "invocation_spread_pct": round(
            (max(m["seconds"] for m in measured) - min(m["seconds"] for m in measured))
            / chosen["seconds"] * 100, 1) if len(measured) > 1 else 0.0,
        "load_before_each_invocation": [m["load_before"] for m in measured],
        # The page cache was filled before the first timed run, so a cold box and a warm one
        # report the same tool. Without this the first run on a fresh sandbox was 50% slower.
        "cache_warmed_bytes": warmed,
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
    # A regeneration that overwrites more than it regenerates. On 2027-01-02 this script wrote a
    # report with no "hosts" array over one that carried two hosts, and the throughput range the
    # page publishes silently became a single host wearing a range's name. The previous record's
    # fields are the floor: a field it had and this run cannot produce is a refusal, not a
    # deletion.
    missing = lost_fields(args.out, report)
    if missing:
        sys.stderr.write(
            "refusing to write %s: the record there carries %s and this run does not produce "
            "%s. A field this run cannot measure is carried forward by hand with the note that "
            "says so, never dropped by an overwrite.\n"
            % (args.out, ", ".join(missing), "it" if len(missing) == 1 else "them"))
        return 1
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
