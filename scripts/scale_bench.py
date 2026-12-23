#!/usr/bin/env python3
"""Scale: stream weeks of flow records through the live engine and measure it.

The corpus the published numbers come from is 18 packet captures, 1.80 M
packets and 491 k flows.  That is a measurement, not a scale test: a sensor
sees flow records for weeks at a time, and the question here is whether the
streaming engine holds up on that, with a memory bound it can state.

The input is the CTU-13 botnet dataset (Stratosphere, 2011): Argus `binetflow`
records, real traffic from a university network with one infected host per
scenario, and the publisher's own per-flow labels.  It is not the same kind of
corpus as the 18 captures - 2011 IRC botnet, flow records rather than packets,
no packet payload to fingerprint - so nothing measured here is added to the
published precision and recall.  What it measures is:

  scale       how many flow records the engine processes, over how many days
  cost        records per second on one core, and peak resident memory
  bound       the state actually held, against the bound the code states
  coverage    of the destinations the publisher labels as botnet traffic, how
              many the engine flags, and how many flagged destinations carry
              no botnet label at all

    python scripts/scale_bench.py --data /tmp/ctu13/CTU-13-Dataset
    python scripts/scale_bench.py --data ... --limit-flows 200000   # quick run
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import baseline as basemod  # noqa: E402
from beaconhunter import live, netflow  # noqa: E402


def peak_rss_mb() -> float:
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 1)


def run_file(path: str, *, max_hosts: int, max_destinations: int, history: int,
             limit: int | None = None, monitored: list | None = None) -> dict:
    tracker = basemod.HostTracker(max_hosts=max_hosts, max_destinations=max_destinations,
                                  history=history)
    engine = live.LiveEngine(sensor=os.path.basename(os.path.dirname(path)),
                             tracker=tracker, monitored=monitored)
    source = netflow.BinetflowSource(path)
    skipped = []
    records = 0
    labelled_botnet = set()
    labelled_background = set()
    first_ts = last_ts = None
    started = time.time()
    for row in source.records():
        label = netflow.label_of(row)
        if "Botnet" in label:
            try:
                labelled_botnet.add((row.get("DstAddr", "").strip(),
                                     int(row.get("Dport") or 0)))
            except ValueError:
                pass
        elif label.startswith("Background"):
            try:
                labelled_background.add((row.get("DstAddr", "").strip(),
                                         int(row.get("Dport") or 0)))
            except ValueError:
                pass
        conn = netflow.binetflow_record(row)
        if conn is None:
            skipped.append(row)
            continue
        engine.feed_connection(conn)
        records += 1
        first_ts = conn.start if first_ts is None else min(first_ts, conn.start)
        last_ts = conn.end if last_ts is None else max(last_ts, conn.end)
        if limit is not None and records >= limit:
            break
    elapsed = max(1e-6, time.time() - started)
    stats = engine.stats()
    flagged = {(f.server, f.port) for f in engine.findings}
    hits = flagged & labelled_botnet
    unexplained = flagged - labelled_botnet
    return {
        "file": os.path.basename(path),
        "scenario": os.path.basename(os.path.dirname(path)),
        "records": records,
        "skipped": len(skipped),
        "span_hours": round((last_ts - first_ts) / 3600.0, 2) if first_ts and last_ts else None,
        "seconds": round(elapsed, 1),
        "records_per_second": round(records / elapsed, 1),
        "findings": len(engine.findings),
        "labelled_botnet_endpoints": len(labelled_botnet),
        "flagged_labelled_botnet": len(hits),
        "flagged_without_botnet_label": len(unexplained),
        "state": stats,
        "peak_rss_mb": peak_rss_mb(),
        "limit_flows": limit,
        "monitored": monitored or [],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="/tmp/ctu13/CTU-13-Dataset")
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "scale.json"))
    ap.add_argument("--limit-flows", type=int, default=None,
                    help="stop each file after this many records (a partial run says so)")
    ap.add_argument("--resume", action="store_true",
                    help="keep the files already in --out and continue from the next one")
    ap.add_argument("--monitored", action="append",
                    help="network being defended, CIDR (repeatable)")
    ap.add_argument("--max-hosts", type=int, default=4096)
    ap.add_argument("--max-destinations", type=int, default=256)
    ap.add_argument("--history", type=int, default=basemod.HISTORY_PER_DESTINATION)
    args = ap.parse_args()

    files = []
    for dirpath, _dirs, names in os.walk(args.data):
        for name in sorted(names):
            if name.endswith(".binetflow"):
                files.append(os.path.join(dirpath, name))
    files.sort()

    rows = []
    done = set()
    if args.resume and os.path.exists(args.out):
        with open(args.out) as fh:
            previous = json.load(fh)
        rows = previous.get("files", [])
        done = {r["file"] for r in rows}
        print("resuming: %d file(s) already measured" % len(done))
    for path in files:
        if os.path.basename(path) in done:
            continue
        row = run_file(path, max_hosts=args.max_hosts,
                       max_destinations=args.max_destinations, history=args.history,
                       limit=args.limit_flows, monitored=args.monitored)
        rows.append(row)
        print("%-40s %9d records %8.0f/s  %5d findings  %6.1f MB peak"
              % (row["file"], row["records"], row["records_per_second"],
                 row["findings"], row["peak_rss_mb"]))
        sys.stdout.flush()
        _write(args, rows, args.limit_flows, args.max_hosts, args.max_destinations,
               args.history, partial=True)

    out = _write(args, rows, args.limit_flows, args.max_hosts, args.max_destinations,
                 args.history, partial=False)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    t = out["totals"]
    print("%d files, %d flow records over %.0f hours of traffic, %.0f records/s, "
          "%d findings, peak %.0f MB, state bound %.0f MB"
          % (t["files"], t["records"], t["span_hours"], t["records_per_second"],
             t["findings"], t["peak_rss_mb"], out["state_bound"]["bound_bytes"] / 1e6))
    print("wrote %s" % args.out)
    return 0


def _write(args, rows, limit, max_hosts, max_destinations, history, *, partial: bool) -> dict:
    out = {
        "generated": time.strftime("%Y-%m-%d"),
        "partial": partial,
        "dataset": {
            "name": "CTU-13 botnet dataset (Stratosphere Laboratory)",
            "url": "https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/",
            "input": "Argus binetflow records, one line per connection",
            "labels": "the publisher's per-flow labels (flow=From-Botnet, flow=Background, ...)",
        },
        "scope": {
            "is_packet_corpus": False,
            "adds_to_published_numbers": False,
            "note": ("Flow records carry no payload, so no TLS/JA4/HTTP evidence is available and "
                     "the session detector cannot run. This measures the streaming engine's scale, "
                     "cost and memory bound on real traffic, and a coverage figure against the "
                     "publisher's labels - not the precision and recall in the README."),
        },
        "state_bound": {
            "max_hosts": max_hosts,
            "max_destinations_per_host": max_destinations,
            "history_per_destination": history,
            "bound_bytes": basemod.state_bound_bytes(max_hosts, max_destinations, history),
        },
        "limit_flows": limit,
        "monitored": args.monitored or [],
        "totals": {
            "files": len(rows),
            "records": sum(r["records"] for r in rows),
            "seconds": round(sum(r["seconds"] for r in rows), 1),
            "records_per_second": round(
                sum(r["records"] for r in rows) / max(1e-6, sum(r["seconds"] for r in rows)), 1),
            "findings": sum(r["findings"] for r in rows),
            "flagged_labelled_botnet": sum(r["flagged_labelled_botnet"] for r in rows),
            "labelled_botnet_endpoints": sum(r["labelled_botnet_endpoints"] for r in rows),
            "flagged_without_botnet_label": sum(r["flagged_without_botnet_label"] for r in rows),
            "peak_rss_mb": max((r["peak_rss_mb"] for r in rows), default=0.0),
            "span_hours": round(sum(r["span_hours"] or 0 for r in rows), 1),
        },
        "files": rows,
    }
    if partial:
        with open(args.out, "w") as fh:
            json.dump(out, fh, indent=1)
    return out


if __name__ == "__main__":
    sys.exit(main())
