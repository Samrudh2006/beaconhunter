#!/usr/bin/env python3
"""Measure the streaming path against the batch path on the same packets.

The live engine and the file engine read the same frames; the question this
script answers is whether they reach the same conclusions, and at what cost.
For every capture on disk it runs the batch analysis and then replays the same
file through `live.LiveEngine`, and reports:

  parity      the endpoints the batch ranking flags at 55 against the
              endpoints the streaming engine emits, per capture
  latency     how far into the capture the first streaming finding lands,
              in capture seconds and in wall-clock seconds of processing
  throughput  packets per second through the streaming path
  state       hosts and destinations held at the end, against the stated bound

    python scripts/live_check.py --captures /tmp/bh-captures

A capture that is not on disk is listed as missing and left out of both sides,
so a partial run cannot be mistaken for a full one.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, evaluate, live  # noqa: E402

LINE = analyze.FLAG_THRESHOLD


def endpoints(findings, threshold, key="score"):
    return {(f["server"], f["server_port"]) for f in findings if f[key] >= threshold}


def run(captures_dir: str, manifest_path: str, popular_path, asn_path, limit=None) -> dict:
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(popular_path) if popular_path else {}
    asn_lookup = asn.load(asn_path) if asn_path else None
    rows = []
    missing = []
    for entry in manifest["captures"]:
        path = evaluate.find_capture(captures_dir, entry["file"])
        if not path:
            missing.append(entry["id"])
            continue
        if limit and os.path.getsize(path) > limit:
            missing.append(entry["id"] + " (larger than --limit)")
            continue
        batch = analyze.analyze_capture(path, popular_domains=popular,
                                        asn_lookup=asn_lookup, min_score=0.0)
        engine = live.LiveEngine(sensor=entry["id"], asn_lookup=asn_lookup)
        started = time.time()
        live.replay_pcap(path, engine)
        elapsed = max(1e-6, time.time() - started)
        stats = engine.stats()
        batch_eps = endpoints(batch["beacons"], LINE)
        live_eps = {(f.server, f.port) for f in engine.findings}
        first = engine.findings[0].last_seen if engine.findings else None
        rows.append({
            "id": entry["id"], "kind": entry["kind"],
            "packets": batch["packets_total"],
            "batch_endpoints": sorted("%s:%d" % e for e in batch_eps),
            "live_endpoints": sorted("%s:%d" % e for e in live_eps),
            "batch_only": sorted("%s:%d" % e for e in batch_eps - live_eps),
            "live_only": sorted("%s:%d" % e for e in live_eps - batch_eps),
            "packets_per_second": round(batch["packets_total"] / elapsed, 1),
            "elapsed_s": round(elapsed, 2),
            "first_finding_at_capture_s": (None if first is None or not batch["start_ts"]
                                           else round(first - batch["start_ts"], 2)),
            "hosts": stats["hosts"], "destinations": stats["destinations"],
            "warm_hosts": stats["warm_hosts"],
            "state_bound_bytes": stats["state_bound_bytes"],
        })
    matched = sum(1 for r in rows if not r["batch_only"] and not r["live_only"])
    return {
        "generated": time.strftime("%Y-%m-%d"),
        "commit": _git_commit(),
        "captures_dir": captures_dir,
        "captures_measured": len(rows),
        "captures_missing": missing,
        "line": LINE,
        "parity": {
            "captures_with_identical_endpoint_sets": matched,
            "captures_compared": len(rows),
        },
        "totals": {
            "packets": sum(r["packets"] for r in rows),
            "seconds": round(sum(r["elapsed_s"] for r in rows), 2),
        },
        "captures": rows,
        "engine": analyze.engine_identity(),
    }


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "live.json"))
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    ap.add_argument("--limit", type=int, default=None,
                    help="skip captures larger than this many bytes")
    args = ap.parse_args()
    out = run(args.captures, args.manifest, args.popular, args.asn, args.limit)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("streaming and batch agree on the endpoint set in %d of %d captures"
          % (out["parity"]["captures_with_identical_endpoint_sets"],
             out["parity"]["captures_compared"]))
    for row in out["captures"]:
        print("  %-38s %8d pkts %8.0f pkt/s  first finding at %s s  batch-only %d  live-only %d"
              % (row["id"], row["packets"], row["packets_per_second"],
                 row["first_finding_at_capture_s"], len(row["batch_only"]),
                 len(row["live_only"])))
    if out["captures_missing"]:
        print("missing: %s" % ", ".join(out["captures_missing"]))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
