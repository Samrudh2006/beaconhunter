#!/usr/bin/env python3
"""Measure per-host baselining against the published global line.

Both rankings are produced by the same code in the same pass over each
capture: `analyze_capture(baseline=True)` returns the published beacon list
(one corpus-wide line, 55) and a second list where every destination is scored
against its own host's history (baseline.py).  This script scores both against
the manifest labels exactly as tests/regression/gate.py does, so the two rows
are comparable, and it says which captures were present when it ran.

    python scripts/baseline_eval.py --captures /tmp/bh-captures
    python scripts/baseline_eval.py --captures /tmp/bh-captures --out results/baseline.json

Nothing here estimates: a capture that is not on disk is reported as missing
and left out of both rows, so a partial run cannot be mistaken for a full one.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, baseline as basemod, evaluate  # noqa: E402

GLOBAL_LINE = analyze.FLAG_THRESHOLD


def _match(findings, c2, threshold, score_key="score"):
    hits = fps = 0
    matched = set()
    for finding in findings:
        if finding[score_key] < threshold:
            continue
        hit = next((c["ip"] for c in c2
                    if finding["server"] == c["ip"]
                    and c.get("port") in (None, finding["server_port"])), None)
        if hit:
            hits += 1
            matched.add(hit)
        else:
            fps += 1
    return hits, fps, matched


def run(captures_dir: str, manifest_path: str, popular_path, asn_path) -> dict:
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(popular_path) if popular_path else {}
    asn_lookup = asn.load(asn_path) if asn_path else None

    totals = {
        "global": {"tp": 0, "fp": 0, "endpoints_matched": 0, "endpoints_total": 0,
                   "captures_detected": 0, "malware_captures": 0},
        "baseline": {"tp": 0, "fp": 0, "endpoints_matched": 0, "endpoints_total": 0,
                     "captures_detected": 0, "malware_captures": 0},
    }
    per_capture = []
    missing = []
    started = time.time()
    for entry in manifest["captures"]:
        path = evaluate.find_capture(captures_dir, entry["file"])
        if not path:
            missing.append(entry["id"])
            continue
        result = analyze.analyze_capture(
            path, popular_domains=popular, asn_lookup=asn_lookup, min_score=0.0,
            baseline=True)
        block = result.get("baseline") or {"findings": [], "tracker": {}}
        c2 = entry.get("c2", [])
        row = {"id": entry["id"], "kind": entry["kind"],
               "hosts": block["tracker"].get("hosts"),
               "warm_hosts": block["tracker"].get("warm_hosts"),
               "connections": block["tracker"].get("connections")}
        if entry["kind"] == "malware":
            for name, findings, line in (
                    ("global", result["beacons"], GLOBAL_LINE),
                    ("baseline", block["findings"], None)):
                if line is None:
                    hits = sum(1 for f in findings
                               if f["score"] >= f["threshold"])
                    fps = sum(1 for f in findings if f["score"] < f["threshold"])
                    matched = {c["ip"] for c in c2
                               if any(f["server"] == c["ip"]
                                      and c.get("port") in (None, f["server_port"])
                                      and f["score"] >= f["threshold"] for f in findings)}
                    row[name] = {"tp": hits, "fp": fps, "endpoints": len(matched)}
                else:
                    hits, fps, matched = _match(findings, c2, line)
                    row[name] = {"tp": hits, "fp": fps, "endpoints": len(matched)}
                totals[name]["tp"] += row[name]["tp"]
                totals[name]["fp"] += row[name]["fp"]
                totals[name]["endpoints_matched"] += len(matched)
                totals[name]["endpoints_total"] += len({c["ip"] for c in c2})
                if matched:
                    totals[name]["captures_detected"] += 1
            totals["global"]["malware_captures"] += 1
            totals["baseline"]["malware_captures"] += 1
        elif entry["kind"] == "benign":
            g = sum(1 for b in result["beacons"] if b["score"] >= GLOBAL_LINE)
            b = sum(1 for f in block["findings"] if f["score"] >= f["threshold"])
            row["global"] = {"fp": g}
            row["baseline"] = {"fp": b}
            totals["global"]["fp"] += g
            totals["baseline"]["fp"] += b
        per_capture.append(row)

    for name, block in totals.items():
        denom = block["tp"] + block["fp"]
        block["precision"] = round(block["tp"] / denom, 3) if denom else 0.0
        block["fn"] = block["endpoints_total"] - block["endpoints_matched"]
        denom = block["endpoints_total"]
        block["recall"] = round(block["endpoints_matched"] / denom, 3) if denom else 0.0

    return {
        "generated": time.strftime("%Y-%m-%d"),
        "captures_dir": captures_dir,
        "captures_measured": len(per_capture),
        "captures_missing": missing,
        "global_line": GLOBAL_LINE,
        "thresholds": {
            "warmup_connections": basemod.WARMUP_CONNECTIONS,
            "min_scored_destinations": basemod.MIN_SCORED_DESTINATIONS,
            "host_quantile": basemod.HOST_QUANTILE,
            "floor": basemod.HOST_THRESHOLD_FLOOR,
            "ceiling": basemod.HOST_THRESHOLD_CEILING,
        },
        "global": totals["global"],
        "baseline": totals["baseline"],
        "per_capture": per_capture,
        "elapsed_s": round(time.time() - started, 1),
        "engine": analyze.engine_identity(),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "baseline.json"))
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()
    out = run(args.captures, args.manifest, args.popular, args.asn)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    g, b = out["global"], out["baseline"]
    print("%-10s %4s %4s %9s %8s %s" % ("ranking", "TP", "FP", "precision", "recall", "captures"))
    for name, row in (("global", g), ("per-host", b)):
        print("%-10s %4d %4d %9.3f %8.3f %d/%d"
              % (name, row["tp"], row["fp"], row["precision"], row["recall"],
                 row["captures_detected"], row["malware_captures"]))
    if out["captures_missing"]:
        print("missing captures (left out of both rows): %s"
              % ", ".join(out["captures_missing"]))
    print("wrote %s (%d captures, %.1fs)" % (args.out, out["captures_measured"], out["elapsed_s"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
