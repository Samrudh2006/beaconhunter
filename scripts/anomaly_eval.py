#!/usr/bin/env python3
"""Measure the anomaly detector as its own row, alone and as a union.

The other two detectors are measured per labelled C2 endpoint at fixed lines.
This does the same for the per-host anomaly model over a threshold sweep, and
then answers the only question that matters for a second family: does it find
endpoints the beacon and session detectors miss, and what does it cost in false
positives on the benign captures?

    python scripts/anomaly_eval.py --captures /tmp/bh-captures
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, anomaly as anomalymod, asn, evaluate  # noqa: E402

BEACON_LINE = analyze.FLAG_THRESHOLD
SESSION_LINE = analyze.SESSION_FLAG_THRESHOLD


def _hits(findings, c2, threshold):
    tp = fp = 0
    matched = set()
    for f in findings:
        if f["score"] < threshold:
            continue
        hit = next((c["ip"] for c in c2
                    if f["server"] == c["ip"]
                    and c.get("port") in (None, f["server_port"])), None)
        if hit:
            tp += 1
            matched.add(hit)
        else:
            fp += 1
    return tp, fp, matched


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "anomaly.json"))
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(args.popular)
    asn_lookup = asn.load(args.asn)

    thresholds = [40, 45, 50, 55, 60, 65, 70, 75, 80, 85]
    sweep = {t: {"tp": 0, "fp": 0, "matched": 0, "total": 0, "captures_hit": 0,
                 "malware_captures": 0} for t in thresholds}
    union = {"tp": 0, "fp": 0, "matched": 0, "total": 0, "captures_hit": 0,
             "malware_captures": 0, "added_endpoints": [], "added_findings": 0}
    per_capture = []
    missing = []
    started = time.time()

    for entry in manifest["captures"]:
        path = evaluate.find_capture(args.captures, entry["file"])
        if not path:
            missing.append(entry["id"])
            continue
        result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=asn_lookup,
                                         min_score=0.0, anomaly=True)
        block = result["anomaly"]
        c2 = entry.get("c2", [])
        row = {"id": entry["id"], "kind": entry["kind"],
               "hosts": block["model"]["hosts"], "warm_hosts": block["model"]["warm_hosts"]}
        if entry["kind"] == "malware":
            total = len({c["ip"] for c in c2})
            for t in thresholds:
                tp, fp, matched = _hits(block["findings"], c2, t)
                sweep[t]["tp"] += tp
                sweep[t]["fp"] += fp
                sweep[t]["matched"] += len(matched)
                sweep[t]["total"] += total
                sweep[t]["malware_captures"] += 1
                if matched:
                    sweep[t]["captures_hit"] += 1
            # Union: what the published lines already find, plus anything the
            # anomaly model adds above its default line.
            found = {(b["server"], b["server_port"]) for b in result["beacons"]
                     if b["score"] >= BEACON_LINE}
            found |= {(s["server"], s["server_port"]) for s in result["sessions"]
                      if s["score"] >= SESSION_LINE}
            anomaly_only = [(f["server"], f["server_port"]) for f in block["findings"]
                            if f["score"] >= block["threshold"]["default"]
                            and (f["server"], f["server_port"]) not in found]
            matched = set()
            for server, port in found:
                hit = next((c["ip"] for c in c2
                            if server == c["ip"] and c.get("port") in (None, port)), None)
                if hit:
                    matched.add(hit)
                else:
                    union["fp"] += 1
            for server, port in anomaly_only:
                hit = next((c["ip"] for c in c2
                            if server == c["ip"] and c.get("port") in (None, port)), None)
                union["added_findings"] += 1
                if hit:
                    matched.add(hit)
                    union["added_endpoints"].append("%s:%d" % (server, port))
                else:
                    union["fp"] += 1
            union["tp"] += len(matched)
            union["matched"] += len(matched)
            union["total"] += total
            union["malware_captures"] += 1
            if matched:
                union["captures_hit"] += 1
            row["anomaly_findings"] = len(block["findings"])
            row["anomaly_only"] = len(anomaly_only)
        elif entry["kind"] == "benign":
            for t in thresholds:
                sweep[t]["fp"] += sum(1 for f in block["findings"] if f["score"] >= t)
            union["fp"] += sum(1 for f in block["findings"]
                               if f["score"] >= block["threshold"]["default"])
            row["anomaly_findings"] = len(block["findings"])
        per_capture.append(row)

    rows = []
    for t in thresholds:
        row = sweep[t]
        denom = row["tp"] + row["fp"]
        rows.append({
            "threshold": t, "tp": row["tp"], "fp": row["fp"],
            "fn": row["total"] - row["matched"],
            "endpoints_matched": row["matched"], "endpoints_total": row["total"],
            "precision": round(row["tp"] / denom, 3) if denom else 0.0,
            "recall": round(row["matched"] / row["total"], 3) if row["total"] else 0.0,
            "captures_detected": row["captures_hit"],
            "malware_captures": row["malware_captures"],
        })
    denom = union["tp"] + union["fp"]
    union["precision"] = round(union["tp"] / denom, 3) if denom else 0.0
    union["recall"] = round(union["matched"] / union["total"], 3) if union["total"] else 0.0
    union["fn"] = union["total"] - union["matched"]
    union["endpoints_matched"] = union["matched"]
    union["endpoints_total"] = union["total"]

    out = {
        "generated": time.strftime("%Y-%m-%d"),
        "captures_measured": len(per_capture),
        "captures_missing": missing,
        "detector": "per-host anomaly over JA4 rarity, upload ratio, ASN rarity, port and destination novelty",
        "weights": anomalymod.WEIGHTS,
        "thresholds": rows,
        "union_with_published_lines": union,
        "per_capture": per_capture,
        "elapsed_s": round(time.time() - started, 1),
        "engine": analyze.engine_identity(),
    }
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("%-9s %4s %4s %9s %8s %s" % ("threshold", "TP", "FP", "precision", "recall", "captures"))
    for row in rows:
        print("%-9d %4d %4d %9.3f %8.3f %d/%d"
              % (row["threshold"], row["tp"], row["fp"], row["precision"], row["recall"],
                 row["captures_detected"], row["malware_captures"]))
    print("union with beacon 55 + session 50: %d TP / %d FP, precision %.3f, recall %.3f, "
          "endpoints added by anomaly: %d (%s)"
          % (union["tp"], union["fp"], union["precision"], union["recall"],
             len(union["added_endpoints"]), ", ".join(union["added_endpoints"]) or "none"))
    if missing:
        print("missing: %s" % ", ".join(missing))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
