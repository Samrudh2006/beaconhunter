"""Run RITA v5's scoring (ported in rita_port.py) over the same captures.

Usage:
    python3 -m comparison.run --captures /tmp/cap/out --out comparison/results.json

The unit is RITA's: one (source, destination) host pair, fed with one
timestamp and byte count per connection.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from beaconhunter import analyze, flows, packet as pkt, pcap
from comparison import rita_port


def find_capture(root: str, filename: str) -> str | None:
    for dirpath, _dirs, files in os.walk(root):
        if filename in files:
            return os.path.join(dirpath, filename)
    return None


def pair_series(path: str) -> tuple[dict, float, float]:
    table = flows.FlowTable()
    first = last = None
    for rec in pcap.iter_records(path):
        if first is None:
            first = rec.ts
        last = rec.ts
        p = pkt.parse(rec.ts, rec.linktype, rec.data)
        if p is not None:
            table.add(p)
    pairs: dict[tuple[str, str], dict] = {}
    for f in table.flows():
        if f.proto == 6 and (f.synack == 0 and f.rst > 0):
            continue
        entry = pairs.setdefault((f.client, f.server), {"ts": [], "bytes": [], "ports": set()})
        entry["ts"].append(f.start)
        entry["bytes"].append(float(f.client_bytes))
        entry["ports"].add(f.sport_srv)
    return pairs, (first or 0.0), (last or 0.0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/manifest.json")
    ap.add_argument("--captures", default="/tmp/cap/out")
    ap.add_argument("--out", default="comparison/results.json")
    args = ap.parse_args(argv)

    with open(args.manifest) as fh:
        manifest = json.load(fh)["captures"]
    rows = []
    for entry in manifest:
        if entry["kind"] not in ("malware", "benign"):
            continue
        path = find_capture(args.captures, entry["file"])
        if not path:
            print("missing %s" % entry["file"], file=sys.stderr)
            continue
        pairs, dmin, dmax = pair_series(path)
        c2 = entry.get("c2", [])
        scored = []
        for (client, server), series in pairs.items():
            if len(series["ts"]) < 4:
                continue
            score = rita_port.score_beacon(series["ts"], series["bytes"], dmin, dmax)
            scored.append({
                "client": client, "server": server, "score": score.score,
                "severity": rita_port.severity(score.score), "ports": sorted(series["ports"])[:6],
                "subscores": {"ts": score.timestamp, "ds": score.datasize,
                              "dur": score.duration, "hist": score.histogram},
                "error": score.error,
            })
        scored.sort(key=lambda r: r["score"], reverse=True)
        flagged = [s for s in scored if s["score"] >= 50]
        matched = {c["ip"] for c in c2 for s in flagged if s["server"] == c["ip"]}
        fp = len(flagged) - len(matched)
        rows.append({
            "id": entry["id"], "kind": entry["kind"], "file": entry["file"],
            "pairs_scored": len(scored), "flagged": len(flagged), "false_positives": fp,
            "c2": [c["ip"] for c in c2], "c2_matched": sorted(matched),
            "top": scored[:8],
        })
        print("%-30s pairs %5d  flagged %3d  c2 %s" % (entry["id"], len(scored), len(flagged), sorted(matched)))

    malware = [r for r in rows if r["kind"] == "malware"]
    benign = [r for r in rows if r["kind"] == "benign"]
    tp = sum(len(r["c2_matched"]) for r in malware)
    total = sum(len(set(r["c2"])) for r in malware)
    fp = sum(r["false_positives"] for r in rows)
    summary = {
        "tool": "RITA v5 scoring (port of analysis/beacons.go)",
        "threshold": 50,
        "endpoints_matched": tp, "endpoints_total": total,
        "captures_hit": sum(1 for r in malware if r["c2_matched"]),
        "malware_captures": len(malware),
        "false_positives": fp,
        "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
        "recall": round(tp / total, 3) if total else 0.0,
        "captures": rows,
    }
    with open(args.out, "w") as fh:
        json.dump(summary, fh, indent=1)
    print("\nRITA port: %d/%d endpoints, %d/%d captures, %d FP, precision %.3f, recall %.3f"
          % (tp, total, summary["captures_hit"], len(malware), fp, summary["precision"], summary["recall"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
