"""Precision gate over the committed measurement.

Recomputes the published precision/recall from `results/captures/*.json`
against `data/manifest.json` labels and fails if any number drops below the
value recorded in `tests/regression/gate.json`. This keeps the README's table
and the committed evidence in lockstep: a change that lowers precision, or a
hand-edited result file, cannot land silently.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def compute(results_dir: str, manifest_path: str, beacon_threshold: float = 55.0,
            session_threshold: float = 50.0) -> dict:
    """Precision per flagged finding, recall per labelled C2 endpoint."""
    with open(manifest_path) as fh:
        manifest = {c["id"]: c for c in json.load(fh)["captures"]}
    b_tp = b_fp = b_ep = b_total = 0
    s_tp = s_fp = s_ep = s_total = 0
    dns_detected = dns_total = 0

    def match(findings, c2, threshold, server_key="server", port_key="server_port"):
        hits, fps, matched = 0, 0, set()
        for f in findings:
            if f["score"] < threshold:
                continue
            hit = next((c["ip"] for c in c2
                        if f[server_key] == c["ip"] and c.get("port") in (None, f[port_key])), None)
            if hit:
                hits += 1
                matched.add(hit)
            else:
                fps += 1
        return hits, fps, matched

    for cid, entry in manifest.items():
        path = os.path.join(results_dir, cid + ".json")
        if not os.path.exists(path):
            continue
        with open(path) as fh:
            result = json.load(fh)
        c2 = entry.get("c2", [])
        if entry["kind"] == "malware":
            hits, fps, matched = match(result.get("beacons", []), c2, beacon_threshold)
            b_tp += hits; b_fp += fps; b_ep += len(matched)
            b_total += len({c["ip"] for c in c2})
            hits, fps, matched = match(result.get("sessions", []), c2, session_threshold)
            s_tp += hits; s_fp += fps; s_ep += len(matched)
            s_total += len({c["ip"] for c in c2})
        elif entry["kind"] == "benign":
            b_fp += sum(1 for b in result.get("beacons", []) if b["score"] >= beacon_threshold)
            s_fp += sum(1 for x in result.get("sessions", []) if x["score"] >= session_threshold)
        elif entry["kind"] == "dnstunnel":
            dns_total += 1
            if any(t["score"] >= 50 and t["domain"] == entry.get("tunnel_domain")
                   for t in result.get("dns_tunnels", [])):
                dns_detected += 1

    return {
        "beacon_precision": round(b_tp / (b_tp + b_fp), 3) if b_tp + b_fp else 0.0,
        "beacon_recall": round(b_ep / b_total, 3) if b_total else 0.0,
        "beacon_tp": b_tp, "beacon_fp": b_fp, "endpoints_matched": b_ep, "endpoints_total": b_total,
        "session_precision": round(s_tp / (s_tp + s_fp), 3) if s_tp + s_fp else 0.0,
        "session_recall": round(s_ep / s_total, 3) if s_total else 0.0,
        "session_tp": s_tp, "session_fp": s_fp,
        "dns_detected": dns_detected, "dns_total": dns_total,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(ROOT, "results", "captures"))
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--gate", default=os.path.join(HERE, "gate.json"))
    args = ap.parse_args(argv)

    with open(args.gate) as fh:
        gate = json.load(fh)["minimum"]
    current = compute(args.results, args.manifest)
    failures = []
    for key, minimum in gate.items():
        value = current.get(key)
        mark = "ok  " if value is not None and value >= minimum else "FAIL"
        print("%s %-18s %.3f (min %.3f)" % (mark, key, value if value is not None else -1, minimum))
        if value is None or value < minimum:
            failures.append(key)
    if failures:
        print("gate failed: %s" % ", ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
