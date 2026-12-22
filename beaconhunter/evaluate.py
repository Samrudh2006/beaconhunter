"""Measure BeaconHunter against the labelled capture corpus.

Labels come from each capture's publisher.  Nothing in this module looks at
the detector's score when deciding what is true.
"""

from __future__ import annotations

import json
import os
from collections import defaultdict

from . import analyze, asn


def find_capture(root: str, filename: str) -> str | None:
    for dirpath, _dirnames, filenames in os.walk(root):
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def run(manifest_path: str, captures_dir: str, out_dir: str, popular_path: str | None = None,
        ja3_path: str | None = None, asn_path: str | None = None) -> dict:
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(popular_path) if popular_path else {}
    blocklist = analyze.load_ja3_blocklist(ja3_path)
    asn_lookup = asn.load(asn_path)
    os.makedirs(out_dir, exist_ok=True)

    per_capture = []
    for entry in manifest["captures"]:
        path = find_capture(captures_dir, entry["file"])
        if not path:
            per_capture.append({"id": entry["id"], "status": "missing", "kind": entry["kind"]})
            continue
        result = analyze.analyze_capture(path, ja3_blocklist=blocklist, popular_domains=popular,
                                         min_score=0, asn_lookup=asn_lookup)
        result["id"] = entry["id"]
        result["kind"] = entry["kind"]
        result["family"] = entry.get("family", "")
        result["source"] = entry.get("source", "")
        result["label_source"] = entry.get("label_source", "")
        result["c2"] = entry.get("c2", [])
        result["tunnel_domain"] = entry.get("tunnel_domain")
        with open(os.path.join(out_dir, entry["id"] + ".json"), "w") as fh:
            json.dump(result, fh, indent=1)
        per_capture.append({"id": entry["id"], "status": "ok", "kind": entry["kind"],
                            "family": entry.get("family", ""), "result": result, "c2": entry.get("c2", []),
                            "tunnel_domain": entry.get("tunnel_domain")})

    thresholds = [40, 45, 50, 55, 60, 65, 70, 75, 80, 85, 90]
    sweep = []
    for t in thresholds:
        tp = fp = 0
        matched_endpoints = 0
        total_endpoints = 0
        captures_hit = 0
        malware_captures = 0
        for cap in per_capture:
            if cap["status"] != "ok" or cap["kind"] != "malware":
                continue
            malware_captures += 1
            flagged = [b for b in cap["result"]["beacons"] if b["score"] >= t]
            matched = set()
            for b in flagged:
                hit = None
                for c in cap["c2"]:
                    if b["server"] == c["ip"] and (c.get("port") in (None, b["server_port"])):
                        hit = c["ip"]
                        break
                if hit:
                    tp += 1
                    matched.add(hit)
                else:
                    fp += 1
            matched_endpoints += len(matched)
            total_endpoints += len({c["ip"] for c in cap["c2"]})
            if matched:
                captures_hit += 1
        for cap in per_capture:
            if cap["status"] != "ok" or cap["kind"] != "benign":
                continue
            fp += sum(1 for b in cap["result"]["beacons"] if b["score"] >= t)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = matched_endpoints / total_endpoints if total_endpoints else 0.0
        sweep.append({
            "threshold": t,
            "tp": tp, "fp": fp,
            "fn": total_endpoints - matched_endpoints,
            "endpoints_matched": matched_endpoints, "endpoints_total": total_endpoints,
            "precision": round(precision, 3),
            "recall": round(recall, 3),
            "captures_detected": captures_hit,
            "malware_captures": malware_captures,
        })

    # Session detector, measured separately from the beacon ranking.
    session_metrics = {"tp": 0, "fp": 0, "fn": 0, "endpoints_matched": 0, "endpoints_total": 0,
                       "captures_detected": 0, "malware_captures": 0}
    for cap in per_capture:
        if cap["status"] != "ok":
            continue
        sessions = [x for x in cap["result"].get("sessions", []) if x["score"] >= 50]
        if cap["kind"] == "malware":
            session_metrics["malware_captures"] += 1
            matched = set()
            for x in sessions:
                hit = next((c["ip"] for c in cap["c2"]
                            if x["server"] == c["ip"] and c.get("port") in (None, x["server_port"])), None)
                if hit:
                    session_metrics["tp"] += 1
                    matched.add(hit)
                else:
                    session_metrics["fp"] += 1
            session_metrics["endpoints_matched"] += len(matched)
            session_metrics["endpoints_total"] += len({c["ip"] for c in cap["c2"]})
            if matched:
                session_metrics["captures_detected"] += 1
        elif cap["kind"] == "benign":
            session_metrics["fp"] += len(sessions)
    denom = session_metrics["tp"] + session_metrics["fp"]
    session_metrics["precision"] = round(session_metrics["tp"] / denom, 3) if denom else 0.0
    session_metrics["fn"] = session_metrics["endpoints_total"] - session_metrics["endpoints_matched"]
    denom = session_metrics["endpoints_total"]
    session_metrics["recall"] = round(session_metrics["endpoints_matched"] / denom, 3) if denom else 0.0

    # Combined view: an endpoint is covered if either detector flags it.
    combined = {"tp": 0, "fp": 0, "fn": 0, "captures_detected": 0, "malware_captures": 0, "endpoints": []}
    for cap in per_capture:
        if cap["status"] != "ok":
            continue
        found = []
        for b in cap["result"].get("beacons", []):
            if b["score"] >= 55:
                found.append((b["server"], b["server_port"], "beacon", b["score"]))
        for x in cap["result"].get("sessions", []):
            if x["score"] >= 50:
                found.append((x["server"], x["server_port"], "session", x["score"]))
        if cap["kind"] == "malware":
            combined["malware_captures"] += 1
            matched = set()
            for server, port, detector, sc in found:
                hit = next((c["ip"] for c in cap["c2"]
                            if server == c["ip"] and c.get("port") in (None, port)), None)
                if hit:
                    matched.add(hit)
                else:
                    combined["fp"] += 1
            combined["tp"] += len(matched)
            combined["endpoints_matched"] = combined.get("endpoints_matched", 0) + len(matched)
            combined["endpoints_total"] = combined.get("endpoints_total", 0) + len({c["ip"] for c in cap["c2"]})
            if matched:
                combined["captures_detected"] += 1
            for c in cap["c2"]:
                hit = any(server == c["ip"] and c.get("port") in (None, port)
                          for server, port, _d, _s in found)
                combined["endpoints"].append({
                    "capture": cap["id"], "ip": c["ip"], "port": c.get("port"), "detected": hit,
                    "detectors": sorted({d for server, port, d, _s in found
                                         if server == c["ip"] and c.get("port") in (None, port)}),
                })
        elif cap["kind"] == "benign":
            combined["fp"] += len(found)
    denom = combined["tp"] + combined["fp"]
    combined["precision"] = round(combined["tp"] / denom, 3) if denom else 0.0
    combined["fn"] = combined["endpoints_total"] - combined["endpoints_matched"]
    denom = combined["endpoints_total"]
    combined["recall"] = round(combined["endpoints_matched"] / denom, 3) if denom else 0.0

    dns = {"captures": 0, "detected": 0, "top_score": 0.0, "benign_false_positives": 0}
    for cap in per_capture:
        if cap["status"] != "ok":
            continue
        tunnels = [t for t in cap["result"].get("dns_tunnels", []) if t["score"] >= 50]
        if cap["kind"] == "dnstunnel":
            dns["captures"] += 1
            hit = any(t["domain"] == cap.get("tunnel_domain") for t in tunnels)
            dns["detected"] += 1 if hit else 0
            dns["top_score"] = max([dns["top_score"]] + [t["score"] for t in cap["result"].get("dns_tunnels", [])[:1]])
        elif cap["kind"] == "benign":
            dns["benign_false_positives"] += len(tunnels)

    index = []
    for cap in per_capture:
        if cap["status"] != "ok":
            continue
        r = cap["result"]
        index.append({
            "id": cap["id"], "file": r["file"], "kind": cap["kind"], "family": cap.get("family", ""),
            "duration_s": r["duration_s"], "flows": r["flows"], "packets": r["packets_total"],
            "flagged_beacons": r["flagged_beacons"], "flagged_sessions": r["flagged_sessions"],
            "flagged_dns": r["flagged_dns"], "top_score": (r["beacons"][0]["score"] if r["beacons"] else 0),
            "monitored_hosts": r["monitored_hosts"],
        })
    with open(os.path.join(os.path.dirname(out_dir.rstrip("/")) or ".", "index.json"), "w") as fh:
        json.dump({"captures": index}, fh, indent=1)

    return {
        "combined": combined,
        "dns": dns,
        "sessions": session_metrics,
        "manifest": manifest_path,
        "thresholds": sweep,
        "captures": [
            {
                "id": cap["id"],
                "status": cap["status"],
                "kind": cap["kind"],
                "family": cap.get("family"),
                "duration_s": cap.get("result", {}).get("duration_s"),
                "flows": cap.get("result", {}).get("flows"),
                "beacons": [
                    {
                        "server": b["server"], "port": b["server_port"], "score": b["score"],
                        "interval": b["interval_median"], "events": b["events"],
                        "method": b["method"], "sni": b["sni"], "tier": b["tier"],
                        "is_c2": any(b["server"] == c["ip"] and c.get("port") in (None, b["server_port"])
                                     for c in cap.get("c2", [])),
                    }
                    for b in cap.get("result", {}).get("beacons", [])[:12]
                ],
                "sessions": [
                    {"server": x["server"], "port": x["server_port"], "score": x["score"],
                     "packets": x["packets"], "duration_s": x["duration_s"],
                     "is_c2": any(x["server"] == c["ip"] and c.get("port") in (None, x["server_port"])
                                  for c in cap.get("c2", []))}
                    for x in cap.get("result", {}).get("sessions", [])[:6]
                ],
                "dns_top": cap.get("result", {}).get("dns_tunnels", [])[:3],
                "tunnel_domain": cap.get("tunnel_domain"),
            }
            for cap in per_capture
        ],
    }
