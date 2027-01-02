"""Measure BeaconHunter against the labelled capture corpus.

Labels come from each capture's publisher.  Nothing in this module looks at
the detector's score when deciding what is true.
"""

from __future__ import annotations

# The DNS tunnel cutoff the evaluation scores at. Recorded in results/eval.json so
# the pages can state it instead of each one carrying its own copy of the number.
DNS_CUTOFF = 50.0

import hashlib
import json
import os
from collections import defaultdict

from . import analyze, asn


def classify_flows(flagged, labelled, kind):
    """The three classes of a flagged flow, decided in one place.

    `flagged` is an iterable of (server, port, detector, score); `labelled` is the capture's
    own [(ip, port or None)] from the publisher's label.

    - matched to a labelled endpoint: a true-positive flow.
    - on a capture whose label asserts benign traffic: a false positive, because the label says
      nothing bad is in this traffic.
    - on a capture whose label names its C2 endpoints and not this server: ambiguous. The label
      asserts those endpoints and is silent about this host, so calling the flow benign is a
      claim the label never made.

    Every surface that counts flagged flows calls this, so the classes cannot drift between the
    published row and the held-out row.
    """
    matched = fp = ambiguous = 0
    for server, port, _detector, _score in flagged:
        if any(server == ip and (p is None or p == port) for ip, p in labelled):
            matched += 1
        elif kind == "benign":
            fp += 1
        else:
            ambiguous += 1
    return matched, fp, ambiguous


def f1_from_counts(tp, fp, fp_ambiguous, fn):
    """F1 from the counts, never from figures that have already been rounded."""
    denom = 2 * tp + fp + fp_ambiguous + fn
    return round(2 * tp / denom, 3) if denom else 0.0


def find_capture(root: str, filename: str) -> str | None:
    for dirpath, _dirnames, filenames in os.walk(root):
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def digest(path: str | None) -> str | None:
    """sha256 of an intel file, so a result names the exact table it used."""
    if not path or not os.path.exists(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# How many candidates of each detector the archived summary keeps per capture. The
# replay in scripts/holdout.py reads that archive, so a cap that cuts into the scores
# a threshold can see would make the held-out figures a measurement of the cap rather
# than of the detector. scripts/check_candidate_cap.py proves the cut never reaches
# them, and reads these two numbers rather than keeping its own copy.
BEACON_ARCHIVE_CAP = 40
SESSION_ARCHIVE_CAP = 12


def _name(path: str | None) -> str | None:
    """Repository-relative path, so a committed result stays readable."""
    if not path:
        return None
    try:
        rel = os.path.relpath(path, ROOT)
    except ValueError:
        return path
    return path if rel.startswith("..") else rel


def intel_block(popular_path, popular, ja3_path, blocklist, asn_path, asn_lookup) -> dict:
    return {
        "popular": ({"path": _name(popular_path), "sha256": digest(popular_path),
                     "domains": len(popular)} if popular_path else None),
        "asn": ({"path": _name(asn_path), "sha256": digest(asn_path),
                 "ranges": getattr(asn_lookup, "ranges", None)} if asn_path else None),
        "ja3": ({"path": _name(ja3_path), "sha256": digest(ja3_path),
                 "fingerprints": len(blocklist)} if ja3_path else None),
    }


def run(manifest_path: str, captures_dir: str, out_dir: str, popular_path: str | None = None,
        ja3_path: str | None = None, asn_path: str | None = None,
        require_intel: bool = True) -> dict:
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(popular_path) if popular_path else {}
    blocklist = analyze.load_ja3_blocklist(ja3_path)
    asn_lookup = asn.load(asn_path)
    # Scoring without the intel silently changes what the numbers mean: the
    # SNI and telemetry discounts stop running and a beacon on a hyperscaler
    # endpoint is flagged.  Say so instead of quietly publishing a worse run.
    missing = []
    if require_intel:
        if not popular:
            missing.append("popular domains (%s)" % (popular_path or "none configured"))
        if asn_lookup is None:
            missing.append("iptoasn table (%s)" % (asn_path or "none configured"))
    if missing:
        raise SystemExit(
            "beaconhunter eval: missing intel: %s\n"
            "Run `python -m beaconhunter fetch-intel` (the committed defaults are\n"
            "data/popular-domains-top1m.csv.gz and data/ip2asn-v4.tsv.gz), or pass\n"
            "--no-intel to score without it; those numbers are not comparable with\n"
            "the published ones." % "; ".join(missing))
    intel = intel_block(popular_path, popular, ja3_path, blocklist, asn_path, asn_lookup)
    # The results directory is the layout the README, the gate and the console
    # read: per-capture JSON in captures/, the corpus index and eval.json
    # beside it.  One command reproduces all three in place.
    cap_dir = os.path.join(out_dir, "captures")
    os.makedirs(cap_dir, exist_ok=True)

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
        # The conditions the numbers were produced under, in the file that holds them. A
        # result without this cannot be compared with anything: the intel tables change what
        # a score means, and a bare analyze_capture() call loads none of them, so a reader
        # comparing the two is comparing two different measurements without knowing it.
        result["provenance"] = {
            "produced_by": "python -m beaconhunter eval",
            "capture_sha256": analyze.sha256_file(path),
            "call": {
                "min_score": 0,
                "popular_domains_loaded": len(popular),
                "ja3_blocklist_loaded": len(blocklist),
                "asn_lookup_loaded": asn_lookup is not None,
            },
            "intel": intel,
        }
        with open(os.path.join(cap_dir, entry["id"] + ".json"), "w") as fh:
            json.dump(result, fh, indent=1)
        per_capture.append({"id": entry["id"], "status": "ok", "kind": entry["kind"],
                            "family": entry.get("family", ""), "result": result, "c2": entry.get("c2", []),
                            "tunnel_domain": entry.get("tunnel_domain")})

    # A corpus that is not there is a missing input, not a scoring problem. The
    # arithmetic below divides by endpoints_total, so before this check a fresh
    # clone without captures died with KeyError: 'endpoints_total' at the recall
    # line - a traceback where a reader needed one sentence about fetch-captures.
    present = [c for c in per_capture if c["status"] == "ok"]
    if not present:
        raise SystemExit(
            "beaconhunter eval: no captures found under %s (%d in the manifest, none on "
            "disk).\nRun `python -m beaconhunter fetch-captures --dest %s` to download "
            "them; the corpus is public malware-traffic and Elastic captures, not "
            "something this repository vendors." % (captures_dir, len(per_capture),
                                                    captures_dir))
    if not any(c["kind"] == "malware" for c in present):
        raise SystemExit(
            "beaconhunter eval: no malware capture was readable under %s, so precision and "
            "recall cannot be computed.\nRe-run `python -m beaconhunter fetch-captures "
            "--dest %s`." % (captures_dir, captures_dir))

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

    # Beacon detector, measured separately, the way the sessions are. The README states a
    # beacon-alone row whose source cell names this file, and until this block existed the file
    # carried no beacon aggregate: the row's precision was a count nobody could reproduce from the
    # record it pointed at. Same shape as the session block, cutoff 55, same ambiguity rule.
    beacon_metrics = {"threshold": 55.0,
                      "tp": 0, "fp": 0, "fn": 0, "endpoints_matched": 0, "endpoints_total": 0,
                      "captures_detected": 0, "malware_captures": 0}
    for cap in per_capture:
        if cap["status"] != "ok":
            continue
        beacons = [x for x in cap["result"].get("beacons", []) if x["score"] >= 55]
        if cap["kind"] == "malware":
            beacon_metrics["malware_captures"] += 1
            matched = set()
            for x in beacons:
                hit = next((c["ip"] for c in cap["c2"]
                            if x["server"] == c["ip"] and c.get("port") in (None, x["server_port"])),
                           None)
                if hit:
                    beacon_metrics["tp"] += 1
                    matched.add(hit)
                else:
                    beacon_metrics["fp"] += 1
            beacon_metrics["endpoints_matched"] += len(matched)
            beacon_metrics["endpoints_total"] += len({c["ip"] for c in cap["c2"]})
            if matched:
                beacon_metrics["captures_detected"] += 1
        elif cap["kind"] == "benign":
            beacon_metrics["fp"] += len(beacons)
    denom = beacon_metrics["tp"] + beacon_metrics["fp"]
    beacon_metrics["precision"] = round(beacon_metrics["tp"] / denom, 3) if denom else 0.0
    beacon_metrics["fn"] = beacon_metrics["endpoints_total"] - beacon_metrics["endpoints_matched"]
    denom = beacon_metrics["endpoints_total"]
    beacon_metrics["recall"] = round(beacon_metrics["endpoints_matched"] / denom, 3) if denom else 0.0

    # Session detector, measured separately from the beacon ranking.
    # The cutoff is part of what a row means: the README states it beside the row's
    # numbers, so the file the row names carries it rather than leaving it to prose.
    session_metrics = {"threshold": 50.0,
                       "tp": 0, "fp": 0, "fn": 0, "endpoints_matched": 0, "endpoints_total": 0,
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
    # Three classes, not two. A flagged flow on a capture whose label asserts benign traffic is a
    # false positive: the label says nothing bad is there. A flagged flow on a capture whose label
    # names its C2 endpoints, but on a server that is not one of them, is ambiguous: the label
    # asserts those endpoints and says nothing about this host, so calling it benign is a claim
    # nobody made. The published precision keeps counting ambiguous as false - the strict reading -
    # and the lenient figure is published beside it with its own name.
    combined = {"threshold": 55.0, "tp": 0, "fp": 0, "fp_ambiguous": 0, "fn": 0,
                "tp_flows": 0, "flagged_flows": 0, "captures_detected": 0,
                "malware_captures": 0, "endpoints": []}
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
            combined["flagged_flows"] += len(found)
            matched_flows, _fp, ambiguous = classify_flows(
                found, [(c["ip"], c.get("port")) for c in cap["c2"]], cap["kind"])
            combined["tp_flows"] += matched_flows
            combined["fp_ambiguous"] += ambiguous
            matched = set()
            for server, port, detector, sc in found:
                hit = next((c["ip"] for c in cap["c2"]
                            if server == c["ip"] and c.get("port") in (None, port)), None)
                if hit:
                    matched.add(hit)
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
            combined["flagged_flows"] += len(found)
            combined["fp"] += len(found)
    denom = combined["tp"] + combined["fp"] + combined["fp_ambiguous"]
    combined["precision"] = round(combined["tp"] / denom, 3) if denom else 0.0
    benign_denom = combined["tp"] + combined["fp"]
    combined["precision_benign_denominator"] = (round(combined["tp"] / benign_denom, 3)
                                                if benign_denom else 0.0)
    combined["fn"] = combined.get("endpoints_total", 0) - combined.get("endpoints_matched", 0)
    denom = combined.get("endpoints_total", 0)
    combined["recall"] = round(combined["endpoints_matched"] / denom, 3) if denom else 0.0
    # F1 from the counts, not from the rounded precision and recall: 2*0.913*0.955/(0.913+0.955)
    # is 0.9335 and rounds to 0.934, while the same row's own counts give 42/45 = 0.9333, which
    # rounds to 0.933. One surface recomputed it from the rounded pair and published 0.934 for a
    # month; the fix is to compute it once, here, where the counts are.
    combined["f1"] = f1_from_counts(combined["tp"], combined["fp"],
                                    combined["fp_ambiguous"], combined["fn"])

    # The count alone said "3 benign false positives" and left a reader to guess
    # which captures they were on; the pages then said "no DNS flags on the three
    # control captures", which is true and reads as a clean sheet. The flags are
    # named per capture now so the sentence can be checked against this file.
    dns = {"cutoff": DNS_CUTOFF, "captures": 0, "detected": 0, "top_score": 0.0,
           "benign_false_positives": 0, "benign_flags": {}}
    for cap in per_capture:
        if cap["status"] != "ok":
            continue
        tunnels = [t for t in cap["result"].get("dns_tunnels", []) if t["score"] >= DNS_CUTOFF]
        if cap["kind"] == "dnstunnel":
            dns["captures"] += 1
            hit = any(t["domain"] == cap.get("tunnel_domain") for t in tunnels)
            dns["detected"] += 1 if hit else 0
            dns["top_score"] = max([dns["top_score"]] + [t["score"] for t in cap["result"].get("dns_tunnels", [])[:1]])
        elif cap["kind"] == "benign":
            dns["benign_false_positives"] += len(tunnels)
            if tunnels:
                dns["benign_flags"][cap["id"]] = [
                    {"domain": t["domain"], "score": t["score"]} for t in tunnels]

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
    with open(os.path.join(out_dir, "index.json"), "w") as fh:
        json.dump({"captures": index}, fh, indent=1)

    return {
        "engine": analyze.engine_identity(),
        "combined": combined,
        "dns": dns,
        "beacons": beacon_metrics,
        "sessions": session_metrics,
        "intel": intel,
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
                    for b in cap.get("result", {}).get("beacons", [])[:BEACON_ARCHIVE_CAP]
                ],
                "sessions": [
                    {"server": x["server"], "port": x["server_port"], "score": x["score"],
                     "packets": x["packets"], "duration_s": x["duration_s"],
                     "is_c2": any(x["server"] == c["ip"] and c.get("port") in (None, x["server_port"])
                                  for c in cap.get("c2", []))}
                    for x in cap.get("result", {}).get("sessions", [])[:SESSION_ARCHIVE_CAP]
                ],
                "dns_top": cap.get("result", {}).get("dns_tunnels", [])[:3],
                "tunnel_domain": cap.get("tunnel_domain"),
            }
            for cap in per_capture
        ],
    }
