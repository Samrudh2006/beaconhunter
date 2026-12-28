#!/usr/bin/env python3
"""Can a public source tell a benign destination from a C2 destination?

Two public classifications are applied to every finding in the committed
results, and the answer is written down rather than assumed:

1. CDN address ranges, taken from each CDN's own published list
   (data/cdn-ranges.json, sources named and dated inside it).
2. PeeringDB network type per ASN (data/peeringdb-info-types.json).

Neither is applied to the score. This script exists to answer, with numbers,
whether either one separates the true positives from the false positives well
enough to become an exclusion.

Usage:
    python scripts/destination_class_audit.py
    python scripts/destination_class_audit.py --out results/destination_class_audit.json
"""

from __future__ import annotations

import os as _os
import sys as _sys

_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

import argparse
import glob
import json
import os
import sys
from collections import Counter


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_cdn_ranges(path: str) -> list:
    """[(network, name)] from the vendored CDN range file."""
    import ipaddress
    if not os.path.exists(path):
        return []
    with open(path) as fh:
        blob = json.load(fh)
    out = []
    for source in blob.get("sources", []):
        name = source.get("name") or source.get("url", "cdn")
        for cidr in source.get("ipv4", []) + source.get("ipv6", []):
            try:
                out.append((ipaddress.ip_network(cidr, strict=False), name))
            except ValueError:
                continue
    return out


def cdn_owner(ranges: list, address: str):
    import ipaddress
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    for network, name in ranges:
        if ip.version == network.version and ip in network:
            return name
    return None


def endpoints(entry: dict) -> set:
    out = set()
    for key in ("c2", "endpoints", "c2_endpoints"):
        value = entry.get(key)
        if isinstance(value, list):
            for item in value:
                out.add(item.get("ip") or item.get("server") if isinstance(item, dict) else item)
    return out



def _signals(rows: list) -> dict:
    """The four signals, tallied the way the false-positive table states them."""
    import statistics
    out = {}
    for kind in ("tp", "fp"):
        side = [r for r in rows if r["kind"] == kind]
        per_check_in = [r["bytes_per_check_in"] for r in side if r["bytes_per_check_in"] is not None]
        connections = Counter(r["sessions"] for r in side if r["sessions"])
        out[kind] = {
            "findings": len(side),
            "named": sum(1 for r in side if r["named"]),
            "fingerprint": sum(1 for r in side if r["fingerprint"]),
            "connections": {str(k): v for k, v in sorted(connections.items())},
            "bytes_per_check_in": {
                "min": min(per_check_in) if per_check_in else None,
                "median": statistics.median(per_check_in) if per_check_in else None,
                "max": max(per_check_in) if per_check_in else None,
            },
        }
    return out


def audit(results_dir: str = "results", manifest: str = "data/manifest.json",
          cdn_path: str = "data/cdn-ranges.json",
          peer_path: str = "data/peeringdb-info-types.json") -> dict:
    with open(os.path.join(ROOT, manifest)) as fh:
        labels = {c["id"]: c for c in json.load(fh)["captures"]}
    ranges = load_cdn_ranges(os.path.join(ROOT, cdn_path))
    with open(os.path.join(ROOT, peer_path)) as fh:
        info = {n["asn"]: n.get("info_type", "") for n in json.load(fh)["networks"]}

    rows = []
    for path in sorted(glob.glob(os.path.join(ROOT, results_dir, "captures", "*.json"))):
        with open(path) as fh:
            capture = json.load(fh)
        labelled = endpoints(labels.get(capture.get("id"), {}))
        for finding in capture.get("beacons", []):
            if finding.get("score", 0) < 55:
                continue
            asn = (finding.get("asn") or {}).get("asn")
            events = finding.get("events") or 0
            rows.append({
                "capture": capture.get("id"),
                "server": finding["server"],
                "port": finding.get("server_port"),
                "kind": "tp" if finding["server"] in labelled else "fp",
                "cdn": cdn_owner(ranges, finding["server"]),
                "info_type": info.get(asn, ""),
                "asn": asn,
                # The four signals the false-positive section argues about. They
                # were written down from a measurement nobody kept; recording them
                # here is what lets the table be regenerated instead of remembered.
                "named": bool(finding.get("sni")),
                "fingerprint": bool(finding.get("ja3") or finding.get("ja3s")),
                "sessions": finding.get("sessions"),
                "events": events,
                "bytes_per_check_in": (finding.get("bytes", 0) / events) if events else None,
            })

    def tally(key, value):
        return {kind: sum(1 for r in rows if r["kind"] == kind and r[key] == value)
                for kind in ("tp", "fp")}

    return {
        "findings": rows,
        "cdn_range": {
            "tp_in_cdn_range": tally("cdn", "Cloudflare")["tp"] + tally("cdn", "Fastly")["tp"],
            "fp_in_cdn_range": tally("cdn", "Cloudflare")["fp"] + tally("cdn", "Fastly")["fp"],
            "sources": sorted({r["cdn"] for r in rows if r["cdn"]}),
        },
        "peeringdb": {
            "classes": {cls: {"tp": sum(1 for r in rows if r["kind"] == "tp" and r["info_type"] == cls),
                              "fp": sum(1 for r in rows if r["kind"] == "fp" and r["info_type"] == cls)}
                        for cls in sorted({r["info_type"] for r in rows})},
        },
        "signals": _signals(rows),
        "definitions": {
            "named": "the finding carries an SNI or an HTTP Host",
            "fingerprint": "a JA3 or JA3S fingerprint was recorded for the finding",
            "sessions": "sessions the finding covers, which is its connections to that destination",
            "bytes_per_check_in": "the finding's bytes divided by its events",
        },
        "counts": Counter(r["kind"] for r in rows),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/destination_class_audit.json")
    args = ap.parse_args(argv)
    report = audit()
    with open(os.path.join(ROOT, args.out), "w") as fh:
        json.dump(report, fh, indent=1, default=dict)
        fh.write("\n")
    print("findings: %d tp / %d fp" % (report["counts"].get("tp", 0), report["counts"].get("fp", 0)))
    print("in a CDN's own published range: %d tp / %d fp"
          % (report["cdn_range"]["tp_in_cdn_range"], report["cdn_range"]["fp_in_cdn_range"]))
    for cls, counts in report["peeringdb"]["classes"].items():
        print("PeeringDB %-22s %d tp / %d fp" % (cls or "(none)", counts["tp"], counts["fp"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
