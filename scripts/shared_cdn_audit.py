#!/usr/bin/env python3
"""How far does the shared-CDN discount change reach?

The telemetry-ASN discount is withheld when the client named the destination and
that name is not in the popularity list.  This script measures how many flows in
the 18-capture corpus that touches, so the blast radius of the change is a
number rather than an opinion: every flow whose destination is on a telemetry
ASN, grouped by whether its name is in the popularity list, with the benign
captures called out separately.

Usage:
    python scripts/shared_cdn_audit.py
    python scripts/shared_cdn_audit.py --captures captures --json
"""

from __future__ import annotations

import os as _os
import sys as _sys

# Run as `python scripts/shared_cdn_audit.py`, Python puts scripts/ on the path and not the
# repository root, so `import beaconhunter` fails in a clone that has not been
# installed - which is how CI runs it.
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

import argparse
import json
import os
import sys
from collections import defaultdict

from beaconhunter import analyze, asn as asnmod, dnsq, evaluate, flows, packet as pkt, pcap, tls

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def audit(captures_dir: str, manifest_path: str) -> dict:
    popular = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    lookup = asnmod.load(os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    if not popular or lookup is None:
        raise SystemExit("shared_cdn_audit: needs data/popular-domains-top1m.csv.gz and data/ip2asn-v4.tsv.gz")
    with open(manifest_path) as fh:
        manifest = json.load(fh)

    totals = defaultdict(int)
    withheld = []
    for entry in manifest["captures"]:
        path = evaluate.find_capture(captures_dir, entry["file"])
        if not path:
            continue
        scored = analyze.analyze_capture(path, ja3_blocklist={}, popular_domains=popular,
                                         asn_lookup=lookup, min_score=0)
        best = {}
        for row in scored["beacons"]:
            best[(row["server"], row["server_port"])] = max(
                best.get((row["server"], row["server_port"]), 0.0), row["score"])
        for row in scored["sessions"]:
            best[(row["server"], row["server_port"])] = max(
                best.get((row["server"], row["server_port"]), 0.0), row["score"])
        table = flows.FlowTable()
        for rec in pcap.iter_records(path, {}):
            packet = pkt.parse(rec.ts, rec.linktype, rec.data)
            if packet is not None:
                table.add(packet)
        for flow in table.flows():
            if flow.proto != 6 or not flow.client_payload:
                continue
            hello = tls.parse_client_hello(flow.client_payload)
            if not hello or not hello.sni:
                continue
            number, org = lookup(flow.server)
            if number not in asnmod.TELEMETRY_ASNS:
                continue
            totals["named_telemetry_flows"] += 1
            totals[entry["kind"] + "_named"] += 1
            if dnsq.registered_domain(hello.sni) in popular:
                totals["discount_kept"] += 1
                continue
            totals["discount_withheld"] += 1
            totals[entry["kind"] + "_withheld"] += 1
            withheld.append({
                "capture": entry["id"], "kind": entry["kind"], "sni": hello.sni,
                "asn": number, "org": org, "packets": flow.packets,
                "duration_s": round(flow.duration, 1),
                "best_score": (round(best[(flow.server, flow.sport_srv)], 1)
                               if (flow.server, flow.sport_srv) in best else None),
            })
            score = best.get((flow.server, flow.sport_srv))
            if score is None:
                totals["withheld_never_reported"] += 1
            elif score >= 50:
                totals["withheld_at_or_above_50"] += 1
    return {"totals": dict(totals), "withheld": withheld}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    report = audit(args.captures, args.manifest)
    if args.json:
        print(json.dumps(report, indent=1))
        return 0
    totals = report["totals"]
    print("named flows on a telemetry ASN: %d" % totals.get("named_telemetry_flows", 0))
    print("  discount kept (name is popular):   %d" % totals.get("discount_kept", 0))
    print("  discount withheld (name is not):   %d" % totals.get("discount_withheld", 0))
    print("    in malware captures: %d, in benign captures: %d"
          % (totals.get("malware_withheld", 0), totals.get("benign_withheld", 0)))
    print("    of those, never reported as a finding: %d" % totals.get("withheld_never_reported", 0))
    print("    of those, reported and scored 50 or more: %d"
          % totals.get("withheld_at_or_above_50", 0))
    for row in report["withheld"]:
        shown = "no finding" if row["best_score"] is None else "score %.1f" % row["best_score"]
        print("  %-28s %-8s %-34s AS%-6d %5d pkts %6.1fs %s"
              % (row["capture"][:28], row["kind"], row["sni"], row["asn"],
                 row["packets"], row["duration_s"], shown))
    return 0


if __name__ == "__main__":
    sys.exit(main())
