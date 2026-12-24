#!/usr/bin/env python3
"""How much context the sensor can fill in for a finding, from free sources only.

Runs the detectors on the corpus and enriches every flagged address with the
committed ASN table, the earliest sighting in that capture, and the names the
traffic itself carried (SNI and DNS answers). Reputation is reported as absent
rather than faked, because the free feeds that carry it now need an account key.

    python scripts/enrich_check.py --captures /tmp/bh-captures
    python scripts/enrich_check.py --captures ... --blocklist snapshot.csv
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, enrich, evaluate  # noqa: E402

BEACON = analyze.FLAG_THRESHOLD
SESSION = analyze.SESSION_FLAG_THRESHOLD


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "enrich.json"))
    ap.add_argument("--blocklist", default=None)
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(args.popular)
    asn_lookup = asn.load(args.asn)
    blocklist = enrich.load_blocklist(args.blocklist)

    totals = {"findings": 0, "asn": 0, "names": 0, "first_seen": 0, "reputation": 0}
    per_capture = []
    captures = 0
    for entry in manifest["captures"]:
        path = evaluate.find_capture(args.captures, entry["file"])
        if not path:
            continue
        captures += 1
        result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=asn_lookup,
                                         min_score=0.0, enrich=True)
        findings = [b for b in result["beacons"] if b["score"] >= BEACON]
        findings += [s for s in result["sessions"] if s["score"] >= SESSION]
        context = result["address_context"]
        out = enrich.enrich_findings(findings, asn_lookup=asn_lookup,
                                     names=context["names"], first_seen=context["first_seen"],
                                     blocklist=blocklist)
        totals["findings"] += out["count"]
        for key in ("asn", "names", "first_seen", "reputation"):
            totals[key] += out["filled"][key]
        per_capture.append({"id": entry["id"], "findings": out["count"], **out["filled"]})

    payload = {
        "generated": time.strftime("%Y-%m-%d"),
        "captures": captures,
        "totals": totals,
        "per_capture": per_capture,
        "blocklist": {"supplied": blocklist.get("available"),
                      "source": blocklist.get("source"), "date": blocklist.get("date")},
        "sources": {
            "asn": "committed iptoasn table (data/ip2asn-v4.tsv.gz)",
            "first_seen": "earliest sighting of the address in that capture",
            "names": "SNI and DNS answers observed in that capture (passive DNS from own traffic)",
            "reputation": ("blocklist snapshot, dated in this file" if blocklist.get("available")
                           else "none: abuse.ch needs a free account key and no keyless passive-DNS API is used"),
        },
    }
    with open(args.out, "w") as fh:
        json.dump(payload, fh, indent=1)
    print("%d findings from %d captures: ASN %d, observed name %d, first sighting %d, reputation %d"
          % (totals["findings"], captures, totals["asn"], totals["names"],
             totals["first_seen"], totals["reputation"]))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
