#!/usr/bin/env python3
"""Run authored detector specs over the corpus and count what they match.

A detector language is only worth having if a spec written by hand does
something on real traffic. This validates three specs - the shipped example and
two more of the kind an analyst would write - and runs each over every capture,
reporting the matches. It is also the regression net for the language: a spec
that stops parsing, or a field that disappears from the result, fails here.

    python scripts/detector_check.py --captures /tmp/bh-captures
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, detector, evaluate  # noqa: E402

SPECS = [
    detector.EXAMPLE,
    {
        "name": "irregular-https-check-in",
        "description": ("HTTPS check-ins that repeat but jitter: the shape a RAT with a random "
                        "sleep produces, which the beacon detector deliberately scores low."),
        "severity": "low",
        "match": "all",
        "conditions": [
            {"field": "server_port", "op": "eq", "value": 443},
            {"field": "events", "op": "gte", "value": 8},
            {"field": "jitter_pct", "op": "gte", "value": 15},
        ],
    },
    {
        "name": "upload-heavy-session",
        "description": ("A session where the client pushed more than it pulled: the direction "
                        "test the session detector uses, exposed as a rule an analyst can edit."),
        "severity": "high",
        "match": "all",
        "conditions": [
            {"field": "method", "op": "eq", "value": "session"},
            {"field": "client_bytes", "op": "gt", "value": 100000},
            {"field": "server_bytes", "op": "lte", "value": 100000},
        ],
    },
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "detectors.json"))
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(args.popular)
    asn_lookup = asn.load(args.asn)

    rows = []
    for entry in manifest["captures"]:
        path = evaluate.find_capture(args.captures, entry["file"])
        if not path:
            continue
        result = analyze.analyze_capture(path, popular_domains=popular,
                                         asn_lookup=asn_lookup, min_score=0.0)
        rows.append((entry["id"], result))

    out = {"generated": time.strftime("%Y-%m-%d"), "captures": len(rows), "specs": []}
    for spec in SPECS:
        problems = detector.validate(spec)
        matched = 0
        captures_hit = 0
        examples = []
        for capture_id, result in rows:
            run = detector.run(spec, detector.rows_from_result(result))
            matched += run["matches"]
            if run["matches"]:
                captures_hit += 1
                for hit in run["hits"][:1]:
                    examples.append("%s %s:%s" % (capture_id, hit.get("server"),
                                                  hit.get("server_port")))
        out["specs"].append({"name": spec["name"], "valid": not problems,
                             "problems": problems, "matches": matched,
                             "captures_hit": captures_hit, "examples": examples[:3]})
        print("%-26s %s  %3d match(es) in %2d capture(s)  %s"
              % (spec["name"], "valid" if not problems else "INVALID", matched, captures_hit,
                 ", ".join(examples[:2])))
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("wrote %s" % args.out)
    return 0 if all(spec["valid"] for spec in out["specs"]) else 1


if __name__ == "__main__":
    sys.exit(main())
