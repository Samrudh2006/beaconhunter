#!/usr/bin/env python3
"""Export every finding the detectors produce and validate what comes out.

An exporter that is not read back is a formatter. For every flagged finding on
the corpus this writes the Sigma rule and the STIX bundle, then validates them
by matching the emitted text against the finding that produced it and against a
decoy destination, and by checking the STIX object's required properties. The
count of findings that pass both is the measurement; the count that fails is
the bug list.

    python scripts/export_check.py --captures /tmp/bh-captures
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, evaluate, export  # noqa: E402

BEACON = analyze.FLAG_THRESHOLD
SESSION = analyze.SESSION_FLAG_THRESHOLD
DNS = 50.0  # the cutoff the DNS tunnel detector is scored at in the evaluation


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "export.json"))
    ap.add_argument("--sample", help="write the first Sigma rule and STIX bundle here, for inspection")
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(args.popular)
    asn_lookup = asn.load(args.asn)

    checked = passed = 0
    failures = []
    sample = None
    captures = 0
    for entry in manifest["captures"]:
        path = evaluate.find_capture(args.captures, entry["file"])
        if not path:
            continue
        captures += 1
        result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=asn_lookup,
                                         min_score=0.0)
        findings = [b for b in result["beacons"] if b["score"] >= BEACON]
        findings += [s for s in result["sessions"] if s["score"] >= SESSION]
        # DNS tunnel findings were never exported here, so "39 of 39 validate" was
        # true of the two kinds that worked and silent about the one that did not:
        # the firewall rule came out with an empty dst_ip and the validator said so.
        findings += [d for d in result["dns_tunnels"] if d["score"] >= DNS]
        for finding in findings:
            row = export.export({**finding, "sensor": entry["id"]})
            checked += 1
            problems = row["sigma_problems"] + row["stix_problems"]
            if problems:
                failures.append({"capture": entry["id"], "server": finding["server"],
                                 "port": finding["server_port"], "problems": problems})
            else:
                passed += 1
            if sample is None:
                sample = row

    out = {
        "generated": time.strftime("%Y-%m-%d"),
        "captures": captures,
        "findings_exported": checked,
        "findings_valid": passed,
        "findings_failed": len(failures),
        "failures": failures,
        "validators": {
            "sigma": "rule re-read from the emitted text, matched against its own finding and a decoy",
            "stix": "bundle and indicator required properties, RFC 3339 timestamps, pattern parsed and compared",
        },
    }
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    if args.sample and sample is not None:
        with open(args.sample + ".sigma.yml", "w") as fh:
            fh.write(sample["sigma"])
        with open(args.sample + ".stix.json", "w") as fh:
            json.dump(sample["stix"], fh, indent=1)
    print("%d finding(s) exported from %d captures, %d valid, %d failed"
          % (checked, captures, passed, len(failures)))
    for failure in failures[:5]:
        print("  %s %s:%s %s" % (failure["capture"], failure["server"], failure["port"],
                                 "; ".join(failure["problems"])))
    print("wrote %s" % args.out)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
