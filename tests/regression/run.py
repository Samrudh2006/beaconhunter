"""Detection regression checks against real public captures.

Every check names a capture and the finding that must still fire (or must
stay silent). Captures are downloaded from their publisher on first run and
cached in the target directory; nothing is vendored.

    python3 -m tests.regression.run --captures /tmp/bh-regression
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from beaconhunter import analyze, asn, fetch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def load_expected(path: str) -> dict:
    with open(path) as fh:
        return json.load(fh)


def run(captures_dir: str, expected_path: str, manifest_path: str, verbose: bool = True) -> int:
    expected = load_expected(expected_path)
    with open(manifest_path) as fh:
        manifest = {c["id"]: c for c in json.load(fh)["captures"]}

    missing = [c["id"] for c in expected["checks"] if c["id"] not in manifest]
    if missing:
        print("unknown capture ids: %s" % ", ".join(missing), file=sys.stderr)
        return 2

    fetch.captures(manifest_path, captures_dir, only=[c["id"] for c in expected["checks"]])
    # The same intel the published numbers were measured with, so a check
    # threshold means the same thing here as in results/eval.json.
    popular = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    asn_lookup = asn.load(os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))

    failures = 0
    for check in expected["checks"]:
        entry = manifest[check["id"]]
        path = os.path.join(captures_dir, entry["file"])
        if not os.path.exists(path):
            print("MISSING %s (%s)" % (check["id"], path), file=sys.stderr)
            failures += 1
            continue
        result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=asn_lookup,
                                         min_score=45.0)
        must = check["must"]
        detector = check["detector"]
        if detector == "beacon":
            hit = next((b for b in result["beacons"]
                        if b["server"] == must["server"] and b["server_port"] == must["port"]), None)
            ok = bool(hit) and hit["score"] >= must["min_score"]
            detail = "score %.1f (need >= %s)" % (hit["score"], must["min_score"]) if hit else "not found"
        elif detector == "session":
            hit = next((s for s in result["sessions"]
                        if s["server"] == must["server"] and s["server_port"] == must["port"]), None)
            ok = bool(hit) and hit["score"] >= must["min_score"]
            detail = "score %.1f (need >= %s)" % (hit["score"], must["min_score"]) if hit else "not found"
        elif detector == "dns":
            hit = next((t for t in result["dns_tunnels"] if t["domain"] == must["domain"]), None)
            ok = bool(hit) and hit["score"] >= must["min_score"]
            detail = "score %.1f (need >= %s)" % (hit["score"], must["min_score"]) if hit else "not found"
        else:  # benign
            findings = ([b for b in result["beacons"] if b["score"] >= 55]
                        + [s for s in result["sessions"] if s["score"] >= 50]
                        + [t for t in result["dns_tunnels"] if t["score"] >= 50])
            ok = len(findings) <= must["max_findings"]
            detail = "%d findings (max %d)" % (len(findings), must["max_findings"])
        status = "ok  " if ok else "FAIL"
        if verbose or not ok:
            print("%s %-28s %-8s %s" % (status, check["id"], detector, detail))
        if not ok:
            failures += 1
    print("%d checks, %d failed" % (len(expected["checks"]), failures))
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default=os.environ.get("BH_CAPTURES", "/tmp/bh-regression"))
    ap.add_argument("--expected", default=os.path.join(HERE, "expected.json"))
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    args = ap.parse_args(argv)
    return run(args.captures, args.expected, args.manifest)


if __name__ == "__main__":
    raise SystemExit(main())
