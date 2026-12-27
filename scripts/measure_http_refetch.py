"""Measure the plain-HTTP refetch shape before anything is allowed to discount it.

Eleven of the corpus's thirteen false positives sit on the two CIC working-hours
captures, and they are one shape: plain HTTP on port 80, no SNI, no name on the
destination at all, intervals of a second or twenty, totals of a few kilobytes,
every address a CDN or hosting edge. That is a browser refetching resources, and
it looks like a beacon because it repeats on a clock.

The other two are a different thing and are left alone on purpose. Both are on
194.67.193.206 inside the Matanbuchus capture: one on port 59619 at a 130 s
interval with 1.6 KB, one on 443 with the SNI ahazko.com at a 180 s interval
with 740 KB. A slow, named, 740 KB flow to an address inside a malware capture
is not a browser refetch, and a rule that suppressed it would be trading a real
detection for a cleaner precision number.

So this measures one candidate rule - a flagged beacon whose flow is plain HTTP
with no name at all is ordinary infrastructure - and reports what it would
suppress, and whether any labelled endpoint is among the suppressed.

    python3 scripts/measure_http_refetch.py
    python3 scripts/measure_http_refetch.py --out results/http_refetch.json
"""

from __future__ import annotations

import argparse
import glob
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def flagged(results_dir: str, manifest: dict) -> list[dict]:
    rows = []
    for path in sorted(glob.glob(os.path.join(results_dir, "*.json"))):
        capture = os.path.basename(path)[:-5]
        entry = manifest.get(capture, {})
        labelled = {(c["ip"], c["port"]) for c in entry.get("c2", [])}
        for row in load(path).get("beacons", []):
            if (row.get("score") or 0) < 55:
                continue
            key = (row.get("server"), row.get("server_port"))
            rows.append({
                "capture": capture,
                "kind": entry.get("kind"),
                "server": key[0],
                "port": key[1],
                "sni": row.get("sni"),
                "labelled": key in labelled,
                "events": row.get("events"),
                "interval_median": row.get("interval_median"),
                "bytes": row.get("bytes"),
                "score": row.get("score"),
                "asn": (row.get("asn") or {}).get("org"),
            })
    return rows


def refetch(row: dict) -> bool:
    """Plain HTTP, no name at all on the destination."""
    return row["port"] == 80 and not row["sni"]


def measure(results_dir: str, manifest_path: str) -> dict:
    manifest = {c["id"]: c for c in load(manifest_path)["captures"]}
    rows = flagged(results_dir, manifest)
    hit = [r for r in rows if refetch(r)]
    return {
        "rule": "a flagged beacon whose flow is plain HTTP (port 80) with no SNI is a browser refetch, not a command-and-control channel",
        "measured_on": "%d committed captures" % len(manifest),
        "flagged_findings": len(rows),
        "labelled_flagged": sum(1 for r in rows if r["labelled"]),
        "would_suppress": hit,
        "counts": {
            "suppressed": len(hit),
            "labelled_suppressed": sum(1 for r in hit if r["labelled"]),
        },
        "left_alone_on_purpose": {
            "why": ("the two other false positives are on 194.67.193.206 inside the Matanbuchus capture: one on port 59619 at a 130 s "
                    "interval with 1.6 KB, one on 443 with SNI ahazko.com at a 180 s interval with 740 KB. A slow, named, 740 KB flow to "
                    "an address inside a malware capture is not a browser refetch, and a rule that suppressed it would be trading a real "
                    "detection for a cleaner precision number."),
            "findings": [r for r in rows if r["server"] == "194.67.193.206"],
        },
        "what_the_corpus_cannot_say": ("no labelled endpoint in this corpus is command and control over plain HTTP to an IP literal, so the "
                                       "corpus cannot price this rule against a real HTTP C2. That is why it is recorded as a measured "
                                       "candidate rather than shipped on this evidence alone."),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default=os.path.join(ROOT, "results", "captures"))
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "http_refetch.json"))
    args = ap.parse_args()
    report = measure(args.captures, args.manifest)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    c = report["counts"]
    print("plain-HTTP refetch rule: would suppress %d of %d flagged findings, %d of them labelled"
          % (c["suppressed"], report["flagged_findings"], c["labelled_suppressed"]))
    for r in report["would_suppress"]:
        print("  %-30s %-16s:%-3s int=%-6s bytes=%-7s score=%s" % (r["capture"][:30], r["server"], r["port"], r["interval_median"], r["bytes"], r["score"]))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
