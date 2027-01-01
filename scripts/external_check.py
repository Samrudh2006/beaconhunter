#!/usr/bin/env python3
"""Reproduce the external figures in docs/EXTERNAL.md.

The 18-capture corpus is scored by `beaconhunter eval`; the external captures
are not part of it and are measured one at a time.  This script does that from
a small manifest, so the numbers in docs/EXTERNAL.md are produced rather than
typed: for each capture it downloads the publisher's zip (if it is not already
there), analyses it with the committed intel, and reports which published
labels a finding matched and what the closest miss scored.

A label is a name or an address exactly as the publisher published it.  Names
are matched against the destination name a finding carries (the SNI, or the
HTTP Host); addresses against the finding's server address.  A capture whose
C2 is hosted on a shared CDN address is scored by name, because the address is
shared with thousands of unrelated sites.

Usage:
    python scripts/external_check.py --dir /tmp/external
    python scripts/external_check.py --dir /tmp/external --only amos-2026-10-02
"""

from __future__ import annotations

import os as _os
import subprocess
import sys as _sys

# Run as `python scripts/external_check.py`, Python puts scripts/ on the path and not the
# repository root, so `import beaconhunter` fails in a clone that has not been
# installed - which is how CI runs it.
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

import argparse
from datetime import date as _date
import json
import os
import sys
import zipfile

from beaconhunter import analyze, asn as asnmod, fetch, provenance

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEACON_CUTOFF = 55.0
SESSION_CUTOFF = 50.0


def download(entry: dict, dest: str) -> str | None:
    """Fetch and unpack the publisher's zip; return the pcap path."""
    target = os.path.join(dest, entry["pcap"])
    if os.path.exists(target):
        return target
    archive = target + ".zip"
    os.makedirs(dest, exist_ok=True)
    print("fetch %s" % entry["zip"], file=sys.stderr)
    try:
        fetch._get(entry["zip"], archive)
    except Exception as exc:  # noqa: BLE001 - report and continue
        print("  failed: %s" % exc, file=sys.stderr)
        return None
    try:
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                data = zf.read(info, pwd=entry["password"].encode())
                with open(os.path.join(dest, os.path.basename(info.filename)), "wb") as fh:
                    fh.write(data)
    finally:
        os.remove(archive)
    return target if os.path.exists(target) else None


def measure(path: str, entry: dict) -> dict:
    popular = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    lookup = asnmod.load(os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=lookup, min_score=0)

    # Every row the detector produced, at any score, keyed by the name and the
    # address it carries: that is what lets a label be found (score at or above
    # the cutoff) or reported as a near miss (below it).
    rows_by_key = []
    for row in result["beacons"]:
        rows_by_key.append({"name": row.get("sni"), "server": row["server"],
                            "score": row["score"], "detector": "beacon",
                            "cutoff": BEACON_CUTOFF})
    for row in result["sessions"]:
        name = row.get("sni") or (row.get("http_host") or "").split(":")[0] or None
        rows_by_key.append({"name": name, "server": row["server"],
                            "score": row["score"], "detector": "session",
                            "cutoff": SESSION_CUTOFF})
    findings = [r for r in rows_by_key if r["score"] >= r["cutoff"]]

    rows = []
    for label in entry["labels"]:
        hits = [r for r in rows_by_key
                if (r["name"] and r["name"] == label) or r["server"] == label]
        best = max(hits, key=lambda r: r["score"]) if hits else None
        rows.append({"label": label,
                     "found": bool(best and best["score"] >= best["cutoff"]),
                     "score": best["score"] if best else None,
                     "detector": best["detector"] if best else None})
    best_miss = max([f["score"] for f in findings if not any(
        r["label"] in (f["name"], f["server"]) for r in rows)] or [0.0])
    return {
        "measured": _date.today().isoformat(),
        "commit": _git_commit(),
        # The commit says where the row was measured; the digest says what measured it. Without
        # the digest a row survives an engine change that moved its numbers, which is exactly
        # what happened to results/eval.json before check_eval_freshness.py existed.
        "engine_digest": provenance.engine_digest(ROOT),
        "id": entry["id"],
        "packets": result["packets_total"],
        "flows": result["flows"],
        "duration_s": result["duration_s"],
        "findings": len(findings),
        "labels": rows,
        "found": sum(1 for r in rows if r["found"]),
        "labelled": len(rows),
        "precision": round(sum(1 for r in rows if r["found"]) / len(findings), 3) if findings else None,
        "unmatched_finding_score": round(best_miss, 1) if best_miss else None,
    }


def _git_commit() -> str:
    """The commit this row was measured on, so a published figure has provenance."""
    try:
        return subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "external.json"))
    ap.add_argument("--dir", default="/tmp/beaconhunter-external")
    ap.add_argument("--only", action="append")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", help="write the result to this path, the file the pages read")
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    out = []
    for entry in manifest["captures"]:
        if args.only and entry["id"] not in args.only:
            continue
        path = download(entry, args.dir)
        if not path:
            print("%s: capture not available" % entry["id"], file=sys.stderr)
            continue
        out.append(measure(path, entry))
    if args.out:
        # The pages state this measurement, so it needs a committed file the way
        # every other published figure has one; printing it and keeping nothing is
        # how the published number went stale while the manifest grew.
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(out, indent=1) + "\n")
        print("wrote %s: %d of %d published names found across %d capture(s)"
              % (args.out, sum(r["found"] for r in out),
                 sum(r["labelled"] for r in out), len(out)))
    if args.json:
        print(json.dumps(out, indent=1))
        return 0
    print("%-22s %-9s %-9s %-7s %s" % ("capture", "found", "labels", "prec", "closest unmatched finding"))
    for row in out:
        print("%-22s %-9s %-9s %-7s %s" % (
            row["id"], "%d" % row["found"], "%d" % row["labelled"],
            "%.3f" % row["precision"] if row["precision"] is not None else "-",
            "%.1f" % row["unmatched_finding_score"] if row["unmatched_finding_score"] else "-"))
        for label in row["labels"]:
            if label["found"]:
                shown = "found %.1f (%s)" % (label["score"], label["detector"])
            elif label["score"] is not None:
                shown = "missed, best %.1f (%s)" % (label["score"], label["detector"])
            else:
                shown = "missed, no candidate"
            print("    %-32s %s" % (label["label"], shown))
    return 0


if __name__ == "__main__":
    sys.exit(main())
