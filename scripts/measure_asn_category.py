"""Measure whether a per-ASN category separates C2 from ordinary traffic.

`docs/SESSION-SHAPE.md` recorded the ASN feature as "cannot be computed" because
the shipped ip2asn table answers "which network" and not "what kind of network".
OpenASN now publishes a CC0 per-ASN category table, so the feature can be
measured instead of argued. This script does that and prints the table the two
documents quote.

The question is not whether a category can be attached - it can - but whether it
carries any information about the label. A term is only worth its points if the
category is more common among labelled C2 than among everything else the
detector already scores.

    python3 -m beaconhunter fetch-captures --dest /tmp/bh-corpus
    python3 scripts/measure_asn_category.py --corpus /tmp/bh-corpus --external /tmp/bh-ext

The OpenASN file is fetched on first use and checked against its published
sha256, so a run cannot silently use a different build.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import urllib.request
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from beaconhunter import asn as asnmod
from measure_session_features import manifest, rows_for

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IP2ASN = os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz")
OPENASN_URL = "https://github.com/openasn/openasn/releases/download/latest/asn-categories.csv"
OPENASN_SHA256 = "f75c555cd8e870c4d6dba8a5d3c95c39a34f2becd698bf767d4c139c12e02859"
DEFAULT_OPENASN = "/tmp/openasn-cats.csv"
FLAG = 40.0
INTEREST = ("51.194.112.216", "92.118.234.152")


def fetch_openasn(path: str) -> str:
    if os.path.exists(path):
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        if digest == OPENASN_SHA256:
            return path
        print("sha256 mismatch for %s, re-downloading" % path, file=sys.stderr)
    request = urllib.request.Request(OPENASN_URL, headers={"User-Agent": "beaconhunter-measure"})
    with urllib.request.urlopen(request, timeout=120) as response, open(path, "wb") as out:
        data = response.read()
        out.write(data)
    digest = hashlib.sha256(data).hexdigest()
    if digest != OPENASN_SHA256:
        raise SystemExit("OpenASN file does not match the published sha256: %s" % digest)
    return path


def load_categories(path: str) -> dict[int, str]:
    out: dict[int, str] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            try:
                out[int(row["asn"])] = row.get("category") or ""
            except (TypeError, ValueError):
                continue
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--external")
    parser.add_argument("--openasn", default=DEFAULT_OPENASN)
    parser.add_argument("--out")
    args = parser.parse_args()

    categories = load_categories(fetch_openasn(args.openasn))
    lookup = asnmod.load(IP2ASN)
    if lookup is None:
        raise SystemExit("data/ip2asn-v4.tsv.gz is missing; run beaconhunter fetch-intel")

    rows = rows_for(manifest("manifest.json"), args.corpus, "corpus")
    if args.external:
        rows.extend(rows_for(manifest("external.json"), args.external, "external"))

    scored = []
    for row in rows:
        if row["score"] < FLAG:
            continue
        number, org = lookup(row["server"])
        category = categories.get(number, "") if number else ""
        scored.append(dict(row, asn=number, org=org, category=category))

    labelled = [r for r in scored if r["labelled"]]
    other = [r for r in scored if not r["labelled"]]
    table = Counter()
    for group, items in (("labelled", labelled), ("unlabelled", other)):
        for row in items:
            table[(row["category"] or "unresolved", group)] += 1

    print("sessions scored at %.0f or above: %d (%d labelled, %d unlabelled)"
          % (FLAG, len(scored), len(labelled), len(other)))
    print()
    print("%-14s %10s %12s" % ("category", "labelled", "unlabelled"))
    for category in ("hosting", "business", "isp", "unresolved"):
        print("%-14s %5d/%-4d %6d/%-5d"
              % (category, table[(category, "labelled")], len(labelled),
                 table[(category, "unlabelled")], len(other)))
    print()
    for address in INTEREST:
        number, org = lookup(address)
        print("%-16s asn %-8s category %-10s %s"
              % (address, number, categories.get(number, "") or "-", org))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"flag": FLAG, "rows": scored, "counts": {
                "%s/%s" % (k[0], k[1]): v for k, v in table.items()}}, fh, indent=2)
            fh.write("\n")
        print("\nwrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
