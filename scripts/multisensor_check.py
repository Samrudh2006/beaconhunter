#!/usr/bin/env python3
"""What multi-sensor merging does when one sensor's traffic is split in two.

A network has several sensors and the same destination is often contacted from
hosts on different segments. This measures the mechanical part honestly: take
one capture, split its conversations between two sensors by a hash of the
address pair (the way two paths through a network divide traffic), analyse each
half as its own sensor, merge the findings, and compare the merged endpoint set
with the single-sensor result.

What that measures: whether merging recovers what the split cost. Each sensor
sees only half the check-ins to a destination, so a timing detector sees a
shorter series and can score it lower - which is a real consequence of
distributed sensing, not an artefact.

    python scripts/multisensor_check.py --captures /tmp/bh-captures
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import tempfile
import time
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import aggregate, analyze, asn, evaluate, pcap  # noqa: E402

BEACON = analyze.FLAG_THRESHOLD
SESSION = analyze.SESSION_FLAG_THRESHOLD


def split_capture(path: str, out_dir: str) -> tuple[str, str]:
    """Write two captures, each holding one side of a flow-hash split."""
    name = os.path.basename(path)
    left = os.path.join(out_dir, "a-" + name)
    right = os.path.join(out_dir, "b-" + name)
    handles = {0: open(left, "wb"), 1: open(right, "wb")}
    try:
        first = True
        linktype = pcap.LINKTYPE_ETHERNET
        for record in pcap.iter_records(path):
            if first:
                linktype = record.linktype
                header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
                for handle in handles.values():
                    handle.write(header)
                first = False
            # Hash the address pair in a fixed order so both directions of a
            # conversation land on the same sensor: a split that separates the
            # two directions is not two sensors, it is two halves of every
            # session, and no detector can score that.
            addresses = record.data[26:34] if len(record.data) > 34 else record.data
            side = zlib.crc32(b"".join(sorted([addresses[:4], addresses[4:8]]))) % 2
            sec = int(record.ts)
            frac = int(round((record.ts - sec) * 1e6))
            handles[side].write(struct.pack("<IIII", sec, frac, len(record.data),
                                            len(record.data)) + record.data)
    finally:
        for handle in handles.values():
            handle.close()
    return left, right


def endpoints(result: dict) -> set:
    found = {(b["server"], b["server_port"]) for b in result["beacons"] if b["score"] >= BEACON}
    found |= {(s["server"], s["server_port"]) for s in result["sessions"] if s["score"] >= SESSION}
    return found


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "multisensor.json"))
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(args.popular)
    asn_lookup = asn.load(args.asn)
    scratch = tempfile.mkdtemp(prefix="bh-split-")

    rows = []
    totals = {"captures": 0, "endpoints_single": 0, "endpoints_merged": 0,
              "lost": 0, "gained": 0, "corroborated": 0}
    for entry in manifest["captures"]:
        path = evaluate.find_capture(args.captures, entry["file"])
        if not path or os.path.getsize(path) > 60_000_000:
            continue
        single = analyze.analyze_capture(path, popular_domains=popular,
                                         asn_lookup=asn_lookup, min_score=0.0)
        before = endpoints(single)
        left, right = split_capture(path, scratch)
        halves = []
        for label, half in (("a", left), ("b", right)):
            result = analyze.analyze_capture(half, popular_domains=popular,
                                             asn_lookup=asn_lookup, min_score=0.0)
            findings = [b for b in result["beacons"] if b["score"] >= BEACON]
            findings += [s for s in result["sessions"] if s["score"] >= SESSION]
            halves.append({"sensor": "%s-%s" % (entry["id"], label), "findings": findings})
        merged = aggregate.merge(halves)
        after = {(row["server"], row["server_port"]) for row in merged["findings"]}
        lost = before - after
        gained = after - before
        totals["captures"] += 1
        totals["endpoints_single"] += len(before)
        totals["endpoints_merged"] += len(after)
        totals["lost"] += len(lost)
        totals["gained"] += len(gained)
        totals["corroborated"] += merged["corroborated"]
        rows.append({"id": entry["id"], "single": sorted("%s:%d" % e for e in before),
                     "merged": sorted("%s:%d" % e for e in after),
                     "lost": sorted("%s:%d" % e for e in lost),
                     "gained": sorted("%s:%d" % e for e in gained),
                     "corroborated": merged["corroborated"]})

    payload = {
        "generated": time.strftime("%Y-%m-%d"),
        "method": ("each capture split between two sensors by a CRC32 of the address pair, "
                   "each half analysed separately, findings merged"),
        "totals": totals,
        "captures": rows,
        "note": ("The split divides each destination's check-ins between the two sensors, so a "
                 "timing detector sees a shorter series on each. What this measures is whether "
                 "merging recovers the endpoint set the single sensor found - not how a real "
                 "multi-sensor deployment would score."),
    }
    with open(args.out, "w") as fh:
        json.dump(payload, fh, indent=1)
    print("%d captures: %d endpoints from one sensor, %d after splitting into two and merging "
          "(%d lost, %d gained, %d corroborated)"
          % (totals["captures"], totals["endpoints_single"], totals["endpoints_merged"],
             totals["lost"], totals["gained"], totals["corroborated"]))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
