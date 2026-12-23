#!/usr/bin/env python3
"""Summarise QUIC and JA3S coverage of the corpus.

The README makes claims about non-TCP traffic: how many QUIC flows the corpus
contains and in how many captures, and how many distinct server fingerprints a
capture yields.  Both are measurements, so they are produced here and
committed in results/quic.json rather than typed into the README by hand.

Usage:
    python scripts/quic_summary.py --captures /tmp/cap/out
"""

from __future__ import annotations

import os as _os
import sys as _sys

# Run as `python scripts/quic_summary.py`, Python puts scripts/ on the path and not the
# repository root, so `import beaconhunter` fails in a clone that has not been
# installed - which is how CI runs it.
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

import argparse
import json
import os
import sys

from beaconhunter import analyze


def find_capture(root: str, filename: str) -> str | None:
    for dirpath, _dirnames, filenames in os.walk(root):
        if filename in filenames:
            return os.path.join(dirpath, filename)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/manifest.json")
    ap.add_argument("--captures", default="/tmp/cap/out")
    ap.add_argument("--out", default="results/quic.json")
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)

    rows = []
    flows = 0
    initial = 0
    captures_with = 0
    versions: dict[str, int] = {}
    servers: list[dict] = []
    ja3s_total = 0
    for entry in manifest["captures"]:
        path = find_capture(args.captures, entry["file"])
        if not path:
            continue
        result = analyze.analyze_capture(path)
        quic = result["quic"]
        flows += quic["flows"]
        initial += quic["initial"]
        if quic["flows"]:
            captures_with += 1
        for version in quic["versions"]:
            versions[version] = versions.get(version, 0) + 1
        for row in quic["by_server"]:
            servers.append({"capture": entry["id"], "server": row["server"],
                            "port": row["server_port"], "version": row["version"],
                            "packet_type": row["packet_type"]})
        ja3s_total += len(result["ja3s"])
        rows.append({
            "id": entry["id"],
            "family": entry.get("family", ""),
            "quic_flows": quic["flows"],
            "quic_initial": quic["initial"],
            "quic_unparsed_udp": quic["unparsed_udp"],
            "ja3s_distinct": len(result["ja3s"]),
            "ja4_distinct": len(result["ja4"]),
            "ja3_distinct": len(result["ja3"]),
            "client_hellos": sum(j["count"] for j in result["ja3"]),
        })
        print("%-34s quic=%2d ja3s=%3d" % (entry["id"], quic["flows"], len(result["ja3s"])), flush=True)

    summary = {
        "captures": rows,
        "totals": {
            "captures_in_corpus": len(rows),
            "captures": captures_with,
            "flows": flows,
            "initial": initial,
            "versions": versions,
            "ja3s_distinct_summed": ja3s_total,
            "ja4_distinct_summed": sum(r["ja4_distinct"] for r in rows),
        },
        "servers": servers,
        "note": ("QUIC handshakes inside Initial packets are encrypted, so these flows carry no "
                 "TLS fingerprint; they are identified by their headers and scored on timing. "
                 "No labelled C2 endpoint in this corpus used QUIC."),
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(summary, fh, indent=1)
        fh.write("\n")
    print("\nQUIC: %d flows (%d initial) in %d of %d captures; JA3S values across the corpus: %d"
          % (flows, initial, captures_with, len(rows), ja3s_total))
    return 0


if __name__ == "__main__":
    sys.exit(main())
