#!/usr/bin/env python3
"""What the direction test is worth to the bare-IP download hosts it keeps out.

The README's limit says two bare-IP download hosts reach 45 against the session cutoff of 50,
and that the direction test is what keeps them out. That sentence named a counterfactual
nothing measured - `results/session_features.json` varies the shape term instead - so this
measures it directly, from the committed results, and writes the number down.

    python3 scripts/measure_direction_margin.py

For every session row in results/captures/ that is addressed by IP literal, is download-shaped
(the client sends less than half of what it receives) and sits below the cutoff, it records the
score, whether the direction term was earned, and what the score would be if it had been. The
term's weight is not typed here: it is measured by scoring the same session twice with and
without the bytes it depends on, so a change to the detector moves this file rather than
silently invalidating it.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from beaconhunter import session

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TERM = "addressed by IP and sent at least half the bytes"
FLAG = 50.0


def term_weight() -> float:
    """The NET points of sending half the bytes, measured by scoring one session twice.

    It is net rather than gross because the same change flips a second term: a host that sent
    half the session stops earning "server pushes much more data than the client sends". The
    gross value of the direction term on its own is read off a committed row that earned it,
    in `gross_direction_points`.
    """
    base = dict(port=443, proto=6, payload=b"", server_payload=b"", tls_hello_seen=True,
                sni=None, ja3_blocklisted=False, duration=200.0, packets=100,
                server_bytes=1000, client_sizes=[100], destination_flow_count=1,
                destination_ports=1, common_ports={443}, client_payload_bytes_after_1s=0)
    without = session.score_session(client_bytes=100, **base)
    with_it = session.score_session(client_bytes=900, **base)
    return float(with_it.score - without.score)


def gross_direction_points():
    """The direction term's own value, as a committed result that earned it recorded it."""
    for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh) or {}
        for row in data.get("sessions") or []:
            value = (row.get("components") or {}).get(TERM)
            if value is not None:
                return float(value)
    return None


def rows():
    found = []
    for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh) or {}
        for row in data.get("sessions") or []:
            if TERM in (row.get("components") or {}):
                continue
            if row.get("sni"):
                continue                      # named its destination: not addressed by IP
            if (row.get("client_bytes") or 0) >= 0.5 * (row.get("server_bytes") or 0):
                continue                      # sent at least half: the term would be earned
            if row.get("score", 0) >= FLAG:
                continue
            found.append({
                "capture": os.path.basename(path)[:-5],
                "server": row["server"],
                "port": row.get("server_port"),
                "score": row.get("score"),
                "client_bytes": row.get("client_bytes"),
                "server_bytes": row.get("server_bytes"),
                "packets": row.get("packets"),
            })
    return found


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write results/direction_margin.json")
    ap.add_argument("--check", action="store_true",
                    help="write nothing and exit 1 when the committed file is not what this "
                         "would write; the sweep runs this form")
    args = ap.parse_args()

    weight = term_weight()
    gross = gross_direction_points()
    found = rows()
    for row in found:
        row["score_if_direction_earned"] = round(row["score"] + weight, 1)
    hosts = sorted({row["server"] for row in found})
    body = {
        "generated_by": "scripts/measure_direction_margin.py",
        "flag_threshold": FLAG,
        "direction_term": TERM,
        "net_points_if_direction_earned": weight,
        "gross_direction_points": gross,
        "hosts": hosts,
        "rows": found,
        "note": ("A bare-IP download host that also sent at least half the session's bytes would "
                 "earn the direction term and stop earning the download term; the column says "
                 "what it would score, and the two point values are both recorded so the net "
                 "figure can be reconciled with the code."),
    }
    text = json.dumps(body, indent=1, sort_keys=True) + "\n"
    if args.check:
        path = os.path.join(ROOT, "results", "direction_margin.json")
        try:
            with open(path, encoding="utf-8") as fh:
                committed = fh.read()
        except OSError:
            print("FAIL results/direction_margin.json is missing, so the limit it backs cannot be "
                  "checked: run python3 scripts/measure_direction_margin.py --write")
            return 1
        if committed != text:
            print("FAIL results/direction_margin.json is not what this script produces from the "
                  "committed results: run python3 scripts/measure_direction_margin.py --write")
            return 1
        print("results/direction_margin.json matches the committed results (%d row(s), %d host(s))"
              % (len(found), len(hosts)))
        return 0
    if args.write:
        with open(os.path.join(ROOT, "results", "direction_margin.json"), "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote results/direction_margin.json: %d row(s), %d host(s), term worth %.0f points"
              % (len(found), len(hosts), weight))
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
