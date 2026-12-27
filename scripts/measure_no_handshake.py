"""Measure what the engine can and cannot see when a capture carries no handshakes.

The engine builds sessions from TCP handshake evidence: a flow with fewer than
six packets, or one where the server never answered, is skipped before scoring.
That is deliberate - a refused connection is a scan, not a check-in - but it has
a consequence worth stating rather than discovering: a capture that starts
mid-stream, is trimmed, or was reassembled into flows carries no session
boundaries, every check-in stays a one-packet flow, and the ranking comes back
empty. Nothing in the output says the sessions were never visible.

These three captures are constructed fixtures, not corpus traffic. They are the
same sixty-five check-ins to 185.14.92.102:443, sixty seconds apart with 0.8
percent jitter and constant 240-byte payloads, in three shapes:

  beacon-no-handshake.pcap     a fresh ephemeral port per check-in, no SYN, no
                               SYN-ACK, no teardown - what a mid-stream or
                               reassembled capture looks like
  beacon-fixed-port.pcap       the same packets, one reused source port, so the
                               flow table sees a single flow
  beacon-with-handshake.pcap   a fresh ephemeral port per check-in, with a real
                               handshake and teardown, which is what a capture
                               taken from the start of the connection looks like

    python3 scripts/measure_no_handshake.py
    python3 scripts/measure_no_handshake.py --out results/no_handshake.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")
CAPTURES = [
    ("beacon-no-handshake.pcap", "no handshakes, a fresh port per check-in - a mid-stream or reassembled capture"),
    ("beacon-fixed-port.pcap", "no handshakes, one reused source port"),
    ("beacon-with-handshake.pcap", "handshake and teardown per check-in, a fresh port every time"),
]


def measure() -> dict:
    rows = []
    for name, description in CAPTURES:
        path = os.path.join(FIXTURES, name)
        if not os.path.exists(path):
            rows.append({"capture": name, "description": description, "missing": True})
            continue
        result = analyze.analyze_capture(path, min_score=45.0)
        top = result["beacons"][0] if result.get("beacons") else {}
        rows.append({
            "capture": name,
            "description": description,
            "packets": result["packets_parsed"],
            "flows": result["flows"],
            "flagged_beacons": result["flagged_beacons"],
            "flagged_sessions": result["flagged_sessions"],
            "top_score": top.get("score"),
            "top_method": top.get("method"),
            "top_events": top.get("events"),
            "top_interval_median": top.get("interval_median"),
            "sessions_built": bool(result.get("beacons") or result.get("sessions")),
        })
    return {
        "what": "the same sixty-five check-ins in three capture shapes",
        "why": ("the engine skips a TCP flow with fewer than six packets or no server timestamp, so a capture with no handshakes "
                "never forms sessions and every check-in stays a one-packet flow. The ranking is empty and nothing in the output "
                "says the sessions were never visible."),
        "fixtures_are": "constructed fixtures, not corpus traffic",
        "captures": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "no_handshake.json"))
    args = ap.parse_args()
    report = measure()
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")
    for row in report["captures"]:
        if row.get("missing"):
            print("%-28s MISSING" % row["capture"])
            continue
        print("%-28s %4d packets %4d flows  flagged %d  top %s (%s, %s events, %s s)"
              % (row["capture"], row["packets"], row["flows"], row["flagged_beacons"],
                 row["top_score"], row["top_method"], row["top_events"], row["top_interval_median"]))
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
