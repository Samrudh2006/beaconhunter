#!/usr/bin/env python3
"""What the beacon path misses, endpoint by endpoint, before any rule is written for it.

The published beacon-alone row reads recall 0.455, and a row like that invites a rule: something
for the C2 the beacon detector cannot see. The honest first step is not the rule, it is the
population - which labelled endpoints the beacon path misses, what the session detector says about
each of them, and whether the shape a rule would target is present in this corpus at all. A rule
written for a shape no capture contains cannot be measured, and the measurement is the thing that
says so before the code exists.

Two numbers come out of it, and they are different numbers:

  * the misses the beacon path has, split by whether the session detector covers them. A miss the
    session detector covers is the split the page already publishes; a miss neither detector covers
    is the only kind a new rule could be measured against.
  * how many labelled endpoints the capture reached with a single session. That is the population a
    "single-session C2" rule would be about, and it is counted here rather than assumed.

    python3 scripts/measure_beacon_misses.py --write
    python3 scripts/measure_beacon_misses.py --check

Reads the committed per-capture results, so it needs no capture files and no engine run.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter.analyze import FLAG_THRESHOLD, SESSION_FLAG_THRESHOLD  # noqa: E402

OUT = os.path.join(ROOT, "results", "beacon_misses.json")


def rows() -> list:
    with open(os.path.join(ROOT, "data", "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "results", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            capture = json.load(fh)
        label = next((c for c in manifest["captures"] if c["id"] == capture["id"]), None)
        if label is None:
            continue
        beacons = capture.get("beacons") or []
        sessions = capture.get("sessions") or []
        for c2 in label.get("c2") or []:
            ip, port = c2["ip"], c2.get("port")

            def same(row):
                return row.get("server") == ip and (port is None or row.get("server_port") == port)

            mine_beacons = [b for b in beacons if same(b)]
            mine_sessions = [s for s in sessions if s.get("server") == ip]
            best_beacon = max((b.get("score") or 0) for b in mine_beacons) if mine_beacons else 0.0
            best_session = max((s.get("score") or 0) for s in mine_sessions) if mine_sessions else 0.0
            out.append({
                "capture": capture["id"],
                "kind": capture.get("kind"),
                "family": capture.get("family"),
                "endpoint": "%s:%s" % (ip, port if port is not None else "*"),
                "beacon_candidates": len(mine_beacons),
                "beacon_best": round(best_beacon, 1),
                "beacon_caught": best_beacon >= FLAG_THRESHOLD,
                "session_candidates": len(mine_sessions),
                "session_best": round(best_session, 1),
                "session_caught": best_session >= SESSION_FLAG_THRESHOLD,
                # The population a single-session rule would be about: the capture reached this
                # labelled endpoint in exactly one session, so there is no rhythm to score.
                "single_session": len(mine_sessions) == 1,
                "packets_in_sessions": sum(s.get("packets") or 0 for s in mine_sessions),
                "bytes_in_sessions": sum(s.get("bytes") or 0 for s in mine_sessions),
            })
    return out


def measured() -> dict:
    endpoints = rows()
    missed = [r for r in endpoints if not r["beacon_caught"]]
    return {
        "measured_on": "%d labelled endpoints across %d committed captures"
                       % (len(endpoints), len(glob.glob(os.path.join(ROOT, "results", "captures",
                                                                     "*.json")))),
        "thresholds": {"beacon": FLAG_THRESHOLD, "session": SESSION_FLAG_THRESHOLD},
        "labelled_endpoints": len(endpoints),
        "beacon_caught": sum(1 for r in endpoints if r["beacon_caught"]),
        "beacon_missed": len(missed),
        "missed_and_session_caught": sum(1 for r in missed if r["session_caught"]),
        "missed_by_both": sum(1 for r in missed if not r["session_caught"]),
        "single_session_endpoints": sum(1 for r in endpoints if r["single_session"]),
        "single_session_missed_by_beacon": sum(1 for r in endpoints
                                               if r["single_session"] and not r["beacon_caught"]),
        "single_session_missed_by_both": sum(1 for r in endpoints
                                             if r["single_session"] and not r["beacon_caught"]
                                             and not r["session_caught"]),
        "endpoints": endpoints,
    }


def main(argv: list) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if not (args.write or args.check):
        ap.error("pass --write or --check")
    data = measured()
    if args.write:
        with open(OUT, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
            fh.write("\n")
        print("wrote results/beacon_misses.json: %d labelled endpoint(s), beacon catches %d, misses "
              "%d (%d covered by the session detector, %d by neither); %d single-session endpoint(s)"
              % (data["labelled_endpoints"], data["beacon_caught"], data["beacon_missed"],
                 data["missed_and_session_caught"], data["missed_by_both"],
                 data["single_session_endpoints"]))
        return 0
    with open(OUT, encoding="utf-8") as fh:
        stored = json.load(fh)
    if stored != data:
        print("results/beacon_misses.json is stale; run scripts/measure_beacon_misses.py --write")
        return 1
    print("ok   results/beacon_misses.json matches a fresh read of %s" % stored["measured_on"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
