#!/usr/bin/env python3
"""False positives per gigabyte, not just per corpus.

Precision 0.656 answers "of the findings this tool made on these 24 captures, how many
were real". It does not answer the question an analyst actually has, which is how much
noise to expect from a given amount of traffic. That is a rate, and it needs the bytes
on the benign side of the corpus to state.

What this measures, and what it does not:

- the numerator is findings at the published thresholds that are not a labelled C2;
- the denominator is the bytes scanned on captures the corpus labels benign. Three of
  those six are CIC-IDS2017 working-hours prefixes - corporate traffic that carries
  scans and attacks but no C2 endpoint - so this is a rate over "traffic with no
  command and control in it", not over a quiet office network;
- the corpus is 24 captures. A rate from that is a measurement of this corpus, not a
  prediction about someone else's network, and the page says so.

    python3 scripts/measure_fp_rate.py            # write results/fp_rate.json
    python3 scripts/measure_fp_rate.py --check    # exit 1 if the file is stale
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "fp_rate.json")
BEACON_THRESHOLD = 55.0
SESSION_THRESHOLD = 50.0


def load(*parts):
    with open(os.path.join(ROOT, *parts)) as fh:
        return json.load(fh)


def findings(capture):
    rows = [b for b in capture.get("beacons", []) if b.get("score", 0) >= BEACON_THRESHOLD]
    rows += [s for s in capture.get("sessions", []) if s.get("score", 0) >= SESSION_THRESHOLD]
    return rows


def sizes():
    out = {}
    for path in glob.glob(os.path.join(ROOT, "results", "captures", "*.json")):
        with open(path) as fh:
            data = json.load(fh)
        out[os.path.splitext(os.path.basename(path))[0]] = int(data.get("size_bytes") or 0)
    return out


def measure():
    evaluation = load("results", "eval.json")
    by_size = sizes()
    groups = {"benign": {"captures": [], "bytes": 0, "findings": 0, "false_positives": 0},
              "malware": {"captures": [], "bytes": 0, "findings": 0, "false_positives": 0}}
    for capture in evaluation["captures"]:
        kind = capture.get("kind")
        if kind not in groups:
            continue
        rows = findings(capture)
        group = groups[kind]
        group["captures"].append(capture["id"])
        group["bytes"] += by_size.get(capture["id"], 0)
        group["findings"] += len(rows)
        group["false_positives"] += sum(1 for row in rows if not row.get("is_c2"))
    for group in groups.values():
        gb = group["bytes"] / 1e9
        group["gb"] = round(gb, 3)
        group["findings_per_gb"] = round(group["findings"] / gb, 1) if gb else None
        group["false_positives_per_gb"] = (round(group["false_positives"] / gb, 1)
                                           if gb else None)
        group["captures"] = sorted(group["captures"])
        group["capture_count"] = len(group["captures"])
    benign = groups["benign"]
    return {
        # which code and which day produced this rate: it is quoted on the page and in
        # the README, and a rate with no commit on it cannot be told from a stale one.
        "commit": _git_commit(),
        "generated": time.strftime("%Y-%m-%d"),
        "thresholds": {"beacon": BEACON_THRESHOLD, "session": SESSION_THRESHOLD},
        "benign": benign,
        "malware": groups["malware"],
        "corpus": {"bytes": benign["bytes"] + groups["malware"]["bytes"],
                   "captures": benign["capture_count"] + groups["malware"]["capture_count"]},
        "note": ("The benign side is traffic with no labelled command and control in it, "
                 "not a quiet office network: three of the six captures are CIC-IDS2017 "
                 "working-hours prefixes, which carry scans and attacks. A rate from 24 "
                 "captures is a measurement of this corpus, not a prediction about another "
                 "network. The DNS-tunnel capture is not counted here: it belongs to the "
                 "other detector."),
    }


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if the committed file is stale")
    args = ap.parse_args()
    measured = measure()
    if args.check:
        if not os.path.exists(OUT):
            print("results/fp_rate.json is missing; run scripts/measure_fp_rate.py")
            return 1
        with open(OUT) as fh:
            committed = json.load(fh)
        if ({k: v for k, v in committed.items() if k not in ("generated", "commit")}
                != {k: v for k, v in measured.items() if k not in ("generated", "commit")}):
            print("results/fp_rate.json no longer matches the results; re-run this script")
            return 1
        print("false-positive rate: %d findings on %s GB of benign traffic, %.1f per GB"
              % (measured["benign"]["findings"], measured["benign"]["gb"],
                 measured["benign"]["findings_per_gb"]))
        return 0
    with open(OUT, "w") as fh:
        json.dump(measured, fh, indent=1)
        fh.write("\n")
    print("wrote results/fp_rate.json: %d findings on %s GB of benign traffic (%.1f per GB), "
          "%d false positives on %s GB of malware captures"
          % (measured["benign"]["findings"], measured["benign"]["gb"],
             measured["benign"]["findings_per_gb"], measured["malware"]["false_positives"],
             measured["malware"]["gb"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
