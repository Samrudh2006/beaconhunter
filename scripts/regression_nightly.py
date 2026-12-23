#!/usr/bin/env python3
"""Compare a fresh evaluation against the committed one and fail on a drop.

The unit tests check the detectors on shapes built by hand; the gate checks the
committed result files. Neither notices a detector that gets worse on the real
corpus. This runs the comparison the nightly job needs: a freshly computed
eval.json against the committed one, per detector, failing when precision or
recall drops and reporting every movement either way.

    python scripts/regression_nightly.py --fresh /tmp/nightly/eval.json
    python scripts/regression_nightly.py --fresh ... --subset data/nightly-subset.json

A subset run says so in its output and compares only the captures in the
subset, because comparing a subset's numbers against the full corpus's would be
a false alarm or a false pass, and both are worse than no nightly job.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _row(evaluation: dict, detector: str) -> dict:
    if detector == "beacons":
        return next(r for r in evaluation["thresholds"] if r["threshold"] == 55)
    if detector == "sessions":
        return evaluation["sessions"]
    if detector == "combined":
        return evaluation["combined"]
    raise KeyError(detector)


def compare(fresh: dict, baseline: dict, detectors=("beacons", "sessions", "combined")) -> dict:
    """Movement per detector, and whether any of it is a regression."""
    movements = []
    regressions = []
    for detector in detectors:
        now, was = _row(fresh, detector), _row(baseline, detector)
        row = {
            "detector": detector,
            "precision_before": was["precision"], "precision_after": now["precision"],
            "recall_before": was["recall"], "recall_after": now["recall"],
            "tp_before": was["tp"], "tp_after": now["tp"],
            "fp_before": was["fp"], "fp_after": now["fp"],
        }
        if now["precision"] < was["precision"]:
            row["regression"] = "precision fell from %.3f to %.3f" % (was["precision"],
                                                                     now["precision"])
        elif now["recall"] < was["recall"]:
            row["regression"] = "recall fell from %.3f to %.3f" % (was["recall"], now["recall"])
        if "regression" in row:
            regressions.append(row)
        movements.append(row)
    return {"movements": movements, "regressions": regressions,
            "ok": not regressions}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fresh", required=True, help="eval.json from this run")
    ap.add_argument("--baseline", default=os.path.join(ROOT, "results", "eval.json"))
    ap.add_argument("--subset", help="JSON listing capture ids this run covered")
    ap.add_argument("--out", help="write the comparison here as JSON")
    args = ap.parse_args()

    with open(args.fresh) as fh:
        fresh = json.load(fh)
    with open(args.baseline) as fh:
        baseline = json.load(fh)

    subset = None
    if args.subset:
        with open(args.subset) as fh:
            subset = json.load(fh)
        ids = set(subset.get("captures", []))
        fresh = {**fresh, "captures": [c for c in fresh["captures"] if c["id"] in ids]}
        print("subset run: %d of the corpus's captures (%s)"
              % (len(ids), subset.get("note", "no note")))

    result = compare(fresh, baseline)
    result["subset"] = subset
    for row in result["movements"]:
        print("%-9s precision %.3f -> %.3f  recall %.3f -> %.3f  (TP %d -> %d, FP %d -> %d)"
              % (row["detector"], row["precision_before"], row["precision_after"],
                 row["recall_before"], row["recall_after"],
                 row["tp_before"], row["tp_after"], row["fp_before"], row["fp_after"]))
    if args.out:
        with open(args.out, "w") as fh:
            json.dump(result, fh, indent=1)
    if not result["ok"]:
        for row in result["regressions"]:
            print("regression in %s: %s" % (row["detector"], row["regression"]), file=sys.stderr)
        return 1
    print("no detector moved down")
    return 0


if __name__ == "__main__":
    sys.exit(main())
