#!/usr/bin/env python3
"""The archive cap never reaches a score a held-out threshold can see.

results/eval.json carries a bounded list of candidates per capture, because the
whole candidate population of a busy capture is thousands of rows and nothing reads
them. The held-out replay in scripts/holdout.py reads that list, so if the bound ever
cut into the scores a threshold can reach, the held-out figures would be a measurement
of the cap: an endpoint scoring above the threshold but ranked below the cut would be
reported as a miss the detector never had a chance at.

That is a checkable question, not a caveat to write on the page. The replay scans
thresholds from the lowest one in holdout.py upward; every candidate at or above that
lowest threshold is visible only if a capture holds fewer of them than the cap. So for
every capture, for both detectors, count the candidates at or above the lowest scanned
threshold and require the count to be under the cap.

    python3 scripts/check_candidate_cap.py

The two caps come from beaconhunter.evaluate and the lowest threshold from
scripts/holdout.py, so this file keeps no copy of any of the three numbers.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from beaconhunter.evaluate import (  # noqa: E402
    BEACON_ARCHIVE_CAP,
    SESSION_ARCHIVE_CAP,
)
import holdout  # noqa: E402

EVAL = os.path.join(ROOT, "results", "eval.json")

DETECTORS = (
    ("beacons", BEACON_ARCHIVE_CAP),
    ("sessions", SESSION_ARCHIVE_CAP),
)


def main() -> int:
    with open(EVAL, encoding="utf-8") as fh:
        data = json.load(fh)
    captures = data.get("captures") or []
    lowest = min(holdout.THRESHOLDS)
    problems = []
    examined = 0
    for detector, cap in DETECTORS:
        worst = ("", 0)
        for capture in captures:
            rows = capture.get(detector) or []
            examined += 1
            at_or_above = sum(1 for row in rows if row.get("score", 0) >= lowest)
            if at_or_above >= cap:
                problems.append(
                    "%s: %d candidate(s) score at or above %d, and the archive keeps %d, "
                    "so the replay cannot see the rest"
                    % (capture.get("id"), at_or_above, lowest, cap))
            if at_or_above > worst[1]:
                worst = (capture.get("id") or "", at_or_above)
        print("%-9s lowest scanned threshold %d, cap %d, worst capture %s with %d"
              % (detector, lowest, cap, worst[0] or "-", worst[1]))
    if problems:
        for line in problems:
            print("FAIL " + line)
        print("%d capture-detector pair(s) examined, %d over the cap"
              % (examined, len(problems)))
        return 1
    print("ok   %d capture-detector pair(s) examined, every one under its cap: no score a "
          "held-out threshold can reach is cut off" % examined)
    return 0


if __name__ == "__main__":
    sys.exit(main())
