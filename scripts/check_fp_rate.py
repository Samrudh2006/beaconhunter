#!/usr/bin/env python3
"""results/fp_rate.json has to match the results it was measured from.

The rate is a sentence on the page, so it is a figure like any other: recomputed from
the committed per-capture results and refused when it drifts. The measurement itself
lives in scripts/measure_fp_rate.py; this is the guard that stops it being a number
somebody typed once.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("measure_fp_rate",
                                              os.path.join(ROOT, "scripts", "measure_fp_rate.py"))
measure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure)


def main() -> int:
    path = os.path.join(ROOT, "results", "fp_rate.json")
    if not os.path.exists(path):
        print("results/fp_rate.json is missing; run scripts/measure_fp_rate.py")
        return 1
    with open(path) as fh:
        committed = json.load(fh)
    measured = measure.measure()
    # the commit and the date are provenance, not measurement
    skip = ("generated", "commit")
    if ({k: v for k, v in committed.items() if k not in skip}
            != {k: v for k, v in measured.items() if k not in skip}):
        print("results/fp_rate.json no longer matches the results; run scripts/measure_fp_rate.py")
        return 1
    benign, malware = measured["benign"], measured["malware"]
    print("%d finding(s) on %s GB of benign traffic (%.1f per GB); %d false positive(s) on "
          "%s GB of malware captures; %d capture(s) counted"
          % (benign["findings"], benign["gb"], benign["findings_per_gb"],
             malware["false_positives"], malware["gb"], measured["corpus"]["captures"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
