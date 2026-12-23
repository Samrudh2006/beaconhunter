#!/usr/bin/env python3
"""How many findings in an analysis file crossed a published line.

The same selection the queue and the exporter use (`analyze.flagged_rows`), so
a count printed here cannot drift from what a ticket or a case import would
pick up.

    python scripts/count_findings.py analysis.json     # prints a number
    cat analysis.json | python scripts/count_findings.py -
"""

from __future__ import annotations

import json
import sys

from beaconhunter import analyze


def count(payload: dict) -> int:
    captures = payload.get("captures") or [payload]
    return sum(len(analyze.flagged_rows(capture)) for capture in captures)


def main(argv: list) -> int:
    path = argv[1] if len(argv) > 1 else "-"
    if path == "-":
        payload = json.load(sys.stdin)
    else:
        with open(path) as fh:
            payload = json.load(fh)
    print(count(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
