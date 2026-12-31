#!/usr/bin/env python3
"""The published evaluation names the engine bytes that produced it, and they are still the tree's.

The headline numbers on the page - precision 0.656, recall 0.955, 21 of 22 endpoints - come
from `results/eval.json`. Until this guard existed that file recorded the corpus manifest and
nothing about the code: a change to a detector would have left the published figure describing
an engine that no longer exists, and every page that quotes it would have kept quoting it. The
throughput figure had exactly that fault and sat fifteen commits behind the code it measured.

So the evaluation carries a digest of the engine modules and this refuses when the tree no
longer matches it. The digest is over the modules' bytes and needs no git, so a copy of the
tree is enough to decide - which is also why the fault can be planted in a copy.

    python3 scripts/check_eval_freshness.py

Exit 0 when the evaluation names the engine it came from and that is still this tree's, 1 when
it does not, 3 when there is no evaluation to read.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import provenance  # noqa: E402  (the same digest the CLI records)


def main() -> int:
    path = os.path.join(ROOT, "results", "eval.json")
    if not os.path.exists(path):
        print("cannot decide: there is no results/eval.json in %s" % ROOT, file=sys.stderr)
        return 3
    with open(path, encoding="utf-8") as handle:
        evaluated = json.load(handle)
    named = (evaluated.get("provenance") or {}).get("engine_digest", "")
    if not named:
        print("FAIL results/eval.json does not name the engine that produced it: no "
              "provenance.engine_digest. Re-run python -m beaconhunter eval --captures <dir>.")
        return 1
    now = provenance.engine_digest(ROOT)
    if named != now:
        print("FAIL results/eval.json was measured on engine %s, and this tree is %s: the "
              "published precision and recall describe code that is no longer here. Re-run "
              "python -m beaconhunter eval --captures <dir> and republish the figures."
              % (named[:12], now[:12]))
        return 1
    print("ok   the published evaluation names engine %s (commit %s, measured %s), and every "
          "engine module still hashes to it"
          % (named[:12], (evaluated.get("provenance") or {}).get("commit", "?"),
             (evaluated.get("provenance") or {}).get("measured_at", "?")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
