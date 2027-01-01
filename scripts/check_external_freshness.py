#!/usr/bin/env python3
"""results/external.json was measured by the engine this tree contains.

The external rows are the captures the corpus never saw, and the pages state their figures the
same way they state the corpus ones. A row records the commit it was measured on, which says
where but not what: an engine change moves the numbers without touching that field, and the
pages then quote a measurement of code that is no longer here. This compares the digest of the
engine modules recorded in each row against the modules in this tree, so a change that was not
re-measured is a red build rather than a stale claim.

    python3 scripts/check_external_freshness.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import provenance  # noqa: E402  (the same digest the CLI records)

PATH = os.path.join(ROOT, "results", "external.json")


def main() -> int:
    if not os.path.exists(PATH):
        print("cannot decide: there is no results/external.json in %s" % ROOT, file=sys.stderr)
        return 3
    with open(PATH, encoding="utf-8") as fh:
        rows = json.load(fh)
    if not rows:
        print("FAIL results/external.json is empty: the external checks have no rows", file=sys.stderr)
        return 1
    now = provenance.engine_digest(ROOT)
    missing = [r.get("id", "?") for r in rows if not r.get("engine_digest")]
    if missing:
        print("FAIL %d external row(s) name no engine digest (%s): re-run "
              "scripts/external_check.py --out results/external.json"
              % (len(missing), ", ".join(missing[:4])), file=sys.stderr)
        return 1
    stale = [r for r in rows if r["engine_digest"] != now]
    if stale:
        print("FAIL %d of %d external row(s) were measured on engine %s and this tree is %s "
              "(%s): re-run scripts/external_check.py --out results/external.json"
              % (len(stale), len(rows), stale[0]["engine_digest"][:12], now[:12],
                 ", ".join(r.get("id", "?") for r in stale[:3])), file=sys.stderr)
        return 1
    print("ok   %d external row(s) were measured by engine %s (%d of %d published labels found)"
          % (len(rows), now[:12], sum(r["found"] for r in rows), sum(r["labelled"] for r in rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
