#!/usr/bin/env python3
"""This repository lands with its own copy of the fleet's landing script, and the copy is checked.

`scripts/push.sh` is byte-identical to the canonical file in soc-suite at `tools/push.sh`, whose
sha256 is recorded below. The point is that a clone can land itself: a landing path that calls a
file outside the repository dies after its gate has already passed when the box is rebuilt, and
nobody is told. This repository's path named a wrapper outside its tree until 2027-01-02, and that
wrapper no longer existed.

Drift is a red rather than a surprise. A change to the shared script is a fleet change: it includes
bumping this constant in every repository, and soc-suite has a scheduled report that names the ones
that were missed. That report is deliberately not part of the hub's publish gate - a repository
being behind on push.sh is not a reason to stop publishing.
"""
from __future__ import annotations

import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPY = os.path.join(ROOT, "scripts", "push.sh")

# sha256 of soc-suite's tools/push.sh, which is the record of the fleet's landing script.
CANONICAL_SHA256 = "34a3020c220cbf4508e944140e7d1c224094bb2bf3ecf14f9fefa612c6df1b11"


def main() -> int:
    try:
        with open(COPY, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    except OSError as exc:
        print("PROBLEM scripts/push.sh is not readable: %s" % exc)
        return 1
    if digest != CANONICAL_SHA256:
        print("PROBLEM scripts/push.sh hashes to %s, not to the canonical %s in soc-suite's "
              "tools/push.sh: a copy that has drifted lands differently from every other "
              "repository, and the difference is invisible until a landing behaves unlike the rest"
              % (digest[:16], CANONICAL_SHA256[:16]))
        return 1
    print("ok    scripts/push.sh is the canonical landing script (%s)" % digest[:16])
    return 0


if __name__ == "__main__":
    sys.exit(main())
