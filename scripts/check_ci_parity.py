#!/usr/bin/env python3
"""The checks CI runs must be the checks a local run runs.

The failure this exists for: on commit c735858 the detection job went red at
`python scripts/stamp_facts.py --check` while `scripts/check_all.py` on the same
commit printed "20 guards, all pass". Nothing was lying - `check_all` enumerates
guards by filename (`check_*.py`, and `render_*.py` that answer `--check`), and
`stamp_facts.py` is named for what it builds, not what it checks, so it was never
in the set. A local green therefore meant less than the CI job it was standing in
for, which is the same shape as a skip that reads as a pass.

So this reads every workflow, takes each `python scripts/<name>.py ...` line that
is a check - a `--check` flag, or a script whose name starts with `check_` - and
requires `check_all` to run it. A check that genuinely cannot run here (it needs a
package this environment does not have) has to be declared below with the reason,
and the declaration is itself tested: once the package is installed, the excuse
goes stale and this guard says so.

    python3 scripts/check_ci_parity.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402  (needs the path above)

CALL = re.compile(r"python3?\s+scripts/([A-Za-z0-9_]+\.py)([^\n]*)")

# Checks CI runs that this environment cannot: the script is honest about not
# being able to validate and exits non-zero, so running it here would be a red
# build on every machine without the package. Each entry says why, and the
# reason is checked below - an excuse that no longer holds is a failure.
# The runner itself: tests.yml invokes it to run the whole suite with a profile, and it is
# not a guard that check_all can run - it is check_all. Named here rather than special-cased
# in the matcher so the exception is visible.
RUNNER = "check_all.py"

DECLARED = {
    "build_sbom.py": ("cyclonedx", "validates the SBOM with cyclonedx-python-lib, which CI installs"),
}


def ci_checks() -> dict:
    """{script name: the workflow line it comes from} for every check CI runs."""
    found = {}
    for path in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml"))):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                match = CALL.search(line)
                if not match:
                    continue
                name, rest = match.group(1), match.group(2)
                if name == RUNNER:
                    continue          # the runner is not a guard; it runs them
                if "--check" in rest or name.startswith("check_"):
                    found.setdefault(name, os.path.basename(path))
    return found


def main() -> int:
    local = {os.path.basename(path) for path, _ in check_all.guards()}
    problems = []
    checked = 0
    for name, workflow in sorted(ci_checks().items()):
        if name in local:
            checked += 1
            continue
        if name in DECLARED:
            module, why = DECLARED[name]
            try:
                __import__(module)
            except ImportError:
                checked += 1
                continue
            problems.append("%s is declared as unable to run here (%s), but %s imports now: "
                            "run it from check_all.py and drop the declaration"
                            % (name, why, module))
            continue
        problems.append("%s runs in %s but not in scripts/check_all.py, so a local green is "
                        "narrower than the CI job" % (name, workflow))
    if problems:
        for line in problems:
            print("PROBLEM " + line, file=sys.stderr)
        return 1
    if checked == 0:
        # A checkout with no workflows would otherwise read as perfect parity, and the count it
        # printed was negative: checked - len(DECLARED) with nothing checked. A comparison that
        # examined nothing is not a comparison, and it must not print a success line.
        print("FAIL the comparison examined nothing: no workflow step running a check was found, "
              "so there was nothing to compare and this guard has not passed", file=sys.stderr)
        return 1
    print("every check the workflows run is a check a local run runs (%d checked, %d declared "
          "unable to run here)" % (checked - len(DECLARED), len(DECLARED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
