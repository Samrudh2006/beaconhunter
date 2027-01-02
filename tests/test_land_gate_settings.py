"""The landing gate's own two settings, checked rather than trusted.

1. scripts/land.json's push command must name an interpreter that can run scripts/push.sh.
   It said `sh` on 2027-01-02, and this box's sh is dash: push.sh died at line 59 on
   `set: Illegal option -o pipefail` before staging anything, so the landing gate's push step
   could not run at all. The assertion is on the interpreter the file names, because that is
   the thing that was wrong.
2. A selftest that finds a planted fault already in the tree must refuse (exit 3) rather than
   plant a second one on top of it - a killed run leaves the fault behind, and the next gate
   then fails on the planted fault rather than on the code.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = os.path.join(ROOT, "scripts", "land.json")
BREAK = os.path.join(ROOT, "tests", "test_land_selftest_break.py")


def test_the_push_command_names_an_interpreter_that_can_run_push_sh():
    with open(SETTINGS, encoding="utf-8") as handle:
        push = json.load(handle)["push"]
    assert os.path.basename(push[0]) in ("bash", "sh") or push[0].endswith("bash"), push
    assert os.path.basename(push[0]) == "bash", (
        "the push command runs %r; scripts/push.sh uses `set -o pipefail`, which dash does not "
        "have, so the landing gate cannot push on a box whose sh is dash" % (push[0],))
    assert any(part.endswith("push.sh") for part in push), push


def test_a_leftover_planted_fault_makes_the_selftest_refuse():
    with open(BREAK, "w", encoding="utf-8") as handle:
        handle.write('"""leftover planted fault; this test removes it"""\n')
    try:
        done = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "land_selftest.py")],
                              cwd=ROOT, capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(BREAK)
    assert done.returncode == 3, (done.returncode, done.stdout[-800:], done.stderr[-800:])
    assert "cannot decide" in (done.stdout + done.stderr)
