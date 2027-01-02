#!/usr/bin/env python3
"""Prove this lane's landing gate can refuse, in the three shapes that matter.

A gate nobody has seen refuse is a gate nobody knows works. This plants each fault, runs
scripts/land.py --dry-run, and requires the refusal - then removes the fault in a finally.

  1. a failing test must stop the landing, and the refusal must name "the test suite", not a
     word from the middle of a sentence;
  2. a guard that prints "cannot decide" and exits 3 must stop it, and the refusal must name
     that guard. **Cannot-decide is a refusal at a landing gate**: a guard that could not run
     has not passed, and a lane that wants to land anyway declares it by name in
     scripts/land_skip.json with a reason;
  3. with --full, a guard declared browser-dependent must exit 3 when the browser is hidden from
     PATH. A browser guard that passes with no browser measured nothing.

The gate is narrowed to the guard under test so the proof costs about a minute rather than the
five a full sweep takes: same scripts/land.py, same name files, same skip file, same refusal
rules, fewer guards. The narrowing is written into a copy of scripts/land.json that is restored
in the finally, and the run prints that it did so rather than pretending it ran the full gate.

Nothing is pushed: every run passes --dry-run.

    python3 scripts/land_selftest.py           # the suite and cannot-decide halves
    python3 scripts/land_selftest.py --full    # and the browser half

Exit 0 every fault was caught, 1 one was not, 3 the gate could not be run at all.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETTINGS = os.path.join(ROOT, "scripts", "land.json")
BREAK = os.path.join(ROOT, "tests", "test_land_selftest_break.py")
UNDECIDED = os.path.join(ROOT, "scripts", "check_land_selftest_undecided.py")

# The two files this script plants, and the settings file it narrows. A run that is killed
# between planting and its finally leaves the fault in the tree, and the next gate goes red on
# the fault rather than on the code: measured on 2027-01-02, a 100 s call cap killed this script
# mid-plant and left tests/test_land_selftest_break.py plus a scripts/land.json narrowed to
# --only scripts/check_throughput.py, and the next gate failed on a test count of 780 against a
# README that says 779. So the tree is restored on SIGTERM and SIGINT, and a run that starts with
# a leftover refuses rather than planting a second fault on top of the first.
PLANTED = (BREAK, UNDECIDED)
_ORIGINAL_SETTINGS = None


def narrow(only: str, no_suite: bool) -> dict:
    """Write a copy of land.json whose gate runs the named guard and nothing else."""
    with open(SETTINGS, encoding="utf-8") as handle:
        conf = json.load(handle)
    original = json.loads(json.dumps(conf))
    gate = list(conf["gate"]) + ["--only", only]
    if no_suite:
        gate.append("--no-suite")
    conf["gate"] = gate
    with open(SETTINGS, "w", encoding="utf-8") as handle:
        json.dump(conf, handle, indent=1)
        handle.write("\n")
    return original


def leftover_paths() -> list:
    """Every planted file still sitting in the tree, plus a narrowed settings file."""
    found = [path for path in PLANTED if os.path.exists(path)]
    if _ORIGINAL_SETTINGS is not None:
        try:
            with open(SETTINGS, encoding="utf-8") as handle:
                current = handle.read()
            if current != _ORIGINAL_SETTINGS:
                found.append(SETTINGS + " (narrowed by a run that did not finish)")
        except OSError:
            found.append(SETTINGS)
    return found


def cleanup() -> None:
    """Put the tree back the way this script found it, whatever killed it."""
    for path in PLANTED:
        try:
            os.unlink(path)
        except OSError:
            pass
    if _ORIGINAL_SETTINGS is not None:
        try:
            with open(SETTINGS, "w", encoding="utf-8") as handle:
                handle.write(_ORIGINAL_SETTINGS)
        except OSError:
            pass


def _on_signal(signum, _frame):
    cleanup()
    sys.stderr.write("land_selftest: killed by signal %d; the planted fault was removed\n" % signum)
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def restore(original: dict) -> None:
    with open(SETTINGS, "w", encoding="utf-8") as handle:
        json.dump(original, handle, indent=1)
        handle.write("\n")


def run(*extra):
    done = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "land.py")]
                          + list(extra) + ["--dry-run", "selftest", "README.md"],
                          cwd=ROOT, capture_output=True, text=True)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def suite_half() -> list:
    problems = []
    original = narrow("scripts/check_throughput.py", no_suite=False)
    with open(BREAK, "w", encoding="utf-8") as handle:
        handle.write('"""Planted by scripts/land_selftest.py; removed in its finally."""\n\n\n'
                     'def test_the_landing_gate_refuses_a_red_suite():\n'
                     '    assert False, "planted by land_selftest"\n')
    try:
        code, output = run()
    finally:
        os.unlink(BREAK)
        restore(original)
    if code != 1:
        problems.append("a failing suite did not stop the landing: land.py exited %d" % code)
    match = re.search(r"REFUSED: \d+ guard\(s\) failed: (.+)", output)
    if not match:
        problems.append("the refusal named no guard: %r" % output.strip().splitlines()[-3:])
    else:
        named = [part.strip() for part in match.group(1).split(",")]
        if "the test suite" not in named:
            problems.append("the refusal named %r, and the suite is 'the test suite'" % named)
    if "gate run in" not in output:
        problems.append("the gate did not say which environment it ran in")
    if not problems:
        print("ok   a planted failing test stops the landing, and the refusal names "
              "'the test suite'")
    return problems


def undecided_half() -> list:
    problems = []
    original = narrow("scripts/check_land_selftest_undecided.py", no_suite=True)
    with open(UNDECIDED, "w", encoding="utf-8") as handle:
        handle.write('#!/usr/bin/env python3\n'
                     '"""Planted by scripts/land_selftest.py; removed in its finally."""\n'
                     'import sys\n\n'
                     'print("cannot decide: planted by land_selftest, there is nothing to '
                     'measure here")\n'
                     'sys.exit(3)\n')
    try:
        code, output = run()
    finally:
        os.unlink(UNDECIDED)
        restore(original)
    if code != 1:
        problems.append("a guard that could not decide did not stop the landing: land.py "
                        "exited %d" % code)
    match = re.search(r"REFUSED: \d+ guard\(s\) failed: (.+)", output)
    if not match:
        problems.append("the cannot-decide refusal named no guard: %r"
                        % output.strip().splitlines()[-3:])
    elif "check_land_selftest_undecided" not in match.group(1):
        problems.append("the refusal named %r, not the guard that could not decide"
                        % match.group(1))
    if not problems:
        print("ok   a guard that cannot decide stops the landing, and the refusal names it")
    return problems


def browser_half() -> list:
    problems = []
    # Narrowed like the other halves: the browser rule is land.py's, and re-running the whole
    # sweep to prove it costs five minutes for a property that does not depend on the sweep.
    original = narrow("scripts/check_throughput.py", no_suite=True)
    try:
        code, output = run("--full")
    finally:
        restore(original)
    if "refused without a browser" not in output:
        problems.append("the browser half did not report a browser guard refusing: %r"
                        % output.strip().splitlines()[-4:])
    if code not in (0, 1):
        problems.append("the gate could not be run at all: exit %d" % code)
    if not problems:
        print("ok   each declared browser guard refuses (exit 3) with no browser on PATH")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--full", action="store_true",
                        help="also prove the browser half")
    args = parser.parse_args()
    global _ORIGINAL_SETTINGS
    with open(SETTINGS, encoding="utf-8") as handle:
        _ORIGINAL_SETTINGS = handle.read()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, _on_signal)
    stuck = [path for path in PLANTED if os.path.exists(path)]
    if stuck:
        print("cannot decide: %s is in the tree, left by a run that was killed before its "
              "finally. Nothing was planted and no fault was proved. Remove it "
              "(git checkout -- %s, rm -f %s) and run again."
              % (", ".join(stuck), SETTINGS, " ".join(stuck)))
        return 3
    print("landing gate selftest: the gate is narrowed to the guard under test, so this costs a "
          "minute rather than a full sweep; scripts/land.json is restored in a finally")
    problems = suite_half() + undecided_half()
    if args.full:
        problems += browser_half()
    else:
        print("land: the browser half was not run; --full proves it")
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("every planted fault was caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
