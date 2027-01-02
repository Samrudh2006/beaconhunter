#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
GUARD_DIRS = [d for d in ("scripts", "bench") if os.path.isdir(os.path.join(ROOT, d))]


def _python_files(pattern: str) -> list:
    found = []
    for folder in GUARD_DIRS:
        found += glob.glob(os.path.join(ROOT, folder, pattern))
    return sorted(found)


def _name_to(path: str, name: str) -> None:
    """Append one guard name to a landing gate's list, if this run was given one.

    The gate reads these files rather than splitting this output on whitespace: a name recovered
    from a sentence is a name that will one day be the wrong word, and a gate that took "the"
    for a guard deferred a failing suite.
    """
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(name + "\n")


import quiet_git


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    # quiet_git.env() carries gc.auto=0 and maintenance.auto=false as GIT_CONFIG_* overrides, so
    # every git command a guard starts - and every git command those start - runs without a
    # background repack. A guard that switches it off at its own call sites switches it off for
    # the call sites somebody remembered; the environment covers the ones nobody did.
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, text=True, env=quiet_git.env())


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


# The words a guard uses when it is telling you it could not look. A literal list of whole
# sentences is a list of the cases one author thought of: this matched the single phrase
# "cannot decide:" on stdout, so a guard saying "skipped: no browser" to stderr and returning 0
# was counted as a guard that ran. What matters is not the sentence but the branch: a guard that
# could not look must not be counted as one that did. So the first printed word decides, on
# either stream.
#
# "no" is deliberately not in the list. The first run of this rule classified
# check_no_agent_names as a skip, because its pass line reads "no agent name on any of 36
# user-facing surfaces" - a real result with a real count, starting with a negation. Prose
# cannot be classified by its first word alone, so the words here are the ones that mean "I
# could not look" rather than "I looked and found none".
SKIP_WORDS = ("cannot", "can't", "skip", "skipped", "skipping", "could", "unverified",
              "not", "unable", "nothing")


def died_without_a_verdict(result) -> str:
    """The line to report when a guard exited non-zero without printing a verdict.

    The fleet rule says a guard whose instrument is missing is cannot-decide, not red, and an
    unattributed failure is also cannot-decide. A guard that raises - git not on PATH, a module
    that is not installed - exits 1 and prints a traceback, and nothing in that output says the
    guard looked and found a fault. Measured on this repository: with git off PATH,
    check_commit_identity exits 1 with FileNotFoundError, and the aggregate reported it as a red.

    A guard's own verdict is a line starting "ok" or "FAIL". No such line and a non-zero exit is
    an unattributed failure, and the first line of the traceback is what a reader needs.
    """
    if result.returncode in (0, 3):
        return ""
    for stream in (result.stdout or "", result.stderr or ""):
        for line in stream.splitlines():
            head = line.strip().split(" ", 1)[0]
            if head in ("ok", "FAIL"):
                return ""
    text = (result.stderr or result.stdout or "").strip().splitlines()
    reason = text[-1].strip() if text else "no output"
    return ("died without a verdict: %s" % reason)[:160]


def skip_reason(result) -> str:
    """The guard's own line when it could not decide, or "" when it made a decision.

    Exit codes are the fleet standard: 0 verified, 1 wrong, 2 usage error, 3 cannot decide. So 3
    is a skip by itself - a guard that could not ask the question is not a guard that answered
    it - while 2 is a usage error and must never be read as one. A guard that exits 0 and prints
    that it could not look is still a skip: the code and the sentence disagree, and the sentence
    is the safer of the two to believe.
    """
    if result.returncode not in (0, 3):
        return ""
    for stream in (result.stdout or "", result.stderr or ""):
        for line in stream.splitlines():
            line = line.strip()
            if not line:
                continue
            first = line.split()[0].strip(":.,;").lower()
            if first in SKIP_WORDS:
                return line[:120]
            if result.returncode == 3:
                return line[:120]
            return ""
    return "cannot decide (exit 3)" if result.returncode == 3 else ""


# Guards on disk that the sweep does not run, each with the reason and where it does run. A guard
# in no list is checked by nothing, and it looks like coverage because the file exists.
NEVER_RUN = {
    "scripts/check_all.py": "the runner: running itself would run every guard twice",
    "scripts/check_staged.py": "the pre-commit shape: it needs the index as it stands before a "
                               "commit; runs from .githooks/pre-commit",
}


def register_problems(on_disk, run_names, excluded, never_run) -> list:
    """Both directions: a guard run by nothing, and an exclusion naming a guard that is gone."""
    found = []
    unlisted = sorted(set(on_disk) - set(run_names) - set(excluded) - set(never_run))
    for name in unlisted:
        found.append("%s is on disk and in no list, so nothing runs it" % name)
    for name in sorted(set(excluded) | set(never_run)):
        if name not in on_disk:
            found.append("%s is excluded or never-run, and is not a guard on disk any more" % name)
    return found


def guards() -> list:
    """Every check script, plus every renderer that can verify without writing."""
    found = [(p, []) for p in _python_files("check_*.py") if not p.endswith("check_all.py")]
    for path in _python_files("render_*.py"):
        if _supports(path, "--check"):
            found.append((path, ["--check"]))
    # Checks the globs above miss or would run without the arguments they need,
    # named with those arguments here. Before this list existed a local "all guards
    # pass" was a narrower claim than the CI job it stood in for: stamp_facts.py
    # --check failed in CI on a commit this run called green. check_ci_parity.py
    # reads the workflows and fails if that happens again.
    explicit = [
        # The charts state measured numbers and nothing else read them: the caption names the result
        # file, the picture is the claim. charts.py is named here rather than picked up by the
        # render_* glob because it draws two families (desktop and mobile) into one tree and had no
        # --check at all until it was given one.
        ("charts.py", ["--check"]),
        ("stamp_facts.py", ["--check"]),
        ("measure_telemetry_gate.py", ["--check"]),
        # The declaration measurement re-runs and compares itself to results/declared.json; the
        # page quotes its numbers and its digest, and until this line nothing ran it.
        ("measure_declared.py", ["--check"]),
        # The slow-beat sweep is the measurement behind the decision recorded in
        # DEVELOPMENT.md. It is not a published figure, but a stale file would make the
        # decision read against numbers the tree no longer produces.
        ("measure_slow_beat.py", ["--check"]),
        # The beacon-miss census is what stops a rule being written for a shape the corpus does not
        # contain: it counts the labelled endpoints the beacon path misses, says whether the session
        # detector covers each one, and counts how many endpoints the capture reached in a single
        # session. A stale file would make that answer read against a corpus it no longer describes.
        ("measure_beacon_misses.py", ["--check"]),
        # The direction margin backs a sentence in the README's limits section, and it had no
        # refusing form at all: a --write and nothing else, so a stale file could land and no
        # sweep would notice. check_generator_checks.py is what found it.
        ("measure_direction_margin.py", ["--check"]),
        # The shared SVG check reads HEAD, so a picture's numbers are checked as the
        # commit states them; docs/svg-claims.json names the figures it draws.
        ("check_svg_claims.py", ["--repo", "."]),
        # The pages name the commit their numbers came from; this fails when they lag results/.
        ("stamp_data_commit.py", ["--check"]),
        # The build stamp names the newest published commit and the hash of the served bytes.
        ("stamp_build.py", ["--check"]),
    ]
    # check_staged.py is deliberately not here: it exists for the moment before a
    # commit, and in a clean sweep it would have nothing to compare. It runs from
    # .githooks/pre-commit instead, where the list it needs exists.
    found = [(path, extra) for path, extra in found if not path.endswith("check_staged.py")]
    by_path = {path: extra for path, extra in found}
    for name, extra in explicit:
        path = os.path.join(ROOT, "scripts", name)
        if os.path.exists(path):
            by_path[path] = extra
    return sorted(by_path.items())


# A guard that cannot run in a given environment is named here, with the reason and the route
# that runs it instead. Named, counted and printed - never silently dropped - because a guard
# that disappears from a run is a green that covers less than it says. The ci profile is what
# .github/workflows/tests.yml runs; the full profile is a local sweep.
PROFILES = {
    "full": {},
    "ci": {
        "scripts/check_route.py": (
            "needs a Chrome binary, which the runner does not have",
            "post-deploy by hand: scripts/check_route.py --url <the deployed demo>"),
        "scripts/check_declared_console.py": (
            "needs a Chrome binary, which the runner does not have",
            "post-deploy by hand, beside check_route.py"),
        "scripts/check_detection_canary.py": (
            "needs the fetched corpus, which this job does not download",
            "nightly.yml, which caches /tmp/bh-captures and fetches it"),
        # Added when the sweep began running it: the measurement replays every capture in the
        # corpus, and this job fetches none, so the guard would fail for a missing input rather
        # than for a wrong number. Named here so the gap is on the record, not a red step.
        "scripts/measure_declared.py": (
            "replays every capture in the corpus, which this job does not download",
            "locally with BH_CORPUS set, and nightly.yml, which fetches the corpus"),
        "scripts/check_readme_render.py": (
            "makes HEAD requests to the cited URLs, and the job has no network budget for that",
            "nightly.yml, which runs with network"),
    },
}


def floor_verdict(profile: str, ran: int, floor: int, expected: int) -> str:
    """The line a short run has to print, or nothing.

    The floor is the full sweep's invariant: 38 guards or the run is red. A profile that names
    four guards as unable to run in its environment cannot also meet that floor, so it is held
    to its own count instead - every guard it does not exclude must run. One function so the
    rule can be tested without running thirty-eight guards.
    """
    if profile == "full":
        if ran < floor:
            return "FAIL only %d guard(s) ran, the floor is %d" % (ran, floor)
        return ""
    if ran < expected:
        return ("FAIL only %d guard(s) ran, the %s profile has %d to run"
                % (ran, profile, expected))
    return ""


def excluded_lines(profile: str, table: dict) -> list:
    """The lines a profile prints for the guards it does not run, one per guard, by name."""
    return ["skip %s  excluded from the %s profile: %s; runs in %s"
            % (name, profile, why, route) for name, (why, route) in sorted(table.items())]


def profile_exclusions(name: str, names) -> dict:
    """The exclusions for a profile, refusing any that names a guard that is not there."""
    if name not in PROFILES:
        raise SystemExit("check_all: no profile called %r; known: %s"
                         % (name, ", ".join(sorted(PROFILES))))
    table = PROFILES[name]
    missing = sorted(set(table) - set(names))
    if missing:
        raise SystemExit("check_all: the %s profile excludes %s, which is not a guard here. "
                         "An exclusion that outlives its guard is an exemption nobody is "
                         "checking." % (name, ", ".join(missing)))
    return table


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except (OSError, ValueError):
        return 1


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, text=True).stdout
    except OSError:
        return ""


def run_all(verbose: bool = True, state_path: str | None = None, resume: bool = False,
            profile: str = "full", failed_path: str | None = None,
            undecided_path: str | None = None, only: str | None = None,
            require_instruments: bool = False,
            no_suite: bool = False) -> int:
    failures = 0
    ran = 0
    skipped: list[tuple[str, str]] = []
    # A sweep that cannot finish inside one call is a sweep people stop running, and a
    # skipped sweep is how a red becomes a green. With --state each guard that passes is
    # written down as it passes; --resume skips those and carries on, so a killed run is
    # continued rather than restarted or abandoned.
    green = set()
    if state_path and resume and os.path.exists(state_path):
        with open(state_path, encoding="utf-8") as fh:
            green = {line.split(None, 1)[1].strip() for line in fh
                     if line.startswith("ok ") and len(line.split(None, 1)) == 2}
        print("resuming: %d guard(s) already green in this run" % len(green))

    def record(word: str, name: str) -> None:
        if not state_path:
            return
        with open(state_path, "a", encoding="utf-8") as fh:
            fh.write("%s %s\n" % (word, name))
            fh.flush()

    before = _tree_state()
    every = guards()
    excluded = profile_exclusions(profile, [os.path.relpath(p, ROOT) for p, _x in every])
    for line in excluded_lines(profile, excluded):
        print(line)
    # Every script that can be a guard: the check_*.py files on disk plus the ones the explicit
    # list names, which are guards the glob cannot see. Without the second half an exclusion of
    # a named guard - measure_declared.py, stamp_build.py - was refused as "not a guard on disk
    # any more", which is the register saying a guard is gone when it is right there.
    on_disk = {os.path.relpath(os.path.join(ROOT, "scripts", name), ROOT)
               for name in os.listdir(os.path.join(ROOT, "scripts"))
               if name.startswith("check_") and name.endswith(".py")}
    on_disk |= {os.path.relpath(path, ROOT) for path, _extra in every}
    register = register_problems(on_disk, {os.path.relpath(p, ROOT) for p, _ in every},
                                 excluded, NEVER_RUN)
    print("guards on disk: %d, run: %d, excluded by this profile: %d, never run (named): %d"
          % (len(on_disk), len(every), len(excluded), len(NEVER_RUN)))
    for problem in register:
        failures += 1
        print("FAIL " + problem, file=sys.stderr)
    wanted = None
    if only:
        wanted = {part.strip() for part in only.split(",") if part.strip()}
        every = [(path, extra) for path, extra in every
                 if os.path.relpath(path, ROOT) in wanted or os.path.basename(path) in wanted]
        if not every:
            print("FAIL --only named no guard in this tree: %s" % only, file=sys.stderr)
            _name_to(failed_path, "--only named no guard")
            return 1
    for path, extra in every:
        name = os.path.relpath(path, ROOT)
        if name in excluded:
            continue
        if name in green:
            print("skip %s  green earlier in this run" % name)
            ran += 1
            continue
        result = _run(path, *extra)
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            skipped.append((name, "needs arguments of its own"))
            continue
        skip = skip_reason(result)
        if skip:
            skipped.append((name, skip))
            if require_instruments:
                # In CI every instrument is meant to be installed, so a guard that could not
                # look is a fault in the job, not a fact about the box: red here, cannot-decide
                # on a workstation that legitimately lacks one.
                failures += 1
                record("fail", name)
                _name_to(failed_path, name)
                print("FAIL %s  undecided, and this run requires every instrument: %s"
                      % (name, skip), file=sys.stderr)
            # A guard that could not decide has not passed. The sweep still continues - one
            # undecided guard should not hide the rest - but the landing gate is told the name,
            # and at that gate it refuses unless the lane has declared it in land_skip.json.
            _name_to(undecided_path, name)
            # A guard that needs a browser cannot decide on a box without one. It says so
            # rather than claiming a pass, and it is not counted as one: a sweep that
            # counted it would report more guards than it actually examined.
            print("skip %s  %s" % (name, skip))
            continue
        unattributed = died_without_a_verdict(result)
        if unattributed:
            # The guard never said whether it looked. That is cannot-decide, not red: a missing
            # binary or module on this box is not a fault in the tree, and a lane told it is red
            # spends the run chasing something that is not there.
            skipped.append((name, unattributed))
            _name_to(undecided_path, name)
            if require_instruments:
                failures += 1
                record("fail", name)
                _name_to(failed_path, name)
                print("FAIL %s  undecided, and this run requires every instrument: %s"
                      % (name, unattributed), file=sys.stderr)
            else:
                print("skip %s  %s" % (name, unattributed))
            continue
        ran += 1
        if result.returncode != 0:
            failures += 1
            record("fail", name)
            _name_to(failed_path, name)
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
            # The first non-zero is the answer; running the rest only delays the report.
            print("\nstopped at the first failing guard. Fix it, then run again with --resume "
                  "to pick up after the guards that already passed.", file=sys.stderr)
            return 1
        record("ok", name)
        if verbose:
            tail = (result.stdout or result.stderr).strip().splitlines()
            print("ok   %s%s" % (name, ("  " + tail[-1]) if tail else ""))
    if no_suite:
        print("ok   the test suite  skipped by --no-suite, so this run proves the guards and "
              "nothing about the suite")
        # The same inheritance as the full sweep, in the shortcut a landing selftest takes:
        # an undecided guard has not passed, and returning 0 here would report green for a run
        # that could not look. 1 outranks 3, as everywhere else.
        if failures:
            return 1
        return 3 if skipped else 0
    tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                           cwd=ROOT, capture_output=True, text=True, env=quiet_git.env())
    unittest_ran = re.search(r"Ran (\d+) test", tests.stderr or "")
    unittest_count = int(unittest_ran.group(1)) if unittest_ran else 0
    if tests.returncode != 0:
        failures += 1
        _name_to(failed_path, "the test suite")
        print("FAIL the test suite", file=sys.stderr)
        for line in (tests.stderr or tests.stdout).strip().splitlines()[-8:]:
            print("     " + line, file=sys.stderr)
    else:
        # The count and the runner are printed every run, so a suite that lost
        # tests cannot read as a pass. unittest is what .github/workflows/tests.yml
        # runs; pytest is the second opinion that catches tests unittest cannot see.
        print("ok   the test suite  %d tests (unittest)" % unittest_count)
    pytest_seen = _pytest_count()
    if pytest_seen is None:
        failures += 1
        print("FAIL pytest is not installed here: cannot prove unittest collects every test",
              file=sys.stderr)
    elif pytest_seen > unittest_count:
        failures += 1
        _name_to(failed_path, "the test suite")
        print("FAIL %d test(s) pytest collects are invisible to unittest, the runner CI uses"
              % (pytest_seen - unittest_count), file=sys.stderr)
    else:
        print("ok   the same suite  %d tests (pytest agrees)" % pytest_seen)
    # A floor, not a list. Enumerating the guards by glob stops one being dropped
    # from a list; the floor stops one being dropped from the repository, which is
    # how a guard disappears quietly - delete the file and the run is green with
    # fewer checks. Raise the floor when a guard is added; a run below it fails.
    with open(CONFIG, encoding="utf-8") as fh:
        floor = int(json.load(fh).get("guard_floor", 0))
    print("guards run: %d (floor %d), excluded by the %s profile: %d"
          % (ran, floor, profile, len(excluded)))
    expected = len(every) - len(excluded)
    # The floor is the full sweep's invariant: 38 guards or the run is red. A profile that
    # names four guards as unable to run here cannot also meet that floor, so it is held to
    # its own count instead - every guard it does not exclude must run - and the floor line
    # still prints, so the difference between "38 ran" and "34 ran and 4 were named" is on
    # the verdict rather than in a reader's head.
    complaint = floor_verdict(profile, ran, floor, expected)
    if complaint:
        # A shortfall the skips explain is undecided, not failed: those guards did not answer,
        # and a missing guard that nothing accounts for is a failure. The distinction is the
        # whole reason the aggregate carries three codes instead of two.
        if ran + len(skipped) >= expected:
            print(complaint + " (accounted for by %d undecided guard(s))" % len(skipped),
                  file=sys.stderr)
        else:
            failures += 1
            print(complaint, file=sys.stderr)
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    # The aggregate inherits the codes it aggregates. 1 outranks 3: a known fault outranks an
    # unknown one, and flattening "could not decide" into "failed" teaches a reader to ignore
    # red - a gate that is red for a known reason on every run is a gate nobody reads.
    if failures:
        print("\n%d guard(s) failed, %d could not decide" % (failures, len(skipped)),
              file=sys.stderr)
        return 1
    if skipped:
        for name, why in skipped:
            print("cannot decide: %s  %s" % (name, why), file=sys.stderr)
        print("\n%d guard(s) decided and agreed, %d could not decide, 0 failed"
              % (ran, len(skipped)), file=sys.stderr)
        return 3
    if state_path and os.path.exists(state_path):
        # A finished green run leaves no state behind: the next run is a fresh sweep, not
        # a resumption of this one.
        os.remove(state_path)
    print("\nall guards pass: %d guard(s) decided and agreed, 0 could not decide, 0 failed" % ran)
    return 0


def _pytest_count() -> int | None:
    """How many tests pytest collects, or None when pytest is not installed.

    A module-level ``def test_x()`` is a test to pytest and nothing to unittest,
    so the two counts are a check on each other rather than a formality: a suite
    that silently loses tests is the failure mode this looks for.
    """
    try:
        got = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "tests"],
                             cwd=ROOT, capture_output=True, text=True, env=quiet_git.env())
    except OSError:
        return None
    if got.returncode not in (0, 5):
        return None
    ids = [line for line in got.stdout.splitlines() if "::" in line]
    return len(ids) or None


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _break(page: str, figure: str) -> str:
    """Append a digit to the first place that figure is written in the markup."""
    at = page.find(">" + figure)
    insert = at + 1 + len(figure) if at != -1 else page.find(figure) + len(figure)
    return page[:insert] + "9" + page[insert:]


def self_test() -> int:
    """Prove the guards can fail: break a number, and require at least one to reject it.

    Two routes. A guard that takes --page is pointed at a broken copy. A repository
    whose guard reads the page at its own path is tested by breaking the real page
    for the length of one run and putting it back in a finally block.
    """
    page = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(page):
        page = os.path.join(ROOT, "index.html")
    if not os.path.exists(page):
        print("no page to break", file=sys.stderr)
        return 1
    with open(page, encoding="utf-8") as fh:
        original = fh.read()
    figures = _visible_numbers(original)
    if not figures:
        print("no number in the visible text to break", file=sys.stderr)
        return 1

    page_guards = [p for p, _ in guards() if _supports(p, "--page")]
    if page_guards:
        caught = 0
        for figure in figures:
            broken_path = os.path.join(tempfile.mkdtemp(), "index.html")
            with open(broken_path, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            rejected = any(_run(p, "--page", broken_path).returncode != 0 for p in page_guards)
            shutil.rmtree(os.path.dirname(broken_path), ignore_errors=True)
            if rejected:
                caught += 1
        floor = _floor()
        print("%s %d of %d broken numbers rejected by a page guard (floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # No --page route: break the real page once, run every guard, restore it.
    caught = 0
    try:
        for figure in figures:
            with open(page, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                caught += 1
    finally:
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(original)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (page restored, floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # Some pages are rendered from a committed results file, so the page carries no
    # literal figure to break. Break the number in the file that owns it instead.
    candidates = []
    for pattern in ("bench/results.json", "results/measurement.json", "results/*.json",
                    "eval/results/*.json", "bench/results/summary.json", "runs/*.json",
                    "bench/data/*.json", "eval/*.json"):
        candidates += sorted(glob.glob(os.path.join(ROOT, pattern)))
    for path in candidates[:4]:
        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        # Scramble every digit at once. A guard that ties the page to this file must
        # fail; if it does not, the file is not what the guard reads.
        broken = re.sub(r"\d", "9", data)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (restored)"
                      % os.path.relpath(path, ROOT))
                return 0
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
    print("FAIL nothing failed when a number was broken: no guard can fail here",
          file=sys.stderr)
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--state", metavar="PATH", default=None,
                        help="record each guard as it passes, so a killed run can be resumed")
    parser.add_argument("--profile", default="full", choices=sorted(PROFILES),
                        help="which environment this run is standing in: full (local) or ci")
    parser.add_argument("--only", default=None,
                        help="run only these guards, comma separated; the suite still runs unless "
                             "--no-suite is given. For a landing gate's selftest, which has to "
                             "prove the refusal path in a minute rather than in five")
    parser.add_argument("--require-instruments", action="store_true",
                        help="CI only: an undecided guard is a failure here, because this "
                             "environment was built to have every instrument. On a box that "
                             "legitimately lacks one, cannot-decide (3) is the honest answer")
    parser.add_argument("--no-suite", action="store_true",
                        help="skip the test suite; only meaningful beside --only")
    parser.add_argument("--failed-file", metavar="PATH", default=None,
                        help="write the names of the guards that failed to this file, one per "
                             "line, so a landing gate reads names instead of parsing this output")
    parser.add_argument("--undecided-file", metavar="PATH", default=None,
                        help="write the names of the guards that could not decide to this file: "
                             "at a landing gate a guard that could not run has not passed")
    parser.add_argument("--resume", action="store_true",
                        help="skip the guards this run's state file already records as green")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return run_all(verbose=not args.quiet, state_path=args.state, resume=args.resume,
                   profile=args.profile, failed_path=args.failed_file,
                   undecided_path=args.undecided_file, only=args.only, no_suite=args.no_suite,
                   require_instruments=args.require_instruments)


if __name__ == "__main__":
    sys.exit(main())
