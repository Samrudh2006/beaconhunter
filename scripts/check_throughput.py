#!/usr/bin/env python3
"""One throughput, one value, on every surface that publishes it.

This repository stated the same measurement three ways: 17.9 s and 82.5 MB/s in the
committed bench and in the README prose, 19.37 s and 76.2 MB/s in the facts table and
the README's header alt text, and 19.15 s and 77.1 MB/s inside the header image itself.
The last two were earlier runs of the same benchmark that nobody updated when the engine
got faster, and a reader had no way to know which half of the page to believe.

The rule here: on the surfaces that state the *current* measurement - the README, the
landing page, the facts page and the images they load - every throughput figure must
match results/bench.json, and there may be only one value. docs/DEVELOPMENT.md is not
checked: it is the dated log, and the numbers in it are what was measured on the day,
including the slower ones.

    python3 scripts/check_throughput.py
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SURFACES = ["README.md", "docs/facts.html", "docs/index.html", "docs/llms.txt"]
IMAGE_DIRS = ["docs/img", "docs/logos"]

RATE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*MB/s")
TOTAL = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*s total|THROUGH THE ENGINE IN ([0-9]+(?:\.[0-9]+)?)\s*s"
                   r"|through the engine in ([0-9]+(?:\.[0-9]+)?)\s*s")
MEDIAN = re.compile(r"median capture ([0-9]+(?:\.[0-9]+)?)\s*s")
PEAK = re.compile(r"peak memory ([0-9]+(?:\.[0-9]+)?)\s*MB")
# The host's speed, as a time for a fixed loop. It is what lets a reader on another machine
# place themselves, so it is a figure like any other: stated on the page and held to the file.
CALIB = re.compile(r"calibration ([0-9]+(?:\.[0-9]+)?)\s*s")
# The median the page publishes for the host it is describing, with the number of invocations
# behind it, and the two endpoints of the range across hosts.
HOST_MEDIAN = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*s median over (\d+) invocations")
RANGE = re.compile(r"moved from ([0-9]+(?:\.[0-9]+)?)\s*s .*? to ([0-9]+(?:\.[0-9]+)?)\s*s")


def engine_modules():
    """The package modules the timed call reaches, found by following analyze's imports.

    The figure is a time for analyze.analyze_capture over the corpus, so the code it describes
    is analyze.py and everything analyze imports - not the whole package. A glob over
    beaconhunter/*.py made a commit that only touched cli.py or export.py look like a stale
    bench, and a guard that refuses a change the figure does not depend on is a guard people
    learn to work around. Derived from the source rather than listed here, so a module analyze
    starts importing is inside the set the day that import lands.
    """
    package = os.path.join(ROOT, "beaconhunter")
    seen, pending = set(), ["analyze"]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        path = os.path.join(package, name + ".py")
        if not os.path.isfile(path):
            continue
        seen.add(name)
        try:
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level:
                    # `from . import a, b` and `from .a import b`: the module is a, or each name.
                    if node.module:
                        pending.append(node.module.split(".")[0])
                    else:
                        pending.extend(alias.name.split(".")[0] for alias in node.names)
                elif node.module and node.module.split(".")[0] == "beaconhunter":
                    rest = node.module.split(".")[1:]
                    if rest:
                        pending.append(rest[0])
                    else:
                        pending.extend(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if parts[0] == "beaconhunter" and len(parts) > 1:
                        pending.append(parts[1])
    return [os.path.join("beaconhunter", name + ".py") for name in sorted(seen)]


def surfaces():
    for name in SURFACES:
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            yield path
    for folder in IMAGE_DIRS:
        base = os.path.join(ROOT, folder)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            if name.endswith(".svg"):
                yield os.path.join(base, name)


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    with open(os.path.join(ROOT, "results", "bench.json")) as fh:
        bench = json.load(fh)
    totals = bench.get("totals")
    if not isinstance(totals, dict):
        # A guard that cannot read what it checks has not checked anything, and a KeyError is
        # not a verdict: it says the file changed shape, not that a surface disagrees with it.
        print("FAIL results/bench.json has no totals object, so no throughput can be checked")
        return 1
    want_rate = "%.1f" % totals["megabytes_per_second"]
    want_total = ("%g" % totals["seconds"])
    want_median = "%.2f" % totals["median_capture_seconds"]
    want_peak = ("%g" % totals["peak_memory_mb"])
    # The split between the bench and the corpus is derived, not typed: the bench measures the set
    # it was run on, the evaluation measures every capture, and a guard carrying "24 of the 25" went
    # stale the moment the corpus grew.
    benched = int(totals.get("captures") or 0)
    with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as handle:
        corpus = len(json.load(handle)["captures"])
    want_benched_phrase = "%d of the %d" % (benched, corpus)

    problems, rates, checked = [], {}, 0

    # The bench is tied to the commit it measured, and the number means "this code, on this
    # machine". Fifteen commits touched the engine after the bench that produced the previous
    # figure, and nothing noticed: a throughput tied to code that no longer exists looks exactly
    # like a fresh one. So the bench has to name a commit at least as new as the newest change to
    # the code it times, or be re-run.
    measured = bench.get("commit", "")
    inside = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-inside-work-tree"],
                            capture_output=True, text=True)
    newest, newest_file, modules = "", "", engine_modules()
    if inside.returncode == 0 and inside.stdout.strip() == "true" and modules:
        # The code the bench times, not everything under beaconhunter/: beaconhunter/web/ is the
        # browser console and its stamped index.html is regenerated by the build, and cli.py,
        # export.py and the rest are not on the path the timed call takes. Neither makes the
        # throughput stale, because neither is in the number.
        log = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%H", "--name-only", "--"]
                             + modules, capture_output=True, text=True).stdout.strip()
        lines = [line for line in log.splitlines() if line.strip()]
        if lines:
            newest = lines[0]
            newest_file = lines[1] if len(lines) > 1 else ""
    elif inside.returncode == 0 and inside.stdout.strip() == "true":
        print("note: could not derive the modules the bench times, so the bench's commit was "
              "not compared to the engine's")
    else:
        # A copy of the tracked tree has no history, and the harness runs its cases in one. The
        # guard says what it could not check rather than calling the copy a fault.
        print("note: no git history here, so the bench's commit was not compared to the engine's")
        newest = ""
    if not newest:
        pass
    elif not measured:
        problems.append("results/bench.json does not say which commit it measured, or git could "
                        "not say which commit last changed the code the bench times")
    elif subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", newest, measured],
                        capture_output=True).returncode != 0:
        problems.append("results/bench.json was measured at %s, but %s has changed since "
                        "(%s): re-run scripts/bench.py --runs 3 and republish the figure"
                        % (measured[:12], newest_file or "the code the bench times",
                           newest[:12]))
    for path in surfaces():
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        where = os.path.relpath(path, ROOT)
        for match in RATE.finditer(text):
            checked += 1
            rates.setdefault(match.group(1), []).append(where)
            if match.group(1) != want_rate:
                problems.append("%s states %s MB/s; the committed bench says %s"
                                % (where, match.group(1), want_rate))
        for match in TOTAL.finditer(text):
            checked += 1
            found = next(g for g in match.groups() if g)
            if found != want_total:
                problems.append("%s states %s s total; the committed bench says %s s"
                                % (where, found, want_total))
        for match in MEDIAN.finditer(text):
            checked += 1
            if match.group(1) != want_median:
                problems.append("%s states a median capture of %s s; the bench says %s s"
                                % (where, match.group(1), want_median))
        # The host is part of the measurement now, so a recording without one is refused: a
    # throughput on a host whose speed is not recorded is a number with no scale, and that is
    # the fault that produced two figures 75% apart for the same code.
    hosts = bench.get("hosts") or []
    if not hosts:
        problems.append("results/bench.json records no hosts, so the host's speed is not in the "
                        "file: re-run scripts/bench.py --invocations 3")
    current = None
    for entry in hosts:
        if entry.get("calibration_seconds") in (None, "") and not entry.get("calibration_note"):
            problems.append("%s carries no calibration and no note saying why" % entry.get("host"))
        if entry.get("median_seconds") == totals.get("seconds"):
            current = entry
    # A range whose endpoints are not measured the same way is not a range a reader can divide.
    # If any host has no calibration, the page has to say so in the place the range is stated,
    # because the file is not what a reader meets first.
    if [h for h in hosts if not h.get("calibration_seconds")]:
        words = ""
        for path in surfaces():
            if path.endswith((".html", ".md")):
                with open(path, encoding="utf-8") as fh:
                    words += fh.read()
        if "not commensurable" not in words:
            problems.append("results/bench.json has a host with no calibration, so the page has to "
                            "say the endpoints are not commensurable and which one to scale against; "
                            "it does not")

    if current and current.get("calibration_seconds") not in (None, ""):
        want_calibration = "%g" % current["calibration_seconds"]
        for path in surfaces():
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            for match in CALIB.finditer(text):
                checked += 1
                if match.group(1) != want_calibration:
                    problems.append("%s states a host calibration of %s s; the bench measured %s s"
                                    % (os.path.relpath(path, ROOT), match.group(1), want_calibration))

    # The corpus grew to 25 captures while the benchmark still measures the 24 it was run on, so the
    # rate and the precision are quoted over different sets. A surface that states the rate has to
    # say which set it is over: a reader who sees a rate beside a 25-capture precision concludes
    # they are the same set.
    for path in surfaces():
        if path.endswith(".svg"):
            # The header image states the rate because it is drawn from the same file; the sentence
            # that says which set the rate is over belongs in prose, and an SVG has none.
            continue
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        if "MB/s" in body and want_benched_phrase not in body:
            problems.append("%s states a throughput but not that it is measured on %d of the %d "
                            "captures" % (os.path.relpath(path, ROOT), benched, corpus))

    # Every peak-memory figure on every surface. This block used to sit outside the loop over
    # surfaces, reading whatever file the calibration pass had opened last: a peak memory changed
    # in the facts row passed the guard, which is how it was found.
    for path in surfaces():
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        where = os.path.relpath(path, ROOT)
        for match in PEAK.finditer(body):
            checked += 1
            if match.group(1) != want_peak:
                problems.append("%s states peak memory %s MB; the bench says %s MB"
                                % (where, match.group(1), want_peak))
        # The current host's median and the number of invocations behind it, stated together on
        # the page. A median whose N is not the file's is a different measurement wearing its
        # name, and the row is where a reader takes both.
        for match in HOST_MEDIAN.finditer(body):
            checked += 1
            if match.group(1) != want_total:
                problems.append("%s states %s s as the median over invocations; the bench says %s s"
                                % (where, match.group(1), want_total))
            elif current and int(match.group(2)) != len(current.get("invocations") or []):
                problems.append("%s states the median over %s invocation(s); the bench measured %d"
                                % (where, match.group(2), len(current.get("invocations") or [])))
        # Both endpoints of the range, against the hosts in the file: the low one is the host that
        # is not this one, and a range with a wrong endpoint is a range that says the wrong thing
        # about how much the figure moves.
        for match in RANGE.finditer(body):
            checked += 1
            medians = sorted("%g" % h["median_seconds"] for h in hosts)
            if (match.group(1), match.group(2)) != (medians[0], medians[-1]):
                problems.append("%s states the median moving from %s s to %s s; the bench records "
                                "%s and %s" % (where, match.group(1), match.group(2),
                                               medians[0], medians[-1]))

    if len(rates) > 1:
        problems.append("the same measurement is stated with %d different values: %s"
                        % (len(rates), ", ".join("%s MB/s in %s" % (v, ", ".join(sorted(set(w))))
                                                 for v, w in sorted(rates.items()))))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("one throughput on %d surface(s): %s s, %s MB/s, median %s s, peak %s MB (%d figures)"
          % (len(list(surfaces())), want_total, want_rate, want_median, want_peak, checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
