#!/usr/bin/env python3
"""Every script that can write a file must be able to refuse one, and the gate must run that form.

A generated file is where a stale claim survives: a page, a stamp, a count, a report. The
generator is a hand-run step, so the file and the thing it describes drift, and the drift is
invisible until somebody reads the page. Four reds across three lanes in one night were all this
one shape - a generated file committed stale because nobody ran the generator - and in each case
the guard was right and the file was old.

The checkable form of the rule: for every script that offers a --write, this guard requires a
form that writes nothing and exits non-zero when the committed file is not what the generator
would write. Two shapes count:

* a --check flag, which the sweep must then run (scripts/check_all.py names it, with --check);
* a default mode that already is the check - scripts/check_test_count.py reads the README and
  exits 1 on drift, and only writes when given --write. This guard proves that shape by running
  the script with no arguments and requiring exit 0 on a clean tree, so "it checks by default"
  is measured rather than taken from a docstring.

A script that offers --write and can neither --check nor refuse by default is the one forgotten
command away from shipping a file its generator would not produce, and it fails here.

    python3 scripts/check_generator_checks.py
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))


def scripts():
    base = os.path.join(ROOT, "scripts")
    return sorted(os.path.join(base, name) for name in os.listdir(base) if name.endswith(".py"))


def options(path: str) -> set:
    """The long option names one script's argparse accepts, read from the source."""
    try:
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
    except (OSError, SyntaxError):
        return set()
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) \
                    and arg.value.startswith("--"):
                found.add(arg.value)
    return found


def gate_names() -> dict:
    """What scripts/check_all.py runs, and with which extra arguments."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_all", os.path.join(ROOT, "scripts", "check_all.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {os.path.relpath(path, ROOT): extra for path, extra in module.guards()}


def main() -> int:
    problems = []
    writers = []
    for path in scripts():
        flags = options(path)
        if "--write" not in flags:
            continue
        writers.append(os.path.relpath(path, ROOT))
    if not writers:
        print("FAIL no script offers --write, so this guard examined nothing and proved nothing")
        return 1

    in_gate = gate_names()
    for name in writers:
        flags = options(os.path.join(ROOT, name))
        if "--check" in flags:
            if name not in in_gate or "--check" not in (in_gate[name] or []):
                problems.append("%s has --check and the gate does not run it with --check, so a "
                                "stale file it generates can land" % name)
            continue
        # No --check: the default mode has to be the check, and the gate has to run it.
        if name not in in_gate:
            problems.append("%s offers --write, has no --check, and the gate does not run it at "
                            "all" % name)
            continue
        done = subprocess.run([sys.executable, name], cwd=ROOT, capture_output=True, text=True)
        if done.returncode != 0:
            problems.append("%s offers --write and has no --check, and running it with no "
                            "arguments exited %d, so there is no form that refuses a stale file"
                            % (name, done.returncode))

    if problems:
        print("FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("%d script(s) offer --write, and each one's refusing form is run by the gate: %s"
          % (len(writers), ", ".join(writers)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
