#!/usr/bin/env python3
"""The CI job installs every package the guards it runs actually need.

The ci profile made the guards job run the whole suite, and the first run stopped at
check_readme.py because the job had no pytest: that guard shells out to `pytest
--collect-only` to read a test count. The profile was right and the job was incomplete, and
nothing compared the two.

    python3 scripts/check_ci_installs.py

It reads the guards the ci profile runs, finds every Python module they invoke (`python -m X`
or a subprocess that runs one as a module) or import from outside the standard library,
follows the local helpers they import, and requires each one to be installed by the workflow
step that runs them. A module that is neither stdlib nor installed is a red run waiting for
the next push.

What it does not cover, said here rather than assumed: a binary the runner is expected to
have (git, node) is not checked against an install line, because those come with the image;
and a package imported lazily inside a function is found, but one built at runtime from a
string would not be.
"""

from __future__ import annotations

import ast
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402

WORKFLOW = os.path.join(ROOT, ".github", "workflows", "tests.yml")
JOB = "guards:"
# Only the subprocess tuple form: `"-m", "pytest"`. A docstring saying `python -m X` is prose.
MODULE_RUN = re.compile(r'["\']-m["\']\s*,\s*["\']([A-Za-z0-9_][A-Za-z0-9_.]*)["\']')
PIP_INSTALL = re.compile(r"pip\s+install[^\n]*")
# The import name and the name pip knows it by, where they differ.
PIP_NAME = {"yaml": "pyyaml", "pytest": "pytest"}


def guard_paths():
    excluded = set(check_all.PROFILES["ci"])
    return [path for path, _extra in check_all.guards()
            if os.path.relpath(path, check_all.ROOT) not in excluded]


def modules_needed(paths):
    """{module: the file that needs it} for everything outside the standard library."""
    std = set(sys.stdlib_module_names)
    # The package itself is imported by the guards and needs no install: the job runs from the
    # repository root, so it is on the path. So is a local helper beside the guards.
    local = {os.path.splitext(os.path.basename(p))[0] for p in paths} | {"beaconhunter"}
    needed = {}
    queue = list(paths)
    seen = set()
    while queue:
        path = queue.pop()
        if path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        source = open(path, encoding="utf-8").read()
        for module in MODULE_RUN.findall(source):
            root = module.split(".")[0]
            if root not in std and root not in local:
                needed.setdefault(root, os.path.relpath(path, ROOT))
        for node in ast.walk(ast.parse(source)):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            for root in names:
                if root in std or root in local:
                    continue
                if os.path.exists(os.path.join(ROOT, "scripts", root + ".py")):
                    queue.append(os.path.join(ROOT, "scripts", root + ".py"))  # a local helper
                    continue
                needed.setdefault(root, os.path.relpath(path, ROOT))
    return needed


def guards_job_text():
    with open(WORKFLOW, encoding="utf-8") as fh:
        text = fh.read()
    start = text.find("\n  " + JOB)
    if start < 0:
        return ""
    # The job ends at the next line that is a top-level key in the jobs map: two spaces, a
    # name, a colon, and a newline. Searching for "\n  " finds the first indented line of the
    # job itself, which is one line long.
    following = re.search(r"\n  [A-Za-z0-9_-]+:\n", text[start + len(JOB) + 1:])
    end = start + len(JOB) + 1 + following.start() if following else len(text)
    return text[start:end]


def main() -> int:
    job = guards_job_text()
    if not job:
        print("FAIL .github/workflows/tests.yml has no %r job to read" % JOB.strip(":"))
        return 1
    if "check_all.py --profile ci" not in job:
        print("FAIL the guards job does not run the ci profile, so this check has nothing to "
              "compare against")
        return 1
    needed = modules_needed(guard_paths())
    installed = " ".join(PIP_INSTALL.findall(job))
    problems = []
    for module, where in sorted(needed.items()):
        pip_name = PIP_NAME.get(module, module)
        if pip_name not in installed:
            problems.append("%s needs %s, which the guards job does not install (%s)"
                            % (where, pip_name, installed.strip() or "no pip install line"))
    print("checked %d guard(s) for the ci profile: %d module(s) outside the standard library"
          % (len(guard_paths()), len(needed)))
    if problems:
        for problem in problems:
            print("  - " + problem)
        return 1
    print("every module those guards need is installed by the job that runs them: %s"
          % ", ".join(sorted(needed)) or "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
