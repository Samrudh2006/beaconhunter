#!/usr/bin/env python3
"""A test that was collected at the previous commit and is not collected now has to be explained.

The fault this exists for is a file written over an existing one. Thirteen tests of the fetch
boundary went that way on a sibling repository: the suite ran, the count guard ran, and both
agreed with the tree - because the tree was self-consistent. Nothing inside a single commit can
see it. The only witness is the previous commit.

So this collects the suite at HEAD and at HEAD~1 and compares the test ids. An addition is free:
a new test is what a repository is supposed to gain. A removal has to be named in
results/test_removals.json with the commit that removed it and a reason, and every entry there
is held against the history - the test must be there at that commit's parent and gone at the
commit. A declaration that no longer describes a removal is a claim nothing checks, so it fails
too.

The count is printed against the previous count, not against an expectation: "HEAD collects 742
test(s), HEAD~1 collected 742, +0 added, -0 removed". A number compared to a remembered one is
not a check.

    python3 scripts/check_suite_delta.py

Exit 0 when the two counts agree or every removal is declared and every declaration holds up,
1 when one does not, 3 when the history to compare against is not here (a shallow clone): the
run cannot decide, and saying so is not the same as passing.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DECLARED = os.path.join(ROOT, "results", "test_removals.json")
COLLECTED = re.compile(r"(\d+) tests? collected")
NODE = re.compile(r"^(tests/\S+::\S+)$")


def collect(root: str):
    """The test ids a pytest collection in this tree finds, or None if it could not collect."""
    run = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q",
                          "-p", "no:cacheprovider"], cwd=root, capture_output=True, text=True)
    ids = {line.strip() for line in run.stdout.splitlines() if NODE.match(line.strip())}
    if not ids:
        return None
    return ids


def git(root: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git"] + list(args), cwd=root, capture_output=True, text=True)


def declared_removals() -> list:
    if not os.path.exists(DECLARED):
        return []
    with open(DECLARED, encoding="utf-8") as handle:
        body = json.load(handle)
    entries = body.get("removed", [])
    if not isinstance(entries, list):
        raise SystemExit("%s: 'removed' is not a list" % DECLARED)
    return entries


def declaration_problems(entries: list, root: str) -> list:
    """Every declared removal, held against the history it claims."""
    problems = []
    for entry in entries:
        name = entry.get("test", "")
        commit = entry.get("commit", "")
        reason = (entry.get("reason") or "").strip()
        if not name or not commit or not reason:
            problems.append("a declaration is missing its test, commit or reason: %r" % (entry,))
            continue
        if git(root, "cat-file", "-e", "%s^{commit}" % commit).returncode != 0:
            problems.append("%s: the commit %s it names is not in this repository"
                            % (name, commit))
            continue
        # The path is the first segment, not everything before the last: a class-qualified id
        # is file::Class::test, and rpartition here named a path that does not exist, so every
        # declaration read as "the file did not carry it" - a guard that refused the truth.
        parts = name.split("::")
        path, test_name = (parts[0], parts[-1]) if len(parts) > 1 else ("", "")
        if not path or not test_name:
            problems.append("%s: not a test id (file::test)" % name)
            continue
        was = git(root, "grep", "-F", test_name, "%s^" % commit, "--", path)
        now = git(root, "grep", "-F", test_name, commit, "--", path)
        if was.returncode != 0:
            problems.append("%s: %s did not carry it before the removal it declares"
                            % (name, commit))
        elif now.returncode == 0:
            problems.append("%s: %s still carries it, so the declaration describes no removal"
                            % (name, commit))
    return problems


def main(argv: list) -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=ROOT,
                        help="the tree to check; the previous commit is read from it")
    args = parser.parse_args(argv)
    root = os.path.abspath(args.repo)

    head = git(root, "rev-parse", "HEAD")
    if head.returncode != 0:
        print("cannot decide: %s is not a git repository, so there is no previous commit to "
              "compare against" % root, file=sys.stderr)
        return 3
    head_sha = head.stdout.strip()
    previous = git(root, "rev-parse", "--verify", "-q", "HEAD~1")
    if previous.returncode != 0:
        print("cannot decide: HEAD has no parent here (a shallow clone or the first commit), so "
              "the previous count is not in this repository", file=sys.stderr)
        return 3
    previous_sha = previous.stdout.strip()

    now = collect(root)
    if now is None:
        print("cannot decide: pytest collected no test in %s" % root, file=sys.stderr)
        return 3

    scratch = tempfile.mkdtemp(prefix="bh-suite-delta-")
    before = os.path.join(scratch, "previous")
    try:
        added = git(root, "worktree", "add", "--detach", "-q", before, previous_sha)
        if added.returncode != 0:
            print("cannot decide: could not check out the previous commit: %s"
                  % (added.stderr or "").strip()[:200], file=sys.stderr)
            return 3
        was = collect(before)
        if was is None:
            print("cannot decide: pytest collected no test at %s" % previous_sha[:12],
                  file=sys.stderr)
            return 3
    finally:
        git(root, "worktree", "remove", "--force", before)
        shutil.rmtree(scratch, ignore_errors=True)

    removed = sorted(was - now)
    gained = sorted(now - was)
    entries = declared_removals()
    problems = declaration_problems(entries, root)

    def names_head(entry) -> bool:
        commit = entry.get("commit", "")
        return bool(commit) and (head_sha.startswith(commit) or commit.startswith(head_sha[:12]))

    declared_now = {entry.get("test") for entry in entries if names_head(entry)}
    for name in removed:
        if name not in declared_now:
            problems.append("%s was collected at %s and is not collected now, and no entry in "
                            "results/test_removals.json declares it" % (name, previous_sha[:12]))

    for name in gained:
        print("added   %s" % name)
    for name in removed:
        print("removed %s" % name)
    print("HEAD collects %d test(s), %s collected %d: +%d added, -%d removed, %d declared "
          "removal(s) checked against the history"
          % (len(now), previous_sha[:12], len(was), len(gained), len(removed), len(entries)))

    if problems:
        for line in problems:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   every test the previous commit collected is collected now, or is declared "
          "with a reason")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
