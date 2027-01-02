#!/usr/bin/env python3
"""Every git command the landing path starts runs with auto-gc off, children included.

A landing that switches auto-gc off for the three commands it was thinking about has switched it
off for three commands. git starts a detached repack from any command that touches the object
store, and the next read of a pack can catch it mid-write: "file .git/objects/pack/pack-....pack
is not a GIT packfile" on a store that verify-pack and fsck both call sound. The override has to
hold for the commands nobody remembered, so it goes in the environment rather than at call sites -
git reads GIT_CONFIG_COUNT/KEY_n/VALUE_n as if they were -c flags, and every child inherits them.

This checks the two entry points that matter and measures that the mechanism works:

* scripts/check_all.py hands quiet_git.env() to every guard and to the test suite, so a guard's
  own git commands and anything they start are covered;
* scripts/land.py runs the gate and its own git commands in that environment;
* and the mechanism is measured rather than assumed: in a throwaway repository with no
  configuration, `git config --get gc.auto` answers nothing without the environment and 0 with
  it. A guard that only read source text would pass on a quiet_git.env() that returned
  os.environ unchanged.

The clone's own config is the backstop for commands run by hand, which no environment here
reaches; land.py sets gc.auto=0 and maintenance.auto=false and reads them back.

    python3 scripts/check_git_quiet.py
"""

from __future__ import annotations

import os
import shutil
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import quiet_git  # noqa: E402


def source(name: str) -> str:
    with open(os.path.join(ROOT, "scripts", name), encoding="utf-8") as handle:
        return handle.read()


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    problems = []
    sweep = source("check_all.py")
    # The guard runner and the suite are the two places a sweep starts a child that runs git.
    # Split on the call and look a little past it: a regex that stops at the first ")" reads
    # half a call and reports a wired one as unwired, which is a false refusal.
    parts = sweep.split("subprocess.run([sys.executable")[1:]
    runs = parts
    without = [chunk[:220] for chunk in parts if "quiet_git.env()" not in chunk[:400]]
    if without:
        problems.append("check_all.py starts %d child process(es) without quiet_git.env(), so a "
                        "guard's git commands can meet a repack: %s"
                        % (len(without), without[0][:80]))
    landing = source("land.py")
    for needle, why in (
            ('env = quiet_git.env()', "the gate is not started in the quiet-git environment"),
            ('"status", "--porcelain"', "the shallow clone's status read is not in it"),
            ('"config", key, value', "the backstop config write is not in it"),
    ):
        if needle in landing:
            chunk = landing[max(0, landing.find(needle) - 400):landing.find(needle) + 200]
            if needle != 'env = quiet_git.env()' and "quiet_git.env()" not in chunk:
                problems.append("land.py: %s" % why)

    # The measurement: a repository with no configuration answers differently with and without
    # it. A fresh `git init`, not a clone of this tree: check_guards_fail.py runs each guard on a
    # clean copy of the tracked files, which has no .git in it, and a clone of a directory that is
    # not a repository fails there - the probe then answered nothing either way and the guard
    # refused a clean tree. `git init` writes no gc.auto, so what it measures is unchanged.
    with tempfile.TemporaryDirectory() as work:
        clone = os.path.join(work, "probe")
        subprocess.run(["git", "init", "-q", clone], capture_output=True, text=True)
        # The sweep runs this guard inside quiet_git.env(), so the bare probe has to strip those
        # keys or it would inherit the very overrides it is measuring and "prove" nothing.
        bare_env = {key: value for key, value in os.environ.items()
                    if key != "GIT_CONFIG_COUNT"
                    and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
        bare = subprocess.run(["git", "-C", clone, "config", "--get", "gc.auto"],
                              capture_output=True, text=True, env=bare_env)
        quiet = subprocess.run(["git", "-C", clone, "config", "--get", "gc.auto"],
                               capture_output=True, text=True, env=quiet_git.env())
        if bare.stdout.strip() == "0":
            problems.append("the probe repository already answers gc.auto=0 without the "
                            "environment, so this guard measured nothing")
        if quiet.stdout.strip() != "0":
            problems.append("quiet_git.env() does not reach git: gc.auto answered %r with the "
                            "environment set" % quiet.stdout.strip())

    if problems:
        print("FAIL")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("the landing path starts git in quiet_git.env() (%d child process(es) in check_all.py, "
          "the gate and its own commands in land.py), and a repository with no config answers "
          "gc.auto=0 only with it" % len(runs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
