"""The landing script's argument shape, so a swap for a different script fails here.

scripts/push.sh takes (repository, message, paths) and is bash. Two things have gone wrong with landing
scripts in this fleet in one night: a bespoke script was replaced by the canonical because the filename
matched, and the canonical's arguments were appended to a script that reads them as a branch. Neither
failed a test - the canonical's own bytes are guarded by check_push_copy, but nothing tested the shape
its caller uses.

These cases are about the shape and they stop before anything leaves the machine: no arguments at all,
and a first argument that is not a repository.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUSH = os.path.join(ROOT, "scripts", "push.sh")


def decode(raw: bytes) -> str:
    """Text from a subprocess, whichever encoding the platform's shell used.

    Windows bash hands its output back as UTF-16LE, so a case that reads `text=True` sees
    "w\x00i\x00n\x00d\x00o\x00w\x00s" and cannot find a word it is looking for. Measured
    2027-01-02: both cases below passed on five matrix jobs and failed on windows-latest, which reads
    as a broken contract on the one platform where nothing was wrong with the script.
    """
    if b"\x00" in raw:
        try:
            return raw.decode("utf-16-le", errors="replace")
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace")


def run(*args):
    # bash, because this script is bash: `sh` fails on its `set -o pipefail` before it reads an
    # argument, which would make every case below pass for the wrong reason.
    done = subprocess.run(["bash", PUSH] + list(args), cwd=ROOT, capture_output=True, timeout=60)
    return subprocess.CompletedProcess(done.args, done.returncode, decode(done.stdout),
                                       decode(done.stderr))


class TheLandingScriptTakesRepoMessagePaths(unittest.TestCase):
    def setUp(self):
        if sys.platform.startswith("win"):
            # Measured on windows-latest, 2027-01-02: `bash` there resolves to WSL, which answers
            # "Windows Subsystem for Linux has no installed distributions" - the script cannot be run
            # on that job at all, so a case there would test the absence of bash, not the contract.
            # The shape is still checked on the five jobs that can run it, and the skip says so rather
            # than passing quietly.
            raise unittest.SkipTest("windows-latest has no bash: `bash` resolves to WSL with no "
                                    "installed distribution, so scripts/push.sh cannot run there")
    def test_it_refuses_to_run_with_no_arguments(self):
        done = run()
        self.assertNotEqual(done.returncode, 0,
                            "push.sh ran with no repository argument and exited 0")
        said = (done.stdout + done.stderr).lower()
        self.assertIn("$1", said,
                      "the refusal does not name the missing first argument, so this is not the "
                      "canonical's shape: %s" % said.strip()[:300])

    def test_the_first_argument_is_a_repository_and_is_named_when_it_is_wrong(self):
        missing = os.path.join(ROOT, "no-such-directory-for-the-contract-test")
        done = run(missing, "a message")
        self.assertNotEqual(done.returncode, 0, "push.sh accepted a repository that does not exist")
        said = done.stdout + done.stderr
        self.assertIn("cannot change to", said,
                      "the first argument was not read as a directory: %s" % said.strip()[:300])
        self.assertIn(missing, said)


if __name__ == "__main__":
    unittest.main()
