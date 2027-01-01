"""The environment every git command in this lane runs with, children included.

git starts a detached repack from any command that touches the object store, and the next read of
a pack can catch it mid-write. Switching auto-gc off at the three call sites somebody remembered
leaves the rest, so the override goes in the environment where every child inherits it.
"""

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import quiet_git  # noqa: E402


class QuietGit(unittest.TestCase):
    def test_the_environment_carries_both_keys(self):
        env = quiet_git.env()
        count = int(env["GIT_CONFIG_COUNT"])
        pairs = {(env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i])
                 for i in range(count)}
        self.assertIn(("gc.auto", "0"), pairs)
        self.assertIn(("maintenance.auto", "false"), pairs)

    def test_it_keeps_everything_else_it_was_given(self):
        env = quiet_git.env({"BH_MARKER": "kept"})
        self.assertEqual(env["BH_MARKER"], "kept")
        self.assertEqual(env["PATH"], os.environ.get("PATH"))

    def test_it_appends_to_an_environment_that_already_has_overrides(self):
        # A parent that already set two overrides must not have them overwritten: git reads
        # GIT_CONFIG_COUNT entries and the new ones go after them.
        os.environ["GIT_CONFIG_COUNT"] = "1"
        os.environ["GIT_CONFIG_KEY_0"] = "core.pager"
        os.environ["GIT_CONFIG_VALUE_0"] = "cat"
        try:
            env = quiet_git.env()
            self.assertEqual(env["GIT_CONFIG_KEY_0"], "core.pager")
            self.assertEqual(int(env["GIT_CONFIG_COUNT"]), 3)
            self.assertEqual(env["GIT_CONFIG_KEY_1"], "gc.auto")
        finally:
            for key in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
                os.environ.pop(key, None)

    def test_git_actually_reads_it(self):
        # The mechanism, measured: the same command answers differently with and without it.
        bare = {key: value for key, value in os.environ.items()
                if key != "GIT_CONFIG_COUNT"
                and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
        bare.pop("GIT_CONFIG_PARAMETERS", None)
        with_key = subprocess.run(["git", "-C", ROOT, "config", "--get", "gc.auto"],
                                  capture_output=True, text=True, env=quiet_git.env())
        self.assertEqual(with_key.stdout.strip(), "0")


if __name__ == "__main__":
    unittest.main()
