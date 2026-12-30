"""Commits are made through one script that sets his identity, because hooks do not run here.

The rule is that every commit is authored and committed by Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>. A typo put a wrong name on a pushed commit; the fix was an
amend, and the amend only existed because nothing checked before the commit.

This sandbox injects core.hooksPath=/dev/null through GIT_CONFIG_PARAMETERS, which beats
.git/config. A later -c on the same command line beats the injected one, so a hook runs
exactly when the commit command re-enables it - which is why a wired .githooks was silent
here until scripts/commit.sh passed -c core.hooksPath=.githooks. The script re-enables the
hook and also runs the checks itself, so enforcement does not depend on remembering a flag.

scripts/commit.sh sets the identity itself (no place left to type it), runs the identity
check on what the commit would carry, runs the staged-tree check, commits, and reads the
commit back.
"""

import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "commit.sh")
HOOK = os.path.join(ROOT, ".githooks", "pre-commit")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class CommitProcedure(unittest.TestCase):
    def test_the_script_sets_the_identity_itself(self):
        text = read(SCRIPT)
        self.assertIn('NAME="Venkata Satya Samrudh Dwivedula"', text)
        self.assertIn('EMAIL="samrudhdwivedula12@gmail.com"', text)
        for var in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
                    "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
            self.assertIn("export %s=" % var, text,
                          "%s is not set by the script, so it can be wrong at the command line" % var)

    def test_the_script_checks_before_it_commits(self):
        text = read(SCRIPT)
        check = text.index("check_commit_identity.py --staged-identity")
        commit = text.index("git -c user.name=")
        self.assertLess(check, commit,
                        "the identity is checked after the commit, which is the failure mode")

    def test_the_script_reads_the_commit_back(self):
        text = read(SCRIPT)
        self.assertIn("git log -1 --format=", text)
        self.assertIn("--limit 1", text)

    def test_the_hook_checks_identity_too_for_clones_where_hooks_run(self):
        text = read(HOOK)
        self.assertIn("check_commit_identity.py --staged-identity", text,
                      "a clone with hooks wired should refuse a wrong identity before the commit")
        self.assertIn("check_staged.py", text)


    def test_the_script_re_enables_the_hook_for_its_own_commit(self):
        """The injected core.hooksPath=/dev/null beats .git/config; a later -c beats it."""
        text = read(SCRIPT)
        self.assertIn("-c core.hooksPath=.githooks", text,
                      "the commit command does not re-enable the hook, so the hook stays silent")

    def test_the_hook_says_it_ran(self):
        """A hook that prints nothing is indistinguishable from a hook that never fired."""
        text = read(HOOK)
        self.assertIn("pre-commit:", text)


if __name__ == "__main__":
    unittest.main()
