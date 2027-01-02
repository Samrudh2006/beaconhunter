"""The gate wrapper's resume logic: a killed sweep is continued, not restarted.

check_all.py takes about a minute on a quiet box and longer when it is busy, so a caller
with a short budget kills it. Before this, a killed sweep reported nothing and the
natural workaround - piping it through tail and reading the pipe's status - turned a red
gate green. ``scripts/gate.sh`` runs it in the background with a log and a state file;
``check_all.py --state ... --resume`` writes each guard down as it passes and skips those
on the next call.

These tests pin the part that is easy to get wrong: a resumed run must skip a guard that
is recorded green, and a fresh run must not.
"""

import contextlib
import io
import os
import stat
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402  (the guard runner, imported from scripts/)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


def write_guard(path, exit_code):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("import sys\nsys.exit(%d)\n" % exit_code)
    return path


class Resume(unittest.TestCase):
    def setUp(self):
        self.dir = mkcase(prefix="gate-test-")
        self.state = os.path.join(self.dir, "state")
        self.original = check_all.guards
        # run_all ends by running the test suite through subprocess. Left alone, a test
        # that calls run_all starts the suite that is running it, which recurses until
        # something times out. The suite and the pytest census are answered here instead.
        self.real_run = check_all.subprocess.run

        class Done:
            def __init__(self, code=0, out="", err=""):
                self.returncode, self.stdout, self.stderr = code, out, err

        def fake_run(cmd, *a, **kw):
            joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
            if "unittest" in joined:
                return Done(0, "", "Ran 1 test in 0.001s\n\nOK")
            if "pytest" in joined:
                return Done(0, "tests/test_x.py::test_a\n", "")
            return self.real_run(cmd, *a, **kw)

        check_all.subprocess.run = fake_run

    def tearDown(self):
        check_all.guards = self.original
        check_all.subprocess.run = self.real_run

    def run_gate(self, guard, resume):
        check_all.guards = lambda: [(guard, [])]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = check_all.run_all(verbose=True, state_path=self.state, resume=resume)
        return code, out.getvalue()

    def test_a_failing_guard_is_not_skipped_and_the_run_stops_red(self):
        guard = write_guard(os.path.join(self.dir, "guard_fail.py"), 1)
        code, _ = self.run_gate(guard, resume=False)
        self.assertEqual(code, 1, "a failing guard did not fail the run")

    def test_a_guard_recorded_green_is_skipped_on_resume(self):
        guard = write_guard(os.path.join(self.dir, "guard_fail.py"), 1)
        with open(self.state, "w", encoding="utf-8") as fh:
            fh.write("ok %s\n" % os.path.relpath(guard, check_all.ROOT))
        code, out = self.run_gate(guard, resume=True)
        # The overall code is the floor's business (one guard is below this repository's
        # floor); what is tested is that the recorded-green guard was skipped rather than
        # re-run - and this guard fails whenever it runs.
        self.assertIn("green earlier in this run", out)
        self.assertNotIn("FAIL", out, "resume re-ran a guard that was already green: %r" % out)

    def test_resume_without_a_state_file_still_runs_everything(self):
        guard = write_guard(os.path.join(self.dir, "guard_ok.py"), 0)
        code, out = self.run_gate(guard, resume=True)
        self.assertNotIn("green earlier in this run", out)
        self.assertIn("ok   ", out, "a fresh run did not run the guard")

    def test_a_green_guard_is_written_down_as_it_passes(self):
        guard = write_guard(os.path.join(self.dir, "guard_ok.py"), 0)
        # The second guard does not exist, so the run stops at it - which is exactly the
        # moment the state file has to already hold the first one.
        check_all.guards = lambda: [(guard, []), (guard + "2", [])]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = check_all.run_all(verbose=False, state_path=self.state, resume=False)
        self.assertEqual(code, 1, "a guard that cannot run did not fail the run")
        with open(self.state, encoding="utf-8") as fh:
            recorded = fh.read()
        self.assertIn("ok %s" % os.path.relpath(guard, check_all.ROOT), recorded,
                      "the guard that passed was not recorded before the next one ran")

    def test_the_wrapper_can_regenerate_the_stamps_before_it_gates(self):
        """A patch that changes page bytes invalidates a stamp that names those bytes, so
        applying a patch and regenerating the stamps is one operation, not two."""
        with open(os.path.join(check_all.ROOT, "scripts", "gate.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("--regen", text, "the wrapper has no regeneration step")
        for generator in ("stamp_facts.py --write", "build_static.py",
                          "stamp_data_commit.py", "render_figures.py",
                          "render_llms.py", "check_test_count.py --write"):
            self.assertIn(generator, text, "%s is not in the regeneration step" % generator)
        start = text.index("regen() {")
        end = text.index("case \"${1:---start}\"")
        for line in text[start:end].splitlines():
            stripped = line.strip()
            if stripped.startswith("python3 "):
                self.assertNotIn("|", stripped,
                                 "a regeneration step is piped, so its status is the pipe's: %r"
                                 % stripped)


class Wrapper(unittest.TestCase):
    def test_the_wrapper_exists_and_is_executable(self):
        path = os.path.join(check_all.ROOT, "scripts", "gate.sh")
        self.assertTrue(os.path.exists(path), "scripts/gate.sh is missing")
        mode = os.stat(path).st_mode
        self.assertTrue(mode & stat.S_IXUSR, "scripts/gate.sh is not executable")
        # The worktree bit is not what a clone gets: the mode has to be in the index, or
        # a fresh clone lands with a wrapper nobody can run - which is how this was found.
        listing = subprocess.run(["git", "ls-files", "-s", "scripts/gate.sh"],
                                 cwd=check_all.ROOT, capture_output=True, text=True).stdout
        self.assertTrue(listing.startswith("100755"),
                        "scripts/gate.sh is committed without the executable bit: %r" % listing)

    def test_the_wrapper_captures_the_status_instead_of_piping_it(self):
        with open(os.path.join(check_all.ROOT, "scripts", "gate.sh"), encoding="utf-8") as fh:
            text = fh.read()
        # The gate itself must never be piped: the pipeline's status is the last command's.
        gate_lines = [line.strip() for line in text.splitlines()
                      if "GATE >" in line or ("$GATE" in line and ">" in line)]
        self.assertTrue(gate_lines, "the wrapper does not run the gate anywhere")
        for line in gate_lines:
            self.assertNotIn("|", line, "the gate is piped, so its status is the pipe's: %r" % line)
        self.assertIn('echo \\$? >', text, "the wrapper does not capture the gate's exit code")
        self.assertIn("--state", text, "the wrapper does not give the gate a state file to resume from")
        self.assertIn("--resume", text, "the wrapper never resumes a killed run")


if __name__ == "__main__":
    unittest.main()
