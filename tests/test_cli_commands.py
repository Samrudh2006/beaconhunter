"""The commands an analyst actually types.

Every test here calls `cli.main` with an argument list, because the bugs this
file exists for were invisible to tests that called the modules directly: the
`case` subparser never defined `--json` while the handler read it, so `case
list` raised AttributeError on every run and no test noticed, and `case import`
read the beacon candidate list only, so a capture whose finding was a session
opened nineteen cases for the wrong endpoints and none for the right one. Both
are argument-parsing and selection bugs, and both live above the module layer.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import time
import unittest

from beaconhunter import cli

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import make_sample  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


def run(argv: list) -> tuple:
    """(exit code, stdout, stderr) for one command line."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:          # argparse rejects a bad argument
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


def analysis_payload() -> dict:
    """One finding that crossed a line, and three candidates that did not."""
    return {
        "file": "capture-1.pcap",
        "beacons": [
            {"client": "10.0.0.5", "server": "203.0.113.9", "server_port": 443,
             "score": 70.1, "method": "reconnect", "events": 24, "interval_median": 60.0,
             "jitter_pct": 0.0, "tier": "medium", "reasons": ["24 events every 60s"]},
            {"client": "10.0.0.5", "server": "198.51.100.20", "server_port": 443,
             "score": 31.0, "method": "reconnect", "events": 4},
        ],
        "sessions": [
            {"client": "10.0.0.5", "server": "198.51.100.7", "server_port": 443,
             "score": 55.0, "packets": 30, "duration_s": 74.0,
             "reasons": ["TLS ClientHello without SNI"]},
        ],
        "dns_tunnels": [],
    }


class CaseCommandTests(unittest.TestCase):
    def setUp(self):
        self.dir = mkcase(prefix="bh-cli-")
        self.store = os.path.join(self.dir, "cases.json")
        self.analysis = os.path.join(self.dir, "analysis.json")
        with open(self.analysis, "w") as fh:
            json.dump(analysis_payload(), fh)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_case_list_runs(self):
        # the handler reads args.json, and the subparser used to not define it
        code, out, err = run(["case", "list", "--store", self.store])
        self.assertEqual(code, 0)
        self.assertIn("case", out)
        self.assertIn("0 cases", err)

    def test_case_suppressions_runs(self):
        code, out, err = run(["case", "suppressions", "--store", self.store])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "")

    def test_case_list_json_is_machine_readable(self):
        run(["case", "import", "--json-path", self.analysis, "--store", self.store])
        code, out, err = run(["case", "list", "--store", self.store, "--json"])
        self.assertEqual(code, 0)
        rows = json.loads(out)
        self.assertEqual(len(rows), 2)

    def test_import_takes_what_crossed_a_line_and_says_what_it_left(self):
        code, out, err = run(["case", "import", "--json-path", self.analysis,
                              "--store", self.store])
        self.assertEqual(code, 0)
        with open(self.store) as fh:
            store = json.load(fh)
        servers = sorted(case["server"] for case in store["cases"])
        self.assertEqual(servers, ["198.51.100.7", "203.0.113.9"])
        self.assertIn("1 candidate(s) stayed below the published line", out)

    def test_mark_accepts_a_fragment_of_the_case_id(self):
        run(["case", "import", "--json-path", self.analysis, "--store", self.store])
        code, out, err = run(["case", "mark", "--store", self.store, "--id", "198.51.100.7",
                              "--state", "benign", "--reason", "verified benign", "--by", "sam"])
        self.assertEqual(code, 0, err)
        self.assertIn("benign", out)
        with open(self.store) as fh:
            store = json.load(fh)
        self.assertEqual(len(store["suppressions"]), 1)
        self.assertEqual(store["suppressions"][0]["server"], "198.51.100.7")

    def test_mark_refuses_a_fragment_that_matches_more_than_one_case(self):
        run(["case", "import", "--json-path", self.analysis, "--store", self.store])
        code, out, err = run(["case", "mark", "--store", self.store, "--id", "10.0.0.5",
                              "--state", "benign"])
        self.assertEqual(code, 2)
        self.assertIn("matches", err)

    def test_mark_refuses_a_state_the_store_does_not_know(self):
        run(["case", "import", "--json-path", self.analysis, "--store", self.store])
        code, out, err = run(["case", "mark", "--store", self.store, "--id", "198.51.100.7",
                              "--state", "probably"])
        self.assertEqual(code, 2)
        self.assertIn("unknown state", err)


class ExportCommandTests(unittest.TestCase):
    def setUp(self):
        self.dir = mkcase(prefix="bh-cli-export-")
        self.analysis = os.path.join(self.dir, "analysis.json")
        with open(self.analysis, "w") as fh:
            json.dump(analysis_payload(), fh)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_export_writes_one_rule_per_finding_that_crossed_a_line(self):
        out = os.path.join(self.dir, "rules")
        code, stdout, err = run(["export", "--json-path", self.analysis,
                                 "--format", "sigma", "--out", out])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(os.listdir(out)), 2)
        self.assertIn("crossed a published line", stdout)

    def test_all_exports_every_candidate(self):
        out = os.path.join(self.dir, "all")
        code, stdout, err = run(["export", "--json-path", self.analysis,
                                 "--format", "sigma", "--out", out, "--all"])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(os.listdir(out)), 3)


class WatchCommandTests(unittest.TestCase):
    def setUp(self):
        self.dir = mkcase(prefix="bh-cli-watch-")
        self.capture = os.path.join(self.dir, "capture-1.pcap")
        with open(self.capture, "wb") as fh:
            fh.write(make_sample.build())
        old = time.time() - 60
        os.utime(self.capture, (old, old))
        self.store = os.path.join(self.dir, "cases.json")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_one_pass_analyses_the_capture_and_queues_the_case(self):
        code, out, err = run(["watch", self.dir, "--cases", self.store, "--once",
                              "--settle", "0", "--interval", "0.1"])
        self.assertEqual(code, 0, err)
        self.assertIn("203.0.113.9", out)
        self.assertIn("1 case(s) opened", err)
        with open(self.store) as fh:
            store = json.load(fh)
        self.assertEqual(len(store["cases"]), 1)

    def test_a_second_pass_over_the_same_directory_does_nothing(self):
        run(["watch", self.dir, "--cases", self.store, "--once", "--settle", "0"])
        code, out, err = run(["watch", self.dir, "--cases", self.store, "--once",
                              "--settle", "0", "--json", os.path.join(self.dir, "pass.json")])
        self.assertEqual(code, 0, err)
        self.assertIn("0 capture(s) analysed", err)
        with open(os.path.join(self.dir, "pass.json")) as fh:
            self.assertEqual(json.load(fh), [])

    def test_a_directory_that_does_not_exist_is_refused(self):
        code, out, err = run(["watch", os.path.join(self.dir, "nope"), "--once"])
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)
