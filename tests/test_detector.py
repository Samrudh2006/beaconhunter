"""A detector an analyst writes: validated before it runs, refused when it lies."""

from __future__ import annotations

import json
import os
import unittest

from beaconhunter import detector
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

ROW = {"server_port": 445, "events": 6, "score": 61.0, "method": "reconnect",
       "jitter_pct": 22.5, "client_bytes": 250000, "server_bytes": 1000,
       "server": "203.0.113.9", "sni": None}


class ValidateTests(unittest.TestCase):
    def test_the_shipped_example_is_valid(self):
        self.assertEqual(detector.validate(detector.EXAMPLE), [])

    def test_an_unknown_field_is_refused_with_the_known_ones_named(self):
        problems = detector.validate({**detector.EXAMPLE,
                                      "conditions": [{"field": "packet_loss", "op": "eq",
                                                      "value": 1}]})
        self.assertTrue(any("unknown field" in p and "server_port" in p for p in problems))

    def test_an_unknown_operator_is_refused(self):
        problems = detector.validate({**detector.EXAMPLE,
                                      "conditions": [{"field": "events", "op": "approx",
                                                      "value": 4}]})
        self.assertTrue(any("unknown operator" in p for p in problems))

    def test_a_value_of_the_wrong_type_is_refused(self):
        problems = detector.validate({**detector.EXAMPLE,
                                      "conditions": [{"field": "events", "op": "gte",
                                                      "value": "four"}]})
        self.assertTrue(any("value must be int" in p for p in problems))

    def test_an_integer_is_accepted_where_a_float_is_expected(self):
        spec = {**detector.EXAMPLE,
                "conditions": [{"field": "jitter_pct", "op": "gte", "value": 15}]}
        self.assertEqual(detector.validate(spec), [])

    def test_a_rule_without_a_description_is_refused(self):
        spec = {k: v for k, v in detector.EXAMPLE.items() if k != "description"}
        self.assertTrue(any("description is required" in p for p in detector.validate(spec)))

    def test_a_bad_severity_is_refused(self):
        self.assertTrue(any("severity" in p
                            for p in detector.validate({**detector.EXAMPLE,
                                                        "severity": "urgent"})))

    def test_a_bad_name_is_refused(self):
        self.assertTrue(any("name must be" in p
                            for p in detector.validate({**detector.EXAMPLE,
                                                        "name": "SMB Rule!"})))

    def test_a_pattern_that_does_not_compile_is_refused(self):
        spec = {**detector.EXAMPLE,
                "conditions": [{"field": "server", "op": "matches", "value": "[unclosed"}]}
        self.assertTrue(any("does not compile" in p for p in detector.validate(spec)))

    def test_a_pattern_on_a_numeric_field_is_refused(self):
        spec = {**detector.EXAMPLE,
                "conditions": [{"field": "events", "op": "matches", "value": "6"}]}
        self.assertTrue(any("only applies to text fields" in p for p in detector.validate(spec)))


class RunTests(unittest.TestCase):
    def test_all_requires_every_condition(self):
        spec = {**detector.EXAMPLE}
        self.assertTrue(detector.matches(spec, ROW))
        self.assertFalse(detector.matches(spec, {**ROW, "events": 1}))

    def test_any_requires_one(self):
        spec = {**detector.EXAMPLE, "match": "any",
                "conditions": [{"field": "server_port", "op": "eq", "value": 445},
                               {"field": "server_port", "op": "eq", "value": 8080}]}
        self.assertTrue(detector.matches(spec, ROW))

    def test_null_operators_work_on_a_missing_name(self):
        self.assertTrue(detector.matches({"name": "no-sni-check", "description": "d",
                                          "severity": "low", "conditions": [
                                              {"field": "sni", "op": "is_null"}]}, ROW))

    def test_run_counts_matches_and_refuses_an_invalid_spec(self):
        out = detector.run(detector.EXAMPLE, [ROW, {**ROW, "server_port": 443}])
        self.assertEqual(out["matches"], 1)
        with self.assertRaises(ValueError):
            detector.run({**detector.EXAMPLE, "severity": "nope"}, [ROW])

    def test_rows_come_from_a_capture_result(self):
        result = {"beacons": [{"server": "1.2.3.4", "server_port": 443, "score": 60}],
                  "sessions": [{"server": "5.6.7.8", "server_port": 80, "score": 70}],
                  "dns_tunnels": [{"domain": "x.example", "score": 80}]}
        rows = detector.rows_from_result(result)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["method"], "beacon")
        self.assertEqual(rows[1]["method"], "session")

    def test_an_operator_against_a_missing_field_does_not_match(self):
        spec = {"name": "port-check", "description": "d", "severity": "low",
                "conditions": [{"field": "server_port", "op": "eq", "value": 445}]}
        self.assertFalse(detector.matches(spec, {"server": "203.0.113.9"}))


class InstallTests(unittest.TestCase):
    def test_install_writes_the_spec_and_returns_a_commit_command(self):
        directory = mkcase(prefix="bh-detectors-")
        written = detector.install(detector.EXAMPLE, directory=directory)
        self.assertTrue(os.path.exists(written["path"]))
        with open(written["path"]) as fh:
            loaded = json.load(fh)
        self.assertEqual(loaded["name"], detector.EXAMPLE["name"])
        self.assertIn("git add", written["command"])
        self.assertIn("git commit", written["command"])

    def test_install_refuses_an_invalid_spec(self):
        with self.assertRaises(ValueError):
            detector.install({**detector.EXAMPLE, "severity": "nope"},
                             directory=mkcase())

    def test_load_validates_what_it_reads(self):
        directory = mkcase(prefix="bh-detectors-")
        path = os.path.join(directory, "bad.json")
        with open(path, "w") as fh:
            json.dump({**detector.EXAMPLE, "severity": "nope"}, fh)
        with self.assertRaises(ValueError):
            detector.load(path)


class ConsolePanelTests(unittest.TestCase):
    """The panel has to exist in the page that ships, not only in the sources."""

    def test_the_console_page_carries_the_lab(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "beaconhunter", "web", "index.html")) as fh:
            page = fh.read()
        self.assertIn("Detector lab", page)
        for anchor in ("lab-spec", "lab-validate", "lab-run", "lab-download", "lab-out"):
            self.assertIn(anchor, page)

    def test_the_worker_validates_with_the_same_module(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "beaconhunter", "web", "engine.worker.js")) as fh:
            worker = fh.read()
        self.assertIn("from beaconhunter import analyze, detector", worker)
        self.assertIn("detector.validate(spec)", worker)
        self.assertIn("detector.rows_from_result(LAST)", worker)
        self.assertIn("detector.run(spec, rows)", worker)
        self.assertIn("detector.absent_fields(spec, rows)", worker)

    def test_the_panel_offers_a_download_and_a_commit_command_not_a_commit(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "beaconhunter", "web", "app.js")) as fh:
            app = fh.read()
        self.assertIn("git add detectors/", app)
        self.assertNotIn("api.github.com", app)


class AbsentFieldTests(unittest.TestCase):
    """A rule that names a real field the capture never carries cannot match.

    The field list is the union over the three detectors: a DNS-tunnel row has
    queries and entropy and no server_port at all. Before this, such a rule
    validated and then reported zero matches, which reads as "your rule is fine
    and the traffic is clean" when the rule could not look.
    """

    def test_a_dns_row_does_not_carry_server_port(self):
        from beaconhunter import analyze as analyze_module, detector
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        capture = os.path.join(root, "docs", "demo", "captures", "dns-tunnel-iodine.pcap")
        rows = detector.rows_from_result(analyze_module.analyze_capture(capture))
        spec = {"name": "port-rule", "description": "d", "severity": "low", "match": "all",
                "conditions": [{"field": "server_port", "op": "eq", "value": 53}]}
        self.assertEqual(detector.absent_fields(spec, rows), ["server_port"])
        self.assertEqual(detector.run(spec, rows)["matches"], 0)

    def test_a_field_the_rows_carry_is_not_called_absent(self):
        from beaconhunter import detector
        rows = [{"score": 70.0, "method": "dns"}]
        spec = {"name": "score-rule", "description": "d", "severity": "low", "match": "all",
                "conditions": [{"field": "score", "op": "gte", "value": 50}]}
        self.assertEqual(detector.absent_fields(spec, rows), [])
        self.assertEqual(detector.run(spec, rows)["matches"], 1)

    def test_no_rows_means_nothing_to_call_absent(self):
        from beaconhunter import detector
        spec = {"name": "port-rule", "description": "d", "severity": "low", "match": "all",
                "conditions": [{"field": "server_port", "op": "eq", "value": 53}]}
        self.assertEqual(detector.absent_fields(spec, []), [])
