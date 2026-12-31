"""The staleness check must watch the code the bench times, and only that code.

The bench times analyze.analyze_capture, and the guard refuses a throughput measured at a
commit older than the newest change to that code. It used to ask git for the newest commit
under `beaconhunter/*.py`, which is wider than the timed path in one direction and narrower
in none: a commit that only touched the CLI or the exporter made the guard refuse, and a
guard that refuses a change the number does not depend on is one people learn to work
around. So the set is derived by following analyze's imports, and these tests hold it to
that: rooted at analyze, closed under the imports each module in it makes, and smaller than
the package, so a return to the glob shows up here.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "beaconhunter")


def guard():
    spec = importlib.util.spec_from_file_location(
        "check_throughput", os.path.join(ROOT, "scripts", "check_throughput.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def imports_of(path):
    """The package modules one file imports, by the same reading the guard does."""
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                if node.module:
                    found.add(node.module.split(".")[0])
                else:
                    found.update(alias.name.split(".")[0] for alias in node.names)
            elif node.module and node.module.split(".")[0] == "beaconhunter":
                rest = node.module.split(".")[1:]
                if rest:
                    found.add(rest[0])
                else:
                    found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "beaconhunter" and len(parts) > 1:
                    found.add(parts[1])
    return {name for name in found if os.path.isfile(os.path.join(PACKAGE, name + ".py"))}


class TimedPathTests(unittest.TestCase):
    def setUp(self):
        self.modules = guard().engine_modules()
        self.names = {os.path.basename(path)[:-3] for path in self.modules}

    def test_the_set_is_rooted_at_the_module_the_bench_times(self):
        self.assertIn("analyze", self.names,
                      "the bench times analyze.analyze_capture, so analyze.py is the root")

    def test_the_set_is_closed_under_the_imports_its_modules_make(self):
        # A module the timed call reaches through another module is in the number too, so it
        # belongs in the set: this is what stops the set drifting behind the code.
        missing = {}
        for name in self.names:
            reached = imports_of(os.path.join(PACKAGE, name + ".py")) - self.names
            if reached:
                missing[name] = sorted(reached)
        self.assertEqual(missing, {}, "modules on the timed path are outside the watched set")

    def test_the_set_is_narrower_than_the_package(self):
        # The glob this replaced watched every .py in the package. The narrowing is the point,
        # so a set that has quietly grown back to the whole package fails here.
        package = sorted(name[:-3] for name in os.listdir(PACKAGE) if name.endswith(".py"))
        self.assertLess(len(self.names), len(package),
                        "the watched set covers the whole package again")
        for outside in ("cli", "export"):
            self.assertNotIn(outside, self.names,
                             "%s.py is not on the path the timed call takes" % outside)

    def test_a_module_outside_the_set_is_not_imported_by_anything_in_it(self):
        # The other half of closure: cli.py and export.py are excluded because nothing on the
        # timed path imports them, not because they were left out by hand.
        imported = set()
        for name in self.names:
            imported |= imports_of(os.path.join(PACKAGE, name + ".py"))
        for outside in ("cli", "export", "evaluate", "triage"):
            self.assertNotIn(outside, imported,
                             "%s.py is on the timed path and must be watched" % outside)


if __name__ == "__main__":
    unittest.main()
