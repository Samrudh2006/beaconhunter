"""The site's generated files have to come from their generator.

`scripts/build_static.py` rewrites the schema.org block on four pages and the
demo bundle. If it no longer reproduces what is committed, then the committed
page and the generator have parted ways - which is how the facts page once lost
the suite link, the external-capture figure and the report block without anyone
noticing. These tests regenerate in memory and compare.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCK = re.compile(r'<script type="application/ld\+json">\n(.*?)\n</script>', re.S)


def _module():
    spec = importlib.util.spec_from_file_location(
        "build_static", os.path.join(ROOT, "scripts", "build_static.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load(*parts):
    with open(os.path.join(ROOT, *parts)) as handle:
        return json.load(handle)


class TheConsoleIsTheSameCodeTests(unittest.TestCase):
    """The README's limit: "the browser engine is the same code, not a port".

    The console that ships in docs/demo is served to a reader and the one in
    beaconhunter/web is served by `beaconhunter serve`. A port would be a second copy that
    drifts; a copy is only safe while it is byte-identical, so that is what this compares -
    every script and the stylesheet, by content, not by name.
    """

    FILES = ("app.js", "tabs.js", "icons.js", "engine.worker.js", "style.css")

    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), "rb") as handle:
            return handle.read()

    def test_every_console_file_is_byte_identical_in_the_build(self):
        for name in self.FILES:
            self.assertEqual(self.read("beaconhunter", "web", name), self.read("docs", "demo", name),
                             "docs/demo/%s is not the file the CLI serves - run "
                             "scripts/build_static.py" % name)

    def test_the_manifest_hashes_the_bytes_it_serves(self):
        # The Python engine is not copied - it is zipped and fetched by content hash - so a
        # byte comparison is the wrong tool for it. What holds the limit is that the manifest
        # hashes exactly the files in the build: recompute both digests from the committed
        # bytes and require them to match. A console running a different engine, or a bundle
        # that was rebuilt without the manifest, fails here.
        import hashlib
        bundle = json.loads(self.read("docs", "demo", "engine.json"))
        engine = hashlib.sha256(self.read("docs", "demo", "beaconhunter.zip")).hexdigest()
        self.assertEqual(bundle["sha256"], engine,
                         "engine.json names a zip digest the committed zip does not have")
        code = hashlib.sha256()
        for name in ("app.js", "tabs.js", "engine.worker.js", "style.css"):
            code.update(self.read("docs", "demo", name))
        self.assertEqual(bundle["console_sha256"], code.hexdigest(),
                         "engine.json names a console digest the committed scripts do not have")


class StructuredDataTests(unittest.TestCase):
    def setUp(self):
        self.module = _module()
        self.block = self.module.structured_data(_load("results", "eval.json"), _load("results", "bench.json"))

    def _committed(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
            match = BLOCK.search(handle.read())
        self.assertIsNotNone(match, "%s has no schema.org block" % os.path.join(*parts))
        return json.loads(match.group(1))

    def test_the_facts_page_matches_the_generator(self):
        self.assertEqual(self._committed("docs", "facts.html"), self.block)

    def test_the_entry_page_keeps_the_block_the_results_produce(self):
        # The landing page itself belongs to the design lane and is built by its
        # own generator. What this test owns is the invisible part: the block has
        # to be there, and it has to say what the committed results say.
        self.assertEqual(self._committed("docs", "index.html"), self.block)

    def test_the_entry_page_still_sends_people_to_the_demo(self):
        with open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("./demo/", page)

    def test_the_console_page_matches_the_generator(self):
        self.assertEqual(self._committed("beaconhunter", "web", "index.html"), self.block)

    def test_the_served_console_page_matches_the_generator(self):
        self.assertEqual(self._committed("docs", "demo", "index.html"), self.block)

    def test_the_block_names_the_suite_and_the_report(self):
        self.assertIn("https://samrudh2006.github.io/soc-suite/", self.block["sameAs"])
        self.assertEqual(self.block["subjectOf"]["@type"], "TechArticle")

    def test_every_number_in_the_block_comes_from_a_result_file(self):
        evaluated = _load("results", "eval.json")
        bench = _load("results", "bench.json")
        combined = evaluated["combined"]
        values = {p["name"]: p["value"] for p in self.block["additionalProperty"]}
        self.assertEqual(values["Captures evaluated"], str(len(evaluated["captures"])))
        self.assertEqual(values["Packets parsed"], str(bench["totals"]["packets"]))
        self.assertEqual(values["Flows parsed"], str(bench["totals"]["flows"]))
        self.assertEqual(values["Labelled C2 endpoints found"],
                         "%d of %d" % (combined["endpoints_matched"], combined["endpoints_total"]))
        self.assertEqual(values["Combined precision"], "%.3f" % combined["precision"])


class DemoBundleTests(unittest.TestCase):
    def test_the_bundle_carries_every_engine_module(self):
        import zipfile

        path = os.path.join(ROOT, "docs", "demo", "beaconhunter.zip")
        with zipfile.ZipFile(path) as bundle:
            names = set(bundle.namelist())
        package = os.path.join(ROOT, "beaconhunter")
        expected = {"beaconhunter/" + name for name in os.listdir(package) if name.endswith(".py")}
        self.assertTrue(expected.issubset(names), sorted(expected - names))
        self.assertIn("data/popular-domains-top1m.csv.gz", names)

    def test_the_bundle_entries_have_fixed_timestamps(self):
        import zipfile

        path = os.path.join(ROOT, "docs", "demo", "beaconhunter.zip")
        with zipfile.ZipFile(path) as bundle:
            for info in bundle.infolist():
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0), info.filename)
