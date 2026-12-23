"""What a reader gets from `pip install`, not from a clone.

The bug these tests exist for: the wheel declared package data for `.html`,
`.css` and `.js` and the console also serves `.svg` and `.png` favicons, so an
installed console would have loaded without them and nobody would have noticed
until a page showed a broken icon. A file type added to the web directory has to
fail a test, not a browser.
"""

from __future__ import annotations

import io
import os
import re
import unittest

from beaconhunter import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(path: str) -> str:
    with io.open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


class VersionTests(unittest.TestCase):
    def test_the_version_is_declared_once(self):
        pyproject = read("pyproject.toml")
        self.assertIn('dynamic = ["version"]', pyproject)
        self.assertNotIn('version = "', pyproject,
                         "pyproject.toml must not hard-code a version as well")
        self.assertIn('version = { attr = "beaconhunter.__version__" }', pyproject)

    def test_the_engine_stamps_the_same_version_into_a_result(self):
        from beaconhunter import analyze

        self.assertEqual(analyze.ENGINE_VERSION, __version__)
        self.assertEqual(analyze.engine_identity()["version"], __version__)

    def test_the_version_looks_like_a_version(self):
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+$")


class PackageDataTests(unittest.TestCase):
    def test_every_file_type_in_the_web_directory_is_declared(self):
        web = os.path.join(ROOT, "beaconhunter", "web")
        present = {os.path.splitext(name)[1] for name in os.listdir(web)
                   if os.path.isfile(os.path.join(web, name)) and not name.endswith(".py")}
        pyproject = read("pyproject.toml")
        declared = set(re.findall(r'"\*(\.[a-z0-9]+)"', pyproject))
        self.assertTrue(present.issubset(declared),
                        "not in [tool.setuptools.package-data]: %s" % sorted(present - declared))

    def test_every_asset_the_page_loads_exists_and_is_declared(self):
        web = os.path.join(ROOT, "beaconhunter", "web")
        page = read(os.path.join("beaconhunter", "web", "index.html"))
        declared = set(re.findall(r'"\*(\.[a-z0-9]+)"', read("pyproject.toml")))
        # assets the page loads; a link to a generated document such as
        # llms.txt is not an asset and is not shipped in the wheel
        assets = {".js", ".css", ".svg", ".png", ".ico", ".woff2", ".json", ".html"}
        referenced = {ref for ref in re.findall(r'(?:src|href)="([^"#:]+)"', page)
                      if os.path.splitext(ref)[1] in assets}
        self.assertTrue(referenced, "index.html loads no assets?")
        for reference in sorted(referenced):
            path = os.path.join(web, reference)
            self.assertTrue(os.path.exists(path), "index.html loads a missing file: %s" % reference)
            self.assertIn(os.path.splitext(reference)[1], declared,
                          "%s is not in package-data, so the wheel would omit it" % reference)


class EntryPointTests(unittest.TestCase):
    def test_the_console_script_points_at_a_callable(self):
        from beaconhunter import cli

        self.assertTrue(callable(cli.main))
        self.assertIn('beaconhunter = "beaconhunter.cli:main"', read("pyproject.toml"))

    def test_no_runtime_dependencies(self):
        pyproject = read("pyproject.toml")
        self.assertIn("dependencies = []", pyproject)


if __name__ == "__main__":
    unittest.main()
