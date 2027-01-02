"""A build a guard makes does not publish.

check_declared_console rebuilds the console to look at it, and build_static.main() used to
stamp the three published pages and rewrite their schema.org blocks underneath the guard. A
check that edits what it checks can make itself pass, and it left the tree dirty for the next
guard to trip over - which is exactly what happened, twice, with the failure blamed on the
filesystem.
"""

import hashlib
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_static  # noqa: E402
import check_declared_console  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

PAGES = ("docs/index.html", "docs/facts.html", "docs/demo/index.html")


def digests():
    found = {}
    for name in PAGES:
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            with open(path, "rb") as handle:
                found[name] = hashlib.sha256(handle.read()).hexdigest()
    return found


class BuildInPlaceTest(unittest.TestCase):
    def test_a_build_for_a_guard_leaves_the_published_pages_alone(self):
        before = digests()
        folder = mkcase()
        try:
            check_declared_console.build_demo(folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        self.assertEqual(digests(), before)

    def test_the_flag_goes_back_to_publishing_after_the_build(self):
        folder = mkcase()
        try:
            check_declared_console.build_demo(folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        self.assertTrue(build_static.IN_PLACE,
                        "the guard left build_static set to not publish")

    def test_a_publish_still_writes_in_place(self):
        # The default is the publishing one: a build someone runs by hand must stamp the
        # pages, or the site ships numbers with no commit behind them.
        source = open(os.path.join(ROOT, "scripts", "build_static.py"), encoding="utf-8").read()
        self.assertIn("IN_PLACE = True", source)


if __name__ == "__main__":
    unittest.main()
