"""One dropped connection must not turn the whole README check green.

The guard fetched 19 remote images and 5 live links. When one request raised it set
self.offline for the rest of the run, so every later check returned None, the summary
said "skipped", and the build passed having checked almost nothing - and it did that
silently enough that a red run looked like a network problem and a green run looked
like a check. These tests pin the corrected behaviour: one failure is one unverified
URL, a run of failures means the network is gone, a 5xx is not a broken image, and a
404 still is.
"""

from __future__ import annotations

import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "scripts", "check_readme_render.py")
spec = importlib.util.spec_from_file_location("check_readme_render", PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class Fetch:
    """A fetch stand-in: each URL maps to a list of answers, in order."""

    def __init__(self, answers):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        queue = self.answers.get(url, [404])
        return queue.pop(0) if queue else 404


class Unverifiable(unittest.TestCase):
    def test_a_server_error_is_not_a_broken_image(self):
        self.assertTrue(guard.is_unverifiable(503))
        self.assertTrue(guard.is_unverifiable(500))
        self.assertTrue(guard.is_unverifiable(429))
        self.assertTrue(guard.is_unverifiable(403))

    def test_a_missing_file_is_a_broken_image(self):
        self.assertFalse(guard.is_unverifiable(404))
        self.assertFalse(guard.is_unverifiable(410))
        self.assertFalse(guard.is_unverifiable(200))

    def test_no_answer_is_not_a_verdict(self):
        self.assertFalse(guard.is_unverifiable(None))


class NetBehaviour(unittest.TestCase):
    def test_one_failure_does_not_stop_the_run(self):
        fetch = Fetch({"a": [None, None], "b": [200], "c": [200]})
        net = guard.Net(offline=False, fetch=fetch)
        self.assertIsNone(net.status("a"))
        self.assertEqual(net.status("b"), 200)
        self.assertEqual(net.status("c"), 200)
        self.assertFalse(net.offline, "one unanswerable URL must not disable the rest")
        self.assertEqual(net.unverified, ["a"])
        self.assertIn("a", fetch.calls)

    def test_a_run_of_failures_means_no_network(self):
        fetch = Fetch({"a": [None, None], "b": [None, None], "c": [None, None], "d": [200]})
        net = guard.Net(offline=False, fetch=fetch)
        for url in ("a", "b", "c"):
            self.assertIsNone(net.status(url))
        self.assertTrue(net.offline)
        self.assertIsNone(net.status("d"))
        self.assertNotIn("d", fetch.calls, "once offline, no further requests are made")

    def test_a_server_error_is_retried_then_counted_unverified(self):
        fetch = Fetch({"a": [503, 503]})
        net = guard.Net(offline=False, fetch=fetch)
        self.assertEqual(net.status("a"), 503)
        self.assertEqual(fetch.calls.count("a"), 2)
        self.assertEqual(net.skipped, 1)
        self.assertEqual(net.unverified, ["a"])

    def test_a_server_error_that_clears_is_checked(self):
        fetch = Fetch({"a": [503, 200]})
        net = guard.Net(offline=False, fetch=fetch)
        self.assertEqual(net.status("a"), 200)
        self.assertEqual(net.skipped, 0)

    def test_a_missing_image_is_reported_rather_than_skipped(self):
        fetch = Fetch({"a": [404]})
        net = guard.Net(offline=False, fetch=fetch)
        self.assertEqual(net.status("a"), 404)
        self.assertEqual(net.skipped, 0)
        self.assertEqual(net.unverified, [])

    def test_offline_mode_makes_no_requests(self):
        fetch = Fetch({"a": [200]})
        net = guard.Net(offline=True, fetch=fetch)
        self.assertIsNone(net.status("a"))
        self.assertEqual(fetch.calls, [])


if __name__ == "__main__":
    unittest.main()
