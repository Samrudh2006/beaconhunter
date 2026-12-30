"""The README's limit: short polls are caught by the session detector, not the beacon detector.

DowntheDrain's POSTs are half a second apart inside a burst and minutes apart between bursts,
so the beacon detector measures no schedule - the page says 45.7 against the beacon cutoff of
55. The session detector catches the same endpoint. Both numbers are in the committed results,
and this holds them there: the beacon score under the cutoff, the session score over its own
cutoff, the endpoint addressed by IP literal rather than by name, and the same endpoint caught
in the second DowntheDrain capture at a different score.

The other half of the limit - an implant that polled a HOST NAME on a short schedule would
still be missed - has no capture in this corpus, so it stays unmeasured and the row says so.
"""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEACON_FLAG = 55.0
SESSION_FLAG = 50.0
ENDPOINT = "83.141.88.113"


def capture(capture_id):
    with open(os.path.join(ROOT, "results", "captures", capture_id + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


class ShortPollsAreCaughtByTheSessionDetectorTests(unittest.TestCase):
    def test_the_beacon_detector_measures_no_schedule(self):
        data = capture("mta-2026-12-01-downthedrain")
        beacon = [b for b in data.get("beacons") or [] if b["server"] == ENDPOINT]
        self.assertEqual(len(beacon), 1, "the endpoint is not in the beacon rows")
        self.assertEqual(beacon[0]["score"], 45.7)
        self.assertLess(beacon[0]["score"], BEACON_FLAG,
                        "the page's point is that the beacon detector does not flag this endpoint")

    def test_the_session_detector_catches_the_same_endpoint(self):
        data = capture("mta-2026-12-01-downthedrain")
        session = [s for s in data.get("sessions") or [] if s["server"] == ENDPOINT]
        self.assertEqual(len(session), 1)
        self.assertGreaterEqual(session[0]["score"], SESSION_FLAG,
                                "the session detector does not catch it either")
        self.assertEqual(session[0]["score"], 55.0)

    def test_the_check_in_is_addressed_by_ip_literal(self):
        # The reason the session detector catches it: the request names an address, not a host.
        data = capture("mta-2026-12-01-downthedrain")
        session = [s for s in data.get("sessions") or [] if s["server"] == ENDPOINT][0]
        self.assertIsNone(session.get("sni"), "a name in the handshake would not be an IP literal")
        self.assertEqual(session.get("http_host"), "%s:8133" % ENDPOINT)
        self.assertIn(session.get("http_method"), ("GET", "POST"))

    def test_the_page_names_the_method_the_result_records(self):
        # The sentence said POST; the committed result records a GET. A published detail that
        # the result contradicts is the same fault as a stale number.
        data = capture("mta-2026-12-01-downthedrain")
        method = [s for s in data.get("sessions") or [] if s["server"] == ENDPOINT][0]["http_method"]
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("HTTP request addressed to an IP literal", page)
        self.assertNotIn("every check-in is an HTTP POST", page,
                         "the page claims POST; the committed result records %s" % method)

    def test_the_same_endpoint_is_caught_in_the_second_capture(self):
        data = capture("mta-2026-12-10-downthedrain")
        session = [s for s in data.get("sessions") or [] if s["server"] == ENDPOINT]
        self.assertEqual(len(session), 1)
        self.assertGreaterEqual(session[0]["score"], SESSION_FLAG)
        beacon = [b for b in data.get("beacons") or [] if b["server"] == ENDPOINT]
        self.assertTrue(beacon, "the beacon rows lost the endpoint entirely")
        self.assertTrue(all(b["score"] < BEACON_FLAG for b in beacon),
                        "a beacon row for this endpoint crossed the cutoff")

    def test_the_page_states_both_numbers(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            page = fh.read()
        self.assertIn("45.7", page)
        self.assertIn("short schedule", page)


if __name__ == "__main__":
    unittest.main()
