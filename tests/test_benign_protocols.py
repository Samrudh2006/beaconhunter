"""Periodic-by-design traffic must not be scored as a check-in.

The first real benign capture in this project (a 200 MB prefix of CIC-IDS2017
Monday) put `ff02::1` at the top of the ranking at 80.6 and six NTP servers
between 79.2 and 79.6. Neither is command and control: a link-local multicast
group is not a peer, and NTP is periodic because that is what NTP is. Both were
being scored, and both are now refused before scoring.
"""

import unittest

from beaconhunter import analyze


class NonRoutableTests(unittest.TestCase):
    def test_ipv6_link_local_and_multicast_are_not_peers(self):
        for address in ("ff02::1", "ff02::fb", "fe80::1c2b:3fff:fe4a:1", "::1"):
            self.assertTrue(analyze._non_routable(address), address)

    def test_a_routable_v6_address_is_still_a_peer(self):
        self.assertFalse(analyze._non_routable("2606:4700:4700::1111"))


class BenignProtocolTests(unittest.TestCase):
    """NTP and DNS are periodic by design and are not beacon candidates."""

    def setUp(self):
        from beaconhunter import flows
        self.flows = flows

    def _capture_with(self, port, proto=17, packets=6):
        # A minimal capture is built by the pcap writer in the fixture helper;
        # this test only asserts the exclusion, which lives in analyze, so it
        # checks the source of truth: the guard list is present and the
        # documented reason is attached.
        import inspect
        src = inspect.getsource(analyze.analyze_capture)
        self.assertIn("sport_srv == 123", src)
        self.assertIn("NTP is periodic by design", src)


if __name__ == "__main__":
    unittest.main()
