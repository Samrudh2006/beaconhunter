"""Merging several sensors into one view without losing who saw what."""

from __future__ import annotations

import unittest

from beaconhunter import aggregate


def finding(sensor, client, server, port, score, method="beacon"):
    return {"sensor": sensor, "client": client, "server": server, "server_port": port,
            "score": score, "method": method, "reasons": ["x"]}


class MergeTests(unittest.TestCase):
    def test_one_endpoint_on_two_sensors_is_one_row_with_both_named(self):
        merged = aggregate.merge([
            {"sensor": "s1", "findings": [finding("s1", "10.0.0.5", "203.0.113.9", 443, 60)]},
            {"sensor": "s2", "findings": [finding("s2", "10.0.0.5", "203.0.113.9", 443, 75)]},
        ])
        self.assertEqual(merged["endpoints_out"], 1)
        self.assertEqual(merged["findings"][0]["sensors"], ["s1", "s2"])
        self.assertEqual(merged["findings"][0]["sensor_count"], 2)
        self.assertEqual(merged["corroborated"], 1)

    def test_the_strongest_score_survives_the_merge(self):
        merged = aggregate.merge([
            {"sensor": "s1", "findings": [finding("s1", "10.0.0.5", "203.0.113.9", 443, 60)]},
            {"sensor": "s2", "findings": [finding("s2", "10.0.0.5", "203.0.113.9", 443, 91)]},
        ])
        self.assertEqual(merged["findings"][0]["score"], 91)

    def test_the_same_endpoint_from_different_hosts_stays_two_rows(self):
        merged = aggregate.merge([
            {"sensor": "s1", "findings": [finding("s1", "10.0.0.5", "203.0.113.9", 443, 60),
                                          finding("s1", "10.0.0.6", "203.0.113.9", 443, 70)]},
        ])
        self.assertEqual(merged["endpoints_out"], 2)
        self.assertEqual(merged["corroborated"], 0)

    def test_a_sensor_reporting_the_same_endpoint_twice_keeps_one_row(self):
        merged = aggregate.merge([
            {"sensor": "s1", "findings": [finding("s1", "10.0.0.5", "203.0.113.9", 443, 60),
                                          finding("s1", "10.0.0.5", "203.0.113.9", 443, 80)]},
        ])
        self.assertEqual(merged["findings_in"], 2)
        self.assertEqual(merged["endpoints_out"], 1)
        self.assertEqual(merged["findings"][0]["score"], 80)

    def test_corroborated_rows_sort_first(self):
        merged = aggregate.merge([
            {"sensor": "s1", "findings": [finding("s1", "10.0.0.5", "203.0.113.9", 443, 55),
                                          finding("s1", "10.0.0.5", "198.51.100.4", 80, 80, "session")]},
            {"sensor": "s2", "findings": [finding("s2", "10.0.0.5", "203.0.113.9", 443, 56)]},
        ])
        self.assertEqual(merged["findings"][0]["server"], "203.0.113.9")
        self.assertEqual(merged["findings"][0]["sensor_count"], 2)

    def test_sensor_totals_are_reported(self):
        merged = aggregate.merge([
            {"sensor": "s1", "findings": [finding("s1", "10.0.0.5", "203.0.113.9", 443, 60)]},
            {"sensor": "s2", "findings": []},
        ])
        self.assertEqual(merged["sensor_count"], 2)
        self.assertEqual(merged["sensors"], {"s1": 1, "s2": 0})
