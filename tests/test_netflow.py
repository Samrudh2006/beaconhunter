"""Flow-record input: the CTU-13 binetflow shape, parsed without guessing."""

from __future__ import annotations

import os
import tempfile
import unittest

from beaconhunter import netflow

HEADER = ("StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,"
          "TotPkts,TotBytes,SrcBytes,Label\n")
ROW = ("2011/08/10 09:46:59.607825,1.026539,tcp,147.32.84.165,1577,   ->,"
       "94.44.127.113,6881,S_RA,0,0,4,276,156,flow=Background-Established\n")


class BinetflowTests(unittest.TestCase):
    def _write(self, body: str) -> str:
        fh = tempfile.NamedTemporaryFile("w", suffix=".binetflow", delete=False)
        fh.write(body)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_a_record_becomes_a_connection(self):
        conn = netflow.binetflow_record({
            "StartTime": "2011/08/10 09:46:59.607825", "Dur": "1.5", "Proto": "tcp",
            "SrcAddr": "147.32.84.165", "Sport": "1577", "DstAddr": "94.44.127.113",
            "Dport": "6881", "TotPkts": "4", "TotBytes": "276", "SrcBytes": "156",
            "Label": "flow=From-Botnet"})
        self.assertEqual(conn.client, "147.32.84.165")
        self.assertEqual(conn.server, "94.44.127.113")
        self.assertEqual(conn.port, 6881)
        self.assertEqual(conn.client_bytes, 156)
        self.assertEqual(conn.server_bytes, 120)
        self.assertAlmostEqual(conn.end - conn.start, 1.5, places=3)

    def test_both_timestamp_separators_are_read(self):
        for stamp in ("2011/08/10 09:46:59.607825", "2011-08-10 09:46:59.607825"):
            self.assertIsNotNone(netflow._ts(stamp), stamp)

    def test_an_unparseable_time_is_skipped_not_guessed(self):
        self.assertIsNone(netflow._ts("not a time"))
        self.assertIsNone(netflow.binetflow_record({"StartTime": "", "SrcAddr": "1.2.3.4",
                                                    "DstAddr": "5.6.7.8"}))

    def test_udp_and_icmp_are_distinguished(self):
        base = {"StartTime": "2011/08/10 09:46:59.607825", "SrcAddr": "1.2.3.4",
                "DstAddr": "5.6.7.8", "Dport": "53"}
        self.assertEqual(netflow.binetflow_record({**base, "Proto": "udp"}).proto, 17)
        self.assertEqual(netflow.binetflow_record({**base, "Proto": "icmp"}).proto, 0)

    def test_the_source_streams_and_counts_skipped_lines(self):
        path = self._write(HEADER + ROW + "garbage,1,2\n")
        source = netflow.BinetflowSource(path)
        skipped: list = []
        connections = list(source.connections(skipped))
        self.assertEqual(len(connections), 1)
        self.assertEqual(len(skipped), 1)

    def test_the_label_is_read_from_the_last_column(self):
        self.assertEqual(netflow.label_of({"Label": "flow=From-Botnet"}), "From-Botnet")
        self.assertEqual(netflow.label_of({"Label": "flow=Background-Established"}),
                         "Background-Established")
