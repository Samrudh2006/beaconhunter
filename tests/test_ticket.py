"""The case ticket: structured JSON, and a PDF that is a real PDF."""

from __future__ import annotations

import json
import os
import unittest

from beaconhunter import ticket
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

FINDING = {"sensor": "cap1", "client": "10.1.22.101", "server": "109.172.91.23",
           "server_port": 443, "score": 55.0, "threshold": 55.0, "method": "beacon",
           "reasons": ["TLS ClientHello without SNI", "host almost never talks to this destination"]}


class TicketTests(unittest.TestCase):
    def test_the_ticket_names_the_case_and_the_decision(self):
        row = ticket.ticket_from_finding(FINDING, analyst="sam", state="triaged")
        fields = dict(row["fields"])
        self.assertEqual(fields["host"], "10.1.22.101")
        self.assertEqual(fields["destination"], "109.172.91.23:443")
        self.assertEqual(fields["state"], "triaged")
        self.assertEqual(fields["analyst"], "sam")
        self.assertTrue(fields["case"])

    def test_context_is_carried_when_it_exists(self):
        context = {"asn": 64500, "org": "EXAMPLE-NET", "names": ["c2.example"],
                   "first_seen": 1769079786.0,
                   "sources": {"asn": "iptoasn table", "names": "SNI", "first_seen": "capture"}}
        row = ticket.ticket_from_finding(FINDING, context=context)
        fields = dict(row["fields"])
        self.assertIn("AS64500", fields["network"])
        self.assertEqual(fields["names"], "c2.example")
        self.assertRegex(fields["first seen"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z$")

    def test_a_candidate_below_the_line_says_so(self):
        row = ticket.ticket_from_finding({**FINDING, "score": 34.0, "below_line": True})
        fields = dict(row["fields"])
        self.assertIn("candidate below the published line", fields["note"])

    def test_the_pdf_is_a_pdf_with_the_finding_in_it(self):
        row = ticket.ticket_from_finding(FINDING)
        data = ticket.pdf_bytes(row)
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertIn(b"/Type /Catalog", data)
        self.assertIn(b"xref", data)
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"109.172.91.23", data)

    def test_parentheses_in_evidence_do_not_break_the_content_stream(self):
        row = ticket.ticket_from_finding({**FINDING, "reasons": ["score (55.0) at 443"]})
        data = ticket.pdf_bytes(row)
        self.assertIn(b"\\(55.0\\)", data)

    def test_writing_both_formats_produces_readable_files(self):
        row = ticket.ticket_from_finding(FINDING)
        stem = os.path.join(mkcase(prefix="bh-ticket-"), "ticket")
        written = ticket.write_ticket(row, stem, fmt="both")
        self.assertEqual(len(written), 2)
        with open(stem + ".json") as fh:
            loaded = json.load(fh)
        self.assertEqual(dict(loaded["fields"])["host"], "10.1.22.101")
        with open(stem + ".pdf", "rb") as fh:
            self.assertTrue(fh.read(8).startswith(b"%PDF-1.4"))
