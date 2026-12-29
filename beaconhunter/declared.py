"""Declared infrastructure: the operator's own hosts, annotated and never removed.

A SOC analyst knows things the packet capture does not: that 10.20.4.7 is the
backup server, that the nightly 300 MB upload to a cloud bucket is theirs. A tool
that ignores that knowledge wastes their attention; a tool that silently suppresses
on a list makes its headline rate depend on a file nobody can audit from the page.

So this annotates and does not suppress. A finding that matches a declaration keeps
its score, keeps its place in the ranking, and gains a note saying who declared it
and when. The result carries the declared list itself, so the artefact a reader holds
contains the reason as well as the finding.

    python3 -m beaconhunter analyze capture.pcap --declared my-infrastructure.json

The file is JSON, a list of entries:

    [
      {"host": "10.20.4.7", "note": "backup server", "declared_on": "2026-12-29"},
      {"destination": "storage.example.net", "note": "offsite backup", "declared_on": "2026-12-29"},
      {"host": "10.20.4.7", "destination": "203.0.113.9", "note": "its only outbound peer"}
    ]

An entry with both fields matches only that pair; an entry with one field matches
that side alone. Nothing in this module changes a score, a threshold or a count of
flagged findings - that is the property the tests hold it to.
"""

from __future__ import annotations

import json
import os
from typing import Iterable, Optional


class Declarations:
    """The operator's declared infrastructure, matched against findings."""

    def __init__(self, entries: Iterable[dict], source: Optional[str] = None):
        self.entries = [self._clean(e) for e in entries]
        self.source = source

    @staticmethod
    def _clean(entry: dict) -> dict:
        if not isinstance(entry, dict):
            raise ValueError("a declaration must be an object, got %r" % (entry,))
        host = (entry.get("host") or "").strip() or None
        destination = (entry.get("destination") or "").strip() or None
        if not host and not destination:
            raise ValueError("a declaration needs a host, a destination, or both: %r" % (entry,))
        return {
            "host": host,
            "destination": destination,
            "note": (entry.get("note") or "").strip(),
            "declared_on": (entry.get("declared_on") or "").strip(),
        }

    @classmethod
    def load(cls, path: str) -> "Declarations":
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data = data.get("declared") or data.get("entries") or []
        if not isinstance(data, list):
            raise ValueError("%s: expected a list of declarations" % path)
        return cls(data, source=os.path.basename(path))

    def match(self, host: Optional[str], destination: Optional[str]) -> Optional[dict]:
        """The first declaration that covers this pair, or None."""
        for entry in self.entries:
            if entry["host"] and entry["host"] != host:
                continue
            if entry["destination"] and entry["destination"] != destination:
                continue
            return entry
        return None

    def annotate(self, result: dict) -> dict:
        """Add a declaration note to every matching finding. Change nothing else."""
        annotated = 0
        for row in result.get("beacons") or []:
            hit = self.match(row.get("client"), row.get("server"))
            if hit:
                row["declared"] = dict(hit, source=self.source)
                annotated += 1
        for row in result.get("sessions") or []:
            hit = self.match(row.get("client"), row.get("server"))
            if hit:
                row["declared"] = dict(hit, source=self.source)
                annotated += 1
        for row in result.get("dns_tunnels") or []:
            hit = self.match(row.get("host"), row.get("domain") or row.get("qname"))
            if hit:
                row["declared"] = dict(hit, source=self.source)
                annotated += 1
        summary = {
            "source": self.source,
            "entries": [dict(e) for e in self.entries],
            "findings_annotated": annotated,
            "note": ("Declared infrastructure is annotated, not suppressed: every match keeps "
                     "its score and its place in the ranking, and the flagged count is unchanged."),
        }
        result["declared"] = summary
        return summary


def load(path: Optional[str]) -> Optional[Declarations]:
    return Declarations.load(path) if path else None
