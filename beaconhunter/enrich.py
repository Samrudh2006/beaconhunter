"""Turn a flagged address into context an analyst can act on.

A finding that says "10.1.22.101 talked to 109.172.91.23:443" is a lead, not a
case. The analyst's next questions are always the same three: who is that
address, when did we first see it, and what name does it answer to. This module
answers them from sources that cost nothing and need no account:

  asn         the committed iptoasn table: the network the address belongs to
  first seen  the earliest time this sensor saw that address at all, from the
              capture or the stream being analysed
  names       what the traffic itself says the address is called: the SNI the
              client sent and the DNS answers that resolved to it, which is
              passive DNS built from the sensor's own traffic rather than
              bought from a feed
  reputation  an optional blocklist snapshot, with its source and date carried
              into the output so a hit can be traced and a miss is not read as
              a clean verdict

What it deliberately does not do: no account keys, no paid feeds, and no claim
of reputation when there is no snapshot. abuse.ch's URLhaus and ThreatFox now
need a free account key, and a public passive-DNS API without a key does not
exist; rather than pretend, the output names each source, says whether it was
available, and leaves the gap visible. A snapshot, when one is supplied, is
dated in the result so nobody reads a stale list as today's.
"""

from __future__ import annotations

import csv
import os
from typing import Optional

# Bounded so a capture with a wide fan-out cannot blow the result up.
MAX_NAMES_PER_ADDRESS = 5


def load_blocklist(path: Optional[str]) -> dict:
    """Read an address blocklist snapshot.

    The format is the one abuse.ch publishes for IPs and the one every other
    free list can be converted to: ``address,threat,first_seen`` with a ``#``
    comment header carrying the source and the date. Anything else is refused
    rather than guessed at.
    """
    if not path or not os.path.exists(path):
        return {"available": False, "source": None, "date": None, "entries": {}}
    entries: dict[str, dict] = {}
    source = None
    date = None
    with open(path, "r", errors="replace", newline="") as fh:
        for row in csv.reader(fh):
            if not row or not row[0].strip():
                continue
            line = row[0].strip()
            if line.startswith("#"):
                body = line.lstrip("# ").strip()
                if body.lower().startswith("source:"):
                    source = body.split(":", 1)[1].strip()
                elif body.lower().startswith("date:"):
                    date = body.split(":", 1)[1].strip()
                continue
            if len(row) < 2:
                continue
            entries[row[0].strip()] = {"threat": row[1].strip(),
                                       "first_seen": row[2].strip() if len(row) > 2 else None}
    return {"available": True, "source": source, "date": date, "entries": entries}


def address_context(address: str, *, asn_lookup=None, names: Optional[dict] = None,
                    first_seen: Optional[dict] = None, blocklist: Optional[dict] = None) -> dict:
    """Everything this sensor knows about one address, and where each fact came from."""
    context = {
        "address": address,
        "asn": None,
        "org": None,
        "first_seen": None,
        "names": [],
        "reputation": None,
        "sources": {},
    }
    if asn_lookup is not None:
        number, org = asn_lookup(address)
        if number:
            context["asn"] = number
            context["org"] = org
            context["sources"]["asn"] = "iptoasn table"
    if first_seen and address in first_seen:
        context["first_seen"] = round(first_seen[address], 3)
        context["sources"]["first_seen"] = "this capture or stream"
    if names and address in names:
        context["names"] = list(names[address])[:MAX_NAMES_PER_ADDRESS]
        context["sources"]["names"] = "SNI and DNS answers observed on this sensor"
    blocklist = blocklist or {"available": False}
    if blocklist.get("available"):
        hit = blocklist["entries"].get(address)
        if hit:
            context["reputation"] = {
                "threat": hit["threat"],
                "listed_since": hit.get("first_seen"),
                "source": blocklist.get("source"),
                "date": blocklist.get("date"),
            }
            context["sources"]["reputation"] = blocklist.get("source") or "blocklist snapshot"
        else:
            context["sources"]["reputation"] = (
                "not on the %s snapshot of %s" % (blocklist.get("source") or "supplied",
                                                  blocklist.get("date") or "unknown date"))
    else:
        context["sources"]["reputation"] = (
            "no snapshot supplied: abuse.ch needs a free account key and there is no "
            "keyless passive-DNS API, so no reputation is claimed")
    return context


def enrich_findings(findings: list, *, asn_lookup=None, names: Optional[dict] = None,
                    first_seen: Optional[dict] = None, blocklist: Optional[dict] = None) -> dict:
    """Attach address context to every finding, and count what could be filled."""
    enriched = []
    filled = {"asn": 0, "names": 0, "first_seen": 0, "reputation": 0}
    for finding in findings:
        context = address_context(finding.get("server", ""), asn_lookup=asn_lookup,
                                  names=names, first_seen=first_seen, blocklist=blocklist)
        enriched.append({**finding, "context": context})
        if context["asn"]:
            filled["asn"] += 1
        if context["names"]:
            filled["names"] += 1
        if context["first_seen"]:
            filled["first_seen"] += 1
        if context["reputation"]:
            filled["reputation"] += 1
    return {
        "findings": enriched,
        "count": len(enriched),
        "filled": filled,
        "sources": {
            "asn": "committed iptoasn table",
            "first_seen": "earliest sighting in the analysed capture or stream",
            "names": "SNI and DNS answers observed on this sensor (passive DNS from own traffic)",
            "reputation": ("blocklist snapshot, dated" if (blocklist or {}).get("available")
                           else "none: no keyless free reputation feed is used"),
        },
    }
