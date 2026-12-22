"""Optional ASN enrichment.

Periodic traffic to a hyperscaler's telemetry endpoints is ordinary operating
system behaviour, not C2.  With an iptoasn.com table the detector can say
which network a destination belongs to and discount the big platform
networks, while still reporting the ASN next to every finding so the analyst
can judge it.

The table is vendored at data/ip2asn-v4.tsv.gz, the exact file the published
numbers were measured with, so `python -m beaconhunter eval` reproduces them
without a download; `beaconhunter fetch-intel` rebuilds it from iptoasn.com.
"""

from __future__ import annotations

import bisect
import gzip
import ipaddress
import os
from typing import Callable, Optional

# ASNs whose networks carry Windows/Chrome/Apple telemetry at scale.
TELEMETRY_ASNS = {
    8075: "Microsoft",
    8068: "Microsoft",
    15169: "Google",
    396982: "Google Cloud",
    16509: "Amazon",
    14618: "Amazon",
    13335: "Cloudflare",
    20940: "Akamai",
    16625: "Akamai",
    54113: "Fastly",
}


def load(path: Optional[str]) -> Optional[Callable[[str], tuple[int, str]]]:
    """Return a lookup(ip) -> (asn, org) built from an ip2asn TSV(.gz)."""
    if not path or not os.path.exists(path):
        return None
    starts: list[int] = []
    ends: list[int] = []
    asns: list[int] = []
    orgs: list[str] = []
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="ignore") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            try:
                start, end, asn = int(parts[0]), int(parts[1]), int(parts[2])
            except ValueError:
                continue
            starts.append(start)
            ends.append(end)
            asns.append(asn)
            orgs.append(parts[4])

    def lookup(ip: str) -> tuple[int, str]:
        try:
            packed = ipaddress.ip_address(ip)
        except ValueError:
            return (0, "")
        if packed.version != 4:
            return (0, "")
        value = int(packed)
        idx = bisect.bisect_right(starts, value) - 1
        if 0 <= idx < len(starts) and starts[idx] <= value <= ends[idx]:
            return (asns[idx], orgs[idx])
        return (0, "")

    lookup.ranges = len(starts)  # reported with the eval so the table is identifiable
    return lookup
