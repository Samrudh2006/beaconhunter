"""DNS tunneling heuristics.

A tunnel shows up as a burst of queries for many unique, long, high-entropy
names under one registered domain, usually with TXT/NULL/CNAME records and
oversized responses.  Each signal is measured, not assumed, and the score
reports which ones fired.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field, asdict

from . import dnsq

# The DNS detector's weights, in one place so the score and the explanation of the
# score cannot drift apart. explain._contributions() reads this dict; if it were
# inlined in the arithmetic below, a weight change would leave `explain` printing
# the old story next to the new number.
DNS_WEIGHTS = {
    "unique_ratio": 0.22,
    "name_length": 0.22,
    "entropy": 0.20,
    "rate": 0.14,
    "record_types": 0.10,
    "qname_length": 0.12,
}

# Under this many queries the score is damped: a handful of lookups can look like
# a tunnel on ratios alone.
DNS_MIN_QUERIES = 15
DNS_DAMPING = 0.6


@dataclass
class DomainStats:
    client: str
    domain: str
    queries: int = 0
    unique_names: int = 0
    mean_subdomain_len: float = 0.0
    max_subdomain_len: int = 0
    mean_entropy: float = 0.0
    max_qname_len: int = 0
    txt_share: float = 0.0
    queries_per_minute: float = 0.0
    response_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    score: float = 0.0
    tier: str = "none"
    reasons: list = field(default_factory=list)
    sample_names: list = field(default_factory=list)
    # Each component's normalized value, kept so the explanation is read off the
    # finding rather than recomputed from a weight table that may have moved.
    components: dict = field(default_factory=dict)
    damping: float = 1.0

    def to_dict(self) -> dict:
        return asdict(self)


# Zones that exist to look things up, never to carry data.  Reverse DNS
# (`in-addr.arpa`, `ip6.arpa`) resolves an address to a name and a tunnel cannot
# hide there: the labels are fixed by the address.  `.local` is mDNS on the LAN.
# A real benign capture (CIC-IDS2017 Monday) produced 40 DNS findings, and the
# second and third of them were reverse lookups - 30 queries for 30 fresh names
# under `ip6.arpa`, which is what a PTR sweep looks like, not a tunnel.
INFRASTRUCTURE_ZONES = ("arpa", "local", "localhost")


def _infrastructure_zone(domain: str) -> bool:
    return domain.rsplit(".", 1)[-1] in INFRASTRUCTURE_ZONES


def analyse(queries: list[dict], responses: list[dict]) -> list[DomainStats]:
    """queries: [{ts, client, qname, qtype}], responses: [{ts, client, qname, size, answers}]."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for q in queries:
        dom = dnsq.registered_domain(q["qname"])
        if not dom:
            continue
        if _infrastructure_zone(dom):
            continue
        groups.setdefault((q["client"], dom), []).append(q)

    resp_bytes: dict[tuple[str, str], int] = {}
    for r in responses:
        dom = dnsq.registered_domain(r["qname"])
        key = (r["client"], dom)
        resp_bytes[key] = resp_bytes.get(key, 0) + r.get("size", 0)

    out: list[DomainStats] = []
    for (client, dom), qs in groups.items():
        if len(qs) < 8:
            continue
        names = [q["qname"] for q in qs]
        subs = [dnsq.subdomain(n) for n in names]
        subs_nonempty = [s for s in subs if s]
        st = DomainStats(client=client, domain=dom, queries=len(qs))
        st.unique_names = len(set(names))
        if subs_nonempty:
            st.mean_subdomain_len = round(statistics.mean(len(s) for s in subs_nonempty), 1)
            st.max_subdomain_len = max(len(s) for s in subs_nonempty)
            st.mean_entropy = round(statistics.mean(dnsq.entropy(s.replace(".", "")) for s in subs_nonempty), 2)
        st.max_qname_len = max(len(n) for n in names)
        txt = sum(1 for q in qs if q["qtype"] in (16, 10, 5, 255))
        st.txt_share = round(txt / len(qs), 3)
        span = max(1.0, qs[-1]["ts"] - qs[0]["ts"])
        st.queries_per_minute = round(60.0 * len(qs) / span, 1)
        st.response_bytes = resp_bytes.get((client, dom), 0)
        st.first_seen = round(qs[0]["ts"], 3)
        st.last_seen = round(qs[-1]["ts"], 3)
        st.sample_names = names[:3]

        unique_ratio = st.unique_names / st.queries
        components = {
            "unique_ratio": unique_ratio,
            "name_length": min(1.0, max(0.0, (st.mean_subdomain_len - 12) / 28)),
            "entropy": min(1.0, max(0.0, (st.mean_entropy - 3.0) / 1.5)),
            "rate": min(1.0, st.queries_per_minute / 20.0),
            "record_types": min(1.0, st.txt_share / 0.5),
            "qname_length": min(1.0, max(0.0, (st.max_qname_len - 40) / 60)),
        }
        score = 100.0 * sum(weight * components[name] for name, weight in DNS_WEIGHTS.items())
        st.components = components
        if st.queries < DNS_MIN_QUERIES:
            score *= DNS_DAMPING
            st.damping = DNS_DAMPING
        st.score = round(min(100.0, score), 1)
        st.tier = "high" if st.score >= 75 else "medium" if st.score >= 60 else "low" if st.score >= 45 else "none"

        reasons = ["%d queries for %d unique names in %s" % (st.queries, st.unique_names, _span(span))]
        if unique_ratio >= 0.7:
            reasons.append("%.0f%% of queries use a fresh subdomain" % (100 * unique_ratio))
        if st.mean_subdomain_len >= 25:
            reasons.append("mean subdomain length %.0f characters" % st.mean_subdomain_len)
        if st.mean_entropy >= 3.6:
            reasons.append("mean label entropy %.1f bits" % st.mean_entropy)
        if st.txt_share >= 0.3:
            reasons.append("%.0f%% TXT/NULL/CNAME queries" % (100 * st.txt_share))
        st.reasons = reasons
        out.append(st)
    out.sort(key=lambda s: s.score, reverse=True)
    return out


def _span(seconds: float) -> str:
    if seconds < 120:
        return "%.0fs" % seconds
    if seconds < 7200:
        return "%.0f min" % (seconds / 60)
    return "%.1f h" % (seconds / 3600)
