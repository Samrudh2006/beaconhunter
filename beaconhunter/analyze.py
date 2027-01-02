"""One-pass capture analysis: flows -> TLS/DNS context -> beacon ranking."""

from __future__ import annotations

import hashlib
import gzip
import os
import time
from collections import Counter, defaultdict
from typing import Optional

from . import asn as asnmod
from . import anomaly as anomalymod
from . import enrich as enrichmod
from . import baseline as basemod
from . import beacon, dnsq, dnstunnel, flows, http as httpmod, packet as pkt, pcap, quic as quicmod, session, tls

FLAG_THRESHOLD = 55.0
SESSION_FLAG_THRESHOLD = 50.0
DNS_FLAG_THRESHOLD = FLAG_THRESHOLD
COMMON_SERVER_PORTS = {53, 80, 123, 443, 8080, 8443, 853, 993, 995, 587, 465, 25, 21, 22}

from . import __version__

ENGINE_VERSION = __version__


def flagged_rows(result: dict) -> list[dict]:
    """The findings that crossed a published line, strongest first.

    The candidate lists in a result file are ranking evidence: `beacons` holds
    every connection above the ranking floor and most of it is below the line,
    and a capture's real finding can sit in `sessions` or `dns_tunnels`
    instead. Anything that acts on findings - a queue import, an export, a
    ticket - has to start from what crossed, or the one finding that mattered
    is one row in twenty and the list stops being a queue.
    """
    rows: list[dict] = []
    for key, method, threshold in (
        ("beacons", "beacon", FLAG_THRESHOLD),
        ("sessions", "session", SESSION_FLAG_THRESHOLD),
        ("dns_tunnels", "dns", DNS_FLAG_THRESHOLD),
    ):
        for row in result.get(key) or []:
            if float(row.get("score", 0.0)) < threshold:
                continue
            rows.append({**row, "method": row.get("method") or method,
                         "detector": method, "threshold": threshold})
    rows.sort(key=lambda row: float(row.get("score", 0.0)), reverse=True)
    return rows


def candidate_rows(result: dict) -> int:
    """How many candidate rows a result file holds, flagged or not."""
    return sum(len(result.get(key) or [])
               for key in ("beacons", "sessions", "dns_tunnels"))


def engine_identity() -> dict:
    """Which engine and which cut-offs produced a capture result.

    A flagged count means nothing without the threshold that produced it: a
    threshold change and an engine change look identical in a result file
    otherwise. Fields that cannot be filled truthfully are reported as unknown
    with a reason - this module also runs under Pyodide in the browser, where
    there is no git.
    """
    identity = {
        "version": ENGINE_VERSION,
        "thresholds": {
            "beacon": FLAG_THRESHOLD,
            "session": SESSION_FLAG_THRESHOLD,
            "dns": DNS_FLAG_THRESHOLD,
        },
    }
    try:
        import subprocess

        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10
        )
    except (ImportError, OSError, subprocess.SubprocessError) as exc:
        identity["commit"] = "unknown"
        identity["commit_note"] = "git is not available here: %s" % type(exc).__name__
        return identity
    if head.returncode != 0:
        identity["commit"] = "unknown"
        identity["commit_note"] = "not a git checkout"
        return identity
    identity["commit"] = head.stdout.strip()
    return identity


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _asn_fields(asn_lookup, ip: str) -> dict:
    if asn_lookup is None:
        return {}
    num, org = asn_lookup(ip)
    return {"asn": num, "org": org} if num else {}


def _apply_penalties(score, destination_ports: int) -> None:
    """Down-rank patterns that are periodic but not C2-shaped."""
    if destination_ports >= 5:
        score.score = round(min(score.score * 0.35, 42.0), 1)
        score.reasons.append("destination contacted on %d ports (scanner-like)" % destination_ports)
    if score.interval_median > 3600:
        score.score = round(score.score * 0.55, 1)
        score.reasons.append("check-in interval longer than an hour")
    score.tier = "high" if score.score >= 75 else "medium" if score.score >= 60 else "low" if score.score >= 45 else "none"


def _non_routable(ip: str) -> bool:
    if pkt.is_local(ip):
        return True
    # IPv6 link-local and multicast.  A real benign capture (CIC-IDS2017
    # Monday) put ff02::1 at the top of the ranking at 80.6, because every
    # neighbour-discovery announcement is periodic and a link-local multicast
    # group is not a peer at all.  is_local covers IPv4 only, so these were
    # scored as if they were outbound C2.
    low = ip.lower()
    if low.startswith("ff") or low.startswith("fe80:") or low.startswith("::"):
        return True
    if ip.startswith(("224.", "225.", "226.", "227.", "228.", "229.", "230.",
                      "231.", "232.", "233.", "234.", "235.", "236.", "237.",
                      "238.", "239.", "255.")):
        return True
    return ip.endswith(".255")


def telemetry_discount_applies(sni: Optional[str], provider: str) -> bool:
    """Does the name the client asked for belong to the platform that owns the address?

    A hyperscaler or CDN address is shared by thousands of names, so on its
    own it says only "a big network".  The name is what says whose traffic
    this is: a name registered to the platform is evidence of its telemetry,
    and a name registered to someone else - or no name at all - is not.  That
    is how a C2 behind a shared CDN address stops being discounted as if it
    were the platform's telemetry, while a telemetry endpoint that does name
    itself keeps the discount.
    """
    if not sni:
        return False
    return dnsq.registered_domain(sni) in asnmod.TELEMETRY_DOMAINS.get(provider, ())


def benign_evidence_for(sni: Optional[str], server: str, popular: dict[str, int],
                        asn_lookup, names: Optional[list[str]] = None,
                        unnamed_plain_http: bool = False,
                        http_fetch: bool = False) -> tuple[float, list[str]]:
    """How much the destination's own name says it is ordinary infrastructure.

    The name is what identifies a peer behind a shared address, so it decides:
    a popularity rank counts on its own, and a telemetry ASN raises the floor
    only when the name belongs to that platform.  A flow that carries no SNI
    is judged on the names the capture's own DNS answers gave the address,
    because a ClientHello that was not captured is not the same thing as a
    destination nobody named.  An address with no name anywhere earns nothing.
    Every detector path that scores a destination uses this, so a reconnect is
    judged on the same evidence as a single flow.
    """
    value = 0.0
    reasons: list[str] = []
    if sni:
        rank = popular.get(dnsq.registered_domain(sni))
        if rank is not None:
            if rank <= 10000:
                value = 1.0
            elif rank <= 100000:
                value = 0.7
            else:
                value = 0.35
            reasons.append(
                "SNI %s is popular web infrastructure (Tranco rank %d)" % (sni, rank))
    if asn_lookup is not None:
        asn_num, _org = asn_lookup(server)
        if asn_num in asnmod.TELEMETRY_ASNS:
            provider = asnmod.TELEMETRY_ASNS[asn_num]
            candidates = [sni] if sni else list(names or [])[:5]
            named = next((n for n in candidates if telemetry_discount_applies(n, provider)), None)
            if named:
                value = max(value, 0.85)
                reasons.append(
                    "destination is %s (AS%d) and the name %s belongs to it, so this is "
                    "telemetry" % (provider, asn_num, named))
            elif not candidates:
                # No name at all: the ClientHello was not in the capture, so
                # there is no name to judge.  Measured, not assumed - refusing
                # the discount here turns three Windows telemetry endpoints
                # (104.208.203.88/.89/.90) into 70-83 point false positives at
                # the shipped threshold.  A name that belongs to someone else
                # is a different case and is refused below.
                value = max(value, 0.85)
                reasons.append(
                    "destination is %s (AS%d) and no name for it was captured, so the "
                    "address alone is the evidence" % (provider, asn_num))
            else:
                reasons.append(
                    "destination address is %s (AS%d) but the name %s does not belong to the "
                    "platform, so the shared address is not treated as telemetry"
                    % (provider, asn_num, candidates[0]))
    if value == 0.0 and http_fetch:
        # One TCP connection that carried a well-formed HTTP request is a web fetch: the
        # regularity a beacon score reads out of it is the page's own refresh cadence, not a
        # check-in schedule.  Measured on the corpus, every false positive on benign traffic is
        # this shape - nine single-flow findings on port 80, every one with an HTTP request
        # parsed and a Host header naming an ordinary site served from a CDN edge - and not one
        # of the thirty labelled findings carries an HTTP request at all.
        #
        # This is not the destination-class suppression docs/FALSE-POSITIVES.md refuses: the
        # address being a CDN edge decides nothing here, because the same class holds both
        # sides.  What decides is that the flow is one HTTP exchange.  It applies to the beacon
        # score only, so the session and reconnect detectors still score the connection, which
        # is how the labelled HTTP command and control in the corpus (5.252.177.69:80) stays
        # found.
        value = 1.0
        reasons.append(
            "one TCP connection carrying a well-formed HTTP request: a web fetch, and the "
            "cadence inside it is the page's own, not a check-in schedule")
    if value == 0.0 and unnamed_plain_http:
        # Plain HTTP to an address with no name anywhere - no SNI, no Host
        # header, no DNS answer in the capture - is a browser fetching
        # resources, not a named check-in.  Measured: it removes two of the
        # corpus's thirteen false positives and costs no labelled endpoint.
        # The other eleven carry a Host header naming a CDN edge, which is the
        # destination-class question docs/FALSE-POSITIVES.md measures and
        # refuses to suppress, because the same class holds both sides.
        value = 1.0
        reasons.append(
            "plain HTTP on port 80 with no name on the destination: a browser fetching "
            "resources from an edge, not a named check-in")
    return value, reasons


def load_ja3_blocklist(path: Optional[str]) -> dict[str, str]:
    """Return {ja3_md5: label} from an abuse.ch-style CSV (or plain list)."""
    if not path or not os.path.exists(path):
        return {}
    out: dict[str, str] = {}
    with open(path, "r", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.replace(",", " ").split()]
            md5 = next((p for p in parts if len(p) == 32 and all(c in "0123456789abcdef" for c in p.lower())), None)
            if md5:
                out[md5.lower()] = "abuse.ch JA3 blocklist"
    return out


def load_popular_domains(path: Optional[str], limit: Optional[int] = None) -> dict[str, int]:
    """Return {registered_domain: best_rank} from a Tranco/Umbrella style CSV.

    Reads a plain CSV or a .gz one, and by default keeps every row: a cap here
    silently truncated the list the numbers were measured with (the top-1M file
    was read as its first 200,000 rows) without anything saying so.
    """
    if not path or not os.path.exists(path):
        return {}
    out: dict[str, int] = {}
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="ignore") as fh:
        for i, line in enumerate(fh):
            if limit is not None and i >= limit:
                break
            text = line.strip()
            if not text:
                continue
            if "," in text:
                parts = text.split(",")
                if len(parts) < 2:
                    continue
                try:
                    rank = int(parts[0])
                except ValueError:
                    continue
                name = parts[1]
            else:
                # Rank-free form: the file is in rank order, so the position is
                # the rank. It carries the same information in 30% fewer bytes,
                # and a column of a million sorted integers is not worth 2.9 MB
                # of a page that has to download the list.
                rank = i + 1
                name = text
            dom = dnsq.registered_domain(name.strip().lower())
            if dom and dom not in out:
                out[dom] = rank
    return out




def _anomaly_pass(scored_flows, flow_meta, asn_lookup, *, keep: int = 40) -> dict:
    """Score every accepted flow on evidence that is not timing.

    Features are corpus-relative (how rare a fingerprint or an autonomous
    system is in this capture) and host-relative (whether this host has used it
    before, and how far the connection sits from the host's own median). The
    scoring lives in anomaly.py; this pass only assembles the evidence.
    """
    model = anomalymod.AnomalyModel()
    ja4_counts: dict = {}
    asn_counts: dict = {}
    for f in scored_flows:
        meta = flow_meta.get(id(f)) or {}
        ja4 = meta.get("ja4")
        if ja4:
            ja4_counts[ja4] = ja4_counts.get(ja4, 0) + 1
        if asn_lookup is not None:
            asn_num, _org = asn_lookup(f.server)
            if asn_num is not None:
                asn_counts[asn_num] = asn_counts.get(asn_num, 0) + 1
    ja4_total = sum(ja4_counts.values())
    asn_total = sum(asn_counts.values())
    best: dict[tuple, dict] = {}
    for f in sorted(scored_flows, key=lambda x: (x.start, x.client, x.server)):
        meta = flow_meta.get(id(f)) or {}
        ja4 = meta.get("ja4")
        asn_num = None
        if asn_lookup is not None:
            asn_num, _org = asn_lookup(f.server)
        bytes_total = f.client_bytes + f.server_bytes
        upload_ratio = (f.client_bytes / bytes_total) if bytes_total else 0.5
        fingerprint_rarity = (1.0 - (ja4_counts.get(ja4, 0) / ja4_total)
                              if (ja4 and ja4_total) else 0.5)
        asn_rarity = (1.0 - (asn_counts.get(asn_num, 0) / asn_total)
                      if (asn_num is not None and asn_total) else 0.5)
        scored = model.score(host=f.client, server=f.server, port=f.sport_srv, ja4=ja4,
                             asn=asn_num, upload_ratio=upload_ratio,
                             fingerprint_rarity=fingerprint_rarity, asn_rarity=asn_rarity)
        key = (f.client, f.server, f.sport_srv)
        if scored.score < scored.threshold:
            continue
        if scored.score <= best.get(key, {}).get("score", -1):
            continue
        best[key] = {
            "client": f.client, "server": f.server, "server_port": f.sport_srv,
            "proto": "TCP" if f.proto == 6 else "UDP", "method": "anomaly",
            "first_seen": round(f.start, 3), "last_seen": round(f.end, 3),
            "packets": f.packets, "bytes": f.bytes, "ja4": ja4, "sni": meta.get("sni"),
            "asn": _asn_fields(asn_lookup, f.server),
            **scored.to_dict(),
        }
    findings = sorted(best.values(), key=lambda r: r["score"], reverse=True)[:keep]
    return {
        "findings": findings,
        "flagged": sum(1 for r in findings if r["score"] >= r["threshold"]),
        "model": model.stats(),
        "threshold": {
            "default": anomalymod.DEFAULT_THRESHOLD,
            "warmup_connections": anomalymod.WARMUP_CONNECTIONS,
            "min_scored": anomalymod.MIN_SCORED,
            "quantile": anomalymod.QUANTILE,
            "floor": anomalymod.THRESHOLD_FLOOR,
            "ceiling": anomalymod.THRESHOLD_CEILING,
            "weights": anomalymod.WEIGHTS,
        },
    }


def _baseline_pass(scored_flows, flow_meta, dest_flows, dest_ports, asn_lookup, *, keep: int = 40) -> dict:
    """Score every accepted flow against its own host's history, in time order.

    The batch ranking above compares each host with one corpus-wide line.  This
    pass replays the same flows chronologically through a HostTracker, so each
    destination is judged against what that host had done before it: a
    destination the host has never used keeps the full rarity term, one it
    polls all day loses it, and the line it has to cross is the host's own
    quantile once the host has enough history for one.  The published ranking
    is untouched; this is a second ranking reported beside it.
    """
    tracker = basemod.HostTracker()
    best: dict[tuple, dict] = {}
    for f in sorted(scored_flows, key=lambda x: (x.start, x.client, x.server)):
        meta = flow_meta.get(id(f)) or {}
        asn_num = None
        if asn_lookup is not None:
            asn_num, _org = asn_lookup(f.server)
        verdict = tracker.observe(
            host=f.client, server=f.server, port=f.sport_srv, proto=f.proto,
            start=f.start, timestamps=list(f.client_ts),
            client_bytes=f.client_bytes, server_bytes=f.server_bytes,
            ja4=meta.get("ja4"), sni=meta.get("sni"), asn=asn_num)
        score = beacon.score_events(
            list(f.client_ts), list(f.client_sizes),
            destination_flow_count=dest_flows[(f.client, f.server)],
            anomaly=max(meta.get("anomaly", 0.0), verdict.anomaly),
            anomaly_reasons=list(meta.get("reasons") or []) + verdict.reasons,
            benign_evidence=meta.get("benign", 0.0),
            benign_reasons=list(meta.get("benign_reasons") or []),
            rarity=verdict.novelty,
            rarity_reason=("host has contacted this destination %d time(s) before"
                           % verdict.prior_connections),
        )
        _apply_penalties(score, len(dest_ports[(f.client, f.server)]))
        tracker.record_score(verdict, score.score)
        key = (f.client, f.server, f.sport_srv)
        if score.score < verdict.threshold:
            continue
        if score.score <= best.get(key, {}).get("score", -1):
            continue
        best[key] = {
            "client": f.client,
            "server": f.server,
            "server_port": f.sport_srv,
            "proto": "TCP" if f.proto == 6 else "UDP",
            "method": "per-host",
            "first_seen": round(f.start, 3),
            "last_seen": round(f.end, 3),
            "packets": f.packets,
            "bytes": f.bytes,
            "ja4": meta.get("ja4"),
            "sni": meta.get("sni"),
            "benign_evidence": meta.get("benign", 0.0),
            "asn": _asn_fields(asn_lookup, f.server),
            "threshold": verdict.threshold,
            "baseline": verdict.to_dict(),
            **score.to_dict(),
        }
    findings = sorted(best.values(), key=lambda r: r["score"], reverse=True)[:keep]
    return {
        "findings": findings,
        "flagged": sum(1 for r in findings if r["score"] >= r["threshold"]),
        "tracker": tracker.stats(),
        "threshold": {
            "global": basemod.GLOBAL_THRESHOLD,
            "warmup_connections": basemod.WARMUP_CONNECTIONS,
            "min_scored_destinations": basemod.MIN_SCORED_DESTINATIONS,
            "host_quantile": basemod.HOST_QUANTILE,
            "floor": basemod.HOST_THRESHOLD_FLOOR,
            "ceiling": basemod.HOST_THRESHOLD_CEILING,
        },
    }


def analyze_capture(
    path: str,
    *,
    ja3_blocklist: Optional[dict[str, str]] = None,
    popular_domains: Optional[dict[str, int]] = None,
    min_score: float = 50.0,
    keep: int = 40,
    include_internal: bool = False,
    monitored_hosts: Optional[list[str]] = None,
    asn_lookup=None,
    baseline: bool = False,
    anomaly: bool = False,
    enrich: bool = False,
    declared=None,
) -> dict:
    started = time.time()
    ingest_started = time.perf_counter()
    table = flows.FlowTable()
    dns_queries: list[dict] = []
    dns_responses: list[dict] = []
    total = 0
    parsed = 0
    linktype = None
    first_ts = None
    last_ts = None

    scan: dict = {}
    ip_names: dict[str, list[str]] = {}
    first_seen_by_ip: dict[str, float] = {}
    skipped: dict[str, int] = {}
    for rec in pcap.iter_records(path, scan):
        total += 1
        if linktype is None:
            linktype = rec.linktype
        if first_ts is None:
            first_ts = rec.ts
        last_ts = rec.ts
        p = pkt.parse(rec.ts, rec.linktype, rec.data)
        if p is None:
            # Counted, not dropped quietly: a capture where a fifth of the frames
            # were unreadable has to be distinguishable from one where they were
            # all read, and the reason belongs in the count.
            reason = pkt.skip_reason(rec.linktype, rec.data)
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        parsed += 1
        if p.proto == 17 and (p.sport == 53 or p.dport == 53) and p.payload:
            msg = dnsq.parse(p.payload)
            if msg is not None:
                if msg.is_response:
                    for answer in msg.answers:
                        if answer and not answer.startswith("::"):
                            seen = ip_names.setdefault(answer, [])
                            if msg.qname not in seen and len(seen) < 5:
                                seen.append(msg.qname)
                    dns_responses.append({
                        "ts": p.ts, "client": p.dst if p.dport == 53 else p.src,
                        "qname": msg.qname, "size": p.ip_len, "answers": msg.answers,
                    })
                else:
                    dns_queries.append({
                        "ts": p.ts, "client": p.src if p.dport == 53 else p.dst,
                        "qname": msg.qname, "qtype": msg.qtype,
                    })
        table.add(p)

    ingest_done = time.perf_counter()

    blocklist = ja3_blocklist or {}
    popular = popular_domains or {}

    # Destination popularity from the point of view of each client host.
    dest_flows: Counter = Counter()
    dest_ports: dict[tuple, set] = defaultdict(set)
    client_counts: Counter = Counter()
    server_counts: Counter = Counter()
    for f in table.flows():
        dest_flows[(f.client, f.server)] += 1
        dest_ports[(f.client, f.server)].add(f.sport_srv)
        client_counts[f.client] += 1
        server_counts[f.server] += 1

    # Which hosts are we protecting?  Beaconing is an outbound behaviour, so
    # only flows that leave a monitored host are scored.  Private-space
    # clients are the monitored hosts; in a server-side capture (no private
    # clients) the host that receives the most connections is the endpoint.
    private_clients = [ip for ip in client_counts if pkt.is_local(ip)]
    if monitored_hosts:
        protected = set(monitored_hosts)
    elif private_clients:
        protected = set(private_clients)
    else:
        protected = {ip for ip, _ in server_counts.most_common(3)}
    result_meta = {"monitored_hosts": sorted(protected)}

    flow_rows: list[dict] = []
    scored_flows: list[flows.Flow] = []
    flow_meta: dict[int, dict] = {}
    session_rows: dict[tuple, dict] = {}
    ja3_table: dict[str, dict] = {}
    ja4h_table: dict[str, dict] = {}
    http_fingerprint: dict[int, str] = {}
    ja4_table: dict[str, dict] = {}
    ja3s_table: dict[str, dict] = {}
    quic_flows: list[dict] = []
    quic_unparsed = 0
    groups: dict[tuple, list[flows.Flow]] = defaultdict(list)

    for f in table.flows():
        if f.proto == 17 and (f.cport == 53 or f.sport_srv == 53):
            continue  # DNS is scored by the tunnel module
        if f.proto == 17 and (f.cport == 123 or f.sport_srv == 123):
            continue  # NTP is periodic by design; a poll interval is not a check-in
        if f.client not in protected:
            continue
        if not include_internal and _non_routable(f.server):
            continue  # LAN broadcast, multicast and gateway chatter is not C2
        if f.proto == 6:
            # Only established, answered sessions can be C2 check-ins.  A
            # connection that was refused or reset before the server sent
            # anything is a scan, however regular its timing looks.  A reset
            # after the server answered is not: several of the RATs in the
            # corpus tear their check-in down that way, and dropping those
            # threw away two labelled endpoints (njRAT on 10042 and the
            # second NetSupport host).
            if f.synack == 0 and f.rst > 0 and (f.server_bytes == 0 or f.server_bytes > 512
                                                or f.client_bytes > 2048):
                continue
            if f.packets < 6 or not f.server_ts:
                continue
        if not f.client_ts:
            continue
        ja3 = None
        ja4 = None
        ja3s = None
        ja4s = None
        is_quic = False
        sni = None
        alpn: list[str] = []
        first_seen_by_ip.setdefault(f.server, f.start)
        if f.proto == 6 and f.client_payload:
            hello = tls.parse_client_hello(f.client_payload)
            if hello:
                ja3, ja4, sni, alpn = hello.ja3, hello.ja4, hello.sni, hello.alpn
                if sni:
                    seen = ip_names.setdefault(f.server, [])
                    if sni not in seen and len(seen) < 5:
                        seen.append(sni)
                entry = ja3_table.setdefault(ja3, {
                    "ja3": ja3, "ja4": ja4, "count": 0, "snis": [], "clients": [],
                    "blocklisted": ja3 in blocklist, "label": blocklist.get(ja3),
                })
                entry.setdefault("ja4", ja4)
                # JA3 leaves out ALPN, the supported versions and the
                # signature algorithms, all of which JA4 hashes, so one JA3
                # can cover several JA4s.  Counting JA4s in their own table
                # keeps those instead of collapsing them into the first one
                # seen for the JA3 key.
                if ja4:
                    ja4_entry = ja4_table.setdefault(ja4, {
                        "ja4": ja4, "ja3": ja3, "count": 0, "snis": [], "clients": [],
                    })
                    ja4_entry["count"] += 1
                    if sni and sni not in ja4_entry["snis"] and len(ja4_entry["snis"]) < 5:
                        ja4_entry["snis"].append(sni)
                    if f.client not in ja4_entry["clients"] and len(ja4_entry["clients"]) < 5:
                        ja4_entry["clients"].append(f.client)
                entry["count"] += 1
                if sni and sni not in entry["snis"] and len(entry["snis"]) < 5:
                    entry["snis"].append(sni)
                if f.client not in entry["clients"] and len(entry["clients"]) < 5:
                    entry["clients"].append(f.client)
        if f.proto == 6 and f.client_payload:
            request_here = httpmod.parse_request(f.client_payload)
            if request_here is not None and request_here.ja4h:
                http_fingerprint[id(f)] = request_here.ja4h
                entry_h = ja4h_table.setdefault(request_here.ja4h, {
                    "ja4h": request_here.ja4h, "method": request_here.method,
                    "version": request_here.version, "headers": len(request_here.header_names),
                    "count": 0, "clients": [], "hosts": [],
                })
                entry_h["count"] += 1
                if f.client not in entry_h["clients"] and len(entry_h["clients"]) < 5:
                    entry_h["clients"].append(f.client)
                host = request_here.host or request_here.target
                if host and host not in entry_h["hosts"] and len(entry_h["hosts"]) < 5:
                    entry_h["hosts"].append(host)
        if f.proto == 6 and f.server_payload:
            answer = tls.parse_server_hello(f.server_payload)
            if answer:
                ja3s = answer.ja3s
                ja4s = answer.ja4s
                entry_s = ja3s_table.setdefault(ja3s, {
                    "ja3s": ja3s, "ja4s": answer.ja4s, "version": answer.tls_version,
                    "cipher": answer.cipher, "count": 0, "servers": [], "clients": [],
                })
                entry_s["count"] += 1
                if f.server not in entry_s["servers"] and len(entry_s["servers"]) < 5:
                    entry_s["servers"].append(f.server)
                if f.client not in entry_s["clients"] and len(entry_s["clients"]) < 5:
                    entry_s["clients"].append(f.client)
        if f.proto == 17 and f.client_payload:
            header = quicmod.parse_header(f.client_payload)
            if header:
                is_quic = True
                quic_flows.append({
                    "client": f.client, "server": f.server, "server_port": f.sport_srv,
                    "version": header.version_name, "packet_type": header.packet_type,
                    "dcid": header.dcid, "packets": f.packets,
                })
            elif f.sport_srv in (443, 80, 8443) and len(f.client_payload) >= 20:
                quic_unparsed += 1
        anomaly_evidence = 0.0
        reasons: list[str] = []
        # An HTTP check-in carries its name in the Host header, not in a TLS
        # SNI.  Without this, every plain-HTTP connection on a working network
        # is judged as an unnamed destination: a 200 MB prefix of real benign
        # traffic produced 40 beacon findings at the shipped cutoff, led by
        # unnamed port-80 connections to ad and telemetry hosts.
        http_name = None
        if not sni and f.client_payload:
            request = httpmod.parse_request(f.client_payload)
            if request and request.host and not request.host_is_ip:
                http_name = request.host
        benign_evidence, benign_reasons = benign_evidence_for(
            sni or http_name, f.server, popular, asn_lookup, ip_names.get(f.server))
        # The plain-HTTP refetch shape discounts the beacon score only.  The
        # session detector is not part of that measurement: it already keeps a
        # labelled HTTP command and control (5.252.177.69:80, two-rats) on its
        # own evidence, and discounting it there cost that endpoint.
        beacon_benign, beacon_benign_reasons = benign_evidence_for(
            sni or http_name, f.server, popular, asn_lookup, ip_names.get(f.server),
            unnamed_plain_http=(f.proto == 6 and f.sport_srv == 80 and not sni and not http_name),
            http_fetch=bool(http_fingerprint.get(id(f))))
        if ja3 and ja3 in blocklist:
            anomaly_evidence = 1.0
            reasons.append("JA3 matches the abuse.ch blocklist")
        if f.proto == 6 and f.sport_srv == 443 and f.client_payload.startswith(b"\x16") and not sni:
            anomaly_evidence = max(anomaly_evidence, 0.5)
            reasons.append("TLS ClientHello without SNI")
        if f.proto == 6 and f.sport_srv == 443 and f.client_payload and not f.client_payload.startswith(b"\x16"):
            anomaly_evidence = max(anomaly_evidence, 0.6)
            reasons.append("payload on port 443 is not TLS")
        if f.sport_srv not in COMMON_SERVER_PORTS:
            anomaly_evidence = max(anomaly_evidence, 0.55)
            reasons.append("non-standard destination port %d" % f.sport_srv)
        if len(dest_ports[(f.client, f.server)]) >= 5:
            reasons.append("destination contacted on %d ports (scanner-like)" % len(dest_ports[(f.client, f.server)]))
        score = beacon.score_events(
            list(f.client_ts),
            list(f.client_sizes),
            destination_flow_count=dest_flows[(f.client, f.server)],
            anomaly=anomaly_evidence,
            anomaly_reasons=reasons,
            benign_evidence=beacon_benign,
            benign_reasons=beacon_benign_reasons,
        )
        _apply_penalties(score, len(dest_ports[(f.client, f.server)]))
        scored_flows.append(f)
        flow_meta[id(f)] = {"ja4": ja4, "ja4h": http_fingerprint.get(id(f)),
                            "sni": sni, "anomaly": anomaly_evidence,
                            "reasons": list(reasons), "benign": benign_evidence,
                            "benign_reasons": list(benign_reasons)}
        flow_rows.append({
            "flow": f,
            "ja3": ja3,
            "ja3s": ja3s,
            "ja4s": ja4s,
            "ja4h": flow_meta[id(f)].get("ja4h"),
            "quic": is_quic,
            "sni": sni,
            "alpn": alpn,
            "score": score,
            "method": "single-flow",
            "benign": benign_evidence,
        })
        if f.proto == 6 and f.packets >= 10:
            request = httpmod.parse_request(f.client_payload) if f.client_payload else None
            sess = session.score_session(
                port=f.sport_srv, proto=f.proto, payload=f.client_payload,
                server_payload=f.server_payload, tls_hello_seen=bool(f.client_payload[:1] == b"\x16"),
                sni=sni,
                ja3_blocklisted=bool(ja3 and ja3 in blocklist),
                duration=f.duration, packets=f.packets,
                client_bytes=f.client_bytes, server_bytes=f.server_bytes,
                client_sizes=list(f.client_sizes),
                client_payload_bytes_after_1s=sum(
                    size for ts, size in zip(f.client_ts, f.client_sizes)
                    if size > 0 and ts >= f.start + 1.0),
                destination_flow_count=dest_flows[(f.client, f.server)],
                destination_ports=len(dest_ports[(f.client, f.server)]),
                common_ports=COMMON_SERVER_PORTS,
                benign_evidence=benign_evidence,
                http=request,
            )
            if sess.score >= 40:
                # One row per endpoint, the strongest session: a host that
                # opens a dozen short connections to the same address is one
                # finding, not twelve.
                key = (f.client, f.server, f.sport_srv)
                if sess.score > session_rows.get(key, {}).get("score", -1):
                    session_rows[key] = {
                        "client": f.client, "server": f.server, "server_port": f.sport_srv,
                        "proto": "TCP", "first_seen": round(f.start, 3), "last_seen": round(f.end, 3),
                        "duration_s": round(f.duration, 1), "packets": f.packets, "bytes": f.bytes,
                        "client_bytes": f.client_bytes, "server_bytes": f.server_bytes,
                        "ja3": ja3, "ja4": ja4, "ja3s": ja3s, "sni": sni,
                        "http_method": request.method if request else None,
                        "http_target": request.target if request else None,
                        "http_host": request.host if request else None,
                        # What the client did after the first second: an
                        # interactive session keeps sending payload, a download
                        # sends its request once and then only ACKs. Recorded on
                        # the row so a measurement can score the shape without
                        # re-parsing the capture.
                        "client_payload_packets_after_1s": sum(
                            1 for ts, size in zip(f.client_ts, f.client_sizes)
                            if size > 0 and ts >= f.start + 1.0),
                        "client_payload_bytes_after_1s": int(sum(
                            size for ts, size in zip(f.client_ts, f.client_sizes)
                            if size > 0 and ts >= f.start + 1.0)),
                        **sess.to_dict(),
                    }
        groups[(f.client, f.server, f.sport_srv, f.proto)].append(f)

    # Reconnect beacons: one connection per check-in.
    for key, members in groups.items():
        if len(members) < 4:
            continue
        starts = sorted(m.start for m in members)
        sizes = [int(sum(m.client_sizes)) for m in members]
        anomaly_evidence = 0.0
        reasons = []
        if key[2] not in COMMON_SERVER_PORTS:
            anomaly_evidence = 0.55
            reasons.append("non-standard destination port %d" % key[2])
        rep = members[0]
        # The name the client asked for is the only part of a shared address
        # that identifies the peer, so a reconnect row carries it too: without
        # it a C2 behind a CDN is flagged but cannot be attributed to a domain,
        # and a telemetry endpoint cannot be recognised as one.
        hello = None
        for m in members:
            if m.client_payload:
                hello = tls.parse_client_hello(m.client_payload)
                if hello:
                    rep = m
                    break
        # A reconnect is scored on the same evidence as a single flow.  This
        # path used to score without any benign evidence, so a periodic
        # check-in to a Microsoft telemetry endpoint was judged as if the
        # address were unidentified - the one class where a beacon and a
        # telemetry client look alike.
        http_name = None
        for m in members:
            if not m.client_payload:
                continue
            request = httpmod.parse_request(m.client_payload)
            if request and request.host and not request.host_is_ip:
                http_name = request.host
                break
        benign_evidence, benign_reasons = benign_evidence_for(
            (hello.sni if hello else None) or http_name, key[1], popular, asn_lookup, ip_names.get(key[1]))
        beacon_benign, beacon_benign_reasons = benign_evidence_for(
            (hello.sni if hello else None) or http_name, key[1], popular, asn_lookup, ip_names.get(key[1]),
            unnamed_plain_http=(key[2] == 80 and not (hello.sni if hello else None) and not http_name))
        score = beacon.score_events(
            starts, sizes,
            destination_flow_count=dest_flows[(key[0], key[1])],
            anomaly=anomaly_evidence,
            anomaly_reasons=reasons,
            benign_evidence=beacon_benign,
            benign_reasons=beacon_benign_reasons,
        )
        _apply_penalties(score, len(dest_ports[(key[0], key[1])]))
        if score.score <= 0:
            continue
        flow_rows.append({
            "flow": rep,
            "ja3": hello.ja3 if hello else None,
            "ja4": hello.ja4 if hello else None,
            "sni": hello.sni if hello else None,
            "alpn": hello.alpn if hello else [],
            "score": score,
            "method": "reconnect",
            "sessions": len(members),
            "benign": benign_evidence,
            "benign_reasons": beacon_benign_reasons,
        })

    flow_rows.sort(key=lambda r: r["score"].score, reverse=True)

    beacons: list[dict] = []
    seen: set[tuple] = set()
    # A named exclusion rather than a silent filter: a client that offered h2 in
    # its ALPN is running a modern browser stack, and a browser polling an ad or
    # analytics endpoint on a fixed interval is the single largest source of
    # false positives on real traffic (12 of the 25 on the benign corpus, 0 of
    # the 9 true positives). What it costs: a C2 that itself negotiates HTTP/2
    # is missed. Counted here so the cost is visible in the output.
    # A second named exclusion, from the same class and with its own reason. A check-in implies
    # reconnection: the client opens, sends, closes, and comes back on the beat. A rhythm inside ONE
    # connection to a destination the client NAMED is not reconnecting to anything - it is a stream,
    # or a page refreshing its ads. Measured on 400 MB of CSE-CIC-IDS2017 morning traffic the corpus
    # did not previously carry: 18 flags, all named, all at or under a 30 s interval, all a single
    # session, the names being ad-tech (conversionlogic.net, mdotm.com, adbrn.com, virool.com).
    # Against the corpus's own 14 flagged beacons this costs nothing: none of them is named with a
    # sub-30 s rhythm in a single session, and the five that do have the fast single-session shape
    # are IP-literal C2 with no name at all.
    excluded = {"browser_stack": {"rule": "client offered h2 in ALPN", "dropped": 0},
                "session_rhythm": {"rule": "one connection, named destination, rhythm at or under "
                                           "30 s: a refresh inside a session, not a check-in",
                                   "dropped": 0}}
    for row in flow_rows:
        f = row["flow"]
        key = (f.client, f.server, f.sport_srv, row["method"])
        if key in seen:
            continue
        seen.add(key)
        if row["score"].score < min_score and len(beacons) >= keep:
            break
        if row["score"].score < 10:
            break
        if "h2" in (row.get("alpn") or []):
            if row["score"].score >= min_score:
                excluded["browser_stack"]["dropped"] += 1
            continue
        if (row["method"] == "single-flow" and row.get("sni")
                and (row["score"].interval_median or 0) <= 30.0):
            if row["score"].score >= min_score:
                excluded["session_rhythm"]["dropped"] += 1
            continue
        beacons.append({
            "client": f.client,
            "server": f.server,
            "server_port": f.sport_srv,
            "proto": "TCP" if f.proto == 6 else "UDP",
            "method": row["method"],
            "sessions": row.get("sessions", 1),
            "first_seen": round(f.start, 3),
            "last_seen": round(f.end, 3),
            "packets": f.packets,
            "bytes": f.bytes,
            "ja3": row["ja3"],
            "ja3s": row.get("ja3s"),
            "ja4s": row.get("ja4s"),
            "ja4h": row.get("ja4h"),
            "quic": row.get("quic", False),
            "sni": row["sni"],
            "alpn": row["alpn"],
            "benign_evidence": row.get("benign", 0.0),
            # Why the score was discounted, in the engine's own words. A finding
            # that reads 31.3 instead of 85 is only explainable if the analyst can
            # see that the destination named itself as popular infrastructure.
            "benign_reasons": list(row.get("benign_reasons") or []),
            "asn": _asn_fields(asn_lookup, f.server),
            "timeline": [round(t - f.start, 2) for t in list(f.client_ts)[:400]],
            **row["score"].to_dict(),
        })
        if len(beacons) >= keep:
            break

    session_rows = sorted(session_rows.values(), key=lambda r: r["score"], reverse=True)
    tunnels = dnstunnel.analyse(dns_queries, dns_responses)

    anomaly_block = None
    if anomaly:
        anomaly_block = _anomaly_pass(scored_flows, flow_meta, asn_lookup, keep=keep)

    baseline_block = None
    if baseline:
        baseline_block = _baseline_pass(
            scored_flows, flow_meta, dest_flows, dest_ports, asn_lookup, keep=keep)

    hosts: dict[str, dict] = {}
    for f in table.flows():
        h = hosts.setdefault(f.client, {"host": f.client, "flows": 0, "beacons": 0, "max_score": 0.0, "dns_tunnels": 0})
        h["flows"] += 1
    for b in beacons:
        if b["score"] >= min_score:
            h = hosts.setdefault(b["client"], {"host": b["client"], "flows": 0, "beacons": 0, "max_score": 0.0, "dns_tunnels": 0})
            h["beacons"] += 1
            h["max_score"] = max(h["max_score"], b["score"])
    for t in tunnels:
        if t.score >= min_score:
            h = hosts.setdefault(t.client, {"host": t.client, "flows": 0, "beacons": 0, "max_score": 0.0, "dns_tunnels": 0})
            h["dns_tunnels"] += 1

    warnings = []
    if scan.get("truncated_tail"):
        warnings.append("the capture ends inside a packet record, so the last frame was ignored")
    if scan.get("truncated_records"):
        warnings.append("%d packet block(s) declared more bytes than they carried"
                        % scan["truncated_records"])
    if total and not parsed:
        kinds = sorted(scan.get("linktypes") or [])
        unsupported = [t for t in kinds if not pkt.supported_linktype(t)]
        if unsupported:
            warnings.append("no frame could be parsed: unsupported link type %s"
                            % ", ".join(str(t) for t in unsupported))
        else:
            # The link layer was read and the frames simply carried nothing this
            # engine scores. Saying "unsupported link type" here claimed a hole the
            # decoder does not have.
            warnings.append(
                "no frame could be parsed: link type %s is read, but none of the %d frame(s) "
                "carried IPv4 or IPv6 TCP/UDP" % (", ".join(str(t) for t in kinds), total))
    if quic_unparsed:
        warnings.append("%d UDP flow(s) to a QUIC port did not parse as QUIC and were not"
                        " fingerprinted" % quic_unparsed)
    if not total and not scan.get("truncated_tail"):
        warnings.append("the capture holds no packet records")
    tcp_flows = sum(1 for f in table.flows() if f.proto == 6)
    tcp_with_handshake = sum(1 for f in table.flows() if f.proto == 6 and (f.syn or f.synack))
    if tcp_flows and not tcp_with_handshake:
        warnings.append(
            "no TCP handshake in this capture: all %d TCP flow(s) begin mid-stream, so a "
            "session is only built where one connection carries the whole exchange and a "
            "check-in that opens a new connection each time stays a one-packet flow that "
            "nothing scores" % tcp_flows)

    result = {
        "file": os.path.basename(path),
        "path": path,
        "sha256": sha256_file(path),
        "size_bytes": os.path.getsize(path),
        "linktype": linktype,
        "packets_total": total,
        "packets_parsed": parsed,
        "flows": len(table),
        "start_ts": round(first_ts, 3) if first_ts else None,
        "end_ts": round(last_ts, 3) if last_ts else None,
        "duration_s": round((last_ts - first_ts), 1) if first_ts and last_ts else None,
        "elapsed_s": round(time.time() - started, 1),
        # Where this capture's own time went: ingest is reading, decoding and the
        # flow table; scoring is everything after it. Profiled over the corpus,
        # ingest is 84% of the run and the detectors 16%, so a visitor sees the
        # same split for their own file rather than a corpus average.
        "timing": {
            "ingest_s": round(ingest_done - ingest_started, 3),
            "scoring_s": round(time.perf_counter() - ingest_done, 3),
            "total_s": round(time.perf_counter() - ingest_started, 3),
        },
        "monitored_hosts": sorted(protected),
        "beacons": beacons,
        "exclusions": excluded,
        "sessions": session_rows[:keep],
        "flagged_sessions": sum(1 for r in session_rows if r["score"] >= SESSION_FLAG_THRESHOLD),
        "dns_tunnels": [t.to_dict() for t in tunnels[:keep]],
        "ja3": sorted(ja3_table.values(), key=lambda e: e["count"], reverse=True)[:keep],
        "ja4": sorted(ja4_table.values(), key=lambda e: e["count"], reverse=True)[:keep],
        "ja3s": sorted(ja3s_table.values(), key=lambda e: e["count"], reverse=True)[:keep],
        "ja4h": sorted(ja4h_table.values(), key=lambda e: e["count"], reverse=True)[:keep],
        "quic": {
            "flows": len(quic_flows),
            "initial": sum(1 for q in quic_flows if q["packet_type"] == "initial"),
            "versions": sorted({q["version"] for q in quic_flows}),
            "by_server": quic_flows[:keep],
            "unparsed_udp": quic_unparsed,
            "note": ("QUIC headers are parsed; the handshake inside an Initial packet is "
                     "encrypted with keys derived from the connection ID, so QUIC flows are "
                     "scored on timing and packet sizes, not on a TLS fingerprint."),
        },
        "hosts": sorted(hosts.values(), key=lambda h: (h["beacons"], h["max_score"]), reverse=True)[:keep],
        "dns_queries": len(dns_queries),
        "flagged_beacons": sum(1 for b in beacons if b["score"] >= FLAG_THRESHOLD),
        "baseline": baseline_block,
        "flagged_baseline": (baseline_block or {}).get("flagged", 0),
        "anomaly": anomaly_block,
        "flagged_anomaly": (anomaly_block or {}).get("flagged", 0),
        "address_context": ({"names": ip_names, "first_seen": first_seen_by_ip}
                            if enrich else None),
        "flagged_dns": sum(1 for t in tunnels if t.score >= DNS_FLAG_THRESHOLD),
        "engine": engine_identity(),
        "linktypes": sorted(scan.get("linktypes") or []),
        "capture_warnings": warnings,
        # What the tool looked at, and what it did not. An empty ranking is an
        # answer only if the reader can see the size of the net that produced it,
        # so this travels with every result rather than being reconstructed by a
        # consumer from the pieces.
        "coverage": {
            "flows": len(table),
            "tcp_flows": tcp_flows,
            "udp_flows": len(table) - tcp_flows,
            "tcp_flows_with_handshake": tcp_with_handshake,
            # Distinct destinations, not scoring rows: the same destination is
            # scored by more than one method, and a summary that counted rows
            # would say "66 candidates" about a capture with 65 connections.
            "candidates_scored": len({(r["flow"].server, r["flow"].sport_srv) for r in flow_rows}),
            "candidates_discounted": len({(r["flow"].server, r["flow"].sport_srv)
                                          for r in flow_rows if r.get("benign", 0.0) > 0}),
            "sessions_built": len(session_rows),
            "dns_queries": len(dns_queries),
            "excluded_browser_stack": (excluded.get("browser_stack") or {}).get("dropped", 0),
            "quic_flows": len(quic_flows),
            "quic_unparsed": quic_unparsed,
            "frames": total,
            "frames_parsed": parsed,
            "frames_skipped": total - parsed,
            "skipped_by_reason": dict(sorted(skipped.items())),
        },
        "tcp_flows": tcp_flows,
        "tcp_flows_with_handshake": tcp_with_handshake,
    }
    if declared is not None:
        # The operator's own infrastructure is annotated, never suppressed: a declared
        # finding keeps its score and its place, so no published rate depends on a list.
        declared.annotate(result)
    return result
