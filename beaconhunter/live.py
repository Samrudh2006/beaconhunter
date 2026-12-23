"""Continuous ingest: a live interface, a Zeek conn.log stream, or a replay.

`analyze.py` reads a file, scores every flow after the capture has ended and
ranks the result.  A sensor cannot work that way: traffic does not end, a span
port does not hand you a file, and an alert that arrives after the incident is
a report rather than a detection.

This module runs the same scoring over a stream.  Three sources produce the
same normalised `Connection` records:

  interface   frames read from a live interface (AF_PACKET on Linux), assembled
              into connections and closed on FIN/RST or after an idle timeout
  zeek        a Zeek `conn.log`, TSV or JSON lines, tailed as it is written
  replay      a pcap file fed through the interface path, for measuring the
              streaming code against the batch result on the same packets

Per-host state (the baseline in `baseline.py`) is held across the whole run, so
a finding is emitted the moment a connection closes and its host's history says
it is worth reporting, not when the file ends.  The state is bounded: at most
`MAX_HOSTS` hosts, `MAX_DESTINATIONS_PER_HOST` destinations each and
`HISTORY_PER_DESTINATION` timestamps per destination, so a long run has a
stated ceiling instead of growing until the machine swaps.  `stats()` reports
what is actually held.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import time
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Optional

from . import baseline as basemod
from . import beacon, flows, packet as pkt, pcap

DEFAULT_IDLE_TIMEOUT = 120.0   # seconds of capture time before a flow is closed
MAX_TRACKED_FLOWS = 200000     # connections held open at once, worst case
EMIT_STEP = 5.0                # re-alert when a destination's score rises this much


@dataclass
class Connection:
    """One completed connection, whichever source produced it."""
    client: str
    server: str
    port: int
    proto: int                     # 6 = TCP, 17 = UDP
    start: float
    end: float
    client_bytes: int = 0
    server_bytes: int = 0
    packets: int = 0
    client_sizes: tuple = ()
    timestamps: tuple = ()         # client packet times, when the source has them
    ja4: Optional[str] = None
    sni: Optional[str] = None
    sensor: str = "local"
    state: str = ""                # Zeek conn_state, when known


@dataclass
class Finding:
    sensor: str
    client: str
    server: str
    port: int
    proto: str
    method: str
    score: float
    threshold: float
    tier: str
    interval_median: float
    jitter_pct: float
    events: int
    first_seen: float
    last_seen: float
    at: float                       # when the engine emitted it (capture clock)
    reasons: list = field(default_factory=list)
    baseline: dict = field(default_factory=dict)

    @property
    def id(self) -> str:
        raw = "%s|%s|%s|%d" % (self.sensor, self.client, self.server, self.port)
        return hashlib.sha1(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "id": self.id, "sensor": self.sensor, "client": self.client,
            "server": self.server, "server_port": self.port, "proto": self.proto,
            "method": self.method, "score": self.score, "threshold": self.threshold,
            "tier": self.tier, "interval_median": self.interval_median,
            "jitter_pct": self.jitter_pct, "events": self.events,
            "first_seen": self.first_seen, "last_seen": self.last_seen,
            "emitted_at": self.at, "reasons": self.reasons, "baseline": self.baseline,
        }


def _networks(values: Optional[list[str]]):
    """Parse --monitored values into networks; a bare address is a /32."""
    if not values:
        return []
    out = []
    for value in values:
        out.append(ipaddress.ip_network(value, strict=False))
    return out


class _LiveFlows:
    """Connections held open, with a hard cap so a flood cannot exhaust memory."""

    def __init__(self, max_flows: int = MAX_TRACKED_FLOWS) -> None:
        self.max_flows = max_flows
        self._flows: dict[tuple, flows.Flow] = {}
        self._order: dict[tuple, float] = {}
        self.dropped = 0

    @staticmethod
    def key(p: pkt.Packet) -> tuple:
        a = (p.src, p.sport)
        b = (p.dst, p.dport)
        return (a, b, p.proto) if a <= b else (b, a, p.proto)

    def add(self, p: pkt.Packet) -> Optional[flows.Flow]:
        key = self.key(p)
        flow = self._flows.get(key)
        if flow is None:
            if len(self._flows) >= self.max_flows:
                self._evict_one()
            flow = flows.Flow(p.src, p.sport, p.dst, p.dport, p.proto, start=p.ts, end=p.ts)
            self._flows[key] = flow
            flows.FlowTable._orient(flow, p)
        if flow.start == 0.0 or p.ts < flow.start:
            flow.start = p.ts
        if p.ts > flow.end:
            flow.end = p.ts
        flow.packets += 1
        flow.bytes += p.ip_len
        if p.proto == 6:
            if p.tcp_flags & pkt.TCP_SYN and not p.tcp_flags & pkt.TCP_ACK:
                flow.syn += 1
            if p.tcp_flags & pkt.TCP_SYN and p.tcp_flags & pkt.TCP_ACK:
                flow.synack += 1
            if p.tcp_flags & pkt.TCP_RST:
                flow.rst += 1
            if p.tcp_flags & pkt.TCP_FIN:
                flow.fin += 1
        payload_len = len(p.payload)
        if p.src == flow.client and p.sport == flow.cport:
            flow.client_bytes += p.ip_len
            if len(flow.client_ts) < flows.MAX_TIMESTAMPS:
                flow.client_ts.append(p.ts)
                flow.client_sizes.append(min(payload_len, 65535))
            if payload_len and len(flow.client_payload) < 8192:
                flow.client_payload += p.payload[: 8192 - len(flow.client_payload)]
        else:
            flow.server_bytes += p.ip_len
            if payload_len and len(flow.server_payload) < 512:
                flow.server_payload += p.payload[: 512 - len(flow.server_payload)]
            if len(flow.server_ts) < flows.MAX_TIMESTAMPS:
                flow.server_ts.append(p.ts)
                flow.server_sizes.append(min(payload_len, 65535))
        self._order[key] = p.ts
        closed = None
        if p.proto == 6 and (p.tcp_flags & (pkt.TCP_FIN | pkt.TCP_RST)):
            closed = self._flows.pop(key)
            self._order.pop(key, None)
        return closed

    def _evict_one(self) -> None:
        oldest = min(self._order, key=self._order.get)
        self._flows.pop(oldest, None)
        self._order.pop(oldest, None)
        self.dropped += 1

    def expire(self, now: float, idle_timeout: float) -> list[flows.Flow]:
        stale = [k for k, ts in self._order.items() if now - ts >= idle_timeout]
        out = []
        for key in stale:
            flow = self._flows.pop(key, None)
            self._order.pop(key, None)
            if flow is not None:
                out.append(flow)
        return out

    def __len__(self) -> int:
        return len(self._flows)


class LiveEngine:
    """Scores connections as they close, holding per-host state across the run."""

    def __init__(self, *, sensor: str = "local", tracker: Optional[basemod.HostTracker] = None,
                 idle_timeout: float = DEFAULT_IDLE_TIMEOUT, asn_lookup=None,
                 keep_findings: int = 5000, min_score: float = 0.0,
                 include_internal: bool = False,
                 monitored: Optional[list[str]] = None, store=None) -> None:
        self.sensor = sensor
        self.tracker = tracker or basemod.HostTracker()
        self.idle_timeout = idle_timeout
        self.asn_lookup = asn_lookup
        self.keep_findings = keep_findings
        self.min_score = min_score
        self.include_internal = include_internal
        # Which addresses are ours.  A sensor sees the whole internet as
        # source addresses; baselining every one of them is what made the
        # CTU-13 run evict 132,528 hosts in a single scenario while 38 of the
        # 4,096 it tracked ever earned a line.  An operator names the
        # networks being defended, and only hosts inside them are tracked.
        self.monitored = _networks(monitored)
        self.store = store
        self.suppressed = 0
        self.untracked = 0
        self.flows = _LiveFlows()
        self.findings: list[Finding] = []
        self.connections = 0
        self.packets = 0
        self.last_ts = 0.0
        self._emitted: dict[tuple, float] = {}
        self.started = time.time()

    # -- sources -------------------------------------------------------
    def feed_packet(self, p: pkt.Packet) -> None:
        self.packets += 1
        self.last_ts = max(self.last_ts, p.ts)
        closed = self.flows.add(p)
        if closed is not None:
            self._score_flow(closed)
        expired = self.flows.expire(p.ts, self.idle_timeout)
        for flow in expired:
            self._score_flow(flow)

    def _is_monitored(self, host: str) -> bool:
        if not self.monitored:
            return True
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(addr in net for net in self.monitored)

    def feed_connection(self, conn: Connection) -> None:
        """A source that hands over finished connections, such as Zeek."""
        if not self._is_monitored(conn.client):
            self.untracked += 1
            self.last_ts = max(self.last_ts, conn.end)
            return
        self.connections += 1
        self.last_ts = max(self.last_ts, conn.end)
        verdict = self.tracker.observe(
            host=conn.client, server=conn.server, port=conn.port, proto=conn.proto,
            start=conn.start, timestamps=list(conn.timestamps) or None,
            client_bytes=conn.client_bytes, server_bytes=conn.server_bytes,
            ja4=conn.ja4, sni=conn.sni,
            asn=self._asn(conn.server))
        series = self._series(conn)
        self._consider(conn, verdict, series, verdict.anomaly, list(verdict.reasons),
                       "reconnect" if len(series) >= 4 else "connection")

    def tick(self, now: Optional[float] = None) -> None:
        now = self.last_ts if now is None else now
        for flow in self.flows.expire(now, self.idle_timeout):
            self._score_flow(flow)

    # -- scoring -------------------------------------------------------
    def _asn(self, ip: str):
        if self.asn_lookup is None:
            return None
        num, _org = self.asn_lookup(ip)
        return num

    def _series(self, conn: Connection) -> list[float]:
        dest = self.tracker.hosts.get(conn.client)
        starts: list[float] = []
        if dest is not None:
            stat = dest.dests.get((conn.server, conn.port, conn.proto))
            if stat is not None:
                starts = list(stat.starts)
        if len(starts) >= 4:
            return starts
        return list(conn.timestamps) or [conn.start]

    def _is_candidate(self, flow: flows.Flow) -> bool:
        """The batch engine's candidate filters, applied to a streamed flow.

        Without these the streaming path scores traffic the batch ranking never
        looks at - DNS, LAN chatter, refused connections, scans - and reports
        them as beacons.  Measured on the two week-long server captures, the
        difference was 23 and 24 findings the batch ranking calls benign, which
        is the whole parity gap on those files.
        """
        from .analyze import _non_routable

        if flow.proto == 17 and (flow.cport == 53 or flow.sport_srv == 53):
            return False
        if not self.include_internal and _non_routable(flow.server):
            return False
        if flow.proto == 6:
            if flow.synack == 0 and flow.rst > 0 and (flow.server_bytes == 0
                                                      or flow.server_bytes > 512
                                                      or flow.client_bytes > 2048):
                return False
            if flow.packets < 6 or not flow.server_ts:
                return False
        return bool(flow.client_ts)

    def _score_flow(self, flow: flows.Flow) -> None:
        if not flow.client or not self._is_candidate(flow):
            return
        conn = Connection(
            client=flow.client, server=flow.server, port=flow.sport_srv, proto=flow.proto,
            start=flow.start, end=flow.end, client_bytes=flow.client_bytes,
            server_bytes=flow.server_bytes, packets=flow.packets,
            client_sizes=tuple(flow.client_sizes), timestamps=tuple(flow.client_ts),
            sensor=self.sensor)
        self.feed_connection(conn)

    def _consider(self, conn: Connection, verdict: basemod.Verdict, series: list[float],
                  anomaly: float, reasons: list, method: str) -> None:
        if len(series) < 4:
            return
        from .analyze import _apply_penalties

        sizes = list(conn.client_sizes) or [conn.client_bytes]
        score = beacon.score_events(
            series, sizes,
            anomaly=anomaly,
            anomaly_reasons=reasons,
            rarity=verdict.novelty,
            rarity_reason=("host has contacted this destination %d time(s) before"
                           % verdict.prior_connections),
        )
        state = self.tracker.hosts.get(conn.client)
        ports = 0
        if state is not None:
            stat = state.dests.get((conn.server, conn.port, conn.proto))
            ports = len(stat.ports) if stat is not None else 0
        _apply_penalties(score, ports)
        self.tracker.record_score(verdict, score.score)
        threshold = verdict.threshold
        if score.score < threshold or score.score < self.min_score:
            return
        key = (conn.client, conn.server, conn.port)
        previous = self._emitted.get(key)
        if previous is not None and score.score < previous + EMIT_STEP:
            return
        if self.store is not None and self.store.is_suppressed(
                self.sensor, conn.client, conn.server, conn.port):
            self.suppressed += 1
            return
        self._emitted[key] = score.score
        finding = Finding(
            sensor=self.sensor, client=conn.client, server=conn.server, port=conn.port,
            proto="TCP" if conn.proto == 6 else "UDP", method=method,
            score=score.score, threshold=threshold, tier=score.tier,
            interval_median=score.interval_median, jitter_pct=score.jitter_pct,
            events=score.events, first_seen=round(conn.start, 3),
            last_seen=round(conn.end, 3), at=round(self.last_ts, 3),
            reasons=list(score.reasons), baseline=verdict.to_dict())
        self.findings.append(finding)
        if len(self.findings) > self.keep_findings:
            self.findings = self.findings[-self.keep_findings:]

    # -- reporting -----------------------------------------------------
    def stats(self) -> dict:
        tracker = self.tracker.stats()
        return {
            "sensor": self.sensor,
            "packets": self.packets,
            "connections": self.connections,
            "untracked_connections": self.untracked,
            "monitored": [str(n) for n in self.monitored],
            "open_flows": len(self.flows),
            "dropped_flows": self.flows.dropped,
            "findings": len(self.findings),
            "suppressed": self.suppressed,
            "hosts": tracker["hosts"],
            "destinations": tracker["destinations"],
            "warm_hosts": tracker["warm_hosts"],
            "evicted_hosts": tracker["evicted_hosts"],
            "state_bound_bytes": tracker["bound_bytes"],
            "elapsed_s": round(time.time() - self.started, 2),
        }


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------

def replay_pcap(path: str, engine: LiveEngine, *, limit: Optional[float] = None,
                on_finding=None) -> dict:
    """Feed a capture through the streaming path, packet by packet."""
    total = 0
    first = None
    emitted = 0
    for rec in pcap.iter_records(path):
        p = pkt.parse(rec.ts, rec.linktype, rec.data)
        if p is None:
            continue
        total += 1
        first = rec.ts if first is None else first
        engine.feed_packet(p)
        if on_finding is not None and len(engine.findings) > emitted:
            emitted = len(engine.findings)
            on_finding(engine)
        if limit is not None and rec.ts - first >= limit:
            break
    engine.tick()
    if on_finding is not None and len(engine.findings) > emitted:
        on_finding(engine)
    return {"packets": total, "findings": len(engine.findings)}


class InterfaceSource:
    """Frames from a live interface, via AF_PACKET (Linux, root or CAP_NET_RAW).

    A capture library is not used on purpose: this has to run on a sensor with
    nothing installed but Python, and AF_PACKET is the interface the kernel
    already offers.  It reads whole frames with their link-layer header, so the
    same decoder the pcap reader uses applies unchanged.
    """

    LINKTYPE_ETHERNET = pcap.LINKTYPE_ETHERNET

    def __init__(self, iface: str, *, snaplen: int = 262144, promiscuous: bool = True) -> None:
        # Imported here, not at module scope: this module also ships inside the
        # browser bundle, where there is no socket to open and nothing should
        # fail merely because the file was read.
        import socket

        if not hasattr(socket, "AF_PACKET"):
            raise RuntimeError(
                "live capture needs AF_PACKET, which this platform does not have; "
                "use --zeek with a conn.log stream or --replay with a capture file")
        self.iface = iface
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        except OSError as exc:
            raise RuntimeError(
                "cannot open a capture socket: %s (live capture needs root or CAP_NET_RAW; "
                "use --zeek with a conn.log stream or --replay with a capture file)" % exc) from exc
        try:
            self.sock.bind((iface, 0))
        except OSError as exc:
            self.sock.close()
            raise RuntimeError(
                "cannot open %s: %s (live capture needs root or CAP_NET_RAW)"
                % (iface, exc)) from exc
        self.snaplen = snaplen
        self.sock.settimeout(1.0)

    def packets(self, *, duration: Optional[float] = None) -> Iterator[pkt.Packet]:
        import socket

        deadline = None if duration is None else time.time() + duration
        while True:
            if deadline is not None and time.time() >= deadline:
                return
            try:
                data, addr = self.sock.recvfrom(self.snaplen)
            except socket.timeout:
                continue
            ts = time.time()
            p = pkt.parse(ts, self.LINKTYPE_ETHERNET, data)
            if p is not None:
                yield p

    def close(self) -> None:
        self.sock.close()


ZEEK_FIELDS = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
               "proto", "service", "duration", "orig_bytes", "resp_bytes",
               "conn_state", "orig_pkts", "resp_pkts")


def _num(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def zeek_record_to_connection(record: dict, sensor: str) -> Optional[Connection]:
    """Normalise one Zeek conn record (TSV row or JSON object) into a Connection."""
    try:
        start = float(record["ts"])
    except (KeyError, TypeError, ValueError):
        return None
    orig, resp = record.get("id.orig_h"), record.get("id.resp_h")
    if not orig or not resp:
        return None
    proto = 6 if str(record.get("proto", "tcp")).lower().startswith("tcp") else 17
    o_port = int(_num(record.get("id.orig_p")))
    r_port = int(_num(record.get("id.resp_p")))
    # The monitored host is the client: the local side of the connection, or
    # the initiator when neither side is a private address.
    if pkt.is_local(resp) and not pkt.is_local(orig):
        client, server, port = resp, orig, o_port
        client_bytes, server_bytes = _num(record.get("resp_bytes")), _num(record.get("orig_bytes"))
        packets = _num(record.get("resp_pkts")) + _num(record.get("orig_pkts"))
    else:
        client, server, port = orig, resp, r_port
        client_bytes, server_bytes = _num(record.get("orig_bytes")), _num(record.get("resp_bytes"))
        packets = _num(record.get("orig_pkts")) + _num(record.get("resp_pkts"))
    duration = _num(record.get("duration"))
    return Connection(
        client=client, server=server, port=port, proto=proto,
        start=start, end=start + duration,
        client_bytes=int(client_bytes), server_bytes=int(server_bytes),
        packets=int(packets), timestamps=(start,), sensor=sensor,
        state=str(record.get("conn_state") or ""),
    )


class ZeekConnSource:
    """A Zeek conn.log stream: TSV with a #fields header, or JSON lines.

    Tail-following is what makes this a sensor input rather than a file input:
    `--follow` keeps reading as Zeek appends, so a week of flow records is a
    stream the engine sees as it is written, not a 4 GB file loaded at once.
    """

    def __init__(self, path: str, *, sensor: str = "zeek", follow: bool = False,
                 poll: float = 0.5) -> None:
        self.path = path
        self.sensor = sensor
        self.follow = follow
        self.poll = poll

    def records(self) -> Iterator[dict]:
        with open(self.path, "r", errors="replace") as fh:
            fields: list[str] = []
            while True:
                line = fh.readline()
                if not line:
                    if not self.follow:
                        return
                    time.sleep(self.poll)
                    continue
                line = line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("#"):
                    if line.startswith("#fields"):
                        fields = line.split("\t")[1:]
                    continue
                if line.startswith("{"):
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    continue
                if not fields:
                    continue
                values = line.split("\t")
                if len(values) < len(fields):
                    continue
                yield dict(zip(fields, values))

    def connections(self) -> Iterator[Connection]:
        for record in self.records():
            conn = zeek_record_to_connection(record, self.sensor)
            if conn is not None:
                yield conn


def run_zeek(path: str, engine: LiveEngine, *, follow: bool = False,
             on_finding=None) -> dict:
    source = ZeekConnSource(path, sensor=engine.sensor, follow=follow)
    seen = 0
    for conn in source.connections():
        engine.feed_connection(conn)
        seen += 1
        if on_finding is not None:
            on_finding(engine)
    return {"connections": seen, "findings": len(engine.findings)}
