"""Flow reconstruction.

A flow is a bidirectional five-tuple.  For every flow we keep the packet
timestamps in each direction (compact arrays), payload sizes, TCP flags and
the first client payload so the TLS/DNS decoders can run once per flow.
"""

from __future__ import annotations

from array import array
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

from . import packet as pkt

MAX_TIMESTAMPS = 20000  # per direction, per flow; keeps memory bounded


@dataclass
class Flow:
    src: str
    sport: int
    dst: str
    dport: int
    proto: int
    client: str = ""
    server: str = ""
    cport: int = 0
    sport_srv: int = 0
    start: float = 0.0
    end: float = 0.0
    packets: int = 0
    bytes: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    syn: int = 0
    synack: int = 0
    rst: int = 0
    fin: int = 0
    client_ts: array = field(default_factory=lambda: array("d"))
    client_sizes: array = field(default_factory=lambda: array("H"))
    server_ts: array = field(default_factory=lambda: array("d"))
    server_sizes: array = field(default_factory=lambda: array("H"))
    client_payload: bytes = b""
    server_payload: bytes = b""
    _truncated: bool = False

    @property
    def key(self) -> Tuple[str, int, str, int, int]:
        return (self.client, self.cport, self.server, self.sport_srv, self.proto)

    @property
    def duration(self) -> float:
        return max(0.0, self.end - self.start)


class FlowTable:
    def __init__(self) -> None:
        self._flows: Dict[Tuple, Flow] = {}

    def _key(self, p: pkt.Packet) -> Tuple:
        # One flat tuple per packet, in one allocation: the nested form built two
        # inner tuples for every packet and then a third to hold them, which is
        # three allocations per packet on the hottest path in the engine.
        a = (p.src, p.sport)
        b = (p.dst, p.dport)
        if a <= b:
            return (p.src, p.sport, p.dst, p.dport, p.proto)
        return (p.dst, p.dport, p.src, p.sport, p.proto)

    def add(self, p: pkt.Packet) -> Optional[Flow]:
        key = self._key(p)
        flow = self._flows.get(key)
        if flow is None:
            flow = Flow(p.src, p.sport, p.dst, p.dport, p.proto, start=p.ts, end=p.ts)
            self._flows[key] = flow
        if not flow.client:
            self._orient(flow, p)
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
            if len(flow.client_ts) < MAX_TIMESTAMPS:
                flow.client_ts.append(p.ts)
                flow.client_sizes.append(min(payload_len, 65535))
            elif not flow._truncated:
                flow._truncated = True
            if payload_len and len(flow.client_payload) < 8192:
                flow.client_payload += p.payload[: 8192 - len(flow.client_payload)]
        else:
            flow.server_bytes += p.ip_len
            if payload_len and len(flow.server_payload) < 512:
                flow.server_payload += p.payload[: 512 - len(flow.server_payload)]
            if len(flow.server_ts) < MAX_TIMESTAMPS:
                flow.server_ts.append(p.ts)
                flow.server_sizes.append(min(payload_len, 65535))
        return flow

    @staticmethod
    def _orient(flow: Flow, p: pkt.Packet) -> None:
        """Decide which endpoint is the client."""
        if p.proto == 6 and p.tcp_flags & pkt.TCP_SYN and not p.tcp_flags & pkt.TCP_ACK:
            flow.client, flow.cport = p.src, p.sport
            flow.server, flow.sport_srv = p.dst, p.dport
            return
        if p.proto == 6 and p.tcp_flags & pkt.TCP_SYN and p.tcp_flags & pkt.TCP_ACK:
            flow.client, flow.cport = p.dst, p.dport
            flow.server, flow.sport_srv = p.src, p.sport
            return
        # No handshake in the capture: the well-known port wins, else the
        # endpoint that sent the first packet is treated as the client.
        a_well = p.sport < 1024 or p.sport in (8080, 8443, 3128)
        b_well = p.dport < 1024 or p.dport in (8080, 8443, 3128)
        if a_well and not b_well:
            flow.client, flow.cport = p.dst, p.dport
            flow.server, flow.sport_srv = p.src, p.sport
        else:
            flow.client, flow.cport = p.src, p.sport
            flow.server, flow.sport_srv = p.dst, p.dport

    def flows(self):
        return self._flows.values()

    def __len__(self) -> int:
        return len(self._flows)
