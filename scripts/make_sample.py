#!/usr/bin/env python3
"""Write the small capture the action's self-test runs on.

This is a synthetic capture, not a real one: it exists so the GitHub Action can
be proved end to end on a file that is committed to the repository, a few
kilobytes in size, and carries no malware sample and no third party's traffic.
It is a periodic check-in from 10.0.0.5 to 203.0.113.9:443 every 60 seconds,
which is what a beacon looks like at the flow level.

The address is in 203.0.113.0/24, reserved by RFC 5737 for documentation, so
nothing here points at a real host.

    python scripts/make_sample.py            # writes examples/sample-beacon.pcap
"""

from __future__ import annotations

import os
import struct
import sys

CLIENT = "10.0.0.5"
SERVER = "203.0.113.9"
CLIENT_PORT = 51000
SERVER_PORT = 443
CONNECTIONS = 24
INTERVAL = 60.0
START = 1767225600.0          # 2026-01-01T00:00:00Z


def _ip(address: str) -> bytes:
    return bytes(int(part) for part in address.split("."))


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _tcp_packet(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags,
                      65535, 0, 0) + payload
    pseudo = _ip(src_ip) + _ip(dst_ip) + struct.pack("!BBH", 0, 6, len(tcp))
    checksum = _checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", checksum) + tcp[18:]
    return tcp


def _frame(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"") -> bytes:
    tcp = _tcp_packet(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload)
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0,
                     _ip(src_ip), _ip(dst_ip))
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    return eth + ip + tcp


def build() -> bytes:
    frames: list[tuple[float, bytes]] = []
    for index in range(CONNECTIONS):
        at = START + index * INTERVAL
        seq_c = 1000 + index * 500
        seq_s = 9000 + index * 500
        # handshake
        frames.append((at, _frame(CLIENT, SERVER, CLIENT_PORT + index, SERVER_PORT,
                                  seq_c, 0, 0x02)))
        frames.append((at + 0.02, _frame(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT + index,
                                        seq_s, seq_c + 1, 0x12)))
        frames.append((at + 0.04, _frame(CLIENT, SERVER, CLIENT_PORT + index, SERVER_PORT,
                                        seq_c + 1, seq_s + 1, 0x10)))
        # a small request and a small response, both fixed size: a check-in
        request = b"POST /gate.php HTTP/1.1\r\nHost: 203.0.113.9\r\nContent-Length: 24\r\n\r\n" + b"A" * 24
        frames.append((at + 0.05, _frame(CLIENT, SERVER, CLIENT_PORT + index, SERVER_PORT,
                                        seq_c + 1, seq_s + 1, 0x18, request)))
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n" + b"B" * 16
        frames.append((at + 0.30, _frame(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT + index,
                                        seq_s + 1, seq_c + 1 + len(request), 0x18, reply)))
        frames.append((at + 0.60, _frame(CLIENT, SERVER, CLIENT_PORT + index, SERVER_PORT,
                                        seq_c + 1 + len(request),
                                        seq_s + 1 + len(reply), 0x11)))
    frames.sort(key=lambda item: item[0])

    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for when, frame in frames:
        seconds = int(when)
        micros = int(round((when - seconds) * 1_000_000))
        out += struct.pack("<IIII", seconds, micros, len(frame), len(frame))
        out += frame
    return bytes(out)


def main() -> int:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target = os.path.join(root, "examples", "sample-beacon.pcap")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    data = build()
    with open(target, "wb") as fh:
        fh.write(data)
    print("wrote %s (%d bytes, %d connections every %.0fs)"
          % (os.path.relpath(target, root), len(data), CONNECTIONS, INTERVAL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
