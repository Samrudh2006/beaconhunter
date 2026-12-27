#!/usr/bin/env python3
"""Two captures that differ only in the name on the destination.

The popularity list is load-bearing: a beacon to a name near the top of Tranco
is discounted as ordinary web infrastructure, and the same beacon to a name no
list carries is not. That makes the two files below a test of the list itself,
and the only way to show the browser engine and the CLI score the same way on
the same bytes: the CLI reads data/popular-domains-top1m.csv.gz, so does the
bundle now, and these two captures prove it from the outside.

Both are 65 check-ins, 60 seconds apart, one TCP connection each with a
handshake, 24-byte POST to 185.14.92.102:80. The only difference is the Host
header:

    beacon-named-popular.pcap    Host: google.com          (rank 1 in Tranco)
    beacon-named-unlisted.pcap   Host: quiet-node-71.example  (in no list)

Synthetic, like examples/sample-beacon.pcap: nothing here points at a real host
that the capture claims to be command and control.

    python scripts/make_rarity_fixture.py
"""

from __future__ import annotations

import os
import struct
import sys

CLIENT = "10.1.22.101"
SERVER = "185.14.92.102"
SERVER_PORT = 80
CONNECTIONS = 65
INTERVAL = 60.0
START = 1767225600.0          # 2026-01-01T00:00:00Z

FIXTURES = [
    ("beacon-named-popular.pcap", "google.com"),
    ("beacon-named-unlisted.pcap", "quiet-node-71.example"),
]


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


def build(host: str) -> bytes:
    frames: list[tuple[float, bytes]] = []
    for index in range(CONNECTIONS):
        at = START + index * INTERVAL
        sport = 40000 + index
        seq_c = 1000 + index * 500
        seq_s = 9000 + index * 500
        frames.append((at, _frame(CLIENT, SERVER, sport, SERVER_PORT, seq_c, 0, 0x02)))
        frames.append((at + 0.02, _frame(SERVER, CLIENT, SERVER_PORT, sport, seq_s, seq_c + 1, 0x12)))
        frames.append((at + 0.04, _frame(CLIENT, SERVER, sport, SERVER_PORT, seq_c + 1, seq_s + 1, 0x10)))
        request = ("POST /gate.php HTTP/1.1\r\nHost: %s\r\nContent-Length: 24\r\n\r\n" % host).encode() + b"A" * 24
        frames.append((at + 0.05, _frame(CLIENT, SERVER, sport, SERVER_PORT, seq_c + 1, seq_s + 1, 0x18, request)))
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n" + b"B" * 16
        frames.append((at + 0.30, _frame(SERVER, CLIENT, SERVER_PORT, sport, seq_s + 1,
                                        seq_c + 1 + len(request), 0x18, reply)))
        frames.append((at + 0.60, _frame(CLIENT, SERVER, sport, SERVER_PORT,
                                        seq_c + 1 + len(request), seq_s + 1 + len(reply), 0x11)))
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
    target_dir = os.path.join(root, "tests", "fixtures")
    os.makedirs(target_dir, exist_ok=True)
    for name, host in FIXTURES:
        path = os.path.join(target_dir, name)
        data = build(host)
        with open(path, "wb") as fh:
            fh.write(data)
        print("wrote %s (%d bytes, %d check-ins every %.0fs, Host: %s)"
              % (os.path.relpath(path, root), len(data), CONNECTIONS, INTERVAL, host))
    return 0


if __name__ == "__main__":
    sys.exit(main())
