"""Re-read Zeek's own conn.log fixture and check what the reader reports on it.

    python scripts/check_zeek_fixture.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import live

FIXTURE = os.path.join(ROOT, "interop", "zeek", "conn.log")
MANIFEST = os.path.join(ROOT, "interop", "zeek", "manifest.json")


def main() -> int:
    manifest = json.load(open(MANIFEST, encoding="utf-8"))
    problems = []
    digest = hashlib.sha256(open(FIXTURE, "rb").read()).hexdigest()
    if digest != manifest["sha256"]:
        problems.append("the fixture does not match the sha256 in the manifest")
    connections = list(live.ZeekConnSource(FIXTURE).connections())
    expected = manifest["expected"]
    if len(connections) != expected["connections"]:
        problems.append("connections: read %d, manifest says %d" % (len(connections), expected["connections"]))
    ports = sorted({c.port for c in connections})
    if ports != expected["ports"]:
        problems.append("ports: read %s, manifest says %s" % (ports, expected["ports"]))
    packets = sum(c.packets for c in connections)
    if packets != expected["total_packets"]:
        problems.append("packets: read %d, manifest says %d" % (packets, expected["total_packets"]))
    print("zeek fixture: %d connections, ports %s, %d packets, sha256 %s"
          % (len(connections), ports, packets, digest[:12]))
    for problem in problems:
        print("  - " + problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
