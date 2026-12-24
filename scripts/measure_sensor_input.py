"""Measure what a Suricata sensor saw in a real EVE file.

    python scripts/measure_sensor_input.py /path/to/eve.json --example ETERNALBLUE

Writes results/sensor_input.json, which the README quotes. The EVE file itself is
not committed (it is hundreds of megabytes of someone else's capture); the file
and its provenance are named in the result so the measurement can be repeated.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import suricata


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("eve", help="path to a Suricata eve.json")
    parser.add_argument("--example", default="ETERNALBLUE",
                        help="substring of the signature to quote as the worked example")
    parser.add_argument("--source", default="", help="where the file came from, for the record")
    parser.add_argument("--out", default=os.path.join(ROOT, "results", "sensor_input.json"))
    args = parser.parse_args()

    summary = suricata.summarise(args.eve, example_signature=args.example)
    summary["source"] = args.source
    summary["file"] = os.path.basename(args.eve)
    summary["bytes"] = os.path.getsize(args.eve)
    summary["top_signatures"] = [{"signature": s, "alerts": n} for s, n in summary["top_signatures"]]
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    print("alerts %d, without an app-layer object %d, distinct signatures %d, skipped %d"
          % (summary["alerts"], summary["alerts_without_app_layer"],
             summary["distinct_signatures"], summary["skipped_lines"]))
    if summary["example"]:
        example = summary["example"]
        print("example: %s | %s -> %s:%s | %s"
              % (example["signature"], example["src_ip"], example["dest_ip"],
                 example["dest_port"], example["timestamp"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
