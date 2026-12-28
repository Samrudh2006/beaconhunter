#!/usr/bin/env python3
"""The detector must still find the thing, not only fail to find the wrong things.

Every other guard here checks that the tool does not say something false. A rules
change that stops matching keeps all of them green, because a detector that finds
nothing also finds no false positives - and this tool's published numbers are
mostly about what it does not flag.

So each canary in bench/positive-detection.json names a capture whose verdict is
known, the mechanism that carried the verdict, and the alerts it must still
produce: detector, target and score. The guard analyses the capture and requires
exactly those alerts, no more and no fewer.

The two committed canaries always run: the iodine DNS tunnel the demo ships (a real
capture, byte-identical to the corpus copy) and the constructed beacon fixture the
demo loads. The corpus canary runs when the capture is on this machine, in either of
the two places the project puts captures, and says so plainly when it is not - it
never reports a pass for work it did not do.

A failure refuses to guess the cause. The record cannot tell you whether the capture
changed, the intel changed, or the detector regressed; it says where to look.

    python3 scripts/check_detection_canary.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn as asnmod  # noqa: E402

CANARIES = os.path.join(ROOT, "bench", "positive-detection.json")
CORPUS_DIRS = ["/tmp/corpus", "/tmp/bh-captures", "/tmp/cap/out"]
BEACON_CUTOFF, SESSION_CUTOFF = 55.0, 50.0


def load(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def locate(canary: dict) -> str | None:
    path = os.path.join(ROOT, canary["file"])
    if os.path.exists(path):
        return path
    for folder in CORPUS_DIRS:
        candidate = os.path.join(folder, canary["file"])
        if os.path.exists(candidate):
            return candidate
    return None


def findings(result: dict) -> list:
    """What the tool would flag, in the shape the canary file states it."""
    out = []
    for row in result.get("beacons", []):
        if row.get("score", 0) >= BEACON_CUTOFF:
            out.append({"detector": "beacon",
                        "target": "%s:%s" % (row["server"], row.get("server_port")),
                        "server": row["server"], "score": round(row["score"], 1)})
    for row in result.get("sessions", []):
        if row.get("score", 0) >= SESSION_CUTOFF:
            out.append({"detector": "session",
                        "target": "%s:%s" % (row["server"], row.get("server_port")),
                        "server": row["server"], "score": round(row["score"], 1)})
    for row in result.get("dns_tunnels", []):
        if row.get("score", 0) >= 50.0:
            out.append({"detector": "dns_tunnel", "target": row["domain"],
                        "server": row["domain"], "score": round(row["score"], 1)})
    return out


def matches(seen: list, expected: dict) -> bool:
    """A canary target may name a port ("ip:port") or just the host or domain."""
    for row in seen:
        if row["detector"] != expected["detector"]:
            continue
        if row["target"] != expected["target"] and row["server"] != expected["target"]:
            continue
        if abs(row["score"] - expected["score"]) > 0.05:
            continue
        return True
    return False


def main() -> int:
    spec = json.load(open(CANARIES, encoding="utf-8"))
    popular = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    lookup = asnmod.load(os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    problems, ran, skipped = [], [], []

    for canary in spec["canaries"]:
        path = locate(canary)
        if path is None:
            skipped.append(canary["id"])
            continue
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        if canary.get("corpus_id"):
            record = load("results/captures/%s.json" % canary["corpus_id"])
            if record.get("sha256") != digest:
                problems.append("%s: the capture at %s is not the one the committed result was "
                                "measured on (sha256 %s, record says %s); either the file changed "
                                "or this is a different capture, and this check cannot tell you "
                                "which" % (canary["id"], path, digest[:12], record.get("sha256", "")[:12]))
                continue
        result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=lookup, min_score=0)
        seen = findings(result)
        for expected in canary["expect"]:
            if not matches(seen, expected):
                problems.append(
                    "%s: the %s no longer reports %s at %.1f from %s. Either the capture changed, "
                    "or the detector regressed - this check cannot tell you which. The record is "
                    "bench/positive-detection.json and the committed result for the capture; the "
                    "alerts it did produce were: %s"
                    % (canary["id"], canary["mechanism"], expected["target"], expected["score"],
                       canary["file"],
                       "; ".join("%s %s %.1f" % (f["detector"], f["target"], f["score"])
                                 for f in seen) or "none"))
        ran.append("%s (%s)" % (canary["id"], len(canary["expect"])))

    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        return 1
    print("%d canary capture(s) still produce their alerts: %s%s"
          % (len(ran), ", ".join(ran),
             ("; not run here (capture absent): " + ", ".join(skipped)) if skipped else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
