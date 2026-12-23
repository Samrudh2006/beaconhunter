"""What the session detector's true positives look like, on the corpus it was written against.

The unseen-capture check turned up a session score of exactly 50.0 twice in one
capture: once on the labelled C2 (92.118.234.152:443) and once on a benign 54 MB
download from 51.194.112.216:443, on the same five terms. Both flows are
downloads - the client sent 1.6% and 2.4% of the bytes - so the scorer is
rewarding "large transfer to a rarely-contacted host", not the interactive
session its docstring describes.

Before changing anything, this measures the question that decides it: on the
corpus the detector was written against, how much of a true positive's bytes does
the client send? If real C2 sessions send a meaningful share, a direction term
costs nothing. If they do not, the term would trade this false positive for real
recall and the honest answer is to leave the scorer alone and say so.

    python3 scripts/measure_session_shape.py --dir /tmp/bh-corpus
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from beaconhunter.analyze import analyze_capture

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAG = 50.0


def load_manifest(name: str) -> list[dict]:
    path = os.path.join(ROOT, "data", name)
    if not os.path.exists(path):
        return []
    return json.load(open(path, encoding="utf-8")).get("captures", [])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True, help="directory holding the corpus pcaps")
    parser.add_argument("--out", help="write the rows as JSON here")
    parser.add_argument("--external", action="store_true",
                        help="also read data/external.json")
    args = parser.parse_args()

    entries = load_manifest("manifest.json") + (load_manifest("external.json") if args.external else [])
    rows: list[dict] = []
    skipped: list[str] = []
    for entry in entries:
        # The internal manifest names the file "file"; the external one names the
        # capture "pcap" and its labels "labels" rather than "c2".
        filename = entry.get("file") or entry.get("pcap")
        path = os.path.join(args.dir, filename)
        if not os.path.exists(path):
            skipped.append(entry["id"])
            continue
        result = analyze_capture(path)
        if "c2" in entry:
            labels = {c["ip"]: c.get("port") for c in entry.get("c2", [])}
        else:
            labels = {ip: None for ip in entry.get("labels", [])}
        for session in result.get("sessions", []):
            if session["score"] < FLAG:
                continue
            server = session["server"]
            hit = server in labels and labels[server] in (None, session["server_port"])
            server_bytes = session["server_bytes"] or 1
            rows.append({
                "capture": entry["id"],
                "kind": entry["kind"],
                "family": entry.get("family", ""),
                "server": server,
                "port": session["server_port"],
                "score": session["score"],
                "duration_s": round(session["duration_s"], 1),
                "packets": session["packets"],
                "client_bytes": session["client_bytes"],
                "server_bytes": session["server_bytes"],
                "client_share": round(session["client_bytes"] / server_bytes, 4),
                "labelled_c2": hit,
            })

    def summary(selected: list[dict]) -> dict:
        if not selected:
            return {"sessions": 0}
        shares = sorted(r["client_share"] for r in selected)
        return {
            "sessions": len(selected),
            "client_share_min": shares[0],
            "client_share_median": round(statistics.median(shares), 4),
            "client_share_max": shares[-1],
            "below_1pct": sum(1 for s in shares if s < 0.01),
            "below_5pct": sum(1 for s in shares if s < 0.05),
            "below_25pct": sum(1 for s in shares if s < 0.25),
        }

    tp = [r for r in rows if r["labelled_c2"]]
    fp = [r for r in rows if not r["labelled_c2"]]
    payload = {
        "generated_by": "scripts/measure_session_shape.py",
        "flag_threshold": FLAG,
        "captures_scored": len(entries) - len(skipped),
        "captures_missing": skipped,
        "labelled_c2_sessions": summary(tp),
        "unlabelled_sessions": summary(fp),
        "rows": rows,
    }
    print(json.dumps({k: v for k, v in payload.items() if k != "rows"}, indent=1))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
