"""Four-way measurement of the session-shape features, on both corpora.

The unseen 2026-12-09 capture scored a benign 54 MB download and the labelled C2
at exactly 50.0 on the same five terms. Two features were proposed to separate
them: destination ASN reputation, and whether the client keeps sending data after
the first second. This script measures what each one does.

It reports, for the corpus the detector was written against (18 captures with
published labels) and for the unseen captures (five, none of them used to build
or tune anything):

  * as shipped, which includes the shape term and the payload fix;
  * without the shape term, computed by subtracting its points from the row, so
    the two columns come from one run of the same code;
  * the two addresses that started this: the benign download and the labelled C2.

The ASN feature is not measured here because it cannot be computed: see
docs/SESSION-SHAPE.md for why the shipped ip2asn table does not answer the
question.

    python3 -m beaconhunter fetch-captures --dest /tmp/bh-corpus
    python3 scripts/measure_session_features.py --corpus /tmp/bh-corpus --external /tmp/bh-ext
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from beaconhunter.analyze import analyze_capture

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAG = 50.0
SHAPE_TERM = "client keeps sending data after the first second"
INTEREST = ("51.194.112.216", "92.118.234.152")


def manifest(name: str) -> list[dict]:
    path = os.path.join(ROOT, "data", name)
    if not os.path.exists(path):
        return []
    return json.load(open(path, encoding="utf-8")).get("captures", [])


def labels_for(entry: dict) -> dict:
    if "c2" in entry:
        return {c["ip"]: c.get("port") for c in entry.get("c2", [])}
    return {ip: None for ip in entry.get("labels", [])}


def rows_for(entries: list[dict], directory: str, corpus: str) -> list[dict]:
    rows = []
    for entry in entries:
        name = entry.get("file") or entry.get("pcap")
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            continue
        result = analyze_capture(path)
        labels = labels_for(entry)
        for session in result.get("sessions", []):
            if session["score"] < 40:
                continue
            components = session.get("components") or {}
            shape_points = sum(points for term, points in components.items()
                               if term == SHAPE_TERM)
            rows.append({
                "corpus": corpus,
                "capture": entry["id"],
                "server": session["server"],
                "port": session["server_port"],
                "score": session["score"],
                "score_without_shape": session["score"] - shape_points,
                "shape_points": shape_points,
                "labelled": any(session["server"] == ip and port in (None, session["server_port"])
                                for ip, port in labels.items()),
                "client_payload_bytes_after_1s": session.get("client_payload_bytes_after_1s", 0),
            })
    return rows


def score(rows: list[dict], key: str, endpoints: int) -> dict:
    tp = fp = 0
    matched = set()
    for row in rows:
        if row[key] >= FLAG:
            if row["labelled"]:
                tp += 1
                matched.add(row["server"])
            else:
                fp += 1
    total = tp + fp
    return {
        "tp": tp, "fp": fp,
        "precision": round(tp / total, 3) if total else 0.0,
        "endpoints_matched": len(matched),
        "endpoints": endpoints,
        "recall": round(len(matched) / endpoints, 3) if endpoints else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus", required=True, help="directory with the 18-capture corpus")
    parser.add_argument("--external", help="directory with the unseen captures")
    parser.add_argument("--out", help="write the rows as JSON here")
    args = parser.parse_args()

    corpus_entries = manifest("manifest.json")
    corpus_rows = rows_for(corpus_entries, args.corpus, "corpus")
    endpoints = len({c["ip"] for e in corpus_entries if e["kind"] == "malware"
                     for c in e.get("c2", [])})

    payload: dict = {
        "generated_by": "scripts/measure_session_features.py",
        "flag_threshold": FLAG,
        "shape_term": SHAPE_TERM,
        "corpus": {
            "captures": len(corpus_entries),
            "endpoints": endpoints,
            "as_shipped": score(corpus_rows, "score", endpoints),
            "without_shape": score(corpus_rows, "score_without_shape", endpoints),
        },
    }

    print(f"corpus ({len(corpus_entries)} captures, {endpoints} labelled endpoints)")
    for label, field, key in (("as shipped", "as_shipped", "score"),
                              ("without the shape term", "without_shape", "score_without_shape")):
        data = payload["corpus"][field]
        print(f"  {label:<24} tp {data['tp']:>3} fp {data['fp']:>3} "
              f"precision {data['precision']:.3f} recall {data['recall']:.3f}")

    if args.external:
        external_entries = manifest("external.json")
        external_rows = rows_for(external_entries, args.external, "external")
        payload["external"] = {
            "captures": len(external_entries),
            "as_shipped": score(external_rows, "score", 0),
            "without_shape": score(external_rows, "score_without_shape", 0),
        }
        print(f"unseen ({len(external_entries)} captures, no labels used to build anything)")
        for label, field in (("as shipped", "as_shipped"), ("without the shape term", "without_shape")):
            data = payload["external"][field]
            print(f"  {label:<24} tp {data['tp']:>3} fp {data['fp']:>3}")
        for address in INTEREST:
            for row in external_rows:
                if row["server"] == address:
                    print(f"  {address:<16} score {row['score']:>5} "
                          f"(without shape {row['score_without_shape']}) "
                          f"after-1s {row['client_payload_bytes_after_1s']} bytes "
                          f"{'labelled C2' if row['labelled'] else 'not labelled'}")

    payload["rows"] = corpus_rows + (rows_for(manifest("external.json"), args.external, "external")
                                     if args.external else [])
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
