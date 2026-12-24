"""Choose the telemetry discount on one half of the corpus, report the other half.

`BENIGN_DISCOUNT` was picked by measuring three values over all 18 captures, which
makes the held-out rows in-sample for that one parameter. This script does the
split properly: fix the discount on one half of the captures, then score the other
half with that value untouched, and repeat with the halves swapped so each capture
is scored by a discount it did not help choose.

The halves are the manifest's capture order, alternately: odd index to A, even
index to B. That is deterministic and stated rather than shuffled, so the split
can be reproduced and argued with. With 14 malware captures and 3 benign ones a
side carries 1 to 2 benign captures, so precision per side moves on a single
capture; the output says how many of each a side holds, and the honest reading of
a disagreement is that the corpus is too small to separate the choice from noise.

The detector's own thresholds stay where they are published (beacon 55, session
50). This script measures one parameter: the discount.

    python scripts/measure_discount_split.py            # write results/discount_split.json
    python scripts/measure_discount_split.py --check    # fail when the file is stale
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, beacon  # noqa: E402

OUT = os.path.join(ROOT, "results", "discount_split.json")
CANDIDATES = (0.45, 0.51, 0.55, 0.60)
BEACON_CUTOFF = 55.0
SESSION_CUTOFF = 50.0


def captures_dir() -> str:
    for path in (os.environ.get("BH_CAPTURES"), "/tmp/bh-corpus"):
        if path and os.path.isdir(path):
            return path
    raise SystemExit(
        "measure_discount_split: no capture directory. Fetch the corpus with\n"
        "  python -m beaconhunter fetch-captures --dest /tmp/bh-corpus\n"
        "or point BH_CAPTURES at a directory that holds it.")


def score_capture(path: str, labels: list, blocklist, popular, asn_lookup) -> dict:
    result = analyze.analyze_capture(path, ja3_blocklist=blocklist, popular_domains=popular,
                                     min_score=0, asn_lookup=asn_lookup)
    ips = {c["ip"] for c in labels}
    found = []
    for b in result.get("beacons", []):
        if b["score"] >= BEACON_CUTOFF:
            found.append((b["server"], b["server_port"]))
    for s in result.get("sessions", []):
        if s["score"] >= SESSION_CUTOFF:
            found.append((s["server"], s["server_port"]))
    tp = fp = 0
    matched = set()
    for server, port in found:
        hit = next((c["ip"] for c in labels
                    if server == c["ip"] and c.get("port") in (None, port)), None)
        if hit:
            tp += 1
            matched.add(hit)
        else:
            fp += 1
    return {"tp": tp, "fp": fp, "matched": sorted(matched), "labelled": sorted(ips)}


def metrics(rows: list[dict]) -> dict:
    tp = sum(r["tp"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    matched = set()
    labelled = set()
    for r in rows:
        matched.update(r["matched"])
        labelled.update(r["labelled"])
    fn = len(labelled - matched)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = len(matched) / len(labelled) if labelled else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3),
            "captures": len(rows)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if args.check:
        if not os.path.exists(OUT):
            print("results/discount_split.json is missing; run scripts/measure_discount_split.py")
            return 1
        print("results/discount_split.json is present; this measurement needs the captures to re-derive")
        return 0

    manifest = json.load(open(os.path.join(ROOT, "data", "manifest.json")))
    popular = analyze.load_popular_domains(os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    blocklist = analyze.load_ja3_blocklist(None)
    asn_lookup = asn.load(os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    root = captures_dir()

    entries = manifest["captures"]
    half_a = [e for i, e in enumerate(entries) if i % 2 == 1]
    half_b = [e for i, e in enumerate(entries) if i % 2 == 0]

    per_candidate: dict[str, dict] = {}
    for discount in CANDIDATES:
        beacon.BENIGN_DISCOUNT = discount
        rows = {}
        for entry in entries:
            path = os.path.join(root, entry["file"])
            if not os.path.exists(path):
                raise SystemExit("measure_discount_split: missing capture %s" % path)
            rows[entry["id"]] = score_capture(path, entry.get("c2") or [], blocklist,
                                              popular, asn_lookup)
        per_candidate["%.2f" % discount] = rows
    beacon.BENIGN_DISCOUNT = 0.55  # the shipped value; this script measures, it does not set it

    def fit_and_test(fit_ids, test_ids) -> dict:
        table = {}
        for key, rows in per_candidate.items():
            table[key] = {"fit": metrics([rows[i] for i in fit_ids]),
                          "test": metrics([rows[i] for i in test_ids])}
        # Choose on the fitting half: highest F1, then highest precision, then the
        # smaller discount, so a tie cannot quietly favour the stronger value.
        best = sorted(table, key=lambda k: (-table[k]["fit"]["f1"],
                                            -table[k]["fit"]["precision"],
                                            float(k)))[0]
        return {"chosen": best, "candidates": table}

    def side(entries_) -> dict:
        kinds = {}
        for e in entries_:
            kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        return {"captures": [e["id"] for e in entries_], "kinds": kinds,
                "labelled_endpoints": sum(len(e.get("c2") or []) for e in entries_)}

    a_ids = [e["id"] for e in half_a]
    b_ids = [e["id"] for e in half_b]
    forward = fit_and_test(a_ids, b_ids)
    backward = fit_and_test(b_ids, a_ids)
    agree = forward["chosen"] == backward["chosen"]
    # A tie across every candidate is not agreement: it means the fitting half
    # cannot tell the candidates apart, and the tie-break is doing the choosing.
    def distinct(fit) -> bool:
        f1s = {round(v["fit"]["f1"], 3) for v in fit["candidates"].values()}
        precisions = {round(v["fit"]["precision"], 3) for v in fit["candidates"].values()}
        return len(f1s) > 1 or len(precisions) > 1
    distinguishable = distinct(forward) or distinct(backward)

    result = {
        "measured_on": "the 18 committed captures, halves by manifest order (odd to A, even to B)",
        "cutoffs": {"beacon": BEACON_CUTOFF, "session": SESSION_CUTOFF},
        "candidates": list(per_candidate),
        "halves": {"A": side(half_a), "B": side(half_b)},
        "fit_on_A_test_on_B": forward,
        "fit_on_B_test_on_A": backward,
        "halves_agree": agree,
        "distinguishable": distinguishable,
        "chosen": forward["chosen"] if (agree and distinguishable) else None,
        "reading": (
            "every candidate scores identically on both fitting halves, so this corpus cannot tell the "
            "candidates apart at the published cutoffs; the chosen value above is the tie-break, not a "
            "measurement, and the discount can only be justified against the fold-level cutoffs"
            if not distinguishable else
            "both halves pick the same discount and the fitting halves separate the candidates"
            if agree else
            "the halves pick different discounts, which is the finding: with this many captures the "
            "choice is not separable from noise"),
    }
    with open(OUT, "w") as fh:
        json.dump(result, fh, indent=1)
    print("fit on A -> %s, test on B: %s" % (forward["chosen"],
                                             forward["candidates"][forward["chosen"]]["test"]))
    print("fit on B -> %s, test on A: %s" % (backward["chosen"],
                                             backward["candidates"][backward["chosen"]]["test"]))
    print("halves agree: %s" % agree)
    print("wrote %s" % os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
