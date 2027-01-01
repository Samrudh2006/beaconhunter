#!/usr/bin/env python3
"""Out-of-sample check on the published thresholds.

The headline numbers in the README are measured at a threshold that was
chosen by looking at every capture in the corpus.  That is tuning on the
test set, and it makes the numbers optimistic by an amount nobody can see
from the table alone.  This script removes the guesswork with leave-one-
capture-out cross-validation:

  for each capture C in the corpus:
      pick the threshold that scores best on the other 17 captures
      apply that threshold to C, without looking at C's labels
  sum the held-out predictions over all 18 folds

The result is what the detector would have scored on a capture it had never
seen, using the same selection rule an analyst would apply to their own
traffic.  Nothing is re-run: it reads the per-candidate scores already in
results/eval.json, which the same engine produced.

Usage:
    python scripts/holdout.py
    python scripts/holdout.py --out results/holdout.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# The combined row is the same derived figure the evaluator publishes, so it is computed by the
# same code. Before this, holdout counted its own false positives and its own F1 - a second
# implementation of one figure, which is exactly how the F1 came to be published as two values.
from beaconhunter.evaluate import classify_flows, f1_from_counts  # noqa: E402

THRESHOLDS = list(range(40, 95, 5))
# How close a missed endpoint has to score to its threshold to count as a near
# miss rather than a candidate the engine ranked as something else.
MISS_MARGIN = 10
DETECTORS = ("beacons", "sessions")


def load(path: str) -> dict:
    with open(path) as fh:
        return json.load(fh)


def candidates(capture: dict, detector: str) -> list[dict]:
    return capture.get(detector) or []


def labels(entries: list[dict]) -> dict[str, list[tuple[str, int | None]]]:
    """Per-capture C2 endpoints from the publisher's label, port optional."""
    out: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    for row in entries:
        out[row["capture"]].append((row["ip"], row["port"]))
    return out


def hit(candidate: dict, labelled: list[tuple[str, int | None]]) -> bool:
    port = candidate.get("port", candidate.get("server_port"))
    return any(candidate["server"] == ip and (p is None or p == port) for ip, p in labelled)


def predict(capture: dict, labelled: list[tuple[str, int | None]], detector: str, threshold: float):
    """Return (tp, fp, fn) for one capture at one threshold.

    TP counts distinct labelled endpoints found, which is what the recall in
    results/eval.json divides by.  FP counts flagged candidates that match no
    label, so a detector that fires five times on one CDN costs five.
    """
    flagged = [c for c in candidates(capture, detector) if c["score"] >= threshold]
    found = {ip for ip, p in labelled
             if any(c["server"] == ip and (p is None or p == c.get("port")) for c in flagged)}
    fp = sum(1 for c in flagged if not hit(c, labelled))
    missed = {ip for ip, _p in labelled} - found
    return len(found), fp, len(missed)


def misses(capture: dict, labelled: list[tuple[str, int | None]], detector: str, threshold: float) -> list[dict]:
    """Every labelled endpoint this fold missed, with how close the detector came.

    A miss is one of three kinds, and they mean different things:
      no_candidate  nothing in this capture named the endpoint at all
      near_miss     a candidate named it, but scored below the threshold by
                    MISS_MARGIN points or less
      far_miss      a candidate named it and scored well below the threshold
    The first is a detector that does not see the traffic; the second is a
    scoring or threshold problem; the third is a candidate the engine ranked as
    something else entirely.
    """
    flagged = [c for c in candidates(capture, detector) if c["score"] >= threshold]
    found = {ip for ip, p in labelled
             if any(c["server"] == ip and (p is None or p == c.get("port")) for c in flagged)}
    out = []
    for ip, port in labelled:
        if ip in found:
            continue
        scored = [c for c in candidates(capture, detector)
                  if c["server"] == ip and (port is None or port == c.get("port"))]
        if not scored:
            out.append({"capture": capture["id"], "server": ip, "port": port,
                        "kind": "no_candidate", "best_score": None,
                        "threshold": threshold, "margin": None})
            continue
        best = max(c["score"] for c in scored)
        margin = threshold - best
        out.append({"capture": capture["id"], "server": ip, "port": port,
                    "kind": "near_miss" if margin <= MISS_MARGIN else "far_miss",
                    "best_score": best, "threshold": threshold, "margin": round(margin, 1)})
    return out


def cross_validate_combined(captures: list[dict], label_map: dict) -> dict:
    """Leave-one-capture-out for the rule the tool actually ships: either detector counts.

    Each fold picks both thresholds on the other 17 captures, by the same rule as
    the single-detector folds (best F1, ties to the higher threshold), then applies
    them to the held-out capture and counts an endpoint found if either detector
    flags it. This is the number that matches the product claim; the per-detector
    folds say how each half does alone.
    """
    tp = fp = fn = ambiguous = 0
    folds = []
    for i, held in enumerate(captures):
        train = captures[:i] + captures[i + 1:]
        picked_beacon = select(train, label_map, "beacons")
        picked_session = select(train, label_map, "sessions")
        labelled = label_map.get(held["id"], [])
        flagged = ([c for c in candidates(held, "beacons") if c["score"] >= picked_beacon["threshold"]]
                   + [c for c in candidates(held, "sessions") if c["score"] >= picked_session["threshold"]])
        found = {ip for ip, port in labelled
                 if any(c["server"] == ip and (port is None or port == c.get("port", c.get("server_port")))
                        for c in flagged)}
        _matched_flows, misses_fp, misses_ambiguous = classify_flows(
            [(c["server"], c.get("port", c.get("server_port")), None, c["score"]) for c in flagged],
            labelled, held.get("kind"))
        a, b, c = len(found), misses_fp, len({ip for ip, _ in labelled}) - len(found)
        tp += a
        fp += b
        ambiguous += misses_ambiguous
        fn += c
        folds.append({"held_out": held["id"], "beacon_threshold": picked_beacon["threshold"],
                      "session_threshold": picked_session["threshold"],
                      "tp": a, "fp": b, "fn": c})
    precision = tp / (tp + fp + ambiguous) if tp + fp + ambiguous else 0.0
    benign_denominator = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"detector": "beacons or sessions", "folds": len(folds), "tp": tp, "fp": fp,
            "fp_ambiguous": ambiguous, "fn": fn,
            "precision": round(precision, 3),
            "precision_benign_denominator": round(benign_denominator, 3),
            "recall": round(recall, 3),
            "f1": f1_from_counts(tp, fp, ambiguous, fn),
            "per_fold": folds}


def combined_predict(capture: dict, labelled: list[tuple[str, int | None]]) -> tuple[int, int, int]:
    """Either detector counts: beacons at 55 or sessions at 50."""
    flagged = ([c for c in candidates(capture, "beacons") if c["score"] >= 55]
               + [c for c in candidates(capture, "sessions") if c["score"] >= 50])
    found = {ip for ip, p in labelled
             if any(c["server"] == ip and (p is None or p == c.get("port")) for c in flagged)}
    fp = sum(1 for c in flagged if not hit(c, labelled))
    return len(found), fp, len({ip for ip, _p in labelled}) - len(found)


def totals(captures: list[dict], label_map: dict, detector: str, threshold: float) -> dict:
    tp = fp = fn = 0
    for cap in captures:
        a, b, c = predict(cap, label_map.get(cap["id"], []), detector, threshold)
        tp += a
        fp += b
        fn += c
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"threshold": threshold, "tp": tp, "fp": fp, "fn": fn,
            "precision": round(precision, 3), "recall": round(recall, 3),
            "f1": round(f1, 3)}


def select(captures: list[dict], label_map: dict, detector: str) -> dict:
    """Selection rule: best F1 on the training captures.

    Ties go to the higher threshold, which is the conservative choice for an
    analyst who would rather miss a quiet beacon than page on a CDN.
    """
    scored = [totals(captures, label_map, detector, t) for t in THRESHOLDS]
    return max(scored, key=lambda row: (row["f1"], row["threshold"]))


def cross_validate(captures: list[dict], label_map: dict, detector: str) -> dict:
    folds = []
    tp = fp = fn = 0
    for i, held in enumerate(captures):
        train = captures[:i] + captures[i + 1:]
        pick = select(train, label_map, detector)
        a, b, c = predict(held, label_map.get(held["id"], []), detector, pick["threshold"])
        tp += a
        fp += b
        fn += c
        folds.append({"held_out": held["id"], "threshold": pick["threshold"],
                      "train_f1": pick["f1"], "tp": a, "fp": b, "fn": c,
                      "misses": misses(held, label_map.get(held["id"], []), detector,
                                       pick["threshold"])})
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    chosen = [f["threshold"] for f in folds]
    return {
        "detector": detector,
        "folds": len(folds),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "threshold_min": min(chosen),
        "threshold_max": max(chosen),
        "threshold_median": sorted(chosen)[len(chosen) // 2],
        "threshold_counts": dict(sorted({str(t): chosen.count(t) for t in set(chosen)}.items())),
        "per_fold": folds,
    }


def by_family(captures: list[dict], label_map: dict, detector: str, threshold: float) -> list[dict]:
    families: dict[str, dict] = defaultdict(lambda: {"captures": 0, "tp": 0, "fn": 0, "fp": 0,
                                                     "ctp": 0, "cfn": 0, "cfp": 0})
    for cap in captures:
        if cap.get("kind") != "malware":
            continue
        fam = cap.get("family") or "unlabelled"
        row = families[fam]
        row["captures"] += 1
        labelled = label_map.get(cap["id"], [])
        a, b, c = predict(cap, labelled, detector, threshold)
        row["tp"] += a
        row["fp"] += b
        row["fn"] += c
        ca, cb, cc = combined_predict(cap, labelled)
        row["ctp"] += ca
        row["cfp"] += cb
        row["cfn"] += cc
    out = []
    for fam in sorted(families):
        row = families[fam]
        recall = row["tp"] / (row["tp"] + row["fn"]) if row["tp"] + row["fn"] else 0.0
        crecall = row["ctp"] / (row["ctp"] + row["cfn"]) if row["ctp"] + row["cfn"] else 0.0
        out.append({"family": fam, "captures": row["captures"],
                    "tp": row["tp"], "fn": row["fn"], "fp": row["fp"], "recall": round(recall, 3),
                    "combined_tp": row["ctp"], "combined_fn": row["cfn"],
                    "combined_fp": row["cfp"], "combined_recall": round(crecall, 3)})
    return out


def markdown(report: dict) -> str:
    lines = []
    pub = report["published"]
    lines.append("| detector | threshold | TP | FP | FN | precision | recall |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for detector in DETECTORS:
        row = pub[detector]
        lines.append(f"| {detector} | {row['threshold']} | {row['tp']} | {row['fp']} | "
                     f"{row['fn']} | {row['precision']} | {row['recall']} |")
    lines.append("")
    lines.append("| detector | held-out TP | held-out FP | held-out FN | precision | recall | threshold picked |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for detector in DETECTORS:
        row = report["held_out"][detector]
        lines.append(f"| {detector} | {row['tp']} | {row['fp']} | {row['fn']} | {row['precision']} | "
                     f"{row['recall']} | {row['threshold_min']}-{row['threshold_max']} "
                     f"(median {row['threshold_median']}) |")
    lines.append("")
    lines.append("| family | captures | beacon: found | beacon: missed | beacon: FP | beacon recall | either detector: found | either: missed | either recall |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for row in report["families"]:
        lines.append(f"| {row['family']} | {row['captures']} | {row['tp']} | {row['fn']} | "
                     f"{row['fp']} | {row['recall']} | {row['combined_tp']} | {row['combined_fn']} | "
                     f"{row['combined_recall']} |")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval", default="results/eval.json")
    ap.add_argument("--out", default="results/holdout.json")
    ap.add_argument("--print", dest="print_md", action="store_true")
    args = ap.parse_args()

    data = load(args.eval)
    captures = [c for c in data["captures"] if c.get("status") == "ok"]
    label_map = labels(data["combined"]["endpoints"])

    published_thresholds = {"beacons": 55, "sessions": 50}
    published = {d: totals(captures, label_map, d, published_thresholds[d]) for d in DETECTORS}

    checks = []
    published_rows = {row["threshold"]: row for row in data["thresholds"]}
    pub_beacon = published_rows[55]
    # eval.json counts a flagged finding; this module counts a labelled
    # endpoint.  One host flagged on two ports is two findings and one
    # endpoint, so the comparison is against endpoints_matched, which is the
    # number the recall column divides by.
    eval_endpoint_tp = pub_beacon["endpoints_matched"]
    checks.append({"name": "beacons@55 reproduces results/eval.json",
                   "ok": (published["beacons"]["tp"], published["beacons"]["fp"],
                          published["beacons"]["fn"])
                         == (eval_endpoint_tp, pub_beacon["fp"], pub_beacon["fn"]),
                   "eval": [eval_endpoint_tp, pub_beacon["fp"], pub_beacon["fn"]],
                   "eval_findings": pub_beacon["tp"],
                   "here": [published["beacons"]["tp"], published["beacons"]["fp"],
                            published["beacons"]["fn"]]})
    pub_sessions = data["sessions"]
    checks.append({"name": "sessions@50 recall reproduces results/eval.json",
                   "ok": published["sessions"]["recall"] == pub_sessions["recall"],
                   "eval": pub_sessions["recall"], "here": published["sessions"]["recall"]})

    report = {
        "checks": checks,
        "corpus": {"captures": len(captures),
                   "labelled_endpoints": sum(len({ip for ip, _p in label_map.get(c["id"], [])})
                                             for c in captures)},
        "thresholds_scanned": THRESHOLDS,
        "selection_rule": "max F1 on the training captures, ties to the higher threshold",
        "published": published,
        "held_out": {d: cross_validate(captures, label_map, d) for d in DETECTORS},
        # The rule the tool ships is "either detector counts", so the held-out
        # number for that rule is the one to read next to the per-detector ones.
        "held_out_combined": cross_validate_combined(captures, label_map),
        "families": by_family(captures, label_map, "beacons", published_thresholds["beacons"]),
    }

    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    failed = [c for c in checks if not c["ok"]]
    if failed:
        for c in failed:
            print(f"check failed: {c['name']} (eval {c['eval']}, here {c['here']})", file=sys.stderr)
        return 1

    if args.print_md:
        print(markdown(report))
    else:
        print(json.dumps({k: report[k] for k in ("corpus", "published")}, indent=1))
        for d in DETECTORS:
            row = report["held_out"][d]
            print(f"held out {d}: {row['tp']} tp / {row['fp']} fp / {row['fn']} fn "
                  f"p={row['precision']} r={row['recall']} "
                  f"threshold {row['threshold_min']}-{row['threshold_max']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
