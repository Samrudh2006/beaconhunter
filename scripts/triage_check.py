#!/usr/bin/env python3
"""Measure the triage loop: a decision made once, remembered on the next run.

The claim a case workflow has to earn is not that it stores a state, it is that
an analyst's decision changes what the next run reports. This script makes that
measurable on the corpus:

  1. run the detectors, open a case for every flagged finding
  2. triage like an analyst: anything that does not match a labelled C2
     endpoint is marked benign (that is the decision a real analyst makes, and
     the script says so rather than pretending it was automatic)
  3. re-run the analysis with the resulting store as --suppress, from a fresh
     process-level Store, and count what was held back

What it measures is therefore the loop, not the analyst: suppression is only as
good as the decisions fed to it, and the script feeds it ground truth to show
the machinery holds. A second output line reports what a suppression costs when
it is wrong - the labelled endpoints that a suppression would hide if the
analyst marked a real C2 benign.

    python scripts/triage_check.py --captures /tmp/bh-captures
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import analyze, asn, evaluate, triage  # noqa: E402

BEACON = analyze.FLAG_THRESHOLD
SESSION = analyze.SESSION_FLAG_THRESHOLD


def findings_of(result: dict, sensor: str) -> list:
    rows = []
    for b in result["beacons"]:
        if b["score"] >= BEACON:
            rows.append({**b, "sensor": sensor, "kind": "beacon"})
    for s in result["sessions"]:
        if s["score"] >= SESSION:
            rows.append({**s, "sensor": sensor, "kind": "session"})
    return rows


def matches_c2(finding: dict, c2: list) -> bool:
    return any(finding["server"] == c["ip"] and c.get("port") in (None, finding["server_port"])
               for c in c2)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--captures", default="captures")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "data", "manifest.json"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "triage.json"))
    ap.add_argument("--popular", default=os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"))
    ap.add_argument("--asn", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    with open(args.manifest) as fh:
        manifest = json.load(fh)
    popular = analyze.load_popular_domains(args.popular)
    asn_lookup = asn.load(args.asn)

    store_path = os.path.join(tempfile.mkdtemp(prefix="bh-cases-"), "cases.json")
    store = triage.Store(store_path)
    before = {"findings": 0, "endpoints": set(), "labelled_endpoints": 0, "cases": 0}
    after = {"findings": 0, "endpoints": set(), "suppressed": 0}
    wrong_suppression_cost = {"endpoints_hidden": 0}

    analysed = []
    for entry in manifest["captures"]:
        if entry["kind"] != "malware":
            continue
        path = evaluate.find_capture(args.captures, entry["file"])
        if not path:
            continue
        result = analyze.analyze_capture(path, popular_domains=popular, asn_lookup=asn_lookup,
                                         min_score=0.0)
        analysed.append((entry, result))

    for entry, result in analysed:
        sensor = entry["id"]
        rows = findings_of(result, sensor)
        before["findings"] += len(rows)
        before["labelled_endpoints"] += len({c["ip"] for c in entry.get("c2", [])})
        for finding in rows:
            before["endpoints"].add((sensor, finding["server"], finding["server_port"]))
            store.open_case(finding, by="triage_check")
            before["cases"] += 1
            if matches_c2(finding, entry.get("c2", [])):
                store.set_state(store.cases[finding["id"] if "id" in finding else
                                            "%s|%s|%s|%s" % (sensor, finding["client"],
                                                             finding["server"],
                                                             finding["server_port"])].id,
                                "escalated", by="triage_check", reason="matches a labelled C2")
            else:
                case_id = "%s|%s|%s|%s" % (sensor, finding["client"], finding["server"],
                                           finding["server_port"])
                store.set_state(case_id, "benign", by="triage_check",
                                reason="no label for this destination")

    # A fresh store, as the next run would load it.
    reloaded = triage.Store(store_path)
    for entry, result in analysed:
        sensor = entry["id"]
        for key in ("beacons", "sessions"):
            rows = [r for r in result[key]
                    if r["score"] >= (BEACON if key == "beacons" else SESSION)]
            kept, dropped = reloaded.filter(rows, sensor=sensor)
            after["suppressed"] += len(dropped)
            after["findings"] += len(kept)
            for finding in kept:
                after["endpoints"].add((sensor, finding["server"], finding["server_port"]))
            for item in dropped:
                if matches_c2(item["finding"], entry.get("c2", [])):
                    wrong_suppression_cost["endpoints_hidden"] += 1

    # Deliberately wrong decision: mark one real C2 benign and show the cost.
    # This is the failure mode a suppression list has, and it is measured here
    # rather than described.
    wrong_hidden = 0
    for entry, result in analysed:
        rows = [r for r in findings_of(result, entry["id"]) if matches_c2(r, entry.get("c2", []))]
        if not rows:
            continue
        target = rows[0]
        probe_path = os.path.join(tempfile.mkdtemp(prefix="bh-wrong-"), "cases.json")
        probe = triage.Store(probe_path)
        probe.suppress(entry["id"], target["client"], target["server"], target["server_port"],
                       reason="deliberate wrong decision", by="triage_check")
        probe = triage.Store(probe_path)
        kept, dropped = probe.filter(findings_of(result, entry["id"]), sensor=entry["id"])
        wrong_hidden += sum(1 for item in dropped
                            if matches_c2(item["finding"], entry.get("c2", [])))
        break
    wrong_suppression_cost["endpoints_hidden"] = wrong_hidden
    wrong_suppression_cost["note"] = ("one real C2 endpoint was marked benign on purpose and the "
                                      "next run hid it: that is what a wrong suppression costs")

    labelled_after = sum(1 for entry, _r in analysed
                         for c in entry.get("c2", [])
                         if any(ep[1] == c["ip"] for ep in after["endpoints"]))
    out = {
        "generated": time.strftime("%Y-%m-%d"),
        "captures": len(analysed),
        "before": {"findings": before["findings"], "cases": before["cases"],
                   "labelled_endpoints": before["labelled_endpoints"],
                   "distinct_endpoints": len(before["endpoints"])},
        "after": {"findings": after["findings"], "suppressed": after["suppressed"],
                  "distinct_endpoints": len(after["endpoints"]),
                  "labelled_endpoints_still_flagged": labelled_after},
        "wrong_suppression": wrong_suppression_cost,
        "store": reloaded.stats(),
        "note": ("Suppression decisions here come from the corpus labels, not from an analyst: "
                 "anything without a label was marked benign. The point measured is that the "
                 "decision is remembered across a fresh store and that a wrong decision costs "
                 "exactly the endpoints it hides."),
    }
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("before: %d findings over %d distinct endpoints, %d cases opened"
          % (out["before"]["findings"], out["before"]["distinct_endpoints"], out["before"]["cases"]))
    print("after:  %d findings, %d suppressed, %d labelled endpoints still flagged"
          % (out["after"]["findings"], out["after"]["suppressed"],
             out["after"]["labelled_endpoints_still_flagged"]))
    print("a wrong decision would hide %d labelled endpoints"
          % out["wrong_suppression"]["endpoints_hidden"])
    print("wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
