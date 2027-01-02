"""Where the held-out false positives come from, and what a telemetry gate would cost.

All three false positives in the leave-one-capture-out run sit on one network:
AS8075, Microsoft. None of the 19 labelled C2 endpoints sits on a telemetry ASN;
they are on hosting providers (VDSINA, MivoCloud, DigitalOcean, Eonix and one
unrouted address). This measures what a hard rule would do to the held-out run -
drop any finding whose destination is on a telemetry ASN - and writes the result
to results/telemetry_gate.json.

It is a measurement of a rule, not a shipped rule. The engine already discounts
telemetry destinations; this asks what a gate would buy and what it would risk.
The risk is real and the file says so: on a corpus where a C2 is hosted on a
hyperscaler, the gate would miss it.

    python scripts/measure_telemetry_gate.py
    python scripts/measure_telemetry_gate.py --check   # fail when the file is stale
"""

from __future__ import annotations

import argparse
import bisect
import gzip
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import asn as asnmod
from beaconhunter.beacon import BENIGN_DISCOUNT, SCORE_WEIGHTS

OUT = os.path.join(ROOT, "results", "telemetry_gate.json")


def _holdout():
    spec = importlib.util.spec_from_file_location("holdout", os.path.join(ROOT, "scripts", "holdout.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _asn_lookup():
    rows = []
    with gzip.open(os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"), "rt") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 5:
                rows.append((int(parts[0]), int(parts[1]), int(parts[2]), parts[4]))
    rows.sort()
    starts = [row[0] for row in rows]

    def lookup(ip: str) -> tuple[int, str]:
        a, b, c, d = (int(part) for part in ip.split("."))
        value = (a << 24) + (b << 16) + (c << 8) + d
        index = bisect.bisect_right(starts, value) - 1
        if index >= 0 and rows[index][1] >= value:
            return rows[index][2], rows[index][3]
        return 0, ""

    return lookup


def measure() -> dict:
    holdout = _holdout()
    lookup = _asn_lookup()
    captures = json.load(open(os.path.join(ROOT, "results", "eval.json")))["captures"]
    manifest = json.load(open(os.path.join(ROOT, "data", "manifest.json")))["captures"]
    labels = {cap["id"]: [(row["ip"], row.get("port")) for row in (cap.get("c2") or [])]
              for cap in manifest}

    def hit(candidate, labelled):
        port = candidate.get("port", candidate.get("server_port"))
        return any(candidate["server"] == ip and (p is None or p == port) for ip, p in labelled)

    tp = fp = fn = 0
    dropped = []
    labelled_asns = {}
    for index, held in enumerate(captures):
        train = captures[:index] + captures[index + 1:]
        beacon = holdout.select(train, labels, "beacons")
        session = holdout.select(train, labels, "sessions")
        labelled = labels.get(held["id"], [])
        for ip, _port in labelled:
            number, org = lookup(ip)
            labelled_asns[ip] = {"asn": number, "org": org}
        flagged = ([c for c in holdout.candidates(held, "beacons") if c["score"] >= beacon["threshold"]]
                   + [c for c in holdout.candidates(held, "sessions") if c["score"] >= session["threshold"]])
        kept = []
        for candidate in flagged:
            number, org = lookup(candidate["server"])
            if number in asnmod.TELEMETRY_ASNS:
                dropped.append({"capture": held["id"], "server": candidate["server"], "score": candidate["score"],
                                "asn": number, "org": org, "was_a_labelled_endpoint": hit(candidate, labelled)})
            else:
                kept.append(candidate)
        found = {ip for ip, port in labelled
                 if any(c["server"] == ip and (port is None or port == c.get("port", c.get("server_port")))
                        for c in kept)}
        tp += len(found)
        fp += sum(1 for c in kept if not hit(c, labelled))
        fn += len({ip for ip, _ in labelled}) - len(found)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "rule": "drop a held-out finding whose destination ASN is in beaconhunter.asn.TELEMETRY_ASNS",
        "measured_on": "leave-one-capture-out over the %d committed captures, thresholds picked per fold" % len(json.load(open(os.path.join(ROOT, "data", "manifest.json")))["captures"]),
        "gated": {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 3), "recall": round(recall, 3)},
        "dropped": dropped,
        "labelled_endpoint_asns": labelled_asns,
        "telemetry_asns": sorted(asnmod.TELEMETRY_ASNS),
        "not_shipped": "this is a measurement of a rule, not a detector change; the engine discounts "
                       "telemetry destinations rather than dropping them",
        # The sentence used to say no labelled endpoint was on a telemetry ASN. The slow-beat rule
        # made one reachable - the Matanbuchus C2 on Google Cloud - so the corpus can now price the
        # risk, and the price is stated rather than left as a hypothetical.
        "the_risk": _risk_sentence(dropped),
    }


def _risk_sentence(dropped) -> str:
    """The price of the rule, read off the measurement rather than asserted.

    A hypothetical risk and a measured one read differently, and the sentence has to say which
    it is: after the slow-beat rule the corpus holds a labelled C2 on a telemetry ASN, so the
    rule's cost is one labelled endpoint rather than something the corpus cannot price.
    """
    named = [d["server"] for d in (dropped or []) if d.get("was_a_labelled_endpoint")]
    if named:
        return ("a real C2 hosted on a hyperscaler would be dropped by this rule, and this corpus "
                "now prices that: %s is a labelled endpoint on a telemetry ASN and the rule drops it"
                % ", ".join(sorted(named)))
    return ("a real C2 hosted on a hyperscaler would be dropped by this rule. No labelled endpoint "
            "in this corpus is on a telemetry ASN, which is exactly why the corpus cannot price "
            "that risk.")


def discount_analysis() -> dict:
    """Why the telemetry discount did or did not hold each false positive.

    The score is 100 * (weighted evidence), multiplied by
    (1 - BENIGN_DISCOUNT * benign_evidence) when the engine decided the
    destination is telemetry. Both halves of that are checkable from the
    committed per-candidate JSON, so this reports, per finding: the raw evidence
    before the discount, the discount the engine applied, whether the result
    still crosses the cutoff it crossed before, and the discount that would have
    been needed to put it under.

    The notes are derived from the committed numbers rather than written by
    hand: when the engine changed, a hand-written note said "still crosses"
    about a finding that no longer did.
    """
    rows = []
    for capture, server, cutoff in (("mta-2026-05-27-netsupport", "104.208.203.89", 45),
                                    ("mta-2026-11-12-cncmachinerms", "104.208.203.88", 50),
                                    ("mta-2026-11-16-netsupport", "52.123.128.14", 50)):
        data = json.load(open(os.path.join(ROOT, "results", "captures", capture + ".json")))
        finding = [f for f in data["beacons"] if f["server"] == server][0]
        parts = finding["components"]
        raw = 100.0 * sum(SCORE_WEIGHTS[k] * parts[k]
                          for k in ("regularity", "volume", "payload", "rarity", "anomaly"))
        if finding["events"] < 8:
            raw *= 0.35
        if finding.get("beat_coverage", 1.0) < 0.3:
            raw *= 0.75
        benign = finding.get("benign_evidence") or 0.0
        applied = 1.0 - BENIGN_DISCOUNT * min(1.0, benign)
        needed_factor = cutoff / raw
        crossed = finding["score"] >= cutoff
        if not crossed:
            note = ("the discount puts it under the cutoff it used to cross "
                    "(%.1f against %.0f), so this finding is no longer a false positive"
                    % (finding["score"], cutoff))
        elif benign == 0.0:
            note = ("the discount never applied: no name for this address belongs to the "
                    "platform, so the guard that stops a C2 on a shared CDN being excused "
                    "also blocks the platform's own traffic")
        else:
            note = "the discount applied and was not strong enough"
        rows.append({
            "capture": capture,
            "server": server,
            "sni": finding.get("sni"),
            "cutoff": cutoff,
            "raw_evidence": round(raw, 1),
            "benign_evidence": benign,
            "applied_factor": round(applied, 3),
            "score": finding["score"],
            "crosses_cutoff": crossed,
            "factor_needed_to_clear": round(needed_factor, 3),
            "discount_needed": (round((1.0 - needed_factor) / benign, 3) if benign else None),
            "note": note,
        })
    crossing = [r for r in rows if r["crosses_cutoff"]]
    needed = [r["discount_needed"] for r in crossing if r["discount_needed"]]
    if crossing:
        finding_text = (
            "%d of the %d findings still cross their cutoff with the discount applied, so for a "
            "genuinely periodic telemetry beacon the discount is too weak; the weakest of them "
            "would need %.3f instead of the shipped %.2f"
            % (len(crossing), len(rows), max(needed) if needed else 0.0, BENIGN_DISCOUNT))
    else:
        finding_text = ("none of the %d findings crosses its cutoff with the discount applied"
                        % len(rows))
    return {
        "benign_discount_shipped": BENIGN_DISCOUNT,
        "rows": rows,
        "findings_that_still_cross": len(crossing),
        "discount_that_would_clear_the_periodic_ones": max(needed) if needed else None,
        "finding": finding_text,
        "not_shipped": "this is a measurement of a rule, not a detector change; the engine "
                       "discounts telemetry destinations rather than dropping them",
        "the_risk": _risk_sentence(None),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    measured = measure()
    measured["discount_analysis"] = discount_analysis()
    if args.check:
        if not os.path.exists(OUT):
            print("results/telemetry_gate.json is missing; run scripts/measure_telemetry_gate.py")
            return 1
        committed = json.load(open(OUT, encoding="utf-8"))
        if committed != measured:
            print("results/telemetry_gate.json is stale; run scripts/measure_telemetry_gate.py")
            return 1
        print("results/telemetry_gate.json matches the measurement")
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(measured, fh, indent=2)
        fh.write("\n")
    gated = measured["gated"]
    print("gated held-out: tp %d fp %d fn %d precision %.3f recall %.3f, dropped %d finding(s)"
          % (gated["tp"], gated["fp"], gated["fn"], gated["precision"], gated["recall"], len(measured["dropped"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
