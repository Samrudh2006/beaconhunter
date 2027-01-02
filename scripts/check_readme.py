#!/usr/bin/env python3
"""Check that the numbers printed in the README still match the results files.

Every figure in the README is supposed to come from something committed in
this repository.  This script reads the README as text, pulls the numbers out
of the tables and sentences that make claims, and compares them with
results/eval.json, results/holdout.json, results/bench.json and
results/index.json.  It exits non-zero on the first drift, so CI fails rather
than letting a stale number sit in the front page.

It deliberately does not try to be a general Markdown parser: it looks for the
exact rows and phrases the README uses, so a rewritten paragraph fails loudly
and gets a line added here instead of silently going unchecked.

Usage:
    python scripts/check_readme.py
    python scripts/check_readme.py --readme README.md
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(*parts: str) -> dict:
    with open(os.path.join(ROOT, *parts)) as fh:
        return json.load(fh)


class Checker:
    def __init__(self, readme: str) -> None:
        self.readme = readme
        self.failures: list[str] = []
        self.checked = 0

    def find(self, pattern: str, name: str) -> str:
        match = re.search(pattern, self.readme, re.S)
        if not match:
            self.failures.append("%s: pattern not found in the README" % name)
            return ""
        self.checked += 1
        return match

    def equal(self, name: str, found: str, expected: str) -> None:
        if found != expected:
            self.failures.append("%s: README says %r, results say %r" % (name, found, expected))


def results_table(readme: str, detector: str) -> list[str]:
    """Cells of the results-table row that starts with this detector name."""
    match = re.search(r"^\|\s*%s\s*\|(.+)$" % re.escape(detector), readme, re.M)
    if not match:
        return []
    return [cell.strip() for cell in match.group(1).strip().strip("|").split("|")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--readme", default=os.path.join(ROOT, "README.md"))
    args = ap.parse_args()

    with open(args.readme) as fh:
        readme = fh.read()

    ev = load("results", "eval.json")
    hold = load("results", "holdout.json")
    bench = load("results", "bench.json")
    index = load("results", "index.json")

    c = Checker(readme)

    # --- the results table -------------------------------------------------
    by_threshold = {row["threshold"]: row for row in ev["thresholds"]}
    beacon = by_threshold[55]
    row = results_table(readme, "periodic beacons")
    if not row:
        c.failures.append("periodic beacons row missing from the results table")
    else:
        c.equal("beacons tp", row[1], str(beacon["tp"]))
        c.equal("beacons fp", row[2], str(beacon["fp"]))
        c.equal("beacons precision", row[3].strip("*"), "%.3f" % beacon["precision"])
        c.equal("beacons recall", row[4], "%.3f" % beacon["recall"])
        c.equal("beacons captures", row[5].replace(" ", ""),
                "%d/%d" % (beacon["captures_detected"], beacon["malware_captures"]))

    sessions = ev["sessions"]
    row = results_table(readme, "sustained sessions")
    if not row:
        c.failures.append("sustained sessions row missing from the results table")
    else:
        c.equal("sessions tp", row[1], str(sessions["tp"]))
        c.equal("sessions fp", row[2], str(sessions["fp"]))
        c.equal("sessions precision", row[3].strip("*"), "%.3f" % sessions["precision"])
        c.equal("sessions recall", row[4], "%.3f" % sessions["recall"])
        c.equal("sessions captures", row[5].replace(" ", ""),
                "%d/%d" % (sessions["captures_detected"], sessions["malware_captures"]))

    combined = ev["combined"]
    row = results_table(readme, "both detectors")
    if not row:
        c.failures.append("both detectors row missing from the results table")
    else:
        c.equal("combined tp", row[1], str(combined["tp"]))
        c.equal("combined fp", row[2], str(combined["fp"]))
        c.equal("combined precision", row[3].strip("*"), "%.3f" % combined["precision"])
        c.equal("combined recall", row[4].strip("*"), "%.3f" % combined["recall"])
        c.equal("combined captures", row[5].replace(" ", ""),
                "%d/%d" % (combined["captures_detected"], combined["malware_captures"]))

    dns = ev["dns"]
    row = results_table(readme, "DNS tunnelling")
    if not row:
        c.failures.append("DNS tunnelling row missing from the results table")
    else:
        c.equal("dns tp", row[1], str(dns["detected"]))
        c.equal("dns fp", row[2], str(dns["benign_false_positives"]))
        c.equal("dns precision", row[3].strip("*"), "%.3f" % (1.0 if dns["detected"] else 0.0))

    # --- corpus size and cost ---------------------------------------------
    totals = bench["totals"]
    packets_m = totals["packets"] / 1e6
    flows_k = totals["flows"] / 1e3
    m = c.find(r"([\d.]+) M packets, ([\d.]+) k flows, ([\d.]+) MB", "corpus size")
    if m:
        c.equal("packets", m.group(1), "%.2f" % packets_m)
        c.equal("flows", m.group(2), "%.0f" % flows_k)
        c.equal("megabytes", m.group(3), "%.0f" % totals["megabytes"])

    # The sentence states the measured figures to one decimal, not rounded: a page that
    # says 82 MB/s beside a facts table that says 82.5 is two values for one number.
    # The machine is allowed in the sentence now: a throughput is a property of the box as well
    # as of the tool, and the figure has to name the box it came from. What is still checked is
    # that the four numbers in it are the committed bench's, to the same precision.
    m = c.find(r"analysed in ([\d.]+) seconds on one [^(]+\(([\d.]+) MB/s, ([\d.]+) k packets/s, "
               r"peak memory ([\d.]+) MB\)", "cost sentence")
    if m:
        c.equal("seconds", m.group(1), "%g" % totals["seconds"])
        c.equal("megabytes per second", m.group(2), "%.1f" % totals["megabytes_per_second"])
        c.equal("thousand packets per second", m.group(3),
                "%.0f" % (totals["packets_per_second"] / 1000))
        c.equal("peak memory", m.group(4), "%g" % totals["peak_memory_mb"])

    # --- held-out table, the combined row first -----------------------------
    combined = hold["held_out_combined"]
    m = c.find(r"\| (?:\*\*)?either detector(?:, which is what the tool ships)?(?:\*\*)? \| .*? \| "
               r"\d+ TP / \d+ FP / \d+ FN, precision [\d.]+, recall [\d.]+ \| "
               r"(?:\*\*)?(\d+) TP / (\d+) FP / (\d+) FN, precision ([\d.]+), recall ([\d.]+)",
               "combined held-out row")
    if m:
        c.equal("combined held-out TP", m.group(1), str(combined["tp"]))
        c.equal("combined held-out FP", m.group(2), str(combined["fp"]))
        c.equal("combined held-out FN", m.group(3), str(combined["fn"]))
        c.equal("combined held-out precision", m.group(4), "%.3f" % combined["precision"])
        c.equal("combined held-out recall", m.group(5), "%.3f" % combined["recall"])

    # --- held-out table ----------------------------------------------------
    held = hold["held_out"]["beacons"]
    m = c.find(r"\| periodic beacons(?:, alone)? \| ([^|]+) \| "
               r"(\d+) TP / (\d+) FP / (\d+) FN, precision ([\d.]+), recall ([\d.]+) \| "
               r"(\d+) TP / (\d+) FP / (\d+) FN, precision ([\d.]+), recall ([\d.]+) \|",
               "held-out beacon row")
    if m:
        counts = held["threshold_counts"]
        # The fold distribution can hold more than two thresholds once the corpus
        # has benign captures in it: the tuner pushes the cutoff up to keep them
        # out. Compare the whole distribution stated in the row against the one
        # the result records, instead of assuming a mode and one other value.
        stated = {}
        for thr, folds in re.findall(r"(\d+) in (\d+)", m.group(1)):
            stated[int(folds)] = int(thr)
        recorded = {int(v): int(k) for k, v in counts.items()}
        c.equal("beacon threshold distribution", json.dumps(stated, sort_keys=True),
                json.dumps(recorded, sort_keys=True))
        c.equal("beacon folds", str(sum(stated.values())), str(sum(recorded.values())))
        pub = hold["published"]["beacons"]
        c.equal("tuned tp", m.group(2), str(pub["tp"]))
        c.equal("tuned fp", m.group(3), str(pub["fp"]))
        c.equal("tuned fn", m.group(4), str(pub["fn"]))
        c.equal("tuned precision", m.group(5), "%.3f" % pub["precision"])
        c.equal("tuned recall", m.group(6), "%.3f" % pub["recall"])
        c.equal("held-out tp", m.group(7), str(held["tp"]))
        c.equal("held-out fp", m.group(8), str(held["fp"]))
        c.equal("held-out fn", m.group(9), str(held["fn"]))
        c.equal("held-out precision", m.group(10), "%.3f" % held["precision"])
        c.equal("held-out recall", m.group(11), "%.3f" % held["recall"])

    # --- per-capture table -------------------------------------------------
    caps = {cap["id"]: cap for cap in ev["captures"]}
    rows = re.findall(r"^\| ([^|]+?) \| (\d+ min|[\d.]+ h|\d+ s|7 days) \| ([\d ]+) \| ([^|]+?) \|$",
                      readme, re.M)
    if len(rows) < 14:
        c.failures.append("per-capture table: found %d rows, expected at least 14" % len(rows))
    for _label, _duration, flows, endpoints in rows:
        if "/" not in endpoints:
            continue
        c.checked += 1
        found = int(flows.replace(" ", ""))
        if not any(cap["flows"] == found for cap in caps.values()):
            c.failures.append("per-capture table: no capture has %d flows" % found)

    # --- intel provenance --------------------------------------------------
    # The README says which tables the published numbers were measured with.
    # results/eval.json records the path and sha256 of each one, so the claim
    # is checkable instead of trusted.
    intel = ev.get("intel") or {}
    for name in ("popular", "asn"):
        row = intel.get(name)
        if not row:
            c.failures.append("results/eval.json records no %s intel, so the README claim "
                              "cannot be checked" % name)
            continue
        c.checked += 1
        if row["path"] not in readme:
            c.failures.append("intel %s: README does not name %s" % (name, row["path"]))

    # --- QUIC and JA3S claims ---------------------------------------------
    m = c.find(r"(\d+) QUIC version 1 flows appear across (\d+) of the (\d+) captures", "QUIC claim")
    if m:
        path = os.path.join(ROOT, "results", "quic.json")
        if not os.path.exists(path):
            c.failures.append("QUIC claim in the README but results/quic.json is missing")
        else:
            with open(path) as fh:
                summary = json.load(fh)
            c.equal("quic flows", m.group(1), str(summary["totals"]["flows"]))
            c.equal("quic captures", m.group(2), str(summary["totals"]["captures"]))
            c.equal("corpus captures", m.group(3), str(summary["totals"]["captures_in_corpus"]))

    # --- the false positives, per capture and per gigabyte ---------------
    # A count of 11 depends on how much benign traffic the corpus happens to hold,
    # so the README states the rate as well, and both come from the same file.
    rate = load("results", "fp_rate.json")
    benign = rate["benign"]
    # The count of CIC captures in the corpus has moved twice - three, then five - and the pattern
    # that named exactly three numbers stopped matching rather than failing, which is worse: a
    # guard whose pattern no longer matches reports "not found" and checks nothing. It reads the
    # list the sentence states and compares it with as many captures as the corpus holds.
    m = c.find(r"they cost the number its shine: ([0-9][0-9, ]*(?:and [0-9]+)?) beacon findings",
               "CIC finding counts")
    if m:
        cic = [cap for cap in ev["captures"] if cap["id"].startswith("cic-ids2017")]
        cic.sort(key=lambda cap: cap["id"])
        stated = [part.strip() for part in m.group(1).replace(" and ", ", ").split(",")
                  if part.strip()]
        actual = [str(sum(1 for b in cap.get("beacons", []) if b.get("score", 0) >= 55))
                  for cap in cic]
        c.equal("CIC beacon findings", ", ".join(stated), ", ".join(actual))
    m = c.find(r"precision ([0-9.]+), (\d+) TP / (\d+) FP / (\d+) FN", "combined row in prose")
    if m:
        c.equal("prose precision", m.group(1), "%.3f" % ev["combined"]["precision"])
        c.equal("prose tp", m.group(2), str(ev["combined"]["tp"]))
        c.equal("prose fp", m.group(3), str(ev["combined"]["fp"]))
        c.equal("prose fn", m.group(4), str(ev["combined"]["fn"]))
    m = c.find(r"Over the (\d+) captures the corpus labels benign - ([\d,]+) MB of traffic",
               "rate sentence")
    if m:
        c.equal("benign capture count", m.group(1), str(benign["capture_count"]))
        c.equal("benign megabytes", m.group(2).replace(",", ""),
                "%d" % round(benign["bytes"] / 1e6))
    m = c.find(r"the tool makes (\d+) findings: \*\*([0-9.]+) findings per gigabyte", "rate")
    if m:
        c.equal("benign findings", m.group(1), str(benign["findings"]))
        c.equal("findings per gb", m.group(2), "%.1f" % benign["findings_per_gb"])

    # --- the test count ------------------------------------------------
    # The count lives in the README and in the suite, and CI ran two checks that
    # could disagree about which of them was authoritative. It is read here from
    # the same collection check_test_count.py uses, so there is one source and a
    # mismatch names both numbers and the one file to fix.
    from check_test_count import README as TEST_README, claims as count_claims
    from check_test_count import collected as collected_tests

    # Every place the README states the count, not just the first: check_test_count.py
    # reads them all now, and a page with one corrected line and one stale badge is the
    # failure that rewrite exists for.
    total = str(collected_tests())
    with open(TEST_README, encoding="utf-8") as fh:
        for where, value in count_claims(fh.read()):
            c.equal("test count (%s)" % where, str(value), total)

    if c.failures:
        for failure in c.failures:
            print("drift: %s" % failure, file=sys.stderr)
        return 1
    print("README numbers match the committed results (%d checks)" % c.checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
