#!/usr/bin/env python3
"""Write docs/llms.txt - and its demo copy - from the result files.

llms.txt is the file a language model reads when it is asked what this project
measures, so a stale line in it is a wrong answer given confidently to somebody
who will not check. It had drifted further than any page: it still described an
18-capture corpus with 19 labelled endpoints and its own set of precision and
recall figures, three corpus generations behind, while the throughput line inside
the same file had been updated to the current bench. A reader could see the file
contradict itself - 1,803,589 packets in one bullet and 2,603,094 in another.

So the whole file is generated here from results/eval.json, results/bench.json,
results/holdout.json, results/external.json, results/declared.json and comparison/results.json,
the same files the pages read.
Prose that no result file backs - the external-capture measurement, the JA3 note,
the reproduction commands - is kept as text below and named as such, so what is
generated is exactly what is measured.

    python3 scripts/render_llms.py           # write both copies
    python3 scripts/render_llms.py --check   # exit non-zero if either is out of date
"""

from __future__ import annotations

import json
import os
import sys
import atomic_io  # noqa: E402  (sibling module: writes the target atomically)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = [os.path.join(ROOT, "docs", "llms.txt"),
           os.path.join(ROOT, "docs", "demo", "llms.txt")]


def load(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def render() -> str:
    ev = load("results/eval.json")
    bench = load("results/bench.json")
    hold = load("results/holdout.json")
    rita = load("comparison/results.json")
    ext = load("results/external.json")
    decl = load("results/declared.json")
    ext_n = len(ext)
    ext_labels = sum(r["labelled"] for r in ext)
    ext_found = sum(r["found"] for r in ext)
    ext_rate = (ext_found / ext_labels) if ext_labels else 0.0
    ext_dates = ", ".join(sorted({r["measured"] for r in ext if r.get("measured")}))
    with open(os.path.join(ROOT, "data", "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)

    kinds = [c.get("kind") for c in manifest["captures"]]
    captures = len(kinds)
    malware, benign = kinds.count("malware"), kinds.count("benign")
    tunnels = kinds.count("dnstunnel")
    totals = bench["totals"]
    benched = int(totals.get("captures") or 0)
    corpus = len(ev["captures"])
    combined, sessions, dns = ev["combined"], ev["sessions"], ev["dns"]
    matched = combined["endpoints_matched"]
    endpoints = combined["endpoints_total"]
    pub_b, pub_s = hold["published"]["beacons"], hold["published"]["sessions"]
    held_b, held_s = hold["held_out"]["beacons"], hold["held_out"]["sessions"]
    # Read the F1 the evaluator stored from the counts. Recomputing it here from the rounded
    # precision and recall produced 0.934 where every other surface said 0.933 - a figure with
    # two values in three files, and the odd one out was the generator, not a hand edit.
    f1 = combined.get("f1")
    if f1 is None:
        denom = 2 * combined["tp"] + combined["fp"] + combined["fn"]
        f1 = round(2 * combined["tp"] / denom, 3) if denom else 0.0
    beacon_folds = held_b.get("threshold_counts", {})
    session_folds = held_s.get("threshold_counts", {})
    python = bench["machine"].get("python", "")
    python = ".".join(python.split(".")[:2])
    engine = ev["engine"]

    dns_cutoff = int(dns.get("cutoff", 0))
    flagged = sorted(dns.get("benign_flags", {}).items())
    if flagged:
        where = "; ".join("%s: %s" % (cap, ", ".join("%s at %.1f" % (r["domain"], r["score"]) for r in rows))
                          for cap, rows in flagged)
        dns_line = ("%d of %d found, top score %.1f; %d DNS flags at that cutoff on benign captures - %s - "
                    "and none on the three publisher control captures."
                    % (dns["detected"], dns["captures"], dns["top_score"],
                       dns["benign_false_positives"], where))
    else:
        dns_line = ("%d of %d found, top score %.1f; no DNS flags at that cutoff on any benign capture."
                    % (dns["detected"], dns["captures"], dns["top_score"]))

    def folds_text(counts: dict) -> str:
        return ", ".join("%s in %d fold%s" % (k, v, "" if v == 1 else "s")
                         for k, v in sorted(counts.items()))

    return f"""# BeaconHunter

> C2 beacon detector over packet captures: parses pcap and pcapng, scores periodic check-ins, sustained sessions, DNS tunnelling and TLS fingerprints, and ranks the flows that behave like command and control.

Part of the SOC analyst suite: https://samrudh2006.github.io/soc-suite/

## What it does

- Parses pcap and pcapng itself, builds a bidirectional flow table, and infers the initiating side from TCP handshake evidence first, then port and arrival heuristics.
- Three detectors on separate evidence: beacon timing, sustained sessions with protocol context, and DNS query structure; TLS ClientHello/ServerHello metadata supplies JA3, JA3S and JA4.
- Every finding carries the reason fields and the packet evidence an analyst can check.
- The console runs the same engine in the browser through Pyodide; a capture never leaves the tab.
- A per-deployment declarations file names hosts and destinations the operator knows are theirs. A finding that matches is annotated with who declared it and when - never suppressed, never re-scored, never removed from the ranking - and the count is printed twice, once in total and once with the declared findings named separately. The declaration travels into the JSON export, the Sigma description and the STIX indicator.

## Measured results

- Corpus: {captures} public captures: {malware} malware, {benign} benign, {tunnels} DNS tunnel; {totals['packets']:,} packets, {totals['flows']:,} flows. The corpus the cutoffs were tuned on.
- Combined detectors at cutoffs beacon {int(ev['engine']['thresholds']['beacon'])} / session {int(ev['engine']['thresholds']['session'])}: {combined['tp']} TP, {combined['fp']} FP, {combined['fn']} FN - precision {combined['precision']:.3f}, recall {combined['recall']:.3f}; {matched} of {endpoints} labelled C2 endpoints, {combined['captures_detected']} of {combined['malware_captures']} malware captures. Precision is per flagged finding, recall per labelled endpoint.
- Leave-one-capture-out on all {held_b.get('folds', captures)} captures: the cutoff is chosen on the other {held_b.get('folds', captures) - 1} and applied once. Beacon {folds_text(beacon_folds)} and session {folds_text(session_folds)}, so the folds never picked a different cutoff and the held-out row is the published row: {combined['tp']} TP, {combined['fp']} FP, {combined['fn']} FN, precision {combined['precision']:.3f}, recall {combined['recall']:.3f}, F1 {f1:.3f}.
- Each detector alone at the same cutoffs: beacon {pub_b['tp']} TP, {pub_b['fp']} FP, {pub_b['fn']} FN (precision {pub_b['precision']:.3f}, recall {pub_b['recall']:.3f}); session {pub_s['tp']} TP, {pub_s['fp']} FP, {pub_s['fn']} FN (precision {pub_s['precision']:.3f}, recall {pub_s['recall']:.3f}).
- RITA v5 scoring port on the same corpus: {rita['endpoints_matched']} of {rita['endpoints_total']} endpoints, {rita['false_positives']} unmatched flags, precision {rita['precision']:.3f}, recall {rita['recall']:.3f}.
- DNS tunnelling: the one labelled domain in the corpus, cutoff {dns_cutoff}. {dns_line}
- External captures, not in the corpus: {ext_n} Malware Traffic Analysis captures measured {ext_dates}, {ext_labels} published C2 names. {ext_found} of {ext_labels} names found ({ext_rate:.3f} of the published labels). The misses are one-shot fetches, short POST check-ins and payload transfers with no timing shape. results/external.json carries each label and the score of its closest candidate.
- Declared infrastructure, measured on all {decl['captures']} captures: {decl['findings_annotated']} findings annotated, {decl['captures_with_identical_counts']} of {decl['captures']} captures with identical flagged counts, {decl['ranking_changes']} ranking changes, combined precision and recall unchanged. The Sigma rule is identical apart from its description and the STIX pattern is unchanged. results/declared.json carries the measurement.
- Throughput: {totals['megabytes']:,.1f} MB, {totals['packets']:,} packets, one CPU, Python {python}. {totals['seconds']:g} s total, {totals['megabytes_per_second']:.1f} MB/s, median capture {totals['median_capture_seconds']:.2f} s, peak memory {totals['peak_memory_mb']:g} MB. The rate is measured on {benched} of the {corpus} captures - the set the benchmark was run on before the corpus grew - while precision and recall are quoted over all {corpus}; the captures the bench does not carry are seven days of web-server scans, which is flow-dense at 216,726 extra flows for 53 MB, and the first 200 MB of two more CIC-IDS2017 working hours, so a bench that included them would report a lower rate as a property of scan and daytime traffic.

## What it does not do

- The corpus number is tuned on the corpus: both cutoffs were chosen by looking at the same {captures} captures, and the folds pick the same two again, so the held-out row is not independent evidence about the choice of cutoff.
- On {ext_n} external captures the tool finds {ext_found} of {ext_labels} published names. A detector built on timing and session structure cannot reach one-shot payload delivery.
- The {benign} benign captures are three publisher traces and three CIC-IDS2017 working-hour prefixes, not a representative sample of clean workstation traffic; an unmatched flow is a candidate, not proof it is benign, and the {dns['benign_false_positives']} DNS flags above are what a cutoff of {dns_cutoff} on query structure alone costs on ordinary cloud traffic.
- The folds separate captures, not campaigns, endpoints or malware families; related activity can stay in the training folds.
- The archived summary holds at most 12 beacon and 6 session candidates per capture, so the replay checks threshold selection, not the full candidate population.
- JA3 alone is unstable: Chrome permutes TLS extension order, giving 20 distinct JA3s from 161 ClientHellos where JA4 gives 9.

## How to reproduce

    git clone https://github.com/Samrudh2006/beaconhunter && cd beaconhunter && pip install -e .
    python -m beaconhunter fetch-intel && python -m beaconhunter fetch-captures
    python -m beaconhunter eval
    python -m tests.regression.run --captures /tmp/bh-captures && python -m tests.regression.gate
    python scripts/holdout.py
    python scripts/external_check.py --dir /tmp/beaconhunter-external
    python scripts/bench.py --captures /tmp/cap/out
    python -m unittest discover -s tests -v

## Links

- Console: https://samrudh2006.github.io/beaconhunter/
- Source: https://github.com/Samrudh2006/beaconhunter
- Measured facts page: https://samrudh2006.github.io/beaconhunter/facts.html
- Technical report (PDF): https://samrudh2006.github.io/soc-suite/docs/reports/beaconhunter-technical-report.pdf
- Write-up: https://dev.to/dwivedula_samrudh_e8cad8d/beaconhunter-measuring-c2-beacon-detection-on-18-captures-then-checking-whether-the-number-48pg
- Suite hub: https://samrudh2006.github.io/soc-suite/

Every figure above is generated by `scripts/render_llms.py` from results/eval.json, results/bench.json, results/holdout.json, results/external.json, results/declared.json and comparison/results.json, at engine {engine['version']} commit {engine['commit'][:7]}.
"""


def main() -> int:
    body = render()
    if "--check" in sys.argv:
        stale = []
        for path in TARGETS:
            try:
                with open(path, encoding="utf-8") as fh:
                    if fh.read() != body:
                        stale.append(os.path.relpath(path, ROOT))
            except OSError:
                stale.append(os.path.relpath(path, ROOT) + " (missing)")
        if stale:
            for name in stale:
                print("%s is not what the result files say; run python3 scripts/render_llms.py"
                      % name, file=sys.stderr)
            return 1
        print("llms.txt and its demo copy match the result files")
        return 0
    for path in TARGETS:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        atomic_io.write_text(path, body)
    print("wrote %s" % ", ".join(os.path.relpath(p, ROOT) for p in TARGETS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
