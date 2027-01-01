#!/usr/bin/env python3
"""The summary rows on the landing page and the facts page, against their result files.

Both pages carry a generated JSON-LD block that build_static.py rewrites from
results/, and above it a hand-written row of tiles and a hand-written table. The
generated half was right and the visible half was not: the landing page's
per-detector tile said "beacons 6 TP / 13 FP held out" while
results/holdout.json says 9 TP / 11 FP / 13 FN, and its RITA tile said
"232 flags, precision 0.009" while comparison/results.json says 272 flags at
0.014. A visitor read the wrong one.

So each claim here is derived from the file that owns it and required to appear:

  - the corpus row on facts.html, from data/manifest.json and results/bench.json
  - the held-out beacon row on the landing page, from results/holdout.json
  - the RITA flags and precision on the landing page, from comparison/results.json
  - the DNS row on facts.html, from the per-capture benign flags in results/eval.json

and the phrasing that read as a clean sheet - "no DNS flags on the three control
captures" - is refused anywhere it would come back, because it is true and leaves
out the three flags the eval counts.

    python3 scripts/check_summary_claims.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANDING = os.path.join(ROOT, "docs", "index.html")
FACTS = os.path.join(ROOT, "docs", "facts.html")
REFUSED = "no DNS flags on the three control captures"


def load(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def text(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    manifest = load("data/manifest.json")
    bench = load("results/bench.json")["totals"]
    hold = load("results/holdout.json")["held_out"]["beacons"]
    rita = load("comparison/results.json")
    dns = load("results/eval.json")["dns"]
    landing, facts = text(LANDING), text(FACTS)
    readme = text(os.path.join(ROOT, "README.md"))

    kinds = [c.get("kind") for c in manifest["captures"]]
    problems = []

    def want(page: str, name: str, body: str, needle: str, why: str) -> None:
        if needle not in body:
            problems.append("%s does not carry %r (%s)" % (name, needle, why))

    corpus = "%d public captures: %d malware, %d benign, %d DNS tunnel; %s packets, %s flows" % (
        len(kinds), kinds.count("malware"), kinds.count("benign"), kinds.count("dnstunnel"),
        format(bench["packets"], ","), format(bench["flows"], ","))
    want(facts, "docs/facts.html", facts, corpus, "data/manifest.json + results/bench.json")

    want(landing, "docs/index.html", landing,
         "beacons %d TP / %d FP / %d FN held out" % (hold["tp"], hold["fp"], hold["fn"]),
         "results/holdout.json held_out.beacons")

    tile = re.search(r"(\d+) flags &middot; precision ([\d.]+)", landing)
    if not tile:
        problems.append("docs/index.html has no RITA tile of the form 'N flags &middot; precision X'")
    else:
        if int(tile.group(1)) != rita["false_positives"]:
            problems.append("docs/index.html RITA tile says %s flags, comparison/results.json says %d"
                            % (tile.group(1), rita["false_positives"]))
        if tile.group(2) != "%.3f" % rita["precision"]:
            problems.append("docs/index.html RITA tile says precision %s, comparison/results.json "
                            "says %.3f" % (tile.group(2), rita["precision"]))

    flags = dns.get("benign_flags", {})
    counted = sum(len(rows) for rows in flags.values())
    if counted != dns["benign_false_positives"]:
        problems.append("results/eval.json names %d benign DNS flags but counts %d"
                        % (counted, dns["benign_false_positives"]))
    want(facts, "docs/facts.html", facts,
         "%d DNS flags at that cutoff" % dns["benign_false_positives"],
         "results/eval.json dns.benign_false_positives")
    live = load("results/live.json")
    kinds_by_id = {c["id"]: c.get("kind") for c in manifest["captures"]}
    latencies = [c["first_finding_at_capture_s"] for c in live["captures"]
                 if kinds_by_id.get(c["id"]) == "malware"
                 and c.get("first_finding_at_capture_s") is not None]
    lo, hi = min(latencies), max(latencies)
    want("docs/index.html", "docs/index.html", landing,
         "%d s to %s s on malware" % (round(lo), format(round(hi), ",")),
         "results/live.json first_finding_at_capture_s, malware captures")
    want("docs/index.html", "docs/index.html", landing,
         "%d seconds</b> and <b>%s seconds</b>" % (round(lo), format(round(hi), ",")),
         "the same latency, in the sentence under the tiles")

    audit = load("results/destination_class_audit.json")
    counts, cdn = audit["counts"], audit["cdn_range"]
    want("docs/index.html", "docs/index.html", landing,
         "%d of %d &middot; %d of %d covered" % (cdn["fp_in_cdn_range"], counts["fp"],
                                                 cdn["tp_in_cdn_range"], counts["tp"]),
         "results/destination_class_audit.json cdn_range against the finding counts")
    want("docs/FALSE-POSITIVES.md", "docs/FALSE-POSITIVES.md",
         text(os.path.join(ROOT, "docs", "FALSE-POSITIVES.md")),
         "| %d of %d | %d of %d |" % (cdn["tp_in_cdn_range"], counts["tp"],
                                      cdn["fp_in_cdn_range"], counts["fp"]),
         "the same CDN row on the false-positive page")

    signals = audit.get("signals", {})
    if signals:
        tp, fp = signals["tp"], signals["fp"]
        rows = [
            "| TLS fingerprint recorded (JA3 or JA3S) | %d of %d | %d of %d |"
            % (tp["fingerprint"], tp["findings"], fp["fingerprint"], fp["findings"]),
            "| destination named (SNI or Host) | %d of %d | %d of %d |"
            % (tp["named"], tp["findings"], fp["named"], fp["findings"]),
            "| bytes per check-in | %s to %s, median %s | %s to %s, median %s |" % (
                format(round(tp["bytes_per_check_in"]["min"]), ","),
                format(round(tp["bytes_per_check_in"]["max"]), ","),
                format(round(tp["bytes_per_check_in"]["median"]), ","),
                format(round(fp["bytes_per_check_in"]["min"]), ","),
                format(round(fp["bytes_per_check_in"]["max"]), ","),
                format(round(fp["bytes_per_check_in"]["median"]), ",")),
            "absence of a name is true of %d of %d true positives and %d of %d false positives"
            % (tp["findings"] - tp["named"], tp["findings"],
               fp["findings"] - fp["named"], fp["findings"]),
        ]
        for needle in rows:
            want("docs/FALSE-POSITIVES.md", "docs/FALSE-POSITIVES.md",
                 text(os.path.join(ROOT, "docs", "FALSE-POSITIVES.md")), needle,
                 "results/destination_class_audit.json signals")

    ext = load("results/external.json")
    ext_found = sum(row.get("found") or 0 for row in ext)
    ext_labels = sum(row.get("labelled", 0) for row in ext)
    for name, body in (("docs/facts.html", facts), ("README.md", readme),
                       ("docs/llms.txt", text(os.path.join(ROOT, "docs", "llms.txt"))),
                       ("docs/EXTERNAL.md", text(os.path.join(ROOT, "docs", "EXTERNAL.md")))):
        want(name, name, body, "%d of %d" % (ext_found, ext_labels),
             "results/external.json")

    for domain in sorted({row["domain"] for rows in flags.values() for row in rows}):
        if domain not in facts:
            problems.append("docs/facts.html does not name %s, a benign DNS flag in "
                            "results/eval.json" % domain)

    for name, body in (("docs/facts.html", facts), ("docs/index.html", landing),
                       ("docs/llms.txt", text(os.path.join(ROOT, "docs", "llms.txt")))):
        if REFUSED in body:
            problems.append("%s still says %r, which leaves out the %d flags the eval counts"
                            % (name, REFUSED, dns["benign_false_positives"]))

    # One figure, one value, on every surface that states it. The held-out F1 was published as
    # 0.933 in README.md, docs/facts.html and docs/index.html and as 0.934 in docs/llms.txt: the
    # generator behind llms.txt recomputed it from the rounded precision and recall (0.913 and
    # 0.955 give 0.9335) while the others read the value the evaluator stored from the counts
    # (42/45 = 0.9333). A check that compares one surface at a time cannot see that; a check that
    # compares the whole set of surfaces against one stored value fails on the next hand edit too.
    ev = load("results/eval.json")
    want_f1 = "%.3f" % ev["combined"]["f1"]
    holdout = load("results/holdout.json").get("held_out_combined") or {}
    holdout_f1 = "%.3f" % holdout["f1"] if "f1" in holdout else None
    stated = {}
    for name in ("README.md", "docs/facts.html", "docs/index.html", "docs/llms.txt",
                 "docs/DEVELOPMENT.md", "docs/COMPARISON.md"):
        body = text(os.path.join(ROOT, name))
        found = set(re.findall(r"F1[\s=:]*(?:<b>)?([0-9]\.[0-9]{3})", body))
        if found:
            stated[name] = found
    if not stated:
        problems.append("no surface states the F1, so no two surfaces can be compared")
    for name, found in sorted(stated.items()):
        if found != {want_f1}:
            problems.append("%s states F1 %s; results/eval.json combined.f1 is %s"
                            % (name, ", ".join(sorted(found)), want_f1))
    if holdout_f1 is not None and holdout_f1 != want_f1:
        problems.append("results/holdout.json best f1 is %s; results/eval.json combined.f1 is %s"
                        % (holdout_f1, want_f1))

    if problems:
        for line in problems:
            print("PROBLEM " + line, file=sys.stderr)
        return 1
    print("summary rows match their result files (corpus %d captures, beacons held out %d/%d/%d, "
          "RITA %d flags at %.3f, %d benign DNS flags named)"
          % (len(kinds), hold["tp"], hold["fp"], hold["fn"], rita["false_positives"],
             rita["precision"], dns["benign_false_positives"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
