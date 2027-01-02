#!/usr/bin/env python3
"""Write results/figures.json: every figure this tool publishes, with the field it came from.

A citation of this project's numbers should not have to name a commit. Each entry
here names the result file and the key inside it, so a reader - or another agent -
resolves the number at HEAD and the commit becomes provenance rather than the gate.
The schema is the one overmatch and kapala already publish:

    {name, value, file, keys, computed, note, derivable}

`value` is the string as published, `computed` is what the file holds at `keys`,
and `derivable` says whether a machine can check the pair. A figure whose value is
a sum or a formula rather than a field - the held-out F1, the external-capture
total - says so and names the file it is computed from.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail if it is out of date
"""

from __future__ import annotations

import json
import os
import sys
import atomic_io  # noqa: E402  (sibling module: writes the target atomically)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "results", "figures.json")


def load(rel: str):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def resolve(document, key: str):
    node = document
    for part in key.split("."):
        node = node[part]
    return node


def _comma(value) -> str:
    return format(int(value), ",")


def _plain(value) -> str:
    return "%g" % value if isinstance(value, float) else str(value)


def _thousandths(value) -> str:
    return "%.3f" % value


def _tenths(value) -> str:
    return "%.1f" % value


def _seconds(value) -> str:
    return "%g s" % value


def _mb(value) -> str:
    return "%s MB" % format(value, ",.1f")


def _per_second(value) -> str:
    return "%.1f MB/s" % value


def _of(values) -> str:
    return "%s of %s" % (_plain(values[0]), _plain(values[1]))


# name, file, keys, formatter, note, derivable
SPEC = [
    ("Combined precision", "results/eval.json", ["combined.precision"], _thousandths,
     "per flagged finding, at beacon 55 / session 50", True),
    ("Combined recall", "results/eval.json", ["combined.recall"], _thousandths,
     "per labelled C2 endpoint", True),
    ("Combined true positives", "results/eval.json", ["combined.tp"], _plain,
     "25 captures, 22 labelled endpoints", True),
    ("Combined false positives", "results/eval.json", ["combined.fp"], _plain,
     "nine of them on the three benign CIC-IDS2017 prefixes", True),
    ("Combined false negatives", "results/eval.json", ["combined.fn"], _plain,
     "one labelled endpoint missed", True),
    ("Labelled C2 endpoints found", "results/eval.json",
     ["combined.endpoints_matched", "combined.endpoints_total"], _of,
     "the recall denominator", True),
    ("Malware captures detected", "results/eval.json",
     ["combined.captures_detected", "combined.malware_captures"], _of,
     "17 malware captures in the corpus", True),
    # This entry used to recompute the F1 from the rounded precision and recall, which gives
    # 0.934 where the counts give 0.933 - the same arithmetic error that put two values for one
    # figure on the pages. The evaluator stores combined.f1 now, computed from the counts, so the
    # figure resolves to a field and is derivable again.
    ("Held-out F1", "results/eval.json", ["combined.f1"],
     lambda value: "%.3f" % value,
     "computed by the evaluator from the counts: 2TP/(2TP+FP+FN)", True),
    ("Corpus megabytes through the engine", "results/bench.json", ["totals.megabytes"], _mb,
     "24 captures, one core", True),
    # The benchmark ran on the 24 captures the corpus held when it was measured; the corpus has
    # been 25 since the 2026-09-17 web-server capture joined it, and precision and recall are
    # measured over all 25. The name says which set this is, because "Corpus captures: 24" beside
    # a page that says "Captures evaluated: 25" read as two answers to one question.
    ("Bench captures", "results/bench.json", ["totals.captures"], _plain,
     "the captures the benchmark ran on: the corpus is 25 and precision and recall are over all "
     "25", True),
    ("Corpus packets", "results/bench.json", ["totals.packets"], _comma,
     "the same 24 captures", True),
    ("Corpus flows", "results/bench.json", ["totals.flows"], _comma,
     "bidirectional flow table", True),
    ("Engine run time", "results/bench.json", ["totals.seconds"], _seconds,
     "whole corpus, one core, Python 3.10", True),
    ("Throughput", "results/bench.json", ["totals.megabytes_per_second"], _per_second,
     "same run", True),
    ("Median capture time", "results/bench.json", ["totals.median_capture_seconds"], _plain,
     "half the captures finish faster than this", True),
    ("Peak memory", "results/bench.json", ["totals.peak_memory_mb"], _mb,
     "resident, whole corpus", True),
    ("Findings per GB on benign traffic", "results/fp_rate.json", ["benign.findings_per_gb"],
     _tenths, "9 findings over 751 MB of traffic the project did not choose", True),
    ("Benign findings", "results/fp_rate.json", ["benign.findings"], _plain,
     "six benign captures, three of them publisher controls", True),
    ("Held-out beacon precision", "results/holdout.json", ["held_out.beacons.precision"],
     _thousandths, "24 folds, cutoff 55 chosen in every fold", True),
    ("Held-out beacon recall", "results/holdout.json", ["held_out.beacons.recall"],
     _thousandths, "same folds", True),
    ("RITA port: endpoints matched", "comparison/results.json",
     ["endpoints_matched", "endpoints_total"], _of,
     "RITA v5 scoring rule ported and run on the same corpus", True),
    ("RITA port: unmatched flags", "comparison/results.json", ["false_positives"], _plain,
     "flags with no labelled endpoint behind them", True),
    ("RITA port: precision", "comparison/results.json", ["precision"], _thousandths,
     "same corpus, different units and filtering", True),
    ("Telemetry-gated false positives", "results/telemetry_gate.json", ["gated.fp"], _plain,
     "a measured rule, not a shipped detector change", True),
    ("Telemetry-gated precision", "results/telemetry_gate.json", ["gated.precision"],
     _thousandths, "same rule", True),
]

# Figures whose value is an aggregate or a formula rather than a field. They are
# still published, still carry the file they come from, and the guard requires the
# value to appear where it is explained - it just cannot resolve a single key.
EXTRA = [
    ("First finding latency on malware captures", "results/live.json", "45 s to 4,228 s",
     "min and max of first_finding_at_capture_s over the malware captures that produce a "
     "finding; a range over rows, not a field"),
    ("CDN range filter coverage", "results/destination_class_audit.json", "1 of 11",
     "false positives the Cloudflare and Fastly ranges cover, and 0 of 10 true positives: the "
     "rule was measured and refused"),
    ("External published names found", "results/external.json", "4 of 15",
     "sum over the rows: 5 Malware Traffic Analysis captures, 15 published labels, "
     "each row's found and labelled"),
    # The number the pages publish as "Captures evaluated", owned by the record that measured it:
    # the evaluation's own list of captures, counted rather than typed.
    ("Captures evaluated", "results/eval.json", "",
     "every capture in data/manifest.json, counted from the evaluation's own list"),
]


# The hub's label for a figure, where the hub names the same quantity. Written out
# rather than matched fuzzily: a fuzzy match paired "Flows parsed" with "Corpus
# packets", and a wrong mapping is worse than a missing one.
HUB = {
    "Captures evaluated": "Captures evaluated",
    "Corpus packets": "Packets parsed",
    "Corpus flows": "Flows parsed",
    "Held-out F1": "Leave-one-capture-out F1",
    "Throughput": "Throughput megabytes per second",
    "External published names found": "External captures, published C2 names found",
}


def figures() -> list:
    out = []
    cache = {}
    for name, rel, keys, formatter, note, derivable in SPEC:
        document = cache.setdefault(rel, load(rel))
        values = [resolve(document, key) for key in keys]
        value = formatter(values if len(values) > 1 else values[0])
        entry = {"name": name, "value": value, "file": rel, "keys": keys,
                 "computed": values if len(values) > 1 else values[0],
                 "note": note, "derivable": derivable}
        if name in HUB:
            entry["hub_name"] = HUB[name]
        out.append(entry)
    for name, rel, value, note in EXTRA:
        rows = load(rel)
        if rel == "results/external.json":
            found = sum(row.get("found") or 0 for row in rows)
            labelled = sum(row.get("labelled") or 0 for row in rows)
            value = "%d of %d" % (found, labelled)
        elif rel == "results/live.json":
            kinds = {c["id"]: c.get("kind") for c in load("data/manifest.json")["captures"]}
            seconds = [c["first_finding_at_capture_s"] for c in rows["captures"]
                       if kinds.get(c["id"]) == "malware"
                       and c.get("first_finding_at_capture_s") is not None]
            value = "%d s to %s s" % (round(min(seconds)), format(round(max(seconds)), ","))
        elif rel == "results/eval.json":
            value = str(len(rows["captures"]))
        elif rel == "results/destination_class_audit.json":
            counts, cdn = rows["counts"], rows["cdn_range"]
            value = "%d of %d" % (cdn["fp_in_cdn_range"], counts["fp"])
        entry = {"name": name, "value": value, "file": rel, "keys": [],
                 "computed": None, "note": note, "derivable": False}
        if name in HUB:
            entry["hub_name"] = HUB[name]
        out.append(entry)
    return out


def render() -> str:
    engine = load("results/eval.json")["engine"]
    body = {
        "_comment": ("Every figure this tool publishes, with the file it lives in and the key "
                     "inside it. A citation reads this file at HEAD; a commit is provenance, "
                     "not the gate."),
        "tool": "beaconhunter",
        "version": engine["version"],
        "measurement_generated": load("results/bench.json").get("generated")
        or load("results/live.json").get("generated", ""),
        "engine_commit": engine["commit"],
        "figures": figures(),
    }
    return json.dumps(body, indent=1) + "\n"


def main() -> int:
    body = render()
    if "--check" in sys.argv:
        try:
            with open(TARGET, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            print("results/figures.json is missing; run python3 scripts/render_figures.py",
                  file=sys.stderr)
            return 1
        if current != body:
            print("results/figures.json is not what the result files say; "
                  "run python3 scripts/render_figures.py", file=sys.stderr)
            return 1
        print("results/figures.json matches the result files")
        return 0
    atomic_io.write_text(TARGET, body)
    print("wrote results/figures.json (%d figures)" % len(figures()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
