"""Generate docs/ATTACK-MATRIX.md from the mapping and the measured results.

The mapping (docs/attack-mapping.json) says which detector is supposed to speak to
which technique. This script refuses to publish a mapping that has drifted from the
code: every covered row must cite a function that still exists in this repository,
and every gap must say what it would take. The firing counts come from
results/eval.json, so a row that claims coverage of a technique no detector ever
fired on is visible as such rather than implied by the table's existence.

    python scripts/build_attack_matrix.py            # write the page
    python scripts/build_attack_matrix.py --check     # fail if the page is stale

Same contract as LogHawk's matrix: the page is generated, never edited by hand, and
CI fails when the two disagree.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Run as `python scripts/build_attack_matrix.py`, Python puts scripts/ on the
# path and not the repository root, so `import beaconhunter` fails in a clone
# that has not been installed - which is exactly how CI runs it.
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
MAPPING = os.path.join(ROOT, "docs", "attack-mapping.json")
EVAL = os.path.join(ROOT, "results", "eval.json")
HOLDOUT = os.path.join(ROOT, "results", "holdout.json")
OUT = os.path.join(ROOT, "docs", "ATTACK-MATRIX.md")

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
DETECTOR_KINDS = {"beacon": "beacon", "session": "session", "dnstunnel": "dns"}


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def cited_function_exists(evidence: str) -> str | None:
    """The module and function a row cites, or the reason it cannot be found."""
    if "." not in evidence:
        return "%s is not module.function" % evidence
    module_name, function_name = evidence.split(".", 1)
    try:
        module = importlib.import_module("beaconhunter." + module_name)
    except ImportError as exc:
        return "beaconhunter.%s does not import: %s" % (module_name, exc)
    if not callable(getattr(module, function_name, None)):
        return "beaconhunter.%s has no callable %s" % (module_name, function_name)
    return None


def measured(results: dict, holdout: dict | None) -> dict:
    """How often each detector fired, and what the held-out run says about it."""
    endpoints = results.get("combined", {}).get("endpoints", [])
    fired = {}
    for endpoint in endpoints:
        for name in endpoint.get("detectors", []):
            fired[name] = fired.get(name, 0) + 1
    facts = {
        # endpoints_total is the labelled count; the endpoint list also carries
        # destinations that were scored but not labelled, and counting those would
        # quietly inflate every firing figure.
        "endpoints": results.get("combined", {}).get("endpoints_total") or len(endpoints),
        "fired": fired,
        "dns_captures": results.get("dns", {}).get("captures"),
        "dns_detected": results.get("dns", {}).get("detected"),
        "captures": results.get("combined", {}).get("captures_detected"),
        "malware_captures": results.get("combined", {}).get("malware_captures"),
    }
    if holdout:
        facts["held_out"] = {
            name: {
                "recall": block.get("recall"),
                "precision": block.get("precision"),
                "folds": block.get("folds"),
            }
            for name, block in (holdout.get("held_out") or {}).items()
        }
    return facts


def firing_sentence(row: dict, facts: dict) -> str:
    kind = DETECTOR_KINDS.get(row["detector"])
    if kind is None:
        return "-"
    # A partial claim is about one signal inside a detector unless the row says
    # otherwise, because printing the detector's firing count would read as proof
    # that signal fired and nothing reports that number.
    default = "component" if row.get("claim") == "partial" else "detector"
    if row.get("measured", default) == "component":
        # A partial claim is about one signal inside a detector. Printing the
        # detector's firing count here would read as proof the signal itself fired,
        # and nothing reports that number.
        return "component of `%s`; not reported separately" % row["detector"]
    if kind == "dns":
        return "%d of %d DNS-tunnel capture(s)" % (facts["dns_detected"], facts["dns_captures"])
    count = facts["fired"].get(kind, 0)
    return "%d of %d labelled endpoint(s)" % (count, facts["endpoints"])


def held_out_sentence(row: dict, facts: dict) -> str:
    held = (facts.get("held_out") or {}).get(
        {"beacon": "beacons", "session": "sessions", "dns": "dns"}.get(DETECTOR_KINDS.get(row["detector"], ""), ""))
    if not held:
        return "-"
    return "recall %.3f, precision %.3f over %d leave-one-capture-out fold(s)" % (
        held["recall"], held["precision"], held["folds"])


def validate(mapping: dict) -> list[str]:
    problems = []
    for index, row in enumerate(mapping["rows"]):
        where = "row %d (%s)" % (index + 1, row.get("technique"))
        if not TECHNIQUE.match(row.get("technique", "")):
            problems.append("%s: not an ATT&CK technique id" % where)
        if row.get("claim") not in ("covered", "partial", "none"):
            problems.append("%s: claim must be covered, partial or none" % where)
        if row.get("claim") == "none":
            if row.get("detector") or row.get("evidence"):
                problems.append("%s: a gap must not cite a detector" % where)
            if not row.get("detail"):
                problems.append("%s: a gap must say what it would take" % where)
            continue
        if row.get("detector") not in DETECTOR_KINDS:
            problems.append("%s: detector %r is not one of %s"
                            % (where, row.get("detector"), sorted(DETECTOR_KINDS)))
        reason = cited_function_exists(row.get("evidence") or "")
        if reason:
            problems.append("%s: %s" % (where, reason))
        if not row.get("detail"):
            problems.append("%s: a covered row must say what the detector measures" % where)
    return problems


def render(mapping: dict, facts: dict) -> str:
    covered = [r for r in mapping["rows"] if r["claim"] == "covered"]
    partial = [r for r in mapping["rows"] if r["claim"] == "partial"]
    gaps = [r for r in mapping["rows"] if r["claim"] == "none"]
    lines = []
    add = lines.append
    add("# BeaconHunter: ATT&CK coverage matrix")
    add("")
    add("Generated by `scripts/build_attack_matrix.py` from `docs/attack-mapping.json`,")
    add("`results/eval.json` and `results/holdout.json`. Do not edit by hand: `--check`")
    add("fails in CI when this page and the repository disagree.")
    add("")
    add("## How to read this")
    add("")
    add("**Covered** means a detector in this repository produces that signal, and the")
    add("row names the function that does. The firing column is measured on the 18")
    add("labelled endpoints in `results/eval.json` - a technique whose detector never")
    add("fired there is visible as such, which is the point of printing the column.")
    add("")
    add("**Partial** means the tool sees part of the technique and cannot speak to the")
    add("rest, and the row says which part. **Not covered** rows are the honest half of")
    add("the table: techniques a packet capture could in principle speak to and this")
    add("tool does not, with what it would take.")
    add("")
    add("Held-out numbers are leave-one-capture-out: each capture scored by detectors")
    add("whose thresholds were fitted on the other 17, from `results/holdout.json`.")
    add("")
    add("**Out of scope:** anything host-side - process execution, credential access,")
    add("persistence, lateral movement inside a host. This tool reads packets, and a")
    add("technique that leaves no network trace is not a gap in it.")
    add("")

    for title, rows, note in (
        ("Covered: %d row(s) across %d technique(s)" % (len(covered), len({r["technique"] for r in covered})), covered, None),
        ("Partial: %d row(s)" % len(partial), partial, None),
        ("Not covered: %d technique(s)" % len(gaps), gaps, None),
    ):
        add("## " + title)
        add("")
        if not rows:
            add("None.")
            add("")
            continue
        add("| Technique | Name | Detector | What it measures | Fired on the labelled corpus | Held out |")
        add("| --- | --- | --- | --- | --- | --- |")
        for row in rows:
            if row["claim"] == "none":
                add("| %s | %s | - | %s | - | - |"
                    % (row["technique"], row["name"], row["detail"]))
            else:
                add("| %s | %s | `%s` | %s | %s | %s |"
                    % (row["technique"], row["name"], row["detector"], row["detail"],
                       firing_sentence(row, facts), held_out_sentence(row, facts)))
        add("")
    add("## The numbers behind the firing column")
    add("")
    add("| Fact | Value |")
    add("| --- | --- |")
    add("| Labelled endpoints scored | %d |" % facts["endpoints"])
    add("| Malware captures detected | %s of %s |" % (facts["captures"], facts["malware_captures"]))
    add("| Endpoints a beacon fired on | %d |" % facts["fired"].get("beacon", 0))
    add("| Endpoints a session fired on | %d |" % facts["fired"].get("session", 0))
    add("| DNS-tunnel captures | %s of %s |" % (facts["dns_detected"], facts["dns_captures"]))
    add("")
    add("The corpus is attack-only, so these are coverage counts, not precision: the")
    add("precision figures live in `results/eval.json` and in the README, and they are")
    add("computed over the benign traffic in the same captures.")
    add("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true",
                        help="fail when the page is not what this script would write")
    args = parser.parse_args()

    mapping = load(MAPPING)
    problems = validate(mapping)
    if problems:
        for problem in problems:
            print("mapping: %s" % problem, file=sys.stderr)
        return 1
    facts = measured(load(EVAL), load(HOLDOUT) if os.path.exists(HOLDOUT) else None)
    page = render(mapping, facts)

    if args.check:
        try:
            with open(OUT, encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print("docs/ATTACK-MATRIX.md is missing; run scripts/build_attack_matrix.py",
                  file=sys.stderr)
            return 1
        if current != page:
            print("docs/ATTACK-MATRIX.md is stale; run scripts/build_attack_matrix.py",
                  file=sys.stderr)
            return 1
        print("ATTACK-MATRIX.md matches the mapping and the measured results (%d rows)"
              % len(mapping["rows"]))
        return 0

    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(page)
    print("wrote %s (%d rows)" % (os.path.relpath(OUT, ROOT), len(mapping["rows"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
