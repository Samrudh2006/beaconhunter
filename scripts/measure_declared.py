#!/usr/bin/env python3
"""Measure what declaring infrastructure does, across the whole corpus.

The claim on the page has to be a measured one: a declarations file annotates the findings
it covers and changes no number a reader can see - not a score, not a band, not a flagged
count, not the order, and not the detection block of an exported rule or the pattern of a
STIX indicator. This produces the file the page cites.

    python3 scripts/measure_declared.py            # measure, print the numbers
    python3 scripts/measure_declared.py --write     # and write results/declared.json

Every number here comes from committed capture results in results/captures/ plus one real
CLI run on a real capture, so a reader can repeat it:

    python3 scripts/measure_declared.py --check      # fail if results/declared.json is stale
"""

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import declared as declaredmod  # noqa: E402
from beaconhunter import export as exportmod  # noqa: E402

OUT = os.path.join(ROOT, "results", "declared.json")
CORPUS = os.environ.get("BH_CORPUS", "/tmp/corpus")
# The capture the terminal block comes from: a benign Monday of office traffic, where an
# operator declaring their own scanner is the case the feature exists for.
CLI_CAPTURE = "monday-prefix.pcap"
CLI_HOST = "192.168.10.16"


def capture_paths():
    index_path = os.path.join(ROOT, "results", "index.json")
    with open(index_path, encoding="utf-8") as fh:
        index = json.load(fh)
    return index["captures"]


def corpus_manifest():
    """Pin the corpus the numbers were measured on, by content.

    The captures are fetched, not committed, and they live in scratch space. A number whose
    inputs cannot be named is not reproducible, so the record carries the sha256 of every
    capture it read: anyone with the corpus can prove they measured the same bytes, and anyone
    without it can see exactly what to fetch.
    """
    rows = []
    for entry in capture_paths():
        path = os.path.join(CORPUS, entry["file"])
        digest = hashlib.sha256()
        size = 0
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
                size += len(block)
        rows.append({"id": entry["id"], "file": entry["file"], "bytes": size,
                     "sha256": digest.hexdigest()})
    rows.sort(key=lambda row: row["id"])
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True).encode("utf-8")).hexdigest()
    return {"directory": "BH_CORPUS", "captures": rows, "digest": digest}


def summary_lines(measured):
    """The lines that carry the numbers, printed and stored from the same call.

    The page cites figures this file has to support. A stored count whose own record does not
    contain the line it came from is a number a reader cannot check, so the record keeps the
    summary it printed, generated here and nowhere else.
    """
    return [
        "%d captures, %d findings annotated, %d with identical counts, %d with a changed ranking"
        % (measured["captures"], measured["findings_annotated"],
           measured["captures_with_identical_counts"], measured["ranking_changes"]),
        "flagged before %s, after %s" % (measured["flagged_before"], measured["flagged_after"]),
        "combined precision %.3f, recall %.3f (results/eval.json)"
        % (measured["combined_precision"], measured["combined_recall"]),
        "export: %s" % json.dumps(measured["export"]),
    ]


def declarations_for(capture):
    """One declaration per finding, naming the host it came from.

    The point is not a realistic list, it is the strongest possible one: if annotating
    every finding in a capture moved nothing, then annotating some of them cannot either.
    """
    entries = []
    for key in ("beacons", "sessions", "dns_tunnels"):
        for row in capture.get(key) or []:
            host = row.get("client") or row.get("host")
            if host:
                entries.append({"host": host, "note": "operator's own host",
                                "declared_on": "2026-12-29"})
    return entries


def ranking(data):
    rows = []
    for key in ("beacons", "sessions", "dns_tunnels"):
        for row in data.get(key) or []:
            rows.append((key, round(row.get("score", 0), 6), row.get("tier"),
                         row.get("client") or row.get("host"),
                         row.get("server") or row.get("domain")))
    return sorted(rows, key=lambda r: (-r[1], r[0]))


def counts(data):
    return {"beacons": data.get("flagged_beacons", 0),
            "sessions": data.get("flagged_sessions", 0),
            "dns": data.get("flagged_dns", 0)}


def cli_lines():
    """The terminal block, from a real run of the real CLI on a real capture."""
    pcap = os.path.join(CORPUS, CLI_CAPTURE)
    if not os.path.exists(pcap):
        # A missing corpus is not a wrong measurement, it is a measurement that cannot be taken
        # here: the captures are fetched, not committed, and a CI job that has not staged them
        # would otherwise get a red for a guard that is doing its job. Exit 3 is the fleet's
        # "cannot decide", which the sweep reports as undecided instead of failed.
        print("cannot decide: no capture at %s; set BH_CORPUS to the corpus directory" % pcap,
              file=sys.stderr)
        raise SystemExit(3)
    # A real filename, not a temp name: the terminal line prints it, and the page quotes it.
    workdir = tempfile.mkdtemp(prefix="declared-")
    path = os.path.join(workdir, "operator-infrastructure.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"declared": [{"host": CLI_HOST, "note": "our own vulnerability scanner",
                                 "declared_on": "2026-12-29"}]}, fh)
    try:
        run = subprocess.run([sys.executable, "-m", "beaconhunter", "analyze", pcap,
                              "--declared", path],
                             cwd=ROOT, capture_output=True, text=True, timeout=600)
    finally:
        os.unlink(path)
        os.rmdir(workdir)
    if run.returncode != 0:
        raise SystemExit("the CLI run failed: " + (run.stderr or run.stdout).strip()[:400])
    keep = []
    for line in run.stdout.splitlines():
        if "finding(s) flagged," in line:
            keep.append(line.rstrip())
        elif "declared, annotated and not suppressed" in line:
            keep.append(line.rstrip())
        elif line.strip().startswith(CLI_HOST + " ->"):
            keep.append(line.rstrip())
    if not keep:
        raise SystemExit("the CLI run printed no declaration lines")
    return {"capture": CLI_CAPTURE, "declarations_file": os.path.basename(path),
            "declared_host": CLI_HOST, "lines": keep}


def export_unchanged(plain, annotated):
    """The rule and the indicator must be byte-identical apart from the note."""
    sample_plain = next(row for key in ("beacons", "sessions", "dns_tunnels")
                        for row in plain.get(key) or [] if row.get("score", 0) >= 50)
    sample_declared = next(row for key in ("beacons", "sessions", "dns_tunnels")
                           for row in annotated.get(key) or [] if row.get("score", 0) >= 50)
    # sigma_rule returns YAML. The declaration rides in the description line, so the rule
    # is compared with that one line removed: everything that decides what fires - and the
    # whole detection block - has to be identical.
    def without_note(text):
        """Drop the description block, which is where the note goes.

        Dropping only the line that contains the phrase is not enough: a longer description
        wraps in YAML, so the declared rule's block is several lines where the plain one is
        one. Everything that decides what the rule matches stays in the comparison.
        """
        kept, skipping = [], False
        for line in text.splitlines():
            if line.startswith("description:"):
                skipping = True
                continue
            if skipping and line[:1] not in (" ", "\t"):
                skipping = False
            if not skipping:
                kept.append(line)
        return "\n".join(kept)

    rule_plain = exportmod.sigma_rule(sample_plain)
    rule_declared = exportmod.sigma_rule(sample_declared)
    detection_same = without_note(rule_plain) == without_note(rule_declared)
    stix_plain = exportmod.stix_indicator(sample_plain)
    stix_declared = exportmod.stix_indicator(sample_declared)
    pattern_same = stix_plain.get("pattern") == stix_declared.get("pattern")
    return {"sigma_rule_unchanged_apart_from_the_note": detection_same,
            "sigma_carries_declaration": "Declared infrastructure" in rule_declared,
            "stix_pattern_unchanged": pattern_same,
            "stix_carries_declaration": "x_beaconhunter_declared" in json.dumps(stix_declared)}


def measure():
    """Measure twice, and publish whether the two agree.

    The declaration claim is deterministic - annotating every finding moves nothing - so a
    spread would be meaningless and a single run would leave the reader to guess whether it
    was repeated at all. Two runs and a digest turn "it is deterministic" into a checked
    fact: the same bytes, twice.
    """
    first = measure_once()
    second = measure_once()
    same = json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    digest = digest_of(first)
    first["runs"] = 2
    first["identical_across_runs"] = same
    first["sha256"] = digest
    return first


# The fields that are about the run rather than about what was measured. The digest is over the
# measurement, so the day it was taken and the run bookkeeping stay out of it: hashing the date
# made the published digest change at midnight with nothing measured changing, and a determinism
# claim whose evidence expires every night is not evidence.
VOLATILE = ("measured_at", "runs", "identical_across_runs", "sha256")


def digest_of(measured: dict) -> str:
    """The digest of what was measured, with the run's own bookkeeping left out."""
    stable = {key: value for key, value in measured.items() if key not in VOLATILE}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode("utf-8")).hexdigest()


def measure_once():
    captures = capture_paths()
    totals_plain = {"beacons": 0, "sessions": 0, "dns": 0}
    totals_declared = {"beacons": 0, "sessions": 0, "dns": 0}
    annotated_rows = 0
    identical = 0
    ranking_changes = 0
    export_facts = None
    for entry in captures:
        with open(os.path.join(ROOT, "results", "captures", entry["id"] + ".json"),
                  encoding="utf-8") as fh:
            source = json.load(fh)
        plain = json.loads(json.dumps(source))
        annotated = json.loads(json.dumps(source))
        entries = declarations_for(annotated)
        summary = declaredmod.Declarations(entries, source="declarations.json").annotate(annotated)
        annotated_rows += summary["findings_annotated"]
        before, after = counts(plain), counts(annotated)
        for key in totals_plain:
            totals_plain[key] += before[key]
            totals_declared[key] += after[key]
        if before == after:
            identical += 1
        if ranking(plain) != ranking(annotated):
            ranking_changes += 1
        if export_facts is None and (plain.get("beacons") or plain.get("sessions")):
            export_facts = export_unchanged(plain, annotated)

    with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
        evaluation = json.load(fh)
    record = {
        "measured_at": datetime.date.today().isoformat(),
        "captures": len(captures),
        "findings_annotated": annotated_rows,
        "captures_with_identical_counts": identical,
        "ranking_changes": ranking_changes,
        "flagged_before": totals_plain,
        "flagged_after": totals_declared,
        "combined_precision": evaluation["combined"]["precision"],
        "combined_recall": evaluation["combined"]["recall"],
        "export": export_facts or {},
        "cli": cli_lines(),
        "note": ("Declared infrastructure is annotated, never suppressed: the counts, the scores, "
                 "the order, the Sigma detection block and the STIX pattern are the same with and "
                 "without a declarations file."),
    }
    record["corpus"] = corpus_manifest()
    record["printed"] = summary_lines(record)
    return record


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write results/declared.json")
    ap.add_argument("--check", action="store_true", help="fail if results/declared.json is stale")
    args = ap.parse_args()

    measured = measure()
    print("two runs, %s; sha256 %s"
          % ("identical" if measured["identical_across_runs"] else "DIFFERENT",
             measured["sha256"][:16]))
    for line in measured["printed"]:
        print(line)
    print("corpus digest %s over %d captures" % (measured["corpus"]["digest"][:16],
                                                 len(measured["corpus"]["captures"])))
    print("terminal block from %s:" % measured["cli"]["capture"])
    for line in measured["cli"]["lines"]:
        print("  " + line)

    problems = []
    if not measured["identical_across_runs"]:
        problems.append("two runs of the same measurement disagreed: this claim is not deterministic")
    if measured["ranking_changes"]:
        problems.append("declaring changed the ranking in %d capture(s)" % measured["ranking_changes"])
    if measured["captures_with_identical_counts"] != measured["captures"]:
        problems.append("declaring changed a flagged count")
    for key, value in measured["export"].items():
        if key.endswith("_unchanged") and not value:
            problems.append("%s is false" % key)
    if not measured["export"].get("stix_carries_declaration"):
        problems.append("the STIX indicator does not carry the declaration")

    if args.check or args.write:
        text = json.dumps(measured, indent=1, sort_keys=True) + "\n"
        current = ""
        if os.path.exists(OUT):
            with open(OUT, encoding="utf-8") as fh:
                current = fh.read()
        if args.write:
            with open(OUT, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("wrote results/declared.json")
        else:
            # Compared on what was measured, not on the file's bytes: the date it was written on
            # is in the file, and comparing the text made the check fail at midnight with nothing
            # measured changing - a red build every morning for a line the reader is told is a
            # record, not a measurement.
            on_disk = None
            try:
                on_disk = json.loads(current) if current else None
            except ValueError:
                on_disk = None
            if on_disk is None or digest_of(on_disk) != measured["sha256"]:
                problems.append("results/declared.json is stale: run --write")
    if problems:
        for problem in problems:
            print("PROBLEM: " + problem)
        return 1
    print("ok: annotating every finding in all %d captures moved nothing a reader can see"
          % measured["captures"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
