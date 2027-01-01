"""Every claim in COMPARISON.md's per-capture table, checked against the results.

The table is the most quotable part of the comparison and the easiest to leave
behind: it was written by hand from a run of the RITA port, and when the session
detector later started catching a capture the table still called it a miss. Nobody
noticed, because nothing recomputed it. This recomputes it.

Rules, in the order the file is read:

- every row names its captures in an HTML comment (`<!-- captures: id, id -->`), so a
  row cannot drift onto a capture the data no longer says that about;
- an address in a cell must be a labelled C2 that tool actually matched on that
  capture, and the word "missed" is only allowed when that tool matched none;
- every capture where exactly one of the two tools matched a labelled C2 has to
  appear in some row. A disagreement left out of the table is the same lie as one
  written wrongly.

The convention that makes the address check work: an address in backticks inside a
cell is a claim that this tool matched it as a labelled C2. A false positive quoted in
prose - the Matanbuchus row does this - is written without backticks, because it is
the opposite claim.

What this does not check: the "why" column. It is prose about mechanism, and no
result file can confirm it; it is written by hand and reviewed by reading.
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "COMPARISON.md")
START = "Per capture, where the two disagree"
ANNOTATION = re.compile(r"<!--\s*captures:\s*([^>]*?)\s*-->")
ADDRESS = re.compile(r"`(\d{1,3}(?:\.\d{1,3}){3})`")
BEACON_THRESHOLD = 55.0
SESSION_THRESHOLD = 50.0


def load(path):
    with open(os.path.join(ROOT, path)) as fh:
        return json.load(fh)


def beacon_hunter_hits(eval_capture: dict) -> set:
    """Labelled C2s BeaconHunter matched at the published thresholds."""
    hits = {b["server"] for b in eval_capture.get("beacons", [])
            if b.get("score", 0) >= BEACON_THRESHOLD and b.get("is_c2")}
    hits |= {s["server"] for s in eval_capture.get("sessions", [])
             if s.get("score", 0) >= SESSION_THRESHOLD and s.get("is_c2")}
    return hits


def beacon_hunter_findings(eval_capture: dict) -> int:
    return (sum(1 for b in eval_capture.get("beacons", []) if b.get("score", 0) >= BEACON_THRESHOLD)
            + sum(1 for s in eval_capture.get("sessions", []) if s.get("score", 0) >= SESSION_THRESHOLD))


def rows():
    with open(DOC) as fh:
        text = fh.read()
    lines = text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if START in line)
    except StopIteration:
        raise SystemExit("COMPARISON.md: the per-capture table is gone; this guard has nothing to check")
    out = []
    for line in lines[start:]:
        if not line.startswith("|"):
            if out:
                break
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 3 or set(line.replace("|", "").strip()) <= set("-: "):
            continue
        if cells[0].lower().startswith("capture"):
            continue
        out.append(cells)
    return out


SUMMARY_START = "One row is measured"


def summary_rows():
    """The headline table: what was run, and what could not be run here."""
    with open(DOC) as fh:
        lines = fh.read().splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if SUMMARY_START in line)
    except StopIteration:
        raise SystemExit("COMPARISON.md: the headline table is gone; this guard has nothing "
                         "to check about the RITA binary")
    out = []
    for line in lines[start:]:
        if START in line:
            break
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if set(line.replace("|", "").strip()) <= set("-: "):
            continue
        if cells[0].lower().startswith("what was run"):
            continue
        out.append(cells)
    return out


def check_summary(problems):
    """The headline table has to be one measured column plus a stated gap.

    A two-column table with a number beside each reads as a head-to-head, and the
    RITA number in that shape would be a port's arithmetic standing where the
    binary's result belongs. So: the binary's row says it was not run here and
    carries no figures, the port row names the commit it was ported from, the
    BeaconHunter row is checked against results/eval.json, and the document has to
    say the commands are unverified rather than print them as a recipe.
    """
    rows_ = summary_rows()
    binary = next((r for r in rows_ if "rita v5 binary" in r[0].lower()), None)
    port = next((r for r in rows_ if "port" in r[0].lower()), None)
    ours = next((r for r in rows_ if r[0].replace("*", "").lower().startswith("beaconhunter")),
                None)

    if binary is None:
        problems.append("the headline table has no row for the RITA binary, so the gap it "
                        "leaves is invisible")
    else:
        if "not run in this environment" not in " ".join(binary).lower():
            problems.append("the RITA binary row does not say it was not run in this "
                            "environment")
        numbers = [cell for cell in binary[2:] if re.search(r"\d", cell)]
        if numbers:
            problems.append("the RITA binary row carries figures (%s) for a run that did not "
                            "happen" % ", ".join(numbers))

    if port is None:
        problems.append("the headline table has no row for the RITA port")
    else:
        if "port" not in port[0].lower():
            problems.append("the RITA row does not say it is a port")
        if "bf1a126" not in " ".join(port):
            problems.append("the RITA port row does not name the commit it was ported from")

    if ours is None:
        problems.append("the headline table has no BeaconHunter row")
    else:
        combined = load("results/eval.json")["combined"]
        expected = ["%d / %d" % (combined["tp"], combined["endpoints_total"]),
                    "%d / %d" % (combined["captures_detected"], combined["malware_captures"]),
                    "%.3f" % combined["precision"], "%.3f" % combined["recall"]]
        cells = [cell.replace("*", "") for cell in ours[1:]]
        for want in expected:
            if want not in cells:
                problems.append("the BeaconHunter row does not state %s, which results/eval.json "
                                "says" % want)

    with open(DOC) as fh:
        text = fh.read()
    if "Running RITA yourself" not in text:
        problems.append("the document has no section saying how to run RITA, so the gap is "
                        "stated without a way to close it")
    elif "rita import" not in text:
        problems.append("the 'Running RITA yourself' section does not contain the import "
                        "command a reader needs")
    if "unverified" not in text.lower():
        problems.append("the document prints commands it cannot have run here without saying "
                        "they are unverified")


def main() -> int:
    evaluation = {c["id"]: c for c in load("results/eval.json")["captures"]}
    rita = {c["id"]: c for c in load("comparison/results.json")["captures"]}
    problems = []
    covered = set()
    checked = 0

    check_summary(problems)

    for cells in rows():
        first, rita_cell, bh_cell = cells[0], cells[1], cells[2]
        found = ANNOTATION.search(" ".join(cells))
        if not found:
            problems.append("row %r names no captures; add <!-- captures: id, id -->" % first[:48])
            continue
        ids = [name.strip() for name in found.group(1).split(",") if name.strip()]
        for capture in ids:
            if capture not in evaluation or capture not in rita:
                problems.append("row %r names %s, which is not in the results" % (first[:40], capture))
                continue
            covered.add(capture)
            checked += 1
            bh = beacon_hunter_hits(evaluation[capture])
            rita_matched = set(rita[capture].get("c2_matched") or [])
            for address in ADDRESS.findall(rita_cell):
                if address not in rita_matched:
                    problems.append("%s: the RITA cell claims %s, the port matched %s"
                                    % (capture, address, sorted(rita_matched) or "nothing"))
            for address in ADDRESS.findall(bh_cell):
                if address not in bh:
                    problems.append("%s: the BeaconHunter cell claims %s, it matched %s"
                                    % (capture, address, sorted(bh) or "nothing"))
            if "missed" in rita_cell.lower() and rita_matched:
                problems.append("%s: the table says RITA missed it; the port matched %s"
                                % (capture, sorted(rita_matched)))
            if "missed" in bh_cell.lower() and bh:
                problems.append("%s: the table says BeaconHunter missed it; it matched %s"
                                % (capture, sorted(bh)))

    # Completeness: a capture where exactly one tool matched a labelled C2 belongs in
    # the table. Silent omissions were how the wrong row survived.
    for capture, eval_capture in evaluation.items():
        if capture not in rita:
            continue
        bh = bool(beacon_hunter_hits(eval_capture))
        rita_hit = bool(rita[capture].get("c2_matched"))
        if eval_capture.get("kind") == "malware" and bh != rita_hit and capture not in covered:
            problems.append("%s: one tool matched a labelled C2 and the other did not, and no row says so"
                            % capture)

    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("comparison table: %d captures checked across %d rows, every address and verdict "
          "matches; the headline table is one measured column plus a stated gap (%d row(s))"
          % (checked, len(rows()), len(summary_rows())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
