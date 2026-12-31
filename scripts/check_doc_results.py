"""A result file may not disagree with the document that quotes it.

The failure this exists for: a commit updated docs/DEVELOPMENT.md's detector rows
to the re-measured 0/0, 0/0 and 3/3 and described the re-run baseline in its
message, but only four of the six result files were staged. For one commit the
document said 3/3 while results/detectors.json still said 1/1 and 2/2, and every
existing guard passed - the page and the README are checked against the results,
the other documents were not checked against anything.

So this walks the documents that quote a result file and requires the figure the
file holds to appear in the document, in both directions: a document that still
quotes an old number fails, and so does a result file that has moved on without
the document. Every expected string is derived from the result file, never typed
here, so the check cannot drift with the corpus.

    python3 scripts/check_doc_results.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def text(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _num(value) -> str:
    """How a figure is written in prose: 3 not 3.0, 0.476 not 0.4760."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return ("%g" % value) if isinstance(value, float) else str(value)


def claims() -> list[tuple[str, str, list[str]]]:
    """(result file, document, strings the document must contain)."""
    out: list[tuple[str, str, list[str]]] = []

    det = load("results/detectors.json")
    # The document names each spec in prose, so the rows are matched by their
    # figures rather than by the spec id.
    strings = ["run over all %d captures" % det.get("captures", 0)]
    for spec in det.get("specs", []):
        strings.append("| %s | %s |" % (_num(spec.get("matches", 0)),
                                        _num(spec.get("captures_hit", 0))))
    out.append(("results/detectors.json", "docs/DEVELOPMENT.md", strings))

    exp = load("results/export.json")
    out.append(("results/export.json", "docs/DEVELOPMENT.md", [
        "flagged findings exported from %d captures | %s" % (
            exp.get("captures", 0), _num(exp.get("findings_exported", 0))),
        "passed both validators | %s" % _num(exp.get("findings_valid", 0)),
    ]))

    base = load("results/baseline.json")
    g, b = base.get("global", {}), base.get("baseline", {})
    out.append(("results/baseline.json", "docs/DEVELOPMENT.md", [
        "| corpus-wide line (published) | %s | %s | %s | %s |" % (
            _num(g.get("tp", 0)), _num(g.get("fp", 0)),
            "%.3f" % g.get("precision", 0), "%.3f" % g.get("recall", 0)),
        "| per-host line | %s | %s | %s | %s |" % (
            _num(b.get("tp", 0)), _num(b.get("fp", 0)),
            "%.3f" % b.get("precision", 0), "%.3f" % b.get("recall", 0)),
        "%d captures" % base.get("captures_measured", 0),
    ]))

    live = load("results/live.json")
    out.append(("results/live.json", "docs/DEVELOPMENT.md", [
        "%d captures replayed through the live" % live.get("captures_measured", 0),
        "the two agree on the endpoint set for %s of them" % _num(
            (live.get("parity") or {}).get("captures_with_identical_endpoint_sets", 0)),
    ]))

    decl = load("results/declared.json")
    out.append(("results/declared.json", "docs/facts.html", [
        "%s findings annotated, %d of %d captures with identical flagged counts, %d ranking changes"
        % (_num(decl.get("findings_annotated", 0)), decl.get("captures_with_identical_counts", 0),
           decl.get("captures", 0), decl.get("ranking_changes", 0)),
    ]))

    # The digest the landing page publishes as its determinism evidence, against the file that
    # states it. The page carried a 16-character digest nothing compared to the file, and the
    # file's own digest was over a date as well, so it went stale at midnight either way.
    out.append(("results/declared.json", "docs/index.html", [
        "sha256 <code>%s</code>" % decl.get("sha256", "")[:16],
    ]))

    gate = load("results/telemetry_gate.json")
    gated = gate.get("gated", {})
    out.append(("results/telemetry_gate.json", "docs/FALSE-POSITIVES.md", [
        "| with the telemetry gate | %s | %s | %s | %.3f | %.3f |" % (
            _num(gated.get("tp", 0)), _num(gated.get("fp", 0)), _num(gated.get("fn", 0)),
            gated.get("precision", 0), gated.get("recall", 0)),
    ]))

    prof = load("results/profile.json")
    sh = prof["share"]
    out.append(("results/profile.json", "README.md", [
        "over the same %d captures and %d packets" % (prof["captures"], prof["packets"]),
        "decoding packets is %.1f%% of the run, the flow table %.1f%%, reading records %.1f%% and the detectors %.1f%%"
        % (sh["decode"] * 100, sh["flows"] * 100, sh["read"] * 100, sh["scoring"] * 100),
    ]))

    need = load("results/rarity_need.json")
    out.append(("results/rarity_need.json", "README.md", [
        "with the table absent, %d of %d captures change a score" % (need["needing_the_list"],
                                                                   need["captures"]),
    ]))

    quic = load("results/quic.json")["totals"]
    out.append(("results/quic.json", "README.md", [
        "%d QUIC version 1 flows" % quic.get("flows", 0),
        "%d of the %d captures" % (quic.get("captures", 0), quic.get("captures_in_corpus", 0)),
    ]))
    return out


def main() -> int:
    problems = []
    checked = 0
    for result_file, document, strings in claims():
        body = text(document)
        for want in strings:
            checked += 1
            if want not in body:
                problems.append("%s does not carry %r from %s" % (document, want, result_file))
    if problems:
        for line in problems:
            print("drift: %s" % line)
        print("the documents and the result files disagree; re-run the measurement, then "
              "update the document to what it produced")
        return 1
    print("documents match their result files (%d figures checked)" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
