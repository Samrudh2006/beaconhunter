"""Render the measured table on the landing page from the committed results.

The MEASURED section recited six numbers in two paragraphs. A reader had to hold
them in their head to compare them, and a number typed into prose drifts the first
time a result file changes. This writes the table between the markers in
docs/index.html instead, straight from the files the numbers come from:

    results/eval.json            combined, beacons, sessions, dns, thresholds
    results/holdout.json         the leave-one-out repeat
    comparison/results.json      the RITA v5 port

    python3 scripts/render_eval_table.py           # write
    python3 scripts/render_eval_table.py --check   # fail if the page disagrees

--check compares the table the page carries with the table this script would
write, so a stale row fails the sweep rather than sitting there.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import atomic_io  # noqa: E402  (sibling module: writes the target atomically)

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
START = "<!-- eval-table:start -->"
END = "<!-- eval-table:end -->"


def rows() -> list[dict]:
    ev = json.loads((ROOT / "results" / "eval.json").read_text())
    ho = json.loads((ROOT / "results" / "holdout.json").read_text())
    cmp_ = json.loads((ROOT / "comparison" / "results.json").read_text())

    beacon = [t for t in ev["thresholds"] if t["threshold"] == ev["combined"]["threshold"]]
    beacon = beacon[0] if beacon else None
    sess = ev["sessions"]
    dns = ev["dns"]
    comb = ev["combined"]
    held = ho["held_out_combined"]

    out = []
    if beacon:
        out.append({
            "what": "Beacon detector alone",
            "cut": "%d" % beacon["threshold"],
            "hit": "%d of %d endpoints" % (beacon["endpoints_matched"], beacon["endpoints_total"]),
            "flags": "%d true, %d false" % (beacon["tp"], beacon["fp"]),
            "precision": "%.3f" % beacon["precision"],
            "recall": "%.3f" % beacon["recall"],
        })
    out.append({
        "what": "Sustained sessions alone",
        "cut": "%d" % sess["threshold"],
        "hit": "%d of %d endpoints" % (sess["endpoints_matched"], sess["endpoints_total"]),
        "flags": "%d true, %d false" % (sess["tp"], sess["fp"]),
        "precision": "%.3f" % sess["precision"],
        "recall": "%.3f" % sess["recall"],
    })
    out.append({
        "what": "DNS tunnelling",
        "cut": "%d" % dns["cutoff"],
        "hit": "%d of %d capture" % (dns["detected"], dns["captures"]),
        "flags": "%d benign flagged" % dns["benign_false_positives"],
        "precision": "n/a",
        "recall": "%.3f" % (dns["detected"] / dns["captures"]),
    })
    out.append({
        "what": "Combined, shipped cutoffs",
        "cut": "%d + %d" % (comb["threshold"], sess["threshold"]),
        "hit": "%d of %d endpoints" % (comb["endpoints_matched"], comb["endpoints_total"]),
        "flags": "%d true, %d false, %d missed" % (comb["tp"], comb["fp"], comb["fn"]),
        "precision": "%.3f" % comb["precision"],
        "recall": "%.3f" % comb["recall"],
    })
    out.append({
        "what": "Combined, cutoff chosen on the other 23",
        "cut": "%d folds" % held["folds"],
        "hit": "%d of %d endpoints" % (comb["endpoints_matched"], comb["endpoints_total"]),
        "flags": "%d true, %d false, %d missed" % (held["tp"], held["fp"], held["fn"]),
        "precision": "%.3f" % held["precision"],
        "recall": "%.3f" % held["recall"],
    })
    out.append({
        "what": "RITA v5 scoring, ported",
        "cut": "%d" % cmp_["threshold"],
        "hit": "%d of %d endpoints" % (cmp_["endpoints_matched"], cmp_["endpoints_total"]),
        "flags": "%d false" % cmp_["false_positives"],
        "precision": "%.3f" % cmp_["precision"],
        "recall": "%.3f" % cmp_["recall"],
    })
    return out


def table() -> str:
    body = "\n".join(
        "      <tr><th scope=\"row\">%s</th>"
        "<td data-label=\"cutoff\">%s</td><td data-label=\"endpoints found\">%s</td>"
        "<td data-label=\"flags\">%s</td><td data-label=\"precision\">%s</td>"
        "<td data-label=\"recall\">%s</td></tr>"
        % (r["what"], r["cut"], r["hit"], r["flags"], r["precision"], r["recall"]) for r in rows()
    )
    return (START + "\n    <table class=\"cut\">\n"
            "      <caption>results/eval.json, results/holdout.json and comparison/results.json</caption>\n"
            "      <thead><tr><th scope=\"col\">scored alone</th><th scope=\"col\">cutoff</th>"
            "<th scope=\"col\">endpoints found</th><th scope=\"col\">flags</th>"
            "<th scope=\"col\">precision</th><th scope=\"col\">recall</th></tr></thead>\n"
            "      <tbody>\n" + body + "\n      </tbody>\n    </table>\n    " + END)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    page = PAGE.read_text()
    want = table()
    if args.check:
        m = re.search(re.escape(START) + r".*?" + re.escape(END), page, re.S)
        if not m:
            print("STALE: docs/index.html carries no measured table")
            return 1
        if m.group(0).strip() != want.strip():
            print("STALE: the measured table on the page is not the one the result files give")
            return 1
        print("measured table: %d rows, matches results/eval.json + holdout.json + comparison/results.json" % len(rows()))
        return 0
    if START in page:
        page = re.sub(re.escape(START) + r".*?" + re.escape(END), lambda _m: want, page, flags=re.S)
    else:
        page = page.replace('<section id="measured">', '<section id="measured">', 1)
        print("no markers in the page; add %s where the table belongs" % START)
        return 1
    atomic_io.write_text(PAGE, page)
    print("measured table written: %d rows" % len(rows()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
