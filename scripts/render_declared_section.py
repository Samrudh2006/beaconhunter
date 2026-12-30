#!/usr/bin/env python3
"""Write the declared-infrastructure section of the landing page from its measurement.

No number in that section is typed by hand. Every figure comes from results/declared.json,
which scripts/measure_declared.py produces from the committed capture results plus one real
CLI run, and --check fails when the page and the file disagree.

    python3 scripts/render_declared_section.py --write
    python3 scripts/render_declared_section.py --check
"""

import argparse
import html
import json
import os
import sys
import atomic_io  # noqa: E402  (sibling module: writes the target atomically)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
RESULT = os.path.join(ROOT, "results", "declared.json")
START = "<!-- declared:start -->"
END = "<!-- declared:end -->"


def load():
    with open(RESULT, encoding="utf-8") as fh:
        return json.load(fh)


def section(data):
    cli = data["cli"]
    lines = []
    lines.append(START)
    lines.append('  <section id="declared"><div class="rtype">DECLARED</div><div>')
    lines.append("    <h2>Your own infrastructure, annotated and not suppressed</h2>")
    lines.append(
        "    <p>A per-deployment declarations file names the hosts and destinations an operator "
        "knows are theirs. A finding that matches is annotated with who declared it and when, and "
        "nothing else happens: no score moves, no band moves, no row leaves the ranking. The count "
        "is printed twice - once in total, once with the declared findings named separately - so a "
        "reader can always see the whole number, and the declared list travels inside the artefact "
        "rather than staying in the terminal.</p>")
    lines.append(
        '    <p class="declared-numbers">Measured on all %d captures: <b>%d</b> findings annotated, '
        "<b>%d of %d</b> captures with identical flagged counts, <b>%d</b> ranking changes. "
        "Combined precision <b>%.3f</b> and recall <b>%.3f</b>, unchanged.</p>"
        % (data["captures"], data["findings_annotated"],
           data["captures_with_identical_counts"], data["captures"], data["ranking_changes"],
           data["combined_precision"], data["combined_recall"]))
    lines.append('    <pre class="term"><b>$ python -m beaconhunter analyze %s --declared %s</b>'
                 % (html.escape(cli["capture"]), html.escape(cli["declarations_file"])))
    for line in cli["lines"]:
        lines.append(html.escape(line))
    lines.append("<i>the flagged count is printed whole, and the declared findings are named under it "
                 "rather than taken out of it</i></pre>")
    lines.append(
        '    <p class="cta-note" style="font:11px/1.6 var(--mono);color:var(--muted);margin:8px 0 0">'
        "numbers from <code>results/declared.json</code>, written by "
        "<code>scripts/measure_declared.py</code>; the Sigma rule and the STIX indicator carry the "
        "note, and their detection block and pattern are byte-identical with and without it. "
        "This one is a determinism claim, not a timing, so a spread would mean nothing: the "
        "measurement was run %d times and %s, sha256 <code>%s</code>. Every number above that "
        "varies between runs carries a median and a spread instead.</p>"
        % (data["runs"],
           "the two files are byte-identical" if data["identical_across_runs"]
           else "the two runs disagreed",
           data["sha256"][:16]))
    lines.append("  </div></section>")
    lines.append(END)
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    data = load()
    block = section(data)
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()

    if args.write:
        if START in page and END in page:
            head, rest = page.split(START, 1)
            _, tail = rest.split(END, 1)
            page = head + block + tail
        else:
            marker = '  <section id="measured">'
            if marker not in page:
                raise SystemExit("no anchor to place the section before")
            page = page.replace(marker, block + "\n\n" + marker, 1)
        atomic_io.write_text(PAGE, page)
        print("wrote the declared section into docs/index.html")
        return 0

    if START not in page or END not in page:
        print("the declared section is missing from docs/index.html")
        return 1
    current = page.split(START, 1)[1].split(END, 1)[0]
    if START + current + END != block:
        print("the declared section is stale: run scripts/render_declared_section.py --write")
        return 1
    print("declared section matches results/declared.json (%d captures, %d findings annotated)"
          % (data["captures"], data["findings_annotated"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
