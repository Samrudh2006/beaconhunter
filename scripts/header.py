#!/usr/bin/env python3
"""Draw the README header image from the result files, so its numbers cannot drift.

The header is the first thing anyone sees of this project, and it states three
measurements: precision and recall on the held-out captures, the megabytes put
through the engine and how long it took, and how many malware captures were
detected. Those are exactly the numbers that move when the corpus or the engine
changes, and until now they were typed into the SVG by hand while every other
surface read them from results/. The image said precision 0.618 for as long as
the committed eval said 0.656: a reader with images on saw one number in the
banner and a different one in the table directly under it.

So the image is generated now. This script reads results/eval.json and
results/bench.json and writes docs/img/beaconhunter-header.svg;
scripts/check_header.py regenerates it in memory and fails if the committed file
differs by one byte, which catches both a stale figure and a hand edit.

    python3 scripts/header.py            # write the header
    python3 scripts/header.py --check    # exit non-zero if it is out of date
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "img", "beaconhunter-header.svg")

W, H = 940, 240

# One palette, the same cobalt the pages use. Written here rather than in the SVG
# so a recolour is one edit in one place, like the numbers.
GROUND = "#eef3fb"
INK = "#0b1a2b"
ACCENT = "#1d4ed8"
RULE = "#cfdcee"
MUTED = "#55677e"
CARD = "#ffffff"
SANS = "'Archivo',system-ui,-apple-system,'Segoe UI',sans-serif"
MONO = "'JetBrains Mono',ui-monospace,Menlo,monospace"


def figures() -> dict:
    """The three claims the header makes, each read from the file that owns it."""
    with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
        combined = json.load(fh)["combined"]
    with open(os.path.join(ROOT, "results", "bench.json"), encoding="utf-8") as fh:
        totals = json.load(fh)["totals"]

    # Read the stored figures. This used to recompute precision as tp/(tp+fp), which was the same
    # number until the ambiguous class arrived: with ambiguous flows held separately, tp/(tp+fp)
    # is 1.000 on the benign-asserted denominator while the published strict precision is 0.913,
    # so the image and the page disagreed. A derived figure comes from its field.
    tp, fp, fn = combined["tp"], combined["fp"], combined["fn"]
    return {
        "precision": "%.3f" % combined["precision"],
        "recall": "%.3f" % combined["recall"],
        "megabytes": "{:,.1f}".format(totals["megabytes"]),
        "seconds": "%g" % totals["seconds"],
        "rate": "%.1f" % totals["megabytes_per_second"],
        # The note under the capture count is derived: it said ONE IS MISSED for as long as a
        # capture was missed, and would have kept saying it after the slow-beat rule closed the
        # last one. A picture that states a count and contradicts it in the next line is the
        # failure this file exists to prevent.
        "missed_note": (
            "NONE IS MISSED" if not (combined["malware_captures"] - combined["captures_detected"])
            else "%d %s MISSED" % (
                combined["malware_captures"] - combined["captures_detected"],
                "IS" if combined["malware_captures"] - combined["captures_detected"] == 1 else "ARE")),
        "detected": combined["captures_detected"],
        "malware": combined["malware_captures"],
    }


def render(values: dict | None = None) -> str:
    v = values or figures()
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="BeaconHunter: precision {v["precision"]} and recall {v["recall"]} on held-out captures, {v["megabytes"]} MB through the engine in {v["seconds"]} s, {v["detected"]} of {v["malware"]} malware captures detected">
  <rect width="{W}" height="{H}" fill="{GROUND}"/>
  <rect x="0" y="0" width="{W}" height="3" fill="{ACCENT}"/>
  <text x="40" y="58" fill="{INK}" font-size="34" font-weight="700" letter-spacing="-1" font-family="{SANS}">BeaconHunter</text>
  <text x="40" y="82" fill="{MUTED}" font-size="13.5" font-family="{SANS}">C2 beacon, session, DNS-tunnel and JA3 detection over a capture you already have.</text>
  <g font-family="{MONO}">
        <rect x="40" y="100" width="276" height="104" fill="{CARD}" stroke="{RULE}"/>
    <text x="60" y="152" fill="{INK}" font-size="30" font-weight="700">{v["precision"]} / {v["recall"]}</text>
    <text x="60" y="176" fill="{MUTED}" font-size="11.5" letter-spacing="0.8">PRECISION / RECALL</text>
    <text x="60" y="192" fill="{MUTED}" font-size="11.5" letter-spacing="0.8">HELD-OUT CAPTURES</text>
    <animate attributeName="opacity" from="0" to="1" dur="0.45s" begin="0.15s" fill="freeze"/>
    <rect x="332" y="100" width="276" height="104" fill="{CARD}" stroke="{RULE}"/>
    <text x="352" y="152" fill="{INK}" font-size="38" font-weight="700">{v["megabytes"]} MB</text>
    <text x="352" y="176" fill="{MUTED}" font-size="11.5" letter-spacing="0.8">THROUGH THE ENGINE IN {v["seconds"]} s</text>
    <text x="352" y="192" fill="{MUTED}" font-size="11.5" letter-spacing="0.8">{v["rate"]} MB/s, ONE CORE</text>
    <animate attributeName="opacity" from="0" to="1" dur="0.45s" begin="0.5s" fill="freeze"/>
    <rect x="624" y="100" width="276" height="104" fill="{CARD}" stroke="{RULE}"/>
    <text x="644" y="152" fill="{ACCENT}" font-size="38" font-weight="700">{v["detected"]} of {v["malware"]}</text>
    <text x="644" y="176" fill="{MUTED}" font-size="11.5" letter-spacing="0.8">MALWARE CAPTURES DETECTED</text>
    <text x="644" y="192" fill="{MUTED}" font-size="11.5" letter-spacing="0.8">{v["missed_note"]}</text>
    <animate attributeName="opacity" from="0" to="1" dur="0.45s" begin="0.85s" fill="freeze"/>
  </g>
  <text x="40" y="228" fill="{MUTED}" font-size="11.5" font-family="{MONO}">every figure comes from a committed result file in this repository · samrudh2006.github.io/beaconhunter/</text>
</svg>
'''


def main() -> int:
    svg = render()
    if "--check" in sys.argv:
        with open(OUT, encoding="utf-8") as fh:
            if fh.read() != svg:
                print("docs/img/beaconhunter-header.svg is out of date with the result files",
                      file=sys.stderr)
                return 1
        print("header image matches results/eval.json and results/bench.json")
        return 0
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(svg)
    print("docs/img/beaconhunter-header.svg %d bytes" % len(svg))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
