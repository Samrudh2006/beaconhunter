#!/usr/bin/env python3
"""Draw the hero mark: one dot per scored destination, from the committed results.

The landing gate's WebGL item asks for one mark per data instance, painted first as a
static SVG so the first frame is content rather than a blank canvas, with the canvas laid
over it and faded in only after a frame drew. The static frame is therefore not decoration:
it is every scored destination in results/eval.json, plotted by its check-in interval and
its score, with the ones the corpus labels as command and control in the accent colour.

    python3 scripts/render_hero.py --write     # rewrite the marked block in docs/index.html
    python3 scripts/render_hero.py --check     # fail when the block is not what this draws
"""

import argparse
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
START = "<!-- hero-mark:start -->"
END = "<!-- hero-mark:end -->"
W, H = 1200, 200
PAD_L, PAD_R, PAD_T, PAD_B = 8, 8, 10, 22
CUTOFF = 55.0


def points():
    with open(os.path.join(ROOT, "results", "eval.json"), encoding="utf-8") as fh:
        evaluation = json.load(fh)
    rows = []
    for capture in evaluation["captures"]:
        for beacon in capture.get("beacons") or []:
            interval = beacon.get("interval") or 0
            score = beacon.get("score")
            if not interval or score is None:
                continue
            rows.append({"capture": capture["id"], "server": beacon.get("server"),
                         "interval": float(interval), "score": float(score),
                         "c2": bool(beacon.get("is_c2"))})
    return rows


def svg(rows):
    lo = math.log10(min(r["interval"] for r in rows))
    hi = math.log10(max(r["interval"] for r in rows))
    top = max(r["score"] for r in rows)
    def x(interval):
        return PAD_L + (math.log10(interval) - lo) / (hi - lo) * (W - PAD_L - PAD_R)
    def y(score):
        return H - PAD_B - (score / top) * (H - PAD_T - PAD_B)
    out = ['<svg class="hero-mark-svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
           'aria-label="%d scored destinations from results/eval.json, plotted by median '
           'check-in interval against score; the %d the corpus labels as command and control '
           'are filled in the accent colour and the rest are hollow">'
           % (W, H, W, H, len(rows), sum(1 for r in rows if r["c2"]))]
    out.append('  <line x1="%d" y1="%.1f" x2="%d" y2="%.1f" class="hero-cut"/>'
               % (PAD_L, y(CUTOFF), W - PAD_R, y(CUTOFF)))
    out.append('  <text x="%d" y="%.1f" class="hero-cut-label">cutoff %.0f</text>'
               % (W - PAD_R - 4, y(CUTOFF) - 5, CUTOFF))
    # Filled, at the same size the canvas draws: the fallback has to be the same figure without
    # motion, not a different figure. The canvas draws a five-pixel point, which is a diameter of
    # five, so the static mark is r=2.5 and the labelled ones are the same 4.2 the canvas uses
    # for its accent marks.
    for row in rows:
        cls = "hero-c2" if row["c2"] else "hero-dot"
        out.append('  <circle class="%s" cx="%.1f" cy="%.1f" r="%.1f"><title>%s %s, %.1f s, %.1f'
                   '</title></circle>'
                   % (cls, x(row["interval"]), y(row["score"]),
                      4.2 if row["c2"] else 2.5, row["server"], row["capture"],
                      row["interval"], row["score"]))
    for label, seconds in (("1 s", 1), ("1 min", 60), ("1 h", 3600), ("1 day", 86400)):
        if not (min(r["interval"] for r in rows) <= seconds <= max(r["interval"] for r in rows)):
            continue
        out.append('  <text x="%.1f" y="%d" class="hero-axis">%s</text>'
                   % (x(seconds), H - 6, label))
    out.append('</svg>')
    return "\n".join(out)


def block(rows):
    caption = ("every scored destination in the corpus, by check-in interval and score "
               "&middot; %d marks from <code>results/eval.json</code>, %d of them labelled "
               "command and control" % (len(rows), sum(1 for r in rows if r["c2"])))
    canvas = ('<canvas class="hero-canvas" width="%d" height="%d" aria-hidden="true"></canvas>'
              % (W, H))
    return (START + "\n    <figure class=\"hero-mark\">\n      <div class=\"hero-mark-frame\">\n"
            + svg(rows) + "\n        " + canvas + "\n      </div>\n      <figcaption>" + caption +
            "</figcaption>\n    </figure>\n    " + END)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    rows = points()
    want = block(rows)
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    if START in page and END in page:
        before, rest = page.split(START, 1)
        _old, after = rest.split(END, 1)
        current = START + _old + END
    else:
        current = ""
    if args.write:
        if current:
            page = page.replace(current, want, 1)
        else:
            anchor = "  </section>\n\n  <div class=\"chain\""
            page = page.replace(anchor, "    " + want + "\n" + anchor, 1)
        with open(PAGE, "w", encoding="utf-8") as fh:
            fh.write(page)
        print("wrote the hero mark: %d marks, %d labelled command and control"
              % (len(rows), sum(1 for r in rows if r["c2"])))
        return 0
    if current != want:
        print("FAIL the hero mark in docs/index.html is not what results/eval.json draws: "
              "run python3 scripts/render_hero.py --write", file=sys.stderr)
        return 1
    print("ok   the hero mark is %d marks from results/eval.json, %d labelled command and control"
          % (len(rows), sum(1 for r in rows if r["c2"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
