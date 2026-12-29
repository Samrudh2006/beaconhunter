"""Draw the false positives by capture, from the committed destination audit.

results/destination_class_audit.json carries one row per flagged finding, with the
capture it came from and whether it was a true or a false positive. This draws
that split as a bar per capture, so the false-positive section has the picture the
numbers describe rather than a paragraph asking to be believed.

    python3 scripts/chart_false_positives.py

Writes docs/demo/charts/false-positives.svg. Every number drawn is a count of rows
in the committed file; nothing is typed in.
"""

from __future__ import annotations

import json
import pathlib
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "results" / "destination_class_audit.json"
OUT = ROOT / "docs" / "demo" / "charts" / "false-positives.svg"
MOBILE = ROOT / "docs" / "demo" / "charts" / "mobile" / "false-positives.svg"

INK = "#e8eefb"
MUTED = "#93a4bd"
FP = "#E08A5C"
TP = "#7FD1B9"
BG = "#0c1a2e"


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render(width: int, out_path) -> tuple[int, int, int]:
    rows = json.loads(SRC.read_text())["findings"]
    per: dict[str, Counter] = {}
    for r in rows:
        per.setdefault(r["capture"], Counter())[r["kind"]] += 1
    order = sorted(per, key=lambda c: (-per[c]["fp"], c))
    total_fp = sum(per[c]["fp"] for c in per)
    total_tp = sum(per[c]["tp"] for c in per)

    row_h, top = (26, 64) if width > 500 else (30, 74)
    height = top + row_h * len(order) + 46
    label_w, bar_w = (300, 330) if width > 500 else (142, 150)
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="Flagged findings per capture, split into true and false positives. Captures: %s">' % (width, height, width, height, esc(", ".join(order))),
           '<rect width="%d" height="%d" fill="%s"/>' % (width, height, BG),
           '<text x="0" y="20" fill="%s" font-family="ui-sans-serif,system-ui,sans-serif" font-size="13" font-weight="600">Where the false positives come from</text>' % INK,
           '<text x="0" y="38" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">%s</text>' % (
               MUTED,
               ("%d flagged findings across %d captures: %d false, %d true, from results/destination_class_audit.json"
                % (total_fp + total_tp, len(order), total_fp, total_tp)) if width > 500 else
               ("%d flagged: %d false, %d true" % (total_fp + total_tp, total_fp, total_tp)))]
    scale = bar_w / max(max(c["fp"] + c["tp"] for c in per.values()), 1)
    for i, cap in enumerate(order):
        y = top + i * row_h
        fp, tp = per[cap]["fp"], per[cap]["tp"]
        # A capture name is a thing a reader can go and check, so a name that does not
        # fit is marked as cut rather than silently shortened, and the whole name
        # travels in the row's <title> and in the drawing's aria-label.
        shown = cap if width > 500 else (cap[:22] + "\u2026" if len(cap) > 23 else cap)
        out.append('<g><title>%s</title><text x="0" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="%d">%s</text></g>'
                   % (esc(cap), y + 11, MUTED, 9, esc(shown)))
        x = label_w
        if fp:
            w = max(fp * scale, 2)
            out.append('<rect x="%.1f" y="%d" width="%.1f" height="12" fill="%s"/>' % (x, y + 2, w, FP))
            out.append('<text x="%.1f" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">%d</text>' % (x + w + 5, y + 11, FP, fp))
            x += w + 22
        if tp:
            w = max(tp * scale, 2)
            out.append('<rect x="%.1f" y="%d" width="%.1f" height="12" fill="%s"/>' % (x, y + 2, w, TP))
            out.append('<text x="%.1f" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">%d</text>' % (x + w + 5, y + 11, TP, tp))
    ly = height - 18
    out.append('<rect x="0" y="%d" width="9" height="9" fill="%s"/>' % (ly - 8, FP))
    out.append('<text x="14" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">false positive</text>' % (ly, MUTED))
    out.append('<rect x="110" y="%d" width="9" height="9" fill="%s"/>' % (ly - 8, TP))
    out.append('<text x="124" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">true positive</text>' % (ly, MUTED))
    out.append('</svg>')
    out_path.write_text("\n".join(out) + "\n")
    return len(order), total_fp, total_tp


def main() -> int:
    for width, path in ((760, OUT), (360, MOBILE)):
        caps, fp, tp = render(width, path)
        print("%s: %d captures, %d false, %d true" % (path.relative_to(ROOT), caps, fp, tp))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
