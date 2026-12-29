"""Draw every scored destination by its schedule: interval against check-ins.

The mechanisms section claims that a beacon is a schedule plus the flow facts
behind it, and then says it in words. This draws the schedule half from the
committed per-capture results: one dot per destination the engine scored, placed
by its median interval and its number of check-ins, coloured by whether it was
labelled command and control.

    python3 scripts/chart_schedule.py

Writes docs/demo/charts/schedule-shape.svg. Every dot is one row of
results/eval.json; no point is invented.
"""

from __future__ import annotations

import json
import math
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "results" / "eval.json"
OUT = ROOT / "docs" / "demo" / "charts" / "schedule-shape.svg"
MOBILE = ROOT / "docs" / "demo" / "charts" / "mobile" / "schedule-shape.svg"

BG = "#0c1a2e"
INK = "#e8eefb"
MUTED = "#93a4bd"
GRID = "#22334d"
C2 = "#E08A5C"
OTHER = "#7FD1B9"


def render(width: int, out_path) -> tuple[int, int]:
    rows = json.loads(SRC.read_text())["captures"]
    pts = []
    for c in rows:
        for b in c.get("beacons") or []:
            iv, ev = b.get("interval"), b.get("events")
            if not iv or not ev or iv <= 0:
                continue
            pts.append((float(iv), int(ev), bool(b.get("is_c2")), b.get("score", 0)))
    c2 = sum(1 for p in pts if p[2])
    height = 300 if width > 500 else 320
    left, right, top, bottom = (62, 748, 66, 236) if width > 500 else (40, 352, 84, 248)
    # interval on a log axis from 10 s to 2 h; events on a log axis from 1 to 400
    def x(iv):
        t = (math.log10(iv) - math.log10(1)) / (math.log10(7200) - math.log10(1))
        return left + max(0.0, min(1.0, t)) * (right - left)

    def y(ev):
        t = (math.log10(max(ev, 1)) - 0) / (math.log10(400) - 0)
        return bottom - max(0.0, min(1.0, t)) * (bottom - top)

    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="Every scored destination by median interval and number of check-ins, labelled command and control highlighted">' % (width, height, width, height),
           '<rect width="%d" height="%d" fill="%s"/>' % (width, height, BG),
           '<text x="0" y="20" fill="%s" font-family="ui-sans-serif,system-ui,sans-serif" font-size="%d" font-weight="600">%s</text>' % (
               INK, 13 if width > 500 else 12,
               "A beacon is a schedule, and this is the shape of it" if width > 500 else "A beacon is a schedule"),
           '<text x="0" y="38" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">%s</text>' % (
               MUTED,
               ("%d scored destinations from results/eval.json, %d labelled command and control; interval across, check-ins up, both logarithmic"
                % (len(pts), c2)) if width > 500 else
               ("%d scored, %d labelled C2, both axes logarithmic" % (len(pts), c2)))]
    for tick in ((1, 10, 60, 600, 3600) if width > 500 else (1, 60, 3600)):
        px = x(tick)
        out.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-width="1"/>' % (px, top, px, bottom, GRID))
        label = ("%ds" % tick) if tick < 60 else ("%dm" % (tick // 60) if tick < 3600 else "1h")
        out.append('<text x="%.1f" y="%d" fill="%s" text-anchor="middle" font-family="ui-monospace,monospace" font-size="9">%s</text>' % (px, bottom + 14, MUTED, label))
    for tick in ((1, 8, 60, 400) if width > 500 else (1, 60, 400)):
        py = y(tick)
        out.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-width="1"/>' % (left, py, right, py, GRID))
        out.append('<text x="%d" y="%.1f" fill="%s" text-anchor="end" font-family="ui-monospace,monospace" font-size="9">%d</text>' % (left - 8, py + 3, MUTED, tick))
    out.append('<text x="%d" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">median interval between check-ins</text>' % (left, bottom + 32, MUTED))
    out.append('<text x="%d" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">check-ins</text>' % (left, top - 12, MUTED))
    for iv, ev, is_c2, _score in sorted(pts, key=lambda p: p[2]):
        colour = C2 if is_c2 else OTHER
        r = 4.5 if is_c2 else 3
        out.append('<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" fill-opacity="%.2f"/>' % (x(iv), y(ev), r, colour, 0.95 if is_c2 else 0.55))
    ly = height - 16
    out.append('<circle cx="6" cy="%d" r="4.5" fill="%s"/>' % (ly - 3, C2))
    out.append('<text x="18" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">labelled C2</text>' % (ly, MUTED))
    out.append('<circle cx="112" cy="%d" r="3" fill="%s" fill-opacity="0.55"/>' % (ly - 3, OTHER))
    out.append('<text x="122" y="%d" fill="%s" font-family="ui-monospace,monospace" font-size="9.5">scored, not C2</text>' % (ly, MUTED))
    out.append('</svg>')
    out_path.write_text("\n".join(out) + "\n")
    return len(pts), c2


def main() -> int:
    for width, path in ((760, OUT), (360, MOBILE)):
        pts, c2 = render(width, path)
        print("%s: %d points, %d labelled C2" % (path.relative_to(ROOT), pts, c2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
