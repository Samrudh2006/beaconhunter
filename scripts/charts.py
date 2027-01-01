"""Draw the README and console charts from the committed measured results.

Every number here is read from results/eval.json and results/index.json, the
same files the console loads, so the pictures and the tables cannot drift.
Output: docs/charts/*.svg (stdlib only, no plotting dependency).
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "charts")

BG = "#111821"
PANEL = "#101821"
TEXT = "#e2e9f2"
MUTED = "#93a4b8"
TEAL = "#2dd4bf"
AMBER = "#fbbf24"
LINE = "#1f2b38"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
SANS = "-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif"


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def svg(w, h, body):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
        'role="img">\n<rect width="%d" height="%d" fill="%s"/>\n%s\n</svg>\n'
        % (w, h, w, h, w, h, BG, body)
    )


def text(x, y, s, size=11, fill=MUTED, family=MONO, anchor="start", weight="400"):
    return (
        '<text x="%s" y="%s" font-family="%s" font-size="%s" fill="%s" text-anchor="%s" '
        'font-weight="%s">%s</text>' % (x, y, family, size, fill, anchor, weight, esc(s))
    )


def precision_recall(ev):
    rows = [
        ("beacons", ev["thresholds_beacon"]["precision"], ev["thresholds_beacon"]["recall"], "threshold 55"),
        ("sessions", ev["sessions"]["precision"], ev["sessions"]["recall"], "threshold 50"),
        ("dns tunnels", ev["dns_precision"], ev["dns_recall"], "threshold 50"),
    ]
    w, h = 760, 250
    left, right, top = 108, 96, 52
    row_h = (h - top - 34) / len(rows)
    body = [text(0, 22, "Detector precision and recall on the %d-capture corpus" % len(ev["captures"]),
              13, TEXT, SANS, weight="600")]
    body.append(text(0, 40, "precision is per flagged finding, recall is per labelled C2 endpoint", 10.5, MUTED))
    body.append(text(w - right, top - 12, "1.00", 9, MUTED, anchor="end"))
    for i, (name, p, r, sub) in enumerate(rows):
        y = top + i * row_h
        body.append(text(0, y + 15, name, 11.5, TEXT))
        body.append(text(0, y + 29, sub, 9.5, MUTED))
        bar_w = w - left - right
        for v, color, dy in ((p, TEAL, 4), (r, AMBER, 20)):
            body.append('<rect x="%d" y="%d" width="%d" height="10" rx="2" fill="%s"/>' % (left, y + dy, bar_w, LINE))
            body.append('<rect x="%d" y="%d" width="%.1f" height="10" rx="2" fill="%s"/>'
                        % (left, y + dy, max(1.0, bar_w * v), color))
            body.append(text(left + bar_w + 10, y + dy + 9, "%.3f" % v, 10.5, TEXT))
    body.append('<rect x="%d" y="%d" width="9" height="9" fill="%s"/>' % (left, h - 18, TEAL))
    body.append(text(left + 14, h - 10, "precision", 10, MUTED))
    body.append('<rect x="%d" y="%d" width="9" height="9" fill="%s"/>' % (left + 92, h - 18, AMBER))
    body.append(text(left + 106, h - 10, "recall", 10, MUTED))
    return svg(w, h, "\n".join(body))


def threshold_sweep(ev):
    pts = ev["thresholds"]
    w, h = 760, 250
    pad_l, pad_r, pad_t, pad_b = 46, 16, 56, 40
    x = lambda i: pad_l + (w - pad_l - pad_r) * (i / max(1, len(pts) - 1))
    y = lambda v: pad_t + (h - pad_t - pad_b) * (1 - v)
    body = [text(0, 22, "Beacon threshold sweep", 13, TEXT, SANS, weight="600")]
    body.append(text(0, 40, "recomputed from the committed per-capture scores, not re-run", 10.5, MUTED))
    for v in (0, 0.25, 0.5, 0.75, 1.0):
        body.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-width="1"/>'
                    % (pad_l, y(v), w - pad_r, y(v), LINE))
        body.append(text(pad_l - 8, y(v) + 3, "%.2f" % v, 9.5, MUTED, anchor="end"))
    for i, p in enumerate(pts):
        if i % 2 == 0 or i == len(pts) - 1:
            body.append(text(x(i), h - 18, str(p["threshold"]), 9.5, MUTED, anchor="middle"))
    for key, color in (("precision", TEAL), ("recall", AMBER)):
        d = " ".join("%s%.1f,%.1f" % ("M" if i == 0 else "L", x(i), y(p[key])) for i, p in enumerate(pts))
        body.append('<path d="%s" fill="none" stroke="%s" stroke-width="2"/>' % (d, color))
    body.append(text(pad_l + 8, pad_t + 4, "precision", 10, TEAL))
    body.append(text(pad_l + 74, pad_t + 4, "recall", 10, AMBER))
    return svg(w, h, "\n".join(body))


def per_capture(ev, caps):
    groups = {}
    for e in ev["combined"]["endpoints"]:
        g = groups.setdefault(e["capture"], {"hit": 0, "total": 0})
        g["total"] += 1
        if e["detected"]:
            g["hit"] += 1
    order = sorted(groups.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    w = 760
    row_h = 22
    h = 68 + row_h * len(order) + 34
    left, right = 232, 58
    body = [text(0, 22, "Labelled C2 endpoints per capture", 13, TEXT, SANS, weight="600")]
    body.append(text(0, 40, "each cell is one labelled endpoint; filled = flagged by either detector", 10.5, MUTED))
    meta = {c["id"]: c for c in caps}
    for i, (cid, g) in enumerate(order):
        y = 68 + i * row_h
        fam = meta.get(cid, {}).get("family") or cid
        parts = cid.split("-")
        day = "%s-%s" % (parts[2], parts[3]) if len(parts) > 3 and parts[1].isdigit() else ""
        short = fam if len(fam) <= 21 else fam[:20] + "\u2026"
        label = (short + "  " + day).strip()
        body.append(text(0, y + 14, label, 10.5, MUTED))
        bar_w = w - left - right
        cell = bar_w / g["total"]
        for k in range(g["total"]):
            body.append('<rect x="%.1f" y="%d" width="%.1f" height="13" rx="2" fill="%s"/>'
                        % (left + k * cell + 1, y + 2, max(3.0, cell - 3), TEAL if k < g["hit"] else LINE))
        body.append(text(w - 4, y + 14, "%d/%d" % (g["hit"], g["total"]), 10.5, TEXT, anchor="end"))
    return svg(w, h, "\n".join(body))


def pipeline():
    w, h = 700, 430
    xs = [0, 178, 356, 534]
    bw = 166
    b = [text(0, 20, "module names are the files in beaconhunter/; the same code runs in the CLI and in the browser", 9.5, MUTED)]
    b.append('<defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" '
             'orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#4a6178"/></marker></defs>')

    def box(x, y, width, bh, title, sub, color=TEAL):
        b.append('<rect x="%d" y="%d" width="%d" height="%d" rx="5" fill="#0d141c" stroke="%s" stroke-width="1.1"/>'
                 % (x, y, width, bh, LINE))
        b.append(text(x + 10, y + 19, title, 10.5, color, MONO, weight="600"))
        for i, line in enumerate(sub):
            b.append(text(x + 10, y + 35 + i * 13, line, 8.6, MUTED))

    def arrow(x1, y1, x2, y2):
        b.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#4a6178" stroke-width="1.1" marker-end="url(#a)"/>'
                 % (x1, y1, x2, y2))

    box(xs[0], 40, bw, 58, "pcap / pcapng", ["fetch.py pulls the corpus,", "manifest.json pins sha256"])
    box(xs[1], 40, bw, 58, "pcap.py", ["record reader, both magic", "numbers, no libpcap"])
    box(xs[2], 40, bw, 58, "packet.py", ["ethernet, IPv4/IPv6, TCP,", "UDP, DNS, TLS hello"])
    box(xs[3], 40, bw, 58, "flows.py", ["5-tuple flows, per-", "direction bytes and times"])
    for i in range(3):
        arrow(xs[i] + bw, 69, xs[i + 1] - 2, 69)

    dets = [
        ("beacon.py", ["interval regularity,", "beat coverage, jitter,", "payload constancy"]),
        ("session.py", ["long-lived outbound", "sessions, byte ratios,", "port and server rarity"]),
        ("dnstunnel.py", ["label entropy, TXT share,", "unique-name rate, query", "volume per host"]),
        ("tls.py / asn.py", ["JA3 from ClientHello,", "ASN and org per IP,", "DNS popularity list"]),
    ]
    for i, (title, sub) in enumerate(dets):
        box(xs[i], 150, bw, 76, title, sub)
    centres = [x + bw // 2 for x in xs]
    b.append('<path d="M%d,98 L%d,128 L%d,128" fill="none" stroke="#4a6178" stroke-width="1.1"/>'
             % (centres[3], centres[3], centres[0]))
    for x in centres:
        arrow(x, 128, x, 148)

    box(xs[0], 270, 344, 58, "analyze.py", ["weighted 0-100 score per finding, tier, and the", "reasons behind it; detectors that agree merge"], AMBER)
    b.append('<path d="M%d,226 L%d,226" fill="none" stroke="#4a6178" stroke-width="1.1"/>'
             % (centres[0], centres[3]))
    arrow(centres[0], 226, centres[0], 268)

    outs = [
        ("cli.py", ["one capture, table or json"]),
        ("web/ console", ["same engine in Pyodide"]),
        ("evaluate.py", ["scores the labelled corpus"]),
        ("tests/regression", ["precision gate in CI"]),
    ]
    for i, (title, sub) in enumerate(outs):
        box(xs[i], 370, bw, 46, title, sub, TEXT)
    b.append('<path d="M%d,328 L%d,328" fill="none" stroke="#4a6178" stroke-width="1.1"/>'
             % (centres[0], centres[3]))
    for x in centres:
        arrow(x, 328, x, 368)
    return svg(w, h, "\n".join(b))



# ---------------------------------------------------------------- mobile
# Narrow variants for the console at 390 px: same numbers, shorter labels,
# stacked layout, drawn at the width they are shown at so nothing is scaled
# down to an illegible size.

def precision_recall_m(ev):
    rows = [
        ("beacons", ev["thresholds_beacon"]["precision"], ev["thresholds_beacon"]["recall"], "threshold 55"),
        ("sessions", ev["sessions"]["precision"], ev["sessions"]["recall"], "threshold 50"),
        ("dns tunnels", ev["dns_precision"], ev["dns_recall"], "threshold 50"),
    ]
    w = 360
    h = 52 + 58 * len(rows) + 24
    b = [text(0, 18, "Detector precision and recall", 12.5, TEXT, SANS, weight="600")]
    b.append(text(0, 34, "%d-capture corpus, per finding and per endpoint" % len(ev["captures"]), 9.5, MUTED))
    for i, (name, p, r, sub) in enumerate(rows):
        y = 52 + i * 58
        b.append(text(0, y, name, 11, TEXT))
        b.append(text(w, y, sub, 9, MUTED, anchor="end"))
        bar_w = w - 44
        for v, color, dy in ((p, TEAL, 8), (r, AMBER, 24)):
            b.append('<rect x="0" y="%d" width="%d" height="10" rx="2" fill="%s"/>' % (y + dy, bar_w, LINE))
            b.append('<rect x="0" y="%d" width="%.1f" height="10" rx="2" fill="%s"/>' % (y + dy, max(1.0, bar_w * v), color))
            b.append(text(w, y + dy + 9, "%.3f" % v, 10, TEXT, anchor="end"))
    b.append('<rect x="0" y="%d" width="8" height="8" fill="%s"/>' % (h - 16, TEAL))
    b.append(text(12, h - 9, "precision", 9.5, MUTED))
    b.append('<rect x="82" y="%d" width="8" height="8" fill="%s"/>' % (h - 16, AMBER))
    b.append(text(94, h - 9, "recall", 9.5, MUTED))
    return svg(w, h, "\n".join(b))


def threshold_sweep_m(ev):
    pts = ev["thresholds"]
    w, h = 360, 210
    pad_l, pad_r, pad_t, pad_b = 30, 8, 48, 28
    x = lambda i: pad_l + (w - pad_l - pad_r) * (i / max(1, len(pts) - 1))
    y = lambda v: pad_t + (h - pad_t - pad_b) * (1 - v)
    b = [text(0, 18, "Beacon threshold sweep", 12.5, TEXT, SANS, weight="600")]
    b.append(text(0, 34, "precision and recall as the cut-off moves", 9.5, MUTED))
    for v in (0, 0.5, 1.0):
        b.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s"/>' % (pad_l, y(v), w - pad_r, y(v), LINE))
        b.append(text(pad_l - 5, y(v) + 3, "%.1f" % v, 9, MUTED, anchor="end"))
    for i, p in enumerate(pts):
        if p["threshold"] in (40, 60, 80, 90):
            b.append(text(x(i), h - 10, str(p["threshold"]), 9, MUTED, anchor="middle"))
    for key, color in (("precision", TEAL), ("recall", AMBER)):
        d = " ".join("%s%.1f,%.1f" % ("M" if i == 0 else "L", x(i), y(p[key])) for i, p in enumerate(pts))
        b.append('<path d="%s" fill="none" stroke="%s" stroke-width="1.8"/>' % (d, color))
    b.append(text(w - 56, pad_t - 4, "precision", 9, TEAL, anchor="end"))
    b.append(text(w - 8, pad_t - 4, "recall", 9, AMBER, anchor="end"))
    return svg(w, h, "\n".join(b))


def per_capture_m(ev, caps):
    groups = {}
    for e in ev["combined"]["endpoints"]:
        g = groups.setdefault(e["capture"], {"hit": 0, "total": 0})
        g["total"] += 1
        if e["detected"]:
            g["hit"] += 1
    order = sorted(groups.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    meta = {c["id"]: c for c in caps}
    w, row_h = 360, 20
    h = 52 + row_h * len(order) + 14
    b = [text(0, 18, "Labelled C2 endpoints per capture", 12.5, TEXT, SANS, weight="600")]
    b.append(text(0, 34, "filled = flagged by either detector, dark = missed", 9.5, MUTED))
    for i, (cid, g) in enumerate(order):
        y = 52 + i * row_h
        fam = meta.get(cid, {}).get("family") or cid
        parts = cid.split("-")
        day = "%s-%s" % (parts[2], parts[3]) if len(parts) > 3 and parts[1].isdigit() else ""
        short = fam if len(fam) <= 15 else fam[:14] + "\u2026"
        b.append(text(0, y + 11, (short + " " + day).strip(), 9, MUTED))
        left, right = 128, 40
        bar_w = w - left - right
        cell = bar_w / g["total"]
        for k in range(g["total"]):
            b.append('<rect x="%.1f" y="%d" width="%.1f" height="11" rx="2" fill="%s"/>'
                     % (left + k * cell + 1, y + 2, max(3.0, cell - 3), TEAL if k < g["hit"] else LINE))
        b.append(text(w, y + 11, "%d/%d" % (g["hit"], g["total"]), 9.5, TEXT, anchor="end"))
    return svg(w, h, "\n".join(b))


def pipeline_m():
    w = 360
    stages = [
        ("pcap / pcapng", "fetch.py pulls the corpus, manifest pins sha256"),
        ("pcap.py", "record reader, both magic numbers, no libpcap"),
        ("packet.py", "ethernet, IPv4/IPv6, TCP, UDP, DNS, TLS hello"),
        ("flows.py", "5-tuple flows with per-direction bytes"),
        ("beacon.py  session.py", "periodicity, sustained sessions"),
        ("dnstunnel.py  tls.py", "tunnel heuristics, JA3, ASN"),
        ("analyze.py", "weighted 0-100 score, tier, reasons"),
        ("cli.py  web/ console", "one capture, or the browser engine"),
        ("evaluate.py  tests/", "labelled corpus, precision gate in CI"),
    ]
    box_h, gap = 42, 14
    h = 40 + len(stages) * (box_h + gap)
    b = [text(0, 18, "How a capture becomes a finding", 12.5, TEXT, SANS, weight="600")]
    b.append(text(0, 34, "module names are the files in beaconhunter/", 9.5, MUTED))
    b.append('<defs><marker id="a" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" '
             'orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#4a6178"/></marker></defs>')
    for i, (title, sub) in enumerate(stages):
        y = 40 + i * (box_h + gap)
        color = AMBER if title.startswith("analyze") else (TEXT if i >= 7 else TEAL)
        b.append('<rect x="0" y="%d" width="%d" height="%d" rx="5" fill="#0d141c" stroke="%s"/>'
                 % (y, w, box_h, LINE))
        b.append(text(10, y + 17, title, 10.5, color, MONO, weight="600"))
        b.append(text(10, y + 32, sub, 8.8, MUTED))
        if i < len(stages) - 1:
            b.append('<line x1="20" y1="%d" x2="20" y2="%d" stroke="#4a6178" marker-end="url(#a)"/>'
                     % (y + box_h, y + box_h + gap - 2))
    return svg(w, h, "\n".join(b))


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="draw the site's charts from results/")
    parser.add_argument("--check", action="store_true",
                        help="draw every chart in memory and compare it with the committed file, "
                             "writing nothing")
    args = parser.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    ev = json.load(open(os.path.join(ROOT, "results", "eval.json")))
    caps = json.load(open(os.path.join(ROOT, "results", "index.json")))["captures"]
    beacon = next(t for t in ev["thresholds"] if t["threshold"] == 55)
    dns = ev["dns"]
    view = dict(
        ev,
        thresholds_beacon={"precision": beacon["precision"], "recall": beacon["recall"]},
        dns_precision=1.0 if dns["benign_false_positives"] == 0 else dns["detected"] / (dns["detected"] + dns["benign_false_positives"]),
        dns_recall=dns["detected"] / max(1, dns["captures"]),
    )
    files = {
        "precision-recall.svg": precision_recall(view),
        "threshold-sweep.svg": threshold_sweep(view),
        "per-capture.svg": per_capture(view, caps),
        "pipeline.svg": pipeline(),
    }
    mob = os.path.join(OUT, "mobile")
    os.makedirs(mob, exist_ok=True)
    mobile_files = {
        "precision-recall.svg": precision_recall_m(view),
        "threshold-sweep.svg": threshold_sweep_m(view),
        "per-capture.svg": per_capture_m(view, caps),
        "pipeline.svg": pipeline_m(),
    }
    # One list, so the same bytes are either written or compared. A chart states numbers nothing
    # else on the page reads: the caption names the result file, but the picture is the claim, and
    # a committed chart that no longer equals what this script draws is a picture stating a
    # measurement that has moved. Compared byte for byte, because a changed number is usually the
    # same length as the old one and a size or mtime test would miss it.
    written = [(os.path.join(OUT, name), "charts/" + name, content)
               for name, content in files.items()]
    written += [(os.path.join(mob, name), "charts/mobile/" + name, content)
                for name, content in mobile_files.items()]
    stale = []
    for path, label, content in written:
        if args.check:
            try:
                with open(path, encoding="utf-8") as fh:
                    on_disk = fh.read()
            except OSError:
                stale.append((label, "is missing"))
                continue
            if on_disk != content:
                stale.append((label, "does not match what this script draws"))
                continue
            print("ok    %s matches what this script draws" % label)
            continue
        with open(path, "w") as fh:
            fh.write(content)
        print("%s %d KB" % (label, len(content) // 1024))
    if args.check:
        for label, why in stale:
            print("CHART: %s %s; run python3 scripts/charts.py" % (label, why), file=sys.stderr)
        if stale:
            return 1
        print("charts: %d drawn figure(s) match the committed files byte for byte" % len(written))
    return 0


if __name__ == "__main__":
    # SystemExit, not a bare call: a bare main() prints its refusal and exits 0, so a guard
    # runner reads a stale chart as a pass. That is the fault this whole pass exists for.
    raise SystemExit(main())
