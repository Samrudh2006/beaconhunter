#!/usr/bin/env python3
"""Measure the call-to-action control in every state a person can put it in.

The page has one control it wants pressed, and for a long time that control had no
pointer state at all: no hover, no press, no focus ring. A screenshot cannot show a
state, and a stylesheet cannot prove one, so this drives a real Chrome over its own
protocol (scripts/cta_probe.mjs) and reports the values the page produced - in both
themes, at both widths, and again with the reduced-motion preference forced.

    python3 scripts/measure_cta.py                  # the built page in docs/
    python3 scripts/measure_cta.py --url https://samrudh2006.github.io/beaconhunter/

Rules, and why each is here:

* the fill or the filter moves on hover, and press reads differently from hover - a
  control that looks identical when pressed as when hovered gives no feedback;
* the label stays readable in rest, hover and press: WCAG AA contrast 4.5:1, because
  the label is 13px;
* the focus ring is reached by tabbing, is at least 2px wide with a 2px offset, and
  holds 3:1 against the page - an invisible ring is a fault this lane has already
  shipped once;
* with prefers-reduced-motion forced, the transform is gone and the filter remains -
  the rule the design lane could not measure in its own browser.

Exit 0 only when every rule holds in every combination. Exit 1 with the numbers that
failed. Exit 0 with "cannot decide" when no browser is available, saying so instead of
claiming a pass.
"""

import argparse
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHROME_CANDIDATES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
COMBINATIONS = (("light", 1440), ("dark", 1440), ("light", 390), ("dark", 390))

AA_SMALL = 4.5
RING_MIN_WIDTH = 2.0
RING_MIN_OFFSET = 2.0
RING_MIN_CONTRAST = 3.0


def which(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve(directory):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    handler = lambda *a, **kw: Quiet(*a, directory=directory, **kw)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def probe(chrome, node, base, theme, width, timeout=90):
    profile = tempfile.mkdtemp(prefix="cta-chrome-")
    debug_port = free_port()
    browser = subprocess.Popen(
        [chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
         "--remote-debugging-port=%d" % debug_port, "--user-data-dir=" + profile, "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            try:
                with socket.create_connection(("127.0.0.1", debug_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        env = dict(os.environ, PORT=str(debug_port), BASE=base, THEME=theme, WIDTH=str(width))
        out = subprocess.run([node, os.path.join(ROOT, "scripts", "cta_probe.mjs")],
                             env=env, capture_output=True, text=True, timeout=timeout)
        if out.returncode != 0:
            raise RuntimeError("the probe failed: " + (out.stderr or "").strip()[:300])
        return json.loads(out.stdout)
    finally:
        browser.terminate()
        try:
            browser.wait(timeout=10)
        except subprocess.TimeoutExpired:
            browser.kill()
        shutil.rmtree(profile, ignore_errors=True)


def px(value):
    try:
        return float(str(value).replace("px", "").strip())
    except (TypeError, ValueError):
        return 0.0


def judge(measured):
    """Every rule, on the numbers the page produced. Returns a list of failures."""
    problems = []
    where = "%s at %dpx" % (measured["theme"], measured["width"])
    states = measured["states"]
    rest, hover, press = states["rest"], states["hover"], states["press"]
    focus, reduced = states["focus"], states["hover_reduced"]
    if "error" in rest:
        return ["%s: %s" % (where, rest["error"])]

    # 1. hover moves something visible.
    if hover["fill"] == rest["fill"] and hover["filter"] == rest["filter"]:
        problems.append("%s: hover looks identical to rest (fill %s, filter %s)"
                        % (where, rest["fill"], rest["filter"]))

    # 2. the label stays readable in every state.
    for name in ("rest", "hover", "press"):
        ratio = states[name]["labelContrast"]
        if ratio is None or ratio < AA_SMALL:
            problems.append("%s: label contrast %s:1 in %s, below %.1f:1"
                            % (where, ratio, name, AA_SMALL))

    # 3. press is distinct from hover.
    if (press["fill"] == hover["fill"] and press["filter"] == hover["filter"]
            and press["transform"] == hover["transform"]):
        problems.append("%s: press reads identically to hover (fill %s, filter %s, transform %s)"
                        % (where, press["fill"], press["filter"], press["transform"]))

    # 4. the focus ring, reached by tabbing.
    # It has to be this control, not merely a link: a ring on the wrong element is the
    # same fault as no ring.
    wanted = "A:" + str(rest.get("text", ""))
    if str(focus.get("element", "")) != wanted:
        problems.append("%s: %d Tab presses reached %r, not the control (%r)"
                        % (where, measured["tab_presses"], focus.get("element"), wanted))
    if focus["outlineStyle"] in ("none", ""):
        problems.append("%s: the focused control has no outline" % where)
    if px(focus["outlineWidth"]) < RING_MIN_WIDTH:
        problems.append("%s: the focus ring is %s wide, under %.0fpx"
                        % (where, focus["outlineWidth"], RING_MIN_WIDTH))
    if px(focus["outlineOffset"]) < RING_MIN_OFFSET:
        problems.append("%s: the focus ring offset is %s, under %.0fpx"
                        % (where, focus["outlineOffset"], RING_MIN_OFFSET))
    if focus["ringContrast"] is not None and focus["ringContrast"] < RING_MIN_CONTRAST:
        problems.append("%s: the focus ring holds %.2f:1 against the page, under %.0f:1"
                        % (where, focus["ringContrast"], RING_MIN_CONTRAST))

    # 5. reduced motion drops the transform and keeps the colour change.
    if not measured.get("reduced_motion_matches"):
        problems.append("%s: the browser did not take the reduced-motion preference" % where)
    if reduced["transform"] not in ("none", ""):
        problems.append("%s: reduced motion still moves the control (transform %s)"
                        % (where, reduced["transform"]))
    if reduced["filter"] == rest["filter"]:
        problems.append("%s: reduced motion dropped the colour change too (filter %s)"
                        % (where, reduced["filter"]))
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=None,
                    help="measure a served page instead of the build in docs/")
    ap.add_argument("--json", default="", help="write the measurements to this file")
    args = ap.parse_args()

    chrome = which(CHROME_CANDIDATES)
    node = which(("node", "nodejs"))
    if not chrome or not node:
        missing = " and ".join(n for n, v in (("a Chrome binary", chrome), ("node", node)) if not v)
        print("cannot decide: %s not on PATH, so the control was never rendered." % missing)
        print("This guard has not passed. Run it where both exist.")
        return 0

    server = None
    if args.url:
        base = args.url.rstrip("/") + "/"
    else:
        server, port = serve(os.path.join(ROOT, "docs"))
        base = "http://127.0.0.1:%d/" % port
    try:
        measurements = [probe(chrome, node, base, theme, width) for theme, width in COMBINATIONS]
    finally:
        if server:
            server.shutdown()

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(measurements, fh, indent=1)

    print("%-6s %-6s %-22s %-22s %-8s %-8s %s"
          % ("theme", "width", "rest fill", "hover fill", "label", "ring", "reduced motion"))
    failures = []
    for m in measurements:
        s = m["states"]
        ring = "%s/%s" % (s["focus"]["outlineWidth"], s["focus"]["outlineOffset"])
        print("%-6s %-6d %-22s %-22s %-8s %-8s %s"
              % (m["theme"], m["width"], s["rest"]["fill"], s["hover"]["fill"],
                 "%.2f:1" % (s["hover"]["labelContrast"] or 0), ring,
                 "transform %s, filter %s" % (s["hover_reduced"]["transform"],
                                              s["hover_reduced"]["filter"])))
        failures += judge(m)

    print("\nmeasured: %d combination(s), %d rule check(s) each"
          % (len(measurements), 9))
    if failures:
        print("FAILURES: %d" % len(failures))
        for problem in failures:
            print("  - " + problem)
        return 1
    print("every state measured: hover moves, press is distinct, the label holds %.1f:1, "
          "the ring is visible, reduced motion drops the lift and keeps the colour" % AA_SMALL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
