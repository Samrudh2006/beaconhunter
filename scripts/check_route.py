#!/usr/bin/env python3
"""Open the console's shareable links in a real browser and check the route came back.

The console reads one route out of location.hash on boot - a capture, a tab and a row -
and nothing in the page writes one back. That made it a feature no test touched: a route
parser is exactly the kind of code that breaks quietly on an empty segment or a trailing
slash, and the page keeps rendering, just not the screen the link named.

    python3 scripts/check_route.py                     # the built console in docs/demo/
    python3 scripts/check_route.py --url https://samrudh2006.github.io/beaconhunter/demo/

Two things this guard does that a route test usually does not:

* Every case navigates to about:blank first, and every case reports whether the document
  was actually replaced (a sentinel set on the window beforehand has to be gone). Without
  that step, opening a link to the same page with a different fragment is a same-document
  navigation: the page never reloads, the route is never read, and an assertion against the
  page already on screen passes while nothing was tested. The control case at the end of
  the probe measures that trap rather than describing it - it repeats the fragment change
  without about:blank and reports the sentinel surviving.

* The expectations come from the corpus, not from this file. Which capture to open, how
  many rows a tab has, what the console picks on its own when a route names no tab - all
  read from docs/demo/index.json and the capture files. The routed tab has to differ from
  the console's own pick, or the tab assertion would pass on a route that was ignored.

Exit 0 only when every case holds. Exit 1 with the case and the value that failed. Exit 0
with "cannot decide" when there is no browser to open the link in, saying so rather than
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
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "docs", "demo")
CHROME_CANDIDATES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
# The two viewports the page is read at: a laptop and a phone. The selection has to be visible
# at both, and the phone stacks the table into cards where the same rule has to hold.
VIEWPORTS = ((1440, 1000), (390, 844))

# The console's own tab order and thresholds, as tabs.js holds them. Kept here only to
# count rows the way the console counts them; the page is still the thing being measured.
TAB_ORDER = ("beacons", "sessions", "dns")
TAB_THRESHOLD = {"beacons": 45, "sessions": 50, "dns": 45}
TAB_FIELD = {"beacons": "beacons", "sessions": "sessions", "dns": "dns_tunnels"}
# The route applying is the page's own script on top of a booted document: three seconds is
# thirty times what it takes on this box, and the guard checks that headroom against what the
# probe measured rather than trusting this comment. It is short on purpose - a link the console
# ignored has to fail in seconds, not spend twelve waiting to say so.
ROUTE_WAIT_TRIES = 30


class CannotDecide(Exception):
    """Nothing was measured: say so instead of calling it a pass."""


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


def tab_counts(data):
    counts = {}
    for tab in TAB_ORDER:
        rows = data.get(TAB_FIELD[tab]) or []
        counts[tab] = len([r for r in rows if (r.get("score") or 0) >= TAB_THRESHOLD[tab]])
    return counts


def auto_pick(counts):
    for tab in TAB_ORDER:
        if counts.get(tab):
            return tab
    return TAB_ORDER[0]


def load_corpus(base_url=None, only=None):
    """The captures the page offers, and how many rows each tab of each one draws.

    Read lazily, one capture file at a time, because a served console means an HTTP fetch
    per capture and the search usually stops in the first few. `only` names the capture to
    read when the caller already knows which one it wants.
    """
    if base_url:
        with urllib.request.urlopen(base_url.rstrip("/") + "/index.json", timeout=30) as fh:
            index = json.load(fh)
    else:
        with open(os.path.join(BUILD, "index.json"), encoding="utf-8") as fh:
            index = json.load(fh)
    for entry in index.get("captures", []):
        cid = entry.get("id")
        if not cid or (only and cid != only):
            continue
        if base_url:
            with urllib.request.urlopen("%s/captures/%s.json" % (base_url.rstrip("/"), cid), timeout=60) as fh:
                data = json.load(fh)
        else:
            path = os.path.join(BUILD, "captures", cid + ".json")
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        yield {"id": cid, "file": data.get("file") or entry.get("file") or "", "counts": tab_counts(data)}


def pick_capture(corpus):
    """The first capture whose own tab and one other tab both have two rows to choose from.

    Two rows, because the route names row 1: with a single row, "row 1 selected" and "no
    row selected" cannot be told apart, and the case would pass on a parser that dropped
    the row segment. Two tabs, because the routed tab has to differ from the tab the
    console picks for itself, or a route that was ignored reads as a route that worked.
    """
    for cap in corpus:
        pick = auto_pick(cap["counts"])
        others = [t for t in TAB_ORDER if t != pick and cap["counts"].get(t, 0) >= 2]
        if cap["counts"].get(pick, 0) >= 2 and others:
            return cap, pick, others[0]
    return None, None, None


def build_cases(capture, pick_tab, route_tab):
    """The links to open. Every fragment is built from the capture id, never typed."""
    cid = capture["id"]
    return [
        # The route as a reader would meet it: a capture, a tab that is not the one the
        # console picks, and a row that is not the first.
        {"name": "route", "fragment": "#/console/%s/%s/1" % (cid, route_tab), "expect_capture": True},
        # A trailing slash must change nothing. It is the commonest way a link gets mangled.
        {"name": "trailing-slash", "fragment": "#/console/%s/%s/1/" % (cid, route_tab), "expect_capture": True},
        # An empty segment must not become the tab. The route still opens, on the console's
        # own tab, with the row the link named.
        {"name": "empty-segment", "fragment": "#/console/%s//1" % cid, "expect_capture": True},
        # The reference for what the console picks with no tab in the route.
        {"name": "bare", "fragment": "#/console/%s" % cid, "expect_capture": True},
        # No route at all: the empty state, no capture, nothing fetched for a capture.
        {"name": "no-fragment", "fragment": "", "expect_capture": False},
        # A lone "#" is the same empty hash to the browser; measured rather than assumed.
        {"name": "hash-only", "fragment": "#", "expect_capture": False},
        # A link to a capture that is not in the corpus must land on the empty state, not on
        # a console with a broken panel or a silent blank.
        {"name": "unknown-capture", "fragment": "#/console/not-a-capture-in-this-corpus", "expect_capture": False},
    ]


def probe(chrome, node, base, cases, width=1440, height=1000, timeout=180):
    profile = tempfile.mkdtemp(prefix="route-chrome-")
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
        env = dict(os.environ, PORT=str(debug_port), BASE=base, ROUTES=json.dumps(cases),
                   WIDTH=str(width), HEIGHT=str(height), ROUTE_TRIES=str(ROUTE_WAIT_TRIES))
        try:
            out = subprocess.run([node, os.path.join(ROOT, "scripts", "route_probe.mjs")],
                                 env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise CannotDecide("the browser did not finish %d case(s) in %ds, so no link was "
                               "ever judged" % (len(cases), timeout))
        if out.returncode == 3 or "ROUTE PROBE STALLED" in (out.stderr or ""):
            # The stall this box is known for (docs/DEVELOPMENT.md). Nothing was measured, so
            # this is not a pass and not a red: it says so and the sweep skips it uncounted.
            raise CannotDecide("the browser never answered PUT /json/new, so no link was opened")
        if out.returncode != 0:
            raise RuntimeError("the probe failed: " + (out.stderr or "").strip()[:400])
        return json.loads(out.stdout)
    finally:
        browser.terminate()
        try:
            browser.wait(timeout=10)
        except subprocess.TimeoutExpired:
            browser.kill()
        shutil.rmtree(profile, ignore_errors=True)


def _rgb(css):
    """A computed colour as (r, g, b), composited over the white the table sits on.

    A row with no background of its own reports rgba(0, 0, 0, 0), which is not "black" and
    not "nothing": it is the page showing through, and the page behind a table is white.
    """
    if not css:
        return None
    body = css[css.find("(") + 1:css.find(")")] if "(" in css else ""
    parts = [p for p in body.replace("/", " ").replace(",", " ").split() if p]
    try:
        values = [float(p) for p in parts[:4]]
    except ValueError:
        return None
    if len(values) < 3:
        return None
    alpha = values[3] if len(values) > 3 else 1.0
    return tuple(v * alpha + 255 * (1 - alpha) for v in values[:3])


def contrast(a, b):
    def lum(c):
        out = []
        for v in c:
            v = v / 255.0
            out.append(v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4)
        return 0.2126 * out[0] + 0.7152 * out[1] + 0.0722 * out[2]
    la, lb = lum(a), lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def judge(observed, capture, pick_tab, route_tab):
    """Every rule, on what the browser reported. Returns (problems, checks)."""
    problems = []
    checks = [0]

    def check(ok, message):
        checks[0] += 1
        if not ok:
            problems.append(message)

    by_name = {c["name"]: c for c in observed.get("cases", [])}
    wanted = ("route", "trailing-slash", "empty-segment", "bare", "no-fragment", "hash-only", "unknown-capture")
    missing = [n for n in wanted if n not in by_name]
    if missing:
        stopped = observed.get("stopped_after")
        if stopped:
            case = by_name.get(stopped) or {}
            return ["%s: the page booted in %sms but the link did not open its capture in %sms, "
                    "so the console is not reading the route - the probe stopped there instead "
                    "of spending the same wait on the %d case(s) after it (%s)"
                    % (stopped, case.get("boot_ms"), case.get("route_ms"), len(missing),
                       ", ".join(missing))], checks[0]
        return ["the probe did not report case(s): " + ", ".join(missing)], checks[0]

    for case in observed["cases"]:
        where = case["name"]
        check(case.get("fresh") is True,
              "%s: the document was not replaced before the assertion - a same-document "
              "navigation would make this case meaningless" % where)
        check(case.get("ready") is True,
              "%s: the page never finished booting in time (corpus stats %s)"
              % (where, case.get("corpus")))
        check(not case.get("faults"),
              "%s: the page logged a fault: %s" % (where, "; ".join(case.get("faults") or [])))
        # The short route wait is only safe if a healthy page applies a route inside it with
        # room to spare. Measured, not assumed - but the bar is half the budget, not a tenth of
        # it: this box applies a route in 112ms and a CI runner can be several times slower, so
        # a tenth would turn a slower machine into a red on a guard whose verdict was fine. Half
        # still catches a budget that has become too tight to be safe.
        if case.get("route_ms"):
            budget_ms = ROUTE_WAIT_TRIES * 100
            check(case["route_ms"] * 2 <= budget_ms,
                  "%s: the route took %dms of the %dms budget - under twice the headroom, so the "
                  "short wait is too tight here" % (where, case["route_ms"], budget_ms))

    # 1. The route as a reader meets it.
    route = by_name["route"]
    check(route["captureOpen"] is True, "route: the capture never opened")
    check(route.get("file") == capture["file"],
          "route: opened %r, the link named %r" % (route.get("file"), capture["file"]))
    check(route.get("empty") is False, "route: the empty state is still on screen with a capture open")
    check(route.get("tab") == route_tab,
          "route: active tab is %r, the link named %r" % (route.get("tab"), route_tab))
    check(route.get("tabsActive") == 1,
          "route: %s tabs read as active at once" % route.get("tabsActive"))
    check(route.get("selected") == "1",
          "route: selected row is %r, the link named row 1" % route.get("selected"))
    check(route.get("selectedCount") == 1,
          "route: %s rows read as selected" % route.get("selectedCount"))
    check((route.get("rows") or 0) >= 2,
          "route: the routed tab drew %s rows, so row 1 could not have been selected"
          % route.get("rows"))
    # 1c. A committed result's timing is the maintainer's machine, not the reader's: it is not
    # shown for the pre-analysed corpus, only for a capture the engine ran here.
    check(route.get("timingChip") is False,
          "route: the pre-analysed capture shows a timing chip (%r), which is a measurement of "
          "the maintainer's machine shown beside a capture the reader did not run"
          % route.get("timingChip"))
    check(route.get("hash") == route["fragment"],
          "route: the page rewrote the hash to %r" % route.get("hash"))

    # 1b. The selection the route produced can be seen, and the panel it produces is on screen.
    sel_bg, plain_bg = _rgb(route.get("selBg")), _rgb(route.get("plainBg"))
    check(sel_bg is not None and plain_bg is not None,
          "route: could not read the selected row's background (%r against %r)"
          % (route.get("selBg"), route.get("plainBg")))
    if sel_bg and plain_bg:
        ratio = contrast(sel_bg, plain_bg)
        bar = str(route.get("selBar") or "none") != "none"
        check(bar or ratio >= 1.10,
              "route: the selected row is %r against %r, %.2f:1, with no bar - a reader "
              "cannot see which row the link named" % (route.get("selBg"), route.get("plainBg"), ratio))
    seen = route.get("panelVisiblePx")
    check(seen is not None,
          "route: no detail panel was drawn for the row the link selected")
    if seen is not None:
        check(seen >= 300,
              "route: %dpx of the %spx detail panel is on screen (top edge at y=%s of a %spx "
              "viewport) after the route selected row 1 - the row was selected and the reader "
              "sees nothing" % (seen, route.get("panelHeight"), route.get("panelTop"), route.get("viewportH")))

    # 2. A trailing slash changes nothing.
    trailing = by_name["trailing-slash"]
    fields = ("captureOpen", "file", "tab", "tabsActive", "selected", "selectedCount", "rows", "empty")
    differ = [f for f in fields if trailing.get(f) != route.get(f)]
    check(not differ,
          "trailing-slash: %s differ from the same route without the slash (%s)"
          % (", ".join(differ), "; ".join("%s=%r vs %r" % (f, trailing.get(f), route.get(f)) for f in differ)))
    check(trailing.get("hash") == trailing["fragment"],
          "trailing-slash: the page rewrote the hash to %r" % trailing.get("hash"))

    # 3. An empty segment is skipped, not taken as the tab.
    empty_seg = by_name["empty-segment"]
    check(empty_seg["captureOpen"] is True, "empty-segment: the capture never opened")
    check(empty_seg.get("tab") == pick_tab,
          "empty-segment: active tab is %r, the console's own pick is %r - an empty segment "
          "must not become the tab" % (empty_seg.get("tab"), pick_tab))
    check(empty_seg.get("selected") == "1",
          "empty-segment: selected row is %r, the link named row 1" % empty_seg.get("selected"))
    check((empty_seg.get("rows") or 0) >= 2,
          "empty-segment: the tab drew %s rows" % empty_seg.get("rows"))

    # 4. The reference: no tab in the route means the console's own pick.
    bare = by_name["bare"]
    check(bare["captureOpen"] is True, "bare: the capture never opened")
    check(bare.get("tab") == pick_tab,
          "bare: active tab is %r, the console's own pick is %r" % (bare.get("tab"), pick_tab))
    check(bare.get("selected") is None,
          "bare: a row reads as selected (%r) with no row in the route" % bare.get("selected"))
    check(route_tab != pick_tab,
          "the routed tab and the console's own pick are both %r, so the route's tab could "
          "not be told from the default" % route_tab)

    # 5. No route: the empty state, and nothing opened.
    for name, fragment in (("no-fragment", ""), ("hash-only", "#")):
        case = by_name[name]
        check(case["captureOpen"] is False, "%s: a capture opened with no route in the URL" % name)
        check(case.get("empty") is True, "%s: the empty state is not on screen" % name)
        check(case.get("hash") == "", "%s: location.hash is %r, not empty" % (name, case.get("hash")))
        check((case.get("corpus") or 0) >= 4,
              "%s: the corpus strip drew %s stats, so the page was not fully booted when the "
              "empty state was judged" % (name, case.get("corpus")))

    # 6. A capture id that is not in the corpus.
    unknown = by_name["unknown-capture"]
    check(unknown["captureOpen"] is False,
          "unknown-capture: a capture opened for an id that is not in the corpus")
    check(unknown.get("empty") is True, "unknown-capture: the empty state is not on screen")

    # 7. The trap the about:blank step exists for, measured.
    control = observed.get("control") or {}
    check(control.get("sentinel_survived") is True,
          "control: the fragment change without about:blank replaced the document, which is "
          "not how a fragment navigation behaves - the trap this guard avoids was not "
          "reproduced, so the guard's own step is unproven")

    return problems, checks[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=None,
                    help="measure a served console instead of the build in docs/demo/")
    ap.add_argument("--capture", default=None,
                    help="read only this capture from the corpus instead of searching for one")
    ap.add_argument("--json", default="", help="write what the browser reported to this file")
    args = ap.parse_args()

    chrome = which(CHROME_CANDIDATES)
    node = which(("node", "nodejs"))
    if not chrome or not node:
        missing = " and ".join(n for n, v in (("a Chrome binary", chrome), ("node", node)) if not v)
        print("cannot decide: %s not on PATH, so no link was ever opened." % missing)
        print("This guard has not passed. Run it where both exist.")
        return 3

    server = None
    if args.url:
        base = args.url.rstrip("/") + "/"
    else:
        server, port = serve(BUILD)
        base = "http://127.0.0.1:%d/" % port
    try:
        corpus = load_corpus(base if args.url else None, only=args.capture)
        capture, pick_tab, route_tab = pick_capture(corpus)
        if not capture:
            print("FAIL no capture in the corpus has two rows on two tabs, so the route cases "
                  "cannot tell a parsed route from an ignored one")
            return 1
        cases = build_cases(capture, pick_tab, route_tab)
        runs = []
        for width, height in VIEWPORTS:
            runs.append((width, probe(chrome, node, base, cases, width=width, height=height)))
    except CannotDecide as exc:
        print("cannot decide: %s." % exc)
        print("This guard has not passed. It is skipped, not counted.")
        return 3
    finally:
        if server:
            server.shutdown()

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"capture": capture["id"], "pick_tab": pick_tab, "route_tab": route_tab,
                       "runs": [{"width": w, "observed": o} for w, o in runs]}, fh, indent=1)

    print("capture %s (%s), console's own tab %s, routed tab %s, row 1"
          % (capture["id"], capture["file"], pick_tab, route_tab))
    problems = []
    checks = 0
    for width, observed in runs:
        print("\n%dpx viewport" % width)
        print("%-16s %-38s %-8s %-9s %-6s %-8s %-7s %s"
              % ("case", "fragment", "opened", "tab", "row", "rows", "fresh", "panel px"))
        for case in observed["cases"]:
            print("%-16s %-38s %-8s %-9s %-6s %-8s %-7s %s"
                  % (case["name"], case["fragment"] or "(none)", "yes" if case["captureOpen"] else "no",
                     case.get("tab") or "-", case.get("selected") if case.get("selected") is not None else "-",
                     case.get("rows"), "yes" if case.get("fresh") else "NO",
                     case.get("panelVisiblePx") if case.get("panelVisiblePx") is not None else "-"))
        control = observed.get("control") or {}
        print("control: fragment change without about:blank -> document replaced: %s "
              "(sentinel survived: %s)" % ("no" if control.get("sentinel_survived") else "yes",
                                           "yes" if control.get("sentinel_survived") else "no"))
        found, counted = judge(observed, capture, pick_tab, route_tab)
        checks += counted
        problems += ["%dpx: %s" % (width, f) for f in found]

    print("\nmeasured: %d viewport(s), %d case(s) each, %d rule check(s)"
          % (len(runs), len(runs[0][1]["cases"]), checks))
    if problems:
        print("FAILURES: %d" % len(problems))
        for problem in problems:
            print("  - " + problem)
        return 1
    print("every route came back at both widths: the capture, the tab and the row the link "
          "named, the selection visible, the panel it produces on screen, the empty segment "
          "skipped, the trailing slash ignored, no route landing on the empty state")
    return 0


if __name__ == "__main__":
    sys.exit(main())
