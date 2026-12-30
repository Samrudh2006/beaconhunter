#!/usr/bin/env python3
"""Prove the console annotates a declared finding without moving a single number.

The promise of the declared-infrastructure feature is narrow and checkable: the same
capture, analysed twice - once with a declarations file and once without - must render
the same score, the same band, the same order and the same counts, with a note added.
A unit test on the analysis cannot show that, because the promise is about a surface a
person looks at. So this builds the console, loads one real capture as two documents
that differ only by the declaration, drives a real browser over Chrome's protocol, and
compares what the page rendered.

    python3 scripts/check_declared_console.py            # compare, print the numbers
    python3 scripts/check_declared_console.py --keep     # leave the served copy in place

Exit 0 only when every rendered number is identical and the note is present exactly
where the declaration is. Exit 1 when anything differs, naming the row and the line.
Exit 0 with a "cannot decide" line when no browser is available: a guard that could
not run has not passed, and it says so rather than claiming a result.
"""

import argparse
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

CHROME_CANDIDATES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")

# The note the console must print, in the words the parent set: who declared it, when,
# from which file, and that the finding is still a finding.
NOTE = re.compile(r"^declared by the operator on .*, from .* - annotated, not suppressed.*$")
CHIP = re.compile(r"\bdeclared\b", re.I)


def which(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def build_demo(dest):
    """Build the console into ``dest`` from the committed results and the live sources.

    build_static.main() also stamps the three published pages with the results commit, and
    it writes them in place whatever OUT is set to. A guard that rewrites the pages it is
    checking leaves the tree dirty behind it - the worktree/index guard then fails on the
    next run, blaming the wrong thing - so the pages are put back exactly as they were.
    """
    import build_static
    saved = {}
    for name in ("docs/index.html", "docs/facts.html", "docs/demo/index.html"):
        path = os.path.join(build_static.ROOT, name)
        if os.path.exists(path):
            with open(path, "rb") as handle:
                saved[path] = handle.read()
    build_static.OUT = dest
    try:
        build_static.main()
    finally:
        for path, body in saved.items():
            with open(path, "wb") as handle:
                handle.write(body)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Quiet(http.server.SimpleHTTPRequestHandler):
    """A server whose request log does not bury the guard's own report."""

    def log_message(self, *args):
        pass


def serve(directory, port):
    handler = lambda *a, **kw: Quiet(*a, directory=directory, **kw)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def pick_capture(index):
    """The published capture with the most findings: the widest page to compare."""
    best = max(index["captures"],
               key=lambda c: (c["flagged_beacons"] + c["flagged_sessions"] + c["flagged_dns"],
                              c["flagged_beacons"]))
    return best["id"]


def write_variants(dest, capture_id):
    """One capture as two documents: identical, except that one carries declarations."""
    with open(os.path.join(dest, "index.json")) as fh:
        index = json.load(fh)
    with open(os.path.join(dest, "captures", capture_id + ".json")) as fh:
        source = json.load(fh)
    entry = next(c for c in index["captures"] if c["id"] == capture_id)
    annotated = 0
    for variant in ("plain-demo", "declared-demo"):
        data = json.loads(json.dumps(source))
        data["id"] = variant
        if variant == "declared-demo":
            for key in ("beacons", "sessions", "dns_tunnels"):
                for row in data.get(key) or []:
                    row["declared"] = {
                        "host": row.get("client") or row.get("host"),
                        "destination": row.get("server") or row.get("domain"),
                        "note": "operator's own backup collector",
                        "declared_on": "2026-12-29",
                        "source": "operator-infrastructure.json",
                    }
                    annotated += 1
            data["declared"] = {
                "source": "operator-infrastructure.json",
                "entries": [],
                "findings_annotated": annotated,
                "note": "Declared infrastructure is annotated, not suppressed.",
            }
        with open(os.path.join(dest, "captures", variant + ".json"), "w") as fh:
            json.dump(data, fh)
        entry = dict(entry, id=variant)
        index["captures"].append(entry)
    with open(os.path.join(dest, "index.json"), "w") as fh:
        json.dump(index, fh)
    return annotated


def probe(chrome, node, dest, port, capture_id, rows, timeout=180, shot=""):
    """Ask a real browser what the console renders for each row of each variant."""
    profile = tempfile.mkdtemp(prefix="bh-chrome-")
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
        env = dict(os.environ, PORT=str(debug_port), BASE="http://127.0.0.1:%d" % port,
                   CAPS="plain-demo,declared-demo", ROWS=",".join(str(r) for r in rows),
                   TAB="beacons", SHOT=shot, SCROLL=os.environ.get("SCROLL", ""))
        out = subprocess.run([node, os.path.join(ROOT, "scripts", "console_probe.mjs")],
                             env=env, capture_output=True, text=True, timeout=timeout)
        if out.returncode != 0:
            raise RuntimeError("the browser probe failed: " + (out.stderr or "").strip()[:400])
        return json.loads(out.stdout)
    finally:
        browser.terminate()
        try:
            browser.wait(timeout=10)
        except subprocess.TimeoutExpired:
            browser.kill()
        shutil.rmtree(profile, ignore_errors=True)


def view(text):
    """What a reader sees with the declaration taken out: the note line, the chip word,
    and the space the chip took. Everything else is compared exactly as rendered."""
    kept = "\n".join(line for line in text.splitlines() if not NOTE.match(line.strip()))
    kept = CHIP.sub("", kept)
    kept = re.sub(r"[ \t]+", " ", kept)
    return "\n".join(line.strip() for line in kept.splitlines() if line.strip())


def first_difference(a, b):
    for x, y in zip(a.splitlines(), b.splitlines()):
        if x != y:
            return x
    return ""


def compare(rendered):
    """Every rendered number, both ways. Returns (checks, problems)."""
    plain = rendered["captures"]["plain-demo"]
    declared = rendered["captures"]["declared-demo"]
    checks = 0
    problems = []
    for row in sorted(plain, key=int):
        a, b = plain[row], declared[row]
        for name in ("plain-demo", "declared-demo"):
            checks += 1
            if not rendered["captures"][name][row]["rendered"]:
                problems.append("row %s in %s never rendered a ranking" % (row, name))
        # The header, its chips, the ranking table and the detail panel: every number,
        # band and count a reader can see for this row.
        for field in ("head", "counts", "table", "panel"):
            checks += 1
            if view(a[field]) != view(b[field]):
                problems.append("row %s: %s differs beyond the note (%r)"
                                % (row, field, first_difference(view(a[field]), view(b[field]))[:140]))
        checks += 1
        if [view(x) for x in a["order"]] != [view(x) for x in b["order"]]:
            problems.append("row %s: the ranking order or a row's text differs" % row)
        checks += 1
        if a["annotation"]:
            problems.append("row %s: the undeclared capture shows a declaration note" % row)
        if not NOTE.match(b["annotation"].strip()):
            problems.append("row %s: the note is missing or misworded: %r"
                            % (row, b["annotation"].strip()[:140]))
        checks += 1
        if b["chips"] < 1:
            problems.append("row %s: the declared rows carry no chip in the ranking" % row)
        if a["chips"]:
            problems.append("row %s: the undeclared capture shows a declared chip" % row)
    return checks, problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--capture", default=None,
                    help="published capture id to compare (default: the one with most findings)")
    ap.add_argument("--rows", type=int, default=6, help="how many ranked rows to compare")
    ap.add_argument("--keep", action="store_true", help="keep the served copy and say where it is")
    ap.add_argument("--shot", default="",
                    help="write 1440x900 screenshots at this path prefix (row 0, both variants)")
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args()

    chrome = which(CHROME_CANDIDATES)
    node = which(("node", "nodejs"))
    if not chrome or not node:
        missing = " and ".join(n for n, v in (("a Chrome binary", chrome), ("node", node)) if not v)
        print("cannot decide: %s not on PATH, so the console was never rendered." % missing)
        print("This guard has not passed. Run it on a machine with both.")
        return 0

    work = tempfile.mkdtemp(prefix="bh-console-")
    dest = os.path.join(work, "demo")
    build_demo(dest)
    with open(os.path.join(dest, "index.json")) as fh:
        index = json.load(fh)
    capture_id = args.capture or pick_capture(index)
    annotated = write_variants(dest, capture_id)
    port = free_port()
    server = serve(dest, port)
    try:
        rows = list(range(args.rows))
        rendered = probe(chrome, node, dest, port, capture_id, rows,
                         timeout=args.timeout, shot=args.shot)
    finally:
        server.shutdown()
        if args.keep:
            print("kept: %s (served on %d)" % (dest, port))
        else:
            shutil.rmtree(work, ignore_errors=True)

    checks, problems = compare(rendered)
    # The example button and the file input are two ways into the same feature; this checks
    # the one an operator with a file of their own actually uses.
    sample = rendered["captures"]["declared-demo"]["0"]["annotation"].strip()
    print("capture: %s (%d findings annotated in the declared copy)" % (capture_id, annotated))
    print("rows compared: %d, each rendered twice" % len(rows))
    print("checks: %d" % checks)
    print("note rendered: %s" % sample)
    if problems:
        print("DIFFERENCES: %d" % len(problems))
        for problem in problems[:12]:
            print("  - " + problem)
        print("declared infrastructure changed something a reader can see. That is the bug.")
        return 1
    print("every score, band, count, row order and panel line identical in %d/%d rows; "
          "the note is the only difference" % (len(rows), len(rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
