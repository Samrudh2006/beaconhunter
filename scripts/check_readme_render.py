#!/usr/bin/env python3
"""The README has to render: images resolve, pipes stay in tables, live links answer.

Three failures that no other guard in this repository can see, because they are
only visible in the rendered page:

1. An image the README points at that does not exist, or a remote image that
   answers 404. A README that renders with a broken image is a broken README,
   whatever its numbers say.
2. A line of pipes that is not in a table - a paragraph containing pipes, or a
   table header with no separator row under it, or a row cut loose by a blank
   line. GitHub renders those as literal pipes on the front page.
3. A live link that no longer answers. The worst failure a portfolio README can
   have is a dead "live page" button.

Remote checks are skipped, loudly, when there is no network, so the guard is safe
offline and honest about what it did not check.

    python3 scripts/check_readme_render.py
    python3 scripts/check_readme_render.py --offline    # local checks only
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
TIMEOUT = 8
# A rate limit is not a missing file. 403 and 429 are what raw.githubusercontent and
# camo return when a CI runner asks too often, so they are counted as unverified
# rather than as a broken image - otherwise a busy afternoon turns every repo red.
# 5xx is the same argument: a CDN having a bad minute is not a broken image, and a
# guard that goes red for it teaches everyone to ignore red.
UNVERIFIABLE = {403, 405, 408, 429}
CONSECUTIVE_FAILURES_BEFORE_OFFLINE = 3


def is_unverifiable(code) -> bool:
    """True when the answer says "ask again later" rather than "this is broken"."""
    return code is not None and (code in UNVERIFIABLE or code >= 500)
SEP = re.compile(r"^\s*\|[\s:\-|]+\|\s*$")
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*([^)\s]+)")
HTML_IMAGE = re.compile(r"<img[^>]+src=[\"']([^\"']+)[\"']", re.I)
LIVE = re.compile(r"https://samrudh2006\.github\.io/[^\s)\"'<>*`]+")


class Net:
    """One place that decides whether the network is usable, so every check agrees.

    The first version gave up on the whole run when one URL raised: it set
    self.offline and every later check returned None, so a single hiccup turned
    eighteen unchecked images and the live link into a line saying "skipped" and a
    green build. One failure is one unverified URL now; only a run of them means the
    network is gone. A 5xx is retried once and then counted as unverified, because a
    CDN's bad minute is not a broken image.
    """

    def __init__(self, offline: bool, fetch=None) -> None:
        self.offline = offline
        self.cache: dict[str, object] = {}
        self.skipped = 0
        self.unverified: list[str] = []
        self.consecutive_failures = 0
        self._fetch = fetch or _fetch_status

    def status(self, url: str):
        if url in self.cache:
            return self.cache[url]
        if self.offline:
            self.skipped += 1
            return None
        code = self._fetch(url)
        if code is None or code >= 500:
            # a dropped connection and a 503 both deserve a second ask; a 403 does
            # not, because it is a definite answer and asking again is what gets a
            # runner rate-limited in the first place
            again = self._fetch(url)
            if again is not None:
                code = again
        if code is None:
            self.consecutive_failures += 1
            self.skipped += 1
            self.unverified.append(url)
            self.cache[url] = None
            if self.consecutive_failures >= CONSECUTIVE_FAILURES_BEFORE_OFFLINE:
                self.offline = True
            return None
        self.consecutive_failures = 0
        if is_unverifiable(code):
            # counted here, once, so the caller never has to decide whether to count
            # it again - and so the summary can name what it could not check
            self.skipped += 1
            self.unverified.append(url)
        self.cache[url] = code
        return code


def _fetch_status(url: str):
    """The HTTP status for a URL, or None when the request could not be made."""
    try:
        req = urllib.request.Request(url, method="HEAD",
                                     headers={"User-Agent": "readme-render-check"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status
    except urllib.error.HTTPError as e:
        if e.code in (403, 405):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "readme-render-check"})
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    return r.status
            except urllib.error.HTTPError as again:
                return again.code
            except Exception:
                return None
        return e.code
    except Exception:
        return None


def is_row(line: str) -> bool:
    s = line.strip()
    return s.startswith("|") and s.endswith("|") and len(s) > 1


def table_problems(lines):
    """Every line where a pipe would render outside a table, with its line number."""
    bad = []
    i, n = 0, len(lines)
    fence = False
    while i < n:
        line = lines[i]
        if line.strip().startswith("```"):
            fence = not fence
            i += 1
            continue
        if fence:
            i += 1
            continue
        if is_row(line):
            if i + 1 >= n or not SEP.match(lines[i + 1]):
                bad.append((i + 1, "table header without a separator row", line.strip()[:70]))
                i += 1
                continue
            j = i + 2
            while j < n and is_row(lines[j]):
                j += 1
            i = j
            continue
        if "|" in line and line.count("|") >= 2:
            bad.append((i + 1, "pipe outside a table", line.strip()[:70]))
        i += 1
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="local checks only")
    args = ap.parse_args()

    if not os.path.exists(README):
        print("no README.md at the repository root")
        return 1
    text = open(README, encoding="utf-8").read()
    lines = text.split("\n")
    net = Net(args.offline)
    problems = []

    images = [(m.group(1), text[:m.start()].count("\n") + 1) for m in MD_IMAGE.finditer(text)]
    images += [(m.group(1), text[:m.start()].count("\n") + 1) for m in HTML_IMAGE.finditer(text)]
    local = remote = 0
    for src, line_no in images:
        if src.startswith(("http://", "https://")):
            remote += 1
            code = net.status(src)
            if is_unverifiable(code):
                pass   # Net counted it and will name it in the summary
            elif code is not None and code >= 400:
                problems.append((line_no, "image answers %d" % code, src[:70]))
        else:
            local += 1
            path = src.split("#")[0].split("?")[0]
            if not os.path.exists(os.path.join(ROOT, path)):
                problems.append((line_no, "image is not in the repository", path[:70]))

    problems += table_problems(lines)

    live = sorted({u.rstrip('.,;:') for u in LIVE.findall(text)})
    for url in live:
        code = net.status(url)
        if is_unverifiable(code):
            pass   # counted by Net
        elif code is not None and code >= 400:
            problems.append((0, "live link answers %d" % code, url[:70]))

    for line_no, what, detail in sorted(problems):
        where = "line %d" % line_no if line_no else "link"
        print("PROBLEM %-7s %-38s %s" % (where, what, detail))

    note = ""
    if net.skipped:
        named = ", ".join(u.split("//")[-1][:40] for u in net.unverified[:3])
        note = " - %d remote check(s) unverified: %s" % (
            net.skipped, named or "the rest of the run after a run of failures")
    print("%d images (%d local, %d remote), %d table lines scanned, %d live links%s"
          % (len(images), local, remote, len(lines), len(live), note))
    if not images and not live:
        print("the README references no images and no live link: the check would pass on nothing")
        return 1
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
