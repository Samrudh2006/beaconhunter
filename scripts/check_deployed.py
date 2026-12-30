#!/usr/bin/env python3
"""The deployed site is the commit that is on main, not a plausible older one.

Nothing checked this until now. The page carries a stamp naming the results it was built from,
the assets carry content hashes in their query strings, and both are only evidence if somebody
compares them with the repository - so a Pages deploy that failed, lagged, or served a cached
copy would keep serving yesterday's numbers under today's URL and every local guard would be
green, because every local guard reads the working tree.

    python3 scripts/check_deployed.py                       # against the published site
    python3 scripts/check_deployed.py --base file:///tmp/x   # against a copy, for the test

Three comparisons, cheapest first:
  - the landing page's data stamp against the repository's results content
  - the facts page's cited digest against the same
  - the bytes of theme.css and demo/style.css against the local files, because a stylesheet is
    the thing a stale deploy is most likely to leave behind and the page's ?c= hash only proves
    the page and the sheet agree with each other

What this cannot see: a page whose HTML differs in a way that does not touch the stamp or the
two stylesheets. Fetching every asset would catch more and cost a page load per run; the stamp
is the cheap proxy and it is the one that means "these numbers came from these results".
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

BASE = "https://samrudh2006.github.io/beaconhunter/"


def site(base: str, name: str = "") -> str:
    """The URL of one page on the site.

    An http base is a directory and a relative name appends to it. A file base names a page, so
    a copy served from disk is addressed by that page's own directory plus the name - the scheme
    is stripped before the join and put back afterwards, because os.path.dirname on a URL keeps
    the scheme in the middle of the path and produces file://file:///...
    """
    if not base.startswith("file://"):
        return base + name
    folder = os.path.dirname(base[len("file://"):])
    if not name:
        return base
    return "file://" + os.path.join(folder, name)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read()


def local(name: str) -> bytes:
    with open(os.path.join(ROOT, name), "rb") as handle:
        return handle.read()


def problems(base: str = BASE) -> list:
    import stamp_data_commit

    found = []
    want = stamp_data_commit.results_content()
    if not want:
        return ["cannot decide: the repository cannot say what results content it holds"]

    try:
        index = fetch(site(base)).decode("utf-8", "replace")
        facts = fetch(site(base, "facts.html")).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return ["could not read the deployed site: %s" % exc]

    stamp = stamp_data_commit.TAG.search(index)
    if not stamp:
        found.append("the deployed landing page carries no data stamp")
    elif stamp.group(1) != want:
        found.append("the deployed landing page is built from %s, the repository holds %s"
                     % (stamp.group(1), want))
    if want.lstrip("res-") not in facts:
        found.append("the deployed facts page does not cite the results content the repository "
                     "holds (%s)" % want)

    for name in ("theme.css", os.path.join("demo", "style.css")):
        try:
            served = fetch(site(base, name.replace(os.sep, "/")))
        except (urllib.error.URLError, OSError) as exc:
            found.append("could not read the deployed %s: %s" % (name, exc))
            continue
        mine = local(os.path.join("docs", name))
        if hashlib.sha256(served).hexdigest() != hashlib.sha256(mine).hexdigest():
            found.append("the deployed %s is not the file in the repository (%d bytes served, "
                         "%d local)" % (name, len(served), len(mine)))
    return found


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=BASE)
    args = parser.parse_args(argv)
    found = problems(args.base)
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   the deployed site is this commit: stamp, facts citation and 2 stylesheet(s) "
          "all match")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
