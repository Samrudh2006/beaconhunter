#!/usr/bin/env python3
"""Every figure in results/figures.json resolves to the value it publishes.

figures.json exists so a citation can read a number at HEAD instead of trusting a
commit. That only works if the file is checked: an entry that names a key and then
publishes something else is worse than no entry, because it looks resolvable. So
each figure is resolved here - the key path is walked in the named file, the raw
value is compared to `computed`, and the raw value is formatted the way the
generator formats it and compared to `value`.

A figure marked `derivable: false` is one whose value is a sum or a formula rather
than a field. It cannot be resolved, so it is held to the other half of the deal:
the value has to appear on the surface where it is explained.

    python3 scripts/check_figures.py
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import render_figures  # noqa: E402  (needs the path above)

SURFACES = ["README.md", "docs/facts.html", "docs/index.html", "docs/llms.txt",
            "docs/EXTERNAL.md", "docs/FALSE-POSITIVES.md", "docs/COMPARISON.md"]


def main() -> int:
    with open(os.path.join(ROOT, "results", "figures.json"), encoding="utf-8") as fh:
        published = json.load(fh)
    formatters = {name: fmt for name, _f, _k, fmt, _n, _d in render_figures.SPEC}
    problems = []
    checked = 0
    for figure in published.get("figures", []):
        name, rel, keys = figure["name"], figure["file"], figure.get("keys") or []
        document = render_figures.load(rel)
        if not figure.get("derivable", True):
            body = "\n".join(open(os.path.join(ROOT, name_), encoding="utf-8").read()
                             for name_ in SURFACES
                             if os.path.exists(os.path.join(ROOT, name_)))
            if figure["value"] not in body:
                problems.append("%r is not derivable and its value %r appears on none of the "
                                "surfaces that explain it" % (name, figure["value"]))
            else:
                checked += 1
            continue
        try:
            resolved = [render_figures.resolve(document, key) for key in keys]
        except (KeyError, TypeError) as exc:
            problems.append("%r names %s, which %s does not have (%s)" % (name, keys, rel, exc))
            continue
        computed = figure.get("computed")
        want = resolved if len(resolved) > 1 else resolved[0]
        if computed != want:
            problems.append("%r says it was computed from %s = %r; %s holds %r"
                            % (name, keys, computed, rel, want))
            continue
        if name not in formatters:
            problems.append("%r is derivable but has no formatter, so its published value "
                            "cannot be checked" % name)
            continue
        shown = formatters[name](resolved if len(resolved) > 1 else resolved[0])
        if shown != figure["value"]:
            problems.append("figures: %r publishes %s; %s says %s"
                            % (name, figure["value"], rel, shown))
            continue
        checked += 1

    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        return 1
    print("%d figures resolve to the value they publish, in %d file(s)"
          % (checked, len({f["file"] for f in published.get("figures", [])})))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
