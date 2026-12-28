#!/usr/bin/env python3
"""The README header image, and the alt text beside it, must say what the results say.

Two ways the banner can lie. It can be stale: the image said precision 0.618 for
as long as the committed eval said 0.656, because it was drawn by hand and nothing
compared it to results/. And it can disagree with its own alt text, which is the
line a reader without images gets - the README's alt text was right while the
picture was wrong, so the two audiences were told different numbers.

So this guard does both comparisons:

  1. it regenerates the image from results/eval.json and results/bench.json with
     scripts/header.py and requires the committed SVG to be identical, which
     catches a stale figure and a hand edit with the same check;
  2. it reads the figures out of the README's alt text and requires them to be
     the same figures the image states.

    python3 scripts/check_header.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import header  # noqa: E402  (needs the path above)

BANNER = r'<img src="[^"]*beaconhunter-header\.svg"[^>]*alt="([^"]*)"'
CHECKS = [
    ("precision", r"precision ([0-9.]+)"),
    ("recall", r"recall ([0-9.]+)"),
    ("megabytes", r"([0-9,]+(?:\.[0-9])?) MB through the engine"),
    ("seconds", r"through the engine in ([0-9.]+) s"),
    ("detected", r"([0-9]+) of [0-9]+ malware captures"),
    ("malware", r"[0-9]+ of ([0-9]+) malware captures"),
]


def problems(root: str = ROOT) -> list:
    """Everything wrong with the banner under ``root``, as sentences.

    ``root`` is a parameter so a test can point this at a copy with one figure
    broken and watch it be rejected; the result files are always the real ones.
    """
    values = header.figures()
    wanted = header.render(values)
    found = []
    path = os.path.join(root, "docs", "img", "beaconhunter-header.svg")
    try:
        with open(path, encoding="utf-8") as fh:
            committed = fh.read()
    except OSError as exc:
        return ["cannot read docs/img/beaconhunter-header.svg: %s" % exc]
    if committed != wanted:
        detail = ""
        was = re.search(r'font-size="30" font-weight="700">([^<]+)<', committed)
        now = re.search(r'font-size="30" font-weight="700">([^<]+)<', wanted)
        if was and now and was.group(1) != now.group(1):
            detail = ": the image says %s, the results say %s" % (was.group(1), now.group(1))
        found.append("the image is not what scripts/header.py draws from results/%s; "
                     "run python3 scripts/header.py" % detail)

    try:
        with open(os.path.join(root, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
    except OSError as exc:
        return found + ["cannot read README.md: %s" % exc]
    banner = re.search(BANNER, readme)
    if not banner:
        return found + ["README has no header image with alt text"]
    alt = banner.group(1)
    for key, pattern in CHECKS:
        stated = re.search(pattern, alt)
        if not stated:
            found.append("README header alt text no longer states the %s" % key)
        elif stated.group(1) != str(values[key]):
            found.append("README header alt text says %s %s, the results say %s"
                         % (key, stated.group(1), values[key]))
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("PROBLEM " + line, file=sys.stderr)
        return 1
    values = header.figures()
    print("header image and its alt text match the result files (precision %s, recall %s, "
          "%s of %s detected, %s MB in %s s at %s MB/s)"
          % (values["precision"], values["recall"], values["detected"], values["malware"],
             values["megabytes"], values["seconds"], values["rate"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
