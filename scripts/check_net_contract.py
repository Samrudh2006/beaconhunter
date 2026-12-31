#!/usr/bin/env python3
"""The motion net's contract: one delay, stated once, revealing only what is on screen.

The failure this exists for was live in this repository. `docs/system.js` scheduled the safety
net twice, at 450 ms each time, while its own header promised a 1.2 s timer - and the net
revealed the whole page, so every stagger below the fold had finished before a reader could
scroll to it. The page had a stagger, the code said it had one, and no reader ever saw one.
A second copy of the same net sat inline in `docs/index.html` at 600 ms, which is where a
number that is meant to be a constant goes when nothing holds it.

So this holds five facts about the file, each of which drifted once:

  1. the delay is one constant, declared once, and its number appears once in the script
  2. the net is scheduled from that constant, and nothing schedules `finishAll`
  3. the net reveals only what is on screen when it fires, so the stagger below it plays
  4. the header states what the timer does and carries no delay of its own
  5. no page carries a second net of its own, in a script or as a rule waiting for a class

It also holds the headline split: words are taken from the headline's text nodes, so a headline
carrying markup still staggers instead of silently losing the effect.

    python3 scripts/check_net_contract.py

Exit 0 when every fact holds, 1 when one does not, 3 when there is no system.js to read.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONSTANT = re.compile(r"var\s+NET_MS\s*=\s*(\d+)\s*;")
SCHEDULE = re.compile(r"setTimeout\(\s*net\s*,\s*([A-Za-z_$][\w$]*|\d+)\s*\)")
DELAY_IN_PROSE = re.compile(r"\d+(?:\.\d+)?\s*(?:s|ms)\b")
HEADER = re.compile(r"^/\*.*?\*/", re.S)


def pages(docs: str) -> list:
    found = []
    for base, _dirs, names in os.walk(docs):
        for name in sorted(names):
            if name.endswith(".html"):
                found.append(os.path.join(base, name))
    return found


def main(argv: list) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=ROOT)
    args = parser.parse_args(argv)
    root = os.path.abspath(args.repo)
    script = os.path.join(root, "docs", "system.js")
    if not os.path.exists(script):
        print("cannot decide: there is no docs/system.js in %s" % root, file=sys.stderr)
        return 3
    with open(script, encoding="utf-8") as handle:
        body = handle.read()

    problems = []
    checks = 0

    # 1. one constant, one number
    checks += 1
    declared = CONSTANT.findall(body)
    if len(declared) != 1:
        problems.append("NET_MS is declared %d time(s); the delay has to be one constant"
                        % len(declared))
    else:
        delay = declared[0]
        if len(re.findall(r"\b%s\b" % delay, body)) != 1:
            problems.append("the delay %s appears more than once in system.js: the constant is "
                            "the only place it may be written" % delay)

    # 2. scheduled from the constant, and nothing calls the old page-wide finisher
    checks += 1
    schedules = SCHEDULE.findall(body)
    if len(schedules) != 1:
        problems.append("the net is scheduled %d time(s) by setTimeout(net, ...); it has to be "
                        "scheduled once" % len(schedules))
    elif schedules[0] != "NET_MS":
        problems.append("the net is scheduled with %r, not with the constant NET_MS"
                        % schedules[0])
    if "finishAll" in body:
        problems.append("system.js still names finishAll: the page-wide reveal is what cancelled "
                        "the stagger, and no timer may call it")

    # 3. the net reveals only what is on screen
    checks += 1
    net = re.search(r"function net\(\)\s*\{(.*?)\n  \}", body, re.S)
    if not net:
        problems.append("there is no function net() for the safety timer to call")
    else:
        # Every reveal in the net is guarded by the question, line by line: a body that calls
        # onScreen somewhere and then reveals unconditionally is the page-wide reveal again.
        body_lines = net.group(1).splitlines()
        for line in body_lines:
            if "reveal(" in line and "onScreen(" not in line:
                problems.append("net() reveals without asking what is on screen: %s"
                                % line.strip()[:90])
        if not any("onScreen(" in line for line in body_lines):
            problems.append("net() does not ask what is on screen at all")

    # 4. the header states what the timer does and carries no delay
    checks += 1
    header = HEADER.search(body)
    if not header:
        problems.append("system.js has no header comment stating what the timer does")
    else:
        stated = DELAY_IN_PROSE.findall(header.group(0))
        if stated:
            problems.append("the header states a delay (%s) as well as the constant: two places "
                            "for one number is how the code came to use 450 ms while the header "
                            "said 1.2 s" % ", ".join(sorted(set(stated))))

    # 5. the headline split keeps markup, so it cannot be skipped by a tag in the headline
    checks += 1
    if "createTreeWalker(h1, NodeFilter.SHOW_TEXT" not in body:
        problems.append("the headline split does not walk the headline's text nodes, so a "
                        "headline carrying markup silently loses the stagger")
    if re.search(r"innerHTML\.indexOf\(['\"]<['\"]\)\s*<\s*0", body):
        problems.append("the headline split is skipped when the headline carries markup: a tag "
                        "in the headline is not a reason to drop the effect")

    # 6. no page carries a net of its own, in a script or as a rule waiting for a class
    checks += 1
    found_pages = pages(os.path.join(root, "docs"))
    for page in found_pages:
        with open(page, encoding="utf-8") as handle:
            text = handle.read()
        if "mo-done" not in text:
            continue
        where = os.path.relpath(page, root)
        if "mo-done" in "".join(re.findall(r"<script[^>]*>(.*?)</script>", text, re.S)):
            problems.append("%s carries its own net: a script there adds mo-done, which reveals "
                            "the whole page on its own timer" % where)
        else:
            problems.append("%s still carries a mo-done rule, and nothing adds that class any "
                            "more: a rule that forces every animated element visible at once is "
                            "a trap for whatever adds it next" % where)

    for line in problems:
        print("FAIL %s" % line, file=sys.stderr)
    if problems:
        return 1
    print("ok   %d fact(s) held across system.js and %d page(s): one delay constant, one timer "
          "scheduled from it, an on-screen net, a header with no delay of its own, and no second "
          "net in any page" % (checks, len(found_pages)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
