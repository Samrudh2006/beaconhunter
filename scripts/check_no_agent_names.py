#!/usr/bin/env python3
"""No agent name on any surface a reader sees.

The rule is the owner's: these projects carry his name and no agent names. A commit
authored by an agent breaks it permanently (scripts/check_commit_identity.py covers
that), and so does a page that tells a reader an agent is holding the key, writing the
report or producing the finding. This is the same rule on the other surface.

What counts as a name: instinct, claude, copilot, openai, anthropic, gpt, llm, bot,
agent, and the model families behind them. What does not: the word "agent" in its
security sense. A "user agent" is an HTTP header, MeshAgent is a malware family, and a
"monitoring agent" is an example of software a host may legitimately poll - all three
appear in this repository for real reasons and none of them tells a reader an agent
produced the output. Every exception below is a phrase, not a file, so a new sentence
still has to justify itself.

    python3 scripts/check_no_agent_names.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FORBIDDEN = re.compile(r"\b(instinct|claude|copilot|openai|anthropic|gpt|llm|bot|agent)s?\b", re.I)

# Surfaces a reader sees: the front page, the docs, the live pages, the console.
SURFACES = ["README.md", "DECISIONS.md", "CITATION.cff"]
SURFACE_DIRS = [("docs", (".md", ".html", ".js", ".txt")),
                (os.path.join("beaconhunter", "web"), (".js", ".html", ".css"))]

# Each exception is a phrase that is a real security term, not a claim about authorship.
ALLOWED = [
    r"user[- ]agent",         # an HTTP header, parsed in http.py
    r"meshagent",             # a malware family in the corpus
    r"monitoring agent",      # an example of software a host may legitimately poll
    r"backup agent",          # the same, as a placeholder in the console
    r"bot management",        # a publisher's own label for a server, in EXTERNAL.md
    r"no agent, bot or",      # the sentence stating this rule
    r"agent or a bot",        # the identity guard's message, quoted in docs
    r"claude code",           # a malware campaign impersonating it, in EXTERNAL.md
    r"the agent is holding",  # the sentence describing this rule
    r"llms?\.txt",           # the machine-readable summary file, named by convention
]


# A document that explains this rule has to be able to name what it forbids. Those
# spans are marked, so the exemption is visible in the file and everything outside them
# is still checked.
SPAN = re.compile(r"<!--\s*agent-names-ok:start\s*-->.*?<!--\s*agent-names-ok:end\s*-->", re.S)


def masked(text: str) -> str:
    """The text with exempt spans blanked out, same length, so offsets still line up.

    The first version replaced a span with its newlines alone, which shifted every
    offset after it: the scan then reported line numbers that pointed at other text and
    applied the exception window to the wrong characters, so a document that used the
    words in their security sense was reported as naming an agent.
    """
    return SPAN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def surfaces():
    for name in SURFACES:
        path = os.path.join(ROOT, name)
        if os.path.exists(path):
            yield path
    for folder, suffixes in SURFACE_DIRS:
        base = os.path.join(ROOT, folder)
        if not os.path.isdir(base):
            continue
        for dirpath, _dirnames, filenames in os.walk(base):
            for filename in sorted(filenames):
                if filename.endswith(suffixes):
                    yield os.path.join(dirpath, filename)


def main() -> int:
    hits = []
    scanned = 0
    for path in surfaces():
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        checked = masked(text)
        for match in FORBIDDEN.finditer(checked):
            # The window is whitespace-normalised, so a phrase that wraps across two
            # lines ("a badly written monitoring\nagent") still matches its exception.
            window = text[max(0, match.start() - 200):match.end() + 200].lower().replace("\n", " ")
            if any(re.search(pattern, window) for pattern in ALLOWED):
                continue
            line = text.count("\n", 0, match.start()) + 1
            line_text = text.splitlines()[line - 1].strip()[:90]
            hits.append((os.path.relpath(path, ROOT), line, match.group(0), line_text))
    if hits:
        for path, number, word, line_text in hits:
            print("FAIL %s:%d names %r: %s" % (path, number, word, line_text))
        print("%d surface(s) scanned, %d hit(s): a reader must not be told an agent made this"
              % (scanned, len(hits)))
        return 1
    print("no agent name on any of %d user-facing surfaces (%d exception phrase(s) are security terms)"
          % (scanned, len(ALLOWED)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
