#!/usr/bin/env python3
"""How often a killed write leaves the page intact, the plain way and the atomic way.

The claim this measures is the one the fix rests on: a page write interrupted between the
truncate and the fill leaves a partial page, and a write through atomic_io does not. Method:

  - for each of N rounds, create a page holding KNOWN text (64 KB)
  - start a child that overwrites it, once with open(path, "w") and once with
    atomic_io.write_text, and SIGKILL the child at a fixed point in the write
  - record what the page holds afterwards: intact, empty, a prefix of the new text, or
    something else

The kill point is deterministic rather than a race with the clock: both children pause
inside the write (the plain one between the truncate and the rest of the text, the atomic
one inside fsync, before the move), so the parent's kill lands in the window every time.
What this does not measure: a power cut, or a filesystem that ignores fsync.

    python3 scripts/measure_interrupted_write.py [--rounds 5] [--json results/interrupted_write.json]
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

KNOWN = "<html><body>" + ("k" * 65536) + "</body></html>"
NEW = "<html><body>" + ("n" * 65536) + "</body></html>"

PLAIN = """
import sys, time
path, text = sys.argv[1], sys.argv[2]
with open(path, "w", encoding="utf-8") as fh:
    fh.write(text[:10]); fh.flush(); time.sleep(5); fh.write(text[10:])
"""

ATOMIC = """
import os, sys, time
sys.path.insert(0, %r)
import atomic_io
path, text = sys.argv[1], sys.argv[2]
real = os.fsync
def slow(fd):
    real(fd); time.sleep(5)
os.fsync = slow
atomic_io.write_text(path, text)
""" % (os.path.join(ROOT, "scripts"),)


def classify(path):
    with open(path, encoding="utf-8") as handle:
        body = handle.read()
    if body == KNOWN:
        return "intact"
    if body == "":
        return "empty"
    if NEW.startswith(body) and body:
        return "prefix of the new text"
    if body == NEW:
        return "fully written before the kill"
    return "something else"


def one_round(source, folder, name):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(KNOWN)
    child = subprocess.Popen([sys.executable, "-c", source, path, NEW])
    time.sleep(0.5)
    child.send_signal(signal.SIGKILL)
    child.wait()
    outcome = classify(path)
    for leftover in os.listdir(folder):
        if leftover.startswith(".atomic-"):
            os.unlink(os.path.join(folder, leftover))
    return outcome


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--json", default="")
    args = parser.parse_args()
    tally = {"plain": {}, "atomic": {}}
    with tempfile.TemporaryDirectory() as folder:
        for _ in range(args.rounds):
            for label, source, name in (("plain", PLAIN, "plain.html"),
                                        ("atomic", ATOMIC, "atomic.html")):
                outcome = one_round(source, folder, name)
                tally[label][outcome] = tally[label].get(outcome, 0) + 1
    for label in ("plain", "atomic"):
        counts = tally[label]
        print("%-7s %d round(s): %s" % (label, args.rounds,
              ", ".join("%s %d" % (k, v) for k, v in sorted(counts.items()))))
    if args.json:
        target = args.json if os.path.isabs(args.json) else os.path.join(ROOT, args.json)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump({"rounds": args.rounds, "kill_point":
                       "the child pauses inside the write; the parent kills it there",
                       "page_bytes": len(KNOWN), "outcomes": tally}, handle, indent=1)
            handle.write("\n")
        print("wrote %s" % os.path.relpath(target, ROOT))
    return 0 if tally["atomic"] == {"intact": args.rounds} else 1


if __name__ == "__main__":
    sys.exit(main())
