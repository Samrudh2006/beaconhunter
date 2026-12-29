#!/usr/bin/env python3
"""A capture with findings never opens on an empty tab.

The console opened every capture on Beacons. For a capture whose finding is a DNS
tunnel that tab is empty, so the panel read "No findings match this filter" while
the verdict chip said 1 finding - one click to a screen that reads as nothing found,
on a capture that found something.

The rule that picks the tab lives in beaconhunter/web/tabs.js so this guard can run
the real function rather than a copy of it: for every pre-analysed capture the
console ships, the tab the console would open must have rows whenever the capture
has a finding anywhere, the note must say which tab it opened, and a capture with no
finding must keep the plain empty state on Beacons rather than being sent somewhere
else to look busy.

    python3 scripts/check_console_tabs.py
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABS_JS = os.path.join(ROOT, "beaconhunter", "web", "tabs.js")
APP_JS = os.path.join(ROOT, "beaconhunter", "web", "app.js")

RUNNER = """
const tabs = require(process.argv[2]);
const captures = JSON.parse(require("fs").readFileSync(process.argv[3], "utf8"));
const out = captures.map((c) => {
  const counts = tabs.tabCounts(c.data);
  const tab = tabs.pickTab(counts);
  return { id: c.id, counts, tab, note: tabs.tabNote(tab, counts),
           // Every detector the console scores, not just the tabs the rule walks:
           // a rule that forgot a detector would otherwise report the capture as
           // having no findings at all, which is the bug this guard exists for.
           total: (counts.beacons || 0) + (counts.sessions || 0) + (counts.dns || 0) };
});
process.stdout.write(JSON.stringify(out));
"""


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("node is not installed here, so the console's own tab rule cannot be run; "
              "this guard does not pass by default", file=sys.stderr)
        return 1
    with open(APP_JS, encoding="utf-8") as fh:
        app = fh.read()
    problems = []
    # The rule only matters if the console uses it.
    for needle in ("pickTab(counts)", "tabCounts(data)", "tabNote(state.tab, counts)"):
        if needle not in app:
            problems.append("app.js no longer calls %s, so the rule is not what the console does"
                            % needle)

    captures = []
    for path in sorted(glob.glob(os.path.join(ROOT, "docs", "demo", "captures", "*.json"))):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or "beacons" not in data:
            continue  # index.json and the other manifests, not captures
        captures.append({"id": os.path.basename(path), "data": data})
    if not captures:
        print("no pre-analysed captures found to check", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        runner = os.path.join(tmp, "run.js")
        with open(runner, "w", encoding="utf-8") as fh:
            fh.write(RUNNER)
        payload = os.path.join(tmp, "captures.json")
        with open(payload, "w", encoding="utf-8") as fh:
            json.dump(captures, fh)
        got = subprocess.run([node, runner, TABS_JS, payload], capture_output=True, text=True)
    if got.returncode != 0:
        print("the tab rule could not be run: %s" % (got.stderr.strip()[-400:]), file=sys.stderr)
        return 1
    results = json.loads(got.stdout)

    for row in results:
        if row["total"] > 0:
            if (row["counts"].get(row["tab"]) or 0) <= 0:
                problems.append("%s has %d finding(s) but the console opens on %s, which is empty"
                                % (row["id"], row["total"], row["tab"]))
            others = [k for k in ("beacons", "sessions", "dns")
                      if k != row["tab"] and (row["counts"].get(k) or 0) > 0]
            if (others or row["tab"] != "beacons") and not row["note"]:
                problems.append("%s opens on %s without saying so%s"
                                % (row["id"], row["tab"],
                                   (", while %s also has rows" % ", ".join(others)) if others else ""))
        elif row["tab"] != "beacons":
            problems.append("%s has no finding anywhere, so it must keep the plain empty state on "
                            "beacons, not open on %s" % (row["id"], row["tab"]))

    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        return 1
    with_rows = sum(1 for r in results if r["total"] > 0)
    print("%d pre-analysed capture(s) open on a tab that has their findings (%d with findings, "
          "%d genuinely empty)" % (len(results), with_rows, len(results) - with_rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
