"""Re-parse the committed EVE slice and check what the reader reports on it.

CI cannot read the 278 MB original, and it must not pretend to. This reads the
committed slice of real Suricata output, verifies its sha256 against the
manifest, and checks that the reader still parses every line and still reports
app-layer absence correctly on it.

    python scripts/check_eve_slice.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from beaconhunter import suricata

SLICE = os.path.join(ROOT, "interop", "eve", "eve-slice.jsonl")
MANIFEST = os.path.join(ROOT, "interop", "eve", "manifest.json")


def main() -> int:
    manifest = json.load(open(MANIFEST, encoding="utf-8"))
    digest = hashlib.sha256(open(SLICE, "rb").read()).hexdigest()
    problems = []
    if digest != manifest["sha256"]:
        problems.append("the slice does not match the sha256 in the manifest")
    summary = suricata.summarise(SLICE, example_signature="ETERNALBLUE")
    expected = manifest["expected"]
    if summary["skipped_lines"]:
        problems.append("%d line(s) of real Suricata output did not parse" % summary["skipped_lines"])
    if summary["alerts"] != expected["alerts"]:
        problems.append("alerts: reported %d, manifest says %d" % (summary["alerts"], expected["alerts"]))
    if summary["alerts_without_app_layer"] != expected["alerts_without_app_layer"]:
        problems.append("alerts without an app-layer object: reported %d, manifest says %d"
                        % (summary["alerts_without_app_layer"], expected["alerts_without_app_layer"]))
    example = summary.get("example")
    if expected.get("eternalblue_present"):
        if not example or example["signature_id"] != 2024297:
            problems.append("the ETERNALBLUE record is in the slice but the reader did not report it")
        elif not example["has_app_layer"] is False:
            problems.append("the ETERNALBLUE record was reported as carrying an app-layer object")
    print("slice lines %d, alerts %d, without an app-layer object %d, skipped %d, example %s"
          % (summary["lines"], summary["alerts"], summary["alerts_without_app_layer"],
             summary["skipped_lines"], example["signature"] if example else "none"))
    for problem in problems:
        print("  - " + problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
