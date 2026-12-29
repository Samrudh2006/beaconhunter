"""The console's side of declared infrastructure: a note, and nothing else.

The analysis side is tested in ``tests/test_declared.py``: declaring a host must not
move a score, a band or a published rate. The console is a second surface with its own
chance to break that promise, so it gets its own guard: the note has to be there, in
the words the feature uses everywhere, and the numbers it sits next to have to come
from fields the note cannot reach.

Written as a ``unittest`` case on purpose. CI runs ``python -m unittest discover``, and
a module of bare ``test_*`` functions is collected by pytest and invisible to unittest -
five tests that only ever ran on the box that wrote them. ``check_all.py`` fails when
the two runners disagree, which is how that was caught.

What this cannot check is what the page renders. That is
``scripts/check_declared_console.py``: it drives a real browser over the built console,
loads one capture declared and undeclared, and compares every rendered number.
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "beaconhunter", "web", "app.js")
STYLE = os.path.join(ROOT, "beaconhunter", "web", "style.css")

NOTE = "declared by the operator on "


def app_source():
    with open(APP, encoding="utf-8") as fh:
        return fh.read()


class DeclaredConsoleSurface(unittest.TestCase):
    def test_the_note_carries_who_when_and_from_which_file(self):
        src = app_source()
        start = src.index("function declaredLine(raw)")
        body = src[start:src.index("window.bhDeclaredLine", start)]
        self.assertIn(NOTE, body, "the note does not open with the agreed words")
        self.assertIn("- annotated, not suppressed", body,
                      "the note does not say it is not a suppression")
        self.assertIn("declared_on", body,
                      "the note does not carry the date the operator declared it")
        self.assertIn("d.source", body, "the note does not name the declarations file")
        # A missing date or file must still read as a sentence rather than "on , from ".
        self.assertIn("an unrecorded date", body)
        self.assertIn("a declarations file", body)

    def test_the_note_is_rendered_beside_the_finding_and_in_the_ranking(self):
        src = app_source()
        detail = src[src.index("function renderDetail()"):]
        detail = detail[:detail.index("panel.querySelectorAll")]
        self.assertIn('class="declared"', detail, "the detail panel does not render the note")
        self.assertIn("declaredLine(f.raw)", detail, "the detail panel does not use the shared note")
        table = src[src.index("function renderTable()"):]
        table = table[:table.index("wrap.querySelectorAll")]
        self.assertIn("declared-chip", table, "the ranking row does not mark a declared finding")

    def test_the_note_cannot_reach_a_number(self):
        """Every number on screen comes from a field the annotation does not touch."""
        src = app_source()
        # The score, its band and the row's position are read straight off the finding.
        self.assertIn("num(f.score)", src, "the score is no longer rendered from the finding's score")
        self.assertIn("esc(f.tier)", src, "the band is no longer rendered from the finding's tier")
        # The one place a declaration is consulted in the markup: the chip and the note.
        uses = [line for line in src.splitlines()
                if "declared" in line and ("f.raw" in line or "raw." in line)]
        self.assertTrue(uses, "nothing consults a declaration, so nothing is annotated")
        for line in uses:
            self.assertTrue(("declaredLine" in line or "declared-chip" in line
                             or "raw && raw.declared" in line or "f.raw.declared" in line
                             or "raw.declared" in line), line)
            self.assertNotIn("score", line,
                             "a declaration is consulted while rendering a score: %r" % line)
            self.assertNotIn("tier", line,
                             "a declaration is consulted while rendering a band: %r" % line)
            self.assertNotIn("sort", line,
                             "a declaration is consulted while ordering the ranking: %r" % line)

    def test_the_note_style_reads_as_a_note_not_a_dismissal(self):
        with open(STYLE, encoding="utf-8") as fh:
            css = fh.read()
        rule = re.search(r"\.declared\{([^}]*)\}", css)
        self.assertTrue(rule, "the note has no style of its own")
        body = rule.group(1)
        self.assertNotIn("line-through", body,
                         "a declared finding is struck through: that reads as a dismissal")
        self.assertNotIn("var(--green)", body, "the note is coloured like a cleared verdict")
        chip = re.search(r"\.declared-chip\{([^}]*)\}", css)
        self.assertTrue(chip, "the chip has no style of its own")
        self.assertNotIn("line-through", chip.group(1))

    def test_declaring_a_capture_changes_no_field_the_console_ranks_by(self):
        """The data behind the console: annotate a real result and compare what it renders."""
        from beaconhunter import declared as declaredmod

        with open(os.path.join(ROOT, "results", "index.json"), encoding="utf-8") as fh:
            index = json.load(fh)
        best = max(index["captures"],
                   key=lambda c: (c["flagged_beacons"] + c["flagged_sessions"] + c["flagged_dns"],
                                  c["flagged_beacons"]))
        with open(os.path.join(ROOT, "results", "captures", best["id"] + ".json"),
                  encoding="utf-8") as fh:
            source = json.load(fh)

        plain = json.loads(json.dumps(source))
        annotated = json.loads(json.dumps(source))
        entries = [{"host": row.get("client") or row.get("host"),
                    "destination": row.get("server") or row.get("domain"),
                    "declared_on": "2026-12-29"}
                   for key in ("beacons", "sessions", "dns_tunnels")
                   for row in (annotated.get(key) or [])]
        summary = declaredmod.Declarations(entries, source="operator-infrastructure.json").annotate(annotated)

        self.assertGreater(summary["findings_annotated"], 0,
                           "nothing was annotated, so nothing was tested")
        self.assertEqual(annotated["flagged_beacons"], plain["flagged_beacons"])
        self.assertEqual(annotated["flagged_sessions"], plain["flagged_sessions"])
        self.assertEqual(annotated["flagged_dns"], plain["flagged_dns"])

        def ranked(data):
            rows = []
            for key in ("beacons", "sessions", "dns_tunnels"):
                for row in data.get(key) or []:
                    rows.append((round(row["score"], 6), row.get("tier"),
                                 row.get("client") or row.get("host"),
                                 row.get("server") or row.get("domain")))
            return sorted(rows, key=lambda r: -r[0])

        self.assertEqual(ranked(annotated), ranked(plain),
                         "declaring a host changed the ranking the console shows")


if __name__ == "__main__":
    unittest.main()
