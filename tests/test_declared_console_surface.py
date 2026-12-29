"""The console's side of declared infrastructure: a note, and nothing else.

The analysis side is tested in ``tests/test_declared.py``: declaring a host must not
move a score, a band or a published rate. The console is a second surface with its own
chance to break that promise, so it gets its own guard: the note has to be there, in
the words the feature uses everywhere, and the numbers it sits next to have to come
from fields the note cannot reach.

What this cannot check is what the page renders. That is
``scripts/check_declared_console.py``: it drives a real browser over the built console,
loads one capture declared and undeclared, and compares every rendered number.
"""

import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "beaconhunter", "web", "app.js")
STYLE = os.path.join(ROOT, "beaconhunter", "web", "style.css")

NOTE = "declared by the operator on "


def app_source():
    with open(APP, encoding="utf-8") as fh:
        return fh.read()


def test_the_note_carries_who_when_and_from_which_file():
    src = app_source()
    start = src.index("function declaredLine(raw)")
    body = src[start:src.index("window.bhDeclaredLine", start)]
    assert NOTE in body, "the note does not open with the agreed words"
    assert "- annotated, not suppressed" in body, "the note does not say it is not a suppression"
    assert "declared_on" in body, "the note does not carry the date the operator declared it"
    assert "d.source" in body, "the note does not name the declarations file"
    # A missing date or file must still read as a sentence rather than "on , from ".
    assert "an unrecorded date" in body and "a declarations file" in body


def test_the_note_is_rendered_beside_the_finding_and_in_the_ranking():
    src = app_source()
    detail = src[src.index("function renderDetail()"):]
    detail = detail[:detail.index("panel.querySelectorAll")]
    assert 'class="declared"' in detail, "the detail panel does not render the note"
    assert "declaredLine(f.raw)" in detail, "the detail panel does not use the shared note"
    table = src[src.index("function renderTable()"):]
    table = table[:table.index("wrap.querySelectorAll")]
    assert "declared-chip" in table, "the ranking row does not mark a declared finding"


def test_the_note_cannot_reach_a_number():
    """Every number on screen comes from a field the annotation does not touch."""
    src = app_source()
    # The score, its band and the row's position are read straight off the finding.
    assert "num(f.score)" in src, "the score is no longer rendered from the finding's score"
    assert "esc(f.tier)" in src, "the band is no longer rendered from the finding's tier"
    # The one place a declaration is consulted in the markup: the chip and the note.
    uses = [line for line in src.splitlines() if "declared" in line and ("f.raw" in line or "raw." in line)]
    for line in uses:
        assert ("declaredLine" in line or "declared-chip" in line or "raw && raw.declared" in line
                or "f.raw.declared" in line or "raw.declared" in line), line
        assert "score" not in line, "a declaration is consulted while rendering a score: %r" % line
        assert "tier" not in line, "a declaration is consulted while rendering a band: %r" % line
        assert "sort" not in line, "a declaration is consulted while ordering the ranking: %r" % line


def test_the_note_style_reads_as_a_note_not_a_dismissal():
    with open(STYLE, encoding="utf-8") as fh:
        css = fh.read()
    rule = re.search(r"\.declared\{([^}]*)\}", css)
    assert rule, "the note has no style of its own"
    body = rule.group(1)
    assert "line-through" not in body, "a declared finding is struck through: that reads as a dismissal"
    assert "var(--green)" not in body, "the note is coloured like a cleared verdict"
    chip = re.search(r"\.declared-chip\{([^}]*)\}", css)
    assert chip and "line-through" not in chip.group(1)


def test_declaring_a_capture_changes_no_field_the_console_ranks_by(tmp_path=None):
    """The data behind the console: annotate a real result and compare what it renders."""
    from beaconhunter import declared as declaredmod

    index_path = os.path.join(ROOT, "results", "index.json")
    with open(index_path, encoding="utf-8") as fh:
        index = json.load(fh)
    best = max(index["captures"],
               key=lambda c: (c["flagged_beacons"] + c["flagged_sessions"] + c["flagged_dns"],
                              c["flagged_beacons"]))
    with open(os.path.join(ROOT, "results", "captures", best["id"] + ".json"), encoding="utf-8") as fh:
        source = json.load(fh)

    plain = json.loads(json.dumps(source))
    annotated = json.loads(json.dumps(source))
    entries = [{"host": row.get("client") or row.get("host"),
                "destination": row.get("server") or row.get("domain"),
                "declared_on": "2026-12-29"}
               for key in ("beacons", "sessions", "dns_tunnels")
               for row in (annotated.get(key) or [])]
    annotated_decl = declaredmod.Declarations(entries, source="operator-infrastructure.json")
    summary = annotated_decl.annotate(annotated)

    assert summary["findings_annotated"] > 0, "nothing was annotated, so nothing was tested"
    assert annotated["flagged_beacons"] == plain["flagged_beacons"]
    assert annotated["flagged_sessions"] == plain["flagged_sessions"]
    assert annotated["flagged_dns"] == plain["flagged_dns"]

    def ranked(data):
        rows = []
        for key in ("beacons", "sessions", "dns_tunnels"):
            for row in data.get(key) or []:
                rows.append((round(row["score"], 6), row.get("tier"), row.get("client") or row.get("host"),
                             row.get("server") or row.get("domain")))
        return sorted(rows, key=lambda r: -r[0])

    assert ranked(annotated) == ranked(plain), "declaring a host changed the ranking the console shows"
