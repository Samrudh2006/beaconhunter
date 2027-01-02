#!/usr/bin/env python3
"""Every guard that has a case here has been seen refusing a fault it was built for.

A guard that runs and passes has proved one thing: the repository is clean right now. It has
not proved that the guard can fail. A guard whose refusal has never been taken - never
printed FAIL, never exited non-zero - is a guard nobody has tested, and it can be wrong in
the most expensive way: green on the fault it exists to catch.

So each case plants a real fault in a copy of the tree, proves the copy changed, and requires
the guard to refuse it. Then it restores the copy and requires the same guard to pass on the
clean tree, so a guard that refuses everything cannot pass here either.

    python3 scripts/check_guards_fail.py            run every case
    python3 scripts/check_guards_fail.py --list     the cases and the guards without one

The copy is the tracked tree (`git ls-files`), not the repository, so a guard that needs git
history cannot have a case here; the ones that do are named in NO_CASE with the reason.

The ratchet: results/guards_fail.json records how many guards may still be without a case.
This guard refuses when that number grows, so a new guard cannot land without one - and every
case added lowers the ceiling in the same commit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RATCHET = os.path.join(ROOT, "results", "guards_fail.json")

SELF = "scripts/check_guards_fail.py"
# Set on every guard this harness runs. A case for this file runs this file in a copy of the
# tree, which would run its own case, which would run this file again; the copy is told it is
# nested and skips the case for itself, so the recursion stops one level down.
NESTED_ENV = "BH_GUARDS_FAIL_NESTED"

# Guards that cannot have a case in this harness: the reason, and the evidence that backs it.
# A reason with nothing behind it is a claim, and a false exemption is worse than a broken
# guard - a broken guard fails, while a false exemption protects nothing and reads as honest.
# declaration_problems() below requires one of the evidence tokens to appear in the guard's own
# source, so "it needs a browser" has to be a guard whose source mentions a browser.
NO_CASE = {
    # One entry left, and the reason is the one thing this box cannot supply. Two others were
    # here this morning with reasons that turned out to be wrong: check_route said "needs a
    # Chrome binary" (Chrome and node are both here; what was in the way was a 12 s wait) and
    # check_detection_canary said "needs the fetched capture corpus" (two of its three canaries
    # ship in the repository and run anywhere). Both have cases now.
    "scripts/check_readme_render.py": (
        "makes HEAD requests to cited URLs",
        ["urlopen"]),
}

# (guard, [(mutation, ...)]), where a mutation is one of
#   ("replace", path, old, new) ("append", path, text) ("empty", path)
#   ("insert_before", path, anchor, text)
def _held_out_beacon_tp() -> int:
    """The beacon detector's held-out true positives, which the page's proof line states."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "results", "holdout.json"), encoding="utf-8") as handle:
        return json.load(handle)["held_out"]["beacons"]["tp"]


def _endpoints_matched() -> int:
    """The combined endpoints found, as results/eval.json states it."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "results", "eval.json"), encoding="utf-8") as handle:
        return json.load(handle)["combined"]["endpoints_matched"]


def _beacon_recall() -> str:
    """The beacon detector's published recall as the chart draws it: three decimals."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "results", "eval.json"), encoding="utf-8") as handle:
        data = json.load(handle)
    row = next(t for t in data["thresholds"] if t["threshold"] == 55)
    return "%.3f" % row["recall"]


def _combined_recall() -> str:
    """The combined recall as results/eval.json spells it, for the picture's text node."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "results", "eval.json"), encoding="utf-8") as handle:
        value = json.load(handle)["combined"]["recall"]
    # The picture draws three decimals, so the literal it is matched against has three.
    return "%.3f" % value


def _combined_precision() -> str:
    """The combined precision as results/eval.json spells it, so a case cannot rot when it moves."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "results", "eval.json"), encoding="utf-8") as handle:
        value = json.load(handle)["combined"]["precision"]
    return json.dumps(value)


def _corpus_captures() -> int:
    """The corpus size the pages are measured on, read from the result file that owns it."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "results", "eval.json"), encoding="utf-8") as handle:
        return len(json.load(handle)["captures"])


CASES = [
    # The console's route parser, made to ignore the link. This guard used to be exempt with the
    # reason that a planted route fault made the probe wait out its own per-case timeout: one
    # 12 s wait served both "the page booted" and "the route applied", so four routed cases spent
    # 48 s per viewport saying the same thing. The probe now waits for the boot with the generous
    # budget and for the route with a short one, and stops at the first routed link that never
    # opens its capture - so this fault is refused in seconds and the exemption is gone.
    # The canary record is the guard's subject: a score the capture does not produce must be
    # refused. This guard used to be exempt as "needs the fetched capture corpus", which was
    # only ever true of one of its three canaries - the iodine tunnel and the beacon fixture
    # both ship in the repository, and they run everywhere. Measured: 2.7 s.
    # A chart states numbers nothing else on the page reads: the caption names the result file, the
    # picture is the claim. One value edited to a number the result files do not produce is the
    # fault charts.py --check exists to refuse, and it arrived here the day it gained a --check -
    # a script that can refuse is a guard, and a guard needs a case.
    ("scripts/charts.py", [
        ("replace", "docs/charts/precision-recall.svg",
         'font-weight="400">%s</text>' % _beacon_recall(), 'font-weight="400">0.410</text>')]),
    # The landing script is a copy of the fleet's canonical file and its whole subject is drift: one
    # line added to the copy changes the bytes, so the hash no longer matches the recorded literal and
    # the guard has to say so by name. The fault goes in the copy, not in the literal - the copy is
    # what a person edits by accident.
    ("scripts/check_push_copy.py", [
        ("replace", "scripts/push.sh", "#!/bin/bash\n", "#!/bin/bash\n# a line nobody reviewed\n")]),
    ("scripts/check_detection_canary.py", [
        ("replace", "bench/positive-detection.json", '"score": 70.1', '"score": 70.2')]),
    # The extension list hashed in the order the server sent it, not sorted. With one extension
    # the order cannot matter, and with two the sorted order here happens to equal the sent
    # order, so the case reverses the list instead: the vector's hash changes and the guard
    # names the value FoxIO publishes.
    # The header names hashed as the client wrote them. Lower-casing them is the mistake that
    # looks right - it is what a header lookup usually does - and the vector's hash changes.
    # A generator whose refusing form the gate stopped running. This is the shape of the four
    # reds across three lanes in one night: the file is generated, the generator is a hand-run
    # step, and nothing in the sweep refuses a stale one.
    # The direction margin is regenerated from the committed results, so the fault is a number
    # in the file that the generator would not write. It arrived here the day it gained a
    # --check: a script that can refuse is a guard, and a guard needs a case.
    ("scripts/measure_direction_margin.py", [
        ("json_field", "results/direction_margin.json", "net_points_if_direction_earned", 16.0)]),
    # The page's build line made to name a commit the record does not: the writer and the tree
    # still agree, so stamp_build.py --check passes, and the reader meets a build that is not
    # the one they are reading. That is the fault the reader check exists for.
    # The console rendering a field as undefined. The writer and the tree still agree, so
    # stamp_build.py --check passes and only a reader sees it - which is the fault, and the one
    # ganana shipped. The mutation names no sha, so it does not rot when the build moves.
    # A guard runner that stopped handing the quiet-git environment to its children. The fault is
    # invisible until a repack races a read, so the check is the source plus a measured probe.
    ("scripts/check_git_quiet.py", [
        ("replace", "scripts/check_all.py",
         "capture_output=True, text=True, env=quiet_git.env())",
         "capture_output=True, text=True)")]),
    ("scripts/check_build_reader.py", [
        ("replace", "docs/demo/app.js", 'slot.textContent = "build " + short;',
         'slot.textContent = "build " + undefined;')]),
    ("scripts/check_generator_checks.py", [
        ("replace", "scripts/check_all.py", '("measure_direction_margin.py", ["--check"]),',
         '("measure_direction_margin.py", []),')]),
    ("scripts/check_ja4h_vector.py", [
        ("replace", "beaconhunter/ja4.py", 'header_hash = (hashlib.sha256(",".join(names).encode()).hexdigest()[:12]',
         'header_hash = (hashlib.sha256(",".join(n.lower() for n in names).encode()).hexdigest()[:12]')]),
    ("scripts/check_ja4s_vector.py", [
        ("replace", "beaconhunter/ja4.py", "values = [_hex(e) for e in ext_list]",
         "values = [_hex(e) for e in reversed(ext_list)]")]),
    ("scripts/check_route.py", [
        ("replace", "docs/demo/app.js",
         r'const hash = location.hash.replace(/^#\/?/, "").split("/");',
         "const hash = [];")]),
    # The count moves every time a test lands, so the fault is derived from the file rather
    # than written down here: a hard-coded count is a case that rots silently the next time
    # the suite grows.
    ("scripts/check_test_count.py", [
        ("decrement", "README.md", r"\*\*(\d+) tests\*\*")]),
    ("scripts/check_figures.py", [
        ("replace", "results/eval.json", '"precision": ' + _combined_precision(), '"precision": 0.914')]),
    ("scripts/render_figures.py", [
        ("replace", "results/eval.json", '"precision": ' + _combined_precision(), '"precision": 0.914')]),
    ("scripts/check_asset_stamps.py", [
        ("append", "docs/theme.css", "\n/* a byte the stamp does not know about */\n")]),
    ("scripts/check_page_complete.py", [
        ("empty", "docs/facts.html")]),
    ("scripts/check_type_scale.py", [
        ("replace", "docs/theme.css", "font-size:var(--fs-13)", "font-size:13px")]),
    ("scripts/check_mobile_layout.py", [
        ("insert_before", "docs/index.html", "</style>", ".hero h1{order:1}")]),
    ("scripts/check_no_agent_names.py", [
        ("insert_before", "docs/facts.html", "</body>", "<p>Claude wrote this page.</p>")]),
    ("scripts/render_llms.py", [
        ("append", "docs/llms.txt", "an extra line the renderer did not write\n")]),
    ("scripts/render_eval_table.py", [
        ("replace", "results/eval.json", '"endpoints_matched": %d' % _endpoints_matched(),
          '"endpoints_matched": 20')]),
    # json_field, not replace: the corpus count is a measured value that moves when the corpus
    # does, and a literal here rots the moment it moves - the harness then reports the rotted
    # literal as a failure of the guard it was meant to prove.
    ("scripts/render_declared_section.py", [
        ("json_field", "results/declared.json", "captures", 23)]),
    # The hero mark is drawn from results/eval.json into the page; a result that moves and a
    # page that does not is the fault this proves the renderer refuses.
    # An external row measured by an engine this tree no longer is: the pages quote it.
    ("scripts/check_external_freshness.py", [
        ("replace", "results/external.json", '"engine_digest": "', '"engine_digest": "0')]),
    ("scripts/render_hero.py", [
        ("replace", "results/eval.json", '"score": 14.8', '"score": 15.8')]),
    # A document that quotes a result file: the number moves, the document does not.
    # A summary tile on the page against the result files it is generated from.
    ("scripts/check_summary_claims.py", [
        ("replace", "docs/index.html", "beacons %d TP" % _held_out_beacon_tp(),
         "beacons 8 TP")]),
    # A rate that is a sentence on the page, recomputed from the per-capture results.
    ("scripts/check_fp_rate.py", [
        ("replace", "results/fp_rate.json", '"findings": 0', '"findings": 1')]),
    # A measurement of what a telemetry gate would cost, against its own arithmetic.
    ("scripts/measure_telemetry_gate.py", [
        ("bump_number", "results/telemetry_gate.json", "gated.fp")]),
    # The Python floor the project promises, against the floor its files hold.

    # Two more colours, both measured as refusals before the cases were written: the muted text
    # lightened on the light ground, and the body ink set to the paper colour. They were skipped
    # once because their exit codes were read off a pipeline, which is a false pass in the
    # direction that hides a fault. The value a case mutates to is a colour the guard renders,
    # not a value it searches for, so a colour the tree carries elsewhere cannot satisfy it.
    # The colour is stated twice in theme.css and the later statement wins, so a case that
    # mutates the first one changes nothing the page renders: the guard passed with that fault
    # planted, which is how this was found. These two name the declaration that applies.
    ("scripts/check_theme_contrast.py", [
        ("replace", "docs/theme.css", " --muted:#55677e;\n", " --muted:#c3d2e6;\n")]),
    ("scripts/check_theme_contrast.py", [
        ("replace", "docs/theme.css", " --ink:#0b1a2b; --soft", " --ink:#eef3fb; --soft")]),
    # A colour that reads on the light ground and disappears on the dark one: the dark theme's
    # button label set to white on the pale dark-theme accent - the 2.06:1 the guard's docstring
    # names, on the one control a visitor is meant to press.
    ("scripts/check_theme_contrast.py", [
        ("replace", "docs/index.html", "--cta-ink:#141210", "--cta-ink:#ffffff")]),
    # The one throughput the repository publishes, against the committed bench.
    ("scripts/check_throughput.py", [
        ("replace", "results/bench.json", '"totals"', '"totals_unused"')]),
    # The header image's alt text against the results it claims.
    ("scripts/check_header.py", [
        ("replace", "README.md",
         "precision %s and recall %s" % (_combined_precision().strip('"'), _combined_recall()),
         "precision %s and recall 0.954" % _combined_precision().strip('"'))]),
    # The zeek interop fixture against the manifest that records what it contains.
    ("scripts/check_zeek_fixture.py", [
        ("replace", "interop/zeek/manifest.json", '"connections": 5', '"connections": 6')]),
    # A date on a page that no result file states - the caption that said 2026-12-27 while
    # results/live.json said 2026-12-29.
    ("scripts/check_measured_dates.py", [
        ("replace", "docs/index.html", "measured 2026-12-29", "measured 2026-12-27")]),
    # A limit in the README that names a test the suite does not have: the table maps each
    # limit to what holds it, so a renamed test is a limit held by nothing. Not a deleted
    # bullet or a missing section - those prove the guard notices a shape, not a claim.
    ("scripts/check_limits_backed.py", [
        ("replace", "README.md",
         "`test_every_covered_row_cites_a_function_that_exists`",
         "`test_that_does_not_exist`")]),
    # A number on the landing page that no longer matches the results it claims: the page is
    # written by hand, which is how a figure drifts from the result file it reports.
    ("scripts/check_page.py", [
        ("replace", "docs/index.html", "504,864", "504,865")]),
    # A figure in the README's results table that no longer matches the result file: the
    # table is the page a reader checks first, and a hand-edited cell is how it drifts.
    ("scripts/check_readme.py", [
        ("bump_json", "results/eval.json", "combined.precision", "README.md")]),
    # A document that quotes a result file: the number moves, the document does not. The guard
    # exists so a doc cannot keep claiming a figure the results no longer state.
    ("scripts/check_doc_results.py", [
        ("replace", "docs/DEVELOPMENT.md", "run over all 24 captures",
         "run over all 23 captures")]),
    # The page's own description, against the captures the results actually hold: a hand-edited
    # summary sentence is how a page starts claiming a corpus it did not measure.
    # The corpus count is measured, so the literal is built from results/eval.json rather than
    # typed: a typed count rots on the next corpus change and the harness reports the rot as a
    # failure of the guard it was meant to prove.
    ("scripts/check_page_claims.py", [
        ("replace", "docs/index.html",
         "measured on %d public captures" % _corpus_captures(),
         "measured on %d public captures" % (_corpus_captures() - 1))]),
    # Every workflow's check invocation renamed at once: no CI check is left to compare, and a
    # guard that printed "0 checked" as parity would call that a pass.
    ("scripts/check_ci_parity.py", [
        ("empty", ".github/workflows/tests.yml"),
        ("empty", ".github/workflows/container.yml"),
        ("empty", ".github/workflows/nightly.yml"),
        ("empty", ".github/workflows/publish.yml"),
        ("empty", ".github/workflows/sigma.yml"),
        ("empty", ".github/workflows/action-selftest.yml")]),
    # A guard that imports a module the job running it does not install: the check passes here
    # and the CI job fails on import. The mutation is a module name, not a value a source file
    # carries, so there is no way for it to be accidentally valid.
    ("scripts/check_ci_installs.py", [
        ("replace", "scripts/check_page.py", "import json", "import json\nimport yaml")]),
    # The console's tab rule, made to open on the default tab whatever the capture holds: the
    # guard exists because a capture with findings opened on a tab that had none. The mutation is
    # a line of JavaScript, so there is no value for the source to carry by accident.
    # A cap that cuts into the scores the held-out replay can see. The mutation shrinks the
    # beacon cap below the worst capture's count at the lowest scanned threshold, which is the
    # fault the guard exists to catch: an endpoint above the threshold ranked below the cut
    # would be published as a miss the detector never had a chance at.
    # The slow-beat sweep's own check: a stored sweep that no longer matches a fresh one is
    # a decision recorded against numbers the tree does not produce. The field is set rather
    # than a literal replaced, so the case cannot rot when the sweep's counts change.
    ("scripts/measure_slow_beat.py", [
        ("json_field", "results/slow_beat_rule.json", "would_be_flagged", 99)]),
    # The beacon-miss census: a stored count that no longer matches a fresh read is a decision
    # recorded against a corpus the tree no longer describes. The field is set rather than a literal
    # replaced, so the case cannot rot when the census moves.
    ("scripts/measure_beacon_misses.py", [
        ("json_field", "results/beacon_misses.json", "beacon_caught", 99)]),
    ("scripts/check_candidate_cap.py", [
        ("replace", "beaconhunter/evaluate.py",
         "BEACON_ARCHIVE_CAP = 40", "BEACON_ARCHIVE_CAP = 5")]),
    ("scripts/check_console_tabs.py", [
        ("replace", "beaconhunter/web/tabs.js",
         "    if ((counts[TAB_ORDER[i]] || 0) > 0) return TAB_ORDER[i];",
         "    return TAB_ORDER[i];")]),
    # A status read after a pipe, in a file that sets pipefail: correct only while that line
    # stands, which is the weaker of the two shapes the guard reports.
    ("scripts/check_shell_status.py", [
        ("append", "scripts/gate.sh",
         "\npython3 scripts/check_all.py --resume 2>&1 | tail -3\necho \"exit=$?\"\n")]),
    # The same shape in a hook that sets no pipefail, where the status is the last command's and
    # a failing guard reads as a pass.
    ("scripts/check_shell_status.py", [
        ("append", ".githooks/pre-commit",
         "\nrc=\"$(grep -c test README.md | wc -l)\"\necho \"rc=$?\"\n")]),
    # The motion net's contract, one fault per case so each fact is proved on its own. The real
    # page carried all of them at once: the net scheduled twice at 450 ms while the header said
    # 1.2 s, the net revealing the whole page, a second net inline in the page, and a headline
    # split that skipped any headline carrying markup.
    # The declaration measurement's own check, which the sweep now runs: a results file whose
    # numbers no longer match a fresh measurement is stale, and the page quotes them.
    ("scripts/measure_declared.py", [
        ("json_field", "results/declared.json", "findings_annotated", 175)]),
    ("scripts/check_net_contract.py", [
        ("replace", "docs/system.js", "  setTimeout(net, NET_MS);", "  setTimeout(net, 450);")]),
    ("scripts/check_net_contract.py", [
        ("append", "docs/system.js", "\n  setTimeout(finishAll, NET_MS);\n")]),
    ("scripts/check_net_contract.py", [
        ("replace", "docs/system.js", "and a safety timer reveals what is on",
         "and a 1.2 s safety timer reveals what is on")]),
    ("scripts/check_net_contract.py", [
        ("replace", "docs/system.js", "if (onScreen(armed[i])) reveal(armed[i]);",
         "reveal(armed[i]);")]),
    ("scripts/check_net_contract.py", [
        ("replace", "docs/system.js", "var NET_MS = 1200;", "var NET_MS = 1200;\n  var NET_MS_OLD = 1200;")]),
    ("scripts/check_net_contract.py", [
        ("replace", "docs/system.js",
         "var walk = document.createTreeWalker(h1, NodeFilter.SHOW_TEXT, null);",
         "var walk = document.createTreeWalker(h1, NodeFilter.SHOW_ELEMENT, null);")]),
    # The rule without the timer: the class is gone from every page, and a leftover rule that
    # forces every animated element visible at once is what the next page to add the class gets.
    ("scripts/check_net_contract.py", [
        ("insert_before", "docs/facts.html", "</body>",
         "<style>html.mo-done .mo{opacity:1 !important}</style>")]),
    ("scripts/check_net_contract.py", [
        ("insert_before", "docs/facts.html", "</body>",
         '<script>setTimeout(function(){document.documentElement.classList.add("mo-done")},600)</script>')]),
    # The console's declared note, silenced. The guard's own note comes from declaredLine(), which
    # is the function that turns a row's declared field into the sentence a reader sees; the three
    # faults planted before this one - annotate() returning early, matchDeclaration() returning
    # null - were in code this guard never exercises, which is why they left it green.
    ("scripts/check_declared_console.py", [
        ("replace", "beaconhunter/web/app.js",
         "function declaredLine(raw) {\n  const d = raw && raw.declared;",
         "function declaredLine(raw) {\n  return \"\";\n  const d = raw && raw.declared;")]),
    # One byte changed in an engine module after the published evaluation was taken: the file
    # still names the engine it was measured on, and the tree is no longer that engine.
    ("scripts/check_eval_freshness.py", [
        ("replace", "beaconhunter/analyze.py", "THRESHOLD_CEILING", "THRESHOLD_CEILING ")]),
    ("scripts/check_assets.py", [
        ("insert_before", "docs/index.html", "</body>", '<img src="nope.png" alt="missing">')]),
    # The ratchet turned against itself: a case names a guard that is not there, so the guard it
    # was written for is uncovered while the ceiling says none may be - the fault this file
    # exists to catch, a guard landing without a case. The mutated name carries no digits, so it
    # cannot be a value the tree already holds somewhere. The copy has no repository, so the
    # nested run makes the ratchet decision only, through the same function and the same sentence
    # a real run prints.
    ("scripts/check_guards_fail.py", [
        # The mutation replaces the FIRST match in this file, so the target is a case tuple
        # written above it. Naming a guard's own quoted name here matched this line instead, the
        # real case stayed intact, and the guard passed with its fault planted - which is how
        # both of these constraints were found.
        ("replace", "scripts/check_guards_fail.py",
         '("scripts/check_test_count.py", [', '("scripts/check_test_count_typo.py", [')]),
]


# Guards whose case needs a repository - the history, the index, or the tracking of a path.
# They run against the repository itself rather than a copy, because a copy has no .git and
# the fault would be invisible there (a stamp read from the history decides nothing and
# writes nothing). Each case restores the tree from git when it is done, and refuses to start
# if the tree is not clean, so a killed run leaves nothing behind that git cannot undo.
HISTORY_CASES = [
    # The fault this guard exists for is the silent one: the file differs and git calls it
    # clean. So the case makes git call it clean - assume-unchanged - rather than leaving a
    # modification git would report, which the guard deliberately leaves alone.
    # The identity guard reads the commit fields, the tag objects and the messages. Each fault is
    # planted where it lives: an annotated tag written by a tool, which no commit check covers,
    # and a commit message crediting somebody else while both identity fields stay clean.
    # The index holding a blob that is not the bytes on disk. The guard skipped exactly this path
    # until 2027-01-02, because git reports it as changed and the guard treated a reported path as
    # visible and therefore not its business: it counted 527 files on a clean tree and 526 with the
    # fault planted, silently dropping the one it could not explain. It runs here rather than in a
    # file copy because a copy has no index to plant anything in, and the guard says so - which is
    # how its two older cases came to be counted as undecided rather than proved.
    ("scripts/check_worktree_matches_index.py", [
        ("index_stale", "README.md")]),
    ("scripts/check_commit_identity.py", [
        ("annotated_tag", "v-case", "Instinct Agent", "agent@instinct.com")]),
    ("scripts/check_commit_identity.py", [
        ("trailer", "Co-Authored-By: Claude <noreply@anthropic.com>")]),
    # Two of the positions the throughput figure is published in, made wrong without naming a
    # value: prefixing a digit breaks whatever number is there, so the case cannot rot when the
    # bench is re-measured. The peak-memory one is the position that was unguarded when the guard
    # read the last file it happened to open.
    ("scripts/check_throughput.py", [
        ("replace", "docs/facts.html", "peak memory ", "peak memory 9")]),
    ("scripts/check_throughput.py", [
        ("replace", "docs/facts.html", "Across the two hosts measured the median moved from ",
         "Across the two hosts measured the median moved from 9")]),
    # A bench tied to a commit the engine has moved past: the figure still reads as current and
    # describes code that no longer exists. It reads git for the engine's newest commit, so the
    # case belongs with the history cases - in a copy with no repository the guard says it could
    # not compare and passes, which is a true statement and proves nothing about this fault.
    ("scripts/check_throughput.py", [
        ("json_field", "results/bench.json", "commit", "0000000")]),
    ("scripts/check_worktree_matches_index.py", [
        ("replace", "docs/theme.css", "--paper:#eef3fb", "--paper:#eef3fa"),
        ("assume_unchanged", "docs/theme.css")]),
    ("scripts/check_cited_sources.py", [
        ("insert_before", "docs/index.html", "</body>",
         "<p>see results/nonexistent.json</p>")]),
    ("scripts/check_demo_zip.py", [
        ("append", "docs/demo/app.js", "\n/* not in the zip */\n")]),
    # The stamp is over the result files, not over the page: changing the page would leave
    # the citation correct. So the case moves a number the page cites.
    # The floor is checked against the source, and the source list comes from git.
    ("scripts/check_python_floor.py", [
        ("replace", "pyproject.toml", 'requires-python = ">=3.9"',
         'requires-python = ">=3.10"')]),
    # A provenance claim a reader cannot check. It resolves shas through git, so it belongs
    # with the history cases: in a copy every sha is missing and the guard cannot decide.
    ("scripts/check_commit_claims.py", [
        ("replace", "docs/facts.html", "Every fact on this page is generated",
         "Every fact on this page describes commit <code>8a5b4a2</code> and is generated")]),
    ("scripts/stamp_facts.py", [
        ("replace", "results/eval.json", '"precision": ' + _combined_precision(), '"precision": 0.912')]),
    # The build stamp names a commit a reader can check. It reads that commit from git, so a
    # copy with no .git would decide nothing and pass: the case belongs here, against the
    # repository, and the fault is a page naming a different commit than the newest published
    # one - the shape a deploy leaves behind when it bundles a page with a later commit.
    # The attribute that pins every checkout's bytes, changed to the one that lets git convert.
    # The guard reads git, so it belongs with the history cases.
    ("scripts/check_checkout_bytes.py", [
        ("replace", ".gitattributes", "* -text", "* text")]),
    # The port's matched address for a capture, replaced by one no file carries: the table still
    # claims the original, so the guard has to say the RITA cell and the port disagree. The value
    # is TEST-NET-3, which is absent from the tree - checked before writing this.
    # A test renamed out of collection between one commit and the next: the suite still passes,
    # the README count guard agrees with the suite, and only the previous commit saw the test.
    # This guard reads HEAD and HEAD~1, so the fault is committed in the clone the case runs in.
    ("scripts/check_suite_delta.py", [
        ("replace", "tests/test_guards_fail.py",
         "    def test_a_replace_changes_the_bytes_in_the_copy(self):",
         "    def _disabled_replace_changes_the_bytes_in_the_copy(self):")]),
    ("scripts/check_comparison_table.py", [
        ("replace", "comparison/results.json",
         '"c2_matched": [\n    "89.110.110.119"', '"c2_matched": [\n    "203.0.113.77"')]),
    # The manifest's own count of what the committed slice contains, moved by one: the reader
    # parses the slice, so it reports 301 and the manifest would say 302. The mutated value is
    # absent from the manifest before the mutation, which is checked by the harness's own line.
    ("scripts/check_eve_slice.py", [
        ("replace", "interop/eve/manifest.json", '"alerts": 301', '"alerts": 302')]),
    # A results file changed without the pages being re-stamped: the pages then claim a results
    # content that is no longer the tree's. The stamp reads the tracked content, so this belongs
    # with the history cases.
    ("scripts/stamp_data_commit.py", [
        ("replace", "results/index.json", '"captures"', '"captures_unused"')]),
    # A figure drawn into the header image that no longer matches the results: the picture claims
    # 0.914 precision while every result file says 0.913, and 0.914 is absent from the results.
    ("scripts/check_svg_claims.py", [
        ("replace", "docs/img/beaconhunter-header.svg",
         ">%s / %s<" % (_combined_precision().strip('"'), _combined_recall().strip('"')),
         ">0.914 / 0.955<")]),
    # A figure in the README's results table changed to one no result file carries: 0.481 appears
    # nowhere in results/, so the guard has to call the row stale. It reads the row at HEAD, which
    # the clone makes possible.
    ("scripts/check_readme_row_numbers.py", [
        ("bump_json", "results/eval.json", "combined.precision", "README.md")]),
    # The v1 Initial salt made wrong by one nibble. Every QUIC packet then fails to authenticate
    # and no fingerprint is produced, which is what a mistyped version salt looks like in
    # production: no error, no output, and a page that says QUIC is supported.
    ("scripts/check_quic_crypto.py", [
        ("replace", "beaconhunter/quic_crypto.py",
         "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
         "38762cf7f55934b34d179ae6a4c80cadccbb7f0b")]),
    # A guard carrying a copy of a measured number. The sweep reads scripts/ for quoted literals
    # that results/ also states, so planting one in check_page.py raises the count past the
    # ceiling in results/guard_constants.json - which is the refusal this case needs.
    ("scripts/check_guard_constants.py", [
        ("replace", "scripts/check_page.py", "def main() -> int:",
         'COPIED = "%s"\n\n\ndef main() -> int:' % _combined_precision().strip('"'))]),
    ("scripts/stamp_build.py", [
        ("replace", "docs/index.html", '<meta name="build" content="',
         '<meta name="build" content="0000000')]),
]


def history_sweep(guards: dict, fsck: bool = False) -> int:
    """Run the cases that need a repository, in a throwaway worktree of it.

    These cases need git - a stamp read from history decides nothing in a copy - and the earlier
    version planted the fault in the working tree itself, restoring with `git checkout -- .` in a
    finally. A finally covers a normal exit and an exception; it does not cover a kill. A harness
    that dies mid-case leaves a corrupted artefact behind, and the next run reads a tree the last
    one damaged. Two lanes on the fleet were bitten by exactly that today.

    So the fault is planted in `git worktree add --detach` of HEAD instead: same objects, same
    history, its own working tree. Nothing here can touch the tree the reader is looking at, there
    is no restore to get right, and a kill leaves a temporary directory rather than a damaged
    artefact. The real tree is still checked afterwards - HEAD unmoved, worktree clean - which is
    now a stronger claim than before, because the run had no business touching it at all.

    The deep check is `git fsck --connectivity-only`, which takes minutes on this filesystem, so
    it is a flag the nightly passes rather than something every local run pays for.
    """
    # The tree does not have to be clean any more, and that is the point of the worktree: the
    # cases run against HEAD in a scratch copy, so uncommitted work in the real tree is neither
    # at risk nor in the way. What is checked afterwards is that the run left the real tree
    # exactly as it found it.
    status_before = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                                   capture_output=True, text=True).stdout
    head_before = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                 text=True).stdout.strip()
    problems = []
    scratch = tempfile.mkdtemp(prefix="bh-history-")
    tree = os.path.join(scratch, "tree")
    # A clone, not a worktree: some guards read the content through git at HEAD (the SVG claims,
    # the README row numbers), so a fault planted in the working tree is invisible to them - the
    # case then passes with the fault planted, which is worse than no case. A clone has its own
    # object store, so the mutation can be committed there and the guard sees it at HEAD, while
    # nothing is written into the repository the reader is looking at.
    added = subprocess.run(["git", "clone", "-q", "--local", "--no-hardlinks", ROOT, tree],
                           capture_output=True, text=True)
    if added.returncode != 0:
        shutil.rmtree(scratch, ignore_errors=True)
        print("FAIL could not make a scratch worktree, so no history case could run: %s"
              % (added.stderr or "").strip()[:160], file=sys.stderr)
        return 3
    base = subprocess.run(["git", "-C", tree, "rev-parse", "HEAD"], capture_output=True,
                          text=True).stdout.strip()
    try:
        return _history_cases_in(tree, guards, problems, head_before, status_before, fsck, base)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _history_cases_in(tree: str, guards: dict, problems: list, head_before: str,
                      status_before: str, fsck: bool, base: str) -> int:
    """The cases themselves, run inside the scratch worktree."""
    for guard, mutations in HISTORY_CASES:
        clean = run(guard, guards[guard], tree)
        if clean.returncode != 0:
            problems.append("%s: refuses the clean tree, so its case proves nothing: %s"
                            % (guard, (clean.stderr or clean.stdout).strip()[:160]))
            continue
        try:
            for mutation in mutations:
                apply(tree, mutation)
            # Commit the fault in the clone, so a guard that reads HEAD sees it. The clone's own
            # object store takes the commit; the repository the reader sees is untouched.
            # The scaffolding commit carries the identity the base commit carries, not a
            # "mutation" identity of its own: a case for the guard that reads identities would
            # otherwise be refused by the harness's own commit and prove nothing about its fault.
            who = subprocess.run(["git", "-C", tree, "log", "-1", "--format=%an%x00%ae"],
                                 capture_output=True, text=True).stdout.strip().split("\x00")
            message = "the fault this case plants"
            for mutation in mutations:
                if mutation[0] == "trailer":
                    message += "\n\n" + mutation[1]
            # A fault that lives in the index cannot survive this commit: `git commit -a` restages
            # every modified path from the worktree, which is exactly the bytes the fault withholds.
            # Measured on 2027-01-02 - the index_stale case passed with the fault planted, because
            # the scaffolding commit had already erased it.
            if not any(m[0] == "index_stale" for m in mutations):
                subprocess.run(["git", "-C", tree,
                                "-c", "user.name=%s" % (who[0] if who else "mutation"),
                                "-c", "user.email=%s" % (who[1] if len(who) > 1 else "mutation@example.invalid"),
                                "commit", "-q", "-a", "--allow-empty", "-m", message],
                               capture_output=True, text=True)
            broken = run(guard, guards[guard], tree)
        finally:
            for mutation in mutations:
                if mutation[0] == "annotated_tag":
                    # A tag is not part of the working tree, so the reset below leaves it behind
                    # and the next case starts in a clone that is already refusing.
                    subprocess.run(["git", "-C", tree, "tag", "-d", mutation[1]],
                                   capture_output=True)
                if mutation[0] == "assume_unchanged":
                    subprocess.run(["git", "update-index", "--no-assume-unchanged",
                                    mutation[1]], cwd=tree, capture_output=True)
            # Back to the sha the clone started at, not HEAD~1: a case whose mutation produced
            # no change makes no commit, and HEAD~1 would then walk past the real tip and leave
            # every later case reading a clone that is one commit behind.
            subprocess.run(["git", "-C", tree, "reset", "-q", "--hard", base],
                           capture_output=True)
            subprocess.run(["git", "-C", tree, "checkout", "--", "."], cwd=tree,
                           capture_output=True)
        if broken.returncode == 0:
            problems.append("%s: passed with the fault planted" % guard)
            continue
        said = (broken.stderr or broken.stdout).strip()
        if "Traceback" in said:
            # A crash is not a refusal. The guard has to say what is wrong and exit non-zero,
            # or a case here would be proving that it falls over.
            problems.append("%s: crashed instead of refusing: %s"
                            % (guard, said.splitlines()[-1][:160]))
            continue
        print("ok   %-42s refused: %s" % (guard, refusal_line(said)))
    head_after = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True).stdout.strip()
    if head_after != head_before:
        problems.append("the run moved HEAD from %s to %s: a harness must not commit in the "
                        "repository it is checking" % (head_before[:7], head_after[:7]))
    status_after = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                                  capture_output=True, text=True).stdout
    if status_after != status_before:
        problems.append("the run changed the tree it was standing in: %s"
                        % (set(status_after.splitlines()) - set(status_before.splitlines()) or
                           {"something was cleaned up"}))
    if fsck:
        check = subprocess.run(["git", "fsck", "--connectivity-only"], cwd=ROOT,
                               capture_output=True, text=True)
        if check.returncode != 0:
            problems.append("the object store does not pass fsck: %s"
                            % (check.stderr or check.stdout).strip()[:200])
    for line in problems:
        print("FAIL %s" % line, file=sys.stderr)
    return 1 if problems else 0


def declaration_problems(guards: dict) -> list:
    """Every NO_CASE reason has something behind it.

    A reason is a claim, and a claim with no check behind it is what the rest of this harness
    exists to remove. Each one is checked against the guard's own source: "it needs a browser"
    has to be a guard whose source mentions a browser, and a guard that no longer exists cannot
    be excused at all.
    """
    found = []
    for guard, (reason, evidence) in NO_CASE.items():
        if guard not in guards:
            found.append("%s is excused with %r and is not a guard any more" % (guard, reason))
            continue
        path = os.path.join(ROOT, guard)
        if not os.path.exists(path):
            found.append("%s is excused and is not there" % guard)
            continue
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if not any(token in source for token in evidence):
            found.append("%s is excused with %r, and its source mentions none of %s"
                         % (guard, reason, evidence))
    return found


# Only numbers are checked this way. A word target is usually a module or a path name, and its
# presence elsewhere in the tree says nothing about whether the guard could see the fault.
TOKEN = __import__("re").compile(r"[0-9][0-9,]*\.?[0-9]*")


def mutation_target(mutations) -> str:
    """The value a case mutates to, when there is one to grep for: the changed number or word."""
    for mutation in mutations:
        if mutation[0] != "replace":
            continue
        old, new = mutation[2], mutation[3]
        before = set(TOKEN.findall(old))
        for token in TOKEN.findall(new):
            if token not in before:
                return token
    return ""


def carried_before(value: str) -> bool:
    """Whether the tree already holds the value, which makes the case prove nothing.

    A mutation to a value the source already carries is accepted whether or not the guard works.
    Two lanes found this the hard way: one mutated a row to 8 where the source held 8, another
    mutated to 9999 and its results file carried 9999. So the answer is printed before the case
    runs, by searching the tree rather than by assuming any value is impossible.
    """
    if not value:
        return False
    # Not this file: the mutation literal lives here, so grepping the tree would always find it
    # and every case would read as weak. The question is whether the tree the guard reads holds
    # the value, and this file is not that tree.
    out = subprocess.run(["git", "-C", ROOT, "grep", "-l", "--fixed-strings", value, "--",
                          ".", ":!scripts/check_guards_fail.py"],
                         capture_output=True, text=True)
    return out.returncode == 0 and bool(out.stdout.strip())


def refusal_line(text: str) -> str:
    """The guard's line, marked as planted so a reader of the log cannot mistake it for a real one.

    A case whose proof is "the guard printed FAIL" writes that FAIL into a log a human reads, and a
    planted fault then looks exactly like a production one - two lanes on the fleet escalated
    another lane's test output as a live fault this hour. The words are kept, because they are the
    evidence that the guard refused for the right reason; the prefix is what makes it a quotation.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    # "DIFFERENCES" is in the list because a guard that compares two renderings says it that way:
    # without it the quoted line was the build chatter above it, which reads like a pass.
    named = [line for line in lines
             if any(word in line for word in ("FAIL", "PROBLEM", "STALE", "drift", "refus",
                                              "DIFFERENCES"))]
    # A guard that lists what differs puts the reason on a "- " line under its count; quote that
    # rather than the count, because "DIFFERENCES: 6" says how many and not what.
    detail = [line for line in lines if line.startswith("- ")]
    picked = (detail + named + lines or ["(no line)"])[0]
    for marker in ("FAIL ", "PROBLEM ", "- STALE ", "- "):
        if picked.startswith(marker):
            picked = picked[len(marker):]
    return "planted fault: " + picked[:90]


def ratchet_refusal(missing: list, ceiling: int) -> str:
    """The sentence a ceiling below the gaps gets, whether a real run or a nested one prints it.

    One function because the case for this file runs the harness in a copy of the tree, where the
    copy-based cases cannot run at all: what that nested run decides is the ratchet, and it has to
    be the same decision this file makes when a guard lands without a case.
    """
    if len(missing) <= ceiling:
        return ""
    return ("FAIL %d guard(s) have no case here, and the ceiling is %d: a new guard needs "
            "one, or the ceiling comes down in the same commit" % (len(missing), ceiling))


def guard_list() -> dict:
    """Every guard the suite runs, mapped to the arguments it runs with."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all
    return {os.path.relpath(path, ROOT): list(extra) for path, extra in check_all.guards()}


def copy_tree(destination: str) -> None:
    files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True,
                           check=True).stdout.decode().split("\0")
    for name in files:
        if not name:
            continue
        source = os.path.join(ROOT, name)
        target = os.path.join(destination, name)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.islink(source):
            os.symlink(os.readlink(source), target)
        else:
            shutil.copy2(source, target)


def digest(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def apply(root: str, mutation) -> str:
    kind, path = mutation[0], os.path.join(root, mutation[1])
    if kind == "bump_number":
        # A result file with one number moved. The case names the field, never the value: a case
        # that plants '"fp": 6' stops planting anything the moment the measurement says 2, and
        # the harness then reports a rotted case rather than a guard that works. This is the
        # same rot as a guard carrying a copy of a number, one level down.
        source, field = mutation[1], mutation[2]
        path = os.path.join(root, source)
        with open(path, encoding="utf-8") as handle:
            body = json.load(handle)
        before = digest(path)
        node = body
        parts = field.split(".")
        for part in parts[:-1]:
            node = node[int(part)] if isinstance(node, list) else node[part]
        last = parts[-1]
        key = int(last) if isinstance(node, list) else last
        if not isinstance(node[key], (int, float)) or isinstance(node[key], bool):
            raise SystemExit("%s.%s is not a number, so this case cannot bump it" % (source, field))
        node[key] = node[key] + 1
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(body, handle, indent=1)
            handle.write("\n")
        return before
    if kind == "bump_json":
        # The fault is a document stating a number the results no longer hold. Naming that number
        # in the case rots the moment the measurement moves - it happened twice in one session,
        # once to the beacon precision and once to the benign finding count - so the case names
        # the field instead and the value is read from the file at run time.
        source, field, target = mutation[1], mutation[2], mutation[3]
        with open(os.path.join(root, source), encoding="utf-8") as handle:
            node = json.load(handle)
        for part in field.split("."):
            node = node[int(part)] if isinstance(node, list) else node[part]
        stated = "%.3f" % node
        bumped = "%.3f" % (node + 0.001)
        target_path = os.path.join(root, target)
        with open(target_path, encoding="utf-8") as handle:
            text = handle.read()
        before = digest(target_path)
        if stated not in text:
            raise SystemExit("%s does not state %s, so this case cannot plant its fault"
                             % (target, stated))
        with open(target_path, "w", encoding="utf-8") as handle:
            handle.write(text.replace(stated, bumped))
        return before
    if kind == "json_field":
        # A field set to a value the case chooses, rather than a literal that rots: a case that
        # replaces "commit": "<this week's sha>" stops matching the moment the file is re-measured,
        # and the harness then reports a rotted case as a failure of the guard.
        path = os.path.join(root, mutation[1])
        with open(path, encoding="utf-8") as handle:
            body = json.load(handle)
        before = digest(path)
        body[mutation[2]] = mutation[3]
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(body, handle, indent=1)
            handle.write("\n")
        return before
    if kind == "annotated_tag":
        # A tag is a separate object with its own tagger identity, which no commit check covers.
        # The mutation writes one with the identity a tool would leave behind.
        name, who, email = mutation[1], mutation[2], mutation[3]
        subprocess.run(["git", "-C", root, "tag", "-a", name, "-m", "the fault this case plants"],
                       capture_output=True,
                       env=dict(os.environ, GIT_COMMITTER_NAME=who, GIT_COMMITTER_EMAIL=email))
        return "annotated tag"
    if kind == "trailer":
        # Consumed where the case commits: the message is the fault, so there is nothing to write
        # in a file and nothing for the byte comparison below to see.
        return "trailer"
    if kind == "index_stale":
        # The fault the worktree/index guard exists for: the index holds a blob that is not the
        # bytes on disk, so what a commit would carry is not what the worktree shows. The empty
        # blob is staged for a file that has content, which is the shape a write that never landed
        # leaves behind.
        empty = subprocess.run(["git", "-C", root, "hash-object", "-t", "blob", "--stdin"],
                               input=b"", capture_output=True, check=False)
        sha = empty.stdout.decode().strip()
        subprocess.run(["git", "-C", root, "update-index", "--cacheinfo",
                        "100644,%s,%s" % (sha, mutation[1])],
                       capture_output=True, check=False)
        return "index blob that is not the bytes on disk"
    if kind == "assume_unchanged":
        subprocess.run(["git", "update-index", "--assume-unchanged", mutation[1]], cwd=root,
                       capture_output=True, check=False)
        return "assume-unchanged"
    # The path is joined to the copy, never used as given: the first version of this script
    # mutated the repository it was checking, because a relative path resolves against the
    # shell's working directory and not against the copy.
    if not os.path.abspath(path).startswith(os.path.abspath(root) + os.sep):
        raise SystemExit("refusing to mutate %s: it is outside the copy" % path)
    before = digest(path)
    if kind == "replace":
        old, new = mutation[2], mutation[3]
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        if old not in text:
            raise SystemExit("the fault is not in the tree any more: %r is not in %s"
                             % (old[:60], path))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text.replace(old, new, 1))
    elif kind == "append":
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(mutation[2])
    elif kind == "empty":
        open(path, "w", encoding="utf-8").close()
    elif kind == "decrement":
        import re
        pattern = mutation[2]
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        if not re.search(pattern, body):
            raise SystemExit("the fault is not in the tree any more: %r matches nothing in %s"
                             % (pattern, path))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(re.sub(pattern, lambda m: m.group(0).replace(
                m.group(1), str(int(m.group(1)) - 1)), body, count=1))
    elif kind == "insert_before":
        anchor, text = mutation[2], mutation[3]
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        if anchor not in body:
            raise SystemExit("the anchor %r is not in %s" % (anchor, path))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body.replace(anchor, text + anchor, 1))
    else:
        raise SystemExit("unknown mutation %r" % (kind,))
    after = digest(path)
    if after == before:
        raise SystemExit("the mutation changed no bytes in %s" % path)
    return before


def run(guard: str, extra: list, cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, os.path.join(cwd, guard)] + extra, cwd=cwd,
                          capture_output=True, text=True,
                          env=dict(os.environ, **{NESTED_ENV: "1"}))


def writes_sweep(guards: dict, shard: str = "1/1") -> int:
    """Run every guard against the repository and fail if one of them changes it.

    A guard that writes what it checks can make itself pass, and the write is invisible when
    the bytes it writes happen to be the right ones - which is how one here went unnoticed
    for weeks. This runs each guard and digests the tracked tree before and after it.

    It runs against the repository rather than the copy, because a guard whose write depends
    on git - a stamp read from the history - cannot be caught in a tree with no repository,
    and that is exactly the writer this is for. The tree has to be clean to start with, which
    the gate guarantees; anything a guard writes is put back from git and named.
    """
    tracked = [name for name in subprocess.run(["git", "ls-files"], cwd=ROOT,
                                               capture_output=True,
                                               check=True).stdout.decode().split("\n") if name]

    def snapshot() -> dict:
        return {name: digest(os.path.join(ROOT, name)) for name in tracked
                if os.path.exists(os.path.join(ROOT, name))}

    index, total = (int(part) for part in shard.split("/"))
    chosen = [g for i, g in enumerate(sorted(guards)) if i % total == index - 1]
    dirty = []
    for guard in chosen:
        before = snapshot()
        run(guard, guards[guard], ROOT)
        after = snapshot()
        changed = sorted(set(before) ^ set(after)) + sorted(
            name for name in set(before) & set(after) if before[name] != after[name])
        if changed:
            dirty.append((guard, changed))
            subprocess.run(["git", "checkout", "--"] + changed, cwd=ROOT, capture_output=True)
    for guard, changed in dirty:
        print("FAIL %s changed %d file(s) it checks: %s"
              % (guard, len(changed), ", ".join(changed[:4])), file=sys.stderr)
    if dirty:
        return 1
    print("ok   %d of %d guard(s) run against the repository (shard %s), none changed it"
          % (len(chosen), len(guards), shard))
    return 0


def main(argv: list[str]) -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--shard", default="1/1",
                        help="only this slice of the guard list, as K/N; for a runner with a "
                             "call limit, not for the nightly, which runs the lot")
    parser.add_argument("--fsck", action="store_true",
                        help="also run git fsck --connectivity-only after a history run; "
                             "minutes on a fuse mount, so the nightly passes it")
    parser.add_argument("--history", action="store_true",
                        help="run the history cases too (they run by default; kept so an old "
                             "caller still works)")
    parser.add_argument("--no-history", action="store_true",
                        help="skip the history cases; they run by default because the coverage "
                             "this file reports counts them, and a count that includes cases the "
                             "run does not execute is a claim with nothing behind it")
    parser.add_argument("--writes", action="store_true",
                        help="run every guard against the repository and fail if one changes it")
    args = parser.parse_args(argv)
    guards = guard_list()
    # A guard can have more than one case, and coverage counts guards: a second case for the
    # same guard is more evidence, not more coverage, and counting it as such would flatter the
    # number the ratchet is read from.
    covered = list(dict.fromkeys(guard for guard, _mutations in CASES + HISTORY_CASES))
    missing = [g for g in guards if g not in covered and g not in NO_CASE]
    with open(RATCHET, encoding="utf-8") as handle:
        ceiling = json.load(handle)["ceiling"]
    declared = declaration_problems(guards)
    if declared:
        for line in declared:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    if os.environ.get(NESTED_ENV) == "1":
        # A nested run: this harness started itself from its own case, in a copy of the tracked
        # tree that has no repository, so the copy cases and the history cases cannot run there -
        # and running them would recurse. What the case needs from this file is its ratchet, so a
        # nested run makes that decision and nothing else.
        refusal = ratchet_refusal(missing, ceiling)
        if refusal:
            print(refusal, file=sys.stderr)
            return 1
        print("ok   ratchet: %d guard(s) have no case, ceiling %d" % (len(missing), ceiling))
        return 0
    if args.list:
        for guard, mutations in CASES:
            print("case  %-45s %s" % (guard, mutations[0][0]))
        for guard in missing:
            print("none  %s" % guard)
        for guard, (reason, _evidence) in NO_CASE.items():
            print("n/c   %-45s %s" % (guard, reason))
        print("%d of %d guard(s) have a case, %d without, ceiling %d"
              % (len(covered), len(guards), len(missing), ceiling))
        return 0

    if args.writes:
        return writes_sweep(guards, args.shard)
    if not args.no_history:
        code = history_sweep(guards, args.fsck)
        if code != 0:
            return code

    problems = []
    weak: list[str] = []
    undecided: list = []
    folder = tempfile.mkdtemp(prefix="bh-guards-fail-")
    copy = os.path.join(folder, "tree")
    os.makedirs(copy)
    copy_tree(copy)
    try:
        for guard, mutations in CASES:
            target_value = mutation_target(mutations)
            carried = carried_before(target_value)
            if target_value:
                print("     %-42s mutates to %-12s carried by the tree before the mutation? %s"
                      % (guard, target_value[:12], "yes - review" if carried else "no"))
                if carried:
                    weak.append(guard)
            path = os.path.join(copy, guard)
            if not os.path.exists(path):
                problems.append("%s: the guard is not in the copy" % guard)
                continue
            clean = run(guard, guards[guard], copy)
            if clean.returncode == 3:
                # The guard cannot decide in this copy - it needs a corpus this box has not
                # staged, or a binary it does not have. That is not the case failing and not the
                # guard refusing: it is a case that could not run here, and it is named as such
                # so a green line never means more than it did.
                undecided.append((guard, (clean.stderr or clean.stdout).strip().splitlines()[-1:]))
                continue
            if clean.returncode != 0:
                problems.append("%s: refuses the clean tree, so its case proves nothing: %s"
                                % (guard, (clean.stderr or clean.stdout).strip()[:160]))
                continue
            restored = []
            try:
                for mutation in mutations:
                    target = os.path.join(copy, mutation[1])
                    with open(target, "rb") as handle:
                        restored.append((target, handle.read()))
                    apply(copy, mutation)
                broken = run(guard, guards[guard], copy)
            finally:
                for target, body in restored:
                    with open(target, "wb") as handle:
                        handle.write(body)
            if broken.returncode == 0:
                problems.append("%s: passed with the fault planted" % guard)
                continue
            said = (broken.stderr or broken.stdout).strip()
            if "Traceback" in said:
                problems.append("%s: crashed instead of refusing: %s"
                                % (guard, said.splitlines()[-1][:160]))
                continue
            print("ok   %-42s refused: %s" % (guard, refusal_line(said)))
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    if problems:
        for line in problems:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    refusal = ratchet_refusal(missing, ceiling)
    if refusal:
        print(refusal, file=sys.stderr)
        return 1
    if undecided:
        print("note %d case(s) could not run here and were not proved: %s"
              % (len(undecided), ", ".join(guard for guard, _line in undecided)))
    if weak:
        # A tree-wide hit is a candidate for review, not a verdict: a guard whose source is one
        # resolved pointer is not made weak by the same number appearing in a stylesheet. What the
        # line buys is that the question is asked and answered before the case runs, instead of
        # assumed. The precise form - asking the guard's own resolver - is the next change.
        print("note %d case(s) mutate to a value the tree carries somewhere, so each needs its "
              "own source checked before it counts: %s" % (len(weak), ", ".join(weak)))
    proved = len(covered) - len(undecided)
    print("ok   %d of %d guard(s) have a case, %d of them were seen refusing their own fault here, "
          "%d without a case (ceiling %d)%s"
          % (len(covered), len(guards), proved, len(missing), ceiling,
             ", %d case(s) could not run here" % len(undecided) if undecided else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
