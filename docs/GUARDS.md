> Fleet-wide rules - the ones that are about how a guard, a landing or an edit goes wrong in any repository - live in the canonical set at https://github.com/Samrudh2006/soc-suite/blob/main/docs/FLEET-NOTES.md. This file carries only the rules specific to this project.

# How a guard in this repository is proved, and how the harness that proves it behaves

FLEET-GATE-REFERENCE: docs/check-all-timings.md - the fleet reference for what a gate costs, what a green is worth, and the three outcomes (red, cannot-decide, green). Canonical copy: https://github.com/Samrudh2006/soc-suite/blob/main/docs/check-all-timings.md. This repository carries a pointer, not a copy.

The gate answers one question: is the tree clean right now. It cannot answer the other one -
can this guard fail - because a guard that runs and passes has only ever been seen passing. A
guard whose refusal has never been taken is a guard nobody has tested, and it can be wrong in
the most expensive direction: green on the fault it exists to catch.

`scripts/check_guards_fail.py` is the harness. It has three modes, and each has rules about
what it may touch.

## A conflict in a generated file is resolved by regenerating it

docs/index.html, docs/facts.html and docs/demo/index.html are written by scripts. When two
lanes re-stamp them at once, git will offer a three-way merge of HTML that has no meaning: the
merged file parses, ships, and names a build commit that may not be in the history any more, so
nothing fails until a reader follows the stamp. The resolution is to take either side and re-derive
the page from its source - build_static.py, render_llms.py, charts.py, header.py, render_figures.py,
render_eval_table.py, render_declared_section.py, render_hero.py, stamp_facts.py, stamp_build.py -
never to hand-merge the text. A generated file has no merge semantics; the only correct resolution
is the one that regenerates it.

A rebase is the same fault one level out. It rewrites every commit sha, so every record that
names a commit - the build stamp on the pages, the bench's "measured at", the evaluation's
engine digest - is invalidated by the rebase itself, not by the conflict. Expect that before
the guard says it: after a rebase, re-derive the records that name a commit as well as resolving
the files git reported.

## Running the gate on a working copy

    env -u SOURCE_DATE_EPOCH ./scripts/gate.sh --restart
    env -u SOURCE_DATE_EPOCH ./scripts/gate.sh --wait 100

The `env -u` is not decoration. `scripts/stamp_build.py` reads `SOURCE_DATE_EPOCH` when it
stamps a page, and a value earlier than the first commit is an environment leak rather than a
build date; the guard refuses the tree on it, which is correct and also the first thing a
sandbox greets you with, because sandboxes set that variable for reproducible package builds.
Clearing it for the gate run is the fix, not editing the guard.

Two shapes, chosen by how much time the caller has. `--restart` starts a run and `--wait N`
polls it in the same call; that is how every green reported from this repository was taken, and
a run whose exit file was never read is not a gate. When the whole sweep does not fit, split it
by what it proves: the test suite alone (`python3 -m unittest discover -s tests`, about three
minutes of the seven) in one call, then the guards in the next. Both write to the same run
directory, so a split run is two readings of one tree, not two gates.

## The three modes

    python3 scripts/check_guards_fail.py            cases, against a copy of the tracked tree
    python3 scripts/check_guards_fail.py --history  the cases that need a repository
    python3 scripts/check_guards_fail.py --writes   every guard, watching for a guard that writes

**Cases.** For each case the harness copies the tracked tree, plants a fault, proves the bytes
changed, and requires the guard to refuse with its own line. Then it runs the same guard on the
clean copy and requires it to pass, so a guard that refuses everything cannot pass here. A
mutation whose old text is gone is an error, never a pass: a case that has rotted must fail
loudly rather than quietly prove nothing.

**The harness's own case.** `scripts/check_guards_fail.py` is one of the guards, so it needs a
case like the rest, and its case plants the fault it exists to catch: a case that names a guard
which is not there, which leaves that guard uncovered while the ceiling says none may be. A copy
of the tracked tree has no repository, so a nested run cannot run the copy cases or the history
cases - and running them would recurse into this file. The harness therefore sets
`BH_GUARDS_FAIL_NESTED=1` on every guard it runs, and a nested run makes the ratchet decision and
nothing else, through the same function and the same sentence a real run prints. What that case
proves is the ratchet; the case loop itself is proved by the cases that run above it.

**History.** Four guards cannot be proved in a copy: one reads the index, one asks git whether
a cited path is tracked, one compares the demo zip with the tree, one compares a page with a
stamp read from the history. In a copy with no `.git` each of them decides nothing, so a
planted fault would prove nothing. Those cases run against the repository itself.

**Writes.** A guard that writes what it checks can make itself pass, and the write is invisible
when the bytes it writes happen to be the right ones - one here stamped three pages for weeks
before it was found. This mode runs every guard against the repository, digests the tracked
tree before and after each one, and names the guard that changed it. It also runs against the
repository rather than a copy, for the same reason: with no `.git`, a guard that reads its
stamp from the history writes nothing and hides.

## Rules for a harness that plants faults

1. **A copy is the default.** A fault is planted in a copy, never in the repository, unless the
   guard needs a repository to decide anything.
2. **Never write to the object store of the repository being checked.** No `git commit`, no
   `git checkout -b`, no `git reset` against the real `.git`. A harness on another repo left a
   half-written loose object behind, and `git reset --hard` then failed with "inflate: data
   stream error" - a fault nobody would connect to a test harness an hour later.
3. **A history run starts clean, ends clean, and says so.** It refuses to start unless
   `git status --porcelain` is empty, records `HEAD` before and after and fails if it moved,
   and restores with `git checkout -- .` in a `finally`.
4. **If a history run is interrupted, check the object store.** `git fsck
   --connectivity-only` takes minutes on this filesystem, so it is `--fsck`, which the nightly
   passes, rather than something every local run pays for. Run it by hand after a kill.
5. **A crash is not a refusal.** A guard that falls over has decided nothing - the same failure
   as refusing everything, from the other side. The harness separates the two.
6. **Scaffolding can undo the fault.** The harness's own setup runs after the fault is planted and
   before the guard looks. On 2027-01-02 an `index_stale` case reported "passed with the fault
   planted" because the harness commits with `git commit -a` to give a history-reading guard
   something to read, and `-a` restages every modified path from the worktree - restoring exactly
   the bytes the fault withholds. Every harness needs to say what its own setup writes, and a case
   whose fault lives in the thing the setup rewrites has to skip that step.
7. **A mock of the function under test is not a test.** Two tests in this repository patched the
   guard's `dirty()` helper so it would stay quiet about files git already reports. When `dirty()`
   was removed for being the defect - deciding which paths not to look at - the mocks were the only
   thing still asserting the old behaviour, and they had been written to test around the fault
   rather than at it. A test that mocks the decision the guard makes is asserting its own mock.
8. **A case whose fault the guard is not about proves only that the guard ignores that fault.**
   Two of these cases passed for exactly that reason before they were corrected: one left a
   modification that git already reports, when the guard's subject is the silent case where git
   calls the file clean; the other changed the page when the guard stamps the result files.

## The ratchet

`results/guards_fail.json` records a ceiling: how many guards may still have no case. The
harness refuses above it, so a new guard cannot land without a case or a lowered ceiling in the
same commit.

The ceiling counts guards that have no case and could have one. Moving a guard out of the
"cannot be proved here" list and into a case does **not** lower it: that moves a guard out of a
list that was never counted, and a ceiling that drops when nothing got safer is a number that
flatters the work.

## A floor moves only for a reason about the new value

A recorded floor is the one place in a repository that remembers what a number used to be, which
is why it is the only thing that can notice the number moving. A published figure is checked
against its record and passes whether or not it changed; the floor is checked against its history
and fails the moment it does.

That power is also the way it rots. "If the movement is intended, update the file and its history"
is one routine edit away from "make the test pass", and after that the floor records whatever the
code last produced. The protection is the content of the history entry, not the act of updating
it:

- A floor moves in a change that explains **why the new value is right**: which measurement moved,
  on what data, and why that movement is the correct behaviour rather than a regression.
- A floor does not move in a change that only explains **that the old value failed**. "The suite
  went red after the change, so the floor was updated" is a description of the edit, not a reason
  for the number, and it is indistinguishable from silencing the guard.

The same rule applies to any recorded expectation that is meant to ratchet: a ceiling, a minimum,
a count, a pinned digest. If the new entry cannot say why the new value is the true one, the
change has not been justified yet, whatever the suite says afterwards.

Worked example, because the shape recurs: a detector's precision floor sat at 0.706. A rule
change moved the measured value to 0.857 on the tuning corpus and left the held-out figure
untouched. The entry that moved the floor said so - one in-sample true positive, no held-out
movement, which is the expected shape of a rule chosen against that corpus and not a recall
improvement - and the page said the same thing in the same words. A change that had written
"precision moved to 0.857" and stopped there would have moved a floor without justifying it.

## A page script runs in the stub, so it can remove the build line

`scripts/check_build_reader.py` loads a page's own `<script src>` tags in document order into a
stub DOM and requires three things of what comes out: nothing renders `undefined`, `NaN` or
`[object Object]`; the record's commit appears in the page; and no script threw.

The last one is not a formality about scripts. On 1 January 2027 the hero's WebGL script read
`svg.viewBox.baseVal` and `canvas.getContext` without a guard. Both exist in a browser and
neither exists in the stub, so the script threw, everything after it in that page stopped, and
the build line - the one element that tells a reader which commit they are looking at - never
rendered. The guard caught it as "the page and build.json disagree, so a reader meets a broken
build line", which is what the reader would have met.

Every page in the fleet now carries a build line and only some of them are exercised against a
stub, so the rule is: **a script that cannot survive a stub can silently delete the build line.**
Guard the browser API calls, or wrap the script; the page must degrade to its static content
rather than to a missing claim about itself.

## A long test night that dies with "Too many links"

A test run that fails with `cannot create directory '/tmp/...': Too many links`, or any `mkdtemp`
error in that shape, is /tmp exhaustion and not the change under test: enough directories were
created and never removed that the next command cannot start at all. The suite avoids it by making
one temporary root per run (`tests/temp_root.py`, `_RUN_ROOT`) and one numbered directory per case
under it, removed once when the process exits - so a case that calls `tempfile.mkdtemp()` directly
is the thing to fix, not the machine. Measured on 2 Jan: 776 tests in four batches leave one
`tmp*.json` behind and nothing from the cases.

## The landing path

`python3 scripts/land.py "<message>" <paths...>` is this repository's landing path. Its last step
runs the push command named in `scripts/land.json`, and that command is this repository's own
`scripts/push.sh` - a byte-identical copy of the fleet's landing script, whose canonical record
lives in soc-suite at `tools/push.sh`. `scripts/check_push_copy.py` hashes the copy against the
constant in that guard, so a copy that drifts is a red by name, and a clone can land itself with
nothing outside its own tree. Before 2027-01-02 the path named a wrapper outside the repository
that no longer existed, so a landing gated, committed and then died at the push step.
