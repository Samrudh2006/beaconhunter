# readme_numbers_report.py: first run, and why it is a report here

Run 2026-12-29 against this repository, with the shared script from soc-suite:

```
bh  0 row(s) with a named source, 0 number(s) checked, 0 problem(s), 0 note(s)
  - EXAMINED NOTHING bh: no row with a named source and a number, so this run is not a pass
```

It examined nothing, and it said so instead of passing. That is the right behaviour and
it is also the finding: the README's results table cannot be checked this way yet.

## Why no row matched

The table in `README.md` names its sources in the paragraph above it, not in a cell:

| detector | threshold | true positives | false positives | precision | recall | captures hit |
|---|---:|---:|---:|---:|---:|---:|
| periodic beacons | 55 | 10 | 11 | **0.476** | 0.409 | 8 / 17 |

The report looks for a row-level source - `Read from results/eval.json -> combined` - and
there is none. The figures in these rows are also not single fields: the beacon row's 10
true positives and 11 false positives are counted across 24 per-capture results, and
`results/eval.json` carries the combined row and the session row as aggregates but not the
beacon aggregate. A pointer would have to name a field that does not exist.

## What would make it checkable

Either of these, and neither is a rewrite of a true sentence:

1. a per-detector aggregate in `results/eval.json` (`beacons.tp`, `beacons.fp`, ...), which
   the evaluation already computes internally and could record; then each row gets a
   `source` column pointing at it;
2. or a `docs/readme-claims.json` entry per row naming the file and the fields the row's
   numbers are computed from, which is what the shared script's
   `not_detection_figures` block does for figures that are not detection numbers.

Until one of those exists, this stays a report that is run by hand and says it examined
nothing. Wiring it into the guard pass now would put a check in the sweep that cannot
check, which is the failure it was written to catch.

## What the other two shared checks found

- `check_staged.py --intends-all`: wired into the sweep. It prints the `core.checkStat`
  value it read and compares blob hashes rather than trusting `git status`.
- `check_svg_claims.py --ref WORKTREE`: wired, with `docs/svg-claims.json` claiming the
  six figures `docs/img/beaconhunter-header.svg` draws. Proved by changing the drawn
  precision to 0.660: `STALE ... claims 'Combined precision' = '0.656' and does not draw
  '0.656'` and `UNCLAIMED ... draws '0.660'`. The charts under `docs/charts` are still
  advisory - their numbers come from the same result files but no claim names them yet -
  and the check prints each one rather than counting it as checked.
