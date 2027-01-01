# The eight-item design standard, as it applies here

The standard is measured on the served page in a browser after load, never from the stylesheet.
This page owes two items and is on hold for a third.

| item | state here | what the measurement reads |
| --- | --- | --- |
| twelve-column grid | absent | computed `grid-template-columns` on every section: twelve resolved tracks at 1440, one at 390 |
| WebGL hero | absent | a static SVG that paints before the first WebGL frame, a canvas laid over it, dimensions recorded |
| scroll-linked motion | present, measured | a bar whose own progress carries the reading position, `scaleX` or width, at 0.2/0.4/0.6/0.8/1.0 across a sweep, or a reveal whose computed opacity or transform changes between two positions and stays changed |

The spec is soc-suite `docs/land-gate-handoff.md` at `e94967e`; the reference implementation is
gumpu at `da65ac3` (12 resolved tracks at 1440 collapsing to 1 at 390, the bar at scaleX
0.2/0.4/0.6/0.8/1.0 across the sweep, canvas 1070x224 with the static SVG painting first, FCP
676 ms).

## The baseline, measured 2026-12-31 and again here

`tools/design_measure.mjs` loads the three pages over http in headless Chrome at 1440x900 and
390x844, waits for load plus 600 ms, and reads computed styles, then sweeps five scroll
positions and reads the bar's own progress value at each. It needs node and `puppeteer-core`
plus a system Chrome; CI does not install either, so it is a tool rather than a guard, and what
it produced is committed here as the evidence.

Measured on the tree at `65d90dd`:

| page | 1440x900 | 390x844 |
| --- | --- | --- |
| index.html | 0 of 9 sections at 12 tracks, 0 at 1, 1 not grid; no canvas; 1 fixed bar, scaleX 1/1/1/1/1 across the sweep; 0,1,1,1,2 elements changed a computed value per step | 0 of 9 at 12 tracks, 7 at 1, 2 not grid; no canvas; the same bar; 0,2,1,1,2 elements changed |
| facts.html | no sections, so the grid item has nothing to read yet | the same |
| demo/index.html | 0 of 2 sections at 12 tracks, both not grid; no canvas | the same |

Three readings follow from that and none of them is a claim about intent:

- The grid is absent as the standard defines it. `index.html` lays each section out as a
  label column plus a body column, which is a two-track grid, and the mobile breakpoint already
  collapses seven of nine sections to a single track - so the collapse half exists and the
  twelve-track half does not.
- There is no canvas anywhere on the three pages, so the WebGL hero is absent rather than
  unmeasured.
- The one fixed bar on `index.html` reads scaleX 1 at every scroll position, so it is not the
  element carrying the reading position - and reading only that bar is exactly the false
  negative the corrected acceptance was written to stop. Measured the other way, elements do
  change a computed value across the sweep - the sections carrying the reveal class, named by the
  tool as SECTION#measured.mo, SECTION#declared.mo, SECTION#fp.mo, SECTION#limits.mo and
  SECTION#run.mo at 1440, plus SECTION#mechanisms.mo at 390 - so scroll-linked motion is
  **present** here and is not work this page owes. The parent's own re-measure names the same
  item present with its own list of elements, which is the same finding from two sweeps.
  The bar measurement stays in the table because it is the reading that was wrong.

The before row stays in this file after the work lands, so the change is a diff and not a claim.

### The handoff's grid item is a span rule, not a track count (1 January 2027)

`soc-suite` `docs/land-gate-handoff.md` at `e94967e` states the item as: *every section
is twelve tracks at 1440 and one at 390, and each block names its span, so tables run
full width while prose stops at eight columns.*

`tools/design_measure.mjs` was reading the first half of that sentence - resolved track
counts - and nothing else, so a page could put twelve tracks in every section and leave
every block on `auto` and still be recorded as a grid. That is the same shape as the
defects this project keeps finding: an instrument narrower than the standard it cites.
The tool now reads, per section, how many of its blocks have a computed `grid-column`
that is not `auto`, how many resolve to the full twelve tracks, and how many stop at
eight or fewer, and reports `everyBlockSpanned` beside `twelve`.

Measured on the served pages today, with that reading in place: `index.html` has 0 of 9
sections at twelve tracks at 1440 and 0 sections with every block spanned, so both halves
of the item are absent, not just the tracks. The two-track layout (a 132 px label column
plus a body column) is unchanged, and the mobile breakpoint already collapses seven of
nine sections to one track.

The webgl item is unchanged and still absent: no canvas on any of the three pages, so
there is nothing to measure a static-first frame against.

The acceptance stays as the handoff words it. **Where the instrument and the handoff
disagree the handoff wins and the instrument is what moves.** They did disagree, on the
span half, and the instrument is what changed.

### The grid, built and measured (1 January 2027)

Built the twelve-track grid with named spans on the served landing page. Reading, from
`tools/design_measure.mjs` against the served page in headless Chrome:

| reading | before | after |
|---|---|---|
| sections at twelve tracks, 1440 | 0 of 9 | **8 of 9** |
| sections with every block naming its span, 1440 | 0 of 9 | **8 of 9** |
| sections at one track, 390 | 7 of 9 | **9 of 9** |
| page height at 1440 | 8,409 px | 9,401 px |

The eighth section is the hero, and it is the one that did not earn its place. The
first attempt put the hero on twelve tracks too; the screenshot showed the console
figure pushed to a third row with a column of empty page above it, because the figure
was relying on auto-placement in the old two-cell composition. A measured item that
makes the page look worse is not a pass, so the hero keeps its two-cell grid and the
item is 8 of 9, named as the remaining gap rather than claimed.

What the change does to the reading: the 132 px label column is unchanged, prose now
stops at eight of the twelve tracks of the body, and tables and figures run the full
width. The prose measure is about 12 per cent narrower than before, which is the cost
of the span rule, and it is why the page is 992 px taller. The 390 layout is byte-identical
to what it was before the change.

### The WebGL hero, built and measured (1 January 2027)

The item: one mark per data instance, painted first as a static SVG so the first frame is
content rather than a blank canvas; the canvas laid over it and faded in only after a frame
has drawn; a refused context or a reduced-motion preference leaves the static frame.

Built as `scripts/render_hero.py`, which draws the static frame from `results/eval.json` -
every scored destination in the corpus, plotted by its median check-in interval against its
score, the ones the corpus labels as command and control filled in the accent colour - into a
marked block in `docs/index.html`. It has a `--check` form, so the gate fails when the block is
not what the results draw, and the marks are the results rather than decoration: 149 of them,
15 labelled.

Measured with `tools/design_measure.mjs` on the served page: one canvas, 1064x205 at 1440 and
358x163 at 390, `svg-first=true`, a live context in both. The static frame is what a reader
without WebGL sees, and it was rendered that way - Chrome started with `--disable-webgl
--disable-webgl2` - and read: the band carries all 149 marks, the cutoff line and the axis
labels, so the hero is not empty on a machine that refuses the context.

Two defects the screenshots caught and the measurement did not:

- the first version put the canvas over the whole figure, caption included, so its marks sat a
  few pixels below the static ones and the band read as doubled. The canvas now sits in a frame
  that wraps only the SVG.
- the caption printed `%d marks` literally, because the format string was never applied. It now
  reads "149 marks from results/eval.json, 15 of them labelled command and control".
