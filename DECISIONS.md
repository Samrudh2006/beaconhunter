# Decisions

Every choice in this repository that a reviewer might reasonably ask "why that
way?" about, written the way it was actually made: what was decided, what else
was on the table, why this one won, and what it cost. Decisions that were later
reversed keep both entries, because a log that only records wins is not a log.

Cite an entry as **BH-6**, for example in a review comment.

---

## BH-1 — Two detectors, reported separately and as a union

**Decision.** Periodic beacons and sustained sessions are scored independently
and both numbers are published, next to the union: beacons 9 TP / 1 FP
(0.900 / 0.444), sessions 16 TP / 2 FP (0.889 / 0.889), both 18 / 3
(0.857 / 1.000).

**Alternatives.** One blended score per flow, which is tidier to present and
what a single-number benchmark rewards.

**Why this one.** The two detectors fail on different traffic. A long-lived
RAT session has no schedule to measure, and a short polling implant may never
hold a connection open. Blending them hides which half is carrying the result
and makes a regression in either invisible.

**Cost.** Three rows where a reader wanted one, and an explanation of why the
union's precision (0.857) is lower than either detector's alone: it catches more
endpoints and pays for them with the same three false positives.

---

## BH-2 — The beacon threshold sits at 55, chosen from the sweep and published with it

**Decision.** Beacon cutoff 55, session cutoff 50, with the sweep chart in the
README.

**Alternatives.** 50 (same endpoints, two more false positives), 45 (one
extra endpoint for five more false positives), 60 (loses two true positives
without removing a false positive), above 65 (perfect precision, recall keeps
falling).

**Why this one.** 55 is where an extra unit of recall starts costing
disproportionately. The sweep is published next to the single number so the
reader can pick a different operating point for a different queue.

**Cost.** The cutoff was chosen by looking at all 18 captures, which is tuning
on the test set. That is what BH-5 exists to measure.

---

## BH-3 — The direction test is what makes the session detector usable

**Decision.** A session gains +15 when the HTTP request addresses the server by
IP literal, and +20 when the client addressed it by IP literal *and* sent at
least half the session's bytes in a session of 20 or more packets.

**Alternatives.** IP-literal addressing alone, which is simpler and looks like
the same signal.

**Why this one.** The upload direction is the load-bearing half. Without it, two
bare-IP download hosts in the corpus (fetching a file from an address) cross the
line and precision falls from 0.857 to 0.783. With it they sit at 45, five
points under the cutoff.

**Cost.** A download host that also uploaded half the session would look like a
check-in. The README says so in "What it does not do" rather than claiming the
signal is sound in general.

---

## BH-4 — The four misses were closed by reading packets, not by lowering a cutoff

**Decision.** The first measurement found 14 of 18 endpoints. Each of the four
misses became a parser or scoring fact: HTTP behind a length prefix
(`beaconhunter/http.py`), IP-literal host credit, and client-dominant upload credit.

**Alternatives.** Lower the threshold until the four endpoints appeared, which
would have moved precision in the wrong direction for every other host.

**Why this one.** Each miss was a fact the engine could not read, not a score
that was slightly low. Fixing the reader makes the next capture with the same
framing work; lowering the line makes everything noisier.

**Cost.** Real complexity in the HTTP parser (leading NUL bytes, request line,
Host parsing) and two new scoring terms that have to be explained and tested.

---

## BH-5 — Leave-one-capture-out, because the threshold was picked on the corpus

**Decision.** Hold one capture out, choose the threshold on the other 17, score
the held-out one, repeat for all 18. Published next to the tuned numbers.

**Alternatives.** Present the tuned number alone, as most beacon-detection work
does; or reserve captures from the start, which would have left too few to tune
on.

**Why this one.** The 18 captures are the whole corpus and the cutoffs were
chosen by looking at them. The honest question is how much that flatters the
result, and this is the cheapest way to ask it: it reads per-candidate scores
already in `results/eval.json`, so it runs in CI.

**Cost.** The answer is "nothing measurable on this corpus": both detectors pick
the same threshold in all 18 folds and every held-out row equals the published
one. That is a property of this corpus, not a promise about the next one, and
the README says exactly that.

---

## BH-6 — The two intel tables are required, and the run fails without them

**Decision.** Scoring needs Tranco top-100k and the iptoasn table; the run
records each file's path, sha256 and row count, and fails with a clear message
if one is missing.

**Alternatives.** Make them optional and score without suppression, which is
what the first version did.

**Why this one.** Without the tables the same code reports 18 false positives
instead of 3, because Microsoft and AWS telemetry looks exactly like a beacon.
A quiet fallback would have published that as the result.

**Cost.** Two data files to fetch and keep current, and a run that cannot start
offline without them.

---

## BH-7 — Suppression discounts a CDN name, but only discounts a hyperscaler address when the name is the platform's own

**Decision.** A popular CDN SNI is discounted. A hyperscaler address is
discounted only when the client asked for the platform's own name.

**Alternatives.** Discount any address in a hyperscaler range, which is simpler
and was the first implementation.

**Why this one.** A Cloudflare address is shared by thousands of names and says
nothing about the peer, so discounting the address alone suppresses real C2
hosted behind a shared edge. Fixed in `e228444` after the shared-CDN measurement
in `a7b0ed8` showed what it was costing.

**Cost.** The Windows external capture moved from 0 of 5 to 1 of 5 published
names, which is a small gain for a rule that is harder to explain. Every
discount is written into the `reasons` field, so nothing is dropped silently.

---

## BH-8 — External captures stay out of the corpus table

**Decision.** Three captures that are not part of the 18 are measured in
`docs/EXTERNAL.md`, dated, with the result 3 of 12 published names, and are
never added to the corpus numbers.

**Alternatives.** Add them to the corpus and report 21 captures with a single
precision/recall, which would look stronger.

**Why this one.** They were downloaded after the cutoffs were chosen. Mixing
them in would launder a held-out check into a tuned number.

**Cost.** Two numbers that cannot be averaged, and a much less flattering one
(3 of 12) sitting next to 18 of 18. The closest miss, 45.0 against a cutoff of
50, is named rather than rounded away.

---

## BH-9 — JA4 is counted separately from JA3

**Decision.** Both fingerprints are computed; distinct JA4s are counted in their
own table.

**Alternatives.** Count JA4s per JA3, which is the obvious economy.

**Why this one.** JA3 hashes the cipher and extension lists but not ALPN, the
supported versions or the signature algorithms, so one JA3 can hide several
JA4s. The DowntheDRAIN capture has 3 distinct JA4s behind 2 JA3s; the
2026-01-22 Remcos capture has 8 behind 40. Counting per JA3 dropped them.

**Cost.** Two fingerprint families to maintain and explain, and JA3 kept for a
reason that is not technical: abuse.ch's blocklist is keyed by it.

---

## BH-10 — QUIC is parsed and scored on timing, and no fingerprint is claimed

**Decision.** The QUIC long header is read (version, packet type, connection
IDs) and the flow is scored for periodicity like any other. No TLS fingerprint
is claimed for it.

**Alternatives.** Skip QUIC entirely, which would have silently dropped 22 flows
across 4 captures; or claim a fingerprint from the ClientHello.

**Why this one.** The Initial packet handshake is encrypted with keys derived
from the connection ID, so a fingerprint would be invented. Parsing the header
is honest and still catches a periodic tunnel.

**Cost.** No QUIC detection number is reported, because the corpus has no
QUIC-based C2 to measure against. A UDP flow on a QUIC port that does not parse
raises a warning rather than disappearing.

---

## BH-11 — The tool decides which host it is watching

**Decision.** In a server-side capture the monitored host is the private-space
client, or the most-contacted server if there is none, and only flows leaving it
are scored.

**Alternatives.** Score every flow, which is what a naive implementation does.

**Why this one.** Beaconing is outbound behaviour. On the two week-long
web-server captures, scoring inbound scans as beacons produced most of the false
positives.

**Cost.** A heuristic that can pick the wrong host on an unusual capture. The
console prints the host it chose, so the analyst can see the assumption.

---

## BH-12 — Corrupt captures must fail loudly

**Decision.** `tests/test_robustness.py` builds damaged files by hand, including
160 randomly corrupted captures, and asserts a clear error and a non-zero exit,
never an empty result.

**Alternatives.** Catch parse errors and return "no beacons found", which is the
friendlier behaviour.

**Why this one.** An empty result from a detector is a finding ("this capture
has no beacons"). An empty result from a broken parser is a lie with the same
shape. A truncated tail or an unsupported link type now prints a warning on
stderr.

**Cost.** Some captures that would previously have produced a partial analysis
now stop with an error, and the analyst has to fix the file first.

---

## BH-13 — The browser engine is the same code, and the bundle is byte-reproducible

**Decision.** The console runs the Python engine through Pyodide; the bundle is
generated and checked (`74d9b73`), not hand-assembled.

**Alternatives.** A JavaScript port for the console, which would be faster.

**Why this one.** A port is a second implementation with its own bugs, and the
console's numbers would stop matching the README's. Byte-reproducibility makes
"same code" a checkable claim rather than a promise.

**Cost.** Roughly an order of magnitude slower than the native CLI, and large
captures are limited by tab memory. The README states both.

---

## BH-14 — RITA is compared through a port of its scoring, with the caveats printed

**Decision.** `docs/COMPARISON.md` compares against a line-by-line port of RITA
v5's `analysis/beacons.go`, validated against RITA's own timestamp-score test
vectors: 2 of 18 endpoints against BeaconHunter's 18 of 18.

**Alternatives.** Skip the comparison; or run RITA itself, which needs MongoDB
and could not run in this environment.

**Why this one.** A reader's first question is "how does this compare to the
established tool". Answering with a port and its validation is better than not
answering, provided the caveats travel with it: no whitelists, four connections
required, six-hour assumption.

**Cost.** The number flatters BeaconHunter and can be read as a verdict on RITA.
The document says plainly that it is not one.

---

## BH-15 — The corpus is described as a measurement, not a benchmark

**Decision.** 18 captures, 18 labelled endpoints, stated in the README next to
every headline number.

**Alternatives.** Call it a benchmark, which reads stronger in a résumé line.

**Why this one.** A benchmark implies a fixed, representative task that others
can be ranked on. Eighteen captures with 18 endpoints is a measurement of this
detector on public traffic, and the difference matters to anyone deciding
whether to trust it.

**Cost.** The work reads as smaller than a "benchmark" would. It is also why the
per-capture table and the per-family table are published: the reader can see how
thin the evidence is for each family.
