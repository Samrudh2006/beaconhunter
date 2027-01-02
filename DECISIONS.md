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

---

## BH-16 — A flag that cannot be honoured stops the run

**Decision.** `--host` is parsed as an IP address before anything is read, and a
value that is not one ends the run. `--popular`, `--ja3` and `--asn` fail with
the flag and the path named when the file is missing (`9e5cf18`).

**Alternatives.** Accept the value and carry on, which is what the first version
did: a mistyped host became the label of a host that is not in the capture, so
nothing was scored and the run printed a clean result for a host that does not
exist. A mistyped intel path loaded an empty table, so scoring ran without the
popularity discount and produced a normal-looking result that meant something
else.

**Why this one.** Both failures produce a plausible output rather than an error,
and the intel one silently changes what the numbers mean. A tool whose output is
evidence cannot guess.

**Cost.** Five tests, and a run that stops where it used to continue. The same
reasoning governs damaged captures (BH-12): a failed read must look like a
failed read.

---

## BH-17 — Recall is counted per labelled endpoint, precision per finding

**Decision.** Precision is per flagged finding; recall is per labelled C2
endpoint, so 18 of 18 endpoints across 14 of 14 captures.

**Alternatives.** Count both per flow, which makes the two numbers comparable
and both meaningless: a capture with three endpoints is not three times as hard
as one with one, and a tool that flags the same endpoint five times should not
score better for it.

**Why this one.** The unit a defender cares about is the implant conversation,
not the flow. Counting endpoints is also what makes the misses legible: "two
honest misses" is a sentence about endpoints.

**Cost.** Precision and recall no longer share a denominator, so the pair cannot
be read as a single confusion matrix. The README explains the two units next to
the table.

---

## BH-18 — The corpus includes two week-long server captures on purpose

**Decision.** 18 captures: 14 malware-traffic infections, 3 benign (a file
download and two seven-day web-server scan captures with 489k flows between
them), 1 DNS tunnel.

**Alternatives.** Only infection captures plus a small clean sample, which is
the usual shape and would produce a flattering false-positive count.

**Why this one.** All three false positives come from the server captures. A
corpus without them would report precision 1.000 and would never have found the
inbound-scan problem that BH-11 exists to fix.

**Cost.** 96% of the packets and most of the runtime are in two captures that
carry no C2, and the benchmark takes 14 seconds instead of a fraction of one.

---

## BH-19 — The console never uploads the capture

**Decision.** The engine runs in the tab through Pyodide in a Web Worker; the
pcap is read from the file input and never leaves the browser.

**Alternatives.** A server that accepts an upload, which is simpler and works on
a phone.

**Why this one.** A packet capture is the most sensitive artefact in this domain:
it contains internal addresses, hostnames and often credentials. A public demo
that asks for one would be asking strangers to hand over exactly what they
should not.

**Cost.** The browser path is roughly an order of magnitude slower (BH-13), and
large captures are limited by tab memory. The demo cannot be used from a phone
with a 500 MB capture.

---

## BH-20 — Charts, console and facts page all read the results files

**Decision.** `scripts/charts.py`, the console and the facts page read
`results/eval.json` and `results/index.json`; nothing is typed into a picture.

**Alternatives.** Hand-maintained charts, which is how the first version worked.

**Why this one.** A number in a chart is the hardest kind to notice going stale:
it looks like a measurement and it never appears in a diff anyone reads. Reading
the same file the table reads means a number cannot change in the table without
changing in the picture.

**Cost.** Regenerating charts is a build step, and a broken results file breaks
the page rather than degrading quietly.

---

## BH-21 — The DNS tunnel detector is its own module with its own number

**Decision.** DNS tunnelling is scored separately (1 of 1 capture, precision and
recall 1.000) rather than folded into the beacon or session scores.

**Alternatives.** Add a tunnel term to the flow score, which would give one
number for the whole tool.

**Why this one.** A tunnel is a different behaviour measured on different
evidence (unique-label ratio, label entropy, TXT share, query rate) and there is
exactly one capture with a label. Folding a 1-of-1 result into a corpus score
would let one capture move the headline.

**Cost.** A headline that is really three detectors, and a reader who has to
hold three numbers. The README states the DNS result next to the others rather
than burying it.

---

## BH-22 - A host's own line may raise the bar, never lower it

**Decision.** Per-host baselining replaces the corpus-wide threshold with the
host's own 99th percentile, but only upward: the host's line is
`max(55, host quantile)`, capped at 95. A host with no evidence either way keeps
the published line.

**Alternatives.** Let the host's line go below 55 (first attempt: floor 45),
which is the literal reading of "judge it against that host's normal".

**Why this one.** The floor-45 version was built, measured and reversed. On a
host whose destinations mostly score zero - every host on the two week-long
server captures - the 99th percentile is zero, so the floor became the line and
the streaming path emitted 40 and 45 findings on two captures the batch ranking
calls benign. A line below the published one is not a per-host judgement, it is
a lower threshold with extra steps. Raising it for a noisy host is the part
that carries information.

**Cost.** A quiet host cannot earn a lower line, so a host whose normal traffic
is genuinely benign gets no relief from the published threshold. On this corpus
the per-host line removes one false positive and costs one endpoint of recall
(0.444 to 0.389) - a small effect, and the README states it as small.

## BH-23 - The streaming path is measured against batch, not declared equal to it

**Decision.** `scripts/live_check.py` replays every capture through the live
engine and publishes the endpoint-set comparison, including the captures where
the two disagree, rather than asserting that one implementation of the scoring
serves both.

**Alternatives.** Claim parity because both paths call the same
`beacon.score_events`; or make the stream reproduce batch exactly by delaying
every decision to end of run, which would defeat the point of a stream.

**Why this one.** The batch rarity term is a whole-capture fact: how many flows
went to this destination in the entire file. A stream cannot know it. Feeding
the stream the whole-capture count would mean waiting for the capture to end.
So the two rankings differ by construction, in a direction that is explainable
(a destination looks rarer to the stream, so it scores higher) and in a second
direction that is not (a connection torn down early never accumulates enough of
an answer to pass the candidate filters).

**Cost.** The honest claim is narrower than "live equals batch": the two agree
on the flagged endpoint set in 8 of the 16 captures measured, and the gap is
published per capture in `results/live.json`. Closing the second direction is
outstanding work, not a solved problem.

---

## BH-24 - Flow records are a second input, measured on their own terms

**Decision.** The streaming engine accepts Argus `binetflow` and Zeek
`conn.log` records, and its scale is measured on the CTU-13 dataset (7
scenarios, 2 156 659 flow records) rather than by re-running the 18-capture
corpus more times.

**Alternatives.** Repeat the packet corpus until the record count looks large,
which measures nothing new; or fold CTU-13 into the published precision and
recall, which would mix a 2011 IRC-botnet flow corpus into a number measured on
labelled C2 endpoints from packet captures.

**Why this one.** A flow record is the input a sensor actually has, and CTU-13
is real traffic with the publisher's own labels, so it can answer the scale
question honestly. Keeping it out of the published table keeps that table
meaning what it says.

**Cost.** The scale run reports a coverage figure that is poor (24 of 2 078
labelled botnet destinations, 1 438 flagged destinations with no botnet label)
and a host cap that is binding at university cardinality (132 528 host
evictions in one scenario). It is published because it is what was measured;
the fix - baseline only the hosts an operator names - is outstanding work, not
a caveat that makes the number look better.

---

## BH-25 - Track the hosts an operator names, not every address in the stream

**Decision.** `live` and the scale benchmark take `--monitored <CIDR>`
(repeatable). Only connections whose client is inside one of those networks are
baselined; everything else is counted and passed over.

**Alternatives.** Track every source address, which is what the first scale run
did; or guess the defended network from the data, for example by treating
private space as ours, which fails on exactly the network CTU-13 uses
(147.32.0.0/16 is public space).

**Why this one.** The first scale run measured the cost of tracking everything:
463 976 host evictions across seven scenarios, only 576 of 4 096 tracked hosts
ever earning a line, and 1 438 flagged destinations with no botnet label.
Baselining a host means holding history for it; an address that appears once
has no history worth holding, and keeping it evicts the hosts that do.

**Cost.** The operator has to state what they defend, and a misconfigured
`--monitored` silently tracks nothing - which is why the untracked count is in
`stats()` and in the benchmark output rather than being invisible. On the same
seven scenarios the change removes the churn and 118 unlabelled findings, and
coverage barely moves (24 to 25 of 2 078 labelled destinations): the state
problem is fixed, the detection gap on that corpus is not.

---

## BH-26 - The second detection family is published as a measured negative

**Decision.** A per-host anomaly model over JA4 rarity, upload ratio, ASN
rarity and port/destination novelty is implemented (`--anomaly`), measured
alone and as a union with the other two detectors, and published in the README
with the result it actually produced: 3 TP / 4 FP alone, and zero endpoints
added to the union at the cost of four false positives (precision 0.857 to
0.720).

**Alternatives.** Leave it out and say the tool has two families; or tune the
weights until the row looks respectable, which on 18 endpoints and 18 captures
means fitting the corpus.

**Why this one.** The question behind it - "is there ML in it" - deserves a
number rather than an adjective, and a negative that is measured is worth more
than a positive that is tuned. The reason is also measurable: the model needs a
host's history before a deviation means anything, and only 11 of the 17 hosts
across the corpus ever earned a line.

**Cost.** A detector in the repository that does not earn its place on the
published corpus. It stays because deleting it would also delete the evidence
that it was tried, and because the CTU-13 flow stream is the setting where it
could warm up - though that corpus has no labelled C2 endpoints to score it
against, so the question stays open rather than answered.

---

## BH-27 - Suppression is keyed to the host, and carries its reason

**Decision.** Marking a finding benign writes a suppression keyed by
(sensor, client, destination, port) into the same atomic JSON file that holds
the cases, with the analyst, the timestamp and the reason. A host-wide scope
exists for a host known to be good, and the record says which scope it used.

**Alternatives.** One global ignore-list of addresses, which is what most small
tools do; or suppression held only in the browser's local storage, which is
what the console panel did before this.

**Why this one.** An address is not benign in general. A vendor update endpoint
that a workstation may talk to every hour is an intrusion if a database server
starts talking to it, and a global list cannot tell the two apart. Keeping the
reason beside the decision is what makes the list auditable when a detection
goes quiet and somebody asks why.

**Cost.** A suppression only covers the host it was made on, so the same benign
destination seen from twenty hosts needs twenty decisions, or one host-scoped
decision made deliberately. That is a real cost in analyst time and it is the
trade this chooses: fewer silent holes, more keystrokes. Measured on the corpus:
three decisions suppressed three findings on the next run and cost nothing, and
one deliberately wrong decision hid exactly one labelled endpoint.

---

## BH-28 - An export is validated by reading it back, including its syntax

**Decision.** Sigma and STIX output is validated by re-reading the emitted text:
the Sigma rule is matched against the finding that produced it and against a
decoy destination, and the STIX bundle is checked for its required properties,
its timestamps and the address and port in its pattern. `scripts/export_check.py`
runs both over every flagged finding on the corpus.

**Alternatives.** Trust the objects that produced the text, which is what the
first version did; or depend on a YAML and a STIX library to validate, which
would put two dependencies in a package that deliberately has none and would
not run in the browser build.

**Why this one.** The emitter and the validator are written against the same
narrow subset, so they can only catch each other's mistakes - which is exactly
what happened: the first rule put a `note:` inside the `tags:` list and wrote
`2026/12/2026` as a date, and the matching validator passed it because it never
looked outside the selection block. A parse with a real YAML parser in the test
suite now guards the syntax, and the validator guards the meaning.

**Cost.** The validator only understands the subset this module emits; a rule
from anywhere else has to be validated with a real parser, and the module says
so rather than pretending to be general. The STIX pattern is a two-clause
indicator over an address and a port, which is what a Sigma-style match can
honestly express and is narrower than the finding's evidence.

---

## BH-29 - Passive DNS from the sensor's own traffic, and no reputation claim without a snapshot

**Decision.** Enrichment fills ASN, first sighting and observed names from data
the tool already has, and reports reputation as absent unless a dated blocklist
snapshot is supplied. The output names every source and states which ones were
unavailable.

**Alternatives.** Call a free reputation API at analysis time, which needs an
account key and network access the sensor may not have; or leave the context out
entirely and let the analyst paste addresses into a search engine one at a time.

**Why this one.** The names a sensor can produce from its own traffic are real
passive DNS - the SNI and the DNS answers are exactly what a passive-DNS feed is
built from - and they cost nothing and work offline. The honest gap is
reputation, and filling it with a guess or with a stale undated list would be
worse than saying nothing: an analyst who reads "no hit" as "clean" makes a
worse decision than one who is told the check did not happen.

**Cost.** Twenty of the 28 flagged addresses on the corpus have no name, because
the malware addressed them by IP literal, so the context column is thin exactly
where the detection is strongest. That is published rather than padded, and it
is the reason a name is not required to flag.

---

## BH-30 - The PDF is written by hand, and the ticket is for a flagged finding

**Decision.** The case ticket is a one-page PDF produced by a small writer in
`ticket.py` with no dependency, beside a JSON version that carries the same
fields plus the finding itself.

**Alternatives.** Add reportlab, which is the usual answer and would have taken
ten lines; or ship only JSON and let the consumer render it.

**Why this one.** The package has no dependencies on purpose and the engine runs
in a browser build; a PDF library would be the largest thing in the tree and
would not run there. A ticket is a summary - a title, eight fields, evidence and
sources - which is a few hundred bytes of text operators, and writing it by hand
kept the dependency count at zero.

**Cost.** The writer does one page of Helvetica and will not lay out a table or
wrap a long word; anything richer needs a real library. The first version also
ticketed a low-scoring candidate when a capture's real finding came from the
session detector, which is why the ticket now takes the strongest finding that
crossed the published line and marks a below-line candidate as one.

---

## BH-31 - The nightly job runs the whole corpus, and its own limits are on the page

**Decision.** A scheduled workflow evaluates all 18 captures and fails when any
detector's precision or recall drops below the committed evaluation. It runs the
full corpus rather than a subset, because the evaluation costs about 15 seconds
and the captures are cached.

**Alternatives.** A subset run, which is faster to start and much weaker: the
false positives this corpus produces live in two captures, and a subset that
happens to omit them would report a clean night forever.

**Why this one.** The measured cost of the whole thing is small enough that a
subset would be saving nothing worth the blindness. A subset mode still exists
for a quick local run, and it announces itself, because comparing a subset's
numbers against the whole corpus's is worse than not running at all.

**Cost.** The job depends on the publishers' servers and on a 669 MB cache; if a
capture disappears upstream the nightly fails for a reason that has nothing to
do with the detectors, and the artifact is what tells the two apart. The
workflow itself was written here and not executed by GitHub, which the README
says rather than implying a green run.

---

## BH-32 - Multi-sensor merging keeps provenance and orders by corroboration

**Decision.** Merging several sensors produces one row per (sensor, host,
destination, port), keeps the strongest score, carries the list of sensors that
saw it, and sorts by how many sensors agree before score. No score is averaged
or combined.

**Alternatives.** Sum or average the scores across sensors, which produces a
number that is not a score of anything; or keep one row per sensor and let the
analyst deduplicate by eye.

**Why this one.** A destination three sensors flagged is corroborated - a fact
about the network, not a stronger version of one sensor's judgement. Keeping
provenance means a merged alert can still be traced to the machine that saw it,
and the ordering gives corroboration the weight it deserves without inventing
arithmetic.

**Cost.** Two sensors that disagree about the same endpoint are shown as one row
with the stronger score, so the disagreement itself is invisible; the losing row
is still in the per-sensor files. And the measurement on this corpus is
mechanical: no destination appears on two segments, so corroboration is zero by
construction and the number says nothing about a real deployment.

---

## BH-33 - Detector authoring produces a file and a command, not a commit from the browser

**Decision.** An analyst can write a detector as JSON, have it validated against
the fields the engine actually produces, run it over a capture, and install it
into `detectors/`. Installation writes the file and prints the `git add` and
`git commit` to run.

**Alternatives.** Let the console commit through the GitHub API, which needs a
write token in the page; or keep detector authoring in Python, which means an
analyst waits for whoever writes the engine.

**Why this one.** A write credential in a browser tab is a larger risk than the
convenience is worth, and a commit made by a tab is a commit nobody reviewed.
Writing the file and handing over the command keeps the analyst in the loop and
the change in their own git history, which is also what makes the detector
reviewable.

**Cost.** It is one manual step, and the UI is therefore not a complete
authoring environment: the console can produce the spec, but the commit happens
in a terminal. The honest claim is "authoring in the console, commit by the
analyst", not "detectors from the UI".

---

## BH-34 - A thin connection is not counted, and the attempt to count it was reverted

**Decision.** The streaming engine scores a destination from the connections
that pass the batch candidate filters. A connection too short to score on its
own is dropped rather than recorded as an event in its destination's series.

**Alternatives.** Count every connection as an event, so that a destination
opening four short connections still forms a series the reconnect rule can
score. That was built and measured: it recovered one endpoint (the 5.3-hour
NetSupport capture's missing pair shrank to one) and added 87 findings across
the two week-long scan captures, where every scanned address accumulates a
series and is then judged against a line that says it is unusual. Endpoint
parity fell from 7 of 16 captures to 6.

**Why this one.** A detector that finds one more endpoint and 87 more false
positives on benign traffic is worse than one that finds fewer, and the
measurement said so before the change reached a page. Reverted, with both
numbers recorded here rather than quietly dropped.

**Cost.** Four endpoints the batch ranking finds are missed by the stream, and
two of them are missed for a different reason that no filter change fixes: on
njRAT the host's own traffic is uniformly periodic, so its per-host line sits
above the score its C2 reaches. That is the per-host baseline working as
designed and costing recall, which is the trade BH-22 already records.

---

## BH-35 - The panel's statuses are translated into the store's states, and only driving it found that

**Decision.** The console keeps its own words - `fp`, `assigned`, `closed` - and
maps them onto the store's states (`benign`, `triaged`, `closed`) in one place
before calling `/api/cases/mark`.

**Alternatives.** Send the panel's status straight through, which is what the
first version did.

**Why this one.** The store refuses a state it does not know, which is right:
a record reading `fp` cannot be acted on by anything. But the first version sent
`fp` unchanged, so the mark call returned 400, the browser swallowed it because
the call is fire-and-forget, and the panel showed a case that was never written
anywhere. The HTTP tests passed throughout, because they call the API with the
store's own words.

**Cost.** A translation table to maintain. It was found by driving the panel in
a headless browser against a local server and then reading the file on disk -
which is the only check that would have caught it, and the reason the console is
now verified that way rather than by a syntax check.

---

## BH-36 - A queue holds what crossed a line, and one selection serves the queue, the exporter and the ticket

**Decision.** `analyze.flagged_rows()` is the one place that decides what
counted as a finding: each family's rows at or above that family's own published
line (beacon 55, session 50, DNS 55), strongest first, annotated with the
detector and the line it crossed. `case import`, `export`, `ticket` and
`scripts/count_findings.py` all call it.

**Alternatives.** Let each command pick its own rows from the result file, which
is what shipped first: `case import` read `beacons` only and `ticket` hard-coded
55 for both families.

**Why this one.** A real capture exposed both. On the Remcos capture,
`case import` opened nineteen cases for candidate beacons scoring 27 to 40 and
none for the session at 55 that the report had just printed as a finding - the
one finding that mattered was not in the queue. `ticket` on a session said
"detector: beacon" and "score 55.0 (line 55.0)" for a finding judged against 50.
And `export` wrote a Sigma rule per candidate: twenty rules for a capture with
one finding, so the rule a reader opens first is probably a false positive.

**Cost.** `export` now writes only what crossed by default, with `--all` for the
old sweep, so a script that expected one rule per candidate gets fewer files.
Every command that acts on findings depends on the same function, so a change to
what counts as a finding changes all of them at once - which is the point, and
also the risk.

---

## BH-37 - A decision is recorded against the directory, not the file

**Decision.** `beaconhunter watch` records its findings against a sensor label
that defaults to the name of the directory it follows, not the capture's file
name.

**Alternatives.** Use the file name like `analyze` does; or change suppression
matching to ignore the sensor entirely.

**Why this one.** In a followed directory every capture is a new file, so a
file-scoped decision is a decision that never carries: an endpoint marked benign
on Monday's capture comes back on Tuesday's, forever. Dropping the sensor from
matching would fix that and lose the distinction between two sensors feeding one
store. A label that names the collection point keeps both: the decision covers
every capture that point produces, and a second directory gets its own label.
The run that proved it is in the README: two captures in one directory, the
endpoint cleared between them, and the second reporting its findings held back.

**Cost.** `analyze --suppress` on a single file still matches against the file
name, so a store fed by both a watcher and a hand-run `analyze` needs `--sensor`
on the hand-run side. That is documented rather than fixed, because guessing
which of the two an analyst meant would be worse than asking.

---

## BH-38 - The container is written and its steps are proved, but it was not built here

**Decision.** Ship a `Dockerfile` and say in the README, in the same paragraph,
that the image has not been built in this environment and why.

**Alternatives.** Skip the file until a machine with a runtime exists; or build
it and claim a build that did not happen.

**Why this one.** A container is how this gets run in a SOC, and the file is
small because the engine has no dependencies. But this machine has no `docker`,
no `podman`, no `buildah` and no socket, so an image build is not available, and
a claimed build nobody saw is the worst kind of claim. What can be checked was
checked: the base tag exists, the exact file set the Dockerfile copies installs
into a clean virtualenv with `pip install .`, and the installed CLI runs from
another directory over a capture. The untested part is named as the container
layer.

**Cost.** The image is unproven on the one axis a reader cares about - that it
starts - until someone with a runtime builds it.

---

## BH-39 - The version is declared once, and the wheel is proved by installing it

**Decision.** `beaconhunter/__init__.py` holds `__version__`; `pyproject.toml`
reads it through `[tool.setuptools.dynamic]`, `analyze.ENGINE_VERSION` is that
value, and `--version` prints it. The publish workflow builds the artefacts,
installs the wheel into a clean environment and analyses the sample capture with
it before anything is uploaded.

**Alternatives.** Keep the version in `pyproject.toml` and in
`analyze.ENGINE_VERSION`, which is what shipped: two places to forget.

**Why this one.** Two declarations drift, and a result file that stamps a
version the wheel does not carry is worse than no version at all. Building the
wheel also found two defects a repository run cannot see: the package data
declared `.html`, `.css` and `.js` while the page loads two SVG marks and four
PNG favicons, so an installed console would have loaded without them; and the
default intel paths pointed at `data/` beside the package, which does not exist
after `pip install`. The paths now fall back to `~/.cache/beaconhunter/data` and
a run without the tables says so on stderr, because a score computed without
the popularity discount is not the score the README publishes.

**Cost.** The intel tables are not in the wheel, so an installed CLI is a
`fetch-intel` away from the published numbers rather than equal to them on
install; and `serve` still needs a results directory, which the wheel does not
carry. Both are stated in the README rather than papered over.

## BH-40 - Every detector path judges a destination on the same benign evidence

**Decision.** `analyze.benign_evidence_for` computes the name-based benign
evidence once, and both scoring paths call it. The telemetry guard inside it asks
whether the SNI's registered domain belongs to the platform that owns the
destination ASN (`asn.TELEMETRY_DOMAINS`), and refuses a name that belongs to
anyone else.

**Alternatives.** Keep the per-loop copy, which is how the reconnect loop came to
pass no benign evidence at all; loosen the guard to "any popular name on a
telemetry ASN", which would excuse a C2 behind a shared CDN address the moment it
picked a popular name; or refuse the discount whenever a destination has no name,
which is how the instruction was first read.

**Why this one.** The reconnect path scored findings with no benign evidence, so
a periodic check-in to a named telemetry endpoint was judged as if the address
were unidentified - one false positive, `52.123.128.14` with `ecs.office.com`,
at 62.4 against a cutoff of 50. One function for both paths removes the class of
bug rather than the instance. The guard's test is a name that belongs to the
platform, which keeps the ClearFake refusal (a named C2 on Cloudflare) while
letting the platform's own names through.

**Cost.** A destination whose ClientHello was never captured still gets the
discount, and that is a deliberate, measured exception: refusing it turned three
Windows telemetry endpoints (104.208.203.88, .89, .90) into 70-to-83-point false
positives at the shipped cutoff. The exception is recorded in the finding's
`benign_reasons`, so an analyst can see the discount rested on the address alone.
The two remaining false positives are a discount-strength defect - 0.51 and 0.47
would clear them against the shipped 0.45 - and are left measured rather than
fixed, because a stronger discount moves every telemetry finding and needs a
corpus with a hyperscaler-hosted C2 in it.

## BH-41 - The telemetry discount is 0.55, chosen by measurement

**Decision.** `beacon.BENIGN_DISCOUNT` moves from 0.45 to 0.55.

**Alternatives.** Leave it at 0.45 and publish the two false positives; jump to
0.60, which measures identically; or gate on the ASN instead, which is measured
and still not shipped.

**Why this one.** The two remaining false positives were telemetry endpoints
discounted at 0.85 that still crossed a cutoff of 45 and 50. The gate measurement
said a discount of 0.508 and 0.471 would clear them. Measured at 0.51, 0.55 and
0.60 over all 18 captures: 0.51 clears one, 0.55 and 0.60 clear both, nothing
above 0.55 changes any number, and no true positive is lost at any of them. 0.55
is the smallest value that clears the measured defect, so it is the one that
ships.

**Cost.** The value was chosen on all 18 captures, so the held-out rows are
in-sample for this one parameter. That is a real weakening of the held-out claim
and it is stated on every page that carries the number; a split-half fit, choosing
the discount on one half and reporting the other untouched, is the next
measurement. A C2 hosted on a hyperscaler that also names itself in the platform's
own domains would now be discounted at 0.55 instead of 0.45. No labelled endpoint
in this corpus is on a telemetry ASN, so the corpus cannot price that risk - which
is the same reason the hard telemetry gate stays unshipped. The held-out row is
now 18 TP / 0 FP / 0 FN, precision 1.000, recall 1.000, F1 1.000, and the sweep
now finds 45 as good as 55 in sample, which makes the published threshold the next
thing due for re-measurement.

## BH-42 - The discount split says the corpus cannot choose, and that is on the page

**Decision.** `results/discount_split.json` records a split-half fit of
`BENIGN_DISCOUNT`: the value is chosen on one half of the captures and scored on
the other, then the halves swap. Every candidate (0.45, 0.51, 0.55, 0.60) scores
identically on both fitting halves and both test halves at the published cutoffs -
13 TP / 0 FP one way, 12 TP / 0 FP the other - so the split neither selects nor
contradicts 0.55. The pages that carry the number say that, next to the number.

**Alternatives.** Report the split's tie-break as a selection, which would have put
a confident-looking number on a choice made by tie-breaking; or drop the caveat now
that a split exists.

**Why this one.** At the shipped cutoffs the discount changes nothing measurable on
this corpus: the two false positives that motivated 0.55 exist only inside the
leave-one-capture-out folds, where the cutoff falls to 45 or 50. A parameter whose
effect is invisible at the shipped configuration cannot be validated by splitting
the corpus that produced it, and saying so is worth more than a number that looks
held out and is not.

**Cost.** 0.55 stands on the fold-level evidence only, and a reader is entitled to
prefer reverting to 0.45 and naming the two findings again. That alternative is
recorded in the result file and on the page rather than argued away.

## The console probe measured nothing for a while, and said so quietly (2027-01-02)

`scripts/console_probe.mjs` drives the demo console over Chrome's own protocol and hands back what
the page rendered. Two things had gone stale under it, and neither produced an error:

- **Its default captures were gone.** CAPS defaulted to `plain-demo,declared-demo`; the demo now
  carries `cic-ids2017-*-prefix`, `dns-tunnel-iodine` and `elastic-dns-tunnel-iodine`. A run with no
  CAPS therefore measured nothing and returned `rendered:false` with empty strings.
- **The console stopped opening a capture from the URL.** The hash route still parses
  (`#/<anything>/<capture>/<tab>/<row>`), but the page now lands on its empty state and waits for a
  visitor to press "Load sample capture". The probe waited 17 seconds for a table that was never
  going to appear and reported `rendered:false`.

Both are repaired: the default capture is the one the recorded drive used, and a failed wait now
opens the capture the way a visitor does - the page's own button - and then waits with an explicit
timeout that names what it was waiting for and for how long.

**The proof the repair did not change the measurement** is that a repaired run reproduces the seven
numbers PROVEN.json records for this console: 438 packets, 1 flow (0 TCP, 1 UDP), 25 s, host
10.0.2.30, 1 finding, 76.7 on 10.0.2.30 -> pirate.sea port 53, 222 queries for 222 unique names.
A repair that reproduced them is a repair that still measures the same thing; one that changed a
number would have been a change of instrument, not a repair of it.
