# Development log

The dated record of what was built and measured, newest last. The README keeps
the current state of the tool; this file keeps the history, because the reason a
detector has the shape it has is usually the capture that broke the old one.

Each section names the date it landed and the measurement that justified it.

### Live ingest and per-host baselining (23 December 2026)

Everything above is measured by reading a file. A sensor does not get a file:
traffic never ends, and an alert that arrives after the incident is a report.
Two changes make the engine work on a stream, and both were measured before
they were written up.

**Live ingest.** `beaconhunter live` takes one of three sources through the same
normalised connection record: a live interface (`--iface`, AF_PACKET, root or
CAP_NET_RAW), a Zeek `conn.log` (`--zeek`, TSV or JSON lines, `--follow` to tail
it as it is written), or a pcap fed through the streaming path (`--replay`).
Per-host state is held across the whole run and a finding is emitted as each
connection closes, not at end of file. State is bounded at 256 hosts, 256
destinations per host and 128 timestamps per destination, and `stats()` reports
what is actually held rather than what the bound allows.

**Per-host baselining.** `--baseline` (and every live run) scores each
destination against its own host's history instead of one corpus-wide line:
rarity becomes the host's own count for that destination, and interval, volume,
port and JA4 novelty are measured against that host's own distribution. A host
that has contributed 20 connections and 8 scored destinations is then judged by
its own 99th percentile rather than by 55. The published ranking is untouched:
the batch table above is still produced by the same code with the same line.

| ranking | TP | FP | precision | recall | captures hit |
|---|---:|---:|---:|---:|---:|
| corpus-wide line (published) | 10 | 11 | 0.476 | 0.409 | 8 / 17 |
| per-host line | 7 | 22 | 0.241 | 0.318 | 7 / 17 |

**When the first finding appears** (`results/live.json`, all 24 captures replayed through the live
path): sixteen of the twenty-four produce a finding - eleven of the seventeen malware captures and five
of the seven benign ones. On the malware captures the first finding lands between **45 seconds** and
**4,228 seconds** into the capture; on the two week-long benign server captures it lands at **6,144** and
**8,842 seconds** (1.7 and 2.5 hours), and on the three CIC working-hours captures at **121**, **419** and
**430 seconds**, which is the false-positive cost measured as time rather than as a count. A score
computed over a finished dataset has no equivalent of this number, because it is a property of the
stream and not of the file.

Both rows come from one pass over all 24 captures, in
[`results/baseline.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/baseline.json) via
[`scripts/baseline_eval.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/baseline_eval.py). On the 24-capture corpus the per-host
line is worse on both axes, not better: 7 TP / 22 FP against 10 TP / 11 FP,
precision 0.241 against 0.476 and recall 0.318 against 0.409. It exists for the
streaming path, where a host can only be judged against its own history, and this
measurement says it does not beat the corpus-wide line on batch data. The
published ranking stays on the corpus line for that reason, and the number is
here rather than in a footnote.

**Where the streaming path is not the batch path.** [`scripts/live_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/live_check.py)
replays each capture through the streaming engine and compares the flagged
endpoint set with the batch result ([`results/live.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/live.json)).
On all 24 captures the two agree on the endpoint set for 7 of them. The differences are real and both ways:

- The batch rarity term counts every flow to a destination in the whole
  capture, which is a fact about the future a stream cannot have. A stream can
  only count what it has already seen, so a destination looks rarer to it and
  scores higher: that is where the extra streaming findings come from, 26 of
  them across the 16 captures, mostly on the two week-long server captures
  where the batch ranking is quiet.
- Four endpoints the batch ranking flags are not flagged by the stream, and the
  cause is measured rather than guessed. On njRAT, both endpoints belong to a
  host whose own traffic is uniformly periodic, so the host's line sits above
  the score those destinations reach - the per-host baseline doing its job and
  costing two endpoints. On the 5.3-hour NetSupport capture the two missing
  endpoints are destinations whose connections are torn down before the flow
  holds enough of an answer to pass the candidate filters.

So "live equals batch" is not claimed and is not true yet. What is measured is
that the stream finds the same endpoint set on 7 of the 16 captures it can
The flow table's payload copy was measured and left alone. Appending each packet's payload to a bytes object reallocates and copies what was collected so far, so the obvious fix is to keep the immutable slices and join them once at the end. Measured over the same corpus: 18.45 s against 18.21 s for the shipped code, with the shipped code itself between 17.9 s and 18.21 s across two runs - inside the run-to-run spread - and peak memory 376 MB against 342 MB. It did not ship: the copy is not what the flow table costs, and holding the slices costs 34 MB to save nothing. `tests/test_flow_payload.py` holds the property any future shared buffer has to keep - a payload already read does not change when the next packet arrives. The timestamp appends were measured the same way and came out at 18.38 s, against four runs of the shipped code at 17.9, 18.18, 18.21 and 17.99 s - a spread of 1.7% - so that one does not ship either. Three changes in this function, one shipped (the flat key tuple, 2.8%), two measured and rejected. That is the conclusion: with dict lookups, one append per timestamp and a bounded payload copy, the flow table is close to what Python's own containers cost, and the next 20% is not in this function. The reader is the larger remaining share at 24.8%. Two reader changes were then measured the same way and both rejected. Reading the file in 4 MB chunks and slicing records out of the buffer - one read per chunk instead of two per packet - came out at 20.0 s against 18.07 s for the shipped reader, with peak memory 533 MB against 342 MB: copying the buffer on every refill costs more than the read calls it saves. Compiling the record header struct once instead of passing a format string per record came out at a mean of 17.93 s against 18.07 s over four runs each, with both sets spanning 17.7 to 18.3 s - inside the spread, so it cannot be shown to help and does not ship. That closes the reader as a target on the same evidence as the flow table: what is left is Python's own per-packet cost, and a change here needs a bigger idea than fewer calls, not another micro-optimisation.

finish, that its throughput is 30k to 170k packets per second on one core, and
that the first finding lands 10 to 85k seconds into a capture depending on the
file - both figures per capture in `results/live.json`.

One attempt at closing the second cause was built, measured and reverted:
counting a connection that is too short to score on its own, so that a
destination's series of them exists for the reconnect rule to score, recovered
one endpoint and added 87 findings across the two week-long scan captures,
where every scanned address then accumulates a series and gets judged. Parity
fell from 7 of 16 to 6 and the false positives went up, so it was reverted and
the numbers above are from the code that ships. The njRAT cause - a host whose
own line is above what its C2 reaches - is a design tension rather than a bug,
and is stated as one.

### Detectors an analyst can write (23 December 2026)

The three detectors are code because their scoring is arithmetic. A rule like
"flag a flow to 445 from a host that repeats it" is not arithmetic, it is a
predicate, and an analyst should be able to write it without touching Python.
`beaconhunter/detector.py` is the small language for that: a spec is JSON with a
name, a description, a severity and a list of conditions (field, operator,
value, joined by `all` or `any`), and `beaconhunter detector validate|run|install`
validates it, runs it over a capture result and writes it into `detectors/`.

Validation is the point. A spec that names a field the engine does not produce,
an operator that is not implemented, a value of the wrong type, a pattern that
does not compile, or a rule with no description is refused with the known fields
listed, rather than quietly matching nothing. A rule that matches nothing looks
exactly like a quiet network.

Measured with [`scripts/detector_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/detector_check.py)
([`results/detectors.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/detectors.json)), three specs written by
hand and run over all 24 captures:

| spec | matches | captures |
|---|---:|---:|
| SMB with a repeatable interval (port 445, 4+ events) | 0 | 0 |
| HTTPS check-ins that jitter (443, 8+ events, 15%+ jitter) | 0 | 0 |
| upload-heavy session (client pushed more than 100 kB, server less) | 3 | 3 |

Small numbers, and they are what the rules say: this corpus has no SMB traffic,
no HTTPS check-in that jitters at that width, and three upload-dominant
sessions.

The jittered-HTTPS spec matched one finding when the corpus was smaller and
matches none now, and that is a boundary rather than a broken rule: the highest
jitter on a 443 destination with eight or more events anywhere in the corpus is
**14.1%** (9 events, score 22.8), against a spec that asks for 15%. So it
described a shape the corpus no longer yields in that form - the row that used to
satisfy it is no longer produced - and it is kept as a documented negative
result with the nearest row stated, rather than loosened until something
matches. A rule that found
nothing is a fact about the traffic, not a failure of the rule.

The console carries the same thing as a **Detector lab** panel under the
capture view: a rule in a text box, a Validate button that asks the engine's own
`detector.validate` (through the worker, so it is the same code the CLI runs), a
Run button that evaluates it against the capture loaded in the tab, and a
Download button that saves the rule and prints the command to commit it. It
cannot commit from the browser and it will not be given a write credential to do
so - a token in a tab is a worse idea than the feature is good. The analyst's own
git makes the commit, and the change lands with a name and a review on it.

Driven end to end against the deployed page (23 December 2026, in a browser,
on the live console): a rule naming a field the engine does not have was
refused with the known fields listed, a rule selecting `method = dns_tunnel` was
accepted and returned one match at 76.7 on the loaded iodine capture - the same
score the README publishes for that capture - and Download produced the rule and
the command `git add detectors/tunnel-candidates.json && git commit -m
'feat(detectors): add tunnel-candidates'`. The page holds no write credential
and makes no API call, so the commit is the analyst's.

### Several sensors, one console (23 December 2026)

A single sensor sees one span port. `beaconhunter aggregate --results a.json
b.json --out merged.json` merges findings from several into one ranked view:
one row per (sensor, host, destination, port), the strongest score kept, the
sensors that produced it carried on the row, and the rows ordered by how many
sensors agree before how high the score is. A destination three sensors flagged
is corroborated, not three times as malicious, and the ordering says so without
inventing a combined score.

Measured by [`scripts/multisensor_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/multisensor_check.py)
([`results/multisensor.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/multisensor.json)): each capture is split
between two sensors by a hash of the address pair, each half is analysed on its
own, and the findings are merged. Across the 14 captures that fits the split,
one sensor finds 18 endpoints and two sensors plus the merge find the same 18 -
nothing lost, nothing gained, and nothing corroborated, because by construction
each destination lives entirely on one side of this split.

The first attempt at that measurement is worth recording, because it was
meaningless and looked like a result: hashing the raw addresses put the two
directions of each conversation on different sensors, so every session was cut
in half and the merge recovered 6 of 18 endpoints. Twelve "lost" endpoints was
a bug in the split, not a property of distributed sensing. Hashing the address
pair in a fixed order keeps a conversation whole, and then the merge loses
nothing.

What this does not measure: how a real multi-sensor deployment scores. No
destination in this corpus is seen from two segments, so the corroboration count
is zero by construction and the split is a mechanical test of the merge, not
evidence that two sensors detect more than one.

### A nightly corpus regression (23 December 2026)

The unit tests build their traffic by hand and the gate reads committed result
files. Neither would notice a detector that got worse on the real corpus. The
nightly job (`.github/workflows/nightly.yml`) fetches the 24 captures from their
publishers, evaluates them into a scratch directory, and runs
[`scripts/regression_nightly.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/regression_nightly.py), which compares
the fresh evaluation against the committed one per detector and fails when
precision or recall drops. It reports every movement, up or down, and keeps the
comparison as an artifact.

The full corpus is used rather than a subset, because the evaluation takes about
15 seconds on one core and the captures are cached by manifest hash; the only
real cost is the first download. A subset mode exists for a faster run and says
so in its output, since comparing a subset's numbers against the whole corpus's
would be a false alarm or a false pass.

Run by hand, a fresh evaluation of the corpus reproduces the committed numbers
exactly: beacons 9 TP / 13 FP at 55, sessions 16 TP / 0 FP at 50, combined
18 TP / 13 FP, 0.409 / 0.421, 1.000 / 0.842 and 0.581 / 0.947.

What is not claimed: the workflow has not been executed by GitHub from here. Its
shape matches the tests workflow and the script it calls is exercised locally,
but a workflow is only proven by its first green run, and this page will say so
until one exists.

### A case ticket, as JSON and as a PDF (23 December 2026)

The Markdown export is for a chat window. A ticket is what goes into a queue:
`beaconhunter ticket --json-path result.json --enriched enriched.json --state
triaged --analyst sam --out ticket` writes `ticket.json` for a system and
`ticket.pdf` for a person - one page, Helvetica, generated by hand with no PDF
library, because this has to run wherever the engine runs.

The PDF carries the case id, the sensor, the host, the destination, the
detector, the score against the line it was judged by, the case state, the
analyst, and the enrichment context when it is present: the network, the names
the traffic carried, and the first sighting. The evidence lines and the sources
follow, and a footer says what a score is - a ranking, not a verdict.

Two things the first render showed and the code now handles: a ticket for a
capture whose C2 was caught by the session detector was picking a low-scoring
beacon from the candidate list, so a ticket is now written for the strongest
finding that actually crossed the published line, and a candidate below it says
so on the ticket rather than being presented as a hit; and a parenthesised
reason could break the PDF text stream, so parentheses and backslashes are
escaped.

### Filing a capture in a case queue (26 December 2026)

A capture is only evidence once an analyst's queue has it. `--post <url>` sends each
capture the run scored to a case queue, with the engine's own alert id (a hash of the
capture bytes, so re-posting the same capture is the same alert and the queue keeps one
case for it) and the 40-hex commit that produced the score. It is off unless you pass it.

```console
$ export BEACONHUNTER_INGEST_TOKEN=...   # the workspace token, never on the command line
$ beaconhunter analyze capture.pcap --post https://your-queue/api/ingest
posted to the queue: case 0b0d...
```

The token is read from the environment variable `--post-token-env` names, so it does not
land in a shell history or a process list, and nothing prints it. A post the queue refuses
prints the queue's own reason and exits 3; a queue that cannot be reached exits 4. The
analysis is written before the post either way, so a refusal costs no work - but it does
change the exit code, because a finding that never reached the queue has to be visible in
whatever ran the engine.

Run it through the installed `beaconhunter` command or as `python -m beaconhunter.cli`;
both call `main`, so both analyze and post.

### Enrichment: what the sensor can say about an address, from free sources (23 December 2026)

A finding that says one host talked to one address is a lead. The analyst's next
questions are who that address is, when it was first seen, and what name it
answers to. `beaconhunter/enrich.py` answers them from sources that need no
account: the committed iptoasn table, the earliest sighting of the address in
the traffic being analysed, and the names the traffic itself carried - the SNI
the client sent and the DNS answers that resolved to it, which is passive DNS
built from the sensor's own traffic rather than bought from a feed.
`beaconhunter analyze --enrich` collects that context and `beaconhunter enrich`
attaches it to every finding.

Measured over every flagged finding on the corpus
([`scripts/enrich_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/enrich_check.py),
[`results/enrich.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/enrich.json)):

| context | findings it could be filled for |
|---|---:|
| ASN and organisation | 27 of 28 |
| a name the traffic carried | 8 of 28 |
| earliest sighting | 28 of 28 |
| a reputation hit | 0 of 28 |

The two numbers worth reading are the small ones. Twenty of the 28 flagged
addresses have no name at all, because the malware addressed them by IP literal
and the traffic never carried an SNI or a DNS answer for them - which is itself
a detection signal, and the reason a name is not required to flag. And
reputation is zero because no snapshot is committed: abuse.ch's URLhaus and
ThreatFox now require a free account key, and there is no keyless passive-DNS
API worth using. Rather than claim a clean verdict it cannot support, the output
names each source, says whether it was available, and states in the finding
itself that no reputation was checked. A snapshot can be supplied with
`--blocklist` in `address,threat,first_seen` form with a `# source:` and
`# date:` header, and the source and date travel into every hit so a stale list
cannot be read as today's.

### `explain`: the finding, in a paragraph (24 December 2026)

A JSON row says `70.1, beacons, 203.0.113.9:443`. Someone on their first shift
needs the sentence after it, and almost no open-source security tool gives them
one:

```text
$ beaconhunter explain --json-path analysis.json
beacon 70.1: 10.0.0.5 -> 203.0.113.9:443
What was seen: 24 event(s) over 1380 s, median gap 60.0s, jitter 0.0% of the interval.
Why it scored 70.1: the engine weights five components, and this is what each one gave
(100 x weight x value):
  regularity 1.00 x 0.38 = 38.0; volume 1.00 x 0.17 = 17.0; payload 1.00 x 0.12 = 12.0;
  rarity 0.24 x 0.13 = 3.1; anomaly 0.00 x 0.20 = 0.0
70.1 is 15.1 above the 55.0 line, so it is reported as a finding.
What would make this benign: a benign service the host legitimately polls on a fixed
interval - a monitoring agent, a licence check, a package mirror...
What to do next: Pull the process table from the host and find what owns these
connections. Block the destination at the edge if nothing on the host explains it...
```

The weights are the engine's own: `beacon.SCORE_WEIGHTS` and `BENIGN_DISCOUNT`
are defined once and read by both the scorer and the explainer, so the sentence
cannot drift from the arithmetic. The threshold is the one the finding crossed,
the reasons are the finding's, and the benign discount is reported only when it
applied. A test asserts the text changes when the score does, and that a low
score does not carry a high score's number.

### Taking a finding out: Sigma and STIX, read back and checked (23 December 2026)

An alert that cannot leave the tool is not an alert. `beaconhunter/export.py`
writes a finding as a Sigma rule for Splunk or Elastic and as a STIX 2.1
bundle, and `beaconhunter export --json-path result.json --format both --out
rules/` writes them in bulk. Both formats are emitted as text and JSON by hand -
no YAML library, no STIX library - so the exporter runs wherever the engine
runs, including the browser build.

The part that matters is that the output is read back. For every flagged
finding on the corpus, [`scripts/export_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/export_check.py)
re-reads the emitted rule, matches it against the finding that produced it and
against a decoy destination, and checks the STIX object's required properties,
its RFC 3339 timestamps and the address and port inside its pattern:

| step | findings |
|---|---:|
| flagged findings exported from 24 captures | 43 |
| passed both validators | 43 |
| failed | 0 |

(The numbers here moved from 39 to 43 when the exporter learned to export DNS
tunnel findings - see "The exporter could not export a DNS tunnel" below. Until
then this table counted the two kinds of finding that worked.)

[`results/export.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/export.json) holds the run and its failure list,
which is empty here and is the bug list when it is not.

What the rule claims and what it does not: the Sigma rule matches the
destination address and port as they appear in a firewall or proxy log. A Sigma
rule is a matching rule, not a detector, and shipping one that implied the
behaviour would be a lie about what fires. The behaviour stays in the score and
in the reasons, which are carried in the rule's description.

**Checked by a third party's tool, not only by ours (23 December 2026).** Our
own validator reads the rule back and matches its selection against the finding
and against decoys - a check that reads the part it designed. `sigma check` from
the official `sigma-cli` (3.1.0) reads the whole file against Sigma's own rules,
and on its first run it reported `InvalidATTACKTagIssue`: the rule carried
`attack.command_and_control`, and under `attack.` Sigma has technique, group and
software identifiers; a tactic name is not one of them. The rule would have been
rejected by any analyst's tooling while passing ours. The tag is gone, the
validator now checks the tag grammar as well as the selection, and the export
converts with the official backends: `pysigma-backend-splunk` 2.1.0 gives
`dst_ip="203.0.113.9" dst_port=443` and `pysigma-backend-elasticsearch` 2.1.1
gives `dst_ip:203.0.113.9 AND dst_port:443`, both run with `--without-pipeline`
because no field-mapping pipeline is applied.
`.github/workflows/sigma.yml` runs the same three steps on every push, with the
versions pinned, so the claim cannot rot silently.

That is the same lesson as the two bugs below, one level out: the validator
looked at what it had been written to look at, and the part it had not been
written to look at was wrong.

Two bugs the validators caught while this was being written, both worth
recording because both shipped past a passing test: the first version put a
`note:` line inside the `tags:` list, which produced YAML that no parser
accepts, and it wrote the date as `2026/12/2026`. The matching validator passed
both, because it only ever looked at the selection block. Reading the output
back is not the same as reading all of it, and the test that now parses the
emitted YAML with a real parser is the one that would have caught it.

### Triage and feedback: a decision that is remembered (23 December 2026)

A list of findings is not a workflow. `beaconhunter/triage.py` keeps cases and
suppressions in one JSON file, written atomically, with no server and no
database: `beaconhunter case list|import|mark|suppressions`, wired into
`analyze --suppress` and into the live engine, which counts a suppressed
finding instead of emitting it.

A case moves through `new`, `triaged`, `escalated`, `benign` and `closed`, and
each record carries who decided, when and why - a suppression with no reason is
a hole nobody can audit later. The suppression key is the endpoint on that
host: (sensor, client, destination, port). The same destination from another
host, or from another sensor, is a different decision, which is the point of
doing this per host; a host known to be good can be suppressed host-wide
instead, and the record says which scope was used.

Measured by [`scripts/triage_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/triage_check.py), which runs the
loop on the 14 malware captures and reports the result in
[`results/triage.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/triage.json):

| step | findings | labelled endpoints still flagged |
|---|---:|---:|
| first run, every finding opened as a case | 28 cases over 22 endpoints | 19 |
| second run, fresh store loaded, decisions applied | 25 | 19 |

Three findings were marked benign and the next run, loading the store from
disk, held back exactly those three and nothing else. The decisions fed to the
loop in that script come from the corpus labels rather than from an analyst, and
the file says so: what is measured is the machinery, not the judgement.

What a wrong decision costs is measured too, because a suppression list's
failure mode is hiding something real: one labelled C2 endpoint was marked
benign on purpose and the next pass hid it. One wrong decision, one hidden
endpoint - which is why the reason and the analyst are stored beside the
decision rather than in a separate log.

### A second detection family, measured and published as a negative (23 December 2026)

Periodicity and session shape both answer "is this a check-in?". A second
family scores evidence that is not timing: JA4 rarity across the capture,
upload-to-download ratio, ASN rarity, destination-port novelty and destination
novelty, each judged as a deviation from the host's own median and spread
(`beaconhunter/anomaly.py`, `--anomaly`). It is a per-host model in the same
sense as the baselining above - every comparison is against that host, and the
line it must cross is the host's own quantile once the host has history - and
it is published as its own row, never blended into the two above.

| detector | threshold | TP | FP | precision | recall | captures hit |
|---|---:|---:|---:|---:|---:|---:|
| per-host anomaly, alone | 60 | 5 | 29 | 0.147 | 0.263 | 4 / 15 |
| beacons 55 + sessions 50 (published) | - | 18 | 13 | 0.581 | 0.947 | 14 / 15 |
| beacons 55 + sessions 50 + anomaly 60 | - | 18 | 30 | 0.375 | 0.947 | 14 / 15 |

The threshold sweep is in [`results/anomaly.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/anomaly.json)
(`scripts/anomaly_eval.py`); 55 and 60 give the same 5 TP / 29 FP, and above 65
it finds three endpoints or fewer.

Read plainly: on this corpus the anomaly family adds **no endpoint** that the
other two miss, and costs seventeen false positives, taking the union's precision
from 0.581 to 0.375. The reason is measurable rather than mysterious - the
model needs a host's history before it can be surprised, and 18 short captures
do not give it one: 11 of the 17 hosts across the corpus ever earned a line,
and the captures where nothing warmed are exactly the ones where it finds
nothing. It is kept in the repository as a measured negative rather than
deleted, because "there is no ML in it" now has a number behind it and the
question "would a second family help" can be re-asked on a stream long enough
to answer it.

### Running it as a container (23 December 2026)

A SOC does not install Python; it runs a container.

```bash
docker build -t beaconhunter .
docker run --rm -v "$PWD/pcaps:/data:ro" beaconhunter analyze capture.pcap
docker run --rm -v "$PWD/pcaps:/data:ro" -v "$PWD/cases:/cases" \
  beaconhunter watch /data --cases /cases/cases.json
docker run --rm -v "$PWD/pcaps:/data:ro" -v "$PWD/out:/out" \
  beaconhunter analyze capture.pcap --json /out/analysis.json
```

The image is `python:3.12-slim` plus this source tree. There is no compiler, no
libpcap, no database and no wheel to build here, because the engine imports
nothing outside the standard library: `pip install .` inside the image installs
one package and no dependencies. It runs as uid 10001 with the captures mounted
read-only, and the working directory is `/data`, so a capture is named by its
path inside the mount. The 11 MB of intel tables under `data/` are left out;
`beaconhunter fetch-intel` downloads them into a volume when an analyst wants
the popularity discount and the ASN table.

**Where the image is built, and what the build proved.** Not on this machine: it
has no container runtime - no `docker`, no `podman`, no `buildah`, and no
`/var/run/docker.sock`.
[`.github/workflows/container.yml`](https://github.com/Samrudh2006/beaconhunter/blob/main/.github/workflows/container.yml)
does it on a GitHub runner and asserts what a person would check by hand. All
four assertions are green on run
[51377821293](https://github.com/Samrudh2006/beaconhunter/actions/runs/51377821293):
the process is uid 10001; the committed sample capture comes back with one
finding and exit code 0 through the documented stdout path; a mounted output
directory owned by 10001 receives the same JSON; and a `--min-score` of 100
leaves the finding in place, because a ranking floor ranks candidates and cannot
unmake a finding that crossed a published line. The image is then pushed to
GHCR and it pulls anonymously: `ghcr.io/samrudh2006/beaconhunter` resolves with
tags `1.0.1` and `latest`.

Getting there took four failures, and only one was the image's fault. `docker run
image id -u` runs the image's entrypoint, so it measured the CLI's argument
parser instead of the user; the check passes `--entrypoint id` now. The
documented example mounted an output directory the container could not write to,
because uid 10001 is not the host user; the example writes JSON to stdout now and
the caveat is in the Dockerfile. The count then ran on a runner with no package
installed; the runner installs it. And the assertion that a floor of 100 would
find nothing was wrong about the tool - the tool was right.

The other Dockerfile steps were verified here independently of any container:
`python:3.12-slim` exists as a tag (Docker Hub registry API, HTTP 200), and the
exact files the Dockerfile copies (`pyproject.toml`, `README.md`, `LICENSE`,
`beaconhunter/`) install into a fresh virtualenv with `pip install .` and nothing
else.

### A directory it follows (23 December 2026)

`watch` is continuous operation without a live capture handle:

```text
$ beaconhunter watch pcaps/ --cases cases.json
following pcaps/, every 2s -> cases.json
capture-0900.pcap  (4m, 99.0 MB, 70237 packets, 44 flows, 10.3.12.101)
  sustained sessions
   55.0  10.3.12.101     193.178.170.155   443      28 pkts       74s  TLS ClientHello without SNI; client addressed this server by
  2 finding(s) queued as case(s), 0 held back by a decision on record
capture-0901.pcap  (4m, 99.0 MB, 70237 packets, 44 flows, 10.3.12.101)
  0 finding(s) queued as case(s), 2 held back by a decision on record
```

**What it follows.** One directory, for `*.pcap`, `*.pcapng` and `*.cap`. A file
is taken once its size and mtime have been unchanged for `--settle` seconds
(two by default), so a capture still being copied in is not scored half-read:
half a capture reports a clean capture.

**What it does not see.** It does not tap an interface - reading a NIC needs
libpcap, and this engine has no dependency outside the standard library - and it
does not follow a file that is still being appended to by a live tool. It sees
files that appear on disk, whether a scheduled `tcpdump` wrote them, a sensor
exported them, or a Zeek job rotated them. A stream, rather than a file, is
`beaconhunter live` (a live interface, a Zeek `conn.log`, or a pcap replay).

**A restart does not re-queue.** The size and mtime of every analysed file are
kept in `<store>.watch.json` beside the case store, so starting the watcher again
picks up where it stopped instead of duplicating the queue. A file that could
not be read is reported once and remembered as failed, rather than retried on
every pass.

**A decision holds across captures.** The sensor label defaults to the directory
name, not the file name. A decision recorded against `pcaps/` covers the endpoint
in tomorrow's file; one recorded against `capture-0900.pcap` would not, which is
the difference between a queue that learns and a queue that repeats itself. The
run above is the proof: the same directory, one case opened, the endpoint marked
benign with `case mark`, and the next capture reporting both findings held back
and none queued.

### A Sigma rule in a real SIEM (23 December 2026)

Not done, and not claimed here. Importing a generated rule into Splunk or
Elastic means running one of them, and this machine has no container runtime, one
CPU and 1 GB of RAM, below either product's own minimum; neither was installed,
so there is no screenshot and no import claim. What is verified is the rule, by the vendor's own
toolchain rather than only by ours: `sigma check` (sigma-cli 3.1.0) reports 0
errors, 0 condition errors and 0 issues on the rule exported from
`examples/sample-beacon.pcap`, and it converts without error to a Splunk query
with `pysigma-backend-splunk` 2.1.0 and to a Lucene query with
`pysigma-backend-elasticsearch` 2.1.1. That is "validated with the official
Sigma tooling", which is what this README says; it is not "imported into a
SIEM". Our own validator reads the rule back too: the emitted YAML is parsed by
a real parser and the selection is matched against the finding it came from and
against decoys
([`results/export.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/export.json)). That is a check of the rule, not
of a SIEM's import, and the roadmap carries the import as open.

### Three lines in someone else's CI (23 December 2026)

[`action.yml`](https://github.com/Samrudh2006/beaconhunter/blob/main/action.yml) at the repository root is a composite action:

```yaml
- uses: actions/checkout@v4
- uses: Samrudh2006/beaconhunter@main
  with:
    paths: pcaps                 # a file, a directory or a glob
    cases: cases.json            # optional: queue what crossed a line
    fail-on-findings: "true"     # optional: fail the job when it finds one
```

It installs the package, analyses the captures, posts the Markdown report to the
job summary, queues the findings that crossed a published line into the case
store, writes a ticket when asked, and fails the job when `fail-on-findings` is
set and something crossed.

**What was verified.** The action's own `run` script was extracted from
`action.yml` and executed here against `examples/sample-beacon.pcap`: 1 finding
at 70.1, the case queued, `ticket.json` and `ticket.pdf` written, the job summary
written, and exit status 1 with `fail-on-findings` set. That capture is
synthetic, written by [`scripts/make_sample.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/make_sample.py) - one
check-in every 60 seconds to a documentation address in 203.0.113.0/24, 13 KB, no
malware sample and no third party's traffic - so the self-test proves the
plumbing, not detection quality.
[`.github/workflows/action-selftest.yml`](https://github.com/Samrudh2006/beaconhunter/blob/main/.github/workflows/action-selftest.yml)
runs the same action through GitHub's own machinery on every push and asserts
the count, the ticket and the failing mode; its first green run is what proves
the GitHub side, and this page will say that until one exists.

### The SBOM, and why it is short (23 December 2026)

`sbom.cdx.json` is a CycloneDX 1.5 document for the package: the component, its
Python floor, its MIT licence, the three URLs it lives at, and an empty
dependency list. The emptiness is the point - a supply-chain review's first
question is what else came in with the tool, and the honest answer here is
nothing: the engine imports only the standard library, so `pip install .` inside
the image installs one package and no dependencies.

It is generated by [`scripts/build_sbom.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/build_sbom.py)
and never hand-edited. The generator validates what it wrote with the official
CycloneDX schema validator (`cyclonedx-python-lib` 11.14.0, strict JSON, 1.5)
and refuses to write a document that does not validate; it carries no timestamp,
so the same source always produces the same bytes and `build_sbom.py --check`
can prove the committed file is not stale. CI runs that check, and the publish
workflow regenerates the file and attaches it to the release, so the SBOM a
reviewer reads is the one that travelled with the artefact.

**What is verified:** the committed file validates against the schema and
matches its generator byte for byte on a second run; the check fails when the
version moves without regenerating. **What is not:** nobody has fed it to a
commercial dependency scanner, so its value here is that it is true and
machine-readable, not that a vendor's dashboard ingested it.

### Installing it, short of the publish (23 December 2026)

```bash
python -m build                                        # sdist and wheel into dist/
python -m venv /tmp/venv
/tmp/venv/bin/pip install dist/beaconhunter-1.0.1-py3-none-any.whl
/tmp/venv/bin/beaconhunter --version                   # beaconhunter 1.0.1
cd /tmp && /tmp/venv/bin/beaconhunter analyze sample-beacon.pcap
```

**Verified from the built artefacts, not from the repository.** Both the wheel
and the sdist were built here and installed into a fresh virtualenv whose only
packages are pip and setuptools, with `--no-index` so nothing could be fetched
to fill a gap: `beaconhunter --version` prints `beaconhunter 1.0.1`, and a run
from a different working directory over the sample capture reports the beacon at
70.1 on 203.0.113.9 and exits 0. The wheel holds 48 files: the console script,
every module, and all thirteen console assets including the favicons.

Four things had to be fixed for that to be true, and each was wrong in a way a
repository run never shows:

- **The version was written twice**, in `pyproject.toml` and in
  `analyze.ENGINE_VERSION`. It now lives in `beaconhunter/__init__.py` only;
  `pyproject.toml` reads it through `[tool.setuptools.dynamic]`, the engine
  stamps the same value into every result file, and `--version` prints it, so a
  wheel cannot claim a version the code does not have.
- **The package data missed two file types.** It declared `.html`, `.css` and
  `.js`; the page loads two SVG marks and four PNG favicons, so an installed
  console would have loaded without them. `tests/test_packaging.py` now walks
  what `index.html` loads and fails when a file type is not declared.
- **The intel tables are not shipped** - they are 11 MB. An installed CLI
  resolves them to `~/.cache/beaconhunter/data` instead of a `data/` directory
  beside the package, `beaconhunter fetch-intel` fills that directory, and a run
  without them says so on stderr rather than quietly scoring without the SNI and
  telemetry discount: a quieter number passing for the measured one is the
  failure this project spends most of its README avoiding.
- **`serve` needs a results directory**, and the wheel does not carry one: the
  452 KB of measurements belong to this corpus. Pass `--results`, or run the
  console from the repository.

**Publishing is one step, and it is the repository owner's.**
[`.github/workflows/publish.yml`](https://github.com/Samrudh2006/beaconhunter/blob/main/.github/workflows/publish.yml) runs on a
published release: it builds, runs `twine check`, installs the wheel into a clean
environment and analyses the sample capture with it, and only then uploads. It
uses PyPI trusted publishing rather than a stored token: GitHub mints a
short-lived OIDC token, PyPI checks it against the pending publisher registered
for this repository and this workflow file, and there is no secret in the
repository to leak. A manual run builds and proves the artefacts and uploads
nothing, because a version already on PyPI cannot be overwritten.

The owner's part was two things outside this repository: register the pending
publisher on PyPI (owner `Samrudh2006`, project `beaconhunter`, workflow
`publish.yml`, no environment) and publish a release. Both happened, and
[`beaconhunter 1.0.1` is on PyPI](https://pypi.org/project/beaconhunter/).

**Checked against the published package, not the local wheel.** A fresh
virtualenv with nothing in it, `pip install beaconhunter` from PyPI, and the
installed command reports `beaconhunter 1.0.1`, lists no dependencies beyond pip
and setuptools, and analyses the sample capture from another directory: one
beacon at 70.1 on 203.0.113.9, exit 0. That is the path a reader takes.


### The same net, in the terminal (28 December 2026)

The console grew a coverage block, and the command line did not. On the seven-day
web-server capture the CLI printed one line - `628761 packets, 223183 flows` - and
then nothing, because the capture produced no finding. 72,710 of those frames were
never scored, and the analyst reading a terminal had no way to know that from the
output. The number read as complete coverage of the file.

`analyze` now prints the same facts the console shows, in the same order, from the
same coverage block:

```
2026-12-04-...web-server.pcap  (7.1d, 59.6 MB, 628761 packets, 223183 flows, 195.3.223.177, ...)
  coverage: 0 destinations scored as check-in candidates; 72,710 of 628,761 frames not scored (72,708 not TCP or UDP, 2 fragment)
  no finding above the threshold; nothing here says this capture is clean, it says what the tool could see
```

and on a capture that does have findings, the ranking is shown against the number
of candidate destinations that produced it:

```
  coverage: 52 destinations scored as check-in candidates; 47 of them discounted on the destination's own name; 24 of 31,449 frames not scored (14 unreadable link layer, 10 not TCP or UDP)
  beacons (2 of 52 candidate destinations at or above 55.0)
```

**What is verified:** the numbers come from the result's `coverage` block and are
never recomputed from packet totals, so the CLI cannot disagree with the console or
with the results files; `tests/test_cli_coverage.py` pins each line, including the
case where `frames_skipped` and `frames` disagree with the packet count. The
markdown report carries the same fact, because a report is where the number is most
likely to be read without the console beside it. **What is not:** the CLI prints
candidate destinations, not the interval bands behind them - the console's table has
the per-candidate detail and the terminal does not.

One wording fix came out of it: the console said these frames "could not be read",
and most of them were read perfectly well and are simply outside the detector's
scope. Both surfaces say "not scored" now, because a frame the engine chose not to
score is not a frame it failed on.

### A comparison table that had stopped being true (28 December 2026)

`docs/COMPARISON.md` carried a per-capture table, written by hand from a run of the
RITA port. One row said BeaconHunter missed the DowntheDRAIN stealer on the 2026-12-01
capture. It does not miss it: the session detector scores `83.141.88.113:8133` at
55.0 against a cutoff of 50, on 97 packets over 4m46s, and the README has been saying
so in two places. Two documents in the same repository disagreed about the tool's own
output, and nothing noticed for as long as the row existed, because nothing recomputed
it.

The row is corrected and the table is now checked.
`scripts/check_comparison_table.py` recomputes every claim in it from
`results/eval.json` and `comparison/results.json`:

- every row names its captures in a comment the guard reads, so a row cannot drift
  onto a capture the data no longer says that about;
- an address in backticks must be a labelled C2 that tool actually matched, and the
  word "missed" is only allowed when it matched none;
- every malware capture where exactly one of the two tools matched a labelled C2 must
  appear in some row, because a disagreement left out of the table is the same lie as
  one written wrongly.

**Proved on the old claim:** putting the word "missed" back in that cell makes the
guard fail with "the table says BeaconHunter missed it; it matched ['83.141.88.113']"
on both DowntheDRAIN captures. The table also grew from four rows to five and now
covers all twenty captures where the two tools' verdicts differ, which is how the
thirteen single-connection captures RITA cannot score got named individually instead
of as four examples.

**What is still not checked:** the "why" column, which is prose about mechanism. No
result file can confirm it, and it is reviewed by reading.

### RITA's own vectors, transcribed, and what they say about the port (28 December 2026)

The comparison carried a caveat: the histogram and duration subscores were a
line-by-line port that had never been checked against RITA's fixtures, because the
fixtures were "large and were not transcribed". They are 1,440 lines of Go, of which
the two functions' cases are about 450, and they are transcribed now into
[`comparison/rita_vectors.json`](../comparison/rita_vectors.json) from the same commit
`COMPARISON.md` names - 13 duration cases and 11 histogram cases, inputs and expected
outputs only.

**What it says.** On every case that uses the settings this port ships with, it
matches RITA exactly: 9 of 9 duration cases, 2 of 2 histogram cases. Every other
vector varies a setting the port hardcodes, so it cannot match: `beacon_time_span` of
5, 8 or 10 hours instead of 24, `min_hours_for_bimodal_analysis` of 1 or 6 instead of
11, `min_hours_threshold` and `ideal_consistency_hours` below 1. Two of those cases
are invalid-parameter cases where RITA returns an error and the port, with its fixed
defaults, returns a score.

**What that means for the comparison.** The numbers published against RITA are
computed with the settings the port hardcodes, which are RITA's own defaults, so they
are the right numbers for a default deployment. They would be the wrong numbers for a
deployment that tuned `beacon_time_span`, and that is now a sentence on the page
rather than an implication.

`tests/test_rita_vectors.py` pins the split: the comparable cases must all match, and
the count of comparable cases is asserted, so parameterising the port has to move that
number deliberately. Parameterising it is the obvious next step and it is not done.

**Correction, same evening: the port was wrong twice, and now matches all 24.**
The first transcription showed 9 of 9 duration cases and 2 of 2 histogram cases
matching, with 13 vectors "not comparable" because they vary settings the port
hardcoded. That was the wrong way round: RITA's settings are part of its function
signature, so a port that cannot be told about them is not a port of that function.
Both take them as parameters now, defaulting to RITA's values, and checking the 13
cases that became comparable found a real bug - RITA refuses bimodal analysis below
three hours of data, and the port scored 1.0 where RITA scores 0 on its own vector for
that case. With both fixed the port reproduces **24 of 24** vectors exactly.

Re-ran `comparison.run` afterwards: the published numbers are unchanged (4/22
endpoints, 272 false positives, precision 0.014, recall 0.182), because both fixes are
inert at RITA's defaults. That is the check that matters - a validation pass that
moved the published figures would have been a different, larger landing.

### A false-positive count that is also a rate (28 December 2026)

Precision 0.656 says how many of the findings on these 24 captures were real. It says
nothing about how much noise to expect from a given amount of traffic, because the
count depends on how much benign traffic the corpus happens to hold. Two of the
sentences that carried that count had also gone stale: the README said the CIC
captures cost "8, 3 and 0 beacon findings" and took the row to "0.618 (21 TP / 13 FP /
1 FN)" when the committed results say 7, 2 and 0 and 0.656 (21 TP / 11 FP / 1 FN).

Both are fixed, and the rate is now a measured figure.
`scripts/measure_fp_rate.py` recomputes it from the per-capture results and writes
`results/fp_rate.json`; `scripts/check_fp_rate.py` refuses a stale file, and
`check_readme.py` reads the sentence and compares it with the same file.

**The number:** over the 6 captures the corpus labels benign - 751 MB of traffic with
no labelled command and control in it - the tool makes 9 findings, which is **12.0
findings per gigabyte scanned**. The 2 remaining false positives sit inside malware
captures and are not part of that rate.

**What it does not say:** three of those six captures are CIC-IDS2017 working-hours
prefixes, which carry scans and attacks, so this is a rate over "traffic with no C2 in
it" rather than over a quiet office network; and 751 MB is not a network. The page
states both limits next to the number.

Proved the new checks bite: changing 12.0 to 13.0 in the README makes check_readme
fail with "findings per gb: README says '13.0', results say '12.0'", and restoring it
passes with 26 checks, up from 22. Guard floor 13 -> 14.

### "IPv6 not parsed" was a false reason on the page (28 December 2026)

The coverage block named the reason it skipped each frame, and for IPv6 frames that
reason was always `ipv6_unparsed`. The engine parses IPv6: the base header, then
hop-by-hop, routing and destination-options headers, then a fragment header, then TCP
or UDP. So the label told an analyst the tool has a hole it does not have, on a page
whose whole argument is that its numbers can be trusted.

On the CIC Monday capture it covered 754 frames. Classifying them the way `parse()`
actually decides gives 827 not-TCP-or-UDP (ICMPv6 and hop-by-hop frames that do not
carry TCP or UDP) and 36 fragments, and no frame is labelled unparsed IPv6 any more.
The total on that capture is unchanged at 2,996 skipped frames: the net is the same
size, it is just described honestly.

**Detection numbers did not move** - 21 TP / 11 FP / 1 FN, precision 0.656, recall
0.955 - which is the point: those frames were already being read, and only the sentence
about them was wrong.

`tests/test_ipv6_coverage.py` builds the frames: an IPv6 TCP frame must parse, an
ICMPv6 frame must be not-TCP-or-UDP rather than unparsed IPv6, a short IPv6 frame must
be a truncated header, a non-first fragment must be a fragment, and a hop-by-hop frame
carrying TCP must parse. The old label is asserted absent from the source, so it cannot
come back quietly.

**And the biggest bucket was two statements in one number.** With the IPv6 label gone,
827 frames on the CIC Monday capture sat in "not TCP or UDP", which mixed ICMPv6
neighbour discovery with a protocol the tool has no parser for. Nobody expects a beacon
detector to score ICMP, and an analyst could not tell that from the number. ICMP is its
own reason now: on that capture the 827 becomes **801 ICMP** and **26 not TCP or UDP**,
with the total still 2,996 skipped frames. Detection numbers again unchanged.

<!-- agent-names-ok:start -->
### No agent name on any surface a reader sees (28 December 2026)

The identity guard covers commits. The same rule applies to the pages: a reader must
not be told an agent wrote the report, held the key or produced the finding.
`scripts/check_no_agent_names.py` scans 32 user-facing surfaces - the README, the
decision log, the citation file, every markdown and HTML page under `docs/`, the
console's own JavaScript - for instinct, claude, copilot, openai, anthropic, gpt, llm,
bot and agent.

**Result: none.** Every hit the first pass produced was the word in its security sense,
and each is an exception phrase rather than a file: "user agent" is an HTTP header
`http.py` parses, MeshAgent is a malware family in the corpus, "monitoring agent" and
"backup agent" are examples of software a host may legitimately poll, "bot management"
is a publisher's own label for a server, and "llms.txt" is the machine-readable summary
file. The exceptions are matched inside a whitespace-normalised window, so a phrase
wrapped across two lines still counts.

Proved it bites: appending one sentence to this file saying the task agent wrote the
page makes the guard fail with `docs/DEVELOPMENT.md:845 names 'agent'`, and removing it
passes again. Guard floor 14 -> 15.
<!-- agent-names-ok:end -->

### The biggest skip reason was not a skip reason either (28 December 2026)

With IPv6 and ICMP named correctly, the largest single reason on the CIC Monday capture
was "unreadable link layer" at 2,133 frames. Read one and the label is false: every one
of them is a frame whose Ethernet header parsed perfectly. Measured by ethertype:

| what it actually is | frames |
|---|---:|
| ARP | 1,677 |
| 802.3 LLC/SNAP carrying Cisco discovery | 448 |
| LLDP | 8 |

So the tool was telling an analyst it could not read the link layer, when what it could
not read was an IP header that was not there. Those three are separate reasons now -
`arp`, `llc_snap`, `not_ip` - and `unreadable_link` is reserved for a frame that is
genuinely too short or a link type the reader does not know.

The whole reason table for that capture now reads: **1,677 ARP, 801 ICMP, 448 LLC/SNAP,
36 fragments, 26 not TCP or UDP, 8 not IP** - 2,996 frames, the same total as before.
Detection numbers unchanged at 21 TP / 11 FP / 1 FN.

`tests/test_link_reasons.py` builds each frame and asserts its reason, including the two
that must stay "unreadable": a 10-byte frame and an unknown link type.

### A guard for the bare asset URL (28 December 2026)

The console was stamped and the landing page was not, which is how a palette change can
ship and be invisible: the visitor's browser keeps yesterday's stylesheet against
today's page. `scripts/check_asset_stamps.py` closes it. Every local asset reference on
every built page must carry `?c=<sha256 of the file, 12 characters>`, and the stamp must
still match the file - a stale stamp is the same failure one step later, because it is
the URL the visitor already has cached.

`build_static.py` now stamps all three pages in one pass rather than one page at a time,
which is what let the landing page fall behind in the first place. The console's
stylesheet and scripts each carry their own hash now, not one shared console hash, so a
change to `style.css` alone gives the stylesheet a new URL.

Proved both halves: removing the stamp from `theme.css` fails with "loads theme.css by
bare URL; it needs ?c=7b28e1306770", and writing a wrong stamp fails with "stamps
theme.css as ?c=deadbeef1234 but the file hashes to 7b28e1306770". 11 references across
5 built pages, guard floor 15 -> 16.

### One click has to land on a result (28 December 2026)

The primary call to action opened `/demo/`, which is the console in its empty state: the
visitor had to load a capture before anything happened. That is not a demo, it is a
tool with a landing page in front of it, and a click auditor sweeping the projects was
right to mark it.

`Use now` opens `/demo/?sample` now. The console has acted on `?sample` for a while - it
loads the bundled Elastic DNS-tunnel capture and runs the real engine on it in the tab -
and the landing page simply was not asking for it. The visitor lands on a run in
progress: the overlay names the file and the engine's own progress line counts seconds
while Pyodide starts.

`check_page.py` fails if that link goes back to a bare `/demo/`, because the failure is
one hand-edit away and looks like nothing from the source.

### One throughput, three values, on four surfaces (29 December 2026)

The soc-suite hub's drift check caught this repository stating its own throughput twice
with two different numbers, and following it down found three:

| where | stated |
|---|---|
| `results/bench.json`, the JSON-LD blocks, the README prose | 17.9 s, 82.5 MB/s |
| `docs/facts.html` table, README header alt text | 19.37 s, 76.2 MB/s |
| the README header image itself (`docs/img/beaconhunter-header.svg`) | 19.15 s, 77.1 MB/s |
| `docs/llms.txt` | 14.02 s, 47.7 MB/s over an 18-capture corpus |

All four are the same benchmark with the same method; the three older ones are earlier
runs, left behind when the engine got faster. The `llms.txt` one is the worst: it is a
different corpus as well, 668.7 MB and 18 captures, so it was not just stale but
describing a measurement that no longer exists.

`scripts/check_throughput.py` enforces one value now, on the surfaces that state the
*current* measurement - the README, the landing page, the facts page, `llms.txt` and
every SVG in `docs/img` and `docs/logos`. Every `N MB/s`, `N s total`, `median capture N
s` and `peak memory N MB` must match `results/bench.json`, and more than one distinct
rate on those surfaces is itself a failure. `docs/DEVELOPMENT.md` is deliberately not
checked: it is the dated log, and the slower numbers in it are what was measured on the
day.

Proved by restoring the old facts row: the guard fails with "states 76.2 MB/s; the
committed bench says 82.5", "states 19.37 s total", and "the same measurement is stated
with 2 different values". The README's cost sentence states 82.5 MB/s and 342.3 MB now
rather than 82 and 342, because a rounded figure beside a precise one is the same
failure with smaller numbers. Guard floor 16 -> 17.

## The header image said a number the results did not

The README banner states three measurements, and it was the one surface in the
repository where those numbers were typed by hand. It said `0.618 / 0.955` for
precision and recall. The committed eval says 21 TP / 11 FP / 1 FN, which is
0.656 and 0.955, and every other surface - the README's own alt text, the table
under the banner, `docs/facts.html`, `docs/FALSE-POSITIVES.md`,
`docs/COMPARISON.md`, the JSON-LD on two pages - said 0.656. The 0.618 is a real
earlier value: it is what the combined row read when the CIC captures first joined
the corpus and cost 13 false positives instead of 11. The engine got better, the
results file moved, and the picture did not, because nothing compared the two.

That is the same defect as the four throughput figures, on the surface with the
widest audience: a reader with images on saw one number in the banner and another
in the table directly beneath it, and a reader with images off was told the right
one. It survived every guard because `check_throughput.py` reads throughput out of
the SVGs and no guard read anything else out of them.

The image is generated now. `scripts/header.py` draws it from `results/eval.json`
and `results/bench.json` - precision and recall computed from the counts rather
than copied, megabytes, seconds and rate from the bench, and the detected count
from the eval - into `docs/img/beaconhunter-header.svg`. The palette lives in that
script, so a recolour is one edit in one place, the same rule the pages follow.
`docs/logos/header.svg`, the dark banner nothing loaded, is gone: it was the old
design's generator output, and a second copy of an image is a second thing to
drift.

`scripts/check_header.py` is the guard, and it makes two comparisons rather than
one. It regenerates the image and requires the committed file to be identical,
which catches a stale figure and a hand edit with the same check. Then it reads
the figures out of the README's alt text and requires them to equal the results,
because the alt text is what a reader without images gets and the two audiences
must not be told different numbers.

Proved against the old file: with the previous banner in place the guard fails with
"the image is not what scripts/header.py draws from results/: the image says
0.618 / 0.955, the results say 0.656 / 0.955". `tests/test_header.py` holds four
properties - the drawing changes when a figure changes, the figures are the
committed ones, a hand-edited figure is rejected, and an alt text that disagrees
with the image is rejected. Guard floor 17 -> 18.

## llms.txt was three corpus generations behind, and contradicted itself

The file a language model reads was the least accurate thing in the repository. It
described an 18-capture corpus with 19 labelled endpoints, and its own precision
and recall figures for that corpus - 0.581 / 0.947 in sample and 0.567 / 0.895
held out - while `results/eval.json` says 24 captures, 22 endpoints and
0.656 / 0.955. The throughput bullet inside the same file had been updated when
the engine got faster, so the file disagreed with itself: 1,803,589 packets in the
corpus bullet, 2,603,094 in the throughput bullet. A reader had no way to tell
which half of it to believe.

Nothing caught it because nothing read the file. `check_throughput.py` looked at
`llms.txt` for one rate and found the current one; the detection figures were
hand-written and unchecked, exactly like the header image.

The whole file is generated now by `scripts/render_llms.py` from
`results/eval.json`, `results/bench.json`, `results/holdout.json` and
`comparison/results.json`, into `docs/llms.txt` and `docs/demo/llms.txt` (the two
had drifted apart too, the demo copy still on the old corpus's throughput). The
only prose kept as text is what no result file backs, and each such line says so:
the external-capture measurement, the JA3 note, the reproduction commands. The
`--check` mode is picked up by `check_all.py` as a guard.

Two figures had no recorded source and got one on the way through:

- The DNS bullet said "no DNS flags on the three control captures", which is true
  and reads as a clean sheet. `results/eval.json` counts 3 benign false positives
  at the DNS cutoff and used to say nothing about where they were. `evaluate.py`
  now records them per capture - `benign_flags`, with domain and score - so the
  line can be checked: one flag on the Monday CIC-IDS2017 prefix at 55.7 and two on
  the Tuesday prefix at 59.2 and 52.2, all `amazonaws.com`, none on the three
  publisher controls. `tests/test_dns_flags.py` holds the count and the names
  together.
- The DNS cutoff the evaluation scores at (50) was a literal in `evaluate.py`
  while two pages stated it in prose. It is `DNS_CUTOFF`, recorded in the eval, and
  the generated file states the recorded one.

Proved against the committed file: with the previous `llms.txt` in place,
`render_llms.py --check` fails and names the file. Guard floor 18 -> 19.

## The landing page's tiles were the old numbers, beside a generated block of the new ones

`docs/index.html` and `docs/facts.html` each carry a JSON-LD block that
`scripts/build_static.py` rewrites from `results/` on every build, and above it
the visible tiles and table rows, which were written by hand. The generated half
was current and the visible half was not, so the page said both things at once:

- the per-detector tile said `beacons 6 TP / 13 FP held out`; `results/holdout.json`
  says 9 TP, 11 FP, 13 FN, and the folds sum to exactly that;
- the RITA tile said `232 flags · precision 0.009`; `comparison/results.json` says
  272 unmatched flags at precision 0.014;
- the DNS row said `no DNS flags on the three control captures`, which is true and
  reads as a clean sheet: the eval counts 3 benign false positives, all
  `amazonaws.com` on the Monday and Tuesday CIC-IDS2017 prefixes.

That last one is the kind of sentence this repository has a rule against - an empty
or clean-looking result has to name the net that produced it - so the row names the
flags and the captures they are on now.

`scripts/check_summary_claims.py` derives each of those claims from the file that
owns it and requires it on the page: the corpus row from the manifest and the
bench, the held-out beacon row from `results/holdout.json`, the RITA flags and
precision from `comparison/results.json`, and the DNS flags from the per-capture
record the eval now keeps. It also refuses the clean-sheet phrasing anywhere on the
three summary surfaces, so it cannot come back.

Proved against the previous pages: the guard reports all five - the missing held-out
row, both RITA numbers, the missing DNS count and domain, and the refused sentence.
Guard floor 19 -> 20.

## A local green that was narrower than the CI job it stood for

On commit c735858 the detection job went red at `python scripts/stamp_facts.py
--check` - "facts page cites stale result content" - while `scripts/check_all.py`
on the same commit printed "20 guards, floor 20, all pass". Both were telling the
truth. `check_all` enumerates guards by filename: every `check_*.py`, and every
`render_*.py` that answers `--check`. `stamp_facts.py` is named for what it builds
rather than what it checks, so it was never in the set, and neither was
`measure_telemetry_gate.py`. The workflows run both. A local run therefore checked
21 of the 23 things CI checks and called the result "all guards pass", which is the
same shape as a skip that reads as a pass: the claim was true and narrower than the
reader would assume.

That landing also changed `results/`, and the facts page carries a digest of the
result content it was derived from, so the stamp was genuinely stale. It is
restamped from 52 result files at content 5cb337a5, and the page now says so.

Two changes, so the gap cannot reopen silently:

- `check_all.py` runs `stamp_facts.py --check` and `measure_telemetry_gate.py
  --check` explicitly, with the reason written beside them.
- `scripts/check_ci_parity.py` reads every workflow, takes each `python scripts/<x>.py`
  line that is a check - a `--check` flag, or a `check_` name - and requires
  `check_all` to run it. A check that cannot run in this environment has to be
  declared with the reason, and the declaration is tested: `build_sbom.py --check`
  validates with `cyclonedx-python-lib`, which is installed in CI and not here, and
  the guard fails the moment that import starts working without the declaration
  being dropped.

Proved: with `stamp_facts.py` taken out of `check_all`'s list, the parity guard
reports "stamp_facts.py runs in tests.yml but not in scripts/check_all.py, so a
local green is narrower than the CI job". Guard floor 20 -> 23.

## Two more tiles that had a result file behind them and did not match it

The last two visible figures on the landing page were checked against the files
that own them, and both were stale:

- **"67 s to 1,849 s on malware"** - the latency of the first finding on a malware
  capture. `results/live.json` records `first_finding_at_capture_s` per capture; over
  the malware captures that produce a finding the range is **45 s to 4,228 s** (70
  minutes), and re-running `scripts/live_check.py` reproduces it exactly, parity
  unchanged at 7 of 24 captures with identical endpoint sets.
- **"1 of 13 · 0 of 9 covered"** - the CDN range filter that was measured and
  refused. `results/destination_class_audit.json` says the filter covers **1 of 11
  false positives and 0 of 10 true positives**, and re-running
  `scripts/destination_class_audit.py` reproduces that byte for byte. The 9 / 13 came
  from the 18-capture corpus the section was written on.

The same 9 / 13 was in the table in `docs/FALSE-POSITIVES.md` that the tile is a
summary of. Its header counts, its port row and its three destination-class rows are
current now (10 and 11, from the audit file); the four rows that cannot be
recomputed from a committed file - TLS or HTTP seen, destination named, connections
per destination, bytes per check-in - are marked and say what measurement they come
from and that they are queued for recomputation. Keeping the old denominators under
a new header would have been a table that contradicts itself, which is worse than a
marked row.

Both figures are in `results/figures.json` now (27 figures), and
`scripts/check_summary_claims.py` derives them from `results/live.json` and
`results/destination_class_audit.json` and requires them on the page. Proved by
putting the old tile text back: the guard reports both, naming the file each number
should have come from.

## The false-positive table's four unkept signals are measured now

The table in `docs/FALSE-POSITIVES.md` that argues no timing or volume signal
separates the true positives from the false positives was written from a
measurement nobody kept, on the 18-capture corpus. Four of its six rows - the TLS
or HTTP one, the named-destination one, connections per destination, and bytes per
check-in - could not be regenerated from anything in the repository, which is how
they came to sit under a header that said 10 and 11 while they said 9 and 13.

`scripts/destination_class_audit.py` records them per finding now: whether the
finding carries an SNI or a Host, whether a JA3 or JA3S fingerprint was recorded,
how many sessions it covers, and its bytes per event. The definitions live in the
file beside the numbers, because a row called "TLS seen" that actually counts
fingerprints is a different claim, and this one is named for what it counts.

Regenerated on the 24-capture corpus, the table reads: fingerprint recorded 2 of 10
true positives and 1 of 11 false positives; destination named 1 of 10 and 1 of 11;
connections per destination 1 in 7 against 1 in 9, with the rest spread to 97 and
15; bytes per check-in 5 to 9,540 with median 266 against 108 to 73,955 with median
504. The reading holds and is stated from the new numbers: the absence of a name is
true of 9 of 10 true positives and 10 of 11 false positives, so it cannot be the
rule.

`scripts/check_summary_claims.py` derives the four rows and the reading sentence
from the audit file and requires them on the page. Proved by restoring the old
named-destination row: the guard reports it and names the file.

## The pcapng reader: three reads per packet became two, and the format strings stopped being built per block

`cProfile` over the largest capture in the corpus put `pcap._iter_pcapng` first by
tottime, ahead of `packet.parse`, with `struct.unpack` fourth overall. Reading the
code, every block did three things it did not need to: it built a format string
(`endian + "IIIII"`) on every call, sliced `body[:20]` before unpacking, and asked
the file for the trailing block length as a separate `read(4)` - one extra buffered
read per packet, 227,933 of them in that capture.

So: the three formats are compiled once per byte order and cached, `unpack_from`
reads them out of the buffer instead of a copy being sliced first, and the body and
its trailing length are read together in one `read(body_len + 4)`.

Measured, three runs each, whole corpus, one core:

| | runs | mean |
|---|---|---|
| before | 18.17, 18.04, 18.38 s | 18.20 s |
| after | 17.43, 17.77, 18.00 s | 17.73 s |

2.6% on the mean, and no run of the patched reader was slower than any run of the
old one (the slowest patched run, 18.00 s, is faster than the fastest old run,
18.04 s). The run-to-run spread measured here was 1.9% before and 3.3% after, so
the two distributions were compared rather than the means alone.

The corpus signature is identical: `beaconhunter eval` regenerated from the corpus
and stripped of `elapsed_s`, `timing` and the engine commit compares equal to the
committed `results/eval.json`, so nothing about a finding moved. `results/bench.json`
is regenerated from the patched code (17.82 s, 82.9 MB/s, median capture 0.22 s), and
every surface that states throughput - the README prose, the facts table, the header
image, `llms.txt` and `results/figures.json` - is regenerated from it.

This is the same shape as the two changes to the flow table that were measured and
rejected, and it ships because it cleared the spread rather than because it seemed
obviously good.

## The "unsupported link type" that was Ethernet

A sweep of malformed and odd captures through the CLI - an empty file, a header with
no packets, a pcapng whose block length disagrees with its tail, a record that claims
more bytes than the file holds, and an Ethernet frame carrying no IP - found the exit
codes and the truncation warnings right, and one wrong sentence. A capture of
Ethernet frames with an ARP ethertype printed "no frame could be parsed: unsupported
link type 1". Link type 1 is Ethernet: the decoder reads it, and the frames carried
nothing it scores. The message claimed a hole the tool does not have, which is the
failure this repository has a rule against - a wrong reason is worse than no reason.

`packet.supported_linktype()` now answers whether the link layer is one the decoder
reads, and the warning splits on it: an unread link type is named as unsupported,
and a read one says "link type 1 is read, but none of the 2 frame(s) carried IPv4 or
IPv6 TCP/UDP". `tests/test_unparsed_reason.py` holds both halves - the ARP case must
not mention an unsupported link type, and a USB-capture link type must still be
called unsupported.

## Measured and rejected: unpack_from in packet.parse

`parse()` read four uint16 fields per packet by slicing the frame first and unpacking
the slice. `struct.unpack_from(data, offset)` does it without the copy, which is the
same shape as the pcapng win above, so it was tried:

| | runs | mean |
|---|---|---|
| before | 18.14, 17.85, 17.83 s | 17.94 s |
| after | 17.87, 18.25, 18.15 s | 18.09 s |

Inside the run-to-run spread and slightly the wrong way, so it does not ship. The
reason is probably that `struct` already caches compiled formats and a four-byte
slice is a small, cheap allocation next to the `Packet` tuple that follows it: the
copy the pcapng change removed was a whole `read(4)` call, not a slice. Reverted.

## The positive canary: proving the detector still finds the thing

Every guard in this repository until now checked that the tool does not say
something false. None checked that it still says the true thing, and this tool is
the one where that gap bites hardest: its published numbers are mostly about what it
does not flag - 12.0 findings per GB on benign traffic, 0 of 25 popular domains,
no DNS flags on the publisher controls. A detector that stops matching keeps every
one of those green, because a detector that finds nothing also finds no false
positives.

`scripts/check_detection_canary.py` reads `bench/positive-detection.json` and
requires each canary capture to still produce the alerts it is known to produce,
naming the mechanism that carried each one:

- the iodine DNS tunnel the demo ships and the corpus uses, byte-identical in both
  places - the real capture, 438 packets, one finding: `pirate.sea` at 76.7 from the
  DNS tunnel detector, the same score `results/eval.json` publishes;
- the constructed beacon fixture the demo loads - one finding on `203.0.113.9` at
  70.1 from the beacon detector. A fixture proves the rule still fires and nothing
  else, and the entry says so;
- a real njRAT infection (not in the repository) - two beacon alerts at 68.0 and
  61.7 on two ports of one C2 address and a session alert at 50.0, so two different
  detectors are covered by real traffic. It runs when the capture is on the machine,
  in either of the two places the project puts captures, and the output says plainly
  when it did not run rather than reporting a pass for work it did not do.

The whole check is 1.8 seconds, so it sits in the ordinary guard pass, and the
detection job in CI runs it where the corpus is cached.

Demonstrated failing three ways, because a canary nobody has seen fail is a number
rather than a guard.

1. A wrong expectation: publishing 80.0 for the iodine tunnel fails with the alerts
   it did produce named - "the DNS tunnel detector no longer reports pirate.sea at
   80.0 ... the alerts it did produce were: dns_tunnel pirate.sea 76.7".
2. A known-wrong input: pointing the same canary at the benign CIC-IDS2017 Monday
   prefix, whose answer is known - no iodine tunnel, seven ordinary beacons and the
   amazonaws.com DNS flag at 55.7 - goes red and lists exactly those, so the message
   separates "you gave me the wrong capture" from "the detector broke" without
   claiming to know which.
3. The case this exists for: scaling the DNS detector's score by 0.4 so nothing
   crosses the cutoff gives "the alerts it did produce were: none" - while
   `check_summary_claims.py`, the guard that compares published numbers to committed
   files, stays green. That is the blind spot a canary fills. `tests/test_detection_canary.py` derives every
expectation from the file that owns it, so the record cannot drift from the results.

## The exporter could not export a DNS tunnel, and the measurement never tried one

`scripts/export_check.py` said 39 findings exported from 24 captures, 39 valid, 0
failed, and the documents quote it. It was true of the two kinds it looked at:
beacons and sessions. DNS tunnel findings were never in the list, and when one was
handed to the exporter it failed its own validator -

    the rule does not match the finding it was generated from
    pattern is not in the emitted subset

- because `sigma_rule` writes a firewall rule with `dst_ip` and `dst_port`, and a
tunnel finding has neither: it is a host asking thousands of questions under one
name. So the rule came out with an empty address and a port of 0, and the STIX
indicator carried `ipv4-addr:value = ''`.

Found by exporting the demo's own capture through the console's new "export
analysis" button and feeding that file to `beaconhunter export --json-path`, which
is exactly the path a reader would take.

The exporter is shape-aware now. A tunnel finding gets a DNS rule - logsource
`dns`, `query|endswith: '.pirate.sea'`, `attack.t1071.004` - and a STIX
`domain-name:value` indicator, and the validators read both shapes back and check
them against the finding, including that a different domain does not match.

`export_check.py` exports DNS tunnel findings too, so the number covers the tool
rather than the parts that worked: **43 findings exported from 24 captures, 43 valid,
0 failed** (39 + the 4 DNS tunnel findings the corpus produces - the iodine capture
and the three CNA/amazonaws.com flags on the CIC prefixes). `tests/test_export.py`
holds the tunnel path: the rule validates, it is a DNS rule on the name, the
indicator is the name, and another domain does not match it.

## The console opened every capture on a tab that could be empty

The iodine capture's only finding is a DNS tunnel. Opening it put the reader on the
Beacons tab, which is empty, so the panel said "No findings match this filter" while
the verdict chip beside it said 1 finding. One click to a screen that reads as
nothing found, on a capture that found something - worse than a missing feature,
because it tells the reader the tool is empty.

The rule that picks the tab lives in `beaconhunter/web/tabs.js` now, as a pure
function, because the guard has to run the console's own code rather than a copy of
it: counts per detector at the console's thresholds (beacon 45, session 50, DNS 45,
the same ones `findings()` uses), the first tab in the drawn order with rows, and
the note that says which tab it opened and why. An upload takes the same path now -
it had its own inline version of this rule, which is how the pre-analysed captures
came to keep the old one. A capture with no finding anywhere still opens on Beacons
with the plain empty state, and choosing a tab by hand clears the note.

`scripts/check_console_tabs.py` runs that function with node over all 24 pre-analysed
captures the console ships: a capture with a finding must open on a tab that has
rows, it must say so when another tab also has rows, and a capture with nothing must
keep the empty state. It also fails if `app.js` stops calling the rule, so the guard
cannot pass while the console does something else.

Proved by putting the old order back (`["beacons"]`): 25 failures, including
"elastic-dns-tunnel-iodine.json has 1 finding(s) but the console opens on beacons,
which is empty". The first version of the guard had the same blind spot as the bug -
it computed a capture's total from the tabs the rule walks, so a rule that forgot a
detector made the capture look empty - and that is fixed too: the total covers every
detector the console scores.

## The three shared checks from soc-suite

Installed in `scripts/`, each kept as it arrived unless this repository needed something
different, and each wired only where it can actually check.

`check_staged.py` runs in the sweep as `--intends-all`. It prints the `core.checkStat`
value it read, then compares `git hash-object` against HEAD's blob per file, so a
same-size edit that git's stat cache skipped is visible as "byte-identical to HEAD, so
the commit cannot change it" instead of as a clean tree. With no files named it says it
has nothing to say, which is why the sweep passes it the list.

`check_svg_claims.py` runs as `--repo . --ref WORKTREE`. The shared script reads the SVGs
and `results/figures.json` at `origin/main`, which answers for yesterday's file and would
miss exactly the picture edited but not yet committed, so a WORKTREE mode was added and
the sweep uses it. `docs/svg-claims.json` claims the six figures the README header draws.
Proved by changing the drawn precision to 0.660: `STALE docs/img/beaconhunter-header.svg:
claims 'Combined precision' = '0.656' and does not draw '0.656'` and the matching
`UNCLAIMED`. The charts under `docs/charts` and `docs/demo/charts` stay advisory - 22
SVGs, 13 numbers checked - and the check prints each unclaimed picture rather than
counting it.

`check_readme_numbers.py` is installed as `scripts/readme_numbers_report.py` and is not in
the sweep. Its first run examined nothing and said so, and the reason is worth keeping:
the README's results table names its source in the paragraph above it and its rows are
aggregates no single field in `results/eval.json` holds, so there is nothing to point a
row at. `docs/readme-check-findings.md` records that, and what would make it checkable.
Wiring it now would put a check in the sweep that cannot check, which is the failure all
three of these exist to catch.

### Declared infrastructure on every surface, and one environment fault worth naming (30 December 2026)

A per-deployment declarations file now annotates findings on every surface the tool has:
the terminal (the count printed whole, the declared findings named under it), the JSON
export, the Sigma description, the STIX indicator as `x_beaconhunter_declared`, the
console (a note beside the finding, a chip in the ranking, a summary in the CLI's own
words, and a control that loads a file or an example), the landing page, `facts.html` and
`llms.txt`. Nothing is suppressed: `scripts/measure_declared.py` measures all 24 captures
with every finding declared and records 177 findings annotated, 24 of 24 captures with
identical flagged counts, 0 ranking changes, and the Sigma rule and STIX pattern unchanged
apart from the note. It runs the measurement twice and publishes the digest of the two
runs agreeing, because this is a determinism claim rather than a timing one and a spread
would mean nothing.

**Known environment fault: Chrome stalls at tab creation.** On this box a headless Chrome
launched with `--remote-debugging-port` sometimes never answers `PUT /json/new`. It cost
this lane a guard: the declarations file-input probe was wired into
`check_declared_console.py` and hung in two runs out of three, so it was taken back out
and stays a manual probe (`scripts/console_decl_file.mjs`) with its four measured cases in
its own header. The design lane hit the same stall on a different site the same night.
A job that hangs is worse than a missing job, because it is a red nobody can read and the
first response is to disable it. Until the stall is understood, a browser-driven check that
runs in the sweep has to bound the one call the stall hits. Three do run:
`check_declared_console.py`, `measure_cta.py` and `check_route.py`; the last one wraps tab
creation in a 20-second cutoff and three attempts, and answers `cannot decide` if all three
lose, so the stall costs a skipped guard rather than a hung sweep.

**Reading a git integrity check here.** A write in flight when the sandbox pauses can leave a
loose object short, and the symptoms are misleading: `inflate: data stream error`, `unable to
unpack <sha> header`, `fatal: loose object <path> is corrupt`, and then a rejected push
because the fetch itself died. None of that means the history is wrong - one object on disk
is short. The order that recovers without destroying anything: `git cat-file -e HEAD^{tree}`
and count the entries, re-fetch so the object is rewritten, rebase if needed, push, then
`git fsck --connectivity-only`. Require exit 0 and **no missing or corrupt object anywhere in
the output**; dangling commits and blobs are normal after an amend, they reference nothing and
they cost nothing, and pruning them for tidiness is an irreversible step taken for no reason.
Do not use `git stash` here. The trigger is the sandbox pausing with a write in flight, and a
stash pop is one way to have a write in flight; copy anything uncommitted to `/tmp` before
touching the index instead. A truncated file can also land on git's own state: one report had
it on `.git/rebase-merge/head-name`, after which every `git rebase` refused to start and
`git rebase --abort` could not read the file it wanted to remove. A clean tree, "your branch
and origin/main have diverged" and no "rebase in progress" line means a stale
`.git/rebase-merge` directory rather than a conflict; that directory holds rebase state and
never work, so it can be removed before rebasing normally.

The related lesson, which applies to any guard in this repository: a check that fails because
an object will not inflate must say that, in those words. Another lane's README guard printed
"does not resolve" when the real cause was a corrupt object, and that sends the next person
looking for a missing file while the fault is a short object on disk.

**The shareable route had no test, and the obvious test would have been a lie.** The console
reads one route out of `location.hash` on boot - a capture, a tab and a row - and nothing in
the page writes one back, so a link is the only way in and no test opened one. Writing that
test the direct way produces the failure another lane shipped for eleven releases: navigating
from a page to the same page with a different fragment is a *same-document* navigation, so the
document never reloads, the route is never read, and an assertion made against the page already
on screen passes while nothing was tested.

`scripts/check_route.py` opens seven links in a real Chrome and `scripts/route_probe.mjs` drives
it. Every case goes to `about:blank` first, and every case reports whether the document was
really replaced: a sentinel is set on the window beforehand and has to be gone afterwards. The
probe also measures the trap rather than describing it - its control repeats the fragment
change without `about:blank` and reports the sentinel surviving. Today that control reads
"document replaced: no (sentinel survived: yes)", which is the trap, present and caught.

The expectations come from the corpus, not from the guard. It picks the first capture whose own
tab and one other tab both have two rows - today `cic-ids2017-monday-prefix`, whose console tab
is `beacons` and whose second tab is `dns` - and routes to `dns/1`, so the tab it asserts is not
the tab the console would have chosen by itself. Two rows, because the route names row 1 and one
row cannot tell "row 1 selected" from "no row selected". The seven cases: the route as a reader
meets it, the same route with a trailing slash, an empty tab segment, the bare capture, no
fragment, a lone `#`, and a capture id that is not in the corpus. 51 rule checks, 7.0 seconds.

Three mutations, each applied to a copy and run, because a guard whose refusal has never been
seen is unproven:

| mutation | what the guard said |
| --- | --- |
| the parser needs five segments (`hash.length >= 5`) | 14 problems: the capture never opened, the tab is `None`, the routed tab drew 0 rows |
| an empty segment becomes the tab (`setTab(hash[2] \|\| "")`) | 2 problems: `empty-segment` and `bare` both report the tab is `None` where the console's own pick is `beacons` |
| the probe drops the `about:blank` step | 8 problems: five cases report the document was never replaced, and the state assertions read the *previous* case's page - `bare` shows a row selected that its link never named |

The third is the one worth keeping. With the `about:blank` step removed, the first case still
passed, because it was the only one that came from a blank document; the rest silently asserted
against the page the previous case had left behind. That is exactly the shape of the eleven-release
green.

**A guard with no case because its case was too slow is a guard nobody proved.** `check_route.py`
sat in the harness's "cannot be proved here" table with the reason that a planted route fault
made the probe wait out its own per-case timeout - the run was still going at 110 s. The fault
was in the probe, not in the fault: one 12 s wait served both "the page booted" and "the route
applied", so four routed cases spent 48 s per viewport saying the same thing. Split, and
measured at both widths over the seven cases: boot 136-192 ms, route 0-112 ms. The route now
gets 3 s, 26 times the slowest healthy wait, and the guard checks that headroom against what the
probe reported rather than trusting the comment - a case that used more than half the
budget is a fault in the guard. Half, not a tenth: this box applies a route in 112 ms and a CI
runner can be several times slower, so a tenth would red a guard whose verdict was fine. The probe also stops at the first routed link that never opens
its capture, because a console that reads no routes cannot tell anything new in the cases after
it, and says which case stopped it. The boot wait stays at 12 s: that one belongs to the
browser. The planted fault (`const hash = []` where the parser reads `location.hash`) now
refuses in 16.3 s, naming the case and both numbers, and the exemption is gone.

**The other exemption's reason was also only true of one canary.** `check_detection_canary.py`
was in the same table as "needs the fetched capture corpus". Two of its three canaries ship in
the repository - the iodine tunnel the demo carries and the constructed beacon fixture - and
they run on any machine; the corpus canary is the one that needs the download, and the guard
already says plainly when it cannot run it. The case plants a score the capture does not
produce in `bench/positive-detection.json`, and the guard refuses in 2.7 s, naming the record,
the capture and the alerts it did produce. What is left in that table is
`check_readme_render.py`, which makes HEAD requests to cited URLs: this box has no route to
them, so a case here would prove nothing.

**A row is a control, and its selected state rendered at 1.07:1.** The console opens a row's
detail below the table when the row is clicked, and a shareable route can name that row. Both
were unreadable. Measured on the built page at 1440x1000, scroll 0, from
`#/console/cic-ids2017-monday-prefix/dns/1`: the selected row was `rgb(244, 248, 254)` against
white - 1.07:1 - and hover was `#ffffff` on white, so neither state was visible at all. The
detail panel the selection produces began at y=988 with a height of 456, which left **12 of its
456 pixels** on screen. Following a link to a row, or clicking one, looked like nothing had
happened.

The fix is three numbers and one line of scrolling: the selected row is `#dbe6f6` with a 3px
cobalt bar inset on its first cell (the bar reads at any size; the tint alone is a hair), hover
moves to `#f7fafe` so it is not the same idea twice, and `revealDetail()` scrolls the least
amount that puts the panel in view when less than 300px of it is showing. `block: "nearest"`
rather than `"start"`, because nearest leaves the selected row on screen when it fits. After:
456px of the panel on screen at 1440 and 634px at 390, and the bar is a solid accent mark.

`scripts/check_route.py` gained the rule and now runs every case at **two viewports**, 1440x1000
and 390x844, because the phone stacks the table into cards and the same rule has to hold there.
Three checks: the selected row's background against an unselected row's, a bar or at least
1.10:1, and at least 300px of the detail panel on screen. 110 rule checks over 2 viewports, 17s.

Seen refusing, on a copy with only the styling reverted:

```
1440px: route: the selected row is 'rgb(244, 248, 254)' against 'rgba(0, 0, 0, 0)', 1.07:1,
  with no bar - a reader cannot see which row the link named
390px:  route: the selected row is 'rgb(244, 248, 254)' against 'rgb(255, 255, 255)', 1.07:1,
  with no bar - a reader cannot see which row the link named
```

The panel rule passed in that run, which is the point of separating them: the scroll fix and the
visible mark are two faults that happened to share a screen, and a guard that checked only "the
panel is visible" would have called the unreadable selection fixed.

**Two numbers about the project itself that nothing compared.** The README stated its test
count in three places and its Python floor in two, and both guards read one of each.

`scripts/check_test_count.py` took the first `**N tests**` line, so a stranded second block
saying `**371 tests**` and a `tests: 371` badge sat beside a guarded line that said 533 and the
run reported the page consistent. It now reads every place the count appears - the bold lines,
the badge's alt text and the badge's own URL - and fails naming which one drifted. An `<img>`
states the number twice, in its alt and in its src, and both are read, because a page can carry
a corrected alt above a stale badge image.

`scripts/check_python_floor.py` is new. `pyproject.toml` declares `requires-python = ">=3.9"`,
the header badge said `python 3.10+` and a second badge said `python 3.9+`, and nothing compared
any of them to the source. It parses all **196 tracked .py files** with
`ast.parse(feature_version=(3, 9))` and requires every stated version to equal the declared
floor. Measured today: 196 files parse at 3.9, so the metadata is right and the `3.10+` badge was
the stale one - corrected, not the metadata. The guard prints its own scope, because it checks
syntax and not imports: a file that parses at 3.9 can still import a module 3.9 does not ship,
and the report says so rather than implying more than it measured.

Seen refusing before the fix: three claims of 371 against 561, and two claims of 3.10 against 3.9,
each named with the place it appears. The stranded badge row the old layout left in the middle of
the README is gone; the header carries the badges.

**The limits section is prose with evidence beside it now.** Sixteen sentences said what this
tool does not do, and nothing tied any of them to a test. Each now names the test, guard or
measurement that makes it true, under a fixed sentence, and `scripts/check_limits_backed.py`
fails when a named test or script stops existing - which is how a limit quietly becomes an
assertion again. Shape taken from chainfish's proposal of 2026-12-30, read in full first; the
adaptation is that this suite is many files, so a test name is looked for anywhere under
`tests/`, and a result file counts as evidence for a world claim.

Adoption day reads `limits: 16 claims, 16 rows, 6 held, 10 untested (max 10)`. The ten say what
a test would have to do - a human-driven session that must score below the beacon cutoff, a
short-schedule poll to a host name, a QUIC flow that must produce no JA4, a DoT fixture that
must produce no tunnel finding, a server-side capture whose inbound scan must not be scored,
the JA3-against-JA4 counts recomputed rather than quoted, and the built demo's app.js compared
byte for byte. The ratchet is a constant lowered by a commit, so the direction is recorded, and
a run that exceeds it fails rather than printing a number nobody enforces.

Two mutations, because they take two branches and a branch nobody has made fail is a branch
that has not been written: a named test that does not exist and a named script that does not
exist. Both are rejected with the reason printed, in `--self-test` and in the test suite.

**JA4S, and what a re-measure can and cannot say.** The server fingerprint landed on 2027-01-01
and `beaconhunter/tls.py` is on the timed path, so the throughput had to be re-measured in the
same pass rather than left stale for a guard to catch. The new measurement on this host: three
invocations of 32.71, 33.06 and 34.85 s, median 33.06 s, 44.7 MB/s, spread 6.5%, calibration
0.332 s, peak memory 344.4 MB unchanged, load before each invocation 0.76-0.92. The previous
figure on this same host was 32.44 s. The 1.9% difference is smaller than either measurement's
own spread, so it is not evidence that JA4S made the engine slower or faster - it is the box,
and the page states the new figure because that is the figure the current code produced, not
because it is an improvement.

**JA4H, and a figure that moved because the box was quiet.** The HTTP client fingerprint landed
on 2027-01-01 and http.py is on the timed path, so the bench and the eval were re-measured in the
same pass. Three measurements of this one host came in that afternoon: 33.06 s at load 0.76-0.92,
29.83 s at 0.46-0.78 and 30.91 s at 0.53-0.83, the last being the one the page carries because it
is the one taken against the committed tree. The 9.8% spread across them is the box: JA4H adds
work rather than removing it, and the load is recorded beside each. results/bench.json keeps all
three under the host's same_host_remeasurements, because a reader deciding whether to trust the
number needs to see how far it moves when nothing but the load changed.

**A workflow file is not this lane's to change.** The reader check was meant to land with its own
step in .github/workflows/tests.yml. The push was rejected: "refusing to allow a Personal Access
Token to create or update workflow .github/workflows/tests.yml without workflow scope". The deploy
token this lane pushes with has no workflow scope, and asking for one means the user's involvement
for a change no reader can see, so the step was reverted and the guard kept - scripts/check_build_reader.py
is a check_*.py and the guards job runs the whole sweep, so the reader check does run in CI and does
fail the build; the only difference is that the failure arrives inside a guards summary rather than
as a step with its own name. A failure that still blocks is worth more than a name.

The rule from here: if a workflow file genuinely needs to change, it goes through the user's
signed-in browser, one file, when he is around - not through this token, and not by widening the
token's scope to make a landing easier.

**Two things a landing path owes that no page shows.** Both from soc-suite, both about a landing
being true rather than looking true.

*Quiet git.* scripts/quiet_git.py puts gc.auto=0 and maintenance.auto=false into GIT_CONFIG_COUNT/
KEY_n/VALUE_n, which git reads as if they were -c flags and every child inherits - so the override
reaches the commands nobody remembered, which is the whole point: a landing that switches auto-gc
off for the three commands it was thinking about has switched it off for three commands, and a pack
read during a repack leaves a store that looks fine until it does not. check_all.py hands that
environment to every guard and to the test suite, land.py runs the gate and its own git commands in
it, and the clone's own config is the backstop for commands run by hand. scripts/check_git_quiet.py
checks the two entry points and measures the mechanism: in a clone with no configuration,
`git config --get gc.auto` answers nothing without the environment and 0 with it - and the guard
strips the overrides before that probe, because the sweep now runs it inside them.

*Every digest resolves to a blob.* docs/build.json carries the commit the served bytes came from
and a sha256 per page, and the checks compared those with the working tree - which answers a
different question. A stamp written over an edit that is still uncommitted hashes that edit and
matches the tree, so the record can describe a page no commit contains and a reader who fetches
the named commit cannot reproduce the hash. Each digest is now resolved to a blob in the history:
the named commit's own, or the blob at a later commit reachable from HEAD whose only change to
that page since the named commit is the stamp. It is the second case in practice, and the record
prints which commit the bytes are at. The record's own file is exempt, since it would have to
hash itself. Both shapes refuse: a stamp over an uncommitted edit fails the resolution ("no blob
at or after 4a16552 in this history hashes to it"), and an edit committed together with the
record fails the label check ("changed after it in a way that is not the stamp").

*The label has to be true.* Every hash comparison in stamp_build.py --check compared the record
with the working tree, and a stamp that runs before the commit carrying the change names one commit
while hashing another's bytes: every comparison passes and the page renders a commit it is not.
ioctrace shipped exactly that. These pages cannot be compared blob-for-blob with the commit they
name, because the label is inside their own bytes - a page that bakes its label in cannot contain
the label of the commit that contains it - so the comparison is the difference instead: between the
named commit and HEAD, a changed line in a listed page must be a stamp line, and "is a stamp line"
means what is left after the stamp is removed is the same on both sides. Asking whether the line
mentions "build" was not enough, and the first version of this check passed a footer whose date had
moved along with its label. Measured both ways in a clone: a page edited after the named commit
refuses with "changed after it in a way that is not the stamp", and a re-stamped page passes.

*QUIC Initial decryption, and the three links of its evidence.* beaconhunter/quic_crypto.py derives
the Initial keys both directions from the client's first Initial DCID and the version salt, removes
header protection, and decrypts the packet, in pure Python - the engine still installs nothing. The
pinned vectors are RFC 9001 Appendix A: tests/fixtures/rfc9001-initials.json holds the standard's
own protected packets, headers and plaintext, transcribed from the RFC, so anyone can check them
against the document. A.2 is the client direction (PN 2, 1162 bytes); A.3 is the server direction
with a two-byte packet number, which is the case an implementation that assumes four bytes gets
wrong. scripts/check_quic_crypto.py runs those plus FIPS-197's AES vector, NIST's GCM tag and RFC
9369's salts.

The evidence chain is three links and they are not the same claim. The decryption is pinned to RFC
9001 A.2 and A.3, both directions, including the two-byte packet number. The JA4S builder is pinned
to FoxIO's published TCP vectors, which cover the same arithmetic. The composition - a real
ServerHello from a real capture through that builder - is not pinned to an independent published
value, because no public capture both decrypts from its own Initial keys and carries a published
QUIC JA4S. FoxIO's chrome-cloudflare-quic-with-secrets.pcapng publishes q130200_1301_234ea6891581,
and its server Initials do not authenticate under any combination of both key sets, all three salts
and every packet-number offset from 26 to 39, while its client Initial decrypts - so that capture's
server packets were not produced with keys derived from the DCID in the file, and the reference is
not reachable from it. That was checked rather than assumed, and nothing was relaxed to make it
pass. The corpus row reads "0 of 3 QUIC captures carry a server hello we can decrypt", and finding
a real capture whose server Initial decrypts, with a second implementation's JA4S on it, is the open
item. Cost, measured on this box: 6.3 ms per Initial packet, 18.9 ms for the three Initials in that
capture - analyser speed, not sniffer speed.

### One derived figure, one value (1 January 2027)

The held-out F1 was published as 0.933 in `README.md`, `docs/facts.html` and
`docs/index.html` and as 0.934 in `docs/llms.txt`. Nothing was hand-edited: the
generator behind `llms.txt` recomputed the F1 from the rounded precision and
recall in `results/eval.json`, where 0.913 and 0.955 give 0.9335, while the
evaluator's own counts give 2TP/(2TP+FP+FN) = 42/45 = 0.9333. Rounding a
derived figure out of two already-rounded inputs produces a plausible number
that differs from the true one, which is why it survived.

The rule, for whoever writes the next renderer:

**A derived figure is computed from the counts and stored as a field. Nothing
recomputes a derived figure from other figures that have already been rounded.**

`beaconhunter/evaluate.py` stores `combined.f1`, and every surface reads it.
`scripts/check_summary_claims.py` compares each surface that states an F1 -
README, the facts page, the landing page, `llms.txt`, and `DEVELOPMENT.md` and
`COMPARISON.md` if they ever state one - against that stored value and against
the held-out F1 in `results/holdout.json`. `scripts/check_figures.py` resolves
the same figure to the same field, so a guard that could not previously resolve
it now does.

The same rule has a second half, learned the same day:

**A test that recomputes the expected value from the same formula as the code
tests the formula, not the result. Assert against the stored field.**

`tests/test_header.py` asserted the header image's precision against
`tp / (tp + fp)`, which is what `scripts/header.py` drew. When the ambiguous
class made that arithmetic 1.000 while the published precision stayed 0.913, the
header was fixed and the test failed - a test that demanded the wrong
computation does not merely miss the defect, it makes the defect permanent,
because the fix no longer passes. It now asserts against `combined.precision`.

## The slow beat

The corpus's last false negative was a shape the beacon detector had no floor for. The
Matanbuchus endpoint 34.130.217.52 checks in nine times at a median gap of 184 s with a
0.1% jitter, carries about 1.2 MB per check-in, and scored 36.2 against a cutoff of 55.
The volume term cannot reward nine beats, and the burst shape cannot see them because its
intervals are minutes rather than seconds.

The floor ships, and its shape is stated once, in `beaconhunter/beacon.py`: eight to twenty
check-ins, a median gap of at least 60 s, jitter at or under 5% of the interval, at least
70% of gaps landing on a multiple of the median, at least 20 bytes of client payload per
event, and a destination the telemetry discount has not named in full. A series that fits
all of that scores the 58-point floor rather than the weighted sum.

`scripts/measure_slow_beat.py` sweeps every committed capture for that shape and records
what the floor does. It derives the shape from the engine rather than restating it, and that
is a fix rather than a style: the copy it used to carry said jitter at or under 1% and had
no coverage clause, so the record it wrote described a rule the engine never ran - a
measurement of one rule, published beside the other. On the 25 captures the sweep now reads
five candidates, and exactly one of them sits below the cutoff today: 104.208.203.88 in the
2026-11-12 CNCmachineRMS capture, an unlabelled Azure address checking in fourteen times at
a 245 s median. So the whole cost of the floor on this corpus is one unlabelled flag, and it
is already counted among the ambiguous ones. None of the five is in a benign capture,
because every benign candidate with this timing is a single-packet UDP probe carrying a
dozen bytes.

What the floor bought is the labelled endpoint: 34.130.217.52 now scores 58.0 where it
scored 36.2, so the beacon path flags it on its own rather than leaving it to the session
detector. The limitation is stated where the rule is, not here: two unnamed Azure check-ins
in other malware captures land only half their gaps on the median and are refused by the
coverage clause, because a series that is not on the beat is a scan or a retry loop whatever
its jitter says. `results/slow_beat_rule.json` holds the sweep, with its rule block marked
as derived from the engine so a reader can compare it with the code that scored the corpus.

