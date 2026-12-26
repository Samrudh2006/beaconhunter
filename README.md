<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/logos/header.svg" width="880" alt="BeaconHunter - C2 beacon, session, DNS-tunnel and JA3 detection over real packet captures"></p>

# BeaconHunter

![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25574281.svg)

DOI: [10.5281/zenodo.25574281](https://doi.org/10.5281/zenodo.25574281)

A detector that runs on a packet capture. It scores the connections in a file,
prints the ones that look like command-and-control with the score and the
reasons behind it, and writes a finding out as a Sigma rule, a STIX indicator
and a one-page case ticket.

```bash
pip install beaconhunter
beaconhunter analyze remcos-2026-01-22.pcap
```

```text
remcos-2026-01-22.pcap  (4m, 44.9 MB, 35152 packets, 172 flows, 10.1.22.101)
  sustained sessions
   55.0  10.1.22.101     109.172.91.23     443      22 pkts       21s  TLS ClientHello without SNI; client addressed this server by
   50.0  10.1.22.101     104.21.2.21       443    2122 pkts        3m  host almost never talks to this destination; session held op
  server fingerprints (JA3S): 11 distinct
```

The same run, out to the tools an analyst already has:

```bash
beaconhunter analyze remcos-2026-01-22.pcap --json analysis.json
beaconhunter export --json-path analysis.json --format both --out out
beaconhunter ticket --json-path analysis.json --state triaged --analyst sam --out ticket
```

```text
exported 2 finding(s) that crossed a published line, 0 with validation problems
  22 candidate(s) below the line were not exported; --all exports them
wrote ticket.json, ticket.pdf
```

## What the sensor saw that the packets cannot

A capture is not the only thing a network produces. Where Suricata already runs,
its `eve.json` holds the alerts it made, and some of those alerts are on
protocols this engine's packet path never parses. Reading the sensor's output is
the only way to see them, and the difference is concrete rather than a claim.

The file: the WRCCDC 2018 capture as published in
[FrankHassanabad/suricata-sample-data](https://github.com/FrankHassanabad/suricata-sample-data)
v1.0.0 (`eve-alerts-only-wrccdc.zip`, 14.6 MB zipped, 278 MB extracted).

| | |
| --- | --- |
| Alerts in the file | 386,782 over 386,784 lines, 0 lines skipped |
| Distinct signatures | 112 |
| **Alerts carrying no app-layer object** | **66,843** |

**The named event.** `ET EXPLOIT ETERNALBLUE Exploit M2 MS17-010` (signature id
2024297, severity 1, action allowed), TCP 10.128.0.210:33025 to
10.47.3.218:445, `app_proto` smb, flow 1009514286775911, packet 72681,
2018-03-23T13:58:55.797812-0600. This engine parses packet, http, tls, quic, dns
and ja4, and it has no SMB parser. Run on that capture, its packet path produces
nothing for this traffic: there is no detector to produce anything from.
Suricata saw the exploit attempt because a signature matched bytes this engine
never looks at.

One event proves the gap exists; the 66,843 is how wide it is. Every one of those
alerts is a detection on traffic with no app-layer object in the record, which is
the same reason the packet path cannot reach it.

Measured by `scripts/measure_sensor_input.py` into `results/sensor_input.json`,
which records the file and where it came from; the 278 MB file itself is not
committed. What CI can check, it checks: `interop/eve/eve-slice.jsonl` is a real
301-line slice of that file (the first 300 lines plus the ETERNALBLUE record),
its sha256 and expected counts are in `interop/eve/manifest.json`, and
`scripts/check_eve_slice.py` re-parses it on every push and fails if a line stops
parsing, if the alert or app-layer counts move, or if the ETERNALBLUE record
stops being reported as carrying no app-layer object. The slice cannot reproduce
386,782 and does not claim to; it proves the reader still reads real Suricata
output the same way.
Zeek input is read by `live.ZeekConnSource` (TSV with a `#fields` header, or JSON
lines, with `--follow`). `interop/zeek/conn.log` is Zeek's own `conn.log` from its
btest baselines, committed with its sha256, and `scripts/check_zeek_fixture.py`
re-reads it on every push: 5 connections, ports 21/33582/37835/56666/56667, 95
packets, and the check fails if any of those move. Five connections is format
coverage, not volume, and the manifest says exactly that.

**What it is not.** Not a SIEM. Not a live network sensor: it does not tap an
interface, and it does not ingest telemetry at scale. It reads capture files -
one, a directory, or a directory it follows - scores them, and writes findings
and tickets. There is no database, no server and no dependency outside the
Python standard library, so it runs where the captures are: a laptop, a
container, or a CI job. What follows is a measurement of how well it does that
on 18 public captures, not a feature list.

![A recorded session: analyse a capture, export the rule, write the ticket, decide the case, and the next run honouring that decision](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/demo/beaconhunter-session.gif)

One recorded terminal session, seven seconds, nothing edited:
[the cast file](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/demo/session.cast) is beside the recording. It runs
`analyze` on a capture, `export` the Sigma rule for the finding that crossed the
line, writes the `ticket`, marks the endpoint benign with `case mark`, and shows
the next `analyze --suppress` holding that finding back.

**361 tests** - `python -m pytest` runs them on every push, and `scripts/check_test_count.py` fails when this line stops matching what the suite collects.

[![tests](https://github.com/Samrudh2006/beaconhunter/actions/workflows/tests.yml/badge.svg)](https://github.com/Samrudh2006/beaconhunter/actions/workflows/tests.yml)
[![license](https://img.shields.io/badge/license-MIT-2dd4bf)](https://github.com/Samrudh2006/beaconhunter/blob/main/LICENSE)
[![python](https://img.shields.io/badge/python-3.9%2B-2dd4bf)](https://github.com/Samrudh2006/beaconhunter/blob/main/pyproject.toml)

**Write-up:** [Measuring C2 beacon detection on 18 captures, and whether the number survives](https://dev.to/dwivedula_samrudh_e8cad8d/beaconhunter-measuring-c2-beacon-detection-on-18-captures-then-checking-whether-the-number-48pg) - the leave-one-capture-out check, the two honest misses and the threshold sweep.
**Measured facts:** [what was measured, on what data, and how to reproduce it](https://samrudh2006.github.io/beaconhunter/facts.html) - also as [llms.txt](https://samrudh2006.github.io/beaconhunter/llms.txt).
**Decisions:** [`DECISIONS.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/DECISIONS.md) - 38 numbered entries, each with the alternatives, why this one won and what it cost, including the ones that were reversed.

## Ion output, when a pipeline wants types instead of strings

```bash
pip install "beaconhunter[ion]"
beaconhunter analyze capture.pcap --ion analysis.ion
```

`--ion` writes the same analysis as Amazon Ion beside the JSON. Measured on the demo
DNS-tunnel capture: **1,759 bytes of Ion against 2,292 bytes of JSON** for the same
analysis. The gain is not compression - an analysis is mostly typed values (byte counts,
intervals, scores) and JSON flattens them into strings, which Ion keeps.

It is an optional extra on purpose: the engine has no dependencies and that stays true for
anyone who does not ask for Ion. Asking for it without the extra prints the
`pip install "beaconhunter[ion]"` line and exits 2 rather than raising ImportError.

## Try it in one command

```bash
pip install beaconhunter
beaconhunter demo
```

`demo` scores a bundled 23-minute capture (144 packets, one beacon at 70.1) and then
prints the paragraph that explains that score - the five components, what each gave,
and what would make it benign. `--json out.json` also writes the analysis. The capture
ships inside the wheel, so it works in a fresh virtualenv with nothing to fetch.

## Start here if you are new: [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md)

One beacon, start to finish - score the capture, read which score component carries
the claim and argue with that one, turn the finding into the single question that
needs the host, and the trap that catches everyone (0.0% jitter is not proof).

## ATT&CK coverage, including what it does not cover

[`docs/ATTACK-MATRIX.md`](docs/ATTACK-MATRIX.md) is generated from a detector-to-technique
mapping (`docs/attack-mapping.json`), the measured results and the leave-one-capture-out
held-out run. Each covered row names the function in this repository that produces the
signal, and the generator fails when a cited function no longer exists - so the page
cannot outlive the code it describes.

It prints 4 covered rows across 3 techniques, 4 partial, and **7 techniques a packet
capture could speak to and this tool does not** - fallback channels, DGA, fast flux,
ingress tool transfer, proxy, traffic signalling and service discovery - each with what
it would take. Coverage counts come from the 18 labelled endpoints in
`results/eval.json`; the held-out recall and precision sit in the same row, so the
written-against number and the held-out number are never read separately.

## The console is a view over the same engine

**Site:** <https://samrudh2006.github.io/beaconhunter/> - the measured tables, the leave-one-capture-out check and the limits, with one button to the console.

**Live console:** <https://samrudh2006.github.io/beaconhunter/demo/> - drop a pcap on it and the real engine runs in that tab through Pyodide, in a Web Worker. The file is never uploaded anywhere. The console reads the same engine and the same result files the command line writes; it is a view over the detector, not the detector.

**Walkthrough film (1:47):** <https://samrudh2006.github.io/beaconhunter/video/beaconhunter-walkthrough.mp4> - the console running over the corpus, with the measured numbers on screen.

![Console overview](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/screenshots/overview.png)

![Case actions and ticket export](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/screenshots/cases.png)

The case panel is real state, not a mockup: a false positive with its reason, a closed case, and per-finding ticket export (Markdown with the capture hash, the evidence lines and the analyst's decision).

**Which mode you are in, because it decides whether a decision survives.** On this static site there is no server, so the panel's decisions live in that browser's storage: they survive a reload of this tab and nothing else. Run `beaconhunter serve --cases <path>` and the panel writes to `/api/cases`, the same JSON store `beaconhunter case` reads - so a decision made in the console is on disk, visible to the CLI, and independent of which browser made it. The panel shows which store it is talking to rather than leaving a reader to guess.

## Results

Measured on 22 public captures: 14 malware-traffic infections (each with its own published IOC write-up), 7 benign captures (four publisher controls and three CSE-CIC-IDS2017 working-hours captures), 1 DNS tunnel capture. The timing bench runs on all 22: 2.46 M packets, 505 k flows, 1336 MB, analysed in 14.6 seconds on one core (92 MB/s, 168 k packets/s, peak memory 401 MB). Most of that time is the two week-long web-server captures; a single infection capture of 20 to 70 MB is scored in under a third of a second. The timings come from [`scripts/bench.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/bench.py) and are committed in [`results/bench.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/bench.json).

| detector | threshold | true positives | false positives | precision | recall | captures hit |
|---|---:|---:|---:|---:|---:|---:|
| periodic beacons | 55 | 9 | 13 | **0.409** | 0.421 | 7 / 15 |
| sustained sessions | 50 | 16 | 0 | **1.000** | 0.842 | 13 / 15 |
| both detectors | – | 18 | 13 | **0.581** | **0.947** | 14 / 15 |
| DNS tunnelling | 50 | 1 | 3 | **1.000** | 1.000 | 1 / 1 |

![Precision and recall per detector](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/charts/precision-recall.svg)

What exactly is counted: precision is per flagged finding; recall is per labelled C2 endpoint, so 18 of the 19 endpoints were flagged across 14 of the 15 malware captures. The four publisher benign captures (a file download and two week-long web-server scan captures with 489 k flows between them) produced 2 false positives; the rest of the 40 come from the three CIC working-hours captures added below. The one missed endpoint comes from `2024-06-17`, added on 24 December to test the telemetry discount: `2024-06-17` has a labelled C2 at `34.130.217.52` on Google Cloud (AS396982) that the discount scores at 36.2 against a cutoff of 55, where the same flow scores 68.0 with no discount at all. That is the discount's cost, stated as a number rather than a caveat. Every row is reproducible from the committed per-capture JSON in [`results/captures`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/captures) and the labels in [`data/manifest.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/data/manifest.json).

**The benign side is real traffic, and it is where the false positives are.** Three captures from CSE-CIC-IDS2017 (Monday, Tuesday and Wednesday working hours, each the first 200 MB of the publisher's pcap, fetched by HTTP range request) joined the corpus on 24 December. They are 2017 corporate traffic and that limits what the rate means, but they are the first benign traffic this project has scored that was not chosen by a malware publisher, and they cost the number its shine: 8, 3 and 0 beacon findings respectively at the cutoff of 55, taking the combined row from 0.900 to 0.581 (18 TP / 13 FP / 1 FN). The findings are unnamed addresses that repeat on a fixed interval, not malware. The intel table is the full 1M-row Tranco list now, not the top 100k: that change alone took those three captures from 20, 18 and 0 findings to 10, 13 and 0, and every number on this page was re-measured with it. [docs/FALSE-POSITIVES.md](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/FALSE-POSITIVES.md) names them.

![Labelled C2 endpoints per capture](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/charts/per-capture.svg)

Per-capture outcome:

| capture | duration | flows | C2 endpoints detected |
|---|---:|---:|---:|
| Remcos RAT (2026-01-22) | 4 min | 172 | 1 / 1 |
| njRAT + MassLogger (2026-01-29) | 7 min | 109 | 2 / 2 |
| GhostWeaver RAT (2026-02-02) | 5 min | 124 | 2 / 2 |
| Remcos RAT (2026-03-12) | 4 min | 44 | 1 / 1 |
| NetSupport RAT (2026-05-22) | 25 min | 190 | 2 / 2 |
| NetSupport RAT (2026-05-27) | 74 min | 245 | 2 / 2 |
| Remcos RAT (2026-08-06) | 31 min | 3 | 1 / 1 |
| two RATs (2026-08-12) | 10 min | 70 | 2 / 2 |
| XWorm (2026-09-08) | 5 min | 1 | 1 / 1 |
| RAT → MeshAgent (2026-09-15) | 8 min | 13 | 1 / 1 |
| CNCmachineRMS (2026-09-30) | 22 min | 13 | 1 / 1 |
| CNCmachineRMS (2026-11-12) | 50 min | 165 | 1 / 1 |
| NetSupport RAT (2026-11-16) | 5.3 h | 272 | 1 / 1 |
| DowntheDRAIN stealer (2026-12-01) | 12 min | 120 | 1 / 1 |
| file download, no C2 | 2 s | 6 | – |
| web-server scans (2026-11-25) | 7 days | 266 294 | – |
| web-server scans (2026-12-04) | 7 days | 223 183 | – |
| iodine DNS tunnel | 25 s | 1 | – |

### The four misses this closes

The first version of this measurement found 14 of 18 endpoints and published the four misses. Each one was a gap in what the engine read, not a threshold to lower, so each is now a fact derived from the packets:

| endpoint | what the packets show | what was missing |
|---|---|---|
| Remcos, 109.172.91.23:443 | one TLS 1.3 connection, 22 packets over 21 s, ClientHello with no SNI | the session detector only credited sessions held open 120 s with 200 packets, so it scored 35 |
| GhostWeaver, 85.137.253.64:3456 | `GET /o` and `POST /m`, Host an IP literal, PowerShell user agent, six NUL bytes in front of every request | `payload.startswith(b"GET ")` never fired, so the requests were never seen |
| two RATs, 5.252.177.69:80 | 2519 packets in 16 s, `POST /` with `application/json`, 2.2 MB of bodies pushed up | same six-NUL framing, and no notion of a client-dominant upload |
| DowntheDRAIN, 83.141.88.113:8133 | 69 short `POST /api/t` check-ins, fixed 1214 B replies, irregular bursts | beacon score 45.7 against a 55 line |

Two changes close all four, both read from the packets. [`beaconhunter/http.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/beaconhunter/http.py) recognises an HTTP request behind a length prefix: it skips up to eight leading NUL bytes, parses the request line and headers, and reports whether the Host is an IP literal. The session detector gains two facts from that: +15 when an HTTP request addresses the server by IP literal instead of by name, and +20 when the client addressed the server by IP literal and sent at least half of the session's bytes in a session of 20 or more packets. The direction test is the load-bearing half: without it two bare-IP download hosts (94.26.0.162:80 and 2.56.127.220:80, both fetching a file from an address) cross the line and precision falls to 0.783. With it they sit at 45, five points below the cutoff, and the four endpoints above land at 55, 50, 60 and 55.

DowntheDRAIN is caught by the session detector and still not by the beacon detector, and the README keeps both truths: its 69 POSTs arrive in 16 bursts over 545 seconds (check-ins less than five seconds apart count as one burst), with start-to-start gaps from 3.3 to 78.4 seconds, so the beacon detector measures no schedule and scores it 45.7. What the session detector sees is that every one of those check-ins is an HTTP POST addressed to an IP literal.

### Does the number survive a capture it has never seen?

The threshold was picked by looking at all 18 captures, which is tuning on the test set. [`scripts/holdout.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/holdout.py) measures how much that flatters the result with leave-one-capture-out cross-validation: hold one capture out, choose the threshold that scores best on the other 17, then score the held-out capture with it, and repeat for every capture. Nothing is re-analysed, it reads the per-candidate scores already in [`results/eval.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/eval.json), so the check is cheap enough to run in CI.

| detector | threshold picked per fold | tuned on all 18 captures | held out |
|---|---|---|---|
| **either detector, which is what the tool ships** | beacon 65 in 15 folds and 55 in 7; session 50 in all 22 | 18 TP / 13 FP / 1 FN, precision 0.581, recall 0.947 | **17 TP / 13 FP / 2 FN, precision 0.567, recall 0.895, F1 0.694** |
| periodic beacons, alone | 65 in 15 folds, 55 in 7 | 8 TP / 13 FP / 11 FN, precision 0.381, recall 0.421 | 6 TP / 13 FP / 13 FN, precision 0.316, recall 0.316 |
| sustained sessions | 50 in all 22 folds | 16 TP / 0 FP / 3 FN, precision 1.000, recall 0.842 | 16 TP / 0 FP / 3 FN, precision 1.000, recall 0.842 |

**This parameter was fitted on all 18 captures.** `BENIGN_DISCOUNT` was chosen by measuring 0.51, 0.55 and 0.60 over the whole corpus, so for this one parameter the held-out rows below are in-sample and should be read as such. The detector's own thresholds are still chosen per fold; the discount is not. The F1 of 1.000 is a fitted number, not a held-out one. **And the split says the corpus cannot choose.** Choosing the discount on one half of the captures and scoring the other half (`scripts/measure_discount_split.py`, halves by manifest order, 7 malware and 1 to 2 benign per side) gives every candidate the same score on both fitting halves: at the published cutoffs of beacon 55 and session 50, 0.45, 0.51, 0.55 and 0.60 all produce 13 TP / 0 FP on one half and 12 TP / 0 FP on the other. The two false positives exist only in the leave-one-capture-out folds, where the cutoff falls to 45 or 50, so the discount is justified against the fold-level cutoffs and not against the shipped configuration, and 18 captures cannot tell the candidates apart. 0.55 is kept with that label; the alternative reading, reverting to 0.45 and naming the two findings again, is recorded in `results/discount_split.json`.

The first row is the one to read: BeaconHunter fires when either detector does, so the number that matches what it claims is the combined one, and every one of the 18 labelled endpoints is found on a capture the thresholds never saw. The two rows under it say how each half does alone - and they are why the combined row exists, because each detector misses endpoints the other one names. These rows count endpoints, and the session detector now keeps one row per endpoint, so its findings and its endpoints are the same number here and in the table above. The session detector chooses 50 in all 18 folds and its held-out row is identical to the published one, so for it the tuning costs nothing measurable. The beacon detector is where the tuning costs something: with benign traffic in the corpus it picks 65 in 15 folds and 55 in 7, and the held-out row is 6 TP / 13 FP / 13 FN against 8 TP / 13 FP / 11 FN when it is tuned on everything. That gap is published rather than smoothed over. The published 55 is kept because it is the threshold the sweep chose over the whole corpus, and the held-out row is published next to it rather than replaced by it. Full per-fold output is in [`results/holdout.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/holdout.json).

Each miss now says what kind of miss it is, because the three kinds point at different work. Of the 13 beacon endpoint misses across the folds, **8 are captures where nothing named the endpoint at all** - a detector that does not see the traffic, not a scoring problem - 2 are near misses under the fold's own cutoff and 3 sit far below it. Both session misses are the first kind. That breakdown is in `results/holdout.json` under each fold's `misses`, and the facts page carries it as a row.

### The false positives, and the exclusion that removes half of them

13 findings at the published cutoffs. Eleven are on the three CIC working-hours
captures - 8 on Monday, 3 on Tuesday - and two are on the 2024-06-17 capture, the
Windows telemetry endpoints whose names never appear in their own traffic. All
eleven on the CIC captures are unnamed addresses: `72.21.91.29`, `23.208.92.71`,
`64.34.226.94`, `104.27.175.43`, `23.194.108.45`, `124.39.4.138`, `65.39.202.99`,
`52.84.26.228`, `104.28.6.120`, `104.28.12.116`. None is malware.

Half of the 25 findings the previous measurement carried came from one class: a
browser polling an ad or analytics endpoint on a fixed interval. Twelve of the 25
had offered `h2` in their ALPN, which no beacon in this corpus does - 0 of the 9
true positives - so the beacon detector now applies a named exclusion: a finding
whose client negotiated HTTP/2 is dropped and counted, per capture, in
`exclusions.browser_stack` (46 dropped on Monday's working hours alone, most of
them below the cutoff anyway). It is in the output rather than hidden in a filter,
and the cost is stated: a C2 that itself negotiates HTTP/2 would be missed. None
in this corpus does, so recall does not move.

What is left is reputation, and two public sources were measured against it rather
than assumed (`scripts/destination_class_audit.py`, `results/destination_class_audit.json`).
The CDN ranges that Cloudflare and Fastly publish for themselves cover **1 of the 13
false positives and none of the 9 true positives**; PeeringDB's network type does not
separate them at all - its `Content` class holds 4 true positives and 4 false
positives, because it calls a VPS host and a CDN edge the same thing. Neither is
applied to the score: an exclusion that suppresses CDN-fronted traffic to remove one
finding would hide a C2 fronted by that same CDN, which is a common case, and that is
a worse trade than one false positive. The blind spot is written down in
[docs/METHOD.md](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/METHOD.md).

### External check: a capture that is not in the corpus

[`docs/EXTERNAL.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/EXTERNAL.md) measures captures that are not part of the 18 and keeps them out of the table above, each with its dataset named and dated. Three captures are measured there (2026-12-23) - ClearFake Windows, ClearFake macOS and AMOS macOS - with twelve published labels between them, and 3 are found at the published cutoffs (1 of 5, 1 of 1 and 1 of 6; the Windows capture was 0 of 5 before the shared-CDN fix below). The nine that are missed are one-shot fetches and short check-ins with no timing shape, the closest miss is 45.0 against a cutoff of 50, and that file says so rather than implying a family-wide win.

### Where it fails, by family

The same corpus grouped by the publisher's own family label, at the published thresholds.

| capture family | captures | C2 endpoints found by the beacon detector | found by either detector |
|---|---:|---:|---:|
| CNCmachineRMS RAT | 2 | 0 / 2 | 2 / 2 |
| DowntheDRAIN infostealer | 1 | 0 / 1 | 1 / 1 |
| GhostWeaver RAT / MintsLoader | 1 | 0 / 2 | 2 / 2 |
| NetSupport RAT | 1 | 1 / 1 | 1 / 1 |
| NetSupport RAT + unidentified RAT | 2 | 3 / 4 | 4 / 4 |
| Remcos RAT | 3 | 2 / 3 | 3 / 3 |
| XWorm | 1 | 1 / 1 | 1 / 1 |
| njRAT / MassLogger | 1 | 1 / 1 | 1 / 1 |
| RAT to MeshAgent | 1 | 0 / 1 | 1 / 1 |
| RAT with follow-up RAT | 1 | 0 / 2 | 2 / 2 |

The beacon detector is still weak on families that do not hold a schedule: CNCmachineRMS keeps one long connection open instead of reconnecting, and DowntheDRAIN bursts 16 times in 9 minutes with start-to-start gaps from 3.3 to 78.4 seconds, which is not a schedule at any scale. The session detector covers both, because a sustained connection and a check-in to a bare address are exactly what it scores. Remcos is the family the method fits best and its beacon detector still misses one endpoint out of three, the single 21-second connection that only the session detector catches.

### What it reads besides TCP

The corpus carries two kinds of traffic a TCP-only reader would have reported nothing about, and the tool now says what it found instead of showing an empty page.

**The server side.** Every flow that answers a ClientHello gets a JA3S fingerprint: the server's chosen version, cipher and extension list, which is one value per server configuration instead of one per connection. The 5.3-hour NetSupport capture yields 12 distinct JA3S values across 161 flows, so a host that keeps one server fingerprint while talking to many destinations is visible without any intel feed.

**QUIC.** 22 QUIC version 1 flows appear across 4 of the 18 captures (GhostWeaver, both SmartApeSG NetSupport captures, DowntheDRAIN), every one of them to a CDN address in the Akamai and Amazon ranges. The header is parsed: version, packet type, connection IDs, and the flow is scored for periodicity like any other flow. The handshake inside an Initial packet is encrypted with keys derived from the connection ID, so no TLS fingerprint is claimed for it, and the tool says that rather than leaving a blank. A UDP flow to a QUIC port that does not parse as QUIC raises a warning instead of being dropped quietly.

**What that measures and what it does not.** QUIC support is exercised on real traffic for identification and scoring, not for detection: none of the labelled C2 endpoints in this corpus used QUIC, so there is no QUIC detection number to report and none is claimed. DTLS is not parsed at all.

![Beacon threshold sweep](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/charts/threshold-sweep.svg)

The beacon threshold sits at 55, and the sweep no longer argues against moving it: at 55 the detector flags 9 findings with no false positive, 50 keeps those 9 with none, 45 finds one more endpoint and still no false positive, and 40 finds nothing extra for three. Going up to 60 loses two true positives. That makes the threshold choice due for re-measurement rather than settled - 45 would now cost nothing in sample - and it is left at 55 until that re-measurement lands, because a threshold change moves every published row. The charts on this page and the pipeline diagram are drawn from the same `results/eval.json` and `results/index.json` the console loads, by [`scripts/charts.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/charts.py), so a number cannot change in the table without changing in the picture.

## Comparison with RITA

RITA v5 is the established open-source beacon detector. Its Go binary ingests captures into MongoDB, which this build environment cannot run, so [`docs/COMPARISON.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/COMPARISON.md) uses a line-by-line port of `analysis/beacons.go` (commit `bf1a126`) validated against RITA's own timestamp-score test vectors.

On the same 18 captures, at RITA's `base` threshold of 50:

| tool | C2 endpoints | captures | false positives | precision | recall |
|---|---:|---:|---:|---:|---:|
| RITA v5 scoring (port) | 2 / 18 | 2 / 14 | 232 | 0.009 | 0.111 |
| BeaconHunter | 18 / 19 | 14 / 15 | 13 | 0.581 | 0.947 |

The port has no whitelists, requires four connections per host pair and assumes six hours of data. That is why it misses the single-connection beacons and flags scanners on the week-long server captures. These numbers are not a verdict on RITA in its intended deployment; the caveats are spelled out in that document.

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
| corpus-wide line (published) | 9 | 1 | 0.900 | 0.444 | 7 / 14 |
| per-host line | 10 | 0 | 1.000 | 0.389 | 7 / 14 |

**When the first finding appears** (`results/live.json`, the same 16 captures replayed through the live
path): nine of the sixteen produce a finding - eight of the twelve malware captures and two of the three
benign ones. On the malware captures the first finding lands between **67 seconds** and **1,849 seconds**
into the capture; on the two week-long benign server captures it lands at **6,144** and **8,842 seconds**
(1.7 and 2.5 hours), which is the false-positive cost measured as time rather than as a count. A score
computed over a finished dataset has no equivalent of this number, because it is a property of the
stream and not of the file.

Both rows come from one pass over all 18 captures, in
[`results/baseline.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/baseline.json) via
[`scripts/baseline_eval.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/baseline_eval.py). The per-host line trades
one endpoint of recall for the false positive: it removes the one the corpus
line produces and adds one endpoint the corpus line misses, so precision rises
to 1.000 and recall falls from 0.444 to 0.389. That is the whole measured
effect on this corpus, and it is small because the corpus is small.

**Where the streaming path is not the batch path.** [`scripts/live_check.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/live_check.py)
replays each capture through the streaming engine and compares the flagged
endpoint set with the batch result ([`results/live.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/live.json)).
On the 16 captures it could finish (two are skipped by `--limit` and named in
that file) the two agree on 7. The differences are real and both ways:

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
hand and run over all 18 captures:

| spec | matches | captures |
|---|---:|---:|
| SMB with a repeatable interval (port 445, 4+ events) | 0 | 0 |
| HTTPS check-ins that jitter (443, 8+ events, 15%+ jitter) | 1 | 1 |
| upload-heavy session (client pushed more than 100 kB, server less) | 2 | 2 |

Small numbers, and they are what the rules say: this corpus has no SMB traffic,
one jittered HTTPS pattern and two upload-dominant sessions. A rule that found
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
nightly job (`.github/workflows/nightly.yml`) fetches the 18 captures from their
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

Run it through the installed `beaconhunter` command, or as `python -c "from
beaconhunter.cli import main; raise SystemExit(main([...]))"`. `python -m beaconhunter.cli`
executes the module without calling `main`, so it analyzes nothing, posts nothing, and
exits 0: a silent no-op, not a post.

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
| flagged findings exported from 18 captures | 28 |
| passed both validators | 28 |
| failed | 0 |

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

### Scale on a flow-record stream (23 December 2026)

The corpus above is 18 packet captures, 491 k flows. A sensor does not see
packets for weeks; it sees flow records, and the streaming engine now reads
them: `beaconhunter/netflow.py` parses the Argus `binetflow` records the CTU-13
botnet dataset ships, and `beaconhunter live --zeek` reads Zeek `conn.log`.
`scripts/scale_bench.py` streams those records through the same engine and
measures cost, state and coverage.

Both runs below are the same 7 CTU-13 scenarios, 2 156 659 flow records over
12.5 hours of traffic, each file capped at 400 000 records (the cap is in the
result files). They differ in one thing: whether every source address in the
stream is tracked as a host, or only the hosts inside a network the operator
names with `--monitored`.

| run | findings | labelled botnet destinations flagged | flagged with no botnet label | host evictions | hosts with a learned line | records/s | peak memory |
|---|---:|---:|---:|---:|---:|---:|---:|
| every source address tracked | 3 338 | 24 of 2 078 | 1 438 | 463 976 | 576 | 8 864 | 99.1 MB |
| `--monitored 147.32.0.0/16` | 2 885 | 25 of 2 078 | 1 320 | 0 | 740 | 9 216 | 84.0 MB |

**The bound, what was held, and why they are far apart.** The stated state
bound is a ceiling of 2 216 MB, and it is reached only if all 4 096 host slots
hold 256 destinations each with a full 128-entry history. Neither run came
close, and the occupancy is the reason. In the unmonitored run the fullest
scenario held **28.1 MB of state, 1.3% of the ceiling**, because it averaged
**3.1 destinations per host** rather than 256 - while evicting **66 869 hosts**
in that scenario alone, and only 94 of the 4 096 tracked hosts ever earned a
line of their own. Evicting a host throws away the history that made it worth
tracking, which is why the churn and the low occupancy are the same fact. In
the monitored run the churn is gone: zero evictions, the fullest scenario holds
24.9 MB at 35.9 destinations per host, and peak resident memory falls from
99.1 MB to 84.0 MB. The peak is the held state plus the interpreter, the
parser and the record buffers. `state_held_bytes` applies the same per-item
arithmetic to what a tracker really has in it, `HostTracker.stats()` reports
`held_bytes` beside `bound_bytes`, and `tests/test_scale_docs.py` recomputes the
figures in this paragraph from the two committed files so they cannot drift.

What the change did not fix, stated the same way: coverage is still 25 of 2 078
labelled botnet destinations (1.2 %), and 1 320 flagged destinations carry no
botnet label. This corpus is 2011 IRC-botnet traffic as flow records - no
payload to fingerprint, so the session detector cannot run, and the labels are
the publisher's per-flow ones rather than the labelled C2 endpoints the packet
corpus uses. The low coverage is largely the wrong detector family for that
traffic rather than a tuning failure: IRC C2 is a long typed conversation, not
a periodic check-in. None of this is added to the precision and recall above.
Both runs are committed: [`results/scale.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/scale.json) and
[`results/scale-unmonitored.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/scale-unmonitored.json).

One operational consequence of `--monitored` that a reader has to be told: it
is only as good as the network named. A wrong or missing CIDR silently excludes
real hosts from baselining, which is a detection failure with no error message,
so the engine counts those connections as `untracked_connections` and reports
the count in `stats()` and in the benchmark output rather than dropping them
invisibly. With no `--monitored` at all, every source address is tracked, which
is the first row of the table.

The cost fix behind the throughput is worth its own line: recomputing each
host's robust statistics on every connection capped the engine at 6 671
records/s; caching them and refreshing every 64 connections took the same file
to about 12 000/s.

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

## What it does not do

- **It carries no ATT&CK mapping, on purpose.** BeaconHunter detects behaviour - periodicity, session shape, DNS tunnel structure, TLS fingerprints - and each detector is measured as a family. Putting a technique id on a detector would attach a T-number to a claim the code cannot support: a beacon score says nothing about which technique the implant implements. The families and their numbers are in `results/eval.json`; the ATT&CK mapping, including what is deliberately not covered, is LogHawk's.
- **On captures it was not tuned on, it finds 3 of 12 published labels.** Three Malware Traffic Analysis captures published after the corpus was frozen carry twelve named C2 hosts or addresses between them; at the published cutoffs the tool finds three, one in each capture, and the closest miss scores 45 against a session cutoff of 50. That is the honest ceiling of timing and session structure on one-shot delivery over shared CDN addresses, and it is published in [`docs/EXTERNAL.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/EXTERNAL.md) rather than folded into the corpus numbers.
- **Interactive C2 is not a beacon.** When an operator is typing, the traffic is bursty and periodic scoring is the wrong tool. The session detector covers some of it; the rest is out of scope.
- **Short polls are caught by the session detector, not the beacon detector.** DowntheDRAIN's POSTs are 0.5 s apart inside a burst and minutes apart between bursts, so the beacon detector measures no schedule (45.7). The session detector catches that endpoint because every check-in is an HTTP POST addressed to an IP literal. An implant that polled a host name on a short schedule would still be missed, and this corpus has no example to measure that against.
- **The telemetry discount costs a known detection.** A labelled C2 on Google Cloud (AS396982) in the 2024-06-17 capture scores 68.0 with no discount and 36.2 with it, against a cutoff of 55: the discount is the only reason that endpoint is missed. It is one endpoint out of nineteen, and it is stated here rather than treated as a tuning choice with no price.
- **The new facts are worth five points of margin on two hosts.** Two bare-IP download hosts in the corpus reach 45 against the session cutoff of 50; the direction test is what keeps them out, and a download host that also uploaded half the session would look like a check-in.
- **QUIC has no fingerprint here.** Its handshake is encrypted; the tool reads the header and scores the flow on timing only, and the corpus has no QUIC-based C2 to measure against.
- **DTLS is not parsed.** A DTLS ClientHello is not fingerprinted, and its flow is only scored if it looks periodic.
- **JA3 is fragile on its own.** Chrome permutes TLS extension order per connection, so one browser yields many JA3s: 20 distinct values in the 5.3-hour NetSupport capture, from 161 ClientHellos. JA4, which sorts the lists before hashing, gives 9 for the same traffic, and the Chrome 1.3 hello lands on `t13d1516h2_8daaf6152771_d8a2da3f94cd`, the fingerprint published as the JA4 example. Both are computed and shown; JA3 stays because abuse.ch's blocklist is keyed by it, and the server side gets JA3S. JA4 inside QUIC and DTLS is not implemented.
- **One JA3 can hide several JA4s, and the first version of this did.** JA3 hashes the cipher and extension lists but not ALPN, the supported versions or the signature algorithms; JA4 hashes all of them. Counting JA4s per JA3 therefore dropped some: the DowntheDRAIN capture has 3 distinct JA4s behind 2 JA3s, and the 2026-01-22 Remcos capture has 8 behind 40. JA4s are now counted in their own table, in `results/quic.json` under `ja4_distinct`.
- **Encrypted DNS defeats the tunnel heuristics.** The DNS module only sees classic port-53 traffic.
- **Suppression is a trade-off.** A C2 behind a popular CDN SNI is discounted, and a hyperscaler address is discounted only when the name the client asked for is the platform's own: a Cloudflare address alone is shared by thousands of names and says nothing about the peer. The reasons field always shows the discount, so nothing is dropped silently.
- **Server-side captures need care.** Beaconing is outbound behaviour; the tool detects the monitored host (private-space clients, or the most-contacted server in a server-side capture) and only scores flows leaving it, so inbound scans are not scored as beacons.
- **The corpus is small.** 18 captures, 18 labelled endpoints. These numbers are a measurement, not a benchmark.
- **The console was tested against its endpoints, which is not the same as testing what a person sees.** The case panel sent its own word for a decision, `fp` or `assigned`, to `/api/cases/mark`, which speaks the store's states, `benign` and `triaged`. The store refused, the request is fire-and-forget so the browser swallowed the 400, and the panel drew a case that had been written nowhere. Every HTTP test passed throughout, because those tests call the API with the store's own words: they asserted the shape the code produces, not the state an analyst ends up in. The statuses are mapped in one place now, and the panel was verified by driving it, in a headless browser against a live `beaconhunter serve --cases`: an FP decision typed into the Sessions tab came back as FALSE POSITIVE with its reason in the drawer, and the JSON file on disk held one case with `state: benign` and one endpoint-scoped suppression. Same lesson as the ticket render and the YAML above: reading back the part you looked at is not reading back the output.
- **The browser engine is the same code, not a port.** It runs under Pyodide and is roughly an order of magnitude slower than the native CLI; an 8 KB capture takes a few seconds including engine start-up, and very large captures are limited by tab memory.

## Quickstart

```bash
pip install -e .                        # or: python -m build && pip install dist/*.whl
python -m beaconhunter fetch-captures
python -m beaconhunter analyze 2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap
```

The input can be a classic pcap or a pcapng file, in either byte order, with microsecond or nanosecond timestamps, from Ethernet, Linux cooked (SLL and SLL2) or raw-IP captures. A file it cannot read ends in one line and a non-zero exit code, and a capture it can only partly read says so: a truncated tail, a block that declares more bytes than it carries, or an unsupported link type all print a warning on stderr instead of quietly reporting no beacons. `tests/test_robustness.py` builds those files by hand, including 160 randomly corrupted captures, and asserts nothing but a clear error ever comes out.

Real output from that third command, on the 5.3-hour NetSupport capture:

```text
2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap  (5.3h, 30.0 MB, 30269 packets, 272 flows, 10.11.16.128)
  beacons
  score  client          server           port method    events interval  jitter tier   context
   91.6  10.11.16.128    93.152.209.36     443 single-flow    323     60.1    0.1% high
   62.4  10.11.16.128    52.123.128.14     443 reconnect     15    300.3    0.0% medium
  sustained sessions
   75.0  10.11.16.128    93.152.209.36     443     646 pkts      5.3h  port 443 carries a non-TLS protocol; host almost never talks
```

Every command used to produce the numbers in this README:

```bash
pip install -e .
python -m beaconhunter fetch-captures
python -m beaconhunter eval
python -m beaconhunter analyze capture.pcap
python -m beaconhunter watch captures/ --cases cases.json
python -m beaconhunter serve
python -m unittest discover -s tests -v
python -m tests.regression.run --captures /tmp/bh-captures
python -m tests.regression.gate
python -m comparison.run --captures /tmp/cap/out
python scripts/holdout.py
python scripts/bench.py --captures /tmp/cap/out
python scripts/quic_summary.py --captures /tmp/cap/out
python scripts/check_readme.py
python scripts/charts.py
python scripts/build_static.py
```

`eval` writes the layout the rest of the repository reads: `results/eval.json`, `results/index.json` and one JSON per capture in `results/captures/`. It scores with the two intel tables the published numbers were measured with, both committed here: `data/popular-domains-top1m.csv.gz` (Tranco, all 1,000,000 rows) and `data/ip2asn-v4.tsv.gz` (iptoasn). The run records each table's path, sha256 and row count in `results/eval.json` under `intel`, and it fails with a clear message when one is missing rather than quietly scoring without the SNI and telemetry suppression, which flags Microsoft and AWS telemetry as beacons. `python -m beaconhunter fetch-intel` rebuilds both tables, plus the abuse.ch JA3 blocklist, from their publishers; the captures themselves are always downloaded from the publisher and never re-hosted.

## Architecture

![Pipeline](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/charts/pipeline.svg)

| module | job |
|---|---|
| `ja4.py` | JA4 client fingerprints, checked against the specification's worked examples |
| `quic.py` | QUIC long-header reader: version, packet type, connection IDs, and what stays encrypted |
| `pcap.py` | pcap and pcapng readers, both endiannesses, µs/ns timestamps, six link types |
| `packet.py` | Ethernet/VLAN/SLL/IPv4/IPv6/TCP/UDP decoding |
| `flows.py` | bidirectional flow table with per-direction timestamps, bytes and payload |
| `http.py` | HTTP request parsing through a length prefix, and whether the Host is an IP literal |
| `beacon.py` | beat coverage, robust jitter and CV, payload consistency, rarity, anomaly |
| `session.py` | sustained C2 session scoring for non-periodic traffic |
| `dnstunnel.py` | per-domain tunnel heuristics (unique ratio, label entropy, TXT share, rate) |
| `tls.py` | ClientHello parsing and JA3 |
| `asn.py` | optional iptoasn lookup and telemetry-ASN list |
| `analyze.py` | one-pass capture analysis, monitored-host detection, ranking |
| `evaluate.py` | labelled-corpus evaluation |
| `web/` | console (vanilla HTML/CSS/JS), Pyodide worker, stdlib server |

The scoring maths, every weight and every penalty are written out in [`docs/METHOD.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/METHOD.md).

## Roadmap

- JA4 for QUIC and DTLS hellos, which needs the Initial packet decryption the header reader stops short of.
- Suricata `eve.json` input, so the detector can also run on IDS output rather than packets or Zeek flows.
- A larger corpus with per-family breakdowns, and a held-out set that is not used for tuning.
- Ticket export to a case system (TheHive or a plain webhook) instead of a Markdown file.
- Importing the generated Sigma rule into a running SIEM, which needs one running: see above for why that is not claimed yet.

## Licence

MIT.


## Before you commit

Every commit in this repository must be authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent, bot or
tool name in either field. A fresh clone resolves whatever identity the environment
gives it, so set it once per clone:

    git config user.name "Venkata Satya Samrudh Dwivedula"
    git config user.email "samrudhdwivedula12@gmail.com"

`scripts/check_commit_identity.py` reads the last fifty commits, the identity the next
commit would use, and the pre-commit hook, and fails on anything that is not his. CI
runs it on every push.
